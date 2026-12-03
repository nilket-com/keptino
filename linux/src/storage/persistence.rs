//! Where the Linux head keeps a vault and how it opens one: files under
//! `~/.config/keptino`, the TPM-sealed pepper through systemd-creds, the
//! storage provider, and the choice between the local and remote copies.
//! The file format, the cryptography, the database model and the selection
//! rules are `libkeptino`'s; this module supplies the I/O around them.

use crate::storage::keys::{self, RekeyMarker};
use crate::storage::strength;
use crate::{
	logger::{error, info, warn},
	storage::{
		Database, MetaEntry, SYSTEMD_CREDS, SecretMemory,
		buckets::{self, Fetch, Gathered, Lineage, Row, Session},
		profiles,
		remote::{Remote, UploadError},
	},
};
use libkeptino::{
	crypto::{self, KEY_SIZE, PEPPER_SIZE, SALT_SIZE},
	format::{Envelope, KdfParams, MAX_FILE_BYTES},
	policy,
	sync::{self, Choice, Digest, History, Origin, State, Summary, Verified},
	vault::{Candidate, Derived, KeyStore, Source, UnlockError, open_in_order, unlock},
};
use std::{
	collections::BTreeMap,
	env, fs,
	io::Write,
	mem,
	os::unix::fs::{DirBuilderExt, OpenOptionsExt},
	path::{Path, PathBuf},
	process::Command,
	sync::{Arc, Mutex, MutexGuard},
};
use zeroize::Zeroizing;

/// Writes the marked AAD form instead of the unmarked mirrored form. Off:
/// both platforms read unmarked vaults with a revision. The interop harness
/// turns it on only to regenerate the marked fixtures.
const WRITE_AAD_FORMAT: bool = cfg!(feature = "write-format-2");

fn revision_path(db_name: &str) -> PathBuf {
	base_path().join(format!("{db_name}.revision"))
}

fn revision_temp_path(db_name: &str) -> PathBuf {
	base_path().join(format!(".{db_name}.revision"))
}

/// The highest revision of this database opened or saved on this machine,
/// kept outside the synced object so a replayed older copy is noticed.
fn last_seen_revision(db_name: &str) -> Option<u64> {
	fs::read_to_string(revision_path(db_name))
		.ok()?
		.trim()
		.parse()
		.ok()
}

fn remember_revision(db_name: &str, revision: u64) {
	if last_seen_revision(db_name).is_none_or(|seen| revision > seen)
		&& let Err(err) = write_atomic(
			&revision_temp_path(db_name),
			&revision_path(db_name),
			revision.to_string().as_bytes(),
		) {
		error(&format!("Cannot record the vault revision: {err}"));
	}
}

/// The core's rollback rule, with the way out named for this machine.
fn check_revision(
	opened: Option<u64>,
	last_seen: Option<u64>,
	db_name: &str,
) -> Result<(), String> {
	policy::check_revision(opened, last_seen).map_err(|rollback| {
		format!(
			"{rollback} To accept the older copy, remove ~/.config/keptino/{db_name}.revision and unlock again."
		)
	})
}

pub(crate) fn base_path() -> PathBuf {
	let mut apath = env::home_dir().unwrap_or_default();
	apath.push(".config/keptino/");
	// Private to the user from the first run, before setup.sh has chmod'ed it.
	fs::DirBuilder::new()
		.recursive(true)
		.mode(0o700)
		.create(&apath)
		.ok();
	apath
}

fn db_path(db_name: &str) -> PathBuf {
	let mut apath = base_path();
	apath.push(format!("{}.keptino", db_name));
	apath
}

fn temp_path(db_name: &str) -> PathBuf {
	let mut apath = base_path();
	apath.push(format!(".{}.keptino", db_name));
	apath
}

fn pepper_path() -> String {
	let mut apath = base_path();
	apath.push("pepper.cred");
	apath.to_str().unwrap().to_string()
}

#[derive(Clone)]
pub struct OpenedVault {
	pub database: Database,
	/// The buckets this vault syncs with and where each stands (ADR 0088).
	sync: Arc<Mutex<Session>>,
	/// A rekey committed in this session and not yet in every bucket. The
	/// next save writes the marker before it uploads, and removes it once
	/// no bucket was last verified holding a copy from before.
	rekey: Arc<Mutex<Option<RekeyMarker>>>,
}

impl OpenedVault {
	fn lock_sync(&self) -> MutexGuard<'_, Session> {
		self.sync.lock().unwrap_or_else(|e| e.into_inner())
	}

	/// The status line after unlock: any bucket that needs a look is named.
	pub fn status(&self) -> String {
		let session = self.lock_sync();
		if let Some(reason) = &session.paused {
			return format!("{reason} Uploads paused until next unlock.");
		}
		let problems: Vec<String> = session
			.rows()
			.into_iter()
			.filter_map(|row| {
				let name = profiles::shown(&row.profile);
				match row.status {
					buckets::Status::Pending(_) => Some(format!("{name} pending")),
					buckets::Status::Conflict(_) => {
						Some(format!("{name} holds a copy not synced here"))
					}
					buckets::Status::OtherVault(_) => Some(format!("{name} holds another vault")),
					buckets::Status::Missing(_) => {
						Some(format!("{name} no longer holds this vault"))
					}
					_ => None,
				}
			})
			.collect();
		if problems.is_empty() {
			"Unlocked".into()
		} else {
			format!("Unlocked. {}. Open Storage for more.", problems.join("; "))
		}
	}

	/// The Storage panel's rows for this vault.
	pub fn storage_rows(&self) -> Vec<Row> {
		self.lock_sync().rows()
	}

	/// The copy a pending rekey replaces, and the salts from before it,
	/// which a bucket may still hold.
	fn lineage(&self) -> Lineage {
		Lineage::of(
			self.rekey
				.lock()
				.unwrap_or_else(|e| e.into_inner())
				.as_ref(),
		)
	}

	/// Switches a bucket on or off for this vault (ADR 0088). On, it is
	/// checked at once against the copy this session holds.
	pub fn switch(
		&self,
		profile: String,
		on: bool,
	) -> impl Future<Output = Result<(), String>> + use<> {
		let sync = Arc::clone(&self.sync);
		let lineage = self.lineage();
		async move {
			if on {
				buckets::switch_on(&sync, &profile, &lineage).await
			} else {
				buckets::switch_off(&sync, &profile)
			}
		}
	}

	/// At the operator's request, uploads this device's copy to a bucket
	/// that lost the copy verified there (ADR 0091), and says what it holds
	/// afterward.
	pub fn recover_bucket(
		&self,
		profile: String,
	) -> impl Future<Output = Result<String, String>> + use<> {
		let sync = Arc::clone(&self.sync);
		let lineage = self.lineage();
		async move {
			buckets::recover(&sync, &profile, &lineage).await?;
			let name = profiles::shown(&profile);
			let status = sync
				.lock()
				.unwrap_or_else(|e| e.into_inner())
				.rows()
				.into_iter()
				.find(|row| row.profile == profile)
				.map(|row| row.status);
			Ok(match status {
				Some(buckets::Status::Synced(_)) => {
					format!("{name} holds this device's copy again.")
				}
				_ => format!("Checked {name} again."),
			})
		}
	}

	/// After the operator's confirmation: the next save writes over the
	/// copy this bucket holds.
	pub fn replace_bucket(&self, profile: &str) -> Result<(), String> {
		buckets::replace(&self.sync, profile)
	}

	/// The database was rekeyed: the next save carries the marker naming
	/// the copy this session holds as the predecessor.
	pub fn note_rekey(&self) {
		let base = self.lock_sync().base.as_ref().map(|(_, summary)| *summary);
		let salt = self.database.salt().unwrap_or_default();
		let mut rekey = self.rekey.lock().unwrap_or_else(|e| e.into_inner());
		// The salts from before gather while changes are pending, so a
		// bucket that missed several is still known as this vault.
		let mut earlier_salts = rekey
			.as_ref()
			.map(|marker| marker.earlier_salts.clone())
			.unwrap_or_default();
		if let Some(base) = base
			&& base.salt != salt
			&& !earlier_salts.contains(&base.salt)
		{
			earlier_salts.push(base.salt);
		}
		*rekey = Some(RekeyMarker {
			predecessor: base.map(|summary| blake3::Hash::from_bytes(summary.digest)),
			salt,
			// The save about to happen writes this revision.
			revision: self.database.revision().unwrap_or(0) + 1,
			earlier_salts,
		});
	}

	pub fn save(&self) -> impl Future<Output = String> + use<> {
		let saving = self.save_reporting();
		async move { saving.await.0 }
	}

	/// Saves, and answers `Ok` only when every switched-on bucket now holds
	/// the save: for harnesses that check a sync landed.
	pub fn save_synced(&self) -> impl Future<Output = Result<String, String>> + use<> {
		let saving = self.save_reporting();
		async move {
			match saving.await {
				(message, true) => Ok(message),
				(message, false) => Err(message),
			}
		}
	}

	/// The save's status line, and whether every switched-on bucket took it.
	fn save_reporting(&self) -> impl Future<Output = (String, bool)> + use<> {
		let db = &self.database;
		let db_name = db.meta("db_name").unwrap_or_default();
		// Snapshot the encrypted vault before the UI can lock and clear its keys.
		let encoded = db.encode(WRITE_AAD_FORMAT, KdfParams::BUILD_DEFAULT);
		let saved = db.revision();
		let sync = Arc::clone(&self.sync);
		let rekey = Arc::clone(&self.rekey);
		async move {
			let bytes = match encoded {
				Ok(bytes) => Arc::new(bytes),
				Err(err) => return (format!("Not saved: {err}"), false),
			};
			// The marker goes down before the file: a crash between the two
			// leaves a marker naming a successor that is not here, which
			// reconcile_marker drops; the other order could leave a rekeyed
			// local with no record of what it may replace.
			let pending = rekey.lock().unwrap_or_else(|e| e.into_inner()).clone();
			if let Some(marker) = &pending {
				let marker = RekeyMarker {
					revision: saved.unwrap_or(marker.revision),
					..marker.clone()
				};
				if marker.write(&db_name).is_err() {
					return ("Local save failed: cannot record the rekey.".into(), false);
				}
			}
			if to_file(&bytes, &db_name).is_err() {
				return (
					"Local save failed. Check disk space and file permissions.".into(),
					false,
				);
			}
			if let Some(revision) = saved {
				remember_revision(&db_name, revision);
			}
			let paused = {
				let mut session = sync.lock().unwrap_or_else(|e| e.into_inner());
				if session.paused.is_some() {
					session.set_base(Arc::clone(&bytes));
				}
				session.paused.clone()
			};
			if let Some(reason) = paused {
				let msg = format!("Saved locally only. {reason}");
				error(&msg);
				return (msg, false);
			}
			let report = buckets::save(&sync, bytes, &Lineage::of(pending.as_ref())).await;
			if pending.is_some() && report.settled {
				*rekey.lock().unwrap_or_else(|e| e.into_inner()) = None;
				RekeyMarker::remove(&db_name);
			}
			let msg = report.message(None);
			if report.problems.is_empty() {
				info(&msg);
			} else {
				warn(&msg);
			}
			(msg, report.problems.is_empty())
		}
	}

	/// A vault whose buckets stand as given, in the files of `dir`: for
	/// tests of the Storage panel.
	#[cfg(test)]
	pub fn for_test_storage(
		database: Database,
		dir: &Path,
		rows: Vec<(&str, buckets::Status, Option<Vec<u8>>)>,
	) -> Self {
		let db_name = database.meta("db_name").unwrap_or_default();
		let connect: buckets::Connect =
			Arc::new(|_: &Path, _: &str| Err("Test session".to_owned()));
		let mut session = Session::for_dir(dir, &db_name, connect);
		for (profile, status, found) in rows {
			session.set_status(profile, status, found);
		}
		if let Ok(bytes) = database.encode(false, KdfParams::DEBUG) {
			session.set_base(Arc::new(bytes));
		}
		Self {
			database,
			sync: Arc::new(Mutex::new(session)),
			rekey: Arc::default(),
		}
	}

	#[cfg(test)]
	pub fn for_test(database: Database) -> Self {
		Self {
			database,
			sync: Arc::new(Mutex::new(Session::detached())),
			rekey: Arc::default(),
		}
	}
}

/// What the unlock screen asks for: the master password and, when a slot
/// needs user verification, the security key's PIN.
pub struct UnlockInput {
	pub password: Zeroizing<String>,
	pub pin: Option<Zeroizing<String>>,
}

/// Whether the local copy of `db_name` carries key slots, so the unlock
/// screen can show the PIN field before the user presses Unlock.
pub fn local_has_slots(db_name: &str) -> bool {
	read_bounded(&db_path(db_name))
		.ok()
		.and_then(|bytes| Envelope::parse(&bytes, KdfParams::BUILD_DEFAULT).ok())
		.is_some_and(|envelope| !envelope.slots.is_empty())
}

fn parse_envelope(bytes: &[u8], what: &str) -> Result<Envelope, String> {
	Envelope::parse(bytes, KdfParams::BUILD_DEFAULT).map_err(|err| format!("{what} vault: {err}"))
}

/// The message for a name with no local file and no bucket object.
pub fn no_such_vault(db_name: &str) -> String {
	format!(
		"No vault named \"{db_name}\" exists here or in the bucket. Check the name, or use Create vault to start one."
	)
}

/// The message for a bucket holding a copy under another salt.
pub const DIFFERENT_VAULT_HELP: &str = "A bucket holds this name under another password: the vault was rekeyed on another device, or another vault uses the name. Open this device's copy, or the bucket's copy with its password; a bucket copy replaces this device's, which is kept as a generation.";

/// The message for copies that changed separately.
pub const FORK_HELP: &str = "These copies changed separately since they were last synced here, and neither holds the other's edits. Choose the copy to open; a bucket copy replaces this device's, which is kept as a generation.";

/// A copy the operator can open by choice (ADR 0088), bound to the digest
/// shown: a copy that changed since is refused, never opened in its place.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Pick {
	Local(Digest),
	Profile(String, Digest),
}

impl Pick {
	/// The digest of the copy shown.
	pub fn digest(&self) -> Digest {
		match self {
			Self::Local(digest) | Self::Profile(_, digest) => *digest,
		}
	}
}

/// One copy offered at unlock: where it is, its revision and when it was
/// saved.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CopyChoice {
	pub pick: Pick,
	pub revision: Option<u64>,
	pub modified: u64,
	/// Another vault, or this one under another password.
	pub other_vault: bool,
}

/// Why an unlock opened nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
	Message(String),
	/// The copies differ in a way only the operator can settle.
	Choose {
		reason: String,
		copies: Vec<CopyChoice>,
	},
}

impl std::fmt::Display for Refusal {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		match self {
			Self::Message(message)
			| Self::Choose {
				reason: message, ..
			} => f.write_str(message),
		}
	}
}

impl From<String> for Refusal {
	fn from(message: String) -> Self {
		Self::Message(message)
	}
}

impl From<&str> for Refusal {
	fn from(message: &str) -> Self {
		Self::Message(message.to_owned())
	}
}

pub async fn load(db_name: &str, input: UnlockInput) -> Result<OpenedVault, Refusal> {
	open(db_name, input, None).await
}

/// Opens the chosen copy alone. A bucket copy then becomes the local file,
/// the copy from before kept as a generation: the explicit way across a
/// fork or a rekey done elsewhere.
pub async fn open_copy(
	db_name: &str,
	input: UnlockInput,
	pick: Pick,
) -> Result<OpenedVault, Refusal> {
	open(db_name, input, Some(pick)).await
}

/// Why `db_name` cannot be created on this machine, checked before any
/// request: a vault file, a pending rekey or a revision record means a
/// vault by that name was here, and a new one would hide or break it.
fn creation_blocker(dir: &Path, db_name: &str) -> Option<String> {
	if db_name.is_empty() {
		return Some("Enter a name for the new vault.".into());
	}
	if db_name.contains(['/', '\0']) {
		return Some("Use a database name without path separators or NUL bytes.".into());
	}
	[
		format!("{db_name}.keptino"),
		format!("{db_name}.keptino.rekey"),
		format!("{db_name}.revision"),
		format!("{db_name}.storage"),
		format!("{db_name}.verified"),
	]
	.into_iter()
	.find(|file| fs::symlink_metadata(dir.join(file)).is_ok())
	.map(|file| {
		format!(
			"A vault named \"{db_name}\" was used here: ~/.config/keptino/{file} exists. Unlock it, or remove that file to start over."
		)
	})
}

/// Creates `db_name` (ADR 0018): only after the bucket answered that no
/// such object exists, and with the local file and revision record written
/// only after the new vault reached the bucket. A request that fails or
/// loses a race leaves nothing on this machine. The vault is derived and
/// recorded at `cost`, the strength the user chose (ADR 0042), or at the
/// test cost in a debug build.
pub async fn create(
	db_name: &str,
	password: Zeroizing<String>,
	cost: KdfParams,
) -> Result<OpenedVault, String> {
	let cost = cost.for_build();
	let dir = base_path();
	if let Some(blocker) = creation_blocker(&dir, db_name) {
		return Err(blocker);
	}
	if password.is_empty() {
		return Err("Enter a master password for the new vault.".into());
	}
	strength::fits(cost)?;
	let taken = || {
		format!("A vault named \"{db_name}\" already exists in the bucket. Use Unlock to open it.")
	};
	// A new vault has no switches of its own: it syncs with the device
	// default, as every vault did before ADR 0088.
	let profile = profiles::device_default(&dir)?;
	let provider = Remote::connect(&dir, &profile)?;
	let fetched = provider.fetch(&dir, db_name).await?;
	if fetched.bytes.is_some() {
		return Err(taken());
	}
	let precondition = fetched.precondition()?;
	let pepper = load_pepper()?;
	let derive = |candidate: &Candidate<'_>| match master_key_derivation(
		&password,
		&pepper,
		candidate.salt,
		None,
		candidate.cost,
	) {
		Ok(key) => Derived::Key(key),
		Err(err) => Derived::Failed(err),
	};
	let database = unlock(db_name, None, None, cost, derive)
		.map_err(|err: UnlockError<String>| err.to_string())?
		.database;
	let fail = |database: &Database, err: String| {
		database.zeroize();
		Err(err)
	};
	let bytes = match database.encode(WRITE_AAD_FORMAT, cost) {
		Ok(bytes) => bytes,
		Err(err) => return fail(&database, format!("Not created: {err}")),
	};
	// A store that honors preconditions refuses the write if any object
	// appeared since the fetch. Backblaze's S3 API refuses them (ADR 0085),
	// so it is asked once more just before an unconditional upload; the
	// window left is named in ADR 0018.
	if !fetched.conditional {
		match provider.fetch(&dir, db_name).await {
			Ok(again) if again.bytes.is_none() => {}
			Ok(_) => return fail(&database, taken()),
			Err(err) => return fail(&database, format!("Not created. {err}")),
		}
	}
	match provider.upload(&dir, db_name, &bytes, precondition).await {
		Ok(()) => {}
		Err(UploadError::Changed) => {
			return fail(
				&database,
				format!(
					"Another device created a vault named \"{db_name}\" first. Use Unlock to open it."
				),
			);
		}
		Err(UploadError::Failed(err)) => return fail(&database, format!("Not created. {err}")),
	}
	// Create-only on this machine too: a file that appeared during the
	// derivation is kept, and this one is not written over it.
	if write_new(&temp_path(db_name), &db_path(db_name), &bytes).is_err() {
		return fail(
			&database,
			"The new vault reached the bucket, but the local file could not be written. Use Unlock to open it."
				.into(),
		);
	}
	// The rollback floor must exist before the vault is used; a failure is
	// reported, not only logged.
	let recorded = database.revision().map_or(Ok(()), |revision| {
		write_atomic(
			&revision_temp_path(db_name),
			&revision_path(db_name),
			revision.to_string().as_bytes(),
		)
	});
	if let Err(err) = recorded {
		return fail(
			&database,
			format!(
				"The new vault was created, but its revision record could not be written ({err}). Use Unlock to open it."
			),
		);
	}
	let digest = sync::digest(&bytes);
	let mut lines = BTreeMap::new();
	lines.insert(profile.clone(), Verified::Object(digest));
	if let Err(err) = profiles::write_verified(&dir, db_name, &lines) {
		warn(&format!("Cannot record what the bucket holds: {err}"));
	}
	info("New database created.");
	let session = Session::created(
		dir,
		db_name,
		buckets::remote_connect(),
		&profile,
		buckets::Store::Remote(provider),
		Arc::new(bytes),
	);
	Ok(OpenedVault {
		database,
		sync: Arc::new(Mutex::new(session)),
		rekey: Arc::default(),
	})
}

/// Where a copy to open lies.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Where {
	Local,
	Bucket(String),
}

/// What an unlock does once the buckets are fetched: the copies to try in
/// order, where each bucket stands, and what to record if the first opens.
struct Plan {
	order: Vec<(Arc<Vec<u8>>, Where)>,
	states: BTreeMap<String, State>,
	records: BTreeMap<String, Verified>,
	/// The operator chose the one copy in the order.
	picked: bool,
}

/// The unlock's decision (ADR 0087, ADR 0088), from the local copy and the
/// fetched buckets, before any key is derived.
fn plan(
	db_name: &str,
	local: Option<&(Arc<Vec<u8>>, Summary)>,
	gathered: &Gathered,
	floor: Option<u64>,
	lineage: &Lineage,
	pick: Option<&Pick>,
) -> Result<Plan, Refusal> {
	let (inputs, index) = gathered.inputs();
	let name = |i: usize| gathered.buckets[index[i]].0.clone();
	let fetch = |i: usize| &gathered.buckets[index[i]].2;
	let copy = |origin: Origin| -> Option<(Arc<Vec<u8>>, Where, Summary)> {
		match origin {
			Origin::Local => {
				local.map(|(bytes, summary)| (Arc::clone(bytes), Where::Local, *summary))
			}
			Origin::Bucket(i) => Some((
				fetch(i).bytes()?,
				Where::Bucket(name(i)),
				fetch(i).summary()?,
			)),
		}
	};
	let offer = |origin: Origin, other_vault: bool| {
		copy(origin).map(|(_, at, summary)| CopyChoice {
			pick: match at {
				Where::Local => Pick::Local(summary.digest),
				Where::Bucket(name) => Pick::Profile(name, summary.digest),
			},
			revision: summary.revision,
			modified: summary.modified,
			other_vault,
		})
	};
	let by_name = |values: &[_]| -> BTreeMap<String, _> {
		values
			.iter()
			.enumerate()
			.map(|(i, value)| (name(i), *value))
			.collect()
	};

	// The core takes a bucket's last verified copy under another salt as
	// this vault before a pending password change. Anything the change
	// does not account for is another vault (ADR 0088).
	let guard = |lineage: &Lineage, reference: Option<&Summary>, states: &mut [State]| {
		for (i, state) in states.iter_mut().enumerate() {
			if *state == State::Behind && lineage.foreign(fetch(i).summary().as_ref(), reference) {
				*state = State::OtherVault;
			}
		}
	};

	if let Some(pick) = pick {
		let ((bytes, at, chosen), shown, place) = match pick {
			Pick::Local(digest) => (
				copy(Origin::Local).ok_or("There is no copy of this vault on this device.")?,
				digest,
				"This device's copy".to_owned(),
			),
			Pick::Profile(profile, digest) => (
				(0..inputs.len())
					.find(|i| name(*i) == *profile)
					.and_then(|i| copy(Origin::Bucket(i)))
					.ok_or_else(|| {
						format!(
							"{} holds no copy of this vault now.",
							profiles::shown(profile)
						)
					})?,
				digest,
				format!("The copy in {}", profiles::shown(profile)),
			),
		};
		if chosen.digest != *shown {
			return Err(format!(
				"{place} changed after the copies were shown. Unlock again to see it as it is now."
			)
			.into());
		}
		// Where each bucket stands against the chosen copy. Only buckets
		// holding exactly it are verified now; the others keep their lines.
		// A bucket copy chosen ends any pending password change here.
		let lineage = match at {
			Where::Local => lineage.clone(),
			Where::Bucket(_) => Lineage::default(),
		};
		let history = History {
			predecessor: lineage.predecessor,
			floor,
		};
		let mut again = sync::decide(Some(chosen), history, &inputs);
		guard(&lineage, Some(&chosen), &mut again.states);
		// A bucket holding another side at the chosen copy's revision or
		// later is a conflict until resolved, and its line is cleared so no
		// save takes it for behind.
		let mut records = BTreeMap::new();
		for (i, state) in again.states.iter_mut().enumerate() {
			let Some(found) = fetch(i).summary() else {
				continue;
			};
			if found.digest == chosen.digest {
				records.insert(name(i), Verified::Object(chosen.digest));
			} else if buckets::not_behind(&found, &chosen) {
				*state = State::Conflict;
				records.insert(name(i), Verified::Never);
			}
		}
		return Ok(Plan {
			order: vec![(bytes, at)],
			states: by_name(&again.states),
			records,
			picked: true,
		});
	}

	let history = History {
		predecessor: lineage.predecessor,
		floor,
	};
	let mut decision = sync::decide(local.map(|(_, summary)| *summary), history, &inputs);
	guard(
		lineage,
		local.map(|(_, summary)| summary),
		&mut decision.states,
	);
	for (state, record) in decision.states.iter().zip(decision.records.iter_mut()) {
		if *state == State::OtherVault {
			*record = None;
		}
	}
	match decision.choice {
		Choice::Open(order) => {
			let states = by_name(&decision.states);
			// Another vault the operator could open in place of this one. A
			// copy under the floor could not open, so it is not offered; its
			// bucket stays held as another vault.
			let strangers: Vec<CopyChoice> = (0..inputs.len())
				.filter(|i| decision.states[*i] == State::OtherVault)
				.filter(|i| {
					fetch(*i)
						.summary()
						.is_some_and(|copy| policy::check_revision(copy.revision, floor).is_ok())
				})
				.filter_map(|i| offer(Origin::Bucket(i), true))
				.collect();
			// A bucket the core finds behind may hold what was last verified
			// there at the opening copy's revision or later, in other bytes,
			// as when the local file was restored. It is not behind: it is
			// another side, and the operator chooses.
			let opens = order
				.first()
				.and_then(|origin| copy(*origin))
				.map(|(_, _, summary)| summary);
			let sides: Vec<CopyChoice> = (0..inputs.len())
				.filter(|i| decision.states[*i] == State::Behind)
				.filter(|i| {
					fetch(*i)
						.summary()
						.zip(opens)
						.is_some_and(|(found, opens)| buckets::not_behind(&found, &opens))
				})
				.filter_map(|i| offer(Origin::Bucket(i), false))
				.collect();
			if !strangers.is_empty() || !sides.is_empty() {
				// Beside them, the copy this vault opens without a choice,
				// which may be a bucket's rather than a stale one here. Each
				// copy is offered once.
				let reason = if sides.is_empty() {
					DIFFERENT_VAULT_HELP
				} else {
					FORK_HELP
				};
				let mut copies: Vec<CopyChoice> = Vec::new();
				for choice in order
					.first()
					.and_then(|origin| offer(*origin, false))
					.into_iter()
					.chain(sides)
					.chain(strangers)
				{
					if !copies
						.iter()
						.any(|c| c.pick.digest() == choice.pick.digest())
					{
						copies.push(choice);
					}
				}
				return Err(Refusal::Choose {
					reason: reason.into(),
					copies,
				});
			}
			let records = (0..inputs.len())
				.filter_map(|i| Some((name(i), decision.records[i]?)))
				.collect();
			Ok(Plan {
				order: order
					.into_iter()
					.filter_map(|origin| copy(origin).map(|(bytes, at, _)| (bytes, at)))
					.collect(),
				states,
				records,
				picked: false,
			})
		}
		Choice::Fork(sides) => Err(Refusal::Choose {
			reason: FORK_HELP.into(),
			copies: sides
				.into_iter()
				.filter_map(|side| offer(side, false))
				.collect(),
		}),
		Choice::Rollback(stale) => {
			let newest = stale
				.into_iter()
				.filter_map(|origin| copy(origin)?.2.revision)
				.max();
			Err(check_revision(newest, floor, db_name)
				.err()
				.unwrap_or_else(|| "Every copy found is older than one already opened here.".into())
				.into())
		}
		Choice::Nothing => {
			if let Some(err) = &gathered.paused {
				return Err(err.clone().into());
			}
			for (profile, _, fetch) in &gathered.buckets {
				match fetch {
					Fetch::Unreachable(reason) => return Err(reason.clone().into()),
					Fetch::Unreadable => {
						return Err(format!(
							"{} holds an object under this name that is not a readable vault.",
							profiles::shown(profile)
						)
						.into());
					}
					_ => {}
				}
			}
			Err(no_such_vault(db_name).into())
		}
	}
}

async fn open(
	db_name: &str,
	input: UnlockInput,
	pick: Option<Pick>,
) -> Result<OpenedVault, Refusal> {
	if db_name.contains(['/', '\0']) {
		return Err("Use a database name without path separators or NUL bytes.".into());
	}
	let dir = base_path();
	let local_bytes = match read_bounded(&db_path(db_name)) {
		Ok(bytes) => Some(bytes),
		Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
		Err(_) => return Err("Cannot read local vault.".into()),
	};
	let local_envelope = local_bytes
		.as_deref()
		.map(|bytes| parse_envelope(bytes, "Local"))
		.transpose()?;
	let local = local_bytes
		.zip(local_envelope.as_ref())
		.map(|(bytes, envelope)| {
			let summary = Summary::of(&bytes, envelope);
			(Arc::new(bytes), summary)
		});
	let connect = buckets::remote_connect();
	let gathered = buckets::gather(&dir, db_name, &connect).await;
	// A rekey this device committed and has not uploaded everywhere: a
	// bucket still holding the copy from before is behind, not another
	// vault, and the next save writes over it.
	let pending_rekey = keys::reconcile_marker(db_name, local_envelope.as_ref());
	if pending_rekey.is_some() {
		info("Finishing a rekey: a bucket may still hold the copy from before it.");
	}
	let lineage = Lineage::of(pending_rekey.as_ref());
	let plan = plan(
		db_name,
		local.as_ref(),
		&gathered,
		last_seen_revision(db_name),
		&lineage,
		pick.as_ref(),
	)?;
	let copies = plan
		.order
		.iter()
		.map(|(bytes, at)| {
			let source = match at {
				Where::Local => Source::Local,
				Where::Bucket(_) => Source::Remote,
			};
			Ok((parse_envelope(bytes, "Bucket")?, source))
		})
		.collect::<Result<Vec<_>, String>>()?;
	// One derivation serves every copy that shares a salt, a cost and key
	// slots; the password is wiped when the closure drops.
	let UnlockInput { password, pin } = input;
	let pepper = load_pepper()?;
	let cancel = std::sync::atomic::AtomicBool::new(false);
	let derive = |candidate: &Candidate<'_>| {
		// A recorded cost larger than this machine can hold is named,
		// before a key is asked or an arena allocated (ADR 0042).
		if let Err(err) = strength::fits(candidate.cost) {
			return Derived::Failed(format!("This vault cannot open here. {err}"));
		}
		let roaming = if candidate.slots.is_empty() {
			None
		} else {
			match keys::roaming_from_keys(candidate.slots, pin.clone(), &cancel) {
				Ok(roaming) => Some(roaming),
				Err(libkeptino::fido::ceremony::Failure::Canceled) => return Derived::Canceled,
				Err(failure) => {
					warn(&format!("Security key: {failure}"));
					return Derived::Unavailable;
				}
			}
		};
		match master_key_derivation(
			&password,
			&pepper,
			candidate.salt,
			roaming.as_deref(),
			candidate.cost,
		) {
			Ok(key) => Derived::Key(key),
			Err(err) => Derived::Failed(err),
		}
	};
	let opened = open_in_order(&copies, derive).map_err(|err| match err {
		UnlockError::Open(_) => {
			"Cannot decrypt vault. Check the master password and pepper.".to_owned()
		}
		UnlockError::Unavailable => {
			"No enrolled security key answered. Plug in a key enrolled for this vault and unlock again.".to_owned()
		}
		other => other.to_string(),
	})?;
	let database = opened.database;
	let (bytes, at) = &plan.order[opened.index];
	info(match at {
		Where::Local => "Local database loaded.",
		Where::Bucket(_) => "Remote database loaded.",
	});
	let mut paused = (opened.index > 0).then(|| {
		let note = "The first copy failed authentication and may be corrupt or tampered with; opened another.";
		warn(note);
		note.to_owned()
	});
	let revision = database.revision();
	if let Err(err) = check_revision(revision, last_seen_revision(db_name), db_name) {
		database.zeroize();
		return Err(err.into());
	}
	// A bucket copy that opened, first in the order or chosen, becomes the
	// local file, its exact bytes, before anything is recorded: this device
	// then holds what it verifies, and still opens with every bucket off.
	// The copy from before rotates into a generation; nothing is re-encoded.
	let mut record = plan.picked || opened.index == 0;
	if let Where::Bucket(profile) = at
		&& record
		&& local
			.as_ref()
			.is_none_or(|(_, summary)| summary.digest != sync::digest(bytes))
		&& let Err(err) = to_file(bytes, db_name)
	{
		if plan.picked {
			database.zeroize();
			return Err(format!(
				"The copy from {} could not be kept on this device ({err}). Nothing was changed.",
				profiles::shown(profile)
			)
			.into());
		}
		let note = format!(
			"The copy from {} could not be kept on this device ({err}). Uploads paused, and nothing recorded, until the next unlock.",
			profiles::shown(profile)
		);
		warn(&note);
		paused = Some(note);
		record = false;
	}
	if let Some(revision) = revision {
		remember_revision(db_name, revision);
	}
	// Imported files may have been renamed. Keep subsequent saves at the
	// validated name the user opened, including for Android exports.
	database.set_meta_entry(MetaEntry::new("db_name", db_name));
	// What each bucket holds is recorded only when the copy the decision
	// put first, or the one the operator chose, opened and is kept here.
	if record
		&& (plan.picked || !plan.records.is_empty())
		&& let Ok(lines) = profiles::verified(&dir, db_name)
		&& let Err(err) = profiles::write_verified(&dir, db_name, &lines_after(&plan, lines))
	{
		warn(&format!("Cannot record what the buckets hold: {err}"));
	}
	let mut rekey = pending_rekey;
	if plan.picked && matches!(at, Where::Bucket(_)) {
		// The chosen copy is now the local file: a pending change of the
		// copy it replaced is over.
		RekeyMarker::remove(db_name);
		rekey = None;
	}
	let mut session = Session::new(dir, db_name, connect, gathered, &plan.states);
	if paused.is_some() {
		session.paused = paused;
	}
	session.set_base(Arc::clone(bytes));
	Ok(OpenedVault {
		database,
		sync: Arc::new(Mutex::new(session)),
		rekey: Arc::new(Mutex::new(rekey)),
	})
}

/// The verified lines once a plan's copy opened. After a choice, a bucket
/// switched off was last verified against copies the operator may just
/// have set aside: its line is cleared, so switched on again it is checked
/// from the start, never caught up over (ADR 0088).
fn lines_after(plan: &Plan, mut lines: BTreeMap<String, Verified>) -> BTreeMap<String, Verified> {
	if plan.picked {
		for (name, line) in lines.iter_mut() {
			if !plan.states.contains_key(name) && matches!(line, Verified::Object(_)) {
				*line = Verified::Never;
			}
		}
	}
	lines.extend(plan.records.clone());
	lines
}

/// Reads a vault file into memory, never more than the file budget plus
/// one byte, so an oversized or special file cannot fill locked memory
/// before the parser refuses it.
pub(super) fn read_bounded(path: &Path) -> std::io::Result<Vec<u8>> {
	use std::io::Read;
	let mut bytes = Vec::new();
	fs::File::open(path)?
		.take(MAX_FILE_BYTES as u64 + 1)
		.read_to_end(&mut bytes)?;
	Ok(bytes)
}

/// The TPM-sealed pepper, released by systemd-creds for this user. A missing
/// or refused credential is an unlock error the user can act on, not a crash.
fn load_pepper() -> Result<Zeroizing<[u8; PEPPER_SIZE]>, String> {
	let pepper_output = Command::new(SYSTEMD_CREDS)
		.args(["decrypt", "--user", "--name=pepper", &pepper_path()])
		.output()
		.map_err(|_| "Cannot run systemd-creds to read the pepper.")?;
	let pepper_hex = Zeroizing::new(pepper_output.stdout);
	if !pepper_output.status.success() {
		return Err(
			"The pepper credential cannot be decrypted. Run setup, or --restore-pepper with the original seed."
				.into(),
		);
	}
	let mut pepper = Zeroizing::new([0u8; PEPPER_SIZE]);
	let text = std::str::from_utf8(&pepper_hex).map_err(|_| "Invalid pepper credential.")?;
	hex::decode_to_slice(text.trim(), &mut *pepper).map_err(|_| "Invalid pepper credential.")?;
	Ok(pepper)
}

/// The cost a database was derived with, from its meta entries, or the
/// build default for a vault that records none.
pub fn vault_cost(db: &Database) -> KdfParams {
	let meta: std::collections::HashMap<String, String> = db.meta_pairs().into_iter().collect();
	KdfParams::from_meta(&meta, KdfParams::BUILD_DEFAULT).unwrap_or(KdfParams::BUILD_DEFAULT)
}

/// A master key for `salt` under the vault's cost and this machine's
/// pepper, with or without a roaming secret: what a rekey derives.
pub fn derive_master(
	db: &Database,
	password: &str,
	salt: &[u8; SALT_SIZE],
	roaming: Option<&[u8; crypto::ROAMING_SIZE]>,
) -> Result<SecretMemory, String> {
	let pepper = load_pepper()?;
	master_key_derivation(password, &pepper, salt, roaming, vault_cost(db))
}

/// A master key for `salt` at `cost` rather than the vault's own: what a
/// strength change derives its new key with (ADR 0042).
pub fn derive_master_at(
	password: &str,
	salt: &[u8; SALT_SIZE],
	roaming: Option<&[u8; crypto::ROAMING_SIZE]>,
	cost: KdfParams,
) -> Result<SecretMemory, String> {
	let pepper = load_pepper()?;
	master_key_derivation(password, &pepper, salt, roaming, cost)
}

/// What a rekey says when the typed password is not the vault's.
pub const WRONG_PASSWORD: &str = "That is not this vault's master password; nothing changed.";

/// Checks `password`, with the roaming secret when the vault has key slots,
/// against the key the vault is open under, by deriving that key again at
/// the vault's own salt and cost (ADR 0041). A rekey derives its new key
/// from the typed password, so a typo would otherwise lock the vault.
pub fn verify_password(
	db: &Database,
	password: &str,
	roaming: Option<&[u8; crypto::ROAMING_SIZE]>,
) -> Result<(), String> {
	let salt = db.salt().ok_or("The open vault records no salt.")?;
	let pepper = load_pepper()?;
	let mut key = Zeroizing::new([0u8; KEY_SIZE]);
	crypto::derive_master_key(
		password.as_bytes(),
		&pepper,
		&salt,
		roaming,
		vault_cost(db),
		&mut key,
	)
	.map_err(|err| err.to_string())?;
	if db.is_master_key(&key) {
		Ok(())
	} else {
		Err(WRONG_PASSWORD.into())
	}
}

/// Derives the master key and moves it into secret memory.
fn master_key_derivation(
	password: &str,
	pepper: &[u8; PEPPER_SIZE],
	salt: &[u8; SALT_SIZE],
	roaming: Option<&[u8; crypto::ROAMING_SIZE]>,
	kdf: KdfParams,
) -> Result<SecretMemory, String> {
	let mut key = Zeroizing::new([0u8; KEY_SIZE]);
	crypto::derive_master_key(password.as_bytes(), pepper, salt, roaming, kdf, &mut key)
		.map_err(|err| err.to_string())?;
	SecretMemory::from_bytes(&key).map_err(|_| "Secret memory unavailable.".into())
}

/// Previous saves kept beside the vault as `<db>.keptino.1` (the newest)
/// through `.keptino.3`, so a bad save or a sync that chose the wrong copy
/// can be undone by copying one back over the vault file.
pub(super) const GENERATIONS: usize = 3;

fn to_file(dat: &[u8], db_name: &str) -> std::io::Result<()> {
	write_atomic_keeping(&temp_path(db_name), &db_path(db_name), dat, GENERATIONS)
}

pub(super) fn write_atomic(tmp_path: &Path, path: &Path, dat: &[u8]) -> std::io::Result<()> {
	write_atomic_keeping(tmp_path, path, dat, 0)
}

/// Writes through a temporary file that is readable by its owner only,
/// whatever the process umask, then renames it into place. A temporary left
/// by an interrupted save is replaced, never appended to or reused. The
/// previous `keep` contents survive as numbered generations.
fn write_atomic_keeping(
	tmp_path: &Path,
	path: &Path,
	dat: &[u8],
	keep: usize,
) -> std::io::Result<()> {
	match fs::remove_file(tmp_path) {
		Ok(()) => {}
		Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
		Err(err) => return Err(err),
	}
	let mut file = fs::OpenOptions::new()
		.write(true)
		.create_new(true)
		.mode(0o600)
		.open(tmp_path)?;
	file.write_all(dat)?;
	file.sync_all()?;
	mem::drop(file);
	if keep > 0 && path.exists() {
		rotate_generations(path, keep)?;
	}
	fs::rename(tmp_path, path)?;
	if let Some(parent) = path.parent() {
		let dir = fs::File::open(parent)?;
		dir.sync_all()?;
	}
	Ok(())
}

/// Writes `dat` at `path` only if nothing is there: through a private,
/// synced temporary that is hard-linked into place, which fails when the
/// name exists, then removed.
fn write_new(tmp_path: &Path, path: &Path, dat: &[u8]) -> std::io::Result<()> {
	match fs::remove_file(tmp_path) {
		Ok(()) => {}
		Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
		Err(err) => return Err(err),
	}
	let mut file = fs::OpenOptions::new()
		.write(true)
		.create_new(true)
		.mode(0o600)
		.open(tmp_path)?;
	file.write_all(dat)?;
	file.sync_all()?;
	mem::drop(file);
	let linked = fs::hard_link(tmp_path, path);
	let _ = fs::remove_file(tmp_path);
	linked?;
	if let Some(parent) = path.parent() {
		fs::File::open(parent)?.sync_all()?;
	}
	Ok(())
}

pub(super) fn generation_path(path: &Path, n: usize) -> PathBuf {
	let mut name = path.as_os_str().to_owned();
	name.push(format!(".{n}"));
	PathBuf::from(name)
}

/// Shifts `.1` through `.keep-1` up one and links the current file as `.1`.
/// The current file stays in place until the caller's rename replaces it,
/// so there is never a moment without a vault file.
fn rotate_generations(path: &Path, keep: usize) -> std::io::Result<()> {
	for n in (1..keep).rev() {
		let from = generation_path(path, n);
		if from.exists() {
			fs::rename(&from, generation_path(path, n + 1))?;
		}
	}
	let newest = generation_path(path, 1);
	match fs::remove_file(&newest) {
		Ok(()) => {}
		Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
		Err(err) => return Err(err),
	}
	fs::hard_link(path, newest)
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::storage::test_database;

	#[test]
	fn vault_files_are_private_and_replace_stale_temporaries() {
		use std::os::unix::fs::PermissionsExt;
		let dir = env::temp_dir().join(format!("keptino-write-{}", std::process::id()));
		fs::create_dir_all(&dir).unwrap();
		let tmp = dir.join(".main.keptino");
		let path = dir.join("main.keptino");
		// Create-only: never over an existing file, and no temporary left.
		write_new(&tmp, &path, b"first").unwrap();
		assert_eq!(
			fs::metadata(&path).unwrap().permissions().mode() & 0o777,
			0o600
		);
		assert_eq!(
			write_new(&tmp, &path, b"second").unwrap_err().kind(),
			std::io::ErrorKind::AlreadyExists
		);
		assert_eq!(fs::read(&path).unwrap(), b"first");
		assert!(!tmp.exists());
		fs::remove_file(&path).unwrap();
		fs::write(&tmp, b"interrupted").unwrap();
		fs::set_permissions(&tmp, fs::Permissions::from_mode(0o644)).unwrap();
		write_atomic(&tmp, &path, b"vault").unwrap();
		assert_eq!(fs::read(&path).unwrap(), b"vault");
		assert_eq!(
			fs::metadata(&path).unwrap().permissions().mode() & 0o777,
			0o600
		);
		assert!(!tmp.exists());
		write_atomic(&tmp, &path, b"second").unwrap();
		assert_eq!(fs::read(&path).unwrap(), b"second");
		assert!(
			!generation_path(&path, 1).exists(),
			"no generations without keep"
		);
		for content in [&b"third"[..], b"fourth", b"fifth", b"sixth"] {
			write_atomic_keeping(&tmp, &path, content, 2).unwrap();
		}
		assert_eq!(fs::read(&path).unwrap(), b"sixth");
		assert_eq!(fs::read(generation_path(&path, 1)).unwrap(), b"fifth");
		assert_eq!(fs::read(generation_path(&path, 2)).unwrap(), b"fourth");
		assert!(
			!generation_path(&path, 3).exists(),
			"older generations are dropped"
		);
		assert_eq!(
			fs::metadata(generation_path(&path, 1))
				.unwrap()
				.permissions()
				.mode()
				& 0o777,
			0o600
		);
		fs::remove_dir_all(&dir).unwrap();
	}

	/// The ADR 0011 fixture through the shared unlock with secret memory
	/// keys: a simulated security key answers for the slots, the roaming
	/// secret goes into the derivation, and a stranger's key never reaches
	/// the Argon2 arena.
	#[test]
	fn the_two_slot_fixture_opens_through_unlock_with_a_simulated_key() {
		use libkeptino::fido::ceremony::{Ceremony, Failure, Outcome, Step};
		use libkeptino::fido::sim::{Authenticator, Device, HidDevice};
		use libkeptino::vault::{Candidate, Derived, unlock};
		const FIXTURE: &[u8] =
			include_bytes!("../../../android/droid/tests/fixtures/linux-debug-fido.keptino");
		const SEED: [u8; 32] = *b"keptino-fixture-security-key-001";
		let mut pepper = [0u8; PEPPER_SIZE];
		hex::decode_to_slice(
			"3cd9546c0999a233094b17ca466b70e94cb3dc10cdf9a718d35ad025c4da2ae1",
			&mut pepper,
		)
		.unwrap();
		let derivations = std::cell::Cell::new(0);
		let open_with = |seed: [u8; 32]| {
			let mut device = Device::Hid(HidDevice::new(Authenticator::new(seed).with_pin("1234")));
			let derive = |candidate: &Candidate<'_>| {
				let (mut ceremony, step) =
					Ceremony::assert(device.transport(), candidate.slots.to_vec());
				match device.drive(&mut ceremony, step, Some("1234")) {
					Step::Done(Outcome::Asserted { roaming, .. }) => {
						derivations.set(derivations.get() + 1);
						match master_key_derivation(
							"correct horse battery staple",
							&pepper,
							candidate.salt,
							Some(&roaming),
							candidate.cost,
						) {
							Ok(key) => Derived::Key(key),
							Err(err) => Derived::Failed(err),
						}
					}
					Step::Failed(Failure::Canceled) => Derived::Canceled,
					_ => Derived::Unavailable,
				}
			};
			let envelope = Envelope::parse(FIXTURE, KdfParams::DEBUG).unwrap();
			unlock("vaultfido", Some(envelope), None, KdfParams::DEBUG, derive)
		};
		let opened = open_with(SEED).unwrap();
		assert_eq!(derivations.get(), 1);
		assert_eq!(
			opened.database.names(),
			vec!["bank".to_string(), "mail".to_string()]
		);
		assert_eq!(
			opened
				.database
				.get_password_entry_by_name("mail")
				.unwrap()
				.get_username(),
			"alice@example.com"
		);
		opened.database.zeroize();
		assert_eq!(open_with([9; 32]).err(), Some(UnlockError::Unavailable));
		assert_eq!(
			derivations.get(),
			1,
			"a stranger's key never reached the arena"
		);
	}

	/// The core model over real secret memory: the save path and the reopen
	/// path through `memfd_secret`-backed keys.
	#[test]
	fn saves_reopen_through_secret_memory_keys() {
		let db = test_database();
		let mut entry = crate::storage::PasswordEntry::new();
		entry.set_name("bank");
		entry.set_password("hunter2");
		db.set_password_entry(entry);
		let encoded = db.encode(false, KdfParams::BUILD_DEFAULT).unwrap();
		let envelope = Envelope::parse(&encoded, KdfParams::BUILD_DEFAULT).unwrap();
		assert_eq!(envelope.revision, Some(1));
		assert_eq!(envelope.kdf, KdfParams::BUILD_DEFAULT);
		assert!(envelope.aad.is_empty());
		let reopened = Database::open(&envelope, SecretMemory::from_bytes(&[42; 32]).unwrap())
			.unwrap_or_else(|(_, why)| panic!("reopens under the same key: {why}"));
		assert_eq!(reopened.meta("db_name").as_deref(), Some("example"));
		assert_eq!(
			reopened
				.get_password_entry_by_name("bank")
				.unwrap()
				.get_password()
				.as_str(),
			"hunter2"
		);
		assert!(
			Database::open(&envelope, SecretMemory::from_bytes(&[1; 32]).unwrap()).is_err(),
			"a wrong key is handed back"
		);
		let marked = Envelope::parse(
			&db.encode(true, KdfParams::BUILD_DEFAULT).unwrap(),
			KdfParams::BUILD_DEFAULT,
		)
		.unwrap();
		assert!(!marked.aad.is_empty());
		assert_eq!(marked.revision, Some(2));
		let converted = Envelope::parse(
			&db.encode(false, KdfParams::BUILD_DEFAULT).unwrap(),
			KdfParams::BUILD_DEFAULT,
		)
		.unwrap();
		assert!(converted.aad.is_empty());
		assert_eq!(converted.revision, Some(3));
		assert!(Envelope::parse(&encoded[1..], KdfParams::DEBUG).is_err());
	}

	#[test]
	fn creation_is_refused_where_a_vault_of_that_name_was() {
		let dir = env::temp_dir().join(format!("keptino-create-{}", std::process::id()));
		fs::create_dir_all(&dir).unwrap();
		assert_eq!(creation_blocker(&dir, "fresh"), None);
		assert!(creation_blocker(&dir, "").is_some());
		assert!(creation_blocker(&dir, "a/b").is_some());
		assert!(creation_blocker(&dir, "a\0b").is_some());
		for file in ["main.keptino", "main.keptino.rekey", "main.revision"] {
			fs::write(dir.join(file), b"").unwrap();
			let blocker = creation_blocker(&dir, "main").expect("refused");
			assert!(blocker.contains(file), "{blocker}");
			fs::remove_file(dir.join(file)).unwrap();
		}
		// A dangling link is still something there.
		std::os::unix::fs::symlink(dir.join("gone"), dir.join("main.keptino")).unwrap();
		assert!(creation_blocker(&dir, "main").is_some());
		// Generations alone, or another vault's files, do not block.
		fs::remove_file(dir.join("main.keptino")).unwrap();
		fs::write(dir.join("main.keptino.1"), b"").unwrap();
		fs::write(dir.join("mainly.keptino"), b"").unwrap();
		assert_eq!(creation_blocker(&dir, "main"), None);
		fs::remove_dir_all(&dir).unwrap();
	}

	#[test]
	fn the_rollback_message_names_the_way_out() {
		let err = check_revision(Some(2), Some(5), "main").unwrap_err();
		assert!(
			err.starts_with("This copy is revision 2, but revision 5 was already opened here.")
		);
		assert!(err.contains("~/.config/keptino/main.revision"));
		assert!(check_revision(Some(5), Some(5), "main").is_ok());
	}

	mod plans {
		//! The unlock's decision against memory buckets (ADR 0088).

		use super::super::*;
		use crate::storage::buckets::{Store, memory, tests::block_on};
		use libkeptino::vault::KeyStore;

		struct Fixture {
			dir: PathBuf,
			buckets: BTreeMap<String, Arc<memory::Bucket>>,
			connect: buckets::Connect,
		}

		impl Fixture {
			fn new(tag: &str, names: &[&str]) -> Self {
				let dir =
					env::temp_dir().join(format!("keptino-plan-{tag}-{}", std::process::id()));
				let _ = fs::remove_dir_all(&dir);
				fs::create_dir_all(&dir).unwrap();
				let buckets: BTreeMap<String, Arc<memory::Bucket>> = names
					.iter()
					.map(|name| ((*name).to_owned(), Arc::new(memory::Bucket::new())))
					.collect();
				let reach = buckets.clone();
				let connect: buckets::Connect = Arc::new(move |_: &Path, name: &str| {
					reach
						.get(name)
						.map(|bucket| Store::Memory(Arc::clone(bucket)))
						.ok_or_else(|| "not set up".to_owned())
				});
				let on: Vec<String> = names.iter().map(|name| (*name).to_owned()).collect();
				profiles::write_switches(&dir, "main", &on).unwrap();
				Self {
					dir,
					buckets,
					connect,
				}
			}

			fn put(&self, name: &str, bytes: &[u8]) {
				*self.buckets[name].object.lock().unwrap() = Some(bytes.to_vec());
			}

			fn verified(&self, name: &str, bytes: &[u8]) {
				let mut lines = profiles::verified(&self.dir, "main").unwrap();
				lines.insert(name.to_owned(), Verified::Object(sync::digest(bytes)));
				profiles::write_verified(&self.dir, "main", &lines).unwrap();
			}

			fn plan(
				&self,
				local: Option<&[u8]>,
				floor: Option<u64>,
				pick: Option<&Pick>,
			) -> Result<Plan, Refusal> {
				self.plan_after(local, floor, &Lineage::default(), pick)
			}

			fn plan_after(
				&self,
				local: Option<&[u8]>,
				floor: Option<u64>,
				lineage: &Lineage,
				pick: Option<&Pick>,
			) -> Result<Plan, Refusal> {
				let gathered = block_on(buckets::gather(&self.dir, "main", &self.connect));
				let local = local.map(|bytes| {
					let envelope = Envelope::parse(bytes, KdfParams::BUILD_DEFAULT).unwrap();
					(Arc::new(bytes.to_vec()), Summary::of(bytes, &envelope))
				});
				plan("main", local.as_ref(), &gathered, floor, lineage, pick)
			}
		}

		impl Drop for Fixture {
			fn drop(&mut self) {
				let _ = fs::remove_dir_all(&self.dir);
			}
		}

		fn vault(salt: u8) -> Database {
			Database::new(
				SecretMemory::from_bytes(&[salt; 32]).unwrap(),
				"main",
				&[salt; 32],
			)
		}

		fn encode(db: &Database) -> Vec<u8> {
			db.encode(false, KdfParams::DEBUG).unwrap()
		}

		fn revision(bytes: &[u8]) -> Option<u64> {
			Envelope::parse(bytes, KdfParams::BUILD_DEFAULT)
				.unwrap()
				.revision
		}

		fn picks(refusal: Refusal) -> (String, Vec<(Pick, bool)>) {
			let Refusal::Choose { reason, copies } = refusal else {
				panic!("expected a choice, got {refusal:?}");
			};
			(
				reason,
				copies
					.into_iter()
					.map(|copy| (copy.pick, copy.other_vault))
					.collect(),
			)
		}

		#[test]
		fn a_change_that_descends_from_the_local_copy_opens_first_and_is_recorded() {
			let fixture = Fixture::new("descends", &["backblaze", "r2"]);
			let db = vault(1);
			let base = encode(&db);
			let next = encode(&db);
			fixture.verified("backblaze", &base);
			fixture.verified("r2", &base);
			fixture.put("backblaze", &next);
			fixture.put("r2", &base);
			let Ok(plan) = fixture.plan(Some(&base), revision(&base), None) else {
				panic!("expected a plan");
			};
			let order: Vec<Where> = plan.order.iter().map(|(_, at)| at.clone()).collect();
			assert_eq!(order, [Where::Bucket("backblaze".into()), Where::Local]);
			assert_eq!(*plan.order[0].0, next);
			assert_eq!(plan.states["backblaze"], State::Synced);
			assert_eq!(plan.states["r2"], State::Behind);
			assert_eq!(
				plan.records["backblaze"],
				Verified::Object(sync::digest(&next))
			);
			assert!(!plan.picked);
		}

		#[test]
		fn two_buckets_changed_differently_offer_both_and_open_neither() {
			let fixture = Fixture::new("fork", &["backblaze", "r2"]);
			let db = vault(1);
			let base = encode(&db);
			fixture.verified("backblaze", &base);
			fixture.verified("r2", &base);
			let ours = encode(&db);
			fixture.put("backblaze", &ours);
			// Another device's save from the same base: the same revision,
			// other bytes.
			let elsewhere = vault(1);
			encode(&elsewhere);
			let theirs = encode(&elsewhere);
			fixture.put("r2", &theirs);
			let refusal = fixture
				.plan(Some(&base), revision(&base), None)
				.err()
				.unwrap();
			let (reason, copies) = picks(refusal);
			assert_eq!(reason, FORK_HELP);
			assert_eq!(
				copies,
				[
					(
						Pick::Profile("backblaze".into(), sync::digest(&ours)),
						false
					),
					(Pick::Profile("r2".into(), sync::digest(&theirs)), false)
				]
			);
		}

		#[test]
		fn another_salt_in_a_bucket_offers_both_copies() {
			let fixture = Fixture::new("stranger", &["r2"]);
			let base = encode(&vault(1));
			let other = vault(2);
			let shown = encode(&other);
			fixture.put("r2", &shown);
			let refusal = fixture
				.plan(Some(&base), revision(&base), None)
				.err()
				.unwrap();
			let (reason, copies) = picks(refusal);
			assert_eq!(reason, DIFFERENT_VAULT_HELP);
			let r2 = Pick::Profile("r2".into(), sync::digest(&shown));
			assert_eq!(
				copies,
				[
					(Pick::Local(sync::digest(&base)), false),
					(r2.clone(), true)
				]
			);
			// Choosing the bucket's copy opens it alone, and records only
			// the buckets holding exactly it.
			let Ok(plan) = fixture.plan(Some(&base), revision(&base), Some(&r2)) else {
				panic!("expected a plan");
			};
			assert!(plan.picked);
			assert_eq!(plan.order.len(), 1);
			assert_eq!(plan.order[0].1, Where::Bucket("r2".into()));
			assert_eq!(plan.records.len(), 1);
			// A copy that changed while the operator chose is refused, not
			// opened in place of the one shown; so is a changed local copy.
			fixture.put("r2", &encode(&other));
			let refusal = fixture.plan(Some(&base), revision(&base), Some(&r2)).err();
			assert!(
				matches!(&refusal, Some(Refusal::Message(m)) if m.starts_with("The copy in Cloudflare R2 changed")),
				"{refusal:?}"
			);
			let stale = Pick::Local(sync::digest(&shown));
			let refusal = fixture
				.plan(Some(&base), revision(&base), Some(&stale))
				.err();
			assert!(
				matches!(&refusal, Some(Refusal::Message(m)) if m.starts_with("This device's copy changed")),
				"{refusal:?}"
			);
		}

		#[test]
		fn a_bucket_that_lost_its_verified_copy_is_missing_and_the_local_copy_opens() {
			let fixture = Fixture::new("lost", &["backblaze"]);
			let base = encode(&vault(1));
			fixture.verified("backblaze", &base);
			let Ok(plan) = fixture.plan(Some(&base), revision(&base), None) else {
				panic!("expected a plan");
			};
			assert_eq!(plan.order[0].1, Where::Local);
			assert_eq!(plan.states["backblaze"], State::Missing);
		}

		#[test]
		fn choosing_one_side_leaves_another_at_its_revision_in_conflict() {
			// r2 holds the local copy at revision 2; backblaze another save
			// from the same base, also at revision 2.
			let fixture = Fixture::new("sides", &["backblaze", "r2"]);
			let db = vault(1);
			let base = encode(&db);
			let ours = encode(&db);
			fixture.verified("backblaze", &base);
			fixture.verified("r2", &ours);
			fixture.put("r2", &ours);
			let elsewhere = vault(1);
			encode(&elsewhere);
			let theirs = encode(&elsewhere);
			fixture.put("backblaze", &theirs);
			let Ok(plan) = fixture.plan(Some(&ours), revision(&ours), None) else {
				panic!("expected the local copy to open");
			};
			assert_eq!(plan.states["backblaze"], State::Conflict);
			// The operator opens backblaze's copy: r2 holds the side set
			// aside, at the same revision, so it is no longer behind.
			let pick = Pick::Profile("backblaze".into(), sync::digest(&theirs));
			let Ok(plan) = fixture.plan(Some(&ours), revision(&ours), Some(&pick)) else {
				panic!("expected a plan");
			};
			assert_eq!(plan.states["backblaze"], State::Synced);
			assert_eq!(plan.states["r2"], State::Conflict);
			assert_eq!(plan.records["r2"], Verified::Never);
			assert_eq!(
				plan.records["backblaze"],
				Verified::Object(sync::digest(&theirs))
			);
			// A bucket switched off at the choice is checked from the start
			// when switched on again; without a choice, lines stay.
			let mut lines = BTreeMap::new();
			lines.insert("aws".to_owned(), Verified::Object([5; 32]));
			lines.insert("gcs".to_owned(), Verified::Absent);
			let after = lines_after(&plan, lines.clone());
			assert_eq!(after["aws"], Verified::Never);
			assert_eq!(after["gcs"], Verified::Absent);
			assert_eq!(after["r2"], Verified::Never);
			let Ok(plain) = fixture.plan(Some(&ours), revision(&ours), None) else {
				panic!("expected a plan");
			};
			assert_eq!(lines_after(&plain, lines.clone())["aws"], lines["aws"]);
		}

		#[test]
		fn a_restored_local_copy_beside_another_side_asks_and_the_side_set_aside_stays() {
			// r2 holds what was last verified there; the local file was
			// restored to another copy at the same revision.
			let fixture = Fixture::new("restored", &["r2"]);
			let theirs = encode(&vault(1));
			fixture.verified("r2", &theirs);
			fixture.put("r2", &theirs);
			let db = vault(1);
			let ours = encode(&db);
			let (reason, copies) = picks(
				fixture
					.plan(Some(&ours), revision(&ours), None)
					.err()
					.unwrap(),
			);
			assert_eq!(reason, FORK_HELP);
			assert_eq!(
				copies,
				[
					(Pick::Local(sync::digest(&ours)), false),
					(Pick::Profile("r2".into(), sync::digest(&theirs)), false)
				]
			);
			// The operator keeps the local copy: r2 is a conflict, and its
			// line is cleared.
			let Ok(plan) = fixture.plan(
				Some(&ours),
				revision(&ours),
				Some(&Pick::Local(sync::digest(&ours))),
			) else {
				panic!("expected a plan");
			};
			assert_eq!(plan.states["r2"], State::Conflict);
			let lines = lines_after(&plan, profiles::verified(&fixture.dir, "main").unwrap());
			profiles::write_verified(&fixture.dir, "main", &lines).unwrap();
			// A save a revision on leaves r2 as it is, and so does the next
			// unlock, which opens without asking again.
			let session = Arc::new(Mutex::new(Session::for_dir(
				&fixture.dir,
				"main",
				Arc::clone(&fixture.connect),
			)));
			let next = encode(&db);
			let report = block_on(buckets::save(
				&session,
				Arc::new(next.clone()),
				&Lineage::default(),
			));
			assert!(report.synced.is_empty());
			assert_eq!(
				fixture.buckets["r2"].object.lock().unwrap().as_deref(),
				Some(&theirs[..])
			);
			let Ok(plan) = fixture.plan(Some(&next), revision(&next), None) else {
				panic!("expected the local copy to open");
			};
			assert_eq!(plan.order[0].1, Where::Local);
			assert_eq!(plan.states["r2"], State::Conflict);
		}

		#[test]
		fn beside_another_vault_the_copy_offered_is_the_one_that_would_open() {
			let fixture = Fixture::new("stranger-newer", &["backblaze", "r2"]);
			let db = vault(1);
			let base = encode(&db);
			fixture.verified("backblaze", &base);
			// backblaze moved on from the copy here: that copy, not the
			// stale local one, is offered beside the other vault.
			let newer = encode(&db);
			fixture.put("backblaze", &newer);
			let stranger = encode(&vault(2));
			fixture.put("r2", &stranger);
			let (_, copies) = picks(
				fixture
					.plan(Some(&base), revision(&base), None)
					.err()
					.unwrap(),
			);
			assert_eq!(
				copies,
				[
					(
						Pick::Profile("backblaze".into(), sync::digest(&newer)),
						false
					),
					(Pick::Profile("r2".into(), sync::digest(&stranger)), true)
				]
			);
			// Another vault under the floor could not open: it is not
			// offered, the vault opens, and the bucket stays held.
			let fixture = Fixture::new("stranger-floor", &["r2"]);
			let db = vault(1);
			for _ in 0..5 {
				encode(&db);
			}
			let base = encode(&db);
			fixture.put("r2", &encode(&vault(2)));
			let Ok(plan) = fixture.plan(Some(&base), revision(&base), None) else {
				panic!("expected the vault to open");
			};
			assert_eq!(plan.order[0].1, Where::Local);
			assert_eq!(plan.states["r2"], State::OtherVault);
			assert!(plan.records.is_empty());
		}

		#[test]
		fn a_pending_rekey_never_takes_another_vault_for_its_predecessor() {
			// backblaze holds this vault from before a password change still
			// pending; r2 was verified holding another vault, opened here
			// before the operator chose this one.
			let fixture = Fixture::new("rekey-stranger", &["backblaze", "r2"]);
			let before = encode(&vault(1));
			fixture.verified("backblaze", &before);
			fixture.put("backblaze", &before);
			let stranger = encode(&vault(2));
			fixture.verified("r2", &stranger);
			fixture.put("r2", &stranger);
			let rekeyed = encode(&vault(3));
			let lineage = Lineage {
				predecessor: Some(sync::digest(&before)),
				earlier_salts: vec![[1; SALT_SIZE]],
			};
			let (reason, copies) = picks(
				fixture
					.plan_after(Some(&rekeyed), revision(&rekeyed), &lineage, None)
					.err()
					.unwrap(),
			);
			assert_eq!(reason, DIFFERENT_VAULT_HELP);
			assert_eq!(
				copies,
				[
					(Pick::Local(sync::digest(&rekeyed)), false),
					(Pick::Profile("r2".into(), sync::digest(&stranger)), true)
				]
			);
			let Ok(plan) = fixture.plan_after(
				Some(&rekeyed),
				revision(&rekeyed),
				&lineage,
				Some(&Pick::Local(sync::digest(&rekeyed))),
			) else {
				panic!("expected a plan");
			};
			assert_eq!(plan.states["backblaze"], State::Behind);
			assert_eq!(plan.states["r2"], State::OtherVault);
		}

		#[test]
		fn copies_under_the_floor_are_a_rollback_and_nothing_anywhere_is_no_vault() {
			let fixture = Fixture::new("floor", &["r2"]);
			let old = encode(&vault(1));
			let refusal = fixture.plan(Some(&old), Some(9), None).err().unwrap();
			let Refusal::Message(message) = refusal else {
				panic!("expected a message");
			};
			assert!(
				message.contains("~/.config/keptino/main.revision"),
				"{message}"
			);
			let refusal = fixture.plan(None, None, None).err().unwrap();
			assert_eq!(refusal, Refusal::Message(no_such_vault("main")));
			*fixture.buckets["r2"].reachable.lock().unwrap() = false;
			let refusal = fixture.plan(None, None, None).err().unwrap();
			assert_eq!(
				refusal,
				Refusal::Message("Could not reach memory storage.".into())
			);
		}

		#[test]
		fn with_every_switch_off_the_local_copy_opens_without_a_request() {
			let fixture = Fixture::new("off", &["r2"]);
			profiles::write_switches(&fixture.dir, "main", &[]).unwrap();
			let base = encode(&vault(1));
			let Ok(plan) = fixture.plan(Some(&base), revision(&base), None) else {
				panic!("expected a plan");
			};
			assert_eq!(plan.order.len(), 1);
			assert_eq!(plan.order[0].1, Where::Local);
			assert!(plan.states.is_empty());
			assert_eq!(*fixture.buckets["r2"].requests.lock().unwrap(), 0);
		}
	}
}
