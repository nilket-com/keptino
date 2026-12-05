//! Where the Linux head keeps a vault and how it opens one: files under
//! `~/.config/keptino`, the TPM-sealed pepper through systemd-creds, the
//! storage provider, and the choice between the local and remote copies.
//! The file format, the cryptography, the database model and the selection
//! rules are `libkeptino`'s; this module supplies the I/O around them.

pub(super) mod merge_evidence;
mod merging;
mod repair_file;
pub use libkeptino::vault::Keep;
#[cfg(test)]
pub use merging::tests::Fixture as MergeFixture;
pub use merging::{MergeCandidate, MergeSource, OpenMerge, SaveAction, SaveStage, SaveToken};
#[path = "../../../platform/vault_file.rs"]
mod vault_file;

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
	format::{Envelope, FormatError, KdfParams, MAX_FILE_BYTES},
	policy,
	sync::{self, Choice, Digest, Origin, State, Summary, Verified},
	vault::{Candidate, Derived, KeyStore, Source, UnlockError, open_in_order, unlock},
};
use std::{
	collections::BTreeMap,
	env, fs,
	io::{self, Read, Write},
	mem,
	os::unix::fs::{DirBuilderExt, OpenOptionsExt},
	path::{Path, PathBuf},
	process::Command,
	sync::{
		Arc, Mutex, MutexGuard,
		atomic::{AtomicBool, Ordering},
	},
};
use zeroize::Zeroizing;

/// Writes the marked AAD form instead of the unmarked mirrored form. Off:
/// both platforms read unmarked vaults with a revision. The interop harness
/// turns it on only to regenerate the marked fixtures.
const WRITE_AAD_FORMAT: bool = cfg!(feature = "write-format-2");

pub(super) fn has_merge_evidence(dir: &Path, name: &str, copy: Summary) -> bool {
	merge_evidence::read(dir, name, Some(copy))
		.active()
		.is_some()
}

/// Caller holds the write lock and has rechecked the storage selection.
pub(super) fn retire_merge_evidence(
	dir: &Path,
	name: &str,
	copy: Summary,
	bytes: &[u8],
	enabled: &[String],
) {
	if merge_evidence::installed(dir, name, bytes)
		&& has_merge_evidence(dir, name, copy)
		&& let Ok(mut lines) = profiles::verified(dir, name)
		&& lines.keys().all(|profile| enabled.contains(profile))
	{
		for profile in enabled {
			lines.insert(profile.clone(), Verified::Object(copy.digest));
		}
		if profiles::write_verified(dir, name, &lines).is_err() {
			return;
		}
		merge_evidence::retire(dir, name, copy);
	}
}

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

// Caller holds the vault write lock.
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

pub(crate) fn local_date(seconds: Option<i64>) -> String {
	seconds
		.and_then(|seconds| jiff::Timestamp::from_second(seconds).ok())
		.map(|instant| {
			instant
				.to_zoned_datetime(jiff::tz::TimeZone::system())
				.strftime("%Y-%m-%d %H:%M")
				.to_string()
		})
		.unwrap_or_else(|| "unknown".to_string())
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
	/// The copy the core ranked newest and opened, when copies diverged
	/// (ADR 0092).
	newest: Option<Newest>,
	repair_note: Option<String>,
	write_unverified: Arc<AtomicBool>,
	merge_note: Option<String>,
}

/// What opened when copies of the vault diverged (ADR 0092), for the line
/// the unlock shows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Newest {
	/// The copy ranked first opened; otherwise it failed, and the next did.
	pub first: bool,
	/// The bucket it came from; `None` is this device's copy.
	pub from: Option<String>,
	pub revision: Option<u64>,
	pub modified: u64,
	/// This device's copy, set aside as the displaced copy.
	pub displaced: Option<Displaced>,
}

/// This device's copy set aside when another copy of the vault opened in
/// its place (ADR 0092): `<name>.keptino.displaced`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Displaced {
	pub digest: Digest,
	pub revision: Option<u64>,
	pub modified: u64,
}

impl OpenedVault {
	fn lock_sync(&self) -> MutexGuard<'_, Session> {
		self.sync.lock().unwrap_or_else(|e| e.into_inner())
	}

	/// The status line after unlock: any bucket that needs a look is named.
	pub fn status(&self) -> String {
		self.status_after(None)
	}

	/// The status line after unlock, after `opened`, the line naming the
	/// copy that opened, if there is one.
	pub fn status_after(&self, opened: Option<&str>) -> String {
		let opened = self.merge_note.as_deref().or(opened);
		let opened = match (opened, self.repair_note.as_deref()) {
			(Some(line), Some(note)) => Some(format!("{line} {note}")),
			(line, note) => line.or(note).map(str::to_owned),
		};
		let opened = opened.as_deref();
		let session = self.lock_sync();
		if let Some(reason) = &session.paused {
			return match opened {
				Some(line) => format!("{line} {reason} Uploads paused until next unlock."),
				None => format!("{reason} Uploads paused until next unlock."),
			};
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
					buckets::Status::MergeHeld(_, reason) => Some(format!("{name} held: {reason}")),
					buckets::Status::Missing(_) => {
						Some(format!("{name} no longer holds this vault"))
					}
					_ => None,
				}
			})
			.collect();
		match (opened, problems.is_empty()) {
			(None, true) => "Unlocked".into(),
			(None, false) => format!("Unlocked. {}. Open Storage for more.", problems.join("; ")),
			(Some(line), true) => line.to_owned(),
			(Some(line), false) => {
				format!("{line} {}. Open Storage for more.", problems.join("; "))
			}
		}
	}

	/// The copy that opened, when copies of the vault diverged (ADR 0092).
	pub fn newest(&self) -> Option<&Newest> {
		self.newest.as_ref()
	}

	/// The displaced copy waiting beside this vault, if any (ADR 0092).
	pub fn displaced(&self) -> Option<Displaced> {
		let (dir, db_name) = self.lock_sync().place();
		displaced_in(&dir, &db_name)
	}

	/// Keeps the displaced copy the operator was shown as a new vault named
	/// `fresh` (ADR 0092): with every bucket switched off for it first, then
	/// the copy written without replacing anything and read back, and only
	/// then the displaced copy removed. A failure at any step removes
	/// nothing.
	pub fn keep_displaced(&self, shown: Digest, fresh: &str) -> Result<String, String> {
		let (dir, db_name) = self.lock_sync().place();
		keep_displaced_in(&dir, &db_name, shown, fresh)
	}

	/// Removes the displaced copy the operator was shown, after their
	/// confirmation.
	pub fn discard_displaced(&self, shown: Digest) -> Result<String, String> {
		let (dir, db_name) = self.lock_sync().place();
		discard_displaced_in(&dir, &db_name, shown)
	}

	/// The Storage panel's rows for this vault.
	pub fn storage_rows(&self) -> Vec<Row> {
		let lineage = self.lineage();
		let session = self.lock_sync();
		let mut rows = session.rows();
		for row in &mut rows {
			row.replaceable &= !session.merge_guards(&row.profile, &lineage);
		}
		rows
	}

	/// The copy a pending rekey replaces, and the salts from before it,
	/// which a bucket may still hold.
	fn lineage(&self) -> Lineage {
		let session = self.lock_sync();
		let (dir, name) = session.place();
		let evidence = if session.evidence_write_failed {
			merge_evidence::Read::Damaged
		} else {
			merge_evidence::read(&dir, &name, session.base.as_ref().map(|(_, copy)| *copy))
		};
		evidence.lineage(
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
		self.lock_sync().note_switch(&profile);
		let sync = Arc::clone(&self.sync);
		let lineage = self.lineage();
		let unverified = Arc::clone(&self.write_unverified);
		async move {
			if unverified.load(Ordering::Acquire) {
				return Err(SaveFailure::Unverified.to_string());
			}
			if on {
				buckets::switch_on(&sync, &profile, &lineage).await?;
				let settlement =
					buckets::settle_evidence(&sync.lock().unwrap_or_else(|e| e.into_inner()));
				settlement.await;
				Ok(())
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
		let unverified = Arc::clone(&self.write_unverified);
		async move {
			if unverified.load(Ordering::Acquire) {
				return Err(SaveFailure::Unverified.to_string());
			}
			buckets::recover(&sync, &profile, &lineage).await?;
			let settlement =
				buckets::settle_evidence(&sync.lock().unwrap_or_else(|e| e.into_inner()));
			settlement.await;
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
		if self.write_unverified.load(Ordering::Acquire) {
			return Err(SaveFailure::Unverified.to_string());
		}
		buckets::replace(&self.sync, profile, &self.lineage())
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
			merge_inputs: rekey
				.as_ref()
				.map(|m| m.merge_inputs.clone())
				.unwrap_or_default(),
			merge_salts: rekey
				.as_ref()
				.map(|m| m.merge_salts.clone())
				.unwrap_or_default(),
		});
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
			newest: None,
			repair_note: None,
			write_unverified: Arc::default(),
			merge_note: None,
		}
	}

	#[cfg(test)]
	pub fn for_test(database: Database) -> Self {
		Self {
			database,
			sync: Arc::new(Mutex::new(Session::detached())),
			rekey: Arc::default(),
			newest: None,
			repair_note: None,
			write_unverified: Arc::default(),
			merge_note: None,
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
	repair_file::open(&db_path(db_name))
		.and_then(|file| vault_file::snapshot(&file))
		.ok()
		.and_then(|snap| snap.classify().ok()?.envelope)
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
pub const DIFFERENT_VAULT_HELP: &str = "A bucket holds this name under another password: the vault was rekeyed on another device, or another vault uses the name. Open this device's copy, or the bucket's copy with its password; a bucket copy replaces this device's, which is kept as a generation. To keep the edits of both, open this device's copy, then choose Merge with this copy in Storage.";

/// The message for copies that changed separately.
pub const FORK_HELP: &str = "These copies changed separately since they were last synced here, and neither holds the other's edits. Choose the copy to open; a bucket copy replaces this device's, which is kept as a generation.";

/// A copy the operator can open by choice (ADR 0088), bound to the digest
/// shown: a copy that changed since is refused, never opened in its place.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Pick {
	Local(Digest),
	Profile(String, Digest),
	/// A bucket copy chosen after this device's copy could not be set aside
	/// as the displaced copy (ADR 0092): it replaces this device's copy,
	/// `local`, which rotates into a generation, and any displaced copy
	/// waiting stays as it is.
	Replacing {
		profile: String,
		digest: Digest,
		local: Digest,
	},
}

impl Pick {
	/// The digest of the copy shown.
	pub fn digest(&self) -> Digest {
		match self {
			Self::Local(digest) | Self::Profile(_, digest) => *digest,
			Self::Replacing { digest, .. } => *digest,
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
	let prefix = format!("{db_name}.keptino.damaged");
	if let Ok(entries) = fs::read_dir(dir)
		&& entries.flatten().any(|entry| {
			let name = entry.file_name();
			let name = name.to_string_lossy();
			name == prefix
				|| name
					.strip_prefix(&prefix)
					.and_then(|s| s.strip_prefix('.'))
					.is_some_and(|n| n.parse::<usize>().is_ok())
		}) {
		return Some(format!(
			"A damaged copy of {db_name} is kept here. Choose another name."
		));
	}

	[
		format!("{db_name}.keptino"),
		format!("{db_name}.keptino.rekey"),
		format!("{db_name}.keptino.merge"),
		format!("{db_name}.revision"),
		format!("{db_name}.writer"),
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
	let _writes = local_writes(&dir).map_err(|err| err.to_string())?;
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
		newest: None,
		repair_note: None,
		write_unverified: Arc::default(),
		merge_note: None,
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
	/// The core ranked diverged copies (ADR 0092), or the operator chose
	/// the copy it ranked first.
	ranked: Option<Ranked>,
	/// The copy is accepted only while the local file is as this unlock
	/// read it, or still absent, and a bucket copy only while the bucket
	/// still holds it: for ranked copies, the ranked winner chosen, and a
	/// choice that replaces this device's copy (ADR 0092).
	guarded: bool,
}

/// One ranked copy: its summary, where each bucket stands once it opened,
/// and what is recorded (`sync::settle`).
type Settled = (Summary, BTreeMap<String, State>, BTreeMap<String, Verified>);

/// An unlock of copies the core ranked, newest first (ADR 0092).
struct Ranked {
	/// For each copy in the order, as it stands once that copy opened.
	settled: Vec<Settled>,
	/// This device's copy, when it ranked: set aside as the displaced copy
	/// before a bucket copy replaces it.
	displace: Option<(Arc<Vec<u8>>, Summary)>,
	/// The ranked copies, offered when this device's copy cannot be set
	/// aside. Empty after the operator's own choice.
	choices: Vec<CopyChoice>,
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
	let local_protection = local
		.filter(|_| lineage.has_merge_evidence())
		.and_then(|(bytes, _)| Envelope::parse(bytes, KdfParams::BUILD_DEFAULT).ok());
	let decide = |reference: Option<Summary>, lineage: &Lineage, protection: Option<&Envelope>| {
		let mut candidates = inputs.clone();
		let held: Vec<_> = candidates
			.iter_mut()
			.enumerate()
			.map(|(i, bucket)| {
				let state = if fetch(i)
					.summary()
					.is_some_and(|copy| lineage.scoped_predecessor(&name(i), &copy))
				{
					Some(State::Behind)
				} else {
					lineage.held_protection(fetch(i), protection)
				};
				if state.is_some() {
					bucket.found = sync::Found::Unreachable;
				}
				state
			})
			.collect();
		let mut decision = sync::decide(reference, lineage.history(floor), &candidates);
		for (i, state) in held.iter().enumerate() {
			if let Some(state) = state {
				decision.states[i] = *state;
				decision.records[i] = if *state == State::Behind {
					None
				} else {
					fetch(i)
						.summary()
						.and_then(|copy| lineage.hold_line(inputs[i].verified, copy.digest))
				};
			}
		}
		(decision, held)
	};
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

	if local.is_none() && lineage.guard && pick.is_none() {
		let copies: Vec<_> = (0..inputs.len())
			.filter(|&i| {
				fetch(i)
					.summary()
					.is_some_and(|copy| policy::check_revision(copy.revision, floor).is_ok())
			})
			.filter_map(|i| offer(Origin::Bucket(i), false))
			.collect();
		return if copies.is_empty() {
			Err(merge_evidence::DAMAGED.into())
		} else {
			Err(Refusal::Choose {
				reason: merge_evidence::DAMAGED.into(),
				copies,
			})
		};
	}

	if let Some(pick) = pick {
		let ((bytes, at, chosen), shown, place) = match pick {
			Pick::Local(digest) => (
				copy(Origin::Local).ok_or("There is no copy of this vault on this device.")?,
				digest,
				"This device's copy".to_owned(),
			),
			Pick::Profile(profile, digest)
			| Pick::Replacing {
				profile, digest, ..
			} => (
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
		// Consent to rotate this device's copy into a generation holds only
		// for the copy it was given for.
		let replacing = match pick {
			Pick::Replacing {
				local: consented, ..
			} => {
				if local.map(|(_, summary)| summary.digest) != Some(*consented) {
					return Err(
						"This device's copy changed after the copies were shown. Unlock again to see it as it is now."
							.into(),
					);
				}
				true
			}
			_ => false,
		};
		// Where each bucket stands against the chosen copy. Only buckets
		// holding exactly it are verified now; the others keep their lines.
		// A bucket copy chosen ends any pending password change here.
		let adopted = matches!(at, Where::Bucket(_))
			&& local.is_none_or(|(_, copy)| copy.digest != chosen.digest);
		let lineage = if adopted {
			Lineage {
				guard: lineage.has_merge_evidence(),
				..Lineage::default()
			}
		} else {
			lineage.clone()
		};
		let chosen_protection = lineage
			.has_merge_evidence()
			.then(|| Envelope::parse(&bytes, KdfParams::BUILD_DEFAULT).ok())
			.flatten();
		let (mut again, held) = decide(Some(chosen), &lineage, chosen_protection.as_ref());
		guard(&lineage, Some(&chosen), &mut again.states);
		// A bucket holding another side at the chosen copy's revision or
		// later is a conflict until resolved, and its line is held so no
		// save takes it for behind (ADR 0092).
		let mut records = BTreeMap::new();
		for (i, state) in again.states.iter_mut().enumerate() {
			let Some(found) = fetch(i).summary() else {
				continue;
			};
			if found.digest == chosen.digest {
				*state = State::Synced;
				records.insert(name(i), Verified::Object(chosen.digest));
			} else if held[i].is_some() {
				if let Some(line) = again.records[i] {
					records.insert(name(i), line);
				}
			} else if !lineage.merge_inputs.contains(&found.digest)
				&& sync::not_behind(&found, &chosen)
			{
				*state = State::Conflict;
				if let Some(line) = sync::hold_line(inputs[i].verified, found.digest) {
					records.insert(name(i), line);
				}
			}
		}
		// The operator chose the copy the core ranks first, as from the
		// prompt beside another vault: this device's copy, if it ranked, is
		// set aside just as when it opens without a choice (ADR 0092).
		let (unpicked, _) = decide(
			local.map(|(_, summary)| *summary),
			&lineage,
			local_protection.as_ref(),
		);
		// Whether the copy chosen is the one the core ranks first, whatever
		// else ranked: chosen, it opens under the same checks as without a
		// choice.
		let winner = match &unpicked.choice {
			Choice::Newest(ranked) => ranked
				.first()
				.and_then(|origin| copy(*origin))
				.is_some_and(|(_, _, first)| first.digest == chosen.digest),
			_ => false,
		};
		let displace = match &unpicked.choice {
			Choice::Newest(ranked)
				if winner
					&& !replacing
					&& matches!(at, Where::Bucket(_))
					&& ranked.contains(&Origin::Local) =>
			{
				local.map(|(bytes, summary)| (Arc::clone(bytes), *summary))
			}
			_ => None,
		};
		let states = by_name(&again.states);
		// Should setting this device's copy aside fail, the operator is
		// asked again, between it and the copy chosen.
		let choices = [Origin::Local]
			.into_iter()
			.filter_map(|origin| offer(origin, false))
			.chain(
				(0..inputs.len())
					.find(|i| {
						fetch(*i)
							.summary()
							.is_some_and(|c| c.digest == chosen.digest)
					})
					.and_then(|i| offer(Origin::Bucket(i), false)),
			)
			.collect();
		let ranked = displace.map(|displace| Ranked {
			settled: vec![(chosen, states.clone(), records.clone())],
			displace: Some(displace),
			choices,
		});
		let guarded = replacing || winner;
		return Ok(Plan {
			order: vec![(bytes, at)],
			states,
			records,
			picked: true,
			ranked,
			guarded,
		});
	}

	let (mut decision, held) = decide(
		local.map(|(_, summary)| *summary),
		lineage,
		local_protection.as_ref(),
	);
	guard(
		lineage,
		local.map(|(_, summary)| summary),
		&mut decision.states,
	);
	for (i, (state, record)) in decision
		.states
		.iter()
		.zip(decision.records.iter_mut())
		.enumerate()
	{
		if *state == State::OtherVault && held[i].is_none() {
			*record = None;
		}
	}
	// Another vault the operator could open in place of this one. A copy
	// under the floor could not open, so it is not offered; its bucket stays
	// held as another vault.
	let strangers: Vec<CopyChoice> = (0..inputs.len())
		.filter(|i| decision.states[*i] == State::OtherVault && held[*i].is_none())
		.filter(|i| {
			fetch(*i)
				.summary()
				.is_some_and(|copy| policy::check_revision(copy.revision, floor).is_ok())
		})
		.filter_map(|i| offer(Origin::Bucket(i), true))
		.collect();
	match decision.choice.clone() {
		Choice::Open(order) => {
			let states = by_name(&decision.states);
			// A bucket the core finds behind may hold what was last verified
			// there at the opening copy's revision or later, in other bytes,
			// as when the local file was restored. It is not behind: it is
			// another side, and the operator chooses.
			let opens = order
				.first()
				.and_then(|origin| copy(*origin))
				.map(|(_, _, summary)| summary);
			let sides: Vec<CopyChoice> = (0..inputs.len())
				.filter(|i| {
					decision.states[*i] == State::Behind
						&& !fetch(*i)
							.summary()
							.is_some_and(|copy| lineage.merge_inputs.contains(&copy.digest))
				})
				.filter(|i| {
					fetch(*i)
						.summary()
						.zip(opens)
						.is_some_and(|(found, opens)| sync::not_behind(&found, &opens))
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
				ranked: None,
				guarded: false,
			})
		}
		// Copies of this vault diverged: the newest opens, and the first
		// that authenticates if it does not (ADR 0092).
		Choice::Newest(ranked) => {
			let copies: Vec<(Arc<Vec<u8>>, Where, Summary)> =
				ranked.iter().filter_map(|origin| copy(*origin)).collect();
			// Beside another vault, the operator chooses as before, the
			// copy ranked first offered first.
			if !strangers.is_empty() {
				let mut copies: Vec<CopyChoice> = ranked
					.first()
					.and_then(|origin| offer(*origin, false))
					.into_iter()
					.collect();
				copies.extend(strangers);
				return Err(Refusal::Choose {
					reason: DIFFERENT_VAULT_HELP.into(),
					copies,
				});
			}
			let local_summary = local.map(|(_, summary)| *summary);
			let settled = copies
				.iter()
				.map(|(_, _, opened)| {
					let (states, records) = sync::settle(local_summary, &inputs, &decision, opened);
					let records = (0..inputs.len())
						.filter(|i| states[*i] != State::OtherVault || held[*i].is_some())
						.filter_map(|i| Some((name(i), records[i]?)))
						.collect();
					(*opened, by_name(&states), records)
				})
				.collect::<Vec<_>>();
			let Some((_, states, records)) = settled.first().cloned() else {
				return Err(no_such_vault(db_name).into());
			};
			Ok(Plan {
				order: copies
					.into_iter()
					.map(|(bytes, at, _)| (bytes, at))
					.collect(),
				states,
				records,
				picked: false,
				guarded: true,
				ranked: Some(Ranked {
					settled,
					displace: ranked
						.contains(&Origin::Local)
						.then(|| local.map(|(bytes, summary)| (Arc::clone(bytes), *summary)))
						.flatten(),
					choices: ranked
						.iter()
						.filter_map(|origin| offer(*origin, false))
						.collect(),
				}),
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
	let path = db_path(db_name);
	let mut observed = match repair_file::open(&path).and_then(|f| vault_file::snapshot(&f)) {
		Ok(snapshot) => Some(
			snapshot
				.classify()
				.map_err(|e| format!("Local vault: {e}"))?,
		),
		Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
		Err(e) => return Err(format!("Cannot read local vault: {e}").into()),
	};
	let local_envelope = observed.as_mut().and_then(|o| o.envelope.take());
	let damaged = observed.is_some() && local_envelope.is_none();
	let local = observed
		.as_mut()
		.map(|o| mem::take(&mut o.bytes))
		.zip(local_envelope.as_ref())
		.map(|(bytes, env)| {
			let summary = Summary::of(&bytes, env);
			(Arc::new(bytes), summary)
		});
	let connect = buckets::remote_connect();
	let gathered = buckets::gather(&dir, db_name, &connect).await;
	// A rekey this device committed and has not uploaded everywhere: a
	// bucket still holding the copy from before is behind, not another
	// vault, and the next save writes over it.
	let pending_rekey = RekeyMarker::read(db_name).filter(|marker| {
		marker.merge_inputs.is_empty()
			&& marker.merge_salts.is_empty()
			&& local_envelope
				.as_ref()
				.is_some_and(|env| marker.covers(env))
	});
	if pending_rekey.is_some() {
		info("Finishing a rekey: a bucket may still hold the copy from before it.");
	}
	let evidence = merge_evidence::read(&dir, db_name, local.as_ref().map(|(_, copy)| *copy));
	let lineage = evidence.lineage(pending_rekey.as_ref());
	let mut fork = None;
	let decision = plan(
		db_name,
		local.as_ref(),
		&gathered,
		last_seen_revision(db_name),
		&lineage,
		pick.as_ref(),
	);
	let mut plan = match decision {
		Err(refusal @ Refusal::Choose { .. }) if pick.is_none() => {
			if let Some(merge_plan) = merging::fork_plan(&refusal, local.as_ref(), &gathered) {
				fork = Some(refusal);
				Ok(merge_plan)
			} else {
				Err(refusal)
			}
		}
		other => other,
	}.map_err(|refusal| match refusal {
		Refusal::Message(reason) if damaged => {
			let help = format!(
				"This vault file is damaged beyond its repair data. Earlier saves may be beside it as {db_name}.keptino.1 to .3."
			);
			if reason == no_such_vault(db_name) {
				help.into()
			} else {
				format!("{help} {reason}").into()
			}
		}
		other => other,
	})?;
	if damaged {
		plan.guarded = true;
	}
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
	let alongside = copies.first().is_some_and(|(first, _)| {
		copies
			.iter()
			.all(|(copy, _)| buckets::same_protection(first, copy))
	});
	if !alongside && let Some(refusal) = fork.take() {
		return Err(refusal);
	}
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
	if !plan.picked && alongside && (plan.ranked.is_some() || fork.is_some()) {
		return merging::unlock(
			dir,
			db_name,
			local.as_ref(),
			observed.as_ref(),
			plan,
			copies,
			opened,
			gathered,
			connect,
		)
		.await;
	}
	let database = opened.database;
	// Where each bucket stands depends on which ranked copy opened.
	if let Some((_, states, records)) = plan
		.ranked
		.as_ref()
		.and_then(|ranked| ranked.settled.get(opened.index))
	{
		plan.states = states.clone();
		plan.records = records.clone();
	}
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
	// The copies were ranked and the first failed: the one that opened is
	// still kept here, so the floor never passes the local file, and only
	// the losing buckets' holds are recorded (ADR 0092).
	let ranked_fallback = plan.ranked.is_some() && !plan.picked && opened.index > 0;
	// A guarded bucket copy is fetched again before anything changes: a
	// bucket replaced since it was gathered never has its old copy kept.
	if plan.guarded
		&& let Where::Bucket(profile) = at
	{
		let now = match gathered.buckets.iter().find(|(name, ..)| name == profile) {
			Some((_, Ok(store), _)) => buckets::digest_now(store, &dir, db_name)
				.await
				.ok()
				.flatten(),
			_ => None,
		};
		if now != Some(sync::digest(bytes)) {
			database.zeroize();
			return Err(format!(
				"{} changed while the vault was unlocking. Nothing was changed; unlock again.",
				profiles::shown(profile)
			)
			.into());
		}
	}
	let installed = match install_observed(
		&dir,
		db_name,
		&plan,
		opened.index,
		local.as_ref(),
		observed.as_ref(),
	) {
		Ok(installed) => installed,
		Err(refusal) => {
			database.zeroize();
			return Err(refusal);
		}
	};
	if let Some(note) = installed.not_kept.as_ref() {
		warn(note);
		paused = Some(note.to_owned());
		record = false;
	}
	let displaced = installed.displaced;
	if let Some(revision) = revision {
		let _writes = local_writes(&dir).map_err(|err| err.to_string())?;
		check_revision(Some(revision), last_seen_revision(db_name), db_name)?;
		remember_revision(db_name, revision);
	}
	// Imported files may have been renamed. Keep subsequent saves at the
	// validated name the user opened, including for Android exports.
	database.set_meta_entry(MetaEntry::new("db_name", db_name));
	// What each bucket holds is recorded only when the copy the decision
	// put first, or the one the operator chose, opened and is kept here.
	// After a ranked fallback the plan holds only the losing buckets' holds,
	// and those are recorded all the same (ADR 0092).
	if matches!(at, Where::Bucket(_))
		&& lineage.has_merge_evidence()
		&& local
			.as_ref()
			.is_none_or(|(_, copy)| copy.digest != sync::digest(bytes))
	{
		plan.records
			.retain(|_, record| *record == Verified::Object(sync::digest(bytes)));
	}
	let rekey = {
		let _writes = local_writes(&dir).map_err(|err| err.to_string())?;
		if (record || ranked_fallback)
			&& (plan.picked || !plan.records.is_empty())
			&& let Ok(lines) = profiles::verified(&dir, db_name)
			&& let Err(err) = profiles::write_verified(&dir, db_name, &lines_after(&plan, lines))
		{
			warn(&format!("Cannot record what the buckets hold: {err}"));
		}
		if installed.evidence_write_failed {
			None
		} else if plan.picked && matches!(at, Where::Bucket(_)) {
			// The chosen copy is now the local file and ends the pending
			// change of the copy it replaced.
			RekeyMarker::remove(db_name);
			None
		} else if installed.not_kept.is_none() {
			keys::reconcile_marker(db_name, Some(&copies[opened.index].0))
		} else {
			pending_rekey
		}
	};
	// The line naming the ranked copy that opened.
	let newest = plan
		.ranked
		.as_ref()
		.filter(|_| record || ranked_fallback)
		.and_then(|ranked| ranked.settled.get(opened.index))
		.map(|(summary, _, _)| Newest {
			first: opened.index == 0,
			from: match at {
				Where::Local => None,
				Where::Bucket(profile) => Some(profile.clone()),
			},
			revision: summary.revision,
			modified: summary.modified,
			displaced,
		});
	let mut session = Session::new(dir, db_name, connect, gathered, &plan.states);
	if paused.is_some() {
		session.paused = paused;
	}
	session.set_base(Arc::clone(bytes));
	session.evidence_write_failed = installed.evidence_write_failed;
	buckets::settle_evidence(&session).await;
	Ok(OpenedVault {
		database,
		sync: Arc::new(Mutex::new(session)),
		rekey: Arc::new(Mutex::new(rekey)),
		newest,
		repair_note: installed.repair_note,
		write_unverified: Arc::default(),
		merge_note: None,
	})
}

/// What became of the local file once a copy opened.
struct Installed {
	repair_note: Option<String>,
	evidence_write_failed: bool,
	/// This device's copy, set aside as the displaced copy.
	displaced: Option<Displaced>,
	/// Why the bucket copy that opened could not be kept here: uploads
	/// pause and nothing is recorded.
	not_kept: Option<String>,
}

impl Installed {
	fn finish_evidence(
		&mut self,
		dir: &Path,
		name: &str,
		bytes: &[u8],
		copy: Summary,
		recovered_by_adoption: bool,
	) {
		if !merge_evidence::installed(dir, name, bytes) {
			self.evidence_write_failed = matches!(
				merge_evidence::read(dir, name, Some(copy)),
				merge_evidence::Read::Damaged
			);
			return;
		}
		let note = merge_evidence::recover(dir, name, copy)
			.or(recovered_by_adoption.then_some(merge_evidence::RECOVERED));
		self.evidence_write_failed = note == Some(merge_evidence::DAMAGED);
		if let Some(note) = note {
			self.repair_note = Some(
				self.repair_note
					.take()
					.map_or_else(|| note.into(), |repair| format!("{repair} {note}")),
			);
		}
	}
}

/// Keeps the bucket copy that opened as the local file, its exact bytes,
/// with the copy from before rotating into a generation: when it was put
/// first, chosen, or ranked (ADR 0087, ADR 0092). When this device's copy
/// ranked, it is set aside as the displaced copy first; if that cannot be
/// done, nothing changes and the operator chooses.
#[cfg(test)]
fn install(
	dir: &Path,
	db_name: &str,
	plan: &Plan,
	index: usize,
	local: Option<&(Arc<Vec<u8>>, Summary)>,
) -> Result<Installed, Refusal> {
	install_observed(dir, db_name, plan, index, local, None)
}

fn install_observed(
	dir: &Path,
	db_name: &str,
	plan: &Plan,
	index: usize,
	local: Option<&(Arc<Vec<u8>>, Summary)>,
	observed: Option<&vault_file::Local>,
) -> Result<Installed, Refusal> {
	let mut installed = Installed {
		repair_note: None,
		evidence_write_failed: false,
		displaced: None,
		not_kept: None,
	};
	// The local file this unlock read, or its absence, must still be there
	// when a guarded copy is accepted: checked under the lock every local
	// write takes, together with any write.
	let expected = local.map(|(_, summary)| summary.digest);
	let path = dir.join(format!("{db_name}.keptino"));
	let unchanged = || {
		if let Some(o) = observed {
			repair_file::unchanged(&path, o.guard)
		} else {
			match read_bounded(&dir.join(format!("{db_name}.keptino"))) {
				Ok(now) => expected == Some(sync::digest(&now)),
				Err(err) => err.kind() == std::io::ErrorKind::NotFound && expected.is_none(),
			}
		}
	};
	let changed = || {
		Refusal::from(
			"This device's copy changed while the vault was unlocking. Nothing was changed; unlock again.",
		)
	};
	let accept = || {
		let writes = local_writes(dir).map_err(|err| err.to_string())?;
		if plan.guarded && !unchanged() {
			return Err(changed());
		}
		Ok(writes)
	};
	let (bytes, at) = &plan.order[index];
	let copy = Summary::of(bytes, &parse_envelope(bytes, "Vault")?);
	let stage_adoption = || {
		merge_evidence::adopt(dir, db_name, local.map(|(_, copy)| *copy), copy)
			.map_err(|err| format!("Cannot record merge evidence: {err}"))
	};
	let Where::Bucket(profile) = at else {
		if let Some(o) = observed.filter(|o| o.repaired) {
			let _writes = local_writes(dir).map_err(|err| err.to_string())?;
			if !unchanged() {
				return Err(changed());
			}
			installed.repair_note =
				Some(repair_file::write_repaired(&path, bytes, o.had_io_error)?);
			installed.finish_evidence(dir, db_name, bytes, copy, false);
		} else {
			let _writes = accept()?;
			installed.finish_evidence(dir, db_name, bytes, copy, false);
		}
		return Ok(installed);
	};
	if observed.is_some() && local.is_none() {
		let _writes = local_writes(dir).map_err(|err| err.to_string())?;
		if !unchanged() {
			return Err(changed());
		}
		let floor = match fs::read_to_string(dir.join(format!("{db_name}.revision"))) {
			Ok(text) => Some(
				text.trim()
					.parse::<u64>()
					.map_err(|_| "Cannot read the vault revision.")?,
			),
			Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
			Err(e) => return Err(format!("Cannot read the vault revision: {e}").into()),
		};
		check_revision(parse_envelope(bytes, "Bucket")?.revision, floor, db_name)?;
		let recovered = stage_adoption()?;
		repair_file::preserve_damaged(&path)
			.map_err(|e| format!("Cannot keep the damaged copy: {e}"))?;
		repair_file::install_verified(&path, bytes).map_err(|e| {
			format!(
				"Could not install the bucket copy: {}. Unlock again.",
				e.error
			)
		})?;
		installed.repair_note = Some("The damaged copy was kept beside the vault.".into());
		installed.finish_evidence(dir, db_name, bytes, copy, recovered);
		return Ok(installed);
	}
	let digest = sync::digest(bytes);
	if !(plan.picked || index == 0 || plan.ranked.is_some())
		|| local.is_some_and(|(_, summary)| summary.digest == digest)
	{
		let _writes = accept()?;
		installed.finish_evidence(dir, db_name, bytes, copy, false);
		return Ok(installed);
	}
	let displace = plan
		.ranked
		.as_ref()
		.and_then(|ranked| ranked.displace.as_ref());
	if let Some((aside, summary)) = displace {
		let recovered = match replace_displacing(
			dir,
			db_name,
			aside,
			bytes,
			observed.map(|o| o.guard),
		) {
			Ok(recovered) => recovered,
			Err((err, changed)) => {
				if changed {
					return Err(format!("{err} Unlock again.").into());
				}
				// Offered again with the operator's consent to rotate this
				// device's copy into a generation, bound to that copy.
				let choices: Vec<CopyChoice> = plan
					.ranked
					.as_ref()
					.map(|ranked| ranked.choices.clone())
					.unwrap_or_default()
					.into_iter()
					.map(|mut choice| {
						if let Pick::Profile(profile, digest) = choice.pick {
							choice.pick = Pick::Replacing {
								profile,
								digest,
								local: summary.digest,
							};
						}
						choice
					})
					.collect();
				if choices.is_empty() {
					return Err(format!(
					"{err} Nothing was changed. Open this device's copy, then keep or discard the displaced copy in Storage."
				)
				.into());
				}
				return Err(Refusal::Choose {
					reason: format!(
						"{err} Nothing was changed. Choose the copy to open; a bucket copy replaces this device's, which is kept as a generation."
					),
					copies: choices,
				});
			}
		};
		let _writes = local_writes(dir).map_err(|err| err.to_string())?;
		installed.finish_evidence(dir, db_name, bytes, copy, recovered);
		installed.displaced = Some(Displaced {
			digest: summary.digest,
			revision: summary.revision,
			modified: summary.modified,
		});
		return Ok(installed);
	}
	let written = {
		let _writes = local_writes(dir).map_err(|err| err.to_string())?;
		let has_evidence = !matches!(
			merge_evidence::read(dir, db_name, local.map(|(_, copy)| *copy)),
			merge_evidence::Read::None
		);
		if (plan.guarded || has_evidence) && !unchanged() {
			return Err(changed());
		}
		let recovered = stage_adoption()?;
		let written = write_atomic_keeping(
			&dir.join(format!(".{db_name}.keptino")),
			&dir.join(format!("{db_name}.keptino")),
			bytes,
			GENERATIONS,
		)
		.and_then(|()| {
			if has_evidence && !merge_evidence::installed(dir, db_name, bytes) {
				return Err(io::Error::other(
					"The installed copy could not be verified.",
				));
			}
			Ok(())
		});
		if written.is_ok() {
			installed.finish_evidence(dir, db_name, bytes, copy, recovered);
		}
		written
	};
	if let Err(err) = written {
		let from = profiles::shown(profile);
		// A chosen or ranked copy that cannot be kept opens nothing, so the
		// floor and the lines stay as they were (ADR 0092).
		if plan.picked || plan.ranked.is_some() {
			return Err(format!(
				"The copy from {from} could not be kept on this device ({err}). Nothing was changed."
			)
			.into());
		}
		installed.not_kept = Some(format!(
			"The copy from {from} could not be kept on this device ({err}). Uploads paused, and nothing recorded, until the next unlock."
		));
	}
	Ok(installed)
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

fn displaced_path(dir: &Path, db_name: &str) -> PathBuf {
	dir.join(format!("{db_name}.keptino.displaced"))
}

/// The displaced copy's bytes, if one waits: a regular file only, read
/// within the file budget.
fn read_displaced(dir: &Path, db_name: &str) -> std::io::Result<Option<Vec<u8>>> {
	let path = displaced_path(dir, db_name);
	match fs::symlink_metadata(&path) {
		Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
		Err(err) => return Err(err),
		Ok(meta) if !meta.is_file() || meta.len() > MAX_FILE_BYTES as u64 => {
			return Err(std::io::Error::other("it is not a vault file"));
		}
		Ok(_) => {}
	}
	read_repairable(&path).map(Some)
}

fn displaced_summary(bytes: &[u8]) -> Option<Displaced> {
	let envelope = parse_envelope(bytes, "Displaced").ok()?;
	let summary = Summary::of(bytes, &envelope);
	Some(Displaced {
		digest: summary.digest,
		revision: summary.revision,
		modified: summary.modified,
	})
}

fn displaced_in(dir: &Path, db_name: &str) -> Option<Displaced> {
	displaced_summary(&read_displaced(dir, db_name).ok()??)
}

/// Writes this device's copy as the displaced copy: owner-only, synced,
/// linked into place without replacing any file, then read back. The same
/// bytes already there are left as they are; other bytes are never written
/// over. Says whether this call wrote the file.
fn set_aside(dir: &Path, db_name: &str, bytes: &[u8]) -> Result<bool, String> {
	match read_displaced(dir, db_name) {
		Ok(Some(existing)) if existing == bytes => return Ok(false),
		Ok(Some(existing)) => {
			let revision = displaced_summary(&existing)
				.and_then(|copy| copy.revision)
				.map_or_else(String::new, |n| format!(", revision {n},"));
			return Err(format!(
				"A displaced copy{revision} already waits beside this vault, and it is never written over."
			));
		}
		Ok(None) => {}
		Err(err) => {
			return Err(format!(
				"~/.config/keptino/{db_name}.keptino.displaced cannot be read ({err})."
			));
		}
	}
	let path = displaced_path(dir, db_name);
	write_new(
		&dir.join(format!(".{db_name}.keptino.displaced")),
		&path,
		bytes,
	)
	.map_err(|err| format!("This device's copy could not be set aside ({err})."))?;
	match read_bounded(&path) {
		Ok(back) if back == bytes => Ok(true),
		_ => Err("This device's copy was set aside but did not read back the same.".into()),
	}
}

/// Sets `aside`, this device's copy, aside as the displaced copy, then
/// replaces the local file with `new`, keeping generations. The local file
/// must still hold `aside` just before it is replaced, so a save made
/// meanwhile is never written over; the check and the replacement hold the
/// lock every local write takes. A failure says whether the local file may
/// have changed. A displaced copy this call wrote is removed again only
/// while the local file still holds the same bytes: once a replacement may
/// have gone through, it is the only copy of its edits.
fn replace_displacing(
	dir: &Path,
	db_name: &str,
	aside: &[u8],
	new: &[u8],
	guard: Option<[u8; 32]>,
) -> Result<bool, (String, bool)> {
	let _writes = local_writes(dir).map_err(|err| (err.to_string(), false))?;
	let wrote = set_aside(dir, db_name, aside).map_err(|err| (err, false))?;
	let path = dir.join(format!("{db_name}.keptino"));
	let still_aside = || {
		guard.map_or_else(
			|| read_bounded(&path).is_ok_and(|now| now == aside),
			|g| repair_file::unchanged(&path, g),
		)
	};
	let undo = || {
		if wrote {
			let _ = fs::remove_file(displaced_path(dir, db_name));
		}
	};
	if !still_aside() {
		undo();
		return Err((
			"This device's copy changed while the vault was unlocking.".into(),
			false,
		));
	}
	let stage = || {
		let old = Summary::of(aside, &parse_envelope(aside, "Local")?);
		let next = Summary::of(new, &parse_envelope(new, "Bucket")?);
		merge_evidence::adopt(dir, db_name, Some(old), next)
			.map_err(|err| format!("Cannot record merge evidence: {err}"))
	};
	let recovered = match stage() {
		Ok(recovered) => recovered,
		Err(err) => {
			undo();
			return Err((err, false));
		}
	};
	if let Err(err) = write_atomic_keeping(
		&dir.join(format!(".{db_name}.keptino")),
		&path,
		new,
		GENERATIONS,
	)
	.and_then(|()| {
		if !merge_evidence::installed(dir, db_name, new) {
			return Err(io::Error::other(
				"The installed copy could not be verified.",
			));
		}
		Ok(())
	}) {
		if still_aside() {
			undo();
			return Err((
				format!("The newest copy could not be kept on this device ({err})."),
				false,
			));
		}
		return Err((
			format!(
				"The newest copy may not be stored safely on this device ({err}). This device's copy stays set aside as the displaced copy."
			),
			true,
		));
	}
	Ok(recovered)
}

/// The displaced copy's bytes, only while it is still the one the operator
/// was shown.
fn displaced_shown(dir: &Path, db_name: &str, shown: Digest) -> Result<Vec<u8>, String> {
	match read_displaced(dir, db_name) {
		Ok(Some(bytes)) if sync::digest(&bytes) == shown => Ok(bytes),
		Ok(Some(_)) => Err(
			"The displaced copy changed since it was shown. Look at it again in Storage.".into(),
		),
		Ok(None) => Err("No displaced copy waits beside this vault now.".into()),
		Err(err) => Err(format!(
			"~/.config/keptino/{db_name}.keptino.displaced cannot be read ({err})."
		)),
	}
}

fn remove_displaced(dir: &Path, db_name: &str) -> Result<(), String> {
	fs::remove_file(displaced_path(dir, db_name))
		.and_then(|()| fs::File::open(dir)?.sync_all())
		.map_err(|err| format!("The displaced copy could not be removed ({err})."))
}

/// Why `name` cannot take a displaced copy: any file a vault by that name
/// leaves here.
fn keep_blocker(dir: &Path, name: &str) -> Option<String> {
	if let Some(blocker) = creation_blocker(dir, name) {
		return Some(blocker);
	}
	let vault = dir.join(format!("{name}.keptino"));
	(1..=GENERATIONS)
		.map(|n| generation_path(&vault, n))
		.chain([displaced_path(dir, name)])
		.find(|path| fs::symlink_metadata(path).is_ok())
		.map(|path| {
			format!(
				"A vault named \"{name}\" was used here: ~/.config/keptino/{} exists. Choose another name.",
				path.file_name().unwrap_or_default().to_string_lossy()
			)
		})
}

fn keep_displaced_in(
	dir: &Path,
	db_name: &str,
	shown: Digest,
	fresh: &str,
) -> Result<String, String> {
	if fresh == db_name {
		return Err("Choose a name other than this vault's.".into());
	}
	if let Some(blocker) = keep_blocker(dir, fresh) {
		return Err(blocker);
	}
	let bytes = displaced_shown(dir, db_name, shown)?;
	let _writes = local_writes(dir).map_err(|err| err.to_string())?;
	profiles::write_switches(dir, fresh, &[]).map_err(|err| {
		format!(
			"Every bucket could not be switched off for \"{fresh}\" ({err}). The displaced copy stays."
		)
	})?;
	let path = dir.join(format!("{fresh}.keptino"));
	write_new(&dir.join(format!(".{fresh}.keptino")), &path, &bytes).map_err(|err| {
		format!("The displaced copy could not be written as \"{fresh}\" ({err}). It stays.")
	})?;
	if !read_bounded(&path).is_ok_and(|back| back == bytes) {
		return Err(format!(
			"\"{fresh}\" did not read back the same as the displaced copy, which stays."
		));
	}
	displaced_shown(dir, db_name, shown)?;
	remove_displaced(dir, db_name)?;
	Ok(format!(
		"Kept as a new vault named \"{fresh}\", with every bucket switched off. Lock, then unlock \"{fresh}\" to open it."
	))
}

fn discard_displaced_in(dir: &Path, db_name: &str, shown: Digest) -> Result<String, String> {
	displaced_shown(dir, db_name, shown)?;
	remove_displaced(dir, db_name)?;
	Ok("The displaced copy was discarded.".into())
}

pub(super) fn read_repairable(path: &Path) -> std::io::Result<Vec<u8>> {
	let snap = vault_file::snapshot(&repair_file::open(path)?)?;
	let envelope = libkeptino::repair::decode(&snap.copy.bytes, &snap.copy.unreadable)
		.map_err(std::io::Error::other)?;
	match snap.copy.canonical(&envelope) {
		libkeptino::repair::Canonical::Healthy => Ok(snap.copy.bytes),
		libkeptino::repair::Canonical::Repaired(bytes) => Ok(bytes),
		libkeptino::repair::Canonical::Conflicting => {
			Err(std::io::Error::other("The vault shards disagree."))
		}
	}
}

/// Reads a vault file into memory, never more than the file budget plus
/// one byte, so an oversized or special file cannot fill locked memory
/// before the parser refuses it.
pub(super) fn read_bounded(path: &Path) -> std::io::Result<Vec<u8>> {
	use std::io::Read;
	let mut bytes = Vec::new();
	let file = repair_file::open(path)?;
	let meta = file.metadata()?;
	if !meta.is_file() || meta.len() > MAX_FILE_BYTES as u64 {
		return Err(std::io::Error::other(
			"Expected a regular vault within the size budget.",
		));
	}
	file.take(MAX_FILE_BYTES as u64 + 1)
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

/// Keep the same inode for every writer, including other processes.
pub(super) fn local_writes(dir: &Path) -> io::Result<fs::File> {
	let lock = fs::OpenOptions::new()
		.read(true)
		.write(true)
		.create(true)
		.mode(0o600)
		.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
		.open(dir.join(".vault-writes.lock"))?;
	if !lock.metadata()?.is_file() {
		return Err(io::Error::other("Invalid vault write lock."));
	}
	lock.lock()?;
	Ok(lock)
}

fn read_writer(dir: &Path, name: &str) -> Option<[u8; 16]> {
	let mut file = repair_file::open(&dir.join(format!("{name}.writer"))).ok()?;
	if !file.metadata().ok()?.is_file() || file.metadata().ok()?.len() != 16 {
		return None;
	}
	let mut bytes = [0; 16];
	file.read_exact(&mut bytes).ok()?;
	Some(bytes)
}

fn write_writer(dir: &Path, name: &str, bytes: &[u8; 16]) -> io::Result<()> {
	write_atomic(
		&dir.join(format!(".{name}.writer")),
		&dir.join(format!("{name}.writer")),
		bytes,
	)
}

#[derive(Debug)]
enum SaveFailure {
	Refused(String),
	Unverified,
}

impl From<FormatError> for SaveFailure {
	fn from(error: FormatError) -> Self {
		Self::Refused(error.to_string())
	}
}
impl From<io::Error> for SaveFailure {
	fn from(error: io::Error) -> Self {
		Self::Refused(error.to_string())
	}
}
impl std::fmt::Display for SaveFailure {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		match self {
			Self::Refused(reason) => f.write_str(reason),
			Self::Unverified => f.write_str("The saved vault could not be verified. Unlock again."),
		}
	}
}

fn commit_local(dir: &Path, name: &str, bytes: &[u8]) -> Result<(), SaveFailure> {
	let path = dir.join(format!("{name}.keptino"));
	let temp = dir.join(format!(".{name}.keptino"));
	stage_bytes(&temp, bytes)?;
	if path.exists() {
		rotate_generations(&path, GENERATIONS)?;
	}
	fs::rename(&temp, &path)?;
	confirm_local_commit(
		|| fs::File::open(dir)?.sync_all(),
		|| read_bounded(&path).is_ok_and(|found| found == bytes),
	)
}

fn confirm_local_commit(
	mut sync: impl FnMut() -> io::Result<()>,
	matches: impl FnOnce() -> bool,
) -> Result<(), SaveFailure> {
	if sync().is_err() && (!matches() || sync().is_err()) {
		return Err(SaveFailure::Unverified);
	}
	Ok(())
}

pub(super) fn write_atomic(tmp_path: &Path, path: &Path, dat: &[u8]) -> std::io::Result<()> {
	write_atomic_keeping(tmp_path, path, dat, 0)
}

fn stage_bytes(tmp_path: &Path, dat: &[u8]) -> std::io::Result<()> {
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
	if let Err(e) = file.write_all(dat).and_then(|_| file.sync_all()) {
		let _ = fs::remove_file(tmp_path);
		return Err(e);
	}
	Ok(())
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
	stage_bytes(tmp_path, dat)?;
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
	stage_bytes(tmp_path, dat)?;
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

	#[test]
	fn durable_save_retries_sync_only_with_matching_readback() {
		let mut syncs = 0;
		assert!(
			confirm_local_commit(
				|| {
					syncs += 1;
					if syncs == 1 {
						Err(io::Error::other("directory sync failed"))
					} else {
						Ok(())
					}
				},
				|| true
			)
			.is_ok()
		);
		assert_eq!(syncs, 2);
		let mut syncs = 0;
		assert!(matches!(
			confirm_local_commit(
				|| {
					syncs += 1;
					Err(io::Error::other("directory sync failed"))
				},
				|| false
			),
			Err(SaveFailure::Unverified)
		));
		assert_eq!(syncs, 1);
		assert!(matches!(
			confirm_local_commit(|| Err(io::Error::other("sync failed")), || true),
			Err(SaveFailure::Unverified)
		));
	}

	#[test]
	fn writer_file_absent_short_behind_or_unknown_starts_a_fresh_writer() {
		let fixture =
			std::env::temp_dir().join(format!("keptino-writer-restart-{}", std::process::id()));
		fs::create_dir(&fixture).unwrap();
		struct Cleanup(PathBuf);
		impl Drop for Cleanup {
			fn drop(&mut self) {
				let _ = fs::remove_dir_all(&self.0);
			}
		}
		let _cleanup = Cleanup(fixture.clone());
		let _lock = local_writes(&fixture).unwrap();
		let path = fixture.join("main.writer");
		let db = Database::new(
			SecretMemory::from_bytes(&[4; 32]).unwrap(),
			"main",
			&[7; 32],
		);
		let commit = |index| {
			let mut entry = db.get_password_entry_by_name("bank").unwrap_or_default();
			entry.set_name("bank");
			entry.set_password(&format!("edit {index}"));
			assert!(db.set_password_entry(entry));
			db.save_with(
				false,
				KdfParams::DEBUG,
				read_writer(&fixture, "main"),
				|bytes, writer, _| {
					write_writer(&fixture, "main", &writer.unwrap())?;
					commit_local(&fixture, "main", bytes)
				},
			)
			.unwrap();
			read_writer(&fixture, "main").unwrap()
		};
		let mut older = commit(0);
		let mut prior = commit(1);
		assert_eq!(older[..8], prior[..8]);
		for case in 0..5 {
			match case {
				0 => fs::write(&path, older).unwrap(),
				1 => fs::write(&path, [3; 3]).unwrap(),
				2 => fs::remove_file(&path).unwrap(),
				3 => {
					let mut unknown = prior;
					unknown[0] ^= 0x80;
					fs::write(&path, unknown).unwrap();
				}
				_ => {
					let mut ahead = prior;
					let wall = u64::from_le_bytes([
						ahead[8], ahead[9], ahead[10], ahead[11], ahead[12], ahead[13], 0, 0,
					]);
					ahead[8..14].copy_from_slice(&(wall + 1).to_le_bytes()[..6]);
					fs::write(&path, ahead).unwrap();
				}
			}
			let next = commit(case + 2);
			assert_ne!(next[..8], prior[..8], "case {case}");
			older = prior;
			prior = next;
		}
	}

	#[test]
	fn local_writer_lock_serializes_processes() {
		const CHILD_DIR: &str = "KEPTINO_0094_LOCK_CHILD";
		if let Some(dir) = env::var_os(CHILD_DIR) {
			let dir = PathBuf::from(dir);
			fs::write(dir.join("child-ready"), []).unwrap();
			let _held = local_writes(&dir).unwrap();
			let mut writer = read_writer(&dir, "main").unwrap();
			writer[..8].fill(2);
			write_writer(&dir, "main", &writer).unwrap();
			return;
		}
		let dir = std::env::temp_dir().join(format!("keptino-writer-test-{}", std::process::id()));
		fs::create_dir(&dir).unwrap();
		struct Cleanup(PathBuf);
		impl Drop for Cleanup {
			fn drop(&mut self) {
				let _ = fs::remove_dir_all(&self.0);
			}
		}
		let _cleanup = Cleanup(dir.clone());
		let held = local_writes(&dir).unwrap();
		write_writer(&dir, "main", &[1; 16]).unwrap();
		let mut child = Command::new(std::env::current_exe().unwrap())
			.args([
				"--exact",
				"storage::persistence::tests::local_writer_lock_serializes_processes",
			])
			.env(CHILD_DIR, &dir)
			.spawn()
			.unwrap();
		let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
		while !dir.join("child-ready").exists() && std::time::Instant::now() < deadline {
			std::thread::sleep(std::time::Duration::from_millis(10));
		}
		let ready = dir.join("child-ready").exists();
		let original = read_writer(&dir, "main");
		drop(held);
		assert!(child.wait().unwrap().success() && ready);
		assert_eq!(original, Some([1; 16]));
		assert_eq!(read_writer(&dir, "main").unwrap()[..8], [2; 8]);
		assert!(
			creation_blocker(&dir, "main")
				.unwrap()
				.contains("main.writer")
		);
	}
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

	fn open_audit_fixture(file: &[u8]) -> Database {
		let envelope = Envelope::parse(file, KdfParams::DEBUG).unwrap();
		let mut pepper = [0; PEPPER_SIZE];
		hex::decode_to_slice(
			"3cd9546c0999a233094b17ca466b70e94cb3dc10cdf9a718d35ad025c4da2ae1",
			&mut pepper,
		)
		.unwrap();
		let key = master_key_derivation(
			"correct horse battery staple",
			&pepper,
			&envelope.salt,
			None,
			envelope.kdf,
		)
		.unwrap();
		Database::open(&envelope, key)
			.map_err(|(_, err)| err)
			.unwrap()
	}

	#[test]
	fn opens_the_history_fixture_with_the_linux_key_store() {
		let file =
			include_bytes!("../../../android/droid/tests/fixtures/linux-debug-history.keptino");
		let db = open_audit_fixture(file);
		assert_eq!(
			db.history_setting().unwrap(),
			libkeptino::vault::HistoryState::IncludingWallets
		);
		for (name, password) in [("login", "first login"), ("wallet", "first wallet")] {
			let mut history = db.entry_history(name).unwrap();
			assert_eq!(history.len(), 1);
			assert_eq!(history.remove(0).entry.get_password().as_str(), password);
		}
	}

	#[test]
	fn opens_the_change_log_fixture_with_the_linux_key_store() {
		let file =
			include_bytes!("../../../android/droid/tests/fixtures/linux-debug-change-log.keptino");
		let db = open_audit_fixture(file);
		assert_eq!(db.names(), ["renamed site"]);
		let actions: std::collections::BTreeSet<_> = db
			.change_log()
			.unwrap()
			.into_iter()
			.map(|event| event.action)
			.collect();
		assert_eq!(
			actions,
			[1, 2, 3, 4, 5, 64, 65, 66, 67, 71].into_iter().collect()
		);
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

		/// The next save of `db` is later than any made in this test.
		fn later(db: &Database) {
			let now = std::time::SystemTime::now()
				.duration_since(std::time::UNIX_EPOCH)
				.unwrap()
				.as_secs();
			db.set_meta_entry(MetaEntry::new("modified_ts", &(now + 1000).to_string()));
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
		fn repairing_the_local_copy_preserves_the_verified_line_and_the_next_upload() {
			let f = Fixture::new("local-repair", &["r2"]);
			let db = vault(11);
			let original = encode(&db);
			let path = f.dir.join("main.keptino");
			f.put("r2", &original);
			f.verified("r2", &original);
			let mut damaged = original.clone();
			damaged[0] ^= 1;
			fs::write(&path, &damaged).unwrap();
			let read = || {
				vault_file::snapshot(&repair_file::open(&path).unwrap())
					.unwrap()
					.classify()
					.unwrap()
			};
			let observed = read();
			assert!(observed.repaired);
			assert_eq!(observed.bytes, original);
			let local = (
				Arc::new(observed.bytes.clone()),
				Summary::of(&observed.bytes, observed.envelope.as_ref().unwrap()),
			);
			let plan = f.plan(Some(&local.0), revision(&original), None).unwrap();
			assert_eq!(plan.states["r2"], State::Synced);
			// Another same-revision save after the snapshot wins the race.
			write_atomic(&f.dir.join(".other"), &path, &damaged).unwrap();
			assert!(
				install_observed(&f.dir, "main", &plan, 0, Some(&local), Some(&observed)).is_err()
			);
			let observed = read();
			let tmp = f.dir.join(".main.keptino.repair");
			fs::create_dir(&tmp).unwrap();
			let memory =
				install_observed(&f.dir, "main", &plan, 0, Some(&local), Some(&observed)).unwrap();
			assert!(memory.repair_note.unwrap().contains("recovered in memory"));
			assert_eq!(fs::read(&path).unwrap(), damaged);
			fs::remove_dir(tmp).unwrap();
			let installed =
				install_observed(&f.dir, "main", &plan, 0, Some(&local), Some(&observed)).unwrap();
			assert!(installed.repair_note.unwrap().contains("was repaired"));
			assert_eq!(fs::read(&path).unwrap(), original);
			assert!(!generation_path(&path, 1).exists());
			assert_eq!(
				profiles::verified(&f.dir, "main").unwrap()["r2"],
				Verified::Object(sync::digest(&original))
			);
			let gathered = block_on(buckets::gather(&f.dir, "main", &f.connect));
			let mut session = Session::new(
				f.dir.clone(),
				"main",
				Arc::clone(&f.connect),
				gathered,
				&plan.states,
			);
			session.set_base(local.0);
			let next = Arc::new(encode(&db));
			let result = block_on(buckets::save(
				&Arc::new(Mutex::new(session)),
				Arc::clone(&next),
				&Lineage::default(),
			));
			assert_eq!(result.synced, ["r2"]);
			assert_eq!(
				f.buckets["r2"].object.lock().unwrap().as_deref(),
				Some(next.as_slice())
			);
		}

		#[test]
		fn damaged_primaries_take_distinct_names_and_an_interrupted_link_is_reused() {
			let f = Fixture::new("damaged-names", &["r2"]);
			let winner = encode(&vault(2));
			f.put("r2", &winner);
			f.verified("r2", &winner);
			let path = f.dir.join("main.keptino");
			let plan = f.plan(None, None, None).unwrap();
			for i in 1..=2 {
				let bad = vec![i; 83];
				fs::write(&path, &bad).unwrap();
				let read = || {
					vault_file::snapshot(&repair_file::open(&path).unwrap())
						.unwrap()
						.classify()
						.unwrap()
				};
				assert!(read().envelope.is_none());
				if i == 1 {
					// A different session raised the floor after ranking the bucket.
					let floor = f.dir.join("main.revision");
					fs::write(&floor, "9999").unwrap();
					assert!(
						install_observed(&f.dir, "main", &plan, 0, None, Some(&read())).is_err()
					);
					assert_eq!(fs::read(&path).unwrap(), bad);
					assert!(!f.dir.join("main.keptino.damaged").exists());
					fs::remove_file(floor).unwrap();
				}
				repair_file::preserve_damaged(&path).unwrap();
				let observed = read();
				install_observed(&f.dir, "main", &plan, 0, None, Some(&observed)).unwrap();
				let suffix = if i == 1 { ".damaged" } else { ".damaged.2" };
				assert_eq!(
					fs::read(f.dir.join(format!("main.keptino{suffix}"))).unwrap(),
					bad
				);
				assert_eq!(fs::read(&path).unwrap(), winner);
				assert!(!generation_path(&path, 1).exists());
			}
			assert!(!f.dir.join("main.keptino.damaged.3").exists());
			fs::remove_file(path).unwrap();
			assert!(creation_blocker(&f.dir, "main").is_some());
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
		fn two_buckets_changed_differently_rank_and_the_later_opens() {
			let fixture = Fixture::new("fork", &["backblaze", "r2"]);
			let db = vault(1);
			let base = encode(&db);
			fixture.verified("backblaze", &base);
			fixture.verified("r2", &base);
			let ours = encode(&db);
			fixture.put("backblaze", &ours);
			// Another device's save from the same base, later: the same
			// revision, other bytes.
			let elsewhere = vault(1);
			encode(&elsewhere);
			later(&elsewhere);
			let theirs = encode(&elsewhere);
			fixture.put("r2", &theirs);
			let Ok(plan) = fixture.plan(Some(&base), revision(&base), None) else {
				panic!("expected the newest copy to open");
			};
			let order: Vec<&Where> = plan.order.iter().map(|(_, at)| at).collect();
			assert_eq!(
				order,
				[
					&Where::Bucket("r2".into()),
					&Where::Bucket("backblaze".into())
				]
			);
			assert_eq!(plan.states["r2"], State::Synced);
			assert_eq!(plan.states["backblaze"], State::Conflict);
			assert_eq!(plan.records["r2"], Verified::Object(sync::digest(&theirs)));
			// backblaze keeps the line naming the base, so saves hold it.
			assert!(!plan.records.contains_key("backblaze"));
			// The local copy is the base of both: nothing is set aside.
			assert!(plan.ranked.as_ref().unwrap().displace.is_none());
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
			later(&db);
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
		fn a_restored_local_copy_beside_another_side_ranks_and_the_side_set_aside_stays() {
			// r2 holds what was last verified there; the local file was
			// restored to another copy at the same revision, saved later.
			let fixture = Fixture::new("restored", &["r2"]);
			let theirs = encode(&vault(1));
			fixture.verified("r2", &theirs);
			fixture.put("r2", &theirs);
			let db = vault(1);
			later(&db);
			let ours = encode(&db);
			let Ok(plan) = fixture.plan(Some(&ours), revision(&ours), None) else {
				panic!("expected the newest copy to open");
			};
			assert_eq!(plan.order[0].1, Where::Local);
			assert_eq!(plan.states["r2"], State::Conflict);
			// Its line named the copy it holds: `Never`, so no save takes it
			// for behind.
			assert_eq!(plan.records["r2"], Verified::Never);
			// Chosen, the local copy leaves r2 the same way.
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
		fn a_tie_at_the_floor_opens_the_later_copy_and_sets_this_devices_aside() {
			// This device and another both saved revision 2 from revision 1;
			// the other saved later and reached r2.
			let fixture = Fixture::new("tie", &["r2"]);
			let db = vault(1);
			encode(&db);
			let ours = encode(&db);
			fixture.verified("r2", &ours);
			let other = vault(1);
			encode(&other);
			later(&other);
			let theirs = encode(&other);
			fixture.put("r2", &theirs);
			assert_eq!(revision(&ours), revision(&theirs));
			let Ok(plan) = fixture.plan(Some(&ours), revision(&ours), None) else {
				panic!("expected the newest copy to open");
			};
			assert_eq!(plan.order[0].1, Where::Bucket("r2".into()));
			assert_eq!(plan.order[1].1, Where::Local);
			assert_eq!(plan.states["r2"], State::Synced);
			assert_eq!(plan.records["r2"], Verified::Object(sync::digest(&theirs)));
			let ranked = plan.ranked.as_ref().unwrap();
			let (aside, _) = ranked.displace.as_ref().unwrap();
			assert_eq!(aside.as_slice(), &ours[..]);
			// Should the local copy open instead, after r2's failed, r2 is
			// held and nothing is recorded.
			let (_, states, records) = &ranked.settled[1];
			assert_eq!(states["r2"], State::Conflict);
			assert!(records.is_empty());

			// Opening r2's copy: this device's is set aside, read back, and
			// only then replaced, with a generation as before.
			let vault_file = fixture.dir.join("main.keptino");
			fs::write(&vault_file, &ours).unwrap();
			replace_displacing(&fixture.dir, "main", &ours, &theirs, None).unwrap();
			assert_eq!(fs::read(&vault_file).unwrap(), theirs);
			let aside = displaced_path(&fixture.dir, "main");
			assert_eq!(fs::read(&aside).unwrap(), ours);
			use std::os::unix::fs::PermissionsExt;
			assert_eq!(
				fs::metadata(&aside).unwrap().permissions().mode() & 0o777,
				0o600
			);
			assert_eq!(fs::read(generation_path(&vault_file, 1)).unwrap(), ours);
			assert_eq!(
				displaced_in(&fixture.dir, "main").map(|copy| (copy.digest, copy.revision)),
				Some((sync::digest(&ours), revision(&ours)))
			);
		}

		#[test]
		fn a_ranked_fallback_to_a_bucket_sets_this_devices_copy_aside_and_keeps_the_one_that_opened()
		 {
			// backblaze ranks first at revision 4 and fails to open; r2's
			// revision 3 opens; this device's revision 2 ranks last.
			let fixture = Fixture::new("fallback", &["backblaze", "r2"]);
			let db = vault(1);
			let base = encode(&db);
			fixture.verified("backblaze", &base);
			fixture.verified("r2", &base);
			let ours = encode(&db);
			let at = |saves: usize| {
				let other = vault(1);
				let mut bytes = Vec::new();
				for _ in 0..saves {
					bytes = encode(&other);
				}
				bytes
			};
			let first = at(4);
			let next = at(3);
			fixture.put("backblaze", &first);
			fixture.put("r2", &next);
			let local = {
				let envelope = Envelope::parse(&ours, KdfParams::BUILD_DEFAULT).unwrap();
				(Arc::new(ours.clone()), Summary::of(&ours, &envelope))
			};
			let Ok(plan) = fixture.plan(Some(&ours), revision(&ours), None) else {
				panic!("expected the newest copy to open");
			};
			let order: Vec<&Where> = plan.order.iter().map(|(_, at)| at).collect();
			assert_eq!(
				order,
				[
					&Where::Bucket("backblaze".into()),
					&Where::Bucket("r2".into()),
					&Where::Local
				]
			);
			// After the fallback, backblaze is held and nothing else is
			// recorded.
			let (_, states, records) = &plan.ranked.as_ref().unwrap().settled[1];
			assert_eq!(states["backblaze"], State::Conflict);
			assert_eq!(states["r2"], State::Synced);
			assert!(records.is_empty());

			let vault_file = fixture.dir.join("main.keptino");
			fs::write(&vault_file, &ours).unwrap();
			let installed = install(&fixture.dir, "main", &plan, 1, Some(&local))
				.unwrap_or_else(|refusal| panic!("{refusal}"));
			assert!(installed.not_kept.is_none());
			assert_eq!(
				installed.displaced.map(|copy| copy.digest),
				Some(sync::digest(&ours))
			);
			assert_eq!(fs::read(&vault_file).unwrap(), next);
			assert_eq!(
				fs::read(displaced_path(&fixture.dir, "main")).unwrap(),
				ours
			);

			// The local copy opening after both failed changes no file.
			fs::write(&vault_file, &ours).unwrap();
			fs::remove_file(displaced_path(&fixture.dir, "main")).unwrap();
			let installed = install(&fixture.dir, "main", &plan, 2, Some(&local)).unwrap();
			assert!(installed.displaced.is_none() && installed.not_kept.is_none());
			assert_eq!(fs::read(&vault_file).unwrap(), ours);
			assert!(fs::symlink_metadata(displaced_path(&fixture.dir, "main")).is_err());
		}

		#[test]
		fn an_occupied_displaced_copy_is_offered_a_choice_that_then_keeps_it_and_opens() {
			// r2 holds a newer copy that does not descend from this device's;
			// a displaced copy from an earlier unlock already waits.
			let fixture = Fixture::new("occupied", &["r2"]);
			let db = vault(1);
			let base = encode(&db);
			fixture.verified("r2", &base);
			let ours = encode(&db);
			let waiting = encode(&db);
			let other = vault(1);
			encode(&other);
			encode(&other);
			let theirs = encode(&other);
			fixture.put("r2", &theirs);
			let local = (
				Arc::new(ours.clone()),
				Summary::of(
					&ours,
					&Envelope::parse(&ours, KdfParams::BUILD_DEFAULT).unwrap(),
				),
			);
			let vault_file = fixture.dir.join("main.keptino");
			let aside = displaced_path(&fixture.dir, "main");
			fs::write(&vault_file, &ours).unwrap();
			fs::write(&aside, &waiting).unwrap();
			let Ok(plan) = fixture.plan(Some(&ours), revision(&ours), None) else {
				panic!("expected the newest copy to open");
			};
			// The first refusal changes nothing and offers both copies, the
			// bucket's with consent bound to this device's copy.
			let Err(refusal) = install(&fixture.dir, "main", &plan, 0, Some(&local)) else {
				panic!("expected a choice");
			};
			let (_, copies) = picks(refusal);
			let consent = Pick::Replacing {
				profile: "r2".into(),
				digest: sync::digest(&theirs),
				local: sync::digest(&ours),
			};
			// In ranked order, the newest first.
			assert_eq!(
				copies,
				[
					(consent.clone(), false),
					(Pick::Local(sync::digest(&ours)), false)
				]
			);
			assert_eq!(fs::read(&vault_file).unwrap(), ours);
			assert_eq!(fs::read(&aside).unwrap(), waiting);

			// The choice offered opens r2's copy: this device's rotates into
			// a generation, and the waiting displaced copy stays.
			let Ok(plan) = fixture.plan(Some(&ours), revision(&ours), Some(&consent)) else {
				panic!("expected a plan");
			};
			assert!(plan.picked && plan.ranked.is_none());
			let installed = install(&fixture.dir, "main", &plan, 0, Some(&local))
				.unwrap_or_else(|refusal| panic!("{refusal}"));
			assert!(installed.displaced.is_none() && installed.not_kept.is_none());
			assert_eq!(fs::read(&vault_file).unwrap(), theirs);
			assert_eq!(fs::read(generation_path(&vault_file, 1)).unwrap(), ours);
			assert_eq!(fs::read(&aside).unwrap(), waiting);

			// Consent given for another local copy holds for nothing.
			let stale = Pick::Replacing {
				profile: "r2".into(),
				digest: sync::digest(&theirs),
				local: [9; 32],
			};
			assert!(
				fixture
					.plan(Some(&ours), revision(&ours), Some(&stale))
					.is_err()
			);
		}

		#[test]
		fn a_local_file_changed_after_planning_is_never_written_over_or_accepted() {
			let summary = |bytes: &[u8]| {
				Summary::of(
					bytes,
					&Envelope::parse(bytes, KdfParams::BUILD_DEFAULT).unwrap(),
				)
			};
			let refused = |result: Result<Installed, Refusal>| match result {
				Err(Refusal::Message(err)) => assert!(err.contains("changed while"), "{err}"),
				Err(other) => panic!("unexpected {other:?}"),
				Ok(_) => panic!("expected a refusal"),
			};

			// The choice that replaces this device's copy, given for the
			// copy shown, after the local file was saved again.
			let fixture = Fixture::new("guard-consent", &["r2"]);
			let db = vault(1);
			let base = encode(&db);
			fixture.verified("r2", &base);
			let ours = encode(&db);
			let other = vault(1);
			encode(&other);
			encode(&other);
			let theirs = encode(&other);
			fixture.put("r2", &theirs);
			let vault_file = fixture.dir.join("main.keptino");
			fs::write(&vault_file, &ours).unwrap();
			let consent = Pick::Replacing {
				profile: "r2".into(),
				digest: sync::digest(&theirs),
				local: sync::digest(&ours),
			};
			let Ok(plan) = fixture.plan(Some(&ours), revision(&ours), Some(&consent)) else {
				panic!("expected a plan");
			};
			let edited = encode(&db);
			fs::write(&vault_file, &edited).unwrap();
			let local = (Arc::new(ours.clone()), summary(&ours));
			refused(install(&fixture.dir, "main", &plan, 0, Some(&local)));
			assert_eq!(fs::read(&vault_file).unwrap(), edited);
			assert!(!generation_path(&vault_file, 1).exists());
			drop(fixture);

			// A ranked open with no local file, after one appeared.
			let fixture = Fixture::new("guard-absent", &["backblaze", "r2"]);
			let mut lines = BTreeMap::new();
			lines.insert("backblaze".to_owned(), Verified::Absent);
			lines.insert("r2".to_owned(), Verified::Absent);
			profiles::write_verified(&fixture.dir, "main", &lines).unwrap();
			let db = vault(1);
			encode(&db);
			let older = encode(&db);
			let newer = encode(&db);
			fixture.put("backblaze", &older);
			fixture.put("r2", &newer);
			let Ok(plan) = fixture.plan(None, None, None) else {
				panic!("expected the newest copy to open");
			};
			let vault_file = fixture.dir.join("main.keptino");
			let appeared = encode(&vault(1));
			fs::write(&vault_file, &appeared).unwrap();
			refused(install(&fixture.dir, "main", &plan, 0, None));
			assert_eq!(fs::read(&vault_file).unwrap(), appeared);
			drop(fixture);

			// A ranked open the local copy wins, after another save of it.
			let fixture = Fixture::new("guard-winner", &["r2"]);
			let theirs = encode(&vault(1));
			fixture.verified("r2", &theirs);
			fixture.put("r2", &theirs);
			let db = vault(1);
			later(&db);
			let ours = encode(&db);
			let Ok(plan) = fixture.plan(Some(&ours), revision(&ours), None) else {
				panic!("expected the newest copy to open");
			};
			assert_eq!(plan.order[0].1, Where::Local);
			let vault_file = fixture.dir.join("main.keptino");
			let third = encode(&vault(1));
			fs::write(&vault_file, &third).unwrap();
			let local = (Arc::new(ours.clone()), summary(&ours));
			refused(install(&fixture.dir, "main", &plan, 0, Some(&local)));
			assert_eq!(fs::read(&vault_file).unwrap(), third);
			// Unchanged, it is accepted.
			fs::write(&vault_file, &ours).unwrap();
			assert!(install(&fixture.dir, "main", &plan, 0, Some(&local)).is_ok());
		}

		#[test]
		fn the_ranked_winner_chosen_beside_another_vault_is_checked_with_nothing_set_aside() {
			let summary = |bytes: &[u8]| {
				Summary::of(
					bytes,
					&Envelope::parse(bytes, KdfParams::BUILD_DEFAULT).unwrap(),
				)
			};
			let refused = |result: Result<Installed, Refusal>| match result {
				Err(Refusal::Message(err)) => assert!(err.contains("changed while"), "{err}"),
				Err(other) => panic!("unexpected {other:?}"),
				Ok(_) => panic!("expected a refusal"),
			};

			// This device's copy wins a tie at revision 2 beside another
			// vault; the choice the prompt offers first is used as given.
			let fixture = Fixture::new("winner-local", &["backblaze", "r2"]);
			let db = vault(1);
			let base = encode(&db);
			fixture.verified("backblaze", &base);
			let other = vault(1);
			encode(&other);
			let theirs = encode(&other);
			fixture.put("backblaze", &theirs);
			later(&db);
			let ours = encode(&db);
			let foreign = vault(2);
			encode(&foreign);
			fixture.put("r2", &encode(&foreign));
			let (reason, copies) = picks(
				fixture
					.plan(Some(&ours), revision(&ours), None)
					.err()
					.unwrap(),
			);
			assert_eq!(reason, DIFFERENT_VAULT_HELP);
			let pick = copies[0].0.clone();
			assert_eq!(pick, Pick::Local(sync::digest(&ours)));
			let Ok(plan) = fixture.plan(Some(&ours), revision(&ours), Some(&pick)) else {
				panic!("expected a plan");
			};
			assert!(plan.guarded && plan.ranked.is_none());
			let vault_file = fixture.dir.join("main.keptino");
			let local = (Arc::new(ours.clone()), summary(&ours));
			let edited = encode(&db);
			fs::write(&vault_file, &edited).unwrap();
			refused(install(&fixture.dir, "main", &plan, 0, Some(&local)));
			assert_eq!(fs::read(&vault_file).unwrap(), edited);
			fs::write(&vault_file, &ours).unwrap();
			assert!(install(&fixture.dir, "main", &plan, 0, Some(&local)).is_ok());
			drop(fixture);

			// This device's copy is under the floor, so it does not rank and
			// nothing is set aside: the bucket ranked first is still chosen
			// under the checks.
			let fixture = Fixture::new("winner-bucket", &["backblaze", "r2", "aws"]);
			let db = vault(1);
			let base = encode(&db);
			let ours = encode(&db);
			fixture.verified("backblaze", &base);
			fixture.verified("r2", &base);
			let other = vault(1);
			encode(&other);
			encode(&other);
			let three = encode(&other);
			let four = encode(&other);
			fixture.put("backblaze", &three);
			fixture.put("r2", &four);
			let foreign = vault(2);
			encode(&foreign);
			encode(&foreign);
			fixture.put("aws", &encode(&foreign));
			let (_, copies) = picks(fixture.plan(Some(&ours), Some(3), None).err().unwrap());
			let pick = copies[0].0.clone();
			assert_eq!(pick, Pick::Profile("r2".into(), sync::digest(&four)));
			let Ok(plan) = fixture.plan(Some(&ours), Some(3), Some(&pick)) else {
				panic!("expected a plan");
			};
			assert!(plan.guarded && plan.ranked.is_none());
			let vault_file = fixture.dir.join("main.keptino");
			let local = (Arc::new(ours.clone()), summary(&ours));
			let saved = encode(&db);
			fs::write(&vault_file, &saved).unwrap();
			refused(install(&fixture.dir, "main", &plan, 0, Some(&local)));
			assert_eq!(fs::read(&vault_file).unwrap(), saved);
			assert!(!generation_path(&vault_file, 1).exists());
			fs::write(&vault_file, &ours).unwrap();
			assert!(install(&fixture.dir, "main", &plan, 0, Some(&local)).is_ok());
			assert_eq!(fs::read(&vault_file).unwrap(), four);
			assert_eq!(fs::read(generation_path(&vault_file, 1)).unwrap(), ours);
			// Another bucket copy chosen is not checked this way, as before.
			let pick = copies
				.iter()
				.map(|(pick, _)| pick.clone())
				.find(|pick| matches!(pick, Pick::Profile(name, _) if name == "aws"))
				.unwrap();
			let Ok(plan) = fixture.plan(Some(&ours), Some(3), Some(&pick)) else {
				panic!("expected a plan");
			};
			assert!(!plan.guarded);
		}

		#[test]
		fn a_ranked_copy_that_cannot_be_kept_opens_nothing() {
			// No local file; both buckets were verified empty and now hold
			// copies of the vault from one base.
			let fixture = Fixture::new("unkept", &["backblaze", "r2"]);
			let mut lines = BTreeMap::new();
			lines.insert("backblaze".to_owned(), Verified::Absent);
			lines.insert("r2".to_owned(), Verified::Absent);
			profiles::write_verified(&fixture.dir, "main", &lines).unwrap();
			let db = vault(1);
			encode(&db);
			let older = encode(&db);
			let newer = encode(&db);
			fixture.put("backblaze", &older);
			fixture.put("r2", &newer);
			let Ok(plan) = fixture.plan(None, None, None) else {
				panic!("expected the newest copy to open");
			};
			assert_eq!(plan.order[0].1, Where::Bucket("r2".into()));
			let stuck = fixture.dir.join(".main.keptino");
			fs::create_dir(&stuck).unwrap();
			fs::write(stuck.join("x"), b"x").unwrap();
			for index in [0, 1] {
				let Err(Refusal::Message(err)) = install(&fixture.dir, "main", &plan, index, None)
				else {
					panic!("expected a refusal");
				};
				assert!(err.contains("Nothing was changed"), "{err}");
				assert!(!fixture.dir.join("main.keptino").exists());
			}
		}

		#[test]
		fn setting_aside_never_writes_over_another_copy_or_a_changed_local_file() {
			let fixture = Fixture::new("aside", &["r2"]);
			let db = vault(1);
			let ours = encode(&db);
			let theirs = encode(&vault(1));
			let waiting = encode(&db);
			let vault_file = fixture.dir.join("main.keptino");
			let aside = displaced_path(&fixture.dir, "main");

			// Another displaced copy waits: nothing changes.
			fs::write(&vault_file, &ours).unwrap();
			fs::write(&aside, &waiting).unwrap();
			let (err, changed) =
				replace_displacing(&fixture.dir, "main", &ours, &theirs, None).unwrap_err();
			assert!(err.contains("already waits") && !changed, "{err}");
			assert_eq!(fs::read(&vault_file).unwrap(), ours);
			assert_eq!(fs::read(&aside).unwrap(), waiting);

			// The same bytes waiting are left as they are, and the copy
			// opens.
			fs::write(&aside, &ours).unwrap();
			replace_displacing(&fixture.dir, "main", &ours, &theirs, None).unwrap();
			assert_eq!(fs::read(&vault_file).unwrap(), theirs);
			assert_eq!(fs::read(&aside).unwrap(), ours);
			fs::remove_file(&aside).unwrap();

			// The local file changed meanwhile: nothing replaced, nothing
			// left aside.
			fs::write(&vault_file, &waiting).unwrap();
			let (err, changed) =
				replace_displacing(&fixture.dir, "main", &ours, &theirs, None).unwrap_err();
			assert!(err.contains("changed while") && !changed, "{err}");
			assert_eq!(fs::read(&vault_file).unwrap(), waiting);
			assert!(fs::symlink_metadata(&aside).is_err());

			// Something other than a file at the displaced copy's name.
			fs::write(&vault_file, &ours).unwrap();
			fs::create_dir(&aside).unwrap();
			assert!(replace_displacing(&fixture.dir, "main", &ours, &theirs, None).is_err());
			assert_eq!(fs::read(&vault_file).unwrap(), ours);
			fs::remove_dir(&aside).unwrap();

			// The replacement fails: the local file stays, and so does no
			// displaced copy.
			let stuck = fixture.dir.join(".main.keptino");
			fs::create_dir(&stuck).unwrap();
			fs::write(stuck.join("x"), b"x").unwrap();
			let (err, changed) =
				replace_displacing(&fixture.dir, "main", &ours, &theirs, None).unwrap_err();
			assert!(err.contains("could not be kept") && !changed, "{err}");
			assert_eq!(fs::read(&vault_file).unwrap(), ours);
			assert!(fs::symlink_metadata(&aside).is_err());
		}

		#[test]
		fn a_displaced_copy_is_kept_as_a_new_vault_only_under_an_unused_name() {
			let fixture = Fixture::new("keep", &["r2"]);
			let db = vault(1);
			let ours = encode(&db);
			let dir = &fixture.dir;
			let aside = displaced_path(dir, "main");
			fs::write(&aside, &ours).unwrap();
			let shown = sync::digest(&ours);
			let keep = |name: &str| keep_displaced_in(dir, "main", shown, name);

			// Names a vault used here, or this one's: refused, nothing written.
			assert!(keep("main").is_err());
			assert!(keep("").is_err());
			assert!(keep("a/b").is_err());
			for file in [
				"used.keptino",
				"gen.keptino.2",
				"floor.revision",
				"switches.storage",
				"lines.verified",
				"aside.keptino.displaced",
			] {
				fs::write(dir.join(file), b"").unwrap();
				let name = file.split('.').next().unwrap();
				let err = keep(name).unwrap_err();
				assert!(err.contains(file), "{err}");
			}
			assert_eq!(fs::read(&aside).unwrap(), ours);

			// Another copy than the one shown: refused.
			assert!(keep_displaced_in(dir, "main", [9; 32], "kept").is_err());
			assert!(fs::symlink_metadata(dir.join("kept.storage")).is_err());

			// Interrupted after the switches: the displaced copy stays.
			let stuck = dir.join(".stuck.keptino");
			fs::create_dir(&stuck).unwrap();
			fs::write(stuck.join("x"), b"x").unwrap();
			assert!(keep("stuck").is_err());
			assert_eq!(fs::read(&aside).unwrap(), ours);
			assert!(fs::symlink_metadata(dir.join("stuck.keptino")).is_err());

			// Kept: every bucket off for the new name, no floor, the same
			// bytes, and the displaced copy gone. `main` is untouched.
			keep("kept").unwrap();
			assert_eq!(fs::read(dir.join("kept.keptino")).unwrap(), ours);
			let switches = profiles::switches(dir, "kept").unwrap();
			assert!(switches.explicit && switches.on.is_empty());
			assert!(fs::symlink_metadata(dir.join("kept.revision")).is_err());
			assert!(fs::symlink_metadata(&aside).is_err());
			assert_eq!(profiles::switches(dir, "main").unwrap().on, ["r2"]);
			let gathered = block_on(buckets::gather(dir, "kept", &fixture.connect));
			assert!(gathered.buckets.is_empty());
		}

		#[test]
		fn only_the_displaced_copy_shown_is_discarded() {
			let fixture = Fixture::new("discard", &["r2"]);
			let ours = encode(&vault(1));
			let aside = displaced_path(&fixture.dir, "main");
			fs::write(&aside, &ours).unwrap();
			assert!(discard_displaced_in(&fixture.dir, "main", [9; 32]).is_err());
			assert_eq!(fs::read(&aside).unwrap(), ours);
			discard_displaced_in(&fixture.dir, "main", sync::digest(&ours)).unwrap();
			assert!(fs::symlink_metadata(&aside).is_err());
			assert!(discard_displaced_in(&fixture.dir, "main", sync::digest(&ours)).is_err());
		}

		#[test]
		fn beside_another_vault_the_ranked_copy_is_offered_first_and_chosen_sets_this_devices_aside()
		 {
			let fixture = Fixture::new("ranked-stranger", &["backblaze", "r2"]);
			let db = vault(1);
			let base = encode(&db);
			let ours = encode(&db);
			fixture.verified("backblaze", &base);
			let elsewhere = vault(1);
			encode(&elsewhere);
			encode(&elsewhere);
			let theirs = encode(&elsewhere);
			fixture.put("backblaze", &theirs);
			// Another vault at this one's floor or above, so it could open.
			let foreign = vault(2);
			encode(&foreign);
			let stranger = encode(&foreign);
			fixture.put("r2", &stranger);
			let (reason, copies) = picks(
				fixture
					.plan(Some(&ours), revision(&ours), None)
					.err()
					.unwrap(),
			);
			assert_eq!(reason, DIFFERENT_VAULT_HELP);
			assert_eq!(
				copies,
				[
					(
						Pick::Profile("backblaze".into(), sync::digest(&theirs)),
						false
					),
					(Pick::Profile("r2".into(), sync::digest(&stranger)), true)
				]
			);
			let pick = Pick::Profile("backblaze".into(), sync::digest(&theirs));
			let Ok(plan) = fixture.plan(Some(&ours), revision(&ours), Some(&pick)) else {
				panic!("expected a plan");
			};
			let (aside, _) = plan.ranked.as_ref().unwrap().displace.as_ref().unwrap();
			assert_eq!(aside.as_slice(), &ours[..]);
			// With another displaced copy waiting, that pick changes nothing
			// and asks again, with consent bound to this device's copy.
			let local = (
				Arc::new(ours.clone()),
				Summary::of(
					&ours,
					&Envelope::parse(&ours, KdfParams::BUILD_DEFAULT).unwrap(),
				),
			);
			fs::write(fixture.dir.join("main.keptino"), &ours).unwrap();
			fs::write(displaced_path(&fixture.dir, "main"), &base).unwrap();
			let Err(refusal) = install(&fixture.dir, "main", &plan, 0, Some(&local)) else {
				panic!("expected a choice");
			};
			assert_eq!(
				picks(refusal).1,
				[
					(Pick::Local(sync::digest(&ours)), false),
					(
						Pick::Replacing {
							profile: "backblaze".into(),
							digest: sync::digest(&theirs),
							local: sync::digest(&ours),
						},
						false
					)
				]
			);
			assert_eq!(fs::read(fixture.dir.join("main.keptino")).unwrap(), ours);
			// The stranger chosen instead: nothing is set aside, as before.
			let pick = Pick::Profile("r2".into(), sync::digest(&stranger));
			let Ok(plan) = fixture.plan(Some(&ours), revision(&ours), Some(&pick)) else {
				panic!("expected a plan");
			};
			assert!(plan.ranked.is_none());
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
				..Lineage::default()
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
