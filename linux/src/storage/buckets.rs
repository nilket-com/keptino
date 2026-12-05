//! Sync with the switched-on buckets of one vault (ADR 0088): the fetches,
//! uploads and files around the rules in `libkeptino::sync`.

use super::{
	keys::RekeyMarker,
	persistence,
	profiles::{self, Switches},
	remote::{Fetched, Remote, UploadError},
};
use iced::futures::future::join_all;
use libkeptino::{
	crypto::SALT_SIZE,
	format::{Envelope, KdfParams, MAX_FILE_BYTES},
	sync::{self, Bucket, Digest, Found, History, State, Summary, Verified, Write},
};
use std::{
	collections::BTreeMap,
	path::{Path, PathBuf},
	sync::{Arc, Mutex},
};

/// A bucket's store: a provider's, or one in memory for tests.
#[derive(Clone)]
pub(super) enum Store {
	Remote(Remote),
	#[cfg(test)]
	Memory(Arc<memory::Bucket>),
}

impl Store {
	fn is_current(&self, dir: &Path) -> bool {
		match self {
			Self::Remote(remote) => remote.is_current(dir),
			#[cfg(test)]
			Self::Memory(_) => true,
		}
	}

	pub(super) fn connect(dir: &Path, profile: &str) -> Result<Self, String> {
		Remote::connect(dir, profile).map(Self::Remote)
	}

	fn provider(&self) -> &'static str {
		match self {
			Self::Remote(remote) => remote.provider().name(),
			#[cfg(test)]
			Self::Memory(_) => "memory",
		}
	}

	async fn fetch(&self, dir: &Path, db_name: &str) -> Result<Fetched, String> {
		match self {
			Self::Remote(remote) => remote.fetch(dir, db_name).await,
			#[cfg(test)]
			Self::Memory(bucket) => bucket.fetch(),
		}
	}

	async fn upload(
		&self,
		dir: &Path,
		db_name: &str,
		bytes: &[u8],
		fetched: &Fetched,
	) -> Result<(), UploadError> {
		let precondition = fetched.precondition().map_err(UploadError::Failed)?;
		match self {
			Self::Remote(remote) => remote.upload(dir, db_name, bytes, precondition).await,
			#[cfg(test)]
			Self::Memory(bucket) => bucket.upload(bytes, precondition),
		}
	}
}

/// How a session reaches a profile's store.
pub(super) type Connect = Arc<dyn Fn(&Path, &str) -> Result<Store, String> + Send + Sync>;

pub(super) fn remote_connect() -> Connect {
	Arc::new(Store::connect)
}

/// What one fetch of a bucket found. An object keeps its bytes, so the
/// copy that opens is exactly the one the decision was made on.
#[derive(Clone)]
pub(super) enum Fetch {
	Unreachable(String),
	Absent,
	/// An object that is not a readable vault.
	Unreadable,
	Object {
		bytes: Arc<Vec<u8>>,
		summary: Summary,
	},
}

impl Fetch {
	fn of(result: Result<Fetched, String>) -> Self {
		match result {
			Err(err) => Self::Unreachable(err),
			Ok(Fetched { bytes: None, .. }) => Self::Absent,
			Ok(Fetched {
				bytes: Some(bytes), ..
			}) => Self::object(bytes),
		}
	}

	fn object(bytes: Vec<u8>) -> Self {
		match Envelope::parse(&bytes, KdfParams::BUILD_DEFAULT) {
			Ok(envelope) => Self::Object {
				summary: Summary::of(&bytes, &envelope),
				bytes: Arc::new(bytes),
			},
			Err(_) => Self::Unreadable,
		}
	}

	/// The core's view of it. An unreadable object stays out of the
	/// decision; the head shows it as a conflict.
	pub(super) fn found(&self) -> Option<Found> {
		match self {
			Self::Unreachable(_) => Some(Found::Unreachable),
			Self::Absent => Some(Found::Absent),
			Self::Unreadable => None,
			Self::Object { summary, .. } => Some(Found::Object(*summary)),
		}
	}

	pub(super) fn summary(&self) -> Option<Summary> {
		match self {
			Self::Object { summary, .. } => Some(*summary),
			_ => None,
		}
	}

	pub(super) fn bytes(&self) -> Option<Arc<Vec<u8>>> {
		match self {
			Self::Object { bytes, .. } => Some(Arc::clone(bytes)),
			_ => None,
		}
	}

	fn protection_differs(&self, ours: &Envelope) -> bool {
		match self {
			Self::Object { summary, bytes } => {
				summary.salt != ours.salt
					|| Envelope::parse(bytes, KdfParams::BUILD_DEFAULT)
						.is_ok_and(|found| !same_protection(ours, &found))
			}
			_ => false,
		}
	}
}

/// Where one profile stands for the open vault, as the panel shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Status {
	Off,
	/// Holds the copy this session opened or saved, at this revision.
	Synced(Option<u64>),
	Behind,
	Pending(String),
	/// Holds a copy other than the one last verified there, or something
	/// that is not a vault.
	Conflict(Option<Other>),
	OtherVault(Option<Other>),
	MergeHeld(Option<Other>, String),
	/// Held a copy verified here and now holds nothing for this vault: the
	/// revision of that copy, when this device still holds it (ADR 0091).
	Missing(Option<u64>),
}

/// The copy a bucket holds in place of this session's: its revision, when
/// it was saved, and its digest, which a choice to open it is bound to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Other {
	pub revision: Option<u64>,
	pub modified: u64,
	pub digest: Digest,
}

/// What `store` holds for the vault now, by digest: checked before a copy
/// that opened from it at unlock is kept here (ADR 0092). `None` is no
/// readable vault.
pub(super) async fn digest_now(
	store: &Store,
	dir: &Path,
	db_name: &str,
) -> Result<Option<Digest>, String> {
	let fetched = store.fetch(dir, db_name).await?;
	Ok(Fetch::of(Ok(fetched)).summary().map(|copy| copy.digest))
}

/// A password change this device made and has not uploaded everywhere:
/// the copy it replaced, and the salts the vault had before it (ADR 0088).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Lineage {
	pub predecessor: Option<Digest>,
	pub earlier_salts: Vec<[u8; SALT_SIZE]>,
	pub merge_inputs: Vec<Digest>,
	pub merge_salts: Vec<[u8; SALT_SIZE]>,
	pub guard: bool,
	pub merge_predecessors: BTreeMap<String, (Digest, [u8; SALT_SIZE])>,
}

impl Lineage {
	pub(super) fn of(marker: Option<&RekeyMarker>) -> Self {
		marker.map_or_else(Self::default, |marker| Self {
			predecessor: marker.predecessor.map(|hash| *hash.as_bytes()),
			earlier_salts: marker.earlier_salts.clone(),
			merge_inputs: marker.merge_inputs.clone(),
			merge_salts: marker.merge_salts.clone(),
			..Self::default()
		})
	}

	/// Whether `found`, under another salt than `ours`, is another vault:
	/// anything but this vault from before a pending password change. The
	/// core lets a bucket's last verified copy count as that, whatever its
	/// salt; a copy last verified before the operator opened another vault
	/// here is not, so the head checks the salt before any write.
	pub(super) fn foreign(&self, found: Option<&Summary>, ours: Option<&Summary>) -> bool {
		match (found, ours) {
			(Some(found), Some(ours)) => {
				found.salt != ours.salt
					&& !self.authorized(found.digest)
					&& (self.guard || !self.earlier_salts.contains(&found.salt))
			}
			_ => false,
		}
	}

	pub(super) fn history(&self, floor: Option<u64>) -> History<'_> {
		History {
			predecessor: self.predecessor.filter(|_| !self.guard),
			merge_inputs: &self.merge_inputs,
			floor,
		}
	}

	pub(super) fn has_merge_evidence(&self) -> bool {
		self.guard || !self.merge_salts.is_empty()
	}

	fn authorized(&self, digest: Digest) -> bool {
		!self.guard && self.predecessor == Some(digest) || self.merge_inputs.contains(&digest)
	}

	pub(super) fn scoped_predecessor(&self, profile: &str, copy: &Summary) -> bool {
		self.merge_predecessors.get(profile) == Some(&(copy.digest, copy.salt))
	}

	pub(super) fn hold_line(&self, verified: Verified, digest: Digest) -> Option<Verified> {
		if self.guard && matches!(verified, Verified::Object(_)) {
			None
		} else {
			sync::hold_line(verified, digest)
		}
	}

	fn for_bucket(&self, profile: &str, found: &Fetch) -> std::borrow::Cow<'_, Self> {
		if let Some(copy) = found
			.summary()
			.filter(|copy| self.scoped_predecessor(profile, copy))
		{
			let mut lineage = self.clone();
			lineage.merge_inputs.push(copy.digest);
			std::borrow::Cow::Owned(lineage)
		} else {
			std::borrow::Cow::Borrowed(self)
		}
	}

	pub(super) fn held_protection(&self, found: &Fetch, ours: Option<&Envelope>) -> Option<State> {
		let copy = found.summary()?;
		let ours = ours?;
		if !self.guard && !self.merge_salts.contains(&copy.salt)
			|| self.authorized(copy.digest)
			|| !found.protection_differs(ours)
		{
			return None;
		}
		Some(if copy.salt == ours.salt {
			State::Conflict
		} else {
			State::OtherVault
		})
	}
}

impl Status {
	/// A bucket held back at a save or a switch: `before_upload` does not
	/// compare salts, so a conflict with a copy under another salt is
	/// another vault, which is never offered for replacing.
	fn held(state: State, fetch: &Fetch, ours: Option<&Summary>) -> Self {
		let foreign = match (fetch.summary(), ours) {
			(Some(found), Some(ours)) => found.salt != ours.salt,
			_ => false,
		};
		match state {
			State::Conflict if foreign => Self::of(State::OtherVault, fetch),
			state => Self::of(state, fetch),
		}
	}

	fn of(state: State, fetch: &Fetch) -> Self {
		let other = fetch.summary().map(|copy| Other {
			revision: copy.revision,
			modified: copy.modified,
			digest: copy.digest,
		});
		match state {
			State::Synced => Self::Synced(other.and_then(|copy| copy.revision)),
			State::Behind => Self::Behind,
			State::Pending => Self::Pending(match fetch {
				Fetch::Unreachable(reason) => reason.clone(),
				_ => "Not reached yet.".into(),
			}),
			State::Conflict => Self::Conflict(other),
			State::OtherVault => Self::OtherVault(other),
			State::Missing => Self::Missing(None),
		}
	}
}

/// The status of a bucket that lost the copy verified there (ADR 0091). It
/// names that copy's revision only when this device still holds the same
/// bytes, in the vault file or one of its generations.
fn missing(dir: &Path, db_name: &str, seen: Verified) -> Status {
	let Verified::Object(digest) = seen else {
		return Status::Missing(None);
	};
	let file = dir.join(format!("{db_name}.keptino"));
	let revision = std::iter::once(file.clone())
		.chain((1..=persistence::GENERATIONS).map(|n| persistence::generation_path(&file, n)))
		// Regular files within the vault budget only, never read past it.
		.filter(|path| {
			std::fs::metadata(path)
				.is_ok_and(|meta| meta.is_file() && meta.len() <= MAX_FILE_BYTES as u64)
		})
		.filter_map(|path| persistence::read_repairable(&path).ok())
		.filter(|bytes| bytes.len() <= MAX_FILE_BYTES)
		.find(|bytes| sync::digest(bytes) == digest)
		.and_then(|bytes| {
			Envelope::parse(&bytes, KdfParams::BUILD_DEFAULT)
				.ok()
				.and_then(|envelope| envelope.revision)
		});
	Status::Missing(revision)
}

/// One profile's row in the Storage panel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Row {
	pub profile: String,
	pub provider: Option<&'static str>,
	pub on: bool,
	pub status: Status,
	/// Whether the panel offers to replace the bucket's copy with this
	/// device's: see `Session::replaceable`.
	pub replaceable: bool,
	pub merge_copy: Option<Digest>,
}

/// Every switched-on bucket of a vault, fetched at once for an unlock.
pub(super) struct Gathered {
	pub switches: Switches,
	pub verified: BTreeMap<String, Verified>,
	pub buckets: Vec<(String, Result<Store, String>, Fetch)>,
	/// Why sync is paused for the vault: its switches or its verified lines
	/// do not read. No bucket is then fetched.
	pub paused: Option<String>,
}

impl Gathered {
	/// The buckets the core decides on, with each one's index in
	/// `buckets`. An unreadable object is left out.
	pub(super) fn inputs(&self) -> (Vec<Bucket>, Vec<usize>) {
		self.buckets
			.iter()
			.enumerate()
			.filter_map(|(index, (name, _, fetch))| {
				let verified = self.switches.verified(&self.verified, name);
				Some((
					Bucket {
						verified,
						found: fetch.found()?,
					},
					index,
				))
			})
			.unzip()
	}
}

pub(super) async fn gather(dir: &Path, db_name: &str, connect: &Connect) -> Gathered {
	let read = profiles::switches(dir, db_name)
		.and_then(|switches| Ok((switches, profiles::verified(dir, db_name)?)));
	let (switches, verified, paused) = match read {
		Ok((switches, verified)) => (switches, verified, None),
		Err(err) => (
			Switches {
				on: Vec::new(),
				explicit: true,
			},
			BTreeMap::new(),
			Some(err),
		),
	};
	let fetches = switches.on.clone().into_iter().map(|name| {
		let store = connect(dir, &name);
		async move {
			let fetch = match &store {
				Ok(store) => Fetch::of(store.fetch(dir, db_name).await),
				Err(err) => Fetch::Unreachable(err.clone()),
			};
			(name, store, fetch)
		}
	});
	Gathered {
		buckets: join_all(fetches).await,
		switches,
		verified,
		paused,
	}
}

/// The sync side of an open vault: the stores reached, where each bucket
/// stands, and what a save or a switch needs.
pub(super) struct Session {
	dir: PathBuf,
	db_name: String,
	connect: Connect,
	stores: BTreeMap<String, Store>,
	status: BTreeMap<String, Status>,
	found: BTreeMap<String, Fetch>,
	/// Why uploads wait for the next unlock, if they do.
	pub paused: Option<String>,
	/// The bytes this session opened or last saved, and their summary.
	pub base: Option<(Arc<Vec<u8>>, Summary)>,
	pub evidence_write_failed: bool,
	/// The copy in each bucket the operator confirmed replacing in this
	/// session: the one write over a copy not behind this session's.
	replaced: BTreeMap<String, Digest>,
	switch_changes: BTreeMap<String, u64>,
}

impl Session {
	pub(super) fn new(
		dir: PathBuf,
		db_name: &str,
		connect: Connect,
		gathered: Gathered,
		states: &BTreeMap<String, State>,
	) -> Self {
		let mut session = Self {
			dir,
			db_name: db_name.to_owned(),
			connect,
			stores: BTreeMap::new(),
			status: BTreeMap::new(),
			found: BTreeMap::new(),
			paused: gathered.paused,
			base: None,
			evidence_write_failed: false,
			replaced: BTreeMap::new(),
			switch_changes: BTreeMap::new(),
		};
		let verified = profiles::verified(&session.dir, db_name).unwrap_or_default();
		for (name, store, fetch) in gathered.buckets {
			let status = match (&fetch, states.get(&name)) {
				(Fetch::Unreadable, _) => Status::Conflict(None),
				(_, Some(State::Missing)) => missing(
					&session.dir,
					db_name,
					verified.get(&name).copied().unwrap_or(Verified::Never),
				),
				(_, Some(state)) => Status::of(*state, &fetch),
				(_, None) => Status::Pending("Not reached yet.".into()),
			};
			session.status.insert(name.clone(), status);
			if let Ok(store) = store {
				session.stores.insert(name.clone(), store);
			}
			session.found.insert(name, fetch);
		}
		session
	}

	/// The session of a vault just created in the device default's bucket.
	pub(super) fn created(
		dir: PathBuf,
		db_name: &str,
		connect: Connect,
		profile: &str,
		store: Store,
		bytes: Arc<Vec<u8>>,
	) -> Self {
		let mut session = Self {
			dir,
			db_name: db_name.to_owned(),
			connect,
			stores: BTreeMap::new(),
			status: BTreeMap::new(),
			found: BTreeMap::new(),
			paused: None,
			base: None,
			evidence_write_failed: false,
			replaced: BTreeMap::new(),
			switch_changes: BTreeMap::new(),
		};
		session.set_base(Arc::clone(&bytes));
		let revision = session
			.base
			.as_ref()
			.and_then(|(_, summary)| summary.revision);
		session.stores.insert(profile.to_owned(), store);
		session
			.status
			.insert(profile.to_owned(), Status::Synced(revision));
		session
			.found
			.insert(profile.to_owned(), Fetch::object((*bytes).clone()));
		session
	}

	/// A session over memory buckets, for tests of saves and switches.
	#[cfg(test)]
	pub(super) fn for_dir(dir: &Path, db_name: &str, connect: Connect) -> Self {
		Self {
			dir: dir.to_owned(),
			db_name: db_name.to_owned(),
			connect,
			stores: BTreeMap::new(),
			status: BTreeMap::new(),
			found: BTreeMap::new(),
			paused: None,
			base: None,
			evidence_write_failed: false,
			replaced: BTreeMap::new(),
			switch_changes: BTreeMap::new(),
		}
	}

	/// Sets where a profile stands and, for a conflict, what its bucket
	/// was found holding: for tests of the panel.
	#[cfg(test)]
	pub(super) fn set_status(&mut self, profile: &str, status: Status, found: Option<Vec<u8>>) {
		self.status.insert(profile.to_owned(), status);
		if let Some(bytes) = found {
			self.found.insert(profile.to_owned(), Fetch::object(bytes));
		}
	}

	/// The directory and vault name this session syncs.
	pub(super) fn place(&self) -> (PathBuf, String) {
		(self.dir.clone(), self.db_name.clone())
	}

	/// A session that syncs with nothing, for tests of the editor.
	#[cfg(test)]
	pub(super) fn detached() -> Self {
		Self {
			dir: PathBuf::from("/nonexistent"),
			db_name: String::new(),
			connect: Arc::new(|_: &Path, _: &str| Err("Test session".to_owned())),
			stores: BTreeMap::new(),
			status: BTreeMap::new(),
			found: BTreeMap::new(),
			paused: Some("Test session".into()),
			base: None,
			evidence_write_failed: false,
			replaced: BTreeMap::new(),
			switch_changes: BTreeMap::new(),
		}
	}

	/// The panel's rows: every profile on this device, and any switched on
	/// without a credential.
	pub(super) fn rows(&self) -> Vec<Row> {
		let switches = profiles::switches(&self.dir, &self.db_name);
		let on = switches.as_ref().map(|s| s.on.clone()).unwrap_or_default();
		let mut names = profiles::list(&self.dir);
		let ours = self.base_envelope();
		for name in &on {
			if !names.contains(name) {
				names.push(name.clone());
			}
		}
		names
			.into_iter()
			.map(|profile| {
				let on = on.contains(&profile);
				let status = if !on {
					Status::Off
				} else if let Err(err) = &switches {
					Status::Pending(err.clone())
				} else {
					self.status
						.get(&profile)
						.cloned()
						.unwrap_or_else(|| Status::Pending("Not reached yet.".into()))
				};
				Row {
					provider: self.stores.get(&profile).map(Store::provider),
					replaceable: on && self.replaceable(&profile),
					merge_copy: ours
						.as_ref()
						.and_then(|ours| self.other_protection(&profile, ours)),
					profile,
					on,
					status,
				}
			})
			.collect()
	}

	fn base_envelope(&self) -> Option<Envelope> {
		Envelope::parse(&self.base.as_ref()?.0, KdfParams::BUILD_DEFAULT).ok()
	}

	pub(super) fn merge_guards(&self, profile: &str, lineage: &Lineage) -> bool {
		self.found.get(profile).is_some_and(|found| {
			lineage
				.for_bucket(profile, found)
				.held_protection(found, self.base_envelope().as_ref())
				.is_some()
		})
	}

	fn other_protection(&self, profile: &str, ours: &Envelope) -> Option<Digest> {
		let found = self.found.get(profile)?;
		found
			.protection_differs(ours)
			.then(|| found.summary().expect("vault object").digest)
	}

	pub(super) fn merge_bytes(&self, profile: &str, shown: Digest) -> Option<Arc<Vec<u8>>> {
		if self.other_protection(profile, &self.base_envelope()?)? != shown {
			return None;
		}
		self.found.get(profile)?.bytes()
	}

	pub(super) fn merged_buckets(
		&self,
		inputs: &[Digest],
	) -> Result<Vec<(String, Digest)>, String> {
		Ok(profiles::switches(&self.dir, &self.db_name)?
			.on
			.into_iter()
			.filter_map(|name| {
				let digest = self.found_digest(&name)?;
				inputs.contains(&digest).then_some((name, digest))
			})
			.collect())
	}

	pub(super) fn protection_merged(&mut self, lineage: &Lineage, changed: bool) {
		let ours = self.base_envelope();
		if changed {
			self.replaced.clear();
		}
		for (profile, fetch) in &self.found {
			let Some(copy) = fetch.summary() else {
				continue;
			};
			let lineage = lineage.for_bucket(profile, fetch);
			let status = if lineage.merge_inputs.contains(&copy.digest) {
				Status::Behind
			} else if let Some(state) = lineage.held_protection(fetch, ours.as_ref()) {
				Status::of(state, fetch)
			} else if self
				.base
				.as_ref()
				.is_some_and(|(_, ours)| lineage.foreign(Some(&copy), Some(ours)))
			{
				Status::of(State::OtherVault, fetch)
			} else {
				continue;
			};
			self.status.insert(profile.clone(), status);
		}
	}

	/// Whether a bucket's copy may be replaced with this session's: only a
	/// conflicting copy of this vault, under the same salt, at another
	/// revision. The same revision with other bytes is two saves from one
	/// base, and another salt is another vault; both are resolved by
	/// opening a copy, never by writing over it (ADR 0088).
	pub(super) fn replaceable(&self, profile: &str) -> bool {
		let found = self.found.get(profile).and_then(Fetch::summary);
		match (self.status.get(profile), found, &self.base) {
			(
				Some(Status::Conflict(Some(_)) | Status::MergeHeld(Some(_), _)),
				Some(found),
				Some((_, base)),
			) => found.salt == base.salt && found.revision != base.revision,
			_ => false,
		}
	}

	/// The copy a bucket holds in place of this session's, for Replace.
	pub(super) fn found_digest(&self, profile: &str) -> Option<Digest> {
		self.found.get(profile)?.summary().map(|copy| copy.digest)
	}

	/// The copy this session now holds, after a save that stayed local.
	pub(super) fn set_base(&mut self, bytes: Arc<Vec<u8>>) {
		if let Ok(envelope) = Envelope::parse(&bytes, KdfParams::BUILD_DEFAULT) {
			let summary = Summary::of(&bytes, &envelope);
			self.base = Some((bytes, summary));
		}
	}

	pub(super) fn note_switch(&mut self, profile: &str) {
		*self.switch_changes.entry(profile.to_owned()).or_default() += 1;
	}

	pub(super) fn mark_merge_holds(&mut self, failures: BTreeMap<String, MergeFailure>) {
		for (name, failure) in failures {
			let copy = self
				.found
				.get(&name)
				.and_then(Fetch::summary)
				.filter(|_| failure.authenticated)
				.map(other);
			self.status
				.insert(name, Status::MergeHeld(copy, failure.reason));
		}
	}
}

/// Recheck every selected bucket in one attempt while merge evidence stands.
pub(super) fn settle_evidence(session: &Session) -> impl std::future::Future<Output = ()> + use<> {
	let (dir, name) = session.place();
	let connect = Arc::clone(&session.connect);
	let base = session
		.base
		.clone()
		.filter(|_| session.paused.is_none() && !session.evidence_write_failed);
	async move {
		let Some((bytes, copy)) = base else { return };
		if !persistence::has_merge_evidence(&dir, &name, copy) {
			return;
		}
		let Ok(switches) = profiles::switches(&dir, &name) else {
			return;
		};
		let eligible = || {
			profiles::verified(&dir, &name)
				.is_ok_and(|lines| lines.keys().all(|profile| switches.on.contains(profile)))
		};
		if switches.on.is_empty() || !eligible() {
			return;
		}
		let selection_current = || profiles::switches(&dir, &name).is_ok_and(|now| now == switches);
		let mut checked = Vec::with_capacity(switches.on.len());
		for profile in &switches.on {
			if !selection_current() {
				return;
			}
			let Ok(store) = connect(&dir, profile) else {
				return;
			};
			if !store
				.fetch(&dir, &name)
				.await
				.is_ok_and(|found| found.bytes.as_deref() == Some(&bytes[..]))
			{
				return;
			}
			checked.push(store);
		}
		if let Ok(_writes) = persistence::local_writes(&dir)
			&& selection_current()
			&& eligible()
			&& checked.iter().all(|store| store.is_current(&dir))
		{
			persistence::retire_merge_evidence(&dir, &name, copy, &bytes, &switches.on);
		}
	}
}

/// Only an authenticated held copy may still be opened or explicitly replaced.
pub(super) struct MergeFailure {
	pub reason: String,
	pub authenticated: bool,
}

fn other(summary: Summary) -> Other {
	Other {
		revision: summary.revision,
		modified: summary.modified,
		digest: summary.digest,
	}
}

/// What one bucket's part of a save came to.
#[derive(Clone)]
enum Outcome {
	Written,
	Held(Status),
	/// Holds another side of this vault, not behind this save: held, and
	/// its line cleared so no later save takes it for behind.
	/// Another side of the vault: held, with the line to record so no save
	/// takes it for behind (`sync::hold_line`).
	Diverged(Status, Option<Verified>),
	/// Switched off before its request went out.
	Skipped,
}

/// What a save did across the buckets, for the status line.
pub(super) struct Report {
	pub synced: Vec<String>,
	pub problems: Vec<(String, Status)>,
	/// No bucket holds a copy from before the save that this device
	/// verified there, so a pending rekey is finished.
	pub settled: bool,
}

impl Report {
	pub(super) fn message(&self, paused: Option<&str>) -> String {
		self.message_with_saved_line(paused, "Saved.")
	}

	pub(super) fn history_save_message(&self) -> String {
		if self.problems.is_empty() {
			self.message(None)
		} else {
			self.message_with_saved_line(None, "Saved locally.")
		}
	}

	fn message_with_saved_line(&self, paused: Option<&str>, saved: &str) -> String {
		if let Some(reason) = paused {
			return format!("Saved locally only. {reason}");
		}
		let mut parts = Vec::new();
		if self.synced.is_empty() && self.problems.is_empty() {
			return "Saved on this device. No bucket is switched on.".into();
		}
		if !self.synced.is_empty() {
			let names: Vec<String> = self
				.synced
				.iter()
				.map(|name| profiles::shown(name))
				.collect();
			parts.push(format!("Synced to {}", list(&names)));
		}
		for (name, status) in &self.problems {
			let name = profiles::shown(name);
			parts.push(match status {
				Status::Pending(reason) => format!("{name} pending: {reason}"),
				Status::OtherVault(_) => format!("{name} holds another vault"),
				Status::Missing(_) => format!("{name} no longer holds this vault"),
				Status::MergeHeld(_, reason) => format!("{name} held: {reason}"),
				_ => format!("{name} holds a copy not synced here"),
			});
		}
		format!("{saved} {}.", parts.join("; "))
	}
}

fn list(names: &[String]) -> String {
	match names {
		[] => String::new(),
		[one] => one.clone(),
		[rest @ .., last] => format!("{} and {last}", rest.join(", ")),
	}
}

/// An encrypted snapshot of the objects a save may use. A batch has no vault key.
pub(super) struct SaveBatch {
	dir: PathBuf,
	db_name: String,
	probes: Vec<Probe>,
	problems: Vec<(String, Status)>,
	verified: BTreeMap<String, Verified>,
}

struct Probe {
	name: String,
	store: Store,
	switch_change: u64,
	fetched: Fetched,
	fetch: Fetch,
	action: SaveAction,
}

enum SaveAction {
	Upload,
	Merge,
	Held(Outcome),
}

impl SaveBatch {
	fn current(&self, sync: &Arc<Mutex<Session>>, probe: &Probe) -> bool {
		let session = sync.lock().unwrap_or_else(|e| e.into_inner());
		session
			.switch_changes
			.get(&probe.name)
			.copied()
			.unwrap_or_default()
			== probe.switch_change
			&& profiles::switches(&self.dir, &self.db_name)
				.is_ok_and(|switches| switches.on.contains(&probe.name))
			&& probe.store.is_current(&self.dir)
	}

	pub(super) fn needs_merge(&self) -> bool {
		self.probes
			.iter()
			.any(|probe| matches!(probe.action, SaveAction::Merge))
	}

	pub(super) fn merge_names(&self) -> String {
		let names: Vec<_> = self
			.probes
			.iter()
			.filter(|probe| matches!(probe.action, SaveAction::Merge))
			.map(|probe| profiles::shown(&probe.name))
			.collect();
		list(&names)
	}

	pub(super) fn peers(
		&mut self,
		sync: &Arc<Mutex<Session>>,
	) -> Vec<(String, Arc<Vec<u8>>, Digest)> {
		let mut peers = Vec::new();
		for i in 0..self.probes.len() {
			let probe = &self.probes[i];
			if !matches!(probe.action, SaveAction::Merge) {
				continue;
			}
			if self.current(sync, probe) {
				let summary = probe.fetch.summary().expect("merge candidate");
				peers.push((
					probe.name.clone(),
					probe.fetch.bytes().expect("merge candidate"),
					summary.digest,
				));
			} else {
				self.probes[i].action = SaveAction::Held(Outcome::Skipped);
			}
		}
		peers
	}

	pub(super) fn accept_merge(&mut self, name: &str) {
		if let Some(probe) = self.probes.iter_mut().find(|probe| probe.name == name) {
			probe.action = SaveAction::Upload;
		}
	}

	pub(super) fn hold_merge(&mut self, name: &str, failure: MergeFailure) {
		if let Some(probe) = self.probes.iter_mut().find(|probe| probe.name == name) {
			let held = probe
				.fetch
				.summary()
				.filter(|_| failure.authenticated)
				.map(other);
			probe.action = SaveAction::Held(Outcome::Held(Status::MergeHeld(held, failure.reason)));
		}
	}

	pub(super) async fn upload(self, sync: &Arc<Mutex<Session>>, bytes: Arc<Vec<u8>>) -> Report {
		if self.probes.is_empty() && self.problems.iter().any(|(name, _)| name == "sync") {
			return Report {
				synced: Vec::new(),
				problems: self.problems,
				settled: false,
			};
		}
		let written = sync::digest(&bytes);
		let summary = Envelope::parse(&bytes, KdfParams::BUILD_DEFAULT)
			.ok()
			.map(|envelope| Summary::of(&bytes, &envelope));
		let mut jobs = Vec::new();
		for probe in &self.probes {
			let bytes = &bytes;
			let batch = &self;
			jobs.push(async move {
				let outcome = match &probe.action {
					SaveAction::Held(outcome) => outcome.clone(),
					SaveAction::Merge => Outcome::Held(Status::MergeHeld(
						probe.fetch.summary().map(other),
						"Save again to merge.".into(),
					)),
					SaveAction::Upload => batch.put(sync, probe, bytes, written).await,
				};
				(probe.name.clone(), Some(probe.fetch.clone()), outcome)
			});
		}
		let outcomes = join_all(jobs).await;
		let SaveBatch {
			dir,
			db_name,
			probes,
			mut problems,
			verified,
		} = self;
		let stores = probes.into_iter().map(|probe| (probe.name, probe.store));
		let mut synced = Vec::new();
		// Read again: a switch may have changed a line while the save ran. A
		// file damaged meanwhile is left as it is, and sync pauses.
		let local_lock = persistence::local_writes(&dir);
		let reread = match &local_lock {
			Ok(_) => profiles::verified(&dir, &db_name),
			Err(err) => Err(err.to_string()),
		};
		let readable = reread.is_ok();
		let mut lines = reread.as_ref().cloned().unwrap_or(verified);
		let mut session = sync.lock().unwrap_or_else(|e| e.into_inner());
		if let Err(err) = reread {
			session.paused = Some(err.clone());
			problems.push(("sync".into(), Status::Pending(err)));
		}
		session.stores.extend(stores);
		for (name, fetch, outcome) in outcomes {
			if let Some(fetch) = fetch {
				session.found.insert(name.clone(), fetch);
			}
			match outcome {
				Outcome::Written => {
					lines.insert(name.clone(), Verified::Object(written));
					if let Some(summary) = summary {
						session.found.insert(
							name.clone(),
							Fetch::Object {
								summary,
								bytes: Arc::clone(&bytes),
							},
						);
					}
					session.status.insert(
						name.clone(),
						Status::Synced(summary.and_then(|copy| copy.revision)),
					);
					synced.push(name);
				}
				Outcome::Held(status) => problems.push((name, status)),
				Outcome::Diverged(status, line) => {
					if let Some(line) = line {
						lines.insert(name.clone(), line);
					}
					problems.push((name, status));
				}
				Outcome::Skipped => {}
			}
		}
		for (name, status) in &problems {
			session.status.insert(name.clone(), status.clone());
		}
		let recorded = readable
			&& match profiles::write_verified(&dir, &db_name, &lines) {
				Ok(()) => true,
				Err(err) => {
					let err = format!("Cannot record what the buckets hold: {err}");
					crate::logger::error(&err);
					problems.push(("sync".into(), Status::Pending(err)));
					false
				}
			};
		if let Some(summary) = summary {
			session.base = Some((Arc::clone(&bytes), summary));
		}
		// A pending rekey is finished only when every switched-on bucket took
		// this save and that is on record, and no bucket, switched off
		// included, was last verified holding a copy from before: switched on
		// again, that one is caught up as the rekey's predecessor.
		let settled = problems.is_empty()
			&& recorded
			&& !lines
				.values()
				.any(|line| matches!(line, Verified::Object(digest) if *digest != written));
		Report {
			synced,
			problems,
			settled,
		}
	}

	async fn put(
		&self,
		sync: &Arc<Mutex<Session>>,
		probe: &Probe,
		bytes: &[u8],
		written: Digest,
	) -> Outcome {
		if !self.current(sync, probe) {
			return Outcome::Skipped;
		}
		if probe
			.fetch
			.summary()
			.is_some_and(|copy| copy.digest == written)
		{
			return Outcome::Written;
		}
		// The batch waited for every probe. Compare again next to any
		// unconditional PUT, including when the batch needed no merge.
		if !probe.fetched.conditional {
			let current = match probe.store.fetch(&self.dir, &self.db_name).await {
				Ok(current) => current,
				Err(err) => return Outcome::Held(Status::Pending(err)),
			};
			if current.bytes.as_deref().map(sync::digest)
				!= probe.fetched.bytes.as_deref().map(sync::digest)
			{
				return Outcome::Held(Status::Conflict(None));
			}
			if !self.current(sync, probe) {
				return Outcome::Skipped;
			}
		}
		match probe
			.store
			.upload(&self.dir, &self.db_name, bytes, &probe.fetched)
			.await
		{
			Ok(()) => Outcome::Written,
			Err(UploadError::Changed) => Outcome::Held(Status::Conflict(None)),
			Err(UploadError::Failed(err)) => Outcome::Held(Status::Pending(err)),
		}
	}
}

pub(super) fn same_protection(a: &Envelope, b: &Envelope) -> bool {
	a.salt == b.salt && a.kdf == b.kdf && a.slots == b.slots
}

/// Fetches every destination before an upload can go out. The fetch that
/// classifies an object is also the source of its eventual precondition.
pub(super) async fn probe_save(
	sync: &Arc<Mutex<Session>>,
	bytes: &[u8],
	lineage: &Lineage,
	merge: bool,
) -> SaveBatch {
	let (dir, db_name, connect, stores, replaced, switch_changes) = {
		let session = sync.lock().unwrap_or_else(|e| e.into_inner());
		let (dir, db_name) = session.place();
		(
			dir,
			db_name,
			Arc::clone(&session.connect),
			session.stores.clone(),
			session.replaced.clone(),
			session.switch_changes.clone(),
		)
	};
	let pending = profiles::switches(&dir, &db_name)
		.and_then(|switches| Ok((switches, profiles::verified(&dir, &db_name)?)));
	let (switches, verified) = match pending {
		Ok(value) => value,
		Err(err) => {
			sync.lock().unwrap_or_else(|e| e.into_inner()).paused = Some(err.clone());
			return SaveBatch {
				dir,
				db_name,
				probes: Vec::new(),
				problems: vec![("sync".into(), Status::Pending(err))],
				verified: BTreeMap::new(),
			};
		}
	};
	let ours = Envelope::parse(bytes, KdfParams::BUILD_DEFAULT).ok();
	let summary = ours.as_ref().map(|envelope| Summary::of(bytes, envelope));
	let written = sync::digest(bytes);
	let mut probes = Vec::new();
	let mut problems = Vec::new();
	let jobs = switches.on.iter().map(|name| {
		let store = stores
			.get(name)
			.cloned()
			.map_or_else(|| connect(&dir, name), Ok);
		let verified = switches.verified(&verified, name);
		let consent = replaced.get(name).copied();
		let switch_change = switch_changes.get(name).copied().unwrap_or_default();
		let (dir, db_name, ours) = (&dir, &db_name, &ours);
		async move {
			let store = store.map_err(Status::Pending)?;
			if !profiles::switches(dir, db_name).is_ok_and(|now| now.on.contains(name)) {
				return Ok(None);
			}
			let fetched = store.fetch(dir, db_name).await.map_err(Status::Pending)?;
			let fetch = Fetch::of(Ok(fetched.clone()));
			let lineage = lineage.for_bucket(name, &fetch);
			let eligible = merge
				&& matches!(&fetch, Fetch::Object { summary, bytes }
					if summary.digest != written && verified != Verified::Object(summary.digest)
						&& consent != Some(summary.digest)
					&& ours.as_ref().is_some_and(|ours| Envelope::parse(bytes, KdfParams::BUILD_DEFAULT)
						.is_ok_and(|envelope| same_protection(ours, &envelope))));
			let action = if let Some(state) = lineage.held_protection(&fetch, ours.as_ref()) {
				let line = fetch
					.summary()
					.and_then(|copy| lineage.hold_line(verified, copy.digest));
				SaveAction::Held(Outcome::Diverged(Status::of(state, &fetch), line))
			} else if eligible
				&& !fetch
					.summary()
					.is_some_and(|copy| lineage.merge_inputs.contains(&copy.digest))
			{
				SaveAction::Merge
			} else {
				classify_save(
					dir,
					db_name,
					&fetch,
					summary.as_ref(),
					verified,
					consent,
					&lineage,
					written,
				)
			};
			Ok(Some(Probe {
				name: name.clone(),
				store,
				switch_change,
				fetched,
				fetch,
				action,
			}))
		}
	});
	for (name, result) in switches.on.iter().zip(join_all(jobs).await) {
		match result {
			Ok(Some(probe)) => probes.push(probe),
			Ok(None) => {}
			Err(err) => problems.push((name.clone(), err)),
		}
	}
	SaveBatch {
		dir,
		db_name,
		probes,
		problems,
		verified,
	}
}

#[allow(clippy::too_many_arguments)]
fn classify_save(
	dir: &Path,
	db_name: &str,
	fetch: &Fetch,
	ours: Option<&Summary>,
	verified: Verified,
	replaced: Option<Digest>,
	lineage: &Lineage,
	written: Digest,
) -> SaveAction {
	let hold = |status| SaveAction::Held(Outcome::Held(status));
	let Some(found) = fetch.found() else {
		return hold(Status::Conflict(None));
	};
	if fetch.summary().is_some_and(|copy| copy.digest == written) {
		return SaveAction::Upload;
	}
	if lineage.foreign(fetch.summary().as_ref(), ours) {
		return hold(Status::of(State::OtherVault, fetch));
	}
	if let (Some(copy), Some(ours)) = (fetch.summary(), ours)
		&& sync::not_behind(&copy, ours)
		&& replaced != Some(copy.digest)
		&& !lineage.merge_inputs.contains(&copy.digest)
	{
		return SaveAction::Held(Outcome::Diverged(
			Status::of(State::Conflict, fetch),
			sync::hold_line(verified, copy.digest),
		));
	}
	let verified = match (replaced, fetch.summary()) {
		(Some(digest), Some(copy)) if digest == copy.digest => Verified::Object(digest),
		_ => verified,
	};
	match sync::before_upload(verified, &found, lineage.history(None)) {
		Write::Hold(State::Missing) => hold(missing(dir, db_name, verified)),
		Write::Hold(state) => hold(Status::held(state, fetch, ours)),
		Write::IfAbsent | Write::IfMatches(_) => SaveAction::Upload,
	}
}

#[cfg(test)]
pub(super) async fn save(
	sync: &Arc<Mutex<Session>>,
	bytes: Arc<Vec<u8>>,
	lineage: &Lineage,
) -> Report {
	probe_save(sync, &bytes, lineage, false)
		.await
		.upload(sync, bytes)
		.await
}

/// Switches a bucket on for the vault and checks it at once against the
/// copy this session holds (ADR 0088): the same bytes are verified, an
/// empty bucket is uploaded to and read back, a bucket left behind waits
/// for the next save, and anything else is a conflict.
pub(super) async fn switch_on(
	session: &Arc<Mutex<Session>>,
	name: &str,
	lineage: &Lineage,
) -> Result<(), String> {
	check(session, name, lineage, Check::SwitchOn, None)
		.await
		.map(|_| ())
}

/// Uploads this device's copy to a switched-on bucket that lost the copy
/// verified there, at the operator's request (ADR 0091). The bucket is
/// fetched again first. An object found there is never written over: it
/// is shown by the usual rules, as is one that a conditional upload finds
/// appeared after that fetch, which is fetched once more and never
/// uploaded to. Only a copy read back is recorded; a failure leaves the
/// bucket and its line as they were.
pub(super) async fn recover(
	session: &Arc<Mutex<Session>>,
	name: &str,
	lineage: &Lineage,
) -> Result<(), String> {
	if let After::Observe(observed) = check(session, name, lineage, Check::Recover, None).await? {
		check(session, name, lineage, Check::Observe, observed).await?;
	}
	Ok(())
}

/// What a recovery does after its upload.
enum After {
	Done,
	/// Another writer's object is there: shown from the fetch that found
	/// it, or from a new one after a conditional upload was refused.
	Observe(Option<Fetched>),
}

/// Why a bucket is checked against the copy this session holds.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Check {
	/// Switched on (ADR 0088): an empty bucket is uploaded to, and another
	/// side's line is cleared.
	SwitchOn,
	/// The operator's upload to a bucket that lost its verified copy (ADR
	/// 0091): treated as verified empty. A failure is returned and changes
	/// nothing, and the line changes only for a copy read back.
	Recover,
	/// After that upload met another writer's object: shows it, with no
	/// upload and no change to the line unless it holds this session's
	/// copy. A failure is returned and changes nothing.
	Observe,
}

/// Checks a bucket against the copy this session holds; see `Check`.
/// `observed` is a fetch already made, used in place of a new one.
async fn check(
	session: &Arc<Mutex<Session>>,
	name: &str,
	lineage: &Lineage,
	why: Check,
	observed: Option<Fetched>,
) -> Result<After, String> {
	let recovering = why == Check::Recover;
	// Failures leave the status as it was, so the action stays offered.
	let quiet = why != Check::SwitchOn;
	let switched_off = || format!("{} was switched off.", profiles::shown(name));
	let (dir, db_name, connect, store, base) = {
		let session = session.lock().unwrap_or_else(|e| e.into_inner());
		(
			session.dir.clone(),
			session.db_name.clone(),
			Arc::clone(&session.connect),
			session.stores.get(name).cloned(),
			session.base.clone(),
		)
	};
	if !profiles::valid_name(name) {
		return Err("That is not a profile name.".into());
	}
	let writes = persistence::local_writes(&dir).map_err(|err| err.to_string())?;
	let switches = profiles::switches(&dir, &db_name)?;
	let mut lines = profiles::verified(&dir, &db_name)?;
	let mut on = switches.on.clone();
	if !on.iter().any(|n| n == name) {
		match why {
			Check::SwitchOn => {}
			Check::Recover => return Err(format!("Switch {} on first.", profiles::shown(name))),
			Check::Observe => return Err(switched_off()),
		}
		on.push(name.to_owned());
		profiles::write_switches(&dir, &db_name, &on)
			.map_err(|err| format!("Cannot record the switch: {err}"))?;
	}
	let seen = *lines.entry(name.to_owned()).or_insert(Verified::Never);
	profiles::write_verified(&dir, &db_name, &lines)
		.map_err(|err| format!("Cannot record what the bucket holds: {err}"))?;
	drop(writes);
	let record = |lines: &BTreeMap<String, Verified>| {
		let _writes = persistence::local_writes(&dir).map_err(|err| err.to_string())?;
		if !profiles::switches(&dir, &db_name)?
			.on
			.iter()
			.any(|profile| profile == name)
		{
			return Err(switched_off());
		}
		let mut current = profiles::verified(&dir, &db_name)?;
		if let Some(line) = lines.get(name) {
			current.insert(name.to_owned(), *line);
		}
		profiles::write_verified(&dir, &db_name, &current)
			.map_err(|err| format!("Cannot record what the bucket holds: {err}"))
	};
	let set = |status: Status, fetch: Option<Fetch>, store: Option<Store>| {
		let mut session = session.lock().unwrap_or_else(|e| e.into_inner());
		session.status.insert(name.to_owned(), status);
		if let Some(fetch) = fetch {
			session.found.insert(name.to_owned(), fetch);
		}
		if let Some(store) = store {
			session.stores.insert(name.to_owned(), store);
		}
	};
	let store = match store.map_or_else(|| connect(&dir, name), Ok) {
		Ok(store) => store,
		Err(err) if quiet => return Err(err),
		Err(err) => {
			set(Status::Pending(err), None, None);
			return Ok(After::Done);
		}
	};
	let fetched = match observed {
		Some(fetched) => Ok(fetched),
		None => store.fetch(&dir, &db_name).await,
	};
	let fetched = match fetched {
		Ok(fetched) => fetched,
		Err(err) if quiet => return Err(err),
		Err(err) => {
			set(Status::Pending(err), None, Some(store));
			return Ok(After::Done);
		}
	};
	let fetch = Fetch::of(Ok(fetched.clone()));
	let lineage = lineage.for_bucket(name, &fetch);
	let Some(found) = fetch.found() else {
		set(Status::Conflict(None), Some(fetch), Some(store));
		return Ok(After::Done);
	};
	let Some((bytes, summary)) = base else {
		if recovering {
			return Err("Save the vault first.".into());
		}
		set(
			Status::Pending("Save the vault first.".into()),
			Some(fetch),
			Some(store),
		);
		return Ok(After::Done);
	};
	if fetch
		.summary()
		.is_some_and(|copy| copy.digest == summary.digest)
	{
		lines.insert(name.to_owned(), Verified::Object(summary.digest));
		record(&lines)?;
		set(Status::Synced(summary.revision), Some(fetch), Some(store));
		return Ok(After::Done);
	}
	if lineage.guard || !lineage.merge_salts.is_empty() {
		let ours = Envelope::parse(&bytes, KdfParams::BUILD_DEFAULT).ok();
		if let Some(state) = lineage.held_protection(&fetch, ours.as_ref()) {
			if let Some(line) = fetch
				.summary()
				.and_then(|copy| lineage.hold_line(seen, copy.digest))
			{
				lines.insert(name.to_owned(), line);
				record(&lines)?;
			}
			set(Status::of(state, &fetch), Some(fetch), Some(store));
			return Ok(After::Done);
		}
	}
	if lineage.foreign(fetch.summary().as_ref(), Some(&summary)) {
		set(
			Status::of(State::OtherVault, &fetch),
			Some(fetch),
			Some(store),
		);
		return Ok(After::Done);
	}
	// Another side of this vault, though it may be what was last verified
	// there: a conflict. A switch-on holds its line as a save would, so no
	// save catches it up (ADR 0092); after a loss the line stays, and a
	// save's own check holds it.
	if let Some(copy) = fetch.summary()
		&& sync::not_behind(&copy, &summary)
		&& !lineage.merge_inputs.contains(&copy.digest)
	{
		if why == Check::SwitchOn
			&& let Some(line) = sync::hold_line(seen, copy.digest)
		{
			lines.insert(name.to_owned(), line);
			record(&lines)?;
		}
		set(
			Status::of(State::Conflict, &fetch),
			Some(fetch),
			Some(store),
		);
		return Ok(After::Done);
	}
	// A recovery treats the bucket that lost its verified copy as verified
	// empty; the line itself changes only once the upload is read back.
	let check_as = match (seen, found) {
		(Verified::Object(_), Found::Absent) if recovering => Verified::Absent,
		_ => seen,
	};
	// A recovery's requests go out only while the bucket is still on: the
	// operator may switch it off in another window meanwhile.
	let still_on =
		|| profiles::switches(&dir, &db_name).is_ok_and(|s| s.on.iter().any(|n| n == name));
	let status = match sync::before_upload(check_as, &found, lineage.history(None)) {
		// Never a second upload: the next save writes it.
		Write::IfAbsent if why == Check::Observe => Status::Behind,
		Write::IfAbsent if recovering && !still_on() => return Err(switched_off()),
		Write::IfAbsent => match store.upload(&dir, &db_name, &bytes, &fetched).await {
			Ok(()) if recovering && !still_on() => return Err(switched_off()),
			Ok(()) => match store.fetch(&dir, &db_name).await {
				// Read back and compared byte for byte before it counts.
				Ok(back) if back.bytes.as_deref() == Some(&bytes[..]) => {
					lines.insert(name.to_owned(), Verified::Object(summary.digest));
					record(&lines)?;
					Status::Synced(summary.revision)
				}
				Ok(back) if recovering && back.bytes.is_some() => {
					return Ok(After::Observe(Some(back)));
				}
				Ok(_) if recovering => {
					return Err(format!(
						"{} held nothing when the upload was read back, so it was not recorded.",
						profiles::shown(name)
					));
				}
				Err(err) if recovering => return Err(err),
				Ok(_) => Status::Conflict(None),
				Err(err) => Status::Pending(err),
			},
			Err(UploadError::Changed) if recovering => return Ok(After::Observe(None)),
			Err(UploadError::Changed) => Status::Conflict(None),
			Err(UploadError::Failed(err)) if recovering => return Err(err),
			Err(UploadError::Failed(err)) => Status::Pending(err),
		},
		Write::IfMatches(_) => Status::Behind,
		Write::Hold(State::Missing) => missing(&dir, &db_name, seen),
		Write::Hold(state) => Status::held(state, &fetch, Some(&summary)),
	};
	set(status, Some(fetch), Some(store));
	Ok(After::Done)
}

/// Switches a bucket off for the vault. Its verified line, its credential
/// and its object stay.
pub(super) fn switch_off(session: &Arc<Mutex<Session>>, name: &str) -> Result<(), String> {
	let (dir, _) = session.lock().unwrap_or_else(|e| e.into_inner()).place();
	let _writes = persistence::local_writes(&dir).map_err(|err| err.to_string())?;
	let mut session = session.lock().unwrap_or_else(|e| e.into_inner());
	let switches = profiles::switches(&session.dir, &session.db_name)?;
	let on: Vec<String> = switches.on.into_iter().filter(|n| n != name).collect();
	// With the last bucket off, this device's file is the only copy in
	// reach: it must hold the copy open here.
	if on.is_empty()
		&& let Some((_, base)) = &session.base
	{
		let local = std::fs::read(session.dir.join(format!("{}.keptino", session.db_name)));
		if !local.is_ok_and(|bytes| sync::digest(&bytes) == base.digest) {
			return Err(
				"This device does not hold the copy open here yet. Save, then switch the last bucket off."
					.into(),
			);
		}
	}
	profiles::write_switches(&session.dir, &session.db_name, &on)
		.map_err(|err| format!("Cannot record the switch: {err}"))?;
	session.status.insert(name.to_owned(), Status::Off);
	Ok(())
}

/// After the operator confirmed it: the bucket's copy, as last fetched, is
/// taken as verified, so the next save writes over it with `If-Match`.
/// Never for another vault.
pub(super) fn replace(
	session: &Arc<Mutex<Session>>,
	name: &str,
	lineage: &Lineage,
) -> Result<(), String> {
	let (dir, _) = session.lock().unwrap_or_else(|e| e.into_inner()).place();
	let _writes = persistence::local_writes(&dir).map_err(|err| err.to_string())?;
	let mut session = session.lock().unwrap_or_else(|e| e.into_inner());
	if !session.replaceable(name) || session.merge_guards(name, lineage) {
		return Err("Only a bucket holding another copy of this vault, at another revision, can be replaced. Open its copy instead.".into());
	}
	let digest = session
		.found_digest(name)
		.ok_or("The bucket's copy is not known; unlock again.")?;
	let mut lines = profiles::verified(&session.dir, &session.db_name)?;
	lines.insert(name.to_owned(), Verified::Object(digest));
	profiles::write_verified(&session.dir, &session.db_name, &lines)
		.map_err(|err| format!("Cannot record what the bucket holds: {err}"))?;
	session.replaced.insert(name.to_owned(), digest);
	session.status.insert(name.to_owned(), Status::Behind);
	Ok(())
}

#[cfg(test)]
pub(super) mod memory {
	//! An in-memory bucket that answers like an S3 store: a strong ETag per
	//! object, and the preconditions honored.

	use super::super::remote::{Fetched, Precondition, UploadError};
	use std::sync::Mutex;

	#[derive(Default)]
	pub struct Bucket {
		pub object: Mutex<Option<Vec<u8>>>,
		pub reachable: Mutex<bool>,
		pub requests: Mutex<usize>,
		pub unconditional: Mutex<bool>,
		/// An object another writer puts here just before the next upload,
		/// for a conditional upload that loses the race.
		pub race: Mutex<Option<Vec<u8>>>,
		/// Fails the next upload alone, after a fetch that succeeded.
		pub refuse: Mutex<bool>,
		/// Run once after the next fetch, or the next upload, as another
		/// window or writer might act between two requests.
		pub after_fetch: Mutex<Option<Hook>>,
		pub after_upload: Mutex<Option<Hook>>,
	}

	pub type Hook = Box<dyn FnOnce() + Send>;

	fn run(hook: &Mutex<Option<Hook>>) {
		let hook = hook.lock().unwrap().take();
		if let Some(hook) = hook {
			hook();
		}
	}

	impl Bucket {
		pub fn new() -> Self {
			Self {
				reachable: Mutex::new(true),
				..Self::default()
			}
		}

		fn etag(bytes: &[u8]) -> String {
			format!("\"{}\"", blake3::hash(bytes).to_hex())
		}

		fn answer(&self) -> Result<(), String> {
			*self.requests.lock().unwrap() += 1;
			if *self.reachable.lock().unwrap() {
				Ok(())
			} else {
				Err("Could not reach memory storage.".into())
			}
		}

		pub fn fetch(&self) -> Result<Fetched, String> {
			self.answer()?;
			let object = self.object.lock().unwrap().clone();
			run(&self.after_fetch);
			Ok(Fetched {
				etag: object.as_deref().map(Self::etag),
				bytes: object,
				conditional: !*self.unconditional.lock().unwrap(),
			})
		}

		pub fn upload(
			&self,
			bytes: &[u8],
			precondition: Precondition<'_>,
		) -> Result<(), UploadError> {
			let result = self.put(bytes, precondition);
			run(&self.after_upload);
			result
		}

		fn put(&self, bytes: &[u8], precondition: Precondition<'_>) -> Result<(), UploadError> {
			self.answer().map_err(UploadError::Failed)?;
			if std::mem::take(&mut *self.refuse.lock().unwrap()) {
				return Err(UploadError::Failed("The upload was refused.".into()));
			}
			let mut object = self.object.lock().unwrap();
			if let Some(theirs) = self.race.lock().unwrap().take() {
				*object = Some(theirs);
			}
			let holds = match precondition {
				Precondition::None => true,
				Precondition::Absent => object.is_none(),
				Precondition::Matches(etag) => {
					object.as_deref().map(Self::etag).as_deref() == Some(etag)
				}
			};
			if !holds {
				return Err(UploadError::Changed);
			}
			*object = Some(bytes.to_vec());
			Ok(())
		}
	}
}

#[cfg(test)]
pub(super) mod tests {
	use super::*;
	use crate::storage::{Database, SecretMemory};
	use libkeptino::vault::KeyStore;
	use std::env;

	/// Runs a future over memory buckets, which never wait, to its end.
	pub(in crate::storage) fn block_on<F: Future>(future: F) -> F::Output {
		let mut future = std::pin::pin!(future);
		let mut context = std::task::Context::from_waker(std::task::Waker::noop());
		loop {
			if let std::task::Poll::Ready(output) = future.as_mut().poll(&mut context) {
				return output;
			}
		}
	}

	type Buckets = BTreeMap<String, Arc<memory::Bucket>>;

	/// A scratch directory and memory buckets for `names`, reached by name.
	fn fixture(tag: &str, names: &[&str]) -> (PathBuf, Buckets, Arc<Mutex<Session>>) {
		let dir = env::temp_dir().join(format!("keptino-buckets-{tag}-{}", std::process::id()));
		let _ = std::fs::remove_dir_all(&dir);
		std::fs::create_dir_all(&dir).unwrap();
		let buckets: Buckets = names
			.iter()
			.map(|name| ((*name).to_owned(), Arc::new(memory::Bucket::new())))
			.collect();
		let reach = buckets.clone();
		let connect: Connect = Arc::new(move |_: &Path, name: &str| {
			reach
				.get(name)
				.map(|bucket| Store::Memory(Arc::clone(bucket)))
				.ok_or_else(|| format!("The {name} profile is not set up."))
		});
		let session = Arc::new(Mutex::new(Session::for_dir(&dir, "main", connect)));
		(dir, buckets, session)
	}

	fn vault(salt: u8) -> Database {
		Database::new(
			SecretMemory::from_bytes(&[salt; 32]).unwrap(),
			"main",
			&[salt; 32],
		)
	}

	fn encode(db: &Database) -> Arc<Vec<u8>> {
		Arc::new(db.encode(false, KdfParams::DEBUG).unwrap())
	}

	fn switch(dir: &Path, on: &[&str]) {
		let on: Vec<String> = on.iter().map(|name| (*name).to_owned()).collect();
		profiles::write_switches(dir, "main", &on).unwrap();
	}

	fn holds(bucket: &memory::Bucket) -> Option<Vec<u8>> {
		bucket.object.lock().unwrap().clone()
	}

	fn requests(bucket: &memory::Bucket) -> usize {
		*bucket.requests.lock().unwrap()
	}

	/// A pending password change from salt 1, the salt `vault(1)` has.
	fn rekeyed_from(predecessor: Option<Digest>) -> Lineage {
		Lineage {
			predecessor,
			earlier_salts: vec![[1; SALT_SIZE]],
			..Lineage::default()
		}
	}

	fn status(session: &Arc<Mutex<Session>>, name: &str) -> Status {
		session.lock().unwrap().status[name].clone()
	}

	#[test]
	fn a_save_reaches_the_buckets_switched_on_and_no_other() {
		let (dir, buckets, session) = fixture("reach", &["backblaze", "b2-old", "r2"]);
		switch(&dir, &["backblaze", "b2-old"]);
		let db = vault(1);
		let first = encode(&db);
		let report = block_on(save(&session, Arc::clone(&first), &Lineage::default()));
		assert_eq!(report.synced, ["backblaze", "b2-old"]);
		assert!(report.problems.is_empty() && report.settled);
		assert_eq!(
			report.message(None),
			"Saved. Synced to Backblaze B2 and b2-old."
		);
		for name in ["backblaze", "b2-old"] {
			assert_eq!(holds(&buckets[name]).as_deref(), Some(&first[..]));
		}
		assert_eq!(requests(&buckets["r2"]), 0);
		let lines = profiles::verified(&dir, "main").unwrap();
		assert_eq!(lines["backblaze"], Verified::Object(sync::digest(&first)));

		// Two profiles of one provider switch independently.
		switch_off(&session, "b2-old").unwrap();
		let second = encode(&db);
		let report = block_on(save(&session, Arc::clone(&second), &Lineage::default()));
		assert_eq!(report.synced, ["backblaze"]);
		assert_eq!(holds(&buckets["b2-old"]).as_deref(), Some(&first[..]));
		assert_eq!(status(&session, "b2-old"), Status::Off);
		// Its line stays for the day it is switched on again.
		assert_eq!(
			profiles::verified(&dir, "main").unwrap()["b2-old"],
			Verified::Object(sync::digest(&first))
		);

		// The last switch goes off only while this device's file holds the
		// copy open here; then no request at all.
		assert!(
			switch_off(&session, "backblaze")
				.unwrap_err()
				.starts_with("This device does not hold the copy")
		);
		std::fs::write(dir.join("main.keptino"), &second[..]).unwrap();
		switch_off(&session, "backblaze").unwrap();
		let before: usize = buckets.values().map(|b| requests(b)).sum();
		let report = block_on(save(&session, encode(&db), &Lineage::default()));
		assert_eq!(
			report.message(None),
			"Saved on this device. No bucket is switched on."
		);
		assert_eq!(buckets.values().map(|b| requests(b)).sum::<usize>(), before);
		std::fs::remove_dir_all(&dir).unwrap();
	}

	#[test]
	fn an_unreachable_bucket_is_pending_and_the_next_save_catches_it_up() {
		let (dir, buckets, session) = fixture("pending", &["backblaze", "r2"]);
		switch(&dir, &["backblaze", "r2"]);
		let db = vault(1);
		*buckets["r2"].reachable.lock().unwrap() = false;
		let first = encode(&db);
		let report = block_on(save(&session, Arc::clone(&first), &Lineage::default()));
		assert_eq!(report.synced, ["backblaze"]);
		assert!(matches!(report.problems[..], [(ref name, Status::Pending(_))] if name == "r2"));
		assert!(
			report
				.message(None)
				.contains("Cloudflare R2 pending: Could not reach")
		);
		assert!(holds(&buckets["r2"]).is_none());
		*buckets["r2"].reachable.lock().unwrap() = true;
		let second = encode(&db);
		let report = block_on(save(&session, Arc::clone(&second), &Lineage::default()));
		assert_eq!(report.synced, ["backblaze", "r2"]);
		assert_eq!(holds(&buckets["r2"]).as_deref(), Some(&second[..]));
		std::fs::remove_dir_all(&dir).unwrap();
	}

	#[test]
	fn a_bucket_changed_elsewhere_is_held_and_never_written_over() {
		let (dir, buckets, session) = fixture("held", &["r2"]);
		switch(&dir, &["r2"]);
		let db = vault(1);
		block_on(save(&session, encode(&db), &Lineage::default()));
		// Another device saved its own copy of the vault there.
		let elsewhere = encode(&vault(1));
		*buckets["r2"].object.lock().unwrap() = Some(elsewhere.to_vec());
		let report = block_on(save(&session, encode(&db), &Lineage::default()));
		assert!(report.synced.is_empty());
		assert!(matches!(
			report.problems[..],
			[(_, Status::Conflict(Some(_)))]
		));
		assert_eq!(holds(&buckets["r2"]).as_deref(), Some(&elsewhere[..]));
		// Replace takes it as verified; the next save writes over it.
		replace(&session, "r2", &Lineage::default()).unwrap();
		assert_eq!(status(&session, "r2"), Status::Behind);
		let next = encode(&db);
		let report = block_on(save(&session, Arc::clone(&next), &Lineage::default()));
		assert_eq!(report.synced, ["r2"]);
		assert_eq!(holds(&buckets["r2"]).as_deref(), Some(&next[..]));
		std::fs::remove_dir_all(&dir).unwrap();
	}

	#[test]
	fn another_vault_in_a_bucket_is_never_offered_for_replacing() {
		let (dir, buckets, session) = fixture("stranger", &["r2"]);
		switch(&dir, &[]);
		let db = vault(1);
		block_on(save(&session, encode(&db), &Lineage::default()));
		let stranger = encode(&vault(2));
		*buckets["r2"].object.lock().unwrap() = Some(stranger.to_vec());
		block_on(switch_on(&session, "r2", &Lineage::default())).unwrap();
		assert!(matches!(
			status(&session, "r2"),
			Status::OtherVault(Some(_))
		));
		assert!(replace(&session, "r2", &Lineage::default()).is_err());
		block_on(save(&session, encode(&db), &Lineage::default()));
		assert_eq!(holds(&buckets["r2"]).as_deref(), Some(&stranger[..]));
		std::fs::remove_dir_all(&dir).unwrap();
	}

	#[test]
	fn switching_a_bucket_on_checks_it_at_once() {
		let (dir, buckets, session) = fixture("switch", &["r2", "aws", "gcs"]);
		switch(&dir, &[]);
		let db = vault(1);
		let first = encode(&db);
		block_on(save(&session, Arc::clone(&first), &Lineage::default()));
		std::fs::write(dir.join("main.keptino"), &first[..]).unwrap();
		assert!(buckets.values().all(|b| requests(b) == 0));

		// Empty: uploaded, read back, verified.
		block_on(switch_on(&session, "r2", &Lineage::default())).unwrap();
		assert!(matches!(status(&session, "r2"), Status::Synced(Some(_))));
		assert_eq!(holds(&buckets["r2"]).as_deref(), Some(&first[..]));
		assert_eq!(requests(&buckets["r2"]), 3, "fetch, upload, read back");
		assert_eq!(profiles::switches(&dir, "main").unwrap().on, ["r2"]);

		// Off, then on again with the same bytes: one fetch, no upload.
		switch_off(&session, "r2").unwrap();
		block_on(switch_on(&session, "r2", &Lineage::default())).unwrap();
		assert!(matches!(status(&session, "r2"), Status::Synced(_)));
		assert_eq!(requests(&buckets["r2"]), 4);

		// A different copy of this vault: a conflict, and nothing uploaded.
		let other = encode(&vault(1));
		*buckets["aws"].object.lock().unwrap() = Some(other.to_vec());
		block_on(switch_on(&session, "aws", &Lineage::default())).unwrap();
		assert!(matches!(status(&session, "aws"), Status::Conflict(Some(_))));
		assert_eq!(requests(&buckets["aws"]), 1);
		assert_eq!(holds(&buckets["aws"]).as_deref(), Some(&other[..]));

		// Left behind while it was off: caught up at the next save.
		switch_off(&session, "r2").unwrap();
		let second = encode(&db);
		block_on(save(&session, Arc::clone(&second), &Lineage::default()));
		assert_eq!(holds(&buckets["r2"]).as_deref(), Some(&first[..]));
		block_on(switch_on(&session, "r2", &Lineage::default())).unwrap();
		assert_eq!(status(&session, "r2"), Status::Behind);
		block_on(save(&session, encode(&db), &Lineage::default()));
		assert!(matches!(status(&session, "r2"), Status::Synced(_)));

		// Not set up: pending, with the reason.
		block_on(switch_on(&session, "s3", &Lineage::default())).unwrap();
		assert!(
			matches!(status(&session, "s3"), Status::Pending(reason) if reason.contains("not set up"))
		);
		let rows = session.lock().unwrap().rows();
		assert!(rows.iter().any(|row| row.profile == "s3" && row.on));
		std::fs::remove_dir_all(&dir).unwrap();
	}

	#[test]
	fn a_rekey_is_settled_only_when_every_bucket_holds_the_new_copy() {
		let (dir, buckets, session) = fixture("rekey", &["backblaze", "r2"]);
		switch(&dir, &["backblaze", "r2"]);
		let before = encode(&vault(1));
		block_on(save(&session, Arc::clone(&before), &Lineage::default()));
		let predecessor = Some(sync::digest(&before));
		let rekeyed = vault(2);
		*buckets["r2"].reachable.lock().unwrap() = false;
		let report = block_on(save(&session, encode(&rekeyed), &rekeyed_from(predecessor)));
		assert_eq!(report.synced, ["backblaze"]);
		assert!(!report.settled, "r2 still holds the copy from before");
		*buckets["r2"].reachable.lock().unwrap() = true;
		let after = encode(&rekeyed);
		let report = block_on(save(
			&session,
			Arc::clone(&after),
			&rekeyed_from(predecessor),
		));
		assert_eq!(report.synced, ["backblaze", "r2"]);
		assert!(report.settled);
		assert_eq!(holds(&buckets["r2"]).as_deref(), Some(&after[..]));
		std::fs::remove_dir_all(&dir).unwrap();
	}

	#[test]
	fn a_rekey_waits_for_a_bucket_never_reached_and_for_one_switched_off() {
		let (dir, buckets, session) = fixture("rekey-wait", &["backblaze", "r2", "aws"]);
		switch(&dir, &["backblaze", "r2"]);
		let before = encode(&vault(1));
		block_on(save(&session, Arc::clone(&before), &Lineage::default()));
		let predecessor = Some(sync::digest(&before));
		let rekeyed = vault(2);
		// aws is switched on with no line and cannot be reached: it has
		// not taken the rekeyed copy, so the rekey is not settled.
		switch(&dir, &["backblaze", "r2", "aws"]);
		*buckets["aws"].reachable.lock().unwrap() = false;
		let report = block_on(save(&session, encode(&rekeyed), &rekeyed_from(predecessor)));
		assert_eq!(report.synced, ["backblaze", "r2"]);
		assert!(!report.settled, "aws never took the rekeyed copy");
		// r2 switched off still holds the copy from before: switched on
		// again, it is caught up over the predecessor, so the rekey waits.
		*buckets["aws"].reachable.lock().unwrap() = true;
		switch_off(&session, "r2").unwrap();
		let report = block_on(save(&session, encode(&rekeyed), &rekeyed_from(predecessor)));
		assert_eq!(report.synced, ["backblaze", "aws"]);
		assert!(
			!report.settled,
			"r2 was last verified holding the copy from before"
		);
		block_on(switch_on(&session, "r2", &rekeyed_from(predecessor))).unwrap();
		let report = block_on(save(&session, encode(&rekeyed), &rekeyed_from(predecessor)));
		assert_eq!(report.synced, ["backblaze", "aws", "r2"]);
		assert!(report.settled);
		std::fs::remove_dir_all(&dir).unwrap();
	}

	#[test]
	fn another_side_switched_on_again_is_a_conflict_even_where_it_was_verified() {
		// r2 was verified holding a copy at revision 1; this device now
		// holds another copy at that revision, chosen in its place.
		let (dir, buckets, session) = fixture("side", &["r2"]);
		switch(&dir, &[]);
		let db = vault(1);
		let ours = encode(&db);
		block_on(save(&session, Arc::clone(&ours), &Lineage::default()));
		let theirs = encode(&vault(1));
		*buckets["r2"].object.lock().unwrap() = Some(theirs.to_vec());
		let mut lines = BTreeMap::new();
		lines.insert("r2".to_owned(), Verified::Object(sync::digest(&theirs)));
		profiles::write_verified(&dir, "main", &lines).unwrap();
		block_on(switch_on(&session, "r2", &Lineage::default())).unwrap();
		assert!(matches!(status(&session, "r2"), Status::Conflict(Some(_))));
		assert_eq!(
			profiles::verified(&dir, "main").unwrap()["r2"],
			Verified::Never
		);
		assert_eq!(requests(&buckets["r2"]), 1, "one fetch, no upload");
		// The next save, a revision on, still leaves it as it is.
		let report = block_on(save(&session, encode(&db), &Lineage::default()));
		assert!(report.synced.is_empty());
		assert_eq!(holds(&buckets["r2"]).as_deref(), Some(&theirs[..]));
		std::fs::remove_dir_all(&dir).unwrap();
	}

	#[test]
	fn a_save_never_writes_over_a_side_not_behind_it_unless_its_replace_was_confirmed() {
		// r2 was last verified holding a copy at revision 2, another side.
		let (dir, buckets, session) = fixture("diverged", &["r2"]);
		switch(&dir, &[]);
		let db = vault(1);
		block_on(save(&session, encode(&db), &Lineage::default()));
		let other = vault(1);
		encode(&other);
		let theirs = encode(&other);
		*buckets["r2"].object.lock().unwrap() = Some(theirs.to_vec());
		let mut lines = BTreeMap::new();
		lines.insert("r2".to_owned(), Verified::Object(sync::digest(&theirs)));
		profiles::write_verified(&dir, "main", &lines).unwrap();
		switch(&dir, &["r2"]);
		// This save is at its revision: held, and its line cleared.
		let report = block_on(save(&session, encode(&db), &Lineage::default()));
		assert!(report.synced.is_empty());
		assert!(matches!(status(&session, "r2"), Status::Conflict(Some(_))));
		assert_eq!(
			profiles::verified(&dir, "main").unwrap()["r2"],
			Verified::Never
		);
		// A revision on, it stays held.
		block_on(save(&session, encode(&db), &Lineage::default()));
		assert_eq!(holds(&buckets["r2"]).as_deref(), Some(&theirs[..]));
		std::fs::remove_dir_all(&dir).unwrap();

		// Confirmed for replacing in this session, it is written over even
		// by a save at its revision.
		let (dir, buckets, session) = fixture("diverged-replace", &["r2"]);
		switch(&dir, &["r2"]);
		let db = vault(1);
		let ours = encode(&db);
		session.lock().unwrap().set_base(Arc::clone(&ours));
		session.lock().unwrap().set_status(
			"r2",
			Status::of(State::Conflict, &Fetch::object(theirs.to_vec())),
			Some(theirs.to_vec()),
		);
		*buckets["r2"].object.lock().unwrap() = Some(theirs.to_vec());
		replace(&session, "r2", &Lineage::default()).unwrap();
		let next = encode(&db);
		let report = block_on(save(&session, Arc::clone(&next), &Lineage::default()));
		assert_eq!(report.synced, ["r2"]);
		assert_eq!(holds(&buckets["r2"]).as_deref(), Some(&next[..]));
		std::fs::remove_dir_all(&dir).unwrap();
	}

	#[test]
	fn a_side_under_a_line_naming_another_copy_keeps_the_line_and_is_missing_once_emptied() {
		// r2 was last verified holding the base; another device then saved
		// its own copy there at this save's revision (ADR 0092).
		let (dir, buckets, session) = fixture("diverged-kept", &["r2"]);
		switch(&dir, &[]);
		let db = vault(1);
		let base = encode(&db);
		block_on(save(&session, Arc::clone(&base), &Lineage::default()));
		let other = vault(1);
		encode(&other);
		encode(&other);
		let theirs = encode(&other);
		*buckets["r2"].object.lock().unwrap() = Some(theirs.to_vec());
		let line = Verified::Object(sync::digest(&base));
		let mut lines = BTreeMap::new();
		lines.insert("r2".to_owned(), line);
		profiles::write_verified(&dir, "main", &lines).unwrap();
		switch(&dir, &["r2"]);
		let line_now = || profiles::verified(&dir, "main").unwrap()["r2"];

		// Held at a save at its revision, with its line kept.
		block_on(save(&session, encode(&db), &Lineage::default()));
		assert!(matches!(status(&session, "r2"), Status::Conflict(Some(_))));
		assert_eq!(line_now(), line);
		// Switched off and on again: held, the line kept.
		switch(&dir, &[]);
		block_on(switch_on(&session, "r2", &Lineage::default())).unwrap();
		assert!(matches!(status(&session, "r2"), Status::Conflict(Some(_))));
		assert_eq!(line_now(), line);
		// Saves past its revision leave it as it is.
		block_on(save(&session, encode(&db), &Lineage::default()));
		block_on(save(&session, encode(&db), &Lineage::default()));
		assert_eq!(holds(&buckets["r2"]).as_deref(), Some(&theirs[..]));
		assert_eq!(line_now(), line);
		// Emptied, it is missing, and no save uploads to it.
		*buckets["r2"].object.lock().unwrap() = None;
		block_on(save(&session, encode(&db), &Lineage::default()));
		assert!(matches!(status(&session, "r2"), Status::Missing(_)));
		assert_eq!(holds(&buckets["r2"]), None);
		assert_eq!(line_now(), line);
		std::fs::remove_dir_all(&dir).unwrap();
	}

	#[test]
	fn replace_is_only_for_this_vault_at_another_revision() {
		let (dir, _buckets, session) = fixture("replaceable", &["r2"]);
		switch(&dir, &["r2"]);
		let db = vault(1);
		let ours = encode(&db);
		session.lock().unwrap().set_base(Arc::clone(&ours));
		let later = vault(1);
		encode(&later);
		for (theirs, allowed) in [
			// Two saves from one base: the same revision, other bytes.
			(encode(&vault(1)), false),
			(encode(&later), true),
			(encode(&vault(2)), false),
		] {
			let conflict = Status::of(State::Conflict, &Fetch::object(theirs.to_vec()));
			session
				.lock()
				.unwrap()
				.set_status("r2", conflict, Some(theirs.to_vec()));
			let rows = session.lock().unwrap().rows();
			assert_eq!(rows[0].replaceable, allowed);
			assert_eq!(
				replace(&session, "r2", &Lineage::default()).is_ok(),
				allowed
			);
		}
		std::fs::remove_dir_all(&dir).unwrap();
	}

	#[test]
	fn another_vault_is_never_written_over_even_where_it_was_verified() {
		// r2 was verified holding another vault, opened here before the
		// operator chose this one: its line names that vault's copy.
		let (dir, buckets, session) = fixture("verified-stranger", &["backblaze", "r2"]);
		switch(&dir, &["backblaze", "r2"]);
		let stranger = encode(&vault(2));
		*buckets["r2"].object.lock().unwrap() = Some(stranger.to_vec());
		let mut lines = BTreeMap::new();
		lines.insert("r2".to_owned(), Verified::Object(sync::digest(&stranger)));
		profiles::write_verified(&dir, "main", &lines).unwrap();
		let db = vault(1);
		let ours = encode(&db);
		let report = block_on(save(&session, Arc::clone(&ours), &Lineage::default()));
		assert_eq!(report.synced, ["backblaze"]);
		assert!(
			matches!(&report.problems[..], [(name, Status::OtherVault(Some(_)))] if name == "r2")
		);
		assert_eq!(holds(&buckets["r2"]).as_deref(), Some(&stranger[..]));
		// Nor while a password change of this vault is pending: only its
		// own copies from before may be caught up.
		let report = block_on(save(
			&session,
			encode(&vault(3)),
			&rekeyed_from(Some(sync::digest(&ours))),
		));
		assert_eq!(report.synced, ["backblaze"]);
		assert!(!report.settled);
		assert_eq!(holds(&buckets["r2"]).as_deref(), Some(&stranger[..]));
		// Switched off and on again, it is still another vault.
		switch_off(&session, "r2").unwrap();
		block_on(switch_on(
			&session,
			"r2",
			&rekeyed_from(Some(sync::digest(&ours))),
		))
		.unwrap();
		assert!(matches!(
			status(&session, "r2"),
			Status::OtherVault(Some(_))
		));
		assert_eq!(holds(&buckets["r2"]).as_deref(), Some(&stranger[..]));
		std::fs::remove_dir_all(&dir).unwrap();
	}

	#[test]
	fn a_damaged_verified_file_pauses_sync_and_is_left_as_it_is() {
		let (dir, buckets, session) = fixture("damaged", &["backblaze"]);
		switch(&dir, &["backblaze"]);
		let damaged = "backblaze 0102\n";
		std::fs::write(dir.join("main.verified"), damaged).unwrap();
		let report = block_on(save(&session, encode(&vault(1)), &Lineage::default()));
		assert!(report.synced.is_empty() && !report.settled);
		assert!(
			matches!(&report.problems[..], [(name, Status::Pending(why))] if name == "sync" && why.contains("main.verified"))
		);
		assert!(session.lock().unwrap().paused.is_some());
		assert_eq!(requests(&buckets["backblaze"]), 0);
		assert_eq!(
			std::fs::read_to_string(dir.join("main.verified")).unwrap(),
			damaged
		);
		// Switching a bucket on refuses too, and writes nothing.
		assert!(
			block_on(switch_on(&session, "backblaze", &Lineage::default()))
				.unwrap_err()
				.contains("main.verified")
		);
		assert_eq!(
			std::fs::read_to_string(dir.join("main.verified")).unwrap(),
			damaged
		);
		// At unlock nothing is fetched and the vault opens alone, paused.
		let gathered = block_on(gather(&dir, "main", &session.lock().unwrap().connect));
		assert!(
			gathered
				.paused
				.as_deref()
				.is_some_and(|why| why.contains("main.verified"))
		);
		assert!(gathered.buckets.is_empty());
		assert_eq!(requests(&buckets["backblaze"]), 0);
		std::fs::remove_dir_all(&dir).unwrap();
	}

	/// Saves `first` to a switched-on Backblaze B2 bucket, then empties the
	/// bucket, as on 2026-12-03 (ADR 0091).
	fn lost(
		tag: &str,
	) -> (
		PathBuf,
		Buckets,
		Arc<Mutex<Session>>,
		Database,
		Arc<Vec<u8>>,
	) {
		let (dir, buckets, session) = fixture(tag, &["backblaze"]);
		switch(&dir, &["backblaze"]);
		let db = vault(1);
		let first = encode(&db);
		let report = block_on(save(&session, Arc::clone(&first), &Lineage::default()));
		assert_eq!(report.synced, ["backblaze"]);
		*buckets["backblaze"].object.lock().unwrap() = None;
		(dir, buckets, session, db, first)
	}

	#[test]
	fn a_bucket_that_lost_its_copy_is_missing_until_the_operator_uploads() {
		let (dir, buckets, session, db, first) = lost("lost");
		let backblaze = &buckets["backblaze"];
		let second = encode(&db);
		let report = block_on(save(&session, Arc::clone(&second), &Lineage::default()));
		assert!(report.synced.is_empty());
		assert_eq!(
			report.message(None),
			"Saved. Backblaze B2 no longer holds this vault."
		);
		// No copy of the one verified there is held here, so no revision.
		assert_eq!(status(&session, "backblaze"), Status::Missing(None));
		assert_eq!(holds(backblaze), None);

		// Switching off and on uploads nothing either. The last bucket goes
		// off only while this device's file holds the copy open here.
		std::fs::write(dir.join("main.keptino"), &second[..]).unwrap();
		switch_off(&session, "backblaze").unwrap();
		block_on(switch_on(&session, "backblaze", &Lineage::default())).unwrap();
		assert_eq!(holds(backblaze), None);
		assert_eq!(
			profiles::verified(&dir, "main").unwrap()["backblaze"],
			Verified::Object(sync::digest(&first))
		);
		// Once a generation holds the copy verified there, its revision is
		// named. A generation that is not a regular file, or is over the
		// vault budget, is never read: a pipe would block, and a huge file
		// would fill memory.
		let fifo = std::ffi::CString::new(
			dir.join("main.keptino.1")
				.into_os_string()
				.into_encoded_bytes(),
		)
		.unwrap();
		// SAFETY: a valid path, and mkfifo only creates the pipe.
		assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
		std::fs::File::create(dir.join("main.keptino.2"))
			.unwrap()
			.set_len(MAX_FILE_BYTES as u64 + 1)
			.unwrap();
		std::fs::write(dir.join("main.keptino.3"), &first[..]).unwrap();
		block_on(switch_on(&session, "backblaze", &Lineage::default())).unwrap();
		let revision = Envelope::parse(&first, KdfParams::BUILD_DEFAULT)
			.unwrap()
			.revision;
		assert!(revision.is_some());
		assert_eq!(status(&session, "backblaze"), Status::Missing(revision));
		std::fs::remove_file(dir.join("main.keptino.3")).unwrap();
		block_on(switch_on(&session, "backblaze", &Lineage::default())).unwrap();
		assert_eq!(status(&session, "backblaze"), Status::Missing(None));

		// The operator's upload writes this session's copy and verifies it.
		block_on(recover(&session, "backblaze", &Lineage::default())).unwrap();
		assert_eq!(holds(backblaze).as_deref(), Some(&second[..]));
		assert!(matches!(status(&session, "backblaze"), Status::Synced(_)));
		assert_eq!(
			profiles::verified(&dir, "main").unwrap()["backblaze"],
			Verified::Object(sync::digest(&second))
		);
		std::fs::remove_dir_all(&dir).unwrap();
	}

	#[test]
	fn an_upload_after_a_loss_never_writes_over_an_object_that_appeared() {
		let (dir, buckets, session, db, first) = lost("appeared");
		let backblaze = &buckets["backblaze"];
		let second = encode(&db);
		block_on(save(&session, Arc::clone(&second), &Lineage::default()));
		assert!(matches!(status(&session, "backblaze"), Status::Missing(_)));
		let line = || profiles::verified(&dir, "main").unwrap()["backblaze"];
		assert_eq!(line(), Verified::Object(sync::digest(&first)));

		// Put back before the operator presses the button: one fetch, kept.
		let theirs = encode(&db);
		*backblaze.object.lock().unwrap() = Some(theirs.to_vec());
		let before = requests(backblaze);
		block_on(recover(&session, "backblaze", &Lineage::default())).unwrap();
		assert_eq!(requests(backblaze), before + 1);
		assert_eq!(holds(backblaze).as_deref(), Some(&theirs[..]));
		assert!(matches!(
			status(&session, "backblaze"),
			Status::Conflict(Some(_))
		));
		assert_eq!(line(), Verified::Object(sync::digest(&first)));

		// Put there between the fetch and the conditional upload: the upload
		// is refused, and the bucket is fetched once more, never uploaded to
		// again. The line verified before stays.
		*backblaze.object.lock().unwrap() = None;
		*backblaze.race.lock().unwrap() = Some(theirs.to_vec());
		let before = requests(backblaze);
		block_on(recover(&session, "backblaze", &Lineage::default())).unwrap();
		assert_eq!(
			requests(backblaze),
			before + 3,
			"fetch, refused upload, fetch"
		);
		assert_eq!(holds(backblaze).as_deref(), Some(&theirs[..]));
		assert!(matches!(
			status(&session, "backblaze"),
			Status::Conflict(Some(_))
		));
		assert_eq!(line(), Verified::Object(sync::digest(&first)));

		// Removed again, it is still a loss: no save uploads by itself.
		*backblaze.object.lock().unwrap() = None;
		let report = block_on(save(&session, encode(&db), &Lineage::default()));
		assert!(report.synced.is_empty());
		assert!(matches!(status(&session, "backblaze"), Status::Missing(_)));
		assert_eq!(holds(backblaze), None);
		assert_eq!(line(), Verified::Object(sync::digest(&first)));
		std::fs::remove_dir_all(&dir).unwrap();
	}

	#[test]
	fn a_recovery_stops_when_switched_off_and_records_only_a_copy_read_back() {
		let (dir, buckets, session, db, first) = lost("readback");
		let backblaze = Arc::clone(&buckets["backblaze"]);
		let second = encode(&db);
		block_on(save(&session, Arc::clone(&second), &Lineage::default()));
		let line = || profiles::verified(&dir, "main").unwrap()["backblaze"];
		let missing_as_before = |session: &Arc<Mutex<Session>>| {
			assert!(matches!(status(session, "backblaze"), Status::Missing(_)));
			assert_eq!(line(), Verified::Object(sync::digest(&first)));
		};
		let hook = |slot: &Mutex<Option<memory::Hook>>, hook: memory::Hook| {
			*slot.lock().unwrap() = Some(hook);
		};
		let recovering = || block_on(recover(&session, "backblaze", &Lineage::default()));

		// Switched off in another window while the fetch was out: no upload.
		let off = dir.clone();
		hook(
			&backblaze.after_fetch,
			Box::new(move || profiles::write_switches(&off, "main", &[]).unwrap()),
		);
		let before = requests(&backblaze);
		assert_eq!(recovering().unwrap_err(), "Backblaze B2 was switched off.");
		assert_eq!(requests(&backblaze), before + 1, "the fetch alone");
		assert_eq!(holds(&backblaze), None);
		missing_as_before(&session);

		// Switched off after the upload: no read-back, so nothing recorded.
		switch(&dir, &["backblaze"]);
		let off = dir.clone();
		hook(
			&backblaze.after_upload,
			Box::new(move || profiles::write_switches(&off, "main", &[]).unwrap()),
		);
		let before = requests(&backblaze);
		assert_eq!(recovering().unwrap_err(), "Backblaze B2 was switched off.");
		assert_eq!(requests(&backblaze), before + 2, "fetch and upload");
		missing_as_before(&session);
		switch(&dir, &["backblaze"]);
		*backblaze.object.lock().unwrap() = None;

		// The read-back finds nothing, or fails: an error, and the bucket
		// stays missing with its old line.
		let gone = Arc::clone(&backblaze);
		hook(
			&backblaze.after_upload,
			Box::new(move || *gone.object.lock().unwrap() = None),
		);
		assert_eq!(
			recovering().unwrap_err(),
			"Backblaze B2 held nothing when the upload was read back, so it was not recorded."
		);
		missing_as_before(&session);
		let down = Arc::clone(&backblaze);
		hook(
			&backblaze.after_upload,
			Box::new(move || *down.reachable.lock().unwrap() = false),
		);
		assert_eq!(recovering().unwrap_err(), "Could not reach memory storage.");
		missing_as_before(&session);
		*backblaze.reachable.lock().unwrap() = true;
		*backblaze.object.lock().unwrap() = None;

		// The read-back finds another writer's copy: shown from that fetch,
		// with no further request, and the line stays.
		let theirs = encode(&db);
		let writer = Arc::clone(&backblaze);
		let bytes = theirs.to_vec();
		hook(
			&backblaze.after_upload,
			Box::new(move || *writer.object.lock().unwrap() = Some(bytes)),
		);
		let before = requests(&backblaze);
		recovering().unwrap();
		assert_eq!(requests(&backblaze), before + 3, "fetch, upload, read-back");
		assert_eq!(holds(&backblaze).as_deref(), Some(&theirs[..]));
		assert!(matches!(
			status(&session, "backblaze"),
			Status::Conflict(Some(_))
		));
		assert_eq!(line(), Verified::Object(sync::digest(&first)));

		// A conditional upload refused, then the fetch after it fails: still
		// missing, so the action stays offered.
		*backblaze.object.lock().unwrap() = None;
		block_on(save(&session, Arc::clone(&second), &Lineage::default()));
		missing_as_before(&session);
		*backblaze.race.lock().unwrap() = Some(theirs.to_vec());
		let down = Arc::clone(&backblaze);
		hook(
			&backblaze.after_upload,
			Box::new(move || *down.reachable.lock().unwrap() = false),
		);
		assert_eq!(recovering().unwrap_err(), "Could not reach memory storage.");
		missing_as_before(&session);
		assert_eq!(holds(&backblaze).as_deref(), Some(&theirs[..]));
		std::fs::remove_dir_all(&dir).unwrap();
	}

	#[test]
	fn a_failed_upload_after_a_loss_leaves_the_bucket_missing() {
		let (dir, buckets, session, db, first) = lost("failed");
		let backblaze = &buckets["backblaze"];
		let second = encode(&db);
		block_on(save(&session, Arc::clone(&second), &Lineage::default()));
		let unchanged = |session: &Arc<Mutex<Session>>| {
			assert!(matches!(status(session, "backblaze"), Status::Missing(_)));
			assert_eq!(
				profiles::verified(&dir, "main").unwrap()["backblaze"],
				Verified::Object(sync::digest(&first))
			);
			assert_eq!(holds(backblaze), None);
		};

		// The bucket is found empty and the upload itself fails.
		let before = requests(backblaze);
		*backblaze.refuse.lock().unwrap() = true;
		let err = block_on(recover(&session, "backblaze", &Lineage::default())).unwrap_err();
		assert_eq!(err, "The upload was refused.");
		assert_eq!(requests(backblaze), before + 2, "one fetch, one upload");
		unchanged(&session);

		// The fetch fails.
		*backblaze.reachable.lock().unwrap() = false;
		let err = block_on(recover(&session, "backblaze", &Lineage::default())).unwrap_err();
		assert_eq!(err, "Could not reach memory storage.");
		unchanged(&session);

		// A bucket switched off is not uploaded to.
		*backblaze.reachable.lock().unwrap() = true;
		std::fs::write(dir.join("main.keptino"), &second[..]).unwrap();
		switch_off(&session, "backblaze").unwrap();
		let err = block_on(recover(&session, "backblaze", &Lineage::default())).unwrap_err();
		assert_eq!(err, "Switch Backblaze B2 on first.");
		assert_eq!(holds(backblaze), None);
		std::fs::remove_dir_all(&dir).unwrap();
	}
}
