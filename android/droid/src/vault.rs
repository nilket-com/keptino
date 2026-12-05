//! An unlocked database and the entry being viewed or edited, with the
//! semantics of the Linux application's password screen.

use crate::{
	error::{Error, Result},
	security::{LockedKey, derive_master_key},
};
use libkeptino::bitcoin::derive::{self, DescriptorMatch, PublicView, ViewError};
use libkeptino::checklist::Checklist;
use libkeptino::roaming::{self, KeySlot, MAX_SLOTS, UvMode};
use libkeptino::vault::{EntryKind, KeyStore, MetaEntry, RenameError, Replace};
use libkeptino::{
	bitcoin,
	crypto::PEPPER_SIZE,
	format::{Envelope, KdfParams, field},
	generator::{self, Kind},
	health,
	vault::{self, Candidate, Database, OpenError, PasswordEntry, UnlockError, unlock},
};
use std::sync::Arc;
use zeroize::Zeroizing;

mod history;
mod merging;
pub use history::{HistoryCard, HistoryLine, HistoryListing, HistoryProblem, HistorySave};
pub use libkeptino::vault::HistoryState;
pub use libkeptino::vault::{Derived, Keep};
pub use merging::{MergeCopy, MergeInput, MergeOutcome, MergeResult, protection};
/// Where an opened database came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(i32)]
pub enum Source {
	New = 0,
	Local = 1,
	Remote = 2,
}

/// The outcome of committing the working entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(i32)]
pub enum Commit {
	EmptyName = 0,
	Updated = 1,
	Created = 2,
	DifferentKind = 3,
	ConfirmReplacement = 4,
	StaleReplacement = 5,
	ReservedName = 6,
}

pub(crate) enum ChecklistEdit<'a> {
	Toggle(usize),
	Add(&'a str),
	Remove(usize),
	ClearChecked,
}

pub enum BackupCheck {
	Valid(String),
	Problem(String),
}

/// Derived public data and the comparisons against the working entry.
pub(crate) struct Inspection {
	pub view: PublicView,
	pub with_passphrase: bool,
	pub assumed_path: bool,
	pub fingerprint_match: Option<bool>,
	pub descriptor_match: Option<DescriptorMatch>,
}

pub struct Vault {
	roaming: Option<Arc<LockedKey>>,
	database: Database<LockedKey>,
	working: PasswordEntry<LockedKey>,
	opened_name: Option<Zeroizing<String>>,
	preview: Option<PasswordEntry<LockedKey>>,
	source: Source,
	pub uploads_paused: bool,
	cost: KdfParams,
	base_digest: Option<libkeptino::sync::Digest>,
	sibling_selection: Option<merging::SiblingSelection>,
	next_sibling_selector: u64,
	history_selection: Option<history::HistorySelection>,
}

fn unlock_error(err: UnlockError<Error>) -> Error {
	match err {
		UnlockError::DifferentVault => Error::DifferentVault,
		UnlockError::Derive(err) => err,
		UnlockError::Open(OpenError::Decryption) => Error::Decryption,
		UnlockError::Open(OpenError::Format(err)) => err.into(),
		UnlockError::Open(OpenError::Memory(_)) => {
			Error::Memory("cannot allocate vault key memory")
		}
		UnlockError::Unavailable => Error::SecurityKeyUnavailable,
		UnlockError::Canceled => Error::Invalid("unlock canceled"),
	}
}

impl Vault {
	/// Opens the newer of the local and remote copies, preferring the local
	/// one on a tie, or creates an empty database when there is neither. The
	/// selection, the fallback and the cautions are the core's; this head
	/// decides what to do about a copy that does not parse.
	pub fn open(
		db_name: &str,
		password: &[u8],
		pepper: &[u8; PEPPER_SIZE],
		local: Option<&[u8]>,
		remote: Option<&[u8]>,
		mem_kib: u32,
	) -> Result<Self> {
		Self::open_with_security_key(
			db_name,
			password,
			pepper,
			local,
			remote,
			KdfParams::memory_only(mem_kib),
			|_| Derived::Unavailable,
		)
	}

	/// A new vault derived at the full creation cost, including passes and lanes.
	pub fn create(
		db_name: &str,
		password: &[u8],
		pepper: &[u8; PEPPER_SIZE],
		cost: KdfParams,
	) -> Result<Self> {
		Self::open_with_security_key(db_name, password, pepper, None, None, cost, |_| {
			Derived::Unavailable
		})
	}

	/// Resolve a protected candidate's slots before entering the Android KDF.
	/// Slotless candidates follow the original password-and-pepper path.
	pub fn open_with_security_key(
		db_name: &str,
		password: &[u8],
		pepper: &[u8; PEPPER_SIZE],
		local: Option<&[u8]>,
		remote: Option<&[u8]>,
		default_cost: KdfParams,
		resolve: impl FnMut(&Candidate<'_>) -> Derived<Zeroizing<[u8; 32]>, Error>,
	) -> Result<Self> {
		let parse = |file: &[u8]| Envelope::parse(file, default_cost).map_err(Error::from);
		let local_digest = local.map(libkeptino::sync::digest);
		let remote_digest = remote.map(libkeptino::sync::digest);
		let local = local.map(parse);
		let remote = remote.map(parse);
		// A copy that fails to parse is set aside and the other one opened,
		// with uploads paused so it is not written over blindly.
		let mut uploads_paused = false;
		let (local, remote) = match (local, remote) {
			(Some(Ok(local)), Some(Err(Error::Corrupt(_)))) => {
				uploads_paused = true;
				(Some(local), None)
			}
			(Some(Err(Error::Corrupt(_))), Some(Ok(remote))) => {
				uploads_paused = true;
				(None, Some(remote))
			}
			(Some(Err(err)), _) | (_, Some(Err(err))) => return Err(err),
			(local, remote) => (local.map(Result::unwrap), remote.map(Result::unwrap)),
		};
		let mut roaming = None;
		let unlocked = unlock(
			db_name,
			local,
			remote,
			default_cost,
			Self::deriver(password, pepper, resolve, &mut roaming),
		)
		.map_err(unlock_error)?;
		let mut opened = Self::from_opened(
			db_name,
			unlocked.database,
			unlocked.source,
			unlocked.cost,
			uploads_paused || unlocked.caution.is_some(),
			roaming,
		)?;
		opened.base_digest = match opened.source {
			Source::New => None,
			Source::Local => local_digest,
			Source::Remote => remote_digest,
		};
		Ok(opened)
	}

	pub(crate) fn open_candidates(
		db_name: &str,
		password: &[u8],
		pepper: &[u8; PEPPER_SIZE],
		copies: impl Iterator<Item = std::result::Result<(Envelope, vault::Source), UnlockError<Error>>>,
		local_index: Option<usize>,
		resolve: impl FnMut(&Candidate<'_>) -> Derived<Zeroizing<[u8; 32]>, Error>,
	) -> Result<Self> {
		let mut roaming = None;
		let opened = vault::open_candidates(
			copies,
			Self::deriver(password, pepper, resolve, &mut roaming),
		)
		.map_err(unlock_error)?;
		let source = if Some(opened.index) == local_index {
			vault::Source::Local
		} else {
			vault::Source::Remote
		};
		Self::from_opened(
			db_name,
			opened.database,
			source,
			opened.cost,
			opened.index != 0,
			roaming,
		)
	}

	fn deriver<'a>(
		password: &'a [u8],
		pepper: &'a [u8; PEPPER_SIZE],
		mut resolve: impl FnMut(&Candidate<'_>) -> Derived<Zeroizing<[u8; 32]>, Error> + 'a,
		opened_roaming: &'a mut Option<Arc<LockedKey>>,
	) -> impl FnMut(&Candidate<'_>) -> Derived<LockedKey, Error> + 'a {
		move |candidate: &Candidate<'_>| {
			if let Err(err) = crate::security::check_fit(candidate.cost) {
				return Derived::Failed(err);
			}
			let roaming = if candidate.slots.is_empty() {
				None
			} else {
				match resolve(candidate) {
					Derived::Key(secret) => Some(secret),
					Derived::Unavailable => return Derived::Unavailable,
					Derived::Canceled => return Derived::Canceled,
					Derived::Failed(err) => return Derived::Failed(err),
				}
			};
			match derive_master_key(
				password,
				pepper,
				candidate.salt,
				roaming.as_deref(),
				candidate.cost,
			) {
				Ok(key) => {
					*opened_roaming =
						match roaming.as_deref().map(LockedKey::from_bytes).transpose() {
							Ok(secret) => secret.map(Arc::new),
							Err(error) => return Derived::Failed(error),
						};
					Derived::Key(key)
				}
				Err(err) => Derived::Failed(err),
			}
		}
	}

	fn from_opened(
		db_name: &str,
		database: Database<LockedKey>,
		source: vault::Source,
		cost: KdfParams,
		uploads_paused: bool,
		roaming: Option<Arc<LockedKey>>,
	) -> Result<Self> {
		database.set_meta_entry(MetaEntry::new("db_name", db_name));
		let source = match source {
			vault::Source::New => Source::New,
			vault::Source::Local => Source::Local,
			vault::Source::Remote => Source::Remote,
		};
		Ok(Self {
			database,
			roaming,
			working: PasswordEntry::try_new()?,
			opened_name: None,
			preview: None,
			source,
			uploads_paused,
			cost,
			base_digest: None,
			sibling_selection: None,
			next_sibling_selector: 0,
			history_selection: None,
		})
	}

	pub(crate) fn slots(&self) -> Result<Vec<KeySlot>> {
		let pairs = self.database.meta_pairs();
		roaming::slots_from_meta(pairs.iter().map(|(k, v)| (k.as_str(), v.as_str())))
			.map_err(|_| Error::Corrupt("invalid security key slots"))
	}

	pub(crate) fn key_context(&self) -> Result<KeyContext> {
		Ok(KeyContext {
			name: self
				.meta("db_name")
				.ok_or(Error::Corrupt("missing vault name"))?,
			salt: self.database.salt().ok_or(Error::Corrupt("missing salt"))?,
			revision: self.revision(),
			roaming: self.roaming.clone(),
			cost: self.cost,
		})
	}

	pub(crate) fn cost(&self) -> KdfParams {
		self.cost
	}

	pub fn source(&self) -> Source {
		self.source
	}

	pub fn meta(&self, name: &str) -> Option<String> {
		self.database.meta(name)
	}

	pub fn modified_ts(&self) -> u64 {
		self.database.modified_ts()
	}

	pub fn health_report(&self) -> health::Report {
		let now = std::time::SystemTime::now()
			.duration_since(std::time::UNIX_EPOCH)
			.unwrap_or_default()
			.as_secs();
		health::report(&self.database, now)
	}

	/// The names of all password entries, in navigation order.
	pub fn names(&self) -> Vec<String> {
		self.database.names()
	}

	pub fn list_rows(&self) -> Vec<String> {
		let mut out = Vec::new();
		self.database.visit_list_rows(|name, row| {
			out.extend([
				name.to_owned(),
				row.username.to_string(),
				row.tags.to_string(),
				if row.weak { "1" } else { "0" }.to_owned(),
				match row.kind {
					EntryKind::Unknown => "unknown",
					known => known.text().unwrap_or(""),
				}
				.to_owned(),
				row.siblings.to_string(),
			]);
		});
		out
	}

	pub fn find_names(&self, query: &str) -> Vec<String> {
		self.database.find(query)
	}

	pub fn generate_preview(&mut self, kind: Kind) -> Result<u32> {
		self.require_login()?;
		self.preview = None;
		let password =
			generator::generate(&kind).ok_or(Error::Invalid("invalid generator options"))?;
		let mut candidate = PasswordEntry::try_new()?;
		candidate.set_password(&password);
		self.preview = Some(candidate);
		Ok(generator::whole_bits(&kind))
	}

	pub fn preview_password(&self) -> Result<Zeroizing<String>> {
		self.preview
			.as_ref()
			.map(PasswordEntry::get_password)
			.ok_or(Error::Invalid("no generated password"))
	}

	pub fn finish_preview(&mut self, apply: bool) -> Result<()> {
		let candidate = self.preview.take();
		if apply {
			self.require_login()?;
			let candidate = candidate.ok_or(Error::Invalid("no generated password"))?;
			self.working.set_password(&candidate.get_password());
		}
		Ok(())
	}

	fn show(&mut self, found: Option<PasswordEntry<LockedKey>>) -> bool {
		let is_found = found.is_some();
		let opened = found
			.as_ref()
			.map(|entry| Zeroizing::new(entry.get_name().to_owned()));
		if self.opened_name != opened {
			self.history_selection = None;
		}
		self.opened_name = opened;
		self.sibling_selection = None;
		self.working = found.unwrap_or_default();
		is_found
	}

	/// Shows the entry with this name, else the entry `tag` or `tag.N`
	/// selects. The working entry becomes blank when nothing matches.
	pub fn query(&mut self, query: &str) -> bool {
		let found = self.database.query(query);
		self.show(found)
	}

	#[allow(clippy::should_implement_trait)]
	pub fn next(&mut self) -> bool {
		let found = self.database.next(self.working.get_name());
		self.show(found)
	}

	pub fn previous(&mut self) -> bool {
		let found = self.database.previous(self.working.get_name());
		self.show(found)
	}

	pub fn clear(&mut self) {
		self.opened_name = None;
		self.history_selection = None;
		self.sibling_selection = None;
		self.working = PasswordEntry::new();
	}

	/// Generate into the sealed working entry. Commit and save remain explicit.
	pub fn generate_password(&mut self, kind: Kind) -> Result<u32> {
		self.require_login()?;
		let password =
			generator::generate(&kind).ok_or(Error::Invalid("invalid generator options"))?;
		self.working.set_password(&password);
		Ok(generator::whole_bits(&kind))
	}

	pub fn delete_selected(&mut self, confirmed_name: &str) -> Result<bool> {
		if self.opened_name.as_deref().map(String::as_str) != Some(confirmed_name)
			|| self.working.get_name() != confirmed_name
		{
			return Ok(false);
		}
		let blank = PasswordEntry::try_new()?;
		if !self.database.delete_password_entry(confirmed_name) {
			return Ok(false);
		}
		self.opened_name = None;
		self.sibling_selection = None;
		self.working = blank;
		Ok(true)
	}

	/// Moves a stored entry and follows it if it is open in the editor.
	pub fn rename(&mut self, old: &str, new: &str) -> std::result::Result<(), RenameError> {
		self.database.rename(old, new)?;
		if self
			.opened_name
			.as_ref()
			.is_some_and(|name| name.as_str() == old)
		{
			self.show(self.database.get_password_entry_by_name(new));
		}
		Ok(())
	}

	pub fn get_field(&self, id: u8) -> Result<Zeroizing<Vec<u8>>> {
		if self.working.kind() == EntryKind::Unknown
			&& !matches!(id, field::NAME | field::TAGS | field::KIND)
		{
			return Err(Error::Invalid("Unknown entry kind is read-only."));
		}
		if !(field::NAME..=field::DERIVATION_PATH).contains(&id) {
			return Err(Error::Invalid("unknown field"));
		}
		let mut text = self.working.get_field(id);
		Ok(Zeroizing::new(std::mem::take(&mut *text).into_bytes()))
	}

	/// Edits the working entry. Nothing reaches the database before `commit`.
	pub fn set_field(&mut self, id: u8, value: &[u8]) -> Result<()> {
		let text = std::str::from_utf8(value).map_err(|_| Error::Invalid("text is not UTF-8"))?;
		let kind = self.working.kind();
		let allowed = match id {
			field::KIND => self.opened_name.is_none(),
			field::NAME | field::TAGS => true,
			field::NOTE => kind != EntryKind::Checklist,
			_ => matches!(kind, EntryKind::Login | EntryKind::Bitcoin),
		};
		if !allowed || !self.working.set_field(id, text) {
			return Err(Error::Invalid("field is not editable"));
		}
		Ok(())
	}

	fn require_login(&self) -> Result<()> {
		self.working
			.kind()
			.has_password()
			.then_some(())
			.ok_or(Error::Invalid("Select a login."))
	}

	pub(crate) fn checklist(&self) -> Result<Checklist> {
		if self.working.kind() != EntryKind::Checklist {
			return Err(Error::Invalid("Select a checklist."));
		}
		Ok(self.working.checklist())
	}

	pub(crate) fn edit_checklist(&mut self, edit: ChecklistEdit<'_>) -> Result<bool> {
		let mut items = self.checklist()?;
		let changed = match edit {
			ChecklistEdit::Toggle(index) => items.toggle(index),
			ChecklistEdit::Remove(index) => items.remove(index),
			ChecklistEdit::Add(text) => {
				let added = items.add(text);
				if added == 0 && !items.is_oversized() {
					let requested = Checklist::count(text);
					if requested != 0 {
						return Err(Error::ChecklistFull {
							current: items.len(),
							added: requested,
						});
					}
				}
				added > 0
			}
			ChecklistEdit::ClearChecked => items.clear_checked() > 0,
		};
		if !changed {
			return Ok(false);
		}
		if let Some(name) = &self.opened_name {
			let mut stored = self
				.database
				.get_password_entry_by_name(name)
				.filter(|entry| entry.kind() == EntryKind::Checklist)
				.ok_or(Error::Invalid("Checklist no longer exists."))?;
			stored.set_checklist(&items);
			if !self.database.set_password_entry(stored) {
				return Err(Error::Invalid("Checklist is read-only."));
			}
		}
		self.sibling_selection = None;
		self.working.set_checklist(&items);
		Ok(true)
	}

	pub(crate) fn holds_backup(&self) -> bool {
		self.working.is_bitcoin()
			&& (!self.working.get_fingerprint().trim().is_empty()
				|| !self.working.get_password().trim().is_empty()
				|| !self.working.get_descriptor().trim().is_empty())
	}

	fn require_bitcoin(&self) -> Result<()> {
		self.working
			.is_bitcoin()
			.then_some(())
			.ok_or(Error::Invalid("select a Bitcoin backup"))
	}

	/// Returns whether generation started a new working entry.
	pub(crate) fn generate_recovery_phrase(&mut self, words: usize, edited: bool) -> Result<bool> {
		self.require_bitcoin()?;
		let fresh = self.holds_backup();
		if fresh && edited {
			return Err(Error::Bitcoin(
				"Set or revert your edits before generating a recovery phrase in a new entry."
					.into(),
			));
		}
		let phrase = bitcoin::generate_phrase(words).map_err(|err| match err {
			bitcoin::GenerateError::Length(_) => Error::Invalid("choose 12 or 24 words"),
			bitcoin::GenerateError::Randomness => {
				Error::Bitcoin("The device could not generate a recovery phrase.".into())
			}
		})?;
		if fresh {
			let mut entry = PasswordEntry::try_new()?;
			entry.set_bitcoin(true);
			entry.set_password(&phrase);
			self.working = entry;
			self.opened_name = None;
		} else {
			self.working.set_password(&phrase);
		}
		Ok(fresh)
	}

	pub(crate) fn inspect_bitcoin(&self) -> Result<Inspection> {
		self.require_bitcoin()?;
		let path = self.working.get_derivation_path().trim();
		let assumed_path = path.is_empty();
		let (view, with_passphrase) = {
			let phrase = self.working.get_password();
			if phrase.trim().is_empty() {
				return Err(Error::Bitcoin(
					"Enter a recovery phrase to inspect this backup.".into(),
				));
			}
			let passphrase = self.working.get_pin();
			let view = derive::public_view(&phrase, &passphrase, if assumed_path { "m/84'/0'/0'" } else { path })
                .map_err(|err| Error::Bitcoin(match err {
                    ViewError::Phrase(problem) => format!("Check the recovery phrase. {}.", health::BitcoinProblem::Phrase(problem)),
                    ViewError::UnsupportedPath => "Inspect supports single-key BIP84 and BIP86 account paths on mainnet or testnet.".into(),
                    ViewError::InvalidKey => "This recovery phrase derives no valid key at that path.".into(),
                }))?;
			(view, !passphrase.is_empty())
		};
		let fingerprint = self.working.get_fingerprint().trim();
		let descriptor = self.working.get_descriptor();
		Ok(Inspection {
			with_passphrase,
			assumed_path,
			fingerprint_match: (!fingerprint.is_empty())
				.then(|| derive::fingerprint_matches(fingerprint, &view)),
			descriptor_match: (!descriptor.trim().is_empty())
				.then(|| derive::compare_descriptor(&descriptor, &view)),
			view,
		})
	}

	pub(crate) fn fill_bitcoin_field(&mut self, id: u8, value: &str) -> Result<()> {
		self.require_bitcoin()?;
		if !matches!(
			id,
			field::FINGERPRINT | field::DERIVATION_PATH | field::DESCRIPTOR
		) {
			return Err(Error::Invalid("unexpected Inspect field"));
		}
		if !self.working.get_field(id).trim().is_empty() {
			return Err(Error::Bitcoin(
				"The entry already has a value for this field.".into(),
			));
		}
		self.working.set_field(id, value);
		Ok(())
	}

	/// User-facing checks for a working backup. Only diagnostics leave native memory.
	pub fn bitcoin_check(&self, id: u8) -> Result<Option<BackupCheck>> {
		use BackupCheck::{Problem, Valid};
		use health::BitcoinProblem;
		self.require_bitcoin()?;
		let value = self.working.get_field(id);
		Ok(match id {
			field::PASSWORD | field::DESCRIPTOR if value.trim().is_empty() => None,
			field::PASSWORD => Some(match bitcoin::check_phrase(&value) {
				Ok(()) => Valid(format!(
					"{} words, checksum correct",
					value.split_whitespace().count()
				)),
				Err(error) => Problem(BitcoinProblem::Phrase(error).to_string()),
			}),
			field::DESCRIPTOR => {
				let mut problems = Vec::new();
				if let Err(error) = bitcoin::check_descriptor(&value) {
					problems.push(BitcoinProblem::Descriptor(error).to_string());
				}
				if bitcoin::descriptor_has_private_key(&value) {
					problems.push(BitcoinProblem::PrivateKey.to_string());
				}
				Some(if problems.is_empty() {
					Valid("checksum correct".into())
				} else {
					Problem(problems.join("; "))
				})
			}
			field::FINGERPRINT if !value.is_empty() && !bitcoin::check_fingerprint(&value) => {
				Some(Problem(BitcoinProblem::Fingerprint.to_string()))
			}
			field::DERIVATION_PATH
				if !value.is_empty() && !bitcoin::check_derivation_path(&value) =>
			{
				Some(Problem(BitcoinProblem::DerivationPath.to_string()))
			}
			field::FINGERPRINT | field::DERIVATION_PATH => None,
			_ => return Err(Error::Invalid("unknown Bitcoin check")),
		})
	}

	/// Stores the working entry under its name: an existing entry of that
	/// name keeps its creation time and takes every other field.
	pub fn commit(&mut self) -> Commit {
		self.set_entry(None)
	}

	pub(crate) fn set_entry(&mut self, replace_name: Option<&str>) -> Commit {
		let name = self.working.get_name();
		if name.is_empty() {
			return Commit::EmptyName;
		}
		if self.database.is_merge_name(name) {
			return Commit::ReservedName;
		}
		let kind = self.working.kind();
		let opened = self
			.opened_name
			.as_ref()
			.is_some_and(|entry| entry.as_str() == name);
		let replaces = self.database.replaces(name, kind);
		if let Some(expected) = replace_name
			&& (expected != name || opened || replaces == Replace::New)
		{
			return Commit::StaleReplacement;
		}
		match replaces {
			Replace::Unknown | Replace::CrossKind => return Commit::DifferentKind,
			Replace::SameKind if !opened && replace_name.is_none() => {
				return Commit::ConfirmReplacement;
			}
			_ => {}
		}
		let (mut entry, outcome) = match self.database.get_password_entry_by_name(name) {
			Some(entry) => (entry, Commit::Updated),
			None => {
				let mut entry = PasswordEntry::new();
				entry.set_name(name);
				(entry, Commit::Created)
			}
		};
		for id in [
			field::USERNAME,
			field::PASSWORD,
			field::PIN,
			field::NOTE,
			field::URL,
			field::TAGS,
		] {
			entry.set_field(id, &self.working.get_field(id));
		}
		for id in field::KIND..=field::DERIVATION_PATH {
			let value = self.working.get_field(id);
			if *value != *entry.get_field(id) {
				entry.set_field(id, &value);
			}
		}
		let opened = Zeroizing::new(name.to_owned());
		let created = (outcome == Commit::Created).then(|| entry.clone());
		if !self.database.set_password_entry(entry) {
			return Commit::DifferentKind;
		}
		self.opened_name = Some(opened);
		self.sibling_selection = None;
		if let Some(created) = created {
			self.working = created;
		}
		outcome
	}

	pub fn revision(&self) -> u64 {
		self.database.revision().unwrap_or(0)
	}

	pub fn save(&mut self) -> Result<Vec<u8>> {
		if self.revision() == u64::MAX {
			return Err(Error::Invalid("revision exhausted"));
		}
		let bytes = self.database.encode(false, self.cost)?;
		self.set_base_digest(libkeptino::sync::digest(&bytes));
		Ok(bytes)
	}
	pub fn save_with_writer(
		&mut self,
		writer: Option<[u8; 16]>,
		persist: impl FnOnce(&[u8], Option<[u8; 16]>, u64) -> Result<()>,
	) -> Result<Vec<u8>> {
		if self.revision() == u64::MAX {
			return Err(Error::Invalid("revision exhausted"));
		}
		let bytes = self.database.save_with(false, self.cost, writer, persist)?;
		self.set_base_digest(libkeptino::sync::digest(&bytes));
		Ok(bytes)
	}
}

/// Reopen the last authenticated bytes into a private successor. This proves
/// the master password against the old file even when removing a lost last
/// key. The live database and its bookkeeping stay intact on any failure.
pub(crate) struct KeyContext {
	name: String,
	salt: [u8; 32],
	revision: u64,
	roaming: Option<Arc<LockedKey>>,
	cost: KdfParams,
}

#[derive(Clone, Copy)]
pub(crate) enum Rekey<'a> {
	Strength(KdfParams),
	Password(&'a [u8]),
}

impl KeyContext {
	fn reopen(
		&self,
		file: &[u8],
		password: &[u8],
		pepper: &[u8; 32],
		resolve: impl FnMut(&Candidate<'_>) -> Derived<Zeroizing<[u8; 32]>, Error>,
	) -> Result<Vault> {
		let next = Vault::open_with_security_key(
			&self.name,
			password,
			pepper,
			Some(file),
			None,
			self.cost,
			resolve,
		)?;
		if next.database.salt() != Some(self.salt)
			|| next.revision() != self.revision
			|| next.cost != self.cost
		{
			return Err(Error::Invalid("vault changed before the operation"));
		}
		Ok(next)
	}

	pub(crate) fn rederive(
		&self,
		file: &[u8],
		password: &[u8],
		pepper: &[u8; 32],
		change: Rekey<'_>,
		resolve: impl FnMut(&Candidate<'_>) -> Derived<Zeroizing<[u8; 32]>, Error>,
	) -> Result<Vault> {
		let (new_password, cost) = match change {
			Rekey::Strength(cost) => {
				if cost == self.cost {
					return Err(Error::Invalid("this vault already uses that strength"));
				}
				crate::security::check_fit(cost)?;
				(password, cost)
			}
			Rekey::Password(new) => {
				if password.is_empty() || new.is_empty() || new == password {
					return Err(Error::Invalid("enter a different, nonempty new password"));
				}
				(new, self.cost)
			}
		};
		let mut next = self.reopen(file, password, pepper, resolve)?;
		let mut salt = [0; 32];
		getrandom::fill(&mut salt).map_err(|_| Error::Memory("no system randomness"))?;
		let derive = |secret: Option<&[u8; 32]>| {
			derive_master_key(new_password, pepper, &salt, secret, cost)
		};
		let key = match &next.roaming {
			Some(secret) => secret.with_key(|r| derive(Some(r))),
			None => derive(None),
		}?;
		next.database.rekey(key, &salt);
		next.database.set_kdf(cost);
		next.cost = cost;
		Ok(next)
	}

	pub(crate) fn prepare(
		&self,
		file: &[u8],
		password: &[u8],
		pepper: &[u8; 32],
		remove: u32,
		mode: UvMode,
		device: &mut impl crate::fido::Device,
	) -> Result<Vault> {
		let mut next = self.reopen(file, password, pepper, |_| match self.roaming.as_ref() {
			Some(key) => Derived::Key(key.with_key(|r| Zeroizing::new(*r))),
			None => Derived::Unavailable,
		})?;
		let original = next.slots()?;
		let (slots, secret) = crate::fido::change_slots(device, &original, remove, mode)?;
		if original.is_empty() || remove != 0 {
			let mut salt = [0; 32];
			getrandom::fill(&mut salt).map_err(|_| Error::Memory("no system randomness"))?;
			let key = derive_master_key(password, pepper, &salt, secret.as_deref(), self.cost)?;
			next.database.rekey(key, &salt);
			next.roaming = secret
				.as_deref()
				.map(LockedKey::from_bytes)
				.transpose()?
				.map(Arc::new);
		}
		for index in 0..MAX_SLOTS {
			next.database.remove_meta_entry(&KeySlot::entry_name(index));
		}
		for (index, slot) in slots.iter().enumerate() {
			next.database
				.set_meta_entry(MetaEntry::new(&KeySlot::entry_name(index), &slot.encode()));
		}
		Ok(next)
	}
}

#[cfg(test)]
#[path = "../tests/support/fido.rs"]
mod fixture_key;

#[cfg(test)]
mod tests {
	use super::*;
	use libkeptino::format::{FormatError, decode_shards, encode_shards};
	use libkeptino::vault::Store;
	const DEBUG_MEM_KIB: u32 = KdfParams::DEBUG.m_cost;

	const PEPPER: [u8; PEPPER_SIZE] = [9; PEPPER_SIZE];

	fn open(local: Option<&[u8]>, remote: Option<&[u8]>) -> Result<Vault> {
		Vault::open("test", b"master", &PEPPER, local, remote, DEBUG_MEM_KIB)
	}

	fn add(vault: &mut Vault, name: &str, password: &str, tags: &str) -> Commit {
		vault.clear();
		vault.set_field(field::NAME, name.as_bytes()).unwrap();
		vault
			.set_field(field::PASSWORD, password.as_bytes())
			.unwrap();
		vault.set_field(field::TAGS, tags.as_bytes()).unwrap();
		vault.commit()
	}

	#[test]
	fn rename_outcomes_keep_the_open_editor_and_secrets() {
		let mut vault = Vault::open("rename", b"master", &[0; 32], None, None, 4096).unwrap();
		assert_eq!(add(&mut vault, "mail", "secret", "work"), Commit::Created);
		assert_eq!(add(&mut vault, "other", "keep", ""), Commit::Created);
		assert!(vault.query("mail"));
		let revision = vault.revision();
		for (old, new, error) in [
			("missing", "new", RenameError::Missing),
			("mail", "", RenameError::Empty),
			("mail", "mail", RenameError::SameName),
			("mail", "Keptino merge record", RenameError::Reserved),
			("mail", "other", RenameError::Occupied(EntryKind::Login)),
		] {
			assert_eq!(vault.rename(old, new), Err(error));
			assert_eq!(&*vault.get_field(field::NAME).unwrap(), b"mail");
		}
		vault.rename("mail", "office").unwrap();
		assert_eq!(vault.revision(), revision);
		assert_eq!(&*vault.get_field(field::NAME).unwrap(), b"office");
		assert_eq!(&*vault.get_field(field::PASSWORD).unwrap(), b"secret");
		assert_eq!(vault.names(), ["office", "other"]);
		assert!(vault.query("work"));
		assert_eq!(&*vault.get_field(field::NAME).unwrap(), b"office");
	}

	fn text(vault: &Vault, id: u8) -> String {
		String::from_utf8(vault.get_field(id).unwrap().to_vec()).unwrap()
	}

	#[test]
	fn replacing_another_entry_requires_its_current_name_and_kind() {
		let mut vault = open(None, None).unwrap();
		assert_eq!(
			add(&mut vault, "source", "source password", "tag"),
			Commit::Created
		);
		assert_eq!(
			add(&mut vault, "target", "target password", ""),
			Commit::Created
		);
		vault.clear();
		vault.set_field(field::NAME, b"target").unwrap();
		vault.set_field(field::PASSWORD, b"draft password").unwrap();
		assert_eq!(vault.commit(), Commit::ConfirmReplacement);
		assert_eq!(text(&vault, field::PASSWORD), "draft password");
		assert_eq!(
			*vault
				.database
				.get_password_entry_by_name("target")
				.unwrap()
				.get_password(),
			"target password"
		);
		assert!(vault.query("tag"));
		vault.set_field(field::NAME, b"target").unwrap();
		assert_eq!(vault.commit(), Commit::ConfirmReplacement);
		assert_eq!(vault.set_entry(Some("source")), Commit::StaleReplacement);
		vault.set_field(field::NAME, b"free").unwrap();
		assert_eq!(vault.set_entry(Some("target")), Commit::StaleReplacement);
		assert!(vault.database.get_password_entry_by_name("free").is_none());
		assert_eq!(vault.commit(), Commit::Created);
		vault.set_field(field::NAME, b"target").unwrap();
		assert_eq!(vault.commit(), Commit::ConfirmReplacement);
		assert!(vault.set_field(field::KIND, b"bitcoin").is_err());
		assert_eq!(vault.set_entry(Some("target")), Commit::Updated);
		assert_eq!(vault.set_entry(Some("target")), Commit::StaleReplacement);
		assert_eq!(vault.commit(), Commit::Updated);
		for name in ["source", "target", "free"] {
			assert!(vault.query(name));
			assert_eq!(text(&vault, field::PASSWORD), "source password");
		}
	}

	#[test]
	fn stored_kinds_survive_kind_edits_and_cross_kind_sets() {
		let mut vault = open(None, None).unwrap();
		for (name, kind, other, secret) in [
			("login", "", "bitcoin", "password"),
			("wallet", "bitcoin", "", "recovery phrase"),
		] {
			vault.clear();
			vault.set_field(field::NAME, name.as_bytes()).unwrap();
			vault.set_field(field::KIND, kind.as_bytes()).unwrap();
			vault.set_field(field::PASSWORD, secret.as_bytes()).unwrap();
			assert_eq!(vault.commit(), Commit::Created);
			assert!(vault.set_field(field::KIND, other.as_bytes()).is_err());
			assert_eq!(text(&vault, field::KIND), kind);

			// Exercise Set independently of the working entry's kind-write guard.
			assert!(vault.working.set_kind(EntryKind::parse(other)));
			assert_eq!(vault.commit(), Commit::DifferentKind);
			vault.clear();
			vault.set_field(field::KIND, other.as_bytes()).unwrap();
			vault.set_field(field::NAME, name.as_bytes()).unwrap();
			assert_eq!(vault.commit(), Commit::DifferentKind);
			assert_eq!(vault.set_entry(Some(name)), Commit::DifferentKind);
			assert!(vault.query(name));
			assert_eq!(text(&vault, field::KIND), kind);
			assert_eq!(text(&vault, field::PASSWORD), secret);
		}
	}

	#[test]
	fn mobile_edits_copies_and_rekeys_records_from_v030() {
		for (fixture, name, bitcoin) in [
			(
				include_str!("../../../libkeptino/tests/fixtures/v0.3.0-bitcoin-written.hex"),
				"cold storage",
				true,
			),
			(
				include_str!("../../../libkeptino/tests/fixtures/v0.3.0-bitcoin-same_name.hex"),
				"cold storage",
				true,
			),
			(
				include_str!("../../../libkeptino/tests/fixtures/v0.3.0-bitcoin-new_name.hex"),
				"cold storage 2",
				false,
			),
			(
				include_str!("../../../libkeptino/tests/fixtures/v0.3.0-bitcoin-renamed.hex"),
				"cold storage 2",
				false,
			),
		] {
			let records =
				Store::<LockedKey>::deserialize(&hex::decode(fixture.trim()).unwrap()).unwrap();
			let mut vault = open(None, None).unwrap();
			for original in records.names() {
				vault
					.database
					.set_password_entry(records.get_password_entry_by_name(&original).unwrap());
			}
			let entry = records.get_password_entry_by_name(name).unwrap();
			let saved = vault.save().unwrap();
			let mut vault = open(Some(&saved), None).unwrap();
			assert!(vault.query(name));
			for id in 1..=13 {
				assert_eq!(text(&vault, id), *entry.get_field(id));
			}
			assert_eq!(vault.working.is_bitcoin(), bitcoin);
			let original_time = text(&vault, field::CREATED_TS);
			vault.set_field(field::TAGS, b"kept").unwrap();
			assert_eq!(vault.commit(), Commit::Updated);
			assert_eq!(text(&vault, field::CREATED_TS), original_time);
			vault.set_field(field::NAME, b"mobile copy").unwrap();
			assert_eq!(vault.commit(), Commit::Created);
			let file = vault.save().unwrap();
			let mut cost = vault.cost();
			cost.t_cost += 1;
			let mut rekeyed = vault
				.key_context()
				.unwrap()
				.rederive(&file, b"master", &PEPPER, Rekey::Strength(cost), |_| {
					Derived::Unavailable
				})
				.unwrap();
			let mut reopened = open(Some(&rekeyed.save().unwrap()), None).unwrap();
			for n in [name, "mobile copy"] {
				assert!(reopened.query(n));
				for id in [3, 4, 5, 10, 11, 12, 13] {
					assert_eq!(text(&reopened, id), *entry.get_field(id));
				}
			}
			assert!(reopened.query(name));
			assert_eq!(text(&reopened, field::CREATED_TS), original_time);
			let other = if bitcoin { "" } else { "bitcoin" };
			assert!(reopened.set_field(field::KIND, other.as_bytes()).is_err());
			assert_eq!(reopened.working.is_bitcoin(), bitcoin);
		}
	}

	fn fixture_pepper() -> [u8; PEPPER_SIZE] {
		let mut pepper = [0u8; PEPPER_SIZE];
		hex::decode_to_slice(
			"3cd9546c0999a233094b17ca466b70e94cb3dc10cdf9a718d35ad025c4da2ae1",
			&mut pepper,
		)
		.unwrap();
		pepper
	}

	#[test]
	fn an_add_that_exceeds_the_limit_keeps_both_checklists_and_the_draft() {
		use libkeptino::checklist::MAX_ITEMS;
		let mut vault = open(None, None).unwrap();
		let body = "old item\r\n".repeat(MAX_ITEMS - 1);
		vault.set_field(field::NAME, b"inventory").unwrap();
		vault.set_field(field::NOTE, body.as_bytes()).unwrap();
		vault.set_field(field::KIND, b"checklist").unwrap();
		assert_eq!(vault.commit(), Commit::Created);
		assert!(vault.query("inventory"));
		vault.set_field(field::NAME, b"draft name").unwrap();
		assert_eq!(
			vault.edit_checklist(ChecklistEdit::Add("one\r\n\ntwo")),
			Err(Error::ChecklistFull {
				current: MAX_ITEMS - 1,
				added: 2
			})
		);
		assert_eq!(text(&vault, field::NAME), "draft name");
		assert_eq!(text(&vault, field::NOTE), body);
		assert!(!vault.edit_checklist(ChecklistEdit::Add(" \n ")).unwrap());
		assert!(vault.query("inventory"));
		assert_eq!(text(&vault, field::NOTE), body);
		assert!(vault.edit_checklist(ChecklistEdit::Add("one")).unwrap());
		assert_eq!(vault.checklist().unwrap().len(), MAX_ITEMS);
	}

	#[test]
	fn edits_v040_checklist_items_independently_of_the_working_name_and_tags() {
		const FILE: &[u8] = include_bytes!("../tests/fixtures/android-v040-kinds.keptino");
		assert_eq!(encode_shards(&decode_shards(FILE).unwrap()), FILE);
		let reopen = |file: &[u8]| {
			Vault::open(
				"kinds",
				b"correct horse battery staple",
				&fixture_pepper(),
				Some(file),
				None,
				DEBUG_MEM_KIB,
			)
			.unwrap()
		};
		let mut vault = reopen(FILE);
		let unknown = |vault: &Vault| {
			vault
				.database
				.get_password_entry_by_name("future")
				.unwrap()
				.serialize()
		};
		let original = unknown(&vault);
		assert!(vault.query("future"));
		assert_eq!(text(&vault, field::KIND), "later-kind");
		assert!(vault.get_field(field::NOTE).is_err());
		assert!(vault.set_field(field::KIND, b"").is_err());
		assert_eq!(vault.commit(), Commit::DifferentKind);
		assert!(vault.query("shopping"));
		vault.set_field(field::NAME, b"future").unwrap();
		assert_eq!(vault.set_entry(Some("future")), Commit::DifferentKind);
		assert!(!vault.delete_selected("future").unwrap());
		vault.set_field(field::TAGS, b"draft tags").unwrap();
		assert!(vault.edit_checklist(ChecklistEdit::Toggle(0)).unwrap());
		assert!(
			vault
				.edit_checklist(ChecklistEdit::Add("Coffee\nTea"))
				.unwrap()
		);
		assert!(vault.edit_checklist(ChecklistEdit::Remove(2)).unwrap());
		assert_eq!(text(&vault, field::NAME), "future");
		assert_eq!(text(&vault, field::TAGS), "draft tags");
		assert!(!vault.edit_checklist(ChecklistEdit::Remove(99)).unwrap());
		assert!(vault.query("shopping"));
		assert_eq!(text(&vault, field::TAGS), "sample");
		assert_eq!(vault.checklist().unwrap().checked(), 2);
		assert!(vault.edit_checklist(ChecklistEdit::ClearChecked).unwrap());
		assert!(vault.set_field(field::KIND, b"note").is_err());
		assert!(vault.query("memo"));
		vault.set_field(field::NOTE, b"edited on Android").unwrap();
		assert_eq!(vault.commit(), Commit::Updated);
		vault.clear();
		vault.set_field(field::KIND, b"checklist").unwrap();
		vault
			.edit_checklist(ChecklistEdit::Add("draft only"))
			.unwrap();
		vault.set_field(field::NAME, b"draft").unwrap();
		let mut saved = reopen(&vault.save().unwrap());
		assert!(!saved.query("draft"));
		assert_eq!(*unknown(&saved), *original);
		assert!(saved.query("shopping"));
		assert_eq!(text(&saved, field::NOTE), "[ ] Tea");
		assert_eq!(text(&saved, field::PASSWORD), "older password");
		assert_eq!(text(&saved, field::PIN), "4217");
		assert!(saved.query("memo"));
		assert_eq!(text(&saved, field::NOTE), "edited on Android");
		assert_eq!(text(&saved, field::USERNAME), "old user");
		assert_eq!(text(&saved, field::URL), "https://example.invalid");
		let mut original = reopen(FILE);
		assert!(original.query("shopping"));
		assert_eq!(original.checklist().unwrap().checked(), 1);
		assert!(saved.query("future"));
		assert!(saved.delete_selected("future").unwrap());
		assert!(!saved.query("future"));
	}

	#[test]
	fn rederivation_requires_password_and_key_and_preserves_both_slots() {
		use super::fixture_key::{FILE, assert_slots, backup_key};
		use libkeptino::fido::sim::{Device, HidDevice};
		let password = b"correct horse battery staple";
		let pepper = fixture_pepper();
		let assert_key = |candidate: &Candidate<'_>| {
			let mut device = Device::Hid(HidDevice::new(backup_key()));
			assert_slots(&mut device, candidate.slots, None, 1)
		};
		let open = |file: &[u8], password: &[u8]| {
			Vault::open_with_security_key(
				"vaultfido",
				password,
				&pepper,
				Some(file),
				None,
				KdfParams::RELEASE,
				assert_key,
			)
		};
		let original = open(FILE, password).unwrap();
		let context = original.key_context().unwrap();
		let cost = KdfParams {
			t_cost: 2,
			..KdfParams::DEBUG
		};
		let replacement = b"replacement passphrase";
		for invalid in [&b""[..], password.as_slice()] {
			assert!(
				context
					.rederive(
						FILE,
						password,
						&pepper,
						Rekey::Password(invalid),
						|_| panic!("invalid change reached key")
					)
					.is_err()
			);
		}
		for (change, next_password, next_cost) in [
			(Rekey::Strength(cost), password.as_slice(), cost),
			(
				Rekey::Password(replacement),
				replacement.as_slice(),
				original.cost(),
			),
		] {
			assert!(matches!(
				context.rederive(FILE, b"typo", &pepper, change, assert_key),
				Err(Error::Decryption)
			));
			assert!(matches!(
				context.rederive(FILE, password, &pepper, change, |_| { Derived::Canceled }),
				Err(Error::SecurityKey(
					libkeptino::fido::ceremony::Failure::Canceled
				)) | Err(Error::Invalid("unlock canceled"))
			));
			assert!(matches!(
				context.rederive(FILE, password, &pepper, change, |_| {
					Derived::Unavailable
				}),
				Err(Error::SecurityKeyUnavailable)
			));
			let mut next = context
				.rederive(FILE, password, &pepper, change, assert_key)
				.unwrap();
			let saved = next.save().unwrap();
			let mut reopened = open(&saved, next_password).unwrap();
			assert!(reopened.query("bank"));
			assert_eq!(reopened.cost(), next_cost);
			assert_ne!(context.salt, reopened.database.salt().unwrap());
			assert_eq!(context.revision + 1, reopened.revision());
			assert_eq!(original.slots().unwrap(), reopened.slots().unwrap());
			if next_password != password {
				assert!(open(&saved, password).is_err());
				assert!(open(FILE, next_password).is_err());
				assert!(open(FILE, password).is_ok());
			}
		}
		assert_eq!(original.cost(), KdfParams::DEBUG);
		assert_eq!(original.database.salt(), Some(context.salt));
	}

	#[test]
	fn ranked_fallback_reuses_only_a_matching_android_derivation() {
		use super::fixture_key::{FILE, PIN, assert_slots, daily_key};
		use crate::security::ARENA_ENTRIES;
		use libkeptino::fido::sim::{Device, HidDevice};
		let valid = Envelope::parse(FILE, KdfParams::DEBUG).unwrap();
		for (change_cost, change_slots, expected) in
			[(false, false, 1), (true, false, 2), (false, true, 2)]
		{
			let mut damaged = valid.clone();
			damaged.ciphertext[0] ^= 1;
			if change_cost {
				damaged.kdf.t_cost += 1;
			}
			if change_slots {
				damaged.slots.pop();
			}
			let mut device = Device::Hid(HidDevice::new(daily_key()));
			let copies = [
				Ok((damaged, vault::Source::Remote)),
				Ok((valid.clone(), vault::Source::Local)),
			];
			ARENA_ENTRIES.set(0);
			let opened = Vault::open_candidates(
				"recovered",
				b"correct horse battery staple",
				&fixture_pepper(),
				copies.into_iter(),
				Some(1),
				|c| assert_slots(&mut device, c.slots, Some(PIN), 0),
			)
			.unwrap();
			assert!(opened.uploads_paused);
			assert_eq!(opened.source(), Source::Local);
			assert_eq!(opened.meta("db_name").as_deref(), Some("recovered"));
			assert_eq!(ARENA_ENTRIES.get(), expected);
		}
		let mut reads = 0;
		let copies = [valid.clone(), valid].into_iter().map(|copy| {
			reads += 1;
			Ok((copy, vault::Source::Remote))
		});
		let result = Vault::open_candidates(
			"recovered",
			b"master",
			&fixture_pepper(),
			copies,
			None,
			|_| Derived::Canceled,
		);
		assert_eq!(result.err(), Some(Error::Invalid("unlock canceled")));
		assert_eq!(reads, 1);
	}

	#[test]
	fn security_key_fixture_rejects_unavailable_slots_before_the_android_arena() {
		use super::fixture_key::{FILE, PIN, assert_slots, backup_key, daily_key};
		use crate::security::ARENA_ENTRIES;
		use libkeptino::fido::sim::{Authenticator, Device, HidDevice};
		use libkeptino::roaming::{KeySlot, UvMode};

		let run = |file: &[u8], key, pin, expected_slot, remote: Option<&[u8]>| {
			let mut device = Device::Hid(HidDevice::new(key));
			ARENA_ENTRIES.set(0);
			let result = Vault::open_with_security_key(
				"vaultfido",
				b"correct horse battery staple",
				&fixture_pepper(),
				Some(file),
				remote,
				KdfParams::DEBUG,
				|candidate| assert_slots(&mut device, candidate.slots, pin, expected_slot),
			);
			(
				result.map(|v| (v.source(), v.uploads_paused)),
				ARENA_ENTRIES.get(),
			)
		};
		assert_eq!(
			run(FILE, daily_key(), Some(PIN), 0, None),
			(Ok((Source::Local, false)), 1)
		);
		assert_eq!(
			run(FILE, backup_key(), None, 1, None),
			(Ok((Source::Local, false)), 1)
		);
		assert_eq!(
			run(
				FILE,
				Authenticator::new([9; 32]).with_pin(PIN),
				Some(PIN),
				0,
				None
			),
			(Err(Error::SecurityKeyUnavailable), 0)
		);

		let mut header = Store::<LockedKey>::deserialize(&decode_shards(FILE).unwrap()).unwrap();
		header.remove_meta_entry("fido_slot_2");
		let meta = header.get_meta_entry("fido_slot_1").unwrap();
		let mut slot = KeySlot::decode(meta.get_value()).unwrap();
		slot.uv_mode = UvMode::TouchOnly;
		header.set_meta_entry(MetaEntry::new("fido_slot_1", &slot.encode()));
		let flipped = encode_shards(&header.serialize());
		assert_eq!(
			run(&flipped, daily_key(), Some(PIN), 0, None),
			(Err(Error::SecurityKeyUnavailable), 0)
		);
		assert_eq!(
			run(&flipped, daily_key(), Some(PIN), 0, Some(FILE)),
			(Ok((Source::Remote, true)), 1)
		);
		header.remove_meta_entry("fido_slot_1");
		let stripped = encode_shards(&header.serialize());
		assert_eq!(
			run(&stripped, daily_key(), None, 0, None),
			(Err(Error::Decryption), 1)
		);
		assert_eq!(
			run(FILE, daily_key(), None, 0, Some(&stripped)),
			(Err(Error::Invalid("unlock canceled")), 0)
		);
	}

	#[test]
	fn reads_both_formats_preserves_cost_and_refuses_unknown_versions() {
		let first = include_bytes!("../tests/fixtures/linux-debug-v2.keptino").as_slice();
		let pepper = fixture_pepper();
		let load = |local, remote| {
			Vault::open(
				"alias",
				b"correct horse battery staple",
				&pepper,
				local,
				remote,
				DEBUG_MEM_KIB * 2,
			)
		};
		let mut opened = load(Some(first), None).unwrap();
		assert_eq!(opened.revision(), 1);
		let next = opened.save().unwrap();
		assert!(
			Envelope::parse(&next, KdfParams::DEBUG)
				.unwrap()
				.aad
				.is_empty()
		);
		let preferred = load(Some(&next), Some(first)).unwrap();
		assert_eq!(
			(preferred.source(), preferred.revision()),
			(Source::Local, 2)
		);
		assert!(!preferred.uploads_paused);

		let mut envelope = Store::<LockedKey>::deserialize(&decode_shards(&next).unwrap()).unwrap();
		envelope.set_meta_entry(MetaEntry::new("revision", "3"));
		let damaged = encode_shards(&envelope.serialize());
		let recovered = load(Some(first), Some(&damaged)).unwrap();
		assert_eq!(recovered.source(), Source::Local);
		assert!(recovered.uploads_paused);
		assert!(load(Some(&damaged), None).is_err());
		envelope.set_meta_entry(MetaEntry::new("format", "3"));
		assert!(matches!(
			load(Some(first), Some(&encode_shards(&envelope.serialize()))),
			Err(Error::Invalid(_))
		));
	}

	#[test]
	fn legacy_files_require_an_exact_mirror_before_accepting_an_import() {
		let legacy = include_bytes!("../tests/fixtures/linux-debug.keptino");
		let pepper = fixture_pepper();
		let load = |file: &[u8]| {
			Vault::open(
				"imported-name",
				b"correct horse battery staple",
				&pepper,
				Some(file),
				None,
				DEBUG_MEM_KIB,
			)
		};
		assert_eq!(load(legacy).unwrap().revision(), 0);
		let original = decode_shards(legacy).unwrap();
		for (name, value) in [
			("db_name", Some("imported-name")),
			("note", Some("extra")),
			("created_ts", None),
		] {
			let mut outer = Store::<LockedKey>::deserialize(&original).unwrap();
			match value {
				Some(value) => outer.set_meta_entry(MetaEntry::new(name, value)),
				None => {
					outer.remove_meta_entry(name);
				}
			}
			assert!(matches!(
				load(&encode_shards(&outer.serialize())),
				Err(Error::Decryption)
			));
		}
		let mut duplicate = Store::<LockedKey>::default();
		duplicate.set_meta_entry(MetaEntry::new("db_name", "vaultdebug"));
		let mut repeated = original;
		repeated.extend_from_slice(&duplicate.serialize());
		assert!(matches!(
			Envelope::parse(&encode_shards(&repeated), KdfParams::DEBUG),
			Err(FormatError::Damaged)
		));
	}

	#[test]
	fn honors_nondefault_argon2_costs_and_rejects_partial_or_out_of_range_costs() {
		let cost = KdfParams {
			m_cost: DEBUG_MEM_KIB,
			t_cost: 2,
			p_cost: 2,
		};
		let mut vault = Vault::create("test", b"master", &PEPPER, cost).unwrap();
		let file = vault.save().unwrap();
		let mut reopened = open(Some(&file), None).unwrap();
		let saved = reopened.save().unwrap();
		let params = Envelope::parse(&saved, KdfParams::DEBUG).unwrap().kdf;
		assert_eq!(
			(params.m_cost, params.t_cost, params.p_cost),
			(DEBUG_MEM_KIB, 2, 2)
		);

		let mut header = Store::<LockedKey>::deserialize(&decode_shards(&file).unwrap()).unwrap();
		header.set_meta_entry(MetaEntry::new("kdf_t", "65"));
		assert!(matches!(
			Envelope::parse(&encode_shards(&header.serialize()), KdfParams::DEBUG),
			Err(FormatError::Damaged)
		));
		header.remove_meta_entry("kdf_p");
		header.set_meta_entry(MetaEntry::new("kdf_t", "2"));
		assert!(matches!(
			Envelope::parse(&encode_shards(&header.serialize()), KdfParams::DEBUG),
			Err(FormatError::Damaged)
		));
	}

	#[test]
	fn generate_edits_only_the_working_password_and_delete_checks_the_selection() {
		let mut vault = open(None, None).unwrap();
		add(&mut vault, "first", "original", "one");
		add(&mut vault, "second", "untouched", "two");
		assert!(vault.query("first"));
		assert_eq!(vault.generate_password(Kind::DEFAULT).unwrap(), 152);
		let generated = vault.get_field(field::PASSWORD).unwrap();
		assert_eq!(generated.len(), libkeptino::generator::LENGTH);
		assert!(vault.query("one"));
		assert_eq!(
			vault.get_field(field::PASSWORD).unwrap().as_slice(),
			b"original"
		);
		assert_eq!(
			vault
				.generate_password(Kind::Passphrase { words: 6 })
				.unwrap(),
			77
		);
		let generated = vault.get_field(field::PASSWORD).unwrap();
		assert_eq!(vault.commit(), Commit::Updated);
		let saved = vault.save().unwrap();
		assert!(!vault.delete_selected("second").unwrap());
		assert!(!vault.delete_selected("").unwrap());
		assert!(vault.delete_selected("first").unwrap());
		assert!(vault.get_field(field::NAME).unwrap().is_empty());
		assert!(!vault.query("one"));
		assert!(vault.query("second"));
		let removed = vault.save().unwrap();
		let mut before = open(Some(&saved), None).unwrap();
		assert!(before.query("first"));
		assert_eq!(before.get_field(field::PASSWORD).unwrap(), generated);
		let mut after = open(Some(&removed), None).unwrap();
		assert!(!after.query("first"));
		assert!(!after.query("one"));
		assert!(after.query("two"));
		assert_eq!(
			after.get_field(field::PASSWORD).unwrap().as_slice(),
			b"untouched"
		);
	}

	#[test]
	fn list_rows_and_generator_preview_are_independent_of_the_working_entry() {
		let mut vault = open(None, None).unwrap();
		add(&mut vault, "mail", "short", "work,finance");
		vault.set_field(field::USERNAME, b"alice").unwrap();
		vault.commit();
		let mut vault = open(Some(&vault.save().unwrap()), None).unwrap();
		assert_eq!(
			vault.list_rows(),
			["mail", "alice", "work,finance", "1", "", "0"]
		);
		assert_eq!(vault.find_names("WORK"), Vec::<String>::new());
		assert_eq!(vault.find_names("AIL"), ["mail"]);
		assert!(vault.query("mail"));
		vault.generate_preview(Kind::DEFAULT).unwrap();
		vault.finish_preview(false).unwrap();
		assert_eq!(text(&vault, field::PASSWORD), "short");
		assert!(vault.preview_password().is_err());
		vault.generate_preview(Kind::DEFAULT).unwrap();
		let expected = vault.preview_password().unwrap();
		vault.finish_preview(true).unwrap();
		assert_eq!(text(&vault, field::PASSWORD), expected.as_str());
		assert_eq!(vault.list_rows()[3], "1");
		vault.commit();
		assert_eq!(vault.list_rows()[3], "0");
		assert!(vault.delete_selected("mail").unwrap());
		assert!(vault.list_rows().is_empty());
	}

	#[test]
	fn create_edit_save_reopen() {
		let mut vault = open(None, None).unwrap();
		assert_eq!(vault.source(), Source::New);
		assert_eq!(vault.commit(), Commit::EmptyName);
		assert_eq!(
			add(&mut vault, "bank", "hunter2", "money, work"),
			Commit::Created
		);
		assert_eq!(
			add(&mut vault, "mail", "pässword 🔑", "work"),
			Commit::Created
		);
		assert_eq!(
			add(&mut vault, "bank", "changed", "money"),
			Commit::ConfirmReplacement
		);
		assert_eq!(vault.set_entry(Some("bank")), Commit::Updated);
		let file = vault.save().unwrap();
		assert_eq!(file.len() % 12, 0);
		assert!(!file.windows(7).any(|w| w == b"hunter2" || w == b"changed"));

		let mut vault = open(Some(&file), None).unwrap();
		assert_eq!(vault.source(), Source::Local);
		assert_eq!(vault.meta("db_name").as_deref(), Some("test"));
		assert_eq!(vault.names(), ["bank", "mail"]);
		assert!(vault.query("bank"));
		assert_eq!(text(&vault, field::PASSWORD), "changed");
		assert!(vault.next());
		assert_eq!(text(&vault, field::PASSWORD), "pässword 🔑");
		assert!(!vault.next());
		assert_eq!(text(&vault, field::NAME), "");
		assert!(vault.next());
		assert_eq!(text(&vault, field::NAME), "bank");
		assert!(!vault.previous());
		assert!(vault.query("work"));
		assert_eq!(text(&vault, field::NAME), "mail");
		assert!(vault.query("money.1"));
		assert_eq!(text(&vault, field::NAME), "bank");
		assert!(!vault.query("work.2"));
		assert!(!vault.query("absent"));

		assert_eq!(
			Vault::open("test", b"wrong", &PEPPER, Some(&file), None, DEBUG_MEM_KIB).err(),
			Some(Error::Decryption)
		);
		assert_eq!(
			Vault::open(
				"test",
				b"master",
				&[8; 32],
				Some(&file),
				None,
				DEBUG_MEM_KIB
			)
			.err(),
			Some(Error::Decryption)
		);
	}

	#[test]
	fn working_entry_is_not_stored_before_commit_and_fields_are_checked() {
		let mut vault = open(None, None).unwrap();
		add(&mut vault, "site", "one", "");
		assert!(vault.query("site"));
		vault.set_field(field::PASSWORD, b"two").unwrap();
		assert!(vault.query("site"));
		assert_eq!(text(&vault, field::PASSWORD), "one");
		assert!(vault.set_field(field::CREATED_TS, b"1").is_err());
		assert!(vault.set_field(field::NAME, &[0xff]).is_err());
		assert!(vault.get_field(0).is_err());
		assert!(vault.get_field(field::KIND).unwrap().is_empty());
		assert!(vault.get_field(field::DERIVATION_PATH + 1).is_err());
		assert!(vault.set_field(field::DERIVATION_PATH + 1, b"x").is_err());
		// Renaming the working entry stores a copy under the new name.
		vault.set_field(field::NAME, b"site2").unwrap();
		assert_eq!(vault.commit(), Commit::Created);
		assert_eq!(vault.names(), ["site", "site2"]);
	}

	#[test]
	fn the_newer_copy_wins_and_local_wins_a_tie() {
		let mut vault = open(None, None).unwrap();
		add(&mut vault, "first", "1", "");
		let older = vault.save().unwrap();
		add(&mut vault, "second", "2", "");
		let newer = vault.save().unwrap();
		let opened = open(Some(&older), Some(&newer)).unwrap();
		assert_eq!(opened.source(), Source::Remote);
		assert_eq!(opened.names().len(), 2);
		let opened = open(Some(&newer), Some(&older)).unwrap();
		assert_eq!(opened.source(), Source::Local);
		assert_eq!(opened.names().len(), 2);
		assert_eq!(
			open(Some(&older), Some(&older)).unwrap().source(),
			Source::Local
		);
		assert_eq!(open(None, Some(&older)).unwrap().source(), Source::Remote);
	}

	#[test]
	fn saves_advance_time_and_never_repeat_a_nonce() {
		let mut vault = open(None, None).unwrap();
		let mut seen = std::collections::BTreeSet::new();
		let mut last_ts = vault.modified_ts();
		for _ in 0..20 {
			vault.save().unwrap();
			assert!(vault.modified_ts() > last_ts);
			last_ts = vault.modified_ts();
			let nonce: u128 = vault.meta("nonce").unwrap().parse().unwrap();
			assert!(nonce < 1 << 120);
			assert!(seen.insert(nonce));
		}
	}

	#[test]
	fn edited_tags_are_reindexed() {
		let mut vault = open(None, None).unwrap();
		add(&mut vault, "a", "1", "x");
		add(&mut vault, "b", "2", "x");
		assert!(vault.query("a"));
		vault.set_field(field::TAGS, b"y").unwrap();
		assert_eq!(vault.commit(), Commit::Updated);
		assert!(vault.query("x"));
		assert_eq!(text(&vault, field::NAME), "b");
		assert!(vault.query("y"));
		assert_eq!(text(&vault, field::NAME), "a");
		assert!(!vault.query("x.2"));
	}

	#[test]
	fn damaged_files_fail_cleanly() {
		let mut vault = open(None, None).unwrap();
		add(&mut vault, "a", "1", "");
		let file = vault.save().unwrap();
		let mut repairable = file.clone();
		let chunk = file.len() / 12;
		for shard in 0..4 {
			repairable[shard * chunk + 100] ^= 1;
		}
		assert_eq!(open(Some(&repairable), None).unwrap().names(), ["a"]);
		assert!(open(Some(&file[..file.len() - 12]), None).is_err());
		assert!(open(Some(b"junk"), None).is_err());
		assert!(open(Some(&[]), None).is_err());
	}
}
