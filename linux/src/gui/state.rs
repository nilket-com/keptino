#[path = "history_state.rs"]
pub(super) mod history;

#[cfg(test)]
#[path = "history_tests.rs"]
mod history_tests;

use crate::gui::keypad::{self, Keypad};
use crate::gui::{
	clipboard, components,
	messages::{HistoryMessage, InspectField, ListFilter, Message},
	session_lock,
};
use crate::storage::KdfParams;
use crate::storage::{
	PasswordEntry,
	buckets::{self, Status},
	persistence::{
		self, CopyChoice, Displaced, MergeCandidate, OpenMerge, OpenedVault, Pick, Refusal,
		SaveAction, SaveStage, SaveToken,
	},
	profiles, strength,
};
use history::{HistoryQuestion, HistoryView};
use iced::{
	Element, Event, Size, Subscription, Task, application, keyboard,
	widget::{
		Id,
		operation::{self, RelativeOffset, focus_next, focus_previous},
		text_editor,
	},
	window,
};
use libkeptino::bitcoin::derive::{DescriptorMatch, PublicView, ViewError};
use libkeptino::checklist::{Checklist, MAX_ITEMS};
use libkeptino::generator::{self, Classes, Kind};
use libkeptino::vault::{EntryKind, Keep, ProtectionSlot, Replace, Sibling};
use libkeptino::{bitcoin, health};
use std::collections::BTreeMap;
use std::sync::{
	Arc, Mutex,
	atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant};
use zeroize::{Zeroize, Zeroizing};

struct LockedState {
	db_name: String,
	db_password: Zeroizing<String>,
	/// The security key's PIN, asked for when the local copy has slots.
	db_pin: Zeroizing<String>,
	has_slots: bool,
	/// Copies only the operator can choose between, offered after an
	/// unlock found them (ADR 0088).
	choices: Vec<CopyChoice>,
	is_processing: bool,
	status: String,
	/// The screen creates a new vault instead of unlocking one (ADR 0018).
	creating: bool,
	/// The new vault's password, entered a second time.
	db_password_confirm: Zeroizing<String>,
	/// The new vault's strength (ADR 0042).
	strength: StrengthForm,
	/// The randomized keypad, while open (ADR 0053).
	keypad: Option<Box<Keypad>>,
}

impl LockedState {
	fn fresh() -> Self {
		Self {
			db_name: "".into(),
			db_password: Zeroizing::new(String::new()),
			db_pin: Zeroizing::new(String::new()),
			has_slots: false,
			choices: Vec::new(),
			is_processing: false,
			status: String::new(),
			creating: false,
			db_password_confirm: Zeroizing::new(String::new()),
			strength: StrengthForm::new(KdfParams::CREATE),
			keypad: None,
		}
	}
}

/// The protection strength fields (ADR 0042): memory in MiB and passes as
/// typed, which a preset fills in, and the speed measured here for the
/// estimate.
pub struct StrengthForm {
	pub mib: String,
	pub passes: String,
	pub rate: Option<f64>,
}

impl StrengthForm {
	fn new(cost: KdfParams) -> Self {
		Self {
			mib: cost.mib().to_string(),
			passes: cost.t_cost.to_string(),
			rate: None,
		}
	}

	/// The cost the fields hold, or why it is refused: unreadable, outside
	/// the floor, or too large for the memory free here.
	pub fn cost(&self) -> std::result::Result<KdfParams, String> {
		let mib = self
			.mib
			.trim()
			.replace(',', "")
			.parse::<u32>()
			.map_err(|_| "Memory must be a whole number of MiB.".to_string())?;
		let passes = self
			.passes
			.trim()
			.parse::<u32>()
			.map_err(|_| "Passes must be a whole number.".to_string())?;
		let cost = KdfParams::from_setting(mib, passes).map_err(|err| err.to_string())?;
		strength::fits(cost)?;
		Ok(cost)
	}

	/// The line under the fields: the estimate here, or why it is refused.
	pub fn note(&self) -> String {
		match self.cost() {
			Ok(cost) => strength::describe(cost, self.rate),
			Err(err) => err,
		}
	}

	/// Which preset the fields hold, if any.
	pub fn preset(&self) -> Option<usize> {
		KdfParams::PRESETS.iter().position(|(_, preset)| {
			self.mib.trim() == preset.mib().to_string()
				&& self.passes.trim() == preset.t_cost.to_string()
		})
	}

	/// Applies a strength message; `true` when it was one.
	fn update(&mut self, message: &Message) -> bool {
		match message {
			Message::StrengthPreset(index) => {
				if let Some((_, preset)) = KdfParams::PRESETS.get(*index) {
					*self = Self {
						rate: self.rate,
						..Self::new(*preset)
					};
				}
			}
			Message::StrengthMemory(text) => self.mib = text.clone(),
			Message::StrengthPasses(text) => self.passes = text.clone(),
			Message::StrengthRate(rate) => self.rate = *rate,
			_ => return false,
		}
		true
	}

	/// Measures the speed here once, off the GUI thread.
	fn calibrate(&self) -> Task<Message> {
		if self.rate.is_some() {
			return Task::none();
		}
		Task::perform(async { strength::calibrate() }, Message::StrengthRate)
	}
}

/// The account Inspect derives when the entry stores no path.
pub const DEFAULT_PATH: &str = "m/84'/0'/0'";

/// How the entry's stored fingerprint stands against the derived one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StoredFingerprint {
	Empty,
	Match,
	/// What the entry stores instead.
	Differs(String),
}

/// The Inspect screen (ADR 0070): the public view of the Bitcoin entry on
/// screen, and how the entry's stored fields stand against it. Public
/// values only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Inspect {
	/// The entry's name, or nothing for an entry not named yet.
	pub name: String,
	pub view: PublicView,
	/// The entry holds a BIP39 passphrase, and the view was derived with it.
	pub with_passphrase: bool,
	/// The entry stores a path. Without one the view is of `DEFAULT_PATH`.
	pub path_stored: bool,
	pub fingerprint: StoredFingerprint,
	/// How the stored descriptor compares, or `None` if the entry has none.
	pub descriptor: Option<DescriptorMatch>,
	/// The account key, descriptor and master key are shown.
	pub details: bool,
}

impl Inspect {
	/// Derives the view of an entry as it is on screen, or says why not.
	fn of(entry: &PasswordEntry) -> std::result::Result<Self, String> {
		let phrase = entry.get_password();
		if phrase.trim().is_empty() {
			return Err("Inspect needs the recovery phrase: this entry has none.".into());
		}
		let passphrase = entry.get_pin();
		let stored_path = entry.get_derivation_path().trim();
		let path = if stored_path.is_empty() {
			DEFAULT_PATH
		} else {
			stored_path
		};
		let view = bitcoin::derive::public_view(&phrase, &passphrase, path).map_err(|err| match err {
			ViewError::Phrase(problem) => format!(
				"Inspect needs a valid recovery phrase: {}.",
				health::BitcoinProblem::Phrase(problem)
			),
			ViewError::UnsupportedPath => "Inspect reads single-key account paths only: m/84'/0'/0' for native SegWit or m/86'/0'/0' for Taproot, with coin 0 or 1 and any account.".into(),
			ViewError::InvalidKey => "This recovery phrase derives no valid key at that path.".into(),
		})?;
		let mut inspect = Self {
			name: entry.get_name().to_owned(),
			view,
			with_passphrase: !passphrase.is_empty(),
			path_stored: !stored_path.is_empty(),
			fingerprint: StoredFingerprint::Empty,
			descriptor: None,
			details: false,
		};
		inspect.compare(entry);
		Ok(inspect)
	}

	/// Compares the entry's stored fields with the view again, after a fill.
	fn compare(&mut self, entry: &PasswordEntry) {
		let stored = entry.get_fingerprint().trim();
		self.fingerprint = if stored.is_empty() {
			StoredFingerprint::Empty
		} else if bitcoin::derive::fingerprint_matches(stored, &self.view) {
			StoredFingerprint::Match
		} else {
			StoredFingerprint::Differs(stored.to_owned())
		};
		let descriptor = entry.get_descriptor();
		self.descriptor = (!descriptor.trim().is_empty())
			.then(|| bitcoin::derive::compare_descriptor(&descriptor, &self.view));
		self.path_stored = !entry.get_derivation_path().trim().is_empty();
	}
}

/// The Storage panel (ADR 0088): a row per profile for the open vault.
pub struct StorageScreen {
	pub rows: Vec<buckets::Row>,
	/// Replace was pressed on this profile; the next press confirms it.
	pub confirm_replace: Option<String>,
	/// A switch is being checked against its bucket.
	pub busy: bool,
	/// The profile a vault without switches of its own syncs with.
	pub default: String,
	/// This device's copy set aside when another opened (ADR 0092).
	pub displaced: Option<Displaced>,
	pub merge_displaced: bool,
	pub merge_across_displaced: bool,
	pub merge: Option<MergePanel>,
	/// The name typed for keeping the displaced copy as a new vault.
	pub keep_name: String,
	/// Discard was pressed on the displaced copy; the next press confirms.
	pub confirm_discard: bool,
}

impl StorageScreen {
	fn new(vault: &OpenedVault) -> Self {
		let displaced = vault.displaced();
		Self {
			rows: vault.storage_rows(),
			confirm_replace: None,
			busy: false,
			default: profiles::device_default(&persistence::base_path())
				.unwrap_or_else(|_| "an unreadable setting".into()),
			displaced,
			merge_displaced: displaced
				.is_some_and(|copy| vault.has_mergeable_displaced(copy.digest)),
			merge_across_displaced: displaced
				.is_some_and(|copy| vault.has_different_displaced(copy.digest)),
			merge: None,
			keep_name: String::new(),
			confirm_discard: false,
		}
	}
}

pub struct MergeCancel(Arc<AtomicBool>);

impl Drop for MergeCancel {
	fn drop(&mut self) {
		self.0.store(true, Ordering::Release);
	}
}

pub enum MergePanel {
	Password {
		candidate: Box<MergeCandidate>,
		password: Zeroizing<String>,
		pin: Zeroizing<String>,
	},
	Opening {
		label: String,
		cancel: MergeCancel,
	},
	Choose {
		opened: Arc<OpenMerge>,
		confirm: Option<Keep>,
	},
}

pub fn merge_key_name(slot: &ProtectionSlot) -> String {
	let short = hex::encode(&slot.credential_id[..slot.credential_id.len().min(4)]);
	let mode = match slot.uv_mode {
		libkeptino::roaming::UvMode::TouchOnly => "touch only",
		libkeptino::roaming::UvMode::Verified => "PIN or fingerprint",
	};
	format!("Key {}, {mode}, {short}", slot.number)
}

fn merge_losses(opened: &OpenMerge, keep: Keep) -> Vec<String> {
	let (kept, other) = match keep {
		Keep::Here => (&opened.candidate.here, &opened.there),
		Keep::There => (&opened.there, &opened.candidate.here),
	};
	let drops = kept.drops(other);
	let mut losses = Vec::new();
	if drops.lower_memory {
		losses.push(format!(
			"Memory falls to {} MiB from {} MiB.",
			kept.cost.mib(),
			other.cost.mib()
		));
	}
	if drops.lower_passes {
		losses.push(format!(
			"The pass count falls to {} from {}.",
			kept.cost.t_cost, other.cost.t_cost
		));
	}
	for slot in &drops.removed_slots {
		losses.push(format!("This drops {}.", merge_key_name(slot)));
	}
	for slot in &drops.downgraded_slots {
		losses.push(format!(
			"{} will only ask for a touch.",
			merge_key_name(slot)
		));
	}
	losses
}

/// The keys screen: the vault's slots and the inputs its ceremonies need.
pub struct KeysScreen {
	pub slots: Vec<libkeptino::roaming::KeySlot>,
	/// The master password, needed to derive the new key for a rekey.
	pub password: Zeroizing<String>,
	/// The password typed again, asked for only when no enrolled key can
	/// release the secret that checks it (ADR 0041).
	pub confirm: Zeroizing<String>,
	pub needs_confirm: bool,
	/// A new master password, typed twice (ADR 0061).
	pub new_password: Zeroizing<String>,
	pub new_confirm: Zeroizing<String>,
	pub pin: Zeroizing<String>,
	pub touch_only: bool,
	/// Remove was pressed on this slot; the next press rekeys without it.
	pub confirm_remove: Option<usize>,
	/// Slots the user chose to drop after their key did not answer.
	pub dropped: Vec<usize>,
	pub busy: bool,
	/// The vault's recorded cost, and the fields for a new one.
	pub current: KdfParams,
	pub strength: StrengthForm,
}

impl KeysScreen {
	fn new(db: &crate::storage::Database) -> Self {
		Self {
			slots: crate::storage::keys::slots_of(db),
			password: Zeroizing::new(String::new()),
			confirm: Zeroizing::new(String::new()),
			needs_confirm: false,
			new_password: Zeroizing::new(String::new()),
			new_confirm: Zeroizing::new(String::new()),
			pin: Zeroizing::new(String::new()),
			touch_only: false,
			confirm_remove: None,
			dropped: Vec::new(),
			busy: false,
			current: persistence::vault_cost(db),
			strength: StrengthForm::new(persistence::vault_cost(db)),
		}
	}

	fn pin(&self) -> Option<Zeroizing<String>> {
		(!self.pin.is_empty()).then(|| self.pin.clone())
	}
}

/// What the die makes: characters from the chosen classes, or EFF words.
/// A session choice; nothing of it is stored in the vault.
pub struct GeneratorChoice {
	pub words: bool,
	/// The length or word count as typed; empty or out of range refuses.
	pub count: String,
	pub classes: Classes,
}

impl GeneratorChoice {
	fn new() -> Self {
		Self {
			words: false,
			count: generator::LENGTH.to_string(),
			classes: Classes::ALL,
		}
	}

	pub fn kind(&self) -> Kind {
		let count = self.count.parse().unwrap_or(0);
		if self.words {
			Kind::Passphrase { words: count }
		} else {
			Kind::Characters {
				length: count,
				classes: self.classes,
			}
		}
	}
}

/// A row of the list pane: the core's list projection of one entry,
/// read without opening its sealed record (ADR 0022).
pub struct Row {
	pub name: String,
	pub username: Zeroizing<String>,
	/// Wiped with the rest of the unlocked state when the vault locks.
	pub tags: Vec<Zeroizing<String>>,
	pub weak: bool,
	pub kind: EntryKind,
	pub has_siblings: bool,
}

fn load_rows(db: &crate::storage::Database) -> Vec<Row> {
	let mut rows = Vec::new();
	db.visit_list_rows(|name, row| {
		rows.push(Row {
			name: name.to_owned(),
			username: row.username.clone(),
			tags: row
				.tags
				.split(',')
				.map(str::trim)
				.filter(|tag| !tag.is_empty())
				.map(|tag| Zeroizing::new(tag.to_owned()))
				.collect(),
			weak: row.weak,
			kind: row.kind,
			has_siblings: row.siblings != 0,
		});
	});
	rows
}

/// The rows the list pane shows: those the find lands on, if there is find
/// text, and that the chip lets through. Both lists are in name order.
fn visible<'a>(
	rows: &'a [Row],
	query: &str,
	matches: &[String],
	filter: &ListFilter,
) -> Vec<&'a Row> {
	let finding = !query.trim().is_empty();
	rows.iter()
		.filter(|row| !finding || matches.binary_search(&row.name).is_ok())
		.filter(|row| match filter {
			ListFilter::All => true,
			ListFilter::Tag(tag) => row.tags.iter().any(|own| **own == *tag),
			ListFilter::Weak => row.weak,
		})
		.collect()
}

struct UnlockedState {
	query: String,
	password_entry: PasswordEntry,
	generator: GeneratorChoice,
	is_password_visible: bool,
	is_pin_visible: bool,
	is_note_visible: bool,
	keypad: Option<Box<Keypad>>,
	is_descriptor_visible: bool,
	/// The word picker's letters, for the next word of a recovery phrase.
	word_prefix: Zeroizing<String>,
	/// Set entry was pressed once on a Bitcoin entry with a new BIP39
	/// passphrase; the next press stores it beside the recovery phrase.
	confirm_passphrase: bool,
	/// Set entry was pressed once on a new or renamed entry whose name is
	/// another stored entry's; the next press replaces that entry.
	confirm_replace: bool,
	/// Close was asked for once while something was unsaved; the next close
	/// discards it (ADR 0063).
	confirm_close: bool,
	last_copy_time: Option<Instant>,
	last_interaction_time: Option<Instant>,
	note: text_editor::Content,
	status: String,
	vault: OpenedVault,
	saving: bool,
	saving_history: bool,
	protection_changed_during_save: bool,
	versions: Vec<Sibling<crate::storage::SecretMemory>>,
	version_writer: Option<[u8; 16]>,
	version_selected: Option<usize>,
	version_secrets: BTreeMap<u8, Zeroizing<String>>,
	split_name: Option<String>,
	rename_name: Option<String>,
	/// Delete was pressed once; the next press removes the entry.
	confirm_delete: bool,
	/// The health report on screen in place of the editor, if any.
	health: Option<Box<health::Report>>,
	/// The keys screen in place of the editor, if any.
	keys: Option<Box<KeysScreen>>,
	/// The Storage panel in place of the editor, if any (ADR 0088).
	storage: Option<Box<StorageScreen>>,
	history: Option<HistoryView>,
	history_question: Option<HistoryQuestion>,
	history_available: bool,
	/// The names the find text lands on, in navigation order.
	matches: Vec<String>,
	/// The entry on screen has edits that are not set.
	draft: bool,
	/// Entries were set, deleted or rekeyed since the last save.
	unsaved: bool,
	/// The list pane's rows, rebuilt when entries are set or deleted.
	rows: Vec<Row>,
	filter: ListFilter,
	/// The name the editor opened, if it opened a stored entry.
	opened: Option<String>,
	/// Entries set since the last save, flagged in the list.
	/// Entries set since the last save, each with the number of its latest
	/// set, so a save clears only the sets it carried.
	set_names: BTreeMap<String, u64>,
	/// `set_names` as the save in flight snapshotted it.
	saving_names: BTreeMap<String, u64>,
	/// Numbers the sets.
	set_count: u64,
	generator_open: bool,
	preview: Option<Zeroizing<String>>,
	preview_revealed: bool,
	/// The Generate strip under a Bitcoin entry's recovery phrase is open.
	phrase_generator_open: bool,
	/// The Inspect screen in place of the editor, if any.
	inspect: Option<Box<Inspect>>,
	/// The text in a checklist's Add field, not yet an item.
	checklist_add: Zeroizing<String>,
	/// Clear checked was pressed once; the next press removes the items.
	confirm_clear: bool,
	/// The results float under find.
	list_open: bool,
	/// The result row the arrow keys and Enter act on.
	list_cursor: Option<usize>,
}

impl UnlockedState {
	fn new(vault: OpenedVault) -> Self {
		let rows = load_rows(&vault.database);
		Self {
			query: String::new(),
			password_entry: PasswordEntry::new(),
			generator: GeneratorChoice::new(),
			is_password_visible: false,
			is_pin_visible: false,
			is_note_visible: false,
			keypad: None,
			is_descriptor_visible: false,
			word_prefix: Zeroizing::new(String::new()),
			confirm_passphrase: false,
			confirm_replace: false,
			confirm_close: false,
			last_copy_time: None,
			last_interaction_time: Some(Instant::now()),
			note: text_editor::Content::new(),
			status: vault.status_after(vault.newest().map(components::newest_line).as_deref()),
			vault,
			saving: false,
			saving_history: false,
			protection_changed_during_save: false,
			versions: Vec::new(),
			version_writer: None,
			version_selected: None,
			version_secrets: BTreeMap::new(),
			split_name: None,
			rename_name: None,
			confirm_delete: false,
			health: None,
			keys: None,
			storage: None,
			history: None,
			history_question: None,
			history_available: false,
			matches: Vec::new(),
			draft: false,
			unsaved: false,
			rows,
			filter: ListFilter::All,
			opened: None,
			set_names: BTreeMap::new(),
			saving_names: BTreeMap::new(),
			set_count: 0,
			generator_open: false,
			preview: None,
			preview_revealed: false,
			phrase_generator_open: false,
			inspect: None,
			checklist_add: Zeroizing::new(String::new()),
			confirm_clear: false,
			list_open: false,
			list_cursor: None,
		}
	}

	/// Opens the results with the cursor on the open entry's row, or the
	/// first; one popover at a time.
	fn open_list(&mut self) {
		let names = self.visible_names();
		self.list_cursor = self
			.opened
			.as_ref()
			.and_then(|opened| names.iter().position(|name| name == opened))
			.or((!names.is_empty()).then_some(0));
		self.list_open = true;
		self.close_generator();
	}

	fn load_versions(&mut self, select: bool) {
		self.versions = self
			.opened
			.as_deref()
			.filter(|name| {
				self.rows
					.iter()
					.any(|row| row.name == *name && row.has_siblings)
			})
			.and_then(|name| self.vault.database.siblings(name).ok())
			.filter(|versions| versions.len() > 1)
			.unwrap_or_default();
		self.versions
			.sort_unstable_by_key(|version| std::cmp::Reverse(version.stamp));
		self.version_writer = (!self.versions.is_empty())
			.then(|| self.vault.writer_file())
			.flatten();
		self.version_selected = (select && !self.versions.is_empty()).then_some(0);
		self.version_secrets.clear();
		self.split_name = None;
	}

	fn refresh_after_merge(&mut self) {
		let open = self
			.opened
			.as_deref()
			.and_then(|name| self.vault.database.get_password_entry_by_name(name));
		self.refresh_list();
		self.show(open);
		if self.storage.is_some() {
			self.storage = Some(Box::new(StorageScreen::new(&self.vault)));
		}
	}

	fn update_protection_merge(&mut self, message: Message) -> Task<Message> {
		let blocked = self.saving
			|| self.draft
			|| self.unsaved
			|| self.keys.as_ref().is_some_and(|keys| keys.busy);
		let Some(screen) = self.storage.as_mut() else {
			return Task::none();
		};
		match message {
			Message::StorageMergeAcross(source) => {
				if blocked || screen.busy {
					self.status = "Save or revert your edits and finish any running storage or security key action before merging.".into();
					return Task::none();
				}
				screen.merge = None;
				match self.vault.prepare_protection_merge(source) {
					Ok(candidate) => {
						self.status.clear();
						screen.merge = Some(MergePanel::Password {
							candidate: Box::new(candidate),
							password: Zeroizing::default(),
							pin: Zeroizing::default(),
						});
					}
					Err(err) => self.status = err,
				}
			}
			Message::MergePassword(value) => {
				if let Some(MergePanel::Password { password, .. }) = &mut screen.merge {
					*password = value;
				}
			}
			Message::MergePin(value) => {
				if let Some(MergePanel::Password { candidate, pin, .. }) = &mut screen.merge
					&& candidate.has_slots()
				{
					*pin = value;
				}
			}
			Message::MergeOpen => {
				if blocked || screen.busy {
					screen.merge = None;
					self.status = "Not merged: the vault changed while merging. Try again.".into();
					return Task::none();
				}
				if !matches!(&screen.merge, Some(MergePanel::Password { password, .. }) if !password.is_empty())
				{
					return Task::none();
				}
				let Some(MergePanel::Password {
					candidate,
					password,
					pin,
				}) = screen.merge.take()
				else {
					unreachable!()
				};
				let pin = (!pin.is_empty()).then_some(pin);
				let cancel = Arc::new(AtomicBool::new(false));
				screen.merge = Some(MergePanel::Opening {
					label: candidate.source.label(),
					cancel: MergeCancel(Arc::clone(&cancel)),
				});
				self.status = if candidate.has_slots() {
					"Touch your security key when it blinks."
				} else {
					"Opening the copy…"
				}
				.into();
				let (send, receive) = iced::futures::channel::oneshot::channel();
				let worker = Arc::clone(&cancel);
				let started = std::thread::Builder::new().spawn(move || {
					let result = candidate.open(password, pin, &worker).map(Arc::new);
					let _ = send.send(result);
				});
				if let Err(err) = started {
					screen.merge = None;
					self.status = format!("Could not start opening the copy: {err}");
					return Task::none();
				}
				return Task::perform(
					async move {
						receive
							.await
							.unwrap_or_else(|_| Err("Opening the copy stopped.".into()))
					},
					move |result| Message::MergeOpened(Arc::clone(&cancel), result),
				);
			}
			Message::MergeOpened(token, result) => {
				if !matches!(&screen.merge, Some(MergePanel::Opening { cancel, .. }) if Arc::ptr_eq(&token, &cancel.0))
				{
					return Task::none();
				}
				screen.merge = None;
				self.status.clear();
				if blocked || screen.busy {
					self.status = "Not merged: the vault changed while merging. Try again.".into();
				} else {
					match result {
						Ok(opened) => {
							screen.merge = Some(MergePanel::Choose {
								opened,
								confirm: None,
							})
						}
						Err(err) => self.status = err,
					}
				}
			}
			Message::MergeKeep(_) | Message::MergeConfirm => {
				let Some(MergePanel::Choose { opened, confirm }) = &mut screen.merge else {
					return Task::none();
				};
				if blocked || screen.busy {
					screen.merge = None;
					self.status = "Not merged: the vault changed while merging. Try again.".into();
					return Task::none();
				}
				let keep = match message {
					Message::MergeKeep(keep) if confirm.is_none() => {
						let losses = merge_losses(opened, keep);
						if !losses.is_empty() {
							self.status = losses.join(" ");
							*confirm = Some(keep);
							return Task::none();
						}
						keep
					}
					Message::MergeConfirm => match *confirm {
						Some(keep) => keep,
						None => return Task::none(),
					},
					_ => return Task::none(),
				};
				let result = self.vault.finish_protection_merge(opened, keep);
				screen.merge = None;
				self.status = match result {
					Ok(line) => {
						if self.keys.is_some() {
							self.keys = Some(Box::new(KeysScreen::new(&self.vault.database)));
						}
						self.refresh_after_merge();
						line
					}
					Err(err) => err,
				};
			}
			Message::MergeCancel => {
				screen.merge = None;
				self.status.clear();
			}
			_ => unreachable!("not a protection merge action"),
		}
		Task::none()
	}

	fn update_versions(&mut self, message: &Message) -> bool {
		match message {
			Message::SiblingTab(tab) => {
				self.confirm_delete = false;
				if self.draft && tab.is_some() {
					self.status =
						"Set or revert the open entry before viewing another version.".into();
				} else {
					self.version_selected = tab.filter(|&tab| tab < self.versions.len());
					self.version_secrets.clear();
					self.split_name = None;
					self.rename_name = None;
					self.close_generator();
				}
			}
			Message::SiblingReveal => {
				if self.version_secrets.is_empty() {
					if let Some(version) = self
						.version_selected
						.and_then(|index| self.versions.get(index))
					{
						self.version_secrets.extend(
							components::version_secret_fields(version.entry.kind())
								.iter()
								.map(|&(_, id)| (id, version.entry.get_field(id))),
						);
					}
				} else {
					self.version_secrets.clear();
				}
			}
			Message::SplitVersion => self.split_name = Some(String::new()),
			Message::SplitName(name) => {
				if let Some(input) = &mut self.split_name {
					input.clone_from(name);
				}
			}
			Message::CancelSplit => self.split_name = None,
			Message::KeepVersion | Message::ConfirmSplit => {
				let Some(original) = self.opened.clone() else {
					return true;
				};
				let Some(version) = self.version_selected.and_then(|tab| self.versions.get(tab))
				else {
					return true;
				};
				let (result, selected) = if matches!(message, Message::KeepVersion) {
					(
						self.vault.database.keep_one(&original, version.stamp),
						version.entry.get_name().to_owned(),
					)
				} else {
					let Some(name) = self.split_name.as_deref() else {
						return true;
					};
					(
						self.vault
							.database
							.keep_both(&original, version.stamp, name),
						name.to_owned(),
					)
				};
				match result {
					Ok(()) => {
						self.unsaved = true;
						self.set_count += 1;
						self.set_names.insert(selected.clone(), self.set_count);
						if original != selected
							&& self.vault.database.entry_kind(&original).is_none()
						{
							self.set_names.remove(&original);
						}
						self.refresh_list();
						self.open(&selected);
						self.status =
							"Version kept. Save before locking to keep these changes.".into();
					}
					Err(error) => self.status = error.to_string(),
				}
			}
			_ => return false,
		}
		true
	}

	/// Whether the chip in effect lets this entry's row through.
	fn chip_allows(&self, name: &str) -> bool {
		let row = self.rows.iter().find(|row| row.name == name);
		match &self.filter {
			ListFilter::All => true,
			ListFilter::Tag(tag) => row.is_some_and(|row| row.tags.iter().any(|own| **own == *tag)),
			ListFilter::Weak => row.is_some_and(|row| row.weak),
		}
	}

	fn close_list(&mut self) {
		self.list_open = false;
		self.list_cursor = None;
	}

	/// Where the open entry stands among the rows shown, when find text or
	/// a chip narrows them.
	fn find_count(&self) -> String {
		if self.query.trim().is_empty() && self.filter == ListFilter::All {
			return String::new();
		}
		let names = self.visible_names();
		let at = self
			.opened
			.as_ref()
			.and_then(|opened| names.iter().position(|name| name == opened));
		let count = match (at, names.len()) {
			(_, 0) => "no match".to_owned(),
			(Some(i), total) => format!("{} of {total}", i + 1),
			(None, 1) => "1 match".to_owned(),
			(None, total) => format!("{total} matches"),
		};
		match &self.filter {
			ListFilter::All => count,
			ListFilter::Tag(tag) => format!("{tag}: {count}"),
			ListFilter::Weak => format!("weak: {count}"),
		}
	}

	fn visible_names(&self) -> Vec<String> {
		visible(&self.rows, &self.query, &self.matches, &self.filter)
			.into_iter()
			.map(|row| row.name.clone())
			.collect()
	}

	/// Shows another entry, or none, in the editor. The reveals, the
	/// generator's preview and any draft go; a dropped draft is named in the
	/// returned notice, never saved.
	fn show(&mut self, entry: Option<PasswordEntry>) -> &'static str {
		self.is_password_visible = false;
		self.is_pin_visible = false;
		self.is_note_visible = false;
		self.keypad = None;
		self.is_descriptor_visible = false;
		self.word_prefix.zeroize();
		self.note = text_editor::Content::new();
		self.rename_name = None;
		self.opened = entry.as_ref().map(|entry| entry.get_name().to_owned());
		self.password_entry = entry.unwrap_or_default();
		self.inspect = None;
		self.checklist_add.zeroize();
		self.close_generator();
		self.load_versions(true);
		self.refresh_history();
		if std::mem::take(&mut self.draft) {
			" Unset edits were discarded."
		} else {
			""
		}
	}

	/// Whether the entry on screen already holds a wallet's backup: a
	/// recovery phrase, a descriptor or a fingerprint. A new recovery phrase
	/// is another wallet, so it never goes beside them.
	fn holds_backup(&self) -> bool {
		let entry = &self.password_entry;
		!entry.get_password().trim().is_empty()
			|| !entry.get_descriptor().trim().is_empty()
			|| !entry.get_fingerprint().trim().is_empty()
	}

	/// Makes a recovery phrase (ADR 0070): into this entry while it holds no
	/// backup, else into a new Bitcoin entry, leaving this one as stored.
	fn generate_phrase(&mut self, words: usize) {
		let holds = self.holds_backup();
		if holds && self.draft {
			self.status = "Set or revert this entry's edits first: the new recovery phrase goes into a new entry.".into();
			return;
		}
		let phrase = match bitcoin::generate_phrase(words) {
			Ok(phrase) => phrase,
			Err(_) => {
				self.status =
					"No recovery phrase was made: the system's random source failed.".into();
				return;
			}
		};
		if holds {
			self.show(None);
			self.password_entry.set_bitcoin(true);
		}
		self.password_entry.set_password(&phrase);
		self.is_password_visible = true;
		self.draft = true;
		self.close_generator();
		self.status = format!(
			"Recovery phrase generated{}: {words} words. Write it down, then Set entry to keep it.",
			if holds { " in a new entry" } else { "" }
		);
	}

	/// Puts a derived value into the entry's field if that field is empty.
	fn inspect_fill(&mut self, field: InspectField) {
		let Some(inspect) = self.inspect.as_mut() else {
			return;
		};
		let entry = &mut self.password_entry;
		let filled = match field {
			InspectField::Fingerprint if entry.get_fingerprint().trim().is_empty() => {
				entry.set_fingerprint(&inspect.view.fingerprint);
				"Fingerprint"
			}
			InspectField::Path if entry.get_derivation_path().trim().is_empty() => {
				entry.set_derivation_path(&inspect.view.path.replace('h', "'"));
				"Derivation path"
			}
			InspectField::Descriptor if entry.get_descriptor().trim().is_empty() => {
				entry.set_descriptor(&inspect.view.descriptor);
				"Descriptor"
			}
			_ => return,
		};
		inspect.compare(entry);
		self.draft = true;
		self.status = format!("{filled} filled in. Set the entry to keep it.");
	}

	/// Adds a word to the end of the revealed recovery phrase.
	fn add_word(&mut self, word: &str) {
		if !self.is_password_visible {
			return;
		}
		let phrase = self.password_entry.get_password();
		let mut joined = Zeroizing::new(String::with_capacity(phrase.len() + word.len() + 1));
		joined.push_str(phrase.trim_end());
		if !joined.is_empty() {
			joined.push(' ');
		}
		joined.push_str(word);
		self.password_entry.set_password(&joined);
		self.word_prefix.zeroize();
		self.draft = true;
	}

	/// The kind of the stored entry the editor opened, if it opened one.
	fn stored_kind(&self) -> Option<EntryKind> {
		let name = self.opened.as_ref()?;
		self.vault.database.entry_kind(name)
	}

	/// Changes the items of the checklist on screen (ADR 0076). On a stored
	/// checklist the change goes into the stored entry at once and the vault
	/// is unsaved: a tick is not an edit to set. On a new one it is part of
	/// the draft. Nothing is written to disk either way. Returns whether
	/// `change` changed anything.
	fn change_items(&mut self, change: impl FnOnce(&mut Checklist) -> bool) -> bool {
		if self.password_entry.kind() != EntryKind::Checklist {
			return false;
		}
		let mut items = self.password_entry.checklist();
		if items.is_oversized() {
			// Nothing of it is changed or written: the items on screen are
			// only the first of the note (ADR 0078).
			self.status = components::oversized_note();
			return false;
		}
		if !change(&mut items) {
			return false;
		}
		self.password_entry.set_checklist(&items);
		let db = &self.vault.database;
		let stored = self
			.opened
			.clone()
			.filter(|_| self.stored_kind() == Some(EntryKind::Checklist))
			.and_then(|name| Some((db.get_password_entry_by_name(&name)?, name)));
		let keep = match stored {
			Some((mut stored, name)) => {
				// The items on screen are the stored ones plus this change:
				// nothing else edits them.
				stored.set_checklist(&items);
				db.set_password_entry(stored);
				self.set_count += 1;
				self.set_names.insert(name, self.set_count);
				self.unsaved = true;
				components::SAVE_BEFORE_LOCKING
			}
			None => {
				self.draft = true;
				"Set entry to keep it."
			}
		};
		self.status = format!("{} of {} checked. {keep}", items.checked(), items.len());
		true
	}

	/// Adds an item for each line of `text` to the checklist on screen, all
	/// of them or none (ADR 0078). Text whose items do not all fit under the
	/// limit is handed back, with the status saying why.
	fn add_items(&mut self, text: Zeroizing<String>) -> Option<Zeroizing<String>> {
		let items = self.password_entry.checklist();
		if self.password_entry.kind() == EntryKind::Checklist
			&& !items.is_oversized()
			&& !items.has_room_for(&text)
		{
			self.status = format!(
				"Not added: a checklist holds at most {} items, and these {} do not fit beside its {}.",
				components::grouped_count(MAX_ITEMS),
				components::grouped_count(Checklist::count(&text)),
				components::grouped_count(items.len()),
			);
			return Some(text);
		}
		self.change_items(|items| items.add(&text) > 0);
		None
	}

	fn close_generator(&mut self) {
		self.phrase_generator_open = false;
		self.generator_open = false;
		self.preview = None;
		self.preview_revealed = false;
	}

	/// A new preview from the current choice, or none if the choice is out
	/// of range.
	fn draw_preview(&mut self) {
		self.preview = generator::generate(&self.generator.kind());
	}

	/// Rebuilds the rows and the find after entries changed. A chip whose
	/// tag or weak entries are gone falls back to All.
	fn refresh_list(&mut self) {
		self.rows = load_rows(&self.vault.database);
		self.matches = self.vault.database.find(&self.query);
		let keep = match &self.filter {
			ListFilter::All => true,
			ListFilter::Tag(tag) => self
				.rows
				.iter()
				.any(|row| row.tags.iter().any(|own| **own == *tag)),
			ListFilter::Weak => self.rows.iter().any(|row| row.weak),
		};
		if !keep {
			self.filter = ListFilter::All;
		}
	}

	fn open(&mut self, name: &str) -> String {
		let entry = self.vault.database.get_password_entry_by_name(name);
		let found = entry.is_some();
		let dropped = self.show(entry);
		if found {
			format!("Entry retrieved.{dropped}")
		} else {
			format!("No entry named '{name}'.{dropped}")
		}
	}

	/// The editor and its popovers as the view draws them.
	fn editor_view(&self) -> components::EditorView<'_> {
		let set = self.set_names.len();
		components::EditorView {
			vault_name: self.vault.database.meta("db_name").unwrap_or_default(),
			query: &self.query,
			find_count: self.find_count(),
			entry: &self.password_entry,
			is_stored: self.opened.is_some(),
			history_available: self.history_available,
			stored_kind: self.stored_kind(),
			checklist_add: &self.checklist_add,
			revealed: components::Revealed {
				password: self.is_password_visible,
				pin: self.is_pin_visible,
				note: self.is_note_visible,
				descriptor: self.is_descriptor_visible,
			},
			word_prefix: &self.word_prefix,
			note: &self.note,
			draft: self.draft,
			unsaved: match (set, self.unsaved) {
				(0, false) => None,
				(0, true) => Some("Not saved".into()),
				(n, _) => Some(format!("{n} set, not saved")),
			},
			list: self.list_open.then(|| components::ListView {
				chips: self.chips(),
				rows: self.row_views(),
				cursor: self.list_cursor,
				opened: self.opened.as_deref(),
				finding: !self.query.trim().is_empty(),
			}),
			phrase_generator: self.phrase_generator_open.then(|| self.holds_backup()),
			versions: &self.versions,
			version_selected: self.version_selected,
			version_secrets: &self.version_secrets,
			split_name: self.split_name.as_deref(),
			rename_name: self.rename_name.as_deref(),
			writer_file: self.version_writer,
			generator: self.generator_open.then_some(components::GeneratorView {
				choice: &self.generator,
				preview: self.preview.as_ref().map(|secret| secret.as_str()),
				revealed: self.preview_revealed,
			}),
			status: &self.status,
		}
	}

	/// All with the count, each tag, and the weak passwords if any.
	fn chips(&self) -> Vec<components::Chip> {
		let mut tags: BTreeMap<&str, usize> = BTreeMap::new();
		for row in &self.rows {
			for tag in &row.tags {
				*tags.entry(tag).or_default() += 1;
			}
		}
		let weak = self.rows.iter().filter(|row| row.weak).count();
		let mut chips = vec![components::Chip {
			label: format!("All {}", self.rows.len()),
			on: self.filter == ListFilter::All,
			amber: false,
			filter: ListFilter::All,
		}];
		for tag in tags.keys() {
			let filter = ListFilter::Tag((*tag).to_owned());
			chips.push(components::Chip {
				label: (*tag).to_owned(),
				on: self.filter == filter,
				amber: false,
				filter,
			});
		}
		if weak > 0 {
			chips.push(components::Chip {
				label: format!("{weak} weak"),
				on: self.filter == ListFilter::Weak,
				amber: true,
				filter: ListFilter::Weak,
			});
		}
		chips
	}

	/// The rows shown, flagged `set` or `weak`.
	fn row_views(&self) -> Vec<components::RowView<'_>> {
		visible(&self.rows, &self.query, &self.matches, &self.filter)
			.into_iter()
			.map(|row| components::RowView {
				name: &row.name,
				username: &row.username,
				kind: row.kind,
				has_siblings: row.has_siblings,
				flag: if self.set_names.contains_key(&row.name) {
					Some("set")
				} else if row.weak {
					Some("weak")
				} else {
					None
				},
			})
			.collect()
	}

	/// The list, find, editor and generator messages (ADR 0022). Returns
	/// None for a message this does not handle.
	fn update_panes(&mut self, message: &Message) -> Option<Task<Message>> {
		let db = self.vault.database.clone();
		match message {
			Message::QueryInput(text) => {
				self.matches = db.find(text);
				self.query = text.clone();
				self.open_list();
				// Typing puts the cursor on the first row shown.
				self.list_cursor = (!self.visible_names().is_empty()).then_some(0);
			}
			Message::QuerySubmit => {
				// The exact name if it is shown, else the first row shown,
				// else the tag.N form the core still answers.
				let names = self.visible_names();
				let query = self.query.trim().to_owned();
				let cursor = self
					.list_cursor
					.filter(|_| self.list_open)
					.and_then(|index| names.get(index));
				let pick = cursor
					.or(names.iter().find(|name| **name == query))
					.or(names.first())
					.cloned();
				self.close_list();
				if let Some(name) = pick {
					if self.opened.as_deref() != Some(&name) {
						self.status = self.open(&name);
					}
				} else if let Some(entry) = (!query.is_empty())
					.then(|| db.query(&query))
					.flatten()
					.filter(|entry| self.chip_allows(entry.get_name()))
				{
					// The open entry again keeps its edits, as a row press does.
					if self.opened.as_deref() != Some(entry.get_name()) {
						let dropped = self.show(Some(entry));
						self.status = format!("Entry retrieved.{dropped}");
					}
				} else {
					self.status = "No entry matches.".into();
				}
			}
			Message::OpenEntry(name) => {
				self.close_list();
				// Pressing the open row again keeps its edits.
				if self.opened.as_deref() != Some(name) {
					self.status = self.open(name);
				}
			}
			Message::FilterChosen(filter) => {
				self.filter = filter.clone();
				self.list_cursor = (!self.visible_names().is_empty()).then_some(0);
			}
			Message::FocusFind => {
				self.open_list();
				return Some(operation::focus("find"));
			}
			Message::ToggleList => {
				if self.list_open {
					self.close_list();
				} else {
					// Find takes the keys, so Enter and the arrows act on
					// the results the toggle opened.
					self.open_list();
					return Some(operation::focus("find"));
				}
			}
			Message::ListCursor(step) => {
				let count = self.visible_names().len();
				if !self.list_open || count == 0 {
					return Some(Task::none());
				}
				let index = match (self.list_cursor, *step > 0) {
					(Some(i), true) => (i + 1) % count,
					(Some(i), false) => (i + count - 1) % count,
					(None, true) => 0,
					(None, false) => count - 1,
				};
				self.list_cursor = Some(index);
				// Rows are one height, so this fraction keeps the row in view.
				let y = if count > 1 {
					index as f32 / (count - 1) as f32
				} else {
					0.0
				};
				return Some(operation::snap_to(
					"list",
					RelativeOffset {
						x: None,
						y: Some(y),
					},
				));
			}
			Message::Escape => {
				self.close_list();
				self.close_generator();
				self.rename_name = None;
				self.inspect = None;
			}
			Message::NavigatePrevious | Message::NavigateNext => {
				let forward = matches!(message, Message::NavigateNext);
				let which = if forward { "Next" } else { "Previous" };
				let names = self.visible_names();
				// No row shown: leave the editor, and its draft, alone.
				if names.is_empty() {
					self.status = format!("{which}: no entry shown.");
					return Some(Task::none());
				}
				let at = self
					.opened
					.as_ref()
					.and_then(|opened| names.iter().position(|name| name == opened));
				let index = match (at, forward) {
					(Some(i), true) => (i + 1) % names.len(),
					(Some(i), false) => (i + names.len() - 1) % names.len(),
					(None, true) => 0,
					(None, false) => names.len() - 1,
				};
				if at != Some(index) {
					self.status = self.open(&names[index]);
				}
				self.close_list();
			}
			Message::PasswordEntryNew => {
				let dropped = self.show(None);
				self.status = format!("New entry: name it, fill it in, then Set entry.{dropped}");
			}
			Message::PasswordEntryRevert => {
				if !self.draft {
					self.status = "Nothing to revert.".into();
				} else {
					let entry = self
						.opened
						.as_ref()
						.and_then(|name| db.get_password_entry_by_name(name));
					self.show(entry);
					self.status = "Unset edits reverted.".into();
				}
			}
			Message::PasswordEntrySet => {
				let name = self.password_entry.get_name().to_owned();
				let copied_from = self.opened.clone().filter(|old| old != &name);
				if name.is_empty() {
					self.status = "Name cannot be empty.".into();
					return Some(Task::none());
				}
				let entry = &self.password_entry;
				let kind = entry.kind();
				let bitcoin = kind == EntryKind::Bitcoin;
				if db.is_merge_name(&name) {
					self.status =
						"That name is used by the vault’s merge record. Choose another name."
							.into();
					return Some(Task::none());
				}
				let old = db.get_password_entry_by_name(&name);
				// The entry on screen is the stored one, opened and set again.
				let is_opened = self.opened.as_deref() == Some(name.as_str());
				match (db.replaces(&name, kind), db.entry_kind(&name)) {
					// What a later Keptino wrote is never stored, nor stored
					// over (ADR 0074).
					(Replace::Unknown, _) => {
						self.status = format!("'{name}' {LATER_VERSION}");
						return Some(Task::none());
					}
					// No entry is stored over one of another kind: a login must
					// not overwrite a recovery phrase, nor a note a checklist.
					// A stored entry keeps its kind, so this is always a new
					// or renamed entry meeting another's name (ADR 0081).
					(Replace::CrossKind, Some(stored)) => {
						self.status = format!(
							"'{name}' is already a {} entry. Choose another name.",
							stored.label(),
						);
						return Some(Task::none());
					}
					_ => {}
				}
				// A new or renamed entry never replaces another entry of the
				// same name without a second press (ADR 0059).
				if old.is_some() && !is_opened && !self.confirm_replace {
					self.confirm_replace = true;
					self.status = format!(
						"Replace the stored entry '{name}'? Press Set entry again to replace it."
					);
					return Some(Task::none());
				}
				// A BIP39 passphrase beside its recovery phrase is asked once,
				// unless this very entry already stored one.
				let had_passphrase = is_opened
					&& old
						.as_ref()
						.is_some_and(|old| old.is_bitcoin() && !old.get_pin().is_empty());
				if bitcoin
					&& !entry.get_pin().is_empty()
					&& !had_passphrase
					&& !self.confirm_passphrase
				{
					self.confirm_passphrase = true;
					self.status = "Anyone who opens this vault will have both the recovery phrase and its BIP39 passphrase. Press Set entry again to store them together.".into();
					return Some(Task::none());
				}
				self.confirm_passphrase = false;
				self.confirm_replace = false;
				let note = entry.get_note();
				let (mut stored, is_new) = match old {
					Some(old) => (old, false),
					None => {
						let mut fresh = PasswordEntry::new();
						fresh.set_name(&name);
						(fresh, true)
					}
				};
				stored.set_username(entry.get_username());
				stored.set_password(&entry.get_password());
				stored.set_pin(&entry.get_pin());
				stored.set_url(entry.get_url());
				stored.set_tags(entry.get_tags());
				stored.set_note(&note);
				// Only a Bitcoin backup takes the Bitcoin fields.
				if stored.kind() != kind {
					stored.set_kind(kind);
				}
				if bitcoin {
					stored.set_descriptor(&entry.get_descriptor());
					stored.set_fingerprint(entry.get_fingerprint());
					stored.set_derivation_path(entry.get_derivation_path());
				}
				if !db.set_password_entry(stored.clone()) {
					self.status = format!("'{name}' {LATER_VERSION}");
					return Some(Task::none());
				}
				if is_new {
					self.password_entry = stored;
				}
				self.opened = Some(name.clone());
				self.rename_name = None;
				self.set_count += 1;
				self.set_names.insert(name.clone(), self.set_count);
				self.draft = false;
				self.unsaved = true;
				// A set can add or drop the tag or name the find matches.
				self.refresh_list();
				if !is_opened || is_new {
					self.load_versions(false);
					self.refresh_history();
				}
				self.status = if let Some(old) = copied_from {
					format!(
						"Stored a copy as '{name}'; '{old}' is unchanged. Use Rename to rename an entry."
					)
				} else if is_new {
					"New entry set. Save to keep it.".into()
				} else {
					"Entry set. Save to keep it.".into()
				};
			}
			Message::PasswordEntryRename | Message::PasswordEntryRenameConfirm => {
				let Some(old) = self.opened.clone() else {
					self.status = "Set the entry before renaming.".into();
					return Some(Task::none());
				};
				if self.draft {
					self.status = "Set or revert your changes before renaming.".into();
				} else if matches!(message, Message::PasswordEntryRename) {
					if self.password_entry.kind() == EntryKind::Unknown {
						self.status = "Update Keptino to rename this entry.".into();
					} else {
						self.close_list();
						self.close_generator();
						self.version_selected = None;
						self.version_secrets.clear();
						self.split_name = None;
						self.rename_name = Some(String::new());
						return Some(operation::focus("rename-entry"));
					}
				} else if let Some(new) = self.rename_name.as_deref() {
					match db.rename(&old, new) {
						Ok(()) => {
							let new = new.to_owned();
							self.unsaved = true;
							self.set_count += 1;
							self.set_names.remove(&old);
							self.set_names.insert(new.clone(), self.set_count);
							if self.query.trim() == old {
								self.query.clone_from(&new);
							}
							self.refresh_list();
							self.open(&new);
							self.list_cursor =
								self.visible_names().iter().position(|name| name == &new);
							self.status = format!("Renamed '{old}' to '{new}'. Save to keep it.");
						}
						Err(error) => self.status = error.message(new),
					}
				}
			}
			Message::PasswordEntryRenameInput(name) => {
				if let Some(input) = &mut self.rename_name {
					input.clone_from(name);
				}
			}
			Message::PasswordEntryRenameCancel => self.rename_name = None,
			Message::PasswordEntryDelete => {
				// Delete removes the stored entry that was opened, never the
				// one the Name field happens to name: typing another entry's
				// name there must not put that entry in reach (ADR 0078).
				let Some(name) = self.opened.clone() else {
					self.status = "Nothing to delete: this entry is not stored.".into();
					return Some(Task::none());
				};
				if self.draft {
					self.confirm_delete = false;
					self.status =
						format!("Set or revert the edits to '{name}' before deleting it.");
				} else if !self.confirm_delete {
					self.confirm_delete = true;
					let extra = if self
						.rows
						.iter()
						.any(|row| row.name == name && row.has_siblings)
					{
						" This deletes its other versions too."
					} else {
						""
					};
					let history = if self.history_available {
						" This deletes its history too."
					} else {
						""
					};
					self.status =
						format!("Delete '{name}'?{extra}{history} Press Delete again to confirm.");
				} else {
					self.confirm_delete = false;
					if db.delete_password_entry(&name) {
						self.show(None);
						self.set_names.remove(&name);
						self.unsaved = true;
						self.refresh_list();
						self.status = format!("Entry '{name}' deleted. Save to make it permanent.");
					} else {
						self.status = format!("No saved entry named '{name}'.");
					}
				}
			}
			Message::PasswordEntryNameInput(text) => self.password_entry.set_name(text),
			Message::PasswordEntryUsernameInput(text) => self.password_entry.set_username(text),
			Message::PasswordEntryUrlInput(text) => self.password_entry.set_url(text),
			Message::PasswordEntryTagsInput(text) => self.password_entry.set_tags(text),
			// Hidden fields take no input; the inputs are read-only then too.
			Message::PasswordEntryPasswordInput(text) => {
				if self.is_password_visible {
					self.password_entry.set_password(text);
				}
			}
			Message::PasswordEntryPinInput(text) => {
				if self.is_pin_visible {
					self.password_entry.set_pin(text);
				}
			}
			Message::EntryKindChosen(kind) => {
				// A new entry takes any kind this build knows. A stored one
				// keeps the kind it was set with (ADR 0081).
				let allowed = self.opened.is_none() && *kind != EntryKind::Unknown;
				if allowed
					&& self.password_entry.kind() != *kind
					&& self.password_entry.set_kind(*kind)
				{
					self.draft = true;
					self.close_generator();
					self.keypad = None;
					// The note field is a login's note, a note's body and a
					// checklist's items. The editor is read again from the
					// entry on every change of kind, so text it held for the
					// kind before is never written back over the field
					// (ADR 0078). A checklist has no editor, and a new note,
					// with nothing to hide yet, opens for typing.
					self.is_note_visible = *kind != EntryKind::Checklist
						&& (self.is_note_visible
							|| (*kind == EntryKind::Note && self.opened.is_none()));
					self.note = if self.is_note_visible {
						text_editor::Content::with_text(&self.password_entry.get_note())
					} else {
						text_editor::Content::new()
					};
				}
			}
			Message::ChecklistToggle(index) => {
				let index = *index;
				self.change_items(|items| items.toggle(index));
			}
			Message::ChecklistRemove(index) => {
				let index = *index;
				self.change_items(|items| items.remove(index));
			}
			Message::ChecklistAddInput(text) => {
				if self.password_entry.kind() == EntryKind::Checklist {
					// A new wrapper, so the old text is wiped as it drops.
					self.checklist_add = text.clone();
				}
			}
			Message::ChecklistAdd => {
				let text = std::mem::take(&mut self.checklist_add);
				// Text that does not fit stays in the field to be cut down.
				if let Some(text) = self.add_items(text) {
					self.checklist_add = text;
				}
			}
			// Lines pasted into the Add field are items at once; the field
			// keeps what was typed. Lines that do not fit are still on the
			// clipboard they came from.
			Message::ChecklistPaste(text) => {
				self.add_items(text.clone());
			}
			Message::ChecklistClearChecked => {
				let checked = self.password_entry.checklist().checked();
				if self.password_entry.kind() != EntryKind::Checklist || checked == 0 {
					self.status = "No checked item to clear.".into();
				} else if !self.confirm_clear {
					self.confirm_clear = true;
					self.status = format!(
						"Remove the {checked} checked {}? Press Clear checked again to confirm.",
						if checked == 1 { "item" } else { "items" }
					);
				} else {
					self.confirm_clear = false;
					self.change_items(|items| items.clear_checked() > 0);
				}
			}
			Message::BitcoinDescriptorInput(text) => {
				if self.is_descriptor_visible {
					self.password_entry.set_descriptor(text);
				}
			}
			Message::BitcoinFingerprintInput(text) => self.password_entry.set_fingerprint(text),
			Message::BitcoinPathInput(text) => self.password_entry.set_derivation_path(text),
			Message::ToggleDescriptorVisibility => {
				self.is_descriptor_visible = !self.is_descriptor_visible;
			}
			Message::WordPickerInput(text) => {
				if self.is_password_visible {
					// A new wrapper, so the old letters are wiped as it drops.
					self.word_prefix = Zeroizing::new(text.trim().to_ascii_lowercase());
				}
			}
			Message::WordPicked(word) => self.add_word(word),
			Message::WordPickerSubmit => {
				match bitcoin::identify_word(&self.word_prefix) {
					Some(word) => self.add_word(word),
					None if self.word_prefix.is_empty() => {}
					None => {
						self.status = "Those letters do not identify one BIP39 word: type more, or click a word.".into();
					}
				}
			}
			Message::RemoveLastWord => {
				if self.is_password_visible {
					let phrase = self.password_entry.get_password();
					let kept = phrase
						.trim_end()
						.rsplit_once(char::is_whitespace)
						.map_or("", |(rest, _)| rest);
					if kept.len() != phrase.len() {
						self.password_entry.set_password(kept.trim_end());
						self.draft = true;
					}
				}
			}
			Message::TogglePhraseGenerator => {
				if self.phrase_generator_open {
					self.close_generator();
				} else if self.password_entry.is_bitcoin() {
					self.close_list();
					self.close_generator();
					self.phrase_generator_open = true;
				}
			}
			Message::GeneratePhrase(words) => {
				if self.password_entry.is_bitcoin() {
					self.generate_phrase(*words);
				}
			}
			Message::ShowInspect => {
				if self.password_entry.is_bitcoin() {
					self.close_list();
					self.close_generator();
					self.keypad = None;
					match Inspect::of(&self.password_entry) {
						Ok(inspect) => {
							self.status = "Compare the receive addresses with your hardware wallet's own screen.".into();
							self.inspect = Some(Box::new(inspect));
						}
						Err(why) => self.status = why,
					}
				}
			}
			Message::HideInspect => {
				self.inspect = None;
				self.status = String::new();
			}
			Message::InspectToggleDetails => {
				if let Some(inspect) = self.inspect.as_mut() {
					inspect.details = !inspect.details;
				}
			}
			Message::InspectFill(field) => self.inspect_fill(*field),
			Message::CopyAddress(index) => {
				if let Some(address) = self
					.inspect
					.as_ref()
					.and_then(|inspect| inspect.view.receive.get(*index))
				{
					self.last_copy_time = Some(Instant::now());
					self.status = format!("Receive address {index} copied.");
					clipboard::copy(Zeroizing::new(address.clone()), COPY_TIMEOUT);
				}
			}
			Message::PasswordEntryNoteAction(action) => {
				// A checklist has no note editor; its items are the field.
				if self.is_note_visible && self.password_entry.kind() != EntryKind::Checklist {
					self.note.perform(action.clone());
					// Only an edit changes the text. A click, a selection or
					// a scroll writes nothing back.
					if action.is_edit() {
						self.password_entry
							.set_note(&Zeroizing::new(self.note.text()));
					}
				}
			}
			Message::ToggleGenerator => {
				if self.generator_open {
					self.close_generator();
				} else {
					self.close_list();
					self.generator_open = true;
					self.preview_revealed = false;
					self.draw_preview();
				}
			}
			Message::TogglePreviewVisibility => {
				self.preview_revealed = !self.preview_revealed;
			}
			Message::GeneratePassword => {
				self.draw_preview();
				if self.preview.is_none() {
					self.status = format!(
						"Nothing generated: choose a class and 1 to {} characters, or 1 to {} words.",
						generator::MAX_LENGTH,
						generator::MAX_WORDS
					);
				}
			}
			Message::UseGenerated => {
				if let Some(secret) = self.preview.take() {
					self.password_entry.set_password(&secret);
					self.draft = true;
					self.close_generator();
					self.status = format!(
						"Password filled in, {} bits. Set the entry to keep it.",
						generator::whole_bits(&self.generator.kind())
					);
				}
			}
			_ => return None,
		}
		Some(Task::none())
	}
}

enum AppState {
	Locked(Box<LockedState>),
	Unlocked(Box<UnlockedState>),
}

pub const APP_NAME: &str = "Keptino";
use clipboard::COPY_TIMEOUT;
const IDLE_TIMEOUT: Duration = Duration::from_secs(if cfg!(debug_assertions) { 60 } else { 240 });

pub type Result = iced::Result;

pub fn run() -> Result {
	application(new, update, view)
		.subscription(|app_state| {
			Subscription::batch(vec![
				keyboard_subscription(app_state),
				tick_subscription(app_state),
				// The desktop's close (Alt+F4, the compositor's close) asks
				// the app first, as the title bar's close does (ADR 0063).
				window::close_requests().map(|_| Message::CloseWindow),
			])
		})
		.theme(components::theme())
		.title(APP_NAME)
		.window(window::Settings {
			size: WINDOW_SIZE,
			position: window::Position::Centered,
			decorations: false,
			transparent: false,
			exit_on_close_request: false,
			platform_specific: window::settings::PlatformSpecific {
				application_id: "keptino".into(),
				..Default::default()
			},
			..Default::default()
		})
		.run()
}

/// The window: room for a Bitcoin entry with its word picker and the
/// grid of a 24-word recovery phrase before the editor has to scroll.
const WINDOW_SIZE: Size = Size::new(1000.0, 900.0);

fn new() -> AppState {
	AppState::Locked(Box::new(LockedState::fresh()))
}

/// Runs a keypad message: `None` when `message` is not the keypad's,
/// otherwise what Done hands over, if anything (ADR 0053).
fn keypad_step(
	keypad: &mut Option<Box<Keypad>>,
	message: &Message,
) -> Option<Option<(keypad::Target, Zeroizing<String>)>> {
	match message {
		Message::KeypadOpen(target) => *keypad = Some(Box::new(Keypad::open(*target))),
		Message::KeypadCancel => *keypad = None,
		Message::Escape if keypad.is_some() => *keypad = None,
		Message::KeypadDone => {
			return Some(
				keypad
					.take()
					.map(|keypad| (keypad.target, (*keypad).finish())),
			);
		}
		Message::KeypadPress(position) => {
			if let Some(keypad) = keypad {
				keypad.press(*position);
			}
		}
		Message::KeypadLayer(layer) => {
			if let Some(keypad) = keypad {
				keypad.set_layer(*layer);
			}
		}
		Message::KeypadBackspace => keypad.as_mut().map_or((), |keypad| keypad.backspace()),
		Message::KeypadClear => keypad.as_mut().map_or((), |keypad| keypad.clear()),
		Message::KeypadShuffle => keypad.as_mut().map_or((), |keypad| keypad.shuffle()),
		_ => return None,
	}
	Some(None)
}

fn update(app_state: &mut AppState, message: Message) -> Task<Message> {
	// The keypad does not open on an entry a later Keptino wrote: the
	// message goes on to be refused with the rest (ADR 0074).
	let refused = touches_entry(&message)
		&& matches!(app_state, AppState::Unlocked(state)
			if state.password_entry.kind() == EntryKind::Unknown || state.history.is_some());
	let keypad = match app_state {
		AppState::Locked(state) => &mut state.keypad,
		AppState::Unlocked(state) => &mut state.keypad,
	};
	if !refused && let Some(done) = keypad_step(keypad, &message) {
		let Some((target, value)) = done else {
			if let AppState::Unlocked(state) = app_state {
				state.last_interaction_time = Some(Instant::now());
			}
			return Task::none();
		};
		// An entry secret is set whether or not it is revealed: the keypad
		// is the input there.
		if let AppState::Unlocked(state) = app_state {
			state.last_interaction_time = Some(Instant::now());
			match target {
				keypad::Target::EntryPassword => {
					state.password_entry.set_password(&value);
					state.draft = true;
					return Task::none();
				}
				keypad::Target::EntryPin => {
					state.password_entry.set_pin(&value);
					state.draft = true;
					return Task::none();
				}
				// The letters go to the picker, which adds the word when
				// they identify one.
				keypad::Target::WordPrefix => {
					let _ = update(app_state, Message::WordPickerInput(value));
					return update(app_state, Message::WordPickerSubmit);
				}
				_ => {}
			}
		}
		return update(app_state, target.message(value));
	}
	match app_state {
		AppState::Locked(_) => update_locked(message, app_state),
		AppState::Unlocked(_) => update_unlocked(message, app_state),
	}
}

fn tick_subscription(app_state: &AppState) -> Subscription<Message> {
	if let AppState::Unlocked(_) = &app_state {
		Subscription::batch(vec![
			iced::time::every(Duration::from_secs(1)).map(|_| Message::Tick),
			session_lock::subscription(),
		])
	} else {
		Subscription::none()
	}
}

fn keyboard_subscription(_app_state: &AppState) -> Subscription<Message> {
	iced::event::listen_with(|event, status, _window| {
		// A focused input takes Escape to unfocus itself; the popovers close
		// on it all the same. Other keys count only when no widget took them.
		let escape = matches!(
			&event,
			Event::Keyboard(keyboard::Event::KeyPressed {
				key: keyboard::Key::Named(keyboard::key::Named::Escape),
				..
			})
		);
		(escape || matches!(status, iced::event::Status::Ignored)).then(|| key_message(event))
	})
}

fn key_message(event: Event) -> Message {
	match event {
		Event::Keyboard(keyboard::Event::KeyPressed { key, modifiers, .. }) => {
			// Ctrl+L locks at once, as in KeePassXC; the locked screen ignores it.
			if let keyboard::Key::Character(character) = key.as_ref()
				&& character.eq_ignore_ascii_case("l")
				&& modifiers.control()
			{
				Message::Lock
			} else if key == keyboard::Key::Named(keyboard::key::Named::Tab) {
				if modifiers.shift() {
					Message::FocusPrevious
				} else {
					Message::FocusNext
				}
			} else if let keyboard::Key::Character(character) = key.as_ref()
				&& character.eq_ignore_ascii_case("f")
				&& modifiers.control()
			{
				Message::FocusFind
			} else if key == keyboard::Key::Named(keyboard::key::Named::ArrowUp) {
				Message::ListCursor(-1)
			} else if key == keyboard::Key::Named(keyboard::key::Named::ArrowDown) {
				Message::ListCursor(1)
			} else if key == keyboard::Key::Named(keyboard::key::Named::Escape) {
				Message::Escape
			} else if key == keyboard::Key::Named(keyboard::key::Named::ArrowLeft) {
				if modifiers.control() {
					Message::NavigatePrevious
				} else {
					Message::None
				}
			} else if key == keyboard::Key::Named(keyboard::key::Named::ArrowRight) {
				if modifiers.control() {
					Message::NavigateNext
				} else {
					Message::None
				}
			} else {
				Message::None
			}
		}
		_ => Message::None,
	}
}

fn view(app_state: &AppState) -> Element<'_, Message> {
	match app_state {
		AppState::Locked(locked) => {
			let LockedState {
				db_name,
				db_password,
				db_pin,
				has_slots,
				choices,
				is_processing,
				status,
				creating,
				db_password_confirm,
				strength,
				keypad,
			} = &**locked;
			let screen = if *creating {
				components::create_screen(
					db_name,
					db_password,
					db_password_confirm,
					strength,
					is_processing,
					status,
				)
			} else {
				components::unlock_screen(
					db_name,
					db_password,
					db_pin,
					components::UnlockExtras {
						has_slots: *has_slots,
						choices,
					},
					is_processing,
					status,
				)
			};
			components::with_keypad(screen, keypad.as_deref())
		}
		AppState::Unlocked(state) => {
			let screen = match (
				&state.history,
				&state.health,
				&state.keys,
				&state.inspect,
				&state.storage,
			) {
				(Some(HistoryView::Panel(panel)), ..) => {
					components::history_panel(panel, state.history_question.as_ref(), &state.status)
				}
				(Some(HistoryView::Entry(history)), ..) => components::entry_history_screen(
					history,
					state.history_question.as_ref(),
					&state.status,
				),
				(None, Some(report), _, _, _) => components::health_screen(report, &state.status),
				(None, None, Some(keys), _, _) => components::keys_screen(keys, &state.status),
				(None, None, None, Some(inspect), _) => {
					components::inspect_screen(inspect, &state.status)
				}
				(None, None, None, None, Some(storage)) => {
					components::storage_screen(storage, &state.status)
				}
				(None, None, None, None, None) => components::editor_screen(state.editor_view()),
			};
			components::with_keypad(screen, state.keypad.as_deref())
		}
	}
}

fn update_locked(message: Message, app_state: &mut AppState) -> Task<Message> {
	let AppState::Locked(locked) = app_state else {
		unreachable!("update_locked called with non-Locked state")
	};
	let LockedState {
		db_name,
		db_password,
		db_pin,
		has_slots,
		choices,
		is_processing,
		status,
		creating,
		db_password_confirm,
		strength,
		..
	} = &mut **locked;
	if strength.update(&message) {
		return Task::none();
	}
	match message {
		Message::AttemptUnlock | Message::OpenCopy(_) => {
			if *is_processing || *creating {
				return Task::none();
			}
			let pick = match message {
				Message::OpenCopy(index) => match choices.get(index) {
					Some(choice) => Some(choice.pick.clone()),
					None => return Task::none(),
				},
				_ => None,
			};
			*is_processing = true;
			*status = if *has_slots {
				"Touch your security key when it blinks.".to_string()
			} else {
				String::new()
			};
			choices.clear();
			let db_name_clone = db_name.clone();
			let input = persistence::UnlockInput {
				password: std::mem::replace(db_password, Zeroizing::new(String::new())),
				pin: (!db_pin.is_empty())
					.then(|| std::mem::replace(db_pin, Zeroizing::new(String::new()))),
			};
			return Task::perform(
				async move {
					match pick {
						Some(pick) => persistence::open_copy(&db_name_clone, input, pick).await,
						None => persistence::load(&db_name_clone, input).await,
					}
				},
				Message::UnlockResult,
			);
		}
		Message::ToggleCreate => {
			if *is_processing {
				return Task::none();
			}
			*creating = !*creating;
			choices.clear();
			*db_password = Zeroizing::new(String::new());
			*db_password_confirm = Zeroizing::new(String::new());
			*status = if *creating {
				"The master password cannot be recovered. Keep it, and the pepper seed, safe."
					.into()
			} else {
				String::new()
			};
			if *creating {
				return strength.calibrate();
			}
		}
		Message::AttemptCreate => {
			if *is_processing || !*creating {
				return Task::none();
			}
			if db_password.is_empty() {
				*status = "Enter a master password for the new vault.".into();
				return Task::none();
			}
			if **db_password != **db_password_confirm {
				*status = "The two passwords differ.".into();
				*db_password_confirm = Zeroizing::new(String::new());
				return Task::none();
			}
			let cost = match strength.cost() {
				Ok(cost) => cost,
				Err(err) => {
					*status = err;
					return Task::none();
				}
			};
			*is_processing = true;
			*status = "Creating the vault; deriving the key takes a moment.".into();
			*db_password_confirm = Zeroizing::new(String::new());
			let password = std::mem::replace(db_password, Zeroizing::new(String::new()));
			let db_name_clone = db_name.clone();
			return Task::perform(
				async move {
					persistence::create(&db_name_clone, password, cost)
						.await
						.map_err(Refusal::Message)
				},
				Message::UnlockResult,
			);
		}
		Message::DbPasswordConfirmChanged(new_password) => {
			*db_password_confirm = new_password;
		}
		Message::UnlockResult(Err(refusal)) => {
			*is_processing = false;
			match refusal {
				Refusal::Message(message) => {
					choices.clear();
					*status = message;
				}
				Refusal::Choose { reason, copies } => {
					*choices = copies;
					*status = reason;
				}
			}
		}
		Message::UnlockResult(Ok(vault)) => {
			*app_state = AppState::Unlocked(Box::new(UnlockedState::new(vault)));
		}
		Message::DbNameChanged(new_db_name) => {
			*has_slots = persistence::local_has_slots(&new_db_name);
			*db_name = new_db_name;
		}
		Message::DbPinChanged(new_pin) => {
			*db_pin = new_pin;
		}
		Message::DbPasswordChanged(new_password) => {
			*db_password = new_password;
		}
		Message::CloseWindow => {
			return window::latest().and_then(window::close);
		}
		Message::DragWindow => {
			return window::latest().and_then(window::drag);
		}
		Message::FocusPrevious => {
			return focus_previous::<Id>().discard();
		}
		Message::FocusNext => {
			return focus_next::<Id>().discard();
		}
		_ => {}
	}
	Task::none()
}

/// The key number in a "Key N did not answer" message from a removal.
fn missing_key_number(err: &str) -> Option<usize> {
	err.strip_prefix("Key ")?
		.split_whitespace()
		.next()?
		.parse()
		.ok()
}

/// What the status says when an entry of an unknown kind is asked to change
/// or to show more than its name and tags; the entry's name goes before it.
const LATER_VERSION: &str =
	"was written by a later Keptino. This version shows it and cannot open or change it.";

/// Whether a message reveals, copies or edits a field of the entry on
/// screen. Opening, deleting and leaving the entry are not among them.
fn touches_entry(message: &Message) -> bool {
	matches!(
		message,
		Message::CopyUsername
			| Message::CopyPassword
			| Message::CopyPin
			| Message::CopyNote
			| Message::TogglePasswordVisibility
			| Message::TogglePinVisibility
			| Message::ToggleNoteVisibility
			| Message::ToggleDescriptorVisibility
			| Message::ToggleGenerator
			| Message::UseGenerated
			| Message::KeypadOpen(keypad::Target::EntryPassword | keypad::Target::EntryPin)
			| Message::EntryKindChosen(_)
			| Message::PasswordEntryNameInput(_)
			| Message::PasswordEntryUsernameInput(_)
			| Message::PasswordEntryUrlInput(_)
			| Message::PasswordEntryTagsInput(_)
			| Message::PasswordEntryPasswordInput(_)
			| Message::PasswordEntryPinInput(_)
			| Message::PasswordEntryNoteAction(_)
			| Message::PasswordEntrySet
	)
}

fn save_task(
	token: SaveToken,
	future: impl Future<Output = SaveStage> + Send + 'static,
) -> Task<Message> {
	Task::perform(future, move |stage| {
		Message::SaveStage(token.clone(), Arc::new(Mutex::new(Some(stage))))
	})
}

fn update_unlocked(message: Message, app_state: &mut AppState) -> Task<Message> {
	let AppState::Unlocked(state) = app_state else {
		unreachable!("update_unlocked called with locked state")
	};
	let message = match message {
		Message::StorageMergeAcross(_)
		| Message::MergePassword(_)
		| Message::MergePin(_)
		| Message::MergeOpen
		| Message::MergeOpened(..)
		| Message::MergeKeep(_)
		| Message::MergeConfirm
		| Message::MergeCancel => return state.update_protection_merge(message),
		Message::SaveStage(token, stage) => {
			if !state.vault.owns_save(&token) {
				return Task::none();
			}
			match stage.lock().unwrap_or_else(|err| err.into_inner()).take() {
				Some(SaveStage::Merge(batch)) => {
					if state.draft
						|| state.unsaved
						|| state.protection_changed_during_save
						|| state.keys.as_ref().is_some_and(|keys| keys.busy)
					{
						Message::SaveResult(batch.retry_message())
					} else {
						let revision = state.vault.database.revision();
						let uploading = state.vault.finish_save_merge(*batch);
						if state.vault.database.revision() != revision {
							state.refresh_after_merge();
						}
						return save_task(token, uploading);
					}
				}
				Some(SaveStage::Done(message, _)) => {
					if !message.starts_with("Not saved") && !state.draft && !state.unsaved {
						state.load_versions(state.version_selected.is_some());
					}
					Message::SaveResult(message)
				}
				None => return Task::none(),
			}
		}
		Message::StorageMergeDisplaced => {
			if state.saving
				|| state.draft
				|| state.unsaved
				|| state.keys.as_ref().is_some_and(|keys| keys.busy)
			{
				state.status =
					"Save or revert your edits before merging the displaced copy.".into();
				return Task::none();
			}
			let Some(shown) = state
				.storage
				.as_ref()
				.filter(|screen| screen.merge_displaced)
				.and_then(|screen| screen.displaced)
			else {
				return Task::none();
			};
			state.status = match state.vault.merge_displaced(shown.digest) {
				Ok(message) => {
					state.refresh_after_merge();
					message
				}
				Err(err) => err,
			};
			return Task::none();
		}
		Message::Escape if state.history.is_some() => Message::History(HistoryMessage::Back),
		message => message,
	};
	if state.history.is_some()
		&& (touches_entry(&message)
			|| matches!(
				message,
				Message::OpenEntry(_)
					| Message::NavigatePrevious
					| Message::NavigateNext
					| Message::FocusFind
					| Message::ToggleList
					| Message::PasswordEntryDelete
					| Message::PasswordEntryRename
					| Message::PasswordEntryRenameConfirm
					| Message::PasswordEntryNew
					| Message::PasswordEntryRevert
					| Message::SiblingTab(_)
					| Message::SiblingReveal
					| Message::KeepVersion
					| Message::SplitVersion
					| Message::ConfirmSplit
					| Message::SelectionCopied
			)) {
		return Task::none();
	}
	if state.update_versions(&message) {
		return Task::none();
	}
	if state.version_selected.is_some() && touches_entry(&message) {
		return Task::none();
	}
	let UnlockedState {
		is_password_visible,
		is_pin_visible,
		is_note_visible,
		last_interaction_time,
		status,
		confirm_delete,
		confirm_passphrase,
		confirm_replace,
		confirm_close,
		confirm_clear,
		is_descriptor_visible,
		draft,
		password_entry,
		..
	} = &mut **state;
	const IDLE_MESSAGE: &str = "Idle time remaining:";
	match message {
		Message::None | Message::Tick => {}
		_ => {
			*last_interaction_time = Some(Instant::now());
			if status.starts_with(IDLE_MESSAGE) {
				*status = "".to_string();
			}
			// Anything but the second press cancels a pending delete.
			if !matches!(message, Message::PasswordEntryDelete) {
				*confirm_delete = false;
			}
			if !matches!(message, Message::PasswordEntrySet) {
				*confirm_passphrase = false;
				*confirm_replace = false;
			}
			if !matches!(message, Message::CloseWindow) {
				*confirm_close = false;
			}
			if !matches!(message, Message::ChecklistClearChecked) {
				*confirm_clear = false;
			}
		}
	}
	// An entry a later Keptino wrote is shown by name, tags and kind. Nothing
	// of it is revealed, copied or edited here (ADR 0074).
	if password_entry.kind() == EntryKind::Unknown && touches_entry(&message) {
		*status = format!("'{}' {LATER_VERSION}", password_entry.get_name());
		return Task::none();
	}
	// Any edit to the entry on screen is a draft until it is set.
	if matches!(
		message,
		Message::PasswordEntryNameInput(_)
			| Message::PasswordEntryUsernameInput(_)
			| Message::PasswordEntryUrlInput(_)
			| Message::PasswordEntryTagsInput(_)
			| Message::BitcoinFingerprintInput(_)
			| Message::BitcoinPathInput(_)
	) || (*is_descriptor_visible && matches!(message, Message::BitcoinDescriptorInput(_)))
		|| (*is_password_visible && matches!(message, Message::PasswordEntryPasswordInput(_)))
		|| (*is_pin_visible && matches!(message, Message::PasswordEntryPinInput(_)))
		|| (*is_note_visible
			&& matches!(&message, Message::PasswordEntryNoteAction(action) if action.is_edit()))
	{
		*draft = true;
	}
	if let AppState::Unlocked(state) = app_state
		&& let Some(task) = state.update_panes(&message)
	{
		return task;
	}
	let AppState::Unlocked(state) = app_state else {
		unreachable!("update_unlocked called with locked state")
	};
	let UnlockedState {
		query: _,
		password_entry,
		generator: choice,
		is_password_visible,
		is_pin_visible,
		is_note_visible,
		last_copy_time,
		last_interaction_time,
		note,
		status,
		vault,
		saving,
		saving_history,
		protection_changed_during_save,
		confirm_delete: _,
		health,
		keys,
		storage,
		draft,
		unsaved,
		set_names,
		saving_names,
		generator_open,
		preview,
		word_prefix,
		confirm_close,
		..
	} = &mut **state;
	let db = &vault.database;
	match message {
		Message::GeneratorKindToggled => {
			choice.words = !choice.words;
			choice.count = if choice.words {
				generator::WORD_COUNT.to_string()
			} else {
				generator::LENGTH.to_string()
			};
			// The open panel's preview follows the choice.
			if *generator_open {
				*preview = generator::generate(&choice.kind());
			}
		}
		Message::GeneratorCountInput(text) => {
			if text.len() <= 3 && text.bytes().all(|b| b.is_ascii_digit()) {
				choice.count = text;
			}
			// The open panel's preview follows the choice.
			if *generator_open {
				*preview = generator::generate(&choice.kind());
			}
		}
		Message::GeneratorCountStep(step) => {
			let max = if choice.words {
				generator::MAX_WORDS
			} else {
				generator::MAX_LENGTH
			};
			// Typed input can hold any three digits; step, then clamp both ways.
			let count = choice.count.parse::<usize>().unwrap_or(0);
			let next = if step < 0 {
				count.saturating_sub(1)
			} else {
				count + 1
			}
			.clamp(1, max);
			choice.count = next.to_string();
			// The open panel's preview follows the choice.
			if *generator_open {
				*preview = generator::generate(&choice.kind());
			}
		}
		Message::GeneratorClassToggled(bit) => {
			let c = &mut choice.classes;
			match bit {
				1 => c.upper = !c.upper,
				2 => c.lower = !c.lower,
				4 => c.digits = !c.digits,
				_ => c.symbols = !c.symbols,
			}
			// The open panel's preview follows the choice.
			if *generator_open {
				*preview = generator::generate(&choice.kind());
			}
		}
		Message::ShowHealth => {
			let now = std::time::SystemTime::now()
				.duration_since(std::time::SystemTime::UNIX_EPOCH)
				.map(|d| d.as_secs())
				.unwrap_or_default();
			let report = health::report(db, now);
			*status = if report.is_clean() {
				format!("{} entries, nothing to fix.", report.entries)
			} else {
				format!(
					"{} entries: {} reused groups, {} weak, {} stale, {} empty.",
					report.entries,
					report.reused.len(),
					report.weak.len(),
					report.stale.len(),
					report.empty.len()
				)
			};
			*health = Some(Box::new(report));
		}
		Message::HideHealth => {
			*health = None;
			*status = String::new();
		}
		Message::ShowStorage => {
			if storage.is_none() {
				*storage = Some(Box::new(StorageScreen::new(vault)));
			}
			*status = String::new();
		}
		Message::HideStorage => {
			if storage.as_ref().is_some_and(|screen| screen.busy) {
				return Task::none();
			}
			*storage = None;
			*status = String::new();
		}
		Message::StorageSwitch(profile, on) => {
			let Some(screen) = storage.as_mut() else {
				return Task::none();
			};
			if screen.busy {
				return Task::none();
			}
			screen.busy = true;
			screen.confirm_replace = None;
			*status = if on {
				format!("Checking {}...", profiles::shown(&profile))
			} else {
				String::new()
			};
			let switching = vault.switch(profile.clone(), on);
			return Task::perform(
				async move {
					switching.await.map(|()| {
						if on {
							format!("{} switched on.", profiles::shown(&profile))
						} else {
							format!(
								"{} switched off. Its copy stays in the bucket.",
								profiles::shown(&profile)
							)
						}
					})
				},
				Message::StorageSwitched,
			);
		}
		Message::StorageRecover(profile) => {
			let Some(screen) = storage.as_mut() else {
				return Task::none();
			};
			if screen.busy {
				return Task::none();
			}
			screen.busy = true;
			screen.confirm_replace = None;
			*status = format!("Checking {} again...", profiles::shown(&profile));
			return Task::perform(vault.recover_bucket(profile), Message::StorageSwitched);
		}
		Message::StorageSwitched(result) => {
			if let Some(screen) = storage.as_mut() {
				screen.busy = false;
				screen.rows = vault.storage_rows();
			}
			*status = result.unwrap_or_else(|err| err);
		}
		Message::StorageReplace(profile) => {
			if let Some(screen) = storage.as_mut()
				&& screen
					.rows
					.iter()
					.any(|row| row.profile == profile && row.replaceable)
			{
				*status = format!(
					"Replace {}'s copy with this device's at the next save? Its copy is lost unless another bucket or device holds it.",
					profiles::shown(&profile)
				);
				screen.confirm_replace = Some(profile);
			}
		}
		Message::StorageReplaceCanceled => {
			if let Some(screen) = storage.as_mut() {
				screen.confirm_replace = None;
			}
			*status = String::new();
		}
		Message::StorageKeepName(name) => {
			if let Some(screen) = storage.as_mut() {
				screen.keep_name = name;
				screen.confirm_discard = false;
			}
		}
		Message::StorageKeep => {
			let Some(screen) = storage.as_mut() else {
				return Task::none();
			};
			let Some(shown) = screen.displaced else {
				return Task::none();
			};
			screen.confirm_discard = false;
			match vault.keep_displaced(shown.digest, &screen.keep_name) {
				Ok(message) => {
					screen.keep_name.clear();
					*status = message;
				}
				Err(err) => *status = err,
			}
			screen.displaced = vault.displaced();
			screen.merge_displaced = screen
				.displaced
				.is_some_and(|copy| vault.has_mergeable_displaced(copy.digest));
			screen.merge_across_displaced = screen
				.displaced
				.is_some_and(|copy| vault.has_different_displaced(copy.digest));
		}
		Message::StorageDiscard => {
			if let Some(screen) = storage.as_mut()
				&& screen.displaced.is_some()
			{
				screen.confirm_discard = true;
				*status = "Discard the displaced copy? Its edits are lost unless another copy holds them.".into();
			}
		}
		Message::StorageDiscardCanceled => {
			if let Some(screen) = storage.as_mut() {
				screen.confirm_discard = false;
			}
			*status = String::new();
		}
		Message::StorageDiscardConfirmed => {
			let Some(screen) = storage.as_mut() else {
				return Task::none();
			};
			let Some(shown) = screen.displaced.filter(|_| screen.confirm_discard) else {
				return Task::none();
			};
			screen.confirm_discard = false;
			*status = vault
				.discard_displaced(shown.digest)
				.unwrap_or_else(|err| err);
			screen.displaced = vault.displaced();
			screen.merge_displaced = screen
				.displaced
				.is_some_and(|copy| vault.has_mergeable_displaced(copy.digest));
			screen.merge_across_displaced = screen
				.displaced
				.is_some_and(|copy| vault.has_different_displaced(copy.digest));
		}
		Message::StorageReplaceConfirmed => {
			let Some(screen) = storage.as_mut() else {
				return Task::none();
			};
			let Some(profile) = screen.confirm_replace.take() else {
				return Task::none();
			};
			*status = match vault.replace_bucket(&profile) {
				Ok(()) => format!(
					"{} is written over at the next save.",
					profiles::shown(&profile)
				),
				Err(err) => err,
			};
			screen.rows = vault.storage_rows();
		}
		Message::StorageOpenCopy(profile) => {
			if *draft || *unsaved {
				*status = "Save or revert your edits before opening another copy.".into();
				return Task::none();
			}
			let Some(choice) = storage.as_ref().and_then(|screen| {
				let row = screen.rows.iter().find(|row| row.profile == profile)?;
				let (Status::Conflict(Some(copy))
				| Status::OtherVault(Some(copy))
				| Status::MergeHeld(Some(copy), _)) = &row.status
				else {
					return None;
				};
				Some(CopyChoice {
					pick: Pick::Profile(profile.clone(), copy.digest),
					revision: copy.revision,
					modified: copy.modified,
					other_vault: matches!(row.status, Status::OtherVault(_)),
				})
			}) else {
				return Task::none();
			};
			let db_name = db.meta("db_name").unwrap_or_default();
			clipboard::clear_pending();
			db.zeroize();
			let mut locked = LockedState::fresh();
			locked.has_slots = persistence::local_has_slots(&db_name);
			locked.db_name = db_name;
			locked.status = format!(
				"Enter the password for {}'s copy, then press Open. It replaces this device's copy, which is kept as a generation.",
				profiles::shown(&profile)
			);
			locked.choices = vec![choice];
			*app_state = AppState::Locked(Box::new(locked));
		}
		Message::ShowKeys => {
			if let Some(screen) = storage.as_mut() {
				screen.merge = None;
			}
			let screen = KeysScreen::new(db);
			let calibrate = screen.strength.calibrate();
			*keys = Some(Box::new(screen));
			*status = String::new();
			return calibrate;
		}
		Message::StrengthPreset(_)
		| Message::StrengthMemory(_)
		| Message::StrengthPasses(_)
		| Message::StrengthRate(_) => {
			if let Some(keys) = keys {
				keys.strength.update(&message);
			}
		}
		Message::ChangeStrength => {
			let Some(screen) = keys else {
				return Task::none();
			};
			if screen.busy {
				return Task::none();
			}
			// A rekey saves the whole vault: no draft is folded into it.
			if *draft || *unsaved || *saving {
				*status = "Set or revert the open entry and Save first; a strength change saves the whole vault.".to_string();
				return Task::none();
			}
			let cost = match screen.strength.cost() {
				Ok(cost) => cost,
				Err(err) => {
					*status = err;
					return Task::none();
				}
			};
			if cost == screen.current {
				*status = "The vault already has this strength.".to_string();
				return Task::none();
			}
			if screen.password.is_empty() {
				*status = "Enter the master password to change the strength.".to_string();
				return Task::none();
			}
			screen.busy = true;
			*protection_changed_during_save |= *saving;
			*status = if screen.slots.is_empty() {
				"Checking the password, then deriving the new key.".to_string()
			} else {
				"Touch your security key when it blinks.".to_string()
			};
			let slots = screen.slots.clone();
			let pin = screen.pin();
			let password = screen.password.clone();
			let checked = (db.clone(), password.clone());
			let build_cost = cost.for_build();
			return Task::perform(
				async move {
					let derive_at =
						|salt: &[u8; 32], roaming: Option<&[u8; 32]>, cost: KdfParams| {
							persistence::derive_master_at(&password, salt, roaming, cost)
						};
					let verify = |roaming: Option<&[u8; 32]>| {
						persistence::verify_password(&checked.0, &checked.1, roaming)
					};
					crate::storage::keys::change_strength(
						&derive_at, &verify, &slots, pin, build_cost,
					)
				},
				Message::KeysResult,
			);
		}
		Message::HideKeys => {
			if keys.as_ref().is_some_and(|k| k.busy) {
				return Task::none();
			}
			*keys = None;
			*status = String::new();
		}
		Message::KeysPasswordInput(text) => {
			if let Some(keys) = keys {
				keys.password = text;
			}
		}
		Message::KeysConfirmInput(text) => {
			if let Some(keys) = keys {
				keys.confirm = text;
			}
		}
		Message::KeysNewPasswordInput(text) => {
			if let Some(keys) = keys {
				keys.new_password = text;
			}
		}
		Message::KeysNewConfirmInput(text) => {
			if let Some(keys) = keys {
				keys.new_confirm = text;
			}
		}
		Message::ChangePassword => {
			let Some(screen) = keys else {
				return Task::none();
			};
			if screen.busy {
				return Task::none();
			}
			// A rekey saves the whole vault: no draft is folded into it.
			if *draft || *unsaved || *saving {
				*status = "Set or revert the open entry and Save first; a password change saves the whole vault.".to_string();
				return Task::none();
			}
			if screen.password.is_empty() {
				*status = "Enter the current master password to change it.".to_string();
				return Task::none();
			}
			if screen.new_password.is_empty() {
				*status = "Enter the new master password twice.".to_string();
				return Task::none();
			}
			if screen.new_password != screen.new_confirm {
				*status =
					"The new password and its repetition differ; nothing changed.".to_string();
				return Task::none();
			}
			if screen.new_password == screen.password {
				*status = "The new password is the current one; nothing changed.".to_string();
				return Task::none();
			}
			screen.busy = true;
			*protection_changed_during_save |= *saving;
			*status = if screen.slots.is_empty() {
				"Checking the password, then deriving the new key.".to_string()
			} else {
				"Touch your security key when it blinks.".to_string()
			};
			let slots = screen.slots.clone();
			let pin = screen.pin();
			let checked = (db.clone(), screen.password.clone());
			let new_password = screen.new_password.clone();
			let derived = db.clone();
			let cost = persistence::vault_cost(db);
			return Task::perform(
				async move {
					// The vault's own cost, as unlock derives it.
					let derive_new = |salt: &[u8; 32], roaming: Option<&[u8; 32]>, _: KdfParams| {
						persistence::derive_master(&derived, &new_password, salt, roaming)
					};
					let verify = |roaming: Option<&[u8; 32]>| {
						persistence::verify_password(&checked.0, &checked.1, roaming)
					};
					crate::storage::keys::change_password(&derive_new, &verify, &slots, pin, cost)
				},
				Message::KeysResult,
			);
		}
		Message::KeysPinInput(text) => {
			if let Some(keys) = keys {
				keys.pin = text;
			}
		}
		Message::KeysToggleTouchOnly => {
			if let Some(keys) = keys {
				keys.touch_only = !keys.touch_only;
			}
		}
		Message::RemoveKey(index) => {
			if let Some(keys) = keys {
				keys.confirm_remove = Some(index);
				keys.dropped.clear();
				*status = format!(
					"Removing key {} rekeys the vault: touch every other key when it blinks, then Save.",
					index + 1
				);
			}
		}
		Message::CancelRemoveKey => {
			if let Some(keys) = keys {
				keys.confirm_remove = None;
				keys.dropped.clear();
				keys.confirm = Zeroizing::new(String::new());
				keys.needs_confirm = false;
				*status = String::new();
			}
		}
		Message::ProtectVault | Message::AddKey | Message::ConfirmRemoveKey => {
			let Some(screen) = keys else {
				return Task::none();
			};
			if screen.busy {
				return Task::none();
			}
			let needs_password = !matches!(message, Message::AddKey);
			if needs_password && screen.password.is_empty() {
				*status = "Enter the master password to rekey.".to_string();
				return Task::none();
			}
			if screen.needs_confirm && *screen.confirm != *screen.password {
				*status = "The two passwords differ.".to_string();
				return Task::none();
			}
			screen.busy = true;
			*protection_changed_during_save |= *saving;
			*status = "Touch your security key when it blinks.".to_string();
			let confirmed = screen.needs_confirm;
			let database = db.clone();
			let slots = screen.slots.clone();
			let password = screen.password.clone();
			let checked = (database.clone(), password.clone());
			let derive = move |salt: &[u8; 32], roaming: Option<&[u8; 32]>| {
				persistence::derive_master(&database, &password, salt, roaming)
			};
			let verify = move |roaming: Option<&[u8; 32]>| {
				persistence::verify_password(&checked.0, &checked.1, roaming)
			};
			let pin = screen.pin();
			let touch_only = screen.touch_only;
			let remove = screen.confirm_remove;
			let dropped = screen.dropped.clone();
			let action = match message {
				Message::ProtectVault => 0u8,
				Message::AddKey => 1,
				_ => 2,
			};
			// Blocking work on the executor thread, as the unlock's key
			// derivation already is; the GUI thread is not this one.
			return Task::perform(
				async move {
					match action {
						0 => crate::storage::keys::protect(&derive, &verify, pin, touch_only),
						1 => crate::storage::keys::add_key(&slots, pin, touch_only),
						_ => match remove {
							Some(index) => crate::storage::keys::remove_key(
								&derive, &verify, &slots, index, &dropped, pin, confirmed,
							),
							None => Err("No key selected.".into()),
						},
					}
				},
				Message::KeysResult,
			);
		}
		Message::KeysResult(result) => {
			let Some(screen) = keys else {
				return Task::none();
			};
			screen.busy = false;
			match result {
				Ok(crate::storage::keys::KeysOutcome::Added(slot)) => {
					let mut slots = screen.slots.clone();
					slots.push(slot);
					crate::storage::keys::set_slots(db, &slots);
					screen.slots = slots;
					screen.password = Zeroizing::new(String::new());
					*unsaved = true;
					*status = "Key added. Save to keep it.".to_string();
				}
				Ok(crate::storage::keys::KeysOutcome::Rekeyed { key, salt, slots }) => {
					let key = std::sync::Arc::try_unwrap(key)
						.unwrap_or_else(|_| unreachable!("the ceremony owns its key"));
					db.rekey(key, &salt);
					crate::storage::keys::set_slots(db, &slots);
					vault.note_rekey();
					*unsaved = true;
					screen.slots = slots;
					screen.confirm_remove = None;
					screen.dropped.clear();
					screen.password = Zeroizing::new(String::new());
					screen.confirm = Zeroizing::new(String::new());
					screen.needs_confirm = false;
					*status = if screen.slots.is_empty() {
						"Protection removed and the vault rekeyed. Save to keep it.".to_string()
					} else {
						"Vault rekeyed. Save to keep it; other devices then adopt the bucket copy."
							.to_string()
					};
				}
				Ok(crate::storage::keys::KeysOutcome::Restrengthened { key, salt, cost }) => {
					let key = std::sync::Arc::try_unwrap(key)
						.unwrap_or_else(|_| unreachable!("the ceremony owns its key"));
					db.rekey(key, &salt);
					db.set_kdf(cost);
					vault.note_rekey();
					*unsaved = true;
					screen.current = cost;
					screen.password = Zeroizing::new(String::new());
					*status = "Strength changed; saving the vault.".to_string();
					// A rekey saves at once (ADR 0061): the change needed a
					// clean vault, so the save holds nothing else.
					return Task::done(Message::Save);
				}
				Ok(crate::storage::keys::KeysOutcome::Repassworded { key, salt }) => {
					let key = std::sync::Arc::try_unwrap(key)
						.unwrap_or_else(|_| unreachable!("the ceremony owns its key"));
					db.rekey(key, &salt);
					vault.note_rekey();
					*unsaved = true;
					screen.password = Zeroizing::new(String::new());
					screen.new_password = Zeroizing::new(String::new());
					screen.new_confirm = Zeroizing::new(String::new());
					*status = "Master password changed; saving the vault.".to_string();
					return Task::done(Message::Save);
				}
				Err(err) => {
					// A key that did not answer during a removal may be dropped
					// by confirming again; the message names it.
					if let (Some(_), Some(number)) =
						(screen.confirm_remove, missing_key_number(&err))
					{
						screen.dropped.push(number - 1);
						*status = format!("{err} Press Remove again to drop key {number} as well.");
					} else {
						if err == crate::storage::keys::CONFIRM_PASSWORD {
							screen.needs_confirm = true;
						}
						*status = err;
					}
				}
			}
		}
		Message::History(action) => return state.update_history(action),
		Message::Save => return state.begin_save(SaveAction::Ordinary),
		Message::SaveResult(msg) => {
			*saving = false;
			// Saved locally counts as saved; nothing written does not.
			let failed = msg.starts_with("Not saved") || msg.starts_with("Local save failed");
			let carried = std::mem::take(saving_names);
			let history = std::mem::take(saving_history);
			if failed && !history {
				*unsaved = true;
			} else if !failed {
				// A set made while the save ran is newer than the one it
				// wrote, and stays flagged; a deleted name is already gone.
				set_names.retain(|name, number| carried.get(name) != Some(number));
			}
			if let Some(screen) = storage.as_mut() {
				screen.rows = vault.storage_rows();
			}
			*status = msg;
			state.refresh_history();
		}
		Message::CloseWindow => {
			// Closing drops what is not saved, so it is asked once first
			// (ADR 0063); a second close discards it.
			let pending = if *saving {
				Some("A save is still running.")
			} else if *unsaved {
				Some("The vault has unsaved changes.")
			} else if *draft {
				Some("The open entry has edits that are not set.")
			} else {
				None
			};
			if let Some(what) = pending
				&& !*confirm_close
			{
				*confirm_close = true;
				*status = format!("{what} Close again to discard them, or Save first.");
				return Task::none();
			}
			return window::latest().and_then(window::close);
		}
		Message::DragWindow => {
			return window::latest().and_then(window::drag);
		}
		Message::FocusPrevious => {
			return focus_previous::<Id>().discard();
		}
		Message::FocusNext => {
			return focus_next::<Id>().discard();
		}
		Message::ToggleNoteVisibility => {
			*is_note_visible = !*is_note_visible;
			*note = if *is_note_visible {
				text_editor::Content::with_text(&password_entry.get_note())
			} else {
				text_editor::Content::new()
			};
		}
		Message::TogglePasswordVisibility => {
			*is_password_visible = !*is_password_visible;
			// The word picker goes with the revealed phrase, and so do its
			// letters.
			if !*is_password_visible {
				word_prefix.zeroize();
			}
		}
		Message::CopyPassword | Message::CopyPin if password_entry.is_bitcoin() => {
			*status = "Not copied: write a recovery phrase or BIP39 passphrase down, never through the clipboard.".to_string();
		}
		copy @ (Message::CopyUsername
		| Message::CopyPassword
		| Message::CopyPin
		| Message::CopyNote) => {
			*last_copy_time = Some(Instant::now());
			let (label, value) = match copy {
				Message::CopyNote => ("Note", password_entry.get_note()),
				Message::CopyUsername => (
					"Username",
					Zeroizing::new(password_entry.get_username().to_owned()),
				),
				Message::CopyPassword => ("Password", password_entry.get_password()),
				Message::CopyPin => ("PIN", password_entry.get_pin()),
				_ => unreachable!(),
			};
			*status = format!("{label} copied.");
			// The wipe thread owns the timeout; the Tick below only reports it.
			clipboard::copy(value, COPY_TIMEOUT);
		}
		Message::TogglePinVisibility => {
			*is_pin_visible = !*is_pin_visible;
		}
		// The field already put its selection on the timed clipboard; the
		// status counts it down as it does for a Copy button.
		Message::SelectionCopied => {
			*last_copy_time = Some(Instant::now());
			*status = "Selection copied.".to_string();
		}
		Message::Tick => {
			if let Some(lit) = last_interaction_time {
				let idle_elapsed = lit.elapsed();
				let idle_remaining = IDLE_TIMEOUT.saturating_sub(idle_elapsed).as_secs();
				if idle_remaining <= 20 {
					*status = format!("{IDLE_MESSAGE} {idle_remaining}s");
				}
				if idle_elapsed >= IDLE_TIMEOUT {
					return Task::done(Message::Lock);
				}
			}
			if let Some(lct) = *last_copy_time {
				let copy_elapsed = lct.elapsed();
				if copy_elapsed >= Duration::from_secs(4) {
					let copy_remaining = COPY_TIMEOUT.saturating_sub(copy_elapsed).as_secs();
					*status = format!("Clipboard clear time remaining: {copy_remaining}s");
				}
				if copy_elapsed >= COPY_TIMEOUT {
					*last_copy_time = None;
					*status = "Clipboard cleared.".to_string();
				}
			}
		}
		Message::Lock => {
			if keys.as_ref().is_some_and(|k| k.busy) {
				*status = "A key ceremony is running; wait for it to finish.".to_string();
				return Task::none();
			}
			clipboard::clear_pending();
			db.zeroize();
			*app_state = AppState::Locked(Box::new(LockedState::fresh()));
		}
		_ => {}
	}
	Task::none()
}

#[cfg(test)]
mod tests {
	use super::*;

	fn unlocked() -> AppState {
		let db = crate::storage::test_database();
		let mut entry = PasswordEntry::new();
		entry.set_name("example");
		entry.set_password("secret");
		entry.set_pin("1234");
		entry.set_note("private note");
		db.set_password_entry(entry);
		let mut app = new();
		let _ = update(
			&mut app,
			Message::UnlockResult(Ok(OpenedVault::for_test(db))),
		);
		let _ = update(&mut app, Message::QueryInput("example".into()));
		let _ = update(&mut app, Message::QuerySubmit);
		app
	}

	#[test]
	fn sibling_tabs_hide_secrets_and_settling_marks_the_vault_unsaved() {
		use libkeptino::{
			format::Envelope,
			vault::{KeyStore, merge},
		};
		let key = [99; 32];
		let base = crate::storage::Database::new(
			crate::storage::SecretMemory::from_bytes(&key).unwrap(),
			"siblings",
			&[3; 32],
		);
		let mut entry = PasswordEntry::new();
		entry.set_name("mail");
		entry.set_password("base");
		assert!(base.set_password_entry(entry));
		let bytes = base.encode(false, KdfParams::DEBUG).unwrap();
		let envelope = Envelope::parse(&bytes, KdfParams::DEBUG).unwrap();
		let fork = |value| {
			let db = base.open_peer(&envelope).unwrap();
			let mut entry = db.get_password_entry_by_name("mail").unwrap();
			entry.set_password(value);
			assert!(db.set_password_entry(entry));
			db.encode(false, KdfParams::DEBUG).unwrap();
			db
		};
		let db = merge(&fork("one"), &fork("two")).unwrap().0;
		let vault = OpenedVault::for_test(db);
		let mut app = AppState::Unlocked(Box::new(UnlockedState::new(vault)));
		let AppState::Unlocked(state) = &mut app else {
			unreachable!()
		};
		state.open("mail");
		assert!(state.rows[0].has_siblings);
		assert_eq!(state.versions.len(), 2);
		assert_eq!(state.version_selected, Some(0));
		assert!(state.version_secrets.is_empty());
		let _ = update(&mut app, Message::SiblingTab(None));
		let _ = update(&mut app, Message::PasswordEntryDelete);
		let AppState::Unlocked(state) = &app else {
			unreachable!()
		};
		assert!(
			state
				.status
				.contains("This deletes its other versions too.")
		);
		assert!(
			state
				.vault
				.database
				.get_password_entry_by_name("mail")
				.is_some()
		);
		let _ = update(&mut app, Message::SiblingTab(Some(0)));
		let _ = update(&mut app, Message::SiblingReveal);
		let AppState::Unlocked(state) = &app else {
			unreachable!()
		};
		assert_eq!(
			state.version_secrets[&libkeptino::format::field::PASSWORD].as_str(),
			state.versions[0].entry.get_password().as_str()
		);
		let _ = update(&mut app, Message::SiblingTab(Some(1)));
		let AppState::Unlocked(state) = &app else {
			unreachable!()
		};
		assert!(state.version_secrets.is_empty());
		let _ = update(&mut app, Message::SplitVersion);
		let _ = update(&mut app, Message::ConfirmSplit);
		let AppState::Unlocked(state) = &app else {
			unreachable!()
		};
		assert!(state.status.contains("Enter a name"));
		assert!(!state.unsaved);
		let _ = update(&mut app, Message::SplitName("mail backup".into()));
		let _ = update(&mut app, Message::ConfirmSplit);
		let AppState::Unlocked(state) = &app else {
			unreachable!()
		};
		assert!(state.unsaved);
		assert_eq!(state.vault.database.names(), ["mail", "mail backup"]);
	}

	#[test]
	fn editor_rename_clears_a_bucket_name_clash() {
		let fixture = persistence::MergeFixture::new("editor-name-clash");
		let mut app =
			AppState::Unlocked(Box::new(UnlockedState::new(fixture.open_with_name_clash())));
		let AppState::Unlocked(state) = &mut app else {
			unreachable!()
		};
		state.open("mail");
		let hold = fixture.save(&mut state.vault).unwrap_err();
		assert!(hold.contains("Rename one, then save."));
		let _ = update(&mut app, Message::PasswordEntryRename);
		let _ = update(
			&mut app,
			Message::PasswordEntryRenameInput("local mail".into()),
		);
		let _ = update(&mut app, Message::PasswordEntryRenameConfirm);
		let AppState::Unlocked(state) = &mut app else {
			unreachable!()
		};
		assert_eq!(state.vault.database.names(), ["base", "local mail"]);
		assert_eq!(state.opened.as_deref(), Some("local mail"));
		assert!(state.unsaved);
		fixture.save(&mut state.vault).unwrap();
		assert_eq!(
			*state
				.vault
				.database
				.get_password_entry_by_name("local mail")
				.unwrap()
				.get_password(),
			"local"
		);
		assert_eq!(
			*state
				.vault
				.database
				.get_password_entry_by_name("mail")
				.unwrap()
				.get_password(),
			"peer"
		);
		assert!(fixture.buckets_match_local());
	}

	#[test]
	fn a_save_callback_from_before_locking_cannot_change_a_new_session() {
		let old = unlocked();
		let AppState::Unlocked(old) = &old else {
			unreachable!()
		};
		let (token, _) = old.vault.start_save();
		let mut new = unlocked();
		let stage = Arc::new(Mutex::new(Some(SaveStage::Done(
			"stale callback".into(),
			true,
		))));
		let _ = update(&mut new, Message::SaveStage(token, stage));
		let AppState::Unlocked(new) = &new else {
			unreachable!()
		};
		assert_ne!(new.status, "stale callback");
	}
	#[test]
	fn hidden_fields_reveal_edit_hide_and_save_without_losing_secrets() {
		let mut app = unlocked();
		let AppState::Unlocked(state) = &app else {
			panic!()
		};
		assert!(!state.is_password_visible && !state.is_pin_visible && !state.is_note_visible);
		assert!(state.note.text().is_empty());
		let _ = view(&app);
		let _ = update(
			&mut app,
			Message::PasswordEntryPasswordInput(Zeroizing::new("ignored".into())),
		);
		let _ = update(&mut app, Message::PasswordEntrySet);
		let AppState::Unlocked(state) = &app else {
			panic!()
		};
		let saved = state
			.vault
			.database
			.get_password_entry_by_name("example")
			.unwrap();
		assert_eq!(saved.get_password().as_str(), "secret");
		assert_eq!(saved.get_note().as_str(), "private note");
		let _ = update(&mut app, Message::TogglePasswordVisibility);
		let _ = update(
			&mut app,
			Message::PasswordEntryPasswordInput(Zeroizing::new("replacement".into())),
		);
		let _ = update(&mut app, Message::TogglePasswordVisibility);
		let _ = update(&mut app, Message::ToggleNoteVisibility);
		let AppState::Unlocked(state) = &app else {
			panic!()
		};
		assert_eq!(state.note.text(), "private note");
		let _ = update(&mut app, Message::ToggleNoteVisibility);
		let _ = update(&mut app, Message::PasswordEntrySet);
		let _ = update(&mut app, Message::QuerySubmit);
		let AppState::Unlocked(state) = &app else {
			panic!()
		};
		assert!(!state.is_password_visible && !state.is_note_visible);
		assert!(state.note.text().is_empty());
		assert_eq!(state.password_entry.get_password().as_str(), "replacement");
		assert_eq!(state.password_entry.get_pin().as_str(), "1234");
		let _ = update(&mut app, Message::Lock);
		assert!(matches!(app, AppState::Locked(_)));
	}

	#[test]
	fn delete_needs_a_second_press_and_the_generator_fills_a_fresh_password() {
		let mut app = unlocked();
		let _ = update(&mut app, Message::PasswordEntryDelete);
		let AppState::Unlocked(state) = &app else {
			panic!()
		};
		assert!(state.confirm_delete);
		assert!(
			state
				.vault
				.database
				.get_password_entry_by_name("example")
				.is_some()
		);
		// Any other action cancels the pending delete.
		let _ = update(&mut app, Message::QueryInput("example".into()));
		let _ = update(&mut app, Message::PasswordEntryDelete);
		let AppState::Unlocked(state) = &app else {
			panic!()
		};
		assert!(state.confirm_delete);
		assert!(
			state
				.vault
				.database
				.get_password_entry_by_name("example")
				.is_some()
		);
		let _ = update(&mut app, Message::PasswordEntryDelete);
		let AppState::Unlocked(state) = &app else {
			panic!()
		};
		assert!(!state.confirm_delete);
		assert!(
			state
				.vault
				.database
				.get_password_entry_by_name("example")
				.is_none()
		);
		assert!(state.password_entry.get_name().is_empty());
		// The die opens the panel with a preview; the field is untouched
		// until the preview is used, and then it is a draft.
		let _ = update(&mut app, Message::ToggleGenerator);
		let state = editor(&app);
		assert_eq!(state.preview.as_ref().unwrap().len(), generator::LENGTH);
		assert!(state.password_entry.get_password().is_empty());
		assert!(!state.draft);
		let _ = view(&app);
		let preview = state.preview.clone().unwrap();
		let _ = update(&mut app, Message::UseGenerated);
		let state = editor(&app);
		assert_eq!(*state.password_entry.get_password(), *preview);
		assert!(state.draft && !state.generator_open && state.preview.is_none());
		assert!(
			!state.is_password_visible,
			"using a preview reveals nothing"
		);
		assert!(
			state.status.starts_with("Password filled in, 152 bits."),
			"{}",
			state.status
		);
	}

	#[test]
	fn the_health_report_shows_in_place_of_the_editor_and_comes_back() {
		let mut app = unlocked();
		let AppState::Unlocked(state) = &app else {
			panic!()
		};
		for (name, password) in [("shop", "secret"), ("pin", "1234")] {
			let mut entry = PasswordEntry::new();
			entry.set_name(name);
			entry.set_password(password);
			state.vault.database.set_password_entry(entry);
		}
		let _ = update(&mut app, Message::ShowHealth);
		let AppState::Unlocked(state) = &app else {
			panic!()
		};
		let report = state.health.as_deref().expect("report on screen");
		assert_eq!(report.entries, 3);
		assert_eq!(
			state.status,
			"3 entries: 1 reused groups, 3 weak, 0 stale, 0 empty."
		);
		let lines = components::health_lines(report);
		assert_eq!(lines[0], "Reused password 1");
		assert_eq!(&lines[1..3], ["  example", "  shop"]);
		assert!(lines[3].starts_with("Weak passwords"));
		assert_eq!(lines[4], "  pin: 13 bits");
		assert!(
			lines
				.iter()
				.all(|l| !l.contains("secret") && !l.contains("1234"))
		);
		let _ = view(&app);
		let _ = update(&mut app, Message::HideHealth);
		let AppState::Unlocked(state) = &app else {
			panic!()
		};
		assert!(state.health.is_none());
		assert!(state.status.is_empty());
		let _ = view(&app);
	}

	#[test]
	fn editor_rename_for_each_kind_follows_the_entry_and_masks_secrets() {
		for kind in [
			EntryKind::Login,
			EntryKind::Note,
			EntryKind::Checklist,
			EntryKind::Bitcoin,
		] {
			let mut app = unlocked();
			let mut entry = PasswordEntry::new();
			entry.set_name("original");
			entry.set_kind(kind);
			entry.set_tags("team");
			assert!(state(&app).vault.database.set_password_entry(entry));
			let _ = update(&mut app, Message::OpenEntry("original".into()));
			if let AppState::Unlocked(state) = &mut app {
				state.is_password_visible = true;
				state.is_pin_visible = true;
				state.is_note_visible = true;
				state.is_descriptor_visible = true;
			}
			let _ = update(&mut app, Message::PasswordEntryRename);
			assert_eq!(state(&app).rename_name.as_deref(), Some(""));
			let _ = view(&app);
			let _ = update(
				&mut app,
				Message::PasswordEntryRenameInput("updated".into()),
			);
			let _ = update(&mut app, Message::PasswordEntryRenameConfirm);
			let after = state(&app);
			assert_eq!(after.opened.as_deref(), Some("updated"));
			assert_eq!(after.password_entry.kind(), kind);
			assert_eq!(after.password_entry.get_tags(), "team");
			assert!(
				after
					.vault
					.database
					.get_password_entry_by_name("original")
					.is_none()
			);
			assert!(after.rows.iter().any(|row| row.name == "updated"));
			assert!(!after.rows.iter().any(|row| row.name == "original"));
			assert!(after.unsaved && !after.draft);
			assert!(after.set_names.contains_key("updated"));
			assert!(
				!after.is_password_visible
					&& !after.is_pin_visible
					&& !after.is_note_visible
					&& !after.is_descriptor_visible
			);
		}
	}

	#[test]
	fn editor_refuses_rename_with_a_draft_and_set_still_copies() {
		let mut app = unlocked();
		let _ = update(&mut app, Message::PasswordEntryNameInput("copy".into()));
		let _ = update(&mut app, Message::PasswordEntryRename);
		assert_eq!(
			state(&app).status,
			"Set or revert your changes before renaming."
		);
		assert!(state(&app).rename_name.is_none());
		let _ = update(&mut app, Message::PasswordEntrySet);
		assert_eq!(
			state(&app).status,
			"Stored a copy as 'copy'; 'example' is unchanged. Use Rename to rename an entry."
		);
		assert_eq!(state(&app).vault.database.names(), ["copy", "example"]);
		let _ = update(&mut app, Message::PasswordEntryRename);
		let _ = update(&mut app, Message::PasswordEntryRenameConfirm);
		assert_eq!(state(&app).status, "Enter a new name.");
		for (name, line) in [
			("copy", "Choose a different name."),
			(
				"example",
				"'example' is already a login entry. Choose another name.",
			),
			(
				"Keptino merge record",
				"That name is used by the vault’s merge record. Choose another name.",
			),
		] {
			let _ = update(&mut app, Message::PasswordEntryRenameInput(name.into()));
			let _ = update(&mut app, Message::PasswordEntryRenameConfirm);
			assert_eq!(state(&app).status, line);
			assert_eq!(state(&app).vault.database.names(), ["copy", "example"]);
		}
		let _ = update(&mut app, Message::PasswordEntryRenameCancel);
		assert!(state(&app).rename_name.is_none());
	}

	#[test]
	fn the_unlock_screen_asks_for_a_pin_and_offers_the_copies_to_choose() {
		let mut app = new();
		let _ = update(&mut app, Message::DbNameChanged("no-such-vault".into()));
		let AppState::Locked(state) = &app else {
			panic!()
		};
		assert!(!state.has_slots && state.choices.is_empty());
		let _ = update(
			&mut app,
			Message::DbPinChanged(Zeroizing::new("1234".into())),
		);
		let copies = vec![
			CopyChoice {
				pick: Pick::Local([1; 32]),
				revision: Some(7),
				modified: 1_700_000_000,
				other_vault: false,
			},
			CopyChoice {
				pick: Pick::Profile("r2".into(), [2; 32]),
				revision: Some(8),
				modified: 1_700_000_100,
				other_vault: true,
			},
		];
		let _ = update(
			&mut app,
			Message::UnlockResult(Err(Refusal::Choose {
				reason: persistence::DIFFERENT_VAULT_HELP.into(),
				copies: copies.clone(),
			})),
		);
		let AppState::Locked(state) = &app else {
			panic!()
		};
		assert_eq!(state.choices, copies);
		assert_eq!(state.status, persistence::DIFFERENT_VAULT_HELP);
		assert_eq!(state.db_pin.as_str(), "1234");
		let label = components::copy_label(&copies[1]);
		assert!(
			label.starts_with("Cloudflare R2: revision 8, saved "),
			"{label}"
		);
		assert!(label.ends_with(", another password"), "{label}");
		let _ = view(&app);
		// A choice out of range does nothing; a refusal with a message
		// clears the choices.
		let _ = update(&mut app, Message::OpenCopy(5));
		let AppState::Locked(state) = &app else {
			panic!()
		};
		assert!(!state.is_processing);
		let _ = update(
			&mut app,
			Message::UnlockResult(Err(Refusal::Message("other".into()))),
		);
		let AppState::Locked(state) = &app else {
			panic!()
		};
		assert!(state.choices.is_empty());
		assert_eq!(state.status, "other");
	}

	#[test]
	fn the_storage_panel_switches_replaces_and_opens_another_copy() {
		use crate::storage::buckets::Other;
		let dir = std::env::temp_dir().join(format!("keptino-panel-{}", std::process::id()));
		let _ = std::fs::remove_dir_all(&dir);
		std::fs::create_dir_all(&dir).unwrap();
		for file in ["r2.cred", "aws.cred", "storage-b2-old.cred"] {
			std::fs::write(dir.join(file), b"x").unwrap();
		}
		profiles::write_switches(&dir, "example", &["r2".into(), "aws".into()]).unwrap();
		let other = Other {
			revision: Some(9),
			modified: 1_700_000_000,
			digest: [9; 32],
		};
		let db = crate::storage::test_database();
		let theirs = db.encode(false, KdfParams::DEBUG).unwrap();
		let vault = OpenedVault::for_test_storage(
			db,
			&dir,
			vec![
				("r2", Status::Conflict(Some(other)), Some(theirs)),
				("aws", Status::OtherVault(Some(other)), None),
			],
		);
		let mut app = new();
		let _ = update(&mut app, Message::UnlockResult(Ok(vault)));
		let _ = update(&mut app, Message::ShowStorage);
		let rows = |app: &AppState| editor(app).storage.as_ref().unwrap().rows.clone();
		let shown: Vec<(String, bool)> = rows(&app)
			.into_iter()
			.map(|row| (row.profile, row.on))
			.collect();
		assert_eq!(
			shown,
			[
				("aws".into(), true),
				("r2".into(), true),
				("b2-old".into(), false)
			]
		);
		assert_eq!(
			components::storage_line(&rows(&app)[1].status)
				.split(", saved")
				.next(),
			Some("Holds revision 9")
		);
		let _ = view(&app);

		// A switch is checked in the background, one at a time.
		let _ = update(&mut app, Message::StorageSwitch("b2-old".into(), true));
		assert!(editor(&app).storage.as_ref().unwrap().busy);
		assert_eq!(editor(&app).status, "Checking b2-old...");
		let _ = update(
			&mut app,
			Message::StorageSwitched(Err("Could not reach.".into())),
		);
		assert!(!editor(&app).storage.as_ref().unwrap().busy);
		assert_eq!(editor(&app).status, "Could not reach.");

		// Replace asks first; Keep it takes it back.
		let _ = update(&mut app, Message::StorageReplace("r2".into()));
		assert_eq!(
			editor(&app)
				.storage
				.as_ref()
				.unwrap()
				.confirm_replace
				.as_deref(),
			Some("r2")
		);
		let _ = view(&app);
		let _ = update(&mut app, Message::StorageReplaceCanceled);
		assert!(
			editor(&app)
				.storage
				.as_ref()
				.unwrap()
				.confirm_replace
				.is_none()
		);
		let _ = update(&mut app, Message::StorageReplace("r2".into()));
		let _ = update(&mut app, Message::StorageReplaceConfirmed);
		assert_eq!(
			editor(&app).status,
			"Cloudflare R2 is written over at the next save."
		);
		assert_eq!(rows(&app)[1].status, Status::Behind);
		// Another vault is never offered for replacing.
		assert!(rows(&app).iter().all(|row| !row.replaceable));
		let _ = update(&mut app, Message::StorageReplace("aws".into()));
		assert!(
			editor(&app)
				.storage
				.as_ref()
				.unwrap()
				.confirm_replace
				.is_none()
		);

		// Opening another copy locks and offers that one copy.
		let _ = update(&mut app, Message::StorageOpenCopy("aws".into()));
		let AppState::Locked(state) = &app else {
			panic!("expected the unlock screen")
		};
		assert_eq!(state.db_name, "example");
		assert_eq!(
			state.choices,
			[CopyChoice {
				pick: Pick::Profile("aws".into(), [9; 32]),
				revision: Some(9),
				modified: 1_700_000_000,
				other_vault: true,
			}]
		);
		let _ = view(&app);
		std::fs::remove_dir_all(&dir).unwrap();
	}

	#[test]
	fn a_displaced_copy_is_kept_as_a_new_vault_or_discarded_after_a_confirmation() {
		let dir = std::env::temp_dir().join(format!("keptino-displaced-{}", std::process::id()));
		let _ = std::fs::remove_dir_all(&dir);
		std::fs::create_dir_all(&dir).unwrap();
		std::fs::write(dir.join("backblaze.cred"), b"x").unwrap();
		profiles::write_switches(&dir, "example", &["backblaze".into()]).unwrap();
		let aside = crate::storage::test_database()
			.encode(false, crate::storage::KdfParams::DEBUG)
			.unwrap();
		let aside_file = dir.join("example.keptino.displaced");
		std::fs::write(&aside_file, &aside).unwrap();
		let vault = OpenedVault::for_test_storage(
			crate::storage::test_database(),
			&dir,
			vec![("backblaze", Status::Synced(Some(3)), None)],
		);
		// The line beside the copy that opened names any bucket to look at.
		assert_eq!(vault.status_after(Some("Opened.")), "Opened.");
		let mut app = new();
		let _ = update(&mut app, Message::UnlockResult(Ok(vault)));
		let _ = update(&mut app, Message::ShowStorage);
		let screen = || editor(&app).storage.as_ref().unwrap();
		assert_eq!(
			screen().displaced.map(|copy| copy.digest),
			Some(libkeptino::sync::digest(&aside))
		);
		let _ = view(&app);

		// This vault's own name is refused, and the copy stays.
		let _ = update(&mut app, Message::StorageKeepName("example".into()));
		let _ = update(&mut app, Message::StorageKeep);
		assert_eq!(
			editor(&app).status,
			"Choose a name other than this vault's."
		);
		assert!(editor(&app).storage.as_ref().unwrap().displaced.is_some());

		// Discard asks first; confirming unasked does nothing, and Keep it
		// cancels.
		let _ = update(&mut app, Message::StorageDiscardConfirmed);
		assert!(aside_file.exists());
		let _ = update(&mut app, Message::StorageDiscard);
		assert!(editor(&app).storage.as_ref().unwrap().confirm_discard);
		assert!(
			editor(&app)
				.status
				.starts_with("Discard the displaced copy?")
		);
		let _ = view(&app);
		let _ = update(&mut app, Message::StorageDiscardCanceled);
		assert!(!editor(&app).storage.as_ref().unwrap().confirm_discard);
		assert!(aside_file.exists());

		// Kept under a fresh name, with every bucket off for it.
		let _ = update(&mut app, Message::StorageKeepName("kept".into()));
		let _ = update(&mut app, Message::StorageKeep);
		assert!(
			editor(&app)
				.status
				.starts_with("Kept as a new vault named \"kept\""),
			"{}",
			editor(&app).status
		);
		assert!(editor(&app).storage.as_ref().unwrap().displaced.is_none());
		assert!(editor(&app).storage.as_ref().unwrap().keep_name.is_empty());
		assert_eq!(std::fs::read(dir.join("kept.keptino")).unwrap(), aside);
		assert!(profiles::switches(&dir, "kept").unwrap().on.is_empty());
		assert!(!aside_file.exists());

		// Another one, discarded once confirmed.
		std::fs::write(&aside_file, &aside).unwrap();
		let _ = update(&mut app, Message::HideStorage);
		let _ = update(&mut app, Message::ShowStorage);
		let _ = update(&mut app, Message::StorageDiscard);
		let _ = update(&mut app, Message::StorageDiscardConfirmed);
		assert_eq!(editor(&app).status, "The displaced copy was discarded.");
		assert!(!aside_file.exists());
		assert!(editor(&app).storage.as_ref().unwrap().displaced.is_none());
		std::fs::remove_dir_all(&dir).unwrap();
	}

	#[test]
	fn a_bucket_that_lost_its_copy_offers_an_upload_and_nothing_else() {
		let dir = std::env::temp_dir().join(format!("keptino-missing-{}", std::process::id()));
		let _ = std::fs::remove_dir_all(&dir);
		std::fs::create_dir_all(&dir).unwrap();
		std::fs::write(dir.join("backblaze.cred"), b"x").unwrap();
		profiles::write_switches(&dir, "example", &["backblaze".into()]).unwrap();
		let vault = OpenedVault::for_test_storage(
			crate::storage::test_database(),
			&dir,
			vec![("backblaze", Status::Missing(Some(13)), None)],
		);
		let mut app = new();
		let _ = update(&mut app, Message::UnlockResult(Ok(vault)));
		let _ = update(&mut app, Message::ShowStorage);
		let rows = editor(&app).storage.as_ref().unwrap().rows.clone();
		assert_eq!(rows.len(), 1);
		assert!(!rows[0].replaceable);
		assert_eq!(
			components::storage_line(&rows[0].status),
			"No copy of this vault now. Revision 13 was synced here."
		);
		assert_eq!(
			components::storage_line(&Status::Missing(None)),
			"No copy of this vault now. One was synced here."
		);
		assert_eq!(
			components::storage_line(&Status::Conflict(None)),
			"Holds an object that is not a vault, not the copy last synced here."
		);
		let _ = view(&app);

		// Replace is not offered, and asking for it does nothing.
		let _ = update(&mut app, Message::StorageReplace("backblaze".into()));
		assert!(
			editor(&app)
				.storage
				.as_ref()
				.unwrap()
				.confirm_replace
				.is_none()
		);
		// The upload checks the bucket again in the background.
		let _ = update(&mut app, Message::StorageRecover("backblaze".into()));
		assert!(editor(&app).storage.as_ref().unwrap().busy);
		assert_eq!(editor(&app).status, "Checking Backblaze B2 again...");
		let _ = update(&mut app, Message::StorageRecover("backblaze".into()));
		let _ = update(
			&mut app,
			Message::StorageSwitched(Err("Could not reach.".into())),
		);
		assert!(!editor(&app).storage.as_ref().unwrap().busy);
		assert_eq!(editor(&app).status, "Could not reach.");
		let _ = view(&app);
		std::fs::remove_dir_all(&dir).unwrap();
	}

	#[test]
	fn removing_the_last_key_without_a_key_asks_for_the_password_twice() {
		let mut app = unlocked();
		let _ = update(&mut app, Message::ShowKeys);
		let _ = update(&mut app, Message::RemoveKey(0));
		let _ = update(
			&mut app,
			Message::KeysPasswordInput(Zeroizing::new("pw".into())),
		);
		let _ = update(&mut app, Message::ConfirmRemoveKey);
		let _ = update(
			&mut app,
			Message::KeysResult(Err(crate::storage::keys::CONFIRM_PASSWORD.into())),
		);
		let keys = |app: &AppState| match app {
			AppState::Unlocked(state) => (
				state.keys.as_deref().unwrap().needs_confirm,
				state.keys.as_deref().unwrap().busy,
				state.status.clone(),
			),
			_ => panic!(),
		};
		assert_eq!(
			keys(&app),
			(
				true,
				false,
				crate::storage::keys::CONFIRM_PASSWORD.to_string()
			)
		);
		let _ = view(&app);
		// A confirmation that differs starts nothing.
		let _ = update(
			&mut app,
			Message::KeysConfirmInput(Zeroizing::new("pv".into())),
		);
		let _ = update(&mut app, Message::ConfirmRemoveKey);
		assert_eq!(
			keys(&app),
			(true, false, "The two passwords differ.".to_string())
		);
		// The same password twice starts the removal.
		let _ = update(
			&mut app,
			Message::KeysConfirmInput(Zeroizing::new("pw".into())),
		);
		let _ = update(&mut app, Message::ConfirmRemoveKey);
		assert!(keys(&app).1, "the ceremony runs");
		// Canceling clears the confirmation.
		let _ = update(&mut app, Message::KeysResult(Err("Canceled.".into())));
		let _ = update(&mut app, Message::CancelRemoveKey);
		assert!(!keys(&app).0);
	}

	#[test]
	fn the_keys_screen_applies_a_rekey_and_leaves_the_vault_alone_on_failure() {
		use crate::storage::keys::{KeysOutcome, slots_of};
		use libkeptino::roaming::{KeySlot, UvMode};
		let mut app = unlocked();
		let _ = update(&mut app, Message::ShowKeys);
		let AppState::Unlocked(state) = &app else {
			panic!()
		};
		assert!(state.keys.as_deref().expect("keys screen").slots.is_empty());
		let before_salt = state.vault.database.salt();
		let _ = view(&app);

		// Protect without a password is refused before any ceremony.
		let _ = update(&mut app, Message::ProtectVault);
		let AppState::Unlocked(state) = &app else {
			panic!()
		};
		assert!(state.status.starts_with("Enter the master password"));
		assert!(!state.keys.as_deref().unwrap().busy);

		// A ceremony that failed changes nothing.
		let _ = update(
			&mut app,
			Message::KeysPasswordInput(Zeroizing::new("pw".into())),
		);
		let _ = update(&mut app, Message::ProtectVault);
		let AppState::Unlocked(state) = &app else {
			panic!()
		};
		assert!(state.keys.as_deref().unwrap().busy);
		let _ = update(&mut app, Message::KeysResult(Err("Canceled.".into())));
		let AppState::Unlocked(state) = &app else {
			panic!()
		};
		assert_eq!(state.status, "Canceled.");
		assert_eq!(state.vault.database.salt(), before_salt);
		assert!(slots_of(&state.vault.database).is_empty());

		// A rekey outcome is applied: new salt, slots in the meta set.
		let new_salt = [9u8; 32];
		let slot = KeySlot::wrap(UvMode::TouchOnly, b"cred", [1; 32], &[2; 32], &[3; 32]).unwrap();
		use libkeptino::vault::KeyStore;
		let key = crate::storage::SecretMemory::from_bytes(&[7; 32]).unwrap();
		let _ = update(&mut app, Message::ProtectVault);
		let _ = update(
			&mut app,
			Message::KeysResult(Ok(KeysOutcome::Rekeyed {
				key: std::sync::Arc::new(key),
				salt: new_salt,
				slots: vec![slot.clone()],
			})),
		);
		let AppState::Unlocked(state) = &app else {
			panic!()
		};
		assert_eq!(state.vault.database.salt(), Some(new_salt));
		assert_eq!(slots_of(&state.vault.database), vec![slot.clone()]);
		assert_eq!(state.keys.as_deref().unwrap().slots.len(), 1);
		assert!(state.status.starts_with("Vault rekeyed."));
		let _ = view(&app);

		// Adding a key does not rekey.
		let second =
			KeySlot::wrap(UvMode::Verified, b"cred2", [4; 32], &[5; 32], &[3; 32]).unwrap();
		let _ = update(&mut app, Message::AddKey);
		let _ = update(
			&mut app,
			Message::KeysResult(Ok(KeysOutcome::Added(second.clone()))),
		);
		let AppState::Unlocked(state) = &app else {
			panic!()
		};
		assert_eq!(state.vault.database.salt(), Some(new_salt));
		assert_eq!(slots_of(&state.vault.database), vec![slot, second]);

		// Remove asks for confirmation; a missing key is named and can be dropped.
		let _ = update(&mut app, Message::RemoveKey(0));
		let AppState::Unlocked(state) = &app else {
			panic!()
		};
		assert_eq!(state.keys.as_deref().unwrap().confirm_remove, Some(0));
		let _ = update(
			&mut app,
			Message::KeysPasswordInput(Zeroizing::new("pw".into())),
		);
		let _ = update(&mut app, Message::ConfirmRemoveKey);
		let _ = update(
			&mut app,
			Message::KeysResult(Err(
				"Key 2 did not answer (x). Plug it in and try again, or remove it too.".into(),
			)),
		);
		let AppState::Unlocked(state) = &app else {
			panic!()
		};
		assert_eq!(state.keys.as_deref().unwrap().dropped, vec![1]);
		assert!(state.status.contains("drop key 2 as well"));
		let _ = update(&mut app, Message::CancelRemoveKey);
		let AppState::Unlocked(state) = &app else {
			panic!()
		};
		assert!(state.keys.as_deref().unwrap().dropped.is_empty());
		let _ = update(&mut app, Message::HideKeys);
		let AppState::Unlocked(state) = &app else {
			panic!()
		};
		assert!(state.keys.is_none());
	}

	#[test]
	fn the_die_follows_the_generator_choice() {
		let mut app = unlocked();
		let preview = |app: &AppState| editor(app).preview.clone();
		let _ = update(&mut app, Message::ToggleGenerator);
		let _ = update(&mut app, Message::GeneratorKindToggled);
		assert_eq!(editor(&app).generator.count, "6");
		// Six words of 3 to 9 letters joined by five hyphens; four table
		// words carry a hyphen of their own, so the count is a lower bound.
		let phrase = preview(&app).unwrap();
		assert!(phrase.split(generator::SEPARATOR).count() >= 6);
		assert!((23..=59).contains(&phrase.len()), "{}", *phrase);
		assert!(phrase.bytes().all(|b| b.is_ascii_lowercase() || b == b'-'));
		let _ = view(&app);

		let _ = update(&mut app, Message::GeneratorKindToggled);
		for bit in [1u8, 2, 8] {
			let _ = update(&mut app, Message::GeneratorClassToggled(bit));
		}
		let _ = update(&mut app, Message::GeneratorCountInput("6x".into()));
		let _ = update(&mut app, Message::GeneratorCountInput("6".into()));
		assert_eq!(editor(&app).generator.count, "6");
		let pin = preview(&app).unwrap();
		assert_eq!(pin.len(), 6);
		assert!(pin.bytes().all(|b| b.is_ascii_digit()));
		let _ = update(&mut app, Message::GeneratePassword);
		assert_eq!(preview(&app).unwrap().len(), 6, "redraw keeps the choice");
		let _ = view(&app);

		// No class left: no preview, and Use does nothing.
		let _ = update(&mut app, Message::GeneratorClassToggled(4));
		assert!(preview(&app).is_none());
		let _ = update(&mut app, Message::GeneratePassword);
		assert!(editor(&app).status.starts_with("Nothing generated"));
		let _ = update(&mut app, Message::UseGenerated);
		assert!(editor(&app).generator_open && !editor(&app).draft);
		let _ = view(&app);
		// Closing drops the preview; leaving the entry closes the panel.
		let _ = update(&mut app, Message::GeneratorClassToggled(4));
		let _ = update(&mut app, Message::ToggleGenerator);
		assert!(!editor(&app).generator_open && preview(&app).is_none());
		let _ = update(&mut app, Message::ToggleGenerator);
		let _ = update(&mut app, Message::PasswordEntryNew);
		assert!(!editor(&app).generator_open && preview(&app).is_none());
	}

	/// A vault of four entries, two of them tagged "work".
	fn four_entries() -> AppState {
		let db = crate::storage::test_database();
		for (name, tags, password) in [
			("bank", "money", "b"),
			("mail", "work", "m"),
			("router", "", "r"),
			("wiki", "work", "correct-horse-battery-staple-42"),
		] {
			let mut entry = PasswordEntry::new();
			entry.set_name(name);
			entry.set_tags(tags);
			entry.set_password(password);
			db.set_password_entry(entry);
		}
		let mut app = new();
		let _ = update(
			&mut app,
			Message::UnlockResult(Ok(OpenedVault::for_test(db))),
		);
		app
	}

	fn editor(app: &AppState) -> &UnlockedState {
		match app {
			AppState::Unlocked(state) => state,
			AppState::Locked(_) => panic!("locked"),
		}
	}

	#[test]
	fn find_opens_the_first_row_and_the_arrows_step_through_the_rows() {
		let mut app = four_entries();
		let name = |app: &AppState| editor(app).password_entry.get_name().to_owned();
		let shown = |app: &AppState| editor(app).visible_names();
		// No find text: every row, and the arrows walk them.
		assert_eq!(shown(&app), ["bank", "mail", "router", "wiki"]);
		let _ = update(&mut app, Message::NavigateNext);
		assert_eq!(name(&app), "bank");

		// Zero matches: Enter opens nothing, leaves the editor, says so.
		let _ = update(&mut app, Message::QueryInput("nothing".into()));
		assert!(shown(&app).is_empty());
		let _ = update(&mut app, Message::QuerySubmit);
		assert_eq!(name(&app), "bank");
		assert_eq!(editor(&app).status, "No entry matches.");

		// One match, by part of a name in another case.
		let _ = update(&mut app, Message::QueryInput("ROUT".into()));
		let _ = update(&mut app, Message::QuerySubmit);
		assert_eq!(name(&app), "router");
		let _ = update(&mut app, Message::NavigateNext);
		assert_eq!(name(&app), "router", "one row wraps onto itself");

		// Several matches: a tag. Enter opens the first; the arrows wrap.
		let _ = update(&mut app, Message::QueryInput("work".into()));
		assert_eq!(shown(&app), ["mail", "wiki"]);
		let _ = update(&mut app, Message::QuerySubmit);
		assert_eq!(name(&app), "mail");
		let _ = update(&mut app, Message::NavigateNext);
		assert_eq!(name(&app), "wiki");
		let _ = update(&mut app, Message::NavigateNext);
		assert_eq!(name(&app), "mail");
		let _ = update(&mut app, Message::NavigatePrevious);
		assert_eq!(name(&app), "wiki");

		// A query with no match: the arrows keep the entry and its draft.
		let _ = update(&mut app, Message::PasswordEntryUrlInput("x".into()));
		let _ = update(&mut app, Message::QueryInput("nothing".into()));
		for arrow in [Message::NavigateNext, Message::NavigatePrevious] {
			let _ = update(&mut app, arrow);
			assert_eq!(name(&app), "wiki");
			assert!(editor(&app).draft, "no match never discards a draft");
		}
		let _ = update(&mut app, Message::PasswordEntrySet);

		// Set refreshes the matches as an entry gains or loses the tag.
		let _ = update(&mut app, Message::QueryInput("work".into()));
		let _ = update(&mut app, Message::QuerySubmit);
		assert_eq!(name(&app), "mail");
		let _ = update(&mut app, Message::PasswordEntryTagsInput("".into()));
		let _ = update(&mut app, Message::PasswordEntrySet);
		assert_eq!(shown(&app), ["wiki"]);
		let _ = update(&mut app, Message::PasswordEntryTagsInput("work".into()));
		let _ = update(&mut app, Message::PasswordEntrySet);
		assert_eq!(shown(&app), ["mail", "wiki"]);
		let _ = update(&mut app, Message::PasswordEntryTagsInput("".into()));
		let _ = update(&mut app, Message::PasswordEntrySet);
		let _ = update(&mut app, Message::NavigateNext);
		assert_eq!(name(&app), "wiki");
		let _ = update(&mut app, Message::NavigateNext);
		assert_eq!(name(&app), "wiki", "mail left the matches");

		// An exact name wins over earlier partial matches.
		let _ = update(&mut app, Message::QueryInput("wiki".into()));
		let _ = update(&mut app, Message::QuerySubmit);
		assert_eq!(name(&app), "wiki");
		let _ = view(&app);
	}

	#[test]
	fn a_set_entry_is_saved_without_an_unset_draft_on_another() {
		let mut app = four_entries();
		let _ = update(&mut app, Message::QueryInput("bank".into()));
		let _ = update(&mut app, Message::QuerySubmit);
		let _ = update(
			&mut app,
			Message::PasswordEntryUrlInput("https://bank.example".into()),
		);
		assert!(editor(&app).draft && !editor(&app).unsaved);
		let _ = update(&mut app, Message::PasswordEntrySet);
		assert!(!editor(&app).draft && editor(&app).unsaved);

		// An accidental edit on another entry stays a draft...
		let _ = update(&mut app, Message::QueryInput("mail".into()));
		let _ = update(&mut app, Message::QuerySubmit);
		let _ = update(&mut app, Message::PasswordEntryUsernameInput("oops".into()));
		assert!(editor(&app).draft);
		let _ = view(&app);
		// ...and Save writes the vault as set: bank's edit, not mail's.
		let task = update(&mut app, Message::Save);
		drop(task);
		let state = editor(&app);
		assert!(!state.unsaved && state.saving);
		let db = &state.vault.database;
		assert_eq!(
			db.get_password_entry_by_name("bank").unwrap().get_url(),
			"https://bank.example"
		);
		assert_eq!(
			db.get_password_entry_by_name("mail")
				.unwrap()
				.get_username(),
			""
		);
		let _ = update(
			&mut app,
			Message::SaveResult("Local save failed. Check disk space and file permissions.".into()),
		);
		assert!(editor(&app).unsaved, "a failed write is still unsaved");

		// Leaving the draft discards it, and says so.
		let _ = update(&mut app, Message::OpenEntry("bank".into()));
		let state = editor(&app);
		assert!(!state.draft);
		assert!(
			state.status.ends_with("Unset edits were discarded."),
			"{}",
			state.status
		);
		assert_eq!(
			state
				.vault
				.database
				.get_password_entry_by_name("mail")
				.unwrap()
				.get_username(),
			""
		);

		// Revealing a secret is not an edit; New clears the editor.
		let _ = update(&mut app, Message::TogglePasswordVisibility);
		assert!(!editor(&app).draft);
		let _ = update(&mut app, Message::PasswordEntryNew);
		assert_eq!(editor(&app).password_entry.get_name(), "");
	}

	#[test]
	fn the_generator_stepper_stays_in_range() {
		let mut app = four_entries();
		let count = |app: &AppState| editor(app).generator.count.clone();
		let _ = update(&mut app, Message::GeneratorCountInput("1".into()));
		let _ = update(&mut app, Message::GeneratorCountStep(-1));
		assert_eq!(count(&app), "1");
		let _ = update(&mut app, Message::GeneratorCountStep(1));
		assert_eq!(count(&app), "2");
		let _ = update(
			&mut app,
			Message::GeneratorCountInput(generator::MAX_LENGTH.to_string()),
		);
		let _ = update(&mut app, Message::GeneratorCountStep(1));
		assert_eq!(count(&app), generator::MAX_LENGTH.to_string());
		let _ = update(&mut app, Message::GeneratorKindToggled);
		let _ = update(
			&mut app,
			Message::GeneratorCountInput(generator::MAX_WORDS.to_string()),
		);
		let _ = update(&mut app, Message::GeneratorCountStep(1));
		assert_eq!(count(&app), generator::MAX_WORDS.to_string());
		// Typed past the maximum, either step lands back in range.
		let _ = update(&mut app, Message::GeneratorCountInput("999".into()));
		let _ = update(&mut app, Message::GeneratorCountStep(-1));
		assert_eq!(count(&app), generator::MAX_WORDS.to_string());
		let _ = update(&mut app, Message::GeneratorCountInput("0".into()));
		let _ = update(&mut app, Message::GeneratorCountStep(1));
		assert_eq!(count(&app), "1");
		let _ = update(&mut app, Message::ToggleGenerator);
		let _ = update(&mut app, Message::UseGenerated);
		assert!(editor(&app).draft, "a generated password is a draft");
	}

	#[test]
	fn chips_and_find_narrow_the_list_together() {
		let mut app = four_entries();
		let shown = |app: &AppState| editor(app).visible_names();
		let chips = |app: &AppState| {
			editor(app)
				.chips()
				.iter()
				.map(|chip| chip.label.clone())
				.collect::<Vec<_>>()
		};
		assert_eq!(chips(&app), ["All 4", "money", "work", "3 weak"]);
		let _ = update(
			&mut app,
			Message::FilterChosen(ListFilter::Tag("work".into())),
		);
		assert_eq!(shown(&app), ["mail", "wiki"]);
		let _ = update(&mut app, Message::QueryInput("m".into()));
		assert_eq!(shown(&app), ["mail"]);
		let _ = update(&mut app, Message::FilterChosen(ListFilter::Weak));
		assert_eq!(shown(&app), ["mail"]);
		let _ = update(&mut app, Message::QueryInput(String::new()));
		assert_eq!(shown(&app), ["bank", "mail", "router"]);
		let _ = view(&app);

		// The chip's tag leaves every entry: the list falls back to All.
		let _ = update(
			&mut app,
			Message::FilterChosen(ListFilter::Tag("money".into())),
		);
		let _ = update(&mut app, Message::OpenEntry("bank".into()));
		let _ = update(&mut app, Message::PasswordEntryTagsInput("".into()));
		let _ = update(&mut app, Message::PasswordEntrySet);
		assert_eq!(editor(&app).filter, ListFilter::All);
		assert_eq!(chips(&app), ["All 4", "work", "3 weak"]);

		// With no row shown, the arrows leave the editor and its draft.
		let _ = update(&mut app, Message::QueryInput("nothing".into()));
		let _ = update(&mut app, Message::PasswordEntryUrlInput("x".into()));
		for arrow in [Message::NavigateNext, Message::NavigatePrevious] {
			let _ = update(&mut app, arrow);
			assert_eq!(editor(&app).password_entry.get_name(), "bank");
			assert!(editor(&app).draft);
		}
	}

	#[test]
	fn a_row_opens_its_entry_and_revert_restores_the_opened_one() {
		let mut app = four_entries();
		let _ = update(&mut app, Message::OpenEntry("mail".into()));
		assert_eq!(editor(&app).opened.as_deref(), Some("mail"));
		let _ = update(&mut app, Message::PasswordEntryUsernameInput("oops".into()));
		// The open row again keeps the edit; another row drops it, and says so.
		let _ = update(&mut app, Message::OpenEntry("mail".into()));
		assert_eq!(editor(&app).password_entry.get_username(), "oops");
		let _ = update(&mut app, Message::OpenEntry("wiki".into()));
		let state = editor(&app);
		assert_eq!(state.password_entry.get_name(), "wiki");
		assert!(!state.draft);
		assert!(
			state.status.ends_with("Unset edits were discarded."),
			"{}",
			state.status
		);

		// Revert puts the opened entry back, even after its name was edited.
		let _ = update(&mut app, Message::PasswordEntryNameInput("wiki2".into()));
		let _ = update(&mut app, Message::PasswordEntryUrlInput("u".into()));
		let _ = update(&mut app, Message::PasswordEntryRevert);
		let state = editor(&app);
		assert_eq!(state.password_entry.get_name(), "wiki");
		assert_eq!(state.password_entry.get_url(), "");
		assert!(!state.draft);
		assert_eq!(state.status, "Unset edits reverted.");
		let _ = update(&mut app, Message::PasswordEntryRevert);
		assert_eq!(editor(&app).status, "Nothing to revert.");

		// A new entry reverts to empty.
		let _ = update(&mut app, Message::PasswordEntryNew);
		let _ = update(&mut app, Message::PasswordEntryNameInput("new".into()));
		let _ = update(&mut app, Message::PasswordEntryRevert);
		assert_eq!(editor(&app).password_entry.get_name(), "");
		assert!(editor(&app).opened.is_none());
		let _ = view(&app);
	}

	#[test]
	fn the_set_flag_clears_on_a_save_and_stays_after_a_failed_one() {
		let mut app = four_entries();
		let flag = |app: &AppState, name: &str| {
			editor(app)
				.row_views()
				.into_iter()
				.find(|row| row.name == name)
				.and_then(|row| row.flag)
		};
		assert_eq!(flag(&app, "wiki"), None);
		assert_eq!(flag(&app, "bank"), Some("weak"));
		let _ = update(&mut app, Message::OpenEntry("wiki".into()));
		let _ = update(&mut app, Message::PasswordEntryUrlInput("u".into()));
		let _ = update(&mut app, Message::PasswordEntrySet);
		assert_eq!(flag(&app, "wiki"), Some("set"));
		assert_eq!(
			editor(&app).editor_view().unsaved.as_deref(),
			Some("1 set, not saved")
		);

		let _ = update(&mut app, Message::Save);
		assert_eq!(
			flag(&app, "wiki"),
			Some("set"),
			"flagged until the save lands"
		);
		assert_eq!(
			editor(&app).editor_view().unsaved.as_deref(),
			Some("1 set, not saved")
		);
		let _ = update(
			&mut app,
			Message::SaveResult("Local save failed. Check disk space and file permissions.".into()),
		);
		assert_eq!(flag(&app, "wiki"), Some("set"));
		let _ = update(&mut app, Message::Save);
		let _ = update(
			&mut app,
			Message::SaveResult("Saved locally and to the bucket.".into()),
		);
		assert_eq!(flag(&app, "wiki"), None);
		assert_eq!(editor(&app).editor_view().unsaved, None);
		let _ = update(
			&mut app,
			Message::SaveResult("Saved locally and to the bucket.".into()),
		);
		assert_eq!(flag(&app, "wiki"), None);

		// Set again while a save runs: one entry counted once, still set after.
		let _ = update(&mut app, Message::PasswordEntryUrlInput("v".into()));
		let _ = update(&mut app, Message::PasswordEntrySet);
		let _ = update(&mut app, Message::Save);
		let _ = update(&mut app, Message::PasswordEntryUrlInput("w".into()));
		let _ = update(&mut app, Message::PasswordEntrySet);
		assert_eq!(
			editor(&app).editor_view().unsaved.as_deref(),
			Some("1 set, not saved")
		);
		let _ = update(
			&mut app,
			Message::SaveResult("Saved locally and to the bucket.".into()),
		);
		assert_eq!(flag(&app, "wiki"), Some("set"), "the newer set is unsaved");
		let _ = update(&mut app, Message::Save);
		let _ = update(
			&mut app,
			Message::SaveResult("Saved locally and to the bucket.".into()),
		);
		assert_eq!(flag(&app, "wiki"), None);

		// A delete is unsaved with nothing set.
		let _ = update(&mut app, Message::OpenEntry("router".into()));
		let _ = update(&mut app, Message::PasswordEntryDelete);
		let _ = update(&mut app, Message::PasswordEntryDelete);
		assert_eq!(
			editor(&app).editor_view().unsaved.as_deref(),
			Some("Not saved")
		);
		assert!(
			editor(&app)
				.visible_names()
				.iter()
				.all(|name| name != "router")
		);
		let _ = view(&app);
	}

	#[test]
	fn the_results_float_under_find_and_the_keys_drive_them() {
		let mut app = four_entries();
		let state = |app: &AppState| {
			let state = editor(app);
			(state.list_open, state.list_cursor)
		};
		// Typing opens the results with the cursor on the first row.
		let _ = update(&mut app, Message::QueryInput("i".into()));
		assert_eq!(editor(&app).visible_names(), ["mail", "wiki"]);
		assert_eq!(state(&app), (true, Some(0)));
		let _ = view(&app);
		// The arrows move the cursor and wrap; Enter opens its row and closes.
		let _ = update(&mut app, Message::ListCursor(1));
		assert_eq!(state(&app), (true, Some(1)));
		let _ = update(&mut app, Message::ListCursor(1));
		assert_eq!(state(&app), (true, Some(0)));
		let _ = update(&mut app, Message::ListCursor(-1));
		let _ = update(&mut app, Message::QuerySubmit);
		assert_eq!(editor(&app).password_entry.get_name(), "wiki");
		assert_eq!(state(&app), (false, None));
		// Closed, the arrow keys do nothing.
		let _ = update(&mut app, Message::ListCursor(1));
		assert_eq!(state(&app), (false, None));

		// The toggle opens every row shown, the cursor on the open entry.
		let _ = update(&mut app, Message::QueryInput(String::new()));
		let _ = update(&mut app, Message::Escape);
		assert_eq!(state(&app), (false, None));
		let _ = update(&mut app, Message::ToggleList);
		assert_eq!(state(&app), (true, Some(3)));
		assert_eq!(editor(&app).editor_view().list.unwrap().rows.len(), 4);
		// One popover at a time.
		let _ = update(&mut app, Message::ToggleGenerator);
		assert!(editor(&app).generator_open && !editor(&app).list_open);
		let _ = view(&app);
		let _ = update(&mut app, Message::FocusFind);
		assert!(!editor(&app).generator_open && editor(&app).list_open);
		let _ = update(&mut app, Message::OpenEntry("bank".into()));
		assert_eq!(state(&app), (false, None));
		assert_eq!(editor(&app).find_count(), "");
		let _ = update(
			&mut app,
			Message::FilterChosen(ListFilter::Tag("work".into())),
		);
		assert_eq!(editor(&app).find_count(), "work: 2 matches");

		// Enter never opens a row the chip hides, by name or by tag.N.
		let _ = update(&mut app, Message::FilterChosen(ListFilter::Weak));
		for query in ["wiki", "work.2"] {
			let _ = update(&mut app, Message::QueryInput(query.into()));
			let _ = update(&mut app, Message::QuerySubmit);
			assert_eq!(editor(&app).password_entry.get_name(), "bank", "{query}");
			assert_eq!(editor(&app).status, "No entry matches.");
		}
		let _ = update(&mut app, Message::FilterChosen(ListFilter::All));
		let _ = update(&mut app, Message::QuerySubmit);
		assert_eq!(
			editor(&app).password_entry.get_name(),
			"wiki",
			"tag.N reaches it"
		);
		// tag.N naming the open entry keeps its draft.
		let _ = update(
			&mut app,
			Message::PasswordEntryUrlInput("https://draft.example".into()),
		);
		let _ = update(&mut app, Message::QuerySubmit);
		assert_eq!(
			editor(&app).password_entry.get_url(),
			"https://draft.example"
		);
		assert!(editor(&app).draft);
	}

	#[test]
	fn create_asks_for_the_password_twice_and_moves_it_out_of_the_ui() {
		let locked = |app: &AppState| match app {
			AppState::Locked(state) => (
				state.creating,
				state.is_processing,
				state.db_password.to_string(),
				state.db_password_confirm.to_string(),
				state.status.clone(),
			),
			AppState::Unlocked(_) => panic!("unlocked"),
		};
		let mut app = new();
		// Unlock's form never creates; Create is its own mode.
		let _ = update(&mut app, Message::AttemptCreate);
		assert!(!locked(&app).1);
		let _ = update(&mut app, Message::ToggleCreate);
		let _ = view(&app);
		assert!(locked(&app).0);
		assert!(locked(&app).4.contains("cannot be recovered"));
		let _ = update(&mut app, Message::DbNameChanged("new".into()));
		let _ = update(&mut app, Message::AttemptCreate);
		assert!(!locked(&app).1);
		assert!(locked(&app).4.contains("Enter a master password"));
		let _ = update(
			&mut app,
			Message::DbPasswordChanged(Zeroizing::new("one".into())),
		);
		let _ = update(
			&mut app,
			Message::DbPasswordConfirmChanged(Zeroizing::new("two".into())),
		);
		let _ = update(&mut app, Message::AttemptCreate);
		let (_, processing, password, confirm, status) = locked(&app);
		assert!(!processing && password == "one" && confirm.is_empty());
		assert_eq!(status, "The two passwords differ.");
		// Unlock is ignored while the create form is up.
		let _ = update(&mut app, Message::AttemptUnlock);
		assert!(!locked(&app).1);
		let _ = update(
			&mut app,
			Message::DbPasswordConfirmChanged(Zeroizing::new("one".into())),
		);
		let task = update(&mut app, Message::AttemptCreate);
		let (creating, processing, password, confirm, _) = locked(&app);
		assert!(creating && processing && password.is_empty() && confirm.is_empty());
		let _ = update(&mut app, Message::ToggleCreate);
		assert!(locked(&app).0, "Back waits for the running creation");
		drop(task);
		let _ = update(
			&mut app,
			Message::UnlockResult(Err(Refusal::Message("Not created.".into()))),
		);
		let _ = update(&mut app, Message::ToggleCreate);
		assert!(!locked(&app).0);
	}

	#[test]
	fn create_takes_a_preset_or_typed_strength_and_refuses_one_below_the_floor() {
		let form = |app: &AppState| match app {
			AppState::Locked(state) => (
				state.strength.mib.clone(),
				state.strength.passes.clone(),
				state.strength.preset(),
				state.is_processing,
				state.status.clone(),
			),
			AppState::Unlocked(_) => panic!("unlocked"),
		};
		let mut app = new();
		let _ = update(&mut app, Message::ToggleCreate);
		// Standard is chosen to begin with.
		assert_eq!(form(&app).2, Some(0));
		let _ = update(&mut app, Message::StrengthPreset(1));
		assert_eq!((form(&app).0, form(&app).1), ("1024".into(), "3".into()));
		assert_eq!(form(&app).2, Some(1));
		let _ = update(&mut app, Message::StrengthRate(Some(1.5)));
		let _ = view(&app);
		// A typed value is no preset; one below the floor is refused before
		// anything starts.
		let _ = update(&mut app, Message::StrengthMemory("512".into()));
		let _ = update(&mut app, Message::StrengthPasses("1".into()));
		assert_eq!(form(&app).2, None);
		let _ = view(&app);
		let _ = update(&mut app, Message::DbNameChanged("new".into()));
		for message in [
			Message::DbPasswordChanged(Zeroizing::new("one".into())),
			Message::DbPasswordConfirmChanged(Zeroizing::new("one".into())),
			Message::AttemptCreate,
		] {
			let _ = update(&mut app, message);
		}
		let (.., processing, status) = form(&app);
		assert!(!processing);
		assert!(
			status.starts_with("One pass needs at least 2,048 MiB"),
			"{status}"
		);
		let _ = update(&mut app, Message::StrengthMemory("lots".into()));
		let _ = update(&mut app, Message::AttemptCreate);
		assert_eq!(form(&app).4, "Memory must be a whole number of MiB.");
	}

	#[test]
	fn a_strength_change_needs_a_saved_vault_and_a_new_cost_and_is_applied() {
		use crate::storage::keys::KeysOutcome;
		use libkeptino::vault::KeyStore;
		let mut app = unlocked();
		let _ = update(&mut app, Message::ShowKeys);
		let screen = |app: &AppState| match app {
			AppState::Unlocked(state) => (
				state.keys.as_deref().unwrap().busy,
				state.keys.as_deref().unwrap().current,
				state.status.clone(),
				state.unsaved,
			),
			AppState::Locked(_) => panic!("locked"),
		};
		let start = screen(&app).1;
		let _ = view(&app);
		// The fields begin at the vault's own cost, here the 4 MiB test
		// cost, which no one may choose.
		let _ = update(
			&mut app,
			Message::KeysPasswordInput(Zeroizing::new("pw".into())),
		);
		let _ = update(&mut app, Message::ChangeStrength);
		assert_eq!(screen(&app).2, "Memory must be 64 to 65,536 MiB (64 GiB).");
		assert!(!screen(&app).0);
		// Unsaved changes stop it.
		let preset = KdfParams::PRESETS
			.iter()
			.position(|(_, cost)| *cost != start)
			.unwrap();
		let _ = update(&mut app, Message::StrengthPreset(preset));
		if let AppState::Unlocked(state) = &mut app {
			state.unsaved = true;
		}
		let _ = update(&mut app, Message::ChangeStrength);
		assert!(
			screen(&app)
				.2
				.starts_with("Set or revert the open entry and Save first")
		);
		assert!(!screen(&app).0);
		if let AppState::Unlocked(state) = &mut app {
			state.unsaved = false;
		}
		let _ = update(&mut app, Message::ChangeStrength);
		assert!(screen(&app).0, "the ceremony runs");
		// The result is applied: new salt, the new cost recorded, unsaved.
		let new_salt = [5u8; 32];
		let key = crate::storage::SecretMemory::from_bytes(&[6; 32]).unwrap();
		let save = update(
			&mut app,
			Message::KeysResult(Ok(KeysOutcome::Restrengthened {
				key: std::sync::Arc::new(key),
				salt: new_salt,
				cost: KdfParams::STRONG,
			})),
		);
		let AppState::Unlocked(state) = &app else {
			panic!()
		};
		assert_eq!(state.vault.database.salt(), Some(new_salt));
		assert_eq!(
			persistence::vault_cost(&state.vault.database),
			KdfParams::STRONG
		);
		assert_eq!(screen(&app).1, KdfParams::STRONG);
		assert!(screen(&app).3);
		assert!(screen(&app).2.starts_with("Strength changed"));
		// It saves at once (ADR 0061): the result hands back the save.
		assert!(save.units() > 0, "the save is started");
	}

	#[test]
	fn unlock_moves_password_out_of_ui_and_ignores_duplicate_submit() {
		let mut app = new();
		let _ = update(
			&mut app,
			Message::DbPasswordChanged(Zeroizing::new("master secret".into())),
		);
		let task = update(&mut app, Message::AttemptUnlock);
		let AppState::Locked(state) = &app else {
			panic!()
		};
		assert!(state.db_password.is_empty());
		assert!(state.is_processing);
		let _ = update(&mut app, Message::AttemptUnlock);
		// Dropping the unexecuted task also drops its wiping password buffer.
		drop(task);
	}

	#[test]
	fn the_protection_merge_checks_drafts_and_confirms_key_loss_before_saving() {
		let fixture = persistence::MergeFixture::new("protection-dialog");
		let (vault, source, opened) = fixture.for_protection_dialog();
		let revision = vault.database.revision();
		let mut app = AppState::Unlocked(Box::new(UnlockedState::new(vault)));
		let _ = update(&mut app, Message::ShowStorage);
		for (saving, unsaved, draft, key_busy) in [
			(true, false, false, false),
			(false, true, false, false),
			(false, false, true, false),
			(false, false, false, true),
		] {
			let AppState::Unlocked(ready) = &mut app else {
				unreachable!()
			};
			ready.saving = saving;
			ready.unsaved = unsaved;
			ready.draft = draft;
			ready.keys = key_busy.then(|| {
				let mut keys = KeysScreen::new(&ready.vault.database);
				keys.busy = true;
				Box::new(keys)
			});
			let _ = update(&mut app, Message::StorageMergeAcross(source.clone()));
			assert!(state(&app).storage.as_ref().unwrap().merge.is_none());
		}
		let AppState::Unlocked(ready) = &mut app else {
			unreachable!()
		};
		ready.keys = None;
		let _ = update(&mut app, Message::StorageMergeAcross(source));
		assert!(
			matches!(&state(&app).storage.as_ref().unwrap().merge, Some(MergePanel::Password { candidate, .. }) if candidate.has_slots())
		);
		let token = Arc::new(AtomicBool::new(false));
		let AppState::Unlocked(ready) = &mut app else {
			unreachable!()
		};
		ready.storage.as_mut().unwrap().merge = Some(MergePanel::Opening {
			label: "R2".into(),
			cancel: MergeCancel(Arc::clone(&token)),
		});
		let _ = update(
			&mut app,
			Message::MergeOpened(Arc::clone(&token), Ok(Arc::clone(&opened))),
		);
		assert!(token.load(Ordering::Acquire));
		let _ = update(&mut app, Message::MergeKeep(Keep::Here));
		assert!(
			state(&app)
				.status
				.contains("drops Key 1, PIN or fingerprint, 01")
		);
		assert_eq!(state(&app).vault.database.revision(), revision);
		let _ = update(&mut app, Message::MergeCancel);
		let _ = update(&mut app, Message::MergeConfirm);
		assert_eq!(state(&app).vault.database.revision(), revision);
		let AppState::Unlocked(ready) = &mut app else {
			unreachable!()
		};
		ready.storage.as_mut().unwrap().merge = Some(MergePanel::Choose {
			opened,
			confirm: None,
		});
		let _ = update(&mut app, Message::MergeKeep(Keep::There));
		assert!(state(&app).vault.database.revision() > revision);
		assert_eq!(
			crate::storage::keys::slots_of(&state(&app).vault.database).len(),
			1
		);
	}

	fn state(app: &AppState) -> &UnlockedState {
		let AppState::Unlocked(state) = app else {
			panic!("locked")
		};
		state
	}

	fn stored(app: &AppState, name: &str) -> PasswordEntry {
		state(app)
			.vault
			.database
			.get_password_entry_by_name(name)
			.unwrap()
	}

	/// Types `text` on the open keypad as a user would: switching layers and
	/// pressing the key wherever the shuffle put it.
	fn type_on_keypad(app: &mut AppState, text: &str) {
		for byte in text.bytes() {
			let layer = keypad::Layer::ALL
				.into_iter()
				.find(|layer| layer.keys().contains(&byte))
				.unwrap();
			let _ = update(app, Message::KeypadLayer(layer));
			let pad = match app {
				AppState::Locked(state) => state.keypad.as_ref(),
				AppState::Unlocked(state) => state.keypad.as_ref(),
			}
			.unwrap();
			let position = pad.layout().iter().position(|&b| b == byte).unwrap();
			let _ = update(app, Message::KeypadPress(position as u8));
		}
	}

	fn locked_state(app: &AppState) -> &LockedState {
		let AppState::Locked(state) = app else {
			panic!("unlocked")
		};
		state
	}

	#[test]
	fn the_keypad_fills_each_locked_field_and_cancel_fills_nothing() {
		let mut app = new();
		let _ = view(&app);
		for (target, typed) in [
			(keypad::Target::UnlockPassword, "Pa55 w0rd!"),
			(keypad::Target::UnlockPin, "1234"),
			(keypad::Target::CreateConfirm, "again~"),
		] {
			let _ = update(&mut app, Message::KeypadOpen(target));
			let _ = view(&app);
			type_on_keypad(&mut app, typed);
			let _ = update(&mut app, Message::KeypadDone);
			assert!(locked_state(&app).keypad.is_none());
		}
		let state = locked_state(&app);
		assert_eq!(state.db_password.as_str(), "Pa55 w0rd!");
		assert_eq!(state.db_pin.as_str(), "1234");
		assert_eq!(state.db_password_confirm.as_str(), "again~");

		// Back, Clear, Cancel and Escape.
		let _ = update(
			&mut app,
			Message::KeypadOpen(keypad::Target::UnlockPassword),
		);
		type_on_keypad(&mut app, "abc");
		let _ = update(&mut app, Message::KeypadBackspace);
		assert_eq!(locked_state(&app).keypad.as_ref().unwrap().len(), 2);
		let _ = update(&mut app, Message::KeypadClear);
		assert_eq!(locked_state(&app).keypad.as_ref().unwrap().len(), 0);
		type_on_keypad(&mut app, "xyz");
		let _ = update(&mut app, Message::KeypadCancel);
		let _ = update(
			&mut app,
			Message::KeypadOpen(keypad::Target::UnlockPassword),
		);
		type_on_keypad(&mut app, "xyz");
		let _ = update(&mut app, Message::Escape);
		assert!(locked_state(&app).keypad.is_none());
		assert_eq!(locked_state(&app).db_password.as_str(), "Pa55 w0rd!");
		// Done with no keypad open delivers nothing.
		let _ = update(&mut app, Message::KeypadDone);
		assert_eq!(locked_state(&app).db_password.as_str(), "Pa55 w0rd!");

		let _ = update(&mut app, Message::ToggleCreate);
		let _ = update(
			&mut app,
			Message::KeypadOpen(keypad::Target::CreatePassword),
		);
		let _ = view(&app);
		type_on_keypad(&mut app, "new-one");
		let _ = update(&mut app, Message::KeypadDone);
		assert_eq!(locked_state(&app).db_password.as_str(), "new-one");
	}

	#[test]
	fn the_keypad_sets_entry_secrets_without_a_reveal_and_keys_fields() {
		let mut app = unlocked();
		let _ = view(&app);
		let _ = update(&mut app, Message::KeypadOpen(keypad::Target::EntryPassword));
		let _ = view(&app);
		type_on_keypad(&mut app, "from the keypad");
		let _ = update(&mut app, Message::KeypadDone);
		assert!(!state(&app).is_password_visible);
		assert_eq!(
			state(&app).password_entry.get_password().as_str(),
			"from the keypad"
		);
		assert!(state(&app).draft);
		let _ = update(&mut app, Message::KeypadOpen(keypad::Target::EntryPin));
		type_on_keypad(&mut app, "9876");
		let _ = update(&mut app, Message::KeypadDone);
		let _ = update(&mut app, Message::PasswordEntrySet);
		let saved = stored(&app, "example");
		assert_eq!(saved.get_password().as_str(), "from the keypad");
		assert_eq!(saved.get_pin().as_str(), "9876");

		// Revealed and hidden, the entry renders with the keypad on.
		let _ = update(&mut app, Message::TogglePasswordVisibility);
		let _ = view(&app);
		let _ = update(&mut app, Message::TogglePasswordVisibility);

		// Opening another entry closes the keypad unfilled.
		let _ = update(&mut app, Message::KeypadOpen(keypad::Target::EntryPassword));
		type_on_keypad(&mut app, "lost");
		let _ = update(&mut app, Message::PasswordEntryNew);
		assert!(state(&app).keypad.is_none());

		let _ = update(&mut app, Message::ShowKeys);
		let _ = view(&app);
		for (target, typed) in [
			(keypad::Target::KeysPassword, "master"),
			(keypad::Target::KeysPin, "4321"),
		] {
			let _ = update(&mut app, Message::KeypadOpen(target));
			type_on_keypad(&mut app, typed);
			let _ = update(&mut app, Message::KeypadDone);
		}
		let keys = state(&app).keys.as_ref().unwrap();
		assert_eq!(keys.password.as_str(), "master");
		assert_eq!(keys.pin.as_str(), "4321");

		// Lock drops an open keypad with the rest of the session.
		let _ = update(&mut app, Message::KeypadOpen(keypad::Target::KeysPin));
		type_on_keypad(&mut app, "1");
		let _ = update(&mut app, Message::Lock);
		assert!(locked_state(&app).keypad.is_none());
	}

	/// The text inputs of `app`'s screen, top to bottom, each with whether it
	/// has focus after pressing Tab `tabs` times. Tab runs iced's own
	/// focus_next over the real widget tree, as the keyboard subscription
	/// does.
	fn focus_after_tabs(app: &AppState, tabs: usize) -> Vec<(f32, bool)> {
		use iced::advanced::widget::operation::{Focusable, Operation, Outcome, focusable};
		use iced::advanced::widget::{Id as WidgetId, Tree};
		use iced::advanced::{Layout, layout};

		/// Each focusable that is also a text input: its top edge, and focus.
		#[derive(Default)]
		struct Inputs {
			pending: Option<f32>,
			found: Vec<(f32, bool)>,
		}
		impl Operation for Inputs {
			fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
				operate(self);
			}
			fn text_input(
				&mut self,
				_id: Option<&WidgetId>,
				bounds: iced::Rectangle,
				_state: &mut dyn iced::advanced::widget::operation::TextInput,
			) {
				self.pending = Some(bounds.y);
			}
			fn focusable(
				&mut self,
				_id: Option<&WidgetId>,
				_bounds: iced::Rectangle,
				state: &mut dyn Focusable,
			) {
				if let Some(top) = self.pending.take() {
					self.found.push((top, state.is_focused()));
				}
			}
		}

		let renderer = iced::Renderer::new(iced::Font::DEFAULT, iced::Pixels(16.0));
		let mut element = view(app);
		let mut tree = Tree::new(element.as_widget());
		let limits = layout::Limits::new(iced::Size::ZERO, WINDOW_SIZE);
		let node = element
			.as_widget_mut()
			.layout(&mut tree, &renderer, &limits);
		let mut run = |operation: &mut dyn Operation| {
			element
				.as_widget_mut()
				.operate(&mut tree, Layout::new(&node), &renderer, operation);
		};
		for _ in 0..tabs {
			let mut tab: Box<dyn Operation> = Box::new(focusable::focus_next::<()>());
			loop {
				run(tab.as_mut());
				match tab.finish() {
					Outcome::Chain(next) => tab = next,
					_ => break,
				}
			}
		}
		let mut inputs = Inputs::default();
		run(&mut inputs);
		inputs.found
	}

	#[test]
	fn tab_goes_from_the_vault_name_to_the_master_password() {
		let app = new();
		assert!(
			locked_state(&app).keypad.is_none(),
			"the keypad opens only on request"
		);
		let inputs = focus_after_tabs(&app, 0);
		assert!(
			inputs.len() >= 2,
			"the vault name and the password are text inputs: {inputs:?}"
		);
		let (vault, password) = (inputs[0].0, inputs[1].0);
		assert!(vault < password);
		// Tab once: the vault name. Tab again: the master password.
		let once = focus_after_tabs(&app, 1);
		assert_eq!(
			once.iter()
				.filter(|(_, focused)| *focused)
				.map(|(top, _)| *top)
				.collect::<Vec<_>>(),
			vec![vault]
		);
		let twice = focus_after_tabs(&app, 2);
		assert_eq!(
			twice
				.iter()
				.filter(|(_, focused)| *focused)
				.map(|(top, _)| *top)
				.collect::<Vec<_>>(),
			vec![password]
		);
	}

	const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

	/// A new entry named `name`, switched to Bitcoin, with every field filled.
	fn new_bitcoin_entry(app: &mut AppState, name: &str) {
		let _ = update(app, Message::PasswordEntryNew);
		let _ = update(app, Message::PasswordEntryNameInput(name.into()));
		let _ = update(app, Message::EntryKindChosen(EntryKind::Bitcoin));
		let _ = update(app, Message::TogglePasswordVisibility);
		let _ = update(
			app,
			Message::PasswordEntryPasswordInput(Zeroizing::new(PHRASE.into())),
		);
		let _ = update(app, Message::ToggleDescriptorVisibility);
		let _ = update(
			app,
			Message::BitcoinDescriptorInput(Zeroizing::new("raw(deadbeef)#89f8spxm".into())),
		);
		let _ = update(app, Message::BitcoinFingerprintInput("73c5da0a".into()));
		let _ = update(app, Message::BitcoinPathInput("m/84'/0'/0'".into()));
	}

	#[test]
	fn a_bitcoin_entry_is_set_with_every_field_and_reopens() {
		let mut app = unlocked();
		new_bitcoin_entry(&mut app, "cold");
		let _ = view(&app);
		assert!(state(&app).draft);
		let _ = update(&mut app, Message::PasswordEntrySet);
		let saved = stored(&app, "cold");
		assert!(saved.is_bitcoin());
		assert_eq!(saved.get_password().as_str(), PHRASE);
		assert_eq!(saved.get_descriptor().as_str(), "raw(deadbeef)#89f8spxm");
		assert_eq!(saved.get_fingerprint(), "73c5da0a");
		assert_eq!(saved.get_derivation_path(), "m/84'/0'/0'");
		let _ = update(&mut app, Message::PasswordEntryNew);
		assert!(!state(&app).password_entry.is_bitcoin());
		let _ = update(&mut app, Message::QueryInput("cold".into()));
		let _ = update(&mut app, Message::QuerySubmit);
		let reopened = &state(&app).password_entry;
		assert!(reopened.is_bitcoin());
		assert!(!state(&app).is_descriptor_visible && !state(&app).is_password_visible);
		assert_eq!(reopened.get_fingerprint(), "73c5da0a");
		let _ = view(&app);

		// Stored, it stays a Bitcoin backup: choosing Login changes nothing,
		// so its recovery phrase never becomes a password with a Copy button.
		let _ = update(&mut app, Message::EntryKindChosen(EntryKind::Login));
		assert!(state(&app).password_entry.is_bitcoin() && !state(&app).draft);
		let _ = update(&mut app, Message::PasswordEntrySet);
		let saved = stored(&app, "cold");
		assert!(saved.is_bitcoin());
		assert_eq!(saved.get_password().as_str(), PHRASE);
		for copy in [Message::CopyPassword, Message::CopyPin] {
			let _ = update(&mut app, copy);
			assert!(state(&app).status.starts_with("Not copied:"));
		}
	}

	#[test]
	fn a_login_set_without_the_kind_writes_no_bitcoin_field() {
		let mut app = unlocked();
		let _ = update(&mut app, Message::PasswordEntryUsernameInput("me".into()));
		let _ = update(&mut app, Message::PasswordEntrySet);
		let saved = stored(&app, "example");
		assert!(!saved.is_bitcoin());
		let record = saved.serialize();
		let fields = libkeptino::format::FieldAtlas::deserialize(&record).unwrap();
		for id in 10..=13 {
			assert!(fields.get(id).is_none(), "field {id}");
		}
		// Kind clicked to what it already is changes nothing.
		let _ = update(&mut app, Message::EntryKindChosen(EntryKind::Login));
		assert!(!state(&app).draft);
	}

	#[test]
	fn nothing_of_a_bitcoin_entry_reaches_the_clipboard() {
		let mut app = unlocked();
		new_bitcoin_entry(&mut app, "cold");
		let _ = update(&mut app, Message::TogglePinVisibility);
		let _ = update(
			&mut app,
			Message::PasswordEntryPinInput(Zeroizing::new("extra".into())),
		);
		for copy in [Message::CopyPassword, Message::CopyPin] {
			let _ = update(&mut app, copy);
			assert!(state(&app).last_copy_time.is_none());
			assert!(state(&app).status.starts_with("Not copied"));
		}
	}

	#[test]
	fn the_word_picker_adds_identified_and_clicked_words() {
		let mut app = unlocked();
		let _ = update(&mut app, Message::PasswordEntryNew);
		let _ = update(&mut app, Message::PasswordEntryNameInput("cold".into()));
		let _ = update(&mut app, Message::EntryKindChosen(EntryKind::Bitcoin));
		// Hidden: the picker takes nothing.
		let _ = update(&mut app, Message::WordPicked("act"));
		assert!(state(&app).password_entry.get_password().is_empty());
		let _ = update(&mut app, Message::TogglePasswordVisibility);
		for (letters, phrase) in [("act", "act"), ("ACTI", "act action"), ("ac", "act action")] {
			let _ = update(
				&mut app,
				Message::WordPickerInput(Zeroizing::new(letters.into())),
			);
			let _ = update(&mut app, Message::WordPickerSubmit);
			assert_eq!(
				state(&app).password_entry.get_password().as_str(),
				phrase,
				"{letters}"
			);
		}
		assert_eq!(
			state(&app).word_prefix.as_str(),
			"ac",
			"an unidentified prefix stays"
		);
		let _ = view(&app);
		let _ = update(&mut app, Message::WordPicked("zoo"));
		assert_eq!(
			state(&app).password_entry.get_password().as_str(),
			"act action zoo"
		);
		assert!(state(&app).word_prefix.is_empty());
		let _ = update(
			&mut app,
			Message::WordPickerInput(Zeroizing::new("aban".into())),
		);
		assert_eq!(state(&app).word_prefix.as_str(), "aban");
		let _ = update(&mut app, Message::TogglePasswordVisibility);
		assert!(
			state(&app).word_prefix.is_empty(),
			"hiding the phrase drops the letters"
		);
		let _ = update(&mut app, Message::TogglePasswordVisibility);
		let _ = update(&mut app, Message::RemoveLastWord);
		assert_eq!(
			state(&app).password_entry.get_password().as_str(),
			"act action"
		);
		let _ = update(&mut app, Message::RemoveLastWord);
		let _ = update(&mut app, Message::RemoveLastWord);
		let _ = update(&mut app, Message::RemoveLastWord);
		assert!(state(&app).password_entry.get_password().is_empty());
	}

	#[test]
	fn a_new_bip39_passphrase_is_stored_on_the_second_set() {
		let mut app = unlocked();
		new_bitcoin_entry(&mut app, "cold");
		let _ = update(&mut app, Message::TogglePinVisibility);
		let _ = update(
			&mut app,
			Message::PasswordEntryPinInput(Zeroizing::new("extra".into())),
		);
		let _ = update(&mut app, Message::PasswordEntrySet);
		assert!(state(&app).confirm_passphrase);
		assert!(
			state(&app)
				.vault
				.database
				.get_password_entry_by_name("cold")
				.is_none()
		);
		// Any other action cancels the question.
		let _ = update(&mut app, Message::BitcoinPathInput("m/84'/0'/1'".into()));
		assert!(!state(&app).confirm_passphrase);
		let _ = update(&mut app, Message::PasswordEntrySet);
		let _ = update(&mut app, Message::PasswordEntrySet);
		let saved = stored(&app, "cold");
		assert_eq!(saved.get_pin().as_str(), "extra");
		assert_eq!(saved.get_derivation_path(), "m/84'/0'/1'");
		// Stored once, the same passphrase is not asked about again.
		let _ = update(
			&mut app,
			Message::BitcoinFingerprintInput("00000000".into()),
		);
		let _ = update(&mut app, Message::PasswordEntrySet);
		assert!(!state(&app).confirm_passphrase);
		assert_eq!(stored(&app, "cold").get_fingerprint(), "00000000");
	}

	#[test]
	fn the_health_screen_names_a_broken_backup_without_its_secrets() {
		let mut app = unlocked();
		new_bitcoin_entry(&mut app, "cold");
		let _ = update(
			&mut app,
			Message::PasswordEntryPasswordInput(Zeroizing::new(PHRASE.replace("about", "zzzz"))),
		);
		let _ = update(&mut app, Message::PasswordEntrySet);
		let report = health::report(&state(&app).vault.database, 2_000_000_000);
		let lines = components::health_lines(&report);
		assert!(lines.contains(&"Bitcoin backups".to_string()));
		assert!(
			lines.contains(
				&"  cold: recovery phrase word 12 is not a BIP39 English word".to_string()
			)
		);
		let joined = lines.join("\n");
		for secret in ["abandon", "zzzz", "deadbeef"] {
			assert!(!joined.contains(secret), "{secret}");
		}
	}

	#[test]
	fn the_keypad_fills_a_bitcoin_entrys_phrase_and_passphrase() {
		let mut app = unlocked();
		new_bitcoin_entry(&mut app, "cold");
		// Hidden: the keypad still fills the field.
		let _ = update(&mut app, Message::TogglePasswordVisibility);
		let _ = update(&mut app, Message::KeypadOpen(keypad::Target::EntryPassword));
		let _ = view(&app);
		type_on_keypad(&mut app, "abandon ability");
		let _ = update(&mut app, Message::KeypadDone);
		assert!(!state(&app).is_password_visible);
		assert_eq!(
			state(&app).password_entry.get_password().as_str(),
			"abandon ability"
		);
		// Revealed, with the word picker on screen, the keypad renders over it.
		let _ = update(&mut app, Message::TogglePasswordVisibility);
		let _ = update(&mut app, Message::KeypadOpen(keypad::Target::EntryPin));
		let _ = view(&app);
		type_on_keypad(&mut app, "extra");
		let _ = update(&mut app, Message::KeypadDone);
		assert_eq!(state(&app).password_entry.get_pin().as_str(), "extra");
		assert!(state(&app).password_entry.is_bitcoin());
	}

	#[test]
	fn a_new_entry_never_merges_into_one_of_the_other_kind() {
		let mut app = unlocked();
		new_bitcoin_entry(&mut app, "cold");
		let _ = update(&mut app, Message::PasswordEntrySet);
		assert!(stored(&app, "cold").is_bitcoin());
		// A new login named like the backup is refused, and the phrase stays.
		let _ = update(&mut app, Message::PasswordEntryNew);
		let _ = update(&mut app, Message::PasswordEntryNameInput("cold".into()));
		let _ = update(&mut app, Message::TogglePasswordVisibility);
		let _ = update(
			&mut app,
			Message::PasswordEntryPasswordInput(Zeroizing::new("hunter2".into())),
		);
		let _ = update(&mut app, Message::PasswordEntrySet);
		assert!(
			state(&app).status.contains("already a Bitcoin entry"),
			"{}",
			state(&app).status
		);
		let kept = stored(&app, "cold");
		assert!(kept.is_bitcoin());
		assert_eq!(kept.get_password().as_str(), PHRASE);
		// The same for a backup renamed onto a login.
		new_bitcoin_entry(&mut app, "example");
		let _ = update(&mut app, Message::PasswordEntrySet);
		assert!(state(&app).status.contains("already a login entry"));
		assert!(!stored(&app, "example").is_bitcoin());
		assert_eq!(stored(&app, "example").get_password().as_str(), "secret");
		// Opened, an entry keeps its kind too: a stored login does not
		// become a Bitcoin backup, however Set entry is pressed.
		let _ = update(&mut app, Message::QueryInput("example".into()));
		let _ = update(&mut app, Message::QuerySubmit);
		let _ = update(&mut app, Message::EntryKindChosen(EntryKind::Bitcoin));
		assert!(!state(&app).password_entry.is_bitcoin() && !state(&app).draft);
		for _ in 0..2 {
			let _ = update(&mut app, Message::PasswordEntrySet);
			assert!(!state(&app).confirm_passphrase);
		}
		assert!(!stored(&app, "example").is_bitcoin());
		assert_eq!(stored(&app, "example").get_password().as_str(), "secret");
	}

	#[test]
	fn the_word_picker_takes_letters_from_the_keypad() {
		let mut app = unlocked();
		let _ = update(&mut app, Message::PasswordEntryNew);
		let _ = update(&mut app, Message::PasswordEntryNameInput("cold".into()));
		let _ = update(&mut app, Message::EntryKindChosen(EntryKind::Bitcoin));
		let _ = update(&mut app, Message::TogglePasswordVisibility);
		for (letters, phrase) in [
			("acti", "action"),
			("zoo", "action zoo"),
			("ac", "action zoo"),
		] {
			let _ = update(&mut app, Message::KeypadOpen(keypad::Target::WordPrefix));
			let pad = state(&app).keypad.as_ref().unwrap();
			assert_eq!(pad.layer, keypad::Layer::Letters);
			let _ = view(&app);
			type_on_keypad_letters(&mut app, letters);
			let _ = update(&mut app, Message::KeypadDone);
			assert_eq!(
				state(&app).password_entry.get_password().as_str(),
				phrase,
				"{letters}"
			);
		}
		// Letters that identify no single word stay in the picker.
		assert_eq!(state(&app).word_prefix.as_str(), "ac");
	}

	/// Types lowercase letters on an open letters-only keypad.
	fn type_on_keypad_letters(app: &mut AppState, text: &str) {
		for byte in text.bytes() {
			let pad = state(app).keypad.as_ref().unwrap();
			let position = pad.layout().iter().position(|&b| b == byte).unwrap();
			let _ = update(app, Message::KeypadPress(position as u8));
		}
	}

	#[test]
	fn a_new_entry_asks_before_replacing_one_of_the_same_name() {
		let mut app = unlocked();
		// A new login named like the stored one: the first Set asks.
		let _ = update(&mut app, Message::PasswordEntryNew);
		let _ = update(&mut app, Message::PasswordEntryNameInput("example".into()));
		let _ = update(&mut app, Message::TogglePasswordVisibility);
		let _ = update(
			&mut app,
			Message::PasswordEntryPasswordInput(Zeroizing::new("replacement".into())),
		);
		let _ = update(&mut app, Message::PasswordEntrySet);
		assert!(state(&app).confirm_replace);
		assert!(
			state(&app)
				.status
				.starts_with("Replace the stored entry 'example'?")
		);
		assert_eq!(stored(&app, "example").get_password().as_str(), "secret");
		// Any other action cancels; the next Set asks again.
		let _ = update(&mut app, Message::PasswordEntryUrlInput("x".into()));
		assert!(!state(&app).confirm_replace);
		let _ = update(&mut app, Message::PasswordEntrySet);
		assert!(state(&app).confirm_replace);
		assert_eq!(stored(&app, "example").get_password().as_str(), "secret");
		// The second press replaces it.
		let _ = update(&mut app, Message::PasswordEntrySet);
		assert!(!state(&app).confirm_replace);
		assert_eq!(
			stored(&app, "example").get_password().as_str(),
			"replacement"
		);
		// The opened entry, set again, is not asked about.
		let _ = update(&mut app, Message::PasswordEntryUrlInput("y".into()));
		let _ = update(&mut app, Message::PasswordEntrySet);
		assert!(!state(&app).confirm_replace);
		assert_eq!(stored(&app, "example").get_url(), "y");
	}

	#[test]
	fn an_entry_renamed_onto_another_asks_and_a_free_name_does_not() {
		let mut app = unlocked();
		let mut other = PasswordEntry::new();
		other.set_name("other");
		other.set_password("other-secret");
		if let AppState::Unlocked(state) = &mut app {
			state.vault.database.set_password_entry(other);
		}
		// "example" is open; renamed to a free name it is copied at once.
		let _ = update(
			&mut app,
			Message::PasswordEntryNameInput("example 2".into()),
		);
		let _ = update(&mut app, Message::PasswordEntrySet);
		assert!(!state(&app).confirm_replace);
		assert_eq!(stored(&app, "example 2").get_password().as_str(), "secret");
		// Renamed onto "other": asked first.
		let _ = update(&mut app, Message::PasswordEntryNameInput("other".into()));
		let _ = update(&mut app, Message::PasswordEntrySet);
		assert!(state(&app).confirm_replace);
		assert_eq!(
			stored(&app, "other").get_password().as_str(),
			"other-secret"
		);
		let _ = update(&mut app, Message::PasswordEntrySet);
		assert_eq!(stored(&app, "other").get_password().as_str(), "secret");
	}

	#[test]
	fn a_new_backup_replacing_one_asks_both_questions_in_turn() {
		let mut app = unlocked();
		new_bitcoin_entry(&mut app, "cold");
		let _ = update(&mut app, Message::TogglePinVisibility);
		let _ = update(
			&mut app,
			Message::PasswordEntryPinInput(Zeroizing::new("first".into())),
		);
		let _ = update(&mut app, Message::PasswordEntrySet);
		let _ = update(&mut app, Message::PasswordEntrySet);
		assert_eq!(stored(&app, "cold").get_pin().as_str(), "first");
		// A new backup under the same name, with its own BIP39 passphrase:
		// replace first, then the passphrase, then it is stored.
		new_bitcoin_entry(&mut app, "cold");
		let _ = update(&mut app, Message::TogglePinVisibility);
		let _ = update(
			&mut app,
			Message::PasswordEntryPinInput(Zeroizing::new("second".into())),
		);
		let _ = update(&mut app, Message::PasswordEntrySet);
		assert!(state(&app).confirm_replace && !state(&app).confirm_passphrase);
		let _ = update(&mut app, Message::PasswordEntrySet);
		assert!(state(&app).confirm_passphrase);
		assert_eq!(stored(&app, "cold").get_pin().as_str(), "first");
		let _ = update(&mut app, Message::PasswordEntrySet);
		assert_eq!(stored(&app, "cold").get_pin().as_str(), "second");
		assert!(!state(&app).confirm_replace && !state(&app).confirm_passphrase);
	}

	#[test]
	fn a_password_change_needs_the_new_one_twice_and_is_applied() {
		use crate::storage::keys::KeysOutcome;
		use libkeptino::vault::KeyStore;
		let mut app = unlocked();
		let _ = update(&mut app, Message::ShowKeys);
		let _ = view(&app);
		let screen = |app: &AppState| match app {
			AppState::Unlocked(state) => (
				state.keys.as_deref().unwrap().busy,
				state.status.clone(),
				state.unsaved,
			),
			AppState::Locked(_) => panic!("locked"),
		};
		let input = |app: &mut AppState, current: &str, new: &str, again: &str| {
			let _ = update(
				app,
				Message::KeysPasswordInput(Zeroizing::new(current.into())),
			);
			let _ = update(
				app,
				Message::KeysNewPasswordInput(Zeroizing::new(new.into())),
			);
			let _ = update(
				app,
				Message::KeysNewConfirmInput(Zeroizing::new(again.into())),
			);
		};
		for (current, new, again, said) in [
			("", "next", "next", "Enter the current master password"),
			("pw", "", "", "Enter the new master password twice"),
			(
				"pw",
				"next",
				"nxet",
				"The new password and its repetition differ",
			),
			("pw", "pw", "pw", "The new password is the current one"),
		] {
			input(&mut app, current, new, again);
			let _ = update(&mut app, Message::ChangePassword);
			assert!(screen(&app).1.starts_with(said), "{}", screen(&app).1);
			assert!(!screen(&app).0, "nothing runs");
		}
		// A save in flight stops it, so the rekey's own save is never skipped.
		input(&mut app, "pw", "next", "next");
		if let AppState::Unlocked(state) = &mut app {
			state.saving = true;
		}
		let _ = update(&mut app, Message::ChangePassword);
		assert!(
			screen(&app)
				.1
				.starts_with("Set or revert the open entry and Save first")
		);
		assert!(!screen(&app).0);
		if let AppState::Unlocked(state) = &mut app {
			state.saving = false;
		}
		// Unsaved changes stop it too.
		if let AppState::Unlocked(state) = &mut app {
			state.unsaved = true;
		}
		let _ = update(&mut app, Message::ChangePassword);
		assert!(
			screen(&app)
				.1
				.starts_with("Set or revert the open entry and Save first")
		);
		if let AppState::Unlocked(state) = &mut app {
			state.unsaved = false;
		}
		let _ = update(&mut app, Message::ChangePassword);
		assert!(screen(&app).0, "the check and derivation run");
		// The result: a new salt, the cost unchanged, every field wiped.
		let before = persistence::vault_cost(&state(&app).vault.database);
		let new_salt = [7u8; 32];
		let key = crate::storage::SecretMemory::from_bytes(&[8; 32]).unwrap();
		let save = update(
			&mut app,
			Message::KeysResult(Ok(KeysOutcome::Repassworded {
				key: std::sync::Arc::new(key),
				salt: new_salt,
			})),
		);
		let database = &state(&app).vault.database;
		assert_eq!(database.salt(), Some(new_salt));
		assert!(database.is_master_key(&[8; 32]));
		assert_eq!(persistence::vault_cost(database), before);
		let keys = state(&app).keys.as_deref().unwrap();
		assert!(
			keys.password.is_empty() && keys.new_password.is_empty() && keys.new_confirm.is_empty()
		);
		assert!(screen(&app).2);
		assert!(screen(&app).1.starts_with("Master password changed"));
		assert!(save.units() > 0, "the save is started at once");
	}

	#[test]
	fn the_keypad_fills_the_new_master_password_fields() {
		let mut app = unlocked();
		let _ = update(&mut app, Message::ShowKeys);
		for (target, typed) in [
			(keypad::Target::KeysNewPassword, "N3w pass!"),
			(keypad::Target::KeysNewConfirm, "N3w pass!"),
		] {
			let _ = update(&mut app, Message::KeypadOpen(target));
			let _ = view(&app);
			type_on_keypad(&mut app, typed);
			let _ = update(&mut app, Message::KeypadDone);
		}
		let keys = state(&app).keys.as_deref().unwrap();
		assert_eq!(keys.new_password.as_str(), "N3w pass!");
		assert_eq!(keys.new_confirm.as_str(), "N3w pass!");
	}

	#[test]
	fn closing_with_unsaved_changes_asks_first() {
		let mut app = unlocked();
		// A clean vault closes at once.
		assert!(update(&mut app, Message::CloseWindow).units() > 0);
		// Unset edits: the first close only asks.
		let _ = update(&mut app, Message::PasswordEntryUrlInput("x".into()));
		assert_eq!(update(&mut app, Message::CloseWindow).units(), 0);
		assert!(state(&app).confirm_close);
		assert!(
			state(&app)
				.status
				.starts_with("The open entry has edits that are not set.")
		);
		// Any other action cancels; the next close asks again.
		let _ = update(&mut app, Message::PasswordEntryUrlInput("y".into()));
		assert!(!state(&app).confirm_close);
		assert_eq!(update(&mut app, Message::CloseWindow).units(), 0);
		// The second close in a row closes.
		assert!(update(&mut app, Message::CloseWindow).units() > 0);
		// Set but not saved, and a save in flight, ask too.
		let _ = update(&mut app, Message::PasswordEntrySet);
		assert!(state(&app).unsaved);
		assert_eq!(update(&mut app, Message::CloseWindow).units(), 0);
		assert!(
			state(&app)
				.status
				.starts_with("The vault has unsaved changes.")
		);
		if let AppState::Unlocked(state) = &mut app {
			state.unsaved = false;
			state.saving = true;
		}
		let _ = update(&mut app, Message::PasswordEntryUrlInput("z".into()));
		let _ = update(&mut app, Message::PasswordEntrySet);
		if let AppState::Unlocked(state) = &mut app {
			state.unsaved = false;
		}
		assert_eq!(update(&mut app, Message::CloseWindow).units(), 0);
		assert!(state(&app).status.starts_with("A save is still running."));
		// Locked, there is nothing to lose.
		let mut locked = new();
		assert!(update(&mut locked, Message::CloseWindow).units() > 0);
	}
	/// A new Bitcoin entry with nothing in it.
	fn empty_bitcoin_entry(app: &mut AppState) {
		let _ = update(app, Message::PasswordEntryNew);
		let _ = update(app, Message::EntryKindChosen(EntryKind::Bitcoin));
	}

	#[test]
	fn generate_fills_an_empty_bitcoin_entry_and_reveals_the_phrase() {
		for words in bitcoin::GENERATED_LENGTHS {
			let mut app = unlocked();
			empty_bitcoin_entry(&mut app);
			let _ = update(&mut app, Message::TogglePhraseGenerator);
			assert_eq!(state(&app).editor_view().phrase_generator, Some(false));
			let _ = update(&mut app, Message::GeneratePhrase(words));
			let state = state(&app);
			let phrase = state.password_entry.get_password();
			assert_eq!(phrase.split(' ').count(), words);
			assert_eq!(bitcoin::check_phrase(&phrase), Ok(()));
			assert!(state.is_password_visible && state.draft);
			assert!(!state.phrase_generator_open);
			// The status names the length, never a word: it is this fixed
			// sentence whatever the phrase.
			assert_eq!(
				state.status,
				format!(
					"Recovery phrase generated: {words} words. Write it down, then Set entry to keep it."
				)
			);
		}
	}

	#[test]
	fn generate_is_for_bitcoin_entries_and_takes_only_the_two_lengths() {
		let mut app = unlocked();
		let _ = update(&mut app, Message::PasswordEntryNew);
		let _ = update(&mut app, Message::TogglePhraseGenerator);
		assert!(!state(&app).phrase_generator_open);
		let _ = update(&mut app, Message::GeneratePhrase(12));
		assert!(state(&app).password_entry.get_password().is_empty());
		empty_bitcoin_entry(&mut app);
		let _ = update(&mut app, Message::GeneratePhrase(15));
		assert!(state(&app).password_entry.get_password().is_empty());
		// Escape closes the strip.
		let _ = update(&mut app, Message::TogglePhraseGenerator);
		assert!(state(&app).phrase_generator_open);
		let _ = update(&mut app, Message::Escape);
		assert!(!state(&app).phrase_generator_open);
	}

	#[test]
	fn generate_never_replaces_a_backup() {
		let mut app = unlocked();
		new_bitcoin_entry(&mut app, "cold");
		// Edits not set: nothing is generated, nothing is lost.
		let _ = update(&mut app, Message::TogglePhraseGenerator);
		assert_eq!(state(&app).editor_view().phrase_generator, Some(true));
		let _ = update(&mut app, Message::GeneratePhrase(12));
		assert!(state(&app).status.starts_with("Set or revert"));
		assert_eq!(*state(&app).password_entry.get_password(), *PHRASE);
		let _ = update(&mut app, Message::PasswordEntrySet);
		// Stored and open: the phrase goes into a new Bitcoin entry.
		let _ = update(&mut app, Message::GeneratePhrase(24));
		let after = state(&app);
		assert!(after.opened.is_none() && after.password_entry.is_bitcoin());
		assert!(after.password_entry.get_name().is_empty());
		assert!(after.password_entry.get_fingerprint().is_empty());
		assert!(after.password_entry.get_descriptor().is_empty());
		let fresh = after.password_entry.get_password();
		assert_eq!(fresh.split(' ').count(), 24);
		assert_ne!(*fresh, *PHRASE);
		assert!(after.status.contains("in a new entry"));
		assert_eq!(*stored(&app, "cold").get_password(), *PHRASE);
		// A fingerprint or a descriptor alone is a backup too.
		let mut app = unlocked();
		empty_bitcoin_entry(&mut app);
		let _ = update(
			&mut app,
			Message::BitcoinFingerprintInput("73c5da0a".into()),
		);
		let _ = update(&mut app, Message::GeneratePhrase(12));
		assert!(state(&app).status.starts_with("Set or revert"));
		assert!(state(&app).password_entry.get_password().is_empty());
	}

	fn inspect(app: &AppState) -> &Inspect {
		state(app).inspect.as_deref().expect("Inspect on screen")
	}

	/// The Inspect screen's items as text: `Label: value (note)`, with a
	/// note joined to the value above it.
	fn inspect_lines(inspect: &Inspect) -> Vec<String> {
		let mut lines: Vec<String> = Vec::new();
		for item in components::inspect_items(inspect) {
			match item {
				components::InspectItem::Heading(title) => lines.push(title.to_owned()),
				components::InspectItem::Value { label, value, .. } => {
					lines.push(format!("{label}: {value}"));
				}
				components::InspectItem::Note { text, .. } => {
					let last = lines.last_mut().expect("a note follows a value");
					*last = format!("{last} ({text})");
				}
			}
		}
		lines
	}

	/// The buttons the Inspect screen offers.
	fn inspect_actions(inspect: &Inspect) -> Vec<components::InspectAction> {
		components::inspect_items(inspect)
			.into_iter()
			.filter_map(|item| match item {
				components::InspectItem::Value { action, .. } => action,
				_ => None,
			})
			.collect()
	}

	#[test]
	fn inspect_shows_the_published_bip84_view_and_no_secret() {
		let mut app = unlocked();
		new_bitcoin_entry(&mut app, "cold");
		let _ = update(&mut app, Message::ShowInspect);
		let shown = inspect(&app);
		assert_eq!(shown.name, "cold");
		assert_eq!(shown.view.fingerprint, "73c5da0a");
		assert_eq!(
			shown.view.receive[0],
			"bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"
		);
		assert!(!shown.with_passphrase && shown.path_stored);
		assert_eq!(shown.fingerprint, StoredFingerprint::Match);
		// The test entry's descriptor is not a single-key one.
		assert_eq!(shown.descriptor, Some(DescriptorMatch::Unsupported));
		let lines = inspect_lines(shown);
		assert!(lines.contains(&"Source: recovery phrase, no BIP39 passphrase".to_string()));
		assert!(lines.contains(&"Account: native SegWit (BIP84), mainnet, account 0".to_string()));
		assert!(lines.contains(&"Path: m/84'/0'/0'".to_string()));
		assert!(
			lines.contains(&"0: bc1q cr8t e4kr 609g cawu tmrz a0j4 xv80 jy8z 306f yu".to_string())
		);
		assert!(lines.contains(&"Fingerprint: 73c5da0a (matches the entry)".to_string()));
		assert!(!lines.iter().any(|line| line.starts_with("Account key")));
		let _ = update(&mut app, Message::InspectToggleDetails);
		let lines = inspect_lines(inspect(&app));
		assert!(
			lines
				.iter()
				.any(|line| line.starts_with("Account key: xpub"))
		);
		assert!(lines.iter().any(|line| {
			line.starts_with("Descriptor: wpkh([73c5da0a/84h/0h/0h]xpub")
				&& line.contains("cannot be compared")
		}));
		assert!(lines.iter().any(|line| line.starts_with("Master key: 0")));
		// No word of the phrase is on the screen or in the status.
		let all = format!("{} {}", lines.join(" "), state(&app).status);
		assert!(!all.contains("abandon") && !all.contains("about"));
		// Inspect changed nothing in the entry.
		assert_eq!(*state(&app).password_entry.get_password(), *PHRASE);
		// Back, and Escape, return to the editor.
		let _ = update(&mut app, Message::HideInspect);
		assert!(state(&app).inspect.is_none());
		let _ = update(&mut app, Message::ShowInspect);
		let _ = update(&mut app, Message::Escape);
		assert!(state(&app).inspect.is_none());
		// Another entry takes the screen away.
		let _ = update(&mut app, Message::ShowInspect);
		let _ = update(&mut app, Message::PasswordEntryNew);
		assert!(state(&app).inspect.is_none());
	}

	#[test]
	fn inspect_uses_the_passphrase_and_names_a_stored_mismatch() {
		let mut app = unlocked();
		new_bitcoin_entry(&mut app, "cold");
		let _ = update(&mut app, Message::TogglePinVisibility);
		let _ = update(
			&mut app,
			Message::PasswordEntryPinInput(Zeroizing::new("TREZOR".into())),
		);
		let _ = update(&mut app, Message::BitcoinPathInput("m/86'/1'/2'".into()));
		let _ = update(&mut app, Message::ShowInspect);
		let shown = inspect(&app);
		assert!(shown.with_passphrase);
		assert_ne!(shown.view.fingerprint, "73c5da0a");
		assert_eq!(
			shown.fingerprint,
			StoredFingerprint::Differs("73c5da0a".into())
		);
		assert!(shown.view.receive.iter().all(|a| a.starts_with("tb1p")));
		let lines = inspect_lines(shown);
		assert!(lines.contains(&"Source: recovery phrase with its BIP39 passphrase".to_string()));
		assert!(lines.contains(&"Account: Taproot (BIP86), testnet, account 2".to_string()));
		assert!(
			lines
				.iter()
				.any(|line| line.ends_with("(the entry stores 73c5da0a)"))
		);
		// A filled field is never overwritten.
		let _ = update(&mut app, Message::InspectFill(InspectField::Fingerprint));
		assert_eq!(state(&app).password_entry.get_fingerprint(), "73c5da0a");
		assert!(!lines.join(" ").contains("TREZOR"));
	}

	#[test]
	fn inspect_fills_only_empty_fields_as_unset_edits() {
		let mut app = unlocked();
		empty_bitcoin_entry(&mut app);
		let _ = update(&mut app, Message::PasswordEntryNameInput("fresh".into()));
		let _ = update(&mut app, Message::TogglePasswordVisibility);
		let _ = update(
			&mut app,
			Message::PasswordEntryPasswordInput(Zeroizing::new(PHRASE.into())),
		);
		let _ = update(&mut app, Message::PasswordEntrySet);
		assert!(!state(&app).draft);
		let _ = update(&mut app, Message::ShowInspect);
		let shown = inspect(&app);
		// No path stored: the default account, said so.
		assert!(!shown.path_stored);
		assert_eq!(shown.fingerprint, StoredFingerprint::Empty);
		assert_eq!(shown.descriptor, None);
		let _ = update(&mut app, Message::InspectToggleDetails);
		use components::InspectAction::{Copy, Fill};
		assert_eq!(
			inspect_actions(inspect(&app)),
			[
				Fill(InspectField::Path),
				Copy(0),
				Copy(1),
				Copy(2),
				Fill(InspectField::Fingerprint),
				Fill(InspectField::Descriptor),
			]
		);
		let shown = inspect(&app);
		assert!(
			inspect_lines(shown)
				.contains(&"Path: m/84'/0'/0' (assumed: the entry stores no path)".to_string())
		);
		for field in [
			InspectField::Fingerprint,
			InspectField::Path,
			InspectField::Descriptor,
		] {
			let _ = update(&mut app, Message::InspectFill(field));
		}
		let shown = inspect(&app);
		assert_eq!(shown.fingerprint, StoredFingerprint::Match);
		assert_eq!(shown.descriptor, Some(DescriptorMatch::Match));
		assert!(shown.path_stored);
		// Filled fields offer no Fill.
		assert_eq!(inspect_actions(shown), [Copy(0), Copy(1), Copy(2)]);
		let state = state(&app);
		assert!(state.draft, "a fill is an unset edit");
		let entry = &state.password_entry;
		assert_eq!(entry.get_fingerprint(), "73c5da0a");
		assert_eq!(entry.get_derivation_path(), "m/84'/0'/0'");
		assert_eq!(*entry.get_descriptor(), shown.view.descriptor);
		assert_eq!(bitcoin::check_descriptor(&entry.get_descriptor()), Ok(()));
		// Nothing is stored until Set entry.
		assert!(stored(&app, "fresh").get_fingerprint().is_empty());
		// An address index that does not exist copies nothing.
		let _ = update(&mut app, Message::CopyAddress(3));
		assert!(self::state(&app).last_copy_time.is_none());
	}

	#[test]
	fn inspect_says_why_it_cannot_derive() {
		let mut app = unlocked();
		// A login has no Inspect.
		let _ = update(&mut app, Message::ShowInspect);
		assert!(state(&app).inspect.is_none());
		empty_bitcoin_entry(&mut app);
		let _ = update(&mut app, Message::ShowInspect);
		assert!(state(&app).status.contains("this entry has none"));
		let _ = update(&mut app, Message::TogglePasswordVisibility);
		let _ = update(
			&mut app,
			Message::PasswordEntryPasswordInput(Zeroizing::new(PHRASE.replace("about", "abandon"))),
		);
		let _ = update(&mut app, Message::ShowInspect);
		assert!(
			state(&app).status.contains("fails its BIP39 checksum"),
			"{}",
			state(&app).status
		);
		let _ = update(
			&mut app,
			Message::PasswordEntryPasswordInput(Zeroizing::new(PHRASE.into())),
		);
		for path in ["m/44'/0'/0'", "m/48'/0'/0'/2'", "m/84'/0'/0'/0", "nonsense"] {
			let _ = update(&mut app, Message::BitcoinPathInput(path.into()));
			let _ = update(&mut app, Message::ShowInspect);
			assert!(state(&app).inspect.is_none(), "{path}");
			assert!(
				state(&app)
					.status
					.starts_with("Inspect reads single-key account paths only"),
				"{path}"
			);
		}
		let _ = update(&mut app, Message::BitcoinPathInput("m/84h/0h/0h".into()));
		let _ = update(&mut app, Message::ShowInspect);
		assert_eq!(inspect(&app).view.fingerprint, "73c5da0a");
		// Locking drops the screen with everything else.
		let _ = update(&mut app, Message::Lock);
		assert!(matches!(app, AppState::Locked(_)));
	}

	/// Pastes `text` into the revealed note, as typing it would.
	fn type_note(app: &mut AppState, text: &str) {
		let _ = update(
			app,
			Message::PasswordEntryNoteAction(text_editor::Action::Edit(text_editor::Edit::Paste(
				std::sync::Arc::new(text.to_owned()),
			))),
		);
	}

	fn add_item(app: &mut AppState, text: &str) {
		let _ = update(app, Message::ChecklistAddInput(Zeroizing::new(text.into())));
		let _ = update(app, Message::ChecklistAdd);
	}

	fn items(entry: &PasswordEntry) -> Vec<(bool, String)> {
		entry
			.checklist()
			.items()
			.iter()
			.map(|item| (item.done, item.text.to_string()))
			.collect()
	}

	/// A new entry of `kind` named `name`, set.
	fn set_new(app: &mut AppState, kind: EntryKind, name: &str) {
		let _ = update(app, Message::PasswordEntryNew);
		let _ = update(app, Message::EntryKindChosen(kind));
		let _ = update(app, Message::PasswordEntryNameInput(name.into()));
		let _ = update(app, Message::PasswordEntrySet);
		assert_eq!(
			state(app).opened.as_deref(),
			Some(name),
			"{}",
			state(app).status
		);
	}

	#[test]
	fn a_new_entry_takes_any_kind_and_a_stored_one_keeps_its() {
		use EntryKind::*;
		assert_eq!(
			components::kind_choices(None),
			[Login, Bitcoin, Note, Checklist]
		);
		assert_eq!(components::kind_choices(Some(Login)), [Login]);
		assert_eq!(components::kind_choices(Some(Bitcoin)), [Bitcoin]);
		assert_eq!(components::kind_choices(Some(Note)), [Note]);
		assert_eq!(components::kind_choices(Some(Checklist)), [Checklist]);
		assert!(components::kind_choices(Some(Unknown)).is_empty());

		let mut app = unlocked();
		let _ = update(&mut app, Message::PasswordEntryNew);
		assert_eq!(state(&app).editor_view().stored_kind, None);
		for kind in [Bitcoin, Note, Checklist, Login, Note] {
			let _ = update(&mut app, Message::EntryKindChosen(kind));
			assert_eq!(state(&app).password_entry.kind(), kind);
			assert!(state(&app).draft);
			let _ = view(&app);
		}
		// No pill names an unknown kind, and the message makes none.
		let _ = update(&mut app, Message::EntryKindChosen(Unknown));
		assert_eq!(state(&app).password_entry.kind(), Note);

		let _ = update(&mut app, Message::PasswordEntryNameInput("wifi".into()));
		let _ = update(&mut app, Message::PasswordEntrySet);
		assert_eq!(stored(&app, "wifi").kind(), Note);
		assert_eq!(state(&app).editor_view().stored_kind, Some(Note));
		// Stored, a note stays a note.
		for kind in [Login, Bitcoin, Checklist] {
			let _ = update(&mut app, Message::EntryKindChosen(kind));
			assert_eq!(state(&app).password_entry.kind(), Note, "{kind:?}");
		}
		assert!(!state(&app).draft);

		// A stored login stays a login, and a stored Bitcoin backup a
		// Bitcoin backup: no kind is chosen for an entry that is stored.
		let _ = update(&mut app, Message::OpenEntry("example".into()));
		for kind in [Note, Checklist, Bitcoin, Login] {
			let _ = update(&mut app, Message::EntryKindChosen(kind));
			assert_eq!(state(&app).password_entry.kind(), Login, "{kind:?}");
		}
		assert!(!state(&app).draft);
		set_new(&mut app, Bitcoin, "cold");
		assert_eq!(state(&app).editor_view().stored_kind, Some(Bitcoin));
		for kind in [Login, Note, Checklist, Bitcoin] {
			let _ = update(&mut app, Message::EntryKindChosen(kind));
			assert_eq!(state(&app).password_entry.kind(), Bitcoin, "{kind:?}");
		}
		assert!(!state(&app).draft);
		let _ = view(&app);
	}

	#[test]
	fn a_note_opens_hidden_and_its_body_is_set_like_any_edit() {
		let mut app = unlocked();
		let _ = update(&mut app, Message::PasswordEntryNew);
		let _ = update(&mut app, Message::EntryKindChosen(EntryKind::Note));
		// A new note has nothing to hide: its body takes typing at once.
		assert!(state(&app).is_note_visible);
		let _ = update(&mut app, Message::PasswordEntryNameInput("wifi".into()));
		let _ = update(&mut app, Message::PasswordEntryTagsInput("home".into()));
		type_note(&mut app, "guest network: correct horse");
		assert!(state(&app).draft && !state(&app).unsaved);
		let _ = view(&app);
		let _ = update(&mut app, Message::PasswordEntrySet);
		assert_eq!(state(&app).status, "New entry set. Save to keep it.");
		let note = stored(&app, "wifi");
		assert_eq!(note.kind(), EntryKind::Note);
		assert_eq!(*note.get_note(), "guest network: correct horse");
		assert_eq!(note.get_tags(), "home");
		assert!(note.get_password().is_empty() && note.get_username().is_empty());

		// Opened from the list it is hidden, as walking the list shows
		// every entry; the eye reveals it for reading and editing.
		let _ = update(&mut app, Message::OpenEntry("example".into()));
		let _ = update(&mut app, Message::OpenEntry("wifi".into()));
		let opened = state(&app);
		assert!(!opened.is_note_visible && opened.note.text().is_empty());
		type_note(&mut app, "ignored while hidden");
		assert!(!state(&app).draft);
		let _ = update(&mut app, Message::ToggleNoteVisibility);
		assert_eq!(
			state(&app).note.text().trim_end(),
			"guest network: correct horse"
		);
		let _ = view(&app);

		// Its row says what it is, and it is not a weak password.
		let row = state(&app)
			.rows
			.iter()
			.find(|row| row.name == "wifi")
			.unwrap();
		assert_eq!((row.kind, row.weak), (EntryKind::Note, false));
		assert_eq!(components::row_subtitle(&row.username, row.kind), "note");
		assert_eq!(components::row_subtitle("me", EntryKind::Note), "me");
		assert_eq!(components::row_subtitle("", EntryKind::Login), "");
		assert_eq!(components::row_subtitle("", EntryKind::Bitcoin), "Bitcoin");
	}

	#[test]
	fn a_new_checklist_is_a_draft_until_it_is_set() {
		let mut app = unlocked();
		let _ = update(&mut app, Message::PasswordEntryNew);
		let _ = update(&mut app, Message::EntryKindChosen(EntryKind::Checklist));
		let _ = update(&mut app, Message::PasswordEntryNameInput("shopping".into()));
		add_item(&mut app, "Milk");
		add_item(&mut app, "  ");
		add_item(&mut app, "Eggs\nBread");
		let _ = update(&mut app, Message::ChecklistToggle(1));
		let _ = view(&app);
		let draft = state(&app);
		assert_eq!(
			items(&draft.password_entry),
			[
				(false, "Milk".to_owned()),
				(true, "Eggs".to_owned()),
				(false, "Bread".to_owned())
			]
		);
		assert!(
			draft.checklist_add.is_empty(),
			"Enter empties the Add field"
		);
		assert!(draft.draft && !draft.unsaved);
		assert_eq!(draft.status, "1 of 3 checked. Set entry to keep it.");
		assert!(
			draft
				.vault
				.database
				.get_password_entry_by_name("shopping")
				.is_none(),
			"nothing is stored before Set entry"
		);
		// Leaving a draft drops it, as for any new entry.
		let _ = update(&mut app, Message::OpenEntry("example".into()));
		assert!(state(&app).status.ends_with("Unset edits were discarded."));
		assert_eq!(state(&app).vault.database.entry_kind("shopping"), None);
	}

	#[test]
	fn a_stored_checklist_takes_ticks_at_once_and_waits_for_save() {
		let mut app = unlocked();
		set_new(&mut app, EntryKind::Checklist, "shopping");
		{
			let AppState::Unlocked(state) = &mut app else {
				panic!()
			};
			// As after a save: nothing is pending.
			state.unsaved = false;
			state.set_names.clear();
		}
		add_item(&mut app, "Milk");
		add_item(&mut app, "Eggs");
		add_item(&mut app, "Bread");
		let _ = update(&mut app, Message::ChecklistToggle(0));
		let _ = update(&mut app, Message::ChecklistToggle(2));
		let _ = view(&app);
		let after = state(&app);
		// Each change is in the stored entry already: no draft, no Set
		// entry, and the vault is unsaved, with the row flagged.
		assert_eq!(
			items(&stored(&app, "shopping")),
			[
				(true, "Milk".to_owned()),
				(false, "Eggs".to_owned()),
				(true, "Bread".to_owned())
			]
		);
		assert!(!after.draft && after.unsaved && !after.saving);
		assert!(after.set_names.contains_key("shopping"));
		assert_eq!(
			after.status,
			"2 of 3 checked. Save before locking to keep these changes."
		);
		assert_eq!(
			after.editor_view().unsaved.as_deref(),
			Some("1 set, not saved")
		);

		// Walking away and back keeps the ticks, and Revert has no edit to
		// undo: a tick is undone by ticking again.
		let _ = update(&mut app, Message::OpenEntry("example".into()));
		assert_eq!(state(&app).status, "Entry retrieved.");
		let _ = update(&mut app, Message::OpenEntry("shopping".into()));
		assert_eq!(items(&state(&app).password_entry).len(), 3);
		let _ = update(&mut app, Message::PasswordEntryRevert);
		assert_eq!(state(&app).status, "Nothing to revert.");
		let _ = update(&mut app, Message::ChecklistToggle(0));
		assert!(!items(&stored(&app, "shopping"))[0].0);

		// A position with no item changes nothing.
		let _ = update(&mut app, Message::ChecklistToggle(9));
		let _ = update(&mut app, Message::ChecklistRemove(9));
		assert_eq!(items(&stored(&app, "shopping")).len(), 3);

		// Removing one item needs no second press.
		let _ = update(&mut app, Message::ChecklistRemove(1));
		assert_eq!(
			items(&stored(&app, "shopping")),
			[(false, "Milk".to_owned()), (true, "Bread".to_owned())]
		);

		// A name edit is still a draft to set; ticks beside it still go to
		// the stored entry under its stored name.
		let _ = update(
			&mut app,
			Message::PasswordEntryNameInput("groceries".into()),
		);
		let _ = update(&mut app, Message::ChecklistToggle(0));
		assert!(state(&app).draft);
		assert!(items(&stored(&app, "shopping"))[0].0);
		assert_eq!(state(&app).vault.database.entry_kind("groceries"), None);
		let _ = update(&mut app, Message::PasswordEntryRevert);
		assert_eq!(state(&app).password_entry.get_name(), "shopping");
		assert_eq!(
			items(&state(&app).password_entry),
			items(&stored(&app, "shopping")),
			"a revert keeps the ticks"
		);
	}

	#[test]
	fn clearing_the_checked_items_takes_a_second_press() {
		let mut app = unlocked();
		set_new(&mut app, EntryKind::Checklist, "shopping");
		let _ = update(&mut app, Message::ChecklistClearChecked);
		assert_eq!(state(&app).status, "No checked item to clear.");
		for item in ["Milk", "Eggs", "Bread"] {
			add_item(&mut app, item);
		}
		let _ = update(&mut app, Message::ChecklistToggle(0));
		let _ = update(&mut app, Message::ChecklistToggle(1));
		let _ = update(&mut app, Message::ChecklistClearChecked);
		assert_eq!(
			state(&app).status,
			"Remove the 2 checked items? Press Clear checked again to confirm."
		);
		assert_eq!(items(&stored(&app, "shopping")).len(), 3);
		// Anything else in between cancels it.
		let _ = update(&mut app, Message::ChecklistToggle(1));
		let _ = update(&mut app, Message::ChecklistClearChecked);
		assert_eq!(
			state(&app).status,
			"Remove the 1 checked item? Press Clear checked again to confirm."
		);
		assert_eq!(items(&stored(&app, "shopping")).len(), 3);
		let _ = update(&mut app, Message::ChecklistClearChecked);
		assert_eq!(
			items(&stored(&app, "shopping")),
			[(false, "Eggs".to_owned()), (false, "Bread".to_owned())]
		);
		assert_eq!(
			state(&app).status,
			"0 of 2 checked. Save before locking to keep these changes."
		);
		assert!(state(&app).unsaved);

		// The item messages mean nothing on another kind.
		let _ = update(&mut app, Message::OpenEntry("example".into()));
		add_item(&mut app, "stray");
		let _ = update(&mut app, Message::ChecklistToggle(0));
		assert!(!state(&app).draft && state(&app).checklist_add.is_empty());
		assert_eq!(*stored(&app, "example").get_note(), "private note");
	}

	#[test]
	fn an_entry_never_replaces_one_of_another_kind() {
		let mut app = unlocked();
		set_new(&mut app, EntryKind::Note, "wifi");
		set_new(&mut app, EntryKind::Checklist, "shopping");
		for (kind, name, refusal) in [
			(
				EntryKind::Note,
				"example",
				"'example' is already a login entry. Choose another name.",
			),
			(
				EntryKind::Login,
				"wifi",
				"'wifi' is already a note entry. Choose another name.",
			),
			(
				EntryKind::Note,
				"shopping",
				"'shopping' is already a checklist entry. Choose another name.",
			),
			(
				EntryKind::Bitcoin,
				"example",
				"'example' is already a login entry. Choose another name.",
			),
		] {
			let _ = update(&mut app, Message::PasswordEntryNew);
			let _ = update(&mut app, Message::EntryKindChosen(kind));
			let _ = update(&mut app, Message::PasswordEntryNameInput(name.into()));
			// However often it is pressed.
			for _ in 0..2 {
				let _ = update(&mut app, Message::PasswordEntrySet);
				assert_eq!(state(&app).status, refusal);
			}
		}
		assert_eq!(stored(&app, "example").kind(), EntryKind::Login);
		assert_eq!(*stored(&app, "example").get_password(), "secret");
		assert_eq!(stored(&app, "wifi").kind(), EntryKind::Note);
		assert_eq!(stored(&app, "shopping").kind(), EntryKind::Checklist);

		// The same kind replaces after the second press, as before.
		let _ = update(&mut app, Message::PasswordEntryNew);
		let _ = update(&mut app, Message::EntryKindChosen(EntryKind::Note));
		let _ = update(&mut app, Message::PasswordEntryNameInput("wifi".into()));
		type_note(&mut app, "new body");
		let _ = update(&mut app, Message::PasswordEntrySet);
		assert!(
			state(&app)
				.status
				.starts_with("Replace the stored entry 'wifi'?")
		);
		let _ = update(&mut app, Message::PasswordEntrySet);
		assert_eq!(*stored(&app, "wifi").get_note(), "new body");
	}

	#[test]
	fn fields_an_earlier_version_put_in_a_note_are_listed_not_hidden() {
		let db = crate::storage::test_database();
		// As v0.4.0 leaves it: a note it showed as a login and filled in.
		for (name, kind) in [
			("wifi", EntryKind::Note),
			("shopping", EntryKind::Checklist),
		] {
			let mut entry = PasswordEntry::new();
			entry.set_name(name);
			entry.set_kind(kind);
			entry.set_username("admin");
			entry.set_password("hunter2");
			entry.set_pin("1234");
			entry.set_url("http://192.168.1.1");
			entry.set_note("[ ] Milk");
			assert!(db.set_password_entry(entry));
		}
		let mut app = new();
		let _ = update(
			&mut app,
			Message::UnlockResult(Ok(OpenedVault::for_test(db))),
		);
		for name in ["wifi", "shopping"] {
			let _ = update(&mut app, Message::OpenEntry(name.into()));
			let _ = view(&app);
			let fields = components::foreign_fields(&state(&app).password_entry);
			let listed: Vec<_> = fields
				.iter()
				.map(|field| (field.label, field.shown.as_deref(), field.copy.is_some()))
				.collect();
			assert_eq!(
				listed,
				[
					("Username", Some("admin"), true),
					// A secret is named and can be copied, and is not drawn.
					("Password", None, true),
					("PIN", None, true),
					("URL", Some("http://192.168.1.1"), false),
				],
				"{name}"
			);
			// Setting the entry again keeps them.
			let _ = update(&mut app, Message::PasswordEntryTagsInput("home".into()));
			let _ = update(&mut app, Message::PasswordEntrySet);
			let kept = stored(&app, name);
			assert_eq!(kept.get_tags(), "home");
			assert_eq!(*kept.get_password(), "hunter2");
			assert_eq!(kept.get_username(), "admin");
		}
		// A login and a Bitcoin backup hold those fields themselves.
		let mut login = PasswordEntry::new();
		login.set_username("me");
		login.set_password("x");
		assert!(components::foreign_fields(&login).is_empty());
	}

	/// A vault holding `example` and an entry a later Keptino wrote.
	fn with_a_later_kind() -> AppState {
		use libkeptino::format::{self, FieldAtlas, TAG_PASSWORD, field};
		use libkeptino::vault::{KeyStore, Store};
		let db = crate::storage::test_database();
		let mut entry = PasswordEntry::new();
		entry.set_name("example");
		entry.set_password("secret");
		db.set_password_entry(entry);
		let mut later = FieldAtlas::default();
		later.set(field::NAME, b"passport");
		later.set(field::USERNAME, b"holder name");
		later.set(field::PASSWORD, b"document number");
		later.set(field::NOTE, b"issued in 2031");
		later.set(field::TAGS, b"travel");
		later.set(field::KIND, b"document");
		later.set(40, b"a field of a later version");
		let record = later.serialize();
		let mut data = db.serialize().to_vec();
		data.extend_from_slice(&format::serialize_entries(
			[(TAG_PASSWORD, &record[..])].into_iter(),
		));
		let key = crate::storage::SecretMemory::from_bytes(&[42; 32]).unwrap();
		let db = crate::storage::Database::with_store(key, Store::deserialize(&data).unwrap());
		let mut app = new();
		let _ = update(
			&mut app,
			Message::UnlockResult(Ok(OpenedVault::for_test(db))),
		);
		app
	}

	#[test]
	fn an_entry_from_a_later_version_is_shown_and_never_changed() {
		let mut app = with_a_later_kind();
		let before = state(&app).vault.database.serialize();
		let _ = update(&mut app, Message::OpenEntry("passport".into()));
		let _ = view(&app);
		let shown = state(&app);
		assert_eq!(shown.password_entry.kind(), EntryKind::Unknown);
		assert_eq!(shown.password_entry.kind_text(), "document");
		assert_eq!(shown.password_entry.get_tags(), "travel");
		assert!(components::kind_choices(shown.editor_view().stored_kind).is_empty());
		// Its row carries the kind and no username.
		let row = shown
			.rows
			.iter()
			.find(|row| row.name == "passport")
			.unwrap();
		assert_eq!(
			components::row_subtitle(&row.username, row.kind),
			"later version"
		);

		// Nothing of it is revealed, copied or edited, and the status says
		// why each time.
		let refusal = "'passport' was written by a later Keptino. This version shows it and cannot open or change it.";
		for message in [
			Message::PasswordEntryNameInput("mine".into()),
			Message::PasswordEntryTagsInput("x".into()),
			Message::PasswordEntryUsernameInput("x".into()),
			Message::PasswordEntryPasswordInput(Zeroizing::new("x".into())),
			Message::TogglePasswordVisibility,
			Message::TogglePinVisibility,
			Message::ToggleNoteVisibility,
			Message::CopyUsername,
			Message::CopyPassword,
			Message::CopyPin,
			Message::CopyNote,
			Message::ToggleGenerator,
			Message::KeypadOpen(keypad::Target::EntryPassword),
			Message::EntryKindChosen(EntryKind::Login),
			Message::PasswordEntrySet,
		] {
			{
				let AppState::Unlocked(state) = &mut app else {
					panic!()
				};
				state.status.clear();
			}
			let _ = update(&mut app, message);
			let after = state(&app);
			assert_eq!(after.status, refusal);
			assert!(!after.draft && !after.unsaved && after.keypad.is_none());
			assert!(!after.is_password_visible && !after.is_pin_visible && !after.is_note_visible);
			assert!(after.note.text().is_empty() && !after.generator_open);
			assert!(after.last_copy_time.is_none());
			assert_eq!(after.password_entry.get_name(), "passport");
		}
		// The checklist messages find no checklist in it.
		add_item(&mut app, "x");
		let _ = update(&mut app, Message::ChecklistToggle(0));
		assert!(!state(&app).draft && !state(&app).unsaved);
		assert_eq!(*state(&app).vault.database.serialize(), *before);

		// No entry is stored over it either, however often Set is pressed.
		for kind in [EntryKind::Login, EntryKind::Note] {
			let _ = update(&mut app, Message::PasswordEntryNew);
			let _ = update(&mut app, Message::EntryKindChosen(kind));
			let _ = update(&mut app, Message::PasswordEntryNameInput("passport".into()));
			for _ in 0..2 {
				let _ = update(&mut app, Message::PasswordEntrySet);
				assert_eq!(state(&app).status, refusal);
			}
		}
		assert_eq!(*state(&app).vault.database.serialize(), *before);

		// The entries beside it work as ever, and it can be deleted.
		let _ = update(&mut app, Message::OpenEntry("example".into()));
		let _ = update(&mut app, Message::TogglePasswordVisibility);
		assert!(state(&app).is_password_visible);
		let _ = update(&mut app, Message::OpenEntry("passport".into()));
		let _ = update(&mut app, Message::PasswordEntryDelete);
		assert_eq!(
			state(&app).status,
			"Delete 'passport'? Press Delete again to confirm."
		);
		let _ = update(&mut app, Message::PasswordEntryDelete);
		assert_eq!(state(&app).vault.database.entry_kind("passport"), None);
		assert!(state(&app).unsaved);
	}

	#[test]
	fn delete_removes_the_opened_entry_and_never_the_one_the_name_field_names() {
		let mut app = unlocked();
		set_new(&mut app, EntryKind::Note, "wifi");
		let _ = update(&mut app, Message::OpenEntry("example".into()));
		// Another stored entry's name typed into the Name field: Delete,
		// however often it is pressed, removes neither entry.
		let _ = update(&mut app, Message::PasswordEntryNameInput("wifi".into()));
		for _ in 0..3 {
			let _ = update(&mut app, Message::PasswordEntryDelete);
			assert_eq!(
				state(&app).status,
				"Set or revert the edits to 'example' before deleting it."
			);
			assert!(!state(&app).confirm_delete);
		}
		assert_eq!(stored(&app, "wifi").kind(), EntryKind::Note);
		assert_eq!(*stored(&app, "example").get_password(), "secret");
		// Any other unset edit holds Delete back the same way.
		let _ = update(&mut app, Message::PasswordEntryRevert);
		let _ = update(&mut app, Message::PasswordEntryTagsInput("x".into()));
		let _ = update(&mut app, Message::PasswordEntryDelete);
		assert!(state(&app).status.starts_with("Set or revert the edits"));

		// Reverted, Delete asks once and then removes the opened entry only.
		let _ = update(&mut app, Message::PasswordEntryRevert);
		let _ = update(&mut app, Message::PasswordEntryDelete);
		assert_eq!(
			state(&app).status,
			"Delete 'example'? Press Delete again to confirm."
		);
		let _ = update(&mut app, Message::PasswordEntryDelete);
		assert_eq!(state(&app).vault.database.entry_kind("example"), None);
		assert_eq!(stored(&app, "wifi").kind(), EntryKind::Note);

		// A new entry is not stored, whatever name it is given.
		let _ = update(&mut app, Message::PasswordEntryNew);
		let _ = update(&mut app, Message::PasswordEntryNameInput("wifi".into()));
		for _ in 0..2 {
			let _ = update(&mut app, Message::PasswordEntryDelete);
			assert_eq!(
				state(&app).status,
				"Nothing to delete: this entry is not stored."
			);
		}
		assert_eq!(stored(&app, "wifi").kind(), EntryKind::Note);
	}

	#[test]
	fn changing_kind_never_writes_the_old_editor_over_the_note_field() {
		use iced::widget::text_editor::{Action, Motion};
		let mut app = unlocked();
		let _ = update(&mut app, Message::PasswordEntryNew);
		let _ = update(&mut app, Message::EntryKindChosen(EntryKind::Note));
		type_note(&mut app, "Milk");
		// As a checklist the body is its items, and there is no editor.
		let _ = update(&mut app, Message::EntryKindChosen(EntryKind::Checklist));
		assert!(!state(&app).is_note_visible && state(&app).note.text().is_empty());
		add_item(&mut app, "Eggs");
		assert_eq!(*state(&app).password_entry.get_note(), "[ ] Milk\n[ ] Eggs");
		// An editor action that strays in changes nothing.
		type_note(&mut app, "stray");
		assert_eq!(*state(&app).password_entry.get_note(), "[ ] Milk\n[ ] Eggs");

		// Back as a note, the editor holds the items' text, not what it held
		// before, and a click, a move or a selection writes nothing back.
		let _ = update(&mut app, Message::EntryKindChosen(EntryKind::Note));
		assert!(state(&app).is_note_visible);
		assert_eq!(state(&app).note.text().trim_end(), "[ ] Milk\n[ ] Eggs");
		for action in [
			Action::Click(iced::Point::new(3.0, 3.0)),
			Action::Move(Motion::DocumentEnd),
			Action::SelectAll,
		] {
			let _ = update(&mut app, Message::PasswordEntryNoteAction(action));
			assert_eq!(*state(&app).password_entry.get_note(), "[ ] Milk\n[ ] Eggs");
		}
		let _ = update(&mut app, Message::EntryKindChosen(EntryKind::Checklist));
		assert_eq!(items(&state(&app).password_entry).len(), 2);

		// A login's revealed note stays revealed, and current, as a Bitcoin
		// backup and back.
		let _ = update(&mut app, Message::PasswordEntryNew);
		let _ = update(&mut app, Message::ToggleNoteVisibility);
		type_note(&mut app, "kept");
		for kind in [EntryKind::Bitcoin, EntryKind::Login] {
			let _ = update(&mut app, Message::EntryKindChosen(kind));
			assert!(state(&app).is_note_visible);
			assert_eq!(state(&app).note.text().trim_end(), "kept");
		}
		assert_eq!(state(&app).password_entry.get_note().trim_end(), "kept");
	}

	fn numbered(lines: usize) -> String {
		(0..lines)
			.map(|line| format!("item {line}"))
			.collect::<Vec<_>>()
			.join("\n")
	}

	#[test]
	fn a_paste_that_would_pass_the_item_limit_is_declined_whole() {
		assert_eq!(components::grouped_count(MAX_ITEMS), "5,000");
		assert_eq!(components::grouped_count(999), "999");
		assert_eq!(components::grouped_count(1_234_567), "1,234,567");

		let mut app = unlocked();
		set_new(&mut app, EntryKind::Checklist, "inventory");
		add_item(&mut app, &numbered(MAX_ITEMS - 1));
		assert_eq!(items(&stored(&app, "inventory")).len(), MAX_ITEMS - 1);

		// Two more do not fit: neither is added, the text stays in the Add
		// field, and the status says why.
		add_item(&mut app, "one\ntwo");
		assert_eq!(items(&stored(&app, "inventory")).len(), MAX_ITEMS - 1);
		assert_eq!(state(&app).checklist_add.as_str(), "one\ntwo");
		assert_eq!(
			state(&app).status,
			"Not added: a checklist holds at most 5,000 items, and these 2 do not fit beside its 4,999."
		);
		// One does, and then the list is full.
		add_item(&mut app, "one");
		assert_eq!(items(&stored(&app, "inventory")).len(), MAX_ITEMS);
		assert!(state(&app).checklist_add.is_empty());
		add_item(&mut app, "two");
		assert_eq!(items(&stored(&app, "inventory")).len(), MAX_ITEMS);
		assert!(state(&app).status.starts_with("Not added:"));
		// A full list is still ticked and cleared.
		let _ = update(&mut app, Message::ChecklistToggle(0));
		assert!(items(&stored(&app, "inventory"))[0].0);
	}

	/// Presses the paste shortcut in the Add field, holding `typed`, selected
	/// or not, with `clipboard` on the system clipboard, and gives the screen
	/// what the field published.
	fn paste_into_add(app: &mut AppState, typed: &str, clipboard: &str, selected: bool) {
		let _ = update(
			app,
			Message::ChecklistAddInput(Zeroizing::new(typed.into())),
		);
		for message in crate::gui::paste_lines::tests::paste(typed, clipboard, true, selected) {
			let _ = update(app, message);
		}
	}

	#[test]
	fn lines_pasted_into_the_add_field_are_items_and_fit_whole_or_not_at_all() {
		let mut app = unlocked();
		set_new(&mut app, EntryKind::Checklist, "shopping");
		// Through the field itself: two lines are two items, not one run
		// together, and what was typed stays in the field, selected or not.
		paste_into_add(&mut app, "Tea", "Milk\r\nEggs\n", false);
		assert_eq!(
			items(&stored(&app, "shopping")),
			[(false, "Milk".to_owned()), (false, "Eggs".to_owned())]
		);
		assert_eq!(state(&app).checklist_add.as_str(), "Tea");
		paste_into_add(&mut app, "Tea", "Bread\nJam", true);
		assert_eq!(items(&stored(&app, "shopping")).len(), 4);
		assert_eq!(state(&app).checklist_add.as_str(), "Tea");
		// One line goes into the field, to be added with Enter.
		paste_into_add(&mut app, "Oat ", "milk", false);
		assert_eq!(state(&app).checklist_add.as_str(), "Oat milk");
		assert_eq!(items(&stored(&app, "shopping")).len(), 4);
		let _ = update(&mut app, Message::ChecklistAdd);
		assert_eq!(items(&stored(&app, "shopping"))[4].1, "Oat milk");

		// At one item short of the limit, two pasted lines are declined
		// whole, with the notice: neither is added, none is joined, and the
		// typed text is still in the field, selected or not.
		add_item(&mut app, &numbered(MAX_ITEMS - 6));
		assert_eq!(items(&stored(&app, "shopping")).len(), MAX_ITEMS - 1);
		for selected in [false, true] {
			paste_into_add(&mut app, "Tea", "Milk\nEggs", selected);
			assert_eq!(items(&stored(&app, "shopping")).len(), MAX_ITEMS - 1);
			assert_eq!(
				state(&app).status,
				"Not added: a checklist holds at most 5,000 items, and these 2 do not fit beside its 4,999."
			);
			assert_eq!(state(&app).checklist_add.as_str(), "Tea");
		}
		// A paste that fits exactly is added.
		paste_into_add(&mut app, "", "Milk\n\n", false);
		let full = items(&stored(&app, "shopping"));
		assert_eq!(full.len(), MAX_ITEMS);
		assert_eq!(full[MAX_ITEMS - 1].1, "Milk");
		// A typed item at a full list stays in the field.
		add_item(&mut app, "Tea");
		assert_eq!(state(&app).checklist_add.as_str(), "Tea");
		assert_eq!(items(&stored(&app, "shopping")).len(), MAX_ITEMS);

		// Pasted lines mean nothing on another kind.
		let _ = update(&mut app, Message::OpenEntry("example".into()));
		let _ = update(
			&mut app,
			Message::ChecklistPaste(Zeroizing::new("a\nb".into())),
		);
		assert!(!state(&app).draft);
		assert_eq!(*stored(&app, "example").get_note(), "private note");
	}

	#[test]
	fn a_checklist_over_the_item_limit_is_shown_and_never_changed() {
		let db = crate::storage::test_database();
		let body = numbered(MAX_ITEMS + 2);
		let mut entry = PasswordEntry::new();
		entry.set_name("inventory");
		entry.set_kind(EntryKind::Checklist);
		entry.set_note(&body);
		assert!(db.set_password_entry(entry));
		let mut app = new();
		let _ = update(
			&mut app,
			Message::UnlockResult(Ok(OpenedVault::for_test(db))),
		);
		let _ = update(&mut app, Message::OpenEntry("inventory".into()));
		let _ = view(&app);
		let note = "This checklist has more than 5,000 items. It is shown read-only, its first 5,000 items only, and is kept exactly as it is.";
		assert_eq!(components::oversized_note(), note);
		for message in [
			Message::ChecklistToggle(0),
			Message::ChecklistRemove(0),
			Message::ChecklistAdd,
			Message::ChecklistClearChecked,
			Message::ChecklistClearChecked,
		] {
			if matches!(message, Message::ChecklistAdd) {
				let _ = update(
					&mut app,
					Message::ChecklistAddInput(Zeroizing::new("more".into())),
				);
			}
			let _ = update(&mut app, message);
			let after = state(&app);
			assert!(!after.draft && !after.unsaved);
			assert_eq!(*stored(&app, "inventory").get_note(), body);
			assert_eq!(*after.password_entry.get_note(), body);
		}
		let _ = update(&mut app, Message::ChecklistToggle(0));
		assert_eq!(state(&app).status, note);

		// Its name and tags are still set, with the whole body kept.
		let _ = update(&mut app, Message::PasswordEntryTagsInput("stock".into()));
		let _ = update(&mut app, Message::PasswordEntrySet);
		let kept = stored(&app, "inventory");
		assert_eq!(kept.get_tags(), "stock");
		assert_eq!(*kept.get_note(), body, "not one line is lost");
	}

	#[test]
	fn addresses_group_in_fours() {
		assert_eq!(components::grouped("bc1qcr8te4"), "bc1q cr8t e4");
		assert_eq!(components::grouped(""), "");
	}
}
