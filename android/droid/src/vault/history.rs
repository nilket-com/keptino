//! The Android history view's selectors and verified saves.
use super::*;
use libkeptino::vault::{ChangeEvent, HistoryItem, MergeHold, Stamp};
use std::{
	collections::BTreeMap,
	sync::atomic::{AtomicU64, Ordering},
};

static NEXT_HISTORY_ID: AtomicU64 = AtomicU64::new(1);

fn history_id() -> Result<u64> {
	NEXT_HISTORY_ID
		.try_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
		.map_err(|_| Error::Invalid("entry history selector exhausted"))
}

fn changed() -> Error {
	Error::History("The vault changed. Review it again.".into())
}

fn unavailable() -> Error {
	Error::Merge(MergeHold::HistoryItemNotFound)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HistoryProblem {
	Entry,
	Setting,
}

#[derive(PartialEq, Eq)]
enum Snapshot {
	Items(Vec<Stamp>),
	Damaged,
}

pub(super) struct HistorySelection {
	name: Zeroizing<String>,
	revision: u64,
	token: Option<u64>,
	snapshot: Option<Snapshot>,
	cards: BTreeMap<Stamp, u64>,
}

pub struct HistoryCard {
	pub selector: u64,
	pub wall_time_ms: u64,
	pub who: String,
	pub kind: String,
	pub fields: Vec<(u8, Zeroizing<String>)>,
	pub secrets: Vec<u8>,
}

pub struct HistoryListing {
	pub token: Option<u64>,
	pub problem: Option<HistoryProblem>,
	pub cards: Vec<HistoryCard>,
}

pub struct HistoryLine {
	pub wall_time_ms: u64,
	pub who: String,
	pub what: String,
}

pub enum HistorySave<'a> {
	Setting {
		shown: Option<HistoryState>,
		value: HistoryState,
		revision: u64,
	},
	ClearAll {
		revision: u64,
	},
	ClearLog {
		revision: u64,
	},
	ClearEntry {
		name: &'a str,
		token: u64,
	},
}

fn writer_name(writer: [u8; 8], derived: bool, local: Option<[u8; 16]>) -> String {
	if local.is_some_and(|bytes| bytes[..8] == writer) {
		"this device".into()
	} else if derived {
		"an older Keptino".into()
	} else {
		format!(
			"another device {:02x}{:02x}{:02x}{:02x}",
			writer[0], writer[1], writer[2], writer[3]
		)
	}
}

fn event_text(event: &ChangeEvent) -> String {
	let name = event.entry_name.as_ref().map_or_else(
		|| "an entry since deleted".into(),
		|name| format!("'{}'", name.as_str()),
	);
	match event.action {
		1 => format!("Added {name}"),
		2 => format!("Changed {name}"),
		3 => format!("Renamed {name}"),
		4 => match &event.deleted_name {
			Some(deleted) => format!("Deleted '{}'", deleted.as_str()),
			None => format!("Deleted {name}"),
		},
		5 => format!("Settled the versions of {name}"),
		6 => format!("Imported {name}"),
		7 => format!("Cleared the history of {name}"),
		64 => "Changed the master password".into(),
		65 => "Changed the protection strength".into(),
		66 => "Added a security key".into(),
		67 => "Removed a security key".into(),
		68 if event.history_state == Some(HistoryState::IncludingWallets as u8) => {
			"Turned entry history on, including Bitcoin wallets".into()
		}
		68 => "Turned entry history on".into(),
		69 if event.history_state == Some(HistoryState::On as u8) => {
			"Stopped keeping Bitcoin wallet history".into()
		}
		69 => "Turned entry history off".into(),
		70 => "Cleared all entry history".into(),
		71 => "Cleared the change log".into(),
		action => format!("A change this Keptino does not know (action {action})"),
	}
}

type Items = Vec<HistoryItem<LockedKey>>;

fn snapshot(items: &std::result::Result<Items, MergeHold>) -> Option<Snapshot> {
	match items {
		Ok(items) if !items.is_empty() => Some(Snapshot::Items(
			items.iter().map(|item| item.stamp).collect(),
		)),
		Err(MergeHold::DamagedEntryHistory) => Some(Snapshot::Damaged),
		_ => None,
	}
}

impl Vault {
	pub fn history_setting(&self) -> Result<Option<HistoryState>> {
		match self.database.history_setting() {
			Ok(state) => Ok(Some(state)),
			Err(MergeHold::DamagedHistorySetting) => Ok(None),
			Err(reason) => Err(Error::Merge(reason)),
		}
	}

	pub fn history_log(&self, writer: Option<[u8; 16]>) -> Result<Option<Vec<HistoryLine>>> {
		let events = match self.database.change_log() {
			Ok(events) => events,
			Err(MergeHold::DamagedChangeLog) => return Ok(None),
			Err(reason) => return Err(Error::Merge(reason)),
		};
		Ok(Some(
			events
				.iter()
				.map(|event| HistoryLine {
					wall_time_ms: event.wall_time_ms,
					who: writer_name(event.writer_id, event.derived, writer),
					what: event_text(event),
				})
				.collect(),
		))
	}

	pub fn has_entry_history(&self, name: &str) -> bool {
		self.database
			.entry_kind(name)
			.is_some_and(|kind| kind != EntryKind::Unknown)
			&& self
				.database
				.entry_history(name)
				.map_or(true, |items| !items.is_empty())
	}

	pub fn list_history(&mut self, name: &str, writer: Option<[u8; 16]>) -> Result<HistoryListing> {
		self.check_history_entry(name)?;
		let items = self.database.entry_history(name);
		let snapshot = snapshot(&items);
		let token = snapshot.as_ref().map(|_| history_id()).transpose()?;
		let prior = self
			.history_selection
			.as_ref()
			.filter(|prior| prior.name.as_str() == name);
		let mut cards = Vec::new();
		let mut selectors = BTreeMap::new();
		let problem = match items {
			Ok(items) => {
				for item in items {
					let selector = match prior.and_then(|prior| prior.cards.get(&item.stamp)) {
						Some(&id) => id,
						None => history_id()?,
					};
					selectors.insert(item.stamp, selector);
					let (fields, secrets) = merging::sibling_fields(&item.entry);
					cards.push(HistoryCard {
						selector,
						wall_time_ms: item.wall_time_ms,
						who: writer_name(item.writer_id, item.derived, writer),
						kind: item.entry.kind_text().to_owned(),
						fields,
						secrets,
					});
				}
				None
			}
			Err(MergeHold::DamagedEntryHistory) => Some(HistoryProblem::Entry),
			Err(MergeHold::DamagedHistorySetting) => Some(HistoryProblem::Setting),
			Err(reason) => return Err(Error::Merge(reason)),
		};
		self.history_selection = Some(HistorySelection {
			name: Zeroizing::new(name.to_owned()),
			revision: self.revision(),
			token,
			snapshot,
			cards: selectors,
		});
		Ok(HistoryListing {
			token,
			problem,
			cards,
		})
	}

	fn check_history_entry(&self, name: &str) -> Result<()> {
		if self
			.opened_name
			.as_ref()
			.is_some_and(|opened| opened.as_str() == name)
		{
			Ok(())
		} else {
			Err(unavailable())
		}
	}

	fn selected_history(&self, name: &str, selector: u64) -> Result<HistoryItem<LockedKey>> {
		self.check_history_entry(name)?;
		let stamp = self
			.history_selection
			.as_ref()
			.filter(|selection| selection.name.as_str() == name)
			.and_then(|selection| selection.cards.iter().find(|(_, id)| **id == selector))
			.map(|(&stamp, _)| stamp)
			.ok_or_else(unavailable)?;
		self.database
			.entry_history(name)
			.map_err(|_| unavailable())?
			.into_iter()
			.find(|item| item.stamp == stamp)
			.ok_or_else(unavailable)
	}

	pub fn history_field(&self, name: &str, selector: u64, id: u8) -> Result<Zeroizing<String>> {
		if !merging::SECRET_FIELDS.contains(&id) {
			return Err(Error::Invalid("unknown secret field"));
		}
		Ok(self.selected_history(name, selector)?.entry.get_field(id))
	}

	fn check_history_draft(&self, name: &str, message: &str) -> Result<()> {
		let stored = self
			.database
			.get_password_entry_by_name(name)
			.ok_or_else(unavailable)?;
		let changed = (field::NAME..=field::DERIVATION_PATH)
			.filter(|id| !matches!(*id, field::CREATED_TS | field::MODIFIED_TS))
			.any(|id| self.working.get_field(id) != stored.get_field(id));
		if changed {
			Err(Error::History(message.into()))
		} else {
			Ok(())
		}
	}

	pub fn restore_history(&mut self, name: &str, selector: u64) -> Result<u64> {
		let item = self.selected_history(name, selector)?;
		self.check_history_draft(name, "Set or revert your changes before restoring.")?;
		let mut unsettled = false;
		self.database.visit_list_rows(|entry, row| {
			unsettled |= entry == name && row.siblings != 0;
		});
		if unsettled {
			return Err(Error::History(format!(
				"Settle the versions of '{name}' before restoring."
			)));
		}
		self.database
			.restore_history(name, item.stamp)
			.map_err(Error::Merge)?;
		self.show(self.database.get_password_entry_by_name(name));
		Ok(item.wall_time_ms)
	}

	pub fn save_history_with(
		&mut self,
		action: HistorySave<'_>,
		writer: Option<[u8; 16]>,
		persist: impl FnOnce(&[u8], Option<[u8; 16]>, u64) -> Result<()>,
	) -> Result<Option<Vec<u8>>> {
		let revision = self.revision();
		let saved = match action {
			HistorySave::Setting {
				shown,
				value,
				revision: expected,
			} => {
				if revision != expected || self.history_setting()? != shown {
					return Err(changed());
				}
				self.database
					.save_history_setting_with(value, false, self.cost, writer, persist)?
			}
			HistorySave::ClearLog { revision: expected } => {
				if revision != expected {
					return Err(changed());
				}
				Some(
					self.database
						.save_clearing_log_with(false, self.cost, writer, persist)?,
				)
			}
			HistorySave::ClearAll { revision: expected } => {
				if revision != expected {
					return Err(changed());
				}
				Some(
					self.database
						.save_clearing_history_with(None, false, self.cost, writer, persist)?,
				)
			}
			HistorySave::ClearEntry { name, token } => {
				self.check_history_entry(name).map_err(|_| changed())?;
				let selection = self
					.history_selection
					.as_ref()
					.filter(|s| {
						s.name.as_str() == name && s.revision == revision && s.token == Some(token)
					})
					.ok_or_else(changed)?;
				if selection.snapshot != snapshot(&self.database.entry_history(name)) {
					return Err(changed());
				}
				self.check_history_draft(
					name,
					"Set or revert your changes before clearing entry history.",
				)?;
				Some(self.database.save_clearing_history_with(
					Some(name),
					false,
					self.cost,
					writer,
					persist,
				)?)
			}
		};
		if let Some(bytes) = &saved {
			self.set_base_digest(libkeptino::sync::digest(bytes));
		}
		Ok(saved)
	}
}

#[cfg(test)]
mod tests;
