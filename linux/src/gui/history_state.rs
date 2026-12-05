//! The two history views and the questions they ask before saving.
use super::{UnlockedState, save_task};
use crate::gui::{
	components,
	messages::{HistoryMessage, Message},
};
use crate::storage::{
	SecretMemory,
	persistence::{OpenedVault, SaveAction},
};
use iced::Task;
use libkeptino::vault::{ChangeEvent, EntryKind, HistoryItem, HistoryState, MergeHold, Stamp};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

type HistoryItems = Result<Vec<HistoryItem<SecretMemory>>, MergeHold>;

pub(super) enum HistoryView {
	Panel(Box<HistoryPanel>),
	Entry(Box<EntryHistory>),
}

pub(in crate::gui) struct HistoryPanel {
	pub setting: Result<HistoryState, MergeHold>,
	pub choice: Option<HistoryState>,
	pub log: Result<Vec<ChangeEvent>, MergeHold>,
	pub writer: Option<[u8; 16]>,
}

impl HistoryPanel {
	fn read(vault: &OpenedVault, proposed: Option<HistoryState>) -> Self {
		let setting = vault.database.history_setting();
		let choice = proposed.or_else(|| setting.as_ref().ok().copied());
		Self {
			setting,
			choice,
			log: vault.database.change_log(),
			writer: vault.writer_file(),
		}
	}

	pub(in crate::gui) fn can_change(&self) -> bool {
		self.choice.is_some() && self.choice.as_ref() != self.setting.as_ref().ok()
	}

	pub(in crate::gui) fn can_clear(&self) -> bool {
		self.setting != Ok(HistoryState::Off)
	}
}

pub(in crate::gui) struct EntryHistory {
	pub name: String,
	pub items: HistoryItems,
	pub selected: Option<Stamp>,
	pub secrets: BTreeMap<u8, Zeroizing<String>>,
	pub writer: Option<[u8; 16]>,
}

impl EntryHistory {
	fn read(
		name: String,
		items: HistoryItems,
		writer: Option<[u8; 16]>,
		selected: Option<Stamp>,
	) -> Option<Box<Self>> {
		let selected = match &items {
			Ok(items) => {
				let first = items.first()?.stamp;
				Some(
					selected
						.filter(|stamp| items.iter().any(|item| item.stamp == *stamp))
						.unwrap_or(first),
				)
			}
			Err(_) => None,
		};
		Some(Box::new(Self {
			name,
			items,
			selected,
			secrets: BTreeMap::new(),
			writer,
		}))
	}

	pub(in crate::gui) fn selected_item(&self) -> Option<&HistoryItem<SecretMemory>> {
		let stamp = self.selected?;
		self.items
			.as_ref()
			.ok()?
			.iter()
			.find(|item| item.stamp == stamp)
	}
}

#[derive(PartialEq, Eq)]
pub(in crate::gui) enum HistoryQuestion {
	Change(Result<HistoryState, MergeHold>, HistoryState),
	ClearAll(Option<u64>),
	ClearLog(Option<u64>),
	ClearEntry {
		name: String,
		revision: Option<u64>,
		items: Result<Vec<Stamp>, MergeHold>,
	},
}

impl HistoryQuestion {
	pub(in crate::gui) fn text(&self) -> String {
		match self {
			Self::Change(before, after) => {
				let clearing = if *before == Ok(HistoryState::Off) {
					""
				} else {
					"This clears the history of every entry, logins and notes included. "
				};
				let keeping = match after {
					HistoryState::Off => "",
					HistoryState::On => {
						"Earlier passwords, PINs and notes will be kept in the vault. "
					}
					HistoryState::IncludingWallets => {
						"Earlier passwords, PINs, notes, recovery phrases and BIP39 passphrases will be kept in the vault. "
					}
				};
				format!("{clearing}{keeping}Press Change again to confirm.")
			}
			Self::ClearAll(_) => {
				"Clear the history of every entry? Press Clear all history again to confirm.".into()
			}
			Self::ClearLog(_) => {
				"Clear the change log? Press Clear change log again to confirm.".into()
			}
			Self::ClearEntry { name, .. } => {
				format!("Clear the history of '{name}'? Press Clear history again to confirm.")
			}
		}
	}
}

fn saving_line(action: &SaveAction) -> String {
	match action {
		SaveAction::Ordinary => "Saving Database...".into(),
		SaveAction::SetHistory(state) => {
			format!(
				"Entry history is now {}. Saving the vault.",
				SaveAction::history_state(*state)
			)
		}
		SaveAction::ClearHistory(Some(name)) => {
			format!("Cleared the history of '{name}'. Saving the vault.")
		}
		SaveAction::ClearHistory(None) => "Cleared all entry history. Saving the vault.".into(),
		SaveAction::ClearLog => "Cleared the change log. Saving the vault.".into(),
	}
}

fn history_available(items: &HistoryItems) -> bool {
	items.as_ref().map_or(true, |items| !items.is_empty())
}

fn clearable(items: &HistoryItems) -> bool {
	match items {
		Ok(items) => !items.is_empty(),
		Err(MergeHold::DamagedEntryHistory) => true,
		Err(_) => false,
	}
}

fn history_stamps(items: &HistoryItems) -> Result<Vec<Stamp>, MergeHold> {
	items
		.as_ref()
		.map(|items| items.iter().map(|item| item.stamp).collect())
		.map_err(Clone::clone)
}

impl UnlockedState {
	fn read_entry_history(&self) -> Option<HistoryItems> {
		let name = self.opened.as_deref()?;
		let kind = self.vault.database.entry_kind(name)?;
		(kind != EntryKind::Unknown).then(|| self.vault.database.entry_history(name))
	}

	pub(super) fn dismiss_history_question(&mut self) {
		if let Some(question) = self.history_question.take()
			&& self.status == question.text()
		{
			self.status.clear();
		}
	}

	pub(super) fn refresh_history(&mut self) {
		self.dismiss_history_question();
		let items = self.read_entry_history();
		self.history_available = items.as_ref().is_some_and(history_available);
		self.history = match self.history.take() {
			Some(HistoryView::Panel(panel)) => {
				let choice = panel.choice.filter(|choice| Ok(*choice) != panel.setting);
				Some(HistoryView::Panel(Box::new(HistoryPanel::read(
					&self.vault,
					choice,
				))))
			}
			Some(HistoryView::Entry(view))
				if self.opened.as_deref() == Some(view.name.as_str()) =>
			{
				items
					.and_then(|items| {
						EntryHistory::read(
							view.name,
							items,
							self.vault.writer_file(),
							view.selected,
						)
					})
					.map(HistoryView::Entry)
			}
			_ => None,
		};
	}

	pub(super) fn begin_save(&mut self, action: SaveAction) -> Task<Message> {
		if self.saving {
			return Task::none();
		}
		if let Some(screen) = self.storage.as_mut() {
			screen.merge = None;
		}
		self.saving = true;
		self.saving_history = !matches!(action, SaveAction::Ordinary);
		self.protection_changed_during_save = false;
		self.unsaved = false;
		self.saving_names = self.set_names.clone();
		let revision = self.vault.database.revision();
		let progress = saving_line(&action);
		let (token, started) = self.vault.start_save_with(action);
		if !self.saving_history {
			self.status = progress;
		} else if self.vault.database.revision() != revision {
			self.refresh_history();
			self.status = progress;
		}
		save_task(token, started)
	}

	fn confirm_history_save(
		&mut self,
		question: HistoryQuestion,
		action: SaveAction,
	) -> Task<Message> {
		if self.history_question.as_ref() != Some(&question) {
			self.status = question.text();
			self.history_question = Some(question);
			return Task::none();
		}
		self.dismiss_history_question();
		let operation = match action {
			SaveAction::SetHistory(_) => "changing entry history",
			SaveAction::ClearHistory(_) => "clearing entry history",
			SaveAction::ClearLog => "clearing the change log",
			SaveAction::Ordinary => unreachable!("an ordinary save needs no confirmation here"),
		};
		if self.draft {
			let name = self
				.opened
				.as_deref()
				.unwrap_or_else(|| self.password_entry.get_name());
			self.status = if name.is_empty() {
				format!("Set or revert the open entry before {operation}.")
			} else {
				format!("Set or revert the edits to '{name}' before {operation}.")
			};
			return Task::none();
		}
		if self.unsaved || self.saving || self.keys.as_ref().is_some_and(|keys| keys.busy) {
			self.status = format!("Save or discard your changes before {operation}.");
			return Task::none();
		}
		self.begin_save(action)
	}

	fn restore_entry_history(&mut self, stamp: Stamp) {
		let Some(HistoryView::Entry(view)) = &self.history else {
			return;
		};
		if view.selected != Some(stamp) {
			return;
		}
		let name = view.name.clone();
		if self.draft {
			self.status = format!("Set or revert the edits to '{name}' before restoring.");
			return;
		}
		if self
			.rows
			.iter()
			.any(|row| row.name == name && row.has_siblings)
		{
			self.status = format!("Settle the versions of '{name}' before restoring.");
			return;
		}
		if let Err(error) = self.vault.database.restore_history(&name, stamp) {
			self.refresh_history();
			self.status = error.to_string();
			return;
		}
		self.history = None;
		self.refresh_list();
		self.show(self.vault.database.get_password_entry_by_name(&name));
		self.set_count += 1;
		self.set_names.insert(name.clone(), self.set_count);
		self.unsaved = true;
		let date = components::local_date(i64::try_from(stamp.wall_time_ms() / 1_000).ok());
		self.status = format!("Restored the content of {date} to '{name}'. Save to keep it.");
	}

	fn open_history(&mut self, view: HistoryView) {
		self.dismiss_history_question();
		self.close_list();
		self.close_generator();
		self.keypad = None;
		self.version_secrets.clear();
		self.status.clear();
		self.history = Some(view);
	}

	pub(super) fn update_history(&mut self, message: HistoryMessage) -> Task<Message> {
		use HistoryMessage::*;
		match message {
			OpenPanel => self.open_history(HistoryView::Panel(Box::new(HistoryPanel::read(
				&self.vault,
				None,
			)))),
			OpenEntry if self.version_selected.is_none() => {
				if let Some((name, items)) = self.opened.clone().zip(self.read_entry_history())
					&& let Some(view) =
						EntryHistory::read(name, items, self.vault.writer_file(), None)
				{
					self.open_history(HistoryView::Entry(view));
				}
			}
			Back => {
				self.dismiss_history_question();
				self.history = None;
			}
			Choose(choice) => {
				if let Some(HistoryView::Panel(panel)) = &mut self.history
					&& panel.choice != Some(choice)
				{
					panel.choice = Some(choice);
					self.dismiss_history_question();
				}
			}
			ChangeSetting => {
				let Some(HistoryView::Panel(panel)) = &self.history else {
					return Task::none();
				};
				let Some(choice) = panel.choice else {
					return Task::none();
				};
				let setting = self.vault.database.history_setting();
				if setting != panel.setting {
					self.refresh_history();
				}
				if setting == Ok(choice) {
					self.dismiss_history_question();
				} else {
					return self.confirm_history_save(
						HistoryQuestion::Change(setting, choice),
						SaveAction::SetHistory(choice),
					);
				}
			}
			ClearAll if matches!(self.history, Some(HistoryView::Panel(_))) => {
				if self.vault.database.history_setting() != Ok(HistoryState::Off) {
					return self.confirm_history_save(
						HistoryQuestion::ClearAll(self.vault.database.revision()),
						SaveAction::ClearHistory(None),
					);
				}
			}
			ClearLog if matches!(self.history, Some(HistoryView::Panel(_))) => {
				return self.confirm_history_save(
					HistoryQuestion::ClearLog(self.vault.database.revision()),
					SaveAction::ClearLog,
				);
			}
			ClearEntry => {
				let Some(HistoryView::Entry(view)) = &self.history else {
					return Task::none();
				};
				let name = view.name.clone();
				let items = self.vault.database.entry_history(&name);
				let stamps = history_stamps(&items);
				if stamps != history_stamps(&view.items) {
					self.refresh_history();
				}
				if clearable(&items) {
					return self.confirm_history_save(
						HistoryQuestion::ClearEntry {
							name: name.clone(),
							revision: self.vault.database.revision(),
							items: stamps,
						},
						SaveAction::ClearHistory(Some(name)),
					);
				}
			}
			Select(stamp) => {
				if let Some(HistoryView::Entry(view)) = &mut self.history
					&& view
						.items
						.as_ref()
						.is_ok_and(|items| items.iter().any(|item| item.stamp == stamp))
				{
					view.selected = Some(stamp);
					view.secrets.clear();
					self.dismiss_history_question();
				}
			}
			Reveal(stamp) => {
				if let Some(HistoryView::Entry(view)) = &mut self.history
					&& view.selected == Some(stamp)
				{
					if view.secrets.is_empty() {
						if let Some(item) = view.selected_item() {
							view.secrets = components::version_secret_fields(item.entry.kind())
								.iter()
								.map(|&(_, id)| (id, item.entry.get_field(id)))
								.collect();
						}
					} else {
						view.secrets.clear();
					}
				}
			}
			Restore(stamp) => self.restore_entry_history(stamp),
			_ => {}
		}
		Task::none()
	}
}
