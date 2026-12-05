//! The History panel and the read-only history of an entry.
use super::{
	BOLD, BUTTON_HEIGHT, colors, local_date, outline_button_maybe, outline_style, read_only_fields,
	section_heading, status_line, timestamps, title_bar,
};
use crate::gui::messages::{HistoryMessage, Message};
use crate::gui::state::history::{EntryHistory, HistoryPanel, HistoryQuestion};
use iced::{
	Center, Element, Fill, Font, Padding,
	widget::{button, column, container, row, scrollable, space, text},
};
use libkeptino::vault::{ChangeEvent, HistoryState, MergeHold};

const SETTING_DAMAGED: &str =
	"This vault's entry history setting is from a later Keptino or damaged.";
const LOG_DAMAGED: &str = "This vault's change log is from a later Keptino or damaged.";

fn setting_label(state: HistoryState) -> &'static str {
	match state {
		HistoryState::Off => "Off",
		HistoryState::On => "On",
		HistoryState::IncludingWallets => "On, including Bitcoin wallets",
	}
}

fn writer_label(writer: [u8; 8], derived: bool, local: Option<[u8; 16]>) -> String {
	if local.is_some_and(|bytes| bytes[..8] == writer) {
		"this device".into()
	} else if derived {
		"an older Keptino".into()
	} else {
		format!("another device {}", hex::encode(&writer[..4]))
	}
}

fn stamp_date(wall_time_ms: u64) -> String {
	local_date(i64::try_from(wall_time_ms / 1_000).ok())
}

fn event_action(event: &ChangeEvent) -> String {
	let named = match event.entry_name.as_ref() {
		Some(name) => format!("'{}'", name.as_str()),
		None => "an entry since deleted".into(),
	};
	match event.action {
		1 => format!("Added {named}"),
		2 => format!("Changed {named}"),
		3 => format!("Renamed {named}"),
		4 => match event.deleted_name.as_ref() {
			Some(name) => format!("Deleted '{}'", name.as_str()),
			None => format!("Deleted {named}"),
		},
		5 => format!("Settled the versions of {named}"),
		6 => format!("Imported {named}"),
		7 => format!("Cleared the history of {named}"),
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

fn log_line(event: &ChangeEvent, writer: Option<[u8; 16]>) -> [String; 3] {
	[
		stamp_date(event.wall_time_ms),
		writer_label(event.writer_id, event.derived, writer),
		event_action(event),
	]
}

fn answer(label: &str, message: HistoryMessage, enabled: bool) -> Element<'_, Message> {
	outline_button_maybe(
		label,
		enabled.then_some(Message::History(message)),
		colors::COBALT,
		colors::TEXT,
	)
}

fn warning<'a>(line: impl Into<String>) -> Element<'a, Message> {
	text(line.into())
		.color(colors::AMBER)
		.size(14)
		.width(Fill)
		.into()
}

pub(in crate::gui) fn history_panel<'a>(
	panel: &'a HistoryPanel,
	question: Option<&HistoryQuestion>,
	status: &'a str,
) -> Element<'a, Message> {
	let choices = [
		HistoryState::Off,
		HistoryState::On,
		HistoryState::IncludingWallets,
	]
	.into_iter()
	.fold(row![].spacing(8), |choices, state| {
		let label = setting_label(state);
		let label = if panel.setting == Ok(state) {
			format!("{label} (current)")
		} else {
			label.into()
		};
		let edge = if panel.choice == Some(state) {
			colors::CYAN
		} else {
			colors::COBALT
		};
		choices.push(
			button(text(label).size(15).font(BOLD).align_y(Center))
				.height(BUTTON_HEIGHT)
				.padding([0, 16])
				.style(outline_style(edge, colors::TEXT))
				.on_press(Message::History(HistoryMessage::Choose(state))),
		)
	});
	let mut actions = row![answer(
		"Change",
		HistoryMessage::ChangeSetting,
		panel.can_change()
	),]
	.spacing(8);
	if panel.can_clear() {
		actions = actions.push(answer("Clear all history", HistoryMessage::ClearAll, true));
	}
	let mut body = column![
		section_heading("Entry history"),
		choices,
		text("Keeps the last 3 earlier contents of each entry, up to 16 KiB for the vault. Anyone who opens this vault can read them.")
			.size(14).color(colors::MUTED),
	].spacing(10);
	if panel.setting.is_err() {
		body = body.push(warning(SETTING_DAMAGED));
	}
	body = body.push(actions);
	if let Some(question @ (HistoryQuestion::Change(..) | HistoryQuestion::ClearAll(_))) = question
	{
		body = body.push(warning(question.text()));
	}
	body = body.push(
		row![
			section_heading("Change log"),
			space::horizontal(),
			answer("Clear change log", HistoryMessage::ClearLog, true)
		]
		.align_y(Center),
	);
	if let Some(question @ HistoryQuestion::ClearLog(_)) = question {
		body = body.push(warning(question.text()));
	}
	body = body.push(
		text("Entries are named as they are now.")
			.color(colors::MUTED)
			.size(14),
	);
	match &panel.log {
		Ok(events) => {
			let mut lines = column![].spacing(8).width(Fill);
			for event in events {
				let [date, who, action] = log_line(event, panel.writer);
				lines = lines.push(
					row![
						text(date)
							.size(13)
							.font(Font::MONOSPACE)
							.color(colors::SKY)
							.width(145),
						text(who).size(14).color(colors::MUTED).width(190),
						text(action)
							.size(14)
							.color(colors::TEXT)
							.wrapping(text::Wrapping::WordOrGlyph)
							.width(Fill),
					]
					.spacing(12),
				);
			}
			body = body.push(scrollable(lines.padding(Padding::ZERO.right(14))).height(Fill));
		}
		Err(_) => {
			body = body
				.push(warning(LOG_DAMAGED))
				.push(space::vertical().height(Fill))
		}
	}
	let controls = row![answer("Back", HistoryMessage::Back, true)].padding([12, 16]);
	column![
		title_bar(None),
		container(body).padding(16).width(Fill).height(Fill),
		controls,
		status_line(status, &[]),
	]
	.into()
}

pub(in crate::gui) fn entry_history_screen<'a>(
	view: &'a EntryHistory,
	question: Option<&HistoryQuestion>,
	status: &'a str,
) -> Element<'a, Message> {
	let mut body =
		column![section_heading_owned(format!("History of '{}'", view.name))].spacing(10);
	let mut actions = row![answer("Back", HistoryMessage::Back, true)]
		.spacing(10)
		.padding([12, 16]);
	let mut times = Vec::new();
	match &view.items {
		Ok(items) => {
			let tabs = items.iter().fold(row![].spacing(8), |tabs, item| {
				let date = stamp_date(item.wall_time_ms);
				let who = writer_label(item.writer_id, item.derived, view.writer);
				let edge = if view.selected == Some(item.stamp) {
					colors::CYAN
				} else {
					colors::COBALT
				};
				tabs.push(
					button(text(format!("{date} · {who}")).size(14))
						.style(outline_style(edge, colors::TEXT))
						.on_press(Message::History(HistoryMessage::Select(item.stamp))),
				)
			});
			body = body.push(
				scrollable(tabs).direction(scrollable::Direction::Horizontal(
					scrollable::Scrollbar::default(),
				)),
			);
			if let Some(question) = question {
				body = body.push(warning(question.text()));
			}
			if let Some(item) = view.selected_item() {
				let fields =
					read_only_fields(&item.entry, &view.secrets, text::Wrapping::WordOrGlyph);
				body = body.push(scrollable(fields.padding(Padding::ZERO.right(14))).height(Fill));
				let reveal = if view.secrets.is_empty() {
					"Reveal secrets"
				} else {
					"Hide secrets"
				};
				actions = actions
					.push(answer(reveal, HistoryMessage::Reveal(item.stamp), true))
					.push(space::horizontal())
					.push(answer("Clear history", HistoryMessage::ClearEntry, true))
					.push(answer("Restore", HistoryMessage::Restore(item.stamp), true));
				times.extend(timestamps(&item.entry));
			}
		}
		Err(MergeHold::DamagedHistorySetting) => {
			body = body.push(warning(format!("{SETTING_DAMAGED} Change it in History.")));
		}
		Err(MergeHold::DamagedEntryHistory) => {
			body = body.push(warning(
				"This entry's history is from a later Keptino or damaged.",
			));
			if let Some(question) = question {
				body = body.push(warning(question.text()));
			}
			actions = actions.push(answer("Clear history", HistoryMessage::ClearEntry, true));
		}
		Err(error) => body = body.push(warning(error.to_string())),
	}
	column![
		title_bar(None),
		container(body).padding(16).width(Fill).height(Fill),
		actions,
		status_line(status, &times),
	]
	.into()
}

fn section_heading_owned<'a>(label: String) -> Element<'a, Message> {
	text(label).size(22).font(BOLD).color(colors::TEXT).into()
}

#[cfg(test)]
mod tests {
	use super::*;
	use zeroize::Zeroizing;

	fn event(action: u8) -> ChangeEvent {
		ChangeEvent {
			action,
			wall_time_ms: 1_700_000_000_000,
			writer_id: [0x12, 0x34, 0x56, 0x78, 9, 10, 11, 12],
			derived: false,
			entry_id: Some([33; 16]),
			entry_name: Some(Zeroizing::new("current name".into())),
			deleted_name: Some(Zeroizing::new("name at deletion".into())),
			history_state: None,
		}
	}

	#[test]
	fn change_log_uses_the_action_and_resolves_the_name_at_the_right_time() {
		for (action, expected) in [
			(1, "Added 'current name'"),
			(2, "Changed 'current name'"),
			(3, "Renamed 'current name'"),
			(4, "Deleted 'name at deletion'"),
			(5, "Settled the versions of 'current name'"),
			(6, "Imported 'current name'"),
			(7, "Cleared the history of 'current name'"),
			(64, "Changed the master password"),
			(65, "Changed the protection strength"),
			(66, "Added a security key"),
			(67, "Removed a security key"),
			(68, "Turned entry history on"),
			(69, "Turned entry history off"),
			(70, "Cleared all entry history"),
			(71, "Cleared the change log"),
			(92, "A change this Keptino does not know (action 92)"),
		] {
			assert_eq!(event_action(&event(action)), expected);
		}
		let mut changed = event(2);
		changed.entry_name = None;
		assert_eq!(event_action(&changed), "Changed an entry since deleted");
		for (action, state, expected) in [
			(68, 1, "Turned entry history on"),
			(68, 2, "Turned entry history on, including Bitcoin wallets"),
			(69, 0, "Turned entry history off"),
			(69, 1, "Stopped keeping Bitcoin wallet history"),
		] {
			let mut change = event(action);
			change.history_state = Some(state);
			assert_eq!(event_action(&change), expected);
		}
	}

	#[test]
	fn a_change_log_line_shows_local_time_then_writer_then_action() {
		let mut change = event(2);
		let mut local = [0; 16];
		local[..8].copy_from_slice(&change.writer_id);
		let [date, who, what] = log_line(&change, Some(local));
		assert_eq!(date, local_date(Some(1_700_000_000)));
		assert_eq!(who, "this device");
		assert_eq!(what, "Changed 'current name'");
		assert_eq!(log_line(&change, None)[1], "another device 12345678");
		change.derived = true;
		assert_eq!(log_line(&change, None)[1], "an older Keptino");
	}
}
