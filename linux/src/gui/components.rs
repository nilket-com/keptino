//! The window's screens, drawn in the Nautilus tokens (ADR 0019,
//! doc/design.md): one filled cyan button per screen for the action that
//! commits, everything else outlined or an icon, secrets and figures in a
//! monospace face, and a status line whose parts are separated by pipes.

#[path = "history_components.rs"]
mod history;
pub(super) use history::{entry_history_screen, history_panel};

use crate::gui::keypad::{self, Keypad, Layer, Target};
use crate::gui::no_copy::no_copy;
use crate::gui::note_box::{self, note_box};
use crate::gui::paste_lines::paste_lines;
use crate::gui::timed_copy::timed_copy;
use crate::gui::{
	messages::{HistoryMessage, InspectField, ListFilter, Message},
	state::{
		GeneratorChoice, Inspect, KeysScreen, MergePanel, StorageScreen, StoredFingerprint,
		StrengthForm, merge_key_name,
	},
};
use crate::storage::KdfParams;
use crate::storage::buckets::Status;
use crate::storage::persistence::{CopyChoice, Displaced, MergeSource, Newest, Pick};
use crate::storage::profiles;
use crate::{gui::colors, storage::PasswordEntry};
use iced::{
	Alignment, Background, Center, Color, Element, Fill, Font, Length, Padding,
	advanced::text::highlighter::PlainText,
	border, font,
	theme::{Palette, Theme},
	widget::{
		TextEditor, TextInput, button, canvas, center, checkbox, column, container, mouse_area,
		opaque, progress_bar, rich_text, row, scrollable, space, span, stack, svg, text,
		text_editor, text_input, tooltip,
	},
};
use libkeptino::bitcoin::derive::{DescriptorMatch, Network, Script};
use libkeptino::checklist::{Checklist, MAX_ITEMS};
use libkeptino::roaming::UvMode;
use libkeptino::vault::{EntryKind, Keep, Protection};
use libkeptino::{bitcoin, generator, health};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

const BUTTON_HEIGHT: u32 = 38;
/// Fits "Unlocking" and "Creating" at the button face size.
const WORKING_BUTTON_WIDTH: f32 = 124.0;
const ICON_BUTTON_SIZE: u32 = 38;
const LABEL_WIDTH: u32 = 84;
/// A field's line, so an input is BUTTON_HEIGHT tall with its padding.
const FIELD_LINE: text::LineHeight = text::LineHeight::Absolute(iced::Pixels(20.0));
/// One height for every result row, so scrolling by fraction lands on a row.
const ROW_HEIGHT: u32 = 40;
const RADIUS: f32 = 8.0;
const PILL_RADIUS: f32 = 14.0;
/// A strength bar is full at this many bits; the generator's default
/// length lands near it.
const METER_FULL_BITS: f32 = 160.0;

const BACKSPACE: &[u8] = include_bytes!("icons/backspace.svg");
const CLIPBOARD: &[u8] = include_bytes!("icons/clipboard.svg");
const DIE: &[u8] = include_bytes!("icons/die.svg");
const EYE_OPEN: &[u8] = include_bytes!("icons/show.svg");
const EYE_CROSSED: &[u8] = include_bytes!("icons/hide.svg");
const HEALTH: &[u8] = include_bytes!("icons/health.svg");
const HISTORY: &[u8] = include_bytes!("icons/history.svg");
const KEY: &[u8] = include_bytes!("icons/key.svg");
const KEYPAD: &[u8] = include_bytes!("icons/keypad.svg");
const LOCK: &[u8] = include_bytes!("icons/lock.svg");
const REFRESH: &[u8] = include_bytes!("icons/refresh.svg");
const STORAGE: &[u8] = include_bytes!("icons/storage.svg");

const BOLD: Font = Font {
	weight: font::Weight::Semibold,
	..Font::DEFAULT
};

pub fn theme() -> Theme {
	Theme::custom(
		"Nautilus".to_string(),
		Palette {
			background: colors::GROUND,
			danger: colors::ROSE,
			primary: colors::CYAN,
			success: colors::GREEN,
			text: colors::TEXT,
			warning: colors::AMBER,
		},
	)
}

/// The title bar: the brand, the open vault's name and actions, and the close button. The empty middle drags
/// the window.
pub fn title_bar<'a>(vault: Option<&str>) -> Element<'a, Message> {
	let mut bar = row![
		space::horizontal().width(14),
		text(super::state::APP_NAME)
			.size(16)
			.font(BOLD)
			.color(colors::GREEN),
	]
	.spacing(12)
	.align_y(Center);
	if let Some(name) = vault {
		bar = bar.push(
			text(name.to_owned())
				.size(14)
				.font(Font::MONOSPACE)
				.color(colors::MUTED),
		);
	}
	bar = bar.push(
		mouse_area(container(space::horizontal()).width(Fill).height(36))
			.on_press(Message::DragWindow),
	);
	if vault.is_some() {
		bar = bar
			.push(bar_icon(HEALTH, "Password health", Message::ShowHealth))
			.push(bar_icon(KEY, "Password and keys", Message::ShowKeys))
			.push(bar_icon(STORAGE, "Storage", Message::ShowStorage))
			.push(bar_icon(
				HISTORY,
				"Change log and entry history",
				Message::History(HistoryMessage::OpenPanel),
			))
			.push(bar_icon(LOCK, "Lock (Ctrl+L)", Message::Lock))
			.push(
				container(space::horizontal())
					.width(1)
					.height(20)
					.style(|_| container::Style {
						background: Some(colors::BAR_EDGE.into()),
						..Default::default()
					}),
			);
	}
	bar = bar.push(
		button(text("✕").size(16).align_x(Center).align_y(Center))
			.width(42)
			.height(36)
			.style(|_theme: &Theme, status: button::Status| button::Style {
				background: Some(Background::Color(match status {
					button::Status::Hovered => colors::ROSE_LINE,
					_ => Color::TRANSPARENT,
				})),
				text_color: match status {
					button::Status::Hovered => colors::TEXT,
					_ => colors::MUTED,
				},
				..button::Style::default()
			})
			.on_press(Message::CloseWindow),
	);
	container(bar.padding(Padding::ZERO.right(2)))
		.width(Fill)
		.height(40)
		.align_y(Center)
		.style(|_theme| container::Style {
			background: Some(colors::BAR.into()),
			border: border::Border {
				color: colors::BAR_EDGE,
				width: 1.0,
				radius: 0.0.into(),
			},
			..Default::default()
		})
		.into()
}

/// An icon in the title bar, named by its tooltip and its message.
fn bar_icon<'a>(icon: &'static [u8], label: &'a str, msg: Message) -> Element<'a, Message> {
	tooltip(
		icon_button(icon, msg),
		container(text(label).size(13).color(colors::TEXT))
			.padding([4, 8])
			.style(|_| container::Style {
				background: Some(colors::RAISED.into()),
				border: border::Border {
					color: colors::COBALT,
					width: 1.0,
					radius: 6.0.into(),
				},
				..Default::default()
			}),
		tooltip::Position::Bottom,
	)
	.into()
}

/// The status line: the message on the left, the timestamps on the right,
/// parts separated by pipes.
fn status_line<'a>(status: &'a str, right: &[String]) -> Element<'a, Message> {
	// The right parts keep their width and never wrap; the message takes
	// what is left and wraps onto a second line rather than squeezing them.
	let mut line = row![
		text(status)
			.size(13)
			.font(Font::MONOSPACE)
			.color(colors::SKY)
			.width(Fill)
	]
	.spacing(10)
	.align_y(Center);
	for (n, part) in right.iter().enumerate() {
		if n > 0 {
			line = line.push(pipe());
		}
		line = line.push(
			text(part.clone())
				.size(13)
				.font(Font::MONOSPACE)
				.color(colors::SKY)
				.wrapping(text::Wrapping::None),
		);
	}
	container(line.padding([0, 16]))
		.width(Fill)
		.padding([6, 0])
		.align_y(Center)
		.style(|_| container::Style {
			background: Some(colors::BAR.into()),
			border: border::Border {
				color: colors::BAR_EDGE,
				width: 1.0,
				radius: 0.0.into(),
			},
			..Default::default()
		})
		.into()
}

fn pipe<'a>() -> Element<'a, Message> {
	text("|")
		.size(13)
		.font(Font::MONOSPACE)
		.color(colors::DIVIDER)
		.into()
}

/// What the unlock screen shows besides the name and password.
#[derive(Clone, Copy)]
pub struct UnlockExtras<'a> {
	/// The local copy carries key slots: ask for the key's PIN too.
	pub has_slots: bool,
	/// Copies only the operator can choose between (ADR 0088).
	pub choices: &'a [CopyChoice],
}

/// One copy offered at unlock, as a line: where it is, its revision and
/// when it was saved.
pub fn copy_label(choice: &CopyChoice) -> String {
	let place = match &choice.pick {
		Pick::Local(_) => "This device".to_owned(),
		Pick::Profile(name, _) | Pick::Replacing { profile: name, .. } => profiles::shown(name),
	};
	let revision = choice
		.revision
		.map_or_else(|| "no revision".to_owned(), |n| format!("revision {n}"));
	let other = if choice.other_vault {
		", another password"
	} else {
		""
	};
	format!(
		"{place}: {revision}, saved {}{other}",
		local_date(i64::try_from(choice.modified).ok())
	)
}

pub fn unlock_screen<'a>(
	db_name: &str,
	db_password: &str,
	db_pin: &str,
	extras: UnlockExtras<'a>,
	is_processing: &bool,
	status: &'a str,
) -> Element<'a, Message> {
	let mut fields = column![
		center(
			text("Unlock a vault")
				.color(colors::TEXT)
				.size(22)
				.font(BOLD)
		)
		.height(36),
		labeled(
			"Vault",
			styled_text_input("name", db_name)
				.on_input(Message::DbNameChanged)
				.on_submit(Message::FocusNext)
		),
		secret_field(
			"Password",
			Target::UnlockPassword,
			styled_text_input("master password", db_password)
				.secure(true)
				.font(Font::MONOSPACE)
				.on_input(|value| Message::DbPasswordChanged(Zeroizing::new(value)))
				.on_submit(if extras.has_slots {
					Message::FocusNext
				} else {
					Message::AttemptUnlock
				}),
		),
	]
	.spacing(12)
	.width(560);
	if extras.has_slots {
		fields = fields.push(secret_field(
			"Key PIN",
			Target::UnlockPin,
			styled_text_input("security key PIN, if the key has one", db_pin)
				.secure(true)
				.font(Font::MONOSPACE)
				.on_input(|value| Message::DbPinChanged(Zeroizing::new(value)))
				.on_submit(Message::AttemptUnlock),
		));
	}
	let buttons = row![
		filled_button_sized(
			if *is_processing {
				"Unlocking"
			} else {
				"Unlock"
			},
			Message::AttemptUnlock,
			Some(WORKING_BUTTON_WIDTH),
		),
		outline_button(
			"Create vault",
			Message::ToggleCreate,
			colors::COBALT,
			colors::TEXT
		),
	]
	.spacing(12);
	fields = fields
		.push(space::vertical().height(4))
		.push(row![space::horizontal().width(LABEL_WIDTH + 12), buttons]);
	for (index, choice) in extras.choices.iter().enumerate() {
		fields = fields.push(
			row![
				space::horizontal().width(LABEL_WIDTH + 12),
				outline_button(
					"Open",
					Message::OpenCopy(index),
					colors::AMBER,
					colors::AMBER
				),
				text(copy_label(choice)).size(14).color(colors::TEXT),
			]
			.spacing(12)
			.align_y(Center),
		);
	}
	fields = fields.push(
		container(text(status).size(14).color(colors::SKY))
			.padding(Padding::ZERO.left(LABEL_WIDTH + 12)),
	);
	let panel = container(center(fields)).width(Fill).height(Fill);
	column![title_bar(None), panel].into()
}

/// The locked screen's other form: a name and the new master password,
/// twice. Creation never happens from Unlock (ADR 0018).
pub fn create_screen<'a>(
	db_name: &str,
	db_password: &str,
	db_password_confirm: &str,
	strength: &'a StrengthForm,
	is_processing: &bool,
	status: &'a str,
) -> Element<'a, Message> {
	let buttons = row![
		filled_button_sized(
			if *is_processing { "Creating" } else { "Create" },
			Message::AttemptCreate,
			Some(WORKING_BUTTON_WIDTH),
		),
		outline_button("Back", Message::ToggleCreate, colors::COBALT, colors::TEXT),
	]
	.spacing(12);
	let fields = column![
		center(
			text("Create a vault")
				.color(colors::TEXT)
				.size(22)
				.font(BOLD)
		)
		.height(36),
		labeled(
			"Vault",
			styled_text_input("name", db_name)
				.on_input(Message::DbNameChanged)
				.on_submit(Message::FocusNext)
		),
		secret_field(
			"Password",
			Target::CreatePassword,
			styled_text_input("new master password", db_password)
				.secure(true)
				.font(Font::MONOSPACE)
				.on_input(|value| Message::DbPasswordChanged(Zeroizing::new(value)))
				.on_submit(Message::FocusNext),
		),
		secret_field(
			"Again",
			Target::CreateConfirm,
			styled_text_input("the same password again", db_password_confirm)
				.secure(true)
				.font(Font::MONOSPACE)
				.on_input(|value| Message::DbPasswordConfirmChanged(Zeroizing::new(value)))
				.on_submit(Message::AttemptCreate),
		),
		labeled_row("Strength", row![strength_fields(strength)]),
		space::vertical().height(4),
		row![space::horizontal().width(LABEL_WIDTH + 12), buttons],
		container(text(status).size(14).color(colors::SKY))
			.padding(Padding::ZERO.left(LABEL_WIDTH + 12)),
	]
	.spacing(12)
	.width(560);
	let panel = container(center(fields)).width(Fill).height(Fill);
	column![title_bar(None), panel].into()
}

/// The protection strength (ADR 0042): the presets, which fill the two
/// fields, the fields themselves, and the estimate or the reason a value
/// is refused.
fn strength_fields(form: &StrengthForm) -> Element<'_, Message> {
	let chosen = form.preset();
	let mut presets = row![].spacing(8);
	for (index, (name, _)) in KdfParams::PRESETS.iter().enumerate() {
		let (edge, label) = if chosen == Some(index) {
			(colors::CYAN, colors::CYAN)
		} else {
			(colors::COBALT, colors::TEXT)
		};
		presets = presets.push(outline_button(
			name,
			Message::StrengthPreset(index),
			edge,
			label,
		));
	}
	let fields = row![
		styled_text_input("MiB", &form.mib)
			.font(Font::MONOSPACE)
			.width(110)
			.on_input(Message::StrengthMemory),
		text("MiB").size(14).color(colors::MUTED),
		styled_text_input("passes", &form.passes)
			.font(Font::MONOSPACE)
			.width(70)
			.on_input(Message::StrengthPasses),
		text("passes").size(14).color(colors::MUTED),
	]
	.spacing(8)
	.align_y(Center);
	let note = form.note();
	let refused = form.cost().is_err();
	column![
		presets,
		fields,
		text(note).size(13).color(if refused {
			colors::AMBER
		} else {
			colors::MUTED
		}),
	]
	.spacing(8)
	.into()
}

/// Which hidden fields the user has revealed.
#[derive(Clone, Copy)]
pub struct Revealed {
	pub password: bool,
	pub pin: bool,
	pub note: bool,
	pub descriptor: bool,
}

/// A chip under find: All, a tag, or the weak passwords.
pub struct Chip {
	pub label: String,
	pub filter: ListFilter,
	pub on: bool,
	pub amber: bool,
}

/// A row of the list pane as drawn.
pub struct RowView<'a> {
	pub name: &'a str,
	pub username: &'a str,
	pub kind: EntryKind,
	pub has_siblings: bool,
	/// `set` or `weak`, in amber, at the row's end.
	pub flag: Option<&'static str>,
}

/// The generator panel under the password field, when it is open.
pub struct GeneratorView<'a> {
	pub choice: &'a GeneratorChoice,
	/// None when the choice is out of range.
	pub preview: Option<&'a str>,
	pub revealed: bool,
}

/// The results under find, when they are open: the chips, then the rows.
pub struct ListView<'a> {
	pub chips: Vec<Chip>,
	pub rows: Vec<RowView<'a>>,
	/// The row the arrow keys and Enter act on.
	pub cursor: Option<usize>,
	/// The name the editor opened; its row is marked.
	pub opened: Option<&'a str>,
	/// Find text is in effect, so an empty list means no match.
	pub finding: bool,
}

/// Everything the unlocked window draws (ADR 0022).
pub struct EditorView<'a> {
	pub vault_name: String,
	pub query: &'a str,
	/// Where the open entry stands among the rows shown, beside find.
	pub find_count: String,
	pub entry: &'a PasswordEntry,
	/// The editor shows a stored entry rather than a new one.
	pub is_stored: bool,
	pub history_available: bool,
	/// The kind of that stored entry, which decides the kinds on offer.
	pub stored_kind: Option<EntryKind>,
	/// The text in a checklist's Add field.
	pub checklist_add: &'a str,
	pub revealed: Revealed,
	/// The word picker's letters under a revealed recovery phrase.
	pub word_prefix: &'a str,
	pub note: &'a text_editor::Content,
	/// The entry on screen has edits that are not set.
	pub draft: bool,
	/// "N set, not saved", or "Not saved" after a delete or rekey.
	pub unsaved: Option<String>,
	pub list: Option<ListView<'a>>,
	pub generator: Option<GeneratorView<'a>>,
	/// The Generate strip under the recovery phrase is open; true when the
	/// entry already holds a backup, so the phrase goes into a new entry.
	pub phrase_generator: Option<bool>,
	pub versions: &'a [libkeptino::vault::Sibling<crate::storage::SecretMemory>],
	pub version_selected: Option<usize>,
	pub version_secrets: &'a std::collections::BTreeMap<u8, Zeroizing<String>>,
	pub split_name: Option<&'a str>,
	pub rename_name: Option<&'a str>,
	pub writer_file: Option<[u8; 16]>,
	pub status: &'a str,
}

/// Where the popovers sit within the editor body. Inputs and buttons are
/// one height, so the rows above a popover have a fixed height too.
const BODY_PADDING: f32 = 14.0;
const BODY_SPACING: f32 = 12.0;
const FIELD_SPACING: f32 = 8.0;
const POPOVER_GAP: f32 = 4.0;
/// The results open under the find row.
const LIST_TOP: f32 = BODY_PADDING + BUTTON_HEIGHT as f32 + POPOVER_GAP;
/// The generator opens under the password row, the third field.
const GENERATOR_TOP: f32 = BODY_PADDING
	+ BUTTON_HEIGHT as f32
	+ BODY_SPACING
	+ 3.0 * BUTTON_HEIGHT as f32
	+ 2.0 * FIELD_SPACING
	+ POPOVER_GAP;
/// The results never reach the button row.
const LIST_MAX_HEIGHT: f32 = 520.0;

/// The unlocked window: find across the top, the entry under it, and the
/// results or the generator floating over the entry when open, so nothing
/// under them moves.
pub fn editor_screen(view: EditorView<'_>) -> Element<'_, Message> {
	let times = timestamps(view.entry);
	let find_row = row![
		container(
			row![
				styled_query_input("find by name or tag, Enter to open", view.query)
					.id("find")
					.on_input(Message::QueryInput)
					.on_submit(Message::QuerySubmit),
				text(view.find_count.clone())
					.size(13)
					.font(Font::MONOSPACE)
					.color(colors::MUTED)
					.wrapping(text::Wrapping::None),
			]
			.spacing(10)
			.align_y(Center)
		)
		.width(Fill),
		hint(
			outline_glyph_button(
				if view.list.is_some() { "▴" } else { "▾" },
				view.list.is_some(),
				Message::ToggleList
			),
			"All entries (Ctrl+F to find)"
		),
		hint(
			outline_glyph_button("‹", false, Message::NavigatePrevious),
			"Previous (Ctrl+Left)"
		),
		hint(
			outline_glyph_button("›", false, Message::NavigateNext),
			"Next (Ctrl+Right)"
		),
	]
	.spacing(8)
	.align_y(Center);

	let mut body = column![find_row];
	if !view.versions.is_empty() {
		body = body.push(version_tabs(&view));
	}
	if let Some(name) = view.rename_name {
		body = body.push(
			row![
				styled_text_input("new entry name", name)
					.id("rename-entry")
					.on_input(Message::PasswordEntryRenameInput)
					.on_submit(Message::PasswordEntryRenameConfirm),
				outline_button(
					"Confirm",
					Message::PasswordEntryRenameConfirm,
					colors::CYAN,
					colors::TEXT
				),
				outline_button(
					"Cancel",
					Message::PasswordEntryRenameCancel,
					colors::COBALT,
					colors::TEXT
				),
			]
			.spacing(8)
			.align_y(Center),
		);
	}
	let fields = if let Some(version) = view
		.version_selected
		.and_then(|index| view.versions.get(index))
	{
		version_fields(&view, &version.entry)
	} else {
		entry_fields(&view)
	};
	let body = body
		.push(fields)
		.push(container(action_row(&view)).padding(Padding::ZERO.top(8)))
		.spacing(BODY_SPACING)
		.padding([BODY_PADDING, 16.0]);

	let mut layers = stack![container(body).width(Fill).height(Fill)];
	if let Some(list) = &view.list {
		layers = layers.push(popover(LIST_TOP, 16.0, results(list), Message::ToggleList));
	} else if let Some(generator) = &view.generator {
		layers = layers.push(popover(
			GENERATOR_TOP,
			16.0 + LABEL_WIDTH as f32 + 12.0,
			generator_panel(generator),
			Message::ToggleGenerator,
		));
	}
	column![
		title_bar(Some(&view.vault_name)),
		layers.width(Fill).height(Fill),
		status_line(view.status, &times),
	]
	.into()
}

fn version_tabs<'a>(view: &EditorView<'a>) -> Element<'a, Message> {
	let mut tabs = row![].spacing(6);
	for (index, version) in view.versions.iter().enumerate() {
		let date = local_date(i64::try_from(version.stamp.wall_time_ms() / 1_000).ok());
		let label = if view
			.writer_file
			.is_some_and(|file| version.stamp.is_writer(&file))
		{
			format!("{date} · this device")
		} else {
			date
		};
		let selected = view.version_selected == Some(index);
		tabs = tabs.push(
			button(text(label).size(14))
				.style(outline_style(
					if selected {
						colors::CYAN
					} else {
						colors::COBALT
					},
					colors::TEXT,
				))
				.on_press(Message::SiblingTab(Some(index))),
		);
	}
	column![
		row![
			text("Changed on two devices").color(colors::AMBER),
			space::horizontal(),
			outline_button(
				"Edit entry",
				Message::SiblingTab(None),
				colors::COBALT,
				colors::TEXT
			),
		]
		.align_y(Center),
		scrollable(tabs).direction(scrollable::Direction::Horizontal(
			scrollable::Scrollbar::default()
		)),
	]
	.spacing(6)
	.into()
}

pub(super) fn version_secret_fields(kind: EntryKind) -> &'static [(&'static str, u8)] {
	use libkeptino::format::field;
	match kind {
		EntryKind::Bitcoin => &[
			("Recovery phrase", field::PASSWORD),
			("Passphrase", field::PIN),
			("Descriptor", field::DESCRIPTOR),
			("Note", field::NOTE),
		],
		EntryKind::Note => &[("Note", field::NOTE)],
		EntryKind::Checklist => &[("Checklist", field::NOTE)],
		_ => &[
			("Password", field::PASSWORD),
			("PIN", field::PIN),
			("Note", field::NOTE),
		],
	}
}

fn read_only_fields<'a>(
	entry: &'a PasswordEntry,
	secrets: &'a BTreeMap<u8, Zeroizing<String>>,
	wrapping: text::Wrapping,
) -> iced::widget::Column<'a, Message> {
	let mut fields = column![].spacing(10);
	for (label, value) in [
		("Name", entry.get_name()),
		("Username", entry.get_username()),
		("URL", entry.get_url()),
		("Tags", entry.get_tags()),
		("Fingerprint", entry.get_fingerprint()),
		("Path", entry.get_derivation_path()),
	] {
		if !value.is_empty() {
			fields = fields.push(labeled_row(label, row![text(value).wrapping(wrapping)]));
		}
	}
	for &(label, id) in version_secret_fields(entry.kind()) {
		let value = secrets.get(&id).map_or("Hidden", |value| value.as_str());
		fields = fields.push(labeled_row(
			label,
			row![text(value).font(Font::MONOSPACE).wrapping(wrapping)],
		));
	}
	fields
}

fn version_fields<'a>(view: &EditorView<'a>, entry: &'a PasswordEntry) -> Element<'a, Message> {
	let fields = read_only_fields(entry, view.version_secrets, text::Wrapping::default());
	let reveal = if view.version_secrets.is_empty() {
		"Reveal secrets"
	} else {
		"Hide secrets"
	};
	let actions = if let Some(name) = view.split_name {
		row![
			styled_text_input("new entry name", name)
				.on_input(Message::SplitName)
				.on_submit(Message::ConfirmSplit),
			outline_button(
				"Keep as a new entry",
				Message::ConfirmSplit,
				colors::CYAN,
				colors::TEXT
			),
			outline_button("Cancel", Message::CancelSplit, colors::COBALT, colors::TEXT),
		]
	} else {
		row![
			outline_button(reveal, Message::SiblingReveal, colors::COBALT, colors::TEXT),
			space::horizontal(),
			outline_button(
				"Keep this version",
				Message::KeepVersion,
				colors::CYAN,
				colors::TEXT
			),
			outline_button(
				"Keep as a new entry",
				Message::SplitVersion,
				colors::COBALT,
				colors::TEXT
			),
		]
	};
	column![
		scrollable(fields).height(Fill),
		actions.spacing(8).align_y(Center)
	]
	.spacing(8)
	.height(Fill)
	.into()
}

/// A panel floating `top` pixels down the editor body. Clicks above it
/// reach the editor; a click beside or below it closes it.
fn popover<'a>(
	top: f32,
	left: f32,
	panel: Element<'a, Message>,
	close: Message,
) -> Element<'a, Message> {
	column![
		space::vertical().height(top),
		stack![
			mouse_area(container(space::horizontal()).width(Fill).height(Fill)).on_press(close),
			container(opaque(panel))
				.padding(Padding {
					top: 0.0,
					right: 16.0,
					bottom: 0.0,
					left,
				})
				.width(Fill),
		]
		.width(Fill)
		.height(Fill),
	]
	.width(Fill)
	.height(Fill)
	.into()
}

/// The results: chips for All, each tag and the weak passwords, then the
/// rows in name order, scrolling when they outgrow the panel.
fn results<'a>(list: &ListView<'a>) -> Element<'a, Message> {
	let mut chip_row = row![].spacing(6);
	for chip in &list.chips {
		chip_row = chip_row.push(chip_button(chip));
	}
	let mut rows = column![].spacing(2);
	if list.rows.is_empty() {
		rows = rows.push(
			container(
				text(if list.finding {
					"No entry matches."
				} else {
					"No entries here."
				})
				.size(14)
				.color(colors::MUTED),
			)
			.padding([10, 10]),
		);
	}
	for (index, row_view) in list.rows.iter().enumerate() {
		rows = rows.push(list_row(
			row_view,
			list.cursor == Some(index),
			list.opened == Some(row_view.name),
		));
	}
	let help = text("↑ ↓ move  |  Enter opens  |  Esc closes")
		.size(12)
		.font(Font::MONOSPACE)
		.color(colors::MUTED);
	container(
		column![
			chip_row.wrap().vertical_spacing(6),
			scrollable(rows.padding(Padding::ZERO.right(12)))
				.id("list")
				.height(Length::Shrink),
			help,
		]
		.spacing(10),
	)
	.padding([10, 12])
	.width(Fill)
	.max_height(LIST_MAX_HEIGHT)
	.style(|_| container::Style {
		background: Some(colors::RAISED.into()),
		border: border::Border {
			color: colors::COBALT,
			width: 1.0,
			radius: RADIUS.into(),
		},
		..Default::default()
	})
	.into()
}

fn chip_button(chip: &Chip) -> Element<'static, Message> {
	let on = chip.on;
	let amber = chip.amber;
	button(text(chip.label.clone()).size(13))
		.padding([4, 10])
		.style(move |_: &Theme, status: button::Status| button::Style {
			background: Some(Background::Color(if on {
				colors::SEGMENT_ON
			} else if matches!(status, button::Status::Hovered) {
				colors::FIELD_HOVER
			} else {
				Color::TRANSPARENT
			})),
			text_color: if amber {
				colors::AMBER
			} else if on {
				colors::TEXT
			} else {
				colors::MUTED
			},
			border: border::Border {
				color: if on { colors::CYAN } else { colors::COBALT },
				width: 1.0,
				radius: PILL_RADIUS.into(),
			},
			..button::Style::default()
		})
		.on_press(Message::FilterChosen(chip.filter.clone()))
		.into()
}

fn list_row<'a>(row_view: &RowView<'a>, cursor: bool, open: bool) -> Element<'a, Message> {
	let initial = row_view
		.name
		.chars()
		.next()
		.map(|c| c.to_uppercase().to_string())
		.unwrap_or_default();
	let tile = container(
		text(initial)
			.size(14)
			.font(Font::MONOSPACE)
			.color(colors::CYAN),
	)
	.width(30)
	.height(30)
	.align_x(Center)
	.align_y(Center)
	.style(|_| container::Style {
		background: Some(colors::FIELD.into()),
		border: border::Border {
			color: colors::COBALT,
			width: 1.0,
			radius: 6.0.into(),
		},
		..Default::default()
	});
	let mut face = row![
		tile,
		container(
			text(row_view.name)
				.size(15)
				.color(colors::TEXT)
				.wrapping(text::Wrapping::None)
		)
		.width(Length::FillPortion(2))
		.clip(true),
		container(
			text(row_subtitle(row_view.username, row_view.kind))
				.size(14)
				.color(colors::MUTED)
				.wrapping(text::Wrapping::None)
		)
		.width(Length::FillPortion(3))
		.clip(true),
	]
	.spacing(12)
	.align_y(Center);
	if row_view.has_siblings {
		face = face.push(text("Changed on two devices").size(12).color(colors::AMBER));
	}
	face = face.push(
		container(
			text(row_view.flag.unwrap_or_default())
				.size(12)
				.font(Font::MONOSPACE)
				.color(colors::AMBER),
		)
		.width(40)
		.align_x(Alignment::End),
	);
	button(face)
		.width(Fill)
		.height(ROW_HEIGHT)
		.padding([0, 8])
		.style(move |_: &Theme, status: button::Status| button::Style {
			background: Some(Background::Color(
				if cursor || matches!(status, button::Status::Hovered) {
					colors::FIELD_HOVER
				} else {
					Color::TRANSPARENT
				},
			)),
			text_color: colors::TEXT,
			border: border::Border {
				color: if cursor {
					colors::CYAN
				} else if open {
					colors::COBALT
				} else {
					Color::TRANSPARENT
				},
				width: 1.0,
				radius: 6.0.into(),
			},
			..button::Style::default()
		})
		.on_press(Message::OpenEntry(row_view.name.to_owned()))
		.into()
}

/// The second column of a list row: the username, or the kind of an entry
/// that has none and is not a login.
pub fn row_subtitle(username: &str, kind: EntryKind) -> &str {
	if username.is_empty() && kind != EntryKind::Login {
		kind.label()
	} else {
		username
	}
}

/// The kinds on offer beside the name (ADR 0076): all four for a new entry,
/// and for a stored entry only its own (ADR 0081): the kind is chosen once,
/// before the entry is first set.
pub fn kind_choices(stored: Option<EntryKind>) -> &'static [EntryKind] {
	match stored {
		None => &[
			EntryKind::Login,
			EntryKind::Bitcoin,
			EntryKind::Note,
			EntryKind::Checklist,
		],
		Some(EntryKind::Login) => &[EntryKind::Login],
		Some(EntryKind::Bitcoin) => &[EntryKind::Bitcoin],
		Some(EntryKind::Note) => &[EntryKind::Note],
		Some(EntryKind::Checklist) => &[EntryKind::Checklist],
		Some(EntryKind::Unknown) => &[],
	}
}

/// The name field with the kinds on offer beside it (ADR 0076, ADR 0081),
/// on one row so the rows under it keep their height.
fn name_row<'a>(view: &EditorView<'a>) -> Element<'a, Message> {
	let entry = view.entry;
	let mut fields = row![
		styled_text_input("name", entry.get_name())
			.on_input(Message::PasswordEntryNameInput)
			.on_submit(Message::FocusNext),
	]
	.spacing(6);
	for &kind in kind_choices(view.stored_kind) {
		let label = match kind {
			EntryKind::Login => "Login",
			EntryKind::Bitcoin => "Bitcoin",
			EntryKind::Note => "Note",
			EntryKind::Checklist => "Checklist",
			EntryKind::Unknown => continue,
		};
		fields = fields.push(pill(
			label,
			entry.kind() == kind,
			Message::EntryKindChosen(kind),
		));
	}
	labeled_row("Name", fields)
}

fn tags_row<'a>(entry: &'a PasswordEntry) -> Element<'a, Message> {
	labeled(
		"Tags",
		styled_text_input("tags, comma separated", entry.get_tags())
			.on_input(Message::PasswordEntryTagsInput)
			.on_submit(Message::FocusNext),
	)
}

/// A field a note or a checklist does not hold, found in one anyway.
pub struct ForeignField {
	pub label: &'static str,
	/// The value, for a field that is not a secret.
	pub shown: Option<String>,
	pub copy: Option<Message>,
}

/// The login fields a note or a checklist carries (ADR 0076). An earlier
/// Keptino shows such an entry as a login and lets its user fill them in;
/// they are listed, never hidden. A password and a PIN are named and can
/// be copied, and are not drawn.
pub fn foreign_fields(entry: &PasswordEntry) -> Vec<ForeignField> {
	if !matches!(entry.kind(), EntryKind::Note | EntryKind::Checklist) {
		return Vec::new();
	}
	let mut fields = Vec::new();
	if !entry.get_username().is_empty() {
		fields.push(ForeignField {
			label: "Username",
			shown: Some(entry.get_username().to_owned()),
			copy: Some(Message::CopyUsername),
		});
	}
	if !entry.get_password().is_empty() {
		fields.push(ForeignField {
			label: "Password",
			shown: None,
			copy: Some(Message::CopyPassword),
		});
	}
	if !entry.get_pin().is_empty() {
		fields.push(ForeignField {
			label: "PIN",
			shown: None,
			copy: Some(Message::CopyPin),
		});
	}
	if !entry.get_url().is_empty() {
		fields.push(ForeignField {
			label: "URL",
			shown: Some(entry.get_url().to_owned()),
			copy: None,
		});
	}
	fields
}

pub const FOREIGN_NOTE: &str = "Also in this entry, filled in by another version of Keptino:";

/// The foreign fields under a note or a checklist, if it has any.
fn foreign_rows<'a>(entry: &PasswordEntry) -> Option<Element<'a, Message>> {
	let fields = foreign_fields(entry);
	if fields.is_empty() {
		return None;
	}
	let mut rows = column![labeled_row(
		"",
		row![text(FOREIGN_NOTE).size(13).color(colors::AMBER)]
	)]
	.spacing(4);
	for field in fields {
		let value = match field.shown {
			Some(value) => text(value).size(14).color(colors::TEXT),
			None => text("stored, not shown").size(14).color(colors::MUTED),
		};
		let mut line =
			row![container(value.wrapping(text::Wrapping::WordOrGlyph)).width(Fill)].spacing(6);
		if let Some(copy) = field.copy {
			line = line.push(icon_button(CLIPBOARD, copy));
		}
		rows = rows.push(labeled_row(field.label, line));
	}
	Some(rows.into())
}

/// A note (ADR 0076): a name, tags and a body. The body is hidden until the
/// eye, as a login's note is, since walking the list shows every entry.
fn note_fields<'a>(view: &EditorView<'a>) -> Element<'a, Message> {
	let revealed = view.revealed.note;
	let body = styled_text_editor("note".into(), view.note).placeholder(if revealed {
		"note"
	} else {
		"hidden, reveal to read or edit"
	});
	let body = note_box(if revealed {
		body.on_action(Message::PasswordEntryNoteAction)
	} else {
		body
	});
	let mut fields = column![
		name_row(view),
		tags_row(view.entry),
		row![
			container(text("Note").size(13).color(colors::MUTED))
				.width(LABEL_WIDTH)
				.align_x(Alignment::End)
				.padding(Padding::ZERO.top(10)),
			body,
			column![
				visibility_button(revealed, Message::ToggleNoteVisibility),
				hint(icon_button(CLIPBOARD, Message::CopyNote), "Copy the note"),
			]
			.spacing(6),
		]
		.spacing(12)
		.height(Fill),
	]
	.spacing(FIELD_SPACING)
	.height(Fill);
	if let Some(foreign) = foreign_rows(view.entry) {
		fields = fields.push(foreign);
	}
	fields.into()
}

const CHECK_SIZE: u32 = 26;

/// What the status and the checklist say once its ticks are in the vault
/// and not yet in the file: a lock, by hand or by the idle timer, discards
/// what is not saved (ADR 0063), ticks included (ADR 0078).
pub const SAVE_BEFORE_LOCKING: &str = "Save before locking to keep these changes.";

/// A count with its thousands grouped: 5,000.
pub fn grouped_count(count: usize) -> String {
	if count < 1000 {
		count.to_string()
	} else {
		format!("{},{:03}", grouped_count(count / 1000), count % 1000)
	}
}

/// What an oversized checklist says of itself (ADR 0078).
pub fn oversized_note() -> String {
	format!(
		"This checklist has more than {} items. It is shown read-only, its first {} items only, and is kept exactly as it is.",
		grouped_count(MAX_ITEMS),
		grouped_count(MAX_ITEMS)
	)
}

/// Whether Clear checked has anything to do: a checked item, in a list
/// that can change.
fn clearable(items: &Checklist) -> bool {
	!items.is_oversized() && items.checked() > 0
}

/// The box before a checklist item: lit, with an x, when checked. Without a
/// message it takes no press.
fn check_box<'a>(done: bool, msg: Option<Message>) -> Element<'a, Message> {
	button(
		text(if done { "x" } else { "" })
			.size(14)
			.font(BOLD)
			.align_x(Center)
			.align_y(Center),
	)
	.width(CHECK_SIZE)
	.height(CHECK_SIZE)
	.padding(0)
	.style(move |_: &Theme, status: button::Status| button::Style {
		background: Some(Background::Color(if done {
			colors::TOGGLE_ON
		} else if matches!(status, button::Status::Hovered) {
			colors::FIELD_HOVER
		} else {
			colors::FIELD
		})),
		text_color: colors::TOGGLE_ON_TEXT,
		border: border::Border {
			color: if done { colors::CYAN } else { colors::COBALT },
			width: 1.0,
			radius: 6.0.into(),
		},
		..button::Style::default()
	})
	.on_press_maybe(msg)
	.into()
}

/// A checklist (ADR 0076): a name, tags and items to tick. Nothing here is
/// hidden: a checklist is read at a glance, and what must stay hidden
/// belongs in a note. Checked items dim and stay where they are.
fn checklist_fields<'a>(view: &EditorView<'a>) -> Element<'a, Message> {
	let items = view.entry.checklist();
	// An oversized checklist is shown, its first items only, and takes no
	// press: no tick, no remove, no Add field (ADR 0078).
	let editable = !items.is_oversized();
	let mut rows = column![].spacing(4);
	if !editable {
		rows = rows
			.push(container(text(oversized_note()).size(14).color(colors::AMBER)).padding([4, 0]));
	}
	if items.is_empty() {
		rows = rows.push(
			container(
				text("No items yet. Type one below and press Enter.")
					.size(14)
					.color(colors::MUTED),
			)
			.padding([8, 0]),
		);
	}
	for (index, item) in items.items().iter().enumerate() {
		let label: Element<'a, Message> = rich_text![
			span(item.text.to_string())
				.strikethrough(item.done)
				.color(if item.done {
					colors::MUTED
				} else {
					colors::TEXT
				})
		]
		.size(15)
		.wrapping(text::Wrapping::WordOrGlyph)
		.on_link_click(|_: ()| Message::None)
		.into();
		let mut line = row![
			check_box(
				item.done,
				editable.then_some(Message::ChecklistToggle(index))
			),
			container(label).width(Fill),
		]
		.spacing(10)
		.align_y(Center);
		if editable {
			line = line.push(hint(
				outline_glyph_button("×", false, Message::ChecklistRemove(index)),
				"Remove this item",
			));
		}
		rows = rows.push(line);
	}
	let count = if items.is_empty() {
		String::new()
	} else {
		format!("{} of {}", items.checked(), items.len())
	};
	let mut fields = column![
		name_row(view),
		tags_row(view.entry),
		row![
			container(
				column![
					text("Items").size(13).color(colors::MUTED),
					text(count)
						.size(12)
						.font(Font::MONOSPACE)
						.color(colors::MUTED),
				]
				.spacing(4)
				.align_x(Alignment::End)
			)
			.width(LABEL_WIDTH)
			.align_x(Alignment::End)
			.padding(Padding::ZERO.top(4)),
			scrollable(rows.padding(Padding::ZERO.right(12)))
				.width(Fill)
				.height(Fill),
		]
		.spacing(12)
		.height(Fill),
	]
	.spacing(FIELD_SPACING)
	.height(Fill);
	if editable {
		// The input alone would run pasted lines together; wrapped, a paste
		// of several lines reaches the screen whole and becomes items.
		fields = fields.push(labeled_row(
			"Add",
			row![paste_lines(
				styled_text_input("add an item, Enter to add", view.checklist_add)
					.id("checklist-add")
					.on_input(|value| Message::ChecklistAddInput(Zeroizing::new(value)))
					.on_submit(Message::ChecklistAdd),
				Message::ChecklistPaste,
			)],
		));
	}
	// Ticks on a stored checklist are in the vault at once and in the file
	// only after Save; a lock in between discards them.
	if view.is_stored && view.unsaved.is_some() {
		fields = fields.push(labeled_row(
			"",
			row![text(SAVE_BEFORE_LOCKING).size(13).color(colors::AMBER)],
		));
	}
	if let Some(foreign) = foreign_rows(view.entry) {
		fields = fields.push(foreign);
	}
	fields.into()
}

pub const LATER_VERSION_NOTE: &str = "A later version of Keptino wrote this entry. This version shows its name and tags, keeps it exactly as it is, and cannot open or change it. Delete removes it.";

/// An entry of a kind this build does not know (ADR 0074): its name, tags
/// and kind, read-only, and why.
fn unknown_fields<'a>(view: &EditorView<'a>) -> Element<'a, Message> {
	let entry = view.entry;
	column![
		labeled("Name", styled_text_input("name", entry.get_name())),
		labeled("Tags", styled_text_input("", entry.get_tags())),
		labeled_row(
			"Kind",
			row![
				text(entry.kind_text())
					.size(15)
					.font(Font::MONOSPACE)
					.color(colors::TEXT)
			]
		),
		labeled_row(
			"",
			row![
				text(LATER_VERSION_NOTE)
					.size(14)
					.color(colors::AMBER)
					.width(Fill)
			]
		),
	]
	.spacing(FIELD_SPACING)
	.height(Fill)
	.into()
}

/// A line under a field: what the core's check found.
fn check_line<'a>(line: String, ok: bool) -> Element<'a, Message> {
	container(
		text(line)
			.size(13)
			.color(if ok { colors::MUTED } else { colors::AMBER }),
	)
	.padding(Padding::ZERO.left(LABEL_WIDTH as f32 + 12.0))
	.into()
}

/// What the recovery phrase check says, for a revealed phrase.
fn phrase_check(phrase: &str) -> Option<(String, bool)> {
	if phrase.trim().is_empty() {
		return None;
	}
	let words = phrase.split_whitespace().count();
	Some(match bitcoin::check_phrase(phrase) {
		Ok(()) => (format!("{words} words, checksum correct"), true),
		Err(err) => (health::BitcoinProblem::Phrase(err).to_string(), false),
	})
}

/// What the descriptor checks say, for a revealed descriptor.
fn descriptor_check(descriptor: &str) -> Option<(String, bool)> {
	if descriptor.trim().is_empty() {
		return None;
	}
	let mut problems = Vec::new();
	if let Err(err) = bitcoin::check_descriptor(descriptor) {
		problems.push(health::BitcoinProblem::Descriptor(err).to_string());
	}
	if bitcoin::descriptor_has_private_key(descriptor) {
		problems.push(health::BitcoinProblem::PrivateKey.to_string());
	}
	Some(if problems.is_empty() {
		("checksum correct".into(), true)
	} else {
		(problems.join("; "), false)
	})
}

/// The revealed recovery phrase as a numbered grid, four words a row, for
/// writing down.
fn phrase_grid<'a>(phrase: &str) -> Element<'a, Message> {
	let (shown, hidden) = grid_words(phrase);
	let mut grid = column![].spacing(2);
	for (r, chunk) in shown.chunks(4).enumerate() {
		let mut line = row![].spacing(12);
		for (c, word) in chunk.iter().enumerate() {
			line = line.push(
				text(format!("{:>2}. {word}", r * 4 + c + 1))
					.size(14)
					.font(Font::MONOSPACE)
					.color(colors::TEXT)
					.width(150),
			);
		}
		grid = grid.push(line);
	}
	if hidden > 0 {
		grid = grid.push(
			text(format!("{hidden} more words not shown"))
				.size(13)
				.color(colors::AMBER),
		);
	}
	container(grid)
		.padding(Padding::ZERO.left(LABEL_WIDTH as f32 + 12.0))
		.into()
}

/// The most words the numbered grid shows: a 24-word recovery phrase.
const GRID_WORDS: usize = 24;

/// The words the grid shows and how many more there are. No more than the
/// longest recovery phrase: Set entry keeps whatever was typed, and a long
/// field must not build a widget per word.
fn grid_words(phrase: &str) -> (Vec<&str>, usize) {
	let mut words = phrase.split_whitespace();
	let shown = words.by_ref().take(GRID_WORDS).collect();
	(shown, words.count())
}

/// The word picker: letters in, matching BIP39 words out as buttons.
fn word_picker<'a>(prefix: &'a str) -> Element<'a, Message> {
	let mut suggestions = row![].spacing(6);
	if !prefix.is_empty() {
		let words = bitcoin::words_with_prefix(prefix);
		for word in words.iter().take(8) {
			suggestions = suggestions.push(pill(word, false, Message::WordPicked(word)));
		}
		if words.is_empty() {
			suggestions = suggestions.push(text("no BIP39 word").size(13).color(colors::AMBER));
		} else if words.len() > 8 {
			suggestions = suggestions.push(
				text(format!("+{}", words.len() - 8))
					.size(13)
					.color(colors::MUTED),
			);
		}
	}
	column![
		labeled_row(
			"Next word",
			row![
				styled_text_input("first letters, Enter to add", prefix)
					.font(Font::MONOSPACE)
					.on_input(|value| Message::WordPickerInput(Zeroizing::new(value)))
					.on_submit(Message::WordPickerSubmit),
				keypad_button(Target::WordPrefix),
				hint(
					icon_button(BACKSPACE, Message::RemoveLastWord),
					"Remove last word"
				),
			]
			.spacing(6)
		),
		container(suggestions).padding(Padding::ZERO.left(LABEL_WIDTH as f32 + 12.0)),
	]
	.spacing(6)
	.into()
}

/// The caveat every generated recovery phrase carries (ADR 0070).
pub const GENERATED_CAVEAT: &str = "This device makes the recovery phrase. Generate it on your hardware wallet if you want it to originate there.";

/// Where a generated phrase goes when the entry already holds a backup.
pub const GENERATED_ELSEWHERE: &str = "This entry already holds a backup. A new recovery phrase is another wallet, so it goes into a new entry.";

/// The Generate strip under the recovery phrase: the caveat, then one
/// button per length.
fn phrase_generator<'a>(holds_backup: bool) -> Element<'a, Message> {
	let mut lines = column![text(GENERATED_CAVEAT).size(13).color(colors::MUTED)].spacing(6);
	if holds_backup {
		lines = lines.push(text(GENERATED_ELSEWHERE).size(13).color(colors::AMBER));
	}
	let mut lengths = row![].spacing(6);
	for words in bitcoin::GENERATED_LENGTHS {
		lengths = lengths.push(pill(
			if words == 12 { "12 words" } else { "24 words" },
			false,
			Message::GeneratePhrase(words),
		));
	}
	container(lines.push(lengths))
		.padding(Padding::ZERO.left(LABEL_WIDTH as f32 + 12.0))
		.into()
}

/// A hidden secret's input: editable only while revealed.
fn secret_input<'a>(
	placeholder: &'a str,
	value: &str,
	revealed: bool,
	on_input: fn(Zeroizing<String>) -> Message,
) -> TextInput<'a, Message> {
	styled_text_input(
		if revealed {
			placeholder
		} else {
			"hidden, reveal to edit"
		},
		value,
	)
	.font(Font::MONOSPACE)
	.on_input_maybe(revealed.then_some(move |value| on_input(Zeroizing::new(value))))
	.on_submit(Message::FocusNext)
}

/// The fields of a Bitcoin entry (ADR 0055). No secret here has a Copy
/// button; the revealed recovery phrase is shown as a numbered grid.
fn bitcoin_fields<'a>(view: &EditorView<'a>) -> Element<'a, Message> {
	let entry = view.entry;
	let revealed = view.revealed;
	let empty = || Zeroizing::new(String::new());
	let phrase = if revealed.password {
		entry.get_password()
	} else {
		empty()
	};
	let passphrase = if revealed.pin {
		entry.get_pin()
	} else {
		empty()
	};
	let descriptor = if revealed.descriptor {
		entry.get_descriptor()
	} else {
		empty()
	};

	let mut fields = column![
		name_row(view),
		labeled_row(
			"Recovery phrase",
			row![
				no_copy(secret_input(
					"12 to 24 words",
					&phrase,
					revealed.password,
					Message::PasswordEntryPasswordInput
				)),
				hint(
					toggle_icon_button(
						DIE,
						view.phrase_generator.is_some(),
						Message::TogglePhraseGenerator
					),
					"Generate a recovery phrase"
				),
				keypad_button(Target::EntryPassword),
				visibility_button(revealed.password, Message::TogglePasswordVisibility),
			]
			.spacing(6)
		),
	]
	.spacing(FIELD_SPACING);
	if let Some(holds_backup) = view.phrase_generator {
		fields = fields.push(phrase_generator(holds_backup));
	}
	if revealed.password {
		if let Some((line, ok)) = phrase_check(&phrase) {
			fields = fields.push(check_line(line, ok));
		}
		if !phrase.trim().is_empty() {
			fields = fields.push(phrase_grid(&phrase));
		}
		fields = fields.push(word_picker(view.word_prefix));
	}
	fields = fields.push(labeled_row(
		"BIP39 passphrase",
		row![
			no_copy(secret_input(
				"optional",
				&passphrase,
				revealed.pin,
				Message::PasswordEntryPinInput
			)),
			keypad_button(Target::EntryPin),
			visibility_button(revealed.pin, Message::TogglePinVisibility),
		]
		.spacing(6),
	));
	fields = fields.push(labeled_row(
		"Descriptor",
		row![
			no_copy(secret_input(
				"wpkh(...)#checksum",
				&descriptor,
				revealed.descriptor,
				Message::BitcoinDescriptorInput
			)),
			visibility_button(revealed.descriptor, Message::ToggleDescriptorVisibility),
		]
		.spacing(6),
	));
	if revealed.descriptor
		&& let Some((line, ok)) = descriptor_check(&descriptor)
	{
		fields = fields.push(check_line(line, ok));
	}
	let fingerprint = entry.get_fingerprint();
	fields = fields.push(labeled(
		"Fingerprint",
		styled_text_input("8 hex digits", fingerprint)
			.font(Font::MONOSPACE)
			.on_input(Message::BitcoinFingerprintInput)
			.on_submit(Message::FocusNext),
	));
	if !fingerprint.is_empty() && !bitcoin::check_fingerprint(fingerprint) {
		fields = fields.push(check_line(
			health::BitcoinProblem::Fingerprint.to_string(),
			false,
		));
	}
	let path = entry.get_derivation_path();
	fields = fields.push(labeled(
		"Derivation path",
		styled_text_input("m/84'/0'/0'", path)
			.font(Font::MONOSPACE)
			.on_input(Message::BitcoinPathInput)
			.on_submit(Message::FocusNext),
	));
	if !path.is_empty() && !bitcoin::check_derivation_path(path) {
		fields = fields.push(check_line(
			health::BitcoinProblem::DerivationPath.to_string(),
			false,
		));
	}
	fields = fields.push(labeled(
		"Tags",
		styled_text_input("tags, comma separated", entry.get_tags())
			.on_input(Message::PasswordEntryTagsInput)
			.on_submit(Message::FocusNext),
	));
	let notes = styled_text_editor("note".into(), view.note)
		.height(140.0 - note_box::PADDING.top - note_box::PADDING.bottom)
		.placeholder(if revealed.note {
			"wallet notes"
		} else {
			"hidden, reveal to edit"
		});
	let notes = note_box(if revealed.note {
		notes.on_action(Message::PasswordEntryNoteAction)
	} else {
		notes
	});
	fields = fields.push(
		row![
			container(text("Wallet notes").size(13).color(colors::MUTED))
				.width(LABEL_WIDTH)
				.align_x(Alignment::End)
				.padding(Padding::ZERO.top(10)),
			notes,
			visibility_button(revealed.note, Message::ToggleNoteVisibility),
		]
		.spacing(12),
	);
	// The scrollbar gets a lane of its own, clear of the icons.
	scrollable(fields.padding(Padding::ZERO.right(12)))
		.height(Fill)
		.into()
}

fn entry_fields<'a>(view: &EditorView<'a>) -> Element<'a, Message> {
	match view.entry.kind() {
		EntryKind::Login => {}
		EntryKind::Bitcoin => return bitcoin_fields(view),
		EntryKind::Note => return note_fields(view),
		EntryKind::Checklist => return checklist_fields(view),
		EntryKind::Unknown => return unknown_fields(view),
	}
	let entry = view.entry;
	let revealed = view.revealed;
	let password = if revealed.password {
		entry.get_password()
	} else {
		Zeroizing::new(String::new())
	};
	let password_input = styled_text_input(
		if revealed.password {
			"password"
		} else {
			"hidden, reveal to edit"
		},
		&password,
	)
	.font(Font::MONOSPACE)
	.on_input_maybe(
		revealed
			.password
			.then_some(|value| Message::PasswordEntryPasswordInput(Zeroizing::new(value))),
	)
	.on_submit(Message::FocusNext);
	let pin = if revealed.pin {
		entry.get_pin()
	} else {
		Zeroizing::new(String::new())
	};
	let pin_input = styled_text_input(
		if revealed.pin {
			"PIN"
		} else {
			"hidden, reveal to edit"
		},
		&pin,
	)
	.font(Font::MONOSPACE)
	.on_input_maybe(
		revealed
			.pin
			.then_some(|value| Message::PasswordEntryPinInput(Zeroizing::new(value))),
	)
	.on_submit(Message::FocusNext);
	// The hidden state holds empty Content in the revealed editor's place.
	// Only the revealed editor accepts input.
	let note_editor = styled_text_editor("note".into(), view.note).placeholder(if revealed.note {
		"note"
	} else {
		"hidden, reveal to edit"
	});
	let note_editor = note_box(if revealed.note {
		note_editor.on_action(Message::PasswordEntryNoteAction)
	} else {
		note_editor
	});

	column![
		name_row(view),
		labeled_row(
			"Username",
			row![
				styled_text_input("username", entry.get_username())
					.on_input(Message::PasswordEntryUsernameInput)
					.on_submit(Message::FocusNext),
				icon_button(CLIPBOARD, Message::CopyUsername),
			]
			.spacing(6)
		),
		labeled_row(
			"Password",
			row![
				timed_copy(password_input),
				// One column per kind of icon, right-aligned across the rows:
				// generator, keypad, visibility, clipboard.
				hint(
					toggle_icon_button(DIE, view.generator.is_some(), Message::ToggleGenerator),
					"Generate a password"
				),
				keypad_button(Target::EntryPassword),
				visibility_button(revealed.password, Message::TogglePasswordVisibility),
				icon_button(CLIPBOARD, Message::CopyPassword),
			]
			.spacing(6)
		),
		labeled_row(
			"PIN",
			row![
				timed_copy(pin_input),
				keypad_button(Target::EntryPin),
				visibility_button(revealed.pin, Message::TogglePinVisibility),
				icon_button(CLIPBOARD, Message::CopyPin),
			]
			.spacing(6)
		),
		labeled(
			"URL",
			styled_text_input("url", entry.get_url())
				.on_input(Message::PasswordEntryUrlInput)
				.on_submit(Message::FocusNext)
		),
		tags_row(entry),
		row![
			container(text("Note").size(13).color(colors::MUTED))
				.width(LABEL_WIDTH)
				.align_x(Alignment::End)
				.padding(Padding::ZERO.top(10)),
			note_editor,
			visibility_button(revealed.note, Message::ToggleNoteVisibility),
		]
		.spacing(12)
		.height(Fill),
	]
	.spacing(FIELD_SPACING)
	.height(Fill)
	.into()
}

/// New and Delete on the left; on the right what is not set or saved,
/// Revert, Set entry and Save. Every button in the row looks alike; the
/// amber note carries the state.
pub(super) fn action_row<'a>(view: &EditorView<'a>) -> Element<'a, Message> {
	let marker = if view.draft {
		"Entry edited, not set".to_owned()
	} else {
		view.unsaved.clone().unwrap_or_default()
	};
	let rename = outline_button_maybe(
		"Rename",
		(view.is_stored && view.entry.kind() != EntryKind::Unknown)
			.then_some(Message::PasswordEntryRename),
		colors::COBALT,
		colors::TEXT,
	);
	if view.version_selected.is_some() {
		return row![
			rename,
			space::horizontal(),
			text(marker).size(13).color(colors::AMBER),
			outline_button("Save", Message::Save, colors::COBALT, colors::TEXT),
		]
		.spacing(10)
		.align_y(Center)
		.into();
	}
	let mut left = row![
		outline_button(
			"New",
			Message::PasswordEntryNew,
			colors::COBALT,
			colors::TEXT
		),
		outline_button_maybe(
			"Delete",
			// The stored entry as it is, not one with edits pending.
			(view.is_stored && !view.draft).then_some(Message::PasswordEntryDelete),
			colors::COBALT,
			colors::TEXT
		),
		rename,
		outline_button_maybe(
			"History",
			view.history_available
				.then_some(Message::History(HistoryMessage::OpenEntry)),
			colors::COBALT,
			colors::TEXT,
		),
	]
	.spacing(10)
	.align_y(Center);
	let kind = view.entry.kind();
	if kind == EntryKind::Bitcoin {
		left = left.push(hint(
			outline_button(
				"Inspect",
				Message::ShowInspect,
				colors::COBALT,
				colors::TEXT,
			),
			"Derive the fingerprint and receive addresses",
		));
	}
	if kind == EntryKind::Checklist {
		left = left.push(hint(
			outline_button_maybe(
				"Clear checked",
				clearable(&view.entry.checklist()).then_some(Message::ChecklistClearChecked),
				colors::COBALT,
				colors::TEXT,
			),
			"Remove the checked items",
		));
	}
	row![
		left,
		space::horizontal(),
		text(marker).size(13).color(colors::AMBER),
		outline_button_maybe(
			"Revert",
			view.draft.then_some(Message::PasswordEntryRevert),
			colors::COBALT,
			colors::TEXT
		),
		outline_button_maybe(
			"Set entry",
			(kind != EntryKind::Unknown).then_some(Message::PasswordEntrySet),
			colors::COBALT,
			colors::TEXT
		),
		outline_button("Save", Message::Save, colors::COBALT, colors::TEXT),
	]
	.spacing(10)
	.align_y(Center)
	.into()
}

/// A one-glyph outlined button, lit while what it opens is open.
fn outline_glyph_button<'a>(glyph: &'a str, on: bool, msg: Message) -> Element<'a, Message> {
	button(text(glyph).size(18).align_x(Center).align_y(Center))
		.width(ICON_BUTTON_SIZE)
		.height(ICON_BUTTON_SIZE)
		.style(move |theme: &Theme, status: button::Status| {
			let mut style = outline_style(colors::COBALT, colors::TEXT)(theme, status);
			if on {
				style.background = Some(Background::Color(colors::TOGGLE_ON));
				style.border.color = colors::CYAN;
			}
			style
		})
		.on_press(msg)
		.into()
}

/// A field with its label to the left.
fn labeled<'a>(label: &'a str, field: TextInput<'a, Message>) -> Element<'a, Message> {
	labeled_row(label, row![field])
}

fn labeled_row<'a>(label: &'a str, field: iced::widget::Row<'a, Message>) -> Element<'a, Message> {
	row![
		container(text(label).size(13).color(colors::MUTED))
			.width(LABEL_WIDTH)
			.align_x(Alignment::End),
		field.align_y(Center).width(Fill),
	]
	.spacing(12)
	.align_y(Center)
	.into()
}

/// The generator panel under the password field: a masked preview with
/// reveal and redraw, its strength, characters or words, how many, which
/// classes, and the button that puts the preview into the field.
fn generator_panel<'a>(view: &GeneratorView<'a>) -> Element<'a, Message> {
	let choice = view.choice;
	// The revealed preview is drawn from the borrowed secret, never copied
	// into a plain String that outlives its wiped buffer.
	let shown = match view.preview {
		Some(secret) if view.revealed => text(secret),
		Some(secret) => text("•".repeat(secret.chars().count())),
		None => text("Choose a class and a length in range."),
	};
	let preview = row![
		container(
			shown
				.size(15)
				.font(Font::MONOSPACE)
				.color(if view.preview.is_some() {
					colors::TEXT
				} else {
					colors::MUTED
				})
				.wrapping(text::Wrapping::None)
		)
		.width(Fill)
		.clip(true)
		.padding([9, 12])
		.style(|_| container::Style {
			background: Some(colors::FIELD.into()),
			border: border::Border {
				color: colors::COBALT,
				width: 1.0,
				radius: RADIUS.into(),
			},
			..Default::default()
		}),
		visibility_button(view.revealed, Message::TogglePreviewVisibility),
		hint(
			icon_button(REFRESH, Message::GeneratePassword),
			"Draw another"
		),
	]
	.spacing(6)
	.align_y(Center);

	let bits = generator::whole_bits(&choice.kind());
	let strong = bits >= health::WEAK_BITS;
	let meter_color = if strong { colors::GREEN } else { colors::AMBER };
	let meter = row![
		progress_bar(0.0..=METER_FULL_BITS, bits as f32)
			.length(Fill)
			.girth(4)
			.style(move |_| progress_bar::Style {
				background: Background::Color(colors::METER_TRACK),
				bar: Background::Color(meter_color),
				border: border::Border {
					radius: 2.0.into(),
					..Default::default()
				},
			}),
		text(format!("{bits} bits"))
			.size(13)
			.font(Font::MONOSPACE)
			.color(meter_color),
	]
	.spacing(10)
	.align_y(Center);

	let kind = row![
		segment("Characters", !choice.words),
		segment("Words", choice.words),
	];
	let count = row![
		stepper_button("−", "Fewer", Message::GeneratorCountStep(-1)),
		text_input("", &choice.count)
			.on_input(Message::GeneratorCountInput)
			.width(40)
			.size(14)
			.font(Font::MONOSPACE)
			.align_x(Center)
			.padding([5, 2])
			.style(|_: &Theme, _| text_input::Style {
				background: Background::Color(Color::TRANSPARENT),
				border: border::Border::default(),
				icon: colors::TEXT,
				placeholder: colors::PLACEHOLDER,
				value: colors::TEXT,
				selection: colors::SELECTION,
			}),
		stepper_button("+", "More", Message::GeneratorCountStep(1)),
	]
	.align_y(Center);
	let count = container(count).style(|_| container::Style {
		border: border::Border {
			color: colors::COBALT,
			width: 1.0,
			radius: 6.0.into(),
		},
		..Default::default()
	});
	let mut settings = row![kind, count].spacing(12).align_y(Center);
	if !choice.words {
		let c = choice.classes;
		let mut pills = row![].spacing(4);
		for (label, on, bit) in [
			("A-Z", c.upper, 1u8),
			("a-z", c.lower, 2),
			("0-9", c.digits, 4),
			("#%&", c.symbols, 8),
		] {
			pills = pills.push(pill(label, on, Message::GeneratorClassToggled(bit)));
		}
		settings = settings.push(pills);
	}
	let actions = row![
		space::horizontal(),
		outline_button(
			"Close",
			Message::ToggleGenerator,
			colors::COBALT,
			colors::TEXT
		),
		outline_button_maybe(
			"Use this password",
			view.preview.is_some().then_some(Message::UseGenerated),
			colors::CYAN,
			colors::TEXT
		),
	]
	.spacing(10)
	.align_y(Center);

	container(column![preview, meter, settings, actions].spacing(10))
		.padding([10, 12])
		.width(Fill)
		.style(|_| container::Style {
			background: Some(colors::RAISED.into()),
			border: border::Border {
				color: colors::COBALT,
				width: 1.0,
				radius: RADIUS.into(),
			},
			..Default::default()
		})
		.into()
}

fn segment<'a>(label: &'a str, on: bool) -> Element<'a, Message> {
	button(text(label).size(13).font(BOLD))
		.padding([6, 12])
		.style(move |_: &Theme, status: button::Status| button::Style {
			background: Some(Background::Color(if on {
				colors::SEGMENT_ON
			} else if matches!(status, button::Status::Hovered) {
				colors::FIELD_HOVER
			} else {
				Color::TRANSPARENT
			})),
			text_color: if on { colors::TEXT } else { colors::MUTED },
			border: border::Border {
				color: colors::COBALT,
				width: 1.0,
				radius: 6.0.into(),
			},
			..button::Style::default()
		})
		.on_press_maybe((!on).then_some(Message::GeneratorKindToggled))
		.into()
}

fn stepper_button<'a>(label: &'a str, _hint: &'a str, msg: Message) -> Element<'a, Message> {
	button(text(label).size(15).align_x(Center))
		.width(26)
		.padding([4, 0])
		.style(|_: &Theme, status: button::Status| button::Style {
			background: Some(Background::Color(match status {
				button::Status::Hovered => colors::FIELD_HOVER,
				_ => Color::TRANSPARENT,
			})),
			text_color: colors::TEXT,
			..button::Style::default()
		})
		.on_press(msg)
		.into()
}

fn pill<'a>(label: &'a str, on: bool, msg: Message) -> Element<'a, Message> {
	button(text(label).size(13).font(Font::MONOSPACE))
		.padding([5, 10])
		.style(move |_: &Theme, status: button::Status| button::Style {
			background: Some(Background::Color(if on {
				colors::TOGGLE_ON
			} else if matches!(status, button::Status::Hovered) {
				colors::FIELD_HOVER
			} else {
				Color::TRANSPARENT
			})),
			text_color: if on {
				colors::TOGGLE_ON_TEXT
			} else {
				colors::MUTED
			},
			border: border::Border {
				color: if on { colors::CYAN } else { colors::TOGGLE_OFF },
				width: 1.0,
				radius: PILL_RADIUS.into(),
			},
			..button::Style::default()
		})
		.on_press(msg)
		.into()
}

/// The keys screen in place of the editor: the enrolled security keys,
/// the actions on them, and the way back.
pub fn keys_screen<'a>(keys: &'a KeysScreen, status: &'a str) -> Element<'a, Message> {
	// One screen for everything that rekeys the vault (ADR 0061): the master
	// password first, because every change here checks it, then the
	// strength, then the security keys.
	let mut body = column![
		text("Password and keys")
			.size(22)
			.font(BOLD)
			.color(colors::TEXT)
	]
	.spacing(10);
	body = body.push(section_heading("Master password"));
	body = body.push(
		text("Every change on this screen checks the current master password first, then saves the vault. Other devices need a new password at their next unlock; copies saved before keep the old one.")
			.size(14)
			.color(colors::MUTED),
	);
	body = body.push(secret_row(
		Target::KeysPassword,
		styled_text_input("current master password", &keys.password)
			.secure(true)
			.font(Font::MONOSPACE)
			.on_input(|value| Message::KeysPasswordInput(Zeroizing::new(value))),
	));
	if keys.needs_confirm {
		body = body.push(secret_row(
			Target::KeysConfirm,
			styled_text_input("current master password again", &keys.confirm)
				.secure(true)
				.font(Font::MONOSPACE)
				.on_input(|value| Message::KeysConfirmInput(Zeroizing::new(value))),
		));
	}
	// With keys enrolled, every change asks one of them, so its PIN goes
	// with the password; without, it is only for enrolling the first key.
	if !keys.slots.is_empty() {
		body = body.push(pin_row(keys));
	}
	body = body.push(secret_row(
		Target::KeysNewPassword,
		styled_text_input("new master password", &keys.new_password)
			.secure(true)
			.font(Font::MONOSPACE)
			.on_input(|value| Message::KeysNewPasswordInput(Zeroizing::new(value))),
	));
	body = body.push(secret_row(
		Target::KeysNewConfirm,
		styled_text_input("the new password again", &keys.new_confirm)
			.secure(true)
			.font(Font::MONOSPACE)
			.on_input(|value| Message::KeysNewConfirmInput(Zeroizing::new(value))),
	));
	body = body.push(row![outline_button(
		"Change password",
		Message::ChangePassword,
		colors::COBALT,
		colors::TEXT
	)]);

	body = body.push(section_heading("Protection strength"));
	body = body.push(
		text(format!(
			"Now {} MiB and {} {}. Changing it rekeys the vault with the current password; copies saved before keep the old strength.",
			keys.current.mib(),
			keys.current.t_cost,
			if keys.current.t_cost == 1 { "pass" } else { "passes" }
		))
		.size(14)
		.color(colors::MUTED),
	);
	body = body.push(strength_fields(&keys.strength));
	body = body.push(row![outline_button(
		"Change strength",
		Message::ChangeStrength,
		colors::COBALT,
		colors::TEXT
	)]);

	body = body.push(section_heading("Security keys"));
	if keys.slots.is_empty() {
		body = body.push(
			text("This vault is protected by its master password and this machine's pepper alone.")
				.size(15)
				.color(colors::TEXT),
		);
		body = body.push(
			text("Protecting it with a security key rekeys the vault: every device then needs the password, the pepper and an enrolled key. If every enrolled key is lost while the vault is locked, the vault cannot be opened.")
				.size(14)
				.color(colors::MUTED),
		);
	} else {
		body = body.push(
			text("Use any enrolled key to unlock this vault on Linux or Android.")
				.size(14)
				.color(colors::MUTED),
		);
	}
	for (index, slot) in keys.slots.iter().enumerate() {
		let mode = match slot.uv_mode {
			UvMode::Verified => "PIN or fingerprint",
			UvMode::TouchOnly => "touch only",
		};
		let id: String = slot
			.cred_id
			.iter()
			.take(4)
			.map(|b| format!("{b:02x}"))
			.collect();
		let remove = if keys.confirm_remove == Some(index) {
			row![
				outline_button(
					"Remove, rekeying",
					Message::ConfirmRemoveKey,
					colors::ROSE_LINE,
					colors::ROSE
				),
				outline_button(
					"Keep",
					Message::CancelRemoveKey,
					colors::COBALT,
					colors::TEXT
				),
			]
			.spacing(8)
		} else {
			row![outline_button(
				"Remove",
				Message::RemoveKey(index),
				colors::ROSE_LINE,
				colors::ROSE
			)]
		};
		body = body.push(
			container(
				row![
					text(format!("Key {}", index + 1))
						.size(15)
						.font(BOLD)
						.color(colors::TEXT),
					text(mode).size(14).color(colors::MUTED),
					text(format!("{id}…"))
						.size(13)
						.font(Font::MONOSPACE)
						.color(colors::MUTED),
					space::horizontal(),
					remove
				]
				.align_y(Center)
				.spacing(14)
				.padding([8, 12]),
			)
			.style(|_| container::Style {
				background: Some(colors::RAISED.into()),
				border: border::Border {
					color: colors::COBALT,
					width: 1.0,
					radius: RADIUS.into(),
				},
				..Default::default()
			}),
		);
	}
	if keys.slots.is_empty() {
		body = body.push(pin_row(keys));
	}
	body = body.push(
		checkbox(keys.touch_only)
			.label("Enroll touch-only (no PIN asked at unlock)")
			.text_size(14)
			.on_toggle(|_| Message::KeysToggleTouchOnly),
	);
	body = body.push(row![if keys.slots.is_empty() {
		filled_button("Protect with a security key", Message::ProtectVault)
	} else {
		filled_button("Add a key", Message::AddKey)
	}]);
	let button_bar = row![
		outline_button("Back", Message::HideKeys, colors::COBALT, colors::TEXT),
		space::horizontal(),
	]
	.spacing(10)
	.padding([12, 16])
	.align_y(Center);
	let body = container(scrollable(body.padding(Padding::ZERO.right(12))).height(Fill))
		.padding([16, 16])
		.width(Fill)
		.height(Fill);
	column![title_bar(None), body, button_bar, status_line(status, &[])].into()
}

/// A section's heading on the keys screen, with room above it.
fn section_heading<'a>(title: &'a str) -> Element<'a, Message> {
	container(text(title).size(18).font(BOLD).color(colors::TEXT))
		.padding(Padding::ZERO.top(8))
		.into()
}

/// The security key PIN: what any key ceremony on this screen asks for.
fn pin_row(keys: &KeysScreen) -> Element<'_, Message> {
	secret_row(
		Target::KeysPin,
		styled_text_input("security key PIN, if the key has one", &keys.pin)
			.secure(true)
			.font(Font::MONOSPACE)
			.on_input(|value| Message::KeysPinInput(Zeroizing::new(value))),
	)
}

/// The account a view was derived for, in words.
fn account_words(inspect: &Inspect) -> String {
	let account = inspect.view.account;
	format!(
		"{}, {}, account {}",
		match account.script {
			Script::NativeSegwit => "native SegWit (BIP84)",
			Script::Taproot => "Taproot (BIP86)",
		},
		match account.network {
			Network::Mainnet => "mainnet",
			Network::Testnet => "testnet",
		},
		account.index
	)
}

/// The path as wallets usually print it, with `'` for hardened steps.
fn ticked(path: &str) -> String {
	path.replace('h', "'")
}

/// An address in blocks of four characters, for comparing by eye.
pub fn grouped(address: &str) -> String {
	address
		.as_bytes()
		.chunks(4)
		.map(|block| String::from_utf8_lossy(block).into_owned())
		.collect::<Vec<_>>()
		.join(" ")
}

/// What Inspect says about the stored fingerprint, and whether it is a
/// warning. Nothing when the entry stores none.
fn fingerprint_note(stored: &StoredFingerprint) -> Option<(String, bool)> {
	match stored {
		StoredFingerprint::Empty => None,
		StoredFingerprint::Match => Some(("matches the entry".into(), false)),
		StoredFingerprint::Differs(other) => Some((format!("the entry stores {other}"), true)),
	}
}

/// What Inspect says about the stored descriptor, and whether it is a
/// warning. Nothing when the entry stores none.
fn descriptor_note(stored: Option<DescriptorMatch>) -> Option<(&'static str, bool)> {
	Some(match stored? {
		DescriptorMatch::Match => ("matches the entry's descriptor", false),
		DescriptorMatch::Mismatch => (
			"the entry's descriptor is for another wallet: its fingerprint or account key differs",
			true,
		),
		DescriptorMatch::OtherAccount => (
			"the entry's descriptor is for another script or account path",
			true,
		),
		DescriptorMatch::Unsupported => (
			"the entry's descriptor cannot be compared here: only single-key wpkh and tr descriptors with a key origin are read",
			false,
		),
	})
}

const INSPECT_PROOF: &str = "Compare these with the addresses your hardware wallet shows on its own screen. That check proves the backup. A match with the entry's own fields below only shows the entry agrees with itself.";

const INSPECT_ZPUB: &str = "A wallet that shows a zpub or vpub has this key under another prefix.";

/// One thing the Inspect screen shows, top to bottom.
pub enum InspectItem {
	Heading(&'static str),
	/// A labeled value, and the button after it if it has one.
	Value {
		label: &'static str,
		value: String,
		monospace: bool,
		action: Option<InspectAction>,
	},
	/// A line under a value; amber when it warns.
	Note {
		text: String,
		warning: bool,
	},
}

/// The button after an Inspect value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InspectAction {
	/// Fills the entry's empty field with the value.
	Fill(InspectField),
	/// Copies the receive address of that index.
	Copy(usize),
}

/// Everything the Inspect screen shows, in its one order. The screen draws
/// exactly these items.
pub fn inspect_items(inspect: &Inspect) -> Vec<InspectItem> {
	let view = &inspect.view;
	let value = |label, value: String, monospace, action| InspectItem::Value {
		label,
		value,
		monospace,
		action,
	};
	let note = |text: &str, warning| InspectItem::Note {
		text: text.to_owned(),
		warning,
	};
	let mut items = vec![
		value(
			"Source",
			format!(
				"recovery phrase{}",
				if inspect.with_passphrase {
					" with its BIP39 passphrase"
				} else {
					", no BIP39 passphrase"
				}
			),
			false,
			None,
		),
		value("Account", account_words(inspect), false, None),
		value(
			"Path",
			ticked(&view.path),
			true,
			(!inspect.path_stored).then_some(InspectAction::Fill(InspectField::Path)),
		),
	];
	if !inspect.path_stored {
		items.push(note("assumed: the entry stores no path", false));
	}
	items.push(InspectItem::Heading("Receive addresses"));
	for (index, address) in view.receive.iter().enumerate() {
		items.push(value(
			["0", "1", "2"].get(index).copied().unwrap_or(""),
			grouped(address),
			true,
			Some(InspectAction::Copy(index)),
		));
	}
	items.push(note(INSPECT_PROOF, false));
	items.push(InspectItem::Heading("Against the entry"));
	items.push(value(
		"Fingerprint",
		view.fingerprint.clone(),
		true,
		(inspect.fingerprint == StoredFingerprint::Empty)
			.then_some(InspectAction::Fill(InspectField::Fingerprint)),
	));
	if let Some((text, warning)) = fingerprint_note(&inspect.fingerprint) {
		items.push(note(&text, warning));
	}
	if inspect.details {
		items.push(value("Account key", view.account_key.clone(), true, None));
		items.push(note(INSPECT_ZPUB, false));
		items.push(value(
			"Descriptor",
			view.descriptor.clone(),
			true,
			inspect
				.descriptor
				.is_none()
				.then_some(InspectAction::Fill(InspectField::Descriptor)),
		));
		if let Some((text, warning)) = descriptor_note(inspect.descriptor) {
			items.push(note(text, warning));
		}
		items.push(value("Master key", view.master_key.clone(), true, None));
	}
	items
}

/// Fits "Account key" and "Fingerprint" on one line.
const INSPECT_LABEL_WIDTH: u32 = 96;

/// The Inspect screen in place of the editor (ADR 0070): what the backup
/// derives, public values only, and the way back.
pub fn inspect_screen<'a>(inspect: &'a Inspect, status: &'a str) -> Element<'a, Message> {
	let title = if inspect.name.is_empty() {
		"Inspect".to_owned()
	} else {
		format!("Inspect {}", inspect.name)
	};
	let mut lines = column![text(title).size(22).font(BOLD).color(colors::TEXT)].spacing(8);
	for item in inspect_items(inspect) {
		lines = lines.push(match item {
			InspectItem::Heading(title) => section_heading(title),
			InspectItem::Value {
				label,
				value,
				monospace,
				action,
			} => {
				// A key or a descriptor has no spaces: break it anywhere, or
				// it runs off the window and under its button.
				let mut value = text(value)
					.size(15)
					.color(colors::TEXT)
					.width(Fill)
					.wrapping(text::Wrapping::WordOrGlyph);
				if monospace {
					value = value.font(Font::MONOSPACE);
				}
				let mut line = row![
					container(text(label).size(13).color(colors::MUTED))
						.width(INSPECT_LABEL_WIDTH)
						.align_x(Alignment::End),
					value,
				]
				.spacing(12)
				.align_y(Center);
				match action {
					Some(InspectAction::Fill(field)) => {
						line = line.push(hint(
							pill("Fill", false, Message::InspectFill(field)),
							"Put this into the entry's empty field",
						));
					}
					Some(InspectAction::Copy(index)) => {
						line = line.push(hint(
							icon_button(CLIPBOARD, Message::CopyAddress(index)),
							"Copy this address",
						));
					}
					None => {}
				}
				line.into()
			}
			InspectItem::Note {
				text: note,
				warning,
			} => container(text(note).size(13).color(if warning {
				colors::AMBER
			} else {
				colors::MUTED
			}))
			.padding(Padding::ZERO.left(INSPECT_LABEL_WIDTH as f32 + 12.0))
			.into(),
		});
	}
	let body = container(scrollable(lines.padding(Padding::ZERO.right(14))).height(Fill))
		.padding([16, 16])
		.width(Fill)
		.height(Fill);
	let button_bar = row![
		outline_button("Back", Message::HideInspect, colors::COBALT, colors::TEXT),
		outline_button(
			if inspect.details {
				"Hide details"
			} else {
				"Details"
			},
			Message::InspectToggleDetails,
			colors::COBALT,
			colors::TEXT
		),
		space::horizontal(),
	]
	.spacing(10)
	.padding([12, 16])
	.align_y(Center);
	column![title_bar(None), body, button_bar, status_line(status, &[])].into()
}

/// The health report in place of the editor: four lists, names and figures
/// only, and the way back.
fn revision_saved(revision: Option<u64>, modified: u64) -> String {
	format!(
		"{}, saved {}",
		revision.map_or_else(|| "no revision".to_owned(), |n| format!("revision {n}")),
		local_date(i64::try_from(modified).ok())
	)
}

/// The line an unlock shows when copies of the vault diverged and the
/// newest opened (ADR 0092).
pub fn newest_line(newest: &Newest) -> String {
	let revision = newest
		.revision
		.map_or_else(|| "no revision".to_owned(), |n| format!("revision {n}"));
	let saved = local_date(i64::try_from(newest.modified).ok());
	// After the newest failed, the next one opened.
	let which = if newest.first {
		"newest"
	} else {
		"next newest"
	};
	let mut line = match &newest.from {
		Some(profile) => format!(
			"Opened the {which} copy: {revision} from {}, saved {saved}.",
			profiles::shown(profile)
		),
		None => format!("Opened the {which} copy: this device's, {revision}, saved {saved}."),
	};
	if let Some(displaced) = &newest.displaced {
		line.push_str(&format!(
			" This device's copy, {}, is kept; Storage can keep it as a new vault.",
			revision_saved(displaced.revision, displaced.modified)
		));
	}
	line
}

/// The displaced copy's section of the Storage panel (ADR 0092).
fn displaced_section<'a>(screen: &'a StorageScreen, displaced: &Displaced) -> Element<'a, Message> {
	let mut actions = row![
		styled_text_input("new vault name", &screen.keep_name)
			.on_input(Message::StorageKeepName)
			.on_submit(Message::StorageKeep)
			.width(240),
	]
	.spacing(10)
	.align_y(Center);
	if screen.merge_displaced {
		actions = actions.push(outline_button(
			"Merge into this vault",
			Message::StorageMergeDisplaced,
			colors::COBALT,
			colors::TEXT,
		));
	}
	if screen.merge_across_displaced {
		actions = actions.push(outline_button(
			"Merge with this copy",
			Message::StorageMergeAcross(MergeSource::Displaced(displaced.digest)),
			colors::COBALT,
			colors::TEXT,
		));
	}
	if !screen.keep_name.is_empty() {
		actions = actions.push(outline_button(
			"Keep as a new vault",
			Message::StorageKeep,
			colors::COBALT,
			colors::TEXT,
		));
	}
	actions = if screen.confirm_discard {
		actions
			.push(outline_button(
				"Discard it",
				Message::StorageDiscardConfirmed,
				colors::AMBER,
				colors::AMBER,
			))
			.push(outline_button(
				"Keep it",
				Message::StorageDiscardCanceled,
				colors::COBALT,
				colors::TEXT,
			))
	} else {
		actions.push(outline_button(
			"Discard",
			Message::StorageDiscard,
			colors::AMBER,
			colors::AMBER,
		))
	};
	column![
		text("Displaced copy").size(15).font(BOLD).color(colors::TEXT),
		container(
			text(format!(
				"This device's copy from before a newer one opened: {}. Keep it as a new vault to open it beside this one, or discard it.",
				revision_saved(displaced.revision, displaced.modified)
			))
			.size(14)
			.color(colors::AMBER)
		)
		.padding(Padding::ZERO.left(28)),
		container(actions).padding(Padding::ZERO.left(28)),
	]
	.spacing(4)
	.into()
}

/// A bucket's state as the Storage panel says it (ADR 0088).
pub fn storage_line(status: &Status) -> String {
	let other = |copy: &Option<crate::storage::buckets::Other>| match copy {
		Some(copy) => format!(
			"{}, saved {}",
			copy.revision
				.map_or_else(|| "no revision".to_owned(), |n| format!("revision {n}")),
			local_date(i64::try_from(copy.modified).ok())
		),
		None => "an object that is not a vault".to_owned(),
	};
	match status {
		Status::Off => "Off.".into(),
		Status::Synced(Some(revision)) => format!("Synced at revision {revision}."),
		Status::Synced(None) => "Synced.".into(),
		Status::Behind => "Behind. Caught up at the next save.".into(),
		Status::Pending(reason) => format!("Pending: {reason} Retried at the next save."),
		Status::Conflict(copy) => {
			format!("Holds {}, not the copy last synced here.", other(copy))
		}
		Status::OtherVault(copy) => {
			format!("Holds another vault under this name: {}.", other(copy))
		}
		Status::MergeHeld(_, reason) => format!("Merge held. {reason}"),
		Status::Missing(Some(revision)) => {
			format!("No copy of this vault now. Revision {revision} was synced here.")
		}
		Status::Missing(None) => "No copy of this vault now. One was synced here.".into(),
	}
}

/// The Storage panel: a switch and a status line for each profile, for
/// the open vault (ADR 0088).
pub fn storage_screen<'a>(screen: &'a StorageScreen, status: &'a str) -> Element<'a, Message> {
	if let Some(merge) = &screen.merge {
		return merge_protection_screen(merge, status);
	}
	let mut body = column![
		text("Storage").size(22).font(BOLD).color(colors::TEXT),
		text("Choose the buckets this vault syncs with. Keys stay in setup.sh.")
			.size(14)
			.color(colors::MUTED),
	]
	.spacing(10);
	if let Some(displaced) = &screen.displaced {
		body = body.push(displaced_section(screen, displaced));
	}
	if screen.rows.is_empty() {
		body = body.push(
			text("No bucket is set up on this device. Run setup.sh --configure-storage PROVIDER.")
				.size(14)
				.color(colors::AMBER),
		);
	}
	for row in &screen.rows {
		let name = match row.provider.and_then(profiles::provider_label) {
			Some(label) if !profiles::is_built_in(&row.profile) => {
				format!("{} ({label})", row.profile)
			}
			_ => profiles::shown(&row.profile),
		};
		let profile = row.profile.clone();
		let on = row.on;
		let mut switch = checkbox(on).label(name).text_size(15);
		if !screen.busy {
			switch = switch.on_toggle(move |now| Message::StorageSwitch(profile.clone(), now));
		}
		let color = match row.status {
			Status::Off | Status::Synced(_) => colors::MUTED,
			Status::Behind | Status::Pending(_) => colors::SKY,
			Status::Conflict(_)
			| Status::OtherVault(_)
			| Status::Missing(_)
			| Status::MergeHeld(..) => colors::AMBER,
		};
		let mut actions = row![].spacing(10);
		if let Some(digest) = row.merge_copy {
			actions = actions.push(outline_button(
				"Merge with this copy",
				Message::StorageMergeAcross(MergeSource::Bucket(row.profile.clone(), digest)),
				colors::COBALT,
				colors::TEXT,
			));
		}
		if matches!(
			row.status,
			Status::Conflict(Some(_)) | Status::OtherVault(Some(_)) | Status::MergeHeld(Some(_), _)
		) {
			actions = actions.push(outline_button(
				"Open this copy",
				Message::StorageOpenCopy(row.profile.clone()),
				colors::COBALT,
				colors::TEXT,
			));
		}
		if matches!(row.status, Status::Missing(_)) {
			actions = actions.push(outline_button(
				"Upload this device's copy",
				Message::StorageRecover(row.profile.clone()),
				colors::COBALT,
				colors::TEXT,
			));
		}
		if row.replaceable {
			if screen.confirm_replace.as_deref() == Some(row.profile.as_str()) {
				actions = actions
					.push(outline_button(
						"Replace it",
						Message::StorageReplaceConfirmed,
						colors::AMBER,
						colors::AMBER,
					))
					.push(outline_button(
						"Keep it",
						Message::StorageReplaceCanceled,
						colors::COBALT,
						colors::TEXT,
					));
			} else {
				actions = actions.push(outline_button(
					"Replace with this device's copy",
					Message::StorageReplace(row.profile.clone()),
					colors::AMBER,
					colors::AMBER,
				));
			}
		}
		body = body.push(
			column![
				switch,
				container(text(storage_line(&row.status)).size(14).color(color))
					.padding(Padding::ZERO.left(28)),
				container(actions).padding(Padding::ZERO.left(28)),
			]
			.spacing(4),
		);
	}
	body = body.push(
		text(format!(
			"Vaults without switches of their own sync with {}. Add a bucket with setup.sh --add-profile NAME PROVIDER; change one's key with --configure-storage NAME --replace-key.",
			profiles::shown(&screen.default)
		))
		.size(13)
		.color(colors::MUTED),
	);
	let button_bar = row![
		outline_button("Back", Message::HideStorage, colors::COBALT, colors::TEXT),
		space::horizontal(),
	]
	.spacing(10)
	.padding([12, 16])
	.align_y(Center);
	let body = container(scrollable(body.padding(Padding::ZERO.right(12))).height(Fill))
		.padding([16, 16])
		.width(Fill)
		.height(Fill);
	column![title_bar(None), body, button_bar, status_line(status, &[])].into()
}

fn merge_protection_screen<'a>(merge: &'a MergePanel, status: &'a str) -> Element<'a, Message> {
	let mut body = column![
		text("Merge with this copy")
			.size(22)
			.font(BOLD)
			.color(colors::TEXT)
	]
	.spacing(12);
	let mut actions = row![].spacing(10);
	match merge {
		MergePanel::Password {
			candidate,
			password,
			pin,
		} => {
			body = body
				.push(text(format!("Open {}", candidate.source.label())))
				.push(
					styled_text_input("password for this copy", password)
						.secure(true)
						.on_input(|value| Message::MergePassword(Zeroizing::new(value)))
						.on_submit(Message::MergeOpen),
				);
			if candidate.has_slots() {
				body = body
					.push(
						styled_text_input("security key PIN, if the key has one", pin)
							.secure(true)
							.on_input(|value| Message::MergePin(Zeroizing::new(value)))
							.on_submit(Message::MergeOpen),
					)
					.push(text("Touch your security key when it blinks.").color(colors::MUTED));
			}
			if !password.is_empty() {
				actions = actions.push(outline_button(
					"Open",
					Message::MergeOpen,
					colors::COBALT,
					colors::TEXT,
				));
			}
		}
		MergePanel::Opening { label, .. } => body = body.push(text(format!("Opening {label}…"))),
		MergePanel::Choose { opened, confirm } => {
			body = body.push(
				row![
					protection_column(
						"This device's copy".into(),
						"The password this vault opened with",
						&opened.candidate.here
					),
					protection_column(
						opened.candidate.source.label(),
						"The password you just entered",
						&opened.there
					),
				]
				.spacing(24),
			);
			if confirm.is_some() {
				actions = actions.push(outline_button(
					"Merge, dropping these",
					Message::MergeConfirm,
					colors::AMBER,
					colors::AMBER,
				));
			} else {
				actions = actions
					.push(outline_button(
						"Keep this device's",
						Message::MergeKeep(Keep::Here),
						colors::COBALT,
						colors::TEXT,
					))
					.push(outline_button(
						"Keep this copy's",
						Message::MergeKeep(Keep::There),
						colors::COBALT,
						colors::TEXT,
					));
			}
		}
	}
	actions = actions.push(outline_button(
		"Cancel",
		Message::MergeCancel,
		colors::COBALT,
		colors::TEXT,
	));
	let body = container(scrollable(body.padding(Padding::ZERO.right(12))).height(Fill))
		.padding([16, 16])
		.width(Fill)
		.height(Fill);
	column![
		title_bar(None),
		body,
		actions.padding([12, 16]),
		status_line(status, &[])
	]
	.into()
}

fn protection_column<'a>(
	label: String,
	password: &'a str,
	protection: &Protection,
) -> Element<'a, Message> {
	let mut column = column![
		text(label).font(BOLD),
		text(password),
		text(format!(
			"{} MiB and {} passes",
			protection.cost.mib(),
			protection.cost.t_cost
		)),
	]
	.spacing(6)
	.width(Fill);
	if protection.slots.is_empty() {
		column = column.push(text("No security keys"));
	} else {
		for slot in &protection.slots {
			column = column.push(text(merge_key_name(slot)));
		}
	}
	column.into()
}

pub fn health_screen<'a>(report: &'a health::Report, status: &'a str) -> Element<'a, Message> {
	let mut lines = column![
		text("Password health")
			.size(22)
			.font(BOLD)
			.color(colors::TEXT)
	]
	.spacing(4);
	for line in health_lines(report) {
		let (color, size) = if line.starts_with("  ") {
			(colors::TEXT, 15)
		} else {
			(colors::AMBER, 14)
		};
		lines = lines.push(text(line).size(size).color(color));
	}
	let body = container(scrollable(lines).height(Fill))
		.padding([16, 16])
		.width(Fill)
		.height(Fill);
	let button_bar = row![
		outline_button("Back", Message::HideHealth, colors::COBALT, colors::TEXT),
		space::horizontal(),
	]
	.padding([12, 16])
	.align_y(Center);
	column![title_bar(None), body, button_bar, status_line(status, &[])].into()
}

/// The report as lines of text, in its one order: a heading, then one entry
/// per line, so a name with a comma in it stays whole.
pub fn health_lines(report: &health::Report) -> Vec<String> {
	let mut lines = Vec::new();
	if report.is_clean() {
		lines.push(format!(
			"{} entries. No reused, weak, stale or empty passwords.",
			report.entries
		));
		return lines;
	}
	if !report.reused.is_empty() {
		for (n, group) in report.reused.iter().enumerate() {
			lines.push(format!("Reused password {}", n + 1));
			for name in group {
				lines.push(format!("  {name}"));
			}
		}
	}
	if !report.weak.is_empty() {
		lines.push(format!(
			"Weak passwords, estimated under {} bits",
			health::WEAK_BITS
		));
		for weak in &report.weak {
			lines.push(format!("  {}: {} bits", weak.name, weak.bits));
		}
	}
	if !report.stale.is_empty() {
		lines.push("Not edited in a year".to_string());
		for stale in &report.stale {
			lines.push(format!(
				"  {}: last edited {}",
				stale.name,
				local_date(Some(stale.last_edited))
			));
		}
	}
	if !report.empty.is_empty() {
		lines.push("No password".to_string());
		for name in &report.empty {
			lines.push(format!("  {name}"));
		}
	}
	if !report.bitcoin.is_empty() {
		lines.push("Bitcoin backups".to_string());
		for issue in &report.bitcoin {
			lines.push(format!("  {}: {}", issue.name, issue.problem));
		}
	}
	lines
}

/// The keypad icon beside a secret field (ADR 0053): it opens the
/// randomized keypad on that field. The field itself stays an ordinary input.
fn keypad_button<'a>(target: Target) -> Element<'a, Message> {
	hint(
		icon_button(KEYPAD, Message::KeypadOpen(target)),
		"Enter on the randomized keypad",
	)
}

/// A secret field with the keypad icon beside it.
fn secret_row<'a>(target: Target, input: TextInput<'a, Message>) -> Element<'a, Message> {
	row![input, keypad_button(target)]
		.spacing(6)
		.align_y(Center)
		.into()
}

fn secret_field<'a>(
	label: &'a str,
	target: Target,
	input: TextInput<'a, Message>,
) -> Element<'a, Message> {
	labeled_row(label, row![secret_row(target, input)])
}

/// `screen` with the keypad over it while one is open.
pub fn with_keypad<'a>(
	screen: Element<'a, Message>,
	keypad: Option<&'a Keypad>,
) -> Element<'a, Message> {
	let Some(keypad) = keypad else {
		return screen;
	};
	stack![
		screen,
		opaque(
			container(center(keypad_panel(keypad)))
				.width(Fill)
				.height(Fill)
				.style(|_: &Theme| container::Style {
					background: Some(Background::Color(Color {
						a: 0.85,
						..colors::GROUND
					})),
					..Default::default()
				})
		),
	]
	.into()
}

/// The keypad: what it fills, the masked count, the shuffled keys and the
/// control row, which is never shuffled.
fn keypad_panel(keypad: &Keypad) -> Element<'_, Message> {
	// The area of the largest layer for every layer, so the panel does not
	// move between them; a smaller layer is centered in it.
	let size = keypad::grid_size(36, 9);
	let columns = keypad.layer.columns();
	let grid = keypad::grid_size(keypad.layout().len(), columns);
	let mut layers = row![].spacing(6);
	// A recovery word's keypad has the letters alone, so no layer choice.
	let offered: &[Layer] = if keypad.target == Target::WordPrefix {
		&[]
	} else {
		&Layer::ALL
	};
	for &layer in offered {
		layers = layers.push(pill(
			layer.label(),
			keypad.layer == layer,
			Message::KeypadLayer(layer),
		));
	}
	let count = if keypad.len() == 0 {
		"nothing entered".to_owned()
	} else {
		"\u{2022}".repeat(keypad.len().min(48))
	};
	let control = |label, message| outline_button(label, message, colors::COBALT, colors::TEXT);
	container(
		column![
			text(keypad.target.label())
				.size(18)
				.font(BOLD)
				.color(colors::TEXT),
			text(count)
				.size(16)
				.font(Font::MONOSPACE)
				.color(colors::SKY),
			container(
				canvas(keypad::Grid {
					layout: keypad.layout(),
					columns,
				})
				.width(grid.width)
				.height(grid.height)
			)
			.width(size.width)
			.height(size.height)
			.align_x(Center)
			.align_y(Center),
			row![
				layers,
				space::horizontal(),
				control("Shuffle", Message::KeypadShuffle),
				control("Delete", Message::KeypadBackspace),
				control("Clear", Message::KeypadClear),
			]
			.spacing(6)
			.align_y(Center),
			row![
				space::horizontal(),
				control("Cancel", Message::KeypadCancel),
				filled_button("Done", Message::KeypadDone),
			]
			.spacing(10),
		]
		.spacing(12)
		.width(size.width),
	)
	.padding(16)
	.style(|_: &Theme| container::Style {
		background: Some(Background::Color(colors::RAISED)),
		border: border::Border {
			color: colors::DIVIDER,
			width: 1.0,
			radius: RADIUS.into(),
		},
		..Default::default()
	})
	.into()
}

fn visibility_button(visible: bool, msg: Message) -> Element<'static, Message> {
	icon_button(if visible { EYE_OPEN } else { EYE_CROSSED }, msg)
}

fn icon_button(data: &'static [u8], msg: Message) -> Element<'static, Message> {
	icon_button_with(data, colors::CYAN, false, msg)
}

fn icon_button_with(
	data: &'static [u8],
	ink: Color,
	on: bool,
	msg: Message,
) -> Element<'static, Message> {
	let icon = svg(svg::Handle::from_memory(data))
		.width(20)
		.height(20)
		.style(move |_, _| svg::Style { color: Some(ink) });
	button(center(icon))
		.width(ICON_BUTTON_SIZE)
		.height(ICON_BUTTON_SIZE)
		.padding(0)
		.style(move |_: &Theme, status: button::Status| button::Style {
			background: Some(Background::Color(match status {
				button::Status::Hovered => colors::FIELD_HOVER,
				_ if on => colors::TOGGLE_ON,
				_ => Color::TRANSPARENT,
			})),
			border: border::Border {
				color: match status {
					button::Status::Hovered => colors::COBALT,
					_ if on => colors::CYAN,
					_ => Color::TRANSPARENT,
				},
				width: 1.0,
				radius: RADIUS.into(),
			},
			..button::Style::default()
		})
		.on_press(msg)
		.into()
}

/// A tooltip below any control.
fn hint<'a>(control: Element<'a, Message>, label: &'a str) -> Element<'a, Message> {
	tooltip(
		control,
		container(text(label).size(13).color(colors::TEXT))
			.padding([4, 8])
			.style(|_| container::Style {
				background: Some(colors::RAISED.into()),
				border: border::Border {
					color: colors::COBALT,
					width: 1.0,
					radius: 6.0.into(),
				},
				..Default::default()
			}),
		tooltip::Position::Bottom,
	)
	.into()
}

/// An icon button that shows whether what it opens is open.
fn toggle_icon_button(data: &'static [u8], on: bool, msg: Message) -> Element<'static, Message> {
	icon_button_with(data, colors::CYAN, on, msg)
}

/// An outlined button that is greyed out without a message.
fn outline_button_maybe<'a>(
	label: &'a str,
	msg: Option<Message>,
	line: Color,
	ink: Color,
) -> Element<'a, Message> {
	let enabled = msg.is_some();
	button(
		text(label)
			.size(15)
			.font(BOLD)
			.align_x(Center)
			.align_y(Center),
	)
	.height(BUTTON_HEIGHT)
	.padding([0, 16])
	.style(move |theme: &Theme, status: button::Status| {
		if enabled {
			outline_style(line, ink)(theme, status)
		} else {
			button::Style {
				background: Some(Background::Color(Color::TRANSPARENT)),
				text_color: colors::MUTED,
				border: border::Border {
					color: colors::TOGGLE_OFF,
					width: 1.0,
					radius: RADIUS.into(),
				},
				..button::Style::default()
			}
		}
	})
	.on_press_maybe(msg)
	.into()
}

/// The one filled button on a screen: the action that commits.
fn filled_button<'a>(label: &'a str, msg: Message) -> Element<'a, Message> {
	filled_button_sized(label, msg, None)
}

/// A filled button whose label changes while it works ("Unlock" then
/// "Unlocking") holds one width, wide enough for every label, so the
/// buttons beside it never shift.
fn filled_button_sized<'a>(
	label: &'a str,
	msg: Message,
	width: Option<f32>,
) -> Element<'a, Message> {
	let label = text(label)
		.size(15)
		.font(BOLD)
		.align_x(Center)
		.align_y(Center);
	let face = match width {
		Some(_) => button(label.width(Fill)),
		None => button(label),
	};
	face.width(width.map_or(Length::Shrink, Length::Fixed))
		.height(BUTTON_HEIGHT)
		.padding([0, 22])
		.style(|_: &Theme, status: button::Status| {
			let fill = match status {
				button::Status::Hovered => colors::SKY,
				_ => colors::CYAN,
			};
			button::Style {
				background: Some(Background::Color(fill)),
				text_color: colors::ON_CYAN,
				border: border::Border {
					color: fill,
					width: 1.0,
					radius: RADIUS.into(),
				},
				..button::Style::default()
			}
		})
		.on_press(msg)
		.into()
}

fn outline_button<'a>(
	label: &'a str,
	msg: Message,
	line: Color,
	ink: Color,
) -> Element<'a, Message> {
	button(
		text(label)
			.size(15)
			.font(BOLD)
			.align_x(Center)
			.align_y(Center),
	)
	.height(BUTTON_HEIGHT)
	.padding([0, 16])
	.style(outline_style(line, ink))
	.on_press(msg)
	.into()
}

fn outline_style(line: Color, ink: Color) -> impl Fn(&Theme, button::Status) -> button::Style {
	move |_, status| button::Style {
		background: Some(Background::Color(match status {
			button::Status::Hovered => colors::FIELD_HOVER,
			_ => Color::TRANSPARENT,
		})),
		text_color: ink,
		border: border::Border {
			color: match status {
				button::Status::Hovered => colors::CYAN,
				_ => line,
			},
			width: 1.0,
			radius: RADIUS.into(),
		},
		..button::Style::default()
	}
}

fn field_style(
	rest: Color,
	hover: Color,
	focus: Color,
) -> impl Fn(&Theme, text_input::Status) -> text_input::Style {
	move |_, status| {
		let (background, color, width) = match status {
			text_input::Status::Focused { .. } => (colors::FIELD, focus, 2.0),
			text_input::Status::Hovered => (colors::FIELD_HOVER, hover, 1.0),
			_ => (colors::FIELD, rest, 1.0),
		};
		text_input::Style {
			background: Background::Color(background),
			border: border::Border {
				color,
				width,
				radius: RADIUS.into(),
			},
			icon: colors::MUTED,
			placeholder: colors::PLACEHOLDER,
			value: colors::TEXT,
			selection: colors::SELECTION,
		}
	}
}

pub fn styled_text_input<'a, Message: Clone + 'a>(
	placeholder: &str,
	value: &str,
) -> TextInput<'a, Message> {
	text_input(placeholder, value)
		.padding([9, 12])
		.size(16)
		.line_height(FIELD_LINE)
		.style(field_style(
			colors::COBALT,
			colors::COBALT_HOVER,
			colors::CYAN,
		))
}

pub fn styled_query_input<'a, Message: Clone + 'a>(
	placeholder: &str,
	value: &str,
) -> TextInput<'a, Message> {
	text_input(placeholder, value)
		.padding([9, 12])
		.size(16)
		.line_height(FIELD_LINE)
		.width(Length::Fill)
		.style(field_style(colors::GREEN, colors::GREEN, colors::GREEN))
}

/// A note editor without a box of its own: `note_box` draws the box and
/// cuts the text off at its padding.
pub fn styled_text_editor<'a>(
	id: String,
	content: &'a text_editor::Content,
) -> TextEditor<'a, PlainText, Message> {
	text_editor(content)
		.id(id)
		.size(16)
		.padding(0)
		.height(Fill)
		.wrapping(text::Wrapping::Word)
		.style(
			|_theme: &Theme, _status: text_editor::Status| text_editor::Style {
				background: Background::Color(Color::TRANSPARENT),
				border: border::Border::default(),
				placeholder: colors::PLACEHOLDER,
				value: colors::TEXT,
				selection: colors::SELECTION,
			},
		)
}

/// The entry's two times for the right of the status line, in the local
/// time zone.
fn timestamps(entry: &PasswordEntry) -> [String; 2] {
	[
		format!("Modified {}", local_date(entry.modified())),
		format!("Created {}", local_date(entry.created())),
	]
}

/// Seconds since the Unix epoch as a local date and time, or "unknown".
pub(crate) use crate::storage::persistence::local_date;

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn the_unlock_line_names_the_newest_copy_and_the_displaced_one() {
		let saved = |seconds| local_date(Some(seconds));
		let displaced = Displaced {
			digest: [0; 32],
			revision: Some(16),
			modified: 1_699_999_000,
		};
		let mut newest = Newest {
			first: true,
			from: Some("backblaze".into()),
			revision: Some(17),
			modified: 1_700_000_000,
			displaced: Some(displaced),
		};
		assert_eq!(
			newest_line(&newest),
			format!(
				"Opened the newest copy: revision 17 from Backblaze B2, saved {}. This device's copy, revision 16, saved {}, is kept; Storage can keep it as a new vault.",
				saved(1_700_000_000),
				saved(1_699_999_000)
			)
		);
		newest.displaced = None;
		assert_eq!(
			newest_line(&newest),
			format!(
				"Opened the newest copy: revision 17 from Backblaze B2, saved {}.",
				saved(1_700_000_000)
			)
		);
		newest.first = false;
		assert_eq!(
			newest_line(&newest),
			format!(
				"Opened the next newest copy: revision 17 from Backblaze B2, saved {}.",
				saved(1_700_000_000)
			)
		);
		newest.first = true;
		newest.from = None;
		assert_eq!(
			newest_line(&newest),
			format!(
				"Opened the newest copy: this device's, revision 17, saved {}.",
				saved(1_700_000_000)
			)
		);
	}

	#[test]
	fn the_grid_shows_at_most_24_words_and_counts_the_rest() {
		let words: Vec<String> = (0..1000).map(|i| format!("w{i}")).collect();
		let long = words.join(" ");
		let (shown, hidden) = grid_words(&long);
		assert_eq!(shown.len(), 24);
		assert_eq!(shown[23], "w23");
		assert_eq!(hidden, 976);
		let (shown, hidden) = grid_words("  abandon   ability\nable ");
		assert_eq!(shown, vec!["abandon", "ability", "able"]);
		assert_eq!(hidden, 0);
		assert_eq!(grid_words("").0.len(), 0);
	}

	#[test]
	fn a_good_descriptor_claims_only_its_checksum() {
		assert_eq!(
			descriptor_check("raw(deadbeef)#89f8spxm"),
			Some(("checksum correct".to_string(), true))
		);
	}
}
