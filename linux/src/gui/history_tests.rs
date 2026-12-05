use super::*;
use crate::storage::{Database, SecretMemory};
use libkeptino::{
	crypto,
	format::{self, Envelope, FieldAtlas, TAG_PASSWORD, field},
	vault::{HistoryState, KeyStore, MergeHold, Stamp, merge},
};

fn app(vault: OpenedVault) -> AppState {
	AppState::Unlocked(Box::new(UnlockedState::new(vault)))
}

fn state(app: &AppState) -> &UnlockedState {
	let AppState::Unlocked(state) = app else {
		panic!("vault is locked")
	};
	state
}

fn state_mut(app: &mut AppState) -> &mut UnlockedState {
	let AppState::Unlocked(state) = app else {
		panic!("vault is locked")
	};
	state
}

fn history(app: &mut AppState, message: HistoryMessage) {
	let _ = update(app, Message::History(message));
}

fn panel(app: &AppState) -> &history::HistoryPanel {
	let Some(HistoryView::Panel(panel)) = &state(app).history else {
		panic!("History panel is closed")
	};
	panel
}

fn entry_view(app: &AppState) -> &history::EntryHistory {
	let Some(HistoryView::Entry(view)) = &state(app).history else {
		panic!("entry history is closed")
	};
	view
}

fn revision(app: &AppState) -> u64 {
	state(app).vault.database.revision().unwrap()
}

fn saved(app: &mut AppState) {
	let _ = update(app, Message::SaveResult("Saved on this device.".into()));
}

fn set_history(db: &Database, state: HistoryState) {
	db.save_history_setting_with(state, false, KdfParams::DEBUG, None, |_, _, _| {
		Ok::<_, format::FormatError>(())
	})
	.unwrap();
}

fn put(db: &Database, name: &str, secret: &str, tags: &str, kind: EntryKind) {
	let mut entry = db.get_password_entry_by_name(name).unwrap_or_default();
	entry.set_name(name);
	entry.set_kind(kind);
	entry.set_password(secret);
	entry.set_note("a private note");
	entry.set_tags(tags);
	assert!(db.set_password_entry(entry));
}

fn put_saved(db: &Database, name: &str, secret: &str, tags: &str, kind: EntryKind) {
	put(db, name, secret, tags, kind);
	db.encode(false, KdfParams::DEBUG).unwrap();
}

fn open_entry(app: &mut AppState, name: &str) {
	let _ = update(app, Message::OpenEntry(name.into()));
}

fn actions(db: &Database) -> Vec<u8> {
	db.change_log()
		.unwrap()
		.into_iter()
		.map(|event| event.action)
		.collect()
}

#[test]
fn the_history_panel_keeps_unset_edits_and_reads_the_current_vault() {
	let fixture = persistence::MergeFixture::new("history-panel");
	let mut app = app(fixture.opened());
	open_entry(&mut app, "base");
	let _ = update(
		&mut app,
		Message::PasswordEntryUsernameInput("unset username".into()),
	);
	history(&mut app, HistoryMessage::OpenPanel);
	assert_eq!(panel(&app).setting, Ok(HistoryState::Off));
	assert_eq!(panel(&app).log.as_ref().unwrap()[0].action, 1);
	assert!(!panel(&app).can_change());
	assert!(!panel(&app).can_clear());
	history(&mut app, HistoryMessage::Back);
	assert!(state(&app).history.is_none());
	assert!(state(&app).draft);
	assert_eq!(state(&app).password_entry.get_username(), "unset username");
}

#[test]
fn all_six_history_setting_changes_name_their_consequences_and_save() {
	let settings = [
		HistoryState::Off,
		HistoryState::On,
		HistoryState::IncludingWallets,
	];
	for from in settings {
		for to in settings.into_iter().filter(|to| *to != from) {
			let fixture = persistence::MergeFixture::new(&format!(
				"history-choice-{}-{}",
				from as u8, to as u8
			));
			let mut app = app(fixture.opened());
			set_history(&state(&app).vault.database, from);
			history(&mut app, HistoryMessage::OpenPanel);
			assert!(!panel(&app).can_change());
			history(&mut app, HistoryMessage::Choose(to));
			assert!(panel(&app).can_change());
			let before = revision(&app);
			history(&mut app, HistoryMessage::ChangeSetting);
			let asked = &state(&app).status;
			assert_eq!(
				asked.contains("clears the history of every entry"),
				from != HistoryState::Off
			);
			assert_eq!(
				asked.contains("Earlier passwords, PINs"),
				to != HistoryState::Off
			);
			assert_eq!(
				asked.contains("BIP39 passphrases"),
				to == HistoryState::IncludingWallets
			);
			assert!(asked.ends_with("Press Change again to confirm."));
			assert_eq!(revision(&app), before);
			history(&mut app, HistoryMessage::ChangeSetting);
			assert_eq!(revision(&app), before + 1);
			assert_eq!(panel(&app).setting, Ok(to));
			assert!(!panel(&app).can_change());
			assert!(state(&app).status.starts_with("Entry history is now "));
			assert_eq!(
				panel(&app).log.as_ref().unwrap()[0].history_state,
				Some(to as u8)
			);
			saved(&mut app);
		}
	}
}

#[test]
fn choosing_another_setting_or_ending_a_save_drops_the_open_question() {
	let fixture = persistence::MergeFixture::new("history-question");
	let mut app = app(fixture.opened());
	history(&mut app, HistoryMessage::OpenPanel);
	history(&mut app, HistoryMessage::Choose(HistoryState::On));
	history(&mut app, HistoryMessage::ChangeSetting);
	assert!(state(&app).history_question.is_some());
	history(
		&mut app,
		HistoryMessage::Choose(HistoryState::IncludingWallets),
	);
	assert!(state(&app).history_question.is_none());
	let before = revision(&app);
	history(&mut app, HistoryMessage::ChangeSetting);
	assert!(state(&app).status.contains("BIP39 passphrases"));
	history(&mut app, HistoryMessage::ClearLog);
	assert!(
		state(&app)
			.status
			.ends_with("Press Clear change log again to confirm.")
	);
	assert_eq!(revision(&app), before);
	saved(&mut app);
	assert!(state(&app).history_question.is_none());
	history(&mut app, HistoryMessage::ClearLog);
	assert!(state(&app).history_question.is_some());
	assert_eq!(revision(&app), before);
	history(&mut app, HistoryMessage::Back);
	assert!(state(&app).history_question.is_none());
}

#[test]
fn the_setting_confirmation_reads_again_after_a_save_merges_history() {
	let fixture = persistence::MergeFixture::new("history-setting-merge");
	let mut app = app(fixture.opened());
	fixture.peer_on_bucket(|peer| {
		set_history(peer, HistoryState::IncludingWallets);
		put(peer, "base", "peer copy", "", EntryKind::Login);
	});
	let (token, stage) = fixture.start_editor_save(&state(&app).vault);
	assert!(matches!(stage, SaveStage::Merge(_)));
	state_mut(&mut app).saving = true;
	history(&mut app, HistoryMessage::OpenPanel);
	history(&mut app, HistoryMessage::Choose(HistoryState::On));
	history(&mut app, HistoryMessage::ChangeSetting);
	assert!(!state(&app).status.contains("clears"));
	let _ = update(
		&mut app,
		Message::SaveStage(token, Arc::new(Mutex::new(Some(stage)))),
	);
	assert_eq!(panel(&app).setting, Ok(HistoryState::IncludingWallets));
	assert!(state(&app).history_question.is_none());
	assert_eq!(
		state(&app)
			.vault
			.database
			.entry_history("base")
			.unwrap()
			.len(),
		1
	);
	saved(&mut app);

	let before = revision(&app);
	history(&mut app, HistoryMessage::ChangeSetting);
	assert!(
		state(&app)
			.status
			.contains("This clears the history of every entry")
	);
	assert_eq!(revision(&app), before);
	history(&mut app, HistoryMessage::ChangeSetting);
	assert_eq!(panel(&app).setting, Ok(HistoryState::On));
	assert!(
		state(&app)
			.vault
			.database
			.entry_history("base")
			.unwrap()
			.is_empty()
	);
}

#[test]
fn history_saves_refuse_an_unset_edit_unsaved_changes_save_or_key_ceremony() {
	let fixture = persistence::MergeFixture::new("history-refusals");
	let mut app = app(fixture.opened());
	let db = state(&app).vault.database.clone();
	set_history(&db, HistoryState::On);
	put_saved(&db, "base", "replacement", "", EntryKind::Login);
	let before = revision(&app);

	// This draft has no name to put in the refusal.
	let _ = update(
		&mut app,
		Message::PasswordEntryUsernameInput("unnamed draft".into()),
	);
	history(&mut app, HistoryMessage::OpenPanel);
	history(&mut app, HistoryMessage::Choose(HistoryState::Off));
	history(&mut app, HistoryMessage::ChangeSetting);
	history(&mut app, HistoryMessage::ChangeSetting);
	assert_eq!(
		state(&app).status,
		"Set or revert the open entry before changing entry history."
	);
	history(&mut app, HistoryMessage::Back);
	open_entry(&mut app, "base");

	for (draft, unsaved, saving, key_busy) in [
		(true, false, false, false),
		(false, true, false, false),
		(false, false, true, false),
		(false, false, false, true),
	] {
		let ui = state_mut(&mut app);
		ui.draft = draft;
		ui.unsaved = unsaved;
		ui.saving = saving;
		ui.keys = key_busy.then(|| {
			let mut keys = KeysScreen::new(&db);
			keys.busy = true;
			Box::new(keys)
		});
		history(&mut app, HistoryMessage::OpenPanel);
		history(&mut app, HistoryMessage::Choose(HistoryState::Off));
		for (action, operation) in [
			(HistoryMessage::ChangeSetting, "changing entry history"),
			(HistoryMessage::ClearLog, "clearing the change log"),
			(HistoryMessage::ClearAll, "clearing entry history"),
		] {
			history(&mut app, action.clone());
			history(&mut app, action);
			let prefix = if draft {
				"Set or revert the edits to 'base'"
			} else {
				"Save or discard your changes"
			};
			assert_eq!(state(&app).status, format!("{prefix} before {operation}."));
			assert_eq!(revision(&app), before);
		}
		history(&mut app, HistoryMessage::Back);
		history(&mut app, HistoryMessage::OpenEntry);
		history(&mut app, HistoryMessage::ClearEntry);
		history(&mut app, HistoryMessage::ClearEntry);
		assert!(
			state(&app)
				.status
				.ends_with("before clearing entry history.")
		);
		assert_eq!(revision(&app), before);
		history(&mut app, HistoryMessage::Back);
	}
}

#[test]
fn clear_entry_clear_all_and_clear_log_match_their_buttons_and_commit() {
	let fixture = persistence::MergeFixture::new("history-clears");
	let mut app = app(fixture.opened());
	let db = state(&app).vault.database.clone();
	set_history(&db, HistoryState::On);
	put_saved(&db, "base", "replacement", "", EntryKind::Login);
	put_saved(&db, "other", "original", "", EntryKind::Login);
	put_saved(&db, "other", "replacement", "", EntryKind::Login);
	state_mut(&mut app).refresh_list();
	open_entry(&mut app, "base");
	let _ = update(&mut app, Message::PasswordEntryDelete);
	assert!(state(&app).status.contains("This deletes its history too."));
	history(&mut app, HistoryMessage::OpenEntry);
	assert!(state(&app).history_available);
	history(&mut app, HistoryMessage::ClearEntry);
	assert!(
		state(&app)
			.status
			.ends_with("Press Clear history again to confirm.")
	);
	let before = revision(&app);
	history(&mut app, HistoryMessage::ClearEntry);
	assert_eq!(revision(&app), before + 1);
	assert!(state(&app).history.is_none());
	assert!(!state(&app).history_available);
	assert_eq!(actions(&db)[0], 7);
	assert_eq!(db.entry_history("other").unwrap().len(), 1);
	saved(&mut app);

	history(&mut app, HistoryMessage::OpenPanel);
	for (action, label, event) in [
		(HistoryMessage::ClearAll, "Clear all history", 70),
		(HistoryMessage::ClearLog, "Clear change log", 71),
	] {
		history(&mut app, action.clone());
		assert!(
			state(&app)
				.status
				.ends_with(&format!("Press {label} again to confirm."))
		);
		history(&mut app, action);
		assert_eq!(actions(&db)[0], event);
		assert!(db.entry_history("other").unwrap().is_empty());
		saved(&mut app);
	}
	assert_eq!(actions(&db), [71]);
}

#[test]
fn history_tabs_wipe_reveals_and_restore_refreshes_the_editor_and_tags() {
	let fixture = persistence::MergeFixture::new("history-restore");
	let mut app = app(fixture.opened());
	let db = state(&app).vault.database.clone();
	set_history(&db, HistoryState::On);
	put_saved(&db, "base", "older edit", "past", EntryKind::Login);
	put_saved(&db, "base", "current edit", "present", EntryKind::Login);
	state_mut(&mut app).refresh_list();
	open_entry(&mut app, "base");
	assert!(state(&app).history_available);
	let _ = update(
		&mut app,
		Message::PasswordEntryUsernameInput("draft".into()),
	);
	history(&mut app, HistoryMessage::OpenEntry);
	let view = entry_view(&app);
	let items = view.items.as_ref().unwrap();
	let (latest, oldest) = (items[0].stamp, items[1].stamp);
	assert!(latest > oldest);
	assert_eq!(view.selected, Some(latest));
	assert!(view.secrets.is_empty());
	history(&mut app, HistoryMessage::Restore(latest));
	assert!(
		state(&app)
			.status
			.contains("Set or revert the edits to 'base'")
	);
	history(&mut app, HistoryMessage::Reveal(latest));
	assert_eq!(
		entry_view(&app).secrets[&field::PASSWORD].as_str(),
		"older edit"
	);
	history(&mut app, HistoryMessage::Select(oldest));
	assert!(entry_view(&app).secrets.is_empty());
	history(&mut app, HistoryMessage::Reveal(oldest));
	saved(&mut app);
	assert_eq!(entry_view(&app).selected, Some(oldest));
	assert!(entry_view(&app).secrets.is_empty());
	history(&mut app, HistoryMessage::Reveal(oldest));
	history(&mut app, HistoryMessage::Back);
	assert!(state(&app).history.is_none());
	let _ = update(&mut app, Message::PasswordEntryRevert);
	history(&mut app, HistoryMessage::OpenEntry);
	assert!(entry_view(&app).secrets.is_empty());
	history(&mut app, HistoryMessage::Reveal(latest));
	history(&mut app, HistoryMessage::Restore(latest));
	assert!(state(&app).history.is_none());
	assert!(state(&app).unsaved);
	assert!(state(&app).set_names.contains_key("base"));
	assert_eq!(state(&app).password_entry.get_name(), "base");
	assert_eq!(
		state(&app).password_entry.get_password().as_str(),
		"older edit"
	);
	assert_eq!(
		state(&app).rows[0]
			.tags
			.iter()
			.map(|tag| tag.as_str())
			.collect::<Vec<_>>(),
		["past"]
	);
	assert!(db.query("past").is_some());
	assert!(db.query("present").is_none());
	let _ = update(&mut app, Message::Save);
	assert_eq!(
		db.entry_history("base").unwrap()[0]
			.entry
			.get_password()
			.as_str(),
		"current edit"
	);
	saved(&mut app);
	history(&mut app, HistoryMessage::OpenEntry);
	let stamp = entry_view(&app).selected.unwrap();
	history(&mut app, HistoryMessage::Reveal(stamp));
	let _ = update(&mut app, Message::Lock);
	assert!(matches!(app, AppState::Locked(_)));
}

#[test]
fn a_selected_sibling_has_no_history_action_and_edit_entry_cannot_restore_over_siblings() {
	let db = crate::storage::test_database();
	set_history(&db, HistoryState::On);
	put_saved(&db, "base", "original", "", EntryKind::Login);
	let bytes = db.encode(false, KdfParams::DEBUG).unwrap();
	let envelope = Envelope::parse(&bytes, KdfParams::DEBUG).unwrap();
	let peer = db.open_peer(&envelope).unwrap();
	put_saved(&db, "base", "ours", "", EntryKind::Login);
	put_saved(&peer, "base", "theirs", "", EntryKind::Login);
	let (merged, _) = merge(&db, &peer).unwrap();
	let mut app = app(OpenedVault::for_test(merged));
	open_entry(&mut app, "base");
	assert!(state(&app).version_selected.is_some());
	assert_eq!(action_groups(&app)[0].children().len(), 1);
	history(&mut app, HistoryMessage::OpenEntry);
	assert!(state(&app).history.is_none());
	let _ = update(&mut app, Message::SiblingTab(None));
	history(&mut app, HistoryMessage::OpenEntry);
	let stamp = entry_view(&app).selected.unwrap();
	history(&mut app, HistoryMessage::Restore(stamp));
	assert_eq!(
		state(&app).status,
		"Settle the versions of 'base' before restoring."
	);
	assert!(!state(&app).unsaved);
}

#[test]
fn a_merge_reloads_entry_history_and_invalidates_its_clear_and_reveal() {
	let fixture = persistence::MergeFixture::new("history-entry-merge");
	let mut app = app(fixture.opened());
	history(&mut app, HistoryMessage::OpenPanel);
	history(&mut app, HistoryMessage::Choose(HistoryState::On));
	history(&mut app, HistoryMessage::ChangeSetting);
	history(&mut app, HistoryMessage::ChangeSetting);
	saved(&mut app);
	history(&mut app, HistoryMessage::Back);
	let db = state(&app).vault.database.clone();
	put(&db, "base", "local current", "", EntryKind::Login);
	let _ = update(&mut app, Message::Save);
	saved(&mut app);
	open_entry(&mut app, "base");
	history(&mut app, HistoryMessage::OpenEntry);
	let selected = entry_view(&app).selected.unwrap();
	history(&mut app, HistoryMessage::Reveal(selected));
	fixture.peer_on_bucket(|peer| put(peer, "base", "peer current", "", EntryKind::Login));
	let (token, stage) = fixture.start_editor_save(&state(&app).vault);
	assert!(matches!(stage, SaveStage::Merge(_)));
	state_mut(&mut app).saving = true;
	history(&mut app, HistoryMessage::ClearEntry);
	assert!(state(&app).history_question.is_some());
	let _ = update(
		&mut app,
		Message::SaveStage(token, Arc::new(Mutex::new(Some(stage)))),
	);
	assert!(state(&app).history_question.is_none());
	assert!(entry_view(&app).secrets.is_empty());
	assert_eq!(entry_view(&app).selected, Some(selected));
	assert_eq!(entry_view(&app).items.as_ref().unwrap().len(), 2);
	saved(&mut app);
	let before = revision(&app);
	history(&mut app, HistoryMessage::ClearEntry);
	assert_eq!(revision(&app), before);
	assert!(
		state(&app)
			.status
			.ends_with("Press Clear history again to confirm.")
	);
}

fn damaged_vault(name: &str, field_id: u8) -> Database {
	let db = crate::storage::test_database();
	set_history(&db, HistoryState::On);
	put_saved(&db, "example", "first", "", EntryKind::Login);
	put_saved(&db, "example", "second", "", EntryKind::Login);
	let envelope = Envelope::parse(
		&db.encode(false, KdfParams::DEBUG).unwrap(),
		KdfParams::DEBUG,
	)
	.unwrap();
	let bytes = db.serialize();
	let mut edited = Zeroizing::new(Vec::new());
	for (tag, raw) in format::deserialize_records(&bytes).unwrap() {
		let mut fields = FieldAtlas::deserialize(raw).unwrap();
		let value;
		let record = if tag == TAG_PASSWORD && fields.get_str(field::NAME) == Some(name) {
			fields.set(field_id, &[0xff]);
			value = fields.serialize();
			&value
		} else {
			raw
		};
		edited.push(tag);
		edited.extend_from_slice(&(record.len() as u32).to_le_bytes());
		edited.extend_from_slice(record);
	}
	let key = [42; 32];
	let encrypted = crypto::encrypt(
		&crypto::compress(&edited),
		&key,
		&envelope.nonce,
		&envelope.aad,
	);
	let file = format::encode_envelope(&envelope.mirror, &encrypted);
	let envelope = Envelope::parse(&file, KdfParams::DEBUG).unwrap();
	Database::open(&envelope, SecretMemory::from_bytes(&key).unwrap())
		.map_err(|(_, error)| error)
		.unwrap()
}

#[test]
fn a_damaged_history_setting_or_log_can_be_replaced_from_the_panel() {
	let fixture = persistence::MergeFixture::new("history-damaged-setting");
	let mut vault = fixture.opened();
	// Use the fixture directory and verified save path with a synthetic vault.
	vault.database = damaged_vault("Keptino merge record", 34);
	let mut app = app(vault);
	open_entry(&mut app, "example");
	history(&mut app, HistoryMessage::OpenEntry);
	assert!(matches!(
		entry_view(&app).items,
		Err(MergeHold::DamagedHistorySetting)
	));
	history(&mut app, HistoryMessage::ClearEntry);
	assert!(state(&app).history_question.is_none());
	history(&mut app, HistoryMessage::Back);
	history(&mut app, HistoryMessage::OpenPanel);
	assert_eq!(panel(&app).setting, Err(MergeHold::DamagedHistorySetting));
	assert!(panel(&app).choice.is_none());
	history(&mut app, HistoryMessage::Choose(HistoryState::Off));
	history(&mut app, HistoryMessage::ChangeSetting);
	assert!(
		state(&app)
			.status
			.contains("clears the history of every entry")
	);
	history(&mut app, HistoryMessage::ChangeSetting);
	assert_eq!(panel(&app).setting, Ok(HistoryState::Off));
	assert!(
		state(&app)
			.vault
			.database
			.entry_history("example")
			.unwrap()
			.is_empty()
	);

	let fixture = persistence::MergeFixture::new("history-damaged-log");
	let mut vault = fixture.opened();
	vault.database = damaged_vault("Keptino merge record", 35);
	let mut app = self::app(vault);
	history(&mut app, HistoryMessage::OpenPanel);
	assert!(matches!(panel(&app).log, Err(MergeHold::DamagedChangeLog)));
	history(&mut app, HistoryMessage::ClearLog);
	history(&mut app, HistoryMessage::ClearLog);
	assert_eq!(actions(&state(&app).vault.database), [71]);
}

#[test]
fn damaged_entry_history_warns_on_delete_and_can_be_cleared() {
	let fixture = persistence::MergeFixture::new("history-damaged-entry");
	let mut vault = fixture.opened();
	vault.database = damaged_vault("example", 18);
	let mut app = app(vault);
	open_entry(&mut app, "example");
	assert!(state(&app).history_available);
	let _ = update(&mut app, Message::PasswordEntryDelete);
	assert!(state(&app).status.contains("This deletes its history too."));
	history(&mut app, HistoryMessage::OpenEntry);
	assert!(matches!(
		entry_view(&app).items,
		Err(MergeHold::DamagedEntryHistory)
	));
	history(&mut app, HistoryMessage::ClearEntry);
	history(&mut app, HistoryMessage::ClearEntry);
	assert!(state(&app).history.is_none());
	assert!(!state(&app).history_available);
	assert_eq!(actions(&state(&app).vault.database)[0], 7);
}

fn action_groups(app: &AppState) -> Vec<iced::advanced::layout::Node> {
	use iced::advanced::{layout, widget::Tree};
	let model = state(app).editor_view();
	let mut actions = components::action_row(&model);
	let mut tree = Tree::new(actions.as_widget());
	let renderer = iced::Renderer::new(iced::Font::DEFAULT, iced::Pixels(16.0));
	let content = Size::new(WINDOW_SIZE.width - 32.0, 100.0);
	let layout = |actions: &mut Element<'_, Message>, tree: &mut Tree, size| {
		actions
			.as_widget_mut()
			.layout(tree, &renderer, &layout::Limits::new(Size::ZERO, size))
	};
	let node = layout(&mut actions, &mut tree, content);
	let roomy = layout(&mut actions, &mut tree, Size::new(1600.0, content.height));
	for (index, (group, natural)) in node.children().iter().zip(roomy.children()).enumerate() {
		let bounds = group.bounds();
		assert!(bounds.x + bounds.width <= content.width + 0.1);
		// The spacer takes leftover width. Each control keeps its natural width.
		if index != 1 {
			assert!(
				bounds.width >= natural.bounds().width - 0.1,
				"{}: {bounds:?}",
				model.entry.kind().label()
			);
		}
		for (button, natural) in group.children().iter().zip(natural.children()) {
			let local = button.bounds();
			assert!(bounds.x + local.x + local.width <= content.width + 0.1);
			assert!(local.width >= natural.bounds().width - 0.1);
		}
	}
	node.children().to_vec()
}

fn draw_screen(app: &AppState) -> Vec<u8> {
	use iced::advanced::{
		Layout, layout, mouse,
		renderer::{self, Headless},
		widget::Tree,
	};
	let mut screen = view(app);
	let mut tree = Tree::new(screen.as_widget());
	let mut renderer = iced::Renderer::new(iced::Font::DEFAULT, iced::Pixels(16.0));
	let node = screen.as_widget_mut().layout(
		&mut tree,
		&renderer,
		&layout::Limits::new(Size::ZERO, WINDOW_SIZE),
	);
	assert_eq!(node.size(), WINDOW_SIZE);
	let bounds = iced::Rectangle::with_size(WINDOW_SIZE);
	screen.as_widget().draw(
		&tree,
		&mut renderer,
		&components::theme(),
		&renderer::Style {
			text_color: crate::gui::colors::TEXT,
		},
		Layout::new(&node),
		mouse::Cursor::Unavailable,
		&bounds,
	);
	let size = Size::new(WINDOW_SIZE.width as u32, WINDOW_SIZE.height as u32);
	let pixels = renderer.screenshot(size, 1.0, crate::gui::colors::GROUND);
	assert_eq!(pixels.len(), (size.width * size.height * 4) as usize);
	let (rgba, _) = pixels.as_chunks::<4>();
	assert!(rgba.iter().any(|pixel| *pixel != rgba[0]));
	pixels
}

fn first_amber_row(frame: &[u8]) -> usize {
	let amber = crate::gui::colors::AMBER.into_rgba8();
	frame
		.as_chunks::<{ WINDOW_SIZE.width as usize * 4 }>()
		.0
		.iter()
		.position(|scanline| scanline.as_chunks::<4>().0.contains(&amber))
		.expect("the frame shows an amber question")
}

#[test]
fn panel_questions_render_next_to_the_actions_they_confirm() {
	let db = crate::storage::test_database();
	set_history(&db, HistoryState::IncludingWallets);
	let mut app = app(OpenedVault::for_test(db));
	history(&mut app, HistoryMessage::OpenPanel);
	history(&mut app, HistoryMessage::Choose(HistoryState::On));
	history(&mut app, HistoryMessage::ChangeSetting);
	let change_y = first_amber_row(&draw_screen(&app));

	history(&mut app, HistoryMessage::ClearAll);
	let clear_all_y = first_amber_row(&draw_screen(&app));
	assert!(change_y.abs_diff(clear_all_y) <= 4);

	history(&mut app, HistoryMessage::ClearLog);
	let clear_log_y = first_amber_row(&draw_screen(&app));
	assert!(clear_log_y > clear_all_y + 30);
}

#[test]
fn history_screens_and_five_button_editor_rows_render_at_the_window_size() {
	for kind in [EntryKind::Bitcoin, EntryKind::Checklist] {
		let db = crate::storage::test_database();
		set_history(&db, HistoryState::IncludingWallets);
		put_saved(&db, "example", "earlier", "", kind);
		put_saved(&db, "example", "current", "", kind);
		let mut app = app(OpenedVault::for_test(db));
		open_entry(&mut app, "example");
		let _ = update(
			&mut app,
			Message::PasswordEntryUsernameInput("draft".into()),
		);
		assert!(state(&app).draft);
		assert_eq!(action_groups(&app)[0].children().len(), 5);
		draw_screen(&app);
		history(&mut app, HistoryMessage::OpenPanel);
		history(&mut app, HistoryMessage::Choose(HistoryState::On));
		history(&mut app, HistoryMessage::ChangeSetting);
		draw_screen(&app);
		history(&mut app, HistoryMessage::Back);
		history(&mut app, HistoryMessage::OpenEntry);
		let hidden = draw_screen(&app);
		let stamp: Stamp = entry_view(&app).selected.unwrap();
		history(&mut app, HistoryMessage::Reveal(stamp));
		let revealed = draw_screen(&app);

		// The body excludes the title, tabs and action bar. A value drawn in
		// the theme's text color must change when the secret is revealed.
		let stride = WINDOW_SIZE.width as usize * 4;
		let body = 100 * stride..(WINDOW_SIZE.height as usize - 128) * stride;
		let ink = crate::gui::colors::TEXT.into_rgba8();
		assert!(
			hidden[body.clone()]
				.as_chunks::<4>()
				.0
				.iter()
				.zip(revealed[body].as_chunks::<4>().0)
				.any(|(before, after)| before != after && (*before == ink || *after == ink)),
			"{} history must draw the masked and revealed values",
			kind.label()
		);
	}
}
