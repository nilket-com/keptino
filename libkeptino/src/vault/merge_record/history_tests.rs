use super::super::tests::{TestKey, fields, fixture_key, merge as bookkeeping, open, put, save};
use super::*;

type Db = Database<TestKey>;
const KEY: [u8; 32] = [79; 32];
const SALT: [u8; 32] = [80; 32];
const NAME: &str = "login";
const WALLET: &str = "wallet";

fn vault() -> Db {
	Db::new(TestKey(KEY), "history", &SALT)
}

fn reopen(bytes: &[u8]) -> Db {
	open(bytes, TestKey(KEY))
}

fn state(db: &Db, state: HistoryState, writer: &mut Option<[u8; 16]>) -> Vec<u8> {
	db.save_history_setting_with(state, false, KdfParams::DEBUG, *writer, |_, last, _| {
		*writer = last;
		Ok::<_, FormatError>(())
	})
	.unwrap()
	.expect("the setting changed")
}

fn clear(db: &Db, name: Option<&str>) -> Result<Vec<u8>, FormatError> {
	db.save_clearing_history_with(name, false, KdfParams::DEBUG, None, |_, _, _| Ok(()))
}

fn values(db: &Db, name: &str) -> Vec<String> {
	db.entry_history(name)
		.unwrap()
		.into_iter()
		.map(|item| item.entry.get_password().to_string())
		.collect()
}

fn active() -> (Db, Vec<u8>, Option<[u8; 16]>) {
	let db = vault();
	let mut writer = None;
	put(&db, NAME, "base");
	save(&db, &mut writer);
	let base = state(&db, HistoryState::On, &mut writer);
	(db, base, writer)
}

fn stamp(db: &Db, name: &str) -> Stamp {
	Stamp::decode(fields(db, name).get(STAMP).unwrap()).unwrap()
}

fn wallet(db: &Db, value: &str) {
	let mut entry = db.get_password_entry_by_name(WALLET).unwrap_or_default();
	entry.set_name(WALLET);
	entry.set_kind(EntryKind::Bitcoin);
	entry.set_password(value);
	assert!(db.set_password_entry(entry));
}

fn joined(a: &Db, b: &Db) -> Db {
	super::super::merge(a, b).unwrap().0
}

fn change_field(db: &Db, name: Option<&str>, id: u8, bytes: &[u8]) {
	let mut store = db.write();
	let position = name.map_or_else(
		|| store.merge_record.as_ref().unwrap().0,
		|name| store.index_by_name[&password_key(name)],
	);
	let mut fields = store.fields_at(position);
	fields.set(id, bytes);
	store
		.entries
		.set(position, TAG_PASSWORD, &fields.serialize());
}

#[test]
fn captures_only_committed_content_and_restores_under_the_current_name() {
	let db = vault();
	assert_eq!(db.history_setting().unwrap(), HistoryState::Off);
	let mut writer = None;
	put(&db, NAME, "initial");
	save(&db, &mut writer);
	put(&db, NAME, "base");
	save(&db, &mut writer);
	assert!(values(&db, NAME).is_empty());
	state(&db, HistoryState::On, &mut writer);
	let previous = stamp(&db, NAME);

	put(&db, NAME, "first unsaved edit");
	put(&db, NAME, "base");
	save(&db, &mut writer);
	assert_eq!(stamp(&db, NAME), previous);
	assert!(values(&db, NAME).is_empty());

	db.rename(NAME, "backup").unwrap();
	put(&db, "backup", "edit that is undone");
	put(&db, "backup", "base");
	save(&db, &mut writer);
	assert!(values(&db, "backup").is_empty());
	let previous = stamp(&db, "backup");

	db.rename("backup", "inbox").unwrap();
	put(&db, "inbox", "discarded");
	put(&db, "inbox", "current");
	assert!(values(&db, "inbox").is_empty());
	let before = db.serialize();
	let failure = db.save_with(false, KdfParams::DEBUG, writer, |_, _, _| {
		Err(FormatError::Damaged)
	});
	assert_eq!(failure, Err(FormatError::Damaged));
	assert_eq!(&*before, &*db.serialize());
	assert!(values(&db, "inbox").is_empty());
	let saved = save(&db, &mut writer);
	let reopened = reopen(&saved);
	let item = reopened.entry_history("inbox").unwrap().remove(0);
	assert_eq!(item.stamp, previous);
	assert_eq!(item.writer_id, previous.writer);
	assert_eq!(item.wall_time_ms, previous.wall_time_ms());
	assert!(!item.derived);
	assert_eq!(item.entry.get_name(), "backup");
	assert_eq!(item.entry.get_password().as_str(), "base");

	reopened.restore_history("inbox", previous).unwrap();
	assert_eq!(reopened.names(), ["inbox"]);
	assert_eq!(values(&reopened, "inbox"), ["base"]);
	let file = save(&reopened, &mut writer);
	let reopened = reopen(&file);
	assert_eq!(values(&reopened, "inbox"), ["current", "base"]);
	assert_eq!(reopened.change_log().unwrap()[0].action, CHANGED);
	assert_eq!(
		reopened
			.get_password_entry_by_name("inbox")
			.unwrap()
			.get_password()
			.as_str(),
		"base"
	);
}

#[test]
fn setting_changes_clear_all_history_and_wallets_require_opt_in() {
	let (db, _, mut writer) = active();
	let first = bookkeeping(&db);
	let first = HistorySetting::decode(first.get(HISTORY_SETTING).unwrap()).unwrap();
	assert_eq!(first.epoch, Some(first.stamp));
	wallet(&db, "old wallet");
	save(&db, &mut writer);
	wallet(&db, "new wallet");
	put(&db, NAME, "changed");
	let before = save(&db, &mut writer);
	assert!(values(&db, WALLET).is_empty());
	assert_eq!(values(&db, NAME), ["base"]);
	let revision = db.revision();
	let mut persisted = false;
	let unchanged = db
		.save_history_setting_with(
			HistoryState::On,
			false,
			KdfParams::DEBUG,
			writer,
			|_, _, _| {
				persisted = true;
				Ok::<_, FormatError>(())
			},
		)
		.unwrap();
	assert!(unchanged.is_none());
	assert!(!persisted);
	assert_eq!(db.revision(), revision);

	state(&db, HistoryState::IncludingWallets, &mut writer);
	let second = bookkeeping(&db);
	let second = HistorySetting::decode(second.get(HISTORY_SETTING).unwrap()).unwrap();
	assert!(second.stamp > first.stamp);
	assert_eq!(second.epoch, Some(second.stamp));
	let event = &db.change_log().unwrap()[0];
	assert_eq!(
		(event.action, event.history_state),
		(HISTORY_ON, Some(HistoryState::IncludingWallets as u8))
	);
	assert!(values(&db, NAME).is_empty());
	assert!(values(&joined(&reopen(&before), &db), NAME).is_empty());

	wallet(&db, "third wallet");
	put(&db, NAME, "new login");
	let stale = reopen(&save(&db, &mut writer));
	assert_eq!(values(&db, WALLET), ["new wallet"]);
	assert_eq!(values(&db, NAME), ["changed"]);
	state(&db, HistoryState::On, &mut writer);
	let event = &db.change_log().unwrap()[0];
	assert_eq!(
		(event.action, event.history_state),
		(HISTORY_OFF, Some(HistoryState::On as u8))
	);
	assert!(values(&db, WALLET).is_empty());
	assert!(values(&db, NAME).is_empty());
	state(&db, HistoryState::IncludingWallets, &mut writer);
	assert!(values(&joined(&stale, &db), WALLET).is_empty());
	state(&db, HistoryState::Off, &mut writer);
	assert_eq!(
		db.change_log().unwrap()[0].history_state,
		Some(HistoryState::Off as u8)
	);
}

#[test]
fn clearing_has_covered_removals_and_is_transactional() {
	let (db, _, mut writer) = active();
	put(&db, NAME, "v2");
	let stale = reopen(&save(&db, &mut writer));
	let primary = stamp(&db, NAME);

	put(&db, NAME, "v3");
	assert_eq!(
		clear(&db, Some(NAME)),
		Err(FormatError::UnsavedHistoryClearChanges)
	);
	assert_eq!(
		db.save_history_setting_with(
			HistoryState::Off,
			false,
			KdfParams::DEBUG,
			writer,
			|_, _, _| Ok(())
		),
		Err(FormatError::UnsavedHistorySettingChanges)
	);
	put(&db, NAME, "v2");
	let before = db.serialize();
	assert_eq!(
		db.save_clearing_history_with(Some(NAME), false, KdfParams::DEBUG, writer, |_, _, _| Err(
			FormatError::Damaged
		)),
		Err(FormatError::Damaged)
	);
	assert_eq!(
		db.save_history_setting_with(
			HistoryState::Off,
			false,
			KdfParams::DEBUG,
			writer,
			|_, _, _| Err(FormatError::Damaged)
		),
		Err(FormatError::Damaged)
	);
	assert_eq!(&*before, &*db.serialize());
	assert_eq!(values(&db, NAME), ["base"]);
	assert_eq!(db.history_setting().unwrap(), HistoryState::On);
	assert_eq!(
		clear(&db, Some("missing")),
		Err(FormatError::HistoryEntryMissing)
	);
	clear(&db, Some(NAME)).unwrap();
	assert_eq!(stamp(&db, NAME), primary);
	let events = db.change_log().unwrap();
	assert_eq!(events[0].action, ENTRY_HISTORY_CLEARED);
	assert_eq!(events[0].entry_name.as_deref().unwrap().as_str(), NAME);
	for result in [joined(&db, &stale), joined(&stale, &db)] {
		assert!(values(&result, NAME).is_empty());
		assert!(values(&joined(&result, &stale), NAME).is_empty());
	}

	db.delete_password_entry(NAME);
	save(&db, &mut writer);
	put(&stale, NAME, "phone edit");
	save(&stale, &mut None);
	let merged = joined(&db, &stale);
	assert!(values(&merged, NAME).is_empty());
	assert_eq!(
		merged
			.get_password_entry_by_name(NAME)
			.unwrap()
			.get_password()
			.as_str(),
		"phone edit"
	);
	clear(&merged, None).unwrap();
	assert_eq!(merged.change_log().unwrap()[0].action, HISTORY_CLEARED);
	assert!(values(&merged, NAME).is_empty());
}

#[test]
fn settling_siblings_keeps_only_rejected_versions_in_history() {
	let (db, base, mut writer) = active();
	let peer = reopen(&base);
	put(&db, NAME, "left");
	save(&db, &mut writer);
	put(&peer, NAME, "right");
	save(&peer, &mut None);
	let merged = joined(&db, &peer);
	let sides = merged.siblings(NAME).unwrap();
	let chosen = sides[1].stamp;
	let rejected = sides[0].entry.get_password();
	let fork = reopen(&save(&merged, &mut None));
	merged.keep_one(NAME, chosen).unwrap();
	assert_eq!(values(&merged, NAME), ["base"]);
	save(&merged, &mut None);
	assert_eq!(values(&merged, NAME), [rejected.as_str(), "base"]);
	let stale = joined(&merged, &peer);
	assert_eq!(values(&stale, NAME), [rejected.as_str(), "base"]);
	assert_eq!(stale.siblings(NAME).unwrap().len(), 1);

	fork.keep_both(NAME, chosen, "second").unwrap();
	save(&fork, &mut None);
	assert_eq!(values(&fork, NAME), ["base"]);
	assert!(values(&fork, "second").is_empty());
}

#[test]
fn lower_epoch_histories_drop_in_both_groupings() {
	let (x, base, mut writer) = active();
	let y = reopen(&base);
	let off = reopen(&base);
	put(&x, NAME, "s");
	let z = reopen(&save(&x, &mut writer));
	put(&x, NAME, "u");
	save(&x, &mut writer);
	// The setting winner has not seen s or u. A stale replica still holds s live.
	state(&off, HistoryState::Off, &mut None);
	state(&y, HistoryState::IncludingWallets, &mut None);
	for (a, b, c) in [(&x, &y, &z), (&x, &off, &y)] {
		for result in [joined(&joined(a, b), c), joined(a, &joined(b, c))] {
			assert_eq!(
				result
					.get_password_entry_by_name(NAME)
					.unwrap()
					.get_password()
					.as_str(),
				"u"
			);
			assert!(values(&result, NAME).is_empty());
		}
	}
	let carried = reopen(&save(&x, &mut writer));
	state(&x, HistoryState::IncludingWallets, &mut writer);
	for result in [joined(&x, &carried), joined(&carried, &x)] {
		assert!(values(&result, NAME).is_empty());
		assert!(values(&joined(&carried, &result), NAME).is_empty());
	}
}

#[test]
fn generated_replicas_agree_below_caps_and_converge_on_replay() {
	let (db, base, mut writer) = active();
	let peer = reopen(&base);
	put(&db, NAME, "left common");
	put(&peer, NAME, "right common");
	save(&db, &mut writer);
	save(&peer, &mut None);
	let common = save(&joined(&db, &peer), &mut None);
	let replicas: Vec<_> = (0..3)
		.map(|side| {
			(0..8)
				.map(|op| {
					let db = reopen(&common);
					match op {
						0 => {}
						1 => {
							put(&db, NAME, &format!("edit {side}"));
							save(&db, &mut None);
						}
						2 => {
							state(&db, HistoryState::Off, &mut None);
						}
						3 => {
							state(&db, HistoryState::IncludingWallets, &mut None);
						}
						4 => {
							state(&db, HistoryState::IncludingWallets, &mut None);
							put(&db, NAME, &format!("wallet mode edit {side}"));
							save(&db, &mut None);
						}
						5 => {
							clear(&db, Some(NAME)).unwrap();
						}
						6 => {
							db.delete_password_entry(NAME);
							save(&db, &mut None);
						}
						_ => {
							let chosen = db.siblings(NAME).unwrap()[side % 2].stamp;
							db.keep_one(NAME, chosen).unwrap();
							save(&db, &mut None);
						}
					}
					db
				})
				.collect::<Vec<_>>()
		})
		.collect();
	let shape = |db: &Db| {
		let versions = if db.entry_kind(NAME).is_some() {
			(
				db.siblings(NAME)
					.unwrap()
					.into_iter()
					.map(|s| s.stamp)
					.collect(),
				db.entry_history(NAME)
					.unwrap()
					.into_iter()
					.map(|h| h.stamp)
					.collect(),
			)
		} else {
			(Vec::new(), Vec::new())
		};
		(db.history_setting().unwrap(), versions)
	};
	for a in &replicas[0] {
		for b in &replicas[1] {
			let ab = joined(a, b);
			for c in &replicas[2] {
				let left = joined(&ab, c);
				let expected = shape(&left);
				assert_eq!(expected, shape(&joined(a, &joined(b, c))));
				assert_eq!(expected, shape(&joined(&joined(c, a), b)));
				assert_eq!(expected, shape(&joined(&left, b)));
			}
		}
	}
}

#[test]
fn caps_keep_the_newest_prefix_and_never_drop_live_versions() {
	let (db, _, mut writer) = active();
	for value in ["v1", "v2", "v3", "v4"] {
		put(&db, NAME, value);
		save(&db, &mut writer);
	}
	assert_eq!(values(&db, NAME), ["v3", "v2", "v1"]);

	let (db, _, mut writer) = active();
	for (name, size) in [("small", 100), ("stop", 11000), ("newest", 6000)] {
		put(&db, name, &"p".repeat(size));
		save(&db, &mut writer);
	}
	for name in ["newest", "stop", "small"] {
		put(&db, name, "current");
	}
	save(&db, &mut writer);
	assert_eq!(values(&db, "newest")[0].len(), 6000);
	assert!(values(&db, "stop").is_empty());
	assert!(values(&db, "small").is_empty());
	for name in ["newest", "stop", "small"] {
		assert_eq!(
			db.get_password_entry_by_name(name)
				.unwrap()
				.get_password()
				.as_str(),
			"current"
		);
	}
	put(&db, "oversized", &"b".repeat(MAX_BYTES + 1));
	save(&db, &mut writer);
	put(&db, "oversized", "new");
	save(&db, &mut writer);
	assert!(values(&db, "oversized").is_empty());
}

#[test]
fn malformed_history_is_opaque_to_ordinary_saves_and_clearable() {
	let (db, _, mut writer) = active();
	put(&db, NAME, "current");
	save(&db, &mut writer);
	let good = fields(&db, NAME).take(HISTORY).unwrap();
	let mut wrong = good.to_vec();
	wrong.push(1);
	change_field(&db, Some(NAME), HISTORY, &wrong);
	assert!(matches!(
		db.entry_history(NAME),
		Err(MergeHold::DamagedEntryHistory)
	));
	put(&db, NAME, "edited");
	let saved = save(&db, &mut writer);
	assert_eq!(
		fields(&reopen(&saved), NAME).get(HISTORY),
		Some(wrong.as_slice())
	);
	assert!(matches!(
		super::super::merge(&db, &db),
		Err(MergeHold::DamagedEntryHistory)
	));
	clear(&db, Some(NAME)).unwrap();
	assert!(fields(&db, NAME).get(HISTORY).is_none());

	change_field(&db, Some(NAME), HISTORY, &good);
	change_field(&db, None, HISTORY_SETTING, &[255]);
	put(&db, NAME, "more");
	let saved = save(&db, &mut writer);
	assert_eq!(
		fields(&reopen(&saved), NAME).get(HISTORY),
		Some(good.as_slice())
	);
	assert!(matches!(
		db.history_setting(),
		Err(MergeHold::DamagedHistorySetting)
	));
	state(&db, HistoryState::On, &mut writer);
	assert!(fields(&db, NAME).get(HISTORY).is_none());
}

#[test]
fn table_rebuild_uses_only_wholly_valid_history_of_the_entry_kind() {
	let db = vault();
	put(&db, NAME, "base");
	save(&db, &mut None);
	let old = stamp(&db, NAME);
	let base = state(&db, HistoryState::On, &mut None);
	let peer = reopen(&base);
	put(&peer, NAME, "peer");
	let saved = save(&peer, &mut None);
	let damaged = reopen(&saved);
	change_field(&damaged, None, WRITERS, &[255]);
	change_field(&damaged, None, CHANGE_LOG, &[]);
	let rebuilt = reopen(
		&damaged
			.encode_store(&mut damaged.write(), false, KdfParams::DEBUG)
			.unwrap()
			.0,
	);
	let covers_old = |db: &Db| {
		Writers::decode(bookkeeping(db).get(WRITERS).unwrap())
			.unwrap()
			.covers(old)
	};
	assert_eq!(values(&rebuilt, NAME), ["base"]);
	assert!(covers_old(&rebuilt));
	clear(&rebuilt, None).unwrap();
	assert!(values(&joined(&rebuilt, &peer), NAME).is_empty());

	let mut record = fields(&peer, NAME);
	let mut history = read_history_form(&record).unwrap();
	let item = history.items.get_mut(&old).unwrap();
	item.set(field::KIND, crate::bitcoin::KIND.as_bytes());
	let actual = digest(item);
	item.set(DIGEST, &*actual);
	write_history(&mut record, history.epoch, history.items);
	let mut trailing = fields(&peer, NAME).take(HISTORY).unwrap();
	trailing.push(0);
	for bad in [record.get(HISTORY).unwrap(), &trailing] {
		change_field(&damaged, Some(NAME), HISTORY, bad);
		let rebuilt = reopen(
			&damaged
				.encode_store(&mut damaged.write(), false, KdfParams::DEBUG)
				.unwrap()
				.0,
		);
		assert!(!covers_old(&rebuilt));
		assert!(matches!(
			rebuilt.entry_history(NAME),
			Err(MergeHold::DamagedEntryHistory)
		));
	}
}

#[test]
fn setting_changes_and_clears_keep_later_kind_records_as_read() {
	let (db, _, mut writer) = active();
	let name = "later";
	let mut bytes = Vec::new();
	for (id, value) in [
		(HISTORY, &b"later history"[..]),
		(field::KIND, &b"later-kind"[..]),
		(field::KIND, &b"still-later-kind"[..]),
		(field::NAME, name.as_bytes()),
	] {
		bytes.push(id);
		bytes.extend_from_slice(&(value.len() as u32).to_le_bytes());
		bytes.extend_from_slice(value);
	}
	db.write()
		.store_parsed_password(&FieldAtlas::deserialize(&bytes).unwrap(), &bytes);
	assert_eq!(
		clear(&db, Some(name)),
		Err(FormatError::HistoryEntryLaterKind)
	);
	clear(&db, None).unwrap();
	let file = state(&db, HistoryState::IncludingWallets, &mut writer);
	let db = reopen(&file);
	let read = db.read();
	let position = read.index_by_name[&password_key(name)];
	assert_eq!(&*read.entries.get(position).unwrap().1, &bytes);
}

#[test]
fn merge_checks_live_and_historical_digests_for_the_same_stamp() {
	let (db, base, mut writer) = active();
	let old = stamp(&db, NAME);
	let live = reopen(&base);
	put(&db, NAME, "current");
	save(&db, &mut writer);
	assert_eq!(values(&joined(&live, &db), NAME), ["base"]);
	let mut record = fields(&db, NAME);
	let mut history = read_history_form(&record).unwrap();
	let item = history.items.get_mut(&old).unwrap();
	item.set(field::PASSWORD, b"different content");
	let actual = digest(item);
	item.set(DIGEST, &*actual);
	write_history(&mut record, history.epoch, history.items);
	change_field(&db, Some(NAME), HISTORY, record.get(HISTORY).unwrap());
	assert!(matches!(
		super::super::merge(&live, &db),
		Err(MergeHold::ConflictingWrite)
	));
}

#[test]
fn history_in_a_live_sibling_holds_the_merge() {
	let (db, base, mut writer) = active();
	let peer = reopen(&base);
	put(&db, NAME, "left");
	save(&db, &mut writer);
	put(&peer, NAME, "right");
	save(&peer, &mut None);
	let both = joined(&db, &peer);
	let entry = fields(&both, NAME);
	let mut bytes = entry.get(SIBLINGS).unwrap();
	let sibling = next_sibling(&mut bytes).unwrap();
	let mut sibling = FieldAtlas::deserialize(sibling).unwrap();
	sibling.set(HISTORY, b"data");
	let encoded = sibling.serialize();
	let mut frame = (encoded.len() as u32).to_le_bytes().to_vec();
	frame.extend_from_slice(&encoded);
	change_field(&both, Some(NAME), SIBLINGS, &frame);
	assert!(matches!(
		super::super::merge(&db, &both),
		Err(MergeHold::LaterKind)
	));
}

#[test]
fn merge_drops_optional_history_at_the_cap_and_replays_the_result() {
	let (db, _, mut writer) = active();
	put(&db, "older", &"p".repeat(9000));
	save(&db, &mut writer);
	put(&db, "newer", &"p".repeat(9000));
	let peer = reopen(&save(&db, &mut writer));
	put(&db, "older", "left");
	save(&db, &mut writer);
	put(&peer, "newer", "right");
	save(&peer, &mut None);
	assert_eq!(values(&db, "older")[0].len(), 9000);
	let merged = joined(&db, &peer);
	for result in [
		joined(&peer, &db),
		joined(&merged, &db),
		joined(&merged, &peer),
	] {
		assert!(values(&result, "older").is_empty());
		assert_eq!(values(&result, "newer")[0].len(), 9000);
		assert_eq!(result.siblings("older").unwrap().len(), 1);
		assert_eq!(result.siblings("newer").unwrap().len(), 1);
	}
}

#[test]
fn history_yields_to_the_database_budget() {
	let (db, _, mut writer) = active();
	for value in [&"p".repeat(1000), "small", "current"] {
		put(&db, NAME, value);
		save(&db, &mut writer);
	}
	assert_eq!(values(&db, NAME).len(), 3);
	let mut store = db.write();
	let base = read_history_form(&store.fields_at(store.index_by_name[&password_key(NAME)]))
		.unwrap()
		.items
		.first_key_value()
		.map(|(_, item)| item_size(item))
		.unwrap();
	let size = store.entries.serialized_len();
	let fill = format::MAX_DATABASE_BYTES - size + base + 1;
	let first = store.next_id;
	// Budget guards use ciphertext lengths so these two filler records never
	// need to be encrypted or opened.
	let filler = |key: &Arc<TestKey>, size: usize| {
		(
			TAG_META,
			ProtectedBytes {
				ciphertext: vec![0; size - 5 + 16],
				nonce: [0; NONCE_SIZE],
				key: Arc::clone(key),
			},
		)
	};
	let key = Arc::clone(&store.entries.key);
	store.entries.entries.insert(first, filler(&key, fill / 2));
	store
		.entries
		.entries
		.insert(first + 1, filler(&key, fill - fill / 2));
	store
		.check_history_free_budget(SaveAction::Ordinary)
		.unwrap();
	store.fit_history_budget().unwrap();
	assert!(store.entries.serialized_len() <= format::MAX_DATABASE_BYTES);
	store
		.entries
		.entries
		.insert(first, filler(&key, fill / 2 + MAX_BYTES));
	assert_eq!(
		store.check_history_free_budget(SaveAction::Ordinary),
		Err(FormatError::TooLarge)
	);
	assert_eq!(store.fit_history_budget(), Err(FormatError::TooLarge));
	drop(store);
	assert_eq!(values(&db, NAME), ["small"]);
}

const FIXTURE_SALT: [u8; 32] = [108; 32];
const FIXTURE_NAME: &str = "history-fixture";
const FIXTURE_PATH: &str = "../android/droid/tests/fixtures/linux-debug-history.keptino";

#[test]
#[ignore = "writes a new synthetic fixture only when a path is supplied"]
fn generate_history_fixture() {
	use std::io::Write;
	let path = std::env::var_os("KEPTINO_0104_FIXTURE").expect("supply a new fixture path");
	let db = Db::new(fixture_key(&FIXTURE_SALT), FIXTURE_NAME, &FIXTURE_SALT);
	let mut writer = None;
	state(&db, HistoryState::IncludingWallets, &mut writer);
	put(&db, NAME, "first login");
	wallet(&db, "first wallet");
	save(&db, &mut writer);
	put(&db, NAME, "current login");
	wallet(&db, "current wallet");
	let bytes = save(&db, &mut writer);
	std::fs::OpenOptions::new()
		.create_new(true)
		.write(true)
		.open(path)
		.unwrap()
		.write_all(&bytes)
		.unwrap();
}

#[test]
fn committed_history_fixture_opens_and_recomputes_parity() {
	let file =
		std::fs::read(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(FIXTURE_PATH)).unwrap();
	assert_eq!(
		format::encode_shards(&format::decode_shards(&file).unwrap()),
		file
	);
	let db = open(&file, fixture_key(&FIXTURE_SALT));
	assert_eq!(db.meta("db_name").as_deref(), Some(FIXTURE_NAME));
	assert_eq!(
		db.history_setting().unwrap(),
		HistoryState::IncludingWallets
	);
	assert_eq!(db.names(), [NAME, WALLET]);
	assert_eq!(values(&db, NAME), ["first login"]);
	assert_eq!(values(&db, WALLET), ["first wallet"]);
}
