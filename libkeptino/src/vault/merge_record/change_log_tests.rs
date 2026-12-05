use super::super::tests::{TestKey, fields, fixture_key, merge as record, open, put, save};
use super::*;
use crate::roaming::{KeySlot, UvMode};

type Db = Database<TestKey>;
const KEY: [u8; 32] = [91; 32];
const SALT: [u8; 32] = [92; 32];

fn vault() -> Db {
	Database::new(TestKey(KEY), "change-log", &SALT)
}

fn actions(db: &Db) -> Vec<u8> {
	db.change_log()
		.unwrap()
		.into_iter()
		.map(|event| event.action)
		.collect()
}

fn committed_event(db: &Db, action: u8, name: &str) -> ChangeEvent {
	let event = db.change_log().unwrap().remove(0);
	assert_eq!(event.action, action);
	assert_eq!(event.entry_name.as_deref().map(String::as_str), Some(name));
	assert_eq!(
		event.entry_id.as_ref().map(|id| id.as_slice()),
		fields(db, name).get(ENTRY_ID)
	);
	event
}

fn replace_record_field(db: &Db, id: u8, bytes: Option<&[u8]>) {
	let mut store = db.write();
	let position = store.merge_record.as_ref().unwrap().0;
	let mut fields = store.fields_at(position);
	fields.take(id);
	if let Some(bytes) = bytes {
		fields.set(id, bytes);
	}
	store
		.entries
		.set(position, TAG_PASSWORD, &fields.serialize());
}

fn raw_save(db: &Db) -> Vec<u8> {
	db.encode_store(&mut db.write(), false, KdfParams::DEBUG)
		.unwrap()
		.0
}

fn clear(db: &Db) -> Result<Vec<u8>, FormatError> {
	db.save_clearing_log_with(false, KdfParams::DEBUG, None, |_, _, _| Ok(()))
}

fn slot(db: &Db, credential: u8) {
	let slot = KeySlot::wrap(
		UvMode::TouchOnly,
		&[credential],
		[1; 32],
		&[2; 32],
		&[3; 32],
	)
	.unwrap();
	db.set_meta_entry(MetaEntry::new(&KeySlot::entry_name(0), &slot.encode()));
}

#[test]
fn classifies_committed_entry_changes_and_skips_net_zero_changes() {
	let db = vault();
	db.set_kdf(KdfParams {
		t_cost: 2,
		..KdfParams::DEBUG
	});
	let mut writer = None;
	put(&db, "mail", "initial password");
	save(&db, &mut writer);
	let added = committed_event(&db, ADDED, "mail");
	assert_eq!(actions(&db), [ADDED]);
	put(&db, "mail", "intermediate password");
	put(&db, "mail", "initial password");
	save(&db, &mut writer);
	assert_eq!(actions(&db), [ADDED]);

	put(&db, "mail", "intermediate password");
	put(&db, "mail", "new password");
	save(&db, &mut writer);
	let changed = committed_event(&db, CHANGED, "mail");
	assert_eq!(added.entry_id, changed.entry_id);
	let stamped = fields(&db, "mail");
	let stamp = Stamp::decode(stamped.get(STAMP).unwrap()).unwrap();
	assert_eq!(stamp.writer, changed.writer_id);
	assert_eq!(stamp.wall_time_ms(), changed.wall_time_ms);
	assert!(
		read_log(record(&db).get(CHANGE_LOG).unwrap())
			.unwrap()
			.contains_key(&stamp)
	);

	db.rename("mail", "inbox").unwrap();
	save(&db, &mut writer);
	assert_eq!(
		committed_event(&db, RENAMED, "inbox").entry_id,
		added.entry_id
	);
	assert!(db.change_log().unwrap().iter().all(|event| {
		event
			.entry_name
			.as_ref()
			.is_some_and(|name| name.as_str() == "inbox")
	}));
	db.rename("inbox", "archive").unwrap();
	put(&db, "archive", "another password");
	save(&db, &mut writer);
	committed_event(&db, CHANGED, "archive");

	put(&db, "archive", "edit before delete");
	assert!(db.delete_password_entry("archive"));
	put(&db, "archive", "replacement password");
	save(&db, &mut writer);
	let log = db.change_log().unwrap();
	assert_eq!(
		log.iter().map(|event| event.action).collect::<Vec<_>>(),
		[DELETED, ADDED, CHANGED, RENAMED, CHANGED, ADDED]
	);
	assert_eq!(
		log[0].deleted_name.as_deref().map(String::as_str),
		Some("archive")
	);
	assert_eq!(log[0].entry_id, added.entry_id);
	assert!(log[0].entry_name.is_none());
	assert_ne!(log[1].entry_id, added.entry_id);
	assert!(log[2..].iter().all(|event| event.entry_name.is_none()));
}

#[test]
fn delete_names_are_utf8_bounded_and_frames_hold_no_secret_fields() {
	let db = vault();
	let name = format!("{}é{}", "a".repeat(63), "b".repeat(35));
	let secrets = [
		"secret password",
		"secret username",
		"secret PIN",
		"secret note",
		"secret phrase",
		"secret passphrase",
	];
	let mut entry = PasswordEntry::default();
	entry.set_name(&name);
	entry.set_password(secrets[0]);
	entry.set_username(secrets[1]);
	entry.set_pin(secrets[2]);
	entry.set_note(secrets[3]);
	assert!(db.set_password_entry(entry));
	let mut writer = None;
	save(&db, &mut writer);
	let mut wallet = PasswordEntry::default();
	wallet.set_name("wallet");
	wallet.set_bitcoin(true);
	wallet.set_password(secrets[4]);
	wallet.set_pin(secrets[5]);
	assert!(db.set_password_entry(wallet));
	save(&db, &mut writer);
	assert!(db.delete_password_entry(&name));
	save(&db, &mut writer);
	let events = db.change_log().unwrap();
	assert_eq!(
		events[0].deleted_name.as_deref().map(String::as_str),
		Some(&name[..63])
	);
	let merge = record(&db);
	let log = read_log(merge.get(CHANGE_LOG).unwrap()).unwrap();
	for bytes in log.values() {
		for secret in secrets {
			assert!(
				!bytes
					.windows(secret.len())
					.any(|candidate| candidate == secret.as_bytes())
			);
		}
	}
	assert_eq!(actions(&db), [DELETED, ADDED, ADDED]);
}

#[test]
fn protection_uses_the_saved_cost_and_the_set_of_key_credentials() {
	let db = vault();
	let mut writer = None;
	save(&db, &mut writer);
	assert!(writer.is_none());
	assert!(actions(&db).is_empty());

	db.rekey(TestKey(KEY), &[93; 32]);
	save(&db, &mut writer);
	assert_eq!(actions(&db), [PASSWORD_CHANGED]);
	let changed_cost = KdfParams {
		t_cost: 3,
		..KdfParams::DEBUG
	};
	db.rekey(TestKey(KEY), &[94; 32]);
	db.set_kdf(changed_cost);
	save(&db, &mut writer);
	assert_eq!(actions(&db), [COST_CHANGED, PASSWORD_CHANGED]);

	slot(&db, 1);
	db.rekey(TestKey(KEY), &[95; 32]);
	save(&db, &mut writer);
	assert_eq!(actions(&db), [KEY_ADDED, COST_CHANGED, PASSWORD_CHANGED]);
	slot(&db, 1);
	save(&db, &mut writer);
	assert_eq!(actions(&db), [KEY_ADDED, COST_CHANGED, PASSWORD_CHANGED]);
	db.remove_meta_entry(&KeySlot::entry_name(0));
	db.rekey(TestKey(KEY), &[96; 32]);
	db.set_kdf(KdfParams::DEBUG);
	save(&db, &mut writer);
	assert_eq!(
		actions(&db),
		[
			COST_CHANGED,
			KEY_REMOVED,
			KEY_ADDED,
			COST_CHANGED,
			PASSWORD_CHANGED
		]
	);

	slot(&db, 2);
	save(&db, &mut writer);
	db.remove_meta_entry(&KeySlot::entry_name(0));
	db.rekey(TestKey(KEY), &[97; 32]);
	save(&db, &mut writer);
	assert_eq!(&actions(&db)[..2], [KEY_REMOVED, KEY_ADDED]);
}

fn two_sides(base: &[u8], name: &str, key: &TestKey) -> (Db, Db) {
	let left = open(base, TestKey(key.0));
	let right = open(base, TestKey(key.0));
	put(&left, name, "left version");
	put(&right, name, "right version");
	save(&left, &mut None);
	save(&right, &mut None);
	(left, right)
}

#[test]
fn merge_sets_a_new_comparison_point_and_only_settlements_add_events() {
	let db = vault();
	put(&db, "site", "shared");
	let base = save(&db, &mut None);
	let (left, right) = two_sides(&base, "site", &TestKey(KEY));
	for keep_both in [false, true] {
		let (merged, _) = super::super::merge(&left, &right).unwrap();
		let before = actions(&merged);
		save(&merged, &mut None);
		assert_eq!(actions(&merged), before);
		let versions = merged.siblings("site").unwrap();
		if keep_both {
			merged
				.keep_both("site", versions[1].stamp, "new site")
				.unwrap();
		} else {
			merged.keep_one("site", versions[0].stamp).unwrap();
		}
		assert!(matches!(
			clear(&merged),
			Err(FormatError::UnsavedLogChanges)
		));
		save(&merged, &mut None);
		let actions = actions(&merged);
		let new = &actions[..actions.len() - before.len()];
		if keep_both {
			assert_eq!(new.len(), 2);
			assert!(new.contains(&SIBLINGS_RESOLVED));
			assert!(new.contains(&ADDED));
		} else {
			assert_eq!(new, [SIBLINGS_RESOLVED]);
		}
	}

	right.rekey(TestKey(KEY), &[95; 32]);
	save(&right, &mut None);
	let (merged, _) = merge_across(&left, &right, Keep::There).unwrap();
	let before = actions(&merged);
	save(&merged, &mut None);
	assert_eq!(actions(&merged), before);
}

#[test]
fn clearing_and_ordinary_saves_preserve_the_log_and_comparison_on_failed_persist() {
	let db = vault();
	let mut writer = None;
	put(&db, "site", "base");
	let base = save(&db, &mut writer);
	let original = record(&db).take(CHANGE_LOG).unwrap();
	let revision = db.revision();
	let failed = db.save_clearing_log_with(false, KdfParams::DEBUG, writer, |_, new_writer, _| {
		assert!(new_writer.is_some());
		Err(FormatError::Damaged)
	});
	assert!(matches!(failed, Err(FormatError::Damaged)));
	assert_eq!(db.revision(), revision);
	assert_eq!(record(&db).get(CHANGE_LOG), Some(&original[..]));
	assert_eq!(actions(&db), [ADDED]);
	let (merged, _) = super::super::merge(&db, &open(&base, TestKey(KEY))).unwrap();
	assert_eq!(actions(&merged), [ADDED]);
	clear(&db).unwrap();
	assert_eq!(actions(&db), [LOG_CLEARED]);

	put(&db, "site", "pending edit");
	assert!(matches!(clear(&db), Err(FormatError::UnsavedLogChanges)));
	assert!(matches!(
		db.save_with(false, KdfParams::DEBUG, writer, |_, _, _| Err(
			FormatError::Damaged
		)),
		Err(FormatError::Damaged)
	));
	assert_eq!(actions(&db), [LOG_CLEARED]);
	save(&db, &mut writer);
	assert_eq!(actions(&db), [CHANGED, LOG_CLEARED]);
	assert!(db.delete_password_entry("site"));
	assert!(matches!(clear(&db), Err(FormatError::UnsavedLogChanges)));
	save(&db, &mut writer);
	assert_eq!(actions(&db), [DELETED, CHANGED, LOG_CLEARED]);
	db.rekey(TestKey(KEY), &[94; 32]);
	assert!(matches!(clear(&db), Err(FormatError::UnsavedLogChanges)));
	assert_eq!(actions(&db), [DELETED, CHANGED, LOG_CLEARED]);
}

#[test]
fn refusing_a_save_at_the_clock_limit_keeps_the_log_and_baseline() {
	let db = vault();
	put(&db, "site", "before");
	save(&db, &mut None);
	let original = record(&db).take(WRITERS).unwrap();
	let log = record(&db).take(CHANGE_LOG).unwrap();
	let mut table = Writers::decode(&original).unwrap();
	table.observe(
		Stamp {
			clock: (MAX_WALL, u16::MAX),
			writer: [3; 8],
		},
		0,
	);
	replace_record_field(&db, WRITERS, Some(&table.encode()));
	assert!(db.delete_password_entry("site"));
	assert!(matches!(
		db.save_with(
			false,
			KdfParams::DEBUG,
			None,
			|_, _, _| -> Result<(), FormatError> {
				panic!("cannot persist after stamp exhaustion")
			}
		),
		Err(FormatError::StampExhausted)
	));
	assert_eq!(record(&db).get(CHANGE_LOG), Some(&log[..]));
	replace_record_field(&db, WRITERS, Some(&original));
	save(&db, &mut None);
	assert_eq!(actions(&db), [DELETED, ADDED]);
}

#[test]
fn a_log_that_pushes_a_save_over_budget_does_not_consume_the_event() {
	let db = vault();
	put(&db, "site", "before");
	save(&db, &mut None);
	let saved = record(&db);
	let filler = vec![0; format::MAX_FIELD_BYTES - saved.serialize().len() - 5];
	replace_record_field(&db, 99, Some(&filler));
	assert_eq!(record(&db).serialize().len(), format::MAX_FIELD_BYTES);
	assert!(db.delete_password_entry("site"));
	assert!(matches!(
		db.save_with(
			false,
			KdfParams::DEBUG,
			None,
			|_, _, _| -> Result<(), FormatError> {
				panic!("a record over the budget cannot persist")
			}
		),
		Err(FormatError::TooLarge)
	));
	assert_eq!(record(&db).get(CHANGE_LOG), saved.get(CHANGE_LOG));
	replace_record_field(&db, 99, None);
	save(&db, &mut None);
	assert_eq!(actions(&db), [DELETED, ADDED]);
}

#[test]
fn delete_only_saves_cover_the_event_even_with_a_fresh_writer_and_rebuild() {
	let db = vault();
	put(&db, "site", "base");
	let mut original_writer = None;
	save(&db, &mut original_writer);
	assert!(db.delete_password_entry("site"));
	let absent_writer = [10; 16];
	let mut writer = Some(absent_writer);
	let deleted = save(&db, &mut writer);
	let new_writer = writer.unwrap();
	assert_ne!(&new_writer[..8], &absent_writer[..8]);
	assert_ne!(&new_writer[..8], &original_writer.unwrap()[..8]);
	let removal = Stamp::from_writer_file(&new_writer);
	assert!(
		Writers::decode(record(&db).get(WRITERS).unwrap())
			.unwrap()
			.covers(removal)
	);
	replace_record_field(&db, WRITERS, Some(b"unreadable table"));
	let damaged = raw_save(&db);
	let recovered = open(&damaged, TestKey(KEY));
	assert_eq!(actions(&recovered), [DELETED, ADDED]);
	assert!(
		Writers::decode(record(&recovered).get(WRITERS).unwrap())
			.unwrap()
			.covers(removal)
	);
	clear(&recovered).unwrap();
	let (merged, _) = super::super::merge(&recovered, &open(&deleted, TestKey(KEY))).unwrap();
	assert_eq!(actions(&merged), [LOG_CLEARED]);
}

#[test]
fn reader_preserves_unknown_actions_and_malformed_log_requires_an_explicit_clear() {
	let db = vault();
	put(&db, "site", "original");
	save(&db, &mut None);
	let stamp = Stamp {
		clock: (99_999, 1),
		writer: [3; 8],
	};
	let unknown = Frame::new(99, stamp);
	replace_record_field(&db, CHANGE_LOG, Some(&unknown.bytes));
	assert_eq!(actions(&db), [99]);
	assert_eq!(db.change_log().unwrap()[0].writer_id, stamp.writer);
	assert!(db.change_log().unwrap()[0].entry_id.is_none());

	let mut malformed = unknown.bytes.to_vec();
	malformed.push(u8::MAX);
	replace_record_field(&db, CHANGE_LOG, Some(&malformed));
	replace_record_field(&db, WRITERS, Some(b"invalid table"));
	let reopened = open(&raw_save(&db), TestKey(KEY));
	assert!(
		!Writers::decode(record(&reopened).get(WRITERS).unwrap())
			.unwrap()
			.covers(stamp)
	);
	assert!(matches!(
		reopened.change_log(),
		Err(MergeHold::DamagedChangeLog)
	));
	put(&reopened, "site", "edited");
	assert!(matches!(
		clear(&reopened),
		Err(FormatError::UnsavedLogChanges)
	));
	save(&reopened, &mut None);
	assert_eq!(
		record(&reopened).get(CHANGE_LOG),
		Some(malformed.as_slice())
	);
	clear(&reopened).unwrap();
	assert_eq!(actions(&reopened), [LOG_CLEARED]);
}

#[test]
fn older_edits_derive_one_event_and_respect_prior_coverage() {
	let db = vault();
	put(&db, "site", "shared");
	save(&db, &mut None);
	let mut edited = fields(&db, "site");
	edited.set(field::PASSWORD, b"edited without an updated stamp");
	let prior_stamp = Stamp::decode(edited.get(STAMP).unwrap()).unwrap();
	let id = edited.get(ENTRY_ID).unwrap().try_into().unwrap();
	let expected = derived(&edited, id, &digest(&edited), Some(prior_stamp));
	{
		let mut store = db.write();
		let position = store.index_by_name[&password_key("site")];
		store
			.entries
			.set(position, TAG_PASSWORD, &edited.serialize());
	}
	let old = raw_save(&db);
	let one = open(&old, TestKey(KEY));
	let two = open(&old, TestKey(KEY));
	assert_eq!(*one.serialize(), *two.serialize());
	let events = one.change_log().unwrap();
	let changed = events.iter().find(|event| event.action == CHANGED).unwrap();
	assert!(changed.derived);
	assert_eq!(changed.writer_id, expected.writer);
	assert_eq!(changed.entry_id, Some(id));
	let (merged, _) = super::super::merge(&one, &two).unwrap();
	assert_eq!(
		actions(&merged)
			.iter()
			.filter(|&&action| action == CHANGED)
			.count(),
		1
	);
	let again = open(&save(&one, &mut None), TestKey(KEY));
	assert_eq!(actions(&again), actions(&one));
	clear(&again).unwrap();

	// Reinstall the older entry fields beside the table that has seen and
	// cleared their derived edit. Normalization must keep its log cleared.
	{
		let mut store = again.write();
		let position = store.index_by_name[&password_key("site")];
		store
			.entries
			.set(position, TAG_PASSWORD, &edited.serialize());
	}
	let cleared = open(&raw_save(&again), TestKey(KEY));
	assert_eq!(actions(&cleared), [LOG_CLEARED]);
}

#[test]
fn deleting_three_hundred_entries_keeps_the_same_newest_prefix_as_a_merge() {
	let db = vault();
	let names: Vec<_> = (0..300)
		.map(|i| format!("entry {i:03} {}", "x".repeat(i % 57)))
		.collect();
	for name in &names {
		put(&db, name, "secret");
	}
	save(&db, &mut None);
	let base = record(&db);
	assert_eq!(actions(&db).len(), LOG_MAX_BYTES / 34);
	for name in &names {
		assert!(db.delete_password_entry(name));
	}
	save(&db, &mut None);
	let record = record(&db);
	let bytes = record.get(CHANGE_LOG).unwrap();
	let retained = db.change_log().unwrap();
	assert!(retained.len() < LOG_MAX_EVENTS);
	assert!(retained.iter().all(|event| event.action == DELETED));
	for (event, name) in retained.iter().zip(names.iter().rev()) {
		assert!(name.starts_with(event.deleted_name.as_deref().unwrap().as_str()));
	}
	assert!(
		bytes.len() + 35 + names[names.len() - retained.len() - 1].len().min(64) > LOG_MAX_BYTES
	);
	assert!(!base.get(CHANGE_LOG).unwrap().is_empty());
	let (replayed, _) = super::super::merge(&db, &db).unwrap();
	assert_eq!(actions(&replayed), actions(&db));
}

#[test]
fn an_unchanged_save_trims_an_oversized_valid_log_without_taking_a_stamp() {
	let db = vault();
	save(&db, &mut None);
	let mut frames = Vec::new();
	let mut table = Writers::default();
	for wall in 0..300 {
		let stamp = Stamp {
			clock: (wall, 0),
			writer: [5; 8],
		};
		table.observe(stamp, 0);
		frames.extend_from_slice(&Frame::new(99, stamp).bytes);
	}
	replace_record_field(&db, CHANGE_LOG, Some(&frames));
	replace_record_field(&db, WRITERS, Some(&table.encode()));
	let mut writer = None;
	save(&db, &mut writer);
	assert!(writer.is_none());
	let log = db.change_log().unwrap();
	assert_eq!(log.len(), LOG_MAX_EVENTS);
	assert_eq!(log[0].wall_time_ms, 299);
	assert_eq!(log[LOG_MAX_EVENTS - 1].wall_time_ms, 44);
	assert_eq!(record(&db).get(WRITERS), Some(&table.encode()[..]));
}

const FIXTURE_SALT: [u8; 32] = [107; 32];
const FIXTURE_NAME: &str = "change-log-fixture";
const FIXTURE_ACTIONS: [u8; 10] = [
	ADDED,
	CHANGED,
	RENAMED,
	DELETED,
	SIBLINGS_RESOLVED,
	PASSWORD_CHANGED,
	COST_CHANGED,
	KEY_ADDED,
	KEY_REMOVED,
	LOG_CLEARED,
];

fn assert_fixture_log(db: &Db) {
	let action_set: BTreeSet<_> = actions(db).into_iter().collect();
	assert_eq!(action_set, FIXTURE_ACTIONS.into_iter().collect());
	assert_eq!(db.names(), ["renamed site"]);
}

#[test]
#[ignore = "writes a new synthetic fixture only when a path is supplied"]
fn generate_change_log_fixture() {
	use std::io::Write;

	let path = std::env::var_os("KEPTINO_0103_FIXTURE").expect("supply a new fixture path");
	let start_salt = [103; 32];
	let previous = b"older fixture password";
	let password = b"correct horse battery staple";
	let pepper = hex::decode("3cd9546c0999a233094b17ca466b70e94cb3dc10cdf9a718d35ad025c4da2ae1")
		.unwrap()
		.try_into()
		.unwrap();
	let key = |pw: &[u8], salt: &[u8; 32], cost: KdfParams, roaming: Option<&[u8; 32]>| {
		let mut key = [0; 32];
		crypto::derive_master_key(pw, &pepper, salt, roaming, cost, &mut key).unwrap();
		TestKey(key)
	};
	let old_key = key(previous, &start_salt, KdfParams::DEBUG, None);
	let db = Db::new(TestKey(old_key.0), FIXTURE_NAME, &start_salt);
	let base = save(&db, &mut None);
	// A peer clears its empty log before seeing the other peer's edits.
	let cleared = open(&base, TestKey(old_key.0));
	clear(&cleared).unwrap();

	let mut writer = None;
	put(&db, "site", "original");
	put(&db, "deleted site", "discarded");
	save(&db, &mut writer);
	put(&db, "site", "changed");
	save(&db, &mut writer);
	db.rename("site", "renamed site").unwrap();
	db.delete_password_entry("deleted site");
	let renamed = save(&db, &mut writer);
	let (left, right) = two_sides(&renamed, "renamed site", &old_key);
	let (db, _) = super::super::merge(&left, &right).unwrap();
	let version = db.siblings("renamed site").unwrap().remove(0);
	db.keep_one("renamed site", version.stamp).unwrap();
	save(&db, &mut writer);

	let salt = [104; 32];
	db.rekey(key(password, &salt, KdfParams::DEBUG, None), &salt);
	save(&db, &mut writer);
	let cost = KdfParams {
		t_cost: 2,
		..KdfParams::DEBUG
	};
	let salt = [105; 32];
	db.rekey(key(password, &salt, cost, None), &salt);
	db.set_kdf(cost);
	save(&db, &mut writer);
	let salt = [106; 32];
	slot(&db, 1);
	db.rekey(key(password, &salt, cost, Some(&[3; 32])), &salt);
	save(&db, &mut writer);
	db.remove_meta_entry(&KeySlot::entry_name(0));
	db.rekey(fixture_key(&FIXTURE_SALT), &FIXTURE_SALT);
	db.set_kdf(KdfParams::DEBUG);
	save(&db, &mut writer);

	let (result, _) = merge_across(&db, &cleared, Keep::Here).unwrap();
	let file = save(&result, &mut writer);
	assert_fixture_log(&open(&file, fixture_key(&FIXTURE_SALT)));
	std::fs::OpenOptions::new()
		.create_new(true)
		.write(true)
		.open(path)
		.unwrap()
		.write_all(&file)
		.unwrap();
}

#[test]
fn committed_change_log_fixture_has_all_actions_and_recomputes_parity() {
	let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
		.join("../android/droid/tests/fixtures/linux-debug-change-log.keptino");
	let file = std::fs::read(path).unwrap();
	let decoded = format::decode_shards(&file).unwrap();
	assert_eq!(format::encode_shards(&decoded), file);
	let db = open(&file, fixture_key(&FIXTURE_SALT));
	assert_fixture_log(&db);
	assert_eq!(
		db.get_meta_entry("db_name").unwrap().get_value(),
		FIXTURE_NAME
	);
	assert!(db.change_log().unwrap().iter().any(|event| {
		event.action == DELETED
			&& event
				.deleted_name
				.as_ref()
				.is_some_and(|name| name.as_str() == "deleted site")
	}));
}
