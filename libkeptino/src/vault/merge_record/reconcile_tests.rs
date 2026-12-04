use super::*;
use crate::vault::tests::HeapKey;

const KEY: [u8; 32] = [99; 32];
const SALT: [u8; 32] = [12; 32];
type Db = Database<HeapKey>;

fn create() -> Db {
	let db = Db::new(HeapKey::from_bytes(&KEY).unwrap(), "merge tests", &SALT);
	db.set_kdf(KdfParams::DEBUG);
	record_edit(&db, |record| record.set(VAULT_ID, &[1; 16]));
	db
}

fn save(db: &Db, writer: Option<[u8; 16]>) -> (Vec<u8>, Option<[u8; 16]>) {
	let mut last = writer;
	let bytes = db
		.save_with(false, KdfParams::DEBUG, writer, |_, stamp, _| {
			last = stamp.or(last);
			Ok::<(), FormatError>(())
		})
		.unwrap();
	(bytes, last)
}

fn open(bytes: &[u8]) -> Db {
	open_with(bytes, &KEY)
}

fn open_with(bytes: &[u8], key: &[u8; 32]) -> Db {
	let e = Envelope::parse(bytes, KdfParams::DEBUG).unwrap();
	Db::open(&e, HeapKey::from_bytes(key).unwrap())
		.map_err(|(_, e)| e)
		.unwrap()
}

fn key_slot(id: u8, mode: UvMode) -> crate::roaming::KeySlot {
	crate::roaming::KeySlot::wrap(mode, &[id], [id; 32], &[3; 32], &[id; 32]).unwrap()
}

fn rekey(db: &Db, key: &[u8; 32], salt: &[u8; 32]) {
	db.rekey(HeapKey::from_bytes(key).unwrap(), salt);
}

fn put(db: &Db, name: &str, password: &str) {
	let mut entry = db.get_password_entry_by_name(name).unwrap_or_default();
	entry.set_name(name);
	entry.set_password(password);
	assert!(db.set_password_entry(entry));
}

fn stamp(time: u64, writer: u8) -> Stamp {
	Stamp {
		clock: (time, 0),
		writer: [writer; 8],
	}
}

fn observe(db: &Db, stamps: impl IntoIterator<Item = Stamp>) {
	record_edit(db, |record| {
		let mut table = Writers::decode(record.get(WRITERS).unwrap()).unwrap();
		for stamp in stamps {
			table.observe(stamp, 0);
		}
		record.set(WRITERS, &table.encode());
	});
}

fn record(db: &Db) -> FieldAtlas {
	let store = db.read();
	store.fields_at(store.merge_record.as_ref().unwrap().0)
}

fn record_edit(db: &Db, change: impl FnOnce(&mut FieldAtlas)) {
	let mut store = db.write();
	let id = store.merge_record.as_ref().unwrap().0;
	let mut fields = store.fields_at(id);
	change(&mut fields);
	store.entries.set(id, TAG_PASSWORD, &fields.serialize());
}

fn fields(name: &str, password: &str, stamp: Stamp) -> FieldAtlas {
	let mut fields = FieldAtlas::default();
	fields.set(field::NAME, name.as_bytes());
	fields.set(field::PASSWORD, password.as_bytes());
	let hash = digest(&fields);
	stamp_entry(&mut fields, stamp, &hash);
	fields
}

fn store_fields(db: &Db, fields: &FieldAtlas) {
	db.write()
		.store_parsed_password(fields, &fields.serialize());
}

fn install(
	db: &Db,
	id: u8,
	mut fields: FieldAtlas,
	siblings: impl IntoIterator<Item = FieldAtlas>,
) {
	observe(db, [read_stamp(&fields).unwrap()]);
	write_siblings(
		&mut fields,
		[id; 16],
		siblings.into_iter().map(|fields| {
			observe(db, [read_stamp(&fields).unwrap()]);
			Ok(fields)
		}),
	)
	.unwrap();
	store_fields(db, &fields);
}

fn entry(db: &Db, name: &str) -> FieldAtlas {
	let store = db.read();
	store.fields_at(store.index_by_name[&password_key(name)])
}

#[track_caller]
fn joined(a: &Db, b: &Db) -> Db {
	merge(a, b).unwrap().0
}

#[track_caller]
fn holds(a: &Db, b: &Db, reason: MergeHold) {
	assert_eq!(merge(a, b).err(), Some(reason));
}

#[track_caller]
fn same(a: &Db, b: &Db) {
	assert!(*a.serialize() == *b.serialize(), "different merged records");
}

#[test]
fn rename_keeps_record_fields_tag_order_and_siblings_until_save() {
	let db = create();
	let mut current = fields("bank", "device", stamp(20, 1));
	current.set(field::TAGS, b"money");
	current.set(field::CREATED_TS, b"12");
	for id in 18..=31 {
		current.set(id, &[id]);
	}
	let current_digest = digest(&current);
	stamp_entry(&mut current, stamp(20, 1), &current_digest);
	install(&db, 1, current, [fields("bank", "other", stamp(10, 2))]);
	put(&db, "unrelated", "keep");
	let (_, previous) = save(&db, None);
	let other = entry(&db, "unrelated").serialize();
	let mut expected = entry(&db, "bank");
	expected.set(field::NAME, "Bänk".as_bytes());
	db.rename("bank", "Bänk").unwrap();
	assert_eq!(entry(&db, "Bänk").serialize(), expected.serialize());
	assert!(db.get_password_entry_by_name("bank").is_none());
	assert_eq!(db.query("money").unwrap().get_name(), "Bänk");
	let (saved, _) = save(&db, previous);
	let reopened = open(&saved);
	let actual = entry(&reopened, "Bänk");
	assert_eq!(read_id(&actual), Some([1; 16]));
	assert!(read_stamp(&actual) > read_stamp(&expected));
	assert_eq!(actual.get(DIGEST), Some(digest(&actual).as_slice()));
	assert_eq!(entry(&reopened, "unrelated").serialize(), other);
	assert_eq!(
		reopened.siblings("Bänk").unwrap()[1].entry.get_name(),
		"bank"
	);
}

#[test]
fn rejected_renames_leave_even_unknown_records_untouched() {
	let db = create();
	put(&db, "source", "stay");
	put(&db, "occupied", "keep");
	let mut future = FieldAtlas::default();
	future.set(field::NAME, b"later");
	future.set(field::KIND, b"future");
	store_fields(&db, &future);
	let reserved = db.read().merge_record.as_ref().unwrap().1.clone();
	let before = db.serialize();
	for (old, new, error) in [
		("missing", "new", RenameError::Missing),
		(reserved.as_str(), "new", RenameError::Reserved),
		("source", reserved.as_str(), RenameError::Reserved),
		("later", "new", RenameError::LaterKind),
		("source", "", RenameError::Empty),
		("source", "source", RenameError::SameName),
		(
			"source",
			"occupied",
			RenameError::Occupied(EntryKind::Login),
		),
		("source", "later", RenameError::Occupied(EntryKind::Unknown)),
	] {
		assert_eq!(db.rename(old, new), Err(error));
		assert_eq!(db.serialize(), before);
	}
	assert_eq!(
		db.rename("source", &"x".repeat(format::MAX_FIELD_BYTES)),
		Err(RenameError::TooLarge)
	);
	assert_eq!(db.serialize(), before);
}

#[test]
fn rename_and_edit_make_two_settleable_siblings_under_one_id() {
	let original = create();
	put(&original, "bank", "before");
	let (base, _) = save(&original, None);
	let (left, right) = (open(&base), open(&base));
	left.rename("bank", "joint").unwrap();
	put(&right, "bank", "edited");
	let left = open(&save(&left, None).0);
	let right = open(&save(&right, None).0);
	let left_stamp = read_stamp(&entry(&left, "joint")).unwrap();
	let right_stamp = read_stamp(&entry(&right, "bank")).unwrap();
	let name = if left_stamp > right_stamp {
		"joint"
	} else {
		"bank"
	};
	let merged = joined(&left, &right);
	assert_eq!(merged.names(), [name]);
	let id = read_id(&entry(&original, "bank"));
	assert_eq!(read_id(&entry(&merged, name)), id);
	assert_eq!(merged.siblings(name).unwrap().len(), 2);
	same(&merged, &joined(&right, &left));
	same(&merged, &joined(&merged, &left));
	same(&merged, &joined(&merged, &right));
	merged.keep_one(name, right_stamp).unwrap();
	assert_eq!(merged.names(), ["bank"]);
	assert_eq!(read_id(&entry(&merged, "bank")), id);
	assert_eq!(
		entry(&merged, "bank").get_str(field::PASSWORD),
		Some("edited")
	);
	let split = joined(&left, &right);
	split.keep_both(name, left_stamp, "separate").unwrap();
	assert_eq!(split.names(), ["bank", "separate"]);
	assert_eq!(read_id(&entry(&split, "bank")), id);
	assert_ne!(read_id(&entry(&split, "separate")), id);
}

#[test]
fn rename_survives_an_unseen_delete_and_resolves_a_name_clash() {
	let original = create();
	put(&original, "bank", "before");
	let (base, _) = save(&original, None);
	let (renamed, deleted, added) = (open(&base), open(&base), open(&base));
	renamed.rename("bank", "joint").unwrap();
	assert!(deleted.delete_password_entry("bank"));
	put(&added, "joint", "new entry");
	let renamed = open(&save(&renamed, None).0);
	let deleted = open(&save(&deleted, None).0);
	let added = open(&save(&added, None).0);
	assert_eq!(joined(&renamed, &deleted).names(), ["joint"]);
	holds(&renamed, &added, name_in_use("joint"));
	for (move_this, other) in [(&renamed, &added), (&added, &renamed)] {
		let moved = open(&save(move_this, None).0);
		moved.rename("joint", "separate").unwrap();
		let moved = open(&save(&moved, None).0);
		assert_eq!(joined(&moved, other).names(), ["joint", "separate"]);
	}
}

#[test]
fn unseen_edit_survives_a_delete_in_both_groupings_with_its_own_fields() {
	let (a, b, c) = (create(), create(), create());
	let (x, y) = (stamp(2, 2), stamp(1, 1));
	let mut high = fields("mail", "A", x);
	let mut low = fields("mail", "B", y);
	high.set(18, b"a");
	low.set(18, b"b");
	install(&a, 1, high, []);
	install(&b, 1, low, []);
	observe(&c, [x]);
	let ab = joined(&a, &b);
	assert_eq!(ab.siblings("mail").unwrap().len(), 2);
	same(&ab, &joined(&b, &a));
	let left = joined(&ab, &c);
	same(&left, &joined(&a, &joined(&b, &c)));
	same(&left, &joined(&left, &a));
	assert_eq!(entry(&left, "mail").get(18), Some(&b"b"[..]));
	assert_eq!(entry(&left, "mail").get_str(field::PASSWORD), Some("B"));
	assert_eq!(left.siblings("mail").unwrap().len(), 1);
}

#[test]
fn generated_saves_and_settlements_agree_across_groupings() {
	let permutations = [
		[0, 1, 2],
		[0, 2, 1],
		[1, 0, 2],
		[1, 2, 0],
		[2, 0, 1],
		[2, 1, 0],
	];
	for seed in 0..12 {
		let base = create();
		put(&base, "mail", "base");
		put(&base, "discard", "base");
		let bytes = save(&base, None).0;
		let (a, b) = (open(&bytes), open(&bytes));
		put(&a, "mail", "a");
		put(&b, "mail", "b");
		if seed & 1 != 0 {
			a.delete_password_entry("discard");
		}
		save(&a, None);
		save(&b, None);
		let fork = joined(&a, &b);
		let bytes = save(&fork, None).0;
		let copies = [open(&bytes), open(&bytes), open(&bytes)];
		let versions = fork.siblings("mail").unwrap();
		copies[0]
			.keep_one("mail", versions[(seed / 2) % 2].stamp)
			.unwrap();
		if seed % 2 == 0 {
			copies[1]
				.keep_both("mail", versions[(seed / 4) % 2].stamp, "other mail")
				.unwrap();
		} else {
			copies[1]
				.keep_one("mail", versions[(seed / 4) % 2].stamp)
				.unwrap();
		}
		if seed % 3 == 0 {
			copies[2].delete_password_entry("mail");
		} else {
			put(&copies[2], "mail", "c");
		}
		put(&copies[2], "extra", "new");
		for copy in &copies {
			save(copy, None);
		}
		assert_eq!(
			joined(&copies[0], &copies[1])
				.siblings("mail")
				.unwrap()
				.len(),
			2
		);
		let expected = joined(&joined(&copies[0], &copies[1]), &copies[2]);
		for [a, b, c] in permutations {
			let (a, b, c) = (&copies[a], &copies[b], &copies[c]);
			same(&expected, &joined(&joined(a, b), c));
			same(&expected, &joined(a, &joined(b, c)));
			same(&expected, &joined(&expected, a));
		}
	}
}

#[test]
fn name_collision_holds_until_one_copy_deletes_its_entry() {
	let (a, b, c) = (create(), create(), create());
	let (x, y, z) = (stamp(2, 2), stamp(1, 1), stamp(3, 3));
	install(&a, 1, fields("mail", "A", x), []);
	install(&b, 2, fields("mail", "B", y), []);
	install(&b, 3, fields("mail (2)", "Z", z), []);
	observe(&c, [x]);
	holds(&a, &b, name_in_use("mail"));
	holds(&b, &a, name_in_use("mail"));
	let merged = joined(&joined(&a, &c), &b);
	assert_eq!(merged.names(), ["mail", "mail (2)"]);
	assert_eq!(entry(&merged, "mail").get_str(field::PASSWORD), Some("B"));
}

#[test]
fn lost_record_legacy_edit_and_old_writer_keep_unseen_entries() {
	let base = create();
	put(&base, "bank", "old");
	let (original, writer) = save(&base, None);
	let stale = open(&original);
	let old = open(&original);
	put(&base, "mail", "new on this device");
	let (_, current_writer) = save(&base, writer);
	put(&stale, "wifi", "new on the stale copy");
	let (_, stale_writer) = save(&stale, current_writer);
	assert_ne!(stale_writer.unwrap()[..8], current_writer.unwrap()[..8]);
	assert_eq!(joined(&base, &stale).names(), ["bank", "mail", "wifi"]);

	let without = open(&original);
	{
		let mut store = without.write();
		let (position, _) = store.merge_record.take().unwrap();
		store.entries.remove(position);
	}
	let without = open(&save(&without, None).0);
	assert!(record(&without).get(VAULT_ID).is_none());
	assert_eq!(joined(&base, &without).names(), ["bank", "mail"]);

	let legacy = open(&original);
	let mut changed = entry(&legacy, "bank");
	changed.set(field::PASSWORD, b"edited by an older head");
	store_fields(&legacy, &changed);
	let bytes = {
		let mut store = legacy.write();
		legacy
			.encode_store(&mut store, false, KdfParams::DEBUG)
			.unwrap()
			.0
	};
	let legacy = open(&bytes);
	assert!(old.delete_password_entry("bank"));
	save(&old, writer);
	let merged = joined(&old, &legacy);
	assert_eq!(
		entry(&merged, "bank").get_str(field::PASSWORD),
		Some("edited by an older head")
	);
}

#[test]
fn writer_rows_union_flags_and_keep_more_than_128_writers_over_save() {
	let (a, b) = (create(), create());
	record_edit(&a, |record| {
		let mut table = Writers::default();
		for n in 0..130 {
			table.observe(stamp(3, n), 1);
		}
		record.set(WRITERS, &table.encode());
	});
	record_edit(&b, |record| {
		let mut table = Writers::default();
		table.observe(stamp(4, 2), 2);
		table.observe(stamp(1, 130), 0);
		record.set(WRITERS, &table.encode());
	});
	let merged = joined(&a, &b);
	let table = record(&merged);
	let table = Writers::decode(table.get(WRITERS).unwrap()).unwrap();
	assert_eq!(table.0.len(), 131);
	assert_eq!(table.0[&[1; 8]], ((3, 0), 1));
	assert_eq!(table.0[&[2; 8]], ((4, 0), 3));
	let reopened = open(&save(&merged, None).0);
	assert_eq!(record(&merged).get(WRITERS), record(&reopened).get(WRITERS));
}

#[test]
fn protection_uses_effective_cost_and_merge_selects_vault_identity() {
	let (implicit, explicit) = (create(), create());
	for (name, _) in KdfParams::DEBUG.meta_pairs() {
		implicit.remove_meta_entry(&name);
	}
	implicit.write().opened_kdf = Some(KdfParams::DEBUG);
	record_edit(&implicit, |record| record.set(VAULT_ID, &[2; 16]));
	let result = joined(&implicit, &explicit);
	assert_eq!(result.read().opened_kdf, Some(KdfParams::DEBUG));
	assert_eq!(record(&result).get(VAULT_ID), Some([1; 16].as_slice()));
	record_edit(&explicit, |record| {
		record.take(VAULT_ID);
	});
	assert_eq!(
		record(&joined(&implicit, &explicit)).get(VAULT_ID),
		Some([2; 16].as_slice())
	);
	explicit.set_kdf(KdfParams::RELEASE);
	holds(&implicit, &explicit, MergeHold::Protection);
	explicit.set_kdf(KdfParams::DEBUG);
	explicit.set_meta_entry(MetaEntry::new("fido_slot_0", "a key slot"));
	holds(&implicit, &explicit, MergeHold::Protection);
	explicit.remove_meta_entry("fido_slot_0");
	explicit.rekey(HeapKey::from_bytes(&KEY).unwrap(), &[19; 32]);
	holds(&implicit, &explicit, MergeHold::Protection);
}

#[test]
fn a_cross_protection_merge_requires_both_vault_ids_even_with_equal_protection() {
	let (here, there) = (create(), create());
	assert_eq!(here.vault_id(), Some([1; 16]));
	for (left, right) in [
		(Some(1), Some(2)),
		(Some(1), None),
		(None, Some(1)),
		(None, None),
	] {
		for (db, value) in [(&here, left), (&there, right)] {
			record_edit(db, |record| match value {
				Some(id) => record.set(VAULT_ID, &[id; 16]),
				None => {
					record.take(VAULT_ID);
				}
			});
		}
		let before = [here.serialize(), there.serialize()];
		assert_eq!(
			merge_across(&here, &there, Keep::Here).err(),
			Some(MergeHold::OtherVault)
		);
		assert_eq!(
			merge_across(&here, &there, Keep::There).err(),
			Some(MergeHold::OtherVault)
		);
		assert!([here.serialize(), there.serialize()] == before);
		assert!(merge(&here, &there).is_ok());
	}
}

#[test]
fn equal_settings_still_keep_the_selected_master_key() {
	let (here, there) = (create(), create());
	let (ordinary, report) = merge(&here, &there).unwrap();
	let (explicit, explicit_report) = merge_across(&here, &there, Keep::There).unwrap();
	same(&ordinary, &explicit);
	assert_eq!(report, explicit_report);

	let other_key = [19; 32];
	rekey(&there, &other_key, &SALT);
	for (keep, key, wrong) in [
		(Keep::Here, &KEY, &other_key),
		(Keep::There, &other_key, &KEY),
	] {
		let (merged, _) = merge_across(&here, &there, keep).unwrap();
		assert!(merged.is_master_key(key));
		assert!(!merged.is_master_key(wrong));
	}
}

#[test]
fn a_merge_round_trips_the_kept_key_salt_cost_and_slots() {
	let (here, there) = (create(), create());
	let other_salt = [19; 32];
	let other_key = [37; 32];
	let other_cost = KdfParams {
		t_cost: 2,
		..KdfParams::DEBUG
	};
	let here_slot = key_slot(1, UvMode::TouchOnly);
	let there_slot = key_slot(2, UvMode::Verified);
	let there_spare = key_slot(3, UvMode::TouchOnly);
	for (db, slot) in [(&here, &here_slot), (&there, &there_slot)] {
		db.set_meta_entry(MetaEntry::new("fido_slot_1", &slot.encode()));
	}
	there.set_meta_entry(MetaEntry::new("fido_slot_2", &there_spare.encode()));
	rekey(&there, &other_key, &other_salt);
	there.set_kdf(other_cost);
	let here = open(&save(&here, None).0);
	let there = open_with(&save(&there, None).0, &other_key);
	for (name, _) in other_cost.meta_pairs() {
		there.remove_meta_entry(&name);
	}
	holds(&here, &there, MergeHold::Protection);
	let before = [here.serialize(), there.serialize()];
	for (keep, key, wrong, salt, cost, slots) in [
		(
			Keep::Here,
			&KEY,
			&other_key,
			SALT,
			KdfParams::DEBUG,
			vec![here_slot],
		),
		(
			Keep::There,
			&other_key,
			&KEY,
			other_salt,
			other_cost,
			vec![there_slot, there_spare],
		),
	] {
		let (merged, _) = merge_across(&here, &there, keep).unwrap();
		let bytes = merged.encode(false, KdfParams::CREATE).unwrap();
		let envelope = Envelope::parse(&bytes, KdfParams::CREATE).unwrap();
		assert_eq!(envelope.salt, salt);
		assert_eq!(envelope.kdf, cost);
		assert_eq!(envelope.slots, slots);
		assert!(envelope.open(wrong).is_none());
		let reopened = open_with(&bytes, key);
		assert_eq!(reopened.vault_id(), Some([1; 16]));
	}
	assert!([here.serialize(), there.serialize()] == before);
}

#[test]
fn merging_across_protection_preserves_siblings_reports_and_replay() {
	let (here, there) = (create(), create());
	install(&here, 1, fields("mail", "left", stamp(1, 1)), []);
	install(&there, 1, fields("mail", "right", stamp(2, 2)), []);
	install(&there, 2, fields("other", "right", stamp(3, 2)), []);
	let there_under_here = open(&save(&there, None).0);
	let expected = joined(&here, &there_under_here);

	rekey(&there, &[19; 32], &[31; 32]);
	there.set_kdf(KdfParams::CREATE);
	let (merged, report) = merge_across(&here, &there, Keep::Here).unwrap();
	same(&expected, &merged);
	same(
		&merged,
		&merge_across(&there, &here, Keep::There).unwrap().0,
	);
	assert_eq!(
		report,
		MergeReport {
			changed_on_two_devices: 1,
			added: 1,
			..MergeReport::default()
		}
	);
	for input in [&here, &there] {
		same(
			&merged,
			&merge_across(&merged, input, Keep::Here).unwrap().0,
		);
	}
	let picked = merged.siblings("mail").unwrap()[1].stamp;
	let (both, _) = merge_across(&here, &there, Keep::Here).unwrap();
	merged.keep_one("mail", picked).unwrap();
	assert_eq!(
		entry(&merged, "mail").get_str(field::PASSWORD),
		Some("left")
	);
	save(&merged, None);
	assert_eq!(merged.siblings("mail").unwrap().len(), 1);
	both.keep_both("mail", picked, "other mail").unwrap();
	assert_eq!(
		entry(&both, "other mail").get_str(field::PASSWORD),
		Some("left")
	);
	assert_eq!(entry(&both, "mail").get_str(field::PASSWORD), Some("right"));
}

#[test]
fn protection_reports_cost_and_key_slot_losses() {
	let (kept, other) = (create(), create());
	for (db, slots) in [
		(
			&kept,
			[
				(2, UvMode::TouchOnly),
				(1, UvMode::TouchOnly),
				(4, UvMode::Verified),
			],
		),
		(
			&other,
			[
				(1, UvMode::TouchOnly),
				(2, UvMode::Verified),
				(3, UvMode::TouchOnly),
			],
		),
	] {
		for (index, (id, mode)) in slots.into_iter().enumerate() {
			db.set_meta_entry(MetaEntry::new(
				&crate::roaming::KeySlot::entry_name(index),
				&key_slot(id, mode).encode(),
			));
		}
	}
	other.set_kdf(KdfParams::CREATE);
	let left = Protection::of(&kept).unwrap();
	let right = Protection::of(&other).unwrap();
	assert_eq!(
		left.slots[0],
		ProtectionSlot {
			number: 1,
			credential_id: vec![2],
			uv_mode: UvMode::TouchOnly
		}
	);
	assert_eq!(
		left.drops(&right),
		ProtectionDrops {
			lower_memory: true,
			lower_passes: true,
			removed_slots: vec![right.slots[2].clone()],
			downgraded_slots: vec![right.slots[1].clone()],
		}
	);
	let reverse = right.drops(&left);
	assert_eq!(
		reverse,
		ProtectionDrops {
			removed_slots: vec![left.slots[2].clone()],
			..ProtectionDrops::default()
		}
	);
	assert_eq!(left.drops(&left), ProtectionDrops::default());
	for (cost, lower_memory, lower_passes) in [
		(
			KdfParams {
				m_cost: right.cost.m_cost,
				..left.cost
			},
			false,
			true,
		),
		(
			KdfParams {
				t_cost: right.cost.t_cost,
				..left.cost
			},
			true,
			false,
		),
	] {
		let left = Protection {
			cost,
			slots: left.slots.clone(),
		};
		let drops = left.drops(&right);
		assert_eq!(
			(drops.lower_memory, drops.lower_passes),
			(lower_memory, lower_passes)
		);
	}
}

#[test]
fn an_explicit_merge_rejects_malformed_kept_protection() {
	let slot = key_slot(1, UvMode::TouchOnly).encode();
	for (name, value) in [
		("salt", None),
		("salt", Some("AA==")),
		("kdf_t", None),
		("kdf_p", Some("0")),
		("fido_slot_1", Some("bad slot")),
		("fido_slot_2", Some(slot.as_str())),
		("fido_slot_5", Some(slot.as_str())),
	] {
		let (here, there) = (create(), create());
		match value {
			Some(value) => there.set_meta_entry(MetaEntry::new(name, value)),
			None => {
				there.remove_meta_entry(name);
			}
		}
		assert_eq!(Protection::of(&there), Err(MergeHold::Protection));
		assert_eq!(
			merge_across(&here, &there, Keep::There).err(),
			Some(MergeHold::Protection)
		);
	}
	let (here, there) = (create(), create());
	for (name, _) in KdfParams::DEBUG.meta_pairs() {
		there.remove_meta_entry(&name);
	}
	assert_eq!(Protection::of(&there), Err(MergeHold::Protection));
	assert_eq!(
		merge_across(&here, &there, Keep::There).err(),
		Some(MergeHold::Protection)
	);
}

#[test]
fn keep_one_and_keep_both_choose_from_three_siblings_and_stamp_on_save() {
	for picked in 0..3 {
		let db = create();
		let [high, mid, low] = [stamp(3, 3), stamp(2, 2), stamp(1, 1)];
		let mut one = fields("one", "1", high);
		let mut two = fields("two", "2", mid);
		let mut three = fields("three", "3", low);
		for (n, fields) in [(b'1', &mut one), (b'2', &mut two), (b'3', &mut three)] {
			fields.set(18, &[n]);
		}
		install(&db, 4, one, [two, three]);
		let bytes = save(&db, None).0;
		let (single, both) = (open(&bytes), open(&bytes));
		let selected = [high, mid, low][picked];
		let marker = b'1' + picked as u8;
		single.keep_one("one", selected).unwrap();
		let name = ["one", "two", "three"][picked];
		assert!(entry(&single, name).get(STAMP).is_none());
		assert!(entry(&single, name).get(SIBLINGS).is_none());
		assert_eq!(entry(&single, name).get(18), Some([marker].as_slice()));
		save(&single, None);
		assert_eq!(joined(&single, &db).siblings(name).unwrap().len(), 1);

		both.keep_both("one", selected, "split").unwrap();
		let remaining = if picked == 0 { "two" } else { "one" };
		assert_eq!(read_id(&entry(&both, remaining)), Some([4; 16]));
		assert_ne!(read_id(&entry(&both, "split")), Some([4; 16]));
		assert_eq!(entry(&both, "split").get(18), Some([marker].as_slice()));
		assert!(entry(&both, remaining).get(STAMP).is_none());
		assert!(entry(&both, "split").get(STAMP).is_none());
		save(&both, None);
		let after = joined(&both, &db);
		let siblings = after.siblings(remaining).unwrap();
		assert_eq!(siblings.len(), 2);
		assert_eq!(siblings[1].stamp, if picked == 2 { mid } else { low });
		assert_eq!(after.siblings("split").unwrap().len(), 1);
		assert_ne!(siblings[0].stamp, high);
	}
}

#[test]
fn settlement_validates_all_names_before_mutating() {
	for (promoted, expected) in [
		("", MergeHold::EmptyName),
		("occupied", name_in_use("occupied")),
		(NAME, name_in_use(NAME)),
	] {
		let db = create();
		let (primary, secondary) = (stamp(2, 2), stamp(1, 1));
		install(
			&db,
			1,
			fields("mail", "A", primary),
			[fields(promoted, "B", secondary)],
		);
		put(&db, "occupied", "still here");
		let before = db.serialize();
		assert_eq!(db.keep_one("mail", secondary), Err(expected.clone()));
		assert_eq!(db.keep_both("mail", primary, "backup"), Err(expected));
		assert!(*db.serialize() == *before);
	}
	let db = create();
	let primary = stamp(2, 2);
	install(
		&db,
		1,
		fields("mail", "A", primary),
		[fields("alias", "B", stamp(1, 1))],
	);
	put(&db, "occupied", "still here");
	let before = db.serialize();
	for (name, expected) in [
		("", MergeHold::EmptyName),
		("occupied", name_in_use("occupied")),
		(NAME, name_in_use(NAME)),
		("alias", name_in_use("alias")),
	] {
		assert_eq!(db.keep_both("mail", primary, name), Err(expected));
		assert!(*db.serialize() == *before);
	}
}

fn later(
	db: &Db,
	id: Option<u8>,
	stamp: Option<Stamp>,
	name: &str,
	content: &[u8],
) -> Zeroizing<Vec<u8>> {
	let mut fields = FieldAtlas::default();
	fields.set(field::NAME, name.as_bytes());
	fields.set(field::KIND, b"future kind");
	fields.set(80, content);
	if let Some(id) = id {
		fields.set(ENTRY_ID, &[id; 16]);
	}
	if let Some(stamp) = stamp {
		fields.set(STAMP, &*stamp.encode());
		observe(db, [stamp]);
	}
	let mut bytes = fields.serialize();
	// Repeat a field in the raw record. A parsed rewrite would drop the first copy.
	let mut raw = Zeroizing::new(Vec::with_capacity(bytes.len() + 6));
	raw.extend_from_slice(&[80, 1, 0, 0, 0, 7]);
	raw.append(&mut bytes);
	db.write().store_parsed_password(&fields, &raw);
	raw
}

#[test]
fn opaque_records_keep_their_bytes_and_known_secondary_is_considered_individually() {
	let (a, b, c) = (create(), create(), create());
	let (opaque, x, y) = (stamp(3, 3), stamp(2, 2), stamp(1, 1));
	let raw = later(&a, Some(1), Some(opaque), "mail", b"future A");
	observe(&a, [x]);
	install(
		&b,
		1,
		fields("mail", "known x", x),
		[fields("mail", "known y", y)],
	);
	observe(&c, [opaque, x]);
	holds(&a, &b, MergeHold::LaterKind);
	let merged = joined(&joined(&a, &c), &b);
	assert_eq!(
		entry(&merged, "mail").get_str(field::PASSWORD),
		Some("known y")
	);
	assert_eq!(merged.siblings("mail").unwrap().len(), 1);

	let blank = create();
	for copy in [joined(&a, &blank), joined(&a, &a)] {
		let store = copy.read();
		let pos = store.index_by_name[&password_key("mail")];
		assert!(*store.entries.get(pos).unwrap().1 == *raw);
	}
	assert!(joined(&a, &c).names().is_empty());
	let other = create();
	later(&other, Some(1), Some(stamp(4, 4)), "mail", b"future B");
	holds(&a, &other, MergeHold::LaterKind);
	observe(&other, [opaque]);
	assert_eq!(
		entry(&joined(&a, &other), "mail").get(80),
		Some(&b"future B"[..])
	);
	let same_stamp = create();
	later(&same_stamp, Some(1), Some(opaque), "mail", b"different");
	holds(&a, &same_stamp, MergeHold::LaterKind);
}

#[test]
fn opaque_records_without_stamps_deduplicate_and_refuse_collisions() {
	let (a, b) = (create(), create());
	later(&a, None, None, "mail", b"A");
	later(&b, None, None, "mail", b"A");
	let (merged, report) = merge(&a, &b).unwrap();
	assert_eq!(merged.names(), ["mail"]);
	assert_eq!(report, MergeReport::default());
	later(&b, None, None, "mail", b"B");
	holds(&a, &b, name_in_use("mail"));

	let (a, b) = (create(), create());
	later(&a, Some(1), None, "mail", b"A");
	later(&b, Some(1), None, "new mail", b"B");
	holds(&a, &b, MergeHold::LaterKind);
}

#[test]
fn malformed_sibling_records_and_conflicting_stamps_hold() {
	let valid = create();
	let (primary, secondary) = (stamp(2, 2), stamp(1, 1));
	install(
		&valid,
		1,
		fields("mail", "A", primary),
		[fields("mail", "B", secondary)],
	);
	let frames = entry(&valid, "mail").take(SIBLINGS).unwrap();
	let mut remaining = frames.as_slice();
	let sibling = FieldAtlas::deserialize(next_sibling(&mut remaining).unwrap()).unwrap();
	let cases: [fn(&mut FieldAtlas); 7] = [
		|s| {
			s.take(STAMP);
		},
		|s| {
			s.set(STAMP, &*stamp(10, 10).encode());
		},
		|s| {
			s.set(STAMP, &*stamp(2, 2).encode());
		},
		|s| {
			s.set(DIGEST, b"wrong");
		},
		|s| {
			s.set(SIBLINGS, &[]);
		},
		|s| {
			s.set(field::USERNAME, &[0xff]);
			s.set(DIGEST, &*digest(s));
		},
		|s| {
			s.set(field::KIND, b"note");
			s.set(DIGEST, &*digest(s));
		},
	];
	for edit in cases {
		let damaged = open(&save(&valid, None).0);
		let mut primary_fields = entry(&damaged, "mail");
		let mut altered = sibling.clone();
		edit(&mut altered);
		write_siblings(&mut primary_fields, [1; 16], [Ok(altered)]).unwrap();
		store_fields(&damaged, &primary_fields);
		holds(&valid, &damaged, MergeHold::DamagedSiblings);
	}
	for invalid in [&[1_u8][..], &[4, 0, 0, 0, 0][..], &[1, 0, 0, 0, 0][..]] {
		let damaged = open(&save(&valid, None).0);
		let mut primary_fields = entry(&damaged, "mail");
		primary_fields.set(SIBLINGS, invalid);
		store_fields(&damaged, &primary_fields);
		holds(&valid, &damaged, MergeHold::DamagedSiblings);
	}
	let other = create();
	install(
		&other,
		1,
		fields("mail", "a different password", primary),
		[],
	);
	holds(&valid, &other, MergeHold::ConflictingWrite);
	let mut comparable = fields("mail", "B", secondary);
	comparable.set(18, b"future value");
	install(&other, 1, comparable, []);
	holds(&valid, &other, MergeHold::LaterKind);
}

#[test]
fn ties_choose_meta_and_reserved_bytes_deterministically() {
	let (a, b, c) = (create(), create(), create());
	let version = stamp(1, 1);
	let mut left = fields("mail", "same", version);
	let mut right = left.clone();
	left.set(field::MODIFIED_TS, b"9");
	right.set(field::MODIFIED_TS, b"10");
	install(&a, 1, left, []);
	install(&b, 1, right, []);
	a.set_meta_entry(MetaEntry::new("revision", "3"));
	b.set_meta_entry(MetaEntry::new("revision", "3"));
	c.set_meta_entry(MetaEntry::new("revision", "2"));
	c.set_meta_entry(MetaEntry::new("db_name", "lower revision"));
	record_edit(&a, |record| record.set(80, b"b"));
	record_edit(&b, |record| {
		record.set(80, b"a");
		record.set(81, b"present");
	});
	record_edit(&c, |record| record.set(80, b"0"));
	let ab = joined(&a, &b);
	same(&ab, &joined(&b, &a));
	assert_eq!(record(&ab).get(80), Some(&b"a"[..]));
	assert_eq!(record(&ab).get(81), Some(&b"present"[..]));
	assert_eq!(entry(&ab, "mail").get_str(field::MODIFIED_TS), Some("10"));
	same(&joined(&ab, &c), &joined(&a, &joined(&b, &c)));
	assert_eq!(
		joined(&ab, &c).meta("db_name").as_deref(),
		Some("merge tests")
	);

	c.set_meta_entry(MetaEntry::new("revision", "4"));
	let result = joined(&ab, &c);
	assert_eq!(result.meta("db_name").as_deref(), Some("lower revision"));
	assert_eq!(record(&result).get(80), Some(&b"0"[..]));
	assert!(record(&result).get(81).is_none());
	assert_eq!(result.revision(), Some(4));
	save(&result, None);
	assert_eq!(result.revision(), Some(5));
}

fn event(stamp: Stamp, len: u8) -> Vec<u8> {
	let mut frame = vec![len, 99];
	frame.extend_from_slice(&*stamp.encode());
	frame.resize(usize::from(len) + 1, 0x31);
	frame
}

fn log(db: &Db, events: &[(Stamp, u8)]) {
	observe(db, events.iter().map(|(stamp, _)| *stamp));
	record_edit(db, |record| {
		let frames: Vec<u8> = events
			.iter()
			.rev()
			.flat_map(|(stamp, len)| event(*stamp, *len))
			.collect();
		record.set(CHANGE_LOG, &frames);
	});
}

fn setting(state: u8, write: Stamp, epoch: Stamp) -> Vec<u8> {
	let mut value = vec![state];
	value.extend_from_slice(&*write.encode());
	if state != 0 {
		value.extend_from_slice(&*epoch.encode());
	}
	value
}

#[test]
fn audit_setting_and_log_validate_compare_and_enforce_both_caps() {
	let (a, b) = (create(), create());
	let (earlier, later) = (stamp(1, 1), stamp(2, 2));
	let early = setting(1, earlier, later);
	let late = setting(0, later, earlier);
	record_edit(&a, |record| record.set(HISTORY_SETTING, &early));
	record_edit(&b, |record| record.set(HISTORY_SETTING, &late));
	assert_eq!(
		record(&joined(&a, &b)).get(HISTORY_SETTING),
		Some(late.as_slice())
	);
	record_edit(&a, |record| {
		record.set(HISTORY_SETTING, &setting(1, later, earlier))
	});
	holds(&a, &b, MergeHold::DamagedHistorySetting);
	record_edit(&a, |record| record.set(HISTORY_SETTING, &[1]));
	holds(&a, &b, MergeHold::DamagedHistorySetting);
	record_edit(&a, |record| {
		record.take(HISTORY_SETTING);
	});

	let left: Vec<_> = (1..=256).map(|n| (stamp(n, 1), 17)).collect();
	let right: Vec<_> = (257..=512).map(|n| (stamp(n, 2), 17)).collect();
	log(&a, &left);
	log(&b, &right);
	let capped = joined(&a, &b);
	same(&capped, &joined(&b, &a));
	same(&capped, &joined(&capped, &b));
	let capped = record(&capped);
	let events = read_log(capped.get(CHANGE_LOG).unwrap()).unwrap();
	assert_eq!(events.len(), 256);
	assert_eq!(events.first_key_value().unwrap().0, &stamp(257, 2));

	let (a, b) = (create(), create());
	let left: Vec<_> = (3..=34).map(|n| (stamp(n, 1), 254)).collect();
	log(&a, &left);
	log(&b, &[(stamp(1, 2), 17), (stamp(2, 2), 254)]);
	let capped = joined(&a, &b);
	let capped = record(&capped);
	let events = read_log(capped.get(CHANGE_LOG).unwrap()).unwrap();
	assert_eq!(events.len(), 32);
	assert!(events.keys().all(|stamp| stamp.clock.0 >= 3));

	let same_stamp = create();
	log(&same_stamp, &[(stamp(1, 2), 20)]);
	holds(&b, &same_stamp, MergeHold::DamagedChangeLog);
	record_edit(&same_stamp, |record| record.set(CHANGE_LOG, &[20, 4]));
	holds(&b, &same_stamp, MergeHold::DamagedChangeLog);
}

#[test]
fn report_counts_each_entry_once_and_result_owns_its_key() {
	let (a, b) = (create(), create());
	let [s, t] = [stamp(1, 1), stamp(2, 2)];
	install(&a, 1, fields("conflict", "old", s), []);
	install(&a, 2, fields("updated", "old", s), []);
	install(&a, 3, fields("removed", "old", s), []);
	let new_for_conflict = stamp(3, 3);
	install(
		&b,
		1,
		fields("conflict", "apart", new_for_conflict),
		[fields("conflict", "old", s)],
	);
	install(&b, 2, fields("updated", "new", t), []);
	install(
		&b,
		4,
		fields("incoming conflict", "A", stamp(5, 5)),
		[fields("incoming conflict", "B", stamp(4, 4))],
	);
	install(&b, 5, fields("added", "new", stamp(6, 6)), []);
	let (result, report) = merge(&a, &b).unwrap();
	assert_eq!(
		report,
		MergeReport {
			changed_on_two_devices: 2,
			updated: 1,
			added: 1,
			removed: 1
		}
	);
	assert!(result.is_master_key(&KEY));
	a.zeroize();
	assert!(result.is_master_key(&KEY));
	let by_result = open(&save(&result, None).0);
	assert_eq!(by_result.names(), result.names());
	result.rekey(HeapKey::from_bytes(&[8; 32]).unwrap(), &[7; 32]);
	assert!(b.is_master_key(&KEY));
	let another = joined(&b, &b);
	another.zeroize();
	assert!(b.is_master_key(&KEY));
}

#[test]
fn an_opaque_stamp_gaining_coverage_holds_before_replay_could_drop_it() {
	let (a, b) = (create(), create());
	let write = stamp(1, 1);
	later(&a, Some(1), Some(write), "mail", b"future");
	record_edit(&a, |record| record.set(WRITERS, &[]));
	assert_eq!(joined(&a, &b).names(), ["mail"]);
	observe(&b, [write]);
	holds(&a, &b, MergeHold::LaterKind);
	holds(&b, &a, MergeHold::LaterKind);
}

#[test]
fn a_cap_can_drop_an_event_before_a_later_clear() {
	let (a, b, c) = (create(), create(), create());
	let older = stamp(1, 1);
	let newest = stamp(258, 3);
	let full: Vec<_> = (2..=257).map(|n| (stamp(n, 2), 17)).collect();
	log(&a, &[(older, 17)]);
	log(&b, &full);
	log(&c, &[(newest, 17)]);
	observe(&c, full.iter().map(|(stamp, _)| *stamp));
	let left = record(&joined(&joined(&a, &b), &c));
	let right = record(&joined(&a, &joined(&b, &c)));
	assert_eq!(left.get(WRITERS), right.get(WRITERS));
	let stamps = |record: &FieldAtlas| {
		read_log(record.get(CHANGE_LOG).unwrap())
			.unwrap()
			.into_keys()
			.collect::<Vec<_>>()
	};
	assert_eq!(stamps(&left), [newest]);
	assert_eq!(stamps(&right), [older, newest]);
}

#[test]
fn report_counts_net_result_and_peer_open_uses_the_held_protection() {
	let (here, a, b) = (create(), create(), create());
	let first = stamp(3, 1);
	let second = stamp(4, 2);
	install(&a, 1, fields("mail", "A", first), []);
	install(&b, 1, fields("mail", "B", second), []);
	let partial = joined(&here, &a);
	let merged = joined(&partial, &b);
	assert_eq!(
		report_between(&here, &merged).unwrap(),
		MergeReport {
			changed_on_two_devices: 1,
			..MergeReport::default()
		}
	);
	assert_eq!(merged.newest_writer_wall_time_ms(), Some(4));
	assert_eq!(first.wall_time_ms(), 3);
	assert!(first.is_writer(&stamp(1, 1).writer_file()));
	assert!(!first.is_writer(&second.writer_file()));
	record_edit(&merged, |record| {
		let mut table = Writers::decode(record.get(WRITERS).unwrap()).unwrap();
		table.observe(stamp(100, 4), 1);
		record.set(WRITERS, &table.encode());
	});
	assert_eq!(merged.newest_writer_wall_time_ms(), Some(4));

	let bytes = save(&a, None).0;
	let mut envelope = Envelope::parse(&bytes, KdfParams::DEBUG).unwrap();
	let peer = here
		.open_peer(&envelope)
		.map_err(|err| err.to_string())
		.unwrap();
	assert_eq!(peer.names(), ["mail"]);
	peer.zeroize();
	assert!(here.is_master_key(&KEY));
	envelope.kdf = KdfParams::RELEASE;
	assert_eq!(
		here.open_peer(&envelope).err(),
		Some(OpenPeerError::Protection)
	);
	envelope.kdf = KdfParams::DEBUG;
	envelope.ciphertext[0] ^= 1;
	assert!(matches!(
		here.open_peer(&envelope),
		Err(OpenPeerError::Open(OpenError::Decryption))
	));
}
