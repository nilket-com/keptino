//! Merge opened copies using their held writes and writer tables.
use super::*;
use crate::roaming::{SLOT_PREFIX, UvMode, slots_from_meta};
use history::{bound_entry_items, read_history, write_history};
use std::{cmp::Ordering, collections::HashMap};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MergeHold {
	Protection,
	OtherVault,
	MissingMergeRecord,
	UnsavedEntry,
	DamagedSiblings,
	ConflictingWrite,
	LaterKind,
	NameInUse(Zeroizing<String>),
	EmptyName,
	SiblingNotFound,
	DamagedHistorySetting,
	DamagedEntryHistory,
	HistoryItemNotFound,
	DamagedChangeLog,
	Memory,
	TooLarge,
}

impl std::fmt::Display for MergeHold {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		match self {
			Self::Protection => f.write_str("The copies use different vault protection."),
			Self::OtherVault => f.write_str("These copies do not show that they are one vault."),
			Self::MissingMergeRecord => f.write_str("Open both vault copies before merging."),
			Self::UnsavedEntry => f.write_str("Save the vault before merging."),
			Self::DamagedSiblings => f.write_str("The vault has damaged entry versions."),
			Self::ConflictingWrite => {
				f.write_str("Two copies contain different content for one write.")
			}
			Self::LaterKind => {
				f.write_str("Changed by a later Keptino on both devices. Update Keptino to merge.")
			}
			Self::NameInUse(name) => {
				write!(f, "More than one entry would be named {:?}.", name.as_str())
			}
			Self::EmptyName => f.write_str("Enter a name for the entry."),
			Self::SiblingNotFound => f.write_str("That entry version is no longer available."),
			Self::DamagedHistorySetting => f.write_str("The vault has a damaged history setting."),
			Self::DamagedEntryHistory => f.write_str("The vault has damaged entry history."),
			Self::HistoryItemNotFound => f.write_str("That entry history is no longer available."),
			Self::DamagedChangeLog => f.write_str("The vault has a damaged change log."),
			Self::Memory => f.write_str("Secret memory is unavailable."),
			Self::TooLarge => f.write_str("The merged vault exceeds the file format limits."),
		}
	}
}

impl std::error::Error for MergeHold {}

/// Which copy supplies the protection for an explicit merge.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Keep {
	Here,
	There,
}

/// What a head can show about a key slot before the user chooses protection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProtectionSlot {
	/// Slot number, starting at one.
	pub number: usize,
	pub credential_id: Vec<u8>,
	pub uv_mode: UvMode,
}

/// The cost and key slots of an opened copy, without any key material.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Protection {
	pub cost: KdfParams,
	pub slots: Vec<ProtectionSlot>,
}

/// What the user loses by keeping one copy's protection.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProtectionDrops {
	pub lower_memory: bool,
	pub lower_passes: bool,
	pub removed_slots: Vec<ProtectionSlot>,
	pub downgraded_slots: Vec<ProtectionSlot>,
}

impl Protection {
	pub fn of<K: KeyStore>(database: &Database<K>) -> Result<Self, MergeHold> {
		Self::read(&database.read())
	}

	pub(super) fn read<K: KeyStore>(store: &Store<K>) -> Result<Self, MergeHold> {
		store.salt().ok_or(MergeHold::Protection)?;
		let meta = store.meta_pairs();
		let slots = slots_from_meta(
			meta.iter()
				.map(|(name, value)| (name.as_str(), value.as_str())),
		)
		.map_err(|_| MergeHold::Protection)?;
		let meta: HashMap<_, _> = meta.into_iter().collect();
		let default = store
			.opened_kdf
			.or_else(|| {
				meta.contains_key("kdf_m")
					.then_some(KdfParams::BUILD_DEFAULT)
			})
			.ok_or(MergeHold::Protection)?;
		let cost = KdfParams::from_meta(&meta, default).ok_or(MergeHold::Protection)?;
		let slots = slots
			.into_iter()
			.enumerate()
			.map(|(index, slot)| ProtectionSlot {
				number: index + 1,
				credential_id: slot.cred_id,
				uv_mode: slot.uv_mode,
			})
			.collect();
		Ok(Self { cost, slots })
	}

	/// Losses relative to the other copy, whose slots are named in the result.
	pub fn drops(&self, other: &Self) -> ProtectionDrops {
		let mut drops = ProtectionDrops {
			lower_memory: self.cost.m_cost < other.cost.m_cost,
			lower_passes: self.cost.t_cost < other.cost.t_cost,
			..ProtectionDrops::default()
		};
		for slot in &other.slots {
			let mut kept = self
				.slots
				.iter()
				.filter(|kept| kept.credential_id == slot.credential_id)
				.peekable();
			if kept.peek().is_none() {
				drops.removed_slots.push(slot.clone());
			} else if slot.uv_mode == UvMode::Verified
				&& !kept.any(|slot| slot.uv_mode == UvMode::Verified)
			{
				drops.downgraded_slots.push(slot.clone());
			}
		}
		drops
	}
}

/// Changes relative to the first input. Each entry contributes to one count at most.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MergeReport {
	pub changed_on_two_devices: usize,
	pub updated: usize,
	pub added: usize,
	pub removed: usize,
}

/// One selectable version of an entry. The entry's secret fields remain sealed.
pub struct Sibling<K: KeyStore> {
	pub stamp: Stamp,
	pub entry: PasswordEntry<K>,
}

/// Combines two saved, opened copies of one vault. The result owns a fresh
/// store and its own copy of the first input's key. The inputs are read only.
pub fn merge<K: KeyStore>(
	here: &Database<K>,
	there: &Database<K>,
) -> Result<(Database<K>, MergeReport), MergeHold> {
	merge_with(here, there, None)
}

/// Combines two opened copies with the same vault ID and keeps the selected
/// copy's protection. The report is relative to `here`.
pub fn merge_across<K: KeyStore>(
	here: &Database<K>,
	there: &Database<K>,
	keep: Keep,
) -> Result<(Database<K>, MergeReport), MergeHold> {
	merge_with(here, there, Some(keep))
}

fn merge_with<K: KeyStore>(
	here: &Database<K>,
	there: &Database<K>,
	keep: Option<Keep>,
) -> Result<(Database<K>, MergeReport), MergeHold> {
	with_stores(here, there, |store, other| {
		let (kept_db, kept_store) = match keep {
			Some(Keep::There) => (there, other),
			_ => (here, store),
		};
		let explicit = if let Some(side) = keep {
			let id = store.vault_id().ok_or(MergeHold::OtherVault)?;
			if other.vault_id() != Some(id) {
				return Err(MergeHold::OtherVault);
			}
			Some((side, Protection::read(kept_store)?.cost))
		} else {
			None
		};
		let (merged, report) = merge_stores(store, other, explicit)?;
		let key = kept_db
			.master_key
			.read()
			.unwrap_or_else(|e| e.into_inner())
			.with_key(K::from_bytes)
			.map_err(|_| MergeHold::Memory)?;
		Ok((Database::with_store(key, merged), report))
	})
}

fn with_stores<K: KeyStore, T>(
	here: &Database<K>,
	there: &Database<K>,
	use_stores: impl FnOnce(&Store<K>, &Store<K>) -> T,
) -> T {
	let (store, other) = match Arc::as_ptr(&here.store).cmp(&Arc::as_ptr(&there.store)) {
		Ordering::Less => (here.read(), Some(there.read())),
		Ordering::Equal => (here.read(), None),
		Ordering::Greater => {
			let other = there.read();
			(here.read(), Some(other))
		}
	};
	use_stores(&store, other.as_deref().unwrap_or(&store))
}

/// Counts the changes from a saved input to the final result of several merges.
pub fn report_between<K: KeyStore>(
	here: &Database<K>,
	result: &Database<K>,
) -> Result<MergeReport, MergeHold> {
	with_stores(here, result, |here, result| {
		let a = Copy::read(here)?;
		let b = Copy::read(result)?;
		let mut index = MergeIndex::default();
		a.index(0, &mut index)?;
		b.index(1, &mut index)?;
		let mut report = MergeReport::default();
		for [left, right] in index.stamped.values() {
			let left_count = a.read_candidates(left, None)?.len();
			let right_count = b.read_candidates(right, None)?.len();
			let left = left.first().map(|&position| content_at(here, position));
			let right = right.first().map(|&position| content_at(result, position));
			report.count(left.as_ref(), right.as_ref(), left_count, right_count);
		}
		for (_, [left, right]) in index.opaque {
			let mut records = Vec::new();
			for (store, positions, side) in [(here, left, 1), (result, right, 2)] {
				for position in positions {
					let (_, bytes) = store.entries.get(position).expect("indexed record");
					records.push((bytes, side));
				}
			}
			records.sort_unstable_by(|(a, left), (b, right)| (**a).cmp(&**b).then(left.cmp(right)));
			for records in records.chunk_by(|(a, _), (b, _)| **a == **b) {
				match records.iter().fold(0, |sides, (_, side)| sides | side) {
					1 => report.removed += 1,
					2 => report.added += 1,
					_ => {}
				}
			}
		}
		Ok(report)
	})
}

struct Copy<'a, K: KeyStore> {
	store: &'a Store<K>,
	record: FieldAtlas,
	table: Writers,
	meta: BTreeMap<String, MetaEntry>,
}

impl<'a, K: KeyStore> Copy<'a, K> {
	fn read(store: &'a Store<K>) -> Result<Self, MergeHold> {
		let (record, _) = store
			.merge_record
			.as_ref()
			.ok_or(MergeHold::MissingMergeRecord)?;
		let record = store.fields_at(*record);
		let table = Writers::decode(record.get(WRITERS).unwrap_or_default())
			.ok_or(MergeHold::MissingMergeRecord)?;
		let meta = store.index_by_name.iter().filter_map(|(key, &id)| {
			let name = key.strip_prefix("meta\0")?;
			Some((name.to_owned(), MetaEntry::from(store.fields_at(id))))
		});
		Ok(Self {
			store,
			record,
			table,
			meta: meta.collect(),
		})
	}

	fn index(&self, side: usize, index: &mut MergeIndex) -> Result<(), MergeHold> {
		for (&position, &kind) in &self.store.kinds {
			let (_, bytes) = self.store.entries.get(position).expect("indexed record");
			let fields = FieldAtlas::deserialize(&bytes).expect("opened record");
			let id = read_id(&fields);
			let covered = read_stamp(&fields).filter(|&stamp| self.table.covers(stamp));
			if kind == EntryKind::Unknown && (id.is_none() || covered.is_none()) {
				index
					.opaque
					.entry(*blake3::hash(&bytes).as_bytes())
					.or_default()[side]
					.push(position);
			} else {
				let id = id.ok_or(MergeHold::UnsavedEntry)?;
				index.stamped.entry(id).or_default()[side].push(position);
			}
		}
		Ok(())
	}

	fn read_candidates(
		&self,
		records: &[u32],
		setting: Option<HistorySetting>,
	) -> Result<BTreeMap<Stamp, Candidate>, MergeHold> {
		let mut candidates = BTreeMap::new();
		for &position in records {
			let (_, bytes) = self.store.entries.get(position).expect("indexed record");
			let fields = FieldAtlas::deserialize(&bytes).expect("opened record");
			if self.store.kinds[&position] == EntryKind::Unknown {
				let stamp = read_stamp(&fields).expect("stamped record");
				if let Some(old) = candidates.insert(stamp, Candidate::Later(bytes))
					&& !old.same_as(&candidates[&stamp])
				{
					return Err(MergeHold::LaterKind);
				}
			} else {
				let history = read_history(&fields, &self.table)?;
				for (stamp, fields) in known_siblings(fields, &self.table)? {
					if candidates.insert(stamp, Candidate::Known(fields)).is_some() {
						return Err(MergeHold::DamagedSiblings);
					}
				}
				if let Some(history) = history.filter(|h| {
					setting.is_some_and(|s| {
						s.epoch == Some(h.epoch) && s.state.applies(self.store.kinds[&position])
					})
				}) {
					for (stamp, fields) in history.items {
						if candidates
							.insert(stamp, Candidate::Historical(fields))
							.is_some()
						{
							return Err(MergeHold::DamagedEntryHistory);
						}
					}
				}
			}
		}
		Ok(candidates)
	}

	fn effective_cost(&self) -> Option<KdfParams> {
		let value = |name| self.meta.get(name)?.get_value().parse().ok();
		if ["kdf_m", "kdf_t", "kdf_p"]
			.iter()
			.all(|name| !self.meta.contains_key(*name))
		{
			return self.store.opened_kdf;
		}
		let cost = KdfParams {
			m_cost: value("kdf_m")?,
			t_cost: value("kdf_t")?,
			p_cost: value("kdf_p")?,
		};
		Some(cost)
	}
}

fn read_id(fields: &FieldAtlas) -> Option<EntryId> {
	fields.get(ENTRY_ID)?.try_into().ok()
}

fn read_stamp(fields: &FieldAtlas) -> Option<Stamp> {
	fields.get(STAMP).and_then(Stamp::decode)
}

fn known_siblings(
	mut primary: FieldAtlas,
	table: &Writers,
) -> Result<Vec<(Stamp, FieldAtlas)>, MergeHold> {
	if primary.get(STAMP).is_none() {
		return Err(MergeHold::UnsavedEntry);
	}
	let kind = EntryKind::of(&primary);
	let frames = primary.take(SIBLINGS);
	primary.take(HISTORY);
	primary.take(ENTRY_ID);
	let mut siblings = frames.as_deref().map_or(&[][..], |bytes| bytes.as_slice());
	let mut writes = Vec::new();
	let mut stamps = BTreeSet::new();
	loop {
		let stamp = read_stamp(&primary)
			.filter(|&stamp| table.covers(stamp) && stamps.insert(stamp))
			.ok_or(MergeHold::DamagedSiblings)?;
		if EntryKind::of(&primary) != kind
			|| primary.get(DIGEST) != Some(&*digest(&primary))
			|| primary.get(SIBLINGS).is_some()
			|| (field::NAME..=field::DERIVATION_PATH)
				.any(|id| primary.get(id).is_some() && primary.get_str(id).is_none())
		{
			return Err(MergeHold::DamagedSiblings);
		}
		writes.push((stamp, primary));
		if siblings.is_empty() {
			return Ok(writes);
		}
		let bytes = next_sibling(&mut siblings).ok_or(MergeHold::DamagedSiblings)?;
		primary = FieldAtlas::deserialize(bytes).map_err(|_| MergeHold::DamagedSiblings)?;
		if primary.get(HISTORY).is_some() {
			return Err(MergeHold::LaterKind);
		}
		primary.take(ENTRY_ID);
	}
}

enum Candidate {
	Known(FieldAtlas),
	Historical(FieldAtlas),
	Later(Zeroizing<Vec<u8>>),
}

fn content_at<K: KeyStore>(store: &Store<K>, position: u32) -> Candidate {
	let (_, bytes) = store.entries.get(position).expect("indexed record");
	if store.kinds[&position] == EntryKind::Unknown {
		Candidate::Later(bytes)
	} else {
		Candidate::Known(FieldAtlas::deserialize(&bytes).expect("opened record"))
	}
}

impl MergeReport {
	fn count(
		&mut self,
		original: Option<&Candidate>,
		result: Option<&Candidate>,
		before: usize,
		after: usize,
	) {
		match (original, result) {
			(_, Some(_)) if after > 1 && after > before => self.changed_on_two_devices += 1,
			(Some(old), Some(new)) if !old.same_as(new) => self.updated += 1,
			(None, Some(_)) => self.added += 1,
			(Some(_), None) => self.removed += 1,
			_ => {}
		}
	}
}

impl Candidate {
	fn same_as(&self, other: &Self) -> bool {
		match (self, other) {
			(Self::Known(a), Self::Known(b)) => a.get(DIGEST) == b.get(DIGEST),
			(Self::Later(a), Self::Later(b)) => **a == **b,
			_ => false,
		}
	}

	fn same_write(self, other: Self) -> Result<Self, MergeHold> {
		match (self, other) {
			(Self::Known(a), Self::Known(b)) => {
				if (19..=31).any(|id| a.get(id) != b.get(id)) {
					if a.get(DIGEST) != b.get(DIGEST) {
						return Err(MergeHold::ConflictingWrite);
					}
					return Err(MergeHold::LaterKind);
				}
				Ok(Self::Known(preferred_content(a, b)?))
			}
			(Self::Historical(a), Self::Historical(b))
			| (Self::Known(a), Self::Historical(b))
			| (Self::Historical(a), Self::Known(b)) => Ok(Self::Historical(preferred_content(a, b)?)),
			(Self::Later(a), Self::Later(b)) if *a == *b => Ok(Self::Later(a)),
			_ => Err(MergeHold::LaterKind),
		}
	}
}

fn preferred_content(a: FieldAtlas, b: FieldAtlas) -> Result<FieldAtlas, MergeHold> {
	if a.get(DIGEST) != b.get(DIGEST) {
		return Err(MergeHold::ConflictingWrite);
	}
	let modified = |fields: &FieldAtlas| {
		fields
			.get_str(field::MODIFIED_TS)
			.and_then(|value| value.parse::<i64>().ok())
	};
	let keep_a = modified(&a)
		.cmp(&modified(&b))
		.then_with(|| (*b.serialize()).cmp(&*a.serialize()))
		.is_ge();
	Ok(if keep_a { a } else { b })
}

#[derive(Default)]
struct MergeIndex {
	stamped: BTreeMap<EntryId, [Vec<u32>; 2]>,
	opaque: BTreeMap<[u8; 32], [Vec<u32>; 2]>,
}

fn merge_stores<K: KeyStore>(
	here: &Store<K>,
	there: &Store<K>,
	keep: Option<(Keep, KdfParams)>,
) -> Result<(Store<K>, MergeReport), MergeHold> {
	let a = Copy::read(here)?;
	let b = Copy::read(there)?;
	let mut result = Store::try_new().map_err(|_| MergeHold::Memory)?;
	let meta_order = merge_meta(&a, &b, &mut result, keep)?;
	let setting_bytes =
		merge_history_setting(a.record.get(HISTORY_SETTING), b.record.get(HISTORY_SETTING))?;
	let setting = setting_bytes.and_then(HistorySetting::decode);
	let mut index = MergeIndex::default();
	a.index(0, &mut index)?;
	b.index(1, &mut index)?;
	let mut report = MergeReport::default();
	let mut used_ids = BTreeSet::new();
	for (id, [left, right]) in index.stamped {
		let left_writes = a.read_candidates(&left, setting)?;
		let mut right_writes = b.read_candidates(&right, setting)?;
		let left_count = left_writes
			.values()
			.filter(|c| !matches!(c, Candidate::Historical(_)))
			.count();
		let original = left.first().map(|&pos| content_at(here, pos));
		let mut kept = BTreeMap::new();
		for (stamp, value) in left_writes {
			if let Some(other) = right_writes.remove(&stamp) {
				kept.insert(stamp, value.same_write(other)?);
			} else if !b.table.covers(stamp) {
				kept.insert(stamp, value);
			}
		}
		kept.extend(
			right_writes
				.into_iter()
				.filter(|(stamp, _)| !a.table.covers(*stamp)),
		);
		let mut history = BTreeMap::new();
		kept.retain(|&stamp, value| {
			if let Candidate::Historical(fields) = value {
				history.insert(stamp, mem::take(fields));
				false
			} else {
				true
			}
		});
		let count = kept.len();
		let Some((_, primary)) = kept.pop_last() else {
			report.count(original.as_ref(), None, left_count, 0);
			continue;
		};
		report.count(original.as_ref(), Some(&primary), left_count, count);
		used_ids.insert(id);
		match primary {
			Candidate::Known(mut primary) => {
				let kind = EntryKind::of(&primary);
				let siblings = kept.into_values().rev().map(|candidate| match candidate {
					Candidate::Known(fields) if EntryKind::of(&fields) == kind => Ok(fields),
					Candidate::Known(_) => Err(MergeHold::DamagedSiblings),
					Candidate::Later(_) => Err(MergeHold::LaterKind),
					Candidate::Historical(_) => unreachable!("historical writes removed"),
				});
				write_siblings(&mut primary, id, siblings)?;
				if let Some(epoch) = setting.and_then(|s| s.epoch) {
					if history.values().any(|fields| EntryKind::of(fields) != kind) {
						return Err(MergeHold::DamagedEntryHistory);
					}
					bound_entry_items(&mut history);
					write_history(&mut primary, epoch, history);
				}
				insert(&mut result, &primary, &primary.serialize())?;
			}
			Candidate::Later(bytes) => {
				if !kept.is_empty() || !history.is_empty() {
					return Err(MergeHold::LaterKind);
				}
				let fields = FieldAtlas::deserialize(&bytes).expect("opened record");
				insert(&mut result, &fields, &bytes)?;
			}
			Candidate::Historical(_) => unreachable!("historical writes removed"),
		}
	}
	for (_, [left, right]) in index.opaque {
		let mut records = Vec::new();
		for (source, positions, here) in [(a.store, left, true), (b.store, right, false)] {
			for position in positions {
				let (_, bytes) = source.entries.get(position).expect("indexed record");
				records.push((bytes, here));
			}
		}
		records
			.sort_unstable_by(|(a, here_a), (b, here_b)| (**a).cmp(&**b).then(here_b.cmp(here_a)));
		records.dedup_by(|(a, _), (b, _)| **a == **b);
		for (bytes, here) in records {
			let fields = FieldAtlas::deserialize(&bytes).expect("opened record");
			// This stamp currently has no causal meaning. A merged table
			// that covers it would let replay delete a record we kept here.
			if read_id(&fields).is_some_and(|id| {
				!used_ids.insert(id)
					|| read_stamp(&fields)
						.is_some_and(|stamp| a.table.covers(stamp) || b.table.covers(stamp))
			}) {
				return Err(MergeHold::LaterKind);
			}
			insert(&mut result, &fields, &bytes)?;
			report.added += usize::from(!here);
		}
	}
	merge_bookkeeping(&a, &b, meta_order, setting_bytes, &mut result)?;
	result.apply_history_caps();
	result
		.fit_history_budget()
		.map_err(|_| MergeHold::TooLarge)?;
	Ok((result, report))
}

fn insert<K: KeyStore>(
	store: &mut Store<K>,
	fields: &FieldAtlas,
	bytes: &[u8],
) -> Result<(), MergeHold> {
	let name = fields.get_str(field::NAME).unwrap_or_default();
	if store.entry_kind(name).is_some() {
		return Err(name_in_use(name));
	}
	if bytes.len() > format::MAX_FIELD_BYTES
		&& (EntryKind::of(fields) == EntryKind::Unknown || fields.get(HISTORY).is_none())
	{
		return Err(MergeHold::TooLarge);
	}
	store.store_parsed_password(fields, bytes);
	Ok(())
}

fn name_in_use(name: &str) -> MergeHold {
	MergeHold::NameInUse(Zeroizing::new(name.to_owned()))
}

fn write_siblings(
	primary: &mut FieldAtlas,
	id: EntryId,
	siblings: impl IntoIterator<Item = Result<FieldAtlas, MergeHold>>,
) -> Result<(), MergeHold> {
	let mut records = Vec::new();
	let mut size = 0;
	for sibling in siblings {
		let bytes = sibling?.serialize();
		size += 4 + bytes.len();
		if size > format::MAX_FIELD_BYTES {
			return Err(MergeHold::TooLarge);
		}
		records.push(bytes);
	}
	let mut frames = Zeroizing::new(Vec::with_capacity(size));
	for bytes in records {
		frames.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
		frames.extend_from_slice(&bytes);
	}
	primary.set(ENTRY_ID, &id);
	primary.take(SIBLINGS);
	if !frames.is_empty() {
		primary.set(SIBLINGS, &frames);
	}
	Ok(())
}

fn key_slot(name: &str) -> bool {
	name.starts_with(SLOT_PREFIX)
}

fn other_meta(name: &str) -> bool {
	!key_slot(name)
		&& !matches!(
			name,
			"salt" | "kdf_m" | "kdf_t" | "kdf_p" | "nonce" | "format" | "modified_ts" | "revision"
		)
}

fn shared_cost<K: KeyStore>(a: &Copy<'_, K>, b: &Copy<'_, K>) -> Result<KdfParams, MergeHold> {
	fn slots(meta: &BTreeMap<String, MetaEntry>) -> impl Iterator<Item = (&str, &str)> {
		meta.iter()
			.filter(|(name, _)| key_slot(name))
			.map(|(name, entry)| (name.as_str(), entry.get_value()))
	}
	let salt = a.meta.get("salt").map(MetaEntry::get_value);
	if salt.is_none()
		|| salt != b.meta.get("salt").map(MetaEntry::get_value)
		|| slots(&a.meta).ne(slots(&b.meta))
	{
		return Err(MergeHold::Protection);
	}
	a.effective_cost()
		.filter(|cost| Some(*cost) == b.effective_cost())
		.ok_or(MergeHold::Protection)
}

fn merge_meta<K: KeyStore>(
	a: &Copy<'_, K>,
	b: &Copy<'_, K>,
	out: &mut Store<K>,
	keep: Option<(Keep, KdfParams)>,
) -> Result<Ordering, MergeHold> {
	let cost = match keep {
		Some((_, cost)) => cost,
		None => shared_cost(a, b)?,
	};
	let number = |copy: &Copy<'_, K>, name| copy.meta.get(name)?.get_value().parse::<u64>().ok();
	let revision_a = number(a, "revision");
	let revision_b = number(b, "revision");
	let order = revision_a
		.unwrap_or_default()
		.cmp(&revision_b.unwrap_or_default())
		.then_with(|| {
			let digest = |meta: &BTreeMap<String, MetaEntry>| {
				let mut hash = blake3::Hasher::new();
				for (_, entry) in meta.iter().filter(|(name, _)| other_meta(name)) {
					let bytes = entry.serialize();
					hash.update(&[TAG_META]);
					hash.update(&(bytes.len() as u32).to_le_bytes());
					hash.update(&bytes);
				}
				hash.finalize()
			};
			digest(&b.meta)
				.as_bytes()
				.cmp(digest(&a.meta).as_bytes())
				.then_with(|| {
					let left = a
						.meta
						.iter()
						.filter(|(name, _)| other_meta(name))
						.map(|(_, entry)| entry.serialize());
					let right = b
						.meta
						.iter()
						.filter(|(name, _)| other_meta(name))
						.map(|(_, entry)| entry.serialize());
					let left: Vec<_> = left.collect();
					let right: Vec<_> = right.collect();
					right
						.iter()
						.map(|bytes| bytes.as_slice())
						.cmp(left.iter().map(|bytes| bytes.as_slice()))
				})
		});
	let ordered = if order.is_lt() { b } else { a };
	let protected = match keep {
		Some((Keep::Here, _)) => a,
		Some((Keep::There, _)) => b,
		None => ordered,
	};
	let meta: BTreeMap<_, _> = ordered
		.meta
		.iter()
		.filter(|(name, _)| other_meta(name))
		.chain(
			protected
				.meta
				.iter()
				.filter(|(name, _)| key_slot(name) || *name == "salt"),
		)
		.collect();
	for entry in meta.into_values() {
		out.set_meta_entry(entry.clone());
	}
	out.opened_kdf = Some(cost);
	for (name, value) in cost.meta_pairs() {
		out.set_meta_entry(MetaEntry::new(&name, &value));
	}
	for (name, value) in [
		("revision", revision_a.max(revision_b)),
		(
			"modified_ts",
			number(a, "modified_ts").max(number(b, "modified_ts")),
		),
	] {
		if let Some(value) = value {
			out.set_meta_entry(MetaEntry::new(name, &value.to_string()));
		}
	}
	Ok(order)
}

fn merge_bookkeeping<K: KeyStore>(
	a: &Copy<'_, K>,
	b: &Copy<'_, K>,
	order: Ordering,
	setting: Option<&[u8]>,
	out: &mut Store<K>,
) -> Result<(), MergeHold> {
	let mut fields = FieldAtlas::default();
	let mut table = Writers::default();
	for source in [&a.table, &b.table] {
		for (&writer, &(clock, flags)) in &source.0 {
			table.observe(Stamp { clock, writer }, flags);
		}
	}
	fields.set(WRITERS, &table.encode());
	let lower_present = |left, right| match (left, right) {
		(Some(a), Some(b)) => Some(std::cmp::min(a, b)),
		_ => left.or(right),
	};
	if let Some(id) = lower_present(a.record.get(VAULT_ID), b.record.get(VAULT_ID)) {
		fields.set(VAULT_ID, id);
	}
	if let Some(setting) = setting {
		fields.set(HISTORY_SETTING, setting);
	}
	if let Some(log) = merge_log(a, b)? {
		fields.set(CHANGE_LOG, &log);
	}
	for id in a
		.record
		.ids()
		.chain(b.record.ids())
		.collect::<BTreeSet<_>>()
	{
		if matches!(
			id,
			field::NAME | field::KIND | VAULT_ID | WRITERS | HISTORY_SETTING | CHANGE_LOG
		) {
			continue;
		}
		let value = match order {
			Ordering::Greater => a.record.get(id),
			Ordering::Less => b.record.get(id),
			Ordering::Equal => lower_present(a.record.get(id), b.record.get(id)),
		};
		if let Some(value) = value {
			fields.set(id, value);
		}
	}
	let name = out.merge_name();
	fields.set(field::NAME, name.as_bytes());
	fields.set(field::KIND, KIND.as_bytes());
	out.merge_put(name, &fields);
	Ok(())
}

fn merge_history_setting<'a>(
	a: Option<&'a [u8]>,
	b: Option<&'a [u8]>,
) -> Result<Option<&'a [u8]>, MergeHold> {
	fn read(bytes: &[u8]) -> Result<(Stamp, &[u8]), MergeHold> {
		let setting = HistorySetting::decode(bytes).ok_or(MergeHold::DamagedHistorySetting)?;
		Ok((setting.stamp, bytes))
	}
	let a = a.map(read).transpose()?;
	let b = b.map(read).transpose()?;
	if let (Some((x, left)), Some((y, right))) = (a, b)
		&& x == y
		&& left != right
	{
		return Err(MergeHold::DamagedHistorySetting);
	}
	Ok(a.max(b).map(|(_, bytes)| bytes))
}

fn merge_log<K: KeyStore>(
	a: &Copy<'_, K>,
	b: &Copy<'_, K>,
) -> Result<Option<Zeroizing<Vec<u8>>>, MergeHold> {
	let (left, right) = (a.record.get(CHANGE_LOG), b.record.get(CHANGE_LOG));
	if left.is_none() && right.is_none() {
		return Ok(None);
	}
	let left = read_log(left.unwrap_or_default())?;
	let mut right = read_log(right.unwrap_or_default())?;
	let mut kept = BTreeMap::new();
	for (stamp, frame) in left {
		if let Some(other) = right.remove(&stamp) {
			if frame != other {
				return Err(MergeHold::DamagedChangeLog);
			}
			kept.insert(stamp, frame);
		} else if !b.table.covers(stamp) {
			kept.insert(stamp, frame);
		}
	}
	kept.extend(
		right
			.into_iter()
			.filter(|(stamp, _)| !a.table.covers(*stamp)),
	);
	Ok(Some(change_log::bounded_log(kept.into_values().rev())))
}

impl<K: KeyStore> Database<K> {
	/// Reads the selectable versions of a saved known entry, primary first.
	pub fn siblings(&self, name: &str) -> Result<Vec<Sibling<K>>, MergeHold> {
		settlement_versions(&self.read(), name)?
			.1
			.into_iter()
			.map(|(stamp, fields)| {
				let entry =
					PasswordEntry::try_from_fields(fields).map_err(|_| MergeHold::Memory)?;
				Ok(Sibling { stamp, entry })
			})
			.collect()
	}

	/// Makes the selected version the entry's only content. The next save stamps it.
	pub fn keep_one(&self, name: &str, stamp: Stamp) -> Result<(), MergeHold> {
		self.settle_sibling(name, stamp, None).map(|_| ())
	}

	/// Moves a version to a new entry, leaving the other versions on the original.
	pub fn keep_both(&self, name: &str, stamp: Stamp, new_name: &str) -> Result<(), MergeHold> {
		self.settle_sibling(name, stamp, Some(new_name)).map(|_| ())
	}

	/// Settles a sibling and returns the original entry's resulting name.
	pub fn settle_sibling(
		&self,
		name: &str,
		stamp: Stamp,
		new_name: Option<&str>,
	) -> Result<Zeroizing<String>, MergeHold> {
		let mut store = self.write();
		let (id, mut versions, history) = settlement_versions(&store, name)?;
		let chosen = versions
			.iter()
			.position(|(key, _)| *key == stamp)
			.filter(|_| versions.len() > 1)
			.ok_or(MergeHold::SiblingNotFound)?;
		let (_, mut selected) = versions.remove(chosen);
		selected.take(STAMP);
		selected.take(DIGEST);
		let mut new = None;
		let mut rejected = Vec::new();
		let mut primary;
		if let Some(new_name) = new_name {
			let original = if chosen == 0 {
				versions
					.iter()
					.enumerate()
					.max_by_key(|(_, (stamp, _))| *stamp)
					.expect("a sibling remains")
					.0
			} else {
				0
			};
			primary = versions.remove(original).1;
			primary.take(STAMP);
			primary.take(DIGEST);
			let final_name = primary.get_str(field::NAME).unwrap_or_default();
			check_name(&store, name, final_name)?;
			check_name(&store, name, new_name)?;
			if final_name == new_name {
				return Err(name_in_use(new_name));
			}
			selected.set(field::NAME, new_name.as_bytes());
			let fresh = std::iter::repeat_with(random::<16>)
				.find(|&candidate| {
					store
						.kinds
						.keys()
						.all(|&position| read_id(&store.fields_at(position)) != Some(candidate))
				})
				.expect("fresh entry id");
			selected.set(ENTRY_ID, &fresh);
			new = Some(selected);
		} else {
			primary = selected;
			check_name(
				&store,
				name,
				primary.get_str(field::NAME).unwrap_or_default(),
			)?;
			rejected = mem::take(&mut versions);
		}
		write_siblings(
			&mut primary,
			id,
			versions.into_iter().map(|(_, fields)| Ok(fields)),
		)?;
		let history_size = history.as_ref().map_or(0, |bytes| bytes.len() + 5);
		if let Some(history) = history {
			primary.set(HISTORY, &history);
		}
		let bytes = primary.serialize();
		let new = new.map(|fields| {
			let bytes = fields.serialize();
			(fields, bytes)
		});
		if bytes.len() - history_size > format::MAX_FIELD_BYTES
			|| new
				.as_ref()
				.is_some_and(|(_, bytes)| bytes.len() > format::MAX_FIELD_BYTES)
		{
			return Err(MergeHold::TooLarge);
		}
		let final_name =
			Zeroizing::new(primary.get_str(field::NAME).unwrap_or_default().to_owned());
		if final_name.as_str() != name {
			store.delete_password_entry(name);
		}
		store.store_parsed_password(&primary, &bytes);
		if let Some((fields, bytes)) = new {
			store.store_parsed_password(&fields, &bytes);
		}
		store.pending_history.remove(&id);
		if store
			.read_history_setting()
			.is_ok_and(|state| state.applies(EntryKind::of(&primary)))
		{
			for (stamp, fields) in rejected {
				store.capture_history(id, stamp, &fields);
			}
		}
		store.saved_changes.resolved.insert(id);
		Ok(final_name)
	}
}

type Versions = (
	EntryId,
	Vec<(Stamp, FieldAtlas)>,
	Option<Zeroizing<Vec<u8>>>,
);

fn settlement_versions<K: KeyStore>(store: &Store<K>, name: &str) -> Result<Versions, MergeHold> {
	let position = *store
		.index_by_name
		.get(&password_key(name))
		.ok_or(MergeHold::SiblingNotFound)?;
	if store.kinds[&position] == EntryKind::Unknown {
		return Err(MergeHold::LaterKind);
	}
	let (record, _) = store
		.merge_record
		.as_ref()
		.ok_or(MergeHold::MissingMergeRecord)?;
	let table = store.fields_at(*record);
	let table = Writers::decode(table.get(WRITERS).unwrap_or_default())
		.ok_or(MergeHold::MissingMergeRecord)?;
	let mut fields = store.fields_at(position);
	let id = read_id(&fields).ok_or(MergeHold::UnsavedEntry)?;
	let history = fields.take(HISTORY);
	Ok((id, known_siblings(fields, &table)?, history))
}

fn check_name<K: KeyStore>(store: &Store<K>, original: &str, name: &str) -> Result<(), MergeHold> {
	if name.is_empty() {
		return Err(MergeHold::EmptyName);
	}
	if store.is_merge_name(name) || (name != original && store.entry_kind(name).is_some()) {
		return Err(name_in_use(name));
	}
	Ok(())
}

#[cfg(test)]
#[path = "reconcile_tests.rs"]
mod tests;
