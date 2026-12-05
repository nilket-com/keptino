//! Entry identities, stamps, and the sealed evidence used by a merge.
use super::*;
use std::collections::BTreeSet;

mod change_log;
mod history;
mod reconcile;
pub use change_log::ChangeEvent;
pub(super) use change_log::ChangePoint;
use change_log::{CHANGED, Frame, LOG_CLEARED, append_log, read_log};
use history::{
	ENTRY_HISTORY_CLEARED, HISTORY, HISTORY_CLEARED, HISTORY_OFF, HISTORY_ON, HistorySetting,
	read_history_form,
};
pub use history::{HistoryItem, HistoryState};
pub(super) use history::{PendingHistory, SaveAction};
pub use reconcile::{
	Keep, MergeHold, MergeReport, Protection, ProtectionDrops, ProtectionSlot, Sibling, merge,
	merge_across, report_between,
};

pub(crate) const ENTRY_ID: u8 = 14;
pub(crate) const STAMP: u8 = 15;
pub(crate) const DIGEST: u8 = 16;
const SIBLINGS: u8 = 17;
const VAULT_ID: u8 = 32;
const WRITERS: u8 = 33;
const HISTORY_SETTING: u8 = 34;
const CHANGE_LOG: u8 = 35;
pub(super) const KIND: &str = "merge";
const NAME: &str = "Keptino merge record";
const MAX_WALL: u64 = (1 << 48) - 1;

type EntryId = [u8; 16];
type WriterId = [u8; 8];
type Clock = (u64, u16);

/// The identity of a write, ordered by clock and then writer id.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Stamp {
	clock: Clock,
	writer: WriterId,
}

impl Stamp {
	pub fn wall_time_ms(self) -> u64 {
		self.clock.0
	}

	pub fn is_writer(self, writer_file: &[u8; 16]) -> bool {
		self.writer == Self::from_writer_file(writer_file).writer
	}

	fn clock_from(bytes: &[u8]) -> Option<Clock> {
		let mut wall = [0; 8];
		wall[..6].copy_from_slice(bytes.get(..6)?);
		Some((
			u64::from_le_bytes(wall),
			u16::from_le_bytes(bytes.get(6..8)?.try_into().ok()?),
		))
	}

	fn put_clock(self, bytes: &mut [u8]) {
		bytes[..6].copy_from_slice(&self.clock.0.to_le_bytes()[..6]);
		bytes[6..8].copy_from_slice(&self.clock.1.to_le_bytes());
	}

	fn decode(bytes: &[u8]) -> Option<Self> {
		let bytes: &[u8; 16] = bytes.try_into().ok()?;
		Some(Self {
			clock: Self::clock_from(bytes)?,
			writer: bytes[8..].try_into().ok()?,
		})
	}

	fn encode(self) -> Zeroizing<[u8; 16]> {
		let mut bytes = Zeroizing::new([0; 16]);
		self.put_clock(&mut bytes[..8]);
		bytes[8..].copy_from_slice(&self.writer);
		bytes
	}

	fn from_writer_file(bytes: &[u8; 16]) -> Self {
		Self {
			clock: Self::clock_from(&bytes[8..]).unwrap(),
			writer: bytes[..8].try_into().unwrap(),
		}
	}

	fn writer_file(self) -> [u8; 16] {
		let mut bytes = [0; 16];
		bytes[..8].copy_from_slice(&self.writer);
		self.put_clock(&mut bytes[8..]);
		bytes
	}
}

#[derive(Default)]
struct Writers(BTreeMap<WriterId, (Clock, u8)>);

impl Drop for Writers {
	fn drop(&mut self) {
		while let Some((mut writer, _)) = self.0.pop_first() {
			writer.zeroize();
		}
	}
}

impl Writers {
	fn decode(bytes: &[u8]) -> Option<Self> {
		let (rows, trailing) = bytes.as_chunks::<17>();
		if !trailing.is_empty() {
			return None;
		}
		let mut table = Self::default();
		for row in rows {
			let id: WriterId = row[..8].try_into().ok()?;
			if table
				.0
				.last_key_value()
				.is_some_and(|(last, _)| *last >= id)
			{
				return None;
			}
			table
				.0
				.insert(id, (Stamp::clock_from(&row[8..16])?, row[16]));
		}
		Some(table)
	}

	fn encode(&self) -> Zeroizing<Vec<u8>> {
		let mut out = Zeroizing::new(Vec::with_capacity(self.0.len() * 17));
		for (&writer, &(clock, flags)) in &self.0 {
			let mut row = Zeroizing::new([0; 17]);
			row[..8].copy_from_slice(&writer);
			Stamp { writer, clock }.put_clock(&mut row[8..16]);
			row[16] = flags;
			out.extend_from_slice(&*row);
		}
		out
	}

	fn observe(&mut self, stamp: Stamp, flags: u8) {
		let row = self.0.entry(stamp.writer).or_default();
		row.0 = row.0.max(stamp.clock);
		row.1 |= flags;
	}

	fn covers(&self, stamp: Stamp) -> bool {
		self.0
			.get(&stamp.writer)
			.is_some_and(|row| row.0 >= stamp.clock)
	}
}

pub(super) fn random<const N: usize>() -> [u8; N] {
	let mut bytes = [0; N];
	getrandom::fill(&mut bytes).expect("Randomness unavailable");
	bytes
}

fn hash<const N: usize>(context: &'static str, parts: &[&[u8]]) -> [u8; N] {
	let mut hash = blake3::Hasher::new_derive_key(context);
	for part in parts {
		hash.update(part);
	}
	hash.finalize().as_bytes()[..N].try_into().unwrap()
}

fn entry_id(fields: &FieldAtlas, name: &str) -> EntryId {
	hash(
		"keptino 2026-12-04 entry id",
		&[
			&(name.len() as u32).to_le_bytes(),
			name.as_bytes(),
			fields.get(field::CREATED_TS).unwrap_or_default(),
		],
	)
}

fn digest(fields: &FieldAtlas) -> Zeroizing<[u8; 8]> {
	let content =
		fields.serialize_where(|id| id != field::MODIFIED_TS && !(ENTRY_ID..=31).contains(&id));
	Zeroizing::new(hash("keptino 2026-12-04 content digest", &[&content]))
}

fn derived(fields: &FieldAtlas, id: EntryId, digest: &[u8; 8], old: Option<Stamp>) -> Stamp {
	if let Some(old) = old {
		let mut bytes = Zeroizing::new(old.writer_file());
		let writer = hash("keptino 2026-12-04 legacy edit", &[&id, &*bytes, digest]);
		bytes.zeroize();
		return Stamp {
			clock: (old.clock.0, 1),
			writer,
		};
	}
	let writer = hash("keptino 2026-12-04 unstamped entry", &[&id, digest]);
	let wall = fields
		.get_str(field::MODIFIED_TS)
		.and_then(|text| text.parse::<u64>().ok())
		.and_then(|seconds| seconds.checked_mul(1_000))
		.filter(|&wall| wall <= MAX_WALL)
		.unwrap_or_default();
	Stamp {
		clock: (wall, 1),
		writer,
	}
}

fn next_sibling<'a>(bytes: &mut &'a [u8]) -> Option<&'a [u8]> {
	let (len, rest) = bytes.split_at_checked(4)?;
	let (record, tail) =
		rest.split_at_checked(u32::from_le_bytes(len.try_into().unwrap()) as usize)?;
	*bytes = tail;
	Some(record)
}

pub(super) fn sibling_count(fields: &FieldAtlas) -> usize {
	let mut encoded = fields.get(SIBLINGS).unwrap_or_default();
	let mut count = 0;
	while next_sibling(&mut encoded).is_some() {
		count += 1;
	}
	count
}

impl<K: KeyStore> Database<K> {
	/// The vault identity carried by the merge record, when present.
	pub fn vault_id(&self) -> Option<[u8; 16]> {
		self.read().vault_id()
	}

	/// Latest non-derived writer time, in milliseconds since the Unix epoch.
	pub fn newest_writer_wall_time_ms(&self) -> Option<u64> {
		let store = self.read();
		let (position, _) = store.merge_record.as_ref()?;
		let record = store.fields_at(*position);
		let table = Writers::decode(record.get(WRITERS)?)?;
		table
			.0
			.values()
			.filter(|(_, flags)| flags & 1 == 0)
			.map(|(clock, _)| clock.0)
			.max()
	}
}

fn observe_held_stamps(table: &mut Writers, fields: &FieldAtlas) {
	if let Some(stamp) = fields.get(STAMP).and_then(Stamp::decode) {
		table.observe(stamp, 0);
	}
	let mut siblings = fields.get(SIBLINGS).unwrap_or_default();
	while !siblings.is_empty() {
		let Some(bytes) = next_sibling(&mut siblings) else {
			break;
		};
		if let Ok(sibling) = FieldAtlas::deserialize(bytes)
			&& let Some(stamp) = sibling.get(STAMP).and_then(Stamp::decode)
		{
			table.observe(stamp, 0);
		}
	}
}

fn stamp_entry(fields: &mut FieldAtlas, stamp: Stamp, digest: &[u8; 8]) {
	fields.set(STAMP, &*stamp.encode());
	fields.set(DIGEST, digest);
}

impl<K: KeyStore> Store<K> {
	fn vault_id(&self) -> Option<[u8; 16]> {
		let (position, _) = self.merge_record.as_ref()?;
		self.fields_at(*position).get(VAULT_ID)?.try_into().ok()
	}

	fn known_records(&self) -> impl Iterator<Item = (&str, u32)> {
		self.index_by_name.iter().filter_map(|(key, &id)| {
			let name = key.strip_prefix("password\0")?;
			(self
				.kinds
				.get(&id)
				.is_some_and(|&kind| kind != EntryKind::Unknown))
			.then_some((name, id))
		})
	}

	fn fields_at(&self, id: u32) -> FieldAtlas {
		FieldAtlas::deserialize(&self.entries.get(id).expect("record is present").1)
			.expect("record has already been parsed")
	}

	fn merge_name(&self) -> String {
		if !self.index_by_name.contains_key(&password_key(NAME)) {
			return NAME.into();
		}
		(2..)
			.map(|i| format!("{NAME} ({i})"))
			.find(|name| !self.index_by_name.contains_key(&password_key(name)))
			.unwrap()
	}

	fn merge_put(&mut self, name: String, fields: &FieldAtlas) {
		let id = match self.merge_record {
			Some((id, _)) => id,
			None => {
				let id = self.next_id;
				self.next_id += 1;
				id
			}
		};
		self.entries.set(id, TAG_PASSWORD, &fields.serialize());
		self.merge_record = Some((id, name));
	}

	pub(super) fn fresh_merge_record(&mut self) {
		let name = self.merge_name();
		let mut fields = FieldAtlas::default();
		fields.set(field::NAME, name.as_bytes());
		fields.set(field::KIND, KIND.as_bytes());
		fields.set(VAULT_ID, &random::<16>());
		fields.set(WRITERS, &[]);
		self.merge_put(name, &fields);
	}

	pub(super) fn normalize_merge(&mut self, records: &[(u32, String)], salt: &[u8; 32]) {
		let mut fields = match records {
			[(id, name)] => {
				self.merge_record = Some((*id, name.clone()));
				self.fields_at(*id)
			}
			_ => {
				for (id, _) in records {
					self.entries.remove(*id);
				}
				FieldAtlas::default()
			}
		};
		let mut table = fields
			.get(WRITERS)
			.and_then(Writers::decode)
			.unwrap_or_else(|| {
				let mut table = Writers::default();
				for &id in self.kinds.keys() {
					let entry = self.fields_at(id);
					observe_held_stamps(&mut table, &entry);
					if self.kinds[&id] != EntryKind::Unknown
						&& let Some(history) = read_history_form(&entry)
					{
						for item in history.items.into_keys() {
							table.observe(item, 0);
						}
					}
				}
				if let Some(setting) = fields.get(HISTORY_SETTING).and_then(HistorySetting::decode)
				{
					table.observe(setting.stamp, 0);
				}
				if let Ok(log) = read_log(fields.get(CHANGE_LOG).unwrap_or_default()) {
					for stamp in log.into_keys() {
						table.observe(stamp, 0);
					}
				}
				table
			});
		let name = self
			.merge_record
			.as_ref()
			.map(|(_, name)| name.clone())
			.filter(|name| {
				!name.is_empty() && !self.index_by_name.contains_key(&password_key(name))
			})
			.unwrap_or_else(|| self.merge_name());
		if records.len() != 1
			&& self
				.known_records()
				.all(|(_, id)| self.fields_at(id).get(STAMP).is_none())
		{
			fields.set(
				VAULT_ID,
				&hash::<16>("keptino 2026-12-04 vault id", &[salt]),
			);
		} else if fields.get(VAULT_ID).is_some_and(|id| id.len() != 16) {
			fields.take(VAULT_ID);
		}

		// Only names, entry ids and record positions live beyond one scoped read.
		let entries: Vec<_> = self
			.known_records()
			.map(|(name, record)| {
				let fields = self.fields_at(record);
				let derived = entry_id(&fields, name);
				let chosen: EntryId = fields
					.get(ENTRY_ID)
					.and_then(|b| b.try_into().ok())
					.unwrap_or(derived);
				(
					Zeroizing::new(name.to_owned()),
					record,
					chosen,
					chosen == derived,
				)
			})
			.collect();
		let mut winners = BTreeMap::new();
		for (i, (_, _, id, matches)) in entries.iter().enumerate() {
			winners
				.entry(*id)
				.and_modify(|best: &mut usize| {
					if *matches && !entries[*best].3 {
						*best = i;
					}
				})
				.or_insert(i);
		}
		let mut used: BTreeSet<_> = winners.keys().copied().collect();
		let log = read_log(fields.get(CHANGE_LOG).unwrap_or_default());
		let mut events = Vec::new();
		for (i, (name, record, original, _)) in entries.into_iter().enumerate() {
			let mut entry = self.fields_at(record);
			let kept = winners[&original] == i;
			let id = if kept {
				original
			} else {
				(0..=u32::MAX)
					.map(|counter| {
						hash(
							"keptino 2026-12-04 duplicate entry id",
							&[
								&original,
								&(name.len() as u32).to_le_bytes(),
								name.as_bytes(),
								&counter.to_le_bytes(),
							],
						)
					})
					.find(|id| used.insert(*id))
					.expect("entry count fits the counter")
			};
			entry.set(ENTRY_ID, &id);
			let current = digest(&entry);
			let stamp = entry
				.get(STAMP)
				.and_then(Stamp::decode)
				.filter(|stamp| kept && table.covers(*stamp));
			if stamp.is_none() || entry.get(DIGEST) != Some(&*current) {
				let previous = stamp;
				let stamp = derived(&entry, id, &current, previous);
				if previous.is_some()
					&& !table.covers(stamp)
					&& log.as_ref().is_ok_and(|log| !log.contains_key(&stamp))
				{
					events.push(Frame::entry(CHANGED, stamp, id));
				}
				table.observe(stamp, 1);
				stamp_entry(&mut entry, stamp, &current);
			}
			self.entries.set(record, TAG_PASSWORD, &entry.serialize());
		}
		if !events.is_empty()
			&& let Ok(log) = log
		{
			let encoded = append_log(log, &events);
			fields.set(CHANGE_LOG, &encoded);
		}
		fields.set(field::NAME, name.as_bytes());
		fields.set(field::KIND, KIND.as_bytes());
		fields.set(WRITERS, &table.encode());
		self.merge_put(name, &fields);
	}

	pub(super) fn reserve_entry_fields(&mut self, name: &str, fields: &mut FieldAtlas) {
		let old = self
			.index_by_name
			.get(&password_key(name))
			.map(|&id| self.fields_at(id));
		for id in ENTRY_ID..=31 {
			fields.take(id);
			if let Some(value) = old.as_ref().and_then(|old| old.get(id)) {
				fields.set(id, value);
			}
		}
		if fields.get(ENTRY_ID).is_none() {
			fields.set(ENTRY_ID, &random::<16>());
		}
		if let Some(mut old) = old {
			self.capture_replaced(&mut old);
		}
	}

	pub(super) fn stamp_save(
		&mut self,
		previous: Option<[u8; 16]>,
		now: u64,
		action: SaveAction<'_>,
	) -> Result<Option<[u8; 16]>, FormatError> {
		let clearing = matches!(action, SaveAction::ClearLog);
		let Some((record, _)) = self.merge_record else {
			return if !matches!(action, SaveAction::Ordinary) {
				Err(FormatError::Damaged)
			} else {
				Ok(None)
			};
		};
		let mut merge = self.fields_at(record);
		let mut table = Writers::decode(merge.get(WRITERS).unwrap_or_default())
			.expect("normalized writer table");
		let log = read_log(merge.get(CHANGE_LOG).unwrap_or_default());
		let setting = merge.get(HISTORY_SETTING).and_then(HistorySetting::decode);
		let changed: Vec<_> = self
			.known_records()
			.filter_map(|(_, id)| {
				let fields = self.fields_at(id);
				(fields.get(STAMP).is_none() || fields.get(DIGEST) != Some(&*digest(&fields)))
					.then_some(id)
			})
			.collect();
		let current = self.change_point();
		let deleted = self.saved_changes.deletions(&current);
		let protection = self.saved_changes.protection_actions(&current);
		if !changed.is_empty() || !deleted.is_empty() || !protection.is_empty() {
			match action {
				SaveAction::Ordinary => {}
				SaveAction::ClearLog => return Err(FormatError::UnsavedLogChanges),
				SaveAction::SetHistory(_) => return Err(FormatError::UnsavedHistorySettingChanges),
				SaveAction::ClearHistory(_) => return Err(FormatError::UnsavedHistoryClearChanges),
			}
		}
		// A clearing save retains coverage of every valid frame it removes,
		// even if a readable table on disk was missing a row.
		if clearing && let Ok(log) = &log {
			for stamp in log.keys() {
				table.observe(*stamp, 0);
			}
		}
		let previous = previous.as_ref().map(Stamp::from_writer_file);
		let mut floor = table
			.0
			.values()
			.map(|row| row.0)
			.chain(previous.map(|s| s.clock))
			.chain(setting.map(|s| s.stamp.clock))
			.chain(
				log.iter()
					.flat_map(|frames| frames.keys().map(|stamp| stamp.clock)),
			)
			.max();
		let mut last: Option<Stamp> = None;
		let mut next_stamp = || {
			let writer = last.map(|s| s.writer).unwrap_or_else(|| {
				if let Some(local) = previous
					&& table
						.0
						.get(&local.writer)
						.is_some_and(|row| row.0 == local.clock && row.1 & 1 == 0)
				{
					return local.writer;
				}
				std::iter::repeat_with(random::<8>)
					.find(|id| {
						!table.0.contains_key(id)
							&& previous.is_none_or(|stamp| stamp.writer != *id)
					})
					.unwrap()
			});
			let clock = match floor {
				Some((wall, counter)) if wall >= now => counter
					.checked_add(1)
					.map_or_else(|| (wall + 1, 0), |next| (wall, next)),
				_ => (now, 0),
			};
			if clock.0 > MAX_WALL {
				return Err(FormatError::StampExhausted);
			}
			let stamp = Stamp { clock, writer };
			floor = Some(clock);
			last = Some(stamp);
			Ok(stamp)
		};
		let mut events = Vec::new();
		for id in changed {
			let mut fields = self.fields_at(id);
			let current = digest(&fields);
			let stamp = next_stamp()?;
			if log.is_ok()
				&& let Some(entry_id) = fields.get(ENTRY_ID).and_then(|bytes| bytes.try_into().ok())
			{
				let action = self.saved_changes.entry_action(entry_id, &mut fields);
				events.push(Frame::entry(action, stamp, entry_id));
			}
			self.append_captures(&mut fields, &table, setting);
			stamp_entry(&mut fields, stamp, &current);
			self.entries.set(id, TAG_PASSWORD, &fields.serialize());
		}
		if log.is_ok() {
			for (id, name) in deleted {
				events.push(Frame::deleted(next_stamp()?, id, name));
			}
			for action in protection {
				events.push(Frame::new(action, next_stamp()?));
			}
		}
		let mut setting_update = None;
		match action {
			SaveAction::SetHistory(state) => {
				let stamp = next_stamp()?;
				self.clear_all_history();
				setting_update = Some(HistorySetting::encode_change(state, stamp));
				let action = match (setting.map(|old| old.state), state) {
					(_, HistoryState::Off)
					| (Some(HistoryState::IncludingWallets), HistoryState::On) => HISTORY_OFF,
					_ => HISTORY_ON,
				};
				events.push(Frame::history_setting(action, stamp, state));
			}
			SaveAction::ClearHistory(Some(name)) => {
				let id = self.clear_one_history(name)?;
				events.push(Frame::entry(ENTRY_HISTORY_CLEARED, next_stamp()?, id));
			}
			SaveAction::ClearHistory(None) => {
				self.clear_all_history();
				events.push(Frame::new(HISTORY_CLEARED, next_stamp()?));
			}
			SaveAction::Ordinary | SaveAction::ClearLog => {}
		}
		let updated_log = if clearing {
			Some(Frame::new(LOG_CLEARED, next_stamp()?).bytes)
		} else if let Ok(log) = log {
			(!events.is_empty() || merge.get(CHANGE_LOG).is_some())
				.then(|| append_log(log, &events))
		} else {
			None
		};
		let mut record_changed = false;
		if let Some(setting) = setting_update {
			merge.set(HISTORY_SETTING, &setting);
			record_changed = true;
		}
		if let Some(log) = updated_log
			&& merge.get(CHANGE_LOG) != Some(&log[..])
		{
			merge.set(CHANGE_LOG, &log);
			record_changed = true;
		}
		if let Some(stamp) = last {
			table.observe(stamp, 0);
			merge.set(WRITERS, &table.encode());
			record_changed = true;
		}
		if record_changed {
			self.entries.set(record, TAG_PASSWORD, &merge.serialize());
		}
		Ok(last.map(Stamp::writer_file))
	}
}

#[cfg(any(test, feature = "fuzzing"))]
pub(crate) fn fuzz(data: &[u8]) {
	if let Some(stamp) = Stamp::decode(data) {
		assert_eq!(&*stamp.encode(), data);
	}
	if let Some(table) = Writers::decode(data) {
		assert_eq!(&*table.encode(), data);
	}
	let _ = HistorySetting::decode(data);
	let _ = visit_events(data, |_, _| ());
}

fn visit_events<'a>(mut bytes: &'a [u8], mut visit: impl FnMut(Stamp, &'a [u8])) -> Option<()> {
	while let Some((&len, rest)) = bytes.split_first() {
		let (event, tail) = rest.split_at_checked(len.into())?;
		let (&action, contents) = event.split_first()?;
		let stamp = Stamp::decode(contents.get(..16)?)?;
		match action {
			0 => return None,
			4 => {
				let (&size, name) = contents.get(32..)?.split_first()?;
				if size > 64 || usize::from(size) != name.len() {
					return None;
				}
				std::str::from_utf8(name).ok()?;
			}
			1..=63 if contents.len() < 32 => return None,
			_ => {}
		}
		visit(stamp, &bytes[..1 + usize::from(len)]);
		bytes = tail;
	}
	Some(())
}

#[cfg(test)]
fn events(bytes: &[u8]) -> Option<()> {
	visit_events(bytes, |_, _| ())
}

#[cfg(test)]
mod tests {
	use super::*;
	use std::io::Write;

	pub(super) struct TestKey(pub(super) [u8; 32]);
	impl KeyStore for TestKey {
		type Error = std::convert::Infallible;
		const INDEX_LIST_ROWS: bool = true;
		fn from_bytes(key: &[u8; 32]) -> Result<Self, Self::Error> {
			Ok(Self(*key))
		}
		fn with_key<T>(&self, f: impl FnOnce(&[u8; 32]) -> T) -> T {
			f(&self.0)
		}
		fn zeroize(&self) {}
	}

	const SALT: [u8; 32] = [91; 32];
	const FIXTURE: &str = "../android/droid/tests/fixtures/linux-debug-merge.keptino";
	const PASSWORD: &[u8] = b"correct horse battery staple";
	const PEPPER: &str = "3cd9546c0999a233094b17ca466b70e94cb3dc10cdf9a718d35ad025c4da2ae1";

	fn fixture_path() -> std::path::PathBuf {
		std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(FIXTURE)
	}

	pub(super) fn fixture_key(salt: &[u8; 32]) -> TestKey {
		let mut key = [0; 32];
		crypto::derive_master_key(
			PASSWORD,
			&hex::decode(PEPPER).unwrap().try_into().unwrap(),
			salt,
			None,
			KdfParams::DEBUG,
			&mut key,
		)
		.unwrap();
		TestKey(key)
	}

	pub(super) fn put(db: &Database<TestKey>, name: &str, password: &str) {
		let mut entry = db.get_password_entry_by_name(name).unwrap_or_default();
		entry.set_name(name);
		entry.set_password(password);
		assert!(db.set_password_entry(entry));
	}

	pub(super) fn fields<K: KeyStore>(db: &Database<K>, name: &str) -> FieldAtlas {
		let store = db.read();
		store.fields_at(store.index_by_name[&password_key(name)])
	}

	pub(super) fn merge<K: KeyStore>(db: &Database<K>) -> FieldAtlas {
		let store = db.read();
		store.fields_at(store.merge_record.as_ref().unwrap().0)
	}

	pub(super) fn save(db: &Database<TestKey>, last: &mut Option<[u8; 16]>) -> Vec<u8> {
		db.save_with(false, KdfParams::DEBUG, *last, |_, writer, _| {
			if let Some(writer) = writer {
				*last = Some(writer);
			}
			Ok::<_, FormatError>(())
		})
		.unwrap()
	}

	pub(super) fn open(bytes: &[u8], key: TestKey) -> Database<TestKey> {
		let e = Envelope::parse(bytes, KdfParams::DEBUG).unwrap();
		Database::open(&e, key).map_err(|(_, err)| err).unwrap()
	}

	fn earlier_fixtures(release: bool) {
		let directory = fixture_path().parent().unwrap().to_path_buf();
		let mut checked = 0;
		for entry in std::fs::read_dir(directory).unwrap().flatten() {
			let name = entry.file_name();
			let name = name.to_str().unwrap();
			if !name.ends_with(".keptino")
				|| name == "linux-debug-merge.keptino"
				|| name == "linux-debug-change-log.keptino"
				|| name == "linux-debug-history.keptino"
				|| name.starts_with("linux-release") != release
			{
				continue;
			}
			let bytes = std::fs::read(entry.path()).unwrap();
			let default = if release {
				KdfParams::RELEASE
			} else {
				KdfParams::DEBUG
			};
			let envelope = Envelope::parse(&bytes, default).unwrap();
			// The slotted fixture wraps this synthetic roaming secret for both test keys.
			let roaming = [0x33; 32];
			let mut key = [0; 32];
			crypto::derive_master_key(
				PASSWORD,
				&hex::decode(PEPPER).unwrap().try_into().unwrap(),
				&envelope.salt,
				(!envelope.slots.is_empty()).then_some(&roaming),
				envelope.kdf,
				&mut key,
			)
			.unwrap();
			let raw = envelope.open(&key).unwrap();
			let before = Store::<TestKey>::deserialize(&raw).unwrap();
			let one = Database::open(&envelope, TestKey(key))
				.map_err(|(_, error)| error)
				.unwrap();
			let two = Database::open(&envelope, TestKey(key))
				.map_err(|(_, error)| error)
				.unwrap();
			assert_eq!(*one.serialize(), *two.serialize(), "{name}");
			let merge = merge(&one);
			assert_eq!(
				merge.get(VAULT_ID),
				Some(hash::<16>("keptino 2026-12-04 vault id", &[&envelope.salt]).as_slice()),
				"{name}"
			);
			let table = Writers::decode(merge.get(WRITERS).unwrap()).unwrap();
			let mut known = 0;
			for (entry_name, id) in before.known_records() {
				known += 1;
				let raw = before.fields_at(id);
				let expected_id = entry_id(&raw, entry_name);
				let expected_digest = digest(&raw);
				let expected_stamp = derived(&raw, expected_id, &expected_digest, None);
				let actual = fields(&one, entry_name);
				assert_eq!(
					actual.get(ENTRY_ID),
					Some(expected_id.as_slice()),
					"{name}/{entry_name}"
				);
				assert_eq!(
					actual.get(DIGEST),
					Some(expected_digest.as_slice()),
					"{name}/{entry_name}"
				);
				assert_eq!(
					actual.get(STAMP).and_then(Stamp::decode),
					Some(expected_stamp),
					"{name}/{entry_name}"
				);
				assert_eq!(
					table.0.get(&expected_stamp.writer),
					Some(&(expected_stamp.clock, 1))
				);
			}
			assert_eq!(table.0.len(), known);
			let saved = one.encode(false, envelope.kdf).unwrap();
			let reopened = open(&saved, TestKey(key));
			assert_eq!(
				*one.serialize(),
				*reopened.serialize(),
				"{name}: changed again on reopen"
			);
			let (merged, report) = super::merge(&two, &reopened).unwrap();
			assert_eq!(report, MergeReport::default(), "{name}");
			for other in [
				super::merge(&reopened, &two).unwrap().0,
				super::merge(&merged, &merged).unwrap().0,
				super::merge(&merged, &two).unwrap().0,
			] {
				assert_eq!(*merged.serialize(), *other.serialize(), "{name}");
			}
			for (name, _) in reopened.read().known_records() {
				assert_eq!(merged.siblings(name).unwrap().len(), 1, "{name}");
			}
			checked += 1;
		}
		assert_eq!(checked, if release { 3 } else { 5 });
	}

	#[test]
	fn earlier_debug_fixtures_convert_deterministically() {
		earlier_fixtures(false);
	}

	#[test]
	#[ignore = "requires the 4 GiB fixture arena"]
	fn earlier_release_fixtures_convert_deterministically() {
		earlier_fixtures(true);
	}

	#[test]
	fn merge_record_reserves_its_name_and_stays_out_of_entry_indexes() {
		let legacy = Database::with_store(fixture_key(&SALT), Store::try_new().unwrap());
		legacy.set_meta_entry(MetaEntry::new("db_name", "reserved"));
		legacy.set_meta_entry(MetaEntry::new(
			"salt",
			"W1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1s=",
		));
		put(&legacy, NAME, "user's credential");
		let db = open(&save(&legacy, &mut None), fixture_key(&SALT));
		let hidden = format!("{NAME} (2)");
		assert!(db.is_merge_name(&hidden));
		let mut store = db.write();
		let id = store.merge_record.as_ref().unwrap().0;
		let mut record = store.fields_at(id);
		record.set(field::TAGS, b"merge-only-tag");
		store.merge_put(hidden.clone(), &record);
		drop(store);
		let db = open(&save(&db, &mut None), fixture_key(&SALT));
		assert_eq!(db.names(), [NAME]);
		assert_eq!(db.find("Keptino merge"), [NAME]);
		assert!(db.get_password_entries_by_tag("merge-only-tag").is_none());
		assert!(db.query(&hidden).is_none());
		let mut list = Vec::new();
		db.visit_list_rows(|name, _| list.push(name.to_owned()));
		assert_eq!(list, [NAME]);
		assert_eq!(crate::health::report(&db, 1_700_000_000).entries, 1);
		let mut replacement = PasswordEntry::new();
		replacement.set_name(&hidden);
		assert!(!db.set_password_entry(replacement));
		assert!(!db.delete_password_entry(&hidden));
	}

	#[test]
	fn multiple_records_and_repeated_rows_recover_and_above_row_stamps_are_replaced() {
		let db = fixture_db();
		let mut store = db.write();
		let (id, name) = store.merge_record.clone().unwrap();
		let mut record = store.fields_at(id);
		let table = record.get(WRITERS).unwrap();
		let mut duplicate_row = table[..17].to_vec();
		duplicate_row.extend_from_slice(table);
		record.set(WRITERS, &duplicate_row);
		store.merge_put(name.clone(), &record);
		store.normalize_merge(&[(id, name.clone())], &SALT);
		assert!(Writers::decode(store.fields_at(id).get(WRITERS).unwrap()).is_some());
		assert_eq!(
			store.fields_at(id).get(VAULT_ID),
			Some([0x5a; 16].as_slice())
		);

		let bank = store.index_by_name[&password_key("bank")];
		let mut fields = store.fields_at(bank);
		let too_high = Stamp {
			clock: (1_700_000_999_999, 0),
			writer: [0; 8],
		};
		fields.set(STAMP, &*too_high.encode());
		store.entries.set(bank, TAG_PASSWORD, &fields.serialize());
		store.normalize_merge(&[(id, name.clone())], &SALT);
		let normalized = store.fields_at(bank);
		let expected = derived(&fields, [1; 16], &digest(&fields), None);
		assert_eq!(
			normalized.get(STAMP).and_then(Stamp::decode),
			Some(expected)
		);
		let other = store.next_id;
		store.next_id += 1;
		let copied = store.fields_at(id).serialize();
		store.entries.set(other, TAG_PASSWORD, &copied);
		let (file, _) = db
			.encode_store(&mut store, false, KdfParams::DEBUG)
			.unwrap();
		drop(store);
		let reopened = open(&file, fixture_key(&SALT));
		assert_eq!(merge(&reopened).get(VAULT_ID), None);
		let records = reopened.serialize();
		assert_eq!(
			format::deserialize_records(&records)
				.unwrap()
				.into_iter()
				.filter(|(tag, raw)| {
					*tag == TAG_PASSWORD
						&& FieldAtlas::deserialize(raw).unwrap().get_str(field::KIND) == Some(KIND)
				})
				.count(),
			1
		);
	}

	#[test]
	fn shared_non_derived_id_uses_name_order_and_skips_an_occupied_replacement() {
		let db = fixture_db();
		let mut store = db.write();
		let repeated = [99; 16];
		let first_candidate = hash::<16>(
			"keptino 2026-12-04 duplicate entry id",
			&[&repeated, &4u32.to_le_bytes(), b"mail", &0u32.to_le_bytes()],
		);
		for (name, id) in [
			("bank", repeated),
			("mail", repeated),
			("wifi", first_candidate),
		] {
			let position = store.index_by_name[&password_key(name)];
			let mut fields = store.fields_at(position);
			fields.set(ENTRY_ID, &id);
			store
				.entries
				.set(position, TAG_PASSWORD, &fields.serialize());
		}
		let merge = store.merge_record.clone().unwrap();
		store.normalize_merge(&[merge], &SALT);
		let get_id = |name: &str| -> EntryId {
			store
				.fields_at(store.index_by_name[&password_key(name)])
				.get(ENTRY_ID)
				.unwrap()
				.try_into()
				.unwrap()
		};
		assert_eq!(get_id("bank"), repeated);
		assert_eq!(get_id("wifi"), first_candidate);
		let second_candidate = hash::<16>(
			"keptino 2026-12-04 duplicate entry id",
			&[&repeated, &4u32.to_le_bytes(), b"mail", &1u32.to_le_bytes()],
		);
		assert_eq!(get_id("mail"), second_candidate);
	}

	#[test]
	fn lagging_clock_rolls_over_and_stamps_in_name_order() {
		let db = Database::new(TestKey([4; 32]), "clock", &SALT);
		for name in ["wifi", "bank", "mail"] {
			put(&db, name, "new");
		}
		let mut store = db.write();
		let writer = Stamp {
			clock: (501, u16::MAX),
			writer: [4; 8],
		}
		.writer_file();
		store
			.stamp_save(Some(writer), 200, SaveAction::Ordinary)
			.unwrap();
		for (i, name) in ["bank", "mail", "wifi"].iter().enumerate() {
			let entry = store.fields_at(store.index_by_name[&password_key(name)]);
			let stamp = Stamp::decode(entry.get(STAMP).unwrap()).unwrap();
			assert_eq!(stamp.clock, (502, i as u16));
		}
	}

	#[test]
	fn merge_derivation_vectors() {
		let mut fields = FieldAtlas::default();
		fields.set(field::NAME, b"bank");
		fields.set(field::PASSWORD, b"fixture content");
		fields.set(field::CREATED_TS, b"1700000000");
		fields.set(field::MODIFIED_TS, b"1700000001");
		let id = entry_id(&fields, "bank");
		let digest = digest(&fields);
		let older = Stamp {
			clock: (1_700_000_000_100, 3),
			writer: [0x42; 8],
		};
		assert_eq!(hex::encode(id), "16165ccc7ef034247d87dc12ef847e02");
		assert_eq!(hex::encode(*digest), "6691a00cf4d646cc");
		assert_eq!(
			hex::encode(derived(&fields, id, &digest, None).writer),
			"13e1b0b3476c384b"
		);
		assert_eq!(
			hex::encode(derived(&fields, id, &digest, Some(older)).writer),
			"7866e7b4f804d4fd"
		);
		assert_eq!(
			hex::encode(hash::<16>("keptino 2026-12-04 vault id", &[&SALT])),
			"caee48df772312efbbef3933ec5ba6be"
		);
	}

	#[test]
	fn audit_event_frames_preserve_unknown_actions_and_bound_a_deleted_name() {
		let stamp = Stamp {
			clock: (5, 2),
			writer: [3; 8],
		}
		.encode();
		let source = format!("{}雪XXXXXX", "a".repeat(63));
		let mut cut = source.len().min(64);
		while !source.is_char_boundary(cut) {
			cut -= 1;
		}
		assert_eq!(cut, 63);
		let mut deleted = vec![u8::try_from(1 + 16 + 16 + 1 + cut).unwrap(), 4];
		deleted.extend_from_slice(&*stamp);
		deleted.extend_from_slice(&[6; 16]);
		deleted.push(cut as u8);
		deleted.extend_from_slice(&source.as_bytes()[..cut]);
		let mut unknown = vec![19, 102];
		unknown.extend_from_slice(&*stamp);
		unknown.extend_from_slice(b"ok");
		let both = [deleted.as_slice(), unknown.as_slice()].concat();
		assert!(events(&both).is_some());
		assert!(events(&both[..both.len() - 1]).is_none());
		assert!(events(&[both[0], 0]).is_none());
		assert_eq!(&both[deleted.len()..], unknown);
	}

	#[test]
	fn local_commit_stamps_only_changes_and_failure_requires_a_fresh_writer() {
		let db = Database::new(TestKey([4; 32]), "local", &SALT);
		let mut writer = None;
		assert!(db.is_merge_name(NAME));
		assert!(!db.names().contains(&NAME.to_owned()));
		put(&db, "bank", "first");
		save(&db, &mut writer);
		let first = fields(&db, "bank");
		let one = Stamp::decode(first.get(STAMP).unwrap()).unwrap();
		put(&db, "bank", "second");
		save(&db, &mut writer);
		let two = Stamp::decode(fields(&db, "bank").get(STAMP).unwrap()).unwrap();
		assert_eq!(one.writer, two.writer);
		assert!(two.clock > one.clock);
		let same = writer;
		save(&db, &mut writer);
		assert_eq!(same, writer);
		assert_eq!(
			Stamp::decode(fields(&db, "bank").get(STAMP).unwrap()),
			Some(two)
		);
		put(&db, "bank", "first");
		let before = db.serialize();
		let revision = db.revision();
		let result = db.save_with(false, KdfParams::DEBUG, writer, |_, next, _| {
			writer = next;
			Err::<(), _>(FormatError::Damaged)
		});
		assert_eq!(result, Err(FormatError::Damaged));
		assert_eq!(&*db.serialize(), &*before);
		assert_eq!(db.revision(), revision);
		save(&db, &mut writer);
		let reverted = fields(&db, "bank");
		let three = Stamp::decode(reverted.get(STAMP).unwrap()).unwrap();
		assert!(three.clock > two.clock);
		assert_ne!(three.writer, two.writer);
		assert_eq!(first.get(DIGEST), reverted.get(DIGEST));
		assert_eq!(first.get(ENTRY_ID), reverted.get(ENTRY_ID));
		let mut edited = db.get_password_entry_by_name("bank").unwrap();
		assert!(edited.fields.get(STAMP).is_none() && edited.fields.get(DIGEST).is_none());
		assert!(edited.get_field(STAMP).is_empty() && edited.get_field(DIGEST).is_empty());
		edited.set_name("copy");
		assert!(db.set_password_entry(edited));
		let copy = fields(&db, "copy");
		assert_ne!(copy.get(ENTRY_ID), reverted.get(ENTRY_ID));
		assert!(copy.get(STAMP).is_none());
	}

	#[test]
	fn malformed_table_rebuilds_from_all_held_stamps_and_keeps_identity() {
		let db = fixture_db();
		let mut store = db.write();
		let (merge_id, name) = store.merge_record.clone().unwrap();
		let mut merge = store.fields_at(merge_id);
		let vault_id = merge.get(VAULT_ID).unwrap().to_vec();
		merge.set(WRITERS, b"short");
		store.merge_put(name.clone(), &merge);
		let mut future = FieldAtlas::default();
		future.set(field::NAME, b"future");
		future.set(field::KIND, b"later");
		future.set(
			STAMP,
			&*Stamp {
				clock: (1_701_000_000_000, 1),
				writer: [33; 8],
			}
			.encode(),
		);
		let raw = future.serialize();
		store.store_password_record("future", "", EntryKind::Unknown, &raw, None);
		store.normalize_merge(&[(merge_id, name)], &SALT);
		let merge = store.fields_at(merge_id);
		assert_eq!(merge.get(VAULT_ID), Some(vault_id.as_slice()));
		let table = Writers::decode(merge.get(WRITERS).unwrap()).unwrap();
		assert!(table.0.contains_key(&[2; 8]), "sibling's writer retained");
		assert!(
			table.0.contains_key(&[33; 8]),
			"later kind's writer retained"
		);
		assert_eq!(
			&*store
				.entries
				.get(store.index_by_name[&password_key("future")])
				.unwrap()
				.1,
			&*raw
		);
	}

	#[test]
	fn duplicate_entry_id_recovers_the_original_and_reassigns_the_copy_idempotently() {
		let db = fixture_db();
		let mut store = db.write();
		let wifi = store.index_by_name[&password_key("wifi")];
		let mut original = store.fields_at(wifi);
		let derived_id = entry_id(&original, "wifi");
		original.set(ENTRY_ID, &derived_id);
		store.entries.set(wifi, TAG_PASSWORD, &original.serialize());
		let mut earlier = original.clone();
		earlier.set(field::NAME, b"alpha");
		store.store_password_record("alpha", "", EntryKind::Login, &earlier.serialize(), None);
		let alpha = store.index_by_name[&password_key("alpha")];
		let merge = store.merge_record.clone().unwrap();
		store.normalize_merge(std::slice::from_ref(&merge), &SALT);
		assert_eq!(
			store.fields_at(wifi).get(ENTRY_ID),
			Some(derived_id.as_slice())
		);
		assert_ne!(
			store.fields_at(alpha).get(ENTRY_ID),
			Some(derived_id.as_slice())
		);
		assert_ne!(
			store.fields_at(wifi).get(STAMP),
			store.fields_at(alpha).get(STAMP)
		);
		let first = store.serialize();
		store.normalize_merge(&[merge], &SALT);
		assert_eq!(&*first, &*store.serialize());
	}

	#[test]
	fn exhausted_clock_refuses_without_a_commit() {
		let db = Database::new(TestKey([4; 32]), "clock", &SALT);
		put(&db, "bank", "first");
		let old = Stamp {
			clock: (MAX_WALL, u16::MAX),
			writer: [37; 8],
		}
		.writer_file();
		let before = db.serialize();
		assert_eq!(
			db.save_with(
				false,
				KdfParams::DEBUG,
				Some(old),
				|_, _, _| -> Result<(), FormatError> { panic!("refused save attempted a write") }
			),
			Err(FormatError::StampExhausted)
		);
		assert_eq!(&*db.serialize(), &*before);
	}

	fn fixture_db() -> Database<TestKey> {
		let db = Database::new(fixture_key(&SALT), "merge-fixture", &SALT);
		for name in ["bank", "mail", "wifi", "unstamped"] {
			put(&db, name, "fixture content");
		}
		let mut store = db.write();
		let mut table = Writers::default();
		for i in 0..130u8 {
			table.observe(
				Stamp {
					clock: (1_700_000_000_000 + u64::from(i), 1),
					writer: [i; 8],
				},
				u8::from(i == 2),
			);
		}
		for (i, name) in ["bank", "mail", "wifi", "unstamped"].iter().enumerate() {
			let pos = store.index_by_name[&password_key(name)];
			let mut fields = store.fields_at(pos);
			fields.set(ENTRY_ID, &[i as u8 + 1; 16]);
			let writer = if i == 0 { 0 } else { 129 };
			let stamp = Stamp {
				clock: (1_700_000_000_000 + u64::from(writer), 1),
				writer: [writer; 8],
			};
			let before = digest(&fields);
			if i < 3 {
				stamp_entry(&mut fields, stamp, &before);
			}
			if i == 0 {
				let mut sibling = fields.clone();
				sibling.take(ENTRY_ID);
				sibling.set(field::PASSWORD, b"other fixture content");
				let other = digest(&sibling);
				stamp_entry(
					&mut sibling,
					Stamp {
						clock: (1_700_000_000_002, 1),
						writer: [2; 8],
					},
					&other,
				);
				let payload = sibling.serialize();
				let mut siblings = Zeroizing::new(Vec::with_capacity(payload.len() + 4));
				siblings.extend_from_slice(&(payload.len() as u32).to_le_bytes());
				siblings.extend_from_slice(&payload);
				fields.set(17, &siblings);
			}
			if i == 1 {
				fields.set(field::USERNAME, b"legacy edit");
			}
			store.entries.set(pos, TAG_PASSWORD, &fields.serialize());
		}
		let id = store.merge_record.as_ref().unwrap().0;
		let mut record = store.fields_at(id);
		record.set(VAULT_ID, &[0x5a; 16]);
		record.set(WRITERS, &table.encode());
		let stamp = Stamp {
			clock: (1_700_000_000_000, 1),
			writer: [0; 8],
		}
		.encode();
		let mut history = vec![1];
		history.extend_from_slice(&*stamp);
		history.extend_from_slice(&*stamp);
		record.set(34, &history);
		let mut events = vec![38, 4];
		events.extend_from_slice(&*stamp);
		events.extend_from_slice(&[2; 16]);
		events.extend_from_slice(b"\x04mail");
		events.extend_from_slice(&[19, 99]);
		events.extend_from_slice(&*stamp);
		events.extend_from_slice(b"ok");
		record.set(35, &events);
		record.set(80, b"unknown field kept");
		store.entries.set(id, TAG_PASSWORD, &record.serialize());
		drop(store);
		db
	}

	#[test]
	#[ignore = "writes a new synthetic fixture only when a path is supplied"]
	fn generate_merge_fixture() {
		let path = std::env::var_os("KEPTINO_0094_FIXTURE").expect("supply a new fixture path");
		let db = fixture_db();
		let (file, _) = db
			.encode_store(&mut db.write(), false, KdfParams::DEBUG)
			.unwrap();
		std::fs::OpenOptions::new()
			.create_new(true)
			.write(true)
			.open(path)
			.unwrap()
			.write_all(&file)
			.unwrap();
	}

	#[test]
	fn committed_fixture_preserves_evidence_and_recovers_without_an_identity() {
		let file = std::fs::read(fixture_path()).unwrap();
		let decoded = format::decode_shards(&file).unwrap();
		assert_eq!(format::encode_shards(&decoded), file);
		let raw = Envelope::read(&decoded, KdfParams::DEBUG)
			.unwrap()
			.open(&fixture_key(&SALT).0)
			.unwrap();
		let original = Store::<TestKey>::deserialize(&raw).unwrap();
		let raw_merge = original.get_password_entry_by_name(NAME).unwrap();
		let raw_merge = FieldAtlas::deserialize(&raw_merge.serialize()).unwrap();
		assert!(HistorySetting::decode(raw_merge.get(34).unwrap()).is_some());
		assert!(events(raw_merge.get(35).unwrap()).is_some());
		let db = open(&file, fixture_key(&SALT));
		assert_eq!(db.names(), ["bank", "mail", "unstamped", "wifi"]);
		assert_eq!(merge(&db).get(VAULT_ID), Some([0x5a; 16].as_slice()));
		let bank = fields(&db, "bank");
		assert_eq!(bank.get(ENTRY_ID), Some([1; 16].as_slice()));
		assert_eq!(
			Stamp::decode(bank.get(STAMP).unwrap()).unwrap().writer,
			[0; 8]
		);
		assert_eq!(
			Stamp::decode(fields(&db, "wifi").get(STAMP).unwrap())
				.unwrap()
				.writer,
			[129; 8]
		);
		assert_ne!(
			Stamp::decode(fields(&db, "mail").get(STAMP).unwrap())
				.unwrap()
				.writer,
			[129; 8]
		);
		let file = save(&db, &mut None);
		let reopened = open(&file, fixture_key(&SALT));
		for id in [34, 35, 80] {
			assert_eq!(merge(&reopened).get(id), raw_merge.get(id));
		}
		assert_eq!(fields(&reopened, "bank").get(17), bank.get(17));
		let id = reopened.read().merge_record.as_ref().unwrap().0;
		reopened.write().entries.remove(id);
		let (without, _) = reopened
			.encode_store(&mut reopened.write(), false, KdfParams::DEBUG)
			.unwrap();
		let rebuilt = open(&without, fixture_key(&SALT));
		assert_eq!(merge(&rebuilt).get(VAULT_ID), None);
		assert!(
			Writers::decode(merge(&rebuilt).get(WRITERS).unwrap())
				.unwrap()
				.0
				.contains_key(&[2; 8])
		);
		assert_eq!(fields(&rebuilt, "bank").get(17), bank.get(17));
		let again = open(&save(&rebuilt, &mut None), fixture_key(&SALT));
		assert_eq!(merge(&again).get(VAULT_ID), None);
		assert_eq!(fields(&again, "bank").get(17), bank.get(17));
	}

	#[test]
	fn committed_merge_fixture_holds_on_conflicting_log_and_replays_after_repair() {
		let file = std::fs::read(fixture_path()).unwrap();
		let open_fixture = || open(&file, fixture_key(&SALT));
		let a = open_fixture();
		let b = open_fixture();
		assert_eq!(
			super::merge(&a, &b).err(),
			Some(MergeHold::DamagedChangeLog)
		);
		for vault in [&a, &b] {
			let mut store = vault.write();
			let id = store.merge_record.as_ref().unwrap().0;
			let mut record = store.fields_at(id);
			let mut log = record.take(CHANGE_LOG).unwrap();
			let unknown_stamp = 1 + usize::from(log[0]) + 2;
			let other = Stamp {
				clock: (1_700_000_000_002, 1),
				writer: [2; 8],
			};
			log[unknown_stamp..unknown_stamp + 16].copy_from_slice(&*other.encode());
			record.set(CHANGE_LOG, &log);
			store.entries.set(id, TAG_PASSWORD, &record.serialize());
		}
		let (result, _) = super::merge(&a, &b).unwrap();
		assert_eq!(result.siblings("bank").unwrap().len(), 2);
		for other in [
			super::merge(&b, &a).unwrap().0,
			super::merge(&result, &a).unwrap().0,
			super::merge(&result, &result).unwrap().0,
		] {
			assert_eq!(*result.serialize(), *other.serialize());
		}
	}

	#[test]
	#[ignore = "runs after the historical head rewrites the fixture"]
	fn validate_legacy_roundtrip() {
		let path =
			std::env::var_os("KEPTINO_0094_LEGACY_RESULT").expect("supply the historical output");
		let file = std::fs::read(path).unwrap();
		let before = std::fs::read(fixture_path()).unwrap();
		let raw_merge = |bytes| {
			let plain = Envelope::parse(bytes, KdfParams::DEBUG)
				.unwrap()
				.open(&fixture_key(&SALT).0)
				.unwrap();
			format::deserialize_records(&plain)
				.unwrap()
				.into_iter()
				.find_map(|(tag, raw)| {
					(tag == TAG_PASSWORD
						&& FieldAtlas::deserialize(raw).ok()?.get_str(field::KIND) == Some(KIND))
					.then(|| Zeroizing::new(raw.to_vec()))
				})
				.unwrap()
		};
		assert_eq!(*raw_merge(&before), *raw_merge(&file));
		let old = open(&before, fixture_key(&SALT));
		let db = open(&file, fixture_key(&SALT));
		assert_eq!(
			db.names(),
			["added", "bank", "renamed wifi", "unstamped", "wifi"]
		);
		let bank = fields(&db, "bank");
		assert_eq!(bank.get_str(field::PASSWORD), Some("edited on old Android"));
		assert_eq!(bank.get(ENTRY_ID), fields(&old, "bank").get(ENTRY_ID));
		assert_ne!(bank.get(STAMP), fields(&old, "bank").get(STAMP));
		assert_eq!(bank.get(17), fields(&old, "bank").get(17));
		assert_eq!(
			fields(&db, "wifi").get(STAMP),
			fields(&old, "wifi").get(STAMP)
		);
		let ids: BTreeSet<EntryId> = db
			.names()
			.iter()
			.map(|name| fields(&db, name).get(ENTRY_ID).unwrap().try_into().unwrap())
			.collect();
		assert_eq!(ids.len(), db.names().len());
	}

	#[test]
	fn report_converted_hundred_entry_size() {
		let legacy = Database::with_store(TestKey([19; 32]), Store::try_new().unwrap());
		legacy.set_meta_entry(MetaEntry::new("db_name", "hundred"));
		legacy.set_meta_entry(MetaEntry::new(
			"salt",
			"W1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1s=",
		));
		for i in 0..100 {
			put(
				&legacy,
				&format!("site {i:02}"),
				&format!("test password {i:02}"),
			);
		}
		let before = save(&legacy, &mut None);
		let before_plain = legacy.serialize().len();
		let current = open(&before, TestKey([19; 32]));
		let after_plain = current.serialize().len();
		let after = save(&current, &mut None);
		assert_eq!(current.names().len(), 100);
		println!(
			"100 entries: plaintext {before_plain} -> {after_plain} bytes before save metadata; vault {} -> {} bytes",
			before.len(),
			after.len()
		);
	}
}
