//! Saved entry history and sealed captures for the next save.
use super::*;
use std::cmp::Reverse;

#[cfg(test)]
#[path = "history_tests.rs"]
mod tests;

pub(super) const HISTORY: u8 = 18;
pub(super) const HISTORY_ON: u8 = 68;
pub(super) const HISTORY_OFF: u8 = 69;
pub(super) const HISTORY_CLEARED: u8 = 70;
pub(super) const ENTRY_HISTORY_CLEARED: u8 = 7;
const MAX_ITEMS: usize = 3;
const MAX_BYTES: usize = 16 * 1024;
const FIELD_OVERHEAD: usize = 5 + 16;

/// What the operator has opted to keep in this vault.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum HistoryState {
	#[default]
	Off = 0,
	On = 1,
	IncludingWallets = 2,
}

impl HistoryState {
	pub(super) fn applies(self, kind: EntryKind) -> bool {
		match kind {
			EntryKind::Unknown => false,
			EntryKind::Bitcoin => self == Self::IncludingWallets,
			_ => self != Self::Off,
		}
	}

	fn from_byte(byte: u8) -> Option<Self> {
		match byte {
			0 => Some(Self::Off),
			1 => Some(Self::On),
			2 => Some(Self::IncludingWallets),
			_ => None,
		}
	}
}

#[derive(Clone, Copy)]
pub(super) struct HistorySetting {
	pub state: HistoryState,
	pub stamp: Stamp,
	pub epoch: Option<Stamp>,
}

impl HistorySetting {
	pub(super) fn decode(bytes: &[u8]) -> Option<Self> {
		let (&state, rest) = bytes.split_first()?;
		let state = HistoryState::from_byte(state)?;
		let (stamp, rest) = rest.split_at_checked(16)?;
		let stamp = Stamp::decode(stamp)?;
		let epoch = if state == HistoryState::Off {
			if !rest.is_empty() {
				return None;
			}
			None
		} else {
			Some(Stamp::decode(rest)?)
		};
		Some(Self {
			state,
			stamp,
			epoch,
		})
	}

	pub(super) fn encode_change(state: HistoryState, stamp: Stamp) -> Zeroizing<Vec<u8>> {
		let mut bytes = Zeroizing::new(Vec::with_capacity(33));
		bytes.push(state as u8);
		let encoded = stamp.encode();
		bytes.extend_from_slice(&*encoded);
		if state != HistoryState::Off {
			bytes.extend_from_slice(&*encoded);
		}
		bytes
	}
}

#[derive(Clone, Copy)]
pub(in crate::vault) enum SaveAction<'a> {
	Ordinary,
	ClearLog,
	SetHistory(HistoryState),
	ClearHistory(Option<&'a str>),
}

pub(in crate::vault) type PendingHistory<K> = BTreeMap<EntryId, BTreeMap<Stamp, ProtectedBytes<K>>>;

/// One committed earlier content, in the context of its original write.
pub struct HistoryItem<K: KeyStore> {
	pub stamp: Stamp,
	pub wall_time_ms: u64,
	pub writer_id: [u8; 8],
	pub derived: bool,
	pub entry: PasswordEntry<K>,
}

pub(super) struct History {
	pub epoch: Stamp,
	pub items: BTreeMap<Stamp, FieldAtlas>,
}

#[derive(Clone, Copy)]
struct ItemSize {
	stamp: Stamp,
	entry: EntryId,
	position: u32,
	bytes: usize,
}

impl ItemSize {
	fn order(&self) -> (Stamp, EntryId) {
		(self.stamp, self.entry)
	}
}

fn content_id(id: u8) -> bool {
	matches!(id, 1..=13 | STAMP | DIGEST | 32..=255)
}

pub(super) fn read_history_form(fields: &FieldAtlas) -> Option<History> {
	let (epoch, mut bytes) = fields.get(HISTORY)?.split_at_checked(16)?;
	let epoch = Stamp::decode(epoch)?;
	let mut live = BTreeSet::new();
	live.extend(fields.get(STAMP).and_then(Stamp::decode));
	let mut siblings = fields.get(SIBLINGS).unwrap_or_default();
	while !siblings.is_empty() {
		let sibling = FieldAtlas::deserialize(next_sibling(&mut siblings)?).ok()?;
		live.insert(Stamp::decode(sibling.get(STAMP)?)?);
	}
	let kind = EntryKind::of(fields);
	let mut items = BTreeMap::new();
	while !bytes.is_empty() {
		let encoded = next_sibling(&mut bytes)?;
		let item = FieldAtlas::deserialize(encoded).ok()?;
		let stamp = Stamp::decode(item.get(STAMP)?)?;
		if item.ids().any(|id| !content_id(id))
			|| item_size(&item) != 4 + encoded.len()
			|| (field::NAME..=field::DERIVATION_PATH)
				.any(|id| item.get(id).is_some() && item.get_str(id).is_none())
			|| EntryKind::of(&item) != kind
			|| item.get(DIGEST) != Some(&*digest(&item))
			|| live.contains(&stamp)
			|| items.insert(stamp, item).is_some()
		{
			return None;
		}
	}
	Some(History { epoch, items })
}

pub(super) fn read_history(
	fields: &FieldAtlas,
	table: &Writers,
) -> Result<Option<History>, MergeHold> {
	if fields.get(HISTORY).is_none() {
		return Ok(None);
	}
	read_history_form(fields)
		.filter(|history| history.items.keys().all(|&stamp| table.covers(stamp)))
		.map(Some)
		.ok_or(MergeHold::DamagedEntryHistory)
}

pub(super) fn write_history(
	fields: &mut FieldAtlas,
	epoch: Stamp,
	items: BTreeMap<Stamp, FieldAtlas>,
) {
	fields.take(HISTORY);
	if items.is_empty() {
		return;
	}
	let items: Vec<_> = items
		.into_values()
		.rev()
		.map(|item| item.serialize_where(content_id))
		.collect();
	let mut bytes = Zeroizing::new(Vec::with_capacity(
		16 + items.iter().map(|item| 4 + item.len()).sum::<usize>(),
	));
	bytes.extend_from_slice(&*epoch.encode());
	for item in items {
		bytes.extend_from_slice(&(item.len() as u32).to_le_bytes());
		bytes.extend_from_slice(&item);
	}
	fields.set(HISTORY, &bytes);
}

fn setting_in(fields: &FieldAtlas) -> Result<Option<HistorySetting>, MergeHold> {
	fields
		.get(HISTORY_SETTING)
		.map(|bytes| HistorySetting::decode(bytes).ok_or(MergeHold::DamagedHistorySetting))
		.transpose()
}

impl<K: KeyStore> Database<K> {
	/// Reads the committed state, including whether Bitcoin wallets are opted in.
	pub fn history_setting(&self) -> Result<HistoryState, MergeHold> {
		self.read().read_history_setting()
	}

	/// Commits a new setting and clears earlier history. An existing state
	/// returns `None` without invoking the persistence callback.
	pub fn save_history_setting_with<E: From<FormatError>>(
		&self,
		state: HistoryState,
		aad_form: bool,
		default_kdf: KdfParams,
		writer: Option<[u8; 16]>,
		persist: impl FnOnce(&[u8], Option<[u8; 16]>, u64) -> Result<(), E>,
	) -> Result<Option<Vec<u8>>, E> {
		let mut store = self.write();
		if store
			.read_history_setting()
			.is_ok_and(|setting| setting == state)
		{
			return Ok(None);
		}
		self.save_action(
			&mut store,
			aad_form,
			default_kdf,
			writer,
			SaveAction::SetHistory(state),
			persist,
		)
		.map(Some)
	}

	/// Clears the history of one known entry, or all known entries.
	pub fn save_clearing_history_with<E: From<FormatError>>(
		&self,
		entry: Option<&str>,
		aad_form: bool,
		default_kdf: KdfParams,
		writer: Option<[u8; 16]>,
		persist: impl FnOnce(&[u8], Option<[u8; 16]>, u64) -> Result<(), E>,
	) -> Result<Vec<u8>, E> {
		self.save_action(
			&mut self.write(),
			aad_form,
			default_kdf,
			writer,
			SaveAction::ClearHistory(entry),
			persist,
		)
	}

	/// Reads the saved items, newest first, without the next save's captures.
	pub fn entry_history(&self, name: &str) -> Result<Vec<HistoryItem<K>>, MergeHold> {
		let store = self.read();
		let (items, table) = store.history_by_name(name)?;
		items
			.into_iter()
			.rev()
			.map(|(stamp, fields)| {
				let entry =
					PasswordEntry::try_from_fields(fields).map_err(|_| MergeHold::Memory)?;
				Ok(HistoryItem {
					stamp,
					wall_time_ms: stamp.wall_time_ms(),
					writer_id: stamp.writer,
					derived: table.0.get(&stamp.writer).is_some_and(|row| row.1 & 1 != 0),
					entry,
				})
			})
			.collect()
	}

	/// Stages an earlier content under the entry's current name.
	pub fn restore_history(&self, name: &str, stamp: Stamp) -> Result<(), MergeHold> {
		let mut store = self.write();
		let (mut items, _) = store.history_by_name(name)?;
		let mut fields = items.remove(&stamp).ok_or(MergeHold::HistoryItemNotFound)?;
		fields.set(field::NAME, name.as_bytes());
		fields.set(field::MODIFIED_TS, now_seconds().to_string().as_bytes());
		let entry = PasswordEntry::try_from_fields(fields).map_err(|_| MergeHold::Memory)?;
		if !store.set_password_entry(entry) {
			return Err(MergeHold::LaterKind);
		}
		Ok(())
	}
}

impl<K: KeyStore> Store<K> {
	fn current_history_setting(&self) -> Result<Option<HistorySetting>, MergeHold> {
		self.merge_record
			.as_ref()
			.map(|(position, _)| setting_in(&self.fields_at(*position)))
			.transpose()
			.map(Option::flatten)
	}

	pub(in crate::vault) fn read_history_setting(&self) -> Result<HistoryState, MergeHold> {
		Ok(self
			.current_history_setting()?
			.map_or(HistoryState::Off, |setting| setting.state))
	}

	fn history_by_name(
		&self,
		name: &str,
	) -> Result<(BTreeMap<Stamp, FieldAtlas>, Writers), MergeHold> {
		let position = *self
			.index_by_name
			.get(&password_key(name))
			.ok_or(MergeHold::HistoryItemNotFound)?;
		if self.kinds[&position] == EntryKind::Unknown {
			return Err(MergeHold::LaterKind);
		}
		let Some((record, _)) = self.merge_record.as_ref() else {
			return Ok((BTreeMap::new(), Writers::default()));
		};
		let record = self.fields_at(*record);
		let table = Writers::decode(record.get(WRITERS).unwrap_or_default())
			.ok_or(MergeHold::MissingMergeRecord)?;
		let fields = self.fields_at(position);
		let history = read_history(&fields, &table)?;
		let setting = setting_in(&record)?;
		let items = match (setting, history) {
			(Some(setting), Some(history))
				if setting.epoch == Some(history.epoch)
					&& setting.state.applies(self.kinds[&position]) =>
			{
				history.items
			}
			_ => BTreeMap::new(),
		};
		Ok((items, table))
	}

	pub(super) fn capture_replaced(&mut self, fields: &mut FieldAtlas) {
		let Some(id) = fields.get(ENTRY_ID).and_then(|id| id.try_into().ok()) else {
			return;
		};
		let Some(stamp) = fields.get(STAMP).and_then(Stamp::decode) else {
			return;
		};
		if self.pending_history.contains_key(&id)
			|| !self
				.read_history_setting()
				.is_ok_and(|state| state.applies(EntryKind::of(fields)))
		{
			return;
		}
		let Some(name) = self.saved_changes.committed_name(id) else {
			return;
		};
		fields.set(field::NAME, name.as_bytes());
		if fields.get(DIGEST) == Some(&*digest(fields)) {
			self.capture_history(id, stamp, fields);
		}
	}

	pub(super) fn capture_history(&mut self, id: EntryId, stamp: Stamp, fields: &FieldAtlas) {
		// Field 0 contributes to the live digest. Omitting it would invalidate the history item.
		if fields.get(0).is_none() && item_size(fields) <= MAX_BYTES {
			let bytes = fields.serialize_where(content_id);
			self.pending_history
				.entry(id)
				.or_default()
				.entry(stamp)
				.or_insert_with(|| {
					ProtectedBytes::seal(&self.entries.key, &bytes, &history_context(id, stamp))
				});
		}
	}

	pub(in crate::vault) fn drop_history_capture(&mut self, position: u32) {
		if !self.pending_history.is_empty()
			&& let Some(id) = self
				.fields_at(position)
				.get(ENTRY_ID)
				.and_then(|id| id.try_into().ok())
		{
			let id: EntryId = id;
			self.pending_history.remove(&id);
		}
	}

	pub(super) fn append_captures(
		&self,
		fields: &mut FieldAtlas,
		table: &Writers,
		setting: Option<HistorySetting>,
	) {
		let Some(setting) = setting.filter(|s| s.state.applies(EntryKind::of(fields))) else {
			return;
		};
		let Some(epoch) = setting.epoch else {
			return;
		};
		let Some(id) = fields.get(ENTRY_ID).and_then(|id| id.try_into().ok()) else {
			return;
		};
		let Some(captures) = self.pending_history.get(&id) else {
			return;
		};
		if !self.saved_changes.resolved.contains(&id)
			&& self.saved_changes.matches_committed_content(id, fields)
		{
			return;
		}
		let Ok(history) = read_history(fields, table) else {
			return;
		};
		let mut items = history
			.filter(|history| history.epoch == epoch)
			.map_or_else(BTreeMap::new, |history| history.items);
		for (&stamp, bytes) in captures {
			items.entry(stamp).or_insert_with(|| {
				FieldAtlas::deserialize(&bytes.open(&history_context(id, stamp)))
					.expect("sealed history capture")
			});
		}
		bound_entry_items(&mut items);
		write_history(fields, epoch, items);
	}

	pub(super) fn clear_one_history(&mut self, name: &str) -> Result<EntryId, FormatError> {
		let position = *self
			.index_by_name
			.get(&password_key(name))
			.ok_or(FormatError::HistoryEntryMissing)?;
		if self.kinds[&position] == EntryKind::Unknown {
			return Err(FormatError::HistoryEntryLaterKind);
		}
		let mut fields = self.fields_at(position);
		let id = fields
			.get(ENTRY_ID)
			.and_then(|id| id.try_into().ok())
			.ok_or(FormatError::HistoryEntryMissing)?;
		if fields.take(HISTORY).is_some() {
			self.entries
				.set(position, TAG_PASSWORD, &fields.serialize());
		}
		Ok(id)
	}

	pub(super) fn clear_all_history(&mut self) {
		let positions: Vec<_> = self.known_records().map(|(_, pos)| pos).collect();
		for position in positions {
			let mut fields = self.fields_at(position);
			if fields.take(HISTORY).is_some() {
				self.entries
					.set(position, TAG_PASSWORD, &fields.serialize());
			}
		}
	}

	pub(in crate::vault) fn apply_history_caps(&mut self) {
		let Ok(setting) = self.current_history_setting() else {
			return;
		};
		let positions: Vec<_> = self.known_records().map(|(_, pos)| pos).collect();
		let Some((record, _)) = self.merge_record.as_ref() else {
			return;
		};
		let record = self.fields_at(*record);
		let table = Writers::decode(record.get(WRITERS).unwrap_or_default())
			.expect("normalized writer table");
		let mut all = Vec::new();
		for position in positions {
			let mut fields = self.fields_at(position);
			let Ok(Some(mut history)) = read_history(&fields, &table) else {
				continue;
			};
			let id = fields
				.get(ENTRY_ID)
				.and_then(|id| id.try_into().ok())
				.unwrap_or([0; 16]);
			let before = history.items.len();
			if !setting.is_some_and(|s| {
				s.epoch == Some(history.epoch) && s.state.applies(self.kinds[&position])
			}) {
				history.items.clear();
			}
			bound_entry_items(&mut history.items);
			all.extend(history.items.iter().map(|(&stamp, item)| ItemSize {
				stamp,
				entry: id,
				position,
				bytes: item_size(item),
			}));
			if before == 0 || before != history.items.len() {
				write_history(&mut fields, history.epoch, history.items);
				self.entries
					.set(position, TAG_PASSWORD, &fields.serialize());
			}
		}
		all.sort_unstable_by_key(|item| Reverse(item.order()));
		let mut used = 0;
		let keep = all
			.iter()
			.take_while(|item| {
				used += item.bytes;
				used <= MAX_BYTES
			})
			.count();
		self.remove_history_items(&all[keep..]);
	}

	fn remove_history_items(&mut self, items: &[ItemSize]) {
		let mut by_record = BTreeMap::<_, Vec<_>>::new();
		for item in items {
			by_record.entry(item.position).or_default().push(item.stamp);
		}
		for (position, stamps) in by_record {
			let mut fields = self.fields_at(position);
			let mut history = read_history_form(&fields).expect("selected valid history");
			for stamp in stamps {
				history.items.remove(&stamp);
			}
			write_history(&mut fields, history.epoch, history.items);
			self.entries
				.set(position, TAG_PASSWORD, &fields.serialize());
		}
	}

	// Keep the size guard ahead of stamping. Only history that this action
	// can remove contributes space to the estimate.
	pub(in crate::vault) fn check_history_free_budget(
		&self,
		action: SaveAction<'_>,
	) -> Result<(), FormatError> {
		if self.entries.len() > format::MAX_RECORDS {
			return Err(FormatError::TooLarge);
		}
		let records = || self.entries.ids().zip(self.entries.record_lens());
		let known = |position: u32| {
			self.kinds
				.get(&position)
				.is_some_and(|kind| *kind != EntryKind::Unknown)
		};
		if records().any(|(position, size)| size > format::MAX_FIELD_BYTES && !known(position)) {
			return Err(FormatError::TooLarge);
		}
		let Some((record, _)) = self.merge_record.as_ref() else {
			return Err(FormatError::TooLarge);
		};
		let record = self.fields_at(*record);
		let table = Writers::decode(record.get(WRITERS).unwrap_or_default())
			.expect("normalized writer table");
		let can_trim = setting_in(&record).is_ok();
		let target = match action {
			SaveAction::ClearHistory(Some(name)) => {
				self.index_by_name.get(&password_key(name)).copied()
			}
			_ => None,
		};
		let clear_all = matches!(
			action,
			SaveAction::ClearHistory(None) | SaveAction::SetHistory(_)
		);
		let mut total = self.entries.serialized_len();
		for (position, size) in records().filter(|(position, _)| known(*position)) {
			let fields = self.fields_at(position);
			let removable = fields.get(HISTORY).filter(|_| {
				clear_all
					|| target == Some(position)
					|| (can_trim && read_history(&fields, &table).is_ok())
			});
			let extra = removable.map_or(0, |history| 5 + history.len());
			if size - extra > format::MAX_FIELD_BYTES {
				return Err(FormatError::TooLarge);
			}
			total -= extra;
		}
		if total > format::MAX_DATABASE_BYTES {
			return Err(FormatError::TooLarge);
		}
		Ok(())
	}

	pub(in crate::vault) fn fit_history_budget(&mut self) -> Result<(), FormatError> {
		if Database::<K>::check_save_budget(self).is_ok() {
			return Ok(());
		}
		let Ok(Some(_)) = self.current_history_setting() else {
			return Err(FormatError::TooLarge);
		};
		if self.entries.len() > format::MAX_RECORDS {
			return Err(FormatError::TooLarge);
		}
		let (record, _) = self.merge_record.as_ref().expect("saved setting");
		let fields = self.fields_at(*record);
		let table = Writers::decode(fields.get(WRITERS).unwrap_or_default())
			.expect("normalized writer table");
		let mut all = Vec::new();
		let mut counts = BTreeMap::new();
		for (_, position) in self.known_records() {
			let fields = self.fields_at(position);
			let Ok(Some(history)) = read_history(&fields, &table) else {
				continue;
			};
			let id = fields
				.get(ENTRY_ID)
				.and_then(|id| id.try_into().ok())
				.unwrap_or([0; 16]);
			counts.insert(position, history.items.len());
			all.extend(history.items.iter().map(|(&stamp, item)| ItemSize {
				stamp,
				entry: id,
				position,
				bytes: item_size(item),
			}));
		}
		all.sort_unstable_by_key(ItemSize::order);
		let mut total = self.entries.serialized_len();
		let mut overlong: BTreeMap<_, _> = self
			.entries
			.ids()
			.zip(self.entries.record_lens())
			.filter(|(_, size)| *size > format::MAX_FIELD_BYTES)
			.collect();
		for (index, item) in all.iter().enumerate() {
			let remaining = counts.get_mut(&item.position).expect("item in record");
			*remaining -= 1;
			let space = item.bytes + if *remaining == 0 { FIELD_OVERHEAD } else { 0 };
			total -= space;
			if let Some(record) = overlong.get_mut(&item.position) {
				*record -= space;
				if *record <= format::MAX_FIELD_BYTES {
					overlong.remove(&item.position);
				}
			}
			if total <= format::MAX_DATABASE_BYTES && overlong.is_empty() {
				self.remove_history_items(&all[..=index]);
				return Database::<K>::check_save_budget(self);
			}
		}
		Err(FormatError::TooLarge)
	}
}

pub(super) fn bound_entry_items(items: &mut BTreeMap<Stamp, FieldAtlas>) {
	items.retain(|_, item| item_size(item) <= MAX_BYTES);
	while items.len() > MAX_ITEMS {
		items.pop_first();
	}
}

fn item_size(fields: &FieldAtlas) -> usize {
	4 + fields
		.ids()
		.filter(|&id| content_id(id))
		.map(|id| 5 + fields.get(id).expect("present field").len())
		.sum::<usize>()
}

fn history_context(id: EntryId, stamp: Stamp) -> [u8; 33] {
	let mut context = [HISTORY; 33];
	context[1..17].copy_from_slice(&id);
	context[17..].copy_from_slice(&*stamp.encode());
	context
}
