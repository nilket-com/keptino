//! Change log frames and the comparison point for each committed save.
use super::*;

#[cfg(test)]
#[path = "change_log_tests.rs"]
mod tests;

const ADDED: u8 = 1;
pub(super) const CHANGED: u8 = 2;
const RENAMED: u8 = 3;
const DELETED: u8 = 4;
const SIBLINGS_RESOLVED: u8 = 5;
const PASSWORD_CHANGED: u8 = 64;
const COST_CHANGED: u8 = 65;
const KEY_ADDED: u8 = 66;
const KEY_REMOVED: u8 = 67;
pub(super) const LOG_CLEARED: u8 = 71;

const LOG_MAX_EVENTS: usize = 256;
const LOG_MAX_BYTES: usize = 8 * 1024;

/// A committed change. Unknown actions retain their original number.
pub struct ChangeEvent {
	pub action: u8,
	pub wall_time_ms: u64,
	pub writer_id: [u8; 8],
	pub derived: bool,
	pub entry_id: Option<[u8; 16]>,
	pub entry_name: Option<Zeroizing<String>>,
	pub deleted_name: Option<Zeroizing<String>>,
	pub history_state: Option<u8>,
}

struct SavedProtection {
	salt: [u8; 32],
	cost: KdfParams,
	credentials: BTreeSet<Vec<u8>>,
}

#[derive(Default)]
pub(in crate::vault) struct ChangePoint {
	names: BTreeMap<EntryId, Zeroizing<String>>,
	protection: Option<SavedProtection>,
	pub(super) resolved: BTreeSet<EntryId>,
}

impl ChangePoint {
	pub(super) fn entry_action(&self, id: EntryId, fields: &mut FieldAtlas) -> u8 {
		let Some(old_name) = self.names.get(&id) else {
			return ADDED;
		};
		if self.resolved.contains(&id) {
			return SIBLINGS_RESOLVED;
		}
		if fields.get(field::NAME) != Some(old_name.as_bytes())
			&& self.matches_committed_content(id, fields)
		{
			return RENAMED;
		}
		CHANGED
	}

	pub(super) fn committed_name(&self, id: EntryId) -> Option<&str> {
		self.names.get(&id).map(|name| name.as_str())
	}

	pub(super) fn matches_committed_content(&self, id: EntryId, fields: &mut FieldAtlas) -> bool {
		let Some(old_name) = self.committed_name(id) else {
			return false;
		};
		let name = fields.take(field::NAME);
		fields.set(field::NAME, old_name.as_bytes());
		let matches = fields.get(DIGEST) == Some(&*digest(fields));
		fields.take(field::NAME);
		if let Some(name) = name {
			fields.set(field::NAME, &name);
		}
		matches
	}

	pub(super) fn deletions<'a>(&'a self, current: &Self) -> Vec<(EntryId, &'a str)> {
		let mut deleted: Vec<_> = self
			.names
			.iter()
			.filter(|(id, _)| !current.names.contains_key(*id))
			.map(|(id, name)| (*id, name.as_str()))
			.collect();
		deleted
			.sort_unstable_by(|(a, name_a), (b, name_b)| name_a.cmp(name_b).then_with(|| a.cmp(b)));
		deleted
	}

	pub(super) fn protection_actions(&self, current: &Self) -> Vec<u8> {
		let (Some(before), Some(after)) = (&self.protection, &current.protection) else {
			return Vec::new();
		};
		let mut actions = Vec::new();
		actions.extend(
			before
				.credentials
				.difference(&after.credentials)
				.map(|_| KEY_REMOVED),
		);
		actions.extend(
			after
				.credentials
				.difference(&before.credentials)
				.map(|_| KEY_ADDED),
		);
		if before.cost != after.cost {
			actions.push(COST_CHANGED);
		}
		if actions.is_empty() && before.salt != after.salt {
			actions.push(PASSWORD_CHANGED);
		}
		actions
	}
}

impl<K: KeyStore> Store<K> {
	fn change_names(&self) -> BTreeMap<EntryId, Zeroizing<String>> {
		self.kinds
			.keys()
			.filter_map(|&position| {
				let fields = self.fields_at(position);
				let id = fields.get(ENTRY_ID)?.try_into().ok()?;
				let name =
					Zeroizing::new(fields.get_str(field::NAME).unwrap_or_default().to_owned());
				Some((id, name))
			})
			.collect()
	}

	pub(in crate::vault) fn change_point(&self) -> ChangePoint {
		if self.merge_record.is_none() {
			return ChangePoint::default();
		}
		let protection = self
			.salt()
			.zip(Protection::read(self).ok())
			.map(|(salt, protection)| SavedProtection {
				salt,
				cost: protection.cost,
				credentials: protection
					.slots
					.into_iter()
					.map(|slot| slot.credential_id)
					.collect(),
			});
		ChangePoint {
			names: self.change_names(),
			protection,
			resolved: BTreeSet::new(),
		}
	}
}

pub(super) struct Frame {
	pub stamp: Stamp,
	pub bytes: Zeroizing<Vec<u8>>,
}

impl Frame {
	pub(super) fn entry(action: u8, stamp: Stamp, id: EntryId) -> Self {
		let mut frame = Self::new(action, stamp);
		frame.bytes[0] += 16;
		frame.bytes.extend_from_slice(&id);
		frame
	}

	pub(super) fn deleted(stamp: Stamp, id: EntryId, name: &str) -> Self {
		let mut end = name.len().min(64);
		while !name.is_char_boundary(end) {
			end -= 1;
		}
		let mut frame = Self::entry(DELETED, stamp, id);
		let len = u8::try_from(end).expect("a deleted name is bounded");
		frame.bytes[0] += 1 + len;
		frame.bytes.push(len);
		frame.bytes.extend_from_slice(&name.as_bytes()[..end]);
		frame
	}

	pub(super) fn history_setting(action: u8, stamp: Stamp, state: HistoryState) -> Self {
		let mut frame = Self::new(action, stamp);
		frame.bytes[0] += 1;
		frame.bytes.push(state as u8);
		frame
	}

	pub(super) fn new(action: u8, stamp: Stamp) -> Self {
		let mut bytes = Zeroizing::new(vec![17, action]);
		bytes.extend_from_slice(&*stamp.encode());
		Self { stamp, bytes }
	}
}

pub(super) fn read_log(bytes: &[u8]) -> Result<BTreeMap<Stamp, &[u8]>, MergeHold> {
	let mut frames = BTreeMap::new();
	let mut repeated = false;
	visit_events(bytes, |stamp, frame| {
		repeated |= frames.insert(stamp, frame).is_some_and(|old| old != frame);
	})
	.ok_or(MergeHold::DamagedChangeLog)?;
	if repeated {
		return Err(MergeHold::DamagedChangeLog);
	}
	Ok(frames)
}

pub(super) fn bounded_log<'a>(frames: impl Iterator<Item = &'a [u8]>) -> Zeroizing<Vec<u8>> {
	let mut log = Zeroizing::new(Vec::with_capacity(LOG_MAX_BYTES));
	for frame in frames.take(LOG_MAX_EVENTS) {
		if log.len() + frame.len() > LOG_MAX_BYTES {
			break;
		}
		log.extend_from_slice(frame);
	}
	log
}

pub(super) fn append_log<'a>(
	mut previous: BTreeMap<Stamp, &'a [u8]>,
	added: &'a [Frame],
) -> Zeroizing<Vec<u8>> {
	previous.extend(added.iter().map(|frame| (frame.stamp, &frame.bytes[..])));
	bounded_log(previous.into_values().rev())
}

impl<K: KeyStore> Database<K> {
	/// Reads the newest events first and resolves names in this copy.
	pub fn change_log(&self) -> Result<Vec<ChangeEvent>, MergeHold> {
		let store = self.read();
		let Some((position, _)) = store.merge_record.as_ref() else {
			return Ok(Vec::new());
		};
		let record = store.fields_at(*position);
		let log = read_log(record.get(CHANGE_LOG).unwrap_or_default())?;
		if log.is_empty() {
			return Ok(Vec::new());
		}
		let table = Writers::decode(record.get(WRITERS).unwrap_or_default())
			.ok_or(MergeHold::MissingMergeRecord)?;
		let names = store.change_names();
		Ok(log
			.into_iter()
			.rev()
			.map(|(stamp, frame)| {
				let action = frame[1];
				let entry_id = (1..64)
					.contains(&action)
					.then(|| frame[18..34].try_into().expect("validated entry id"));
				let deleted_name = (action == DELETED).then(|| {
					Zeroizing::new(
						std::str::from_utf8(&frame[35..])
							.expect("validated deleted name")
							.to_owned(),
					)
				});
				ChangeEvent {
					action,
					wall_time_ms: stamp.wall_time_ms(),
					writer_id: stamp.writer,
					derived: table
						.0
						.get(&stamp.writer)
						.is_some_and(|(_, flags)| flags & 1 != 0),
					entry_id,
					entry_name: entry_id.and_then(|id| names.get(&id)).cloned(),
					deleted_name,
					history_state: if matches!(action, history::HISTORY_ON | history::HISTORY_OFF) {
						frame.get(18).copied()
					} else {
						None
					},
				}
			})
			.collect())
	}
}
