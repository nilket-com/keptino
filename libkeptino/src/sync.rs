//! Which copy to open and what each bucket may be sent, when one vault
//! syncs with several buckets at once (ADR 0087). Pure functions over what
//! a head read from its files and its buckets; the head fetches, decrypts,
//! records and tells the user.
//!
//! The rules rest on one fact about every writer: before it uploads, it
//! fetches the bucket and compares the object with the one it last verified
//! there. So whoever changed a bucket that held this device's latest copy
//! had that copy, and their change descends from it. A change to a bucket
//! that was behind, or two buckets changed to different copies, may not;
//! revisions count saves, they do not record lineage, so those are forks
//! and the operator chooses.

use crate::crypto::SALT_SIZE;
use crate::format::Envelope;
use crate::policy;

/// BLAKE3 of the exact stored bytes of one vault object.
pub type Digest = [u8; 32];

/// The digest of a stored vault object.
pub fn digest(bytes: &[u8]) -> Digest {
	*blake3::hash(bytes).as_bytes()
}

/// What the rules need of one copy, by value: a head can fetch, summarize
/// and drop each object, then fetch again only the copy it opens and check
/// that its digest is still this one before decrypting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Summary {
	pub digest: Digest,
	pub salt: [u8; SALT_SIZE],
	/// The plaintext revision, vouched for only once the copy opens.
	pub revision: Option<u64>,
	pub modified: u64,
}

impl Summary {
	/// The summary of stored bytes and the envelope parsed from them.
	pub fn of(bytes: &[u8], envelope: &Envelope) -> Self {
		Self {
			digest: digest(bytes),
			salt: envelope.salt,
			revision: envelope.revision,
			modified: envelope.modified,
		}
	}
}

/// What this device last verified a bucket held for one vault, as the head
/// recorded it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verified {
	/// No record: the device's one provider from before ADR 0087. It keeps
	/// the single-bucket rules until its first sync is recorded.
	Unrecorded,
	/// Switched on and not yet verified.
	Never,
	/// The bucket held no object for this vault.
	Absent,
	/// The bucket held exactly these bytes.
	Object(Digest),
}

/// What a fetch found in a bucket now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Found {
	Absent,
	Object(Summary),
	/// The bucket could not be read; the reason is the head's to show.
	Unreachable,
}

impl Found {
	fn digest(&self) -> Option<Digest> {
		match self {
			Self::Object(copy) => Some(copy.digest),
			_ => None,
		}
	}

	/// The record to keep once this is verified.
	fn verified(&self) -> Option<Verified> {
		match self {
			Self::Absent => Some(Verified::Absent),
			Self::Object(copy) => Some(Verified::Object(copy.digest)),
			Self::Unreachable => None,
		}
	}
}

/// One switched-on bucket. A switched-off bucket is not passed in at all.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bucket {
	pub verified: Verified,
	pub found: Found,
}

/// What the device remembers apart from the buckets.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct History<'a> {
	/// The copy a password change not yet uploaded replaces. While it is
	/// set, a bucket holding it, or holding the copy last verified there, is
	/// behind, though its salt is the old one.
	pub predecessor: Option<Digest>,
	/// Authenticated inputs of a committed explicit merge.
	pub merge_inputs: &'a [Digest],
	/// The highest revision opened or saved on this device.
	pub floor: Option<u64>,
}

/// A copy of the vault: the local file or one bucket's object, by its
/// position in the slice passed in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origin {
	Local,
	Bucket(usize),
}

/// A bucket's standing after a decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
	/// Holds the copy opened, or the one just written.
	Synced,
	/// Holds an older copy, or nothing; the next save brings it up.
	Behind,
	/// Could not be reached; tried again at the next save or unlock.
	Pending,
	/// Holds a copy this device did not last verify there, which is not the
	/// one opened. Nothing is written to it until the operator resolves it.
	Conflict,
	/// Holds another vault under this name: a different salt. Never written.
	OtherVault,
	/// Held a copy this device verified there and now holds no object for
	/// this vault. Nothing is written to it until the operator chooses to
	/// upload this device's copy (ADR 0091).
	Missing,
}

/// What to do at unlock.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Choice {
	/// Open the first copy in the order. If it fails to open, try the next;
	/// a later copy opening means the head pauses every upload, as
	/// `Caution::OtherCopyFailed` does with one bucket.
	Open(Vec<Origin>),
	/// Two or more copies changed independently and cannot be ranked: some
	/// carry no revision, or they are vaults under different salts with no
	/// local copy. Open none: the operator picks one of these.
	Fork(Vec<Origin>),
	/// Copies of one vault diverged (ADR 0092). Try them in this order, the
	/// newest first, and open the first that authenticates; `settle` then
	/// says where each bucket stands and what to record.
	Newest(Vec<Origin>),
	/// Every copy found is older than one already opened here. Open none;
	/// the head names the floor and the way to accept an older copy.
	Rollback(Vec<Origin>),
	/// No local file and no bucket holds the vault.
	Nothing,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Decision {
	pub choice: Choice,
	/// One per bucket, in the order passed in.
	pub states: Vec<State>,
	/// What the head records for each bucket once the first copy in the
	/// order has opened and passed the revision floor; `None` keeps the
	/// record it has. After a fallback or a fork the head records nothing.
	pub records: Vec<Option<Verified>>,
}

/// Whether a save may write to a bucket, given what it fetched just before.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Write {
	/// Only if there is still no object: `If-None-Match: *` where the store
	/// supports it.
	IfAbsent,
	/// Only over exactly this object: `If-Match` on the ETag fetched with it
	/// where the store supports one. Backblaze has no conditional upload and
	/// writes after the comparison (ADR 0085).
	IfMatches(Digest),
	/// No write; the bucket stands as given.
	Hold(State),
}

/// How one bucket's fetch reads against its record.
#[derive(Clone, Copy)]
enum Class {
	Pending,
	Conflict,
	OtherVault,
	/// Held a copy verified here and now holds nothing.
	Missing,
	/// Changed to a copy at exactly the floor's revision: saved beside one
	/// already seen here, not after it (ADR 0092).
	AtFloor(Summary),
	/// Holds a copy from before a pending password change: its predecessor,
	/// or the copy this device last verified there.
	Predecessor,
	/// Holds what was last verified there or the local copy; or holds
	/// nothing, as recorded or for the first time.
	Unchanged(Option<Summary>),
	/// Changed since it was last verified, above the floor. `descends`
	/// when it held the local copy before, so the writer had that copy.
	Changed {
		copy: Summary,
		descends: bool,
	},
	/// A bucket from before ADR 0087 holding a copy that may open: the
	/// single-bucket rule orders it against the local copy.
	Legacy(Summary),
	/// A bucket from before ADR 0087 holding an older copy: written over at
	/// the next save, as one bucket is today.
	LegacyBehind,
}

fn below_floor(copy: &Summary, floor: Option<u64>) -> bool {
	policy::check_revision(copy.revision, floor).is_err()
}

fn classify(local: Option<Summary>, history: History<'_>, bucket: &Bucket) -> Class {
	let copy = match bucket.found {
		Found::Unreachable => return Class::Pending,
		Found::Absent => {
			return match bucket.verified {
				Verified::Object(_) => Class::Missing,
				_ => Class::Unchanged(None),
			};
		}
		Found::Object(copy) => copy,
	};
	// While a password change waits to be uploaded, a copy from before it
	// carries the old salt and is this vault, not another one.
	if history.merge_inputs.contains(&copy.digest)
		|| (history.predecessor.is_some()
			&& (history.predecessor == Some(copy.digest)
				|| bucket.verified == Verified::Object(copy.digest)))
	{
		return Class::Predecessor;
	}
	if local.is_some_and(|l| l.salt != copy.salt) {
		return Class::OtherVault;
	}
	match bucket.verified {
		Verified::Object(seen) if seen == copy.digest => Class::Unchanged(Some(copy)),
		_ if local.is_some_and(|l| l.digest == copy.digest) => Class::Unchanged(Some(copy)),
		Verified::Never => Class::Conflict,
		Verified::Unrecorded => {
			let local_revision = local.and_then(|l| l.revision);
			if copy.revision.is_some() && copy.revision == local_revision {
				// The same revision with other bytes: two saves of one base.
				Class::Conflict
			} else if below_floor(&copy, history.floor) {
				Class::LegacyBehind
			} else {
				Class::Legacy(copy)
			}
		}
		Verified::Absent | Verified::Object(_) => {
			// A writer that had any copy seen here saves a higher revision;
			// at or below the floor, this one cannot descend from them. At
			// the floor itself it may still open, beside the others.
			if let Some(floor) = history.floor
				&& copy.revision.unwrap_or(0) <= floor
			{
				return if copy.revision == Some(floor) {
					Class::AtFloor(copy)
				} else {
					Class::Conflict
				};
			}
			let descends = match local {
				Some(local) => bucket.verified == Verified::Object(local.digest),
				None => true,
			};
			Class::Changed { copy, descends }
		}
	}
}

/// Higher revision first, then the later modification time: the order
/// `policy::prefer_local` uses between two copies.
fn newer(a: &Summary, b: &Summary) -> bool {
	match (a.revision, b.revision) {
		(Some(x), Some(y)) if x != y => x > y,
		_ => a.modified > b.modified,
	}
}

/// The order of ranked copies (ADR 0092): the higher revision, then the
/// later modification time, then the local copy, then the lower digest.
/// Every ranked copy carries a revision.
fn rank(a: &(Origin, Summary), b: &(Origin, Summary)) -> std::cmp::Ordering {
	b.1.revision
		.cmp(&a.1.revision)
		.then(b.1.modified.cmp(&a.1.modified))
		.then_with(|| match (a.0, b.0) {
			(Origin::Local, Origin::Local) => std::cmp::Ordering::Equal,
			(Origin::Local, _) => std::cmp::Ordering::Less,
			(_, Origin::Local) => std::cmp::Ordering::Greater,
			_ => a.1.digest.cmp(&b.1.digest),
		})
}

/// Whether `found` is another side of the vault `ours` belongs to: under
/// the same salt, in other bytes, and at `ours`'s revision or later, so it
/// cannot be behind it. Revisions are compared only where both are
/// recorded.
pub fn not_behind(found: &Summary, ours: &Summary) -> bool {
	found.salt == ours.salt
		&& found.digest != ours.digest
		&& matches!((found.revision, ours.revision), (Some(theirs), Some(mine)) if theirs >= mine)
}

/// What to record for a bucket found holding another side of the vault,
/// so no save takes it for behind (ADR 0092). A line naming another copy is
/// kept: a save never matches it, so the bucket is held, and emptied it is
/// `Missing`. A line naming the very copy held, or no line from before ADR
/// 0088, becomes `Never`, which rule 4 holds. `Absent` and `Never` are kept.
pub fn hold_line(verified: Verified, held: Digest) -> Option<Verified> {
	match verified {
		Verified::Object(seen) if seen == held => Some(Verified::Never),
		Verified::Unrecorded => Some(Verified::Never),
		Verified::Object(_) | Verified::Absent | Verified::Never => None,
	}
}

/// Where each bucket stands once a copy from `Choice::Newest` opened, and
/// what the head records (ADR 0092). Buckets holding the opened copy are
/// synced. Buckets holding another ranked copy are held, their lines as
/// `hold_line` leaves them, after a fallback too: the copy that failed may
/// be the only one of its edits. After a fallback nothing else is recorded,
/// as after `Open`, and uploads pause until the next unlock decides again.
/// Any other choice returns the decision's own states and records.
pub fn settle(
	local: Option<Summary>,
	buckets: &[Bucket],
	decision: &Decision,
	opened: &Summary,
) -> (Vec<State>, Vec<Option<Verified>>) {
	let Choice::Newest(order) = &decision.choice else {
		return (decision.states.clone(), decision.records.clone());
	};
	let ranked: Vec<Digest> = order
		.iter()
		.filter_map(|origin| match origin {
			Origin::Local => local.map(|copy| copy.digest),
			Origin::Bucket(index) => buckets.get(*index).and_then(|b| b.found.digest()),
		})
		.collect();
	let first = ranked.first() == Some(&opened.digest);
	let mut states = decision.states.clone();
	let mut records = if first {
		decision.records.clone()
	} else {
		vec![None; buckets.len()]
	};
	for (index, bucket) in buckets.iter().enumerate() {
		let Some(held) = bucket.found.digest() else {
			continue;
		};
		if held == opened.digest {
			states[index] = State::Synced;
			if first {
				records[index] = Some(Verified::Object(held));
			}
		} else if ranked.contains(&held) {
			states[index] = State::Conflict;
			records[index] = hold_line(bucket.verified, held);
		}
	}
	(states, records)
}

/// `policy::prefer_local` on summaries: the higher revision when both carry
/// one, else the later modification time, the local copy winning a tie.
fn prefer_local(local: &Summary, remote: &Summary) -> bool {
	match (local.revision, remote.revision) {
		(Some(ours), Some(theirs)) if ours != theirs => ours > theirs,
		_ => local.modified >= remote.modified,
	}
}

/// Which copy to open at unlock and where each bucket stands (ADR 0087).
pub fn decide(local: Option<Summary>, history: History<'_>, buckets: &[Bucket]) -> Decision {
	let classes: Vec<Class> = buckets
		.iter()
		.map(|bucket| classify(local, history, bucket))
		.collect();

	// Every distinct copy that could open, with where it is. A copy under
	// the floor never could; it is kept aside to name a rollback.
	let mut candidates: Vec<(Origin, Summary)> = Vec::new();
	let mut stale: Vec<Origin> = Vec::new();
	fn add(list: &mut Vec<(Origin, Summary)>, origin: Origin, copy: Summary) {
		if !list.iter().any(|(_, c)| c.digest == copy.digest) {
			list.push((origin, copy));
		}
	}
	let local_candidate = local.filter(|copy| !below_floor(copy, history.floor));
	match (local, local_candidate) {
		(_, Some(copy)) => add(&mut candidates, Origin::Local, copy),
		(Some(_), None) => stale.push(Origin::Local),
		(None, None) => {}
	}
	let mut changed: Vec<(Origin, Summary)> = Vec::new();
	let mut legacy = None;
	for (index, class) in classes.iter().enumerate() {
		let origin = Origin::Bucket(index);
		match *class {
			Class::Unchanged(Some(copy)) if below_floor(&copy, history.floor) => stale.push(origin),
			Class::Unchanged(Some(copy)) => add(&mut candidates, origin, copy),
			Class::LegacyBehind => stale.push(origin),
			Class::Changed { copy, .. } => {
				add(&mut changed, origin, copy);
				add(&mut candidates, origin, copy);
			}
			Class::Legacy(copy) => {
				legacy.get_or_insert((origin, copy));
				add(&mut candidates, origin, copy);
			}
			_ => {}
		}
	}

	// Without a local copy there is no reference salt: buckets that
	// disagree on it are a fork.
	let salts_differ = local.is_none()
		&& candidates
			.windows(2)
			.any(|pair| pair[0].1.salt != pair[1].1.salt);
	if salts_differ {
		// Different salts with no local copy: every copy is a side, changed
		// or not, so the operator can reach each vault.
		let states = classes
			.iter()
			.map(|class| match class {
				Class::Changed { .. } | Class::Legacy(_) | Class::Unchanged(Some(_)) => {
					State::Conflict
				}
				other => standing(other, None),
			})
			.collect();
		return Decision {
			choice: Choice::Fork(candidates.iter().map(|(origin, _)| *origin).collect()),
			states,
			records: vec![None; buckets.len()],
		};
	}

	// Copies of one vault that diverged are ranked, the newest first (ADR
	// 0092): every changed copy, a copy saved at the floor's revision, and
	// an unchanged one not behind the local copy. The local copy joins when
	// one of them does not descend from it.
	let mut ranked: Vec<(Origin, Summary)> = Vec::new();
	let mut local_joins = false;
	for (index, class) in classes.iter().enumerate() {
		let origin = Origin::Bucket(index);
		match *class {
			Class::Changed { copy, descends } => {
				local_joins |= !descends;
				add(&mut ranked, origin, copy);
			}
			Class::AtFloor(copy) => {
				local_joins = true;
				add(&mut ranked, origin, copy);
			}
			Class::Unchanged(Some(copy))
				if local_candidate.is_some_and(|local| not_behind(&copy, &local)) =>
			{
				local_joins = true;
				add(&mut ranked, origin, copy);
			}
			_ => {}
		}
	}
	if local_joins && let Some(copy) = local_candidate {
		ranked.retain(|(_, other)| other.digest != copy.digest);
		ranked.insert(0, (Origin::Local, copy));
	}
	if ranked.len() >= 2 {
		let holds_ranked =
			|copy: &Summary| ranked.iter().any(|(_, other)| other.digest == copy.digest);
		// Copies without a revision cannot be ranked without cycles: the
		// operator picks, as before.
		if ranked.iter().any(|(_, copy)| copy.revision.is_none()) {
			let states = classes
				.iter()
				.map(|class| match class {
					Class::Changed { .. } | Class::AtFloor(_) | Class::Legacy(_) => State::Conflict,
					Class::Unchanged(Some(copy)) if holds_ranked(copy) => State::Conflict,
					other => standing(other, local.map(|l| l.digest)),
				})
				.collect();
			return Decision {
				choice: Choice::Fork(ranked.iter().map(|(origin, _)| *origin).collect()),
				states,
				records: vec![None; buckets.len()],
			};
		}
		// Until one opens, every bucket holding a ranked copy is held; the
		// others stand as `Open` would leave them.
		let states = classes
			.iter()
			.map(|class| match class {
				Class::Changed { .. } | Class::AtFloor(_) | Class::Legacy(_) => State::Conflict,
				Class::Unchanged(Some(copy)) if holds_ranked(copy) => State::Conflict,
				Class::Unchanged(_) => State::Behind,
				other => standing(other, None),
			})
			.collect();
		let records = buckets
			.iter()
			.zip(&classes)
			.map(|(bucket, class)| match class {
				Class::Unchanged(Some(copy)) if holds_ranked(copy) => None,
				Class::Unchanged(_) => bucket.found.verified(),
				_ => None,
			})
			.collect();
		ranked.sort_by(rank);
		return Decision {
			choice: Choice::Newest(ranked.iter().map(|(origin, _)| *origin).collect()),
			states,
			records,
		};
	}

	let first = if let Some(&first) = changed.first() {
		Some(first)
	} else if let Some((origin, copy)) = legacy {
		// One bucket from before ADR 0087: today's two-copy rule.
		match local_candidate {
			Some(local) if prefer_local(&local, &copy) => Some((Origin::Local, local)),
			_ => Some((origin, copy)),
		}
	} else if let Some(local) = local_candidate {
		Some((Origin::Local, local))
	} else {
		candidates
			.iter()
			.copied()
			.reduce(|best, next| if newer(&next.1, &best.1) { next } else { best })
	};
	let Some((first, chosen)) = first else {
		return Decision {
			choice: if stale.is_empty() {
				Choice::Nothing
			} else {
				Choice::Rollback(stale)
			},
			states: classes.iter().map(|class| standing(class, None)).collect(),
			records: vec![None; buckets.len()],
		};
	};

	// The rest, to try if the first fails to open: the local copy, then the
	// other copies, newest first. None is under the floor.
	let mut rest: Vec<(Origin, Summary)> = candidates
		.iter()
		.copied()
		.filter(|(_, copy)| copy.digest != chosen.digest)
		.collect();
	rest.sort_by(|a, b| match (a.0, b.0) {
		(Origin::Local, _) => std::cmp::Ordering::Less,
		(_, Origin::Local) => std::cmp::Ordering::Greater,
		_ if newer(&a.1, &b.1) => std::cmp::Ordering::Less,
		_ if newer(&b.1, &a.1) => std::cmp::Ordering::Greater,
		_ => std::cmp::Ordering::Equal,
	});
	let mut order = vec![first];
	order.extend(rest.iter().map(|(origin, _)| *origin));

	let mut states = Vec::with_capacity(buckets.len());
	let mut records = Vec::with_capacity(buckets.len());
	for (bucket, class) in buckets.iter().zip(&classes) {
		let state = match class {
			Class::Unchanged(_) | Class::Changed { .. } | Class::Legacy(_) => {
				if bucket.found.digest() == Some(chosen.digest) {
					State::Synced
				} else {
					State::Behind
				}
			}
			other => standing(other, None),
		};
		let record = match state {
			State::Synced | State::Behind => bucket.found.verified(),
			_ => None,
		};
		states.push(state);
		records.push(record);
	}
	Decision {
		choice: Choice::Open(order),
		states,
		records,
	}
}

/// The state of a bucket that is not a candidate, or of an unchanged one
/// measured against the local copy.
fn standing(class: &Class, local: Option<Digest>) -> State {
	match class {
		Class::Pending => State::Pending,
		Class::Conflict | Class::Changed { .. } | Class::Legacy(_) => State::Conflict,
		Class::OtherVault => State::OtherVault,
		Class::Missing => State::Missing,
		Class::AtFloor(_) => State::Conflict,
		Class::Predecessor | Class::LegacyBehind | Class::Unchanged(None) => State::Behind,
		Class::Unchanged(Some(copy)) => {
			if Some(copy.digest) == local {
				State::Synced
			} else {
				State::Behind
			}
		}
	}
}

/// Whether a save may write to one switched-on bucket, from its record and
/// what a fetch found just before (ADR 0087). After a write succeeds the
/// head records `Verified::Object(digest(written))`.
pub fn before_upload(verified: Verified, found: &Found, history: History<'_>) -> Write {
	match (verified, found) {
		(_, Found::Unreachable) => Write::Hold(State::Pending),
		(_, Found::Object(copy))
			if history.predecessor == Some(copy.digest)
				|| history.merge_inputs.contains(&copy.digest) =>
		{
			Write::IfMatches(copy.digest)
		}
		(Verified::Object(seen), Found::Object(copy)) if seen == copy.digest => {
			Write::IfMatches(copy.digest)
		}
		(Verified::Object(_), Found::Absent) => Write::Hold(State::Missing),
		(Verified::Absent | Verified::Never, Found::Absent) => Write::IfAbsent,
		_ => Write::Hold(State::Conflict),
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::format::KdfParams;

	/// A copy at a revision, of a vault named by its salt; `variant` tells
	/// apart two different saves of the same revision.
	fn copy(revision: u64, salt: u8, variant: u8) -> Summary {
		let mut digest = [0; 32];
		digest[..3].copy_from_slice(&[revision as u8, salt, variant]);
		Summary {
			digest,
			salt: [salt; 32],
			revision: Some(revision),
			modified: revision * 10,
		}
	}

	fn bucket(verified: Verified, found: Found) -> Bucket {
		Bucket { verified, found }
	}

	fn seen(c: Summary) -> Verified {
		Verified::Object(c.digest)
	}

	fn has(c: Summary) -> Found {
		Found::Object(c)
	}

	fn floor(revision: u64) -> History<'static> {
		History {
			predecessor: None,
			merge_inputs: &[],
			floor: Some(revision),
		}
	}

	#[test]
	fn one_unrecorded_bucket_keeps_the_single_bucket_rules() {
		let older = copy(3, 1, 0);
		let newer = copy(4, 1, 0);
		// Equal bytes: synced, the local copy opens.
		let d = decide(
			Some(older),
			floor(3),
			&[bucket(Verified::Unrecorded, has(older))],
		);
		assert_eq!(d.choice, Choice::Open(vec![Origin::Local]));
		assert_eq!(d.states, vec![State::Synced]);
		assert_eq!(d.records, vec![Some(seen(older))]);
		// The bucket newer: it opens first, the local copy is the fallback.
		let d = decide(
			Some(older),
			floor(3),
			&[bucket(Verified::Unrecorded, has(newer))],
		);
		assert_eq!(
			d.choice,
			Choice::Open(vec![Origin::Bucket(0), Origin::Local])
		);
		assert_eq!(d.states, vec![State::Synced]);
		assert_eq!(d.records, vec![Some(seen(newer))]);
		// The local copy newer: it opens; the bucket is behind and recorded,
		// so the next save writes over it as today.
		let d = decide(
			Some(newer),
			floor(4),
			&[bucket(Verified::Unrecorded, has(older))],
		);
		assert_eq!(d.choice, Choice::Open(vec![Origin::Local]));
		assert_eq!(d.states, vec![State::Behind]);
		assert_eq!(d.records, vec![Some(seen(older))]);
		// No local copy: the bucket opens alone.
		let d = decide(
			None,
			History::default(),
			&[bucket(Verified::Unrecorded, has(older))],
		);
		assert_eq!(d.choice, Choice::Open(vec![Origin::Bucket(0)]));
		// Empty: the local copy opens and the bucket waits for the first save.
		let d = decide(
			Some(older),
			floor(3),
			&[bucket(Verified::Unrecorded, Found::Absent)],
		);
		assert_eq!(d.choice, Choice::Open(vec![Origin::Local]));
		assert_eq!(d.states, vec![State::Behind]);
		assert_eq!(d.records, vec![Some(Verified::Absent)]);
		// The same revision with other bytes: a conflict, never a timestamp race.
		let twin = copy(3, 1, 1);
		let d = decide(
			Some(older),
			floor(3),
			&[bucket(Verified::Unrecorded, has(twin))],
		);
		assert_eq!(d.choice, Choice::Open(vec![Origin::Local]));
		assert_eq!(d.states, vec![State::Conflict]);
		assert_eq!(d.records, vec![None]);
	}

	#[test]
	fn the_single_bucket_rule_matches_policy_prefer_local() {
		let envelope = |modified, revision| Envelope {
			modified,
			revision,
			kdf: KdfParams::DEBUG,
			nonce: [0; 24],
			salt: [0; 32],
			ciphertext: Vec::new(),
			mirror: Vec::new(),
			aad: Vec::new(),
			slots: Vec::new(),
		};
		let pairs = [
			((10, None), (20, None)),
			((20, None), (20, None)),
			((10, Some(3)), (20, Some(2))),
			((10, Some(3)), (20, Some(3))),
			((10, None), (20, Some(3))),
		];
		for ((lm, lr), (rm, rr)) in pairs {
			let (l, r) = (envelope(lm, lr), envelope(rm, rr));
			assert_eq!(
				prefer_local(&Summary::of(b"l", &l), &Summary::of(b"r", &r)),
				policy::prefer_local(&l, &r)
			);
		}
	}

	#[test]
	fn another_salt_is_another_vault() {
		let ours = copy(3, 1, 0);
		let theirs = copy(9, 2, 0);
		let d = decide(
			Some(ours),
			floor(3),
			&[bucket(Verified::Unrecorded, has(theirs))],
		);
		assert_eq!(d.choice, Choice::Open(vec![Origin::Local]));
		assert_eq!(d.states, vec![State::OtherVault]);
		assert_eq!(d.records, vec![None]);
	}

	#[test]
	fn a_change_to_a_bucket_that_held_the_local_copy_opens() {
		let base = copy(3, 1, 0);
		let next = copy(4, 1, 0);
		let d = decide(
			Some(base),
			floor(3),
			&[bucket(seen(base), has(next)), bucket(seen(base), has(base))],
		);
		assert_eq!(
			d.choice,
			Choice::Open(vec![Origin::Bucket(0), Origin::Local])
		);
		assert_eq!(d.states, vec![State::Synced, State::Behind]);
		assert_eq!(d.records, vec![Some(seen(next)), Some(seen(base))]);
	}

	#[test]
	fn a_change_to_a_bucket_that_was_behind_ranks_with_the_local_copy() {
		// Both buckets held revision 3. This device saved revision 4 to the
		// first only; another device that syncs only the second saved its
		// own revision 5 from revision 3. Neither holds the other's edits.
		let base = copy(3, 1, 0);
		let ours = copy(4, 1, 0);
		let theirs = copy(5, 1, 1);
		let d = decide(
			Some(ours),
			floor(4),
			&[
				bucket(seen(ours), has(ours)),
				bucket(seen(base), has(theirs)),
			],
		);
		assert_eq!(
			d.choice,
			Choice::Newest(vec![Origin::Bucket(1), Origin::Local])
		);
		assert_eq!(d.states, vec![State::Conflict, State::Conflict]);
		assert_eq!(d.records, vec![None, None]);
	}

	#[test]
	fn a_changed_copy_under_the_floor_is_a_conflict_and_never_opens() {
		let base = copy(4, 1, 0);
		let other = copy(3, 1, 1);
		let d = decide(Some(base), floor(4), &[bucket(seen(base), has(other))]);
		assert_eq!(d.choice, Choice::Open(vec![Origin::Local]));
		assert_eq!(d.states, vec![State::Conflict]);
	}

	#[test]
	fn a_changed_copy_at_the_floor_ranks_beside_the_local_copy() {
		// Both saved revision 17 from one base; the later save opens, and
		// at the same time this device's copy does.
		let ours = copy(17, 1, 0);
		let later = Summary {
			modified: 999,
			..copy(17, 1, 1)
		};
		let d = decide(Some(ours), floor(17), &[bucket(seen(ours), has(later))]);
		assert_eq!(
			d.choice,
			Choice::Newest(vec![Origin::Bucket(0), Origin::Local])
		);
		assert_eq!(d.states, vec![State::Conflict]);
		let buckets = [bucket(seen(ours), has(later))];
		assert_eq!(
			settle(Some(ours), &buckets, &d, &later),
			(vec![State::Synced], vec![Some(seen(later))])
		);
		let same_time = copy(17, 1, 1);
		let d = decide(Some(ours), floor(17), &[bucket(seen(ours), has(same_time))]);
		assert_eq!(
			d.choice,
			Choice::Newest(vec![Origin::Local, Origin::Bucket(0)])
		);
	}

	#[test]
	fn a_changed_local_copy_and_a_changed_bucket_rank() {
		let base = copy(3, 1, 0);
		let offline = copy(4, 1, 0);
		let elsewhere = copy(5, 1, 1);
		let d = decide(
			Some(offline),
			floor(4),
			&[bucket(seen(base), has(elsewhere))],
		);
		assert_eq!(
			d.choice,
			Choice::Newest(vec![Origin::Bucket(0), Origin::Local])
		);
	}

	#[test]
	fn two_buckets_changed_differently_rank_and_alike_open() {
		let base = copy(3, 1, 0);
		let one = copy(4, 1, 1);
		let two = copy(4, 1, 2);
		let d = decide(
			Some(base),
			floor(3),
			&[bucket(seen(base), has(one)), bucket(seen(base), has(two))],
		);
		assert_eq!(
			d.choice,
			Choice::Newest(vec![Origin::Bucket(0), Origin::Bucket(1)])
		);
		assert_eq!(d.states, vec![State::Conflict, State::Conflict]);
		let d = decide(
			Some(base),
			floor(3),
			&[bucket(seen(base), has(one)), bucket(seen(base), has(one))],
		);
		assert_eq!(
			d.choice,
			Choice::Open(vec![Origin::Bucket(0), Origin::Local])
		);
		assert_eq!(d.states, vec![State::Synced, State::Synced]);
	}

	#[test]
	fn an_unreachable_bucket_is_pending_and_the_rest_decide() {
		let base = copy(3, 1, 0);
		let next = copy(4, 1, 0);
		let d = decide(
			Some(base),
			floor(3),
			&[
				bucket(seen(base), Found::Unreachable),
				bucket(seen(base), has(next)),
			],
		);
		assert_eq!(
			d.choice,
			Choice::Open(vec![Origin::Bucket(1), Origin::Local])
		);
		assert_eq!(d.states, vec![State::Pending, State::Synced]);
		assert_eq!(d.records, vec![None, Some(seen(next))]);
	}

	#[test]
	fn switching_a_bucket_on_never_makes_it_win() {
		let ours = copy(3, 1, 0);
		let other = copy(7, 1, 1);
		let d = decide(Some(ours), floor(3), &[bucket(Verified::Never, has(ours))]);
		assert_eq!(d.states, vec![State::Synced]);
		assert_eq!(d.records, vec![Some(seen(ours))]);
		let d = decide(Some(ours), floor(3), &[bucket(Verified::Never, has(other))]);
		assert_eq!(d.choice, Choice::Open(vec![Origin::Local]));
		assert_eq!(d.states, vec![State::Conflict]);
		assert_eq!(d.records, vec![None]);
		let d = decide(
			Some(ours),
			floor(3),
			&[bucket(Verified::Never, Found::Absent)],
		);
		assert_eq!(d.states, vec![State::Behind]);
		assert_eq!(d.records, vec![Some(Verified::Absent)]);
	}

	#[test]
	fn a_vanished_copy_is_missing_and_the_local_copy_opens() {
		let base = copy(3, 1, 0);
		let d = decide(Some(base), floor(3), &[bucket(seen(base), Found::Absent)]);
		assert_eq!(d.choice, Choice::Open(vec![Origin::Local]));
		assert_eq!(d.states, vec![State::Missing]);
		// The line verified before stays, so no save uploads by itself.
		assert_eq!(d.records, vec![None]);
	}

	#[test]
	fn a_vanished_copy_stays_missing_beside_ranked_copies() {
		let base = copy(3, 1, 0);
		let ours = copy(4, 1, 1);
		let theirs = copy(4, 1, 2);
		let d = decide(
			Some(ours),
			floor(3),
			&[
				bucket(seen(base), has(theirs)),
				bucket(seen(base), Found::Absent),
			],
		);
		assert_eq!(
			d.choice,
			Choice::Newest(vec![Origin::Local, Origin::Bucket(0)])
		);
		assert_eq!(d.states, vec![State::Conflict, State::Missing]);
	}

	#[test]
	fn ranked_copies_go_by_revision_then_time_then_local_then_digest() {
		let base = copy(4, 1, 0);
		let ours = Summary {
			modified: 70,
			..copy(6, 1, 0)
		};
		let at = |revision, variant, modified| Summary {
			modified,
			..copy(revision, 1, variant)
		};
		let found = [
			at(5, 1, 50),
			at(6, 2, 10),
			at(6, 3, 70),
			at(6, 4, 70),
			at(7, 5, 0),
		];
		let buckets: Vec<Bucket> = found
			.iter()
			.map(|&copy| bucket(seen(base), has(copy)))
			.collect();
		let d = decide(Some(ours), floor(4), &buckets);
		assert_eq!(
			d.choice,
			Choice::Newest(vec![
				Origin::Bucket(4),
				Origin::Local,
				Origin::Bucket(2),
				Origin::Bucket(3),
				Origin::Bucket(1),
				Origin::Bucket(0),
			])
		);
	}

	#[test]
	fn a_bucket_that_descends_from_the_local_copy_opens_alone() {
		let ours = copy(4, 1, 0);
		let next = copy(5, 1, 1);
		let d = decide(Some(ours), floor(4), &[bucket(seen(ours), has(next))]);
		assert_eq!(
			d.choice,
			Choice::Open(vec![Origin::Bucket(0), Origin::Local])
		);
	}

	#[test]
	fn an_unchanged_copy_not_behind_the_local_copy_ranks_beside_it() {
		let ours = copy(5, 1, 0);
		let ahead = copy(6, 1, 1);
		let d = decide(Some(ours), floor(5), &[bucket(seen(ahead), has(ahead))]);
		assert_eq!(
			d.choice,
			Choice::Newest(vec![Origin::Bucket(0), Origin::Local])
		);
		assert_eq!(d.states, vec![State::Conflict]);
		let behind = copy(4, 1, 1);
		let d = decide(Some(ours), floor(5), &[bucket(seen(behind), has(behind))]);
		assert_eq!(d.choice, Choice::Open(vec![Origin::Local]));
		assert_eq!(d.states, vec![State::Behind]);
	}

	#[test]
	fn copies_without_a_revision_still_fork() {
		let no_floor = History {
			predecessor: None,
			merge_inputs: &[],
			floor: None,
		};
		let ours = Summary {
			revision: None,
			..copy(5, 1, 0)
		};
		let theirs = Summary {
			revision: None,
			..copy(6, 1, 1)
		};
		let base = copy(4, 1, 0);
		let d = decide(Some(ours), no_floor, &[bucket(seen(base), has(theirs))]);
		assert_eq!(
			d.choice,
			Choice::Fork(vec![Origin::Local, Origin::Bucket(0)])
		);
		assert_eq!(d.states, vec![State::Conflict]);
		let numbered = copy(6, 1, 1);
		let d = decide(Some(ours), no_floor, &[bucket(seen(base), has(numbered))]);
		assert_eq!(
			d.choice,
			Choice::Fork(vec![Origin::Local, Origin::Bucket(0)])
		);
	}

	#[test]
	fn a_never_line_an_unrecorded_one_another_vault_and_an_older_copy_never_rank() {
		let base = copy(4, 1, 0);
		let ours = copy(5, 1, 0);
		let theirs = copy(6, 1, 1);
		let buckets = [
			bucket(seen(base), has(theirs)),
			bucket(Verified::Never, has(copy(7, 1, 7))),
			bucket(Verified::Unrecorded, has(copy(8, 1, 8))),
			bucket(seen(base), has(copy(9, 2, 0))),
			bucket(seen(base), has(copy(3, 1, 3))),
		];
		let d = decide(Some(ours), floor(4), &buckets);
		assert_eq!(
			d.choice,
			Choice::Newest(vec![Origin::Bucket(0), Origin::Local])
		);
		assert_eq!(
			d.states,
			vec![
				State::Conflict,
				State::Conflict,
				State::Conflict,
				State::OtherVault,
				State::Conflict,
			]
		);
		let (states, records) = settle(Some(ours), &buckets, &d, &theirs);
		assert_eq!(
			states,
			vec![
				State::Synced,
				State::Conflict,
				State::Conflict,
				State::OtherVault,
				State::Conflict,
			]
		);
		assert_eq!(records, vec![Some(seen(theirs)), None, None, None, None]);
	}

	#[test]
	fn settling_holds_each_bucket_with_a_ranked_copy_that_did_not_open() {
		let base = copy(4, 1, 0);
		let ours = copy(5, 1, 0);
		let theirs = copy(6, 1, 1);
		let other = copy(5, 1, 2);
		let buckets = [
			// A line naming another copy: kept, so saves hold it.
			bucket(seen(base), has(theirs)),
			// A line naming the copy it holds: `Never`, so no save takes it
			// for behind.
			bucket(seen(ours), has(ours)),
			// No copy recorded: kept, and held while it holds an object.
			bucket(Verified::Absent, has(other)),
			bucket(seen(base), has(theirs)),
			bucket(seen(base), Found::Absent),
			bucket(seen(base), has(base)),
			// No line from before ADR 0088, holding a losing copy: `Never`.
			bucket(Verified::Unrecorded, has(ours)),
		];
		let d = decide(Some(ours), floor(4), &buckets);
		assert_eq!(
			d.choice,
			Choice::Newest(vec![Origin::Bucket(0), Origin::Local, Origin::Bucket(2)])
		);
		assert_eq!(
			d.states,
			vec![
				State::Conflict,
				State::Conflict,
				State::Conflict,
				State::Conflict,
				State::Missing,
				State::Behind,
				State::Conflict,
			]
		);

		// The first opened.
		let (states, records) = settle(Some(ours), &buckets, &d, &theirs);
		assert_eq!(
			states,
			vec![
				State::Synced,
				State::Conflict,
				State::Conflict,
				State::Synced,
				State::Missing,
				State::Behind,
				State::Conflict,
			]
		);
		assert_eq!(
			records,
			vec![
				Some(seen(theirs)),
				Some(Verified::Never),
				None,
				Some(seen(theirs)),
				None,
				Some(seen(base)),
				Some(Verified::Never),
			]
		);

		// After a fallback the held buckets stay held, and nothing else is
		// recorded; here no losing line names the copy its bucket holds.
		let (states, records) = settle(Some(ours), &buckets, &d, &ours);
		assert_eq!(
			states,
			vec![
				State::Conflict,
				State::Synced,
				State::Conflict,
				State::Conflict,
				State::Missing,
				State::Behind,
				State::Synced,
			]
		);
		assert_eq!(records, vec![None; 7]);

		// A held bucket under its kept line stays held at a save, and is
		// `Missing` once emptied; one under `Absent` is not (left to the
		// follow-up on diverged lines).
		assert_eq!(
			before_upload(seen(base), &has(theirs), History::default()),
			Write::Hold(State::Conflict)
		);
		assert_eq!(
			before_upload(seen(base), &Found::Absent, History::default()),
			Write::Hold(State::Missing)
		);
		assert_eq!(
			before_upload(Verified::Never, &has(ours), History::default()),
			Write::Hold(State::Conflict)
		);
		assert_eq!(
			before_upload(Verified::Absent, &has(other), History::default()),
			Write::Hold(State::Conflict)
		);
		assert_eq!(
			before_upload(Verified::Absent, &Found::Absent, History::default()),
			Write::IfAbsent
		);
	}

	#[test]
	fn a_bucket_ranked_first_that_failed_is_held_after_the_fallback() {
		// The bucket's copy, verified there, ranked first and failed to
		// authenticate; the local copy opened instead. A later save must
		// not take the bucket for behind.
		let ours = copy(17, 1, 0);
		let theirs = Summary {
			modified: 999,
			..copy(17, 1, 1)
		};
		let buckets = [bucket(seen(theirs), has(theirs))];
		let d = decide(Some(ours), floor(17), &buckets);
		assert_eq!(
			d.choice,
			Choice::Newest(vec![Origin::Bucket(0), Origin::Local])
		);
		assert_eq!(
			settle(Some(ours), &buckets, &d, &ours),
			(vec![State::Conflict], vec![Some(Verified::Never)])
		);
		assert_eq!(
			before_upload(Verified::Never, &has(theirs), History::default()),
			Write::Hold(State::Conflict)
		);
	}

	#[test]
	fn a_held_line_is_kept_unless_it_names_the_copy_held() {
		let held = copy(5, 1, 1);
		let other = copy(4, 1, 0);
		assert_eq!(hold_line(seen(held), held.digest), Some(Verified::Never));
		assert_eq!(
			hold_line(Verified::Unrecorded, held.digest),
			Some(Verified::Never)
		);
		assert_eq!(hold_line(seen(other), held.digest), None);
		assert_eq!(hold_line(Verified::Absent, held.digest), None);
		assert_eq!(hold_line(Verified::Never, held.digest), None);
	}

	#[test]
	fn settling_any_other_choice_keeps_the_decision() {
		let ours = copy(4, 1, 0);
		let next = copy(5, 1, 1);
		let buckets = [bucket(seen(ours), has(next))];
		let d = decide(Some(ours), floor(4), &buckets);
		assert_eq!(
			settle(Some(ours), &buckets, &d, &next),
			(d.states.clone(), d.records.clone())
		);
	}

	#[test]
	fn the_predecessor_of_a_pending_password_change_is_behind() {
		let before = copy(3, 1, 0);
		let rekeyed = copy(4, 2, 0);
		let history = History {
			predecessor: Some(before.digest),
			merge_inputs: &[],
			floor: Some(4),
		};
		let d = decide(Some(rekeyed), history, &[bucket(seen(before), has(before))]);
		assert_eq!(d.choice, Choice::Open(vec![Origin::Local]));
		assert_eq!(d.states, vec![State::Behind]);
		assert_eq!(d.records, vec![Some(seen(before))]);
	}

	#[test]
	fn an_exact_merge_input_catches_up_even_without_a_bucket_record() {
		let ours = copy(5, 1, 0);
		let merged = copy(4, 2, 0);
		let unmerged = copy(4, 2, 1);
		for predecessor in [None, Some(copy(1, 3, 0).digest)] {
			let history = History {
				predecessor,
				merge_inputs: &[merged.digest],
				floor: Some(5),
			};
			let result = decide(Some(ours), history, &[bucket(Verified::Never, has(merged))]);
			assert_eq!(result.choice, Choice::Open(vec![Origin::Local]));
			assert_eq!(result.states, [State::Behind]);
			assert_eq!(
				before_upload(Verified::Never, &has(merged), history),
				Write::IfMatches(merged.digest)
			);
			assert_eq!(
				before_upload(Verified::Never, &has(unmerged), history),
				Write::Hold(State::Conflict)
			);
			if predecessor.is_none() {
				let result = decide(
					Some(ours),
					history,
					&[bucket(seen(unmerged), has(unmerged))],
				);
				assert_eq!(result.states, [State::OtherVault]);
			}
		}
	}

	#[test]
	fn a_bucket_that_missed_saves_before_a_password_change_is_caught_up() {
		// The second bucket missed revision 3 and still holds revision 2,
		// verified there; then the password changed. Both old copies are
		// this vault under its old salt.
		let missed = copy(2, 1, 0);
		let before = copy(3, 1, 0);
		let rekeyed = copy(4, 2, 0);
		let history = History {
			predecessor: Some(before.digest),
			merge_inputs: &[],
			floor: Some(4),
		};
		let d = decide(
			Some(rekeyed),
			history,
			&[
				bucket(seen(before), has(before)),
				bucket(seen(missed), has(missed)),
			],
		);
		assert_eq!(d.choice, Choice::Open(vec![Origin::Local]));
		assert_eq!(d.states, vec![State::Behind, State::Behind]);
		assert_eq!(
			before_upload(seen(missed), &has(missed), history),
			Write::IfMatches(missed.digest)
		);
		// Changed since, it is not caught up: another device wrote there.
		let elsewhere = copy(3, 1, 7);
		let d = decide(
			Some(rekeyed),
			history,
			&[bucket(seen(missed), has(elsewhere))],
		);
		assert_eq!(d.states, vec![State::OtherVault]);
		// Without a pending password change, another salt is another vault,
		// even where this device verified it.
		let d = decide(
			Some(rekeyed),
			floor(4),
			&[bucket(seen(missed), has(missed))],
		);
		assert_eq!(d.states, vec![State::OtherVault]);
	}

	#[test]
	fn a_copy_under_the_floor_is_never_a_fallback() {
		// The local file is older than a copy already opened here; a newer
		// bucket copy opens, and the local file is not offered behind it.
		let stale = copy(2, 1, 0);
		let seen_here = copy(3, 1, 0);
		let next = copy(4, 1, 0);
		let d = decide(
			Some(stale),
			floor(3),
			&[
				bucket(Verified::Unrecorded, has(next)),
				bucket(seen(seen_here), has(seen_here)),
			],
		);
		assert_eq!(
			d.choice,
			Choice::Open(vec![Origin::Bucket(0), Origin::Bucket(1)])
		);
	}

	#[test]
	fn with_no_bucket_switched_on_the_local_copy_opens_alone() {
		let base = copy(3, 1, 0);
		let d = decide(Some(base), floor(3), &[]);
		assert_eq!(d.choice, Choice::Open(vec![Origin::Local]));
		assert!(d.states.is_empty() && d.records.is_empty());
	}

	#[test]
	fn nothing_anywhere_is_nothing() {
		let d = decide(
			None,
			History::default(),
			&[bucket(Verified::Absent, Found::Absent)],
		);
		assert_eq!(d.choice, Choice::Nothing);
		assert_eq!(d.states, vec![State::Behind]);
		assert_eq!(
			decide(None, History::default(), &[]).choice,
			Choice::Nothing
		);
	}

	#[test]
	fn without_a_local_copy_the_newest_unchanged_bucket_opens() {
		let older = copy(3, 1, 0);
		let newer = copy(4, 1, 0);
		let d = decide(
			None,
			floor(4),
			&[
				bucket(seen(older), has(older)),
				bucket(seen(newer), has(newer)),
			],
		);
		assert_eq!(d.choice, Choice::Open(vec![Origin::Bucket(1)]));
		assert_eq!(d.states, vec![State::Behind, State::Synced]);
	}

	#[test]
	fn without_a_local_copy_every_vault_is_a_side_of_the_fork() {
		// The first bucket changed within its vault; the second holds another
		// vault, unchanged. Both must be reachable.
		let x = copy(3, 1, 0);
		let x2 = copy(4, 1, 0);
		let y = copy(3, 2, 0);
		let d = decide(
			None,
			floor(3),
			&[bucket(seen(x), has(x2)), bucket(seen(y), has(y))],
		);
		assert_eq!(
			d.choice,
			Choice::Fork(vec![Origin::Bucket(0), Origin::Bucket(1)])
		);
	}

	#[test]
	fn copies_under_the_floor_never_open_and_are_named_as_a_rollback() {
		// No local file, one bucket still holding revision 3, and revision 4
		// already opened here.
		let old = copy(3, 1, 0);
		let d = decide(None, floor(4), &[bucket(seen(old), has(old))]);
		assert_eq!(d.choice, Choice::Rollback(vec![Origin::Bucket(0)]));
		assert_eq!(d.records, vec![None]);
		// A local file older than the floor, with the copy opened last time
		// still in the bucket: the bucket opens and the file is no fallback.
		let opened = copy(4, 1, 0);
		let d = decide(Some(old), floor(4), &[bucket(seen(opened), has(opened))]);
		assert_eq!(d.choice, Choice::Open(vec![Origin::Bucket(0)]));
		assert_eq!(d.states, vec![State::Synced]);
		// An old local file and a bucket changed past the floor: the file is
		// no side of a fork, so the bucket copy opens alone.
		let fresh = copy(5, 1, 1);
		let d = decide(
			Some(copy(2, 1, 0)),
			floor(4),
			&[bucket(seen(old), has(fresh))],
		);
		assert_eq!(d.choice, Choice::Open(vec![Origin::Bucket(0)]));
		assert_eq!(d.states, vec![State::Synced]);
		// Only the old local file, its bucket unreachable.
		let d = decide(
			Some(old),
			floor(4),
			&[bucket(seen(opened), Found::Unreachable)],
		);
		assert_eq!(d.choice, Choice::Rollback(vec![Origin::Local]));
		assert_eq!(d.states, vec![State::Pending]);
	}

	#[test]
	fn without_a_local_copy_buckets_with_different_salts_fork() {
		let one = copy(3, 1, 0);
		let two = copy(3, 2, 0);
		let d = decide(
			None,
			History::default(),
			&[bucket(seen(one), has(one)), bucket(seen(two), has(two))],
		);
		assert_eq!(
			d.choice,
			Choice::Fork(vec![Origin::Bucket(0), Origin::Bucket(1)])
		);
		assert_eq!(d.states, vec![State::Conflict, State::Conflict]);
	}

	#[test]
	fn uploads_go_only_over_what_was_last_verified() {
		let base = copy(3, 1, 0);
		let other = copy(4, 1, 1);
		let predecessor = copy(2, 9, 0);
		let cases = [
			(seen(base), has(base), None, Write::IfMatches(base.digest)),
			(seen(base), has(other), None, Write::Hold(State::Conflict)),
			(seen(base), Found::Absent, None, Write::Hold(State::Missing)),
			(
				seen(base),
				Found::Unreachable,
				None,
				Write::Hold(State::Pending),
			),
			(Verified::Absent, Found::Absent, None, Write::IfAbsent),
			(
				Verified::Absent,
				has(other),
				None,
				Write::Hold(State::Conflict),
			),
			(Verified::Never, Found::Absent, None, Write::IfAbsent),
			(
				Verified::Never,
				has(other),
				None,
				Write::Hold(State::Conflict),
			),
			(
				Verified::Unrecorded,
				Found::Absent,
				None,
				Write::Hold(State::Conflict),
			),
			(
				Verified::Unrecorded,
				has(base),
				None,
				Write::Hold(State::Conflict),
			),
			(
				seen(predecessor),
				has(predecessor),
				Some(predecessor.digest),
				Write::IfMatches(predecessor.digest),
			),
			(
				seen(base),
				has(predecessor),
				Some(predecessor.digest),
				Write::IfMatches(predecessor.digest),
			),
		];
		for (verified, now, predecessor, expected) in cases {
			assert_eq!(
				before_upload(
					verified,
					&now,
					History {
						predecessor,
						..History::default()
					}
				),
				expected,
				"{verified:?} then {now:?}"
			);
		}
	}

	#[test]
	fn the_digest_is_blake3_of_the_stored_bytes() {
		assert_eq!(digest(b"vault"), *blake3::hash(b"vault").as_bytes());
	}
}
