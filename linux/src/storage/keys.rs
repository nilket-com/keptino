//! Security keys at the vault level: the derive closure that asks a key for
//! the roaming secret, the ceremonies that enroll and remove keys, and the
//! rekey marker that lets the device which rekeyed finish its upload. The
//! transport lives in `crate::fido`; the protocol in `libkeptino::fido`.

use crate::fido::{self, Prompt};
use crate::logger::{info, warn};
use crate::storage::persistence::base_path;
use libkeptino::crypto::{ROAMING_SIZE, SALT_SIZE};
use libkeptino::fido::ceremony::{Failure, Outcome};
use libkeptino::format::KdfParams;
use libkeptino::roaming::{KeySlot, MAX_SLOTS, UvMode};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use zeroize::Zeroizing;

/// What the user is told while a key is in play.
pub fn prompt_text(prompt: Prompt) -> &'static str {
	match prompt {
		Prompt::Touch => "Touch your security key.",
	}
}

/// Asks the keys present for the roaming secret behind one of `slots`.
pub fn roaming_from_keys(
	slots: &[KeySlot],
	pin: Option<Zeroizing<String>>,
	cancel: &AtomicBool,
) -> Result<Zeroizing<[u8; ROAMING_SIZE]>, Failure> {
	match fido::assert_with_any_key(slots, pin, cancel, |prompt| info(prompt_text(prompt)))? {
		Outcome::Asserted { roaming, .. } => Ok(roaming),
		Outcome::Enrolled(_) => Err(Failure::Mismatch),
	}
}

/// Enrolls the first key present into a new slot wrapping `roaming`.
pub fn enroll_key(
	uv_mode: UvMode,
	roaming: &Zeroizing<[u8; ROAMING_SIZE]>,
	pin: Option<Zeroizing<String>>,
	cancel: &AtomicBool,
) -> Result<KeySlot, Failure> {
	fido::enroll_with_first_key(uv_mode, roaming, pin, cancel, |prompt| {
		info(prompt_text(prompt))
	})
}

/// The mode a key should be enrolled in: verified when it can verify the
/// user, touch-only otherwise. The user may still choose touch-only.
pub fn default_mode(prefer_touch_only: bool) -> UvMode {
	if prefer_touch_only {
		UvMode::TouchOnly
	} else {
		UvMode::Verified
	}
}

/// A fresh roaming secret and salt for a rekey or a first protection.
pub fn fresh_secret() -> (Zeroizing<[u8; ROAMING_SIZE]>, [u8; SALT_SIZE]) {
	let mut roaming = Zeroizing::new([0u8; ROAMING_SIZE]);
	getrandom::fill(&mut *roaming).expect("Random generation failed");
	let mut salt = [0u8; SALT_SIZE];
	getrandom::fill(&mut salt).expect("Random generation failed");
	(roaming, salt)
}

/// The slots a database carries, in order, from its meta entries.
pub fn slots_of(db: &crate::storage::Database) -> Vec<KeySlot> {
	let pairs = db.meta_pairs();
	libkeptino::roaming::slots_from_meta(
		pairs
			.iter()
			.map(|(name, value)| (name.as_str(), value.as_str())),
	)
	.unwrap_or_default()
}

/// Replaces the database's slots with `slots`.
pub fn set_slots(db: &crate::storage::Database, slots: &[KeySlot]) {
	for index in 0..MAX_SLOTS {
		db.remove_meta_entry(&KeySlot::entry_name(index));
	}
	for (index, slot) in slots.iter().enumerate() {
		db.set_meta_entry(libkeptino::vault::MetaEntry::new(
			&KeySlot::entry_name(index),
			&slot.encode(),
		));
	}
}

/// What a key ceremony on the keys screen produced, applied to the open
/// vault on the GUI thread and then saved.
#[derive(Clone)]
pub enum KeysOutcome {
	/// A key was added to a vault that already had slots: no rekey.
	Added(KeySlot),
	/// The vault was rekeyed: the new master key, its salt and the slots
	/// that now wrap the roaming secret; empty slots turn protection off.
	Rekeyed {
		key: std::sync::Arc<crate::storage::SecretMemory>,
		salt: [u8; SALT_SIZE],
		slots: Vec<KeySlot>,
	},
	/// The strength changed (ADR 0042): a new master key and salt derived
	/// at `cost`, which the vault now records. The slots are unchanged: the
	/// roaming secret they wrap carries over.
	Restrengthened {
		key: std::sync::Arc<crate::storage::SecretMemory>,
		salt: [u8; SALT_SIZE],
		cost: KdfParams,
	},
	/// The master password changed (ADR 0061): a new master key and salt
	/// derived from the new password at the vault's cost. The slots and the
	/// roaming secret they wrap carry over.
	Repassworded {
		key: std::sync::Arc<crate::storage::SecretMemory>,
		salt: [u8; SALT_SIZE],
	},
}

/// The security key side of the keys screen: enroll into an existing
/// protected vault.
pub fn add_key(
	slots: &[KeySlot],
	pin: Option<Zeroizing<String>>,
	touch_only: bool,
) -> Result<KeysOutcome, String> {
	if slots.len() >= MAX_SLOTS {
		return Err(format!("A vault holds at most {MAX_SLOTS} keys."));
	}
	let cancel = AtomicBool::new(false);
	let roaming = roaming_from_keys(slots, pin.clone(), &cancel).map_err(|f| f.to_string())?;
	info("Now plug in or touch the key to add.");
	let slot = fido::enroll_new_key(
		slots,
		default_mode(touch_only),
		&roaming,
		pin,
		&cancel,
		|prompt| info(prompt_text(prompt)),
	)
	.map_err(|f| f.to_string())?;
	Ok(KeysOutcome::Added(slot))
}

/// Derives a master key for a salt and an optional roaming secret: the
/// persistence layer's derivation with the vault's cost and this machine's
/// pepper, or a test's stand-in.
pub type Derive<'a> = &'a dyn Fn(
	&[u8; SALT_SIZE],
	Option<&[u8; ROAMING_SIZE]>,
) -> Result<crate::storage::SecretMemory, String>;

/// Checks the typed master password, with the vault's current roaming
/// secret when it has one, against the key the vault is open under
/// (ADR 0041). Every rekey calls it before deriving a new key.
pub type Verify<'a> = &'a dyn Fn(Option<&[u8; ROAMING_SIZE]>) -> Result<(), String>;

/// Derives a master key for a salt and an optional roaming secret at a
/// given cost: what a strength change derives its new key with.
pub type DeriveAt<'a> = &'a dyn Fn(
	&[u8; SALT_SIZE],
	Option<&[u8; ROAMING_SIZE]>,
	KdfParams,
) -> Result<crate::storage::SecretMemory, String>;

/// Changes the vault's strength (ADR 0042): the roaming secret from any
/// enrolled key when the vault has slots, the password checked with it,
/// then a new master key under a fresh salt at `cost`.
pub fn change_strength(
	derive_at: DeriveAt<'_>,
	verify: Verify<'_>,
	slots: &[KeySlot],
	pin: Option<Zeroizing<String>>,
	cost: KdfParams,
) -> Result<KeysOutcome, String> {
	let (key, salt) = rederive_keeping_slots(derive_at, verify, slots, pin, cost)?;
	Ok(KeysOutcome::Restrengthened {
		key: std::sync::Arc::new(key),
		salt,
		cost,
	})
}

/// Changes the master password (ADR 0061): the roaming secret from any
/// enrolled key when the vault has slots, the current password checked with
/// it, then a new master key under a fresh salt at the vault's `cost`.
/// `derive_new` derives from the new password.
pub fn change_password(
	derive_new: DeriveAt<'_>,
	verify: Verify<'_>,
	slots: &[KeySlot],
	pin: Option<Zeroizing<String>>,
	cost: KdfParams,
) -> Result<KeysOutcome, String> {
	let (key, salt) = rederive_keeping_slots(derive_new, verify, slots, pin, cost)?;
	Ok(KeysOutcome::Repassworded {
		key: std::sync::Arc::new(key),
		salt,
	})
}

/// What a strength or password change shares: a fresh assertion from any
/// enrolled key for the roaming secret, the current password checked with
/// it, and a new key under a fresh salt. The slots are not touched.
fn rederive_keeping_slots(
	derive_at: DeriveAt<'_>,
	verify: Verify<'_>,
	slots: &[KeySlot],
	pin: Option<Zeroizing<String>>,
	cost: KdfParams,
) -> Result<(crate::storage::SecretMemory, [u8; SALT_SIZE]), String> {
	let roaming = if slots.is_empty() {
		None
	} else {
		let cancel = AtomicBool::new(false);
		Some(roaming_from_keys(slots, pin, &cancel).map_err(|f| f.to_string())?)
	};
	verify(roaming.as_deref())?;
	let (_, salt) = fresh_secret();
	let key = derive_at(&salt, roaming.as_deref(), cost)?;
	Ok((key, salt))
}

/// What removing the last key says when no enrolled key answered, so the
/// password cannot be checked: the one case where it is typed twice.
pub const CONFIRM_PASSWORD: &str = "No enrolled key answered, so the master password cannot be checked against the vault. Type it again under Confirm password and press Remove again.";

/// Protects a vault without slots: the password checked, a fresh secret
/// and salt, the first key enrolled, the master key re-derived.
pub fn protect(
	derive: Derive<'_>,
	verify: Verify<'_>,
	pin: Option<Zeroizing<String>>,
	touch_only: bool,
) -> Result<KeysOutcome, String> {
	verify(None)?;
	let cancel = AtomicBool::new(false);
	let (roaming, salt) = fresh_secret();
	let slot =
		enroll_key(default_mode(touch_only), &roaming, pin, &cancel).map_err(|f| f.to_string())?;
	let key = derive(&salt, Some(&roaming))?;
	Ok(KeysOutcome::Rekeyed {
		key: std::sync::Arc::new(key),
		salt,
		slots: vec![slot],
	})
}

/// Removes the slot at `index` by rekeying: a fresh secret and salt, every
/// other key touched in turn for a new slot, the master key re-derived.
/// A key in `dropped` is left out without being asked, after the user
/// confirmed it by name. Removing the last key turns protection off.
///
/// The password is checked with the old roaming secret the first kept key
/// releases. Removing the last key asks any enrolled key for it; when none
/// answers, `confirmed` (the password typed twice) is the only check left.
pub fn remove_key(
	derive: Derive<'_>,
	verify: Verify<'_>,
	slots: &[KeySlot],
	index: usize,
	dropped: &[usize],
	pin: Option<Zeroizing<String>>,
	confirmed: bool,
) -> Result<KeysOutcome, String> {
	if index >= slots.len() {
		return Err("No such key.".into());
	}
	let remaining: Vec<(usize, &KeySlot)> = slots
		.iter()
		.enumerate()
		.filter(|(i, _)| *i != index && !dropped.contains(i))
		.collect();
	let cancel = AtomicBool::new(false);
	if remaining.is_empty() {
		match roaming_from_keys(slots, pin, &cancel) {
			Ok(roaming) => verify(Some(&roaming))?,
			Err(Failure::Canceled) => return Err("Canceled; nothing changed.".into()),
			Err(_) if confirmed => {}
			Err(_) => return Err(CONFIRM_PASSWORD.into()),
		}
		let (_, salt) = fresh_secret();
		let key = derive(&salt, None)?;
		return Ok(KeysOutcome::Rekeyed {
			key: std::sync::Arc::new(key),
			salt,
			slots: Vec::new(),
		});
	}
	let (roaming, salt) = fresh_secret();
	let mut new_slots = Vec::with_capacity(remaining.len());
	for (position, slot) in remaining {
		info(&format!("Touch key {} to keep it enrolled.", position + 1));
		match fido::reenroll_owner(slot, &roaming, pin.clone(), &cancel, |prompt| {
			info(prompt_text(prompt))
		}) {
			Ok((new_slot, previous)) => {
				// The first key that answers settles the password before
				// any other key is asked.
				if new_slots.is_empty() {
					verify(Some(&previous))?;
				}
				new_slots.push(new_slot);
			}
			Err(Failure::Canceled) => return Err("Canceled; nothing changed.".into()),
			Err(failure) => {
				return Err(format!(
					"Key {} did not answer ({failure}). Plug it in and try again, or remove it too.",
					position + 1
				));
			}
		}
	}
	let key = derive(&salt, Some(&roaming))?;
	Ok(KeysOutcome::Rekeyed {
		key: std::sync::Arc::new(key),
		salt,
		slots: new_slots,
	})
}

/// A rekey this device committed locally and has not yet uploaded: the
/// remote object it opened, and the successor it wrote. Kept beside the
/// vault until the upload lands, so a restart or a failed upload does not
/// leave the remote a predecessor forever.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RekeyMarker {
	/// BLAKE3 of the remote object this session opened before the rekey;
	/// `None` when the bucket held nothing.
	pub predecessor: Option<blake3::Hash>,
	pub salt: [u8; SALT_SIZE],
	pub revision: u64,
	/// The salts the vault had before this change and any earlier one still
	/// pending. A bucket copy under one of them is this vault from before,
	/// and may be caught up; under any other salt it is another vault, never
	/// written over (ADR 0088). A marker from before ADR 0088 has none.
	pub earlier_salts: Vec<[u8; SALT_SIZE]>,
	/// Exact copies authenticated and included in an explicit merge.
	pub merge_inputs: Vec<libkeptino::sync::Digest>,
	/// Salts whose copies under other protection require an exact digest.
	pub merge_salts: Vec<[u8; SALT_SIZE]>,
}

pub(super) fn marker_path(dir: &std::path::Path, db_name: &str) -> PathBuf {
	dir.join(format!("{db_name}.keptino.rekey"))
}

impl RekeyMarker {
	pub fn read(db_name: &str) -> Option<Self> {
		Self::read_in(&base_path(), db_name)
	}

	pub(super) fn read_in(dir: &std::path::Path, db_name: &str) -> Option<Self> {
		Self::read_checked(dir, db_name).ok().flatten()
	}

	pub(super) fn read_checked(
		dir: &std::path::Path,
		db_name: &str,
	) -> std::io::Result<Option<Self>> {
		let bytes = match super::persistence::merge_evidence::read_small(&marker_path(dir, db_name))
		{
			Ok(bytes) => bytes,
			Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
			Err(err) => return Err(err),
		};
		std::str::from_utf8(&bytes)
			.ok()
			.and_then(Self::parse)
			.map(Some)
			.ok_or_else(|| {
				std::io::Error::new(std::io::ErrorKind::InvalidData, "Invalid rekey marker.")
			})
	}

	pub(super) fn parse(text: &str) -> Option<Self> {
		let mut lines = text.lines();
		let predecessor = match lines.next()? {
			"none" => None,
			hex => Some(blake3::Hash::from_hex(hex).ok()?),
		};
		let salt = hex::decode(lines.next()?).ok()?.try_into().ok()?;
		let revision = lines.next()?.parse().ok()?;
		let earlier_salts = lines
			.next()
			.unwrap_or_default()
			.split_whitespace()
			.map(|hex| hex::decode(hex).ok()?.try_into().ok())
			.collect::<Option<Vec<_>>>()?;
		fn list(line: &str) -> Option<Vec<[u8; 32]>> {
			let values = line
				.split_whitespace()
				.map(|hex| hex::decode(hex).ok()?.try_into().ok())
				.collect::<Option<Vec<_>>>()?;
			(!values.is_empty()).then_some(values)
		}
		let (merge_inputs, merge_salts) = match (lines.next(), lines.next()) {
			(None, None) => (Vec::new(), Vec::new()),
			(Some(digests), Some(salts)) if lines.next().is_none() => {
				(list(digests)?, list(salts)?)
			}
			_ => return None,
		};
		Some(Self {
			predecessor,
			salt,
			revision,
			earlier_salts,
			merge_inputs,
			merge_salts,
		})
	}

	#[cfg(test)]
	pub fn write(&self, db_name: &str) -> std::io::Result<()> {
		self.write_in(&base_path(), db_name)
	}

	pub(super) fn write_in(&self, dir: &std::path::Path, db_name: &str) -> std::io::Result<()> {
		let predecessor = self
			.predecessor
			.map(|hash| hash.to_hex().to_string())
			.unwrap_or_else(|| "none".into());
		let earlier: Vec<String> = self.earlier_salts.iter().map(hex::encode).collect();
		let text = format!(
			"{predecessor}\n{}\n{}\n{}\n",
			hex::encode(self.salt),
			self.revision,
			earlier.join(" ")
		);
		#[cfg(test)]
		let text = {
			let mut text = text;
			if !self.merge_inputs.is_empty() || !self.merge_salts.is_empty() {
				for values in [&self.merge_inputs, &self.merge_salts] {
					let encoded: Vec<_> = values.iter().map(hex::encode).collect();
					text.push_str(&encoded.join(" "));
					text.push('\n');
				}
			}
			text
		};
		let path = marker_path(dir, db_name);
		let temp = dir.join(format!(".{db_name}.keptino.rekey"));
		{
			use std::io::Write;
			use std::os::unix::fs::OpenOptionsExt;
			// Owner-only from creation, like every file beside the vault.
			let mut file = fs::OpenOptions::new()
				.write(true)
				.create(true)
				.truncate(true)
				.mode(0o600)
				.open(&temp)?;
			file.write_all(text.as_bytes())?;
			file.sync_all()?;
		}
		fs::rename(temp, path)
	}

	pub fn remove(db_name: &str) {
		Self::remove_in(&base_path(), db_name);
	}

	pub(super) fn remove_in(dir: &std::path::Path, db_name: &str) {
		if fs::remove_file(marker_path(dir, db_name)).is_ok() {
			info("Rekey finished; the bucket holds the new copy.");
		}
	}

	/// Whether `local` is the successor this marker committed. Which
	/// buckets may then be written over is each bucket's own question: one
	/// holding exactly the predecessor, or what this device last verified
	/// there, is behind (ADR 0087, ADR 0088).
	pub fn covers(&self, local: &libkeptino::format::Envelope) -> bool {
		local.salt == self.salt
			&& local
				.revision
				.is_some_and(|revision| revision >= self.revision)
	}
}

/// Keeps a stale marker from granting anything: if the local copy is not
/// the successor the marker names, the marker is dropped with a warning.
pub fn reconcile_marker(
	db_name: &str,
	local: Option<&libkeptino::format::Envelope>,
) -> Option<RekeyMarker> {
	reconcile_marker_in(&base_path(), db_name, local)
}

pub(super) fn reconcile_marker_in(
	dir: &std::path::Path,
	db_name: &str,
	local: Option<&libkeptino::format::Envelope>,
) -> Option<RekeyMarker> {
	let local = local?;
	let marker = RekeyMarker::read_in(dir, db_name)?;
	if !marker.merge_inputs.is_empty() || !marker.merge_salts.is_empty() {
		return None;
	}
	match marker.covers(local) {
		true => Some(marker),
		_ => {
			warn("A rekey marker named a vault that is not here; ignoring it.");
			RekeyMarker::remove_in(dir, db_name);
			None
		}
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::fido::test_support::{SimKey, with_keys};
	use libkeptino::vault::KeyStore;

	/// A test derivation: the key is a hash of salt and roaming secret, so a
	/// rekey is visible and cheap.
	fn test_derive(
		salt: &[u8; SALT_SIZE],
		roaming: Option<&[u8; ROAMING_SIZE]>,
	) -> Result<crate::storage::SecretMemory, String> {
		let mut bytes = [0u8; 32];
		bytes.copy_from_slice(
			blake3::hash(
				&[
					salt.as_slice(),
					roaming.map(|r| r.as_slice()).unwrap_or(&[]),
				]
				.concat(),
			)
			.as_bytes(),
		);
		crate::storage::SecretMemory::from_bytes(&bytes).map_err(|_| "no secret memory".to_string())
	}

	/// A password check that accepts, as for the right password.
	fn accept(_: Option<&[u8; ROAMING_SIZE]>) -> Result<(), String> {
		Ok(())
	}

	/// A password check that refuses, as for a typo.
	fn refuse(_: Option<&[u8; ROAMING_SIZE]>) -> Result<(), String> {
		Err("wrong password".into())
	}

	fn key(seed: u8, pin: Option<&'static str>) -> SimKey {
		SimKey {
			seed: [seed; 32],
			pin,
			silent_reads: 0,
		}
	}

	#[test]
	fn protect_add_and_remove_rekey_as_the_decision_says() {
		let pin = || Some(Zeroizing::new("1234".to_string()));
		let protected = with_keys(vec![key(1, Some("1234"))], || {
			protect(&test_derive, &accept, pin(), false)
		})
		.unwrap();
		let KeysOutcome::Rekeyed {
			salt: first_salt,
			slots,
			..
		} = protected
		else {
			panic!("protect rekeys");
		};
		assert_eq!(slots.len(), 1);
		assert_eq!(slots[0].uv_mode, UvMode::Verified);

		// Add a touch-only backup key: the first key releases the secret, the
		// backup wraps it; no rekey.
		let added = with_keys(vec![key(1, Some("1234")), key(2, None)], || {
			add_key(&slots, pin(), true)
		})
		.unwrap();
		let KeysOutcome::Added(backup) = added else {
			panic!("add does not rekey");
		};
		assert_eq!(backup.uv_mode, UvMode::TouchOnly);
		let both = vec![slots[0].clone(), backup];
		let four = [both.clone(), both.clone()].concat();
		assert!(matches!(
			with_keys(vec![key(1, Some("1234"))], || add_key(&four, pin(), true)),
			Err(ref e) if e.contains("at most")
		));

		// Remove the first key with the backup present: a new salt, one new
		// slot wrapping a new secret, touch-only as before.
		let removed = with_keys(vec![key(2, None)], || {
			remove_key(&test_derive, &accept, &both, 0, &[], None, false)
		})
		.unwrap();
		let KeysOutcome::Rekeyed {
			salt, slots: left, ..
		} = removed
		else {
			panic!("remove rekeys");
		};
		assert_ne!(salt, first_salt);
		assert_eq!(left.len(), 1);
		assert_eq!(left[0].uv_mode, UvMode::TouchOnly);
		assert_ne!(
			left[0].cred_id, both[1].cred_id,
			"a new credential, not the old slot"
		);

		// The backup is not in hand: the removal names it and changes nothing.
		let Err(err) = with_keys(vec![key(1, Some("1234"))], || {
			remove_key(&test_derive, &accept, &both, 0, &[], pin(), false)
		}) else {
			panic!("a missing key must stop the removal");
		};
		assert!(err.starts_with("Key 2 did not answer"), "{err}");
		// Dropping it too turns protection off: no slots, a plain key.
		let off = with_keys(vec![key(1, Some("1234"))], || {
			remove_key(&test_derive, &accept, &both, 0, &[1], pin(), false)
		})
		.unwrap();
		assert!(matches!(off, KeysOutcome::Rekeyed { slots, .. } if slots.is_empty()));
		// Removing the last key of a one-key vault with no key in hand: the
		// password cannot be checked, so it must be typed twice first.
		let unchecked = with_keys(vec![], || {
			remove_key(&test_derive, &accept, &slots, 0, &[], None, false)
		});
		assert!(matches!(unchecked, Err(ref e) if e == CONFIRM_PASSWORD));
		let off = with_keys(vec![], || {
			remove_key(&test_derive, &accept, &slots, 0, &[], None, true)
		})
		.unwrap();
		assert!(matches!(off, KeysOutcome::Rekeyed { slots, .. } if slots.is_empty()));
		assert!(remove_key(&test_derive, &accept, &slots, 5, &[], None, true).is_err());
		// Nothing to enroll with.
		assert!(with_keys(vec![], || protect(&test_derive, &accept, None, false)).is_err());
	}

	#[test]
	fn a_strength_change_keeps_the_slots_and_checks_the_password() {
		let derive_at = |salt: &[u8; SALT_SIZE],
		                 roaming: Option<&[u8; ROAMING_SIZE]>,
		                 _: KdfParams| test_derive(salt, roaming);
		// Without slots: no key is asked; the password is checked alone.
		let seen = std::cell::Cell::new(None);
		let noting = |roaming: Option<&[u8; ROAMING_SIZE]>| {
			seen.set(Some(roaming.is_some()));
			Ok(())
		};
		let KeysOutcome::Restrengthened { cost, .. } = with_keys(vec![], || {
			change_strength(&derive_at, &noting, &[], None, KdfParams::STRONG)
		})
		.unwrap() else {
			panic!("a strength change");
		};
		assert_eq!(cost, KdfParams::STRONG);
		assert_eq!(seen.get(), Some(false));
		assert_eq!(
			change_strength(&derive_at, &refuse, &[], None, KdfParams::STRONG).err(),
			Some("wrong password".to_string())
		);
		// With slots: a key releases the secret the check uses.
		let KeysOutcome::Rekeyed { slots, .. } = with_keys(vec![key(2, None)], || {
			protect(&test_derive, &accept, None, true)
		})
		.unwrap() else {
			panic!("protect rekeys");
		};
		let changed = with_keys(vec![key(2, None)], || {
			change_strength(&derive_at, &noting, &slots, None, KdfParams::RELEASE)
		});
		assert!(matches!(changed, Ok(KeysOutcome::Restrengthened { .. })));
		assert_eq!(seen.get(), Some(true));
		// No key in hand: nothing changes.
		assert!(
			with_keys(vec![], || {
				change_strength(&derive_at, &accept, &slots, None, KdfParams::RELEASE)
			})
			.is_err()
		);
	}

	#[test]
	fn a_password_change_checks_the_old_one_and_keeps_the_slots() {
		// The new key comes from the new password at the vault's cost.
		let derived = std::cell::RefCell::new(Vec::new());
		let derive_new =
			|salt: &[u8; SALT_SIZE], roaming: Option<&[u8; ROAMING_SIZE]>, cost: KdfParams| {
				derived.borrow_mut().push((*salt, roaming.is_some(), cost));
				test_derive(salt, roaming)
			};
		let KeysOutcome::Repassworded { salt, .. } = with_keys(vec![], || {
			change_password(&derive_new, &accept, &[], None, KdfParams::DEBUG)
		})
		.unwrap() else {
			panic!("a password change");
		};
		assert_eq!(*derived.borrow(), vec![(salt, false, KdfParams::DEBUG)]);
		// A wrong current password changes nothing and derives nothing.
		derived.borrow_mut().clear();
		assert_eq!(
			change_password(&derive_new, &refuse, &[], None, KdfParams::DEBUG).err(),
			Some("wrong password".to_string())
		);
		assert!(derived.borrow().is_empty());
		// With slots: a key must answer, and its secret goes into the check
		// and the new key; the slots stay.
		let KeysOutcome::Rekeyed { slots, .. } = with_keys(vec![key(2, None)], || {
			protect(&test_derive, &accept, None, true)
		})
		.unwrap() else {
			panic!("protect rekeys");
		};
		let seen = std::cell::Cell::new(None);
		let noting = |roaming: Option<&[u8; ROAMING_SIZE]>| {
			seen.set(Some(roaming.is_some()));
			Ok(())
		};
		let changed = with_keys(vec![key(2, None)], || {
			change_password(&derive_new, &noting, &slots, None, KdfParams::DEBUG)
		});
		assert!(matches!(changed, Ok(KeysOutcome::Repassworded { .. })));
		assert_eq!(seen.get(), Some(true));
		assert!(
			derived.borrow().last().unwrap().1,
			"the roaming secret goes in"
		);
		// No key in hand: nothing changes.
		assert!(
			with_keys(vec![], || {
				change_password(&derive_new, &accept, &slots, None, KdfParams::DEBUG)
			})
			.is_err()
		);
	}

	#[test]
	fn a_wrong_password_stops_every_rekey_and_changes_nothing() {
		let pin = || Some(Zeroizing::new("1234".to_string()));
		// Protect checks before any key is asked: no key in hand, yet the
		// password is what fails.
		assert_eq!(
			with_keys(vec![], || protect(&test_derive, &refuse, pin(), false)).err(),
			Some("wrong password".to_string())
		);
		let KeysOutcome::Rekeyed { slots, .. } = with_keys(vec![key(1, Some("1234"))], || {
			protect(&test_derive, &accept, pin(), false)
		})
		.unwrap() else {
			panic!("protect rekeys");
		};
		let KeysOutcome::Added(backup) =
			with_keys(vec![key(1, Some("1234")), key(2, None)], || {
				add_key(&slots, pin(), true)
			})
			.unwrap()
		else {
			panic!("add does not rekey");
		};
		let both = vec![slots[0].clone(), backup];
		// Removing a key checks with the secret the kept key releases.
		let seen = std::cell::Cell::new(false);
		let checking = |roaming: Option<&[u8; ROAMING_SIZE]>| {
			seen.set(roaming.is_some());
			Err("wrong password".to_string())
		};
		assert_eq!(
			with_keys(vec![key(2, None)], || {
				remove_key(&test_derive, &checking, &both, 0, &[], None, false)
			})
			.err(),
			Some("wrong password".to_string())
		);
		assert!(seen.get(), "the old roaming secret reached the check");
		// Removing the last key with a key in hand checks too, even when
		// the user had confirmed the password by typing it twice.
		assert_eq!(
			with_keys(vec![key(1, Some("1234"))], || {
				remove_key(&test_derive, &refuse, &slots, 0, &[], pin(), true)
			})
			.err(),
			Some("wrong password".to_string())
		);
	}

	#[test]
	fn the_marker_round_trips_and_covers_only_its_own_successor() {
		let db_name = format!("marker-test-{}", std::process::id());
		let marker = RekeyMarker {
			predecessor: Some(blake3::hash(b"old copy")),
			salt: [7u8; SALT_SIZE],
			revision: 12,
			earlier_salts: vec![[6u8; SALT_SIZE], [5u8; SALT_SIZE]],
			merge_inputs: Vec::new(),
			merge_salts: Vec::new(),
		};
		marker.write(&db_name).unwrap();
		assert_eq!(RekeyMarker::read(&db_name), Some(marker.clone()));
		// A marker from before ADR 0088 has three lines and no earlier salts;
		// a fourth line that does not read makes the marker unreadable.
		let path = marker_path(&base_path(), &db_name);
		let text = fs::read_to_string(&path).unwrap();
		let three: String = text
			.lines()
			.take(3)
			.map(|line| format!("{line}\n"))
			.collect();
		fs::write(&path, &three).unwrap();
		assert_eq!(
			RekeyMarker::read(&db_name),
			Some(RekeyMarker {
				earlier_salts: Vec::new(),
				..marker.clone()
			})
		);
		fs::write(&path, format!("{three}zz\n")).unwrap();
		assert_eq!(RekeyMarker::read(&db_name), None);
		marker.write(&db_name).unwrap();
		let mut local = test_envelope([7u8; SALT_SIZE], Some(12));
		assert!(marker.covers(&local));
		local.revision = Some(13);
		assert!(marker.covers(&local), "a later save still covers");
		local.salt = [8u8; SALT_SIZE];
		assert!(!marker.covers(&local));
		// A restored older generation under the successor salt grants nothing.
		let older = test_envelope([7u8; SALT_SIZE], Some(11));
		assert!(!marker.covers(&older));
		// Reconcile keeps a marker while its successor is here, whatever
		// the buckets hold: each bucket is judged on its own (ADR 0088).
		assert_eq!(
			reconcile_marker(&db_name, Some(&test_envelope([7u8; SALT_SIZE], Some(13)))),
			Some(marker.clone())
		);
		// And drops one whose successor is gone.
		assert!(
			reconcile_marker(&db_name, Some(&test_envelope([9u8; SALT_SIZE], Some(1)))).is_none()
		);
		assert!(RekeyMarker::read(&db_name).is_none());
		marker.write(&db_name).unwrap();
		assert!(reconcile_marker(&db_name, None).is_none());
		assert_eq!(RekeyMarker::read(&db_name), Some(marker.clone()));
		// The empty-bucket predecessor.
		let first = RekeyMarker {
			predecessor: None,
			salt: [1u8; SALT_SIZE],
			revision: 1,
			earlier_salts: Vec::new(),
			merge_inputs: Vec::new(),
			merge_salts: Vec::new(),
		};
		first.write(&db_name).unwrap();
		assert_eq!(RekeyMarker::read(&db_name), Some(first.clone()));
		assert_eq!(
			reconcile_marker(&db_name, Some(&test_envelope([1u8; SALT_SIZE], Some(1)))),
			Some(first)
		);
		RekeyMarker::remove(&db_name);
	}

	#[test]
	fn merge_evidence_requires_both_marker_lines() {
		let name = format!("merge-marker-{}", std::process::id());
		let marker = RekeyMarker {
			predecessor: None,
			salt: [7; 32],
			revision: 12,
			earlier_salts: Vec::new(),
			merge_inputs: vec![[11; 32], [12; 32]],
			merge_salts: vec![[7; 32], [9; 32]],
		};
		marker.write(&name).unwrap();
		assert_eq!(RekeyMarker::read(&name), Some(marker));
		let path = marker_path(&base_path(), &name);
		let text = fs::read_to_string(&path).unwrap();
		let lines: Vec<_> = text.lines().collect();
		for bad in [
			lines[..5].join("\n"),
			format!("{}\nbad\n", lines[..5].join("\n")),
			format!("{}\nbad\n{}\n", lines[..4].join("\n"), lines[5]),
		] {
			fs::write(&path, bad).unwrap();
			assert_eq!(RekeyMarker::read(&name), None);
		}
		RekeyMarker::remove(&name);
	}

	fn test_envelope(salt: [u8; SALT_SIZE], revision: Option<u64>) -> libkeptino::format::Envelope {
		libkeptino::format::Envelope {
			modified: 1,
			revision,
			kdf: libkeptino::format::KdfParams::DEBUG,
			nonce: [0; 24],
			salt,
			ciphertext: Vec::new(),
			mirror: Vec::new(),
			aad: Vec::new(),
			slots: Vec::new(),
		}
	}
}
