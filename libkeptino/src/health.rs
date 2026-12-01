//! An offline report on the passwords in a vault: reused, weak, stale and
//! empty, and Bitcoin wallet backups that are not well formed (ADR 0054).
//! Only a login has a password to judge: notes, checklists and entries of
//! an unknown kind are counted and never opened (ADR 0074).
//! The report names entries and gives figures; nothing from a secret
//! field is in it. Reuse is decided on keyed hashes under a key drawn for the
//! one report, and each password is opened, hashed and wiped before the next
//! is read, so no two plaintexts are in memory together.

use crate::bitcoin::{self, DescriptorError, PhraseError};
use crate::vault::{Database, EntryKind, KeyStore, PasswordEntry};
use std::collections::BTreeMap;
use std::fmt;
use zeroize::Zeroizing;

/// A password estimated below this many bits is weak.
pub const WEAK_BITS: u32 = 50;
/// An entry last edited longer ago than this is stale.
pub const STALE_AFTER_SECONDS: u64 = 365 * 24 * 60 * 60;

/// An entry whose password is estimated below `WEAK_BITS`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Weak {
	pub name: String,
	/// The estimate, a ceiling: what a random draw of that shape would have.
	pub bits: u32,
}

/// An entry last edited more than `STALE_AFTER_SECONDS` before the report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stale {
	pub name: String,
	/// Seconds since the Unix epoch; any edit advances it.
	pub last_edited: i64,
}

/// What is wrong with a Bitcoin entry. A word is named by position only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BitcoinProblem {
	Phrase(PhraseError),
	Descriptor(DescriptorError),
	/// The descriptor carries a private key; the recovery phrase field is
	/// the place for the secret, and the descriptor is copied into wallets.
	PrivateKey,
	Fingerprint,
	DerivationPath,
}

impl fmt::Display for BitcoinProblem {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		match self {
			Self::Phrase(PhraseError::Length(n)) => {
				write!(f, "recovery phrase has {n} words, not 12, 15, 18, 21 or 24")
			}
			Self::Phrase(PhraseError::UnknownWord(n)) => {
				write!(f, "recovery phrase word {n} is not a BIP39 English word")
			}
			Self::Phrase(PhraseError::Checksum) => {
				f.write_str("recovery phrase fails its BIP39 checksum")
			}
			Self::Descriptor(DescriptorError::MissingChecksum) => {
				f.write_str("descriptor has no checksum")
			}
			Self::Descriptor(DescriptorError::Character) => {
				f.write_str("descriptor has a character no descriptor uses")
			}
			Self::Descriptor(DescriptorError::Checksum) => {
				f.write_str("descriptor fails its checksum")
			}
			Self::PrivateKey => f.write_str("descriptor carries a private key"),
			Self::Fingerprint => f.write_str("fingerprint is not eight hex digits"),
			Self::DerivationPath => f.write_str("derivation path is malformed"),
		}
	}
}

/// A Bitcoin entry with a problem.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BitcoinIssue {
	pub name: String,
	pub problem: BitcoinProblem,
}

/// The health of one vault at one moment. Names and numbers only.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Report {
	pub entries: usize,
	/// Groups of two or more entries sharing one password, by name.
	pub reused: Vec<Vec<String>>,
	pub weak: Vec<Weak>,
	pub stale: Vec<Stale>,
	/// Logins with no password; Bitcoin entries with neither a recovery
	/// phrase nor a descriptor.
	pub empty: Vec<String>,
	/// Bitcoin entries that are not well formed, by name, then problem.
	pub bitcoin: Vec<BitcoinIssue>,
}

impl Report {
	/// Whether every list is empty.
	pub fn is_clean(&self) -> bool {
		self.reused.is_empty()
			&& self.weak.is_empty()
			&& self.stale.is_empty()
			&& self.empty.is_empty()
			&& self.bitcoin.is_empty()
	}
}

/// The estimated bits of a password: its length times the base-2 log of the
/// alphabet it draws from, the alphabet being the sum of the classes present.
/// A word or a date scores higher than it deserves; the figure is a ceiling.
pub fn estimate_bits(password: &str) -> u32 {
	if password.is_empty() {
		return 0;
	}
	let (mut lower, mut upper, mut digit, mut other) = (false, false, false, false);
	for c in password.chars() {
		if c.is_ascii_lowercase() {
			lower = true;
		} else if c.is_ascii_uppercase() {
			upper = true;
		} else if c.is_ascii_digit() {
			digit = true;
		} else {
			other = true;
		}
	}
	let alphabet = [(lower, 26u32), (upper, 26), (digit, 10), (other, 33)]
		.iter()
		.filter(|(on, _)| *on)
		.map(|(_, size)| size)
		.sum::<u32>();
	(password.chars().count() as f64 * f64::from(alphabet).log2()).floor() as u32
}

/// The problems of one Bitcoin entry, each secret opened and wiped in turn.
/// Empty fields are not problems: a backup may hold only some of them.
fn bitcoin_problems<K: KeyStore>(entry: &PasswordEntry<K>) -> Vec<BitcoinProblem> {
	let mut problems = Vec::new();
	{
		let phrase = entry.get_password();
		if !phrase.trim().is_empty()
			&& let Err(err) = bitcoin::check_phrase(&phrase)
		{
			problems.push(BitcoinProblem::Phrase(err));
		}
	}
	{
		let descriptor = entry.get_descriptor();
		if !descriptor.trim().is_empty() {
			if let Err(err) = bitcoin::check_descriptor(&descriptor) {
				problems.push(BitcoinProblem::Descriptor(err));
			}
			if bitcoin::descriptor_has_private_key(&descriptor) {
				problems.push(BitcoinProblem::PrivateKey);
			}
		}
	}
	let fingerprint = entry.get_fingerprint();
	if !fingerprint.is_empty() && !bitcoin::check_fingerprint(fingerprint) {
		problems.push(BitcoinProblem::Fingerprint);
	}
	let path = entry.get_derivation_path();
	if !path.is_empty() && !bitcoin::check_derivation_path(path) {
		problems.push(BitcoinProblem::DerivationPath);
	}
	problems
}

/// Builds the report for `db` as of `now`, seconds since the Unix epoch.
pub fn report<K: KeyStore>(db: &Database<K>, now: u64) -> Report {
	let mut key = Zeroizing::new([0u8; 32]);
	getrandom::fill(&mut *key).expect("Report key generation failed");
	let mut by_hash: BTreeMap<[u8; 32], Vec<String>> = BTreeMap::new();
	let mut out = Report::default();
	for name in db.names() {
		let Some(kind) = db.entry_kind(&name) else {
			continue;
		};
		out.entries += 1;
		if !kind.has_password() && kind != EntryKind::Bitcoin {
			continue;
		}
		let Some(entry) = db.get_password_entry_by_name(&name) else {
			continue;
		};
		if kind == EntryKind::Bitcoin {
			// Neither weak nor stale applies to a recovery phrase.
			let has_phrase = {
				let phrase = entry.get_password();
				if !phrase.is_empty() {
					let digest = blake3::keyed_hash(&key, phrase.as_bytes());
					by_hash
						.entry(*digest.as_bytes())
						.or_default()
						.push(name.clone());
				}
				!phrase.is_empty()
			};
			if !has_phrase && entry.get_descriptor().is_empty() {
				out.empty.push(name.clone());
			}
			for problem in bitcoin_problems(&entry) {
				out.bitcoin.push(BitcoinIssue {
					name: name.clone(),
					problem,
				});
			}
			continue;
		}
		let has_password = {
			let password = entry.get_password();
			if password.is_empty() {
				out.empty.push(name.clone());
			} else {
				let bits = estimate_bits(&password);
				if bits < WEAK_BITS {
					out.weak.push(Weak {
						name: name.clone(),
						bits,
					});
				}
				let digest = blake3::keyed_hash(&key, password.as_bytes());
				by_hash
					.entry(*digest.as_bytes())
					.or_default()
					.push(name.clone());
			}
			// `password` is wiped here, before the next entry is opened.
			!password.is_empty()
		};
		// An entry without a password is only empty, however old it is.
		if has_password
			&& let Some(last_edited) = entry.modified()
			&& u64::try_from(last_edited).is_ok_and(|edited| edited + STALE_AFTER_SECONDS < now)
		{
			out.stale.push(Stale { name, last_edited });
		}
	}
	out.reused = by_hash
		.into_values()
		.filter(|names| names.len() > 1)
		.collect();
	// One order: weakest first, oldest first, otherwise by name. Names come
	// from `names()` already sorted, so `empty` and each group are in order.
	out.reused.sort();
	out.weak
		.sort_by(|a, b| (a.bits, &a.name).cmp(&(b.bits, &b.name)));
	out.stale
		.sort_by(|a, b| (a.last_edited, &a.name).cmp(&(b.last_edited, &b.name)));
	out
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::format::FieldAtlas;
	use crate::format::field;
	use crate::vault::{PasswordEntry, tests::HeapKey};

	fn entry(name: &str, password: &str, modified: u64) -> PasswordEntry<HeapKey> {
		let mut fields = FieldAtlas::default();
		fields.set(field::NAME, name.as_bytes());
		if !password.is_empty() {
			fields.set(field::PASSWORD, password.as_bytes());
		}
		fields.set(field::CREATED_TS, modified.to_string().as_bytes());
		fields.set(field::MODIFIED_TS, modified.to_string().as_bytes());
		PasswordEntry::from(fields)
	}

	const NOW: u64 = 2_000_000_000;
	const DAY: u64 = 24 * 60 * 60;

	#[test]
	fn the_estimate_follows_the_classes_present() {
		assert_eq!(estimate_bits(""), 0);
		assert_eq!(estimate_bits("123456"), 19);
		assert_eq!(estimate_bits("password"), 37);
		assert_eq!(estimate_bits("Passw0rd!"), 59);
		assert_eq!(estimate_bits("Aa1!Aa1!Aa1!Aa1!Aa1!Aa1!"), 157);
		assert_eq!(estimate_bits("ñandú"), 29);
	}

	#[test]
	fn the_report_names_reused_weak_stale_and_empty_entries_without_secrets() {
		let db = Database::new(
			HeapKey::from_bytes(&[5; 32]).unwrap(),
			"example",
			&[1; crate::crypto::SALT_SIZE],
		);
		assert_eq!(report(&db, NOW), Report::default());
		assert!(report(&db, NOW).is_clean());

		let strong = crate::generator::password(24);
		db.set_password_entry(entry("bank", "correct-horse-battery", NOW - DAY));
		db.set_password_entry(entry("shop", "correct-horse-battery", NOW - 400 * DAY));
		db.set_password_entry(entry("mail", &strong, NOW - 10 * DAY));
		db.set_password_entry(entry("pin", "123456", NOW - DAY));
		db.set_password_entry(entry("blank", "", NOW - DAY));
		let got = report(&db, NOW);
		assert_eq!(got.entries, 5);
		assert_eq!(
			got.reused,
			vec![vec!["bank".to_string(), "shop".to_string()]]
		);
		assert_eq!(
			got.weak,
			vec![Weak {
				name: "pin".into(),
				bits: 19
			}]
		);
		assert_eq!(
			got.stale,
			vec![Stale {
				name: "shop".into(),
				last_edited: (NOW - 400 * DAY) as i64
			}]
		);
		assert_eq!(got.empty, vec!["blank".to_string()]);
		assert!(!got.is_clean());
		let rendered = format!("{got:?}");
		for secret in ["correct-horse-battery", "123456", strong.as_str()] {
			assert!(!rendered.contains(secret));
		}
	}

	#[test]
	fn reuse_is_decided_per_report_and_a_key_never_repeats_across_them() {
		let db = Database::new(
			HeapKey::from_bytes(&[6; 32]).unwrap(),
			"example",
			&[2; crate::crypto::SALT_SIZE],
		);
		db.set_password_entry(entry("a", "same-password-here", NOW));
		db.set_password_entry(entry("b", "same-password-here", NOW));
		db.set_password_entry(entry("c", "other-password-here", NOW));
		let first = report(&db, NOW);
		let second = report(&db, NOW);
		assert_eq!(first.reused, vec![vec!["a".to_string(), "b".to_string()]]);
		assert_eq!(first, second);
		// A stale entry is one edited longer ago than the threshold, to the second.
		let edge = NOW - STALE_AFTER_SECONDS;
		db.set_password_entry(entry("edge", "x-marks-the-spot-123", edge));
		db.set_password_entry(entry("over", "x-marks-the-spot-124", edge - 1));
		let third = report(&db, NOW);
		let names: Vec<&str> = third.stale.iter().map(|s| s.name.as_str()).collect();
		assert_eq!(names, vec!["over"]);
	}

	#[test]
	fn empty_passwords_are_only_empty_and_a_missing_timestamp_is_not_stale() {
		let db = Database::new(
			HeapKey::from_bytes(&[7; 32]).unwrap(),
			"example",
			&[3; crate::crypto::SALT_SIZE],
		);
		db.set_password_entry(entry("one", "", NOW));
		db.set_password_entry(entry("two", "", NOW - 800 * DAY));
		let mut fields = FieldAtlas::default();
		fields.set(field::NAME, b"legacy");
		fields.set(field::PASSWORD, b"no-timestamps-at-all");
		db.set_password_entry(PasswordEntry::from(fields));
		let got = report(&db, NOW);
		assert_eq!(got.entries, 3);
		assert_eq!(got.empty, vec!["one".to_string(), "two".to_string()]);
		assert!(got.reused.is_empty() && got.weak.is_empty() && got.stale.is_empty());
	}

	#[test]
	fn the_lists_come_out_weakest_and_oldest_first() {
		let db = Database::new(
			HeapKey::from_bytes(&[8; 32]).unwrap(),
			"example",
			&[4; crate::crypto::SALT_SIZE],
		);
		db.set_password_entry(entry("b", "abcdefgh", NOW - 500 * DAY));
		db.set_password_entry(entry("a", "abcdefgh", NOW - 400 * DAY));
		db.set_password_entry(entry("c", "1234", NOW - 600 * DAY));
		let got = report(&db, NOW);
		let weak: Vec<(&str, u32)> = got.weak.iter().map(|w| (w.name.as_str(), w.bits)).collect();
		assert_eq!(weak, vec![("c", 13), ("a", 37), ("b", 37)]);
		let stale: Vec<&str> = got.stale.iter().map(|s| s.name.as_str()).collect();
		assert_eq!(stale, vec!["c", "b", "a"]);
		assert_eq!(got.reused, vec![vec!["a".to_string(), "b".to_string()]]);
	}

	#[test]
	fn notes_checklists_and_unknown_kinds_are_counted_and_not_judged() {
		// Each would be weak, stale and reused as a login. The first two
		// carry a password a v0.4.0 build could have typed into them.
		let records: Vec<_> = [
			("wifi", "note"),
			("shopping", "checklist"),
			("passport", "document"),
		]
		.into_iter()
		.map(|(name, kind)| {
			let mut fields = FieldAtlas::default();
			fields.set(field::NAME, name.as_bytes());
			fields.set(field::PASSWORD, b"abc");
			fields.set(field::KIND, kind.as_bytes());
			fields.set(field::MODIFIED_TS, (NOW - 800 * DAY).to_string().as_bytes());
			fields.serialize()
		})
		.collect();
		let data = crate::format::serialize_entries(
			records
				.iter()
				.map(|record| (crate::format::TAG_PASSWORD, &record[..])),
		);
		let db = Database::with_store(
			HeapKey::from_bytes(&[7; crate::crypto::KEY_SIZE]).unwrap(),
			crate::vault::Store::deserialize(&data).unwrap(),
		);
		// An empty note is not an empty password either.
		let mut blank = PasswordEntry::<HeapKey>::new();
		blank.set_name("blank note");
		assert!(blank.set_kind(EntryKind::Note));
		assert!(db.set_password_entry(blank));

		let got = report(&db, NOW);
		assert_eq!(got.entries, 4);
		assert!(got.is_clean(), "{got:?}");
	}

	#[test]
	fn bitcoin_entries_are_checked_as_backups_not_as_passwords() {
		let db = Database::new(
			HeapKey::from_bytes(&[9; 32]).unwrap(),
			"example",
			&[5; crate::crypto::SALT_SIZE],
		);
		let phrase = format!("{}about", "abandon ".repeat(11));
		let mut good = PasswordEntry::<HeapKey>::new();
		good.set_name("good");
		good.set_bitcoin(true);
		good.set_password(&phrase);
		good.set_descriptor("raw(deadbeef)#89f8spxm");
		good.set_fingerprint("73c5da0a");
		good.set_derivation_path("m/84h/0h/0h");
		db.set_password_entry(good);

		let mut broken = PasswordEntry::<HeapKey>::new();
		broken.set_name("broken");
		broken.set_bitcoin(true);
		broken.set_password(&phrase.replace("about", "zebrass"));
		broken.set_descriptor("wpkh(KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn)");
		broken.set_fingerprint("73c5da0");
		broken.set_derivation_path("m/84'/0'/0'/");
		db.set_password_entry(broken);

		let mut watch_only = PasswordEntry::<HeapKey>::new();
		watch_only.set_name("watch only");
		watch_only.set_bitcoin(true);
		watch_only.set_descriptor("raw(deadbeef)#89f8spxm");
		db.set_password_entry(watch_only);

		let mut blank = PasswordEntry::<HeapKey>::new();
		blank.set_name("blank backup");
		blank.set_bitcoin(true);
		db.set_password_entry(blank);

		// An old entry with a 12-word phrase would be stale and, as a login, weak.
		let mut fields = FieldAtlas::default();
		fields.set(field::NAME, b"old");
		fields.set(field::PASSWORD, b"zoo zoo zoo");
		fields.set(field::KIND, b"bitcoin");
		fields.set(field::MODIFIED_TS, (NOW - 800 * DAY).to_string().as_bytes());
		db.set_password_entry(PasswordEntry::from(fields));

		let got = report(&db, NOW);
		assert_eq!(got.entries, 5);
		assert!(got.weak.is_empty() && got.stale.is_empty() && got.reused.is_empty());
		assert_eq!(got.empty, vec!["blank backup".to_string()]);
		let issues: Vec<(&str, BitcoinProblem)> = got
			.bitcoin
			.iter()
			.map(|i| (i.name.as_str(), i.problem))
			.collect();
		assert_eq!(
			issues,
			vec![
				(
					"broken",
					BitcoinProblem::Phrase(PhraseError::UnknownWord(12))
				),
				(
					"broken",
					BitcoinProblem::Descriptor(DescriptorError::MissingChecksum)
				),
				("broken", BitcoinProblem::PrivateKey),
				("broken", BitcoinProblem::Fingerprint),
				("broken", BitcoinProblem::DerivationPath),
				("old", BitcoinProblem::Phrase(PhraseError::Length(3))),
			]
		);
		assert!(!got.is_clean());
		let rendered = format!("{got:?}");
		let lines: Vec<String> = got.bitcoin.iter().map(|i| i.problem.to_string()).collect();
		for text in [rendered, lines.join("\n")] {
			for secret in ["abandon", "zebrass", "zoo", "KwDiBf89", "deadbeef"] {
				assert!(!text.contains(secret), "{secret}");
			}
		}

		// The same recovery phrase twice is reuse, as for any password.
		let mut twin = PasswordEntry::<HeapKey>::new();
		twin.set_name("twin");
		twin.set_bitcoin(true);
		twin.set_password(&phrase);
		db.set_password_entry(twin);
		assert_eq!(
			report(&db, NOW).reused,
			vec![vec!["good".to_string(), "twin".to_string()]]
		);
	}
}
