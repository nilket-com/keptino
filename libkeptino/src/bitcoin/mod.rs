//! Checks for Bitcoin wallet backups kept as entries (ADR 0054): BIP39
//! recovery phrases, BIP380 output descriptors, fingerprints and derivation
//! paths, and makes new recovery phrases (ADR 0067). Nothing in this file
//! derives a key, and nothing touches the network. A check says whether a
//! backup is well formed, not whether it belongs to the user's wallet. The
//! [`derive`] submodule derives what a backup stands for (ADR 0069), and
//! is the only place that handles a seed or a private key.
//!
//! A Bitcoin entry is a password entry whose kind is `bitcoin`. Its recovery
//! phrase is the password field, its BIP39 passphrase the PIN field and its
//! wallet notes the note field, so every head since v0.3.0 seals and keeps
//! them.

use crate::format::field;
use wordlist::WORDS;
use zeroize::Zeroizing;

pub mod derive;
mod wordlist;

/// The value of the kind field that marks a Bitcoin entry.
pub const KIND: &str = "bitcoin";

/// The field holding the recovery phrase.
pub const RECOVERY_PHRASE: u8 = field::PASSWORD;
/// The field holding the BIP39 passphrase.
pub const BIP39_PASSPHRASE: u8 = field::PIN;
/// The field holding the wallet notes.
pub const WALLET_NOTES: u8 = field::NOTE;

/// The recovery phrase lengths BIP39 defines.
pub const PHRASE_LENGTHS: [usize; 5] = [12, 15, 18, 21, 24];

/// The recovery phrase lengths Keptino makes.
pub const GENERATED_LENGTHS: [usize; 2] = [12, 24];

/// The longest word in the English list.
const LONGEST_WORD: usize = 8;

/// Why a recovery phrase is not a valid BIP39 English phrase. A word is
/// named by its position, counting from one, never by its text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PhraseError {
	Length(usize),
	UnknownWord(usize),
	Checksum,
}

/// Why a descriptor fails its BIP380 checksum.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DescriptorError {
	/// No `#` followed by eight checksum characters.
	MissingChecksum,
	/// A character outside the descriptor character set.
	Character,
	Checksum,
}

/// The index of a whole word in the list.
pub fn word_index(word: &str) -> Option<usize> {
	WORDS.binary_search(&word).ok()
}

/// The list words beginning with `prefix`, in order, for a picker.
pub fn words_with_prefix(prefix: &str) -> &'static [&'static str] {
	let start = WORDS.partition_point(|w| *w < prefix);
	let end = start + WORDS[start..].partition_point(|w| w.starts_with(prefix));
	&WORDS[start..end]
}

/// The word that `typed` identifies: a whole word, which settles a
/// three-letter word against its longer neighbors (`act`, `action`), or
/// four letters or more that begin exactly one word.
pub fn identify_word(typed: &str) -> Option<&'static str> {
	if let Some(index) = word_index(typed) {
		return Some(WORDS[index]);
	}
	if typed.len() < 4 {
		return None;
	}
	match words_with_prefix(typed) {
		[word] => Some(word),
		_ => None,
	}
}

/// Checks a BIP39 English recovery phrase: its length, every word, then the
/// checksum. Words are split on any whitespace and compared in lowercase.
pub fn check_phrase(phrase: &str) -> Result<(), PhraseError> {
	let count = phrase.split_whitespace().count();
	if !PHRASE_LENGTHS.contains(&count) {
		return Err(PhraseError::Length(count));
	}
	let mut indexes = Zeroizing::new(Vec::with_capacity(count));
	for (position, word) in phrase.split_whitespace().enumerate() {
		let lower = Zeroizing::new(word.to_ascii_lowercase());
		match word_index(&lower) {
			Some(index) => indexes.push(index as u16),
			None => return Err(PhraseError::UnknownWord(position + 1)),
		}
	}
	// 11 bits a word: the entropy, then one checksum bit per 32 of entropy.
	let checksum_bits = count / 3;
	let entropy_bits = count * 11 - checksum_bits;
	let mut bits = Zeroizing::new(vec![0u8; count * 11]);
	for (i, index) in indexes.iter().enumerate() {
		for bit in 0..11 {
			bits[i * 11 + bit] = ((index >> (10 - bit)) & 1) as u8;
		}
	}
	let mut entropy = Zeroizing::new(vec![0u8; entropy_bits / 8]);
	for (i, bit) in bits[..entropy_bits].iter().enumerate() {
		entropy[i / 8] |= bit << (7 - i % 8);
	}
	let mut digest = Zeroizing::new([0u8; 32]);
	sha256_one_block(&entropy, &mut digest);
	let matches =
		(0..checksum_bits).all(|i| (digest[i / 8] >> (7 - i % 8)) & 1 == bits[entropy_bits + i]);
	if matches {
		Ok(())
	} else {
		Err(PhraseError::Checksum)
	}
}

/// Why no recovery phrase was made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GenerateError {
	/// Only 12 and 24 words are made.
	Length(usize),
	/// The operating system's generator failed.
	Randomness,
}

/// Makes a BIP39 English recovery phrase of 12 or 24 words from the
/// operating system's generator, words separated by single spaces. Fails
/// closed: a generator error returns no phrase.
pub fn generate_phrase(words: usize) -> Result<Zeroizing<String>, GenerateError> {
	if !GENERATED_LENGTHS.contains(&words) {
		return Err(GenerateError::Length(words));
	}
	let mut entropy = Zeroizing::new([0u8; 32]);
	let entropy = &mut entropy[..words * 4 / 3];
	getrandom::fill(entropy).map_err(|_| GenerateError::Randomness)?;
	Ok(phrase_from_entropy(entropy))
}

/// Encodes 16, 20, 24, 28 or 32 bytes of entropy as a phrase: the entropy,
/// then the first bit of its SHA-256 for every 32 bits of entropy, read 11
/// bits to a word.
fn phrase_from_entropy(entropy: &[u8]) -> Zeroizing<String> {
	assert!(
		matches!(entropy.len(), 16 | 20 | 24 | 28 | 32),
		"entropy of a BIP39 length"
	);
	let entropy_bits = entropy.len() * 8;
	let words = (entropy_bits + entropy_bits / 32) / 11;
	let mut digest = Zeroizing::new([0u8; 32]);
	sha256_one_block(entropy, &mut digest);
	// The capacity covers every word at its longest, so no push reallocates
	// and leaves an unwiped copy.
	let mut phrase = Zeroizing::new(String::with_capacity(words * (LONGEST_WORD + 1)));
	let mut index = Zeroizing::new(0usize);
	for word in 0..words {
		*index = 0;
		for i in word * 11..word * 11 + 11 {
			let bit = if i < entropy_bits {
				entropy[i / 8] >> (7 - i % 8)
			} else {
				let i = i - entropy_bits;
				digest[i / 8] >> (7 - i % 8)
			};
			*index = *index << 1 | (bit & 1) as usize;
		}
		if word > 0 {
			phrase.push(' ');
		}
		phrase.push_str(WORDS[*index]);
	}
	phrase
}

/// SHA-256's initial state.
const SHA256_IV: [u32; 8] = [
	0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

/// SHA-256 of at most 55 bytes, which pad into a single block, written into
/// `digest`. The padded block and the state are wiping buffers. The hasher
/// type of `sha2` would keep the whole input in a block buffer it never
/// wipes, and return the digest in an unwiped array.
fn sha256_one_block(data: &[u8], digest: &mut [u8; 32]) {
	assert!(data.len() <= 55, "more than one block");
	let mut block = Zeroizing::new([0u8; 64]);
	block[..data.len()].copy_from_slice(data);
	block[data.len()] = 0x80;
	block[56..].copy_from_slice(&(data.len() as u64 * 8).to_be_bytes());
	let mut state = Zeroizing::new(SHA256_IV);
	sha2::block_api::compress256(&mut state, std::slice::from_ref(&*block));
	for (out, word) in digest.as_chunks_mut::<4>().0.iter_mut().zip(state.iter()) {
		out.copy_from_slice(&word.to_be_bytes());
	}
}

const INPUT_CHARSET: &[u8] =
	b"0123456789()[],'/*abcdefgh@:$%{}IJKLMNOPQRSTUVWXYZ&+-.;<=>?!^_|~ijklmnopqrstuvwxyzABCDEFGH`#\"\\ ";
const CHECKSUM_CHARSET: &[u8] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const GENERATOR: [u64; 5] = [
	0xf5dee51989,
	0xa9fdca3312,
	0x1bab10e32d,
	0x3706b1677a,
	0x644d626ffd,
];

fn polymod(checksum: u64, value: u64) -> u64 {
	let top = checksum >> 35;
	let mut checksum = ((checksum & 0x7_ffff_ffff) << 5) ^ value;
	for (i, generator) in GENERATOR.iter().enumerate() {
		if (top >> i) & 1 == 1 {
			checksum ^= generator;
		}
	}
	checksum
}

/// The BIP380 checksum of a descriptor written without one, or `None` when
/// it holds a character outside the descriptor set.
pub fn descriptor_checksum(descriptor: &str) -> Option<String> {
	let mut checksum = 1u64;
	let mut groups = [0u64; 3];
	let mut grouped = 0;
	for byte in descriptor.bytes() {
		let position = INPUT_CHARSET.iter().position(|c| *c == byte)? as u64;
		checksum = polymod(checksum, position & 31);
		groups[grouped] = position >> 5;
		grouped += 1;
		if grouped == 3 {
			checksum = polymod(checksum, groups[0] * 9 + groups[1] * 3 + groups[2]);
			grouped = 0;
		}
	}
	match grouped {
		1 => checksum = polymod(checksum, groups[0]),
		2 => checksum = polymod(checksum, groups[0] * 3 + groups[1]),
		_ => {}
	}
	for _ in 0..8 {
		checksum = polymod(checksum, 0);
	}
	checksum ^= 1;
	Some(
		(0..8)
			.map(|i| CHECKSUM_CHARSET[((checksum >> (5 * (7 - i))) & 31) as usize] as char)
			.collect(),
	)
}

/// Checks the `#` checksum a descriptor ends with.
pub fn check_descriptor(descriptor: &str) -> Result<(), DescriptorError> {
	let Some((body, given)) = descriptor.trim().rsplit_once('#') else {
		return Err(DescriptorError::MissingChecksum);
	};
	if given.len() != 8 {
		return Err(DescriptorError::MissingChecksum);
	}
	match descriptor_checksum(body) {
		None => Err(DescriptorError::Character),
		Some(expected) if expected == given => Ok(()),
		Some(_) => Err(DescriptorError::Checksum),
	}
}

/// Whether a descriptor carries a private key: an extended private key
/// (`xprv`, `tprv`) or a key in wallet import format.
pub fn descriptor_has_private_key(descriptor: &str) -> bool {
	descriptor
		.split(|c: char| !c.is_ascii_alphanumeric())
		.any(|token| token.starts_with("xprv") || token.starts_with("tprv") || is_wif(token))
}

/// A base58 string of a WIF key's length and leading character: 51
/// characters from `5` (mainnet) or `9` (testnet) for an uncompressed key,
/// 52 from `K`, `L` or `c` for a compressed one.
fn is_wif(token: &str) -> bool {
	const BASE58: &str = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
	token.chars().all(|c| BASE58.contains(c))
		&& matches!(
			(token.len(), token.as_bytes().first()),
			(51, Some(b'5' | b'9')) | (52, Some(b'K' | b'L' | b'c'))
		)
}

/// A master key fingerprint: eight hex digits.
pub fn check_fingerprint(fingerprint: &str) -> bool {
	fingerprint.len() == 8 && fingerprint.bytes().all(|b| b.is_ascii_hexdigit())
}

/// A BIP32 path: `m`, then `/` and an index below 2^31, each optionally
/// hardened with `'` or `h`.
pub fn check_derivation_path(path: &str) -> bool {
	let mut steps = path.split('/');
	if steps.next() != Some("m") {
		return false;
	}
	steps.all(|step| {
		let index = step
			.strip_suffix('\'')
			.or_else(|| step.strip_suffix('h'))
			.unwrap_or(step);
		!index.is_empty()
			&& index.bytes().all(|b| b.is_ascii_digit())
			&& (index.len() == 1 || !index.starts_with('0'))
			&& index.parse::<u32>().is_ok_and(|n| n < 1 << 31)
	})
}

#[cfg(test)]
mod tests {
	use super::*;
	use sha2::{Digest, Sha256};

	#[test]
	fn the_one_block_hash_is_sha256() {
		let data: Vec<u8> = (0..55u8).map(|b| b.wrapping_mul(97) ^ 0x3c).collect();
		for len in 0..=55 {
			let mut digest = [0u8; 32];
			sha256_one_block(&data[..len], &mut digest);
			assert_eq!(digest[..], Sha256::digest(&data[..len])[..], "{len} bytes");
		}
		// The empty string's digest, as published.
		let mut digest = [0u8; 32];
		sha256_one_block(b"", &mut digest);
		assert_eq!(digest[..4], [0xe3, 0xb0, 0xc4, 0x42]);
	}

	#[test]
	fn the_wordlist_is_the_published_bip39_english_list() {
		assert_eq!(WORDS.len(), 2048);
		assert!(WORDS.windows(2).all(|w| w[0] < w[1]), "sorted and unique");
		assert_eq!(WORDS.iter().map(|w| w.len()).max(), Some(LONGEST_WORD));
		let mut file = WORDS.join("\n");
		file.push('\n');
		let digest: String = Sha256::digest(file.as_bytes())
			.iter()
			.map(|b| format!("{b:02x}"))
			.collect();
		assert_eq!(
			digest,
			"2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda"
		);
	}

	#[test]
	fn every_word_is_identified_by_four_letters_or_by_itself() {
		for word in WORDS {
			assert_eq!(identify_word(word), Some(word));
			if word.len() > 4 {
				assert_eq!(identify_word(&word[..4]), Some(word), "{word}");
			}
		}
		assert_eq!(identify_word("act"), Some("act"));
		assert_eq!(identify_word("acti"), Some("action"));
		assert_eq!(identify_word("ac"), None);
		assert_eq!(identify_word("abc"), None);
		assert_eq!(identify_word("zzzz"), None);
		assert_eq!(
			words_with_prefix("act"),
			&["act", "action", "actor", "actress", "actual"]
		);
		assert!(words_with_prefix("").len() == 2048);
		assert!(words_with_prefix("zzz").is_empty());
	}

	#[test]
	fn the_published_vectors_pass_at_every_length() {
		// Trezor's BIP39 vectors.
		let abandon = |n: usize, last: &str| format!("{}{last}", "abandon ".repeat(n - 1));
		for phrase in [
			abandon(12, "about"),
			abandon(24, "art"),
			"legal winner thank year wave sausage worth useful legal winner thank yellow".into(),
			"letter advice cage absurd amount doctor acoustic avoid letter advice cage above".into(),
			"zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong".into(),
			"zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo vote".into(),
		] {
			assert_eq!(check_phrase(&phrase), Ok(()), "{phrase}");
		}
		assert_eq!(phrase_from_entropy(&[0; 16]).as_str(), abandon(12, "about"));
		assert_eq!(phrase_from_entropy(&[0; 32]).as_str(), abandon(24, "art"));
		assert_eq!(
			phrase_from_entropy(&[0x7f; 16]).as_str(),
			"legal winner thank year wave sausage worth useful legal winner thank yellow"
		);
		assert_eq!(
			phrase_from_entropy(&[0; 20]).as_str(),
			abandon(15, "address")
		);
		assert_eq!(phrase_from_entropy(&[0; 24]).as_str(), abandon(18, "agent"));
		assert_eq!(phrase_from_entropy(&[0; 28]).as_str(), abandon(21, "admit"));
		for bytes in [16, 20, 24, 28, 32] {
			let entropy: Vec<u8> = (0..bytes as u8)
				.map(|b| b.wrapping_mul(37) ^ 0xa5)
				.collect();
			assert_eq!(check_phrase(&phrase_from_entropy(&entropy)), Ok(()));
		}
	}

	#[test]
	fn entropy_encodes_to_the_published_phrases() {
		// Trezor's BIP39 vectors, entropy to phrase.
		for (entropy, phrase) in [
			(
				"9e885d952ad362caeb4efe34a8e91bd2",
				"ozone drill grab fiber curtain grace pudding thank cruise elder eight picnic",
			),
			(
				"0460ef47585604c5660618db2e6a7e7f",
				"afford alter spike radar gate glance object seek swamp infant panel yellow",
			),
			(
				"68a79eaca2324873eacc50cb9c6eca8cc68ea5d936f98787c60c7ebc74e6ce7c",
				"hamster diagram private dutch cause delay private meat slide toddler razor book happy fancy gospel tennis maple dilemma loan word shrug inflict delay length",
			),
			(
				"f585c11aec520db57dd353c69554b21a89b20fb0650966fa0a9d6f74fd989d8f",
				"void come effort suffer camp survey warrior heavy shoot primary clutch crush open amazing screen patrol group space point ten exist slush involve unfold",
			),
		] {
			let entropy = hex::decode(entropy).unwrap();
			assert_eq!(phrase_from_entropy(&entropy).as_str(), phrase);
			assert_eq!(check_phrase(phrase), Ok(()));
		}
	}

	#[test]
	fn generated_phrases_are_valid_and_differ() {
		for words in GENERATED_LENGTHS {
			let first = generate_phrase(words).unwrap();
			let second = generate_phrase(words).unwrap();
			for phrase in [&first, &second] {
				assert_eq!(phrase.split(' ').count(), words);
				assert!(phrase.split(' ').all(|w| word_index(w).is_some()));
				assert_eq!(check_phrase(phrase), Ok(()));
			}
			assert_ne!(first, second);
		}
		for words in [0, 11, 15, 18, 21, 25] {
			assert_eq!(generate_phrase(words), Err(GenerateError::Length(words)));
		}
	}

	#[test]
	fn a_bad_phrase_names_its_problem_and_never_a_word() {
		let about = format!("{}about", "abandon ".repeat(11));
		assert_eq!(
			check_phrase(&format!("  {}\n", about.to_uppercase())),
			Ok(())
		);
		assert_eq!(
			check_phrase(&format!("{}abandon", "abandon ".repeat(11))),
			Err(PhraseError::Checksum)
		);
		assert_eq!(
			check_phrase(&about.replacen("abandon", "abandom", 1)),
			Err(PhraseError::UnknownWord(1))
		);
		assert_eq!(
			check_phrase(&about.replace("about", "bitcoin")),
			Err(PhraseError::UnknownWord(12))
		);
		assert_eq!(
			check_phrase(&format!("{about} abandon")),
			Err(PhraseError::Length(13))
		);
		assert_eq!(check_phrase(""), Err(PhraseError::Length(0)));
		assert_eq!(
			check_phrase(&about.replace("about", "ab\u{f6}ut")),
			Err(PhraseError::UnknownWord(12))
		);
		let rendered = format!("{:?}", check_phrase(&about.replace("about", "secretword")));
		assert!(!rendered.contains("secretword"));
	}

	#[test]
	fn descriptors_follow_the_bip380_vectors() {
		assert_eq!(check_descriptor("raw(deadbeef)#89f8spxm"), Ok(()));
		assert_eq!(
			descriptor_checksum("raw(deadbeef)").as_deref(),
			Some("89f8spxm")
		);
		assert_eq!(
			check_descriptor("raw(deadbeef)"),
			Err(DescriptorError::MissingChecksum)
		);
		assert_eq!(
			check_descriptor("raw(deadbeef)#"),
			Err(DescriptorError::MissingChecksum)
		);
		assert_eq!(
			check_descriptor("raw(deadbeef)#89f8spxmx"),
			Err(DescriptorError::MissingChecksum)
		);
		assert_eq!(
			check_descriptor("raw(deadbeef)#89f8spx"),
			Err(DescriptorError::MissingChecksum)
		);
		assert_eq!(
			check_descriptor("raw(deedbeef)#89f8spxm"),
			Err(DescriptorError::Checksum)
		);
		assert_eq!(
			check_descriptor("raw(deadbeef)#9f8spxmx"),
			Err(DescriptorError::Checksum)
		);
		assert_eq!(
			check_descriptor("raw(\u{dc})#00000000"),
			Err(DescriptorError::Character)
		);
		let bip84 = "wpkh([73c5da0a/84'/0'/0']xpub6CatWdiZiodmUeTDp8LT5or8nmbKNcuyvz7WyksVFkKB4RHwCD3XyuvPEbvqAQY3rAPshWcMLoP2fMFMKHPJ4ZeZXYVUhLv1VMrjPC7PW6V/0/*)#wc3n3van";
		assert_eq!(check_descriptor(bip84), Ok(()));
		assert_eq!(check_descriptor(&format!("{bip84}\n")), Ok(()));
		assert!(!descriptor_has_private_key(bip84));
	}

	#[test]
	fn private_keys_in_descriptors_are_recognized() {
		assert!(descriptor_has_private_key(
			"wpkh(xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi/84'/0'/0'/0/*)"
		));
		assert!(descriptor_has_private_key(
			"tr(tprv8ZgxMBicQKsPd7Uf69XL1XwhmjHopUGep8GuEiJDZmbQz6o58LninorQAfcKZWARbtRtfnLcJ5MQ2AtHcQJCCRUcMRvmDUjyEmNUWwx8UbK/86h/1h/0h/0/*)"
		));
		assert!(descriptor_has_private_key(
			"pkh(5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ)"
		));
		assert!(descriptor_has_private_key(
			"wpkh(KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn)"
		));
		assert!(descriptor_has_private_key(
			"wpkh(cMahea7zqjxrtgAbB7LSGbcQUr1uX1ojuat9jZodMN87JcbXMTcA)"
		));
		assert!(!descriptor_has_private_key(
			"wpkh(02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9)"
		));
		assert!(!descriptor_has_private_key(
			"addr(bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4)"
		));
	}

	#[test]
	fn fingerprints_and_paths_are_checked_for_shape() {
		assert!(check_fingerprint("73c5da0a"));
		assert!(check_fingerprint("73C5DA0A"));
		assert!(!check_fingerprint("73c5da0"));
		assert!(!check_fingerprint("73c5da0g"));
		assert!(!check_fingerprint(""));
		for good in ["m", "m/84'/0'/0'", "m/86h/1h/0h", "m/0/1", "m/2147483647'"] {
			assert!(check_derivation_path(good), "{good}");
		}
		for bad in [
			"",
			"84'/0'/0'",
			"m/",
			"m//0",
			"m/2147483648",
			"m/01",
			"m/-1",
			"m/0''",
			"M/0",
			"m/0x",
		] {
			assert!(!check_derivation_path(bad), "{bad}");
		}
	}
}
