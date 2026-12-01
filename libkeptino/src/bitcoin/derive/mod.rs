//! The public view of a Bitcoin wallet backup (ADR 0069): from a recovery
//! phrase, its BIP39 passphrase and an account path, the master key
//! fingerprint, the account's extended public key and descriptor, and the
//! first receive addresses. The user compares the addresses with the
//! hardware wallet's own screen. That is the proof that the phrase and the
//! passphrase are the ones the wallet holds.
//!
//! Only single-signature accounts at `m/84'/coin'/account'` (BIP84, native
//! SegWit) and `m/86'/coin'/account'` (BIP86, Taproot) are derived, on
//! mainnet (coin 0) and testnet (coin 1). The seed, every private key and
//! every private chain code stay in this module in wiping buffers. Only
//! public values leave it.

use crate::bitcoin::{self, PhraseError};
use bech32::hrp::{BC, Hrp, TB};
use hmac::{Hmac, KeyInit, Mac};
use k256::elliptic_curve::ff::PrimeField;
use k256::elliptic_curve::point::{AffineCoordinates, DecompressPoint};
use k256::elliptic_curve::subtle::Choice;
use k256::{AffinePoint, FieldBytes, ProjectivePoint, Scalar};
use ripemd::Ripemd160;
use sha2::{Digest, Sha256, Sha512};
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

/// How many receive addresses the view shows.
pub const RECEIVE_ADDRESSES: u32 = 3;

/// The start of the hardened index range.
const HARDENED: u32 = 0x8000_0000;

/// The script an account pays to, named by its path's purpose.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Script {
	/// BIP84, `wpkh`, `bc1q` addresses.
	NativeSegwit,
	/// BIP86, `tr`, `bc1p` addresses.
	Taproot,
}

/// The network an account belongs to, named by its path's coin type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Network {
	Mainnet,
	Testnet,
}

/// The account a derivation path names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Account {
	pub script: Script,
	pub network: Network,
	pub index: u32,
}

impl Account {
	fn purpose(&self) -> u32 {
		match self.script {
			Script::NativeSegwit => 84,
			Script::Taproot => 86,
		}
	}

	fn coin(&self) -> u32 {
		match self.network {
			Network::Mainnet => 0,
			Network::Testnet => 1,
		}
	}

	/// The path in the form descriptors use, `84h/0h/0h`, without `m/`.
	fn origin(&self) -> String {
		format!("{}h/{}h/{}h", self.purpose(), self.coin(), self.index)
	}
}

/// Why no view was derived.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ViewError {
	/// The recovery phrase fails its check.
	Phrase(PhraseError),
	/// The path is not `m/84'/coin'/account'` or `m/86'/coin'/account'`
	/// with coin 0 or 1.
	UnsupportedPath,
	/// A derivation step hit an invalid key, which BIP32 says to skip.
	/// It happens with probability below 2^-127.
	InvalidKey,
}

/// Everything public the backup determines for one account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicView {
	pub account: Account,
	/// The account path, `m/84h/0h/0h`.
	pub path: String,
	/// The master key fingerprint, eight lowercase hex digits.
	pub fingerprint: String,
	/// The master public key, compressed, in hex.
	pub master_key: String,
	/// The account's extended public key, `xpub` or `tpub`.
	pub account_key: String,
	/// The account's descriptor with both chains, `<0;1>`, and its
	/// checksum.
	pub descriptor: String,
	/// The first receive addresses, index 0 upward.
	pub receive: Vec<String>,
}

/// Reads an account path. Hardened steps may be marked `'` or `h`.
pub fn parse_account_path(path: &str) -> Result<Account, ViewError> {
	let path = path.trim();
	if !bitcoin::check_derivation_path(path) {
		return Err(ViewError::UnsupportedPath);
	}
	let mut steps = path
		.strip_prefix("m/")
		.ok_or(ViewError::UnsupportedPath)?
		.split('/');
	let mut hardened = || -> Result<u32, ViewError> {
		let step = steps.next().ok_or(ViewError::UnsupportedPath)?;
		let digits = step
			.strip_suffix('\'')
			.or_else(|| step.strip_suffix('h'))
			.ok_or(ViewError::UnsupportedPath)?;
		if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
			return Err(ViewError::UnsupportedPath);
		}
		digits
			.parse::<u32>()
			.ok()
			.filter(|n| *n < HARDENED)
			.ok_or(ViewError::UnsupportedPath)
	};
	let script = match hardened()? {
		84 => Script::NativeSegwit,
		86 => Script::Taproot,
		_ => return Err(ViewError::UnsupportedPath),
	};
	let network = match hardened()? {
		0 => Network::Mainnet,
		1 => Network::Testnet,
		_ => return Err(ViewError::UnsupportedPath),
	};
	let index = hardened()?;
	if steps.next().is_some() {
		return Err(ViewError::UnsupportedPath);
	}
	Ok(Account {
		script,
		network,
		index,
	})
}

/// Derives the public view of one account. The phrase must pass
/// [`bitcoin::check_phrase`]; its words are read in lowercase, separated
/// by single spaces. The passphrase is used exactly as stored, after
/// Unicode NFKD normalization as BIP39 requires.
pub fn public_view(phrase: &str, passphrase: &str, path: &str) -> Result<PublicView, ViewError> {
	bitcoin::check_phrase(phrase).map_err(ViewError::Phrase)?;
	let account = parse_account_path(path)?;
	let seed = seed(phrase, passphrase);
	view_from_seed(&seed[..], account)
}

/// The BIP39 seed: PBKDF2-HMAC-SHA512 of the phrase, salted with
/// `mnemonic` and the passphrase, 2048 rounds.
fn seed(phrase: &str, passphrase: &str) -> Zeroizing<[u8; 64]> {
	// The canonical phrase is never longer than the stored one, so neither
	// buffer reallocates and leaves an unwiped copy.
	let mut mnemonic = Zeroizing::new(String::with_capacity(phrase.len()));
	for (i, word) in phrase.split_whitespace().enumerate() {
		if i > 0 {
			mnemonic.push(' ');
		}
		mnemonic.extend(word.chars().map(|c| c.to_ascii_lowercase()));
	}
	let normalized: usize = passphrase.nfkd().map(char::len_utf8).sum();
	let mut salt = Zeroizing::new(String::with_capacity(8 + normalized));
	salt.push_str("mnemonic");
	salt.extend(passphrase.nfkd());
	let mut seed = Zeroizing::new([0u8; 64]);
	pbkdf2::pbkdf2_hmac::<Sha512>(mnemonic.as_bytes(), salt.as_bytes(), 2048, &mut *seed);
	seed
}

/// A private key and its chain code.
struct Private {
	key: Zeroizing<Scalar>,
	chain: Zeroizing<[u8; 32]>,
}

/// A public key and its chain code.
struct Public {
	key: AffinePoint,
	chain: [u8; 32],
}

/// HMAC-SHA512 of the parts under `key`, written into `out`. The MAC state
/// and its output wipe themselves on drop.
fn hmac_sha512(key: &[u8], parts: &[&[u8]], out: &mut [u8; 64]) {
	let mut mac = <Hmac<Sha512>>::new_from_slice(key).expect("HMAC takes any key length");
	for part in parts {
		mac.update(part);
	}
	out.copy_from_slice(mac.finalize().as_bytes());
}

/// Reads 32 bytes as a scalar below the curve order, or `None`.
fn scalar(bytes: &[u8]) -> Option<Zeroizing<Scalar>> {
	let mut repr = Zeroizing::new(FieldBytes::default());
	repr.copy_from_slice(bytes);
	Option::from(Scalar::from_repr(*repr)).map(Zeroizing::new)
}

/// The master key and chain code of a seed (BIP32).
fn master(seed: &[u8]) -> Result<Private, ViewError> {
	let mut out = Zeroizing::new([0u8; 64]);
	hmac_sha512(b"Bitcoin seed", &[seed], &mut out);
	let key = scalar(&out[..32])
		.filter(|k| !bool::from(k.is_zero()))
		.ok_or(ViewError::InvalidKey)?;
	let mut chain = Zeroizing::new([0u8; 32]);
	chain.copy_from_slice(&out[32..]);
	Ok(Private { key, chain })
}

/// A hardened child of a private key (BIP32 CKDpriv).
fn hardened_child(parent: &Private, index: u32) -> Result<Private, ViewError> {
	let mut key = Zeroizing::new(parent.key.to_bytes());
	let mut out = Zeroizing::new([0u8; 64]);
	hmac_sha512(
		&parent.chain[..],
		&[&[0], &key[..], &(index | HARDENED).to_be_bytes()],
		&mut out,
	);
	zeroize::Zeroize::zeroize(&mut *key);
	let tweak = scalar(&out[..32]).ok_or(ViewError::InvalidKey)?;
	let child = Zeroizing::new(*tweak + *parent.key);
	if bool::from(child.is_zero()) {
		return Err(ViewError::InvalidKey);
	}
	let mut chain = Zeroizing::new([0u8; 32]);
	chain.copy_from_slice(&out[32..]);
	Ok(Private { key: child, chain })
}

/// A normal child of a public key (BIP32 CKDpub).
fn public_child(parent: &Public, index: u32) -> Result<Public, ViewError> {
	assert!(index < HARDENED, "a public key has no hardened children");
	let mut out = [0u8; 64];
	hmac_sha512(
		&parent.chain,
		&[&compressed(&parent.key), &index.to_be_bytes()],
		&mut out,
	);
	let tweak = scalar(&out[..32]).ok_or(ViewError::InvalidKey)?;
	let child = ProjectivePoint::GENERATOR * *tweak + ProjectivePoint::from(parent.key);
	if child == ProjectivePoint::IDENTITY {
		return Err(ViewError::InvalidKey);
	}
	let mut chain = [0u8; 32];
	chain.copy_from_slice(&out[32..]);
	Ok(Public {
		key: child.to_affine(),
		chain,
	})
}

/// The public key of a private key.
fn point(private: &Private) -> AffinePoint {
	(ProjectivePoint::GENERATOR * *private.key).to_affine()
}

/// The extended public key of an account, whose chain code the account's
/// `xpub` publishes anyway. Never called on the master or a hardened
/// parent, whose chain codes are private.
fn public(private: &Private) -> Public {
	Public {
		key: point(private),
		chain: *private.chain,
	}
}

/// The 33-byte compressed encoding of a point.
fn compressed(point: &AffinePoint) -> [u8; 33] {
	let mut out = [0u8; 33];
	out[0] = 2 + u8::from(bool::from(point.y_is_odd()));
	out[1..].copy_from_slice(&point.x());
	out
}

fn hash160(data: &[u8]) -> [u8; 20] {
	Ripemd160::digest(Sha256::digest(data)).into()
}

fn fingerprint(point: &AffinePoint) -> [u8; 4] {
	let hash = hash160(&compressed(point));
	[hash[0], hash[1], hash[2], hash[3]]
}

fn hex(bytes: &[u8]) -> String {
	bytes.iter().map(|b| format!("{b:02x}")).collect()
}

const BASE58: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

/// Base58 with the four-byte double-SHA-256 checksum.
fn base58check(payload: &[u8]) -> String {
	let mut data = payload.to_vec();
	data.extend_from_slice(&Sha256::digest(Sha256::digest(payload))[..4]);
	// Base 58 digits, least significant first.
	let mut digits: Vec<u8> = Vec::new();
	for byte in &data {
		let mut carry = *byte as u32;
		for digit in digits.iter_mut() {
			carry += (*digit as u32) << 8;
			*digit = (carry % 58) as u8;
			carry /= 58;
		}
		while carry > 0 {
			digits.push((carry % 58) as u8);
			carry /= 58;
		}
	}
	let zeros = data.iter().take_while(|b| **b == 0).count();
	std::iter::repeat_n('1', zeros)
		.chain(digits.iter().rev().map(|d| BASE58[*d as usize] as char))
		.collect()
}

/// The BIP32 serialization of an extended public key.
fn extended_public(
	network: Network,
	depth: u8,
	parent: [u8; 4],
	index: u32,
	key: &Public,
) -> String {
	let version: u32 = match network {
		Network::Mainnet => 0x0488_b21e,
		Network::Testnet => 0x0435_87cf,
	};
	let mut payload = Vec::with_capacity(78);
	payload.extend_from_slice(&version.to_be_bytes());
	payload.push(depth);
	payload.extend_from_slice(&parent);
	payload.extend_from_slice(&index.to_be_bytes());
	payload.extend_from_slice(&key.chain);
	payload.extend_from_slice(&compressed(&key.key));
	base58check(&payload)
}

/// Decodes base58check, or `None` for a character outside the alphabet or
/// a wrong checksum.
fn unbase58check(text: &str) -> Option<Vec<u8>> {
	// Bytes, least significant first.
	let mut bytes: Vec<u8> = Vec::new();
	for c in text.bytes() {
		let mut carry = BASE58.iter().position(|b| *b == c)? as u32;
		for byte in bytes.iter_mut() {
			carry += (*byte as u32) * 58;
			*byte = carry as u8;
			carry >>= 8;
		}
		while carry > 0 {
			bytes.push(carry as u8);
			carry >>= 8;
		}
	}
	let zeros = text.bytes().take_while(|c| *c == b'1').count();
	let mut out = vec![0u8; zeros];
	out.extend(bytes.iter().rev());
	let (payload, checksum) = out.split_at_checked(out.len().checked_sub(4)?)?;
	(checksum == &Sha256::digest(Sha256::digest(payload))[..4]).then(|| payload.to_vec())
}

/// The length of every BIP32 extended key in base58check.
const EXTENDED_KEY_LENGTH: usize = 111;

/// Whether the text is a BIP32 extended public key for mainnet or testnet:
/// its own checksum holds, it carries the `xpub` or `tpub` version, and its
/// key is a point on the curve.
fn is_extended_public(text: &str) -> bool {
	if text.len() != EXTENDED_KEY_LENGTH {
		return false;
	}
	let Some(payload) = unbase58check(text) else {
		return false;
	};
	if payload.len() != 78
		|| !matches!(
			payload[..4],
			[0x04, 0x88, 0xb2, 0x1e] | [0x04, 0x35, 0x87, 0xcf]
		)
		|| !matches!(payload[45], 2 | 3)
	{
		return false;
	}
	let mut x = FieldBytes::default();
	x.copy_from_slice(&payload[46..]);
	AffinePoint::decompress(&x, Choice::from(payload[45] & 1))
		.is_some()
		.into()
}

/// The BIP340 tagged hash.
fn tagged_hash(tag: &str, data: &[u8]) -> [u8; 32] {
	let tag = Sha256::digest(tag.as_bytes());
	Sha256::new()
		.chain_update(tag)
		.chain_update(tag)
		.chain_update(data)
		.finalize()
		.into()
}

/// The Taproot output key of a BIP86 key: the internal key with even Y,
/// tweaked by the hash of its X coordinate alone.
fn taproot_output(internal: &AffinePoint) -> Result<[u8; 32], ViewError> {
	let mut point = ProjectivePoint::from(*internal);
	if bool::from(internal.y_is_odd()) {
		point = -point;
	}
	let tweak = scalar(&tagged_hash("TapTweak", &internal.x())).ok_or(ViewError::InvalidKey)?;
	let output = (point + ProjectivePoint::GENERATOR * *tweak).to_affine();
	if ProjectivePoint::from(output) == ProjectivePoint::IDENTITY {
		return Err(ViewError::InvalidKey);
	}
	Ok(output.x().into())
}

fn address(account: Account, key: &AffinePoint) -> Result<String, ViewError> {
	let hrp: Hrp = match account.network {
		Network::Mainnet => BC,
		Network::Testnet => TB,
	};
	let encoded = match account.script {
		Script::NativeSegwit => bech32::segwit::encode_v0(hrp, &hash160(&compressed(key))),
		Script::Taproot => bech32::segwit::encode_v1(hrp, &taproot_output(key)?),
	};
	Ok(encoded.expect("a 20- or 32-byte program encodes"))
}

fn view_from_seed(seed: &[u8], account: Account) -> Result<PublicView, ViewError> {
	let master = master(seed)?;
	let master_point = point(&master);
	let purpose = hardened_child(&master, account.purpose())?;
	drop(master);
	let coin = hardened_child(&purpose, account.coin())?;
	drop(purpose);
	let account_private = hardened_child(&coin, account.index)?;
	let parent = fingerprint(&point(&coin));
	drop(coin);
	let account_public = public(&account_private);
	drop(account_private);

	let account_key = extended_public(
		account.network,
		3,
		parent,
		account.index | HARDENED,
		&account_public,
	);
	let fingerprint = hex(&fingerprint(&master_point));
	let script = match account.script {
		Script::NativeSegwit => "wpkh",
		Script::Taproot => "tr",
	};
	let body = format!(
		"{script}([{fingerprint}/{}]{account_key}/<0;1>/*)",
		account.origin()
	);
	let checksum = bitcoin::descriptor_checksum(&body).expect("the descriptor set covers it");
	let external = public_child(&account_public, 0)?;
	let receive = (0..RECEIVE_ADDRESSES)
		.map(|i| address(account, &public_child(&external, i)?.key))
		.collect::<Result<_, _>>()?;
	Ok(PublicView {
		account,
		path: format!("m/{}", account.origin()),
		fingerprint,
		master_key: hex(&compressed(&master_point)),
		account_key,
		descriptor: format!("{body}#{checksum}"),
		receive,
	})
}

/// How a stored descriptor relates to a derived view.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DescriptorMatch {
	/// The same script, origin and account key.
	Match,
	/// The same script and origin path, but a different fingerprint or
	/// account key: another wallet.
	Mismatch,
	/// A single-key descriptor for another script or account path.
	OtherAccount,
	/// A form this build cannot compare: multisig, no key origin, a
	/// SLIP-132 key such as `zpub`, a private key, or a bad checksum. Not
	/// a mismatch.
	Unsupported,
}

/// The parts of a single-key descriptor that identify its account.
struct SingleKey<'a> {
	script: &'a str,
	fingerprint: String,
	origin: String,
	key: &'a str,
}

/// Reads `wpkh([fp/path]key/<chains>)` or `tr(...)`, with the chain suffix
/// `/0/*`, `/1/*`, `/<0;1>/*` or none, and an optional checksum. The origin
/// must be a well-formed path and the key a valid `xpub` or `tpub`, so a
/// typo is never read as another wallet.
fn single_key(descriptor: &str) -> Option<SingleKey<'_>> {
	let descriptor = descriptor.trim();
	let body = match descriptor.rsplit_once('#') {
		Some((body, _)) => {
			bitcoin::check_descriptor(descriptor).ok()?;
			body
		}
		None => descriptor,
	};
	let (script, rest) = body.split_once('(')?;
	if script != "wpkh" && script != "tr" {
		return None;
	}
	let inner = rest.strip_suffix(')')?;
	let (origin, key) = inner.strip_prefix('[')?.split_once(']')?;
	let (fingerprint, path) = origin.split_once('/')?;
	if !bitcoin::check_fingerprint(fingerprint)
		|| !bitcoin::check_derivation_path(&format!("m/{path}"))
	{
		return None;
	}
	let key = ["/<0;1>/*", "/0/*", "/1/*"]
		.iter()
		.find_map(|suffix| key.strip_suffix(suffix))
		.unwrap_or(key);
	if !is_extended_public(key) {
		return None;
	}
	let origin = path
		.split('/')
		.map(|step| match step.strip_suffix('\'') {
			Some(digits) => format!("{digits}h"),
			None => step.to_string(),
		})
		.collect::<Vec<_>>()
		.join("/");
	Some(SingleKey {
		script,
		fingerprint: fingerprint.to_ascii_lowercase(),
		origin,
		key,
	})
}

/// Compares a stored descriptor with a derived view by its meaning: the
/// script, the key origin and the account key, whatever the spelling of
/// hardened steps, the chain suffix or the checksum.
pub fn compare_descriptor(descriptor: &str, view: &PublicView) -> DescriptorMatch {
	let Some(stored) = single_key(descriptor) else {
		return DescriptorMatch::Unsupported;
	};
	let script = match view.account.script {
		Script::NativeSegwit => "wpkh",
		Script::Taproot => "tr",
	};
	if stored.script != script || stored.origin != view.account.origin() {
		DescriptorMatch::OtherAccount
	} else if stored.fingerprint == view.fingerprint && stored.key == view.account_key {
		DescriptorMatch::Match
	} else {
		DescriptorMatch::Mismatch
	}
}

/// Whether a stored fingerprint names the view's master key, in either
/// case.
pub fn fingerprint_matches(stored: &str, view: &PublicView) -> bool {
	stored.trim().eq_ignore_ascii_case(&view.fingerprint)
}

#[cfg(test)]
mod tests;
