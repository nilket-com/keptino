//! The database in memory, with every record sealed. Entries are kept as
//! ciphertext under keys that live in the head's secret storage, and each
//! password entry's secret fields are sealed again under a key of their own,
//! so an idle vault holds no entry plaintext and a record is decrypted only
//! for the moment it is used. The head supplies the storage through
//! [`KeyStore`]: `memfd_secret` pages on Linux, locked pages on Android.

pub(crate) mod merge_record;
pub use merge_record::{
	ChangeEvent, HistoryItem, HistoryState, Keep, MergeHold, MergeReport, Protection,
	ProtectionDrops, ProtectionSlot, Sibling, Stamp, merge, merge_across, report_between,
};

use crate::{
	checklist::Checklist,
	crypto::{self, KEY_SIZE, NONCE_SIZE},
	format::{
		self, AAD_FORMAT, Envelope, FieldAtlas, FormatError, KdfParams, TAG_META, TAG_PASSWORD,
		encode_envelope, envelope_aad, field, meta_field,
	},
	policy,
};
use chacha20poly1305::{
	XChaCha20Poly1305,
	aead::{AeadInPlace, KeyInit},
};
use std::{
	collections::BTreeMap,
	mem,
	sync::{Arc, RwLock},
	time::SystemTime,
};
use zeroize::{Zeroize, Zeroizing};

/// A 32-byte key that lives where the head can protect it. The bytes are
/// exposed only inside `with_key`, for the duration of one cipher operation.
pub trait KeyStore: Send + Sync + Sized + 'static {
	type Error: std::error::Error + Send + Sync + 'static;
	/// Heads with a vault list can index its non-secret row fields at open.
	const INDEX_LIST_ROWS: bool = false;

	/// Stores a key the caller already holds, such as the derived master key.
	fn from_bytes(key: &[u8; KEY_SIZE]) -> Result<Self, Self::Error>;

	/// Maps the key, runs `f` over it, and unmaps it.
	fn with_key<T>(&self, f: impl FnOnce(&[u8; KEY_SIZE]) -> T) -> T;

	/// Wipes the key; the store is unusable afterwards.
	fn zeroize(&self);

	/// A store holding fresh random bytes, for a per-record or per-entry key.
	fn fresh() -> Result<Self, Self::Error> {
		let mut bytes = Zeroizing::new([0u8; KEY_SIZE]);
		getrandom::fill(&mut *bytes).expect("Memory key generation failed");
		Self::from_bytes(&bytes)
	}
}

fn try_fresh_key<K: KeyStore>() -> Result<Arc<K>, K::Error> {
	K::fresh().map(Arc::new)
}

/// Why a vault file did not open under a key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OpenError {
	/// Wrong key, tampered envelope or damaged payload: the AEAD or the
	/// mirror check refused it.
	Decryption,
	/// Authenticated, but the database inside is not well formed.
	Format(FormatError),
	/// The head could not provide secret storage for the records.
	Memory(String),
}

impl std::fmt::Display for OpenError {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		match self {
			Self::Decryption => {
				f.write_str("Cannot decrypt vault. Check the master password and pepper.")
			}
			Self::Format(err) => write!(f, "Vault contents: {err}"),
			Self::Memory(what) => write!(f, "Secret memory unavailable: {what}"),
		}
	}
}

impl std::error::Error for OpenError {}

/// Why another copy could not be opened under the current protection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OpenPeerError {
	Protection,
	Open(OpenError),
}

impl std::fmt::Display for OpenPeerError {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		match self {
			Self::Protection => f.write_str("This copy uses different vault protection."),
			Self::Open(error) => error.fmt(f),
		}
	}
}

impl std::error::Error for OpenPeerError {}

/// Bytes sealed under a shared key with a caller-supplied context as
/// associated data. Cloning copies the ciphertext only.
pub struct ProtectedBytes<K: KeyStore> {
	ciphertext: Vec<u8>,
	nonce: [u8; NONCE_SIZE],
	key: Arc<K>,
}

impl<K: KeyStore> Clone for ProtectedBytes<K> {
	fn clone(&self) -> Self {
		Self {
			ciphertext: self.ciphertext.clone(),
			nonce: self.nonce,
			key: Arc::clone(&self.key),
		}
	}
}

impl<K: KeyStore> ProtectedBytes<K> {
	pub fn plaintext_len(&self) -> usize {
		self.ciphertext.len() - 16
	}

	pub fn seal(key: &Arc<K>, plaintext: &[u8], context: &[u8]) -> Self {
		let mut nonce = [0u8; NONCE_SIZE];
		getrandom::fill(&mut nonce).expect("Memory nonce generation failed");
		// Reserve the authentication tag up front, so encryption cannot leave
		// a reallocated plaintext buffer behind.
		let mut buffer = Zeroizing::new(Vec::with_capacity(plaintext.len() + 16));
		buffer.extend_from_slice(plaintext);
		key.with_key(|key| {
			XChaCha20Poly1305::new(key.into())
				.encrypt_in_place((&nonce).into(), context, &mut *buffer)
				.expect("Memory encryption failed");
		});
		Self {
			ciphertext: mem::take(&mut *buffer),
			nonce,
			key: Arc::clone(key),
		}
	}

	/// The plaintext. A record that fails to authenticate is a corrupted
	/// process, and the process stops rather than return something else.
	pub fn open(&self, context: &[u8]) -> Zeroizing<Vec<u8>> {
		let mut buffer = Zeroizing::new(self.ciphertext.clone());
		self.key.with_key(|key| {
			XChaCha20Poly1305::new(key.into())
				.decrypt_in_place((&self.nonce).into(), context, &mut *buffer)
				.expect("Memory authentication failed");
		});
		buffer
	}
}

/// Entry records sealed under one key, with the record's position and tag
/// as context, so a record cannot be swapped for another.
pub struct EntryAtlas<K: KeyStore> {
	entries: BTreeMap<u32, (u8, ProtectedBytes<K>)>,
	key: Arc<K>,
}

impl<K: KeyStore> Default for EntryAtlas<K> {
	fn default() -> Self {
		Self::try_new().expect("Secret memory unavailable")
	}
}

impl<K: KeyStore> EntryAtlas<K> {
	pub fn try_new() -> Result<Self, K::Error> {
		Ok(Self {
			entries: BTreeMap::new(),
			key: try_fresh_key()?,
		})
	}

	fn context(id: u32, tag: u8) -> [u8; 5] {
		let mut context = [0; 5];
		context[..4].copy_from_slice(&id.to_le_bytes());
		context[4] = tag;
		context
	}

	pub fn ids(&self) -> impl Iterator<Item = u32> + '_ {
		self.entries.keys().copied()
	}

	pub fn len(&self) -> usize {
		self.entries.len()
	}

	pub fn is_empty(&self) -> bool {
		self.entries.is_empty()
	}

	/// The size of the serialized records, from the ciphertext lengths, so
	/// no record is opened to measure it.
	pub fn serialized_len(&self) -> usize {
		self.entries
			.values()
			.map(|(_, value)| 5 + value.plaintext_len())
			.sum()
	}

	/// Each record's plaintext length, from its ciphertext.
	pub fn record_lens(&self) -> impl Iterator<Item = usize> + '_ {
		self.entries
			.values()
			.map(|(_, value)| value.plaintext_len())
	}

	pub fn serialize(&self) -> Zeroizing<Vec<u8>> {
		let size = self.serialized_len();
		let mut buffer = Zeroizing::new(Vec::with_capacity(size));
		for id in self.entries.keys() {
			let (tag, value) = self.get(*id).unwrap();
			buffer.push(tag);
			buffer.extend_from_slice(&(value.len() as u32).to_le_bytes());
			buffer.extend_from_slice(&value);
		}
		buffer
	}

	pub fn set(&mut self, id: u32, tag: u8, value: &[u8]) {
		let sealed = ProtectedBytes::seal(&self.key, value, &Self::context(id, tag));
		self.entries.insert(id, (tag, sealed));
	}

	pub fn get(&self, id: u32) -> Option<(u8, Zeroizing<Vec<u8>>)> {
		let (tag, sealed) = self.entries.get(&id)?;
		Some((*tag, sealed.open(&Self::context(id, *tag))))
	}

	/// Drops a record; its ciphertext goes with it and its key is per-atlas,
	/// so nothing of the plaintext remains recoverable from this object.
	pub fn remove(&mut self, id: u32) -> bool {
		self.entries.remove(&id).is_some()
	}

	pub fn clear(&mut self) {
		self.entries.clear();
		self.key.zeroize();
	}
}

/// A name and a value: the database's own bookkeeping.
#[derive(Clone, Default)]
pub struct MetaEntry {
	fields: FieldAtlas,
}

impl From<FieldAtlas> for MetaEntry {
	fn from(fields: FieldAtlas) -> Self {
		Self { fields }
	}
}

impl MetaEntry {
	pub fn new(name: &str, value: &str) -> Self {
		let mut entry = Self::default();
		entry.fields.set(meta_field::NAME, name.as_bytes());
		entry.fields.set(meta_field::VALUE, value.as_bytes());
		entry
	}

	pub fn get_name(&self) -> &str {
		self.fields.get_str(meta_field::NAME).unwrap_or_default()
	}

	pub fn get_value(&self) -> &str {
		self.fields.get_str(meta_field::VALUE).unwrap_or_default()
	}

	pub fn serialize(&self) -> Zeroizing<Vec<u8>> {
		self.fields.serialize()
	}
}

fn now_seconds() -> u64 {
	SystemTime::now()
		.duration_since(SystemTime::UNIX_EPOCH)
		.map(|d| d.as_secs())
		.unwrap_or_default()
}

/// Which fields of a password entry are secrets, sealed separately.
const SECRET_FIELDS: [u8; 4] = [field::PASSWORD, field::PIN, field::NOTE, field::DESCRIPTOR];

/// What an entry holds, as its kind field says (ADR 0074). The kind
/// decides which fields mean something and which checks apply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryKind {
	/// A login: no kind field, or an empty one.
	Login,
	/// A Bitcoin wallet backup (ADR 0054).
	Bitcoin,
	/// A name and a body; the body is the note.
	Note,
	/// A list of items to tick; the items are the note.
	Checklist,
	/// A kind a later Keptino wrote. This build shows its name, tags and
	/// kind, and never changes it.
	Unknown,
}

impl EntryKind {
	const NOTE: &str = "note";
	const CHECKLIST: &str = "checklist";

	/// The kind a kind field's text names. Only the exact texts are known:
	/// anything else is a later kind, not a login.
	pub fn parse(text: &str) -> Self {
		match text {
			"" => Self::Login,
			crate::bitcoin::KIND => Self::Bitcoin,
			Self::NOTE => Self::Note,
			Self::CHECKLIST => Self::Checklist,
			_ => Self::Unknown,
		}
	}

	fn of(fields: &FieldAtlas) -> Self {
		match fields.get(field::KIND) {
			None => Self::Login,
			// A kind that is not even text is one this build does not know.
			Some(bytes) => std::str::from_utf8(bytes).map_or(Self::Unknown, Self::parse),
		}
	}

	/// The text the kind field holds: `None` for a login, which has no kind
	/// field, and for an unknown kind, which this build never writes.
	pub fn text(self) -> Option<&'static str> {
		match self {
			Self::Login | Self::Unknown => None,
			Self::Bitcoin => Some(crate::bitcoin::KIND),
			Self::Note => Some(Self::NOTE),
			Self::Checklist => Some(Self::CHECKLIST),
		}
	}

	/// Whether the entry's password field holds a password, so the weak,
	/// reused, stale and empty checks apply. True of a login alone.
	pub fn has_password(self) -> bool {
		self == Self::Login
	}

	/// The kind's label in an entry list or status line.
	pub fn label(self) -> &'static str {
		match self {
			Self::Login => "login",
			Self::Bitcoin => "Bitcoin",
			Self::Note => "note",
			Self::Checklist => "checklist",
			Self::Unknown => "later version",
		}
	}
}

/// Why a rename left the entry where it was.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RenameError {
	Missing,
	Reserved,
	LaterKind,
	Empty,
	SameName,
	Occupied(EntryKind),
	TooLarge,
}

impl RenameError {
	pub fn message(self, name: &str) -> String {
		match self {
			Self::Missing => "The entry to rename is no longer available.".into(),
			Self::Reserved => {
				"That name is used by the vault’s merge record. Choose another name.".into()
			}
			Self::LaterKind => "Update Keptino to rename this entry.".into(),
			Self::Empty => "Enter a new name.".into(),
			Self::SameName => "Choose a different name.".into(),
			Self::Occupied(kind) => format!(
				"'{name}' is already a {} entry. Choose another name.",
				kind.label()
			),
			Self::TooLarge => {
				"That name would exceed the vault format limits. Choose a shorter name.".into()
			}
		}
	}
}

/// What storing an entry under a name would do to the vault (ADR 0074).
/// The heads ask before they store, and share one answer. A stored entry
/// keeps its kind (ADR 0083): the store takes an entry under a free name or
/// over one of its own kind, and nothing else.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Replace {
	/// No entry has the name.
	New,
	/// An entry of the same kind has the name. Whether to replace it is
	/// the head's question to its user.
	SameKind,
	/// An entry of another kind has the name. Nothing is stored.
	CrossKind,
	/// The stored entry, or the one offered, is of an unknown kind. Nothing
	/// is stored.
	Unknown,
}

impl Replace {
	/// Whether the store takes the entry.
	pub fn is_stored(self) -> bool {
		matches!(self, Self::New | Self::SameKind)
	}
}

/// The fields of an unknown kind that stay in the clear: what a head shows.
/// Every other field of such an entry is sealed, since this build cannot
/// tell which of them are secrets.
const UNKNOWN_CLEAR_FIELDS: [u8; 5] = [
	field::NAME,
	field::TAGS,
	field::CREATED_TS,
	field::MODIFIED_TS,
	field::KIND,
];

/// The ids a head may set: the login fields and the Bitcoin fields, never
/// the timestamps.
fn is_editable(id: u8) -> bool {
	(field::NAME..=field::TAGS).contains(&id)
		|| (field::KIND..=field::DERIVATION_PATH).contains(&id)
}

/// One password entry. Name, username, URL, tags, timestamps, kind,
/// fingerprint and derivation path are held in the clear for display and
/// indexing; password, PIN, note and descriptor are sealed under a key of
/// this entry's own and opened only on request. An entry of an unknown kind
/// keeps only its name, tags, timestamps and kind in the clear, and no
/// setter changes it.
pub struct PasswordEntry<K: KeyStore> {
	fields: FieldAtlas,
	secrets: BTreeMap<u8, ProtectedBytes<K>>,
	key: Arc<K>,
}

impl<K: KeyStore> Clone for PasswordEntry<K> {
	fn clone(&self) -> Self {
		Self {
			fields: self.fields.clone(),
			secrets: self.secrets.clone(),
			key: Arc::clone(&self.key),
		}
	}
}

impl<K: KeyStore> From<FieldAtlas> for PasswordEntry<K> {
	fn from(fields: FieldAtlas) -> Self {
		Self::try_from_fields(fields).expect("Secret memory unavailable")
	}
}

impl<K: KeyStore> Default for PasswordEntry<K> {
	fn default() -> Self {
		Self::new()
	}
}

impl<K: KeyStore> PasswordEntry<K> {
	/// Seals the secret fields of a parsed record under a key of its own.
	pub fn try_from_fields(mut fields: FieldAtlas) -> Result<Self, K::Error> {
		let key = try_fresh_key()?;
		let mut secrets = BTreeMap::new();
		let unknown = EntryKind::of(&fields) == EntryKind::Unknown;
		let sealed: Vec<u8> = fields
			.ids()
			.filter(|id| {
				if unknown {
					!UNKNOWN_CLEAR_FIELDS.contains(id)
				} else {
					SECRET_FIELDS.contains(id) || (15..=31).contains(id)
				}
			})
			.collect();
		for id in sealed {
			if let Some(value) = fields.take(id) {
				secrets.insert(id, ProtectedBytes::seal(&key, &value, &[id]));
			}
		}
		Ok(Self {
			fields,
			secrets,
			key,
		})
	}

	pub fn new() -> Self {
		Self::try_new().expect("Secret memory unavailable")
	}

	/// A blank entry stamped now, or the head's error when no key page can
	/// be had for it.
	pub fn try_new() -> Result<Self, K::Error> {
		let now = now_seconds().to_string();
		let mut fields = FieldAtlas::default();
		fields.set(field::CREATED_TS, now.as_bytes());
		fields.set(field::MODIFIED_TS, now.as_bytes());
		Self::try_from_fields(fields)
	}

	fn touch(&mut self) {
		self.fields
			.set(field::MODIFIED_TS, now_seconds().to_string().as_bytes());
	}

	/// Whether this build may change the entry: not one of an unknown kind,
	/// whose every setter leaves it as it was read.
	fn is_writable(&self) -> bool {
		self.kind() != EntryKind::Unknown
	}

	fn set_plain(&mut self, id: u8, value: &str) {
		if !self.is_writable() {
			return;
		}
		self.touch();
		self.fields.set(id, value.as_bytes());
	}

	fn set_secret(&mut self, id: u8, value: &str) {
		if !self.is_writable() {
			return;
		}
		self.touch();
		self.secrets
			.insert(id, ProtectedBytes::seal(&self.key, value.as_bytes(), &[id]));
	}

	pub fn set_name(&mut self, name: &str) {
		self.set_plain(field::NAME, name);
	}
	pub fn set_username(&mut self, username: &str) {
		self.set_plain(field::USERNAME, username);
	}
	pub fn set_url(&mut self, url: &str) {
		self.set_plain(field::URL, url);
	}
	pub fn set_tags(&mut self, tags: &str) {
		self.set_plain(field::TAGS, tags);
	}
	pub fn set_password(&mut self, password: &str) {
		self.set_secret(field::PASSWORD, password);
	}
	pub fn set_pin(&mut self, pin: &str) {
		self.set_secret(field::PIN, pin);
	}
	pub fn set_note(&mut self, note: &str) {
		self.set_secret(field::NOTE, note);
	}
	/// Makes the entry one of `kind`. Refused, with `false`, when either
	/// kind is unknown: this build neither writes nor changes one.
	pub fn set_kind(&mut self, kind: EntryKind) -> bool {
		if kind == EntryKind::Unknown || !self.is_writable() {
			return false;
		}
		self.touch();
		match kind.text() {
			Some(text) => self.fields.set(field::KIND, text.as_bytes()),
			None => {
				self.fields.take(field::KIND);
			}
		}
		true
	}
	/// Marks the entry as a Bitcoin wallet backup, or as a login with `false`.
	pub fn set_bitcoin(&mut self, bitcoin: bool) {
		self.set_kind(if bitcoin {
			EntryKind::Bitcoin
		} else {
			EntryKind::Login
		});
	}
	pub fn set_descriptor(&mut self, descriptor: &str) {
		self.set_secret(field::DESCRIPTOR, descriptor);
	}
	pub fn set_fingerprint(&mut self, fingerprint: &str) {
		self.set_plain(field::FINGERPRINT, fingerprint);
	}
	pub fn set_derivation_path(&mut self, path: &str) {
		self.set_plain(field::DERIVATION_PATH, path);
	}

	fn plain(&self, id: u8) -> &str {
		self.fields.get_str(id).unwrap_or_default()
	}

	pub fn get_name(&self) -> &str {
		self.plain(field::NAME)
	}
	pub fn get_username(&self) -> &str {
		self.plain(field::USERNAME)
	}
	pub fn get_url(&self) -> &str {
		self.plain(field::URL)
	}
	pub fn get_tags(&self) -> &str {
		self.plain(field::TAGS)
	}
	pub fn get_password(&self) -> Zeroizing<String> {
		self.open_secret(field::PASSWORD)
	}
	pub fn get_pin(&self) -> Zeroizing<String> {
		self.open_secret(field::PIN)
	}
	pub fn get_note(&self) -> Zeroizing<String> {
		self.open_secret(field::NOTE)
	}
	/// The items of a checklist entry (ADR 0075), read from its note. Any
	/// note reads as items, so this never fails.
	pub fn checklist(&self) -> Checklist {
		Checklist::parse(&self.get_note())
	}
	/// Stores the items of a checklist entry as its note. An oversized list
	/// holds only the first items of the note it was read from, so it is
	/// not stored and the note stays whole (ADR 0078).
	pub fn set_checklist(&mut self, items: &Checklist) {
		if !items.is_oversized() {
			self.set_note(&items.render());
		}
	}
	/// What the entry holds.
	pub fn kind(&self) -> EntryKind {
		EntryKind::of(&self.fields)
	}
	/// The kind field as stored, for showing the name of an unknown kind;
	/// empty for a login.
	pub fn kind_text(&self) -> &str {
		self.plain(field::KIND)
	}
	/// Whether the entry is a Bitcoin wallet backup (ADR 0054). Its recovery
	/// phrase is then the password, its BIP39 passphrase the PIN and its
	/// wallet notes the note.
	pub fn is_bitcoin(&self) -> bool {
		self.kind() == EntryKind::Bitcoin
	}
	pub fn get_descriptor(&self) -> Zeroizing<String> {
		self.open_secret(field::DESCRIPTOR)
	}
	pub fn get_fingerprint(&self) -> &str {
		self.plain(field::FINGERPRINT)
	}
	pub fn get_derivation_path(&self) -> &str {
		self.plain(field::DERIVATION_PATH)
	}

	/// Seconds since the epoch, as stored; `None` when absent or malformed.
	pub fn created(&self) -> Option<i64> {
		self.fields.get_str(field::CREATED_TS)?.parse().ok()
	}
	pub fn modified(&self) -> Option<i64> {
		self.fields.get_str(field::MODIFIED_TS)?.parse().ok()
	}

	/// Any field by id, secret or not, as text; for callers that address
	/// fields by number, such as the Android bridge.
	pub fn get_field(&self, id: u8) -> Zeroizing<String> {
		if (14..=31).contains(&id) {
			return Zeroizing::new(String::new());
		}
		if SECRET_FIELDS.contains(&id) {
			self.open_secret(id)
		} else {
			Zeroizing::new(self.plain(id).to_owned())
		}
	}

	/// Sets any editable field by id; timestamps are not editable. The kind
	/// takes only the text of a kind this build knows, and no field of an
	/// entry of an unknown kind is editable.
	pub fn set_field(&mut self, id: u8, value: &str) -> bool {
		if !is_editable(id) || !self.is_writable() {
			return false;
		}
		if id == field::KIND {
			return self.set_kind(EntryKind::parse(value));
		}
		if SECRET_FIELDS.contains(&id) {
			self.set_secret(id, value);
		} else {
			self.set_plain(id, value);
		}
		true
	}

	fn open_secret(&self, id: u8) -> Zeroizing<String> {
		let Some(value) = self.secrets.get(&id) else {
			return Zeroizing::new(String::new());
		};
		let mut bytes = value.open(&[id]);
		// Validate before transferring ownership to the wiping String.
		std::str::from_utf8(&bytes).expect("Invalid secret text");
		Zeroizing::new(String::from_utf8(mem::take(&mut *bytes)).unwrap())
	}

	/// The entry's field record with every secret in the clear, as stored.
	pub fn serialize(&self) -> Zeroizing<Vec<u8>> {
		let mut fields = self.fields.clone();
		for (id, value) in &self.secrets {
			let plaintext = value.open(&[*id]);
			fields.set(*id, &plaintext);
		}
		fields.serialize()
	}
}

/// The entries of one vault with their indexes. Record ids are positions in
/// the file, so an edited entry keeps its place and a deleted one simply
/// leaves the next save one record shorter.
pub struct Store<K: KeyStore> {
	next_id: u32,
	entries: EntryAtlas<K>,
	index_by_name: BTreeMap<String, u32>,
	index_by_tag: BTreeMap<String, Vec<u32>>,
	/// The kind of every password entry, so a head can tell what a name
	/// holds without opening its record.
	kinds: BTreeMap<u32, EntryKind>,
	list_rows: BTreeMap<u32, ListRow>,
	merge_record: Option<(u32, String)>,
	opened_kdf: Option<KdfParams>,
	saved_changes: merge_record::ChangePoint,
	pending_history: merge_record::PendingHistory<K>,
}

/// Display metadata retained by heads that render a list.
pub struct ListRow {
	pub username: Zeroizing<String>,
	pub tags: Zeroizing<String>,
	pub weak: bool,
	pub kind: EntryKind,
	pub siblings: usize,
}

impl ListRow {
	/// Only a login's password is a password, so no other kind is ever
	/// weak. The username of an unknown kind stays out of the row: what its
	/// fields mean is not known here.
	fn new(username: &str, tags: &str, password: &str, kind: EntryKind) -> Self {
		let username = if kind == EntryKind::Unknown {
			""
		} else {
			username
		};
		Self {
			username: Zeroizing::new(username.to_owned()),
			tags: Zeroizing::new(tags.to_owned()),
			weak: kind.has_password()
				&& !password.is_empty()
				&& crate::health::estimate_bits(password) < crate::health::WEAK_BITS,
			kind,
			siblings: 0,
		}
	}
}

impl<K: KeyStore> Default for Store<K> {
	fn default() -> Self {
		Self::try_new().expect("Secret memory unavailable")
	}
}

fn password_key(name: &str) -> String {
	format!("password\x00{name}")
}

fn meta_key(name: &str) -> String {
	format!("meta\x00{name}")
}

fn tag_key(tag: &str) -> String {
	format!("tag\x00{tag}")
}

impl<K: KeyStore> Store<K> {
	pub fn try_new() -> Result<Self, K::Error> {
		Ok(Self {
			next_id: 0,
			entries: EntryAtlas::try_new()?,
			index_by_name: BTreeMap::new(),
			index_by_tag: BTreeMap::new(),
			kinds: BTreeMap::new(),
			list_rows: BTreeMap::new(),
			merge_record: None,
			opened_kdf: None,
			saved_changes: merge_record::ChangePoint::default(),
			pending_history: BTreeMap::new(),
		})
	}

	/// Parses an authenticated database, sealing every record. An unknown
	/// record tag is refused rather than dropped: it is something a newer
	/// version wrote. A head that cannot provide a key page for every entry
	/// reports that instead of stopping the process.
	pub fn deserialize(data: &[u8]) -> Result<Self, OpenError> {
		Self::deserialize_with_salt(data, None)
	}

	fn deserialize_with_salt(data: &[u8], salt: Option<&[u8; 32]>) -> Result<Self, OpenError> {
		let memory = |err: K::Error| OpenError::Memory(err.to_string());
		let mut store = Self::try_new().map_err(memory)?;
		let mut merge_records = Vec::new();
		for (tag, record) in format::deserialize_records(data).map_err(OpenError::Format)? {
			let fields = FieldAtlas::deserialize(record).map_err(OpenError::Format)?;
			match tag {
				TAG_META => store.set_meta_entry(MetaEntry::from(fields)),
				TAG_PASSWORD => {
					// Every known field is text; a record that is not would
					// panic later in open_secret, so it is refused here.
					for id in field::NAME..=field::DERIVATION_PATH {
						if fields.get(id).is_some() && fields.get_str(id).is_none() {
							return Err(OpenError::Format(FormatError::Damaged));
						}
					}
					let name = fields.get_str(field::NAME).unwrap_or_default();
					if salt.is_some() && fields.get_str(field::KIND) == Some(merge_record::KIND) {
						let id = store.next_id;
						store.next_id += 1;
						store.entries.set(id, TAG_PASSWORD, record);
						merge_records.push((id, name.to_owned()));
						continue;
					}
					// Sealed as parsed: no per-entry key page is touched until
					// an entry is actually opened.
					let kind = EntryKind::of(&fields);
					// A record of a later kind is kept exactly as it was
					// written (ADR 0078): the order of its fields, or a
					// field given twice, may mean something to the build
					// that wrote it, and parsing sorts and merges them.
					// Every other record is kept as parsed, as before.
					let parsed;
					let kept = if kind == EntryKind::Unknown {
						record
					} else {
						parsed = fields.serialize();
						&parsed[..]
					};
					store.store_parsed_password(&fields, kept);
				}
				_ => return Err(OpenError::Format(FormatError::Damaged)),
			}
		}
		if let Some(salt) = salt {
			store.normalize_merge(&merge_records, salt);
		}
		Ok(store)
	}

	pub fn serialize(&self) -> Zeroizing<Vec<u8>> {
		self.entries.serialize()
	}

	fn allocate(&mut self, key: String) -> (u32, bool) {
		match self.index_by_name.get(&key) {
			Some(id) => (*id, false),
			None => {
				let id = self.next_id;
				self.next_id += 1;
				self.index_by_name.insert(key, id);
				(id, true)
			}
		}
	}

	fn unindex_tags(&mut self, id: u32) {
		self.index_by_tag.retain(|_, ids| {
			ids.retain(|other| *other != id);
			!ids.is_empty()
		});
	}

	/// The kind of the entry stored under `name`, read from the index: no
	/// record is opened.
	pub fn entry_kind(&self, name: &str) -> Option<EntryKind> {
		let id = self.index_by_name.get(&password_key(name))?;
		self.kinds.get(id).copied()
	}

	/// Whether the hidden merge record reserves this name.
	pub fn is_merge_name(&self, name: &str) -> bool {
		self.merge_record
			.as_ref()
			.is_some_and(|(_, reserved)| reserved == name)
	}

	/// What storing an entry of `kind` under `name` would do. Whether a
	/// same-kind replacement goes ahead is the head's question to its user.
	/// An entry is never stored over one of another kind, and an unknown
	/// kind is never stored over or stored.
	pub fn replaces(&self, name: &str, kind: EntryKind) -> Replace {
		if self.is_merge_name(name) {
			return Replace::Unknown;
		}
		match self.entry_kind(name) {
			_ if kind == EntryKind::Unknown => Replace::Unknown,
			None => Replace::New,
			Some(EntryKind::Unknown) => Replace::Unknown,
			Some(stored) if stored == kind => Replace::SameKind,
			Some(_) => Replace::CrossKind,
		}
	}

	/// Stores an entry under its name, replacing one of the same name and
	/// kind. Tags are reindexed on every store, so an edited tag list is
	/// found at once. Nothing is stored, and `false` is returned, when
	/// `replaces` answers `CrossKind` or `Unknown`: an entry keeps the kind
	/// it was stored with (ADR 0083), and the record of a later kind is
	/// written back as it was read. To put an entry of another kind under a
	/// name, the stored one is deleted first.
	pub fn set_password_entry(&mut self, entry: PasswordEntry<K>) -> bool {
		let name = entry.get_name();
		let kind = entry.kind();
		if !self.replaces(name, kind).is_stored() {
			return false;
		}
		let mut bytes = entry.serialize();
		let mut fields = FieldAtlas::deserialize(&bytes).expect("entry fields are valid");
		if self.merge_record.is_some() {
			self.reserve_entry_fields(name, &mut fields);
			bytes = fields.serialize();
		}
		self.store_parsed_password(&fields, &bytes);
		true
	}

	/// Indexes a password record by name and tags and seals its bytes.
	fn store_password_record(
		&mut self,
		name: &str,
		tags: &str,
		kind: EntryKind,
		record: &[u8],
		row: Option<ListRow>,
	) {
		let (id, is_new) = self.allocate(password_key(name));
		if !is_new {
			self.unindex_tags(id);
		}
		for tag in tags.split(',').map(str::trim) {
			if tag.is_empty() {
				continue;
			}
			let ids = self.index_by_tag.entry(tag_key(tag)).or_default();
			ids.push(id);
			ids.sort_unstable();
		}
		if let Some(row) = row {
			self.list_rows.insert(id, row);
		}
		self.kinds.insert(id, kind);
		self.entries.set(id, TAG_PASSWORD, record);
	}

	fn store_parsed_password(&mut self, fields: &FieldAtlas, record: &[u8]) {
		let name = fields.get_str(field::NAME).unwrap_or_default();
		let tags = fields.get_str(field::TAGS).unwrap_or_default();
		let kind = EntryKind::of(fields);
		let row = K::INDEX_LIST_ROWS.then(|| {
			let mut row = ListRow::new(
				fields.get_str(field::USERNAME).unwrap_or_default(),
				tags,
				fields.get_str(field::PASSWORD).unwrap_or_default(),
				kind,
			);
			if kind != EntryKind::Unknown {
				row.siblings = merge_record::sibling_count(fields);
			}
			row
		});
		self.store_password_record(name, tags, kind, record, row);
	}

	fn password(&self, id: u32) -> Option<PasswordEntry<K>> {
		let (tag, data) = self.entries.get(id)?;
		if tag != TAG_PASSWORD {
			return None;
		}
		Some(PasswordEntry::from(
			FieldAtlas::deserialize(&data).expect("Invalid field record"),
		))
	}

	pub fn get_password_entry_by_name(&self, name: &str) -> Option<PasswordEntry<K>> {
		self.password(*self.index_by_name.get(&password_key(name))?)
	}

	fn rename(&mut self, old: &str, new: &str) -> Result<(), RenameError> {
		if self.is_merge_name(old) || self.is_merge_name(new) {
			return Err(RenameError::Reserved);
		}
		let old_key = password_key(old);
		let id = *self
			.index_by_name
			.get(&old_key)
			.ok_or(RenameError::Missing)?;
		if self.kinds[&id] == EntryKind::Unknown {
			return Err(RenameError::LaterKind);
		}
		if new.is_empty() {
			return Err(RenameError::Empty);
		}
		if new == old {
			return Err(RenameError::SameName);
		}
		if let Some(kind) = self.entry_kind(new) {
			return Err(RenameError::Occupied(kind));
		}
		let (_, bytes) = self.entries.get(id).expect("indexed entry");
		let mut fields = FieldAtlas::deserialize(&bytes).expect("opened entry");
		let previous = fields.get(field::NAME).map_or(0, |name| 5 + name.len());
		let size = bytes.len() - previous + 5 + new.len();
		if size > format::MAX_FIELD_BYTES
			|| self.entries.serialized_len() - bytes.len() + size > format::MAX_DATABASE_BYTES
		{
			return Err(RenameError::TooLarge);
		}
		fields.set(field::NAME, new.as_bytes());
		// The index position stays the same, preserving tag order and list data.
		self.entries.set(id, TAG_PASSWORD, &fields.serialize());
		self.index_by_name.remove(&old_key);
		self.index_by_name.insert(password_key(new), id);
		Ok(())
	}

	/// Removes an entry and every index reference to it.
	pub fn delete_password_entry(&mut self, name: &str) -> bool {
		let Some(id) = self.index_by_name.remove(&password_key(name)) else {
			return false;
		};
		self.drop_history_capture(id);
		self.entries.remove(id);
		self.unindex_tags(id);
		self.kinds.remove(&id);
		self.list_rows.remove(&id);
		true
	}

	pub fn get_password_entries_by_tag(&self, tag: &str) -> Option<Vec<PasswordEntry<K>>> {
		let ids = self.index_by_tag.get(&tag_key(tag))?;
		Some(ids.iter().filter_map(|id| self.password(*id)).collect())
	}

	/// The entry by name, else the first entry carrying `query` as a tag,
	/// else the N-th such entry for `tag.N`.
	pub fn query(&self, query: &str) -> Option<PasswordEntry<K>> {
		if let Some(entry) = self.get_password_entry_by_name(query) {
			return Some(entry);
		}
		let (tag, index) = match query.split_once('.') {
			Some((tag, index)) => match index.parse::<usize>() {
				Ok(index) => (tag, index.saturating_sub(1)),
				Err(_) => (query, 0),
			},
			None => (query, 0),
		};
		self.password(*self.index_by_tag.get(&tag_key(tag))?.get(index)?)
	}

	/// The names of every password entry, in navigation order.
	pub fn names(&self) -> Vec<String> {
		let prefix = password_key("");
		self.index_by_name
			.range(prefix.clone()..format!("password\x01"))
			.map(|(key, _)| key[prefix.len()..].to_owned())
			.collect()
	}

	/// The names a find for `query` lands on, in navigation order: every
	/// name containing it, ignoring case, and every entry tagged exactly
	/// with it. Only the indexes are read, so no record is opened.
	pub fn find(&self, query: &str) -> Vec<String> {
		let query = query.trim();
		if query.is_empty() {
			return Vec::new();
		}
		let lower = query.to_lowercase();
		let tagged = self
			.index_by_tag
			.get(&tag_key(query))
			.map_or(&[][..], Vec::as_slice);
		let prefix = password_key("");
		self.index_by_name
			.range(prefix.clone()..format!("password\x01"))
			.filter(|(key, id)| {
				key[prefix.len()..].to_lowercase().contains(&lower)
					|| tagged.binary_search(id).is_ok()
			})
			.map(|(key, _)| key[prefix.len()..].to_owned())
			.collect()
	}

	pub fn previous(&self, name: &str) -> Option<PasswordEntry<K>> {
		let id = *self
			.index_by_name
			.range(password_key("")..password_key(name))
			.next_back()?
			.1;
		self.password(id)
	}

	pub fn next(&self, name: &str) -> Option<PasswordEntry<K>> {
		let key = password_key(name);
		let offset = usize::from(self.index_by_name.contains_key(&key));
		let id = *self
			.index_by_name
			.range(key..format!("password\x01"))
			.nth(offset)?
			.1;
		self.password(id)
	}

	pub fn set_meta_entry(&mut self, entry: MetaEntry) {
		let (id, _) = self.allocate(meta_key(entry.get_name()));
		self.entries.set(id, TAG_META, &entry.serialize());
	}

	pub fn get_meta_entry(&self, name: &str) -> Option<MetaEntry> {
		let (tag, data) = self
			.entries
			.get(*self.index_by_name.get(&meta_key(name))?)?;
		(tag == TAG_META)
			.then(|| MetaEntry::from(FieldAtlas::deserialize(&data).expect("Invalid field record")))
	}

	fn salt(&self) -> Option<[u8; crypto::SALT_SIZE]> {
		use base64ct::{Base64, Encoding};
		Base64::decode_vec(self.get_meta_entry("salt")?.get_value())
			.ok()?
			.try_into()
			.ok()
	}

	pub fn remove_meta_entry(&mut self, name: &str) -> bool {
		let Some(id) = self.index_by_name.remove(&meta_key(name)) else {
			return false;
		};
		self.entries.remove(id)
	}

	/// Every meta entry as (name, value), in storage order.
	pub fn meta_pairs(&self) -> Vec<(String, String)> {
		self.entries
			.ids()
			.filter_map(|id| {
				let (tag, data) = self.entries.get(id)?;
				if tag != TAG_META {
					return None;
				}
				let meta = MetaEntry::from(FieldAtlas::deserialize(&data).ok()?);
				Some((meta.get_name().to_owned(), meta.get_value().to_owned()))
			})
			.collect()
	}

	pub fn zeroize(&mut self) {
		self.entries.clear();
		self.kinds.clear();
		self.list_rows.clear();
		self.merge_record = None;
		self.saved_changes = merge_record::ChangePoint::default();
		self.pending_history.clear();
		for (mut key, _) in mem::take(&mut self.index_by_name) {
			key.zeroize();
		}
		for (mut key, _) in mem::take(&mut self.index_by_tag) {
			key.zeroize();
		}
	}
}

impl<K: KeyStore> Drop for Store<K> {
	fn drop(&mut self) {
		self.zeroize();
	}
}

/// A vault open in memory: its store and its master key, shared between the
/// user interface and the save path.
pub struct Database<K: KeyStore> {
	store: Arc<RwLock<Store<K>>>,
	/// Replaced only by `rekey`; read for every save.
	master_key: Arc<RwLock<K>>,
}

impl<K: KeyStore> Clone for Database<K> {
	fn clone(&self) -> Self {
		Self {
			store: Arc::clone(&self.store),
			master_key: Arc::clone(&self.master_key),
		}
	}
}

impl<K: KeyStore> Database<K> {
	/// An empty database under `master_key`, with the meta entries every
	/// vault starts with.
	pub fn new(master_key: K, db_name: &str, salt: &[u8; crypto::SALT_SIZE]) -> Self {
		Self::try_new(master_key, db_name, salt).expect("Secret memory unavailable")
	}

	/// As `new`, reporting the head's error when no key page can be had for
	/// the records.
	pub fn try_new(
		master_key: K,
		db_name: &str,
		salt: &[u8; crypto::SALT_SIZE],
	) -> Result<Self, K::Error> {
		use base64ct::{Base64, Encoding};
		let db = Self::with_store(master_key, Store::try_new()?);
		let created = now_seconds().to_string();
		db.set_meta_entry(MetaEntry::new("db_name", db_name));
		db.set_meta_entry(MetaEntry::new("nonce", "0"));
		db.set_meta_entry(MetaEntry::new("salt", &Base64::encode_string(salt)));
		db.set_meta_entry(MetaEntry::new("created_ts", &created));
		db.set_meta_entry(MetaEntry::new("modified_ts", &created));
		db.write().fresh_merge_record();
		Ok(db)
	}

	pub fn with_store(master_key: K, mut store: Store<K>) -> Self {
		store.saved_changes = store.change_point();
		Self {
			store: Arc::new(RwLock::new(store)),
			master_key: Arc::new(RwLock::new(master_key)),
		}
	}

	/// The salt the master key was derived with, from the meta entry.
	pub fn salt(&self) -> Option<[u8; crypto::SALT_SIZE]> {
		self.read().salt()
	}

	/// Whether `candidate` is the master key this database is open under,
	/// compared in constant time: how a head checks a typed password before
	/// it derives a new key from it (ADR 0041).
	pub fn is_master_key(&self, candidate: &[u8; KEY_SIZE]) -> bool {
		let slot = self.master_key.read().unwrap_or_else(|e| e.into_inner());
		slot.with_key(|key| {
			let difference = key
				.iter()
				.zip(candidate)
				.fold(0u8, |acc, (a, b)| acc | (a ^ b));
			std::hint::black_box(difference) == 0
		})
	}

	/// Records `cost` as the vault's Argon2id cost: what a strength change
	/// does after rekeying under a key derived at that cost (ADR 0042).
	/// Saves keep whatever cost is recorded.
	pub fn set_kdf(&self, cost: KdfParams) {
		for (name, value) in cost.meta_pairs() {
			self.set_meta_entry(MetaEntry::new(&name, &value));
		}
	}

	/// Puts the database under a new master key derived with `salt`: the old
	/// key is wiped, the salt meta entry is replaced, and the next save
	/// writes a file only the new key opens. The records are untouched;
	/// they are sealed under their own keys.
	pub fn rekey(&self, master_key: K, salt: &[u8; crypto::SALT_SIZE]) {
		use base64ct::{Base64, Encoding};
		let mut store = self.write();
		let mut slot = self.master_key.write().unwrap_or_else(|e| e.into_inner());
		slot.zeroize();
		*slot = master_key;
		store.set_meta_entry(MetaEntry::new("salt", &Base64::encode_string(salt)));
	}

	/// Decrypts `envelope` under `key` and parses the database. On failure
	/// the key is handed back with the reason, so a second candidate can be
	/// tried under the same key.
	pub fn open(envelope: &Envelope, key: K) -> Result<Self, (K, OpenError)> {
		let Some(database) = key.with_key(|bytes| envelope.open(bytes)) else {
			return Err((key, OpenError::Decryption));
		};
		match Store::deserialize_with_salt(&database, Some(&envelope.salt)) {
			Ok(mut store) => {
				store.opened_kdf = Some(envelope.kdf);
				Ok(Self::with_store(key, store))
			}
			Err(err) => Err((key, err)),
		}
	}

	/// Authenticates another copy with the current key, inside the core.
	pub fn open_peer(&self, envelope: &Envelope) -> Result<Self, OpenPeerError> {
		use base64ct::{Base64, Encoding};
		let store = self.read();
		let pairs = store.meta_pairs();
		let salt = store
			.get_meta_entry("salt")
			.and_then(|entry| Base64::decode_vec(entry.get_value()).ok());
		let slots = crate::roaming::slots_from_meta(
			pairs
				.iter()
				.map(|(name, value)| (name.as_str(), value.as_str())),
		);
		let cost = store.opened_kdf.unwrap_or(KdfParams::BUILD_DEFAULT);
		let cost = KdfParams::from_meta(&pairs.into_iter().collect(), cost);
		if salt.as_deref() != Some(&envelope.salt)
			|| cost != Some(envelope.kdf)
			|| slots.as_ref().ok() != Some(&envelope.slots)
		{
			return Err(OpenPeerError::Protection);
		}
		let key = self
			.master_key
			.read()
			.unwrap_or_else(|e| e.into_inner())
			.with_key(K::from_bytes)
			.map_err(|err| OpenPeerError::Open(OpenError::Memory(err.to_string())))?;
		Self::open(envelope, key).map_err(|(key, err)| {
			key.zeroize();
			OpenPeerError::Open(err)
		})
	}

	fn read(&self) -> std::sync::RwLockReadGuard<'_, Store<K>> {
		self.store.read().unwrap_or_else(|e| e.into_inner())
	}

	fn write(&self) -> std::sync::RwLockWriteGuard<'_, Store<K>> {
		self.store.write().unwrap_or_else(|e| e.into_inner())
	}

	/// Stores an entry; `false`, with nothing stored, over an entry of
	/// another kind or when an unknown kind is involved. See
	/// [`Store::set_password_entry`].
	pub fn set_password_entry(&self, entry: PasswordEntry<K>) -> bool {
		self.write().set_password_entry(entry)
	}
	pub fn entry_kind(&self, name: &str) -> Option<EntryKind> {
		self.read().entry_kind(name)
	}
	pub fn is_merge_name(&self, name: &str) -> bool {
		self.read().is_merge_name(name)
	}
	pub fn replaces(&self, name: &str, kind: EntryKind) -> Replace {
		self.read().replaces(name, kind)
	}
	pub fn get_password_entry_by_name(&self, name: &str) -> Option<PasswordEntry<K>> {
		self.read().get_password_entry_by_name(name)
	}
	/// Renames an entry in place. The next save stamps the changed content.
	pub fn rename(&self, old: &str, new: &str) -> Result<(), RenameError> {
		self.write().rename(old, new)
	}
	pub fn delete_password_entry(&self, name: &str) -> bool {
		self.write().delete_password_entry(name)
	}
	pub fn get_password_entries_by_tag(&self, tag: &str) -> Option<Vec<PasswordEntry<K>>> {
		self.read().get_password_entries_by_tag(tag)
	}
	pub fn query(&self, query: &str) -> Option<PasswordEntry<K>> {
		self.read().query(query)
	}
	pub fn names(&self) -> Vec<String> {
		self.read().names()
	}
	/// Visits the list projection (ADR 0020, ADR 0022) without opening any
	/// sealed record.
	pub fn visit_list_rows(&self, mut visit: impl FnMut(&str, &ListRow)) {
		let store = self.read();
		let prefix = password_key("");
		for (key, id) in store
			.index_by_name
			.range(prefix.clone()..String::from("password\x01"))
		{
			if let Some(row) = store.list_rows.get(id) {
				visit(&key[prefix.len()..], row);
			}
		}
	}
	pub fn find(&self, query: &str) -> Vec<String> {
		self.read().find(query)
	}
	pub fn previous(&self, name: &str) -> Option<PasswordEntry<K>> {
		self.read().previous(name)
	}
	pub fn next(&self, name: &str) -> Option<PasswordEntry<K>> {
		self.read().next(name)
	}
	pub fn set_meta_entry(&self, entry: MetaEntry) {
		self.write().set_meta_entry(entry);
	}
	pub fn get_meta_entry(&self, name: &str) -> Option<MetaEntry> {
		self.read().get_meta_entry(name)
	}
	pub fn meta(&self, name: &str) -> Option<String> {
		Some(self.get_meta_entry(name)?.get_value().to_owned())
	}
	pub fn remove_meta_entry(&self, name: &str) -> bool {
		self.write().remove_meta_entry(name)
	}
	pub fn meta_pairs(&self) -> Vec<(String, String)> {
		self.read().meta_pairs()
	}
	pub fn serialize(&self) -> Zeroizing<Vec<u8>> {
		self.read().serialize()
	}

	pub fn revision(&self) -> Option<u64> {
		self.meta("revision")?.parse().ok()
	}

	pub fn modified_ts(&self) -> u64 {
		self.meta("modified_ts")
			.and_then(|ts| ts.parse().ok())
			.unwrap_or_default()
	}

	/// Encrypts the database into the bytes of a vault file, advancing its
	/// bookkeeping: a modification time that never goes backwards, a fresh
	/// nonce, the next revision, the derivation cost recorded if it never
	/// was, and the AAD marker only in the marked form. `default_kdf` is the
	/// cost the database was opened with when none is recorded. A database
	/// or file over the budgets of ADR 0006 is refused unchanged.
	pub fn encode(&self, aad_form: bool, default_kdf: KdfParams) -> Result<Vec<u8>, FormatError> {
		self.save_with(aad_form, default_kdf, None, |_, _, _| {
			Ok::<(), FormatError>(())
		})
	}

	/// Stamp and encrypt a candidate while holding the store. The head
	/// commits its writer file and vault inside the callback. A failed
	/// callback restores the old encrypted records and revision.
	pub fn save_with<E: From<FormatError>>(
		&self,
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
			merge_record::SaveAction::Ordinary,
			persist,
		)
	}

	/// Saves a clear event in place of the change log. Refuses when this
	/// save would also commit other changes to the log.
	pub fn save_clearing_log_with<E: From<FormatError>>(
		&self,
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
			merge_record::SaveAction::ClearLog,
			persist,
		)
	}

	fn save_action<E: From<FormatError>>(
		&self,
		store: &mut Store<K>,
		aad_form: bool,
		default_kdf: KdfParams,
		writer: Option<[u8; 16]>,
		action: merge_record::SaveAction<'_>,
		persist: impl FnOnce(&[u8], Option<[u8; 16]>, u64) -> Result<(), E>,
	) -> Result<Vec<u8>, E> {
		if Self::check_save_budget(store).is_err() {
			store.check_history_free_budget(action)?;
		}
		let records = store.entries.entries.clone();
		let mut names = store.index_by_name.clone();
		let next_id = store.next_id;
		let result = (|| {
			let now = SystemTime::now()
				.duration_since(SystemTime::UNIX_EPOCH)
				.unwrap_or_default();
			let writer = store.stamp_save(
				writer,
				u64::try_from(now.as_millis()).unwrap_or(u64::MAX),
				action,
			)?;
			store.apply_history_caps();
			let (bytes, revision) = self.encode_store(store, aad_form, default_kdf)?;
			persist(&bytes, writer, revision)?;
			Ok(bytes)
		})();
		if result.is_err() {
			store.entries.entries = records;
			mem::swap(&mut store.index_by_name, &mut names);
			store.next_id = next_id;
		} else {
			store.saved_changes = store.change_point();
			store.pending_history.clear();
		}
		for (mut name, _) in names {
			name.zeroize();
		}
		result
	}

	fn check_save_budget(store: &Store<K>) -> Result<(), FormatError> {
		if store.entries.serialized_len() > format::MAX_DATABASE_BYTES
			|| store.entries.len() > format::MAX_RECORDS
			|| store
				.entries
				.record_lens()
				.any(|len| len > format::MAX_FIELD_BYTES)
		{
			return Err(FormatError::TooLarge);
		}
		Ok(())
	}

	fn encode_store(
		&self,
		store: &mut Store<K>,
		aad_form: bool,
		default_kdf: KdfParams,
	) -> Result<(Vec<u8>, u64), FormatError> {
		let meta_number = |store: &Store<K>, name| {
			store
				.get_meta_entry(name)
				.and_then(|entry| entry.get_value().parse::<u64>().ok())
				.unwrap_or_default()
		};
		let modified = now_seconds().max(meta_number(store, "modified_ts").saturating_add(1));
		store.set_meta_entry(MetaEntry::new("modified_ts", &modified.to_string()));
		// Older readers increment the nonce as a u128 after loading.
		let mut random = [0; 16];
		getrandom::fill(&mut random[..15]).expect("Nonce generation failed");
		let counter = u128::from_le_bytes(random).max(1);
		store.set_meta_entry(MetaEntry::new("nonce", &counter.to_string()));
		let mut nonce = [0u8; NONCE_SIZE];
		nonce[..16].copy_from_slice(&counter.to_le_bytes());
		let revision = meta_number(store, "revision")
			.checked_add(1)
			.ok_or(FormatError::TooLarge)?;
		store.set_meta_entry(MetaEntry::new("revision", &revision.to_string()));
		if store.get_meta_entry("kdf_m").is_none() {
			for (name, value) in default_kdf.meta_pairs() {
				store.set_meta_entry(MetaEntry::new(&name, &value));
			}
		}
		if aad_form {
			store.set_meta_entry(MetaEntry::new("format", &AAD_FORMAT.to_string()));
		} else {
			store.remove_meta_entry("format");
		}
		store.fit_history_budget()?;
		let compressed = crypto::compress(&store.serialize());
		let meta = store.meta_pairs();
		let aad = if aad_form {
			envelope_aad(&meta)
		} else {
			Vec::new()
		};
		let ciphertext = self
			.master_key
			.read()
			.unwrap_or_else(|e| e.into_inner())
			.with_key(|key| crypto::encrypt(&compressed, key, &nonce, &aad));
		let file = encode_envelope(&meta, &ciphertext);
		if file.len() > format::MAX_FILE_BYTES {
			return Err(FormatError::TooLarge);
		}
		Ok((file, revision))
	}

	/// Wipes the master key and every record; the database is empty after.
	pub fn zeroize(&self) {
		let mut store = self.write();
		self.master_key
			.read()
			.unwrap_or_else(|e| e.into_inner())
			.zeroize();
		store.zeroize();
	}
}

/// Which copy of a vault a session opened.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
	/// Neither copy existed; the database was created.
	New,
	Local,
	Remote,
}

/// A reason for the head to pause uploads after an unlock that succeeded:
/// writing over the other copy might lose something.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Caution {
	/// The preferred copy did not open and the other one did.
	OtherCopyFailed(Source),
	/// A legacy local copy won on its timestamp over a remote copy that
	/// carries a revision, as happens once during the rollout of revisions.
	LegacyLocalOverVersionedRemote,
}

/// An unlocked vault and how it came to be open.
pub struct Unlocked<K: KeyStore> {
	pub database: Database<K>,
	pub source: Source,
	/// The cost the opened copy was derived with, which a save records.
	pub cost: KdfParams,
	pub caution: Option<Caution>,
}

/// The copy `unlock` is about to open, for the head's key derivation: a
/// head with security keys reads the slots and asks a key for the roaming
/// secret before it derives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Candidate<'a> {
	pub source: Source,
	pub salt: &'a [u8; crypto::SALT_SIZE],
	pub cost: KdfParams,
	pub slots: &'a [crate::roaming::KeySlot],
}

/// What a head's key derivation came back with.
pub enum Derived<K, E> {
	Key(K),
	/// No key could be made for this copy, say none of its slots opened; the
	/// other copy is tried and the head pauses uploads if it opens.
	Unavailable,
	/// The user gave up; the unlock ends here, whatever the other copy.
	Canceled,
	/// The derivation itself failed; the unlock ends here.
	Failed(E),
}

/// Why no copy opened. `E` is the head's key derivation error.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UnlockError<E> {
	/// The two copies were made with different salts: another vault of the
	/// same name lives in the bucket.
	DifferentVault,
	Derive(E),
	/// The last copy tried did not open.
	Open(OpenError),
	/// No key could be made for the last copy tried.
	Unavailable,
	/// The user canceled the key derivation.
	Canceled,
}

impl<E> UnlockError<E> {
	/// Whether the other copy is still worth trying after this one.
	fn is_recoverable(&self) -> bool {
		matches!(self, Self::Open(_) | Self::Unavailable)
	}
}

impl<E: std::fmt::Display> std::fmt::Display for UnlockError<E> {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		match self {
			Self::DifferentVault => {
				f.write_str("A different vault already uses this name in the selected bucket.")
			}
			Self::Derive(err) => write!(f, "{err}"),
			Self::Open(err) => write!(f, "{err}"),
			Self::Unavailable => f.write_str("No security key opened this vault."),
			Self::Canceled => f.write_str("Unlock canceled."),
		}
	}
}

impl<E: std::fmt::Debug + std::fmt::Display> std::error::Error for UnlockError<E> {}

/// Opens the better of the local and remote copies, or creates the vault
/// when there is neither. `derive` turns a salt and a cost into the master
/// key; it runs once when both copies share a cost, which they do except
/// across a rekey. The preferred copy is tried first; when it fails and the
/// other opens, the result carries a caution so the head pauses uploads
/// instead of writing over a copy it could not read.
pub fn unlock<K: KeyStore, E>(
	db_name: &str,
	local: Option<Envelope>,
	remote: Option<Envelope>,
	default_cost: KdfParams,
	mut derive: impl FnMut(&Candidate<'_>) -> Derived<K, E>,
) -> Result<Unlocked<K>, UnlockError<E>> {
	let mut derive = |candidate: &Candidate<'_>| match derive(candidate) {
		Derived::Key(key) => Ok(key),
		Derived::Unavailable => Err(UnlockError::Unavailable),
		Derived::Canceled => Err(UnlockError::Canceled),
		Derived::Failed(err) => Err(UnlockError::Derive(err)),
	};
	let (first, second, caution) = match (local, remote) {
		(None, None) => {
			let mut salt = [0u8; crypto::SALT_SIZE];
			getrandom::fill(&mut salt).expect("Salt generation failed");
			let key = derive(&Candidate {
				source: Source::New,
				salt: &salt,
				cost: default_cost,
				slots: &[],
			})?;
			let database = Database::try_new(key, db_name, &salt)
				.map_err(|err| UnlockError::Open(OpenError::Memory(err.to_string())))?;
			return Ok(Unlocked {
				database,
				source: Source::New,
				cost: default_cost,
				caution: None,
			});
		}
		(Some(local), None) => ((local, Source::Local), None, None),
		(None, Some(remote)) => ((remote, Source::Remote), None, None),
		(Some(local), Some(remote)) => {
			if local.salt != remote.salt {
				return Err(UnlockError::DifferentVault);
			}
			let local_first = policy::prefer_local(&local, &remote);
			let caution = (local_first && remote.revision > local.revision)
				.then_some(Caution::LegacyLocalOverVersionedRemote);
			let local = (local, Source::Local);
			let remote = (remote, Source::Remote);
			if local_first {
				(local, Some(remote), caution)
			} else {
				(remote, Some(local), caution)
			}
		}
	};
	// A key that failed on one copy serves the other only when it was made
	// in the same context: same salt, same cost, same slots. Two copies of
	// one vault can differ in their slots after a backup key was added.
	let same_context = second.as_ref().is_some_and(|(alternate, _)| {
		alternate.salt == first.0.salt
			&& alternate.kdf == first.0.kdf
			&& alternate.slots == first.0.slots
	});
	let mut spare: Option<K> = None;
	let mut open =
		|envelope: &Envelope, source: Source| -> Result<(Database<K>, KdfParams), UnlockError<E>> {
			let cost = envelope.kdf;
			let key = match spare.take() {
				Some(key) if same_context => key,
				other => {
					if let Some(key) = other {
						key.zeroize();
					}
					derive(&Candidate {
						source,
						salt: &envelope.salt,
						cost,
						slots: &envelope.slots,
					})?
				}
			};
			match Database::open(envelope, key) {
				Ok(database) if database.meta("db_name").is_some() => Ok((database, cost)),
				Ok(database) => {
					database.zeroize();
					Err(UnlockError::Open(OpenError::Format(FormatError::Damaged)))
				}
				Err((key, err)) => {
					spare = Some(key);
					Err(UnlockError::Open(err))
				}
			}
		};
	let (candidate, source) = first;
	let outcome = match open(&candidate, source) {
		Ok((database, cost)) => Ok((database, cost, source, caution)),
		Err(err) => match second {
			Some((alternate, alternate_source)) if err.is_recoverable() => {
				open(&alternate, alternate_source).map(|(database, cost)| {
					(
						database,
						cost,
						alternate_source,
						Some(Caution::OtherCopyFailed(source)),
					)
				})
			}
			_ => Err(err),
		},
	};
	// A key left over from a failed attempt is wiped on every path out.
	if let Some(key) = spare.take() {
		key.zeroize();
	}
	let (database, source, cost, caution) = outcome.map(|(d, c, s, w)| (d, s, c, w))?;
	Ok(Unlocked {
		database,
		source,
		cost,
		caution,
	})
}

/// What `open_in_order` opened: the database, the cost it was derived
/// with, and its place in the order, 0 when the first copy opened.
pub struct OpenedCopy<K: KeyStore> {
	pub database: Database<K>,
	pub cost: KdfParams,
	pub index: usize,
}

/// Opens the first of several copies that opens, in the order given: the
/// order `sync::decide` chose (ADR 0088). `unlock` does the same for two.
/// A copy that does not decrypt, or for which no key can be made, passes
/// the turn to the next. A canceled or failed derivation ends the unlock.
/// A key that failed on one copy serves the next only when it was made in
/// the same context: same salt, same cost, same key slots. With no copy to
/// try, the answer is `Unavailable`.
pub fn open_in_order<K: KeyStore, E>(
	copies: &[(Envelope, Source)],
	derive: impl FnMut(&Candidate<'_>) -> Derived<K, E>,
) -> Result<OpenedCopy<K>, UnlockError<E>> {
	open_candidates(
		copies
			.iter()
			.map(|(envelope, source)| Ok((envelope, *source))),
		derive,
	)
}

/// Streaming version of `open_in_order` for heads that fetch each candidate on demand.
/// A recoverable read error skips that candidate while preserving its position in the order.
pub fn open_candidates<K: KeyStore, E, T: std::borrow::Borrow<Envelope>>(
	copies: impl IntoIterator<Item = Result<(T, Source), UnlockError<E>>>,
	mut derive: impl FnMut(&Candidate<'_>) -> Derived<K, E>,
) -> Result<OpenedCopy<K>, UnlockError<E>> {
	let mut spare = None;
	let mut outcome = Err(UnlockError::Unavailable);
	for (index, copy) in copies.into_iter().enumerate() {
		let (copy, source) = match copy {
			Ok(copy) => copy,
			Err(err) if err.is_recoverable() => {
				outcome = Err(err);
				continue;
			}
			Err(err) => {
				outcome = Err(err);
				break;
			}
		};
		let envelope = copy.borrow();
		let reused = spare
			.take()
			.and_then(|(key, salt, cost, slots): (K, _, _, Vec<_>)| {
				if salt == envelope.salt && cost == envelope.kdf && slots == envelope.slots {
					Some(key)
				} else {
					key.zeroize();
					None
				}
			});
		let key = match reused {
			Some(key) => key,
			None => match derive(&Candidate {
				source,
				salt: &envelope.salt,
				cost: envelope.kdf,
				slots: &envelope.slots,
			}) {
				Derived::Key(key) => key,
				Derived::Unavailable => {
					outcome = Err(UnlockError::Unavailable);
					continue;
				}
				Derived::Canceled => {
					outcome = Err(UnlockError::Canceled);
					break;
				}
				Derived::Failed(err) => {
					outcome = Err(UnlockError::Derive(err));
					break;
				}
			},
		};
		match Database::open(envelope, key) {
			Ok(database) if database.meta("db_name").is_some() => {
				outcome = Ok(OpenedCopy {
					database,
					cost: envelope.kdf,
					index,
				});
				break;
			}
			Ok(database) => {
				database.zeroize();
				outcome = Err(UnlockError::Open(OpenError::Format(FormatError::Damaged)));
			}
			Err((key, err)) => {
				spare = Some((key, envelope.salt, envelope.kdf, envelope.slots.clone()));
				outcome = Err(UnlockError::Open(err));
			}
		}
	}
	// A key left over from a failed attempt is wiped on every path out.
	if let Some((key, ..)) = spare.take() {
		key.zeroize();
	}
	outcome
}

#[cfg(test)]
pub(crate) mod tests {
	use super::*;
	use std::sync::Mutex;

	/// A heap key for tests: a wiping array behind a mutex.
	pub struct HeapKey(Mutex<Zeroizing<[u8; KEY_SIZE]>>);

	use std::convert::Infallible;

	impl KeyStore for HeapKey {
		type Error = Infallible;
		fn from_bytes(key: &[u8; KEY_SIZE]) -> Result<Self, Infallible> {
			Ok(Self(Mutex::new(Zeroizing::new(*key))))
		}
		fn with_key<T>(&self, f: impl FnOnce(&[u8; KEY_SIZE]) -> T) -> T {
			f(&self.0.lock().unwrap())
		}
		fn zeroize(&self) {
			self.0.lock().unwrap().zeroize();
		}
	}

	type Entry = PasswordEntry<HeapKey>;

	#[test]
	fn protected_bytes_clone_ciphertext_only_and_authenticate_context() {
		let key = try_fresh_key::<HeapKey>().unwrap();
		let plaintext = b"distinctive-password-123456789";
		let first = ProtectedBytes::seal(&key, plaintext, b"password");
		let second = ProtectedBytes::seal(&key, plaintext, b"password");
		assert_ne!(first.nonce, second.nonce);
		assert_ne!(first.ciphertext, second.ciphertext);
		assert!(
			!first
				.ciphertext
				.windows(plaintext.len())
				.any(|w| w == plaintext)
		);
		let cloned = first.clone();
		drop(first);
		assert_eq!(&*cloned.open(b"password"), plaintext);
		assert!(
			std::panic::catch_unwind(|| cloned.open(b"pin")).is_err(),
			"wrong context"
		);
		let mut altered = second.clone();
		altered.ciphertext[0] ^= 1;
		assert!(std::panic::catch_unwind(|| altered.open(b"password")).is_err());
	}

	#[test]
	fn secret_fields_are_absent_from_the_plaintext_atlas() {
		let mut entry = Entry::new();
		entry.set_password("secret");
		entry.set_pin("4567");
		entry.set_note("sensitive note");
		for id in SECRET_FIELDS {
			assert!(entry.fields.get(id).is_none());
		}
		let cloned = entry.clone();
		drop(entry);
		assert_eq!(cloned.get_password().as_str(), "secret");
		assert_eq!(cloned.get_field(field::PIN).as_str(), "4567");
		let restored = Entry::from(FieldAtlas::deserialize(&cloned.serialize()).unwrap());
		assert_eq!(restored.get_note().as_str(), "sensitive note");
		assert_eq!(restored.get_pin().as_str(), "4567");
		assert!(restored.created().is_some());
		let mut edited = restored;
		assert!(edited.set_field(field::URL, "https://x"));
		assert!(
			!edited.set_field(field::CREATED_TS, "1"),
			"timestamps are not editable"
		);
		assert_eq!(edited.get_url(), "https://x");
	}

	fn original_format_fixture() -> Vec<u8> {
		// The on-disk record of one entry, as every version has written it.
		let mut fields = Vec::new();
		for (id, text) in [
			(1u8, "example"),
			(2, "alice"),
			(3, "password 🔑"),
			(4, "1234"),
			(5, "private note"),
			(7, "test"),
		] {
			fields.push(id);
			fields.extend_from_slice(&(text.len() as u32).to_le_bytes());
			fields.extend_from_slice(text.as_bytes());
		}
		let mut bytes = vec![TAG_PASSWORD];
		bytes.extend_from_slice(&(fields.len() as u32).to_le_bytes());
		bytes.extend_from_slice(&fields);
		bytes
	}

	#[test]
	fn the_store_roundtrips_edits_deletes_and_reindexes_tags() {
		let fixture = original_format_fixture();
		let mut store = Store::<HeapKey>::deserialize(&fixture).unwrap();
		assert_eq!(&*store.serialize(), &fixture);
		let mut entry = store.get_password_entry_by_name("example").unwrap();
		assert_eq!(entry.get_password().as_str(), "password 🔑");
		assert_eq!(store.get_password_entries_by_tag("test").unwrap().len(), 1);
		entry.set_password("replacement");
		entry.set_tags("other");
		store.set_password_entry(entry);
		assert!(
			store.get_password_entries_by_tag("test").is_none(),
			"tags are reindexed on edit"
		);
		assert_eq!(store.query("other").unwrap().get_name(), "example");
		let reloaded = Store::<HeapKey>::deserialize(&store.serialize()).unwrap();
		assert_eq!(
			reloaded
				.get_password_entry_by_name("example")
				.unwrap()
				.get_password()
				.as_str(),
			"replacement"
		);
		assert_eq!(
			reloaded
				.get_password_entry_by_name("example")
				.unwrap()
				.get_note()
				.as_str(),
			"private note"
		);
		let mut second = Entry::new();
		second.set_name("other");
		second.set_tags("other, x");
		store.set_password_entry(second);
		assert_eq!(store.names(), ["example", "other"]);
		assert_eq!(store.next("example").unwrap().get_name(), "other");
		assert_eq!(store.previous("other").unwrap().get_name(), "example");
		assert!(store.next("other").is_none());
		assert_eq!(store.query("other.2").unwrap().get_name(), "other");
		// Find: names containing the text, any case, and exact tags, in
		// navigation order, without opening a record.
		assert_eq!(
			store.find("other"),
			["example", "other"],
			"a tag and a name"
		);
		assert_eq!(store.find("OTH"), ["other"], "names ignore case");
		assert_eq!(store.find("xam"), ["example"]);
		assert_eq!(store.find("x"), ["example", "other"]);
		assert!(store.find("  ").is_empty());
		assert!(store.find("missing").is_empty());
		assert!(store.delete_password_entry("example"));
		assert!(!store.delete_password_entry("example"));
		assert_eq!(store.get_password_entries_by_tag("other").unwrap().len(), 1);
		assert!(
			Store::<HeapKey>::deserialize(&[9, 0, 0, 0, 0]).is_err(),
			"unknown tags are refused"
		);
		let mut binary = FieldAtlas::default();
		binary.set(field::NAME, b"x");
		binary.set(field::PASSWORD, &[0xff, 0xfe]);
		let record = format::serialize_entries(std::iter::once((
			TAG_PASSWORD,
			binary.serialize().as_slice(),
		)));
		assert_eq!(
			Store::<HeapKey>::deserialize(&record).err(),
			Some(OpenError::Format(FormatError::Damaged)),
			"non-text secrets are refused at open"
		);
		store.zeroize();
		assert!(store.entries.is_empty());
		assert!(store.index_by_name.is_empty());
	}

	/// K7: an opened vault holds no entry plaintext. Every record sits in the
	/// atlas as ciphertext, and an entry's secret is in the clear only inside
	/// the Zeroizing buffer a getter returns.
	#[test]
	fn an_opened_store_holds_only_ciphertext() {
		let fixture = original_format_fixture();
		let store = Store::<HeapKey>::deserialize(&fixture).unwrap();
		for needle in [
			"password 🔑".as_bytes(),
			b"private note",
			b"example",
			b"alice",
		] {
			for (_, sealed) in store.entries.entries.values() {
				assert!(
					!sealed.ciphertext.windows(needle.len()).any(|w| w == needle),
					"record plaintext in the atlas"
				);
			}
		}
		assert_eq!(store.entries.len(), 1);
		let entry = store.get_password_entry_by_name("example").unwrap();
		assert!(entry.fields.get(field::PASSWORD).is_none());
		assert_eq!(entry.get_password().as_str(), "password 🔑");
	}

	#[test]
	fn a_database_encodes_and_reopens_through_the_envelope() {
		let key = HeapKey::from_bytes(&[42; KEY_SIZE]).unwrap();
		let db = Database::new(key, "example", &[7; crypto::SALT_SIZE]);
		let mut entry = Entry::new();
		entry.set_name("bank");
		entry.set_password("hunter2");
		db.set_password_entry(entry);
		let file = db.encode(false, KdfParams::DEBUG).unwrap();
		let envelope = Envelope::parse(&file, KdfParams::RELEASE).unwrap();
		assert_eq!(envelope.revision, Some(1));
		assert_eq!(
			envelope.kdf,
			KdfParams::DEBUG,
			"the opening cost was recorded"
		);
		assert!(envelope.aad.is_empty());
		let before = db.modified_ts();
		let second = Envelope::parse(
			&db.encode(false, KdfParams::DEBUG).unwrap(),
			KdfParams::DEBUG,
		)
		.unwrap();
		assert_eq!(second.revision, Some(2));
		assert!(second.modified > before - 1, "time never goes backwards");
		assert_ne!(second.nonce, envelope.nonce);
		let reopened = Database::open(&envelope, HeapKey::from_bytes(&[42; KEY_SIZE]).unwrap())
			.unwrap_or_else(|_| panic!("reopens"));
		assert_eq!(reopened.meta("db_name").as_deref(), Some("example"));
		assert_eq!(
			reopened
				.get_password_entry_by_name("bank")
				.unwrap()
				.get_password()
				.as_str(),
			"hunter2"
		);
		assert!(
			Database::open(&envelope, HeapKey::from_bytes(&[1; KEY_SIZE]).unwrap()).is_err(),
			"the key comes back on failure"
		);
		let marked = Envelope::parse(
			&db.encode(true, KdfParams::DEBUG).unwrap(),
			KdfParams::DEBUG,
		)
		.unwrap();
		assert!(!marked.aad.is_empty());
		assert!(Database::open(&marked, HeapKey::from_bytes(&[42; KEY_SIZE]).unwrap()).is_ok());
		db.zeroize();
		assert!(db.names().is_empty());
	}

	/// A vault file with exactly the meta entries the database holds: the
	/// save path's cryptography without its bookkeeping, for copies whose
	/// revision and timestamps a test wants to control.
	fn file_as_is(db: &Database<HeapKey>, outer_revision: Option<&str>) -> Vec<u8> {
		let counter: u128 = db.meta("nonce").unwrap().parse().unwrap();
		let mut nonce = [0u8; NONCE_SIZE];
		nonce[..16].copy_from_slice(&counter.to_le_bytes());
		let compressed = crypto::compress(&db.serialize());
		let ciphertext = db
			.master_key
			.read()
			.unwrap()
			.with_key(|key| crypto::encrypt(&compressed, key, &nonce, &[]));
		let mut meta = db.meta_pairs();
		if let Some(revision) = outer_revision {
			for (name, value) in &mut meta {
				if name == "revision" {
					*value = revision.to_owned();
				}
			}
		}
		encode_envelope(&meta, &ciphertext)
	}

	#[test]
	fn a_save_over_budget_is_refused_and_leaves_the_bookkeeping_alone() {
		let db = Database::new(
			HeapKey::from_bytes(&[3; KEY_SIZE]).unwrap(),
			"big",
			&[1; 32],
		);
		let mut entry = Entry::new();
		entry.set_name("note");
		db.set_password_entry(entry);
		let before = (db.revision(), db.modified_ts());
		// A record whose plaintext would be one byte over the budget, placed
		// in the atlas as ciphertext: the guard measures without opening it,
		// which is also what keeps this test cheap in a debug build.
		let (id, (tag, sealed)) = {
			let store = db.read();
			let (id, (tag, sealed)) = store.entries.entries.iter().next().unwrap();
			(*id, (*tag, sealed.clone()))
		};
		let oversized = ProtectedBytes {
			ciphertext: vec![0; format::MAX_DATABASE_BYTES - 5 + 1 + 16],
			nonce: sealed.nonce,
			key: Arc::clone(&sealed.key),
		};
		db.write().entries.entries.insert(id + 1, (tag, oversized));
		assert_eq!(
			db.encode(false, KdfParams::DEBUG).err(),
			Some(FormatError::TooLarge)
		);
		assert_eq!((db.revision(), db.modified_ts()), before);
		db.write().entries.entries.remove(&(id + 1));
		assert!(db.encode(false, KdfParams::DEBUG).is_ok());
		// Exactly at the boundary before bookkeeping on a database never saved:
		// the first save adds revision and cost entries, which push it over,
		// so the save is refused and the bookkeeping left absent.
		let fresh = Database::new(
			HeapKey::from_bytes(&[4; KEY_SIZE]).unwrap(),
			"edge",
			&[2; 32],
		);
		let mut entry = Entry::new();
		entry.set_name("x");
		fresh.set_password_entry(entry);
		let (fid, (ftag, fsealed)) = {
			let store = fresh.read();
			let (id, (tag, sealed)) = store.entries.entries.iter().next_back().unwrap();
			(*id, (*tag, sealed.clone()))
		};
		let room = format::MAX_DATABASE_BYTES - fresh.read().entries.serialized_len();
		let boundary = ProtectedBytes {
			ciphertext: vec![0; room - 5 + 16],
			nonce: fsealed.nonce,
			key: Arc::clone(&fsealed.key),
		};
		fresh
			.write()
			.entries
			.entries
			.insert(fid + 1, (ftag, boundary));
		assert_eq!(
			fresh.read().entries.serialized_len(),
			format::MAX_DATABASE_BYTES
		);
		let before = (fresh.revision(), fresh.modified_ts(), fresh.meta("kdf_m"));
		assert_eq!(
			fresh.encode(false, KdfParams::DEBUG).err(),
			Some(FormatError::TooLarge)
		);
		assert_eq!(
			(fresh.revision(), fresh.modified_ts(), fresh.meta("kdf_m")),
			before
		);
		assert_eq!(before.0, None, "revision stays absent");
		// One record over the field budget is refused even when the database
		// as a whole is within its budget: the reader would refuse it.
		let one_field = ProtectedBytes {
			ciphertext: vec![0; format::MAX_FIELD_BYTES + 1 + 16],
			nonce: sealed.nonce,
			key: Arc::clone(&sealed.key),
		};
		db.write().entries.entries.insert(id + 1, (tag, one_field));
		assert_eq!(
			db.encode(false, KdfParams::DEBUG).err(),
			Some(FormatError::TooLarge)
		);
		db.write().entries.entries.remove(&(id + 1));
	}

	#[test]
	fn a_set_cost_is_recorded_and_kept_through_saves() {
		let salt = [1u8; crypto::SALT_SIZE];
		let db = Database::new(test_key(&salt, KdfParams::DEBUG), "example", &salt);
		let first = db.encode(false, KdfParams::DEBUG).unwrap();
		assert_eq!(
			Envelope::parse(&first, KdfParams::RELEASE).unwrap().kdf,
			KdfParams::DEBUG
		);
		db.set_kdf(KdfParams::STRONG);
		for _ in 0..2 {
			let file = db.encode(false, KdfParams::DEBUG).unwrap();
			assert_eq!(
				Envelope::parse(&file, KdfParams::DEBUG).unwrap().kdf,
				KdfParams::STRONG
			);
		}
	}

	#[test]
	fn the_open_key_is_recognized_and_any_other_is_not() {
		let salt = [1u8; crypto::SALT_SIZE];
		let db = Database::new(test_key(&salt, KdfParams::DEBUG), "example", &salt);
		let mut key = [0u8; KEY_SIZE];
		test_key(&salt, KdfParams::DEBUG).with_key(|bytes| key = *bytes);
		assert!(db.is_master_key(&key));
		for index in [0, KEY_SIZE - 1] {
			let mut other = key;
			other[index] ^= 1;
			assert!(!db.is_master_key(&other));
		}
		// After a rekey only the new key is the open one.
		let new_salt = [2u8; crypto::SALT_SIZE];
		db.rekey(test_key(&new_salt, KdfParams::DEBUG), &new_salt);
		assert!(!db.is_master_key(&key));
	}

	#[test]
	fn a_rekeyed_database_opens_only_under_the_new_key_and_names_the_new_salt() {
		let old_salt = [1u8; crypto::SALT_SIZE];
		let new_salt = [2u8; crypto::SALT_SIZE];
		let db = Database::new(test_key(&old_salt, KdfParams::DEBUG), "example", &old_salt);
		let mut entry = Entry::new();
		entry.set_name("kept");
		entry.set_password("through the rekey");
		db.set_password_entry(entry);
		assert_eq!(db.salt(), Some(old_salt));
		let before = db.encode(false, KdfParams::DEBUG).unwrap();
		db.rekey(test_key(&new_salt, KdfParams::DEBUG), &new_salt);
		assert_eq!(db.salt(), Some(new_salt));
		let after = db.encode(false, KdfParams::DEBUG).unwrap();
		let parse = |file: &[u8]| Envelope::parse(file, KdfParams::DEBUG).unwrap();
		assert_eq!(parse(&before).salt, old_salt);
		assert_eq!(parse(&after).salt, new_salt);
		assert!(parse(&after).revision > parse(&before).revision);
		assert!(Database::open(&parse(&after), test_key(&old_salt, KdfParams::DEBUG)).is_err());
		let reopened = Database::open(&parse(&after), test_key(&new_salt, KdfParams::DEBUG))
			.map_err(|(_, e)| e)
			.unwrap();
		assert_eq!(
			reopened
				.get_password_entry_by_name("kept")
				.unwrap()
				.get_password()
				.as_str(),
			"through the rekey"
		);
		// The old file still opens under the old key: a copy from before the
		// rekey is a copy, not a corruption.
		assert!(Database::open(&parse(&before), test_key(&old_salt, KdfParams::DEBUG)).is_ok());
	}

	/// A deterministic test key from the salt and cost, as a head's
	/// derivation would make one.
	fn test_key(salt: &[u8; 32], cost: KdfParams) -> HeapKey {
		let mut bytes = [0u8; KEY_SIZE];
		bytes.copy_from_slice(
			blake3::hash(&[salt.as_slice(), &cost.m_cost.to_le_bytes()].concat()).as_bytes(),
		);
		HeapKey::from_bytes(&bytes).unwrap()
	}

	/// A vault whose envelope carries key slots, as a head with security keys
	/// would save it: the slots are meta entries, the key takes the roaming
	/// secret.
	fn slotted_vault(roaming: &[u8; 32], hmac_secrets: &[[u8; 32]]) -> (Vec<u8>, HeapKey) {
		slotted_vault_at(roaming, hmac_secrets, SLOTTED_SAVED_AT)
	}

	/// A save time well past any test run, so every copy made with it carries
	/// the same timestamp: a save never stamps a time below the stored one.
	const SLOTTED_SAVED_AT: u64 = 4_000_000_000;

	fn slotted_vault_at(
		roaming: &[u8; 32],
		hmac_secrets: &[[u8; 32]],
		saved_at: u64,
	) -> (Vec<u8>, HeapKey) {
		use crate::roaming::{KeySlot, UvMode};
		let salt = [5u8; crypto::SALT_SIZE];
		let key = test_roaming_key(&salt, roaming);
		let db = Database::new(key, "example", &salt);
		for (index, secret) in hmac_secrets.iter().enumerate() {
			let slot = KeySlot::wrap(
				UvMode::Verified,
				&[index as u8 + 1; 16],
				[index as u8; 32],
				secret,
				roaming,
			)
			.unwrap();
			db.set_meta_entry(MetaEntry::new(&KeySlot::entry_name(index), &slot.encode()));
		}
		// The save stamps one second past this, whatever the clock says.
		db.set_meta_entry(MetaEntry::new("modified_ts", &(saved_at - 1).to_string()));
		let file = db.encode(false, KdfParams::DEBUG).unwrap();
		(file, test_roaming_key(&salt, roaming))
	}

	fn test_roaming_key(salt: &[u8; 32], roaming: &[u8; 32]) -> HeapKey {
		let mut bytes = [0u8; KEY_SIZE];
		bytes.copy_from_slice(blake3::hash(&[salt.as_slice(), roaming].concat()).as_bytes());
		HeapKey::from_bytes(&bytes).unwrap()
	}

	#[test]
	fn unlock_hands_the_slots_to_the_head_and_reuses_a_key_only_in_the_same_context() {
		let roaming = [0x33u8; 32];
		let secret_a = [0xA1u8; 32];
		let secret_b = [0xB2u8; 32];
		let (one_slot, _) = slotted_vault(&roaming, &[secret_a]);
		let (two_slots, _) = slotted_vault(&roaming, &[secret_a, secret_b]);
		let parse = |file: &[u8]| Envelope::parse(file, KdfParams::DEBUG).unwrap();
		assert_eq!(parse(&one_slot).slots.len(), 1);
		assert_eq!(parse(&two_slots).slots.len(), 2);

		// A head that holds key B: it opens only the copy that has B's slot.
		let seen = std::cell::RefCell::new(Vec::new());
		let mut with_b = |candidate: &Candidate<'_>| -> Derived<HeapKey, Infallible> {
			seen.borrow_mut()
				.push((candidate.source, candidate.slots.len()));
			match candidate
				.slots
				.iter()
				.find_map(|slot| slot.unwrap(&secret_b))
			{
				Some(r) => Derived::Key(test_roaming_key(candidate.salt, &r)),
				None => Derived::Unavailable,
			}
		};
		// Both copies carry the same pinned save time, so local wins the tie
		// whatever the clock does between the two saves. It has no slot for
		// B, so the remote copy opens and uploads are paused.
		let opened = unlock(
			"example",
			Some(parse(&one_slot)),
			Some(parse(&two_slots)),
			KdfParams::DEBUG,
			&mut with_b,
		)
		.unwrap();
		assert_eq!(opened.source, Source::Remote);
		assert_eq!(
			opened.caution,
			Some(Caution::OtherCopyFailed(Source::Local))
		);
		assert_eq!(
			*seen.borrow(),
			vec![(Source::Local, 1), (Source::Remote, 2)]
		);
		opened.database.zeroize();

		// Alone, the copy without B's slot is unavailable, not a decryption error.
		assert_eq!(
			unlock(
				"example",
				Some(parse(&one_slot)),
				None,
				KdfParams::DEBUG,
				&mut with_b
			)
			.err(),
			Some(UnlockError::Unavailable)
		);

		// A wrong roaming secret opens neither copy; the key made for the
		// first copy is not reused on the second because their slots differ.
		let derivations = std::cell::Cell::new(0);
		let mut wrong = |candidate: &Candidate<'_>| -> Derived<HeapKey, Infallible> {
			derivations.set(derivations.get() + 1);
			Derived::Key(test_roaming_key(candidate.salt, &[0x34u8; 32]))
		};
		assert_eq!(
			unlock(
				"example",
				Some(parse(&one_slot)),
				Some(parse(&two_slots)),
				KdfParams::DEBUG,
				&mut wrong
			)
			.err(),
			Some(UnlockError::Open(OpenError::Decryption))
		);
		assert_eq!(derivations.get(), 2, "different slots, no reuse");
		derivations.set(0);
		assert_eq!(
			unlock(
				"example",
				Some(parse(&two_slots)),
				Some(parse(&two_slots)),
				KdfParams::DEBUG,
				&mut wrong
			)
			.err(),
			Some(UnlockError::Open(OpenError::Decryption))
		);
		assert_eq!(derivations.get(), 1, "same slots, the key is reused");

		// Cancellation ends the unlock even with a second copy present.
		let asked = std::cell::Cell::new(0);
		let mut cancel = |_: &Candidate<'_>| -> Derived<HeapKey, Infallible> {
			asked.set(asked.get() + 1);
			Derived::Canceled
		};
		assert_eq!(
			unlock(
				"example",
				Some(parse(&one_slot)),
				Some(parse(&two_slots)),
				KdfParams::DEBUG,
				&mut cancel
			)
			.err(),
			Some(UnlockError::Canceled)
		);
		assert_eq!(asked.get(), 1);

		// Stripping the slots leaves a file the password alone cannot open.
		let stripped = {
			let envelope = parse(&two_slots);
			let db = Database::open(&envelope, test_roaming_key(&envelope.salt, &roaming))
				.map_err(|(_, e)| e)
				.unwrap();
			db.remove_meta_entry("fido_slot_1");
			db.remove_meta_entry("fido_slot_2");
			db.encode(false, KdfParams::DEBUG).unwrap()
		};
		let envelope = parse(&stripped);
		assert!(envelope.slots.is_empty());
		let mut plain = |candidate: &Candidate<'_>| -> Derived<HeapKey, Infallible> {
			Derived::Key(test_key(candidate.salt, candidate.cost))
		};
		assert_eq!(
			unlock(
				"example",
				Some(envelope),
				None,
				KdfParams::DEBUG,
				&mut plain
			)
			.err(),
			Some(UnlockError::Open(OpenError::Decryption))
		);
	}

	#[test]
	fn a_new_vault_records_the_creation_cost_and_saves_keep_any_recorded_cost() {
		let derived = std::cell::Cell::new(None);
		let mut derive = |candidate: &Candidate<'_>| -> Derived<HeapKey, Infallible> {
			derived.set(Some(candidate.cost));
			Derived::Key(test_key(candidate.salt, candidate.cost))
		};
		let created = unlock("example", None, None, KdfParams::CREATE, &mut derive).unwrap();
		assert_eq!(
			derived.get(),
			Some(KdfParams::CREATE),
			"derived at the creation cost"
		);
		let db = created.database;
		let file = db.encode(true, KdfParams::CREATE).unwrap();
		let envelope = Envelope::parse(&file, KdfParams::RELEASE).unwrap();
		assert_eq!(envelope.kdf, KdfParams::CREATE);
		assert_eq!(
			[db.meta("kdf_m"), db.meta("kdf_t"), db.meta("kdf_p")],
			[Some("262144".into()), Some("3".into()), Some("1".into())]
		);
		// A later save on a release build passes the legacy fallback; the
		// recorded cost wins.
		let saved = db.encode(true, KdfParams::RELEASE).unwrap();
		assert_eq!(
			Envelope::parse(&saved, KdfParams::RELEASE).unwrap().kdf,
			KdfParams::CREATE
		);
		// A vault already recording 4 GiB keeps it.
		let key = HeapKey::from_bytes(&[42; KEY_SIZE]).unwrap();
		let old = Database::new(key, "old", &[7; crypto::SALT_SIZE]);
		old.encode(false, KdfParams::RELEASE).unwrap();
		let resaved = old.encode(false, KdfParams::CREATE).unwrap();
		assert_eq!(
			Envelope::parse(&resaved, KdfParams::CREATE).unwrap().kdf,
			KdfParams::RELEASE
		);
	}

	#[test]
	fn open_candidates_reuses_the_spare_across_a_read_error_and_stops_on_cancellation() {
		let salt = [7; crypto::SALT_SIZE];
		let cost = KdfParams::DEBUG;
		let db = Database::new(test_key(&salt, cost), "example", &salt);
		let file = db.encode(false, cost).unwrap();
		let good = Envelope::parse(&file, cost).unwrap();
		let mut damaged = good.clone();
		damaged.ciphertext[0] ^= 1;

		let mut derivations = 0;
		let derive = |candidate: &Candidate<'_>| -> Derived<HeapKey, Infallible> {
			derivations += 1;
			Derived::Key(test_key(candidate.salt, candidate.cost))
		};
		let opened = open_candidates(
			[
				Ok((&damaged, Source::Remote)),
				Err(UnlockError::Unavailable),
				Ok((&good, Source::Local)),
			],
			derive,
		)
		.unwrap();
		assert_eq!(opened.index, 2);
		assert_eq!(opened.database.meta("db_name").as_deref(), Some("example"));
		assert_eq!(derivations, 1);

		let mut reads = [
			Ok((&damaged, Source::Remote)),
			Err(UnlockError::Canceled),
			Ok((&good, Source::Local)),
		]
		.into_iter();
		let result = open_candidates(&mut reads, |candidate| {
			Derived::<_, Infallible>::Key(test_key(candidate.salt, candidate.cost))
		});
		assert_eq!(result.err(), Some(UnlockError::Canceled));
		assert_eq!(
			reads.len(),
			1,
			"canceling a read leaves the next copy unread"
		);
	}

	#[test]
	fn open_in_order_keeps_the_order_and_reuses_a_key_only_in_its_context() {
		let derivations = std::cell::Cell::new(0);
		let mut counted = |candidate: &Candidate<'_>| -> Derived<HeapKey, Infallible> {
			derivations.set(derivations.get() + 1);
			Derived::Key(test_key(candidate.salt, candidate.cost))
		};
		let created = unlock("example", None, None, KdfParams::DEBUG, &mut counted).unwrap();
		let mut entry = Entry::new();
		entry.set_name("first");
		created.database.set_password_entry(entry);
		let older = created.database.encode(false, KdfParams::DEBUG).unwrap();
		let mut entry = Entry::new();
		entry.set_name("second");
		created.database.set_password_entry(entry);
		let newer = created.database.encode(false, KdfParams::DEBUG).unwrap();
		let damaged = file_as_is(&created.database, Some("9"));
		let parse = |file: &[u8]| Envelope::parse(file, KdfParams::DEBUG).unwrap();

		// The order given is kept, even with a newer copy behind.
		derivations.set(0);
		let opened = open_in_order(
			&[
				(parse(&older), Source::Remote),
				(parse(&newer), Source::Local),
			],
			&mut counted,
		)
		.unwrap();
		assert_eq!((opened.index, opened.database.names().len()), (0, 1));
		assert_eq!(opened.cost, KdfParams::DEBUG);
		assert_eq!(derivations.get(), 1);

		// A damaged first copy passes the turn; the key serves the next.
		derivations.set(0);
		let opened = open_in_order(
			&[
				(parse(&damaged), Source::Remote),
				(parse(&damaged), Source::Remote),
				(parse(&newer), Source::Local),
			],
			&mut counted,
		)
		.unwrap();
		assert_eq!((opened.index, opened.database.names().len()), (2, 2));
		assert_eq!(derivations.get(), 1);

		// A copy of another salt gets its own derivation.
		let salt = [3u8; crypto::SALT_SIZE];
		let other = Database::new(
			HeapKey::from_bytes(&[9; KEY_SIZE]).unwrap(),
			"example",
			&salt,
		);
		let other = other.encode(false, KdfParams::DEBUG).unwrap();
		derivations.set(0);
		let opened = open_in_order(
			&[
				(parse(&other), Source::Remote),
				(parse(&older), Source::Local),
			],
			&mut counted,
		)
		.unwrap();
		assert_eq!(opened.index, 1);
		assert_eq!(derivations.get(), 2);

		// Every copy failing gives the last failure; none gives Unavailable.
		assert_eq!(
			open_in_order(&[(parse(&damaged), Source::Remote)], &mut counted).err(),
			Some(UnlockError::Open(OpenError::Decryption))
		);
		assert_eq!(
			open_in_order::<HeapKey, Infallible>(&[], &mut counted).err(),
			Some(UnlockError::Unavailable)
		);

		// No key for a copy passes the turn; a cancel ends the unlock.
		let mut calls = 0;
		let unavailable_first = |candidate: &Candidate<'_>| -> Derived<HeapKey, Infallible> {
			calls += 1;
			if calls == 1 {
				Derived::Unavailable
			} else {
				Derived::Key(test_key(candidate.salt, candidate.cost))
			}
		};
		let opened = open_in_order(
			&[
				(parse(&newer), Source::Remote),
				(parse(&older), Source::Local),
			],
			unavailable_first,
		)
		.unwrap();
		assert_eq!(opened.index, 1);
		let canceled = |_: &Candidate<'_>| -> Derived<HeapKey, Infallible> { Derived::Canceled };
		assert_eq!(
			open_in_order(
				&[
					(parse(&newer), Source::Remote),
					(parse(&older), Source::Local)
				],
				canceled
			)
			.err(),
			Some(UnlockError::Canceled)
		);
	}

	#[test]
	fn unlock_orders_the_copies_falls_back_and_derives_once() {
		let derivations = std::cell::Cell::new(0);
		let mut counted = |candidate: &Candidate<'_>| -> Derived<HeapKey, Infallible> {
			derivations.set(derivations.get() + 1);
			Derived::Key(test_key(candidate.salt, candidate.cost))
		};
		let created = unlock("example", None, None, KdfParams::DEBUG, &mut counted).unwrap();
		assert_eq!((created.source, created.caution), (Source::New, None));
		assert_eq!(created.database.meta("db_name").as_deref(), Some("example"));
		let mut entry = Entry::new();
		entry.set_name("first");
		created.database.set_password_entry(entry);
		let older = created.database.encode(false, KdfParams::DEBUG).unwrap();
		let mut entry = Entry::new();
		entry.set_name("second");
		created.database.set_password_entry(entry);
		let newer = created.database.encode(false, KdfParams::DEBUG).unwrap();
		let parse = |file: &[u8]| Envelope::parse(file, KdfParams::DEBUG).unwrap();
		derivations.set(0);
		let opened = unlock(
			"example",
			Some(parse(&older)),
			Some(parse(&newer)),
			KdfParams::DEBUG,
			&mut counted,
		)
		.unwrap();
		assert_eq!((opened.source, opened.caution), (Source::Remote, None));
		assert_eq!(opened.database.names().len(), 2);
		assert_eq!(opened.cost, KdfParams::DEBUG);
		assert_eq!(derivations.get(), 1);
		let opened = unlock(
			"example",
			Some(parse(&newer)),
			Some(parse(&older)),
			KdfParams::DEBUG,
			&mut counted,
		)
		.unwrap();
		assert_eq!(opened.source, Source::Local);
		let opened = unlock(
			"example",
			Some(parse(&older)),
			Some(parse(&older)),
			KdfParams::DEBUG,
			&mut counted,
		)
		.unwrap();
		assert_eq!(opened.source, Source::Local, "local wins a tie");
		let opened = unlock(
			"example",
			None,
			Some(parse(&older)),
			KdfParams::DEBUG,
			&mut counted,
		)
		.unwrap();
		assert_eq!(opened.source, Source::Remote);

		// The preferred copy fails its mirror check; the other opens under
		// the same key, derived once.
		let damaged = file_as_is(&opened.database, Some("9"));
		derivations.set(0);
		let recovered = unlock(
			"example",
			Some(parse(&older)),
			Some(parse(&damaged)),
			KdfParams::DEBUG,
			&mut counted,
		)
		.unwrap();
		assert_eq!(recovered.source, Source::Local);
		assert_eq!(
			recovered.caution,
			Some(Caution::OtherCopyFailed(Source::Remote))
		);
		assert_eq!(derivations.get(), 1);
		assert_eq!(
			unlock(
				"example",
				None,
				Some(parse(&damaged)),
				KdfParams::DEBUG,
				&mut counted
			)
			.err(),
			Some(UnlockError::Open(OpenError::Decryption))
		);
		let wrong = |_: &Candidate<'_>| -> Derived<HeapKey, Infallible> {
			Derived::Key(HeapKey::from_bytes(&[1; KEY_SIZE]).unwrap())
		};
		assert_eq!(
			unlock(
				"example",
				Some(parse(&older)),
				None,
				KdfParams::DEBUG,
				wrong
			)
			.err(),
			Some(UnlockError::Open(OpenError::Decryption))
		);
		let failing =
			|_: &Candidate<'_>| -> Derived<HeapKey, &'static str> { Derived::Failed("no memory") };
		assert_eq!(
			unlock(
				"example",
				Some(parse(&older)),
				None,
				KdfParams::DEBUG,
				failing
			)
			.err(),
			Some(UnlockError::Derive("no memory"))
		);

		// A copy from another vault of the same name.
		let other = unlock("example", None, None, KdfParams::DEBUG, &mut counted).unwrap();
		let foreign = other.database.encode(false, KdfParams::DEBUG).unwrap();
		assert_eq!(
			unlock(
				"example",
				Some(parse(&older)),
				Some(parse(&foreign)),
				KdfParams::DEBUG,
				&mut counted
			)
			.err(),
			Some(UnlockError::DifferentVault)
		);

		// A legacy local copy, newer by timestamp, over a versioned remote.
		let db = &opened.database;
		db.set_meta_entry(MetaEntry::new("revision", "5"));
		db.set_meta_entry(MetaEntry::new("modified_ts", "100"));
		let versioned = file_as_is(db, None);
		db.remove_meta_entry("revision");
		db.set_meta_entry(MetaEntry::new("modified_ts", "200"));
		let legacy = file_as_is(db, None);
		let legacy_envelope = parse(&legacy);
		assert_eq!(legacy_envelope.revision, None);
		let rollout = unlock(
			"example",
			Some(legacy_envelope),
			Some(parse(&versioned)),
			KdfParams::DEBUG,
			&mut counted,
		)
		.unwrap();
		assert_eq!(rollout.source, Source::Local);
		assert_eq!(
			rollout.caution,
			Some(Caution::LegacyLocalOverVersionedRemote)
		);
		let settled = unlock(
			"example",
			Some(parse(&versioned)),
			Some(parse(&legacy)),
			KdfParams::DEBUG,
			&mut counted,
		)
		.unwrap();
		assert_eq!(
			(settled.source, settled.caution),
			(Source::Remote, None),
			"a legacy remote never pauses uploads"
		);
	}

	/// A vault's plaintext records as v0.3.0 wrote them (ADR 0054); the
	/// files were captured from the v0.3.0 code paths both heads use.
	fn v030(name: &str) -> Store<HeapKey> {
		let hex = match name {
			"written" => include_str!("../tests/fixtures/v0.3.0-bitcoin-written.hex"),
			"same_name" => include_str!("../tests/fixtures/v0.3.0-bitcoin-same_name.hex"),
			"new_name" => include_str!("../tests/fixtures/v0.3.0-bitcoin-new_name.hex"),
			"renamed" => include_str!("../tests/fixtures/v0.3.0-bitcoin-renamed.hex"),
			_ => unreachable!(),
		};
		Store::deserialize(&hex::decode(hex.trim()).unwrap()).unwrap()
	}

	const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
	const DESCRIPTOR: &str = "wpkh([73c5da0a/84'/0'/0']xpub6CatWdiZiodmUeTDp8LT5or8nmbKNcuyvz7WyksVFkKB4RHwCD3XyuvPEbvqAQY3rAPshWcMLoP2fMFMKHPJ4ZeZXYVUhLv1VMrjPC7PW6V/0/*)#wc3n3van";

	fn assert_whole_backup(entry: &Entry) {
		assert!(entry.is_bitcoin());
		assert_eq!(*entry.get_password(), PHRASE);
		assert_eq!(*entry.get_pin(), "fixture passphrase");
		assert_eq!(*entry.get_descriptor(), DESCRIPTOR);
		assert_eq!(entry.get_fingerprint(), "73c5da0a");
		assert_eq!(entry.get_derivation_path(), "m/84'/0'/0'");
		for id in SECRET_FIELDS {
			assert!(entry.fields.get(id).is_none(), "field {id} sealed");
		}
	}

	#[test]
	fn a_bitcoin_entry_written_or_edited_by_v030_keeps_every_field() {
		let written = v030("written");
		let entry = written.get_password_entry_by_name("cold storage").unwrap();
		assert_whole_backup(&entry);
		assert!(entry.get_note().starts_with("Coldcard"));
		// This build writes the same records it reads.
		let again = Store::<HeapKey>::deserialize(&written.serialize()).unwrap();
		assert_eq!(*again.serialize(), *written.serialize());

		let edited = v030("same_name");
		let entry = edited.get_password_entry_by_name("cold storage").unwrap();
		assert_whole_backup(&entry);
		assert_eq!(*entry.get_note(), "moved to the bank box");
	}

	#[test]
	fn a_v030_rename_keeps_the_secrets_and_leaves_a_login() {
		let copied = v030("new_name");
		assert_whole_backup(&copied.get_password_entry_by_name("cold storage").unwrap());
		let renamed = v030("renamed");
		assert!(renamed.get_password_entry_by_name("cold storage").is_none());
		for store in [&copied, &renamed] {
			let copy = store.get_password_entry_by_name("cold storage 2").unwrap();
			assert!(!copy.is_bitcoin());
			assert_eq!(*copy.get_password(), PHRASE);
			assert_eq!(*copy.get_pin(), "fixture passphrase");
			assert!(copy.get_note().starts_with("Coldcard"));
			assert!(copy.get_descriptor().is_empty());
			assert_eq!(copy.get_fingerprint(), "");
		}
	}

	#[test]
	fn a_bitcoin_entry_built_here_seals_its_secrets_and_round_trips() {
		let mut entry = Entry::new();
		entry.set_name("cold storage");
		entry.set_bitcoin(true);
		entry.set_password(PHRASE);
		entry.set_pin("fixture passphrase");
		entry.set_descriptor(DESCRIPTOR);
		entry.set_fingerprint("73c5da0a");
		entry.set_derivation_path("m/84'/0'/0'");
		assert_whole_backup(&entry);
		let mut store = Store::<HeapKey>::try_new().unwrap();
		store.set_password_entry(entry);
		let reopened = Store::<HeapKey>::deserialize(&store.serialize()).unwrap();
		let mut entry = reopened.get_password_entry_by_name("cold storage").unwrap();
		assert_whole_backup(&entry);
		entry.set_bitcoin(false);
		assert!(!entry.is_bitcoin());
		assert_eq!(entry.kind(), EntryKind::Login);
		assert!(entry.set_field(field::DESCRIPTOR, "raw(deadbeef)#89f8spxm"));
		assert_eq!(
			*entry.get_field(field::DESCRIPTOR),
			"raw(deadbeef)#89f8spxm"
		);
		assert!(!entry.set_field(field::CREATED_TS, "0"));
		assert!(!entry.set_field(field::MODIFIED_TS, "0"));
		assert!(!entry.set_field(field::DERIVATION_PATH + 1, "x"));
	}

	#[test]
	fn a_kind_is_named_by_its_exact_text() {
		for (text, kind) in [
			("", EntryKind::Login),
			("bitcoin", EntryKind::Bitcoin),
			("note", EntryKind::Note),
			("checklist", EntryKind::Checklist),
			("Bitcoin", EntryKind::Unknown),
			("note ", EntryKind::Unknown),
			("a later kind", EntryKind::Unknown),
		] {
			assert_eq!(EntryKind::parse(text), kind, "{text:?}");
		}
		for kind in [EntryKind::Bitcoin, EntryKind::Note, EntryKind::Checklist] {
			assert_eq!(EntryKind::parse(kind.text().unwrap()), kind);
		}
		assert_eq!(EntryKind::Login.text(), None);
		assert_eq!(EntryKind::Unknown.text(), None);

		// Absent and empty are both a login; a kind that is not text is not.
		let mut fields = FieldAtlas::default();
		assert_eq!(EntryKind::of(&fields), EntryKind::Login);
		fields.set(field::KIND, b"");
		assert_eq!(EntryKind::of(&fields), EntryKind::Login);
		fields.set(field::KIND, &[0xff]);
		assert_eq!(EntryKind::of(&fields), EntryKind::Unknown);

		// Only a login has a password to judge.
		for kind in [
			EntryKind::Bitcoin,
			EntryKind::Note,
			EntryKind::Checklist,
			EntryKind::Unknown,
		] {
			assert!(!kind.has_password(), "{kind:?}");
		}
		assert!(EntryKind::Login.has_password());
	}

	#[test]
	fn a_note_and_a_checklist_keep_their_kind_and_seal_their_body() {
		let mut store = Store::<HeapKey>::try_new().unwrap();
		for (name, kind, body) in [
			("wifi", EntryKind::Note, "guest network: correct horse"),
			("shopping", EntryKind::Checklist, "[ ] Milk\n[x] Eggs"),
		] {
			let mut entry = Entry::new();
			entry.set_name(name);
			assert!(entry.set_kind(kind));
			entry.set_note(body);
			assert_eq!(entry.kind(), kind);
			assert_eq!(entry.kind_text(), kind.text().unwrap());
			assert!(!entry.is_bitcoin());
			assert!(
				entry.fields.get(field::NOTE).is_none(),
				"the body is sealed"
			);
			assert!(store.set_password_entry(entry));
		}
		let reopened = Store::<HeapKey>::deserialize(&store.serialize()).unwrap();
		assert_eq!(*reopened.serialize(), *store.serialize());
		assert_eq!(reopened.entry_kind("wifi"), Some(EntryKind::Note));
		assert_eq!(reopened.entry_kind("shopping"), Some(EntryKind::Checklist));
		assert_eq!(reopened.entry_kind("absent"), None);
		let note = reopened.get_password_entry_by_name("wifi").unwrap();
		assert_eq!(note.kind(), EntryKind::Note);
		assert_eq!(*note.get_note(), "guest network: correct horse");

		// The kind field takes the text of a known kind, or none for a login.
		let mut entry = reopened.get_password_entry_by_name("shopping").unwrap();
		assert!(entry.set_field(field::KIND, "note"));
		assert_eq!(entry.kind(), EntryKind::Note);
		assert!(!entry.set_field(field::KIND, "a later kind"));
		assert_eq!(
			entry.kind(),
			EntryKind::Note,
			"a refused kind changes nothing"
		);
		assert!(entry.set_field(field::KIND, ""));
		assert_eq!(entry.kind(), EntryKind::Login);
		assert!(entry.fields.get(field::KIND).is_none());
		assert!(!entry.set_kind(EntryKind::Unknown));

		// A deleted entry leaves no kind behind.
		let mut store = reopened;
		assert!(store.delete_password_entry("wifi"));
		assert_eq!(store.entry_kind("wifi"), None);
	}

	#[test]
	fn a_checklist_entry_keeps_its_items_in_the_sealed_note() {
		let mut entry = Entry::new();
		entry.set_name("shopping");
		assert!(entry.set_kind(EntryKind::Checklist));
		assert!(entry.checklist().is_empty());
		let mut items = entry.checklist();
		assert_eq!(items.add("Milk\nEggs"), 2);
		assert!(items.toggle(1));
		entry.set_checklist(&items);
		assert_eq!(*entry.get_note(), "[ ] Milk\n[x] Eggs");
		assert!(
			entry.fields.get(field::NOTE).is_none(),
			"the items are sealed"
		);

		let mut store = Store::<HeapKey>::try_new().unwrap();
		assert!(store.set_password_entry(entry));
		let reopened = Store::<HeapKey>::deserialize(&store.serialize()).unwrap();
		let mut entry = reopened.get_password_entry_by_name("shopping").unwrap();
		assert_eq!(entry.checklist(), items);

		// A note an older build edited as free text opens as items, and is
		// written in the one form on the next set.
		entry.set_note("Milk\r\n\r\n[x] Eggs\nbread");
		let items = entry.checklist();
		assert_eq!((items.len(), items.checked()), (3, 1));
		entry.set_checklist(&items);
		assert_eq!(*entry.get_note(), "[ ] Milk\n[x] Eggs\n[ ] bread");

		// An unknown kind is not changed by it either.
		let mut later = later_kind_store()
			.get_password_entry_by_name("passport")
			.unwrap();
		later.set_checklist(&items);
		assert_eq!(*later.serialize(), *later_kind_record().serialize());
	}

	#[test]
	fn a_list_row_is_weak_only_for_a_login() {
		assert!(ListRow::new("me", "", "abc", EntryKind::Login).weak);
		for kind in [
			EntryKind::Bitcoin,
			EntryKind::Note,
			EntryKind::Checklist,
			EntryKind::Unknown,
		] {
			let row = ListRow::new("me", "home", "abc", kind);
			assert!(!row.weak, "{kind:?}");
			assert_eq!(row.kind, kind);
			assert_eq!(*row.tags, "home");
			assert_eq!(row.username.is_empty(), kind == EntryKind::Unknown);
		}
	}

	/// A record as a later Keptino might write it: a kind this build does
	/// not know, a field id it has never seen, and one that is not text.
	fn later_kind_record() -> FieldAtlas {
		let mut fields = FieldAtlas::default();
		fields.set(field::NAME, b"passport");
		fields.set(field::USERNAME, b"holder name");
		fields.set(field::PASSWORD, b"document number");
		fields.set(field::TAGS, b"travel");
		fields.set(field::CREATED_TS, b"1700000000");
		fields.set(field::MODIFIED_TS, b"1700000001");
		fields.set(field::KIND, b"document");
		fields.set(40, b"a secret of a later build");
		fields.set(41, &[0xff, 0x00, 0xfe]);
		fields
	}

	fn later_kind_store() -> Store<HeapKey> {
		let record = later_kind_record().serialize();
		let data = format::serialize_entries([(TAG_PASSWORD, &record[..])].into_iter());
		Store::deserialize(&data).unwrap()
	}

	#[test]
	fn an_unknown_kind_shows_its_name_tags_and_kind_and_seals_the_rest() {
		let store = later_kind_store();
		assert_eq!(store.entry_kind("passport"), Some(EntryKind::Unknown));
		assert_eq!(store.find("travel"), vec!["passport".to_string()]);
		let entry = store.get_password_entry_by_name("passport").unwrap();
		assert_eq!(entry.kind(), EntryKind::Unknown);
		assert_eq!(entry.kind_text(), "document");
		assert_eq!(entry.get_name(), "passport");
		assert_eq!(entry.get_tags(), "travel");
		assert_eq!(entry.created(), Some(1_700_000_000));
		// Nothing else is in the clear, whatever a later build means by it.
		assert_eq!(
			entry.fields.ids().collect::<Vec<_>>(),
			UNKNOWN_CLEAR_FIELDS.to_vec()
		);
		assert_eq!(entry.get_username(), "");
		assert!(!entry.is_bitcoin());
		// It still serializes to exactly the record it was read from.
		assert_eq!(*entry.serialize(), *later_kind_record().serialize());
	}

	#[test]
	fn an_unknown_kind_is_never_changed_and_is_written_back_as_read() {
		let mut store = later_kind_store();
		let written = store.serialize();
		let mut entry = store.get_password_entry_by_name("passport").unwrap();

		// No field of it is editable, and its kind cannot be changed.
		for id in field::NAME..=field::DERIVATION_PATH {
			assert!(!entry.set_field(id, "x"), "field {id}");
		}
		assert!(!entry.set_kind(EntryKind::Login));
		entry.set_bitcoin(false);
		entry.set_name("passport 2");
		entry.set_tags("");
		entry.set_password("x");
		entry.set_note("x");
		assert_eq!(*entry.serialize(), *later_kind_record().serialize());

		// The store takes neither the entry itself, under its own name or
		// any other, nor any entry over it.
		assert!(!store.set_password_entry(entry));
		for name in ["passport", "passport 2"] {
			assert_eq!(store.replaces(name, EntryKind::Unknown), Replace::Unknown);
		}
		for kind in [EntryKind::Login, EntryKind::Note] {
			assert_eq!(store.replaces("passport", kind), Replace::Unknown);
			let mut over = Entry::new();
			over.set_name("passport");
			assert!(over.set_kind(kind));
			assert!(!store.set_password_entry(over));
		}
		assert_eq!(store.names(), vec!["passport".to_string()]);
		assert_eq!(*store.serialize(), *written, "byte for byte");

		// Another entry beside it is stored as usual and leaves it alone.
		let mut login = Entry::new();
		login.set_name("bank");
		login.set_password("hunter2");
		assert!(store.set_password_entry(login));
		let reopened = Store::<HeapKey>::deserialize(&store.serialize()).unwrap();
		assert_eq!(
			*reopened
				.get_password_entry_by_name("passport")
				.unwrap()
				.serialize(),
			*later_kind_record().serialize()
		);

		// Deleting it is the one change allowed.
		assert!(store.delete_password_entry("passport"));
		assert_eq!(store.entry_kind("passport"), None);
		assert_eq!(store.replaces("passport", EntryKind::Login), Replace::New);
	}

	#[test]
	fn an_unknown_kind_keeps_fields_out_of_order_and_given_twice() {
		// Field records are written as entry records are, so this builds a
		// record no parse-and-write round trip would give back: ids out of
		// order, and one id twice.
		let record = format::serialize_entries(
			[
				(40, &b"second of a pair"[..]),
				(field::KIND, &b"document"[..]),
				(field::TAGS, &b"travel"[..]),
				(40, &b"first of a pair"[..]),
				(field::NAME, &b"passport"[..]),
				(field::PASSWORD, &b"document number"[..]),
			]
			.into_iter(),
		);
		assert_ne!(
			*FieldAtlas::deserialize(&record).unwrap().serialize(),
			*record,
			"parsing reorders and merges"
		);
		let mut login = FieldAtlas::default();
		login.set(field::NAME, b"bank");
		login.set(field::PASSWORD, b"hunter2");
		let login = login.serialize();
		let data = format::serialize_entries(
			[(TAG_PASSWORD, &login[..]), (TAG_PASSWORD, &record[..])].into_iter(),
		);

		let mut store = Store::<HeapKey>::deserialize(&data).unwrap();
		assert_eq!(*store.serialize(), *data, "written back as read");
		// It is still found and shown by what the parse reads.
		assert_eq!(store.entry_kind("passport"), Some(EntryKind::Unknown));
		assert_eq!(store.find("travel"), vec!["passport".to_string()]);
		let entry = store.get_password_entry_by_name("passport").unwrap();
		assert_eq!(
			(entry.kind_text(), entry.get_tags()),
			("document", "travel")
		);

		// Work on the entries beside it leaves its bytes alone.
		let mut bank = store.get_password_entry_by_name("bank").unwrap();
		bank.set_password("changed");
		assert!(store.set_password_entry(bank));
		assert!(!store.set_password_entry(entry));
		let written = store.serialize();
		assert!(
			written
				.windows(record.len())
				.any(|part| part == &record[..]),
			"the record is in the vault byte for byte"
		);
		let again = Store::<HeapKey>::deserialize(&written).unwrap();
		assert_eq!(*again.serialize(), *written);
	}

	#[test]
	fn an_oversized_checklist_is_never_written_over() {
		use crate::checklist::MAX_ITEMS;
		let body = (0..MAX_ITEMS + 2)
			.map(|line| format!("line {line}"))
			.collect::<Vec<_>>()
			.join("\n");
		let mut entry = Entry::new();
		entry.set_name("inventory");
		assert!(entry.set_kind(EntryKind::Checklist));
		entry.set_note(&body);
		let mut store = Store::<HeapKey>::try_new().unwrap();
		assert!(store.set_password_entry(entry));

		// Opened, its items are read-only, and storing them is refused: the
		// note is not replaced by the items shown.
		let mut entry = store.get_password_entry_by_name("inventory").unwrap();
		let mut items = entry.checklist();
		assert!(items.is_oversized() && items.len() == MAX_ITEMS);
		assert!(!items.toggle(0) && items.add("x") == 0);
		entry.set_checklist(&items);
		assert_eq!(*entry.get_note(), body);
		// Its name and tags are still set, with the body whole.
		entry.set_tags("stock");
		assert!(store.set_password_entry(entry));
		let kept = store.get_password_entry_by_name("inventory").unwrap();
		assert_eq!(
			(kept.get_tags(), kept.get_note().as_str()),
			("stock", &body[..])
		);
		let reopened = Store::<HeapKey>::deserialize(&store.serialize()).unwrap();
		assert_eq!(
			*reopened
				.get_password_entry_by_name("inventory")
				.unwrap()
				.get_note(),
			body
		);
	}

	#[test]
	fn storing_under_a_taken_name_is_named_by_kind() {
		let mut store = Store::<HeapKey>::try_new().unwrap();
		let mut note = Entry::new();
		note.set_name("wifi");
		assert!(note.set_kind(EntryKind::Note));
		assert_eq!(store.replaces("wifi", EntryKind::Note), Replace::New);
		assert!(store.set_password_entry(note));
		assert_eq!(store.replaces("wifi", EntryKind::Note), Replace::SameKind);
		for kind in [EntryKind::Login, EntryKind::Bitcoin, EntryKind::Checklist] {
			assert_eq!(store.replaces("wifi", kind), Replace::CrossKind, "{kind:?}");
		}
		assert_eq!(store.replaces("other", EntryKind::Login), Replace::New);
		assert!(Replace::New.is_stored() && Replace::SameKind.is_stored());
		assert!(!Replace::CrossKind.is_stored() && !Replace::Unknown.is_stored());
	}

	#[test]
	fn a_stored_entry_keeps_its_kind_whatever_is_set_over_it() {
		use EntryKind::*;
		// One stored entry of each kind, each with a secret of its own.
		let mut store = Store::<HeapKey>::try_new().unwrap();
		let kinds = [Login, Bitcoin, Note, Checklist];
		let name = |kind: EntryKind| format!("{kind:?}");
		for kind in kinds {
			let mut entry = Entry::new();
			entry.set_name(&name(kind));
			assert!(entry.set_kind(kind));
			entry.set_password(&format!("secret of {kind:?}"));
			entry.set_note("[ ] kept");
			assert!(store.set_password_entry(entry));
		}
		let written = store.serialize();

		// An entry of any other kind offered under that name is refused, and
		// the vault's bytes do not change: neither a fresh entry, nor the
		// stored one itself with its kind changed, which is what a
		// conversion was. A login over a Bitcoin backup and a Bitcoin backup
		// over a login are among the pairs.
		for stored in kinds {
			for offered in kinds.into_iter().filter(|kind| *kind != stored) {
				assert_eq!(store.replaces(&name(stored), offered), Replace::CrossKind);
				let mut fresh = Entry::new();
				fresh.set_name(&name(stored));
				assert!(fresh.set_kind(offered));
				fresh.set_password("intruder");
				assert!(
					!store.set_password_entry(fresh),
					"{offered:?} over {stored:?}"
				);
				let mut converted = store.get_password_entry_by_name(&name(stored)).unwrap();
				assert!(converted.set_kind(offered));
				assert!(
					!store.set_password_entry(converted),
					"{stored:?} as {offered:?}"
				);
				assert_eq!(*store.serialize(), *written, "{offered:?} over {stored:?}");
			}
			let kept = store.get_password_entry_by_name(&name(stored)).unwrap();
			assert_eq!(kept.kind(), stored);
			assert_eq!(*kept.get_password(), format!("secret of {stored:?}"));
		}

		// The same kind is still stored over it, and a free name takes any.
		let mut login = store.get_password_entry_by_name("Login").unwrap();
		login.set_password("changed");
		assert!(store.set_password_entry(login));
		assert_eq!(
			*store
				.get_password_entry_by_name("Login")
				.unwrap()
				.get_password(),
			"changed"
		);
		let mut copy = store.get_password_entry_by_name("Bitcoin").unwrap();
		copy.set_name("Bitcoin 2");
		assert!(store.set_password_entry(copy));
		assert_eq!(store.entry_kind("Bitcoin 2"), Some(Bitcoin));

		// A name is free again once its entry is deleted.
		assert!(store.delete_password_entry("Note"));
		let mut login = Entry::new();
		login.set_name("Note");
		assert!(store.set_password_entry(login));
		assert_eq!(store.entry_kind("Note"), Some(Login));
	}

	#[test]
	fn a_bitcoin_field_that_is_not_text_is_refused() {
		let mut fields = FieldAtlas::default();
		fields.set(field::NAME, b"cold storage");
		fields.set(field::FINGERPRINT, &[0xff, 0xfe]);
		let mut store = Store::<HeapKey>::try_new().unwrap();
		store.store_password_record(
			"cold storage",
			"",
			EntryKind::Login,
			&fields.serialize(),
			None,
		);
		assert!(matches!(
			Store::<HeapKey>::deserialize(&store.serialize()),
			Err(OpenError::Format(FormatError::Damaged))
		));
	}
}
