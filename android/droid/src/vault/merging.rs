use super::*;
use libkeptino::{
	sync::{self, Digest},
	vault::{
		MergeHold, MergeReport, Protection, Sibling, Stamp, merge, merge_across, report_between,
	},
};
use std::ops::Deref;

pub fn protection(file: &[u8]) -> Result<Digest> {
	let envelope = Envelope::parse(file, KdfParams::BUILD_DEFAULT)?;
	let mut hash = blake3::Hasher::new();
	hash.update(&envelope.salt);
	hash.update(&envelope.kdf.m_cost.to_le_bytes());
	hash.update(&envelope.kdf.t_cost.to_le_bytes());
	hash.update(&envelope.kdf.p_cost.to_le_bytes());
	for slot in envelope.slots {
		let encoded = slot.encode();
		hash.update(&(encoded.len() as u64).to_le_bytes());
		hash.update(encoded.as_bytes());
	}
	Ok(*hash.finalize().as_bytes())
}

struct PendingDatabase(Option<Database<LockedKey>>);

impl PendingDatabase {
	fn new(database: Database<LockedKey>) -> Self {
		Self(Some(database))
	}

	fn take(mut self) -> Database<LockedKey> {
		self.0.take().expect("staged database")
	}
}

impl Deref for PendingDatabase {
	type Target = Database<LockedKey>;

	fn deref(&self) -> &Self::Target {
		self.0.as_ref().expect("staged database")
	}
}

impl Drop for PendingDatabase {
	fn drop(&mut self) {
		if let Some(database) = &self.0 {
			database.zeroize();
		}
	}
}

/// An authenticated input that cannot be used as the active vault.
pub struct MergeCopy {
	database: PendingDatabase,
	roaming: Option<Arc<LockedKey>>,
	cost: KdfParams,
	digest: Digest,
}

impl MergeCopy {
	pub fn open(
		bytes: &[u8],
		password: &[u8],
		pepper: &[u8; PEPPER_SIZE],
		resolve: impl FnMut(&Candidate<'_>) -> Derived<Zeroizing<[u8; 32]>, Error>,
	) -> Result<Self> {
		let envelope = Envelope::parse(bytes, KdfParams::BUILD_DEFAULT)?;
		let candidate = Candidate {
			source: vault::Source::Remote,
			salt: &envelope.salt,
			cost: envelope.kdf,
			slots: &envelope.slots,
		};
		let mut roaming = None;
		let key = match Vault::deriver(password, pepper, resolve, &mut roaming)(&candidate) {
			Derived::Key(key) => key,
			Derived::Unavailable => return Err(Error::SecurityKeyUnavailable),
			Derived::Canceled => return Err(Error::Invalid("merge canceled")),
			Derived::Failed(err) => return Err(err),
		};
		let database = Database::open(&envelope, key).map_err(|(key, err)| {
			key.zeroize();
			unlock_error(UnlockError::Open(err))
		})?;
		Ok(Self {
			database: PendingDatabase::new(database),
			roaming,
			cost: envelope.kdf,
			digest: sync::digest(bytes),
		})
	}

	pub fn protection(&self) -> Result<Protection> {
		Protection::of(&self.database).map_err(Error::Merge)
	}
}

#[derive(Debug, PartialEq, Eq)]
pub struct MergeInput {
	pub index: usize,
	pub revision: u64,
	pub digest: Digest,
}

#[derive(Debug, PartialEq, Eq)]
pub enum MergeOutcome {
	Unopened,
	Opened,
	Merged,
	Held,
}

#[derive(Debug)]
pub struct MergeResult {
	pub outcomes: Vec<MergeOutcome>,
	pub here: usize,
	pub hold: Option<MergeHold>,
	pub report: Option<MergeReport>,
	pub newest_writer_ms: Option<u64>,
}

fn combine<'a>(
	here: &Database<LockedKey>,
	peers: impl Iterator<Item = &'a Database<LockedKey>>,
) -> std::result::Result<(PendingDatabase, MergeReport), MergeHold> {
	let mut staged: Option<PendingDatabase> = None;
	for peer in peers {
		let (next, _) = merge(staged.as_deref().unwrap_or(here), peer)?;
		staged = Some(PendingDatabase::new(next));
	}
	let staged = staged.expect("at least two authenticated inputs");
	let report = report_between(here, &staged)?;
	Ok((staged, report))
}

impl Vault {
	pub fn has_vault_id(&self) -> bool {
		self.database.vault_id().is_some()
	}

	pub fn same_vault(&self, other: &MergeCopy) -> bool {
		self.database
			.vault_id()
			.is_some_and(|id| other.database.vault_id() == Some(id))
	}

	pub fn protection_info(&self) -> Result<Protection> {
		Protection::of(&self.database).map_err(Error::Merge)
	}

	pub fn merge_across_and_save(
		&mut self,
		mut other: MergeCopy,
		keep: Keep,
		writer: Option<[u8; 16]>,
		persist: impl FnOnce(&[u8], Option<[u8; 16]>, u64, &[MergeInput]) -> Result<()>,
	) -> Result<MergeResult> {
		let base = self
			.base_digest
			.ok_or(Error::Invalid("save the vault before merging"))?;
		let name = self
			.meta("db_name")
			.ok_or(Error::Corrupt("missing vault name"))?;
		let mut result = MergeResult {
			outcomes: vec![MergeOutcome::Held, MergeOutcome::Held],
			here: 0,
			hold: None,
			report: None,
			newest_writer_ms: None,
		};
		let (staged, report) = match merge_across(&self.database, &other.database, keep) {
			Ok((database, report)) => (PendingDatabase::new(database), report),
			Err(hold) => {
				result.hold = Some(hold);
				return Ok(result);
			}
		};
		let inputs = [
			MergeInput {
				index: 0,
				revision: self.revision(),
				digest: base,
			},
			MergeInput {
				index: 1,
				revision: other.database.revision().unwrap_or_default(),
				digest: other.digest,
			},
		];
		staged.set_meta_entry(MetaEntry::new("db_name", &name));
		let cost = if keep == Keep::There {
			other.cost
		} else {
			self.cost
		};
		let encoded = staged.save_with(false, cost, writer, |bytes, writer, revision| {
			persist(bytes, writer, revision, &inputs)
		})?;
		result.newest_writer_ms = staged.newest_writer_wall_time_ms();
		self.replace_database(staged.take(), sync::digest(&encoded));
		if keep == Keep::There {
			self.cost = other.cost;
			self.roaming = other.roaming.take();
		}
		self.uploads_paused = false;
		result.outcomes = vec![MergeOutcome::Merged, MergeOutcome::Merged];
		result.report = Some(report);
		Ok(result)
	}

	pub(crate) fn set_base_digest(&mut self, digest: Digest) {
		self.base_digest = Some(digest);
	}

	/// Input zero is the currently opened copy. Peer indices are one-based.
	pub fn merge_and_save(
		&mut self,
		copies: &[&[u8]],
		requested_here: usize,
		writer: Option<[u8; 16]>,
		persist: impl FnOnce(&[u8], Option<[u8; 16]>, u64, &[MergeInput]) -> Result<()>,
	) -> Result<MergeResult> {
		if requested_here > copies.len() {
			return Err(Error::Invalid("invalid merge base"));
		}
		let base_digest = self
			.base_digest
			.ok_or(Error::Invalid("save the vault before merging"))?;
		let name = self
			.meta("db_name")
			.ok_or(Error::Corrupt("missing vault name"))?;
		let mut result = MergeResult {
			outcomes: Vec::with_capacity(copies.len() + 1),
			here: 0,
			hold: None,
			report: None,
			newest_writer_ms: None,
		};
		result.outcomes.push(MergeOutcome::Opened);
		let mut inputs = vec![MergeInput {
			index: 0,
			revision: self.revision(),
			digest: base_digest,
		}];
		let mut peers = Vec::with_capacity(copies.len());
		for (offset, bytes) in copies.iter().enumerate() {
			let index = offset + 1;
			let digest = sync::digest(bytes);
			let peer = Envelope::parse(bytes, self.cost)
				.ok()
				.and_then(|envelope| self.database.open_peer(&envelope).ok());
			if let Some(peer) = peer {
				result.outcomes.push(MergeOutcome::Opened);
				inputs.push(MergeInput {
					index,
					revision: peer.revision().unwrap_or(0),
					digest,
				});
				peers.push((index, PendingDatabase::new(peer)));
			} else {
				result.outcomes.push(MergeOutcome::Unopened);
			}
		}
		if peers.is_empty() {
			return Ok(result);
		}
		let here_peer = peers.iter().position(|(index, _)| *index == requested_here);
		let here = here_peer.map_or(&self.database, |i| &*peers[i].1);
		result.here = here_peer.map_or(0, |_| requested_here);
		let others = std::iter::once((0, &self.database))
			.chain(peers.iter().map(|(i, peer)| (*i, &**peer)))
			.filter_map(|(i, db)| (i != result.here).then_some(db));
		let (staged, report) = match combine(here, others) {
			Ok(merged) => merged,
			Err(hold) => {
				for input in &inputs {
					result.outcomes[input.index] = MergeOutcome::Held;
				}
				if let Some(i) = here_peer {
					let digest = inputs[i + 1].digest;
					let peer = peers.swap_remove(i).1.take();
					peer.set_meta_entry(MetaEntry::new("db_name", &name));
					self.replace_database(peer, digest);
					self.source = Source::Local;
				}
				result.hold = Some(hold);
				return Ok(result);
			}
		};
		staged.set_meta_entry(MetaEntry::new("db_name", &name));
		let encoded = staged.save_with(false, self.cost, writer, |bytes, writer, revision| {
			persist(bytes, writer, revision, &inputs)
		})?;
		result.newest_writer_ms = staged.newest_writer_wall_time_ms();
		self.replace_database(staged.take(), sync::digest(&encoded));
		for input in &inputs {
			result.outcomes[input.index] = MergeOutcome::Merged;
		}
		self.uploads_paused = false;
		result.report = Some(report);
		Ok(result)
	}

	fn replace_database(&mut self, database: Database<LockedKey>, digest: Digest) {
		let previous = std::mem::replace(&mut self.database, database);
		previous.zeroize();
		self.base_digest = Some(digest);
		self.sibling_selection = None;
	}
}

pub(super) const SECRET_FIELDS: [u8; 4] =
	[field::PASSWORD, field::PIN, field::NOTE, field::DESCRIPTOR];

pub(crate) struct SiblingSelection {
	name: Zeroizing<String>,
	first: u64,
	stamps: Vec<Stamp>,
}

pub(crate) struct SiblingView {
	pub selector: u64,
	pub wall_time_ms: u64,
	pub this_device: bool,
	pub kind: String,
	pub fields: Vec<(u8, Zeroizing<String>)>,
	pub secrets: Vec<u8>,
}

impl Vault {
	pub(crate) fn siblings(
		&mut self,
		name: &str,
		writer: Option<[u8; 16]>,
	) -> Result<Vec<SiblingView>> {
		self.sibling_selection = None;
		let mut has_siblings = false;
		self.database.visit_list_rows(|entry, row| {
			if entry == name {
				has_siblings = row.siblings != 0;
			}
		});
		if !has_siblings {
			return Ok(Vec::new());
		}
		let mut versions = match self.database.siblings(name) {
			Ok(versions) if versions.len() > 1 => versions,
			Ok(_)
			| Err(
				MergeHold::MissingMergeRecord
				| MergeHold::UnsavedEntry
				| MergeHold::SiblingNotFound,
			) => return Ok(Vec::new()),
			Err(error) => return Err(Error::Merge(error)),
		};
		versions.sort_by_key(|version| std::cmp::Reverse(version.stamp));
		let first = self.next_sibling_selector;
		self.next_sibling_selector = first
			.checked_add(versions.len() as u64)
			.ok_or(Error::Invalid("entry selector exhausted"))?;
		self.sibling_selection = Some(SiblingSelection {
			name: Zeroizing::new(name.to_owned()),
			first,
			stamps: versions.iter().map(|version| version.stamp).collect(),
		});
		Ok(versions
			.into_iter()
			.enumerate()
			.map(|(i, version)| {
				let entry = version.entry;
				let (fields, secrets) = sibling_fields(&entry);
				SiblingView {
					selector: first + i as u64,
					wall_time_ms: version.stamp.wall_time_ms(),
					this_device: writer.is_some_and(|writer| version.stamp.is_writer(&writer)),
					kind: entry.kind_text().to_owned(),
					fields,
					secrets,
				}
			})
			.collect())
	}

	fn selected_sibling(&self, name: &str, selector: u64) -> Result<Sibling<LockedKey>> {
		let unavailable = || Error::Merge(MergeHold::SiblingNotFound);
		let selection = self
			.sibling_selection
			.as_ref()
			.filter(|selection| selection.name.as_str() == name)
			.ok_or_else(unavailable)?;
		let index = selector
			.checked_sub(selection.first)
			.and_then(|i| usize::try_from(i).ok())
			.filter(|&i| i < selection.stamps.len())
			.ok_or_else(unavailable)?;
		let mut versions = self.database.siblings(name).map_err(|_| unavailable())?;
		versions.sort_by_key(|version| std::cmp::Reverse(version.stamp));
		if !versions
			.iter()
			.map(|version| version.stamp)
			.eq(selection.stamps.iter().copied())
		{
			return Err(unavailable());
		}
		Ok(versions.swap_remove(index))
	}

	pub(crate) fn sibling_field(
		&self,
		name: &str,
		selector: u64,
		id: u8,
	) -> Result<Zeroizing<String>> {
		if !SECRET_FIELDS.contains(&id) {
			return Err(Error::Invalid("unknown secret field"));
		}
		Ok(self.selected_sibling(name, selector)?.entry.get_field(id))
	}

	pub(crate) fn keep_sibling(
		&mut self,
		name: &str,
		selector: u64,
		new_name: Option<&str>,
	) -> Result<()> {
		let stamp = self.selected_sibling(name, selector)?.stamp;
		let name = self
			.database
			.settle_sibling(name, stamp, new_name)
			.map_err(Error::Merge)?;
		self.show(self.database.get_password_entry_by_name(&name));
		Ok(())
	}
}

pub(super) fn sibling_fields(
	entry: &PasswordEntry<LockedKey>,
) -> (Vec<(u8, Zeroizing<String>)>, Vec<u8>) {
	let mut fields = Vec::new();
	let mut secrets = Vec::new();
	for id in field::NAME..=field::DERIVATION_PATH {
		if matches!(id, field::CREATED_TS | field::MODIFIED_TS | field::KIND) {
			continue;
		}
		let value = entry.get_field(id);
		if value.is_empty() {
			continue;
		}
		if SECRET_FIELDS.contains(&id) {
			secrets.push(id);
		} else {
			fields.push((id, value));
		}
	}
	(fields, secrets)
}

#[cfg(test)]
mod tests {
	use super::*;

	fn open(name: &str, bytes: Option<&[u8]>) -> Vault {
		Vault::open(name, b"merge test", &[7; 32], bytes, None, 4096).unwrap()
	}

	fn set(vault: &mut Vault, name: &str, password: &str) {
		if !vault.query(name) {
			vault.clear();
			vault.set_field(field::NAME, name.as_bytes()).unwrap();
		}
		vault
			.set_field(field::PASSWORD, password.as_bytes())
			.unwrap();
		assert!(matches!(vault.commit(), Commit::Updated | Commit::Created));
	}

	fn save(vault: &mut Vault, writer: Option<[u8; 16]>) -> (Vec<u8>, Option<[u8; 16]>) {
		let mut next = writer;
		let bytes = vault
			.save_with_writer(writer, |_, stamp, _| {
				next = stamp.or(writer);
				Ok(())
			})
			.unwrap();
		(bytes, next)
	}

	#[test]
	fn commit_gets_only_authenticated_sources_and_failure_preserves_the_handle() {
		let base = open("base", None).save().unwrap();
		let mut here = open("here", Some(&base));
		set(&mut here, "phone", "one");
		let own = here.save().unwrap();
		let mut peer = open("peer", Some(&base));
		set(&mut peer, "laptop", "two");
		let peer = peer.save().unwrap();
		let foreign = open("foreign", None).save().unwrap();
		let damaged = b"bad vault";
		let stopped = here.merge_and_save(
			&[&foreign, &peer, damaged],
			2,
			None,
			|_, _, revision, inputs| {
				assert_eq!(revision, 3);
				assert_eq!(
					inputs,
					&[
						MergeInput {
							index: 0,
							revision: 2,
							digest: sync::digest(&own)
						},
						MergeInput {
							index: 2,
							revision: 2,
							digest: sync::digest(&peer)
						},
					]
				);
				Err(Error::Invalid("stop before install"))
			},
		);
		assert_eq!(stopped.unwrap_err(), Error::Invalid("stop before install"));
		assert_eq!(here.revision(), 2);
		assert_eq!(here.names(), ["phone"]);
		let result = here
			.merge_and_save(&[&foreign, &peer, damaged], 2, None, |_, _, _, _| Ok(()))
			.unwrap();
		assert_eq!(
			result.outcomes,
			[
				MergeOutcome::Merged,
				MergeOutcome::Unopened,
				MergeOutcome::Merged,
				MergeOutcome::Unopened
			]
		);
		assert_eq!(result.here, 2);
		assert_eq!(result.report.unwrap().added, 1);
		assert_eq!(here.revision(), 3);
		assert_eq!(here.names(), ["laptop", "phone"]);
		assert_eq!(here.meta("db_name").as_deref(), Some("here"));
	}

	#[test]
	fn one_source_and_held_merge_skip_commit_and_hold_keeps_its_base() {
		let base = open("base", None).save().unwrap();
		let mut phone = open("phone", Some(&base));
		set(&mut phone, "shared", "from phone");
		let phone = phone.save().unwrap();
		let mut bucket = open("bucket", Some(&base));
		set(&mut bucket, "shared", "from bucket");
		bucket.save().unwrap();
		let only = bucket
			.merge_and_save(&[b"damaged"], 1, None, |_, _, _, _| {
				panic!("a lone copy should not commit")
			})
			.unwrap();
		assert_eq!(
			only.outcomes,
			[MergeOutcome::Opened, MergeOutcome::Unopened]
		);
		let held = bucket
			.merge_and_save(&[&phone], 1, None, |_, _, _, _| {
				panic!("a held merge should not commit")
			})
			.unwrap();
		assert!(matches!(held.hold, Some(MergeHold::NameInUse(_))));
		assert_eq!(held.here, 1);
		assert!(bucket.query("shared"));
		assert_eq!(
			bucket.get_field(field::PASSWORD).unwrap().as_slice(),
			b"from phone"
		);
		assert_eq!(bucket.meta("db_name").as_deref(), Some("bucket"));
	}

	#[test]
	fn sibling_metadata_and_selection() {
		let mut base = open("base", None);
		set(&mut base, "site", "base");
		let (base, writer) = save(&mut base, None);
		let mut here = open("here", Some(&base));
		let mut peer = open("peer", Some(&base));
		set(&mut here, "site", "local version");
		set(&mut peer, "site", "peer version");
		let (_, writer) = save(&mut here, writer);
		let (peer, _) = save(&mut peer, None);
		let result = here
			.merge_and_save(&[&peer], 0, writer, |_, _, _, _| Ok(()))
			.unwrap();
		assert_eq!(result.report.unwrap().changed_on_two_devices, 1);
		assert_eq!(here.list_rows()[5], "1");
		let versions = here.siblings("site", writer).unwrap();
		assert_eq!(versions.len(), 2);
		let local = versions.iter().find(|view| view.this_device).unwrap();
		assert_eq!(local.secrets, [field::PASSWORD]);
		assert!(
			local
				.fields
				.iter()
				.all(|(field, _)| *field != field::PASSWORD)
		);
		assert_eq!(
			*here
				.sibling_field("site", local.selector, field::PASSWORD)
				.unwrap(),
			"local version"
		);
		here.keep_sibling("site", local.selector, Some("local duplicate"))
			.unwrap();
		assert!(here.query("local duplicate"));
		assert!(matches!(
			here.sibling_field("site", local.selector, field::PASSWORD),
			Err(Error::Merge(MergeHold::SiblingNotFound))
		));
	}

	#[test]
	fn keeping_a_sibling_after_rename_selects_its_exact_name() {
		let mut base = open("base", None);
		set(&mut base, "site", "before");
		set(&mut base, "another", "not the selected entry");
		base.set_field(field::TAGS, b"site, renamed").unwrap();
		assert_eq!(base.commit(), Commit::Updated);
		let (base, writer) = save(&mut base, None);
		let mut here = open("here", Some(&base));
		let mut peer = open("peer", Some(&base));
		here.rename("site", "renamed").unwrap();
		set(&mut peer, "site", "edited");
		let (_, writer) = save(&mut here, writer);
		let (peer, _) = save(&mut peer, None);
		here.merge_and_save(&[&peer], 0, writer, |_, _, _, _| Ok(()))
			.unwrap();
		let current = here
			.names()
			.into_iter()
			.find(|name| name != "another")
			.unwrap();
		let versions = here.siblings(&current, writer).unwrap();
		let (selected, name) = versions
			.iter()
			.find_map(|version| {
				version.fields.iter().find_map(|(id, value)| {
					(*id == field::NAME && value.as_str() != current)
						.then_some((version.selector, value.as_str()))
				})
			})
			.unwrap();
		here.keep_sibling(&current, selected, None).unwrap();
		assert_eq!(&*here.get_field(field::NAME).unwrap(), name.as_bytes());
		let password = if name == "renamed" {
			"before"
		} else {
			"edited"
		};
		assert_eq!(
			&*here.get_field(field::PASSWORD).unwrap(),
			password.as_bytes()
		);
		assert_eq!(here.names(), ["another", name]);
	}

	#[test]
	fn protection_compares_cost_and_enrolled_slots_as_well_as_salt() {
		let mut vault = open("vault", None);
		let first = vault.save().unwrap();
		let again = vault.save().unwrap();
		assert_eq!(protection(&first), protection(&again));
		assert_ne!(
			protection(&first),
			protection(&open("other", None).save().unwrap())
		);
		vault.database.set_meta_entry(MetaEntry::new("kdf_t", "2"));
		let cost = vault.save().unwrap();
		assert_ne!(protection(&again), protection(&cost));
		let slot =
			KeySlot::wrap(UvMode::TouchOnly, b"test slot", [4; 32], &[5; 32], &[6; 32]).unwrap();
		vault
			.database
			.set_meta_entry(MetaEntry::new(&KeySlot::entry_name(0), &slot.encode()));
		assert_ne!(protection(&cost), protection(&vault.save().unwrap()));
	}

	#[test]
	fn explicit_merge_adopts_cost_and_roaming_only_after_commit() {
		let pepper = [7; 32];
		let roaming = [81; 32];
		let salt = [82; 32];
		let cost = KdfParams {
			t_cost: 2,
			..KdfParams::DEBUG
		};
		let base = open("main", None).save().unwrap();
		let mut branch = open("main", Some(&base));
		set(&mut branch, "peer", "peer's edit");
		let key =
			derive_master_key(b"other password", &pepper, &salt, Some(&roaming), cost).unwrap();
		branch.database.rekey(key, &salt);
		branch.database.set_kdf(cost);
		let slot =
			KeySlot::wrap(UvMode::Verified, b"test key", [3; 32], &[4; 32], &roaming).unwrap();
		branch
			.database
			.set_meta_entry(MetaEntry::new(&KeySlot::entry_name(0), &slot.encode()));
		let remote = branch.save().unwrap();
		let open_copy = || {
			MergeCopy::open(&remote, b"other password", &pepper, |candidate| {
				assert_eq!(candidate.salt, &salt);
				assert_eq!(candidate.cost, cost);
				assert_eq!(candidate.slots, std::slice::from_ref(&slot));
				Derived::Key(slot.unwrap(&[4; 32]).unwrap())
			})
			.unwrap()
		};
		assert!(matches!(
			MergeCopy::open(&remote, b"wrong", &pepper, |_| Derived::Key(
				Zeroizing::new(roaming)
			)),
			Err(Error::Decryption)
		));
		let mut vault = open("main", Some(&base));
		assert!(vault.has_vault_id());
		assert!(vault.same_vault(&open_copy()));
		let refusal = vault.merge_across_and_save(open_copy(), Keep::There, None, |_, _, _, _| {
			Err(Error::Invalid("failed persistence"))
		});
		assert_eq!(refusal.err(), Some(Error::Invalid("failed persistence")));
		assert!(vault.roaming.is_none());
		assert_eq!(vault.cost, KdfParams::DEBUG);
		assert!(!vault.query("peer"));
		for keep in [Keep::Here, Keep::There] {
			let mut vault = open("main", Some(&base));
			let mut encoded = Vec::new();
			let result = vault
				.merge_across_and_save(open_copy(), keep, None, |bytes, _, _, inputs| {
					assert_eq!(inputs[0].digest, sync::digest(&base));
					assert_eq!(inputs[1].digest, sync::digest(&remote));
					encoded.extend_from_slice(bytes);
					Ok(())
				})
				.unwrap();
			assert_eq!(result.report.unwrap().added, 1);
			let env = Envelope::parse(&encoded, KdfParams::DEBUG).unwrap();
			if keep == Keep::Here {
				assert_eq!(env.kdf, KdfParams::DEBUG);
				assert!(env.slots.is_empty() && vault.roaming.is_none());
				assert!(open("main", Some(&encoded)).query("peer"));
			} else {
				assert_eq!(env.kdf, cost);
				assert_eq!(env.slots.as_slice(), std::slice::from_ref(&slot));
				assert_eq!(vault.cost, cost);
				assert!(
					vault
						.roaming
						.as_ref()
						.unwrap()
						.with_key(|key| *key == roaming)
				);
				assert!(
					MergeCopy::open(&encoded, b"other password", &pepper, |_| Derived::Key(
						Zeroizing::new(roaming)
					))
					.is_ok()
				);
				assert!(matches!(
					MergeCopy::open(&encoded, b"merge test", &pepper, |_| Derived::Key(
						Zeroizing::new(roaming)
					)),
					Err(Error::Decryption)
				));
			}
		}
		let wrong = MergeCopy::open(
			&open("other", None).save().unwrap(),
			b"merge test",
			&pepper,
			|_| Derived::Unavailable,
		)
		.unwrap();
		assert!(!vault.same_vault(&wrong));
		let held = vault
			.merge_across_and_save(wrong, Keep::There, None, |_, _, _, _| {
				panic!("unrelated vault must not save")
			})
			.unwrap();
		assert_eq!(held.hold, Some(MergeHold::OtherVault));
	}
}
