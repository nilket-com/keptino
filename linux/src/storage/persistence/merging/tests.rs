use super::*;
use crate::storage::buckets::{Status, Store, memory::Bucket, tests::block_on};

const KEY: [u8; 32] = [24; 32];
const SALT: [u8; 32] = [25; 32];

pub struct Fixture {
	dir: PathBuf,
	buckets: BTreeMap<String, Arc<Bucket>>,
	vault: OpenedVault,
	origin: Vec<u8>,
}

impl Fixture {
	pub fn new(tag: &str) -> Self {
		let dir = env::temp_dir().join(format!("keptino-merge-{tag}-{}", std::process::id()));
		let _ = fs::remove_dir_all(&dir);
		fs::create_dir(&dir).unwrap();
		let buckets: BTreeMap<_, _> = ["backblaze", "r2", "aws"]
			.into_iter()
			.map(|name| (name.to_owned(), Arc::new(Bucket::new())))
			.collect();
		*buckets["backblaze"].unconditional.lock().unwrap() = true;
		let reach = buckets.clone();
		let connect: buckets::Connect =
			Arc::new(move |_, profile| Ok(Store::Memory(Arc::clone(&reach[profile]))));
		profiles::write_switches(&dir, "main", &buckets.keys().cloned().collect::<Vec<_>>())
			.unwrap();
		let db = Database::new(SecretMemory::from_bytes(&KEY).unwrap(), "main", &SALT);
		db.set_kdf(KdfParams::DEBUG);
		set(&db, "base", "original");
		let saved =
			write_database(&db, &dir, "main", None, false, EvidenceChange::Carry, false).unwrap();
		let origin = saved.bytes.as_ref().clone();
		let mut lines = BTreeMap::new();
		for (name, bucket) in &buckets {
			*bucket.object.lock().unwrap() = Some(origin.clone());
			lines.insert(name.clone(), Verified::Object(sync::digest(&origin)));
		}
		profiles::write_verified(&dir, "main", &lines).unwrap();
		let mut session = Session::for_dir(&dir, "main", connect);
		session.set_base(saved.bytes);
		Self {
			dir,
			buckets,
			origin,
			vault: OpenedVault {
				database: db,
				sync: Arc::new(Mutex::new(session)),
				rekey: Arc::default(),
				newest: None,
				repair_note: None,
				write_unverified: Arc::default(),
				merge_note: None,
			},
		}
	}

	pub fn opened(&self) -> OpenedVault {
		self.vault.clone()
	}

	pub fn peer_on_bucket(&self, edit: impl FnOnce(&Database)) {
		let peer = open(&self.local());
		edit(&peer);
		let changed = peer.encode(false, KdfParams::DEBUG).unwrap();
		self.put("aws", &changed);
	}

	pub fn start_editor_save(&self, vault: &OpenedVault) -> (SaveToken, SaveStage) {
		let (token, started) = vault.start_save();
		(token, block_on(started))
	}

	fn branch(&self, name: &str, content: &str) -> Vec<u8> {
		let db = open(&self.origin);
		set(&db, name, content);
		db.encode(false, KdfParams::DEBUG).unwrap()
	}

	fn put(&self, profile: &str, bytes: &[u8]) {
		*self.buckets[profile].object.lock().unwrap() = Some(bytes.to_vec());
	}

	fn object(&self, profile: &str) -> Vec<u8> {
		self.buckets[profile]
			.object
			.lock()
			.unwrap()
			.clone()
			.unwrap()
	}

	fn local(&self) -> Vec<u8> {
		fs::read(self.dir.join("main.keptino")).unwrap()
	}

	pub fn open_with_name_clash(&self) -> OpenedVault {
		let fork = self.branch("mail", "peer");
		let ours = open(&self.origin);
		set(&ours, "mail", "local");
		write_database(
			&ours,
			&self.dir,
			"main",
			None,
			false,
			EvidenceChange::Carry,
			false,
		)
		.unwrap();
		self.put("aws", &fork);
		self.put("r2", &fork);
		let saved = self.local();
		let previous = profiles::verified(&self.dir, "main").unwrap();
		let observed = snapshot(self);
		let vault = unlock_fixture(self, Some(&observed)).unwrap();
		assert_eq!(self.local(), saved);
		assert!(!displaced_path(&self.dir, "main").exists());
		assert_eq!(profiles::verified(&self.dir, "main").unwrap(), previous);
		vault
	}

	pub fn buckets_match_local(&self) -> bool {
		self.buckets
			.keys()
			.all(|profile| self.object(profile) == self.local())
	}

	pub fn save(&self, vault: &mut OpenedVault) -> Result<String, String> {
		block_on(vault.save_synced())
	}

	pub fn for_protection_dialog(&self) -> (OpenedVault, MergeSource, Arc<OpenMerge>) {
		let peer = open(&self.origin);
		let slot = libkeptino::roaming::KeySlot::wrap(
			libkeptino::roaming::UvMode::Verified,
			&[1],
			[3; 32],
			&[4; 32],
			&[5; 32],
		)
		.unwrap();
		keys::set_slots(&peer, &[slot]);
		let bytes = peer.encode(false, KdfParams::DEBUG).unwrap();
		let source = bucket_for_merge(self, "r2", &bytes);
		let opened = self
			.vault
			.prepare_protection_merge(source.clone())
			.unwrap()
			.open_key(SecretMemory::from_bytes(&KEY).unwrap())
			.unwrap();
		(self.vault.clone(), source, Arc::new(opened))
	}

	fn probe(&self) -> Box<PendingSave> {
		match block_on(self.vault.start_save().1) {
			SaveStage::Merge(batch) => batch,
			SaveStage::Done(message, _) => panic!("expected a batch: {message}"),
		}
	}

	fn complete(&mut self, batch: PendingSave) -> (String, bool) {
		match block_on(self.vault.finish_save_merge(batch)) {
			SaveStage::Done(message, success) => (message, success),
			SaveStage::Merge(_) => panic!("a second batch"),
		}
	}
}

impl Drop for Fixture {
	fn drop(&mut self) {
		self.vault.database.zeroize();
		let _ = fs::remove_dir_all(&self.dir);
	}
}

fn open(bytes: &[u8]) -> Database {
	let envelope = Envelope::parse(bytes, KdfParams::DEBUG).unwrap();
	Database::open(&envelope, SecretMemory::from_bytes(&KEY).unwrap())
		.map_err(|(_, err)| err)
		.unwrap()
}

fn set(db: &Database, name: &str, secret: &str) {
	let mut entry = db.get_password_entry_by_name(name).unwrap_or_default();
	entry.set_name(name);
	entry.set_password(secret);
	assert!(db.set_password_entry(entry));
}

fn unauthenticated(bytes: &[u8]) -> Vec<u8> {
	let envelope = Envelope::parse(bytes, KdfParams::DEBUG).unwrap();
	let mut cipher = envelope.ciphertext;
	cipher[0] ^= 1;
	libkeptino::format::encode_envelope(&envelope.mirror, &cipher)
}

#[test]
fn first_save_keeps_its_generation_then_merges_a_branch_below_its_floor() {
	let mut fixture = Fixture::new("save-floor");
	let fork = fixture.branch("older fork", "peer");
	let first_revision = fixture.vault.database.revision().unwrap();
	for _ in 0..2 {
		write_database(
			&fixture.vault.database,
			&fixture.dir,
			"main",
			None,
			false,
			EvidenceChange::Carry,
			false,
		)
		.unwrap();
	}
	fixture.put("r2", &fork);
	set(&fixture.vault.database, "our edit", "local");
	let batch = fixture.probe();
	assert!(batch.first.revision > first_revision + 1);
	let first = fixture.local();
	assert!(
		open(&first)
			.get_password_entry_by_name("older fork")
			.is_none()
	);
	assert_eq!(fixture.object("r2"), fork);
	let (message, success) = fixture.complete(*batch);
	assert!(success, "{message}");
	assert!(message.contains("1 added"), "{message}");
	assert_eq!(
		read_bounded(&fixture.dir.join("main.keptino.1")).unwrap(),
		first
	);
	assert_eq!(
		fixture.vault.database.names(),
		["base", "older fork", "our edit"]
	);
	for profile in fixture.buckets.keys() {
		assert_eq!(fixture.object(profile), fixture.local());
	}
}

#[test]
fn an_authenticated_ancestor_merges_without_resurrecting_a_deleted_entry() {
	let mut fixture = Fixture::new("ancestor");
	let fork = fixture.branch("unrelated", "peer");
	assert!(fixture.vault.database.delete_password_entry("base"));
	write_database(
		&fixture.vault.database,
		&fixture.dir,
		"main",
		None,
		false,
		EvidenceChange::Carry,
		false,
	)
	.unwrap();
	fixture.put("r2", &fork);
	let batch = fixture.probe();
	let (message, success) = fixture.complete(*batch);
	assert!(success, "{message}");
	assert_eq!(fixture.vault.database.names(), ["unrelated"]);
}

#[test]
fn a_switch_off_after_fetch_keeps_the_peer_out_of_the_local_result() {
	let mut fixture = Fixture::new("switched-off");
	let fork = fixture.branch("peer", "changes");
	fixture.put("r2", &fork);
	let batch = fixture.probe();
	block_on(fixture.vault.switch("r2".into(), false)).unwrap();
	let (message, success) = fixture.complete(*batch);
	assert!(success, "{message}");
	assert_eq!(fixture.vault.database.names(), ["base"]);
	assert_eq!(fixture.object("r2"), fork);
}

#[test]
fn conditional_and_backblaze_changes_after_probe_hold_only_their_destinations() {
	let mut fixture = Fixture::new("late-change");
	let a = fixture.branch("from b2", "one");
	let b = fixture.branch("from r2", "two");
	fixture.put("backblaze", &a);
	fixture.put("r2", &b);
	let batch = fixture.probe();
	let later = fixture.branch("later", "another writer after fetch");
	fixture.put("backblaze", &later);
	*fixture.buckets["r2"].race.lock().unwrap() = Some(later.clone());
	let (message, success) = fixture.complete(*batch);
	assert!(!success, "{message}");
	assert_eq!(fixture.object("backblaze"), later);
	assert_eq!(fixture.object("r2"), later);
	assert_eq!(fixture.object("aws"), fixture.local());
	assert_eq!(
		fixture.vault.database.names(),
		["base", "from b2", "from r2"]
	);
	assert!(block_on(fixture.vault.save_synced()).is_ok());
	assert_eq!(
		fixture.vault.database.names(),
		["base", "from b2", "from r2", "later"]
	);
}

#[test]
fn an_ordinary_save_rechecks_backblaze_after_other_bucket_probes() {
	let fixture = Fixture::new("ordinary-b2-race");
	let changed = fixture.branch("unseen remote edit", "must survive");
	let writer = Arc::clone(&fixture.buckets["backblaze"]);
	let r2 = &fixture.buckets["r2"];
	let r2_connection = Arc::clone(r2);
	let replacement = changed.clone();
	// R2 completes its probe after B2's snapshot. Its connection then
	// drops, while a different writer has already replaced B2's object.
	*r2.after_fetch.lock().unwrap() = Some(Box::new(move || {
		*writer.object.lock().unwrap() = Some(replacement);
		*r2_connection.reachable.lock().unwrap() = false;
	}));
	set(&fixture.vault.database, "our edit", "save normally");

	let SaveStage::Done(message, false) = block_on(fixture.vault.start_save().1) else {
		panic!("the ordinary save should hold Backblaze and leave R2 pending");
	};
	assert!(message.contains("Backblaze B2 holds"), "{message}");
	assert!(message.contains("Cloudflare R2 pending"), "{message}");
	assert_eq!(fixture.object("backblaze"), changed);
	assert_eq!(fixture.object("aws"), fixture.local());
}

#[test]
fn rejecting_a_merge_batch_names_the_buckets_that_needed_it() {
	let fixture = Fixture::new("retry-buckets");
	fixture.put("backblaze", &fixture.branch("one fork", "one"));
	fixture.put("r2", &fixture.branch("other fork", "two"));
	assert_eq!(
		fixture.probe().retry_message(),
		"Saved. Not merged yet: save again to merge with Backblaze B2 and Cloudflare R2."
	);
}

#[test]
fn save_honors_replace_consent_for_the_exact_copy() {
	let mut fixture = Fixture::new("replace-consent");
	let peer = open(&fixture.branch("mail", "peer"));
	let fork = peer.encode(false, KdfParams::DEBUG).unwrap();
	fixture.put("r2", &fork);
	set(&fixture.vault.database, "mail", "local");
	assert!(
		block_on(fixture.vault.save_synced())
			.unwrap_err()
			.contains("named \"mail\"")
	);
	let row = fixture
		.vault
		.storage_rows()
		.into_iter()
		.find(|row| row.profile == "r2")
		.unwrap();
	assert!(matches!(row.status, Status::MergeHeld(Some(_), _)));
	assert!(row.replaceable);
	fixture.vault.replace_bucket("r2").unwrap();
	// A refresh may change the verified line without revoking the active
	// session's consent to replace these exact bytes.
	let mut lines = profiles::verified(&fixture.dir, "main").unwrap();
	lines.insert("r2".into(), Verified::Never);
	profiles::write_verified(&fixture.dir, "main", &lines).unwrap();

	assert!(block_on(fixture.vault.save_synced()).is_ok());
	assert_eq!(fixture.vault.database.names(), ["base", "mail"]);
	assert_eq!(
		*fixture
			.vault
			.database
			.get_password_entry_by_name("mail")
			.unwrap()
			.get_password(),
		"local"
	);
	assert_eq!(fixture.object("r2"), fixture.local());
}

#[test]
fn later_hold_blocks_all_inputs_and_allows_the_already_behind_bucket() {
	let mut fixture = Fixture::new("all-or-nothing");
	let a = fixture.branch("mergeable", "A");
	let b = fixture.branch("mail", "B");
	fixture.put("backblaze", &a);
	fixture.put("r2", &b);
	set(&fixture.vault.database, "mail", "A different identity");
	let batch = fixture.probe();
	let first = fixture.local();
	let (message, success) = fixture.complete(*batch);
	assert!(!success, "{message}");
	assert!(message.contains("mail"), "{message}");
	assert_eq!(fixture.object("backblaze"), a);
	assert_eq!(fixture.object("r2"), b);
	assert_eq!(fixture.object("aws"), first);
	assert_eq!(fixture.local(), first);
	assert_eq!(fixture.vault.database.names(), ["base", "mail"]);
}

#[test]
fn another_session_changing_the_first_save_cannot_be_overwritten_or_grant_consent() {
	let mut fixture = Fixture::new("local-changed");
	let fork = fixture.branch("other", "peer");
	fixture.put("r2", &fork);
	let batch = fixture.probe();
	let good = fixture.local();
	let changed = open(&good);
	set(&changed, "another device's save", "new");
	write_database(
		&changed,
		&fixture.dir,
		"main",
		None,
		false,
		EvidenceChange::Carry,
		false,
	)
	.unwrap();
	let replacement = fixture.local();
	let previous = profiles::verified(&fixture.dir, "main").unwrap();
	let (message, success) = fixture.complete(*batch);
	assert!(!success && message.contains("changed"), "{message}");
	assert_eq!(fixture.local(), replacement);
	assert_eq!(fixture.object("r2"), fork);
	assert_eq!(profiles::verified(&fixture.dir, "main").unwrap(), previous);
	assert_eq!(fixture.vault.database.names(), ["base"]);
}

#[test]
fn failed_verified_line_write_holds_the_bucket_and_retries_from_the_merged_local_copy() {
	let mut fixture = Fixture::new("lines");
	let fork = fixture.branch("other", "peer");
	fixture.put("r2", &fork);
	let batch = fixture.probe();
	let temp = fixture.dir.join(".main.verified");
	fs::create_dir(&temp).unwrap();
	let (message, success) = fixture.complete(*batch);
	assert!(!success && message.contains("Cannot record"), "{message}");
	assert_eq!(fixture.object("r2"), fork);
	assert_eq!(fixture.vault.database.names(), ["base", "other"]);
	assert_eq!(
		profiles::verified(&fixture.dir, "main").unwrap()["r2"],
		Verified::Object(sync::digest(&fixture.origin))
	);
	fs::remove_dir(temp).unwrap();
	assert!(block_on(fixture.vault.save_synced()).is_ok());
	assert_eq!(fixture.object("r2"), fixture.local());
}

#[test]
fn failed_authentication_holds_its_bucket_while_another_fork_can_merge() {
	let mut fixture = Fixture::new("ae-failed");
	let good = fixture.branch("valid peer", "edit");
	let corrupt = unauthenticated(&good);
	fixture.put("backblaze", &corrupt);
	fixture.put("r2", &good);
	let batch = fixture.probe();
	let (message, success) = fixture.complete(*batch);
	assert!(
		!success && message.contains("could not be opened"),
		"{message}"
	);
	assert_eq!(fixture.object("backblaze"), corrupt);
	assert!(fixture.vault.replace_bucket("backblaze").is_err());
	assert_eq!(fixture.object("r2"), fixture.local());
	assert_eq!(fixture.vault.database.names(), ["base", "valid peer"]);
}

#[test]
fn displaced_requires_the_shown_copy_and_removes_it_only_after_the_merge() {
	let mut fixture = Fixture::new("displaced");
	let first = fixture.branch("older copy", "one");
	let other = fixture.branch("replacement", "two");
	let path = displaced_path(&fixture.dir, "main");
	fs::write(&path, &first).unwrap();
	let shown = fixture.vault.displaced().unwrap();
	assert!(fixture.vault.has_mergeable_displaced(shown.digest));
	let before = fixture.local();
	fs::write(&path, &other).unwrap();
	assert!(
		fixture
			.vault
			.merge_displaced(shown.digest)
			.unwrap_err()
			.contains("changed")
	);
	assert_eq!(fixture.local(), before);
	assert_eq!(fs::read(&path).unwrap(), other);
	let shown = fixture.vault.displaced().unwrap();
	assert!(
		fixture
			.vault
			.merge_displaced(shown.digest)
			.unwrap()
			.contains("1 added")
	);
	assert!(!path.exists());
	assert_eq!(fixture.vault.database.names(), ["base", "replacement"]);
	assert_eq!(fixture.object("backblaze"), fixture.origin);
}

fn unlock_fixture(
	fixture: &Fixture,
	observed: Option<&vault_file::Local>,
) -> Result<OpenedVault, Refusal> {
	unlock_fixture_with(fixture, observed, &KEY)
}

fn unlock_fixture_with(
	fixture: &Fixture,
	observed: Option<&vault_file::Local>,
	key: &[u8; 32],
) -> Result<OpenedVault, Refusal> {
	unlock_fixture_with_pick(fixture, observed, key, None)
}

fn unlock_fixture_with_pick(
	fixture: &Fixture,
	observed: Option<&vault_file::Local>,
	key: &[u8; 32],
	pick: Option<&Pick>,
) -> Result<OpenedVault, Refusal> {
	let reach = fixture.buckets.clone();
	let connect: buckets::Connect =
		Arc::new(move |_, name| Ok(Store::Memory(Arc::clone(&reach[name]))));
	let gathered = block_on(buckets::gather(&fixture.dir, "main", &connect));
	let local = observed.and_then(|snapshot| {
		let envelope = snapshot.envelope.as_ref()?;
		Some((
			Arc::new(snapshot.bytes.clone()),
			Summary::of(&snapshot.bytes, envelope),
		))
	});
	let pending = RekeyMarker::read_in(&fixture.dir, "main").filter(|marker| {
		observed
			.and_then(|snapshot| snapshot.envelope.as_ref())
			.is_some_and(|envelope| marker.covers(envelope))
	});
	let evidence =
		merge_evidence::read(&fixture.dir, "main", local.as_ref().map(|(_, copy)| *copy));
	let mut selected = plan(
		"main",
		local.as_ref(),
		&gathered,
		floor(&fixture.dir, "main"),
		&evidence.lineage(pending.as_ref()),
		pick,
	)
	.or_else(|err| fork_plan(&err, local.as_ref(), &gathered).ok_or(err))?;
	let copies = selected
		.order
		.iter()
		.map(|(bytes, at)| {
			(
				Envelope::parse(bytes, KdfParams::DEBUG).unwrap(),
				if *at == Where::Local {
					Source::Local
				} else {
					Source::Remote
				},
			)
		})
		.collect::<Vec<_>>();
	selected.guarded = true;
	let first = open_in_order(&copies, |_| {
		Derived::<_, String>::Key(SecretMemory::from_bytes(key).unwrap())
	})
	.map_err(|err| err.to_string())?;
	block_on(unlock(
		fixture.dir.clone(),
		"main",
		local.as_ref(),
		observed,
		selected,
		copies,
		first,
		gathered,
		connect,
	))
}

fn snapshot(fixture: &Fixture) -> vault_file::Local {
	let file = repair_file::open(&fixture.dir.join("main.keptino")).unwrap();
	vault_file::snapshot(&file).unwrap().classify().unwrap()
}

#[test]
fn unlock_merges_two_buckets_without_local_bytes_and_keeps_a_damaged_file() {
	for damaged in [false, true] {
		let fixture = Fixture::new(if damaged {
			"unlock-damaged"
		} else {
			"unlock-absent"
		});
		let a = fixture.branch("one bucket", "A");
		let b = fixture.branch("second bucket", "B");
		fixture.put("aws", &a);
		fixture.put("backblaze", &a);
		fixture.put("r2", &b);
		let path = fixture.dir.join("main.keptino");
		let observed = if damaged {
			fs::write(&path, b"damaged bytes").unwrap();
			Some(snapshot(&fixture))
		} else {
			fs::remove_file(&path).unwrap();
			None
		};
		let vault = unlock_fixture(&fixture, observed.as_ref()).unwrap();
		assert_eq!(
			vault.database.names(),
			["base", "one bucket", "second bucket"]
		);
		assert_eq!(open(&fixture.local()).names(), vault.database.names());
		assert_eq!(fixture.object("backblaze"), a);
		assert_eq!(fixture.object("r2"), b);
		let report = vault.merge_note.as_deref().unwrap();
		assert!(report.contains("Cloudflare R2"), "{report}");
		assert_ne!(
			report.contains("Amazon S3"),
			report.contains("Backblaze B2"),
			"{report}"
		);
		assert_eq!(
			profiles::verified(&fixture.dir, "main").unwrap()["backblaze"],
			Verified::Object(sync::digest(&a))
		);
		assert!(!displaced_path(&fixture.dir, "main").exists());
		if damaged {
			assert_eq!(
				fs::read(fixture.dir.join("main.keptino.damaged")).unwrap(),
				b"damaged bytes"
			);
		}
	}
}

#[test]
fn unlock_refuses_a_changed_local_file_or_a_bucket_changed_during_unlock() {
	for local_changed in [false, true] {
		let fixture = Fixture::new(if local_changed {
			"unlock-local-race"
		} else {
			"unlock-bucket-race"
		});
		let a = fixture.branch("peer A", "one");
		let b = fixture.branch("peer B", "two");
		fixture.put("backblaze", &a);
		fixture.put("r2", &b);
		let observed = snapshot(&fixture);
		if local_changed {
			fs::write(fixture.dir.join("main.keptino"), &b).unwrap();
		} else {
			let bucket = &fixture.buckets["r2"];
			let writer = Arc::clone(bucket);
			let replacement = fixture.origin.clone();
			*bucket.after_fetch.lock().unwrap() = Some(Box::new(move || {
				*writer.object.lock().unwrap() = Some(replacement);
			}));
		}
		let lines = profiles::verified(&fixture.dir, "main").unwrap();
		let message = unlock_fixture(&fixture, Some(&observed))
			.err()
			.expect("must hold")
			.to_string();
		assert!(
			message.contains("changed while the vault was unlocking"),
			"{message}"
		);
		assert_eq!(profiles::verified(&fixture.dir, "main").unwrap(), lines);
		assert_eq!(
			fixture.local(),
			if local_changed {
				b
			} else {
				fixture.origin.clone()
			}
		);
	}
}

#[test]
fn unlock_holds_all_aliases_of_an_unauthenticated_ranked_copy() {
	let fixture = Fixture::new("unlock-auth-aliases");
	set(&fixture.vault.database, "local edit", "our copy");
	write_database(
		&fixture.vault.database,
		&fixture.dir,
		"main",
		None,
		false,
		EvidenceChange::Carry,
		false,
	)
	.unwrap();
	let peer = open(&fixture.branch("must not open", "peer"));
	let corrupt = unauthenticated(&peer.encode(false, KdfParams::DEBUG).unwrap());
	fixture.put("aws", &corrupt);
	fixture.put("backblaze", &corrupt);
	let observed = snapshot(&fixture);
	let vault = unlock_fixture(&fixture, Some(&observed)).unwrap();
	assert_eq!(vault.database.names(), ["base", "local edit"]);
	assert!(vault.status().contains("Uploads paused until next unlock"));
	for profile in ["aws", "backblaze"] {
		let row = vault
			.storage_rows()
			.into_iter()
			.find(|row| row.profile == profile)
			.unwrap();
		assert!(
			matches!(row.status, Status::MergeHeld(..)),
			"{:?}",
			row.status
		);
	}
}

#[test]
fn one_ranked_remote_open_retains_displacement_and_recording() {
	let fixture = Fixture::new("one-ranked-remote");
	set(&fixture.vault.database, "local edit", "our copy");
	write_database(
		&fixture.vault.database,
		&fixture.dir,
		"main",
		None,
		false,
		EvidenceChange::Carry,
		false,
	)
	.unwrap();
	let local = unauthenticated(&fixture.local());
	fs::write(fixture.dir.join("main.keptino"), &local).unwrap();
	let peer = open(&fixture.branch("remote edit", "peer"));
	let remote = peer.encode(false, KdfParams::DEBUG).unwrap();
	fixture.put("backblaze", &remote);
	let observed = snapshot(&fixture);
	let vault = unlock_fixture(&fixture, Some(&observed)).unwrap();
	assert_eq!(vault.database.names(), ["base", "remote edit"]);
	assert_eq!(fixture.local(), remote);
	assert_eq!(
		fs::read(displaced_path(&fixture.dir, "main")).unwrap(),
		local
	);
	assert!(vault.newest().unwrap().displaced.is_some());
	assert_eq!(
		profiles::verified(&fixture.dir, "main").unwrap()["backblaze"],
		Verified::Object(sync::digest(&remote))
	);
}

#[test]
fn a_committed_rekey_marker_does_not_block_a_same_protection_peer() {
	let mut fixture = Fixture::new("rekey");
	let marker = RekeyMarker {
		predecessor: None,
		salt: SALT,
		revision: fixture.vault.database.revision().unwrap(),
		earlier_salts: vec![[7; 32]],
		merge_inputs: Vec::new(),
		merge_salts: Vec::new(),
	};
	marker.write_in(&fixture.dir, "main").unwrap();
	*fixture.vault.rekey.lock().unwrap() = Some(marker);
	let fork = fixture.branch("after rekey", "peer");
	fixture.put("r2", &fork);
	let pending = fixture.probe();
	assert!(pending.rekey.is_some());
	let (message, success) = fixture.complete(*pending);
	assert!(success, "{message}");
	assert_eq!(fixture.vault.database.names(), ["after rekey", "base"]);
	assert!(fixture.vault.rekey.lock().unwrap().is_none());
	assert!(!fixture.dir.join("main.keptino.rekey").exists());
}

#[test]
fn merge_unlock_checks_the_rekey_marker_against_the_installed_copy() {
	for (path, held, installed_revision) in [("merged", false, 3), ("held", true, 2)] {
		for (case, salt, revision, survives) in [
			("other-salt", [7; 32], 1, false),
			("later-revision", SALT, installed_revision + 1, false),
			("covers", SALT, installed_revision, true),
		] {
			let fixture = Fixture::new(&format!("unlock-rekey-{path}-{case}"));
			let ours = &fixture.vault.database;
			set(ours, "mail", "local");
			write_database(
				ours,
				&fixture.dir,
				"main",
				None,
				false,
				EvidenceChange::Carry,
				false,
			)
			.unwrap();
			let local = fixture.local();
			let peer = fixture.branch(if held { "mail" } else { "other entry" }, "peer");
			fixture.put("r2", &peer);
			let marker = RekeyMarker {
				predecessor: Some(blake3::hash(b"the copy before the rekey")),
				salt,
				revision,
				earlier_salts: vec![[6; 32]],
				merge_inputs: Vec::new(),
				merge_salts: Vec::new(),
			};
			marker.write_in(&fixture.dir, "main").unwrap();
			let observed = snapshot(&fixture);
			let vault = unlock_fixture(&fixture, Some(&observed)).unwrap();

			let installed = Envelope::parse(&fixture.local(), KdfParams::DEBUG).unwrap();
			assert_eq!(installed.revision, Some(installed_revision));
			assert_eq!(vault.database.revision(), installed.revision);
			if held {
				assert!(vault.status().contains("Not merged with Cloudflare R2"));
				assert_eq!(fixture.local(), local);
			} else {
				assert!(vault.status().contains("Merged with Cloudflare R2"));
				assert_eq!(vault.database.names(), ["base", "mail", "other entry"]);
			}
			let kept = survives.then_some(marker);
			assert_eq!(RekeyMarker::read_in(&fixture.dir, "main"), kept);
			assert_eq!(*vault.rekey.lock().unwrap(), kept);
		}
	}
}

#[test]
fn a_held_unlock_leaves_buckets_with_the_opened_copy_synced() {
	let fixture = Fixture::new("unlock-hold-local-alias");
	set(&fixture.vault.database, "mail", "local");
	write_database(
		&fixture.vault.database,
		&fixture.dir,
		"main",
		None,
		false,
		EvidenceChange::Carry,
		false,
	)
	.unwrap();
	let local = fixture.local();
	let peer = open(&fixture.branch("mail", "peer"));
	let remote = peer.encode(false, KdfParams::DEBUG).unwrap();
	fixture.put("backblaze", &local);
	fixture.put("r2", &remote);
	let lines = profiles::verified(&fixture.dir, "main").unwrap();
	let observed = snapshot(&fixture);
	let vault = unlock_fixture(&fixture, Some(&observed)).unwrap();

	assert_eq!(fixture.local(), local);
	assert_eq!(fixture.object("r2"), remote);
	assert_eq!(profiles::verified(&fixture.dir, "main").unwrap(), lines);
	let note = vault.status();
	assert!(note.contains("Not merged with Cloudflare R2"), "{note}");
	assert!(note.contains("named \"mail\""), "{note}");
	assert!(!note.contains("Backblaze B2"), "{note}");
	let rows = vault.storage_rows();
	let local_row = rows.iter().find(|row| row.profile == "backblaze").unwrap();
	assert_eq!(local_row.status, Status::Synced(Some(2)));
	assert!(!local_row.replaceable);
	let remote_row = rows.iter().find(|row| row.profile == "r2").unwrap();
	let Status::MergeHeld(Some(copy), reason) = &remote_row.status else {
		panic!("expected an authenticated hold: {:?}", remote_row.status);
	};
	assert_eq!(copy.digest, sync::digest(&remote));
	assert!(reason.contains("named \"mail\""), "{reason}");
	assert!(remote_row.replaceable);
}

#[test]
fn a_name_clash_at_unlock_leaves_the_local_file_and_bucket_lines_then_save_can_retry() {
	let fixture = Fixture::new("unlock-hold");
	let mut vault = fixture.open_with_name_clash();
	assert!(vault.status().contains("named \"mail\""));
	for profile in ["aws", "r2"] {
		let row = vault
			.storage_rows()
			.into_iter()
			.find(|row| row.profile == profile)
			.unwrap();
		assert!(
			matches!(row.status, Status::MergeHeld(..)),
			"{:?}",
			row.status
		);
	}
	assert!(vault.status().contains("Rename one, then save."));

	let mut copy = vault.database.get_password_entry_by_name("mail").unwrap();
	copy.set_name("local mail");
	assert!(vault.database.set_password_entry(copy));
	assert!(
		fixture
			.save(&mut vault)
			.unwrap_err()
			.contains("named \"mail\"")
	);
	assert!(vault.database.delete_password_entry("mail"));
	assert!(fixture.save(&mut vault).is_ok());
	assert_eq!(vault.database.names(), ["base", "local mail", "mail"]);
	assert!(fixture.buckets_match_local());
}

const PEER_KEY: [u8; 32] = [61; 32];
const PEER_SALT: [u8; 32] = [62; 32];

fn protected_branch(fixture: &Fixture, salt: [u8; 32], name: &str) -> Vec<u8> {
	let db = open(&fixture.origin);
	db.rekey(SecretMemory::from_bytes(&PEER_KEY).unwrap(), &salt);
	set(&db, name, "other device edit");
	db.encode(false, KdfParams::DEBUG).unwrap()
}

fn bucket_for_merge(fixture: &Fixture, name: &str, bytes: &[u8]) -> MergeSource {
	fixture.put(name, bytes);
	block_on(fixture.vault.switch(name.into(), true)).unwrap();
	let row = fixture
		.vault
		.storage_rows()
		.into_iter()
		.find(|row| row.profile == name)
		.unwrap();
	assert_eq!(row.merge_copy, Some(sync::digest(bytes)));
	MergeSource::Bucket(name.into(), row.merge_copy.unwrap())
}

fn set_bucket_record(fixture: &Fixture, name: &str, digest: Option<Digest>) {
	let mut lines = profiles::verified(&fixture.dir, "main").unwrap();
	if let Some(digest) = digest {
		lines.insert(name.to_owned(), Verified::Object(digest));
	} else {
		lines.remove(name);
	}
	profiles::write_verified(&fixture.dir, "main", &lines).unwrap();
}

#[test]
fn crossing_a_password_change_catches_up_exact_inputs_and_aliases_after_reopening() {
	for keep in [Keep::Here, Keep::There] {
		for changed in [false, true] {
			let mut fixture = Fixture::new(&format!("across-{keep:?}-{changed}"));
			let base = fixture.local();
			let peer = protected_branch(&fixture, PEER_SALT, "peer");
			let source = bucket_for_merge(&fixture, "r2", &peer);
			block_on(fixture.vault.switch("aws".into(), false)).unwrap();
			set_bucket_record(&fixture, "aws", None);
			let opened = fixture
				.vault
				.prepare_protection_merge(source)
				.unwrap()
				.open_key(SecretMemory::from_bytes(&PEER_KEY).unwrap())
				.unwrap();
			let report = fixture
				.vault
				.finish_protection_merge(&opened, keep)
				.unwrap();
			assert!(report.contains("1 added"), "{report}");
			assert_eq!(fixture.object("r2"), peer);
			assert_eq!(fs::read(fixture.dir.join("main.keptino.1")).unwrap(), base);
			let evidence = fixture.vault.lineage();
			assert_eq!(
				evidence.merge_inputs,
				[sync::digest(&base), sync::digest(&peer)]
			);
			assert_eq!(evidence.merge_salts, [SALT, PEER_SALT]);
			let (kept, discarded) = if keep == Keep::Here {
				(&KEY, &PEER_KEY)
			} else {
				(&PEER_KEY, &KEY)
			};
			let snapshot = snapshot(&fixture);
			assert!(
				snapshot
					.envelope
					.as_ref()
					.unwrap()
					.open(discarded)
					.is_none()
			);
			let mut reopened = unlock_fixture_with(&fixture, Some(&snapshot), kept).unwrap();
			assert_eq!(reopened.database.names(), ["base", "peer"]);
			fixture.put("aws", &peer);
			block_on(reopened.switch("aws".into(), true)).unwrap();
			let alias = reopened
				.storage_rows()
				.into_iter()
				.find(|row| row.profile == "aws")
				.unwrap();
			assert_eq!(alias.status, Status::Behind);
			let fork = if keep == Keep::Here {
				protected_branch(&fixture, PEER_SALT, "unmerged")
			} else {
				fixture.branch("unmerged", "kept in its bucket")
			};
			if changed {
				fixture.put("aws", &fork);
				set_bucket_record(&fixture, "aws", Some(sync::digest(&fork)));
			}
			assert_eq!(block_on(reopened.save_synced()).is_err(), changed);
			assert_eq!(fixture.object("r2"), fixture.local());
			assert_eq!(fixture.object("backblaze"), fixture.local());
			assert_eq!(
				fixture.object("aws"),
				if changed { fork } else { fixture.local() }
			);
		}
	}
}

#[test]
fn an_unmerged_fork_stays_held_even_under_a_carried_salt_after_its_input_is_gone() {
	let mut fixture = Fixture::new("across-carried-salts");
	let earlier = [71; 32];
	let previous = RekeyMarker {
		predecessor: Some(blake3::hash(b"an earlier exact predecessor")),
		salt: SALT,
		revision: fixture.vault.database.revision().unwrap(),
		earlier_salts: vec![earlier, PEER_SALT],
		merge_inputs: Vec::new(),
		merge_salts: Vec::new(),
	};
	previous.write_in(&fixture.dir, "main").unwrap();
	*fixture.vault.rekey.lock().unwrap() = Some(previous.clone());
	let peer = protected_branch(&fixture, PEER_SALT, "peer");
	let other_earlier = protected_branch(&fixture, earlier, "older acknowledged copy");
	fixture.put("backblaze", &other_earlier);
	set_bucket_record(&fixture, "backblaze", Some(sync::digest(&other_earlier)));
	let third = protected_branch(&fixture, PEER_SALT, "third fork");
	fixture.put("aws", &third);
	set_bucket_record(&fixture, "aws", Some(sync::digest(&third)));
	let source = bucket_for_merge(&fixture, "r2", &peer);
	let opened = fixture
		.vault
		.prepare_protection_merge(source)
		.unwrap()
		.open_key(SecretMemory::from_bytes(&PEER_KEY).unwrap())
		.unwrap();
	fixture
		.vault
		.finish_protection_merge(&opened, Keep::Here)
		.unwrap();
	let marker = RekeyMarker::read_in(&fixture.dir, "main").unwrap();
	assert_eq!(marker.earlier_salts, previous.earlier_salts);
	assert_eq!(marker.predecessor, previous.predecessor);
	fixture.put("r2", &third);
	let mut reopened = unlock_fixture(&fixture, Some(&snapshot(&fixture))).unwrap();
	assert_eq!(reopened.database.names(), ["base", "peer"]);
	assert!(block_on(reopened.save_synced()).is_err());
	assert_eq!(fixture.object("backblaze"), fixture.local());
	assert_eq!(fixture.object("r2"), third);
	assert_eq!(fixture.object("aws"), third);
}

#[test]
fn a_slot_only_fork_is_not_ranked_and_stays_held_after_a_later_rekey() {
	use libkeptino::roaming::{KeySlot, UvMode};
	let mut fixture = Fixture::new("across-slots-then-rekey");
	let slotted = |id: u8| {
		let db = open(&fixture.origin);
		let slot = KeySlot::wrap(UvMode::TouchOnly, &[id], [3; 32], &[4; 32], &[5; 32]).unwrap();
		keys::set_slots(&db, &[slot]);
		set(&db, if id == 1 { "peer" } else { "third" }, "same salt");
		db.encode(false, KdfParams::DEBUG).unwrap()
	};
	let peer = slotted(1);
	let third = slotted(2);
	let source = bucket_for_merge(&fixture, "r2", &peer);
	let candidate = fixture.vault.prepare_protection_merge(source).unwrap();
	assert!(candidate.has_slots());
	let opened = candidate
		.open_key(SecretMemory::from_bytes(&KEY).unwrap())
		.unwrap();
	fixture
		.vault
		.finish_protection_merge(&opened, Keep::Here)
		.unwrap();
	fixture.put("aws", &third);
	let mut reopened = unlock_fixture(&fixture, Some(&snapshot(&fixture))).unwrap();
	assert_eq!(reopened.database.names(), ["base", "peer"]);
	assert_eq!(
		reopened
			.storage_rows()
			.into_iter()
			.find(|row| row.profile == "aws")
			.unwrap()
			.merge_copy,
		Some(sync::digest(&third))
	);
	set_bucket_record(&fixture, "aws", Some(sync::digest(&third)));
	reopened
		.database
		.rekey(SecretMemory::from_bytes(&KEY).unwrap(), &PEER_SALT);
	reopened.note_rekey();
	let pending = reopened.rekey.lock().unwrap().clone().unwrap();
	assert!(pending.earlier_salts.contains(&SALT));
	assert!(reopened.lineage().merge_salts.contains(&SALT));
	assert!(block_on(reopened.save_synced()).is_err());
	assert_eq!(fixture.object("aws"), third);
	assert_eq!(fixture.object("r2"), fixture.local());
}

#[test]
fn a_failed_explicit_merge_restores_the_prior_marker() {
	let mut fixture = Fixture::new("across-failed-save");
	let marker = RekeyMarker {
		predecessor: None,
		salt: SALT,
		revision: fixture.vault.database.revision().unwrap(),
		earlier_salts: vec![[72; 32]],
		merge_inputs: Vec::new(),
		merge_salts: Vec::new(),
	};
	marker.write_in(&fixture.dir, "main").unwrap();
	*fixture.vault.rekey.lock().unwrap() = Some(marker.clone());
	let peer = protected_branch(&fixture, PEER_SALT, "peer");
	let source = bucket_for_merge(&fixture, "r2", &peer);
	let opened = fixture
		.vault
		.prepare_protection_merge(source)
		.unwrap()
		.open_key(SecretMemory::from_bytes(&PEER_KEY).unwrap())
		.unwrap();
	let base = fixture.local();
	fs::create_dir(fixture.dir.join(".main.keptino")).unwrap();
	assert!(
		fixture
			.vault
			.finish_protection_merge(&opened, Keep::Here)
			.is_err()
	);
	assert_eq!(fixture.local(), base);
	assert_eq!(fixture.object("r2"), peer);
	assert_eq!(
		RekeyMarker::read_in(&fixture.dir, "main"),
		Some(marker.clone())
	);
	assert_eq!(*fixture.vault.rekey.lock().unwrap(), Some(marker));
}

#[test]
fn a_displaced_merge_rechecks_bytes_and_requires_the_same_vault() {
	let mut fixture = Fixture::new("across-displaced");
	let path = displaced_path(&fixture.dir, "main");
	let peer = protected_branch(&fixture, PEER_SALT, "displaced edit");
	let source = MergeSource::Displaced(sync::digest(&peer));
	fs::write(&path, &peer).unwrap();
	assert!(
		fixture
			.vault
			.prepare_protection_merge(source.clone())
			.unwrap()
			.open_key(SecretMemory::from_bytes(&KEY).unwrap())
			.err()
			.unwrap()
			.contains("password")
	);
	let opened = fixture
		.vault
		.prepare_protection_merge(source)
		.unwrap()
		.open_key(SecretMemory::from_bytes(&PEER_KEY).unwrap())
		.unwrap();
	let unrelated = Database::new(
		SecretMemory::from_bytes(&PEER_KEY).unwrap(),
		"main",
		&PEER_SALT,
	)
	.encode(false, KdfParams::DEBUG)
	.unwrap();
	let base = fixture.local();
	fs::write(&path, &unrelated).unwrap();
	assert!(
		fixture
			.vault
			.finish_protection_merge(&opened, Keep::There)
			.is_err()
	);
	assert_eq!(fixture.local(), base);
	assert_eq!(
		fixture
			.vault
			.prepare_protection_merge(MergeSource::Displaced(sync::digest(&unrelated)))
			.unwrap()
			.open_key(SecretMemory::from_bytes(&PEER_KEY).unwrap())
			.err()
			.unwrap(),
		format!("Not merged: {}", MergeHold::OtherVault)
	);
	fs::write(&path, peer).unwrap();
	fixture
		.vault
		.finish_protection_merge(&opened, Keep::There)
		.unwrap();
	assert!(!path.exists());
	assert_eq!(fixture.vault.database.names(), ["base", "displaced edit"]);
}

fn summary(bytes: &[u8]) -> Summary {
	Summary::of(bytes, &Envelope::parse(bytes, KdfParams::DEBUG).unwrap())
}

#[test]
fn damaged_evidence_holds_same_salt_slots_and_another_password_during_unlock_save_and_rekey() {
	use libkeptino::roaming::{KeySlot, UvMode};
	let fixture = Fixture::new("damaged-evidence");
	let metadata = fixture.dir.join("main.keptino.merge");
	fs::write(&metadata, b"damaged").unwrap();
	let old = summary(&fixture.local());
	let slot_fork = open(&fixture.origin);
	let slot = KeySlot::wrap(UvMode::TouchOnly, &[1], [3; 32], &[4; 32], &[5; 32]).unwrap();
	keys::set_slots(&slot_fork, &[slot]);
	set(&slot_fork, "slot edit", "higher revision");
	let slot_fork = slot_fork.encode(false, KdfParams::DEBUG).unwrap();
	let other = protected_branch(&fixture, PEER_SALT, "other password");
	for (profile, bytes) in [("aws", &slot_fork), ("r2", &other)] {
		fixture.put(profile, bytes);
		set_bucket_record(&fixture, profile, Some(sync::digest(bytes)));
	}
	let mut vault = unlock_fixture(&fixture, Some(&snapshot(&fixture))).unwrap();
	assert!(vault.status().contains(merge_evidence::RECOVERED));
	assert_eq!(vault.database.names(), ["base"]);
	assert!(vault.lineage().guard);
	assert!(vault.lineage().merge_inputs.is_empty());
	assert_eq!(vault.lineage().history(None).predecessor, None);
	assert!(block_on(vault.save_synced()).is_err());
	assert_eq!(fixture.object("aws"), slot_fork);
	assert_eq!(fixture.object("r2"), other);

	vault
		.database
		.rekey(SecretMemory::from_bytes(&KEY).unwrap(), &[81; 32]);
	vault.note_rekey();
	assert!(block_on(vault.save_synced()).is_err());
	assert!(vault.lineage().guard);
	assert!(!vault.lineage().merge_inputs.contains(&old.digest));
	assert_eq!(vault.lineage().history(None).predecessor, None);
	assert_eq!(fixture.object("backblaze"), fixture.local());
	assert_eq!(fixture.object("aws"), slot_fork);
	assert_eq!(fixture.object("r2"), other);

	*fixture.buckets["r2"].object.lock().unwrap() = None;
	assert!(block_on(vault.save_synced()).is_err());
	assert!(
		vault
			.storage_rows()
			.iter()
			.any(|row| row.profile == "r2" && matches!(row.status, Status::Missing(_)))
	);
	assert!(block_on(vault.recover_bucket("r2".into())).is_ok());
	assert_eq!(fixture.object("r2"), fixture.local());
	assert!(metadata.exists());
}

#[test]
fn migration_accepts_plain_markers_and_recovers_old_and_broken_evidence() {
	let fixture = Fixture::new("evidence-migration");
	profiles::write_switches(&fixture.dir, "main", &[]).unwrap();
	let local = summary(&fixture.local());
	let metadata = fixture.dir.join("main.keptino.merge");
	let marker = fixture.dir.join("main.keptino.rekey");
	let salt = hex::encode(local.salt);
	let revision = local.revision.unwrap();
	let plain = format!("none\n{salt}\n{revision}\n\n");
	let fifth = hex::encode([7; 32]);
	let sixth = hex::encode([8; 32]);
	let six_lines = format!("{plain}{fifth}\n{sixth}\n");
	assert!(matches!(
		merge_evidence::read(&fixture.dir, "main", Some(local)),
		merge_evidence::Read::None
	));
	fs::write(&marker, &plain).unwrap();
	assert!(matches!(
		merge_evidence::read(&fixture.dir, "main", Some(local)),
		merge_evidence::Read::None
	));
	for text in [
		"garbled".into(),
		format!("{plain}{fifth}\n"),
		format!("{six_lines}more\n"),
		six_lines.clone(),
	] {
		fs::write(&marker, &text).unwrap();
		assert!(matches!(
			merge_evidence::read(&fixture.dir, "main", Some(local)),
			merge_evidence::Read::Damaged
		));
		let opened = unlock_fixture(&fixture, Some(&snapshot(&fixture))).unwrap();
		assert!(opened.status().contains(merge_evidence::RECOVERED));
		assert!(opened.lineage().guard);
		assert!(opened.lineage().merge_inputs.is_empty());
		if text == six_lines {
			assert_eq!(fs::read_to_string(&marker).unwrap(), plain);
		} else {
			assert!(!marker.exists());
		}
		fs::remove_file(&metadata).unwrap();
	}
	fs::write(&marker, format!("none\n{}\n1\n", hex::encode([87; 32]))).unwrap();
	let opened = unlock_fixture(&fixture, Some(&snapshot(&fixture))).unwrap();
	assert!(!opened.lineage().has_merge_evidence());
	assert!(!marker.exists());

	let mut guarded = merge_evidence::Entry::for_copy(local, true);
	let old_input = [96; 32];
	guarded.authorize(old_input, PEER_SALT);
	merge_evidence::stage(&fixture.dir, "main", None, guarded).unwrap();
	fs::write(&marker, b"new damage").unwrap();
	let recovered = unlock_fixture(&fixture, Some(&snapshot(&fixture))).unwrap();
	assert!(recovered.status().contains(merge_evidence::RECOVERED));
	assert!(recovered.lineage().guard);
	assert!(recovered.lineage().merge_inputs.is_empty());
}

#[test]
fn an_unwritable_guard_refuses_rekey_and_cross_protection_merge_then_retries_at_unlock() {
	let fixture = Fixture::new("evidence-unwritable");
	let metadata = fixture.dir.join("main.keptino.merge");
	fs::create_dir(&metadata).unwrap();
	let legacy = RekeyMarker {
		predecessor: None,
		salt: [95; 32],
		revision: 99,
		earlier_salts: Vec::new(),
		merge_inputs: vec![[96; 32]],
		merge_salts: vec![PEER_SALT],
	};
	legacy.write_in(&fixture.dir, "main").unwrap();
	let foreign = protected_branch(&fixture, PEER_SALT, "foreign");
	fixture.put("r2", &foreign);
	let mut vault = unlock_fixture(&fixture, Some(&snapshot(&fixture))).unwrap();
	assert!(vault.status().contains(merge_evidence::DAMAGED));
	assert!(vault.lineage().guard);
	assert_eq!(RekeyMarker::read_in(&fixture.dir, "main"), Some(legacy));
	let source = MergeSource::Bucket("r2".into(), sync::digest(&foreign));
	let opened = vault
		.prepare_protection_merge(source)
		.unwrap()
		.open_key(SecretMemory::from_bytes(&PEER_KEY).unwrap())
		.unwrap();
	assert_eq!(
		vault
			.finish_protection_merge(&opened, Keep::Here)
			.unwrap_err(),
		merge_evidence::DAMAGED
	);
	vault
		.database
		.rekey(SecretMemory::from_bytes(&KEY).unwrap(), &[89; 32]);
	vault.note_rekey();
	assert!(
		block_on(vault.save_synced())
			.unwrap_err()
			.contains(merge_evidence::DAMAGED)
	);
	assert_eq!(fixture.local(), fixture.origin);
	assert_eq!(fixture.object("r2"), foreign);
	fs::remove_dir(&metadata).unwrap();
	let vault = unlock_fixture(&fixture, Some(&snapshot(&fixture))).unwrap();
	assert!(vault.status().contains(merge_evidence::RECOVERED));
	assert!(vault.lineage().guard);
	assert!(vault.lineage().merge_inputs.is_empty());
}

#[test]
fn a_first_merge_interrupted_before_install_allows_the_next_save_and_rekey() {
	for rekey in [false, true] {
		let mut fixture = Fixture::new(&format!("evidence-first-merge-abort-{rekey}"));
		let base = summary(&fixture.local());
		let peer = protected_branch(&fixture, PEER_SALT, "peer");
		let source = bucket_for_merge(&fixture, "r2", &peer);
		let opened = fixture
			.vault
			.prepare_protection_merge(source)
			.unwrap()
			.open_key(SecretMemory::from_bytes(&PEER_KEY).unwrap())
			.unwrap();
		let blocker = fixture.dir.join(".main.keptino");
		fs::create_dir(&blocker).unwrap();
		assert!(
			fixture
				.vault
				.finish_protection_merge(&opened, Keep::Here)
				.is_err()
		);
		assert!(fixture.dir.join("main.keptino.merge").exists());
		assert_eq!(summary(&fixture.local()), base);
		assert!(matches!(
			merge_evidence::read(&fixture.dir, "main", Some(base)),
			merge_evidence::Read::None
		));
		fs::remove_dir(&blocker).unwrap();
		profiles::write_switches(&fixture.dir, "main", &[]).unwrap();

		if rekey {
			fixture
				.vault
				.database
				.rekey(SecretMemory::from_bytes(&KEY).unwrap(), &[88; 32]);
			fixture.vault.note_rekey();
		}
		assert!(block_on(fixture.vault.save_synced()).is_ok());
		assert!(!fixture.dir.join("main.keptino.merge").exists());
		let next = summary(&fixture.local());
		if rekey {
			let marker = RekeyMarker::read_in(&fixture.dir, "main").unwrap();
			assert_eq!(marker.salt, next.salt);
			assert_eq!(
				marker.predecessor,
				Some(blake3::Hash::from_bytes(base.digest))
			);
		}
		let reopened = unlock_fixture(&fixture, Some(&snapshot(&fixture))).unwrap();
		assert!(!reopened.lineage().has_merge_evidence());
		assert!(!reopened.status().contains("merge evidence"));
	}
}

#[test]
fn exact_policies_survive_staging_a_first_merge_a_save_and_an_independent_adoption() {
	let mut fixture = Fixture::new("evidence-staged");
	let base = fixture.local();
	let before = summary(&base);
	let peer = protected_branch(&fixture, PEER_SALT, "input");
	let source = bucket_for_merge(&fixture, "r2", &peer);
	let opened = fixture
		.vault
		.prepare_protection_merge(source)
		.unwrap()
		.open_key(SecretMemory::from_bytes(&PEER_KEY).unwrap())
		.unwrap();
	let blocked_commit = fixture.dir.join(".main.keptino");
	fs::create_dir(&blocked_commit).unwrap();
	assert!(
		fixture
			.vault
			.finish_protection_merge(&opened, Keep::Here)
			.is_err()
	);
	assert!(matches!(
		merge_evidence::read(&fixture.dir, "main", Some(before)),
		merge_evidence::Read::None
	));
	fs::remove_dir(&blocked_commit).unwrap();
	let metadata = fixture.dir.join("main.keptino.merge");
	fs::write(&metadata, b"damaged").unwrap();
	assert_eq!(
		merge_evidence::recover(&fixture.dir, "main", before),
		Some(merge_evidence::RECOVERED)
	);
	fixture
		.vault
		.finish_protection_merge(&opened, Keep::Here)
		.unwrap();
	let merged = fixture.local();
	let merged_copy = summary(&merged);
	let peer_digest = sync::digest(&peer);
	let evidence = || merge_evidence::read(&fixture.dir, "main", Some(summary(&fixture.local())));
	assert!(evidence().active().unwrap().permits("r2", peer_digest));

	fs::create_dir(&blocked_commit).unwrap();
	assert!(
		write_database(
			&fixture.vault.database,
			&fixture.dir,
			"main",
			None,
			false,
			EvidenceChange::Carry,
			false
		)
		.is_err()
	);
	assert_eq!(fixture.local(), merged);
	assert!(evidence().active().unwrap().permits("r2", peer_digest));
	let staged = fs::read_to_string(&metadata).unwrap();
	assert_eq!(
		serde_json::from_str::<serde_json::Value>(&staged).unwrap()["entries"]
			.as_array()
			.unwrap()
			.len(),
		2
	);
	fs::remove_dir(&blocked_commit).unwrap();
	write_database(
		&fixture.vault.database,
		&fixture.dir,
		"main",
		None,
		false,
		EvidenceChange::Carry,
		false,
	)
	.unwrap();
	assert!(evidence().active().unwrap().permits("r2", peer_digest));
	assert!(evidence().lineage(None).guard);

	let old = summary(&fixture.local());
	let mut independent = fixture.branch("independent", "another history");
	while summary(&independent).revision < old.revision {
		let db = open(&independent);
		set(&db, "independent", &format!("revision {:?}", db.revision()));
		independent = db.encode(false, KdfParams::DEBUG).unwrap();
	}
	let next = summary(&independent);
	assert_eq!((next.salt, next.revision), (old.salt, old.revision));
	merge_evidence::adopt(&fixture.dir, "main", Some(old), next).unwrap();
	assert!(evidence().active().unwrap().permits("r2", peer_digest));
	fs::write(fixture.dir.join("main.keptino"), &independent).unwrap();
	assert!(evidence().lineage(None).guard);
	assert!(!evidence().active().unwrap().permits("r2", peer_digest));
	fs::write(fixture.dir.join("main.keptino"), &merged).unwrap();
	assert!(matches!(evidence(), merge_evidence::Read::Damaged));
	assert_eq!(
		merge_evidence::recover(&fixture.dir, "main", merged_copy),
		Some(merge_evidence::RECOVERED)
	);
	assert!(evidence().lineage(None).guard);
	assert!(evidence().lineage(None).merge_inputs.is_empty());
}

#[test]
fn no_readable_local_copy_means_an_explicit_pick_even_if_one_bucket_ranks_newest() {
	let fixture = Fixture::new("evidence-pick");
	let local = fixture.dir.join("main.keptino");
	fs::remove_file(&local).unwrap();
	fs::write(fixture.dir.join("main.keptino.merge"), b"damaged").unwrap();
	let newer = fixture.branch("newer", "second");
	fixture.put("r2", &newer);
	let refusal = unlock_fixture(&fixture, None).err().unwrap();
	let Refusal::Choose { reason, copies } = refusal else {
		panic!("expected choices");
	};
	assert_eq!(reason, merge_evidence::DAMAGED);
	assert!(
		copies
			.iter()
			.any(|copy| copy.pick == Pick::Profile("r2".into(), sync::digest(&newer)))
	);
	assert!(!local.exists());
	let picked = Pick::Profile("aws".into(), sync::digest(&fixture.origin));
	let opened = unlock_fixture_with_pick(&fixture, None, &KEY, Some(&picked)).unwrap();
	assert_eq!(fixture.local(), fixture.origin);
	assert!(opened.lineage().guard);
}

#[test]
fn retirement_requires_one_fresh_read_of_all_enabled_buckets_and_all_records_enabled() {
	let fixture = Fixture::new("evidence-settle");
	let base = summary(&fixture.origin);
	let mut evidence = merge_evidence::Entry::for_copy(base, false);
	evidence.authorize([54; 32], PEER_SALT);
	merge_evidence::stage(&fixture.dir, "main", None, evidence).unwrap();
	let attempts = || {
		let settlement = buckets::settle_evidence(&fixture.vault.lock_sync());
		block_on(settlement);
	};
	let retained = || assert!(has_merge_evidence(&fixture.dir, "main", base));
	profiles::write_switches(&fixture.dir, "main", &[]).unwrap();
	attempts();
	retained();
	let before = *fixture.buckets["r2"].requests.lock().unwrap();
	profiles::write_switches(
		&fixture.dir,
		"main",
		&["backblaze".to_owned(), "aws".to_owned()],
	)
	.unwrap();
	attempts();
	assert_eq!(*fixture.buckets["r2"].requests.lock().unwrap(), before);
	retained();
	set_bucket_record(&fixture, "r2", None);
	profiles::write_switches(
		&fixture.dir,
		"main",
		&["backblaze".into(), "aws".into(), "r2".into()],
	)
	.unwrap();
	*fixture.buckets["r2"].reachable.lock().unwrap() = false;
	attempts();
	retained();
	*fixture.buckets["r2"].reachable.lock().unwrap() = true;
	let foreign = protected_branch(&fixture, PEER_SALT, "unmerged");
	fixture.put("r2", &foreign);
	attempts();
	retained();
	fixture.put("r2", &fixture.origin);
	fixture.put("aws", &foreign);
	attempts();
	retained();
	fixture.put("aws", &fixture.origin);
	attempts();
	assert!(!has_merge_evidence(&fixture.dir, "main", base));
}

fn finish_history_save(vault: &mut OpenedVault, action: SaveAction) -> (String, bool) {
	let (_, started) = vault.start_save_with(action);
	let finished = match block_on(started) {
		SaveStage::Merge(pending) => block_on(vault.finish_save_merge(*pending)),
		done => done,
	};
	let SaveStage::Done(message, uploaded) = finished else {
		panic!("a save can request only one merge")
	};
	(message, uploaded)
}

fn log_actions(vault: &Database) -> Vec<u8> {
	vault
		.change_log()
		.unwrap()
		.into_iter()
		.map(|event| event.action)
		.collect()
}

#[test]
fn history_actions_commit_and_upload_the_same_state_to_other_copies() {
	let mut fixture = Fixture::new("history-actions");
	let original = open(&fixture.local());
	let result = finish_history_save(&mut fixture.vault, SaveAction::SetHistory(HistoryState::On));
	assert!(result.1, "{}", result.0);
	let (peer, _) = merge(&original, &open(&fixture.object("aws"))).unwrap();
	assert_eq!(peer.history_setting(), Ok(HistoryState::On));
	assert_eq!(peer.change_log().unwrap()[0].history_state, Some(1));

	set(&fixture.vault.database, "base", "updated");
	block_on(fixture.vault.save_synced()).unwrap();
	let with_history = open(&fixture.local());
	assert_eq!(with_history.entry_history("base").unwrap().len(), 1);
	let result = finish_history_save(
		&mut fixture.vault,
		SaveAction::ClearHistory(Some("base".into())),
	);
	assert!(result.1, "{}", result.0);
	let (peer, _) = merge(&with_history, &open(&fixture.object("aws"))).unwrap();
	assert!(peer.entry_history("base").unwrap().is_empty());
	assert_eq!(log_actions(&peer)[0], 7);

	let before_log_clear = open(&fixture.local());
	let result = finish_history_save(&mut fixture.vault, SaveAction::ClearLog);
	assert!(result.1, "{}", result.0);
	assert!(fixture.buckets_match_local());
	let (peer, _) = merge(&before_log_clear, &open(&fixture.object("aws"))).unwrap();
	assert_eq!(log_actions(&peer), [71]);
}

#[test]
fn clearing_the_log_then_merging_keeps_the_peers_unseen_event() {
	let mut fixture = Fixture::new("history-unseen-event");
	let peer = fixture.branch("unseen", "peer entry");
	fixture.put("aws", &peer);
	let (_, started) = fixture.vault.start_save_with(SaveAction::ClearLog);
	assert_eq!(log_actions(&open(&fixture.local())), [71]);
	let SaveStage::Merge(pending) = block_on(started) else {
		panic!("the unseen event needs a merge");
	};
	let (status, uploaded) = fixture.complete(*pending);
	assert!(uploaded, "{status}");
	let saved = open(&fixture.local());
	let events = saved.change_log().unwrap();
	assert_eq!(events.len(), 2);
	assert!(events.iter().any(|event| event.action == 71));
	assert!(events.iter().any(|event| {
		event.action == 1
			&& event
				.entry_name
				.as_ref()
				.is_some_and(|name| name.as_str() == "unseen")
	}));
	assert!(fixture.buckets_match_local());
}

#[test]
fn a_failed_upload_leaves_the_local_clear_committed_for_the_next_save() {
	let mut fixture = Fixture::new("history-clear-with-offline-bucket");
	let previous = fixture.object("r2");
	*fixture.buckets["r2"].refuse.lock().unwrap() = true;
	let (status, _) = finish_history_save(&mut fixture.vault, SaveAction::ClearLog);
	assert!(status.contains("Saved locally"), "{status}");
	assert_eq!(fixture.object("r2"), previous);
	assert_eq!(log_actions(&fixture.vault.database), [71]);
	assert_eq!(log_actions(&open(&fixture.local())), [71]);
	block_on(fixture.vault.save_synced()).unwrap();
	assert!(fixture.buckets_match_local());
	assert_eq!(log_actions(&open(&fixture.object("r2"))), [71]);
}

#[test]
fn an_unchanged_history_setting_skips_the_local_write_and_bucket_requests() {
	let mut fixture = Fixture::new("history-unchanged");
	let local = fixture.local();
	let revision = fixture.vault.database.revision();
	let writer = fixture.vault.writer_file();
	let status = finish_history_save(
		&mut fixture.vault,
		SaveAction::SetHistory(HistoryState::Off),
	);
	assert_eq!(status, ("Entry history is already off.".into(), true));
	assert_eq!(fixture.local(), local);
	assert_eq!(fixture.vault.database.revision(), revision);
	assert_eq!(fixture.vault.writer_file(), writer);
	assert!(
		fixture
			.buckets
			.values()
			.all(|bucket| *bucket.requests.lock().unwrap() == 0)
	);
}

#[test]
fn an_unverified_first_commit_refuses_a_history_action_and_leaves_its_state() {
	let mut fixture = Fixture::new("history-unverified");
	let local = fixture.local();
	let revision = fixture.vault.database.revision();
	fixture
		.vault
		.write_unverified
		.store(true, Ordering::Release);
	let (status, uploaded) =
		finish_history_save(&mut fixture.vault, SaveAction::SetHistory(HistoryState::On));
	assert!(!uploaded);
	assert!(status.starts_with("Not saved:"), "{status}");
	assert_eq!(
		fixture.vault.database.history_setting(),
		Ok(HistoryState::Off)
	);
	assert_eq!(fixture.vault.database.revision(), revision);
	assert_eq!(fixture.local(), local);
}
