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
		let saved = write_database(&db, &dir, "main", None, false).unwrap();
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
		write_database(&ours, &self.dir, "main", None, false).unwrap();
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
		write_database(&fixture.vault.database, &fixture.dir, "main", None, false).unwrap();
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
	write_database(&fixture.vault.database, &fixture.dir, "main", None, false).unwrap();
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
	write_database(&changed, &fixture.dir, "main", None, false).unwrap();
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
	let mut selected = plan(
		"main",
		local.as_ref(),
		&gathered,
		floor(&fixture.dir, "main"),
		&Lineage::of(pending.as_ref()),
		None,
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
		Derived::<_, String>::Key(SecretMemory::from_bytes(&KEY).unwrap())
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
	write_database(&fixture.vault.database, &fixture.dir, "main", None, false).unwrap();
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
	write_database(&fixture.vault.database, &fixture.dir, "main", None, false).unwrap();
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
			write_database(ours, &fixture.dir, "main", None, false).unwrap();
			let local = fixture.local();
			let peer = fixture.branch(if held { "mail" } else { "other entry" }, "peer");
			fixture.put("r2", &peer);
			let marker = RekeyMarker {
				predecessor: Some(blake3::hash(b"the copy before the rekey")),
				salt,
				revision,
				earlier_salts: vec![[6; 32]],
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
	write_database(&fixture.vault.database, &fixture.dir, "main", None, false).unwrap();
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
	assert!(
		vault
			.status()
			.contains("Copy one to another name, delete the old one, then save.")
	);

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
