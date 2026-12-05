//! The local commit, key-free bucket probe, and second commit of a merge.
use super::*;
use crate::storage::buckets::{MergeFailure, SaveBatch};
use libkeptino::vault::{
	HistoryState, MergeHold, MergeReport, OpenPeerError, Protection, merge, merge_across,
	report_between,
};

#[derive(Clone)]
pub struct SaveToken(Arc<Mutex<Session>>);

struct Committed {
	bytes: Arc<Vec<u8>>,
	revision: u64,
}

pub struct PendingSave {
	first: Committed,
	batch: SaveBatch,
	rekey: Option<RekeyMarker>,
	history_action: bool,
}

impl PendingSave {
	pub fn retry_message(&self) -> String {
		let saved = if self.history_action {
			"Saved locally."
		} else {
			"Saved."
		};
		format!(
			"{saved} Not merged yet: save again to merge with {}.",
			self.batch.merge_names()
		)
	}
}

pub enum SaveStage {
	Done(String, bool),
	Merge(Box<PendingSave>),
}

pub enum SaveAction {
	Ordinary,
	SetHistory(HistoryState),
	ClearHistory(Option<String>),
	ClearLog,
}

impl SaveAction {
	pub(crate) fn history_state(state: HistoryState) -> &'static str {
		match state {
			HistoryState::Off => "off",
			HistoryState::On => "on",
			HistoryState::IncludingWallets => "on, including Bitcoin wallets",
		}
	}
}

pub struct Wipe(Option<Database>);

impl Wipe {
	pub(super) fn new(db: Database) -> Self {
		Self(Some(db))
	}

	pub(super) fn take(mut self) -> Database {
		self.0.take().expect("vault is present")
	}
}

impl std::ops::Deref for Wipe {
	type Target = Database;

	fn deref(&self) -> &Database {
		self.0.as_ref().expect("vault is present")
	}
}

impl Drop for Wipe {
	fn drop(&mut self) {
		if let Some(db) = self.0.take() {
			db.zeroize();
		}
	}
}

fn floor(dir: &Path, name: &str) -> Option<u64> {
	fs::read_to_string(dir.join(format!("{name}.revision")))
		.ok()?
		.trim()
		.parse()
		.ok()
}

fn remember(dir: &Path, name: &str, revision: u64) {
	if floor(dir, name).is_none_or(|seen| revision > seen)
		&& let Err(err) = write_atomic(
			&dir.join(format!(".{name}.revision")),
			&dir.join(format!("{name}.revision")),
			revision.to_string().as_bytes(),
		) {
		error(&format!("Cannot record the vault revision: {err}"));
	}
}

fn same_local(dir: &Path, name: &str, expected: Digest) -> bool {
	read_bounded(&dir.join(format!("{name}.keptino")))
		.is_ok_and(|bytes| sync::digest(&bytes) == expected)
}

enum EvidenceChange {
	Carry,
	Adopt,
	Across(merge_evidence::Entry),
}

struct CommitEvidence {
	merged: bool,
	change: EvidenceChange,
	write_failed: bool,
}

fn write_database(
	db: &Database,
	dir: &Path,
	name: &str,
	marker: Option<&RekeyMarker>,
	merged: bool,
	change: EvidenceChange,
	evidence_write_failed: bool,
) -> Result<Committed, SaveFailure> {
	Ok(write_database_with(
		db,
		dir,
		name,
		marker,
		&SaveAction::Ordinary,
		CommitEvidence {
			merged,
			change,
			write_failed: evidence_write_failed,
		},
	)?
	.expect("an ordinary save commits a revision"))
}

fn write_database_with(
	db: &Database,
	dir: &Path,
	name: &str,
	marker: Option<&RekeyMarker>,
	action: &SaveAction,
	commit: CommitEvidence,
) -> Result<Option<Committed>, SaveFailure> {
	let CommitEvidence {
		merged,
		change,
		write_failed: evidence_write_failed,
	} = commit;
	let may_have_evidence = !matches!(
		merge_evidence::read(dir, name, None),
		merge_evidence::Read::None
	);
	let old = if may_have_evidence || matches!(change, EvidenceChange::Across(_)) {
		read_bounded(&dir.join(format!("{name}.keptino")))
			.ok()
			.and_then(|bytes| {
				Envelope::parse(&bytes, KdfParams::BUILD_DEFAULT)
					.ok()
					.map(|envelope| Summary::of(&bytes, &envelope))
			})
	} else {
		None
	};
	let evidence = if evidence_write_failed {
		merge_evidence::Read::Damaged
	} else if may_have_evidence {
		merge_evidence::read(dir, name, old)
	} else {
		merge_evidence::Read::None
	};
	let persist = |bytes: &[u8], writer: Option<[u8; 16]>, revision| -> Result<(), SaveFailure> {
		let envelope = Envelope::parse(bytes, KdfParams::BUILD_DEFAULT)
			.map_err(|err| SaveFailure::Refused(err.to_string()))?;
		let next = Summary::of(bytes, &envelope);
		let changing_salt = old.is_some_and(|copy| copy.salt != next.salt);
		let rekeying = changing_salt || old.is_none() && marker.is_some();
		let refused = || SaveFailure::Refused(merge_evidence::DAMAGED.into());
		match change {
			EvidenceChange::Carry => match evidence {
				merge_evidence::Read::None => {
					if let Some(old) = old {
						merge_evidence::discard_staged_empty(dir, name, old)?;
					}
				}
				merge_evidence::Read::Active(ref standing) => {
					let mut successor = standing.clone().bind(next);
					if let Some(old) = old.filter(|_| changing_salt) {
						successor.authorize(old.digest, old.salt);
					}
					merge_evidence::stage(dir, name, Some(standing.clone()), successor)
						.map_err(|_| refused())?;
				}
				merge_evidence::Read::Damaged => {
					if rekeying {
						return Err(refused());
					}
					if !evidence_write_failed {
						let previous = old.map(|copy| merge_evidence::Entry::for_copy(copy, true));
						let _ = merge_evidence::stage(
							dir,
							name,
							previous,
							merge_evidence::Entry::for_copy(next, true),
						);
					}
				}
			},
			EvidenceChange::Adopt => {
				merge_evidence::adopt(dir, name, old, next).map_err(|err| {
					SaveFailure::Refused(format!("Cannot record merge evidence: {err}"))
				})?;
			}
			EvidenceChange::Across(successor) => {
				let before = old.ok_or_else(refused)?;
				let previous = evidence
					.active()
					.cloned()
					.unwrap_or_else(|| merge_evidence::Entry::for_copy(before, false));
				merge_evidence::stage(dir, name, Some(previous), successor.bind(next))
					.map_err(|_| refused())?;
			}
		}
		if let Some(marker) = marker {
			let marker = RekeyMarker {
				revision,
				..marker.clone()
			};
			marker
				.write_in(dir, name)
				.map_err(|_| SaveFailure::Refused("Cannot record the rekey.".into()))?;
		}
		if let Some(writer) = writer {
			write_writer(dir, name, &writer)?;
		}
		commit_local(dir, name, bytes)?;
		if (merged || !matches!(evidence, merge_evidence::Read::None))
			&& !merge_evidence::installed(dir, name, bytes)
		{
			return Err(SaveFailure::Unverified);
		}
		merge_evidence::compact(dir, name, next);
		Ok(())
	};
	let writer = read_writer(dir, name);
	let cost = KdfParams::BUILD_DEFAULT;
	let bytes = match action {
		SaveAction::Ordinary => db
			.save_with(WRITE_AAD_FORMAT, cost, writer, persist)
			.map(Some),
		SaveAction::SetHistory(state) => {
			db.save_history_setting_with(*state, WRITE_AAD_FORMAT, cost, writer, persist)
		}
		SaveAction::ClearHistory(name) => db
			.save_clearing_history_with(name.as_deref(), WRITE_AAD_FORMAT, cost, writer, persist)
			.map(Some),
		SaveAction::ClearLog => db
			.save_clearing_log_with(WRITE_AAD_FORMAT, cost, writer, persist)
			.map(Some),
	}?;
	let Some(bytes) = bytes else {
		return Ok(None);
	};
	let revision = db.revision().expect("the saved revision");
	remember(dir, name, revision);
	Ok(Some(Committed {
		bytes: Arc::new(bytes),
		revision,
	}))
}

impl OpenedVault {
	pub fn owns_save(&self, token: &SaveToken) -> bool {
		Arc::ptr_eq(&self.sync, &token.0)
	}

	/// The first save commits before the returned future polls any bucket.
	pub fn start_save(&self) -> (SaveToken, impl Future<Output = SaveStage> + use<>) {
		self.start_save_with(SaveAction::Ordinary)
	}

	pub fn start_save_with(
		&self,
		action: SaveAction,
	) -> (SaveToken, impl Future<Output = SaveStage> + use<>) {
		let sync = Arc::clone(&self.sync);
		let token = SaveToken(Arc::clone(&sync));
		let rekey = Arc::clone(&self.rekey);
		let marker = rekey.lock().unwrap_or_else(|e| e.into_inner()).clone();
		let (dir, name, evidence_write_failed, base) = {
			let session = self.lock_sync();
			let (dir, name) = session.place();
			(
				dir,
				name,
				session.evidence_write_failed,
				session.base.as_ref().map(|(_, copy)| *copy),
			)
		};
		let local = (|| {
			let _writes = local_writes(&dir)?;
			if self.write_unverified.load(Ordering::Acquire) {
				return Err(SaveFailure::Unverified);
			}
			policy::check_revision(self.database.revision(), floor(&dir, &name)).map_err(|_| {
				SaveFailure::Refused(
					"Another session saved this vault. Reopen before saving.".into(),
				)
			})?;
			if let Some(base) = base
				&& (evidence_write_failed
					|| !matches!(
						merge_evidence::read(&dir, &name, Some(base)),
						merge_evidence::Read::None
					))
				&& !same_local(&dir, &name, base.digest)
			{
				let path = dir.join(format!("{name}.keptino"));
				let same_repaired = repair_file::open(&path)
					.and_then(|file| vault_file::snapshot(&file))
					.is_ok_and(|snapshot| {
						snapshot.classify().is_ok_and(|local| {
							local.repaired && sync::digest(&local.bytes) == base.digest
						})
					});
				if !same_repaired {
					return Err(SaveFailure::Refused(
						"The local vault changed. Reopen before saving.".into(),
					));
				}
			}
			write_database_with(
				&self.database,
				&dir,
				&name,
				marker.as_ref(),
				&action,
				CommitEvidence {
					merged: false,
					change: EvidenceChange::Carry,
					write_failed: evidence_write_failed,
				},
			)
		})();
		if matches!(local, Err(SaveFailure::Unverified)) {
			self.pause_unverified();
		}
		let unverified = Arc::clone(&self.write_unverified);
		let history_action = !matches!(action, SaveAction::Ordinary);
		(token, async move {
			let first = match local {
				Ok(Some(local)) => local,
				Ok(None) => {
					let SaveAction::SetHistory(state) = action else {
						unreachable!("only an unchanged setting skips the commit")
					};
					return SaveStage::Done(
						format!(
							"Entry history is already {}.",
							SaveAction::history_state(state)
						),
						true,
					);
				}
				Err(err) => return SaveStage::Done(format!("Not saved: {err}"), false),
			};
			let paused = {
				let mut session = sync.lock().unwrap_or_else(|e| e.into_inner());
				session.set_base(Arc::clone(&first.bytes));
				session.paused.clone()
			};
			if let Some(reason) = paused {
				return SaveStage::Done(format!("Saved locally only. {reason}"), false);
			}
			let lineage = if evidence_write_failed {
				merge_evidence::Read::Damaged
			} else {
				let (dir, name) = sync.lock().unwrap_or_else(|e| e.into_inner()).place();
				let summary = Envelope::parse(&first.bytes, KdfParams::BUILD_DEFAULT)
					.ok()
					.map(|envelope| Summary::of(&first.bytes, &envelope));
				merge_evidence::read(&dir, &name, summary)
			}
			.lineage(marker.as_ref());
			let batch = buckets::probe_save(&sync, &first.bytes, &lineage, true).await;
			if batch.needs_merge() {
				SaveStage::Merge(Box::new(PendingSave {
					first,
					batch,
					rekey: marker,
					history_action,
				}))
			} else {
				send_save(
					sync,
					rekey,
					marker,
					name,
					unverified,
					batch,
					first.bytes,
					None,
					history_action,
				)
				.await
			}
		})
	}

	/// The headless harness drives the same transitions as the window.
	pub async fn save_synced(&mut self) -> Result<String, String> {
		let (_, started) = self.start_save();
		let stage = match started.await {
			SaveStage::Merge(batch) => self.finish_save_merge(*batch).await,
			done => done,
		};
		match stage {
			SaveStage::Done(message, true) => Ok(message),
			SaveStage::Done(message, false) => Err(message),
			SaveStage::Merge(_) => unreachable!("only the first stage can request a merge"),
		}
	}

	pub fn finish_save_merge(
		&mut self,
		mut pending: PendingSave,
	) -> impl Future<Output = SaveStage> + use<> {
		let result = self.apply_save_merge(&mut pending);
		let sync = Arc::clone(&self.sync);
		let rekey = Arc::clone(&self.rekey);
		let unverified = Arc::clone(&self.write_unverified);
		let (_, name) = self.lock_sync().place();
		async move {
			match result {
				Ok((bytes, note)) => {
					send_save(
						sync,
						rekey,
						pending.rekey,
						name,
						unverified,
						pending.batch,
						bytes,
						note,
						pending.history_action,
					)
					.await
				}
				Err(reason) => SaveStage::Done(reason, false),
			}
		}
	}

	fn apply_save_merge(
		&mut self,
		pending: &mut PendingSave,
	) -> Result<(Arc<Vec<u8>>, Option<String>), String> {
		if self.write_unverified.load(Ordering::Acquire)
			|| self.database.revision() != Some(pending.first.revision)
		{
			return Err(pending.retry_message());
		}
		let (dir, name) = self.lock_sync().place();
		let mut opened = Vec::new();
		for (profile, bytes, digest) in pending.batch.peers(&self.sync) {
			match parse_envelope(&bytes, "Bucket")
				.and_then(|envelope| open_peer(&self.database, &envelope))
			{
				Ok(peer) => opened.push((profile, digest, peer)),
				Err(reason) => pending.batch.hold_merge(
					&profile,
					MergeFailure {
						reason,
						authenticated: false,
					},
				),
			}
		}
		if opened.is_empty() {
			return Ok((Arc::clone(&pending.first.bytes), None));
		}
		let named = opened
			.iter()
			.map(|(profile, _, _)| profiles::shown(profile))
			.collect::<Vec<_>>();
		let staged = match combine(&self.database, opened.iter().map(|(_, _, copy)| &**copy)) {
			Ok(staged) => staged,
			Err(error) => {
				for (profile, _, _) in &opened {
					pending.batch.hold_merge(
						profile,
						MergeFailure {
							reason: error.to_string(),
							authenticated: true,
						},
					);
				}
				return Ok((
					Arc::clone(&pending.first.bytes),
					Some(hold_line(&named, &error)),
				));
			}
		};
		let line = merge_line(&named, staged.1, &staged.0);
		let verified = opened
			.iter()
			.map(|(profile, digest, _)| (profile.clone(), *digest))
			.collect::<Vec<_>>();
		let saved = (|| {
			let _writes = local_writes(&dir)?;
			if !same_local(&dir, &name, sync::digest(&pending.first.bytes))
				|| policy::check_revision(Some(pending.first.revision), floor(&dir, &name)).is_err()
			{
				return Err(SaveFailure::Refused(
					"This device's copy changed. Reopen before merging.".into(),
				));
			}
			let saved = write_database(
				&staged.0,
				&dir,
				&name,
				None,
				true,
				EvidenceChange::Carry,
				self.lock_sync().evidence_write_failed,
			)?;
			match record_peers(&dir, &name, &verified) {
				Ok(()) => {
					for (profile, _) in &verified {
						pending.batch.accept_merge(profile);
					}
				}
				Err(reason) => {
					for (profile, _) in &verified {
						pending.batch.hold_merge(
							profile,
							MergeFailure {
								reason: reason.clone(),
								authenticated: true,
							},
						);
					}
				}
			}
			Ok(saved)
		})();
		let saved = match saved {
			Ok(saved) => saved,
			Err(error) => {
				if matches!(error, SaveFailure::Unverified) {
					self.pause_unverified();
				}
				return Err(format!("Saved locally. Merge was not saved: {error}"));
			}
		};
		self.adopt_merge(staged.0, &saved);
		Ok((saved.bytes, Some(line)))
	}

	fn adopt_merge(&mut self, db: Wipe, saved: &Committed) {
		mem::replace(&mut self.database, db.take()).zeroize();
		self.lock_sync().set_base(Arc::clone(&saved.bytes));
	}

	fn pause_unverified(&self) {
		self.write_unverified.store(true, Ordering::Release);
		self.lock_sync().paused = Some(SaveFailure::Unverified.to_string());
	}

	pub fn writer_file(&self) -> Option<[u8; 16]> {
		let (dir, name) = self.lock_sync().place();
		read_writer(&dir, &name)
	}

	pub fn has_mergeable_displaced(&self, shown: Digest) -> bool {
		let (dir, name) = self.lock_sync().place();
		let Ok(bytes) = displaced_shown(&dir, &name, shown) else {
			return false;
		};
		let Ok(envelope) = parse_envelope(&bytes, "Displaced") else {
			return false;
		};
		self.database.salt() == Some(envelope.salt)
			&& vault_cost(&self.database) == envelope.kdf
			&& keys::slots_of(&self.database) == envelope.slots
	}

	pub fn has_different_displaced(&self, shown: Digest) -> bool {
		let (dir, name) = self.lock_sync().place();
		displaced_shown(&dir, &name, shown)
			.and_then(|bytes| parse_envelope(&bytes, "Displaced"))
			.is_ok_and(|envelope| !self.same_protection(&envelope))
	}

	fn same_protection(&self, envelope: &Envelope) -> bool {
		self.database.salt() == Some(envelope.salt)
			&& vault_cost(&self.database) == envelope.kdf
			&& keys::slots_of(&self.database) == envelope.slots
	}

	fn merge_source(&self, source: &MergeSource) -> Result<Arc<Vec<u8>>, String> {
		match source {
			MergeSource::Bucket(profile, digest) => self
				.lock_sync()
				.merge_bytes(profile, *digest)
				.ok_or_else(|| "That copy changed since it was shown. Look again.".into()),
			MergeSource::Displaced(shown) => {
				let (dir, name) = self.lock_sync().place();
				displaced_shown(&dir, &name, *shown).map(Into::into)
			}
		}
	}

	pub fn prepare_protection_merge(&self, source: MergeSource) -> Result<MergeCandidate, String> {
		if self.write_unverified.load(Ordering::Acquire) {
			return Err(SaveFailure::Unverified.to_string());
		}
		let id = self.database.vault_id().ok_or(
			"This vault does not show its vault id, so it cannot merge with a copy under another password.",
		)?;
		let envelope = parse_envelope(&self.merge_source(&source)?, "Other copy")?;
		if self.same_protection(&envelope) {
			return Err("That copy uses this device's protection.".into());
		}
		strength::fits(envelope.kdf)?;
		let base = self
			.lock_sync()
			.base
			.as_ref()
			.map(|(_, summary)| *summary)
			.ok_or("The copy on this device is unknown. Reopen before merging.")?;
		let here = Protection::of(&self.database).map_err(|err| err.to_string())?;
		Ok(MergeCandidate {
			source,
			base,
			id,
			here,
			envelope,
			token: SaveToken(Arc::clone(&self.sync)),
		})
	}

	pub fn finish_protection_merge(
		&mut self,
		opened: &OpenMerge,
		keep: Keep,
	) -> Result<String, String> {
		let candidate = &opened.candidate;
		if !self.owns_save(&candidate.token)
			|| self.write_unverified.load(Ordering::Acquire)
			|| self.database.vault_id() != Some(candidate.id)
			|| self.database.revision() != candidate.base.revision
			|| self.database.salt() != Some(candidate.base.salt)
			|| Protection::of(&self.database).as_ref() != Ok(&candidate.here)
		{
			return Err("Not merged: the vault changed while merging. Try again.".into());
		}
		let names = [candidate.source.label()];
		let (merged, report) = merge_across(&self.database, &opened.peer, keep)
			.map_err(|err| hold_line(&names, &err))?;
		let merged = Wipe::new(merged);
		let mut line = merge_line(&names, report, &merged);
		let input = candidate.source.digest();
		let inputs = [candidate.base.digest, input];
		let (dir, name) = self.lock_sync().place();
		let saved = {
			let _writes = local_writes(&dir).map_err(|err| err.to_string())?;
			self.merge_source(&candidate.source)?;
			if !same_local(&dir, &name, candidate.base.digest)
				|| policy::check_revision(candidate.base.revision, floor(&dir, &name)).is_err()
			{
				return Err(
					"Not merged: this device's copy changed. Reopen before merging.".into(),
				);
			}
			let evidence = merge_evidence::read(&dir, &name, Some(candidate.base));
			if self.lock_sync().evidence_write_failed
				|| matches!(evidence, merge_evidence::Read::Damaged)
			{
				return Err(merge_evidence::DAMAGED.into());
			}
			let previous_marker = RekeyMarker::read_in(&dir, &name).filter(|marker| {
				marker.salt == candidate.base.salt
					&& candidate
						.base
						.revision
						.is_some_and(|revision| revision >= marker.revision)
			});
			let mut successor = evidence
				.active()
				.cloned()
				.unwrap_or_else(|| merge_evidence::Entry::for_copy(candidate.base, false));
			successor.authorize(candidate.base.digest, candidate.base.salt);
			successor.authorize(input, candidate.envelope.salt);
			let peers = self.lock_sync().merged_buckets(&inputs)?;
			merged.set_meta_entry(MetaEntry::new("db_name", &name));
			let saved = match write_database(
				&merged,
				&dir,
				&name,
				None,
				true,
				EvidenceChange::Across(successor),
				false,
			) {
				Ok(saved) => saved,
				Err(err) => {
					if !same_local(&dir, &name, candidate.base.digest) {
						self.pause_unverified();
					}
					return Err(format!("Not merged: {err}"));
				}
			};
			let envelope = parse_envelope(&saved.bytes, "Merged")?;
			if let Some(mut marker) = previous_marker
				&& marker.salt != envelope.salt
				&& !evidence.lineage(None).guard
			{
				marker.salt = envelope.salt;
				marker.revision = saved.revision;
				if let Err(err) = marker.write_in(&dir, &name) {
					line.push_str(&format!(" Cannot record the rekey: {err}"));
				}
			}
			*self.rekey.lock().unwrap_or_else(|e| e.into_inner()) =
				keys::reconcile_marker_in(&dir, &name, Some(&envelope));
			if let Err(err) = record_peers(&dir, &name, &peers) {
				line.push(' ');
				line.push_str(&err);
			}
			if let MergeSource::Displaced(shown) = candidate.source
				&& let Err(err) =
					displaced_shown(&dir, &name, shown).and_then(|_| remove_displaced(&dir, &name))
			{
				line.push(' ');
				line.push_str(&err);
			}
			saved
		};
		self.adopt_merge(merged, &saved);
		let lineage = self.lineage();
		self.lock_sync()
			.protection_merged(&lineage, keep == Keep::There);
		let protection = if keep == Keep::Here {
			&candidate.here
		} else {
			&opened.there
		};
		let keys = if protection.slots.is_empty() {
			""
		} else {
			" and security keys"
		};
		let kept = match keep {
			Keep::Here => format!("The vault keeps this device's password{keys}."),
			Keep::There => format!("The vault now opens with that copy's password{keys}."),
		};
		Ok(format!("{line} {kept} Save to upload it."))
	}

	pub fn merge_displaced(&mut self, shown: Digest) -> Result<String, String> {
		if self.write_unverified.load(Ordering::Acquire) {
			return Err(SaveFailure::Unverified.to_string());
		}
		let (dir, name, expected) = {
			let sync = self.lock_sync();
			let (dir, name) = sync.place();
			let expected = sync
				.base
				.as_ref()
				.map(|(_, summary)| summary.digest)
				.ok_or("The copy on this device is unknown. Reopen before merging.")?;
			(dir, name, expected)
		};
		let bytes = displaced_shown(&dir, &name, shown)?;
		let peer = open_peer(&self.database, &parse_envelope(&bytes, "Displaced")?)?;
		let names = ["the displaced copy".to_owned()];
		let (staged, report) =
			combine(&self.database, [&*peer]).map_err(|err| hold_line(&names, &err))?;
		let line = merge_line(&names, report, &staged);
		let (saved, removal) = {
			let _writes = local_writes(&dir).map_err(|err| err.to_string())?;
			displaced_shown(&dir, &name, shown)?;
			if !same_local(&dir, &name, expected)
				|| policy::check_revision(self.database.revision(), floor(&dir, &name)).is_err()
			{
				return Err("This device's copy changed. Reopen before merging.".into());
			}
			let saved = match write_database(
				&staged,
				&dir,
				&name,
				None,
				true,
				EvidenceChange::Carry,
				self.lock_sync().evidence_write_failed,
			) {
				Ok(saved) => saved,
				Err(err) => {
					if matches!(err, SaveFailure::Unverified) {
						self.pause_unverified();
					}
					return Err(err.to_string());
				}
			};
			let removal =
				displaced_shown(&dir, &name, shown).and_then(|_| remove_displaced(&dir, &name));
			(saved, removal)
		};
		self.adopt_merge(staged, &saved);
		Ok(match removal {
			Ok(()) => line,
			Err(reason) => format!("{line} {reason} Check {name}.keptino.displaced in Storage."),
		})
	}
}

#[derive(Clone)]
pub enum MergeSource {
	Bucket(String, Digest),
	Displaced(Digest),
}

impl MergeSource {
	fn digest(&self) -> Digest {
		match self {
			Self::Bucket(_, digest) | Self::Displaced(digest) => *digest,
		}
	}
	pub fn label(&self) -> String {
		match self {
			Self::Bucket(profile, _) => profiles::shown(profile),
			Self::Displaced(_) => "the displaced copy".into(),
		}
	}
}

pub struct MergeCandidate {
	pub source: MergeSource,
	pub here: Protection,
	base: Summary,
	id: [u8; 16],
	envelope: Envelope,
	token: SaveToken,
}

pub struct OpenMerge {
	pub candidate: MergeCandidate,
	pub there: Protection,
	peer: Wipe,
}

impl MergeCandidate {
	pub fn has_slots(&self) -> bool {
		!self.envelope.slots.is_empty()
	}

	pub fn open(
		self,
		password: Zeroizing<String>,
		pin: Option<Zeroizing<String>>,
		cancel: &AtomicBool,
	) -> Result<OpenMerge, String> {
		let key = {
			let roaming = if self.has_slots() {
				Some(
					keys::roaming_from_keys(&self.envelope.slots, pin, cancel)
						.map_err(|err| err.to_string())?,
				)
			} else {
				None
			};
			if cancel.load(Ordering::Acquire) {
				return Err("Merge canceled.".into());
			}
			derive_master_at(
				&password,
				&self.envelope.salt,
				roaming.as_deref(),
				self.envelope.kdf,
			)?
		};
		drop(password);
		self.open_key(key)
	}

	fn open_key(self, key: SecretMemory) -> Result<OpenMerge, String> {
		let peer = Wipe::new(Database::open(&self.envelope, key).map_err(|(key, err)| {
			key.zeroize();
			match err {
				libkeptino::vault::OpenError::Decryption => {
					"That password does not open this copy.".into()
				}
				_ => err.to_string(),
			}
		})?);
		if peer.vault_id() != Some(self.id) {
			return Err(format!("Not merged: {}", MergeHold::OtherVault));
		}
		let there = Protection::of(&peer).map_err(|err| err.to_string())?;
		Ok(OpenMerge {
			candidate: self,
			there,
			peer,
		})
	}
}

#[allow(clippy::too_many_arguments)]
async fn send_save(
	sync: Arc<Mutex<Session>>,
	rekey: Arc<Mutex<Option<RekeyMarker>>>,
	marker: Option<RekeyMarker>,
	name: String,
	unverified: Arc<AtomicBool>,
	batch: SaveBatch,
	bytes: Arc<Vec<u8>>,
	note: Option<String>,
	history_action: bool,
) -> SaveStage {
	if unverified.load(Ordering::Acquire) {
		return SaveStage::Done(SaveFailure::Unverified.to_string(), false);
	}
	let report = batch.upload(&sync, Arc::clone(&bytes)).await;
	let settlement = buckets::settle_evidence(&sync.lock().unwrap_or_else(|e| e.into_inner()));
	settlement.await;
	if marker.is_some() && report.settled {
		let (dir, _) = sync.lock().unwrap_or_else(|err| err.into_inner()).place();
		if let Ok(_writes) = local_writes(&dir) {
			let mut pending = rekey.lock().unwrap_or_else(|e| e.into_inner());
			let same_marker = marker.as_ref().is_some_and(|expected| {
				RekeyMarker::read_in(&dir, &name).is_some_and(|mut disk| {
					disk.revision = expected.revision;
					disk == *expected
				})
			});
			if *pending == marker && same_marker && same_local(&dir, &name, sync::digest(&bytes)) {
				RekeyMarker::remove_in(&dir, &name);
				*pending = None;
			}
		}
	}
	let status = if history_action {
		report.history_save_message()
	} else {
		report.message(None)
	};
	let message = note.map_or_else(|| status.clone(), |note| format!("{note} {status}"));
	if report.problems.is_empty() {
		info(&status);
	} else {
		warn("Saved locally. One or more buckets need attention in Storage.");
	}
	SaveStage::Done(message, report.problems.is_empty())
}

pub(super) fn open_peer(here: &Database, envelope: &Envelope) -> Result<Wipe, String> {
	here.open_peer(envelope)
		.map(Wipe::new)
		.map_err(|error| match error {
			OpenPeerError::Protection => error.to_string(),
			OpenPeerError::Open(_) => "This copy could not be opened.".into(),
		})
}

pub(super) fn combine<'a>(
	here: &Database,
	copies: impl IntoIterator<Item = &'a Database>,
) -> Result<(Wipe, MergeReport), MergeHold> {
	let mut staged: Option<Wipe> = None;
	for copy in copies {
		let (next, _) = merge(staged.as_deref().unwrap_or(here), copy)?;
		staged = Some(Wipe::new(next));
	}
	let staged = staged.expect("at least one peer");
	let report = report_between(here, &staged)?;
	Ok((staged, report))
}

fn record_peers(dir: &Path, name: &str, verified: &[(String, Digest)]) -> Result<(), String> {
	let mut lines = profiles::verified(dir, name)?;
	for (profile, digest) in verified {
		lines.insert(profile.clone(), Verified::Object(*digest));
	}
	profiles::write_verified(dir, name, &lines)
		.map_err(|err| format!("Cannot record what the bucket holds: {err}"))
}

pub(super) fn hold_line(names: &[String], error: &MergeHold) -> String {
	let step = match error {
		MergeHold::NameInUse(_) => "Rename one, then save.",
		MergeHold::LaterKind => "Update Keptino on this device.",
		_ => "This copy needs a look.",
	};
	format!("Not merged with {}: {error} {step}", names.join(" and "))
}

pub(super) fn merge_line(names: &[String], report: MergeReport, db: &Database) -> String {
	let counts = [
		(report.added, "added"),
		(report.updated, "updated"),
		(report.removed, "removed"),
		(report.changed_on_two_devices, "changed on two devices"),
	]
	.into_iter()
	.filter(|(count, _)| *count != 0)
	.map(|(count, action)| format!("{count} {action}"))
	.collect::<Vec<_>>();
	let names = names.join(" and ");
	let mut line = if counts.is_empty() {
		format!("Merged with {names}; nothing changed here.")
	} else {
		format!("Merged with {names}: {}.", counts.join(", "))
	};
	let now = std::time::SystemTime::now()
		.duration_since(std::time::UNIX_EPOCH)
		.unwrap_or_default();
	if let Some(time) = db
		.newest_writer_wall_time_ms()
		.filter(|time| u128::from(*time) > now.as_millis() + 86_400_000)
	{
		line.push_str(&format!(
			" A device's clock runs ahead: this vault holds a change dated {}.",
			local_date(i64::try_from(time / 1_000).ok()),
		));
	}
	line
}

/// The same candidates the unlock screen would offer for an unresolved fork.
pub(super) fn fork_plan(
	refusal: &Refusal,
	local: Option<&(Arc<Vec<u8>>, Summary)>,
	gathered: &Gathered,
) -> Option<Plan> {
	let Refusal::Choose { reason, copies } = refusal else {
		return None;
	};
	if reason != FORK_HELP || copies.iter().any(|copy| copy.other_vault) {
		return None;
	}
	let order = copies
		.iter()
		.map(|copy| match &copy.pick {
			Pick::Local(_) => local.map(|(bytes, _)| (Arc::clone(bytes), Where::Local)),
			Pick::Profile(name, _) => gathered
				.buckets
				.iter()
				.find(|(profile, _, _)| profile == name)
				.and_then(|(_, _, fetch)| fetch.bytes())
				.map(|bytes| (bytes, Where::Bucket(name.clone()))),
			Pick::Replacing { .. } => None,
		})
		.collect::<Option<Vec<_>>>()?;
	let states = gathered
		.buckets
		.iter()
		.map(|(profile, _, fetch)| {
			let state = match fetch {
				Fetch::Unreachable(_) => State::Pending,
				Fetch::Absent
					if matches!(
						gathered.switches.verified(&gathered.verified, profile),
						Verified::Object(_)
					) =>
				{
					State::Missing
				}
				Fetch::Absent => State::Behind,
				Fetch::Unreadable | Fetch::Object { .. } => State::Conflict,
			};
			(profile.clone(), state)
		})
		.collect();
	Some(Plan {
		order,
		states,
		records: BTreeMap::new(),
		picked: false,
		ranked: None,
		guarded: true,
	})
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn unlock(
	dir: PathBuf,
	name: &str,
	local: Option<&(Arc<Vec<u8>>, Summary)>,
	observed: Option<&vault_file::Local>,
	mut plan: Plan,
	copies: Vec<(Envelope, Source)>,
	first: libkeptino::vault::OpenedCopy<SecretMemory>,
	gathered: Gathered,
	connect: buckets::Connect,
) -> Result<OpenedVault, Refusal> {
	let mut failed_digests = BTreeMap::new();
	let mut opened = vec![(first.index, Wipe::new(first.database))];
	for (index, (envelope, _)) in copies.iter().enumerate().skip(first.index + 1) {
		match open_peer(&opened[0].1, envelope) {
			Ok(peer) => opened.push((index, peer)),
			Err(reason) => {
				failed_digests.insert(sync::digest(&plan.order[index].0), reason);
			}
		}
	}
	for (bytes, _) in &plan.order[..first.index] {
		failed_digests.insert(sync::digest(bytes), "This copy could not be opened.".into());
	}
	let mut failures: BTreeMap<_, _> = gathered
		.buckets
		.iter()
		.filter_map(|(profile, _, fetch)| {
			let summary = fetch.summary()?;
			let reason = failed_digests.get(&summary.digest)?;
			Some((
				profile.clone(),
				MergeFailure {
					reason: reason.clone(),
					authenticated: false,
				},
			))
		})
		.collect();
	let here = opened
		.iter()
		.position(|(i, _)| plan.order[*i].1 == Where::Local)
		.unwrap_or_default();
	let (here_index, here) = opened.remove(here);
	if let Some((_, states, records)) = plan
		.ranked
		.as_ref()
		.and_then(|ranked| ranked.settled.get(here_index))
	{
		plan.states = states.clone();
		plan.records = records.clone();
	}
	let mut recorded = Vec::new();
	let mut authenticated = Vec::new();
	let mut names = Vec::new();
	for index in std::iter::once(here_index).chain(opened.iter().map(|(index, _)| *index)) {
		let (bytes, place) = &plan.order[index];
		let digest = sync::digest(bytes);
		authenticated.push(digest);
		if let Where::Bucket(profile) = place {
			recorded.push((profile.clone(), digest));
			names.push(profiles::shown(profile));
		}
	}
	// A single open authenticates those bytes in every bucket holding them.
	// Such aliases share the input's verified digest on success, or its
	// hold when it differs from the copy that stays open.
	for (name, _, fetch) in &gathered.buckets {
		if let Some(summary) = fetch.summary()
			&& authenticated.contains(&summary.digest)
			&& !recorded.iter().any(|(profile, _)| profile == name)
		{
			recorded.push((name.clone(), summary.digest));
		}
	}
	let mut floor_copies = Vec::with_capacity(opened.len() + 1);
	floor_copies.push(here.revision());
	floor_copies.extend(opened.iter().map(|(_, peer)| peer.revision()));
	let result = if opened.is_empty() {
		None
	} else {
		match combine(&here, opened.iter().map(|(_, peer)| &**peer)) {
			Ok(result) => Some(result),
			Err(error) => {
				let here_digest = sync::digest(&plan.order[here_index].0);
				let mut held_names = Vec::new();
				for (profile, digest) in &recorded {
					if *digest == here_digest {
						plan.states.insert(profile.clone(), State::Synced);
						continue;
					}
					held_names.push(profiles::shown(profile));
					failures.insert(
						profile.clone(),
						MergeFailure {
							reason: error.to_string(),
							authenticated: true,
						},
					);
				}
				let note = hold_line(&held_names, &error);
				return keep_one_at_unlock(
					name,
					dir,
					local,
					observed,
					plan,
					here_index,
					here,
					gathered,
					connect,
					&copies[here_index].0,
					failures,
					Some(note),
				)
				.await;
			}
		}
	};
	drop(opened);
	let Some((staged, report)) = result else {
		return keep_one_at_unlock(
			name,
			dir,
			local,
			observed,
			plan,
			here_index,
			here,
			gathered,
			connect,
			&copies[here_index].0,
			failures,
			None,
		)
		.await;
	};
	drop(copies);
	for (profile, digest) in &recorded {
		recheck_bucket(&gathered, &dir, name, profile, *digest).await?;
	}
	let note = merge_line(&names, report, &staged);
	let (saved, rekey, installed) = {
		let _writes = local_writes(&dir).map_err(|err| err.to_string())?;
		let path = dir.join(format!("{name}.keptino"));
		let unchanged = if let Some(observed) = observed {
			repair_file::unchanged(&path, observed.guard)
		} else {
			matches!(fs::symlink_metadata(&path), Err(err) if err.kind() == io::ErrorKind::NotFound)
		};
		if !unchanged {
			return Err("This device's copy changed while the vault was unlocking. Nothing was changed; unlock again.".into());
		}
		for revision in floor_copies {
			check_revision(revision, floor(&dir, name), name)?;
		}
		if observed.is_some() && local.is_none() {
			repair_file::preserve_damaged(&path)
				.map_err(|err| format!("Cannot keep the damaged copy: {err}"))?;
		}
		let change = if local.is_some_and(|(_, copy)| authenticated.contains(&copy.digest)) {
			EvidenceChange::Carry
		} else {
			EvidenceChange::Adopt
		};
		let damaged_evidence = matches!(
			merge_evidence::read(&dir, name, local.map(|(_, copy)| *copy)),
			merge_evidence::Read::Damaged
		);
		let saved = write_database(&staged, &dir, name, None, true, change, false)
			.map_err(|err| err.to_string())?;
		let envelope = parse_envelope(&saved.bytes, "Merged")?;
		let mut installed = Installed {
			repair_note: (observed.is_some() && local.is_none())
				.then(|| "The damaged copy was kept beside the vault.".into()),
			evidence_write_failed: false,
			displaced: None,
			not_kept: None,
		};
		installed.finish_evidence(
			&dir,
			name,
			&saved.bytes,
			Summary::of(&saved.bytes, &envelope),
			damaged_evidence,
		);
		let rekey = keys::reconcile_marker_in(&dir, name, Some(&envelope));
		match record_peers(&dir, name, &recorded) {
			Ok(()) => {
				for (profile, _) in recorded {
					plan.states.insert(profile, State::Behind);
				}
			}
			Err(reason) => {
				for (profile, _) in recorded {
					failures.insert(
						profile,
						MergeFailure {
							reason: reason.clone(),
							authenticated: true,
						},
					);
				}
			}
		}
		(saved, rekey, installed)
	};
	let mut session = Session::new(dir, name, connect, gathered, &plan.states);
	session.mark_merge_holds(failures);
	session.set_base(saved.bytes);
	session.evidence_write_failed = installed.evidence_write_failed;
	buckets::settle_evidence(&session).await;
	Ok(OpenedVault {
		database: staged.take(),
		sync: Arc::new(Mutex::new(session)),
		rekey: Arc::new(Mutex::new(rekey)),
		newest: None,
		repair_note: installed.repair_note,
		write_unverified: Arc::default(),
		merge_note: Some(note),
	})
}

async fn recheck_bucket(
	gathered: &Gathered,
	dir: &Path,
	name: &str,
	profile: &str,
	digest: Digest,
) -> Result<(), Refusal> {
	let now = match gathered.buckets.iter().find(|(name, _, _)| name == profile) {
		Some((_, Ok(store), _)) => buckets::digest_now(store, dir, name).await.ok().flatten(),
		_ => None,
	};
	if now == Some(digest) {
		Ok(())
	} else {
		Err(format!(
			"{} changed while the vault was unlocking. Nothing was changed; unlock again.",
			profiles::shown(profile)
		)
		.into())
	}
}

#[allow(clippy::too_many_arguments)]
async fn keep_one_at_unlock(
	name: &str,
	dir: PathBuf,
	local: Option<&(Arc<Vec<u8>>, Summary)>,
	observed: Option<&vault_file::Local>,
	mut plan: Plan,
	index: usize,
	here: Wipe,
	gathered: Gathered,
	connect: buckets::Connect,
	envelope: &Envelope,
	failures: BTreeMap<String, MergeFailure>,
	note: Option<String>,
) -> Result<OpenedVault, Refusal> {
	let (bytes, at) = plan.order[index].clone();
	let revision = here.revision();
	check_revision(revision, floor(&dir, name), name)?;
	if let Where::Bucket(profile) = &at {
		recheck_bucket(&gathered, &dir, name, profile, sync::digest(&bytes)).await?;
	}
	let held = note.is_some();
	let ranked = plan.ranked.is_some();
	let install_index = if held || !ranked {
		plan.order = vec![(Arc::clone(&bytes), at.clone())];
		plan.ranked = None;
		0
	} else {
		index
	};
	plan.records
		.retain(|name, _| !held && !failures.contains_key(name));
	plan.guarded = true;
	let installed = install_observed(&dir, name, &plan, install_index, local, observed)?;
	if let Some(reason) = installed.not_kept {
		return Err(reason.into());
	}
	let rekey = {
		let _writes = local_writes(&dir).map_err(|err| err.to_string())?;
		check_revision(revision, floor(&dir, name), name)?;
		if let Some(revision) = revision {
			remember(&dir, name, revision);
		}
		if !plan.records.is_empty()
			&& let Ok(lines) = profiles::verified(&dir, name)
			&& let Err(error) = profiles::write_verified(&dir, name, &lines_after(&plan, lines))
		{
			warn(&format!("Cannot record what the buckets hold: {error}"));
		}
		keys::reconcile_marker_in(&dir, name, Some(envelope))
	};
	here.set_meta_entry(MetaEntry::new("db_name", name));
	let mut session = Session::new(dir, name, connect, gathered, &plan.states);
	if !held && index > 0 {
		session.paused = Some("The first copy failed authentication and may be corrupt or tampered with; opened another.".into());
	}
	session.mark_merge_holds(failures);
	session.set_base(bytes);
	session.evidence_write_failed = installed.evidence_write_failed;
	buckets::settle_evidence(&session).await;
	let newest = ranked.then(|| Newest {
		first: index == 0,
		from: match at {
			Where::Local => None,
			Where::Bucket(profile) => Some(profile),
		},
		revision,
		modified: here.modified_ts(),
		displaced: installed.displaced,
	});
	Ok(OpenedVault {
		database: here.take(),
		sync: Arc::new(Mutex::new(session)),
		rekey: Arc::new(Mutex::new(rekey)),
		newest,
		repair_note: installed.repair_note,
		write_unverified: Arc::default(),
		merge_note: note,
	})
}

#[cfg(test)]
pub(super) mod tests;
