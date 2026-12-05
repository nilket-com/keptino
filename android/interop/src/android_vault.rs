//! Reads and writes a vault file with the Android core, on the host.
//!
//!   android-vault metadata <file> <password> <pepper-hex> <mem-kib>
//!   android-vault read <file> <password> <pepper-hex> <mem-kib>
//!   android-vault write <file> <password> <pepper-hex> <mem-kib> < json
//!
//! `write` sets the given entries the way the app does and rewrites the
//! file in place; a missing file is a new database named after it.

mod history;

use droid::vault::{Derived, Keep, MergeCopy};
use droid::{Commit, EntryKind, Vault, field};
use libkeptino::{
	crypto,
	format::{Envelope, KdfParams},
};
use serde_json::{Map, Value, json};
use std::{io::Read, path::Path};
use zeroize::Zeroizing;

const FIELDS: [(&str, u8); 7] = [
	("name", field::NAME),
	("username", field::USERNAME),
	("password", field::PASSWORD),
	("pin", field::PIN),
	("note", field::NOTE),
	("url", field::URL),
	("tags", field::TAGS),
];

fn working_entry(vault: &Vault) -> Value {
	let mut entry = Map::new();
	let raw_kind = String::from_utf8(vault.get_field(field::KIND).unwrap().to_vec()).unwrap();
	let kind = EntryKind::parse(&raw_kind);
	if kind != EntryKind::Login {
		entry.insert("kind".into(), json!(raw_kind));
	}
	for (key, id) in FIELDS {
		if kind == EntryKind::Unknown && !matches!(id, field::NAME | field::TAGS) {
			continue;
		}
		let value = vault.get_field(id).unwrap();
		entry.insert(
			key.into(),
			json!(String::from_utf8(value.to_vec()).unwrap()),
		);
	}
	Value::Object(entry)
}

fn main() {
	let args: Vec<String> = std::env::args().collect();
	let [_, command, file, password, pepper, mem_kib] = args.as_slice() else {
		eprintln!(
			"Usage: android-vault read|list|write|merge|metadata <file> <password> <pepper-hex> <mem-kib>"
		);
		std::process::exit(2);
	};
	let path = Path::new(file);
	let mut pepper_bytes = [0u8; 32];
	hex::decode_to_slice(pepper.trim(), &mut pepper_bytes).expect("pepper is 64 hex characters");
	let db_name = path.file_stem().unwrap().to_str().unwrap();
	let local = std::fs::read(path).ok();
	if command == "damage-history-fixture" {
		let envelope = Envelope::parse(local.as_deref().unwrap(), KdfParams::DEBUG).unwrap();
		let mut key = Zeroizing::new([0; 32]);
		crypto::derive_master_key(
			password.as_bytes(),
			&pepper_bytes,
			&envelope.salt,
			None,
			envelope.kdf,
			&mut key,
		)
		.unwrap();
		let plaintext = envelope.open(&key).unwrap();
		let output = damaged_fixture(envelope, &plaintext, &key);
		std::io::Write::write_all(&mut std::io::stdout().lock(), &output).unwrap();
		return;
	}
	let mut vault = Vault::open(
		db_name,
		password.as_bytes(),
		&pepper_bytes,
		local.as_deref(),
		None,
		mem_kib.parse().expect("memory in KiB"),
	)
	.unwrap_or_else(|error| {
		eprintln!("{error}");
		std::process::exit(1);
	});
	match command.as_str() {
		"metadata" => println!(
			"{}",
			json!({
				"format": vault.meta("format"),
				"revision": vault.revision(),
				"kdf_m": vault.meta("kdf_m"),
				"kdf_t": vault.meta("kdf_t"),
				"kdf_p": vault.meta("kdf_p"),
			})
		),
		"read" => {
			let mut entries = Vec::new();
			vault.clear();
			while vault.next() {
				entries.push(working_entry(&vault));
			}
			println!("{}", Value::Array(entries));
		}
		"list" => println!("{}", json!(vault.list_rows())),
		"history" | "history-restore" => {
			let sidecar = path.with_extension("writer");
			let writer = std::fs::read(&sidecar)
				.ok()
				.map(|bytes| bytes.try_into().unwrap());
			assert!(vault.query("bank"));
			let listing = vault.list_history("bank", writer).unwrap();
			assert!(listing.problem.is_none());
			let card = listing.cards.first().expect("earlier bank entry");
			match command.as_str() {
				"history-restore" => {
					vault.restore_history("bank", card.selector).unwrap();
					vault
						.save_with_writer(writer, |encoded, next, _| {
							write_atomic(&sidecar, &next.expect("writer stamp"));
							write_atomic(path, encoded);
							Ok(())
						})
						.unwrap();
				}
				_ => {
					let envelope =
						Envelope::parse(local.as_deref().unwrap(), KdfParams::DEBUG).unwrap();
					let mut key = Zeroizing::new([0; 32]);
					crypto::derive_master_key(
						password.as_bytes(),
						&pepper_bytes,
						&envelope.salt,
						None,
						envelope.kdf,
						&mut key,
					)
					.unwrap();
					let plaintext = envelope.open(&key).unwrap();
					let stamps = history::log_stamps(&plaintext);
					let lines = vault.history_log(writer).unwrap().unwrap();
					assert_eq!(stamps.len(), lines.len());
					let log: Vec<_> = stamps.into_iter().zip(lines).map(|(stamp, line)| {
						json!({"stamp": stamp, "time": line.wall_time_ms, "who": line.who, "what": line.what})
					}).collect();
					println!(
						"{}",
						json!({
							"state": vault.history_setting().unwrap().unwrap() as u8,
							"log": log,
							"earlier": vault.history_field("bank", card.selector, field::PASSWORD).unwrap().as_str(),
							"earlier_who": card.who,
							"earlier_time": card.wall_time_ms,
						})
					);
				}
			}
		}

		"merge" => {
			let mut peer = Vec::new();
			std::io::stdin().read_to_end(&mut peer).unwrap();
			let outcome = vault
				.merge_and_save(&[&peer], 0, None, |encoded, _, _, _| {
					write_atomic(path, encoded);
					Ok(())
				})
				.unwrap();
			assert!(
				outcome.report.is_some(),
				"Merge did not commit: {outcome:?}"
			);
		}
		"merge-here" | "merge-there" => {
			let mut peer = Vec::new();
			std::io::stdin().read_to_end(&mut peer).unwrap();
			let peer_password = std::env::var("KEPTINO_INTEROP_PEER_PASSWORD")
				.expect("peer password for the interop fixture");
			let peer = MergeCopy::open(&peer, peer_password.as_bytes(), &pepper_bytes, |_| {
				Derived::Unavailable
			})
			.unwrap();
			let keep = if command == "merge-here" {
				Keep::Here
			} else {
				Keep::There
			};
			let outcome = vault
				.merge_across_and_save(peer, keep, None, |encoded, _, _, _| {
					write_atomic(path, encoded);
					Ok(())
				})
				.unwrap();
			assert!(
				outcome.report.is_some(),
				"Merge did not commit: {outcome:?}"
			);
		}
		"write" => {
			let mut input = String::new();
			std::io::stdin().read_to_string(&mut input).unwrap();
			let entries: Vec<Map<String, Value>> = serde_json::from_str(&input).unwrap();
			for fields in &entries {
				let name = fields
					.get("name")
					.and_then(Value::as_str)
					.unwrap_or_default();
				// Start from the stored entry, as the app does after a query.
				vault.query(name);
				for (key, id) in FIELDS {
					if let Some(value) = fields.get(key).and_then(Value::as_str) {
						vault.set_field(id, value.as_bytes()).unwrap();
					}
				}
				assert!(
					matches!(vault.commit(), Commit::Created | Commit::Updated),
					"Set refused."
				);
			}
			let bytes = vault.save().unwrap();
			write_atomic(path, &bytes);
		}
		_ => std::process::exit(2),
	}
}

fn write_atomic(path: &Path, bytes: &[u8]) {
	let temporary = path.with_extension("keptino.part");
	std::fs::write(&temporary, bytes).unwrap();
	std::fs::rename(&temporary, path).unwrap();
}

// Only used on the public Linux history fixture for Android's refusal tests.
// A separate nonce ensures the rewritten fixture has no nonce in common with its source.
fn damaged_fixture(mut envelope: Envelope, plaintext: &[u8], key: &[u8; 32]) -> Vec<u8> {
	use libkeptino::format::{
		FieldAtlas, TAG_META, TAG_PASSWORD, deserialize_records, encode_envelope, envelope_aad,
	};
	assert!(
		envelope
			.mirror
			.iter()
			.any(|(name, value)| name == "db_name" && value == "history-fixture")
	);
	let fixture_digest = libkeptino::sync::digest(&envelope.ciphertext);
	let nonce = u128::from_le_bytes(fixture_digest[..16].try_into().unwrap());
	assert_ne!(envelope.nonce[..16], nonce.to_le_bytes());
	envelope.nonce[..16].copy_from_slice(&nonce.to_le_bytes());
	let rendered = nonce.to_string();
	envelope
		.mirror
		.iter_mut()
		.find(|(name, _)| name == "nonce")
		.unwrap()
		.1 = rendered.clone();
	if !envelope.aad.is_empty() {
		envelope.aad = envelope_aad(&envelope.mirror);
	}

	let mut changed = Zeroizing::new(Vec::new());
	for (tag, record) in deserialize_records(plaintext).unwrap() {
		let mut fields = FieldAtlas::deserialize(record).unwrap();
		match (
			tag,
			fields.get_str(field::NAME),
			fields.get_str(field::KIND),
		) {
			(TAG_META, Some("nonce"), _) => fields.set(2, rendered.as_bytes()),
			(TAG_PASSWORD, Some("login"), _) => fields.set(18, b"damaged history"),
			(TAG_PASSWORD, _, Some("merge")) => {
				fields.set(34, b"damaged setting");
				fields.set(35, b"damaged log");
			}
			_ => {}
		}
		let record = fields.serialize();
		changed.push(tag);
		changed.extend_from_slice(&(record.len() as u32).to_le_bytes());
		changed.extend_from_slice(&record);
	}
	let ciphertext = crypto::encrypt(
		&crypto::compress(&changed),
		key,
		&envelope.nonce,
		&envelope.aad,
	);
	encode_envelope(&envelope.mirror, &ciphertext)
}
