//! Reads and writes a vault file with the Android core, on the host.
//!
//!   android-vault metadata <file> <password> <pepper-hex> <mem-kib>
//!   android-vault read <file> <password> <pepper-hex> <mem-kib>
//!   android-vault write <file> <password> <pepper-hex> <mem-kib> < json
//!
//! `write` sets the given entries the way the app does and rewrites the
//! file in place; a missing file is a new database named after it.

use droid::vault::{Derived, Keep, MergeCopy};
use droid::{Commit, EntryKind, Vault, field};
use serde_json::{Map, Value, json};
use std::{io::Read, path::Path};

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
