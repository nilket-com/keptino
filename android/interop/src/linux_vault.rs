//! Reads and writes a vault with the Linux application's own storage code.
//!
//! The environment decides where that code looks: HOME for the vault and
//! credential files, PATH for `systemd-creds`, HTTPS_PROXY and SSL_CERT_FILE
//! for Backblaze. See run.sh.
//!
//!   linux-vault rotate <db> <password>       unslotted fixture, replacement on stdin (no trailing newline)
//!   linux-vault read <db> <password>           entries as a JSON array
//!   linux-vault write <db> <password> < json   set those entries, then save
//!   linux-vault create <db> <password> < json  create the vault, then as write
//!   linux-vault recover <db> <password>        upload to each bucket that lost its copy (ADR 0091)

use keptino::storage::{Database, PasswordEntry, buckets::Status, keys, persistence};
use serde_json::{Map, Value, json};
use std::io::Read;
use zeroize::Zeroizing;

fn entry_json(entry: &PasswordEntry) -> Value {
	if entry.kind() == droid::EntryKind::Unknown {
		return json!({"name": entry.get_name(), "tags": entry.get_tags(), "kind": entry.kind_text()});
	}
	let mut row = json!({
		"name": entry.get_name(),
		"username": entry.get_username(),
		"password": entry.get_password().as_str(),
		"pin": entry.get_pin().as_str(),
		"note": entry.get_note().as_str(),
		"url": entry.get_url(),
		"tags": entry.get_tags(),
	});
	if let Some(kind) = entry.kind().text() {
		row["kind"] = json!(kind);
	}
	row
}

fn read(db: &Database) -> Value {
	let mut entries = Vec::new();
	let mut name = String::new();
	while let Some(entry) = db.next(&name) {
		name = entry.get_name().to_string();
		entries.push(entry_json(&entry));
	}
	Value::Array(entries)
}

/// What the password screen does on "Set".
fn set(db: &Database, fields: &Map<String, Value>) {
	let text = |key: &str| fields.get(key).and_then(Value::as_str).unwrap_or_default();
	let name = text("name");
	assert!(!name.is_empty(), "Name cannot be empty.");
	let mut entry = db.get_password_entry_by_name(name).unwrap_or_else(|| {
		let mut entry = PasswordEntry::new();
		entry.set_name(name);
		entry
	});
	entry.set_username(text("username"));
	entry.set_password(text("password"));
	entry.set_pin(text("pin"));
	entry.set_url(text("url"));
	entry.set_tags(text("tags"));
	entry.set_note(text("note"));
	db.set_password_entry(entry);
}

fn main() {
	let args: Vec<String> = std::env::args().collect();
	let [_, command, db_name, password] = args.as_slice() else {
		eprintln!("Usage: linux-vault read|write|create|rotate|recover <db> <password>");
		std::process::exit(2);
	};
	let runtime = tokio::runtime::Builder::new_current_thread()
		.enable_all()
		.build()
		.unwrap();
	// Unlock never creates (ADR 0018): a new vault is made by `create`,
	// which then writes its entries as `write` does.
	let opened = if command == "create" {
		runtime
			.block_on(persistence::create(
				db_name,
				Zeroizing::new(password.clone()),
				keptino::storage::KdfParams::CREATE,
			))
			.map_err(persistence::Refusal::from)
	} else {
		runtime.block_on(persistence::load(
			db_name,
			persistence::UnlockInput {
				password: Zeroizing::new(password.clone()),
				pin: None,
			},
		))
	};
	let mut vault = match opened {
		Ok(vault) => vault,
		Err(err) => {
			eprintln!("{err}");
			std::process::exit(4);
		}
	};
	// A harness may change the bucket between the open and the save or the
	// recovery, to see either refuse.
	let between = || {
		if let Ok(between) = std::env::var("KEPTINO_INTEROP_BETWEEN") {
			let status = std::process::Command::new("sh")
				.arg("-c")
				.arg(between)
				.status()
				.expect("run the between hook");
			assert!(status.success(), "the between hook failed");
		}
	};
	let statuses = || {
		for row in vault.storage_rows() {
			println!("{} {:?}", row.profile, row.status);
		}
	};
	match command.as_str() {
		"read" => {
			eprintln!("{}", vault.status());
			println!("{}", read(&vault.database));
		}
		// Each bucket's status before and after, as the storage panel's
		// "Upload this device's copy" leaves it.
		"recover" => {
			statuses();
			between();
			let mut failed = false;
			for row in vault.storage_rows() {
				if matches!(row.status, Status::Missing(_)) {
					match runtime.block_on(vault.recover_bucket(row.profile)) {
						Ok(message) => println!("{message}"),
						Err(err) => {
							eprintln!("{err}");
							failed = true;
						}
					}
				}
			}
			statuses();
			if failed {
				std::process::exit(3);
			}
		}
		"write" | "create" | "rotate" => {
			let mut input = Zeroizing::new(String::new());
			std::io::stdin().read_to_string(&mut input).unwrap();
			if command == "rotate" {
				let db = &vault.database;
				let outcome = keys::change_password(
					&|salt, roaming, cost| {
						persistence::derive_master_at(&input, salt, roaming, cost)
					},
					&|roaming| persistence::verify_password(db, password, roaming),
					&keys::slots_of(db),
					None,
					persistence::vault_cost(db),
				)
				.unwrap();
				let keys::KeysOutcome::Repassworded { key, salt } = outcome else {
					unreachable!()
				};
				db.rekey(
					std::sync::Arc::try_unwrap(key).unwrap_or_else(|_| unreachable!()),
					&salt,
				);
				vault.note_rekey();
			} else {
				let entries: Vec<Map<String, Value>> = serde_json::from_str(&input).unwrap();
				for fields in &entries {
					set(&vault.database, fields);
				}
			}
			between();
			if let Err(saved) = runtime.block_on(vault.save_synced()) {
				eprintln!("{saved}");
				std::process::exit(3);
			}
		}
		_ => std::process::exit(2),
	}
}
