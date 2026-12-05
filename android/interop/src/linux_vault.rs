//! Reads and writes a vault with the Linux application's own storage code.
//!
//! The environment decides where that code looks: HOME for the vault and
//! credential files, PATH for `systemd-creds`, HTTPS_PROXY and SSL_CERT_FILE
//! for Backblaze. See run.sh.
//!
//!   linux-vault rotate <db> <password>       unslotted fixture, replacement on stdin (no trailing newline)
//!   linux-vault read <db> <password>           entries as a JSON array
//!   linux-vault write <db> <password> < json   set those entries, then save
//!   linux-vault rename <db> <password> < json  two entry names, then save
//!   linux-vault create <db> <password> < json  create the vault, then as write
//!   linux-vault recover <db> <password>        upload to each bucket that lost its copy (ADR 0091)
//!   linux-vault merge-here|merge-there <db> <password>  open the first different bucket copy with its password on stdin

mod history;

use keptino::storage::{Database, PasswordEntry, buckets::Status, keys, persistence};
use libkeptino::vault::HistoryState;
use persistence::Keep;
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
		eprintln!(
			"Usage: linux-vault read|write|rename|create|rotate|recover|merge-here|merge-there <db> <password>"
		);
		std::process::exit(2);
	};
	let runtime = tokio::runtime::Builder::new_current_thread()
		.enable_all()
		.build()
		.unwrap();
	// Unlock never creates (ADR 0018): a new vault is made by `create`,
	// which then writes its entries as `write` does.
	let input = || persistence::UnlockInput {
		password: Zeroizing::new(password.clone()),
		pin: None,
	};
	let crossing = matches!(command.as_str(), "merge-here" | "merge-there");
	let opened = if command == "create" {
		runtime
			.block_on(persistence::create(
				db_name,
				Zeroizing::new(password.clone()),
				keptino::storage::KdfParams::CREATE,
			))
			.map_err(persistence::Refusal::from)
	} else {
		match runtime.block_on(persistence::load(db_name, input())) {
			Err(persistence::Refusal::Choose { copies, .. }) if crossing => {
				let local = copies
					.into_iter()
					.map(|copy| copy.pick)
					.find(|pick| matches!(pick, persistence::Pick::Local(_)))
					.expect("a local copy to merge");
				runtime.block_on(persistence::open_copy(db_name, input(), local))
			}
			opened => opened,
		}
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
		"merge-here" | "merge-there" => {
			let source = vault
				.storage_rows()
				.into_iter()
				.find_map(|row| {
					row.merge_copy
						.map(|digest| persistence::MergeSource::Bucket(row.profile, digest))
				})
				.expect("a bucket copy to merge");
			let mut peer_password = Zeroizing::new(String::new());
			std::io::stdin().read_to_string(&mut peer_password).unwrap();
			let keep = if command == "merge-here" {
				Keep::Here
			} else {
				Keep::There
			};
			let candidate = vault.prepare_protection_merge(source).unwrap();
			let opened = candidate
				.open(
					peer_password,
					None,
					&std::sync::atomic::AtomicBool::new(false),
				)
				.unwrap();
			println!("{}", vault.finish_protection_merge(&opened, keep).unwrap());
		}
		"history-enable" => {
			let (_, started) =
				vault.start_save_with(persistence::SaveAction::SetHistory(HistoryState::On));
			let stage = match runtime.block_on(started) {
				persistence::SaveStage::Merge(batch) => {
					runtime.block_on(vault.finish_save_merge(*batch))
				}
				done => done,
			};
			assert!(matches!(stage, persistence::SaveStage::Done(_, true)));
		}
		"history" => {
			let db = &vault.database;
			let writer = vault.writer_file();
			let stamps = history::log_stamps(&db.serialize());
			let lines = db.change_log().unwrap();
			assert_eq!(stamps.len(), lines.len());
			let log: Vec<_> = stamps.into_iter().zip(lines).map(|(stamp, event)| {
				let what = match event.action {
					1 => format!("Added '{}'", event.entry_name.unwrap().as_str()),
					2 => format!("Changed '{}'", event.entry_name.unwrap().as_str()),
					68 if event.history_state == Some(HistoryState::On as u8) => "Turned entry history on".into(),
					other => panic!("unexpected fixture action {other}"),
				};
				json!({"stamp": stamp, "time": event.wall_time_ms, "who": who(event.writer_id, event.derived, writer), "what": what})
			}).collect();
			let entries = db.entry_history("bank").unwrap();
			let earlier = &entries[0];
			println!(
				"{}",
				json!({
					"state": db.history_setting().unwrap() as u8,
					"log": log,
					"earlier": earlier.entry.get_password().as_str(),
					"earlier_who": who(earlier.writer_id, earlier.derived, writer),
					"earlier_time": earlier.wall_time_ms,
				})
			);
		}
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
		"write" | "create" | "rotate" | "rename" => {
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
			} else if command == "rename" {
				let [old, new]: [&str; 2] = serde_json::from_str(&input).unwrap();
				vault
					.database
					.rename(old, new)
					.unwrap_or_else(|e| panic!("{}", e.message(new)));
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

fn who(id: [u8; 8], derived: bool, local: Option<[u8; 16]>) -> String {
	if local.is_some_and(|stamp| stamp[..8] == id) {
		"this device".into()
	} else if derived {
		"an older Keptino".into()
	} else {
		format!("another device {}", hex::encode(&id[..4]))
	}
}
