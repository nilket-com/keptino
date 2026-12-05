use super::*;
use libkeptino::{
	crypto,
	format::{FieldAtlas, FormatError, deserialize_records},
};

const NAME: &str = "mail";
const KEY: [u8; 32] = [78; 32];
const SALT: [u8; 32] = [77; 32];

fn vault() -> Vault {
	let mut vault =
		Vault::open("history", b"fixture password", &[1; 32], None, None, 4096).unwrap();
	vault.database = Database::new(LockedKey::from_bytes(&KEY).unwrap(), "history", &SALT);
	vault
}

fn write(vault: &mut Vault, value: &str, writer: &mut Option<[u8; 16]>) -> Vec<u8> {
	if !vault.query(NAME) {
		vault.set_field(field::NAME, NAME.as_bytes()).unwrap();
	}
	vault.set_field(field::PASSWORD, value.as_bytes()).unwrap();
	assert!(matches!(vault.commit(), Commit::Created | Commit::Updated));
	vault
		.save_with_writer(*writer, |_, next, _| {
			*writer = next;
			Ok(())
		})
		.unwrap()
}

fn change(vault: &Vault, shown: HistoryState, value: HistoryState) -> HistorySave<'static> {
	HistorySave::Setting {
		shown: Some(shown),
		value,
		revision: vault.revision(),
	}
}

fn active() -> (Vault, Vec<u8>, Option<[u8; 16]>) {
	let mut vault = vault();
	let mut writer = None;
	write(&mut vault, "first", &mut writer);
	let action = change(&vault, HistoryState::Off, HistoryState::On);
	vault
		.save_history_with(action, writer, |_, next, _| {
			writer = next;
			Ok(())
		})
		.unwrap()
		.unwrap();
	let bytes = write(&mut vault, "second", &mut writer);
	(vault, bytes, writer)
}

fn damage(
	vault: &mut Vault,
	encoded: &[u8],
	name: &str,
	id: u8,
	bytes: &[u8],
	revision: Option<u64>,
) {
	let mut envelope = Envelope::parse(encoded, KdfParams::DEBUG).unwrap();
	let plaintext = vault.database.serialize();
	let mut changed = Zeroizing::new(Vec::new());
	for (tag, record) in deserialize_records(&plaintext).unwrap() {
		let mut fields = FieldAtlas::deserialize(record).unwrap();
		if fields.get_str(field::NAME) == Some(name) {
			fields.set(id, bytes);
		}
		if fields.get_str(field::NAME) == Some("revision")
			&& let Some(revision) = revision
		{
			fields.set(2, revision.to_string().as_bytes());
		}
		let record = fields.serialize();
		changed.push(tag);
		changed.extend_from_slice(&(record.len() as u32).to_le_bytes());
		changed.extend_from_slice(&record);
	}
	// This fixture uses the unmarked Android envelope, with no AAD.
	assert!(envelope.aad.is_empty());
	if let Some(revision) = revision {
		envelope
			.mirror
			.iter_mut()
			.find(|(name, _)| name == "revision")
			.unwrap()
			.1 = revision.to_string();
	}
	envelope.ciphertext = crypto::encrypt(&crypto::compress(&changed), &KEY, &envelope.nonce, &[]);
	vault.database = Database::open(&envelope, LockedKey::from_bytes(&KEY).unwrap())
		.map_err(|(_, error)| error)
		.unwrap();
}

fn message<T>(result: Result<T>) -> String {
	result
		.err()
		.expect("the action must be refused")
		.to_string()
}

#[test]
fn history_save_checks_the_confirmed_revision_and_commits_only_after_persist() {
	let (mut vault, _, writer) = active();
	let digest = vault.base_digest;
	let revision = vault.revision();
	let unchanged = change(&vault, HistoryState::On, HistoryState::On);
	assert!(
		vault
			.save_history_with(unchanged, writer, |_, _, _| panic!(
				"a no-op must not write"
			))
			.unwrap()
			.is_none()
	);
	assert_eq!(vault.revision(), revision);
	assert_eq!(vault.base_digest, digest);

	let wrong = change(&vault, HistoryState::Off, HistoryState::IncludingWallets);
	assert_eq!(
		message(vault.save_history_with(wrong, writer, |_, _, _| panic!("stale setting"))),
		"The vault changed. Review it again."
	);
	for action in [
		HistorySave::ClearAll {
			revision: revision - 1,
		},
		HistorySave::ClearLog {
			revision: revision - 1,
		},
	] {
		assert_eq!(
			message(vault.save_history_with(action, writer, |_, _, _| panic!("stale revision"))),
			"The vault changed. Review it again."
		);
	}
	let change = change(&vault, HistoryState::On, HistoryState::IncludingWallets);
	assert!(
		vault
			.save_history_with(change, writer, |_, _, _| Err(FormatError::Damaged.into()))
			.is_err()
	);
	assert_eq!(vault.revision(), revision);
	assert_eq!(vault.base_digest, digest);
	assert_eq!(vault.history_setting().unwrap(), Some(HistoryState::On));
	assert!(vault.has_entry_history(NAME));

	vault
		.save_history_with(HistorySave::ClearAll { revision }, writer, |_, _, _| Ok(()))
		.unwrap();
	assert!(!vault.has_entry_history(NAME));
	let revision = vault.revision();
	vault
		.save_history_with(HistorySave::ClearLog { revision }, writer, |_, _, _| Ok(()))
		.unwrap();
	let lines = vault.history_log(writer).unwrap().unwrap();
	assert_eq!(lines.len(), 1);
	assert_eq!(lines[0].what, "Cleared the change log");
}

#[test]
fn selectors_survive_reload_distinguish_equal_cards_and_expire() {
	let (mut vault, _, mut writer) = active();
	let first = vault.list_history(NAME, writer).unwrap().cards.remove(0);
	write(&mut vault, "first", &mut writer);
	write(&mut vault, "fourth", &mut writer);
	let mut cards = vault.list_history(NAME, writer).unwrap().cards;
	let newer = cards.remove(0);
	let original = cards.pop().unwrap();
	assert_eq!(original.selector, first.selector);
	assert_ne!(newer.selector, original.selector);
	assert_eq!(newer.fields, original.fields);
	assert_eq!(newer.who, "this device");
	assert_eq!(
		vault
			.history_field(NAME, newer.selector, field::PASSWORD)
			.unwrap()
			.as_str(),
		"first"
	);
	assert!(
		vault
			.history_field(NAME, newer.selector, field::NAME)
			.is_err()
	);
	write(&mut vault, "fifth", &mut writer);
	assert_eq!(
		message(vault.history_field(NAME, original.selector, field::PASSWORD)),
		"That entry history is no longer available."
	);
	assert!(
		vault
			.list_history(NAME, writer)
			.unwrap()
			.cards
			.iter()
			.any(|item| item.selector == newer.selector)
	);

	vault.rename(NAME, "renamed").unwrap();
	vault
		.save_with_writer(writer, |_, next, _| {
			writer = next;
			Ok(())
		})
		.unwrap();
	let cards = vault.list_history("renamed", writer).unwrap().cards;
	let selected = cards[0].selector;
	vault.set_field(field::USERNAME, b"unset").unwrap();
	assert_eq!(
		message(vault.restore_history("renamed", selected)),
		"Set or revert your changes before restoring."
	);
	let token = vault
		.list_history("renamed", writer)
		.unwrap()
		.token
		.unwrap();
	assert_eq!(
		message(vault.save_history_with(
			HistorySave::ClearEntry {
				name: "renamed",
				token
			},
			writer,
			|_, _, _| { panic!("unset edit must not write") }
		)),
		"Set or revert your changes before clearing entry history."
	);
	assert!(vault.query("renamed"));
	let retained = vault
		.history_field("renamed", selected, field::PASSWORD)
		.unwrap();
	let revision = vault.revision();
	assert_eq!(
		vault.restore_history("renamed", selected).unwrap(),
		cards[0].wall_time_ms
	);
	assert_eq!(vault.revision(), revision);
	assert_eq!(&*vault.get_field(field::NAME).unwrap(), b"renamed");
	assert_eq!(
		&*vault.get_field(field::PASSWORD).unwrap(),
		retained.as_bytes()
	);
}

#[test]
fn a_damaged_history_has_a_clear_token_bound_to_its_handle_and_revision() {
	let (mut vault, bytes, writer) = active();
	damage(&mut vault, &bytes, NAME, 18, b"invalid history", None);
	assert!(vault.has_entry_history(NAME));
	let listing = vault.list_history(NAME, writer).unwrap();
	assert_eq!(listing.problem, Some(HistoryProblem::Entry));
	assert!(listing.cards.is_empty());
	let old = listing.token.unwrap();

	let (mut other, other_bytes, _) = active();
	damage(&mut other, &other_bytes, NAME, 18, b"invalid history", None);
	other.list_history(NAME, writer).unwrap();
	assert_eq!(
		message(other.save_history_with(
			HistorySave::ClearEntry {
				name: NAME,
				token: old
			},
			writer,
			|_, _, _| { panic!("other handle") }
		)),
		"The vault changed. Review it again."
	);

	let revision = vault.revision() + 1;
	damage(
		&mut vault,
		&bytes,
		NAME,
		18,
		b"different invalid history",
		Some(revision),
	);
	assert_eq!(
		message(vault.save_history_with(
			HistorySave::ClearEntry {
				name: NAME,
				token: old
			},
			writer,
			|_, _, _| { panic!("changed damaged history") }
		)),
		"The vault changed. Review it again."
	);
	let token = vault.list_history(NAME, writer).unwrap().token.unwrap();
	vault
		.save_history_with(
			HistorySave::ClearEntry { name: NAME, token },
			writer,
			|_, _, _| Ok(()),
		)
		.unwrap();
	assert!(!vault.has_entry_history(NAME));
	assert_eq!(
		vault.history_log(writer).unwrap().unwrap()[0].what,
		"Cleared the history of 'mail'"
	);
}

#[test]
fn every_event_has_linux_wording() {
	for (action, history_state, expected) in [
		(1, None, "Added 'mail'"),
		(2, None, "Changed 'mail'"),
		(3, None, "Renamed 'mail'"),
		(4, None, "Deleted 'old'"),
		(5, None, "Settled the versions of 'mail'"),
		(6, None, "Imported 'mail'"),
		(7, None, "Cleared the history of 'mail'"),
		(64, None, "Changed the master password"),
		(65, None, "Changed the protection strength"),
		(66, None, "Added a security key"),
		(67, None, "Removed a security key"),
		(68, Some(1), "Turned entry history on"),
		(
			68,
			Some(2),
			"Turned entry history on, including Bitcoin wallets",
		),
		(69, Some(0), "Turned entry history off"),
		(69, Some(1), "Stopped keeping Bitcoin wallet history"),
		(70, None, "Cleared all entry history"),
		(71, None, "Cleared the change log"),
		(72, None, "A change this Keptino does not know (action 72)"),
	] {
		let mut event = ChangeEvent {
			action,
			wall_time_ms: 123_456,
			writer_id: [0x12; 8],
			derived: true,
			entry_id: Some([23; 16]),
			entry_name: Some(Zeroizing::new(NAME.into())),
			deleted_name: Some(Zeroizing::new("old".into())),
			history_state,
		};
		assert_eq!(event_text(&event), expected);
		if action == 2 {
			event.entry_name = None;
			assert_eq!(event_text(&event), "Changed an entry since deleted");
		}
	}
	assert_eq!(writer_name([0x12; 8], true, None), "an older Keptino");
	assert_eq!(
		writer_name([0x12; 8], false, None),
		"another device 12121212"
	);
	assert_eq!(
		writer_name([0x12; 8], true, Some([0x12; 16])),
		"this device"
	);
	let (vault, _, writer) = active();
	let event = vault.database.change_log().unwrap().remove(0);
	let line = vault.history_log(writer).unwrap().unwrap().remove(0);
	assert_eq!(line.who, "this device");
	assert_eq!(line.wall_time_ms, event.wall_time_ms);
}
