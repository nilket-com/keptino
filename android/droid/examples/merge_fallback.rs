//! Generate the ADR 0097 unlock fallback fixture with one authenticated copy.
//! Usage: cargo run -p droid --example merge_fallback -- <output-directory>

use droid::{Commit, Vault, field};
use libkeptino::format::{Envelope, KdfParams, encode_envelope};
use std::{fs, path::PathBuf};

fn unauthenticated(bytes: &[u8]) -> Vec<u8> {
	let mut envelope = Envelope::parse(bytes, KdfParams::DEBUG).unwrap();
	envelope.ciphertext[0] ^= 1;
	encode_envelope(&envelope.mirror, &envelope.ciphertext)
}

fn main() {
	let directory = PathBuf::from(std::env::args_os().nth(1).expect("output directory"));
	let mut vault = Vault::open("fallback", b"bucket test", &[0; 32], None, None, 4096).unwrap();
	let base = vault.save().unwrap();
	let local = vault.save().unwrap();
	vault
		.set_field(field::NAME, b"authenticated fallback")
		.unwrap();
	assert_eq!(vault.commit(), Commit::Created);
	let winner = vault.save().unwrap();
	let first = vault.save().unwrap();
	for (name, bytes) in [
		("base", base),
		("local", unauthenticated(&local)),
		("winner", winner),
		("first", unauthenticated(&first)),
	] {
		fs::write(directory.join(name), bytes).unwrap();
	}
}
