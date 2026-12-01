use super::*;

/// The phrase of the BIP84 and BIP86 test vectors.
fn abandon() -> String {
	format!("{}about", "abandon ".repeat(11))
}

#[test]
fn bip32_vector_one_derives_its_published_keys() {
	let seed = hex::decode("000102030405060708090a0b0c0d0e0f").unwrap();
	let m = master(&seed).unwrap();
	let m_public = public(&m);
	assert_eq!(
		extended_public(Network::Mainnet, 0, [0; 4], 0, &m_public),
		"xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8"
	);
	let m0h = hardened_child(&m, 0).unwrap();
	let m0h_public = public(&m0h);
	assert_eq!(
		extended_public(
			Network::Mainnet,
			1,
			fingerprint(&m_public.key),
			HARDENED,
			&m0h_public
		),
		"xpub68Gmy5EdvgibQVfPdqkBBCHxA5htiqg55crXYuXoQRKfDBFA1WEjWgP6LHhwBZeNK1VTsfTFUHCdrfp1bgwQ9xv5ski8PX9rL2dZXvgGDnw"
	);
	// m/0H/1 from the public key alone.
	let m0h1 = public_child(&m0h_public, 1).unwrap();
	assert_eq!(
		extended_public(Network::Mainnet, 2, fingerprint(&m0h_public.key), 1, &m0h1),
		"xpub6ASuArnXKPbfEwhqN6e3mwBcDTgzisQN1wXN9BJcM47sSikHjJf3UFHKkNAWbWMiGj7Wf5uMash7SyYq527Hqck2AxYysAA7xmALppuCkwQ"
	);
}

#[test]
fn the_bip39_seed_matches_the_published_vector() {
	assert_eq!(
		hex(&seed(&abandon(), "TREZOR")[..]),
		"c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04"
	);
	// Case and spacing of the stored phrase do not change the seed.
	let messy = format!("  {}\n", abandon().to_uppercase().replace(' ', "  "));
	assert_eq!(seed(&messy, "TREZOR")[..], seed(&abandon(), "TREZOR")[..]);
}

#[test]
fn the_passphrase_is_normalized_and_otherwise_kept() {
	let composed = seed(&abandon(), "caf\u{e9}");
	assert_eq!(composed[..], seed(&abandon(), "cafe\u{301}")[..]);
	assert_ne!(composed[..], seed(&abandon(), "cafe")[..]);
	assert_eq!(seed(&abandon(), "\u{fb01}")[..], seed(&abandon(), "fi")[..]);
	// Spaces are part of the passphrase.
	assert_ne!(seed(&abandon(), "a b")[..], seed(&abandon(), "ab")[..]);
	assert_ne!(seed(&abandon(), " ab")[..], seed(&abandon(), "ab")[..]);
}

#[test]
fn bip84_derives_its_published_account_and_addresses() {
	let view = public_view(&abandon(), "", "m/84'/0'/0'").unwrap();
	assert_eq!(view.fingerprint, "73c5da0a");
	assert_eq!(view.path, "m/84h/0h/0h");
	// BIP84 publishes the account key as a zpub: the same key under
	// another version prefix.
	let zpub = unbase58check(
		"zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs",
	)
	.unwrap();
	let xpub = unbase58check(&view.account_key).unwrap();
	assert!(view.account_key.starts_with("xpub"));
	assert_eq!(xpub[4..], zpub[4..]);
	assert_eq!(
		view.receive[..2],
		[
			"bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu",
			"bc1qnjg0jd8228aq7egyzacy8cys3knf9xvrerkf9g",
		]
	);
	assert_eq!(view.receive.len(), RECEIVE_ADDRESSES as usize);
	assert!(view.receive[2].starts_with("bc1q"));
	assert!(view.master_key.len() == 66 && matches!(&view.master_key[..2], "02" | "03"));
	assert_eq!(
		view.descriptor,
		format!(
			"wpkh([73c5da0a/84h/0h/0h]{}/<0;1>/*)#{}",
			view.account_key,
			bitcoin::descriptor_checksum(&view.descriptor[..view.descriptor.len() - 9]).unwrap()
		)
	);
	assert_eq!(bitcoin::check_descriptor(&view.descriptor), Ok(()));
}

#[test]
fn bip86_derives_its_published_account_and_addresses() {
	let view = public_view(&abandon(), "", "m/86h/0h/0h").unwrap();
	assert_eq!(view.account.script, Script::Taproot);
	assert_eq!(view.fingerprint, "73c5da0a");
	assert_eq!(
		view.account_key,
		"xpub6BgBgsespWvERF3LHQu6CnqdvfEvtMcQjYrcRzx53QJjSxarj2afYWcLteoGVky7D3UKDP9QyrLprQ3VCECoY49yfdDEHGCtMMj92pReUsQ"
	);
	assert_eq!(
		view.receive[..2],
		[
			"bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr",
			"bc1p4qhjn9zdvkux4e44uhx8tc55attvtyu358kutcqkudyccelu0was9fqzwh",
		]
	);
	assert!(
		view.descriptor
			.starts_with("tr([73c5da0a/86h/0h/0h]xpub6BgBgses")
	);
	assert_eq!(bitcoin::check_descriptor(&view.descriptor), Ok(()));
}

#[test]
fn testnet_uses_tpub_and_tb1() {
	let segwit = public_view(&abandon(), "", "m/84'/1'/0'").unwrap();
	assert_eq!(segwit.account.network, Network::Testnet);
	assert!(segwit.account_key.starts_with("tpub"));
	assert!(segwit.receive.iter().all(|a| a.starts_with("tb1q")));
	let taproot = public_view(&abandon(), "", "m/86'/1'/0'").unwrap();
	assert!(taproot.receive.iter().all(|a| a.starts_with("tb1p")));
	// Coin type 1 is another branch of the same master key.
	let main = public_view(&abandon(), "", "m/84'/0'/0'").unwrap();
	assert_eq!(main.fingerprint, segwit.fingerprint);
	assert_ne!(main.receive, segwit.receive);
}

#[test]
fn a_passphrase_makes_another_wallet() {
	let plain = public_view(&abandon(), "", "m/84'/0'/0'").unwrap();
	let with = public_view(&abandon(), "TREZOR", "m/84'/0'/0'").unwrap();
	assert_ne!(plain.fingerprint, with.fingerprint);
	assert_ne!(plain.receive, with.receive);
	let account = public_view(&abandon(), "", "m/84'/0'/1'").unwrap();
	assert_eq!(account.fingerprint, plain.fingerprint);
	assert_ne!(account.receive, plain.receive);
}

#[test]
fn only_single_key_account_paths_are_derived() {
	for path in [
		"m/84'/0'/0'",
		"m/84h/0h/0h",
		" m/86'/1'/2147483647' ",
		"m/84'/0h/5'",
	] {
		assert!(parse_account_path(path).is_ok(), "{path}");
	}
	for path in [
		"",
		"m",
		"84'/0'/0'",
		"m/44'/0'/0'",
		"m/49'/0'/0'",
		"m/48'/0'/0'/2'",
		"m/84'/2'/0'",
		"m/84/0'/0'",
		"m/84'/0'/0",
		"m/84'/0'/0'/0",
		"m/84'/0'/2147483648'",
		"m/84'/0'/'",
		"m/84'/0'/+1'",
		"m/084'/0'/0'",
		"m/84'/0'/00'",
		"M/84'/0'/0'",
	] {
		assert_eq!(
			parse_account_path(path),
			Err(ViewError::UnsupportedPath),
			"{path}"
		);
	}
	assert_eq!(
		public_view(&abandon(), "", "m/44'/0'/0'"),
		Err(ViewError::UnsupportedPath)
	);
	assert_eq!(
		public_view(&abandon().replace("about", "abandon"), "", "m/84'/0'/0'"),
		Err(ViewError::Phrase(PhraseError::Checksum))
	);
}

#[test]
fn descriptors_compare_by_meaning() {
	let view = public_view(&abandon(), "", "m/84'/0'/0'").unwrap();
	let key = &view.account_key;
	let body = |text: String| {
		let sum = bitcoin::descriptor_checksum(&text).unwrap();
		format!("{text}#{sum}")
	};
	for same in [
		view.descriptor.clone(),
		format!("wpkh([73c5da0a/84h/0h/0h]{key}/<0;1>/*)"),
		body(format!("wpkh([73C5DA0A/84'/0'/0']{key}/0/*)")),
		format!("wpkh([73c5da0a/84'/0h/0']{key}/1/*)"),
		format!("  wpkh([73c5da0a/84h/0h/0h]{key})\n"),
	] {
		assert_eq!(
			compare_descriptor(&same, &view),
			DescriptorMatch::Match,
			"{same}"
		);
	}
	let other = public_view(&abandon(), "TREZOR", "m/84'/0'/0'").unwrap();
	assert_eq!(
		compare_descriptor(&other.descriptor, &view),
		DescriptorMatch::Mismatch
	);
	assert_eq!(
		compare_descriptor(&format!("wpkh([deadbeef/84h/0h/0h]{key}/<0;1>/*)"), &view),
		DescriptorMatch::Mismatch
	);
	let taproot = public_view(&abandon(), "", "m/86'/0'/0'").unwrap();
	assert_eq!(
		compare_descriptor(&taproot.descriptor, &view),
		DescriptorMatch::OtherAccount
	);
	let second = public_view(&abandon(), "", "m/84'/0'/1'").unwrap();
	assert_eq!(
		compare_descriptor(&second.descriptor, &view),
		DescriptorMatch::OtherAccount
	);
	let mut broken = view.descriptor.clone();
	broken.pop();
	broken.push('x');
	for unsupported in [
		String::new(),
		broken,
		format!("wpkh({key}/<0;1>/*)"),
		format!("sh(wpkh([73c5da0a/49h/0h/0h]{key}/0/*))"),
		format!("wsh(sortedmulti(2,[73c5da0a/48h/0h/0h/2h]{key}/0/*,[deadbeef/48h/0h/0h/2h]{key}/0/*))"),
		"wpkh([73c5da0a/84h/0h/0h]zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs/0/*)".into(),
		format!("wpkh([73c5da0a/84h/0h/0h]{key}/0/5)"),
		"raw(deadbeef)#89f8spxm".into(),
	] {
		assert_eq!(
			compare_descriptor(&unsupported, &view),
			DescriptorMatch::Unsupported,
			"{unsupported}"
		);
	}
}

#[test]
fn fingerprints_compare_in_either_case() {
	let view = public_view(&abandon(), "", "m/84'/0'/0'").unwrap();
	assert!(fingerprint_matches("73C5DA0A", &view));
	assert!(fingerprint_matches(" 73c5da0a ", &view));
	assert!(!fingerprint_matches("73c5da0b", &view));
	assert!(!fingerprint_matches("", &view));
}

#[test]
fn base58check_round_trips_with_leading_zeros() {
	for payload in [vec![], vec![0], vec![0, 0, 1, 2], vec![255; 40]] {
		let text = base58check(&payload);
		assert_eq!(unbase58check(&text), Some(payload));
	}
	assert!(base58check(&[0, 0, 1]).starts_with("11"));
	// `3QJmnh` encodes nothing with a good checksum.
	assert_eq!(unbase58check("3QJmnh"), Some(vec![]));
	for bad in ["", "1", "0", "l", "xpub", "3QJmni"] {
		assert_eq!(unbase58check(bad), None, "{bad}");
	}
}

#[test]
fn a_malformed_key_or_origin_is_unsupported_not_another_wallet() {
	let view = public_view(&abandon(), "", "m/84'/0'/0'").unwrap();
	let key = &view.account_key;
	let with_checksum = |text: String| {
		let sum = bitcoin::descriptor_checksum(&text).unwrap();
		format!("{text}#{sum}")
	};
	// One character of the key changed: its own checksum no longer holds.
	let mut typo = key.clone().into_bytes();
	let last = typo.len() - 1;
	typo[last] = if typo[last] == b'2' { b'3' } else { b'2' };
	let typo = String::from_utf8(typo).unwrap();
	// A valid encoding of 78 bytes whose key has no point prefix.
	let mut payload = unbase58check(key).unwrap();
	payload[45] = 4;
	let no_point = base58check(&payload);
	// The zpub version on an otherwise valid key.
	let mut payload = unbase58check(key).unwrap();
	payload[..4].copy_from_slice(&[0x04, 0xb2, 0x47, 0x46]);
	let other_version = base58check(&payload);
	for malformed in [
		"wpkh([73c5da0a/84h/0h/0h]xpub)".to_string(),
		"wpkh([73c5da0a/84h/0h/0h]xpub/0/*)".to_string(),
		format!("wpkh([73c5da0a/84h/0h/0h]{typo}/0/*)"),
		with_checksum(format!("wpkh([73c5da0a/84h/0h/0h]{typo}/0/*)")),
		format!("wpkh([73c5da0a/84h/0h/0h]{no_point}/0/*)"),
		format!("wpkh([73c5da0a/84h/0h/0h]{other_version}/0/*)"),
		format!("wpkh([73c5da0a/84h/0h/0h]{key}{key}/0/*)"),
		format!("wpkh([73c5da0a/nonsense]{key}/0/*)"),
		format!("wpkh([73c5da0a/84h//0h]{key}/0/*)"),
		format!("wpkh([73c5da0a/84h/0h/0h/]{key}/0/*)"),
		format!("wpkh([73c5da0a/84x/0h/0h]{key}/0/*)"),
		format!("wpkh([73c5da0a/84h/0h/2147483648h]{key}/0/*)"),
		format!("wpkh([73c5da0/84h/0h/0h]{key}/0/*)"),
		format!("wpkh([73c5da0a]{key}/0/*)"),
	] {
		assert_eq!(
			compare_descriptor(&malformed, &view),
			DescriptorMatch::Unsupported,
			"{malformed}"
		);
	}
	// A well-formed key for another wallet or account is still named.
	let testnet = public_view(&abandon(), "", "m/84'/1'/0'").unwrap();
	assert_eq!(
		compare_descriptor(&testnet.descriptor, &view),
		DescriptorMatch::OtherAccount
	);
	assert_eq!(
		compare_descriptor(
			&format!("wpkh([73c5da0a/84h/0h/0h]{}/0/*)", testnet.account_key),
			&view
		),
		DescriptorMatch::Mismatch
	);
}
