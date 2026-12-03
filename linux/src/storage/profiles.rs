//! Profiles, the buckets this device can sync with, and the two files
//! beside each vault that say which are switched on and what each bucket
//! was last verified to hold (ADR 0088).

use libkeptino::sync::{Digest, Verified};
use std::{
	collections::BTreeMap,
	fs, io,
	path::{Path, PathBuf},
};

/// The built-in profiles, named for their provider. Their credentials keep
/// the names bound into user data.
pub const BUILT_IN: [&str; 5] = ["backblaze", "aws", "gcs", "r2", "s3"];

/// The profile a vault without switches uses when `storage-provider` is
/// absent, as before profiles.
const LEGACY_DEFAULT: &str = "backblaze";

pub fn is_built_in(name: &str) -> bool {
	BUILT_IN.contains(&name)
}

/// What the screens call a provider, company and product, the names
/// Android and setup.sh show too.
pub fn provider_label(provider: &str) -> Option<&'static str> {
	match provider {
		"backblaze" => Some("Backblaze B2"),
		"aws" => Some("Amazon S3"),
		"gcs" => Some("Google Cloud Storage"),
		"r2" => Some("Cloudflare R2"),
		"s3" => Some("Custom S3"),
		_ => None,
	}
}

/// What the screens call a profile. A built-in profile shows its provider;
/// an added one shows the name it was given in setup.
pub fn shown(profile: &str) -> String {
	provider_label(profile).map_or_else(|| profile.to_owned(), str::to_owned)
}

/// A profile name: a built-in one, or an added one of 1 to 32 lowercase
/// letters, digits and hyphens that starts with a letter.
pub fn valid_name(name: &str) -> bool {
	let bytes = name.as_bytes();
	is_built_in(name)
		|| ((1..=32).contains(&bytes.len())
			&& bytes[0].is_ascii_lowercase()
			&& bytes
				.iter()
				.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-'))
}

/// The systemd-creds name a profile's credential is encrypted under.
pub fn credential_name(name: &str) -> String {
	if is_built_in(name) {
		name.to_owned()
	} else {
		format!("storage-{name}")
	}
}

pub fn credential_file(name: &str) -> String {
	format!("{}.cred", credential_name(name))
}

/// The profiles on this device: every credential present, the built-in
/// ones first in their fixed order, then the added ones by name.
pub fn list(dir: &Path) -> Vec<String> {
	let mut names: Vec<String> = BUILT_IN
		.iter()
		.filter(|name| dir.join(credential_file(name)).is_file())
		.map(|name| (*name).to_owned())
		.collect();
	let mut added: Vec<String> = fs::read_dir(dir)
		.into_iter()
		.flatten()
		.flatten()
		.filter_map(|entry| entry.file_name().into_string().ok())
		.filter_map(|file| {
			let name = file.strip_prefix("storage-")?.strip_suffix(".cred")?;
			(valid_name(name) && !is_built_in(name)).then(|| name.to_owned())
		})
		.collect();
	added.sort();
	names.extend(added);
	names
}

/// The profile a vault without switches syncs with: the one named in
/// `storage-provider`, or Backblaze when that file is absent.
pub fn device_default(dir: &Path) -> Result<String, String> {
	match fs::read_to_string(dir.join("storage-provider")) {
		Ok(name) => {
			let name = name.trim_end_matches('\n');
			if valid_name(name) {
				Ok(name.to_owned())
			} else {
				Err("Unknown storage provider. Run setup with --configure-storage.".into())
			}
		}
		Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(LEGACY_DEFAULT.into()),
		Err(_) => Err("Cannot read the storage provider setting.".into()),
	}
}

/// Which profiles a vault syncs with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Switches {
	/// The profiles switched on, in the order the file lists them.
	pub on: Vec<String>,
	/// Whether the vault has its own `.storage` file. Without one it
	/// follows the device default, and its buckets may be unrecorded.
	pub explicit: bool,
}

impl Switches {
	/// What was last verified in `name`'s bucket, for the core: a profile
	/// with no line is the vault's one bucket from before ADR 0088 while
	/// the vault has no switches of its own, and never verified after.
	pub fn verified(&self, lines: &BTreeMap<String, Verified>, name: &str) -> Verified {
		match lines.get(name) {
			Some(verified) => *verified,
			None if self.explicit => Verified::Never,
			None => Verified::Unrecorded,
		}
	}
}

fn switches_path(dir: &Path, db_name: &str) -> PathBuf {
	dir.join(format!("{db_name}.storage"))
}

fn verified_path(dir: &Path, db_name: &str) -> PathBuf {
	dir.join(format!("{db_name}.verified"))
}

/// The vault's switches. No file means the device default; an empty file
/// means every switch is off. A name that is not a profile name is refused,
/// so a damaged file pauses sync instead of reaching an unknown bucket.
pub fn switches(dir: &Path, db_name: &str) -> Result<Switches, String> {
	match fs::read_to_string(switches_path(dir, db_name)) {
		Ok(text) => {
			let mut on: Vec<String> = Vec::new();
			for name in text.lines().map(str::trim).filter(|line| !line.is_empty()) {
				if !valid_name(name) {
					return Err(format!(
						"~/.config/keptino/{db_name}.storage names something that is not a profile. Sync is paused until the file is fixed."
					));
				}
				if !on.iter().any(|seen| seen == name) {
					on.push(name.to_owned());
				}
			}
			Ok(Switches { on, explicit: true })
		}
		Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(Switches {
			on: vec![device_default(dir)?],
			explicit: false,
		}),
		Err(_) => Err(format!(
			"Cannot read ~/.config/keptino/{db_name}.storage. Sync is paused."
		)),
	}
}

/// Records the vault's switches, an empty list meaning every switch off.
pub fn write_switches(dir: &Path, db_name: &str, on: &[String]) -> io::Result<()> {
	let text: String = on.iter().map(|name| format!("{name}\n")).collect();
	super::persistence::write_atomic(
		&dir.join(format!(".{db_name}.storage")),
		&switches_path(dir, db_name),
		text.as_bytes(),
	)
}

/// What each profile's bucket was last verified to hold for the vault. No
/// file is no line at all. A file that cannot be read, or a line that does
/// not parse, is refused and sync pauses: read as missing, it would turn a
/// vault without switches back to the rules from before ADR 0088 and let a
/// copy changed elsewhere pass as behind.
pub fn verified(dir: &Path, db_name: &str) -> Result<BTreeMap<String, Verified>, String> {
	let damaged = || {
		format!(
			"~/.config/keptino/{db_name}.verified cannot be read. Sync is paused until it is repaired or removed; removed, every bucket is checked again from the start."
		)
	};
	let text = match fs::read_to_string(verified_path(dir, db_name)) {
		Ok(text) => text,
		Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
		Err(_) => return Err(damaged()),
	};
	text.lines()
		.map(|line| {
			let (name, value) = line.split_once(' ').ok_or_else(damaged)?;
			if !valid_name(name) {
				return Err(damaged());
			}
			let verified = match value {
				"absent" => Verified::Absent,
				"never" => Verified::Never,
				hex => Verified::Object(parse_digest(hex).ok_or_else(damaged)?),
			};
			Ok((name.to_owned(), verified))
		})
		.collect()
}

/// Records what each bucket was last verified to hold. `Unrecorded` is
/// the absence of a line, so it is never written.
pub fn write_verified(
	dir: &Path,
	db_name: &str,
	lines: &BTreeMap<String, Verified>,
) -> io::Result<()> {
	let text: String = lines
		.iter()
		.filter_map(|(name, verified)| {
			let value = match verified {
				Verified::Unrecorded => return None,
				Verified::Never => "never".to_owned(),
				Verified::Absent => "absent".to_owned(),
				Verified::Object(digest) => hex::encode(digest),
			};
			Some(format!("{name} {value}\n"))
		})
		.collect();
	super::persistence::write_atomic(
		&dir.join(format!(".{db_name}.verified")),
		&verified_path(dir, db_name),
		text.as_bytes(),
	)
}

fn parse_digest(hex: &str) -> Option<Digest> {
	hex::decode(hex).ok()?.try_into().ok()
}

#[cfg(test)]
mod tests {
	use super::*;
	use std::env;

	fn scratch(tag: &str) -> PathBuf {
		let dir = env::temp_dir().join(format!("keptino-profiles-{tag}-{}", std::process::id()));
		let _ = fs::remove_dir_all(&dir);
		fs::create_dir_all(&dir).unwrap();
		dir
	}

	#[test]
	fn profiles_are_the_credentials_present() {
		let dir = scratch("list");
		for file in [
			"r2.cred",
			"backblaze.cred",
			"storage-b2-old.cred",
			"storage-a.cred",
			"storage-Bad.cred",
			"storage-r2.cred",
			"pepper.cred",
			"storage-provider",
		] {
			fs::write(dir.join(file), b"x").unwrap();
		}
		assert_eq!(list(&dir), ["backblaze", "r2", "a", "b2-old"]);
		assert_eq!(credential_name("r2"), "r2");
		assert_eq!(credential_file("b2-old"), "storage-b2-old.cred");
		for name in ["a", "b2-old", "s3", "x".repeat(32).as_str()] {
			assert!(valid_name(name), "{name}");
		}
		for name in ["", "2b", "-a", "B2", "b_2", "a.b", "x".repeat(33).as_str()] {
			assert!(!valid_name(name), "{name}");
		}
		fs::remove_dir_all(&dir).unwrap();
	}

	#[test]
	fn no_switch_file_an_empty_one_and_a_list_read_differently() {
		let dir = scratch("switches");
		// No file and no device setting: Backblaze, as before profiles.
		assert_eq!(
			switches(&dir, "main").unwrap(),
			Switches {
				on: vec!["backblaze".into()],
				explicit: false
			}
		);
		fs::write(dir.join("storage-provider"), "r2\n").unwrap();
		assert_eq!(switches(&dir, "main").unwrap().on, ["r2"]);
		// An empty file is every switch off, not the default.
		write_switches(&dir, "main", &[]).unwrap();
		assert_eq!(
			switches(&dir, "main").unwrap(),
			Switches {
				on: vec![],
				explicit: true
			}
		);
		write_switches(&dir, "main", &["b2-old".into(), "r2".into()]).unwrap();
		assert_eq!(switches(&dir, "main").unwrap().on, ["b2-old", "r2"]);
		// A name that is not a profile pauses sync.
		fs::write(dir.join("main.storage"), "r2\n../pepper\n").unwrap();
		assert!(switches(&dir, "main").unwrap_err().contains("main.storage"));
		fs::write(dir.join("storage-provider"), "nope!\n").unwrap();
		assert!(switches(&dir, "other").is_err());
		fs::remove_dir_all(&dir).unwrap();
	}

	#[test]
	fn verified_lines_round_trip_and_a_missing_line_depends_on_the_switches() {
		let dir = scratch("verified");
		let mut lines = BTreeMap::new();
		lines.insert("r2".to_owned(), Verified::Object([7; 32]));
		lines.insert("b2-old".to_owned(), Verified::Absent);
		lines.insert("aws".to_owned(), Verified::Never);
		lines.insert("gcs".to_owned(), Verified::Unrecorded);
		assert_eq!(
			verified(&dir, "main"),
			Ok(BTreeMap::new()),
			"no file, no lines"
		);
		write_verified(&dir, "main", &lines).unwrap();
		lines.remove("gcs");
		assert_eq!(verified(&dir, "main").unwrap(), lines);
		let text = fs::read_to_string(dir.join("main.verified")).unwrap();
		assert!(text.contains(&format!("r2 {}\n", "07".repeat(32))));
		// A file that does not read is refused, never taken as empty.
		for damaged in ["r2 zz\n", "Bad absent\n", "aws\n", "r2 absent\naws maybe\n"] {
			fs::write(dir.join("main.verified"), damaged).unwrap();
			assert!(
				verified(&dir, "main")
					.unwrap_err()
					.contains("main.verified"),
				"{damaged:?}"
			);
		}
		fs::write(dir.join("main.verified"), "aws absent\n").unwrap();
		let read = verified(&dir, "main").unwrap();
		assert_eq!(read.len(), 1);
		let default = Switches {
			on: vec!["r2".into()],
			explicit: false,
		};
		let own = Switches {
			on: vec!["r2".into()],
			explicit: true,
		};
		assert_eq!(default.verified(&read, "r2"), Verified::Unrecorded);
		assert_eq!(own.verified(&read, "r2"), Verified::Never);
		assert_eq!(own.verified(&read, "aws"), Verified::Absent);
		fs::remove_dir_all(&dir).unwrap();
	}

	#[test]
	fn the_screens_name_a_built_in_profile_for_its_provider_and_an_added_one_as_given() {
		assert!(BUILT_IN.iter().all(|name| provider_label(name).is_some()));
		assert_eq!(shown("backblaze"), "Backblaze B2");
		assert_eq!(shown("r2"), "Cloudflare R2");
		assert_eq!(shown("aws"), "Amazon S3");
		assert_eq!(shown("gcs"), "Google Cloud Storage");
		assert_eq!(shown("s3"), "Custom S3");
		assert_eq!(shown("b2-old"), "b2-old");
	}
}
