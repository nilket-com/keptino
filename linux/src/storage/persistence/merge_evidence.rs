//! Exact-digest authorization that follows the installed vault through a commit.
use super::*;
use serde::{Deserialize, Serialize};
use std::io::Read as _;

pub(in crate::storage) const DAMAGED: &str = "This vault's merge evidence is damaged.";
pub(super) const RECOVERED: &str = "This vault's merge evidence was damaged. Copies under other protection stay held until every bucket holds this copy.";
const LIMIT: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(try_from = "String", into = "String")]
struct Hex([u8; 32]);

impl TryFrom<String> for Hex {
	type Error = &'static str;

	fn try_from(text: String) -> Result<Self, Self::Error> {
		let mut bytes = [0; 32];
		if text
			.bytes()
			.any(|b| !b.is_ascii_digit() && !(b'a'..=b'f').contains(&b))
		{
			return Err("invalid hex");
		}
		hex::decode_to_slice(text, &mut bytes).map_err(|_| "invalid digest length")?;
		Ok(Self(bytes))
	}
}

impl From<Hex> for String {
	fn from(value: Hex) -> Self {
		hex::encode(value.0)
	}
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
struct Predecessor {
	digest: Hex,
	salt: Hex,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Entry {
	installed_digest: Hex,
	salt: Hex,
	revision: String,
	inputs: Vec<Hex>,
	salts: Vec<Hex>,
	predecessors: BTreeMap<String, Predecessor>,
	#[serde(default, skip_serializing_if = "std::ops::Not::not")]
	guard: bool,
}

impl Entry {
	pub(super) fn for_copy(copy: Summary, guard: bool) -> Self {
		Self {
			installed_digest: Hex(copy.digest),
			salt: Hex(copy.salt),
			revision: copy.revision.unwrap_or_default().to_string(),
			inputs: Vec::new(),
			salts: Vec::new(),
			predecessors: BTreeMap::new(),
			guard,
		}
	}

	pub(super) fn bind(mut self, copy: Summary) -> Self {
		self.installed_digest = Hex(copy.digest);
		self.salt = Hex(copy.salt);
		self.revision = copy.revision.unwrap_or_default().to_string();
		self
	}

	pub(super) fn authorize(&mut self, digest: Digest, salt: [u8; SALT_SIZE]) {
		if !self.inputs.contains(&Hex(digest)) {
			self.inputs.push(Hex(digest));
		}
		if !self.salts.contains(&Hex(salt)) {
			self.salts.push(Hex(salt));
		}
	}

	pub(super) fn permits(&self, profile: &str, digest: Digest) -> bool {
		self.inputs.contains(&Hex(digest))
			|| self
				.predecessors
				.get(profile)
				.is_some_and(|copy| copy.digest == Hex(digest))
	}

	fn matches(&self, copy: Summary) -> bool {
		self.installed_digest.0 == copy.digest
			&& self.salt.0 == copy.salt
			&& self.revision.parse() == Ok(copy.revision.unwrap_or_default())
	}

	fn valid(&self) -> bool {
		self.revision.parse::<u64>().is_ok()
			&& self.inputs.is_empty() == self.salts.is_empty()
			&& (!self.empty() || self.predecessors.is_empty())
	}

	fn empty(&self) -> bool {
		!self.guard && self.inputs.is_empty()
	}
}

#[derive(Debug, Deserialize, Serialize)]
struct Evidence {
	version: u8,
	entries: Vec<Entry>,
}

#[derive(Clone, Debug)]
pub(super) enum Read {
	None,
	Active(Entry),
	Damaged,
}

impl Read {
	pub(super) fn active(&self) -> Option<&Entry> {
		if let Self::Active(entry) = self {
			Some(entry)
		} else {
			None
		}
	}

	pub(super) fn lineage(&self, marker: Option<&RekeyMarker>) -> Lineage {
		match self {
			Self::Damaged => Lineage {
				guard: true,
				..Lineage::default()
			},
			Self::None => Lineage::of(marker),
			Self::Active(entry) => {
				let mut lineage = Lineage::of(marker.filter(|_| !entry.guard));
				lineage.guard = entry.guard;
				lineage.merge_inputs = entry.inputs.iter().map(|digest| digest.0).collect();
				lineage.merge_salts = entry.salts.iter().map(|salt| salt.0).collect();
				lineage.merge_predecessors = entry
					.predecessors
					.iter()
					.map(|(profile, copy)| (profile.clone(), (copy.digest.0, copy.salt.0)))
					.collect();
				lineage
			}
		}
	}
}

enum Marker {
	Plain,
	Legacy(RekeyMarker),
	Damaged,
}

fn path(dir: &Path, name: &str) -> PathBuf {
	dir.join(format!("{name}.keptino.merge"))
}

pub(in crate::storage) fn read_small(path: &Path) -> io::Result<Vec<u8>> {
	let file = repair_file::open(path)?;
	let meta = file.metadata()?;
	if !meta.is_file() || meta.len() > LIMIT as u64 {
		return Err(io::Error::other("Invalid merge evidence file."));
	}
	let mut bytes = Vec::new();
	file.take(LIMIT as u64 + 1).read_to_end(&mut bytes)?;
	if bytes.len() > LIMIT {
		return Err(io::Error::other("Merge evidence exceeds its size limit."));
	}
	Ok(bytes)
}

fn marker(dir: &Path, name: &str) -> Marker {
	match RekeyMarker::read_checked(dir, name) {
		Ok(Some(marker)) if !marker.merge_inputs.is_empty() => Marker::Legacy(marker),
		Ok(_) => Marker::Plain,
		Err(_) => Marker::Damaged,
	}
}

fn entries(dir: &Path, name: &str) -> io::Result<Option<Vec<Entry>>> {
	let bytes = match read_small(&path(dir, name)) {
		Ok(bytes) => bytes,
		Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
		Err(err) => return Err(err),
	};
	let Evidence { version, entries } = serde_json::from_slice(&bytes)
		.map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
	if version != 2
		|| !(1..=2).contains(&entries.len())
		|| entries.iter().any(|entry| !entry.valid())
		|| entries.len() == 2 && entries[0].installed_digest == entries[1].installed_digest
	{
		return Err(io::Error::new(
			io::ErrorKind::InvalidData,
			"Invalid merge evidence.",
		));
	}
	Ok(Some(entries))
}

pub(super) fn read(dir: &Path, name: &str, local: Option<Summary>) -> Read {
	let exact = match entries(dir, name) {
		Ok(None) => None,
		Ok(Some(entries)) => match entries
			.into_iter()
			.find(|entry| local.is_some_and(|local| entry.matches(local)))
		{
			Some(entry) => Some(entry),
			None => return Read::Damaged,
		},
		Err(_) => return Read::Damaged,
	};
	// An interrupted migration can leave the original marker beside the
	// verified zero-exception guard. It cannot vouch for any exceptions.
	let zero_exception_guard = exact.as_ref().is_some_and(|entry| {
		entry.guard && entry.inputs.is_empty() && entry.predecessors.is_empty()
	});
	if !zero_exception_guard && !matches!(marker(dir, name), Marker::Plain) {
		return Read::Damaged;
	}
	exact
		.filter(|entry| !entry.empty())
		.map_or(Read::None, Read::Active)
}

fn write(dir: &Path, name: &str, entries: Vec<Entry>) -> io::Result<()> {
	let data = serde_json::to_vec(&Evidence {
		version: 2,
		entries,
	})
	.map_err(io::Error::other)?;
	if data.len() > LIMIT {
		return Err(io::Error::other("Merge evidence exceeds its size limit."));
	}
	let path = path(dir, name);
	write_atomic(&dir.join(format!(".{name}.keptino.merge")), &path, &data)?;
	if read_small(&path)? != data {
		return Err(io::Error::other(
			"Could not verify the saved merge evidence.",
		));
	}
	Ok(())
}

pub(super) fn stage(
	dir: &Path,
	name: &str,
	previous: Option<Entry>,
	next: Entry,
) -> io::Result<()> {
	if previous
		.as_ref()
		.is_some_and(|entry| entry.installed_digest == next.installed_digest)
	{
		return Ok(());
	}
	write(dir, name, previous.into_iter().chain([next]).collect())
}

pub(super) fn installed(dir: &Path, name: &str, bytes: &[u8]) -> bool {
	read_bounded(&dir.join(format!("{name}.keptino"))).is_ok_and(|found| found == bytes)
}

pub(super) fn compact(dir: &Path, name: &str, successor: Summary) {
	let Ok(Some(rows)) = entries(dir, name) else {
		return;
	};
	let staged = rows.len() > 1;
	if let Some(entry) = rows.into_iter().find(|entry| entry.matches(successor)) {
		if entry.empty() {
			let _ = fs::remove_file(path(dir, name));
		} else if staged {
			let _ = write(dir, name, vec![entry]);
		}
	}
}

pub(super) fn discard_staged_empty(dir: &Path, name: &str, copy: Summary) -> io::Result<()> {
	if entries(dir, name)?.is_some_and(|rows| {
		rows.iter()
			.any(|entry| entry.empty() && entry.matches(copy))
	}) {
		fs::remove_file(path(dir, name))?;
		fs::File::open(dir)?.sync_all()?;
	}
	Ok(())
}

fn retire_legacy(dir: &Path, name: &str) -> io::Result<()> {
	match marker(dir, name) {
		Marker::Plain => Ok(()),
		Marker::Legacy(marker) => RekeyMarker {
			merge_inputs: Vec::new(),
			merge_salts: Vec::new(),
			..marker
		}
		.write_in(dir, name),
		Marker::Damaged => fs::remove_file(keys::marker_path(dir, name)),
	}
}

pub(super) fn recover(dir: &Path, name: &str, copy: Summary) -> Option<&'static str> {
	let read = read(dir, name, Some(copy));
	if matches!(read, Read::Damaged) {
		if write(dir, name, vec![Entry::for_copy(copy, true)]).is_err() {
			return Some(DAMAGED);
		}
		let _ = retire_legacy(dir, name);
		return Some(RECOVERED);
	}
	if read.active().is_some_and(|entry| entry.guard) {
		let _ = retire_legacy(dir, name);
	}
	compact(dir, name, copy);
	None
}

pub(super) fn adopt(
	dir: &Path,
	name: &str,
	local: Option<Summary>,
	next: Summary,
) -> io::Result<bool> {
	let read = read(dir, name, local);
	let previous = match &read {
		Read::None => {
			if let Some(local) = local {
				discard_staged_empty(dir, name, local)?;
			}
			return Ok(false);
		}
		Read::Active(entry) => Some(entry.clone()),
		Read::Damaged => local.map(|copy| Entry::for_copy(copy, true)),
	};
	stage(dir, name, previous.clone(), Entry::for_copy(next, true))?;
	if let Ok(lines) = profiles::verified(dir, name) {
		let mut detached = lines.clone();
		for (profile, line) in &mut detached {
			if let Verified::Object(digest) = *line
				&& (local.is_some_and(|copy| copy.digest == digest)
					|| previous
						.as_ref()
						.is_some_and(|entry| entry.permits(profile, digest)))
			{
				*line = Verified::Never;
			}
		}
		if detached != lines {
			profiles::write_verified(dir, name, &detached)?;
		}
	}
	Ok(matches!(read, Read::Damaged))
}

pub(super) fn retire(dir: &Path, name: &str, copy: Summary) {
	let Read::Active(entry) = read(dir, name, Some(copy)) else {
		return;
	};
	if entry.guard && retire_legacy(dir, name).is_err() {
		return;
	}
	if fs::remove_file(path(dir, name)).is_ok() {
		let _ = fs::File::open(dir).and_then(|dir| dir.sync_all());
	}
}
