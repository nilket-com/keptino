//! Descriptor adapter shared by the Linux and Android heads. The encrypted
//! bytes and holes are kept separate until the core has repaired the file.
use libkeptino::{
	format::{FormatError, MAX_FILE_BYTES},
	repair::{self, PositionalRead, ReadCopy},
};
use std::{
	fs::{File, OpenOptions},
	io,
	os::{
		fd::AsRawFd,
		unix::fs::{FileExt, MetadataExt, OpenOptionsExt},
	},
};

struct Reader<'a> {
	file: &'a File,
	direct: Option<File>,
	sector: usize,
}
#[repr(align(4096))]
struct Aligned([u8; 4096]);

impl PositionalRead for Reader<'_> {
	fn read_at(&mut self, out: &mut [u8], offset: usize) -> io::Result<usize> {
		self.file.read_at(out, offset as u64)
	}
	fn sector_size(&mut self) -> io::Result<Option<usize>> {
		// tmpfs accepts O_DIRECT on some kernels while still buffering reads.
		let mut filesystem = std::mem::MaybeUninit::<libc::statfs>::uninit();
		// SAFETY: fstatfs fills this structure on success and the fd is owned by the caller.
		if unsafe { libc::fstatfs(self.file.as_raw_fd(), filesystem.as_mut_ptr()) } == 0
			&& unsafe { filesystem.assume_init() }.f_type as u64 == 0x0102_1994
		{
			return Ok(None);
		}
		let dev = self.file.metadata()?.dev();
		let device = std::path::PathBuf::from(format!(
			"/sys/dev/block/{}:{}",
			libc::major(dev),
			libc::minor(dev)
		));
		let sector = [
			device.join("queue/logical_block_size"),
			device.join("../queue/logical_block_size"),
		]
		.iter()
		.find_map(|p| {
			std::fs::read_to_string(p)
				.ok()?
				.trim()
				.parse::<usize>()
				.ok()
		})
		.unwrap_or(512);
		if !sector.is_power_of_two() || sector > 4096 {
			return Ok(None);
		}
		let path = format!("/proc/self/fd/{}", self.file.as_raw_fd());
		// The original descriptor pins the inode while opening an independent
		// file description. O_DIRECT must never change the caller's flags.
		self.direct = OpenOptions::new()
			.read(true)
			.custom_flags(libc::O_DIRECT)
			.open(path)
			.ok();
		self.sector = sector;
		Ok(self.direct.as_ref().map(|_| sector))
	}
	fn read_sector(&mut self, out: &mut [u8], offset: usize) -> io::Result<usize> {
		let mut block = Aligned([0; 4096]);
		let direct = self
			.direct
			.as_ref()
			.ok_or_else(|| io::Error::from_raw_os_error(libc::EINVAL))?;
		let n = loop {
			match direct.read_at(&mut block.0[..self.sector], offset as u64) {
				Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
				value => break value?,
			}
		};
		let len = n.min(out.len());
		out[..len].copy_from_slice(&block.0[..len]);
		Ok(len)
	}
}
#[derive(PartialEq, Eq, Debug)]
pub struct Identity {
	dev: u64,
	ino: u64,
	size: u64,
	ctime: i64,
	nanos: i64,
}
impl Identity {
	fn of(meta: &std::fs::Metadata) -> Self {
		Self {
			dev: meta.dev(),
			ino: meta.ino(),
			size: meta.len(),
			ctime: meta.ctime(),
			nanos: meta.ctime_nsec(),
		}
	}
}

/// A digest of the raw read, its unreadable ranges and its stable identity.
/// A more severe read failure on a retry also refuses the replacement.
pub struct Snapshot {
	pub copy: ReadCopy,
	pub guard: [u8; 32],
}
pub fn snapshot(file: &File) -> io::Result<Snapshot> {
	let meta = file.metadata()?;
	if !meta.is_file() {
		return Err(io::Error::new(
			io::ErrorKind::InvalidInput,
			"not a regular vault file",
		));
	}
	if meta.len() > MAX_FILE_BYTES as u64 {
		return Err(io::Error::new(
			io::ErrorKind::InvalidData,
			FormatError::TooLarge,
		));
	}
	let identity = Identity::of(&meta);
	let copy = repair::read_file(
		&mut Reader {
			file,
			direct: None,
			sector: 0,
		},
		meta.len() as usize,
	)?;
	if identity != Identity::of(&file.metadata()?) {
		return Err(io::Error::other("Vault changed while it was being read."));
	}
	let mut hash = blake3::Hasher::new();
	for part in [
		identity.dev,
		identity.ino,
		identity.size,
		identity.ctime as u64,
		identity.nanos as u64,
		copy.unreadable.len() as u64,
	] {
		hash.update(&part.to_le_bytes());
	}
	for r in &copy.unreadable {
		hash.update(&(r.start as u64).to_le_bytes());
		hash.update(&(r.end as u64).to_le_bytes());
	}
	hash.update(&copy.bytes);
	Ok(Snapshot {
		copy,
		guard: hash.finalize().into(),
	})
}

/// Snapshot of a local path before an unlock. Only structural damage can
/// remove it from the candidate list; newer formats retain their own error.
pub struct Local {
	pub bytes: Vec<u8>,
	pub envelope: Option<libkeptino::format::Envelope>,
	pub guard: [u8; 32],
	pub repaired: bool,
	pub had_io_error: bool,
}

impl Snapshot {
	pub fn classify(self) -> Result<Local, FormatError> {
		use libkeptino::format::{Envelope, KdfParams};
		let decoded = repair::decode(&self.copy.bytes, &self.copy.unreadable)
			.and_then(|d| Ok((Envelope::read(&d, KdfParams::BUILD_DEFAULT)?, d)));
		let (bytes, envelope, repaired) = match decoded {
			Ok((env, d)) => match self.copy.canonical(&d) {
				repair::Canonical::Healthy => (self.copy.bytes, Some(env), false),
				repair::Canonical::Repaired(bytes) => (bytes, Some(env), true),
				repair::Canonical::Conflicting => (self.copy.bytes, None, false),
			},
			Err(FormatError::Damaged) => (self.copy.bytes, None, false),
			Err(e) => return Err(e),
		};
		Ok(Local {
			bytes,
			envelope,
			guard: self.guard,
			repaired,
			had_io_error: !self.copy.unreadable.is_empty(),
		})
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use libkeptino::format::encode_envelope;
	use std::io::Write;

	#[test]
	fn a_newer_format_and_a_special_file_are_never_damaged_candidates() {
		let dir = std::env::temp_dir().join(format!("keptino-format-guard-{}", std::process::id()));
		std::fs::create_dir_all(&dir).unwrap();
		let file = dir.join("newer.keptino");
		let encoded = encode_envelope(&[("format".into(), "9".into())], &[0; 48]);
		File::create(&file).unwrap().write_all(&encoded).unwrap();
		let newer = snapshot(&File::open(&file).unwrap()).unwrap();
		assert!(matches!(newer.classify(), Err(FormatError::NewerFormat(9))));
		assert_eq!(std::fs::read(&file).unwrap(), encoded);
		let special = File::open("/dev/null").unwrap();
		assert!(snapshot(&special).is_err());
		std::fs::remove_dir_all(dir).unwrap();
	}
}
