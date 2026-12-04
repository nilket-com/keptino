//! Installation after authentication, while the caller holds the local-write lock.
use super::{read_bounded, vault_file};
use std::{
	fs, io,
	os::unix::fs::{MetadataExt, OpenOptionsExt},
	path::Path,
};

pub(super) fn unchanged(path: &Path, guard: [u8; 32]) -> bool {
	open(path)
		.and_then(|f| vault_file::snapshot(&f))
		.is_ok_and(|now| now.guard == guard)
}
pub(super) struct WriteFailure {
	pub error: io::Error,
	committed: bool,
}
pub(super) fn install_verified(path: &Path, bytes: &[u8]) -> Result<(), WriteFailure> {
	let dir = path.parent().unwrap();
	let tmp = dir.join(format!(
		".{}.repair",
		path.file_name().unwrap().to_string_lossy()
	));
	super::stage_bytes(&tmp, bytes)
		.and_then(|_| fs::rename(&tmp, path))
		.map_err(|error| WriteFailure {
			error,
			committed: false,
		})?;
	let verify = || -> io::Result<()> {
		fs::File::open(dir)?.sync_all()?;
		if read_bounded(path)? != bytes {
			return Err(io::Error::other("stored bytes differ"));
		}
		Ok(())
	};
	verify().map_err(|error| WriteFailure {
		error,
		committed: true,
	})
}
pub(super) fn write_repaired(path: &Path, bytes: &[u8], io_fault: bool) -> Result<String, String> {
	match install_verified(path, bytes) {
		Ok(()) => Ok(if io_fault {
			"The vault file was repaired after storage refused part of it."
		} else {
			"The vault file was repaired."
		}
		.into()),
		Err(e) if !e.committed => Ok(format!(
			"The vault was recovered in memory. The file on disk is still damaged ({}). The next save writes a new one.",
			e.error
		)),
		Err(e) => Err(format!(
			"The repaired file could not be verified ({}). Unlock again.",
			e.error
		)),
	}
}
pub(super) fn preserve_damaged(path: &Path) -> io::Result<()> {
	let meta = fs::symlink_metadata(path)?;
	for i in 1u64.. {
		let mut name = path.as_os_str().to_owned();
		name.push(if i == 1 {
			".damaged".into()
		} else {
			format!(".damaged.{i}")
		});
		match fs::hard_link(path, &name) {
			Ok(()) => return fs::File::open(path.parent().unwrap())?.sync_all(),
			Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
				let other = fs::symlink_metadata(&name)?;
				if (other.dev(), other.ino()) == (meta.dev(), meta.ino()) {
					// A prior attempt may have stopped immediately after link().
					return fs::File::open(path.parent().unwrap())?.sync_all();
				}
			}
			Err(e) => return Err(e),
		}
	}
	Err(io::Error::other("no unused name for the damaged copy"))
}

pub(super) fn open(path: &Path) -> io::Result<fs::File> {
	fs::OpenOptions::new()
		.read(true)
		.custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
		.open(path)
}
