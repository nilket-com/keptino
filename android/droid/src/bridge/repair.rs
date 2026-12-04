//! Read the descriptor selected by AtomicFile, including its recovered backup.
use super::*;
use std::os::fd::{FromRawFd, OwnedFd};
#[path = "../../../../platform/vault_file.rs"]
mod vault_file;

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_keptino_app_Core_readVault(
	mut env: JNIEnv,
	_: JObject,
	fd: jint,
) -> jobject {
	guard(&mut env, std::ptr::null_mut(), |env| {
		if fd < 0 {
			return Err(Error::Invalid("invalid vault descriptor"));
		}
		// Duplicate the open file description, rejecting a stale descriptor.
		// SAFETY: fcntl takes an integer fd and returns either -1 or a new owned fd.
		let dup = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
		if dup < 0 {
			return Err(Error::File(std::io::Error::last_os_error().to_string()));
		}
		// SAFETY: the successful duplication transferred this fd to the caller.
		let owner = unsafe { OwnedFd::from_raw_fd(dup) };
		let snapshot = vault_file::snapshot(&std::fs::File::from(owner))
			.map_err(|e| Error::File(e.to_string()))?;
		let local = snapshot.classify()?;
		let state = if local.envelope.is_none() {
			3
		} else if local.had_io_error {
			2
		} else if local.repaired {
			1
		} else {
			0
		};
		let bytes = env.byte_array_from_slice(&local.bytes).map_err(jni_error)?;
		let guard = env.byte_array_from_slice(&local.guard).map_err(jni_error)?;
		Ok(env
			.new_object(
				"com/keptino/app/VaultRead",
				"([B[BI)V",
				&[
					JValue::Object(&bytes),
					JValue::Object(&guard),
					JValue::Int(state),
				],
			)
			.map_err(jni_error)?
			.into_raw())
	})
}
