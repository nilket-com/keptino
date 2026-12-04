//! JNI representation of the shared sync policy. Only summaries cross this boundary at unlock.
use super::*;
use jni::objects::JObjectArray;
use libkeptino::sync::{
	self, Bucket, Choice, Digest, Found, History, Origin, State, Summary, Verified, Write,
};
use std::fmt::Write as _;

const INVALID: Error = Error::Invalid("invalid bucket sync record");

pub(super) fn hex(bytes: &Digest) -> String {
	let mut text = String::with_capacity(64);
	for b in bytes {
		write!(text, "{b:02x}").expect("writing to String");
	}
	text
}
fn digest(s: &str) -> Result<Digest> {
	let mut bytes = [0; 32];
	if s.len() != 64 || !s.is_ascii() {
		return Err(INVALID);
	}
	for (i, b) in bytes.iter_mut().enumerate() {
		*b = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).map_err(|_| INVALID)?;
	}
	Ok(bytes)
}

fn digests(env: &mut JNIEnv, inputs: &JObjectArray) -> Result<Vec<Digest>> {
	let count = env.get_array_length(inputs).map_err(jni_error)?;
	(0..count)
		.map(|index| digest(&member(env, inputs, index)?))
		.collect()
}
fn summary(s: &str) -> Result<Summary> {
	let mut parts = s.split(':');
	let digest_value = digest(parts.next().ok_or(INVALID)?)?;
	let salt = digest(parts.next().ok_or(INVALID)?)?;
	let revision = match parts.next() {
		Some("-") => None,
		Some(n) => Some(n.parse().map_err(|_| INVALID)?),
		None => return Err(INVALID),
	};
	let modified = parts.next().ok_or(INVALID)?.parse().map_err(|_| INVALID)?;
	if parts.next().is_some() {
		return Err(INVALID);
	}
	Ok(Summary {
		digest: digest_value,
		salt,
		revision,
		modified,
	})
}
fn verified(s: &str) -> Result<Verified> {
	Ok(match s {
		"legacy" => Verified::Unrecorded,
		"new" => Verified::Never,
		"-" => Verified::Absent,
		value => Verified::Object(digest(value)?),
	})
}
fn found(s: &str) -> Result<Found> {
	Ok(match s {
		"?" => Found::Unreachable,
		"-" => Found::Absent,
		value => Found::Object(summary(value)?),
	})
}
fn member(env: &mut JNIEnv, items: &JObjectArray, i: i32) -> Result<String> {
	let value = env.get_object_array_element(items, i).map_err(jni_error)?;
	let value = env.auto_local(JString::from(value));
	let text = string(env, &value)?;
	Ok(text.to_string())
}
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_keptino_app_Core_syncStamp(
	mut env: JNIEnv,
	_: JObject,
	file: JByteArray,
) -> jni::sys::jstring {
	guard(&mut env, std::ptr::null_mut(), |env| {
		let file = bytes(env, &file)?;
		let envelope = libkeptino::format::Envelope::parse(&file, KdfParams::BUILD_DEFAULT)?;
		let s = Summary::of(&file, &envelope);
		let text = format!(
			"{}:{}:{}:{}",
			hex(&s.digest),
			hex(&s.salt),
			s.revision.map_or_else(|| "-".to_owned(), |r| r.to_string()),
			s.modified
		);
		Ok(env.new_string(text).map_err(jni_error)?.into_raw())
	})
}
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_keptino_app_Core_syncDecide(
	mut env: JNIEnv,
	_: JObject,
	local: JString,
	floor: JString,
	seen: JObjectArray,
	observations: JObjectArray,
	pred: JString,
	opened: JString,
	inputs: JObjectArray,
) -> jobjectArray {
	guard(&mut env, std::ptr::null_mut(), |env| {
		let local = if local.is_null() {
			None
		} else {
			Some(summary(&string(env, &local)?)?)
		};
		let floor = Some(string(env, &floor)?.parse().map_err(|_| INVALID)?);
		let predecessor = if pred.is_null() {
			None
		} else {
			Some(digest(&string(env, &pred)?)?)
		};
		let n = env.get_array_length(&seen).map_err(jni_error)?;
		if n != env.get_array_length(&observations).map_err(jni_error)? {
			return Err(INVALID);
		}
		let mut buckets = Vec::with_capacity(n as usize);
		for i in 0..n {
			buckets.push(Bucket {
				verified: verified(&member(env, &seen, i)?)?,
				found: found(&member(env, &observations, i)?)?,
			});
		}
		let merge_inputs = digests(env, &inputs)?;
		let decision = sync::decide(
			local,
			History {
				predecessor,
				floor,
				merge_inputs: &merge_inputs,
			},
			&buckets,
		);
		let (states, records) = if opened.is_null() {
			(decision.states.clone(), decision.records.clone())
		} else {
			sync::settle(
				local,
				&buckets,
				&decision,
				&summary(&string(env, &opened)?)?,
			)
		};
		let (kind, choices) = match decision.choice {
			Choice::Newest(c) => ("newest", c),
			Choice::Fork(c) => ("fork", c),
			Choice::Open(c) => ("open", c),
			Choice::Rollback(c) => ("rollback", c),
			Choice::Nothing => ("nothing", vec![]),
		};
		let order = choices
			.iter()
			.map(|o| match o {
				Origin::Local => "-1".to_owned(),
				Origin::Bucket(i) => i.to_string(),
			})
			.collect::<Vec<_>>()
			.join(",");
		let mut rows = vec![kind.to_owned(), order];
		for (state, record) in states.iter().zip(records) {
			let state = match state {
				State::Pending => "pending",
				State::Missing => "missing",
				State::Conflict => "conflict",
				State::OtherVault => "other",
				State::Synced => "synced",
				State::Behind => "behind",
			};
			let verified = match record {
				Some(Verified::Object(d)) => hex(&d),
				Some(Verified::Absent) => "-".to_owned(),
				Some(Verified::Never) => "new".to_owned(),
				_ => String::new(),
			};
			rows.push(format!("{state}:{verified}"));
		}
		string_array(env, rows)
	})
}
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_keptino_app_Core_syncWriteDecision(
	mut env: JNIEnv,
	_: JObject,
	seen: JString,
	observation: JString,
	pred: JString,
	local: JString,
	inputs: JObjectArray,
) -> jni::sys::jstring {
	guard(&mut env, std::ptr::null_mut(), |env| {
		let verified = verified(&string(env, &seen)?)?;
		let found = found(&string(env, &observation)?)?;
		let predecessor = if pred.is_null() {
			None
		} else {
			Some(digest(&string(env, &pred)?)?)
		};
		let merge_inputs = digests(env, &inputs)?;
		if !local.is_null()
			&& let Found::Object(held) = &found
			&& !merge_inputs.contains(&held.digest)
			&& sync::not_behind(held, &summary(&string(env, &local)?)?)
		{
			let result = if sync::hold_line(verified, held.digest).is_some() {
				"diverged:new"
			} else {
				"diverged:"
			};
			return Ok(env.new_string(result).map_err(jni_error)?.into_raw());
		}
		let decision = match sync::before_upload(
			verified,
			&found,
			History {
				predecessor,
				merge_inputs: &merge_inputs,
				..History::default()
			},
		) {
			Write::IfAbsent => "ifAbsent",
			Write::IfMatches(_) => "ifMatches",
			Write::Hold(State::Missing) => "missing",
			Write::Hold(_) => "hold",
		};
		Ok(env.new_string(decision).map_err(jni_error)?.into_raw())
	})
}

/// Fetch one candidate per attempt. Both callbacks use the calling thread's JNIEnv;
/// each borrow ends before the KDF or the next Java callback.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_keptino_app_Core_openCandidates<'local>(
	mut env: JNIEnv<'local>,
	_: JObject<'local>,
	name: JString<'local>,
	password: JByteArray<'local>,
	pepper: JByteArray<'local>,
	count: jint,
	local_index: jint,
	mem: jint,
	reader: JObject<'local>,
	io: JObject<'local>,
) -> jlong {
	use libkeptino::{
		format::Envelope,
		vault::{Derived, OpenError, Source, UnlockError},
	};
	guard(&mut env, 0, |env| {
		let name = string(env, &name)?;
		let password = bytes(env, &password)?;
		let pepper = bytes(env, &pepper)?;
		let pepper = pepper
			.as_slice()
			.try_into()
			.map_err(|_| Error::Invalid("pepper must be 32 bytes"))?;
		let default_cost = KdfParams::memory_only(mem_kib(mem)?);
		let shared = std::cell::RefCell::new(env);
		let digest = std::cell::Cell::new(None);
		let copies = (0..count).map(|i| {
			let mut env = shared.borrow_mut();
			let array = env
				.call_method(&reader, "read", "(I)[B", &[JValue::Int(i)])
				.and_then(|v| v.l())
				.map_err(|err| UnlockError::Derive(jni_error(err)))?;
			let array = env.auto_local(JByteArray::from(array));
			if array.is_null() {
				return Err(UnlockError::Unavailable);
			}
			let bytes = bytes(&env, &array).map_err(UnlockError::Derive)?;
			let envelope = Envelope::parse(&bytes, default_cost)
				.map_err(|err| UnlockError::Open(OpenError::Format(err)))?;
			digest.set(Some(sync::digest(&bytes)));
			Ok((
				envelope,
				if i == local_index {
					Source::Local
				} else {
					Source::Remote
				},
			))
		});
		let mut vault = Vault::open_candidates(
			&name,
			&password,
			pepper,
			copies,
			usize::try_from(local_index).ok(),
			|candidate| {
				if io.is_null() {
					Derived::Unavailable
				} else {
					crate::fido::resolve(
						&mut AndroidKey {
							env: *shared.borrow_mut(),
							io: &io,
						},
						candidate.slots,
					)
				}
			},
		)?;
		if let Some(digest) = digest.get() {
			vault.set_base_digest(digest);
		}
		Ok(register(vault))
	})
}

/// Android can deny hard links in an app's private directory. Install the synced
/// temporary file atomically with the same no-replacement guarantee (API 30).
#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_keptino_app_Core_renameNoReplace(
	mut env: JNIEnv,
	_: JObject,
	temp: JString,
	destination: JString,
) -> jint {
	guard(&mut env, -1, |env| {
		let path = |env: &mut JNIEnv, value: &JString| {
			std::ffi::CString::new(string(env, value)?.as_bytes())
				.map_err(|_| Error::Invalid("invalid file name"))
		};
		let from = path(env, &temp)?;
		let to = path(env, &destination)?;
		// Both paths are NUL-terminated and stay live throughout the call.
		let result = unsafe {
			libc::renameat2(
				libc::AT_FDCWD,
				from.as_ptr(),
				libc::AT_FDCWD,
				to.as_ptr(),
				libc::RENAME_NOREPLACE as _,
			)
		};
		Ok(if result == 0 {
			0
		} else {
			std::io::Error::last_os_error()
				.raw_os_error()
				.unwrap_or(libc::EIO)
		})
	})
}
