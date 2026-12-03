//! JNI representation of the shared sync policy. Only summaries cross this boundary at unlock.
use super::*;
use jni::objects::JObjectArray;
use libkeptino::sync::{
	self, Bucket, Choice, Digest, Found, History, Origin, State, Summary, Verified, Write,
};
use std::fmt::Write as _;

const INVALID: Error = Error::Invalid("invalid bucket sync record");

fn hex(bytes: &Digest) -> String {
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
		let decision = sync::decide(local, History { predecessor, floor }, &buckets);
		let (kind, choices) = match decision.choice {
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
		for (state, record) in decision.states.iter().zip(decision.records) {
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
) -> jni::sys::jstring {
	guard(&mut env, std::ptr::null_mut(), |env| {
		let verified = verified(&string(env, &seen)?)?;
		let found = found(&string(env, &observation)?)?;
		let predecessor = if pred.is_null() {
			None
		} else {
			Some(digest(&string(env, &pred)?)?)
		};
		let decision = match sync::before_upload(verified, &found, predecessor) {
			Write::IfAbsent => "ifAbsent",
			Write::IfMatches(_) => "ifMatches",
			Write::Hold(State::Missing) => "missing",
			Write::Hold(_) => "hold",
		};
		Ok(env.new_string(decision).map_err(jni_error)?.into_raw())
	})
}
