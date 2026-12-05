//! JNI entry points of `com.keptino.app.Core`. Every failure, including a
//! panic, becomes a `java.lang.RuntimeException`; a database is reached
//! through a handle, so a stale one is an error and not a dangling pointer.

mod bucket_sync;
mod history;
mod merging;
mod repair;

use crate::{
	error::{Error, Result},
	security,
	vault::{BackupCheck, ChecklistEdit, Rekey, Vault},
};
use jni::{
	JNIEnv,
	objects::{JByteArray, JObject, JString, JValue},
	sys::{JNI_VERSION_1_6, jboolean, jbyteArray, jint, jlong, jobject, jobjectArray, jstring},
};
use libkeptino::crypto::PEPPER_SIZE;
use libkeptino::format::KdfParams;
use libkeptino::generator::{Classes, Kind};
use libkeptino::health::{Report, WEAK_BITS};
use libkeptino::vault::KeyStore;
use std::{
	collections::HashMap,
	ffi::c_void,
	panic::{AssertUnwindSafe, catch_unwind},
	sync::{Arc, Mutex, MutexGuard, PoisonError},
};
use zeroize::Zeroizing;

type Shared = Arc<Mutex<Vault>>;

#[derive(Default)]
struct Registry {
	last: jlong,
	vaults: HashMap<jlong, Shared>,
	copies: HashMap<jlong, crate::vault::MergeCopy>,
}

static REGISTRY: Mutex<Option<Registry>> = Mutex::new(None);

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
	mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn register(vault: Vault) -> jlong {
	let mut guard = lock(&REGISTRY);
	let registry = guard.get_or_insert_with(Registry::default);
	registry.last += 1;
	registry
		.vaults
		.insert(registry.last, Arc::new(Mutex::new(vault)));
	registry.last
}

fn vault(handle: jlong) -> Result<Shared> {
	lock(&REGISTRY)
		.as_ref()
		.and_then(|registry| registry.vaults.get(&handle).cloned())
		.ok_or(Error::Invalid("database is closed"))
}

fn with<T>(handle: jlong, body: impl FnOnce(&mut Vault) -> Result<T>) -> Result<T> {
	let shared = vault(handle)?;
	let mut guard = lock(&*shared);
	body(&mut guard)
}

fn unregister(handle: jlong) {
	let removed = lock(&REGISTRY).as_mut().map(|registry| {
		(
			registry.vaults.remove(&handle),
			registry.copies.remove(&handle),
		)
	});
	// Wiped here unless another thread is mid-call, then when that returns.
	drop(removed);
}

fn jni_error(_: jni::errors::Error) -> Error {
	Error::Invalid("unreadable argument")
}

fn bytes(env: &JNIEnv, array: &JByteArray) -> Result<Zeroizing<Vec<u8>>> {
	if array.is_null() {
		return Err(Error::Invalid("missing argument"));
	}
	env.convert_byte_array(array)
		.map(Zeroizing::new)
		.map_err(jni_error)
}

fn optional_bytes(env: &JNIEnv, array: &JByteArray) -> Result<Option<Zeroizing<Vec<u8>>>> {
	if array.is_null() {
		return Ok(None);
	}
	bytes(env, array).map(Some)
}

fn string(env: &mut JNIEnv, value: &JString) -> Result<Zeroizing<String>> {
	if value.is_null() {
		return Err(Error::Invalid("missing argument"));
	}
	let value: String = env.get_string(value).map_err(jni_error)?.into();
	Ok(Zeroizing::new(value))
}

fn byte_array(env: &JNIEnv, value: &[u8]) -> Result<jbyteArray> {
	env.byte_array_from_slice(value)
		.map(JByteArray::into_raw)
		.map_err(|_| Error::Invalid("result does not fit in memory"))
}

fn string_array(env: &mut JNIEnv, rows: Vec<String>) -> Result<jobjectArray> {
	Ok(java_strings(env, rows)?.into_raw())
}

fn java_strings<'local>(
	env: &mut JNIEnv<'local>,
	rows: Vec<String>,
) -> Result<jni::objects::JObjectArray<'local>> {
	let count = jint::try_from(rows.len()).map_err(|_| Error::Invalid("too many rows"))?;
	let array = env
		.new_object_array(count, "java/lang/String", JObject::null())
		.map_err(jni_error)?;
	for (index, row) in rows.into_iter().enumerate() {
		let text = env.auto_local(env.new_string(row).map_err(jni_error)?);
		env.set_object_array_element(&array, index as jint, &*text)
			.map_err(jni_error)?;
	}
	Ok(array)
}

fn mem_kib(value: jint) -> Result<u32> {
	u32::try_from(value).map_err(|_| Error::Invalid("memory size"))
}

fn field_id(value: jint) -> Result<u8> {
	u8::try_from(value).map_err(|_| Error::Invalid("unknown field"))
}

/// Runs `body`, converting an error or a panic into a pending Java
/// exception and returning `fallback` to the JVM, which ignores it.
fn guard<'local, T>(
	env: &mut JNIEnv<'local>,
	fallback: T,
	body: impl FnOnce(&mut JNIEnv<'local>) -> Result<T>,
) -> T {
	let (class, message) = match catch_unwind(AssertUnwindSafe(|| body(env))) {
		Ok(Ok(value)) => return value,
		Ok(Err(Error::DifferentVault)) => (
			"com/keptino/app/DifferentVault",
			Error::DifferentVault.to_string(),
		),
		Ok(Err(
			error @ (Error::Decryption | Error::Corrupt(_) | Error::SecurityKeyUnavailable),
		)) => ("com/keptino/app/UnreadableCopy", error.to_string()),
		Ok(Err(error)) => ("java/lang/RuntimeException", error.to_string()),
		Err(_) => ("java/lang/RuntimeException", "Internal error.".to_owned()),
	};
	if !env.exception_check().unwrap_or(true) {
		let _ = env.throw_new(class, message);
	}
	fallback
}

#[cfg(target_os = "android")]
static VM: std::sync::OnceLock<jni::JavaVM> = std::sync::OnceLock::new();

#[cfg(target_os = "android")]
pub(crate) fn available_arena_bytes() -> Result<u64> {
	let mut env = VM
		.get()
		.ok_or(Error::Memory("Android runtime unavailable"))?
		.get_env()
		.map_err(jni_error)?;
	let budget = env
		.call_static_method(
			"com/keptino/app/KeptinoApplication",
			"availableArenaBytes",
			"()J",
			&[],
		)
		.and_then(|v| v.j())
		.map_err(jni_error)?;
	u64::try_from(budget).map_err(|_| Error::Memory("cannot read available memory"))
}

/// Hardens the process as soon as the library loads, before Kotlin asks
/// for anything; `preflight` repeats it and adds the checks that can fail.
#[unsafe(no_mangle)]
pub extern "system" fn JNI_OnLoad(_vm: *mut jni::sys::JavaVM, _reserved: *mut c_void) -> jint {
	#[cfg(target_os = "android")]
	{
		// Android supplies its live process-wide JavaVM for the lifetime of this library.
		let Ok(vm) = (unsafe { jni::JavaVM::from_raw(_vm) }) else {
			return jni::sys::JNI_ERR;
		};
		let _ = VM.set(vm);
	}
	security::harden_process();
	JNI_VERSION_1_6
}

/// Startup checks: throws `SECURITY VIOLATION: ...` when the process is
/// traced or instrumented, else returns warnings for the user, possibly none.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_keptino_app_Core_preflight<'local>(
	mut env: JNIEnv<'local>,
	_this: JObject<'local>,
) -> jobjectArray {
	guard(&mut env, std::ptr::null_mut(), |env| {
		string_array(env, security::preflight()?)
	})
}

fn local_date(seconds: libc::time_t) -> String {
	let mut date = std::mem::MaybeUninit::uninit();
	// localtime_r writes a complete tm into our buffer on success.
	let Some(date) = (unsafe { libc::localtime_r(&seconds, date.as_mut_ptr()).as_ref() }) else {
		return "unknown".into();
	};
	format!(
		"{:04}-{:02}-{:02} {:02}:{:02}",
		date.tm_year + 1900,
		date.tm_mon + 1,
		date.tm_mday,
		date.tm_hour,
		date.tm_min
	)
}

fn health_rows(report: Report) -> Vec<String> {
	let count = report.entries;
	let noun = if count == 1 { "entry" } else { "entries" };
	let total = format!("{count} {noun}");
	if report.is_clean() {
		return vec![format!(
			"{total}. No reused, weak, stale or empty passwords."
		)];
	}
	let mut rows = vec![total];
	for (index, group) in report.reused.into_iter().enumerate() {
		rows.push(format!("Reused password {}", index + 1));
		rows.extend(group);
	}
	if !report.weak.is_empty() {
		rows.push(format!("Weak passwords, estimated under {WEAK_BITS} bits"));
		rows.extend(
			report
				.weak
				.into_iter()
				.map(|entry| format!("{}: {} bits", entry.name, entry.bits)),
		);
	}
	if !report.stale.is_empty() {
		rows.push("Not edited in a year".into());
		rows.extend(report.stale.into_iter().map(|entry| {
			format!(
				"{}: last edited {}",
				entry.name,
				local_date(entry.last_edited)
			)
		}));
	}
	if !report.empty.is_empty() {
		rows.push("No password".into());
		rows.extend(report.empty);
	}
	if !report.bitcoin.is_empty() {
		rows.push("Bitcoin backups".into());
		rows.extend(
			report
				.bitcoin
				.into_iter()
				.map(|issue| format!("{}: {}", issue.name, issue.problem)),
		);
	}
	rows
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_keptino_app_Core_holdsBackup(
	mut env: JNIEnv,
	_this: JObject,
	h: jlong,
) -> jboolean {
	guard(&mut env, 0, |_| with(h, |v| Ok(v.holds_backup().into())))
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_keptino_app_Core_generateRecoveryPhrase(
	mut env: JNIEnv,
	_this: JObject,
	h: jlong,
	words: jint,
	edited: jboolean,
) -> jboolean {
	guard(&mut env, 0, |_| {
		with(h, |v| {
			Ok(v.generate_recovery_phrase(words as usize, edited != 0)?
				.into())
		})
	})
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_keptino_app_Core_fillBitcoinField(
	mut env: JNIEnv,
	_this: JObject,
	h: jlong,
	id: jint,
	value: JString,
) {
	guard(&mut env, (), |env| {
		let value = string(env, &value)?;
		with(h, |v| v.fill_bitcoin_field(field_id(id)?, &value))
	})
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_keptino_app_Core_inspectBitcoin(
	mut env: JNIEnv,
	_this: JObject,
	h: jlong,
) -> jni::sys::jobject {
	use libkeptino::bitcoin::derive::{DescriptorMatch, Network, Script};
	guard(&mut env, std::ptr::null_mut(), |env| {
		let inspection = with(h, |v| v.inspect_bitcoin())?;
		let view = inspection.view;
		let script = match view.account.script {
			Script::NativeSegwit => "Native SegWit (BIP84)",
			Script::Taproot => "Taproot (BIP86)",
		};
		let network = match view.account.network {
			Network::Mainnet => "mainnet",
			Network::Testnet => "testnet",
		};
		let account = env
			.new_string(format!(
				"{script}, {network}, account {}",
				view.account.index
			))
			.map_err(jni_error)?;
		let path = env
			.new_string(view.path.replace('h', "'"))
			.map_err(jni_error)?;
		let fingerprint = env.new_string(view.fingerprint).map_err(jni_error)?;
		let account_key = env.new_string(view.account_key).map_err(jni_error)?;
		let descriptor = env.new_string(view.descriptor).map_err(jni_error)?;
		let master_key = env.new_string(view.master_key).map_err(jni_error)?;
		let addresses = java_strings(env, view.receive)?;
		let descriptor_state = match inspection.descriptor_match {
			None => "empty",
			Some(DescriptorMatch::Match) => "match",
			Some(DescriptorMatch::Mismatch) => "mismatch",
			Some(DescriptorMatch::OtherAccount) => "other",
			Some(DescriptorMatch::Unsupported) => "unsupported",
		};
		let descriptor_state = env.new_string(descriptor_state).map_err(jni_error)?;
		let fingerprint_state = match inspection.fingerprint_match {
			None => "empty",
			Some(true) => "match",
			Some(false) => "mismatch",
		};
		let fingerprint_state = env.new_string(fingerprint_state).map_err(jni_error)?;
		let signature = concat!(
			"(ZZLjava/lang/String;Ljava/lang/String;[Ljava/lang/String;",
			"Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;",
			"Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)V"
		);
		let args = [
			JValue::Bool(inspection.with_passphrase.into()),
			JValue::Bool(inspection.assumed_path.into()),
			JValue::Object(&account),
			JValue::Object(&path),
			JValue::Object(&addresses),
			JValue::Object(&fingerprint),
			JValue::Object(&fingerprint_state),
			JValue::Object(&account_key),
			JValue::Object(&descriptor),
			JValue::Object(&descriptor_state),
			JValue::Object(&master_key),
		];
		Ok(env
			.new_object("com/keptino/app/BitcoinInspection", signature, &args)
			.map_err(jni_error)?
			.into_raw())
	})
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_keptino_app_Core_bitcoinCheck(
	mut env: JNIEnv,
	_this: JObject,
	handle: jlong,
	id: jint,
) -> jni::sys::jobject {
	guard(&mut env, std::ptr::null_mut(), |env| {
		let Some(check) = with(handle, |v| v.bitcoin_check(field_id(id)?))? else {
			return Ok(std::ptr::null_mut());
		};
		let (message, problem) = match check {
			BackupCheck::Valid(text) => (text, false),
			BackupCheck::Problem(text) => (text, true),
		};
		let text = env.new_string(message).map_err(jni_error)?;
		Ok(env
			.new_object(
				"com/keptino/app/BackupCheck",
				"(Ljava/lang/String;Z)V",
				&[JValue::Object(&text), JValue::Bool(problem.into())],
			)
			.map_err(jni_error)?
			.into_raw())
	})
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_keptino_app_Core_bitcoinWord(
	mut env: JNIEnv,
	_this: JObject,
	prefix: JByteArray,
) -> jint {
	guard(&mut env, -1, |env| {
		let prefix = bytes(env, &prefix)?;
		Ok(std::str::from_utf8(&prefix)
			.ok()
			.and_then(libkeptino::bitcoin::identify_word)
			.and_then(libkeptino::bitcoin::word_index)
			.map_or(-1, |index| index as jint))
	})
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_keptino_app_Core_bitcoinWordBytes(
	mut env: JNIEnv,
	_this: JObject,
	index: jint,
) -> jbyteArray {
	guard(&mut env, std::ptr::null_mut(), |env| {
		let word = libkeptino::bitcoin::words_with_prefix("")
			.get(index as usize)
			.ok_or(Error::Invalid("invalid BIP39 word index"))?;
		byte_array(env, word.as_bytes())
	})
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_keptino_app_Core_healthReport<'local>(
	mut env: JNIEnv<'local>,
	_this: JObject<'local>,
	handle: jlong,
) -> jobjectArray {
	guard(&mut env, std::ptr::null_mut(), |env| {
		let report = with(handle, |vault| Ok(vault.health_report()))?;
		string_array(env, health_rows(report))
	})
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_keptino_app_Core_derivePepper<'local>(
	mut env: JNIEnv<'local>,
	_this: JObject<'local>,
	seed: JByteArray<'local>,
	mem: jint,
) -> jbyteArray {
	guard(&mut env, std::ptr::null_mut(), |env| {
		let seed = bytes(env, &seed)?;
		let pepper = security::derive_pepper(&seed, mem_kib(mem)?)?;
		pepper.with_key(|bytes| byte_array(env, bytes))
	})
}

struct AndroidKey<'a, 'local> {
	env: &'a mut JNIEnv<'local>,
	io: &'a JObject<'local>,
}

impl crate::fido::Device for AndroidKey<'_, '_> {
	fn purpose(&mut self, prompt: &str) -> crate::fido::KeyResult<()> {
		use libkeptino::fido::ceremony::Failure;
		let text = self.env.new_string(prompt).map_err(|_| Failure::Canceled)?;
		let text = self.env.auto_local(text);
		self.env
			.call_method(
				self.io,
				"purpose",
				"(Ljava/lang/String;)V",
				&[JValue::Object(&text)],
			)
			.map(|_| ())
			.map_err(|_| Failure::Canceled)
	}
	fn begin(&mut self) -> crate::fido::KeyResult<crate::fido::Link> {
		use libkeptino::fido::ceremony::Failure;
		match self
			.env
			.call_method(self.io, "begin", "()I", &[])
			.and_then(|v| v.i())
		{
			Ok(1) => Ok(crate::fido::Link::Usb),
			Ok(2) => Ok(crate::fido::Link::Nfc),
			Ok(_) | Err(_) => Err(Failure::Canceled),
		}
	}

	fn write(&mut self, packet: &crate::fido::Packet) -> crate::fido::KeyResult<()> {
		use libkeptino::fido::ceremony::Failure;
		// A failed Java callback already carries its device error. Avoid another
		// JNI call with that exception pending during best-effort HID abort.
		if self.env.exception_check().unwrap_or(true) {
			return Err(Failure::Canceled);
		}
		let array = self
			.env
			.byte_array_from_slice(packet)
			.map_err(|_| Failure::Canceled)?;
		let array = self.env.auto_local(array);
		self.env
			.call_method(self.io, "write", "([B)V", &[JValue::Object(&array)])
			.map(|_| ())
			.map_err(|_| Failure::Canceled)
	}

	fn read(&mut self) -> crate::fido::KeyResult<crate::fido::Packet> {
		use libkeptino::fido::ceremony::Failure;
		let array = self.result_bytes("read", "()[B", &[], 64)?;
		array.try_into().map_err(|_| Failure::Mismatch)
	}

	fn apdu(&mut self, request: &[u8]) -> crate::fido::KeyResult<Vec<u8>> {
		use libkeptino::fido::{ceremony::Failure, nfc};
		let input = self
			.env
			.byte_array_from_slice(request)
			.map_err(|_| Failure::Canceled)?;
		let input = self.env.auto_local(input);
		self.result_bytes(
			"apdu",
			"([B)[B",
			&[JValue::Object(&input)],
			nfc::MAX_RESPONSE_BYTES + 2,
		)
	}

	fn pin(&mut self) -> crate::fido::KeyResult<Zeroizing<String>> {
		use libkeptino::fido::ceremony::Failure;
		let value = self
			.env
			.call_method(self.io, "pin", "()[B", &[])
			.and_then(|v| v.l())
			.map_err(|_| Failure::Canceled)?;
		if value.is_null() {
			return Err(Failure::Canceled);
		}
		let array = self.env.auto_local(JByteArray::from(value));
		let length = self
			.env
			.get_array_length(&*array)
			.map_err(|_| Failure::Canceled)?;
		let copied = if (1..=63).contains(&length) {
			bytes(self.env, &array).ok()
		} else {
			None
		};
		for start in (0..length).step_by(64) {
			let count = (length - start).min(64) as usize;
			self.env
				.set_byte_array_region(&array, start, &[0; 64][..count])
				.map_err(|_| Failure::Canceled)?;
		}
		let copied = copied.ok_or(Failure::WrongPin)?;
		let text = std::str::from_utf8(&copied).map_err(|_| Failure::WrongPin)?;
		Ok(Zeroizing::new(text.to_owned()))
	}
}

impl AndroidKey<'_, '_> {
	fn result_bytes(
		&mut self,
		name: &str,
		sig: &str,
		args: &[JValue],
		max: usize,
	) -> crate::fido::KeyResult<Vec<u8>> {
		use libkeptino::fido::ceremony::Failure;
		let value = self
			.env
			.call_method(self.io, name, sig, args)
			.and_then(|v| v.l())
			.map_err(|_| Failure::Canceled)?;
		if value.is_null() {
			return Err(Failure::Canceled);
		}
		let array = self.env.auto_local(JByteArray::from(value));
		if self
			.env
			.get_array_length(&*array)
			.map_err(|_| Failure::Canceled)? as usize
			> max
		{
			return Err(Failure::Mismatch);
		}
		self.env
			.convert_byte_array(&array)
			.map_err(|_| Failure::Canceled)
	}
}

fn selected_cost(mib: jint, passes: jint) -> Result<KdfParams> {
	KdfParams::from_setting(mib.try_into().unwrap_or(0), passes.try_into().unwrap_or(0))
		.map_err(|e| Error::Kdf(e.to_string()))
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_keptino_app_Core_strengthPresets(
	mut env: JNIEnv,
	_: JObject,
) -> jobjectArray {
	guard(&mut env, std::ptr::null_mut(), |env| {
		let rows = KdfParams::PRESETS
			.into_iter()
			.flat_map(|(name, c)| [name.to_owned(), c.mib().to_string(), c.t_cost.to_string()])
			.collect();
		string_array(env, rows)
	})
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_keptino_app_Core_strengthProblem(
	mut env: JNIEnv,
	_: JObject,
	mib: jint,
	passes: jint,
) -> jni::sys::jstring {
	guard(&mut env, std::ptr::null_mut(), |env| {
		match selected_cost(mib, passes) {
			Ok(_) => Ok(std::ptr::null_mut()),
			Err(e) => Ok(env.new_string(e.to_string()).map_err(jni_error)?.into_raw()),
		}
	})
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_keptino_app_Core_strengthProbeSeconds(
	mut env: JNIEnv,
	_: JObject,
) -> jni::sys::jdouble {
	guard(&mut env, 0.0, |_| {
		let start = std::time::Instant::now();
		security::derive_master_key(
			b"calibration",
			&[0; 32],
			&[0; 32],
			None,
			KdfParams::memory_only(64 << 10),
		)?;
		Ok(start.elapsed().as_secs_f64())
	})
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_keptino_app_Core_currentStrength(
	mut env: JNIEnv,
	_: JObject,
	handle: jlong,
) -> jni::sys::jintArray {
	guard(&mut env, std::ptr::null_mut(), |env| {
		let cost = with(handle, |v| Ok(v.cost()))?;
		let array = env.new_int_array(3).map_err(jni_error)?;
		env.set_int_array_region(
			&array,
			0,
			&[cost.m_cost as i32, cost.t_cost as i32, cost.p_cost as i32],
		)
		.map_err(jni_error)?;
		Ok(array.into_raw())
	})
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_keptino_app_Core_prepareStrength<'a>(
	mut env: JNIEnv<'a>,
	_: JObject<'a>,
	handle: jlong,
	file: JByteArray<'a>,
	password: JByteArray<'a>,
	pepper: JByteArray<'a>,
	mib: jint,
	passes: jint,
	io: JObject<'a>,
) -> jlong {
	guard(&mut env, 0, |env| {
		let cost = selected_cost(mib, passes)?.for_build();
		prepare_rekey(
			env,
			handle,
			&file,
			&password,
			&pepper,
			&io,
			Rekey::Strength(cost),
		)
	})
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_keptino_app_Core_preparePassword<'a>(
	mut env: JNIEnv<'a>,
	_: JObject<'a>,
	handle: jlong,
	file: JByteArray<'a>,
	password: JByteArray<'a>,
	pepper: JByteArray<'a>,
	replacement: JByteArray<'a>,
	io: JObject<'a>,
) -> jlong {
	guard(&mut env, 0, |env| {
		let new = bytes(env, &replacement)?;
		prepare_rekey(
			env,
			handle,
			&file,
			&password,
			&pepper,
			&io,
			Rekey::Password(&new),
		)
	})
}

fn prepare_rekey<'a>(
	env: &mut JNIEnv<'a>,
	handle: jlong,
	file: &JByteArray<'a>,
	password: &JByteArray<'a>,
	pepper: &JByteArray<'a>,
	io: &JObject<'a>,
	change: Rekey<'_>,
) -> Result<jlong> {
	let context = with(handle, |v| v.key_context())?;
	let pepper = bytes(env, pepper)?;
	let next = context.rederive(
		&bytes(env, file)?,
		&bytes(env, password)?,
		pepper
			.as_slice()
			.try_into()
			.map_err(|_| Error::Invalid("pepper must be 32 bytes"))?,
		change,
		|c| crate::fido::resolve(&mut AndroidKey { env, io }, c.slots),
	)?;
	Ok(register(next))
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_keptino_app_Core_create(
	mut env: JNIEnv,
	_this: JObject,
	db_name: JString,
	password: JByteArray,
	pepper: JByteArray,
	mib: jint,
	passes: jint,
) -> jlong {
	guard(&mut env, 0, |env| {
		let name = string(env, &db_name)?;
		let password = bytes(env, &password)?;
		let pepper = bytes(env, &pepper)?;
		let pepper = pepper
			.as_slice()
			.try_into()
			.map_err(|_| Error::Invalid("pepper must be 32 bytes"))?;
		Ok(register(Vault::create(
			&name,
			&password,
			pepper,
			selected_cost(mib, passes)?.for_build(),
		)?))
	})
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_keptino_app_Core_openWithKey<'local>(
	mut env: JNIEnv<'local>,
	_this: JObject<'local>,
	db_name: JString<'local>,
	password: JByteArray<'local>,
	pepper: JByteArray<'local>,
	local: JByteArray<'local>,
	remote: JByteArray<'local>,
	mem: jint,
	io: JObject<'local>,
) -> jlong {
	guard(&mut env, 0, |env| {
		let db_name = string(env, &db_name)?;
		let password = bytes(env, &password)?;
		let pepper = bytes(env, &pepper)?;
		let pepper: &[u8; PEPPER_SIZE] = pepper
			.as_slice()
			.try_into()
			.map_err(|_| Error::Invalid("pepper must be 32 bytes"))?;
		let local = optional_bytes(env, &local)?;
		let remote = optional_bytes(env, &remote)?;
		let vault = Vault::open_with_security_key(
			&db_name,
			&password,
			pepper,
			local.as_ref().map(|bytes| bytes.as_slice()),
			remote.as_ref().map(|bytes| bytes.as_slice()),
			KdfParams::memory_only(mem_kib(mem)?),
			|candidate| {
				if io.is_null() {
					return libkeptino::vault::Derived::Unavailable;
				}
				crate::fido::resolve(&mut AndroidKey { env, io: &io }, candidate.slots)
			},
		)?;
		Ok(register(vault))
	})
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_keptino_app_Core_source<'local>(
	mut env: JNIEnv<'local>,
	_this: JObject<'local>,
	handle: jlong,
) -> jint {
	guard(&mut env, 0, |_| {
		with(handle, |vault| Ok(vault.source() as jint))
	})
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_keptino_app_Core_revision<'local>(
	mut env: JNIEnv<'local>,
	_this: JObject<'local>,
	handle: jlong,
) -> jlong {
	guard(&mut env, 0, |_| {
		with(handle, |vault| Ok(vault.revision() as jlong))
	})
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_keptino_app_Core_uploadsPaused<'local>(
	mut env: JNIEnv<'local>,
	_this: JObject<'local>,
	handle: jlong,
) -> jboolean {
	guard(&mut env, 0, |_| {
		with(handle, |vault| Ok(vault.uploads_paused as jboolean))
	})
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_keptino_app_Core_modifiedTs<'local>(
	mut env: JNIEnv<'local>,
	_this: JObject<'local>,
	handle: jlong,
) -> jlong {
	guard(&mut env, 0, |_| {
		with(handle, |vault| {
			Ok(vault.modified_ts().min(jlong::MAX as u64) as jlong)
		})
	})
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_keptino_app_Core_query<'local>(
	mut env: JNIEnv<'local>,
	_this: JObject<'local>,
	handle: jlong,
	query: JString<'local>,
) -> jboolean {
	guard(&mut env, 0, |env| {
		let query = string(env, &query)?;
		with(handle, |vault| Ok(vault.query(&query) as jboolean))
	})
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_keptino_app_Core_next<'local>(
	mut env: JNIEnv<'local>,
	_this: JObject<'local>,
	handle: jlong,
) -> jboolean {
	guard(&mut env, 0, |_| {
		with(handle, |vault| Ok(vault.next() as jboolean))
	})
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_keptino_app_Core_previous<'local>(
	mut env: JNIEnv<'local>,
	_this: JObject<'local>,
	handle: jlong,
) -> jboolean {
	guard(&mut env, 0, |_| {
		with(handle, |vault| Ok(vault.previous() as jboolean))
	})
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_keptino_app_Core_clear<'local>(
	mut env: JNIEnv<'local>,
	_this: JObject<'local>,
	handle: jlong,
) {
	guard(&mut env, (), |_| {
		with(handle, |vault| {
			vault.clear();
			Ok(())
		})
	})
}

fn generator_kind(kind: jint, count: jint, classes: jint) -> Result<Kind> {
	let count = usize::try_from(count).map_err(|_| Error::Invalid("invalid generator count"))?;
	Ok(match kind {
		0 if (0..=15).contains(&classes) => Kind::Characters {
			length: count,
			classes: Classes::from_bits(classes as u8),
		},
		1 => Kind::Passphrase { words: count },
		_ => return Err(Error::Invalid("invalid generator options")),
	})
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_keptino_app_Core_listRows(
	mut env: JNIEnv,
	_: JObject,
	h: jlong,
) -> jobjectArray {
	guard(&mut env, std::ptr::null_mut(), |env| {
		string_array(env, with(h, |v| Ok(v.list_rows()))?)
	})
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_keptino_app_Core_checklist(
	mut env: JNIEnv,
	_: JObject,
	h: jlong,
) -> jobject {
	guard(&mut env, std::ptr::null_mut(), |env| {
		let items = with(h, |v| v.checklist())?;
		let class = env
			.find_class("com/keptino/app/ChecklistItem")
			.map_err(jni_error)?;
		let count =
			jint::try_from(items.len()).map_err(|_| Error::Invalid("too many checklist items"))?;
		let array = env
			.new_object_array(count, &class, JObject::null())
			.map_err(jni_error)?;
		for (index, item) in items.items().iter().enumerate() {
			let label = env.auto_local(env.new_string(item.text.as_str()).map_err(jni_error)?);
			let row = env
				.new_object(
					&class,
					"(ZLjava/lang/String;)V",
					&[JValue::Bool(item.done.into()), JValue::Object(&label)],
				)
				.map_err(jni_error)?;
			let row = env.auto_local(row);
			env.set_object_array_element(&array, index as jint, &row)
				.map_err(jni_error)?;
		}
		env.new_object(
			"com/keptino/app/ChecklistView",
			"([Lcom/keptino/app/ChecklistItem;Z)V",
			&[
				JValue::Object(&array),
				JValue::Bool(items.is_oversized().into()),
			],
		)
		.map(JObject::into_raw)
		.map_err(jni_error)
	})
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_keptino_app_Core_editChecklist<'a>(
	mut env: JNIEnv<'a>,
	_: JObject<'a>,
	h: jlong,
	action: jint,
	index: jint,
	label: JString<'a>,
) -> jboolean {
	guard(&mut env, 0, |env| {
		let label = string(env, &label)?;
		let index =
			usize::try_from(index).map_err(|_| Error::Invalid("invalid checklist index"))?;
		let edit = match action {
			0 => ChecklistEdit::Toggle(index),
			1 => ChecklistEdit::Add(&label),
			2 => ChecklistEdit::Remove(index),
			3 => ChecklistEdit::ClearChecked,
			_ => return Err(Error::Invalid("unknown checklist action")),
		};
		with(h, |v| Ok(v.edit_checklist(edit)?.into()))
	})
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_keptino_app_Core_hasField(
	mut env: JNIEnv,
	_: JObject,
	h: jlong,
	id: jint,
) -> jboolean {
	guard(&mut env, 0, |_| {
		with(h, |v| Ok((!v.get_field(field_id(id)?)?.is_empty()).into()))
	})
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_keptino_app_Core_findNames<'a>(
	mut env: JNIEnv<'a>,
	_: JObject<'a>,
	h: jlong,
	query: JString<'a>,
) -> jobjectArray {
	guard(&mut env, std::ptr::null_mut(), |env| {
		let q = string(env, &query)?;
		string_array(env, with(h, |v| Ok(v.find_names(&q)))?)
	})
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_keptino_app_Core_generatePreview(
	mut env: JNIEnv,
	_: JObject,
	h: jlong,
	kind: jint,
	count: jint,
	classes: jint,
) -> jint {
	guard(&mut env, 0, |_| {
		with(h, |v| {
			Ok(v.generate_preview(generator_kind(kind, count, classes)?)? as jint)
		})
	})
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_keptino_app_Core_readPreview(
	mut env: JNIEnv,
	_: JObject,
	h: jlong,
) -> jbyteArray {
	guard(&mut env, std::ptr::null_mut(), |env| {
		byte_array(env, with(h, |v| v.preview_password())?.as_bytes())
	})
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_keptino_app_Core_finishPreview(
	mut env: JNIEnv,
	_: JObject,
	h: jlong,
	apply: jboolean,
) {
	guard(&mut env, (), |_| with(h, |v| v.finish_preview(apply != 0)))
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_keptino_app_Core_generatePassword<'local>(
	mut env: JNIEnv<'local>,
	_this: JObject<'local>,
	handle: jlong,
	kind: jint,
	count: jint,
	classes: jint,
) -> jint {
	guard(&mut env, 0, |_| {
		let kind = generator_kind(kind, count, classes)?;
		with(handle, |vault| Ok(vault.generate_password(kind)? as jint))
	})
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_keptino_app_Core_deleteSelected<'local>(
	mut env: JNIEnv<'local>,
	_this: JObject<'local>,
	handle: jlong,
	confirmed_name: JString<'local>,
) -> jboolean {
	guard(&mut env, 0, |env| {
		let name = string(env, &confirmed_name)?;
		with(
			handle,
			|vault| Ok(vault.delete_selected(&name)? as jboolean),
		)
	})
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_keptino_app_Core_getField<'local>(
	mut env: JNIEnv<'local>,
	_this: JObject<'local>,
	handle: jlong,
	field: jint,
) -> jbyteArray {
	guard(&mut env, std::ptr::null_mut(), |env| {
		let value = with(handle, |vault| vault.get_field(field_id(field)?))?;
		byte_array(env, &value)
	})
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_keptino_app_Core_setField<'local>(
	mut env: JNIEnv<'local>,
	_this: JObject<'local>,
	handle: jlong,
	field: jint,
	value: JByteArray<'local>,
) {
	guard(&mut env, (), |env| {
		let value = bytes(env, &value)?;
		with(handle, |vault| vault.set_field(field_id(field)?, &value))
	})
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_keptino_app_Core_commit<'local>(
	mut env: JNIEnv<'local>,
	_this: JObject<'local>,
	handle: jlong,
) -> jint {
	guard(&mut env, 0, |_| {
		with(handle, |vault| Ok(vault.commit() as jint))
	})
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_keptino_app_Core_replaceEntry<'local>(
	mut env: JNIEnv<'local>,
	_this: JObject<'local>,
	handle: jlong,
	confirmed_name: JString<'local>,
) -> jint {
	guard(&mut env, 0, |env| {
		let name = string(env, &confirmed_name)?;
		with(handle, |vault| Ok(vault.set_entry(Some(&name)) as jint))
	})
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_keptino_app_Core_rename<'local>(
	mut env: JNIEnv<'local>,
	_this: JObject<'local>,
	handle: jlong,
	old: JString<'local>,
	new: JString<'local>,
) -> jstring {
	guard(&mut env, std::ptr::null_mut(), |env| {
		let old = string(env, &old)?;
		let new = string(env, &new)?;
		match with(handle, |vault| Ok(vault.rename(&old, &new)))? {
			Ok(()) => Ok(std::ptr::null_mut()),
			Err(error) => Ok(env
				.new_string(error.message(&new))
				.map_err(jni_error)?
				.into_raw()),
		}
	})
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_keptino_app_Core_save<'local>(
	mut env: JNIEnv<'local>,
	_this: JObject<'local>,
	handle: jlong,
) -> jbyteArray {
	guard(&mut env, std::ptr::null_mut(), |env| {
		let file = with(handle, Vault::save)?;
		byte_array(env, &file)
	})
}

fn persist_vault<'local>(
	env: &mut JNIEnv<'local>,
	commit: &JObject<'local>,
	bytes: &[u8],
	writer: Option<[u8; 16]>,
	revision: u64,
) -> Result<jbyteArray> {
	let array = env.byte_array_from_slice(bytes).map_err(jni_error)?;
	let writer = match writer {
		Some(writer) => JObject::from(env.byte_array_from_slice(&writer).map_err(jni_error)?),
		None => JObject::null(),
	};
	env.call_method(
		commit,
		"persist",
		"([B[BJ)V",
		&[
			JValue::Object(&array),
			JValue::Object(&writer),
			JValue::Long(revision as jlong),
		],
	)
	.map_err(jni_error)?;
	Ok(array.into_raw())
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_keptino_app_Core_saveWithWriter<'local>(
	mut env: JNIEnv<'local>,
	_this: JObject<'local>,
	handle: jlong,
	previous: JByteArray<'local>,
	commit: JObject<'local>,
) -> jbyteArray {
	guard(&mut env, std::ptr::null_mut(), |env| {
		let previous = optional_bytes(env, &previous)?;
		let previous = previous.as_ref().and_then(|s| s.as_slice().try_into().ok());
		let mut result = std::ptr::null_mut();
		with(handle, |vault| {
			vault.save_with_writer(previous, |bytes, writer, revision| {
				result = persist_vault(env, &commit, bytes, writer, revision)?;
				Ok(())
			})
		})?;
		Ok(result)
	})
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_keptino_app_Core_close<'local>(
	mut env: JNIEnv<'local>,
	_this: JObject<'local>,
	handle: jlong,
) {
	guard(&mut env, (), |_| {
		unregister(handle);
		Ok(())
	})
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_keptino_app_Core_keySlots<'local>(
	mut env: JNIEnv<'local>,
	_this: JObject<'local>,
	handle: jlong,
) -> jobjectArray {
	guard(&mut env, std::ptr::null_mut(), |env| {
		let slots = with(handle, |vault| vault.slots())?;
		let rows = slots
			.iter()
			.enumerate()
			.map(|(index, slot)| {
				let mode = match slot.uv_mode {
					libkeptino::roaming::UvMode::TouchOnly => "touch only",
					libkeptino::roaming::UvMode::Verified => "verified",
				};
				let id: String = slot
					.cred_id
					.iter()
					.take(4)
					.map(|byte| format!("{byte:02x}"))
					.collect();
				format!("Slot {} · {mode} · {id}", index + 1)
			})
			.collect();
		string_array(env, rows)
	})
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_keptino_app_Core_hasKeySlots<'a>(
	mut env: JNIEnv<'a>,
	_: JObject<'a>,
	file: JByteArray<'a>,
) -> jboolean {
	guard(&mut env, 0, |env| {
		let envelope =
			libkeptino::format::Envelope::parse(&bytes(env, &file)?, KdfParams::BUILD_DEFAULT)?;
		Ok((!envelope.slots.is_empty()) as jboolean)
	})
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_keptino_app_Core_fileStamp<'local>(
	mut env: JNIEnv<'local>,
	_this: JObject<'local>,
	file: JByteArray<'local>,
) -> jbyteArray {
	guard(&mut env, std::ptr::null_mut(), |env| {
		let file = bytes(env, &file)?;
		let envelope = libkeptino::format::Envelope::parse(&file, KdfParams::BUILD_DEFAULT)?;
		let mut stamp = envelope.salt.to_vec();
		stamp.extend_from_slice(&envelope.revision.unwrap_or(0).to_be_bytes());
		byte_array(env, &stamp)
	})
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_keptino_app_Core_prepareKeys<'local>(
	mut env: JNIEnv<'local>,
	_this: JObject<'local>,
	handle: jlong,
	file: JByteArray<'local>,
	password: JByteArray<'local>,
	pepper: JByteArray<'local>,
	remove: jint,
	touch_only: jboolean,
	io: JObject<'local>,
) -> jlong {
	guard(&mut env, 0, |env| {
		let context = with(handle, |vault| vault.key_context())?;
		let file = bytes(env, &file)?;
		let password = bytes(env, &password)?;
		let pepper = bytes(env, &pepper)?;
		let mode = if touch_only != 0 {
			libkeptino::roaming::UvMode::TouchOnly
		} else {
			libkeptino::roaming::UvMode::Verified
		};
		let next = context.prepare(
			&file,
			&password,
			pepper
				.as_slice()
				.try_into()
				.map_err(|_| Error::Invalid("pepper must be 32 bytes"))?,
			u32::try_from(remove).map_err(|_| Error::Invalid("invalid key selection"))?,
			mode,
			&mut AndroidKey { env, io: &io },
		)?;
		Ok(register(next))
	})
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_keptino_app_Core_signStorage<'local>(
	mut env: JNIEnv<'local>,
	_this: JObject<'local>,
	put: jboolean,
	provider: JString<'local>,
	location: JString<'local>,
	custom_endpoint: JString<'local>,
	bucket: JString<'local>,
	name: JString<'local>,
	id: JString<'local>,
	secret: JString<'local>,
	body: JByteArray<'local>,
	seconds: jlong,
) -> jobjectArray {
	guard(&mut env, std::ptr::null_mut(), |env| {
		let location = string(env, &location)?;
		let provider = string(env, &provider)?;
		let (url, region) = if provider.as_str() == "r2" {
			if location.len() != 32 || !location.bytes().all(|b| b.is_ascii_hexdigit()) {
				return Err(Error::Invalid("invalid R2 account ID"));
			}
			(
				format!(
					"https://{}.r2.cloudflarestorage.com",
					location.to_ascii_lowercase()
				),
				"auto",
			)
		} else {
			if location.is_empty()
				|| location.len() > 63
				|| location.starts_with('-')
				|| location.ends_with('-')
				|| !location
					.bytes()
					.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
			{
				return Err(Error::Invalid("invalid signing region"));
			}
			let url = match provider.as_str() {
				"backblaze" => format!("https://s3.{}.backblazeb2.com", location.as_str()),
				"aws" => {
					let domain = if location.starts_with("cn-") {
						"amazonaws.com.cn"
					} else {
						"amazonaws.com"
					};
					format!("https://s3.{}.{domain}", location.as_str())
				}
				"gcs" => "https://storage.googleapis.com".to_owned(),
				"s3" => {
					let url = string(env, &custom_endpoint)?;
					if !url.starts_with("https://") {
						return Err(Error::Invalid("S3 requires HTTPS"));
					}
					url.to_string()
				}
				_ => return Err(Error::Invalid("unknown storage provider")),
			};
			(url, location.as_str())
		};
		let endpoint = libkeptino::s3::validate_endpoint(&url)
			.map_err(|_| Error::Invalid("invalid storage endpoint"))?;
		let signed = libkeptino::s3::sign(
			if put != 0 {
				libkeptino::s3::Method::Put
			} else {
				libkeptino::s3::Method::Get
			},
			&endpoint,
			&string(env, &bucket)?,
			&format!("{}.keptino", string(env, &name)?.as_str()),
			region,
			&string(env, &id)?,
			&string(env, &secret)?,
			&bytes(env, &body)?,
			u64::try_from(seconds).map_err(|_| Error::Invalid("invalid system time"))?,
		)
		.map_err(|_| Error::Invalid("invalid storage request"))?;
		string_array(
			env,
			vec![
				signed.url,
				signed.amz_date,
				signed.content_sha256,
				signed.authorization,
			],
		)
	})
}
