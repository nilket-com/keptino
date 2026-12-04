//! JNI for the Android merge and sibling operations.
use super::*;
use crate::fido::Device as _;
use crate::vault::{self, MergeOutcome};
use jni::objects::JObjectArray;
use libkeptino::{
	roaming::UvMode,
	vault::{Derived, Keep, Protection, ProtectionSlot},
};

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_keptino_app_Core_openCopy<'local>(
	mut env: JNIEnv<'local>,
	_: JObject<'local>,
	file: JByteArray<'local>,
	password: JByteArray<'local>,
	pepper: JByteArray<'local>,
	io: JObject<'local>,
) -> jlong {
	guard(&mut env, 0, |env| {
		let file = bytes(env, &file)?;
		let password = bytes(env, &password)?;
		let pepper = bytes(env, &pepper)?;
		let pepper = pepper
			.as_slice()
			.try_into()
			.map_err(|_| Error::Invalid("pepper must be 32 bytes"))?;
		let copy = vault::MergeCopy::open(&file, &password, pepper, |candidate| {
			if io.is_null() {
				Derived::Unavailable
			} else {
				let mut key = AndroidKey { env, io: &io };
				if key.purpose("Merge with this copy").is_err() {
					return Derived::Canceled;
				}
				crate::fido::resolve(&mut key, candidate.slots)
			}
		})
		.map_err(|err| {
			if err == Error::Decryption {
				Error::MergePassword
			} else {
				err
			}
		})?;
		let mut guard = lock(&REGISTRY);
		let registry = guard.get_or_insert_with(Registry::default);
		registry.last += 1;
		registry.copies.insert(registry.last, copy);
		Ok(registry.last)
	})
}

fn with_copy<T>(handle: jlong, read: impl FnOnce(&vault::MergeCopy) -> Result<T>) -> Result<T> {
	let registry = lock(&REGISTRY);
	let copy = registry
		.as_ref()
		.and_then(|registry| registry.copies.get(&handle))
		.ok_or(Error::Invalid("merge copy is closed"))?;
	read(copy)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_keptino_app_Core_hasVaultId(
	mut env: JNIEnv,
	_: JObject,
	handle: jlong,
) -> jboolean {
	guard(&mut env, 0, |_| {
		with(handle, |vault| Ok(vault.has_vault_id().into()))
	})
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_keptino_app_Core_sameVault(
	mut env: JNIEnv,
	_: JObject,
	handle: jlong,
	copy: jlong,
) -> jboolean {
	guard(&mut env, 0, |_| {
		with(handle, |vault| {
			with_copy(copy, |copy| Ok(vault.same_vault(copy).into()))
		})
	})
}

fn slot_fields(slot: &ProtectionSlot) -> [String; 3] {
	let mode = match slot.uv_mode {
		UvMode::TouchOnly => "touch only",
		UvMode::Verified => "verified",
	};
	let credential = slot
		.credential_id
		.iter()
		.take(4)
		.map(|b| format!("{b:02x}"))
		.collect();
	[slot.number.to_string(), mode.into(), credential]
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_keptino_app_Core_protectionOf(
	mut env: JNIEnv,
	_: JObject,
	handle: jlong,
) -> jobjectArray {
	guard(&mut env, std::ptr::null_mut(), |env| {
		let Protection { cost, slots } = if let Ok(shared) = vault(handle) {
			lock(&shared).protection_info()?
		} else {
			with_copy(handle, vault::MergeCopy::protection)?
		};
		let mut rows = vec![
			cost.mib().to_string(),
			cost.t_cost.to_string(),
			cost.p_cost.to_string(),
		];
		rows.extend(slots.iter().flat_map(slot_fields));
		string_array(env, rows)
	})
}

fn keep_side(keep_other: jboolean) -> Keep {
	if keep_other == 0 {
		Keep::Here
	} else {
		Keep::There
	}
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_keptino_app_Core_drops(
	mut env: JNIEnv,
	_: JObject,
	handle: jlong,
	copy: jlong,
	keep_other: jboolean,
) -> jobjectArray {
	guard(&mut env, std::ptr::null_mut(), |env| {
		let (here, there) = with(handle, |vault| {
			with_copy(copy, |copy| {
				Ok((vault.protection_info()?, copy.protection()?))
			})
		})?;
		let (kept, other) = match keep_side(keep_other) {
			Keep::Here => (here, there),
			Keep::There => (there, here),
		};
		let drops = kept.drops(&other);
		let mut rows = Vec::new();
		if drops.lower_memory {
			rows.push(format!(
				"Memory falls to {} MiB from {} MiB.",
				kept.cost.mib(),
				other.cost.mib()
			));
		}
		if drops.lower_passes {
			rows.push(format!(
				"The pass count falls to {} from {}.",
				kept.cost.t_cost, other.cost.t_cost
			));
		}
		for slot in &drops.removed_slots {
			let [number, mode, id] = slot_fields(slot);
			rows.push(format!("This drops Slot {number} · {mode} · {id}."));
		}
		for slot in &drops.downgraded_slots {
			let [number, _, id] = slot_fields(slot);
			rows.push(format!("Slot {number} · {id} will only ask for a touch."));
		}
		string_array(env, rows)
	})
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_keptino_app_Core_mergeAcrossAndSave(
	mut env: JNIEnv,
	_: JObject,
	handle: jlong,
	copy: jlong,
	keep_other: jboolean,
	writer: JByteArray,
	commit: JObject,
) -> jobjectArray {
	guard(&mut env, std::ptr::null_mut(), |env| {
		let other = lock(&REGISTRY)
			.as_mut()
			.and_then(|registry| registry.copies.remove(&copy))
			.ok_or(Error::Invalid("merge copy is closed"))?;
		let writer = optional_bytes(env, &writer)?;
		let writer = writer
			.as_ref()
			.and_then(|bytes| bytes.as_slice().try_into().ok());
		let result = with(handle, |vault| {
			vault.merge_across_and_save(
				other,
				keep_side(keep_other),
				writer,
				|bytes, writer, revision, inputs| {
					persist_merge(env, &commit, bytes, writer, revision, inputs)
				},
			)
		})?;
		string_array(env, merge_rows(result))
	})
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_keptino_app_Core_protection(
	mut env: JNIEnv,
	_: JObject,
	file: JByteArray,
) -> jni::sys::jstring {
	guard(&mut env, std::ptr::null_mut(), |env| {
		let text = bucket_sync::hex(&vault::protection(&bytes(env, &file)?)?);
		Ok(env.new_string(text).map_err(jni_error)?.into_raw())
	})
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_keptino_app_Core_mergeAndSave(
	mut env: JNIEnv,
	_: JObject,
	handle: jlong,
	copies: JObjectArray,
	here: jint,
	writer: JByteArray,
	commit: JObject,
) -> jobjectArray {
	guard(&mut env, std::ptr::null_mut(), |env| {
		let mut peers = Vec::new();
		for index in 0..env.get_array_length(&copies).map_err(jni_error)? {
			let copy = env
				.get_object_array_element(&copies, index)
				.map_err(jni_error)?;
			let copy = env.auto_local(JByteArray::from(copy));
			peers.push(bytes(env, &copy)?);
		}
		let here = usize::try_from(here).map_err(|_| Error::Invalid("invalid merge base"))?;
		let writer = optional_bytes(env, &writer)?;
		let writer = writer
			.as_ref()
			.and_then(|bytes| bytes.as_slice().try_into().ok());
		let peers = peers
			.iter()
			.map(|bytes| bytes.as_slice())
			.collect::<Vec<_>>();
		let result = with(handle, |vault| {
			vault.merge_and_save(&peers, here, writer, |bytes, writer, revision, inputs| {
				persist_merge(env, &commit, bytes, writer, revision, inputs)
			})
		})?;
		string_array(env, merge_rows(result))
	})
}

fn persist_merge(
	env: &mut JNIEnv,
	commit: &JObject,
	bytes: &[u8],
	writer: Option<[u8; 16]>,
	revision: u64,
	inputs: &[vault::MergeInput],
) -> Result<()> {
	let bytes = env.byte_array_from_slice(bytes).map_err(jni_error)?;
	let writer = match writer {
		Some(stamp) => JObject::from(env.byte_array_from_slice(&stamp).map_err(jni_error)?),
		None => JObject::null(),
	};
	let inputs = java_strings(
		env,
		inputs
			.iter()
			.flat_map(|input| {
				[
					input.index.to_string(),
					input.revision.to_string(),
					bucket_sync::hex(&input.digest),
				]
			})
			.collect(),
	)?;
	env.call_method(
		commit,
		"persist",
		"([B[BJ[Ljava/lang/String;)V",
		&[
			JValue::Object(&bytes),
			JValue::Object(&writer),
			JValue::Long(revision as jlong),
			JValue::Object(&inputs),
		],
	)
	.map_err(jni_error)?;
	Ok(())
}

fn merge_rows(result: vault::MergeResult) -> Vec<String> {
	let mut rows = vec![
		result.here.to_string(),
		result
			.hold
			.as_ref()
			.map_or_else(String::new, ToString::to_string),
		result
			.hold
			.as_ref()
			.map_or("", |hold| match hold {
				libkeptino::vault::MergeHold::NameInUse(_) => "name",
				libkeptino::vault::MergeHold::LaterKind => "kind",
				_ => "damage",
			})
			.to_owned(),
		result
			.newest_writer_ms
			.map_or_else(String::new, |ms| ms.to_string()),
	];
	let report = result.report.unwrap_or_default();
	rows.extend([
		report.changed_on_two_devices.to_string(),
		report.updated.to_string(),
		report.added.to_string(),
		report.removed.to_string(),
	]);
	rows.extend(result.outcomes.into_iter().map(|outcome| {
		match outcome {
			MergeOutcome::Unopened => "unopened",
			MergeOutcome::Opened => "opened",
			MergeOutcome::Merged => "merged",
			MergeOutcome::Held => "held",
		}
		.to_owned()
	}));
	rows
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_keptino_app_Core_siblings(
	mut env: JNIEnv,
	_: JObject,
	handle: jlong,
	name: JString,
	writer: JByteArray,
) -> jobjectArray {
	guard(&mut env, std::ptr::null_mut(), |env| {
		let name = string(env, &name)?;
		let writer = optional_bytes(env, &writer)?;
		let writer = writer
			.as_ref()
			.and_then(|bytes| bytes.as_slice().try_into().ok());
		let siblings = with(handle, |vault| vault.siblings(&name, writer))?;
		let mut rows = Vec::new();
		for sibling in siblings {
			rows.extend([
				sibling.selector.to_string(),
				sibling.wall_time_ms.to_string(),
				if sibling.this_device { "1" } else { "0" }.to_owned(),
				sibling.kind,
				sibling
					.secrets
					.iter()
					.map(u8::to_string)
					.collect::<Vec<_>>()
					.join(","),
				sibling.fields.len().to_string(),
			]);
			for (id, value) in sibling.fields {
				rows.push(id.to_string());
				rows.push(value.to_string());
			}
		}
		string_array(env, rows)
	})
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_keptino_app_Core_siblingField(
	mut env: JNIEnv,
	_: JObject,
	handle: jlong,
	name: JString,
	selector: jlong,
	field: jint,
) -> jbyteArray {
	guard(&mut env, std::ptr::null_mut(), |env| {
		let name = string(env, &name)?;
		let value = with(handle, |vault| {
			vault.sibling_field(&name, selector as u64, field_id(field)?)
		})?;
		byte_array(env, value.as_bytes())
	})
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_keptino_app_Core_keepOne(
	mut env: JNIEnv,
	_: JObject,
	handle: jlong,
	name: JString,
	selector: jlong,
) {
	guard(&mut env, (), |env| {
		let name = string(env, &name)?;
		with(handle, |vault| {
			vault.keep_sibling(&name, selector as u64, None)
		})
	})
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_keptino_app_Core_keepBoth(
	mut env: JNIEnv,
	_: JObject,
	handle: jlong,
	name: JString,
	selector: jlong,
	new_name: JString,
) {
	guard(&mut env, (), |env| {
		let name = string(env, &name)?;
		let new_name = string(env, &new_name)?;
		with(handle, |vault| {
			vault.keep_sibling(&name, selector as u64, Some(&new_name))
		})
	})
}
