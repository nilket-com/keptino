//! JNI for the Android merge and sibling operations.
use super::*;
use crate::vault::{self, MergeOutcome};
use jni::objects::JObjectArray;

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
				let bytes = env.byte_array_from_slice(bytes).map_err(jni_error)?;
				let writer = match writer {
					Some(stamp) => {
						JObject::from(env.byte_array_from_slice(&stamp).map_err(jni_error)?)
					}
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
					&commit,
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
			})
		})?;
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
		string_array(env, rows)
	})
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
