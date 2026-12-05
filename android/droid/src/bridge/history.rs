use super::*;
use crate::vault::{HistoryProblem, HistorySave, HistoryState};

fn history_state(code: jint) -> Result<HistoryState> {
	match code {
		0 => Ok(HistoryState::Off),
		1 => Ok(HistoryState::On),
		2 => Ok(HistoryState::IncludingWallets),
		_ => Err(Error::Invalid("history setting")),
	}
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_keptino_app_Core_historySetting(
	mut env: JNIEnv,
	_: JObject,
	handle: jlong,
) -> jint {
	guard(&mut env, -1, |_| {
		with(handle, |vault| {
			Ok(vault.history_setting()?.map_or(-1, |state| state as jint))
		})
	})
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_keptino_app_Core_historyLog(
	mut env: JNIEnv,
	_: JObject,
	handle: jlong,
	writer: JByteArray,
) -> jobjectArray {
	guard(&mut env, std::ptr::null_mut(), |env| {
		let writer = optional_bytes(env, &writer)?;
		let writer = writer
			.as_ref()
			.and_then(|bytes| bytes.as_slice().try_into().ok());
		let Some(lines) = with(handle, |vault| vault.history_log(writer))? else {
			return Ok(std::ptr::null_mut());
		};
		string_array(
			env,
			lines
				.into_iter()
				.flat_map(|line| [line.wall_time_ms.to_string(), line.who, line.what])
				.collect(),
		)
	})
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_keptino_app_Core_hasHistory(
	mut env: JNIEnv,
	_: JObject,
	handle: jlong,
	name: JString,
) -> jboolean {
	guard(&mut env, 0, |env| {
		let name = string(env, &name)?;
		with(handle, |vault| {
			Ok(vault.has_entry_history(&name) as jboolean)
		})
	})
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_keptino_app_Core_entryHistory(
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
		let listing = with(handle, |vault| vault.list_history(&name, writer))?;
		let mut rows = vec![
			listing
				.token
				.map_or_else(String::new, |id| (id as jlong).to_string()),
			match listing.problem {
				Some(HistoryProblem::Entry) => "entry",
				Some(HistoryProblem::Setting) => "setting",
				None => "",
			}
			.into(),
		];
		for card in listing.cards {
			rows.extend([
				(card.selector as jlong).to_string(),
				card.wall_time_ms.to_string(),
				card.who,
				card.kind,
				card.secrets
					.iter()
					.map(u8::to_string)
					.collect::<Vec<_>>()
					.join(","),
				card.fields.len().to_string(),
			]);
			for (id, value) in card.fields {
				rows.push(id.to_string());
				rows.push(value.to_string());
			}
		}
		string_array(env, rows)
	})
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_keptino_app_Core_historyField(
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
			vault.history_field(&name, selector as u64, field_id(field)?)
		})?;
		byte_array(env, value.as_bytes())
	})
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_keptino_app_Core_restoreHistory(
	mut env: JNIEnv,
	_: JObject,
	handle: jlong,
	name: JString,
	selector: jlong,
) -> jlong {
	guard(&mut env, 0, |env| {
		let name = string(env, &name)?;
		with(handle, |vault| {
			Ok(vault.restore_history(&name, selector as u64)? as jlong)
		})
	})
}

fn save<'local>(
	env: &mut JNIEnv<'local>,
	handle: jlong,
	previous: &JByteArray<'local>,
	commit: &JObject<'local>,
	action: HistorySave<'_>,
) -> Result<jbyteArray> {
	let previous = optional_bytes(env, previous)?;
	let writer = previous
		.as_ref()
		.and_then(|value| value.as_slice().try_into().ok());
	let mut result = std::ptr::null_mut();
	with(handle, |vault| {
		vault.save_history_with(action, writer, |bytes, writer, revision| {
			result = persist_vault(env, commit, bytes, writer, revision)?;
			Ok(())
		})
	})?;
	Ok(result)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_keptino_app_Core_saveHistorySetting<'local>(
	mut env: JNIEnv<'local>,
	_: JObject<'local>,
	handle: jlong,
	shown: jint,
	value: jint,
	revision: jlong,
	previous: JByteArray<'local>,
	commit: JObject<'local>,
) -> jbyteArray {
	guard(&mut env, std::ptr::null_mut(), |env| {
		let shown = if shown == -1 {
			None
		} else {
			Some(history_state(shown)?)
		};
		save(
			env,
			handle,
			&previous,
			&commit,
			HistorySave::Setting {
				shown,
				value: history_state(value)?,
				revision: revision as u64,
			},
		)
	})
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_keptino_app_Core_clearAllHistory<'local>(
	mut env: JNIEnv<'local>,
	_: JObject<'local>,
	handle: jlong,
	revision: jlong,
	previous: JByteArray<'local>,
	commit: JObject<'local>,
) -> jbyteArray {
	guard(&mut env, std::ptr::null_mut(), |env| {
		save(
			env,
			handle,
			&previous,
			&commit,
			HistorySave::ClearAll {
				revision: revision as u64,
			},
		)
	})
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_keptino_app_Core_clearChangeLog<'local>(
	mut env: JNIEnv<'local>,
	_: JObject<'local>,
	handle: jlong,
	revision: jlong,
	previous: JByteArray<'local>,
	commit: JObject<'local>,
) -> jbyteArray {
	guard(&mut env, std::ptr::null_mut(), |env| {
		save(
			env,
			handle,
			&previous,
			&commit,
			HistorySave::ClearLog {
				revision: revision as u64,
			},
		)
	})
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_keptino_app_Core_clearEntryHistory<'local>(
	mut env: JNIEnv<'local>,
	_: JObject<'local>,
	handle: jlong,
	name: JString,
	token: jlong,
	previous: JByteArray<'local>,
	commit: JObject<'local>,
) -> jbyteArray {
	guard(&mut env, std::ptr::null_mut(), |env| {
		let name = string(env, &name)?;
		save(
			env,
			handle,
			&previous,
			&commit,
			HistorySave::ClearEntry {
				name: &name,
				token: token as u64,
			},
		)
	})
}
