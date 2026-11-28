//! A vault's protection strength on this machine (ADR 0042): whether an
//! Argon2id cost fits the memory free here, and about how long it takes.
//! The estimate times one 64 MiB pass and scales it by memory and passes,
//! so no arena larger than the real derivation's ever exists.

use libkeptino::crypto::{self, KEY_SIZE, PEPPER_SIZE, SALT_SIZE};
use libkeptino::format::KdfParams;
use std::time::Instant;
use zeroize::Zeroizing;

const GIB: f64 = (1u64 << 30) as f64;

/// The memory the kernel says a new allocation can have without swapping,
/// from `/proc/meminfo`.
pub fn available_bytes() -> Option<u64> {
	parse_available(&std::fs::read_to_string("/proc/meminfo").ok()?)
}

fn parse_available(meminfo: &str) -> Option<u64> {
	let line = meminfo
		.lines()
		.find(|line| line.starts_with("MemAvailable:"))?;
	let kib: u64 = line.split_whitespace().nth(1)?.parse().ok()?;
	kib.checked_mul(1024)
}

/// Whether `cost`'s arena fits in nine tenths of `available` bytes: the
/// arena is locked into memory and cannot be swapped out.
pub fn fits_in(cost: KdfParams, available: u64) -> Result<(), String> {
	if cost.arena_bytes() <= available / 10 * 9 {
		Ok(())
	} else {
		Err(format!(
			"This needs {} of memory; this machine has {} free.",
			gib(cost.arena_bytes()),
			gib(available)
		))
	}
}

/// [`fits_in`] against the memory free now. When the kernel does not say,
/// the derivation is left to fail on its own.
pub fn fits(cost: KdfParams) -> Result<(), String> {
	available_bytes().map_or(Ok(()), |available| fits_in(cost, available))
}

/// Seconds one pass over one GiB takes here, measured with a throwaway
/// 64 MiB, one-pass derivation.
pub fn calibrate() -> Option<f64> {
	let probe = KdfParams::memory_only(64 << 10);
	let mut key = Zeroizing::new([0u8; KEY_SIZE]);
	let started = Instant::now();
	crypto::derive_master_key(
		b"calibration",
		&[0u8; PEPPER_SIZE],
		&[0u8; SALT_SIZE],
		None,
		probe,
		&mut key,
	)
	.ok()?;
	let seconds = started.elapsed().as_secs_f64();
	Some(seconds * GIB / probe.arena_bytes() as f64)
}

/// About how long `cost` takes here, given the [`calibrate`] rate.
pub fn estimate_seconds(cost: KdfParams, per_gib_pass: f64) -> f64 {
	per_gib_pass * cost.arena_bytes() as f64 / GIB * f64::from(cost.t_cost)
}

/// The line shown under the strength fields.
pub fn describe(cost: KdfParams, per_gib_pass: Option<f64>) -> String {
	let time = per_gib_pass.map_or(String::new(), |rate| {
		let seconds = estimate_seconds(cost, rate);
		if seconds < 1.0 {
			"Under a second here".to_string()
		} else {
			format!("About {seconds:.0} s here")
		}
	});
	let memory = available_bytes().map_or(String::new(), |available| {
		format!(
			"needs {} of {} free",
			gib(cost.arena_bytes()),
			gib(available)
		)
	});
	match (time.is_empty(), memory.is_empty()) {
		(false, false) => format!("{time}; {memory}."),
		(false, true) => format!("{time}."),
		(true, false) => format!("Needs {}.", &memory["needs ".len()..]),
		(true, true) => String::new(),
	}
}

fn gib(bytes: u64) -> String {
	let value = bytes as f64 / GIB;
	if value < 1.0 {
		format!("{} MiB", bytes >> 20)
	} else {
		format!("{value:.1} GiB")
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn available_memory_is_read_from_meminfo() {
		let meminfo = "MemTotal:       16000000 kB\nMemFree:         1000000 kB\nMemAvailable:    8388608 kB\n";
		assert_eq!(parse_available(meminfo), Some(8 << 30));
		assert_eq!(parse_available("MemTotal: 1 kB\n"), None);
	}

	#[test]
	fn a_cost_fits_only_within_nine_tenths_of_free_memory() {
		let four = KdfParams::RELEASE;
		assert!(fits_in(four, 5 << 30).is_ok());
		let refused = fits_in(four, 4 << 30).unwrap_err();
		assert_eq!(
			refused,
			"This needs 4.0 GiB of memory; this machine has 4.0 GiB free."
		);
		assert!(fits_in(KdfParams::CREATE, 300 << 20).is_ok());
	}

	#[test]
	fn the_estimate_scales_with_memory_and_passes() {
		let rate = 2.0;
		assert_eq!(estimate_seconds(KdfParams::RELEASE, rate), 8.0);
		assert_eq!(estimate_seconds(KdfParams::STRONG, rate), 6.0);
		assert_eq!(estimate_seconds(KdfParams::CREATE, rate), 1.5);
		assert!(describe(KdfParams::CREATE, Some(0.1)).starts_with("Under a second here"));
		assert!(describe(KdfParams::RELEASE, Some(2.0)).starts_with("About 8 s here"));
	}
}
