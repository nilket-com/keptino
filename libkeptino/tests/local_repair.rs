use libkeptino::{
	format::{MAX_FILE_BYTES, encode_shards},
	repair::{self, Canonical, PositionalRead, ReadCopy},
};
use std::{io, ops::Range, time::Instant};

fn samples() -> Vec<Vec<u8>> {
	let dir =
		std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../android/droid/tests/fixtures");
	let mut samples: Vec<_> = std::fs::read_dir(dir)
		.unwrap()
		.flatten()
		.filter(|e| e.path().extension().is_some_and(|ext| ext == "keptino"))
		.map(|e| std::fs::read(e.path()).unwrap())
		.collect();
	assert!(samples.len() >= 7);
	samples.push(encode_shards(
		&(0..39680)
			.map(|i| ((i * 17 + i / 19) % 251) as u8)
			.collect::<Vec<_>>(),
	));
	samples
}

fn assert_exact(file: &[u8], damaged: &[u8], holes: &[Range<usize>]) {
	let got = repair::decode(damaged, holes).unwrap();

	assert!(
		encode_shards(&got) == file,
		"recovered a different file with holes {holes:?}"
	);
}
fn overwrite(file: &[u8], start: usize, len: usize) -> Vec<u8> {
	let mut data = file.to_vec();
	let end = (start + len).min(data.len());
	for byte in &mut data[start..end] {
		*byte ^= 0xa5;
	}
	data
}
#[test]
fn repair_every_fixture_and_larger_geometry() {
	for file in samples() {
		let p = file.len() / 12;
		assert_eq!(encode_shards(&repair::decode(&file, &[]).unwrap()), file);
		let mut changed = file.clone();
		for i in 0..12 {
			changed[i * p + 40 + i / 2] ^= 0x43;
		}
		assert!(repair::decode(&changed, &[]).is_err());
		let mixture: Vec<_> = [2, 3].map(|i| i * p + 100..i * p + 612).into();
		let mut changed = file.clone();
		for i in [0, 1] {
			changed[i * p + 50] ^= 1;
		}
		for h in &mixture {
			changed[h.clone()].fill(0);
		}
		assert_exact(&file, &changed, &mixture);
		let mut zero = file.clone();
		zero[..256].fill(0);
		assert_exact(&file, &zero, &[]);
		let mut changed = file.clone();
		changed[2] ^= 8;
		assert_exact(&file, &changed, &[]);
		for start in [
			0,
			1,
			160,
			512,
			p - 1,
			4 * p + 1031,
			7 * p + p - 1,
			file.len() - 512,
		] {
			let damaged = overwrite(&file, start, 16384);
			let hole = start..(start + 16384).min(file.len());
			assert_exact(&file, &damaged, std::slice::from_ref(&hole));
		}
		// This unreported span reaches five chunks, too many whole-shard erasures.
		let silent = overwrite(&file, p - 1, 16384);
		assert!(repair::decode(&silent, &[]).is_err());
		let mut tied = file.clone();
		for i in 0..6 {
			tied[i * p] ^= 1;
		}
		assert!(repair::decode(&tied, &[]).is_err());
		let holes: Vec<_> = (0..12).map(|i| i * p..i * p + 8).collect();
		assert!(repair::decode(&file, &holes).is_err());
	}
}

/// This sweep runs in the optimized build for the ADR review. The ordinary
/// gate exercises the boundary cases above in the debug profile too.
#[test]
#[ignore = "run optimized for the ADR fixture sweep"]
fn every_offset_and_block_pair() {
	for file in samples() {
		let p = file.len() / 12;
		let start_time = Instant::now();
		for start in (0..file.len()).step_by(512) {
			let mut damaged = file.clone();
			let hole = start..(start + 16384).min(file.len());
			damaged[hole.clone()].fill(0);
			assert_exact(&file, &damaged, std::slice::from_ref(&hole));
		}
		for mask in 0..1u16 << 12 {
			if mask.count_ones() != 4 {
				continue;
			}
			let mut damaged = file.clone();
			for (i, chunk) in damaged.chunks_exact_mut(p).enumerate() {
				if mask & (1 << i) != 0 {
					chunk.fill(0);
				}
			}
			assert_exact(&file, &damaged, &[]);
		}
		for a in (0..file.len()).step_by(4096) {
			for b in (a..file.len()).step_by(4096) {
				let mut holes = Vec::with_capacity(2);
				holes.push(a..(a + 4096).min(file.len()));
				if b != a {
					holes.push(b..(b + 4096).min(file.len()));
				}
				let mut damaged = file.clone();
				for h in &holes {
					damaged[h.clone()].fill(0);
				}
				assert_exact(&file, &damaged, &holes);
			}
		}
		eprintln!(
			"pitch {p}, all four-shard combinations, 512-byte offsets and block pairs: {:?}",
			start_time.elapsed()
		);
	}
}

struct Sectors<'a> {
	bytes: &'a [u8],
	bad: Range<usize>,
	direct: Option<usize>,
	reads: usize,
	buffered_errno: i32,
	direct_errno: i32,
}
impl Sectors<'_> {
	fn read(&mut self, out: &mut [u8], pos: usize, errno: i32) -> io::Result<usize> {
		self.reads += 1;
		if self.bad.start < pos + out.len() && pos < self.bad.end {
			return Err(io::Error::from_raw_os_error(errno));
		}
		out.copy_from_slice(&self.bytes[pos..pos + out.len()]);
		Ok(out.len())
	}
}
impl PositionalRead for Sectors<'_> {
	fn read_at(&mut self, out: &mut [u8], offset: usize) -> io::Result<usize> {
		self.read(out, offset, self.buffered_errno)
	}
	fn sector_size(&mut self) -> io::Result<Option<usize>> {
		Ok(self.direct)
	}
	fn read_sector(&mut self, out: &mut [u8], offset: usize) -> io::Result<usize> {
		self.read(out, offset, self.direct_errno)
	}
}
#[test]
fn positional_reads_keep_holes_separate_and_preserve_other_errors() {
	for file in samples() {
		let mut r = Sectors {
			bytes: &file,
			bad: file.len()..file.len(),
			direct: Some(512),
			reads: 0,
			buffered_errno: 5,
			direct_errno: 5,
		};
		let healthy = repair::read_file(&mut r, file.len()).unwrap();
		assert!(healthy.unreadable.is_empty() && healthy.bytes == file && r.reads == 1);
		r.bad = 512..16896;
		// The buffered read can collapse a medium or integrity error into EIO.
		// Direct I/O can return the original ENODATA (61) or EILSEQ (84).
		for (buffered, direct) in [(5, 5), (5, 61), (5, 84), (61, 61), (84, 84)] {
			r.buffered_errno = buffered;
			r.direct_errno = direct;
			let got = repair::read_file(&mut r, file.len()).unwrap();
			assert_eq!(got.unreadable, [r.bad.clone()]);
			assert_exact(&file, &got.bytes, &got.unreadable);
		}
		r.buffered_errno = 5;
		r.direct_errno = 13;
		assert_eq!(
			repair::read_file(&mut r, file.len())
				.unwrap_err()
				.raw_os_error(),
			Some(13)
		);
		for (sector, errno) in [(None, 5), (Some(512), 22), (Some(512), 95)] {
			r.direct = sector;
			r.direct_errno = errno;
			let got = repair::read_file(&mut r, file.len()).unwrap();
			assert_eq!(got.unreadable, vec![0..20480]);
			assert!(repair::decode(&got.bytes, &got.unreadable).is_err());
		}
		r.bad = 4096..8192;
		let got = repair::read_file(&mut r, file.len()).unwrap();
		assert_eq!(got.unreadable, [r.bad.clone()]);
		assert_exact(&file, &got.bytes, &got.unreadable);
		r.buffered_errno = 13;
		assert_eq!(
			repair::read_file(&mut r, file.len())
				.unwrap_err()
				.raw_os_error(),
			Some(13)
		);
		assert!(repair::read_file(&mut r, MAX_FILE_BYTES + 1).is_err());
	}
}

#[test]
fn independent_faults_beyond_the_budget_refuse_cleanly() {
	for file in samples() {
		let p = file.len() / 12;
		for shards in [[1, 2, 3, 4, 5], [0, 2, 5, 7, 11]] {
			let mut changed = file.clone();
			for i in shards {
				for (j, b) in changed[i * p + 40..(i + 1) * p].iter_mut().enumerate() {
					*b ^= ((i * 71 + (j + 3) * (i + 13)) % 251 + 1) as u8;
				}
			}
			assert!(repair::decode(&changed, &[]).is_err());
		}
	}
}

#[test]
fn surviving_checksums_distinguish_one_stale_parity_shard_from_conflicting_saves() {
	for file in samples() {
		let p = file.len() / 12;
		let mut envelope = repair::decode(&file, &[]).unwrap();
		envelope[0] ^= 1;
		let other = encode_shards(&envelope);
		let read = |shards: &[usize], holes: Vec<Range<usize>>| {
			let mut bytes = file.clone();
			for &i in shards {
				let part = i * p + 8..(i + 1) * p;
				bytes[part.clone()].copy_from_slice(&other[part]);
			}
			for h in &holes {
				bytes[h.clone()].fill(0);
			}
			let envelope = repair::decode(&bytes, &holes).unwrap();
			ReadCopy {
				bytes,
				unreadable: holes,
			}
			.canonical(&envelope)
		};
		assert!(matches!(read(&[], vec![]), Canonical::Healthy));
		for i in 8..12 {
			assert!(matches!(read(&[i], vec![]), Canonical::Repaired(bytes) if bytes == file));
		}
		assert!(matches!(read(&[0], vec![]), Canonical::Conflicting));
		assert!(matches!(read(&[8, 11], vec![]), Canonical::Conflicting));
		let hole = 9 * p + 40..9 * p + 552;
		assert!(matches!(
			read(&[8], std::iter::once(hole).collect()),
			Canonical::Conflicting
		));
	}
}
