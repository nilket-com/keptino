//! Local vault repair. The caller owns the descriptor and supplies positional
//! reads. An unreadable range is evidence distinct from a run of zero bytes.
use crate::{
	erasure::ReedSolomon,
	format::{
		DATA_SHARDS as DATA, FormatError, MAX_FILE_BYTES, MIN_SHARD_SIZE, SHARD_HEADER as HEADER,
		TOTAL_SHARDS as N, encode_shards,
	},
};
use std::{io, ops::Range, sync::LazyLock};

const BLOCK: usize = 4096;
static CODE: LazyLock<ReedSolomon> = LazyLock::new(|| ReedSolomon::new(DATA, N - DATA).unwrap());

pub trait PositionalRead {
	fn read_at(&mut self, buf: &mut [u8], offset: usize) -> io::Result<usize>;
	/// None when the filesystem cannot supply direct sector reads.
	fn sector_size(&mut self) -> io::Result<Option<usize>>;
	fn read_sector(&mut self, buf: &mut [u8], offset: usize) -> io::Result<usize>;
}

#[derive(Debug)]
pub struct ReadCopy {
	pub bytes: Vec<u8>,
	pub unreadable: Vec<Range<usize>>,
}

fn read_exact_at(
	mut out: &mut [u8],
	mut offset: usize,
	mut read: impl FnMut(&mut [u8], usize) -> io::Result<usize>,
) -> io::Result<()> {
	while !out.is_empty() {
		match read(out, offset) {
			Ok(n) if n > 0 && n <= out.len() => {
				out = &mut out[n..];
				offset += n;
			}
			Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
			Err(e) => return Err(e),
			_ => return Err(io::ErrorKind::UnexpectedEof.into()),
		}
	}
	Ok(())
}

fn io_fault(e: &io::Error) -> bool {
	// Linux and Android buffered reads commonly return EIO. Direct reads can
	// preserve the medium error (ENODATA) or integrity error (EILSEQ).
	const EIO: i32 = 5;
	const ENODATA: i32 = 61;
	const EILSEQ: i32 = 84;
	matches!(e.raw_os_error(), Some(EIO | ENODATA | EILSEQ))
}

pub fn read_file(reader: &mut impl PositionalRead, size: usize) -> io::Result<ReadCopy> {
	if size > MAX_FILE_BYTES {
		return Err(io::Error::new(
			io::ErrorKind::InvalidData,
			FormatError::TooLarge,
		));
	}
	let mut bytes = vec![0; size];
	let mut unreadable: Vec<Range<usize>> = Vec::new();
	match read_exact_at(&mut bytes, 0, |b, o| reader.read_at(b, o)) {
		Ok(()) => return Ok(ReadCopy { bytes, unreadable }),
		Err(e) if io_fault(&e) => (),
		Err(e) => return Err(e),
	}
	let sector = reader
		.sector_size()?
		.filter(|s| s.is_power_of_two() && *s <= BLOCK);
	for (i, block) in bytes.chunks_mut(BLOCK).enumerate() {
		let start = i * BLOCK;
		match read_exact_at(block, start, |b, o| reader.read_at(b, o)) {
			Ok(()) => continue,
			Err(e) if io_fault(&e) => (),
			Err(e) => return Err(e),
		}
		let mut holes = Vec::new();
		if let Some(sector) = sector {
			for (j, out) in block.chunks_mut(sector).enumerate() {
				let offset = start + j * sector;
				match reader.read_sector(out, offset) {
					Ok(n) if n == out.len() => continue,
					Err(e) if io_fault(&e) => {
						out.fill(0);
						holes.push(offset..offset + out.len());
					}
					Err(e) if matches!(e.raw_os_error(), Some(22 | 95)) => {
						block.fill(0);
						holes.clear();
						holes.push(start..start + block.len());
						break;
					}
					Err(e) => return Err(e),
					Ok(_) => return Err(io::ErrorKind::UnexpectedEof.into()),
				}
			}
		} else {
			block.fill(0);
			holes.push(start..start + block.len());
		}
		for hole in holes {
			if let Some(last) = unreadable.last_mut()
				&& last.end == hole.start
			{
				last.end = hole.end;
			} else {
				unreadable.push(hole);
			}
		}
	}
	Ok(ReadCopy { bytes, unreadable })
}

pub enum Canonical {
	Healthy,
	Repaired(Vec<u8>),
	/// Surviving shard payloads disagree with the decoded copy.
	Conflicting,
}

impl ReadCopy {
	pub fn canonical(&self, envelope: &[u8]) -> Canonical {
		let encoded = encode_shards(envelope);
		if self.unreadable.is_empty() && encoded == self.bytes {
			return Canonical::Healthy;
		}
		if encoded.len() != self.bytes.len() {
			return Canonical::Conflicting;
		}
		let pitch = encoded.len() / N;
		let mut matched = 0;
		let mut differing = 0u16;
		for (i, (raw, canonical)) in self
			.bytes
			.chunks_exact(pitch)
			.zip(encoded.chunks_exact(pitch))
			.enumerate()
		{
			if overlaps(&self.unreadable, i * pitch..(i + 1) * pitch)
				|| blake3::hash(&raw[HEADER..]).as_bytes() != &raw[8..HEADER]
			{
				continue;
			}
			matched += 1;
			if raw[HEADER..] != canonical[HEADER..] {
				differing |= 1 << i;
			}
		}
		if differing == 0
			|| (matched == N
				&& differing.count_ones() == 1
				&& differing.trailing_zeros() >= DATA as u32)
		{
			Canonical::Repaired(encoded)
		} else {
			Canonical::Conflicting
		}
	}
}

struct Layout<'a> {
	pitch: usize,
	chunks: [&'a [u8]; N],
	holes: &'a [Range<usize>],
	good: u16,
	failed: u16,
}

fn overlaps(ranges: &[Range<usize>], region: Range<usize>) -> bool {
	let i = ranges.partition_point(|r| r.end <= region.start);
	ranges.get(i).is_some_and(|r| r.start < region.end)
}

impl<'a> Layout<'a> {
	fn new(bytes: &'a [u8], holes: &'a [Range<usize>]) -> Result<Self, FormatError> {
		if bytes.len() > MAX_FILE_BYTES {
			return Err(FormatError::TooLarge);
		}
		let pitch = bytes.len() / N;
		if pitch < MIN_SHARD_SIZE + HEADER || !bytes.len().is_multiple_of(N) {
			return Err(FormatError::Damaged);
		}
		let mut end = 0;
		for r in holes {
			if r.start < end || r.start >= r.end || r.end > bytes.len() {
				return Err(FormatError::Damaged);
			}
			end = r.end;
		}
		let chunks: [&[u8]; N] = std::array::from_fn(|i| &bytes[i * pitch..(i + 1) * pitch]);
		let mut good = 0;
		let mut failed = 0;
		for (i, chunk) in chunks.iter().enumerate() {
			if !overlaps(holes, i * pitch..(i + 1) * pitch) {
				if blake3::hash(&chunk[HEADER..]).as_bytes() == &chunk[8..HEADER] {
					good |= 1 << i;
				} else {
					failed |= 1 << i;
				}
			}
		}
		Ok(Self {
			pitch,
			chunks,
			holes,
			good,
			failed,
		})
	}
	fn payload(&self, i: usize) -> &[u8] {
		&self.chunks[i][HEADER..]
	}
	fn width(&self) -> usize {
		self.pitch - HEADER
	}

	/// Consecutive columns with the same missing shards can share a matrix
	/// inversion. A sector crossing a header makes two separate cuts.
	fn bands(&self, holes: &[Range<usize>]) -> Vec<(Range<usize>, u16)> {
		let mut edges = vec![(0, 0u16), (self.width(), 0)];
		for r in holes {
			for i in r.start / self.pitch..=(r.end - 1) / self.pitch {
				let base = i * self.pitch + HEADER;
				let lo = r.start.saturating_sub(base);
				let hi = r.end.saturating_sub(base).min(self.width());
				if lo < hi {
					edges.push((lo, 1 << i));
					edges.push((hi, 1 << i));
				}
			}
		}
		edges.sort_unstable();
		let mut result = Vec::new();
		let mut prior = 0;
		let mut mask = 0;
		for (at, toggle) in edges {
			if at > prior {
				result.push((prior..at, mask));
			}
			mask ^= toggle;
			prior = at;
		}
		result
	}

	fn rebuild(&self, band: Range<usize>, missing: u16) -> Option<Vec<Vec<u8>>> {
		if missing.count_ones() > 4 {
			return None;
		}
		let bit = |i: &usize| 1u16 << *i;
		let preferred = (0..N).filter(|i| self.good & bit(i) != 0);
		let remaining = (0..N).filter(|i| self.good & bit(i) == 0);
		let mut shards = vec![None; N];
		for i in preferred
			.chain(remaining)
			.filter(|i| missing & bit(i) == 0)
			.take(DATA)
		{
			shards[i] = Some(self.payload(i)[band.clone()].to_vec());
		}
		CODE.reconstruct_data(&mut shards).ok()?;
		let mut shards: Vec<_> = shards
			.into_iter()
			.map(|s| s.unwrap_or_else(|| vec![0; band.len()]))
			.collect();
		CODE.encode(&mut shards).ok()?;
		Some(shards)
	}

	fn assemble(&self, holes: &[Range<usize>], excluded: u16) -> Option<Vec<Vec<u8>>> {
		let mut payloads: Vec<Vec<u8>> = (0..N).map(|_| Vec::with_capacity(self.width())).collect();
		for (band, missing) in self.bands(holes) {
			let rebuilt = self.rebuild(band, missing | excluded)?;
			for (out, part) in payloads.iter_mut().zip(rebuilt) {
				out.extend(part);
			}
		}
		Some(payloads)
	}

	fn matching(
		&self,
		payloads: &[impl AsRef<[u8]>],
		holes: &[Range<usize>],
		excluded: u16,
	) -> u16 {
		let mut votes = 0;
		for (i, payload) in payloads.iter().enumerate() {
			if excluded & (1 << i) == 0
				&& !overlaps(holes, i * self.pitch..i * self.pitch + HEADER)
				&& blake3::hash(payload.as_ref()).as_bytes() == &self.chunks[i][8..HEADER]
			{
				votes |= 1 << i;
			}
		}
		votes
	}

	fn finish(&self, payloads: &[impl AsRef<[u8]>], votes: u16) -> Option<Vec<u8>> {
		let mut lengths: Vec<_> = (0..N)
			.filter(|i| votes & (1 << i) != 0)
			.map(|i| u64::from_le_bytes(self.chunks[i][..8].try_into().unwrap()))
			.collect();
		lengths.sort_unstable();
		let (&first, _) = lengths.split_first()?;
		let mut winner = first;
		let mut count = 0;
		let mut tied = false;
		for group in lengths.chunk_by(|a, b| a == b) {
			if group.len() > count {
				count = group.len();
				winner = group[0];
				tied = false;
			} else if group.len() == count {
				tied = true;
			}
		}
		if tied || winner > (DATA * self.width()) as u64 {
			return None;
		}
		let mut envelope = Vec::with_capacity(winner as usize);
		for shard in &payloads[..DATA] {
			let part = shard.as_ref();
			let take = (winner as usize - envelope.len()).min(part.len());
			envelope.extend_from_slice(&part[..take]);
		}
		Some(envelope)
	}

	fn recover(&self) -> Option<Vec<u8>> {
		let mut excluded = self.failed;
		loop {
			let payloads = self.assemble(self.holes, excluded)?;
			let votes = self.matching(&payloads, self.holes, excluded);
			let mut retry = 0;
			for i in 0..N {
				if (self.good | excluded | votes) & (1 << i) == 0
					&& !overlaps(self.holes, i * self.pitch..i * self.pitch + HEADER)
				{
					retry |= 1 << i;
				}
			}
			if retry == 0 {
				return self.finish(&payloads, votes);
			}
			excluded |= retry;
		}
	}
}

pub fn decode(bytes: &[u8], holes: &[Range<usize>]) -> Result<Vec<u8>, FormatError> {
	let layout = Layout::new(bytes, holes)?;
	layout.recover().ok_or(FormatError::Damaged)
}
