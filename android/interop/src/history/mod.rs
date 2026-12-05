//! Match events by the complete stamp, including its counter and writer id.
use libkeptino::format::{FieldAtlas, TAG_PASSWORD, deserialize_records, field};

pub fn log_stamps(plaintext: &[u8]) -> Vec<String> {
	for (tag, record) in deserialize_records(plaintext).unwrap() {
		if tag != TAG_PASSWORD {
			continue;
		}
		let fields = FieldAtlas::deserialize(record).unwrap();
		if fields.get_str(field::KIND) != Some("merge") {
			continue;
		}
		let mut bytes = fields.get(35).expect("fixture change log");
		let mut stamps = Vec::new();
		// Log frames are stored newest first, as both readers display them.
		while let Some((&length, tail)) = bytes.split_first() {
			let (frame, remaining) = tail.split_at(length as usize);
			stamps.push(hex::encode(&frame[1..17]));
			bytes = remaining;
		}
		return stamps;
	}
	panic!("fixture has no merge record");
}
