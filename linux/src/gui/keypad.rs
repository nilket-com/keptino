//! The randomized keypad (ADR 0053): a pointer-driven panel whose keys are
//! shuffled on open, on a layer change and on request. A press reaches the
//! update as a key position, never a character; the bytes collect in a
//! wiping buffer that typing never reallocates.

use crate::gui::colors;
use crate::gui::messages::Message;
use iced::widget::canvas::{self, Frame, Geometry, Path, Stroke};
use iced::{Font, Point, Rectangle, Renderer, Size, Theme, alignment, mouse};
use zeroize::Zeroizing;

/// Which field the keypad fills.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
	UnlockPassword,
	UnlockPin,
	CreatePassword,
	CreateConfirm,
	KeysPassword,
	KeysConfirm,
	KeysNewPassword,
	KeysNewConfirm,
	KeysPin,
	EntryPassword,
	EntryPin,
	/// The first letters of the next recovery word (ADR 0055).
	WordPrefix,
}

impl Target {
	pub fn label(self) -> &'static str {
		match self {
			Self::UnlockPassword | Self::CreatePassword | Self::KeysPassword => "Master password",
			Self::CreateConfirm | Self::KeysConfirm => "Master password again",
			Self::KeysNewPassword => "New master password",
			Self::KeysNewConfirm => "New master password again",
			Self::UnlockPin | Self::KeysPin => "Security key PIN",
			Self::EntryPassword => "Entry password",
			Self::EntryPin => "Entry PIN",
			Self::WordPrefix => "Next word",
		}
	}

	/// The update message a text input would send for this field.
	pub fn message(self, value: Zeroizing<String>) -> Message {
		match self {
			Self::UnlockPassword | Self::CreatePassword => Message::DbPasswordChanged(value),
			Self::CreateConfirm => Message::DbPasswordConfirmChanged(value),
			Self::UnlockPin => Message::DbPinChanged(value),
			Self::KeysPassword => Message::KeysPasswordInput(value),
			Self::KeysConfirm => Message::KeysConfirmInput(value),
			Self::KeysNewPassword => Message::KeysNewPasswordInput(value),
			Self::KeysNewConfirm => Message::KeysNewConfirmInput(value),
			Self::KeysPin => Message::KeysPinInput(value),
			Self::EntryPassword => Message::PasswordEntryPasswordInput(value),
			Self::EntryPin => Message::PasswordEntryPinInput(value),
			Self::WordPrefix => Message::WordPickerInput(value),
		}
	}
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Layer {
	Lower,
	Upper,
	Symbols,
	Digits,
	/// `a-z` alone, for recovery words; no other layer is offered with it.
	Letters,
}

const LOWER: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
const UPPER: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
/// The 32 ASCII symbols and space, which is a shuffled key like the rest.
const SYMBOLS: &[u8] = b" !\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~";
const DIGITS: &[u8] = b"0123456789";
const LETTERS: &[u8] = b"abcdefghijklmnopqrstuvwxyz";

impl Layer {
	/// The layers as ADR 0052 has them on Android, in its order.
	pub const ALL: [Layer; 4] = [Layer::Lower, Layer::Upper, Layer::Symbols, Layer::Digits];

	pub fn keys(self) -> &'static [u8] {
		match self {
			Self::Lower => LOWER,
			Self::Upper => UPPER,
			Self::Symbols => SYMBOLS,
			Self::Digits => DIGITS,
			Self::Letters => LETTERS,
		}
	}

	/// Nine keys a row, or five for the digits so they end in a full row.
	pub fn columns(self) -> usize {
		match self {
			Self::Digits => 5,
			_ => 9,
		}
	}

	pub fn label(self) -> &'static str {
		match self {
			Self::Lower => "abc",
			Self::Upper => "ABC",
			Self::Symbols => "#+=",
			Self::Digits => "123",
			Self::Letters => "a-z",
		}
	}
}

/// Room for a long password before the buffer has to grow.
const RESERVE: usize = 256;

pub struct Keypad {
	pub target: Target,
	pub layer: Layer,
	layout: Vec<u8>,
	buffer: Zeroizing<Vec<u8>>,
}

impl Keypad {
	/// A PIN opens on the digits, a recovery word on the letters alone,
	/// anything else on the lowercase letters.
	pub fn open(target: Target) -> Self {
		let layer = match target {
			Target::UnlockPin | Target::KeysPin | Target::EntryPin => Layer::Digits,
			Target::WordPrefix => Layer::Letters,
			_ => Layer::Lower,
		};
		let mut keypad = Self {
			target,
			layer,
			layout: Vec::new(),
			buffer: Zeroizing::new(Vec::with_capacity(RESERVE)),
		};
		keypad.set_layer(layer);
		keypad
	}

	pub fn layout(&self) -> &[u8] {
		&self.layout
	}

	/// How many characters are entered; the only feedback a press gives.
	pub fn len(&self) -> usize {
		self.buffer.len()
	}

	pub fn set_layer(&mut self, layer: Layer) {
		// A recovery word is letters only; no other layer is offered.
		let layer = if self.target == Target::WordPrefix {
			Layer::Letters
		} else {
			layer
		};
		self.layer = layer;
		self.layout = layer.keys().to_vec();
		self.shuffle();
	}

	pub fn shuffle(&mut self) {
		shuffle_with(&mut self.layout, random_below);
	}

	/// The key at `position` of the current layout; a position off the
	/// layout does nothing.
	pub fn press(&mut self, position: u8) {
		if let Some(&byte) = self.layout.get(usize::from(position)) {
			self.push(byte);
		}
	}

	fn push(&mut self, byte: u8) {
		if self.buffer.len() == self.buffer.capacity() {
			// Grow into a new wiping buffer; the old one is wiped on drop.
			let mut grown = Zeroizing::new(Vec::with_capacity(self.buffer.capacity() * 2));
			grown.extend_from_slice(&self.buffer);
			self.buffer = grown;
		}
		self.buffer.push(byte);
	}

	/// Removes the last character, zeroing its byte first.
	pub fn backspace(&mut self) {
		if let Some(last) = self.buffer.last_mut() {
			*last = 0;
			let len = self.buffer.len();
			self.buffer.truncate(len - 1);
		}
	}

	pub fn clear(&mut self) {
		for byte in self.buffer.iter_mut() {
			*byte = 0;
		}
		self.buffer.clear();
	}

	/// The entered text, moved out without a copy. Every byte is printable
	/// ASCII, so it is valid UTF-8.
	pub fn finish(mut self) -> Zeroizing<String> {
		let bytes = std::mem::take(&mut *self.buffer);
		Zeroizing::new(String::from_utf8(bytes).expect("keypad bytes are ASCII"))
	}
}

/// Fisher-Yates over `keys`, with `below(n)` a uniform draw from `0..n`.
fn shuffle_with(keys: &mut [u8], mut below: impl FnMut(u32) -> u32) {
	for i in (1..keys.len()).rev() {
		let j = below(i as u32 + 1) as usize;
		keys.swap(i, j);
	}
}

/// A uniform draw from `0..n` from the OS random source, rejecting the
/// values that would bias it.
fn random_below(n: u32) -> u32 {
	let limit = u32::MAX - (u32::MAX % n);
	loop {
		let mut bytes = [0u8; 4];
		getrandom::fill(&mut bytes).expect("OS random source unavailable");
		let value = u32::from_le_bytes(bytes);
		if value < limit {
			return value % n;
		}
	}
}

const KEY: Size = Size::new(52.0, 44.0);
const GAP: f32 = 6.0;

/// The canvas size of `keys` keys, `columns` a row.
pub fn grid_size(keys: usize, columns: usize) -> Size {
	let rows = keys.div_ceil(columns);
	Size::new(
		columns as f32 * KEY.width + (columns - 1) as f32 * GAP,
		rows as f32 * KEY.height + rows.saturating_sub(1) as f32 * GAP,
	)
}

/// The key under a point of the grid, if the point is on a key and not in
/// a gap.
fn key_at(point: Point, keys: usize, columns: usize) -> Option<usize> {
	let pitch_x = KEY.width + GAP;
	let pitch_y = KEY.height + GAP;
	if point.x < 0.0 || point.y < 0.0 {
		return None;
	}
	let (column, row) = ((point.x / pitch_x) as usize, (point.y / pitch_y) as usize);
	let on_key = point.x - column as f32 * pitch_x < KEY.width
		&& point.y - row as f32 * pitch_y < KEY.height;
	let index = row * columns + column;
	(on_key && column < columns && index < keys).then_some(index)
}

/// The shuffled keys on a canvas. Every key is drawn alike, whatever the
/// pointer does; a left press on a key publishes its position.
pub struct Grid<'a> {
	pub layout: &'a [u8],
	pub columns: usize,
}

impl canvas::Program<Message> for Grid<'_> {
	type State = ();

	fn update(
		&self,
		_state: &mut (),
		event: &canvas::Event,
		bounds: Rectangle,
		cursor: mouse::Cursor,
	) -> Option<canvas::Action<Message>> {
		let canvas::Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left)) = event else {
			return None;
		};
		let point = cursor.position_in(bounds)?;
		let index = key_at(point, self.layout.len(), self.columns)?;
		Some(canvas::Action::publish(Message::KeypadPress(index as u8)).and_capture())
	}

	fn draw(
		&self,
		_state: &(),
		renderer: &Renderer,
		_theme: &Theme,
		bounds: Rectangle,
		_cursor: mouse::Cursor,
	) -> Vec<Geometry> {
		let mut frame = Frame::new(renderer, bounds.size());
		for (index, &byte) in self.layout.iter().enumerate() {
			let (row, column) = (index / self.columns, index % self.columns);
			let origin = Point::new(
				column as f32 * (KEY.width + GAP),
				row as f32 * (KEY.height + GAP),
			);
			let key = Path::rounded_rectangle(origin, KEY, 8.0.into());
			frame.fill(&key, colors::FIELD);
			frame.stroke(
				&key,
				Stroke::default().with_color(colors::COBALT).with_width(1.0),
			);
			frame.fill_text(canvas::Text {
				// Space is a key like the others, drawn as the open box.
				content: if byte == b' ' {
					"\u{2423}".to_owned()
				} else {
					char::from(byte).to_string()
				},
				position: Point::new(origin.x + KEY.width / 2.0, origin.y + KEY.height / 2.0),
				color: colors::TEXT,
				size: 20.0.into(),
				font: Font::MONOSPACE,
				align_x: iced::widget::text::Alignment::Center,
				align_y: alignment::Vertical::Center,
				..canvas::Text::default()
			});
		}
		vec![frame.into_geometry()]
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn every_layer_covers_its_characters_once_and_all_printable_ascii_together() {
		let mut all: Vec<u8> = Vec::new();
		for layer in Layer::ALL {
			let mut keys = layer.keys().to_vec();
			keys.sort();
			let len = keys.len();
			keys.dedup();
			assert_eq!(keys.len(), len, "{layer:?} has a repeat");
			all.extend(keys);
		}
		all.sort();
		all.dedup();
		let printable: Vec<u8> = (0x20..=0x7e).collect();
		assert_eq!(all, printable);
	}

	#[test]
	fn a_shuffle_is_a_permutation_and_every_key_reaches_every_place() {
		let mut keypad = Keypad::open(Target::UnlockPassword);
		let mut seen = vec![[false; 36]; 36];
		for _ in 0..4000 {
			keypad.shuffle();
			let mut sorted = keypad.layout().to_vec();
			sorted.sort();
			let mut expected = LOWER.to_vec();
			expected.sort();
			assert_eq!(sorted, expected);
			for (place, &byte) in keypad.layout().iter().enumerate() {
				let key = LOWER.iter().position(|&b| b == byte).unwrap();
				seen[key][place] = true;
			}
		}
		assert!(seen.iter().all(|places| places.iter().all(|&s| s)));
		// The draw is uniform over its range and never reaches it.
		for n in [1, 2, 3, 36, 1000] {
			assert!((0..200).all(|_| random_below(n) < n));
		}
	}

	#[test]
	fn presses_edit_the_buffer_and_done_moves_it_out() {
		let mut keypad = Keypad::open(Target::UnlockPassword);
		keypad.layout = b"ab c".to_vec();
		keypad.press(0);
		keypad.press(3);
		keypad.press(2);
		keypad.press(1);
		keypad.press(99);
		assert_eq!(keypad.len(), 4);
		keypad.backspace();
		assert_eq!(keypad.len(), 3);
		// The removed byte is zeroed where it was, now past the end.
		let spare = keypad.buffer.spare_capacity_mut();
		// SAFETY: backspace wrote a zero to this byte before truncating, so
		// it is initialized.
		assert_eq!(unsafe { spare[0].assume_init() }, 0);
		assert_eq!(keypad.finish().as_str(), "ac ");
		let mut keypad = Keypad::open(Target::UnlockPassword);
		keypad.layout = b"x".to_vec();
		keypad.press(0);
		keypad.clear();
		assert_eq!(keypad.len(), 0);
		assert_eq!(keypad.finish().as_str(), "");
	}

	#[test]
	fn growing_past_the_reservation_keeps_every_byte() {
		let mut keypad = Keypad::open(Target::EntryPassword);
		keypad.layout = b"z".to_vec();
		for _ in 0..RESERVE * 2 + 3 {
			keypad.press(0);
		}
		assert_eq!(keypad.len(), RESERVE * 2 + 3);
		assert!(keypad.finish().bytes().all(|b| b == b'z'));
	}

	#[test]
	fn a_press_lands_on_the_key_under_it_and_not_in_a_gap() {
		assert_eq!(key_at(Point::new(1.0, 1.0), 36, 9), Some(0));
		assert_eq!(
			key_at(Point::new(KEY.width + GAP + 1.0, 1.0), 36, 9),
			Some(1)
		);
		assert_eq!(key_at(Point::new(KEY.width + 1.0, 1.0), 36, 9), None, "gap");
		assert_eq!(
			key_at(Point::new(1.0, KEY.height + GAP + 1.0), 36, 9),
			Some(9)
		);
		assert_eq!(
			key_at(Point::new(1.0, 3.0 * (KEY.height + GAP) + 1.0), 33, 9),
			Some(27)
		);
		assert_eq!(
			key_at(
				Point::new(
					8.0 * (KEY.width + GAP) + 1.0,
					3.0 * (KEY.height + GAP) + 1.0
				),
				33,
				9
			),
			None,
			"past the last key"
		);
		assert_eq!(key_at(Point::new(-1.0, 1.0), 36, 9), None);
		assert_eq!(
			grid_size(36, 9),
			Size::new(9.0 * 52.0 + 8.0 * 6.0, 4.0 * 44.0 + 3.0 * 6.0)
		);
		// The digits: two full rows of five.
		assert_eq!(
			key_at(Point::new(1.0, KEY.height + GAP + 1.0), 10, 5),
			Some(5)
		);
		assert_eq!(
			key_at(Point::new(5.0 * (KEY.width + GAP) + 1.0, 1.0), 10, 5),
			None
		);
		assert_eq!(
			grid_size(10, 5),
			Size::new(5.0 * 52.0 + 4.0 * 6.0, 2.0 * 44.0 + 6.0)
		);
	}

	#[test]
	fn a_recovery_word_keypad_offers_the_letters_alone() {
		let mut keypad = Keypad::open(Target::WordPrefix);
		assert_eq!(keypad.layer, Layer::Letters);
		let mut keys = keypad.layout().to_vec();
		keys.sort();
		assert_eq!(keys, LETTERS);
		keypad.set_layer(Layer::Symbols);
		assert_eq!(keypad.layer, Layer::Letters, "no other layer");
		assert!(matches!(
			Target::WordPrefix.message(Zeroizing::new("acti".into())),
			Message::WordPickerInput(_)
		));
	}

	#[test]
	fn a_pin_opens_on_the_digits_and_a_password_on_the_letters() {
		for target in [Target::UnlockPin, Target::KeysPin, Target::EntryPin] {
			let keypad = Keypad::open(target);
			assert_eq!(keypad.layer, Layer::Digits);
			let mut keys = keypad.layout().to_vec();
			keys.sort();
			assert_eq!(keys, DIGITS);
		}
		for target in [
			Target::UnlockPassword,
			Target::CreateConfirm,
			Target::EntryPassword,
		] {
			assert_eq!(Keypad::open(target).layer, Layer::Lower);
		}
	}

	#[test]
	fn done_for_each_target_is_the_text_input_message() {
		let value = || Zeroizing::new("pw".to_string());
		assert!(matches!(
			Target::UnlockPassword.message(value()),
			Message::DbPasswordChanged(_)
		));
		assert!(matches!(
			Target::CreatePassword.message(value()),
			Message::DbPasswordChanged(_)
		));
		assert!(matches!(
			Target::CreateConfirm.message(value()),
			Message::DbPasswordConfirmChanged(_)
		));
		assert!(matches!(
			Target::UnlockPin.message(value()),
			Message::DbPinChanged(_)
		));
		assert!(matches!(
			Target::KeysPassword.message(value()),
			Message::KeysPasswordInput(_)
		));
		assert!(matches!(
			Target::KeysConfirm.message(value()),
			Message::KeysConfirmInput(_)
		));
		assert!(matches!(
			Target::KeysPin.message(value()),
			Message::KeysPinInput(_)
		));
		assert!(matches!(
			Target::EntryPassword.message(value()),
			Message::PasswordEntryPasswordInput(_)
		));
		assert!(matches!(
			Target::EntryPin.message(value()),
			Message::PasswordEntryPinInput(_)
		));
	}
}
