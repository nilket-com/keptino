//! The items of a checklist as text (ADR 0075). A checklist entry keeps its
//! items in the note field, one per line: `[ ] Milk` is open and `[x] Eggs`
//! is checked. Every text reads as a checklist, so a note edited by a build
//! that knows nothing of checklists still opens: a line without a mark is an
//! open item, and an empty line is no item. What is written is always the
//! one form above. Nothing here does I/O; the heads pass the note in and
//! store what `render` returns.
//!
//! A checklist holds at most [`MAX_ITEMS`] items (ADR 0078). A note with
//! more reads as an oversized list: its first items, for showing, and no
//! edit. It is never written, so the note it came from stays as it is.

use std::fmt;
use zeroize::Zeroizing;

/// The most items a checklist holds. A list is drawn whole, and a note can
/// carry millions of lines, so the reader stops here.
pub const MAX_ITEMS: usize = 5000;

const OPEN: &str = "[ ]";
const CHECKED: &str = "[x]";
/// The marks a line may begin with, and whether each checks the item.
const MARKS: [(&str, bool); 3] = [(OPEN, false), (CHECKED, true), ("[X]", true)];
/// A line ends at either; an item's text holds neither.
const LINE_BREAKS: [char; 2] = ['\n', '\r'];

/// One item. Its text is not empty, has no whitespace at either end and no
/// line break, and is wiped when dropped: it comes from a sealed field.
#[derive(Clone, PartialEq, Eq)]
pub struct Item {
	pub done: bool,
	pub text: Zeroizing<String>,
}

/// Whether the item is checked and how long its text is, never the text.
impl fmt::Debug for Item {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		f.debug_struct("Item")
			.field("done", &self.done)
			.field("len", &self.text.len())
			.finish()
	}
}

impl Item {
	fn new(done: bool, text: &str) -> Option<Self> {
		let text = text.trim();
		(!text.is_empty()).then(|| Self {
			done,
			text: Zeroizing::new(text.to_owned()),
		})
	}

	/// The mark and text of the item a line holds, if any, borrowed from
	/// the line. A mark counts only when it stands alone or whitespace
	/// follows it, so `[x]ray` is an open item.
	fn read(line: &str) -> Option<(bool, &str)> {
		let line = line.trim();
		for (mark, done) in MARKS {
			if let Some(rest) = line.strip_prefix(mark)
				&& (rest.is_empty() || rest.starts_with(char::is_whitespace))
			{
				let text = rest.trim();
				return (!text.is_empty()).then_some((done, text));
			}
		}
		(!line.is_empty()).then_some((false, line))
	}
}

/// The items of one checklist, in order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Checklist {
	items: Vec<Item>,
	/// The text held more than `MAX_ITEMS` items. `items` are the first of
	/// them, and nothing changes or writes this list.
	oversized: bool,
}

impl Checklist {
	/// Reads any text as a checklist. Nothing is refused. Text with more
	/// than `MAX_ITEMS` items reads as an oversized list of the first
	/// `MAX_ITEMS`; the reader stops there, so no longer list is ever built.
	pub fn parse(text: &str) -> Self {
		let mut lines = text.split(LINE_BREAKS).filter_map(Item::read);
		let items = lines
			.by_ref()
			.take(MAX_ITEMS)
			.filter_map(|(done, text)| Item::new(done, text))
			.collect();
		// One item more makes the list oversized. It is only looked at,
		// never copied: it may be nearly the whole note.
		let oversized = lines.next().is_some();
		Self { items, oversized }
	}

	/// Whether the text this was read from holds more items than are here.
	/// Such a list is read-only: every edit refuses, and
	/// `PasswordEntry::set_checklist` does not store it.
	pub fn is_oversized(&self) -> bool {
		self.oversized
	}

	/// How many items `add` would append for `text`.
	pub fn count(text: &str) -> usize {
		text.split(LINE_BREAKS)
			.filter(|line| !line.trim().is_empty())
			.count()
	}

	/// Whether `add` would take `text`: the list is not oversized and all
	/// of the text's items fit.
	pub fn has_room_for(&self, text: &str) -> bool {
		!self.oversized
			&& text
				.split(LINE_BREAKS)
				.filter(|line| !line.trim().is_empty())
				.take(MAX_ITEMS + 1)
				.count()
				<= MAX_ITEMS - self.items.len()
	}

	/// The text to store: one marked line per item, no line after the last.
	/// Reading it back gives these items again. For an oversized list this
	/// is only the items shown; it is not what the list was read from, and
	/// is not to be stored.
	pub fn render(&self) -> Zeroizing<String> {
		// Sized once, so no shorter copy of the text is left behind.
		let size = self
			.items
			.iter()
			.map(|item| OPEN.len() + 1 + item.text.len() + 1)
			.sum();
		let mut text = Zeroizing::new(String::with_capacity(size));
		for (index, item) in self.items.iter().enumerate() {
			if index > 0 {
				text.push('\n');
			}
			text.push_str(if item.done { CHECKED } else { OPEN });
			text.push(' ');
			text.push_str(&item.text);
		}
		text
	}

	pub fn items(&self) -> &[Item] {
		&self.items
	}

	pub fn len(&self) -> usize {
		self.items.len()
	}

	pub fn is_empty(&self) -> bool {
		self.items.is_empty()
	}

	/// How many items are checked.
	pub fn checked(&self) -> usize {
		self.items.iter().filter(|item| item.done).count()
	}

	/// Checks an open item or opens a checked one; `false` when there is no
	/// item at `index`.
	pub fn toggle(&mut self, index: usize) -> bool {
		if self.oversized {
			return false;
		}
		match self.items.get_mut(index) {
			Some(item) => {
				item.done = !item.done;
				true
			}
			None => false,
		}
	}

	/// Appends open items, one for each line of `text` that is not blank,
	/// and says how many. The text is taken as it is: a leading `[x]` is
	/// part of the item, not a mark. All of the text's items are added or
	/// none: when they do not all fit under `MAX_ITEMS` nothing is added,
	/// so a paste is never cut short. `has_room_for` tells that apart from
	/// blank text.
	pub fn add(&mut self, text: &str) -> usize {
		if !self.has_room_for(text) {
			return 0;
		}
		let before = self.items.len();
		self.items.extend(
			text.split(LINE_BREAKS)
				.filter_map(|line| Item::new(false, line)),
		);
		self.items.len() - before
	}

	/// Replaces the text of the item at `index`, keeping its mark. Line
	/// breaks in `text` become spaces. `false`, with nothing changed, when
	/// there is no such item or the text is blank: an item is removed with
	/// `remove`, not by emptying it.
	pub fn set_text(&mut self, index: usize, text: &str) -> bool {
		if self.oversized {
			return false;
		}
		let Some(item) = self.items.get_mut(index) else {
			return false;
		};
		let mut joined = Zeroizing::new(String::with_capacity(text.len()));
		for line in text.split(LINE_BREAKS).map(str::trim) {
			if line.is_empty() {
				continue;
			}
			if !joined.is_empty() {
				joined.push(' ');
			}
			joined.push_str(line);
		}
		if joined.is_empty() {
			return false;
		}
		item.text = joined;
		true
	}

	/// Removes the item at `index`; `false` when there is none.
	pub fn remove(&mut self, index: usize) -> bool {
		if self.oversized || index >= self.items.len() {
			return false;
		}
		self.items.remove(index);
		true
	}

	/// Removes every checked item and says how many went.
	pub fn clear_checked(&mut self) -> usize {
		if self.oversized {
			return 0;
		}
		let before = self.items.len();
		self.items.retain(|item| !item.done);
		before - self.items.len()
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	fn items(list: &Checklist) -> Vec<(bool, &str)> {
		list.items()
			.iter()
			.map(|item| (item.done, item.text.as_str()))
			.collect()
	}

	#[test]
	fn marked_lines_read_as_open_and_checked_items() {
		let list = Checklist::parse("[ ] Milk\n[x] Eggs\n[X] Bread");
		assert_eq!(
			items(&list),
			[(false, "Milk"), (true, "Eggs"), (true, "Bread")]
		);
		assert_eq!((list.len(), list.checked()), (3, 2));
		assert_eq!(*list.render(), "[ ] Milk\n[x] Eggs\n[x] Bread");
		assert!(Checklist::parse("").is_empty());
		assert_eq!(*Checklist::default().render(), "");
	}

	#[test]
	fn any_text_reads_as_a_checklist() {
		// What a build without checklists could leave in the note: plain
		// lines, blank lines, stray spaces, other line endings, lone marks.
		let text =
			"Milk\r\n\r\n  [x]   Eggs  \n[ ]\n[x]\n\t\n[x]ray film\rtea [x]\n[]\n- [ ] soap\n";
		let list = Checklist::parse(text);
		assert_eq!(
			items(&list),
			[
				(false, "Milk"),
				(true, "Eggs"),
				(false, "[x]ray film"),
				(false, "tea [x]"),
				(false, "[]"),
				(false, "- [ ] soap"),
			]
		);
		// It is written in the one form, and that form reads as itself.
		let written = list.render();
		assert_eq!(
			*written,
			"[ ] Milk\n[x] Eggs\n[ ] [x]ray film\n[ ] tea [x]\n[ ] []\n[ ] - [ ] soap"
		);
		assert_eq!(Checklist::parse(&written), list);
		assert_eq!(*Checklist::parse(&written).render(), *written);
	}

	#[test]
	fn an_item_whose_text_looks_like_a_mark_survives() {
		let mut list = Checklist::default();
		assert_eq!(list.add("[x] not checked"), 1);
		assert_eq!(list.add("[ ]"), 1);
		assert_eq!(list.add("[x]"), 1);
		assert_eq!(
			items(&list),
			[(false, "[x] not checked"), (false, "[ ]"), (false, "[x]")]
		);
		assert!(list.toggle(2));
		let written = list.render();
		assert_eq!(*written, "[ ] [x] not checked\n[ ] [ ]\n[x] [x]");
		assert_eq!(Checklist::parse(&written), list);
	}

	#[test]
	fn items_are_added_ticked_edited_removed_and_cleared() {
		let mut list = Checklist::default();
		assert_eq!(list.add("  Milk  "), 1);
		// A pasted block adds one item a line; blank text adds nothing.
		assert_eq!(list.add("Eggs\n\nBread\r\nTea"), 3);
		assert_eq!(list.add(" \n\t"), 0);
		assert_eq!(
			items(&list),
			[
				(false, "Milk"),
				(false, "Eggs"),
				(false, "Bread"),
				(false, "Tea")
			]
		);

		assert!(list.toggle(1) && list.toggle(3));
		assert!(!list.toggle(4), "no such item");
		assert_eq!(list.checked(), 2);
		assert!(list.toggle(3), "a second tick opens it again");
		assert_eq!(list.checked(), 1);

		// An edit keeps the mark and its place, and stays one line.
		assert!(list.set_text(1, " Free-range\neggs \r\n x12 "));
		assert_eq!(items(&list)[1], (true, "Free-range eggs x12"));
		assert!(!list.set_text(1, " \n "), "an item is not emptied");
		assert!(!list.set_text(9, "x"));
		assert_eq!(items(&list)[1], (true, "Free-range eggs x12"));

		assert!(list.remove(0));
		assert!(!list.remove(3));
		assert_eq!(list.clear_checked(), 1);
		assert_eq!(list.clear_checked(), 0);
		assert_eq!(items(&list), [(false, "Bread"), (false, "Tea")]);
		assert_eq!(*list.render(), "[ ] Bread\n[ ] Tea");
	}

	/// Deterministic, so a failure reproduces from the test name alone.
	struct Draw(u64);

	impl Draw {
		fn below(&mut self, n: usize) -> usize {
			// xorshift64*
			self.0 ^= self.0 >> 12;
			self.0 ^= self.0 << 25;
			self.0 ^= self.0 >> 27;
			(self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) % n as u64) as usize
		}

		/// Text from the pieces that matter to the reader: marks, brackets,
		/// spaces of several kinds, line breaks and letters beyond ASCII.
		fn text(&mut self, pieces: usize) -> String {
			const PIECES: [&str; 16] = [
				"[ ]",
				"[x]",
				"[X]",
				"[",
				"]",
				" ",
				"\t",
				"\n",
				"\r",
				"\r\n",
				"x",
				"Milk",
				"é",
				"\u{a0}",
				"\u{2028}",
				"買い物",
			];
			(0..pieces)
				.map(|_| PIECES[self.below(PIECES.len())])
				.collect()
		}
	}

	#[test]
	fn what_is_written_reads_back_as_the_same_items() {
		let mut draw = Draw(0x0075_C0DE_C0DE_0075);
		for _ in 0..4000 {
			let pieces = draw.below(24);
			let text = draw.text(pieces);
			let mut list = Checklist::parse(&text);
			// Every edit keeps the list writable and readable as itself.
			for _ in 0..draw.below(6) {
				let index = draw.below(list.len() + 2);
				let pieces = draw.below(6);
				let edit = draw.text(pieces);
				match draw.below(5) {
					0 => {
						list.toggle(index);
					}
					1 => {
						list.add(&edit);
					}
					2 => {
						list.set_text(index, &edit);
					}
					3 => {
						list.remove(index);
					}
					_ => {
						list.clear_checked();
					}
				}
			}
			for item in list.items() {
				assert!(!item.text.is_empty(), "{text:?}");
				assert_eq!(item.text.trim(), item.text.as_str(), "{text:?}");
				assert!(!item.text.contains(LINE_BREAKS), "{text:?}");
			}
			let written = list.render();
			assert_eq!(Checklist::parse(&written), list, "{text:?}");
			assert_eq!(*Checklist::parse(&written).render(), *written);
		}
	}

	fn lines(count: usize) -> String {
		(0..count)
			.map(|line| format!("[x] item {line}"))
			.collect::<Vec<_>>()
			.join("\n")
	}

	#[test]
	fn a_list_holds_five_thousand_items_and_no_more() {
		// Exactly the limit is an ordinary list.
		let mut full = Checklist::parse(&lines(MAX_ITEMS));
		assert_eq!((full.len(), full.is_oversized()), (MAX_ITEMS, false));
		assert_eq!(*full.render(), lines(MAX_ITEMS));
		// It is full: nothing more is added, and it is still edited.
		assert!(!full.has_room_for("one more"));
		assert_eq!(full.add("one more"), 0);
		assert_eq!(full.len(), MAX_ITEMS);
		assert!(full.toggle(0) && full.remove(MAX_ITEMS - 1));
		assert!(full.has_room_for("one more") && !full.has_room_for("two\nmore"));
		assert_eq!(full.add("one more"), 1);

		// A paste is added whole or not at all, never cut short.
		let mut list = Checklist::parse(&lines(MAX_ITEMS - 3));
		let before = list.clone();
		assert_eq!(Checklist::count("a\n\nb\r\nc\n \nd"), 4);
		assert!(!list.has_room_for("a\n\nb\r\nc\n \nd"));
		assert_eq!(list.add("a\n\nb\r\nc\n \nd"), 0);
		assert_eq!(list, before, "a paste that does not fit changes nothing");
		assert!(list.has_room_for("a\nb\nc"));
		assert_eq!(list.add("a\nb\nc"), 3);
		assert_eq!(list.len(), MAX_ITEMS);
		// Blank text has room and adds nothing.
		assert!(list.has_room_for(" \n") && list.add(" \n") == 0);
	}

	#[test]
	fn a_note_with_more_items_reads_as_an_oversized_read_only_list() {
		for extra in [1, 2, 7 * MAX_ITEMS] {
			let text = lines(MAX_ITEMS + extra);
			let mut list = Checklist::parse(&text);
			assert!(list.is_oversized());
			// The first items are there to show, and no more were built.
			assert_eq!(list.len(), MAX_ITEMS);
			assert!(list.items.capacity() <= 2 * MAX_ITEMS);
			assert_eq!(list.items()[MAX_ITEMS - 1].text.as_str(), "item 4999");
			// Every edit refuses and leaves it as it was read.
			let before = list.clone();
			assert!(!list.toggle(0) && !list.remove(0) && !list.set_text(0, "x"));
			assert_eq!((list.add("x"), list.clear_checked()), (0, 0));
			assert!(!list.has_room_for("x") && !list.has_room_for(""));
			assert_eq!(list, before);
		}
		// Blank lines and stray marks are not items and do not count.
		let padded = format!("{}\n\n[ ]\n \n", lines(MAX_ITEMS));
		assert!(!Checklist::parse(&padded).is_oversized());
	}

	#[test]
	fn an_item_is_printed_without_its_text() {
		let list = Checklist::parse("[x] safe combination 12-34-56");
		let printed = format!("{list:?}");
		assert!(printed.contains("done: true") && printed.contains("len: 25"));
		assert!(!printed.contains("combination") && !printed.contains("12-34"));
	}
}
