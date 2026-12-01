//! A revealed secret copied out of its own field (ADR 0078). The Copy
//! buttons put a secret on the clipboard through `clipboard::copy`, which
//! wipes it after a timeout and at lock. Selecting revealed text and
//! pressing the copy or cut shortcut used to bypass that: the widget wrote
//! the system clipboard itself, and the text stayed there. A field wrapped
//! here hands the widget a clipboard whose writes go the timed way, so every
//! copy of a secret has the same lifetime, and the screen is told so that it
//! can count the time down. Paste is not touched.

use crate::gui::clipboard as timed;
use crate::gui::messages::Message;
use iced::advanced::clipboard::{self, Clipboard};
use iced::advanced::widget::{Operation, Tree, tree};
use iced::advanced::{Layout, Shell, Widget, layout, mouse, overlay, renderer};
use iced::{Element, Event, Length, Rectangle, Renderer, Size, Theme, Vector};
use zeroize::Zeroizing;

/// Where a copied secret goes.
pub type Sink = fn(Zeroizing<String>);

/// The timed clipboard.
pub fn timed_clipboard(value: Zeroizing<String>) {
	timed::copy(value, timed::COPY_TIMEOUT);
}

/// The clipboard as a wrapped widget sees it: reads pass through, and what
/// it writes goes to the sink in place of the system clipboard. Only the
/// clipboard proper is written; the Primary selection never is.
pub struct Redirect<'c> {
	system: &'c mut dyn Clipboard,
	sink: Sink,
	/// The widget copied or cut something during this update.
	pub copied: bool,
}

impl<'c> Redirect<'c> {
	pub fn new(system: &'c mut dyn Clipboard, sink: Sink) -> Self {
		Self {
			system,
			sink,
			copied: false,
		}
	}
}

impl Clipboard for Redirect<'_> {
	fn read(&self, kind: clipboard::Kind) -> Option<String> {
		self.system.read(kind)
	}

	fn write(&mut self, kind: clipboard::Kind, contents: String) {
		// The widget's own copy of the text is wiped with this wrapper.
		let contents = Zeroizing::new(contents);
		if kind == clipboard::Kind::Standard && !contents.is_empty() {
			(self.sink)(contents);
			self.copied = true;
		}
	}
}

pub struct TimedCopy<'a> {
	content: Element<'a, Message>,
	sink: Sink,
}

pub fn timed_copy<'a>(content: impl Into<Element<'a, Message>>) -> TimedCopy<'a> {
	TimedCopy {
		content: content.into(),
		sink: timed_clipboard,
	}
}

impl Widget<Message, Theme, Renderer> for TimedCopy<'_> {
	fn size(&self) -> Size<Length> {
		self.content.as_widget().size()
	}

	fn size_hint(&self) -> Size<Length> {
		self.content.as_widget().size_hint()
	}

	fn layout(
		&mut self,
		tree: &mut Tree,
		renderer: &Renderer,
		limits: &layout::Limits,
	) -> layout::Node {
		self.content.as_widget_mut().layout(tree, renderer, limits)
	}

	fn draw(
		&self,
		tree: &Tree,
		renderer: &mut Renderer,
		theme: &Theme,
		style: &renderer::Style,
		layout: Layout<'_>,
		cursor: mouse::Cursor,
		viewport: &Rectangle,
	) {
		self.content
			.as_widget()
			.draw(tree, renderer, theme, style, layout, cursor, viewport);
	}

	fn tag(&self) -> tree::Tag {
		self.content.as_widget().tag()
	}

	fn state(&self) -> tree::State {
		self.content.as_widget().state()
	}

	fn children(&self) -> Vec<Tree> {
		self.content.as_widget().children()
	}

	fn diff(&self, tree: &mut Tree) {
		self.content.as_widget().diff(tree);
	}

	fn operate(
		&mut self,
		tree: &mut Tree,
		layout: Layout<'_>,
		renderer: &Renderer,
		operation: &mut dyn Operation,
	) {
		self.content
			.as_widget_mut()
			.operate(tree, layout, renderer, operation);
	}

	fn update(
		&mut self,
		tree: &mut Tree,
		event: &Event,
		layout: Layout<'_>,
		cursor: mouse::Cursor,
		renderer: &Renderer,
		clipboard: &mut dyn Clipboard,
		shell: &mut Shell<'_, Message>,
		viewport: &Rectangle,
	) {
		let mut redirect = Redirect::new(clipboard, self.sink);
		self.content.as_widget_mut().update(
			tree,
			event,
			layout,
			cursor,
			renderer,
			&mut redirect,
			shell,
			viewport,
		);
		if redirect.copied {
			shell.publish(Message::SelectionCopied);
		}
	}

	fn mouse_interaction(
		&self,
		tree: &Tree,
		layout: Layout<'_>,
		cursor: mouse::Cursor,
		viewport: &Rectangle,
		renderer: &Renderer,
	) -> mouse::Interaction {
		self.content
			.as_widget()
			.mouse_interaction(tree, layout, cursor, viewport, renderer)
	}

	fn overlay<'b>(
		&'b mut self,
		tree: &'b mut Tree,
		layout: Layout<'b>,
		renderer: &Renderer,
		viewport: &Rectangle,
		translation: Vector,
	) -> Option<overlay::Element<'b, Message, Theme, Renderer>> {
		self.content
			.as_widget_mut()
			.overlay(tree, layout, renderer, viewport, translation)
	}
}

impl<'a> From<TimedCopy<'a>> for Element<'a, Message> {
	fn from(timed_copy: TimedCopy<'a>) -> Self {
		Self::new(timed_copy)
	}
}

#[cfg(test)]
pub mod tests {
	use super::*;
	use crate::gui::note_box::note_box;
	use iced::advanced::widget::operation::{Outcome, focusable};
	use iced::keyboard::{self, Modifiers, key};
	use iced::widget::{text_editor, text_input};
	use std::cell::RefCell;

	thread_local! {
		static TIMED: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
	}

	/// A sink for tests: records what would go to the timed clipboard.
	pub fn record(value: Zeroizing<String>) {
		TIMED.with(|timed| timed.borrow_mut().push(value.to_string()));
	}

	/// The system clipboard, recording what is written to it.
	struct Fake {
		paste: String,
		written: Vec<String>,
	}

	impl Clipboard for Fake {
		fn read(&self, _kind: clipboard::Kind) -> Option<String> {
			Some(self.paste.clone())
		}

		fn write(&mut self, _kind: clipboard::Kind, contents: String) {
			self.written.push(contents);
		}
	}

	fn command(letter: &str, code: key::Code) -> Event {
		Event::Keyboard(keyboard::Event::KeyPressed {
			key: keyboard::Key::Character(letter.into()),
			modified_key: keyboard::Key::Character(letter.into()),
			physical_key: key::Physical::Code(code),
			location: keyboard::Location::Standard,
			modifiers: Modifiers::CTRL,
			text: None,
			repeat: false,
		})
	}

	/// What one field did with select all, copy, cut and paste.
	struct Outcomes {
		/// What reached the system clipboard directly.
		system: Vec<String>,
		/// What went to the timed clipboard.
		timed: Vec<String>,
		/// How often the screen was told of a copy.
		told: usize,
		/// Whether the field still published edits (the cut, the paste).
		edited: bool,
	}

	/// Focuses the field, then selects all, copies, cuts and pastes.
	fn copy_cut_paste(mut element: Element<'_, Message>) -> Outcomes {
		TIMED.with(|timed| timed.borrow_mut().clear());
		let renderer = Renderer::new(iced::Font::DEFAULT, iced::Pixels(16.0));
		let mut tree = Tree::new(element.as_widget());
		let size = Size::new(400.0, 120.0);
		let node = element.as_widget_mut().layout(
			&mut tree,
			&renderer,
			&layout::Limits::new(Size::ZERO, size),
		);
		let mut focus: Box<dyn Operation> = Box::new(focusable::focus_next::<()>());
		loop {
			element.as_widget_mut().operate(
				&mut tree,
				Layout::new(&node),
				&renderer,
				focus.as_mut(),
			);
			match focus.finish() {
				Outcome::Chain(next) => focus = next,
				_ => break,
			}
		}
		let mut system = Fake {
			paste: "pasted".into(),
			written: Vec::new(),
		};
		let mut messages = Vec::new();
		for event in [
			Event::Keyboard(keyboard::Event::ModifiersChanged(Modifiers::CTRL)),
			command("a", key::Code::KeyA),
			command("c", key::Code::KeyC),
			command("x", key::Code::KeyX),
			command("v", key::Code::KeyV),
		] {
			let mut shell = Shell::new(&mut messages);
			element.as_widget_mut().update(
				&mut tree,
				&event,
				Layout::new(&node),
				mouse::Cursor::Unavailable,
				&renderer,
				&mut system,
				&mut shell,
				&Rectangle::with_size(size),
			);
		}
		Outcomes {
			system: system.written,
			timed: TIMED.with(|timed| timed.borrow().clone()),
			told: messages
				.iter()
				.filter(|message| matches!(message, Message::SelectionCopied))
				.count(),
			edited: messages.iter().any(|message| {
				matches!(
					message,
					Message::PasswordEntryPasswordInput(_) | Message::PasswordEntryNoteAction(_)
				)
			}),
		}
	}

	fn password(value: &str) -> iced::widget::TextInput<'_, Message> {
		text_input("", value).on_input(|v| Message::PasswordEntryPasswordInput(Zeroizing::new(v)))
	}

	#[test]
	fn a_revealed_field_copies_and_cuts_through_the_timed_clipboard() {
		// The bare field is the fault: copy and cut write the system
		// clipboard, where nothing wipes them.
		let bare = copy_cut_paste(password("hunter2").into());
		assert_eq!(bare.system, ["hunter2", "hunter2"]);
		assert!(bare.timed.is_empty() && bare.told == 0);

		let wrapped = copy_cut_paste(
			TimedCopy {
				content: password("hunter2").into(),
				sink: record,
			}
			.into(),
		);
		assert!(wrapped.system.is_empty(), "nothing bypasses the timeout");
		assert_eq!(wrapped.timed, ["hunter2", "hunter2"]);
		assert_eq!(wrapped.told, 2, "the screen counts each copy down");
		assert!(wrapped.edited, "cut and paste still edit the field");
	}

	#[test]
	fn a_revealed_note_copies_and_cuts_through_the_timed_clipboard() {
		// The editor selects through its content, which the screen owns.
		let mut content = text_editor::Content::with_text("door code 4711");
		content.perform(text_editor::Action::SelectAll);
		let editor = || {
			text_editor(&content)
				.height(Length::Fill)
				.on_action(Message::PasswordEntryNoteAction)
		};
		let bare = copy_cut_paste(editor().into());
		assert_eq!(bare.system, ["door code 4711", "door code 4711"]);
		assert!(bare.timed.is_empty() && bare.told == 0);

		let boxed = copy_cut_paste(note_box(editor()).sink(record).into());
		assert!(boxed.system.is_empty(), "nothing bypasses the timeout");
		assert_eq!(boxed.timed, ["door code 4711", "door code 4711"]);
		assert_eq!(boxed.told, 2);
		assert!(boxed.edited);
	}

	#[test]
	fn nothing_empty_and_no_primary_selection_is_copied() {
		let mut system = Fake {
			paste: String::new(),
			written: Vec::new(),
		};
		TIMED.with(|timed| timed.borrow_mut().clear());
		let mut redirect = Redirect::new(&mut system, record);
		redirect.write(clipboard::Kind::Standard, String::new());
		redirect.write(clipboard::Kind::Primary, "selected".into());
		assert!(!redirect.copied);
		assert!(system.written.is_empty());
		assert!(TIMED.with(|timed| timed.borrow().is_empty()));
	}
}
