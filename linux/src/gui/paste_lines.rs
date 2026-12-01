//! A one-line field that takes a paste of several lines (ADR 0078). The
//! stock text input removes every control character from a paste, line
//! breaks among them, before the screen sees it: `Milk` and `Eggs` on two
//! lines arrive as `MilkEggs`. The field wrapped here hands the input a
//! clipboard that holds a text of several lines back and gives it to the
//! screen as it was copied, line breaks and all. The input still runs its
//! paste, of nothing, and would report the field's text with any selection
//! removed; that report is dropped, so the text typed into the field is
//! left exactly as it was. A paste of one line goes into the field as ever.

use crate::gui::messages::Message;
use iced::advanced::clipboard::{self, Clipboard};
use iced::advanced::widget::{Operation, Tree, tree};
use iced::advanced::{Layout, Shell, Widget, layout, mouse, overlay, renderer};
use iced::{Element, Event, Length, Rectangle, Renderer, Size, Theme, Vector};
use std::cell::RefCell;
use zeroize::Zeroizing;

const LINE_BREAKS: [char; 2] = ['\n', '\r'];

/// The clipboard as the wrapped input sees it: a text of several lines is
/// held back for the screen, and the input pastes nothing in its place.
struct Lines<'c> {
	system: &'c mut dyn Clipboard,
	/// `read` takes the clipboard by shared reference.
	held: RefCell<Option<Zeroizing<String>>>,
}

impl Clipboard for Lines<'_> {
	fn read(&self, kind: clipboard::Kind) -> Option<String> {
		let text = self.system.read(kind)?;
		if text.contains(LINE_BREAKS) {
			*self.held.borrow_mut() = Some(Zeroizing::new(text));
			Some(String::new())
		} else {
			Some(text)
		}
	}

	fn write(&mut self, kind: clipboard::Kind, contents: String) {
		self.system.write(kind, contents);
	}
}

pub struct PasteLines<'a> {
	content: Element<'a, Message>,
	on_lines: fn(Zeroizing<String>) -> Message,
}

/// Wraps a one-line input; `on_lines` gets a pasted text of several lines.
pub fn paste_lines<'a>(
	content: impl Into<Element<'a, Message>>,
	on_lines: fn(Zeroizing<String>) -> Message,
) -> PasteLines<'a> {
	PasteLines {
		content: content.into(),
		on_lines,
	}
}

impl Widget<Message, Theme, Renderer> for PasteLines<'_> {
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
		let mut lines = Lines {
			system: clipboard,
			held: RefCell::new(None),
		};
		// The input reports to a shell of its own, so that what it says
		// about a paste of several lines can be left unsaid.
		let mut reported = Vec::new();
		let mut inner = Shell::new(&mut reported);
		self.content.as_widget_mut().update(
			tree, event, layout, cursor, renderer, &mut lines, &mut inner, viewport,
		);
		let Some(text) = lines.held.into_inner() else {
			shell.merge(inner, std::convert::identity);
			return;
		};
		// The input pasted nothing over its selection and published the
		// field without it. The screen never hears of that edit; it gets
		// the lines, and draws the field again from the text it holds.
		if inner.is_event_captured() {
			shell.capture_event();
		}
		if inner.is_layout_invalid() {
			shell.invalidate_layout();
		}
		if inner.are_widgets_invalid() {
			shell.invalidate_widgets();
		}
		shell.request_redraw();
		shell.publish((self.on_lines)(text));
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

impl<'a> From<PasteLines<'a>> for Element<'a, Message> {
	fn from(paste_lines: PasteLines<'a>) -> Self {
		Self::new(paste_lines)
	}
}

#[cfg(test)]
pub mod tests {
	use super::*;
	use iced::advanced::widget::operation::{Outcome, focusable};
	use iced::keyboard::{self, Modifiers, key};
	use iced::widget::text_input;

	/// The system clipboard holding `paste`.
	struct Fake(String);

	impl Clipboard for Fake {
		fn read(&self, _kind: clipboard::Kind) -> Option<String> {
			Some(self.0.clone())
		}

		fn write(&mut self, _kind: clipboard::Kind, _contents: String) {}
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

	/// Focuses an Add field holding `value`, wrapped or bare, selects all
	/// of it if asked, and presses the paste shortcut with `clipboard` on
	/// the system clipboard. Returns what the field published, as the
	/// screen would receive it.
	pub fn paste(value: &str, clipboard: &str, wrap: bool, select_all: bool) -> Vec<Message> {
		let renderer = Renderer::new(iced::Font::DEFAULT, iced::Pixels(16.0));
		let input =
			text_input("", value).on_input(|v| Message::ChecklistAddInput(Zeroizing::new(v)));
		let mut element: Element<'_, Message> = if wrap {
			paste_lines(input, Message::ChecklistPaste).into()
		} else {
			input.into()
		};
		let mut tree = Tree::new(element.as_widget());
		let size = Size::new(400.0, 40.0);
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
		let mut system = Fake(clipboard.to_owned());
		let mut messages = Vec::new();
		let mut events = vec![Event::Keyboard(keyboard::Event::ModifiersChanged(
			Modifiers::CTRL,
		))];
		if select_all {
			events.push(command("a", key::Code::KeyA));
		}
		events.push(command("v", key::Code::KeyV));
		for event in events {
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
		messages
	}

	fn typed(messages: &[Message]) -> Vec<String> {
		messages
			.iter()
			.filter_map(|message| match message {
				Message::ChecklistAddInput(value) => Some(value.to_string()),
				_ => None,
			})
			.collect()
	}

	fn pasted(messages: &[Message]) -> Vec<String> {
		messages
			.iter()
			.filter_map(|message| match message {
				Message::ChecklistPaste(value) => Some(value.to_string()),
				_ => None,
			})
			.collect()
	}

	#[test]
	fn a_paste_of_several_lines_reaches_the_screen_with_its_line_breaks() {
		// The bare input is the fault: the lines arrive run together.
		let bare = paste("", "Milk\nEggs", false, false);
		assert_eq!(typed(&bare), ["MilkEggs"]);

		for clipboard in ["Milk\nEggs", "Milk\r\nEggs\r\n", "Milk\rEggs", "\n"] {
			// At a caret, and over a selection of everything typed.
			for select_all in [false, true] {
				let wrapped = paste("Tea", clipboard, true, select_all);
				assert_eq!(pasted(&wrapped), [clipboard], "{clipboard:?}");
				// The field publishes no edit at all: what was typed, and
				// what was selected, stays exactly as it was.
				assert!(typed(&wrapped).is_empty(), "{clipboard:?} {select_all}");
				assert_eq!(wrapped.len(), 1, "{clipboard:?} {select_all}");
			}
		}
	}

	#[test]
	fn a_paste_of_one_line_goes_into_the_field() {
		let wrapped = paste("Oat ", "milk", true, false);
		assert_eq!(typed(&wrapped), ["Oat milk"]);
		assert!(pasted(&wrapped).is_empty());
		// Over a selection it replaces the selection, as in any field.
		assert_eq!(typed(&paste("Tea", "milk", true, true)), ["milk"]);
		// As it does without the wrapper.
		assert_eq!(typed(&paste("Oat ", "milk", false, false)), ["Oat milk"]);
		assert_eq!(typed(&paste("Tea", "milk", false, true)), ["milk"]);
	}
}
