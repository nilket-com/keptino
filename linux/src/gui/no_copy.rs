//! A field whose text cannot leave through the clipboard (ADR 0055). It
//! wraps a widget and hands it a clipboard that reads but never writes, so
//! paste still works while copy and cut, by any shortcut or layout, write
//! nothing. Keptino's own copy actions, with their timeout, are not affected.

use crate::gui::messages::Message;
use iced::advanced::clipboard::{self, Clipboard};
use iced::advanced::widget::{Operation, Tree, tree};
use iced::advanced::{Layout, Shell, Widget, layout, mouse, overlay, renderer};
use iced::{Element, Event, Length, Rectangle, Renderer, Size, Theme, Vector};

pub struct NoCopy<'a> {
	content: Element<'a, Message>,
}

pub fn no_copy<'a>(content: impl Into<Element<'a, Message>>) -> NoCopy<'a> {
	NoCopy {
		content: content.into(),
	}
}

/// The clipboard as the wrapped widget sees it: reads pass through, writes
/// are dropped.
struct ReadOnly<'c>(&'c mut dyn Clipboard);

impl Clipboard for ReadOnly<'_> {
	fn read(&self, kind: clipboard::Kind) -> Option<String> {
		self.0.read(kind)
	}

	fn write(&mut self, _kind: clipboard::Kind, _contents: String) {}
}

impl Widget<Message, Theme, Renderer> for NoCopy<'_> {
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
		let mut read_only = ReadOnly(clipboard);
		self.content.as_widget_mut().update(
			tree,
			event,
			layout,
			cursor,
			renderer,
			&mut read_only,
			shell,
			viewport,
		);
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

impl<'a> From<NoCopy<'a>> for Element<'a, Message> {
	fn from(no_copy: NoCopy<'a>) -> Self {
		Element::new(no_copy)
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use iced::advanced::widget::operation::{Outcome, focusable};
	use iced::keyboard::{self, Key, Location, Modifiers, key};
	use iced::widget::text_input;
	use zeroize::Zeroizing;

	/// A clipboard that records what is written and offers `paste` to read.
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
			key: Key::Character(letter.into()),
			modified_key: Key::Character(letter.into()),
			physical_key: key::Physical::Code(code),
			location: Location::Standard,
			modifiers: Modifiers::CTRL,
			text: None,
			repeat: false,
		})
	}

	/// Focuses a field showing `value`, selects it all, then sends copy, cut
	/// and paste. Returns what reached the clipboard and the edits published.
	fn copy_cut_paste(wrap: bool, value: &str) -> (Vec<String>, Vec<String>) {
		let renderer = iced::Renderer::new(iced::Font::DEFAULT, iced::Pixels(16.0));
		let input = text_input("", value)
			.on_input(|v| Message::PasswordEntryPasswordInput(Zeroizing::new(v)));
		let mut element: Element<'_, Message> = if wrap {
			no_copy(input).into()
		} else {
			input.into()
		};
		let mut tree = Tree::new(element.as_widget());
		let limits = layout::Limits::new(Size::ZERO, Size::new(400.0, 40.0));
		let node = element
			.as_widget_mut()
			.layout(&mut tree, &renderer, &limits);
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
		let mut clipboard = Fake {
			paste: "pasted".into(),
			written: Vec::new(),
		};
		let mut messages = Vec::new();
		let viewport = Rectangle::new(iced::Point::ORIGIN, Size::new(400.0, 40.0));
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
				&mut clipboard,
				&mut shell,
				&viewport,
			);
		}
		let edits = messages
			.into_iter()
			.filter_map(|message| match message {
				Message::PasswordEntryPasswordInput(value) => Some(value.to_string()),
				_ => None,
			})
			.collect();
		(clipboard.written, edits)
	}

	#[test]
	fn a_wrapped_field_never_writes_the_clipboard_and_still_pastes() {
		let secret = "abandon ability able";
		// Without the wrapper, copy and cut do write the selection: the test
		// reaches the code it guards.
		let (written, _) = copy_cut_paste(false, secret);
		assert_eq!(written, vec![secret.to_string(), secret.to_string()]);
		let (written, edits) = copy_cut_paste(true, secret);
		assert!(written.is_empty(), "{written:?}");
		assert_eq!(edits.last().map(String::as_str), Some("pasted"));
	}
}
