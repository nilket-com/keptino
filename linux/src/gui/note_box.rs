//! The box around a note editor: its background, its border and the space
//! inside them, with the text cut off at the edge of that space.
//!
//! The editor draws its text itself, and a line scrolled halfway out of
//! view is drawn where it falls, above or below the text area. The software
//! renderer skips the clip for text whose declared area lies inside the
//! region being drawn, which is the usual case, so such a line landed on
//! the border, on the field above and in the gap between them, where
//! nothing repainted it. Here the editor is drawn in a layer a hair shorter
//! than its text area, so the clip always applies.

use crate::gui::colors;
use crate::gui::messages::Message;
use iced::advanced::clipboard::Clipboard;
use iced::advanced::text::highlighter::PlainText;
use iced::advanced::widget::{Operation, Tree, tree};
use iced::advanced::{Layout, Renderer as _, Shell, Widget, layout, mouse, overlay, renderer};
use iced::widget::{TextEditor, text_editor};
use iced::{
	Border, Element, Event, Length, Padding, Point, Rectangle, Renderer, Size, Theme, Vector,
};

/// The space between the border and the text.
pub const PADDING: Padding = Padding {
	top: 9.0,
	right: 12.0,
	bottom: 9.0,
	left: 12.0,
};
const RADIUS: f32 = 8.0;
/// How much shorter than the text area the clip is. Any amount makes the
/// renderer apply it; this little hides no row of pixels.
const CLIP_SLACK: f32 = 0.01;

pub struct NoteBox<'a> {
	editor: Element<'a, Message>,
}

/// Boxes an editor that has no padding, background or border of its own.
pub fn note_box<'a>(editor: TextEditor<'a, PlainText, Message>) -> NoteBox<'a> {
	NoteBox {
		editor: editor.into(),
	}
}

/// The editor's own place inside the box.
fn inner(layout: Layout<'_>) -> Layout<'_> {
	layout.children().next().expect("the editor's layout")
}

/// The pointer as the editor sees it: a press on the space around the text
/// counts as a press on the nearest text, so the whole box takes the click.
fn pointer(cursor: mouse::Cursor, layout: Layout<'_>) -> mouse::Cursor {
	let text = inner(layout).bounds();
	match cursor.position_over(layout.bounds()) {
		Some(point) if !text.contains(point) => mouse::Cursor::Available(Point::new(
			point.x.clamp(text.x, text.x + text.width - 1.0),
			point.y.clamp(text.y, text.y + text.height - 1.0),
		)),
		_ => cursor,
	}
}

impl Widget<Message, Theme, Renderer> for NoteBox<'_> {
	fn size(&self) -> Size<Length> {
		self.editor.as_widget().size()
	}

	fn size_hint(&self) -> Size<Length> {
		self.editor.as_widget().size_hint()
	}

	fn layout(
		&mut self,
		tree: &mut Tree,
		renderer: &Renderer,
		limits: &layout::Limits,
	) -> layout::Node {
		let editor = self
			.editor
			.as_widget_mut()
			.layout(tree, renderer, &limits.shrink(PADDING));
		layout::Node::with_children(
			editor.size().expand(PADDING),
			vec![editor.move_to(Point::new(PADDING.left, PADDING.top))],
		)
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
		let bounds = layout.bounds();
		let focused = tree
			.state
			.downcast_ref::<text_editor::State<PlainText>>()
			.is_focused();
		let (background, color, width) = if focused {
			(colors::FIELD, colors::CYAN, 2.0)
		} else if cursor.is_over(bounds) {
			(colors::FIELD_HOVER, colors::COBALT_HOVER, 1.0)
		} else {
			(colors::FIELD, colors::COBALT, 1.0)
		};
		renderer.fill_quad(
			renderer::Quad {
				bounds,
				border: Border {
					color,
					width,
					radius: RADIUS.into(),
				},
				..renderer::Quad::default()
			},
			background,
		);
		let text = inner(layout).bounds();
		let clip = Rectangle {
			height: text.height - CLIP_SLACK,
			..text
		};
		renderer.with_layer(clip, |renderer| {
			self.editor.as_widget().draw(
				tree,
				renderer,
				theme,
				style,
				inner(layout),
				pointer(cursor, layout),
				viewport,
			);
		});
	}

	fn tag(&self) -> tree::Tag {
		self.editor.as_widget().tag()
	}

	fn state(&self) -> tree::State {
		self.editor.as_widget().state()
	}

	fn children(&self) -> Vec<Tree> {
		self.editor.as_widget().children()
	}

	fn diff(&self, tree: &mut Tree) {
		self.editor.as_widget().diff(tree);
	}

	fn operate(
		&mut self,
		tree: &mut Tree,
		layout: Layout<'_>,
		renderer: &Renderer,
		operation: &mut dyn Operation,
	) {
		self.editor
			.as_widget_mut()
			.operate(tree, inner(layout), renderer, operation);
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
		self.editor.as_widget_mut().update(
			tree,
			event,
			inner(layout),
			pointer(cursor, layout),
			renderer,
			clipboard,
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
		self.editor.as_widget().mouse_interaction(
			tree,
			inner(layout),
			pointer(cursor, layout),
			viewport,
			renderer,
		)
	}

	fn overlay<'b>(
		&'b mut self,
		tree: &'b mut Tree,
		layout: Layout<'b>,
		renderer: &Renderer,
		viewport: &Rectangle,
		translation: Vector,
	) -> Option<overlay::Element<'b, Message, Theme, Renderer>> {
		self.editor
			.as_widget_mut()
			.overlay(tree, inner(layout), renderer, viewport, translation)
	}
}

impl<'a> From<NoteBox<'a>> for Element<'a, Message> {
	fn from(note_box: NoteBox<'a>) -> Self {
		Self::new(note_box)
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use iced::advanced::renderer::Headless;
	use iced::widget::text_editor::{Action, Content, Motion};
	use iced::{Color, Font, Pixels};

	const WIDTH: f32 = 300.0;
	/// Above and below the box: where a stray line would land.
	const MARGIN: f32 = 40.0;
	/// Not a whole number of lines, so a line is cut at one edge or the
	/// other once the text scrolls.
	const HEIGHT: f32 = 130.0;
	const PAPER: Color = Color::from_rgb(1.0, 0.0, 1.0);

	fn editor(content: &Content, boxed: bool) -> Element<'_, Message> {
		let editor = text_editor(content)
			.size(16)
			.height(Length::Fill)
			.style(|_: &Theme, _| text_editor::Style {
				background: Color::TRANSPARENT.into(),
				border: Border::default(),
				placeholder: Color::WHITE,
				value: Color::WHITE,
				selection: Color::WHITE,
			});
		if boxed {
			note_box(editor).into()
		} else {
			editor.padding(PADDING).into()
		}
	}

	/// Draws the editor `MARGIN` down a page of paper, its text scrolled to
	/// the last line, and returns the page's pixels in rows.
	fn page(boxed: bool) -> Vec<Vec<[u8; 4]>> {
		let mut renderer = Renderer::new(Font::DEFAULT, Pixels(16.0));
		// Tall glyphs, descenders and a block that fills its line, so a
		// line cut at an edge has ink right up to the cut.
		let text = (1..=40)
			.map(|line| format!("line {line} \u{2588}\u{2588}\u{2588} gjpqy \u{1F380}"))
			.collect::<Vec<_>>()
			.join("\n");
		let mut content = Content::with_text(&text);
		let limits = layout::Limits::new(Size::ZERO, Size::new(WIDTH, HEIGHT));
		let mut tree = {
			let mut element = editor(&content, boxed);
			let mut tree = Tree::new(element.as_widget());
			// The first layout gives the text its area, which scrolling to
			// the cursor needs.
			let _ = element
				.as_widget_mut()
				.layout(&mut tree, &renderer, &limits);
			tree
		};
		content.perform(Action::Move(Motion::DocumentEnd));
		let mut element = editor(&content, boxed);
		element.as_widget().diff(&mut tree);
		let node = element
			.as_widget_mut()
			.layout(&mut tree, &renderer, &limits)
			.move_to(Point::new(0.0, MARGIN));
		let page = Size::new(WIDTH, HEIGHT + 2.0 * MARGIN);
		element.as_widget().draw(
			&tree,
			&mut renderer,
			&Theme::Dark,
			&renderer::Style {
				text_color: Color::WHITE,
			},
			Layout::new(&node),
			mouse::Cursor::Unavailable,
			&Rectangle::with_size(page),
		);
		let pixels =
			renderer.screenshot(Size::new(page.width as u32, page.height as u32), 1.0, PAPER);
		pixels
			.chunks(page.width as usize * 4)
			.map(|row| {
				row.chunks(4)
					.map(|pixel| [pixel[0], pixel[1], pixel[2], pixel[3]])
					.collect()
			})
			.collect()
	}

	/// The rows that hold anything but paper.
	fn inked(page: &[Vec<[u8; 4]>]) -> Vec<usize> {
		let paper = PAPER.into_rgba8();
		(0..page.len())
			.filter(|row| page[*row].iter().any(|pixel| *pixel != paper))
			.collect()
	}

	#[test]
	fn a_scrolled_note_draws_nothing_outside_its_box() {
		let page = page(true);
		let (top, bottom) = (MARGIN as usize, (MARGIN + HEIGHT) as usize);
		assert_eq!(inked(&page), (top..bottom).collect::<Vec<_>>());

		// Inside the box the text stops at the padding: between the border
		// and the text area there is only the field's own color, at the top
		// and at the bottom, though a line is cut at one of them.
		let field = colors::FIELD.into_rgba8();
		let columns = RADIUS as usize + 2..WIDTH as usize - RADIUS as usize - 2;
		let padding = PADDING.top as usize;
		for row in (top + 2..top + padding).chain(bottom - padding..bottom - 2) {
			assert!(
				page[row][columns.clone()]
					.iter()
					.all(|pixel| *pixel == field),
				"text in the padding at row {row}"
			);
		}
		// And the text is there, in between.
		let white = Color::WHITE.into_rgba8();
		assert!(
			page[top + padding..bottom - padding]
				.iter()
				.any(|row| row.contains(&white)),
			"no text in the box"
		);
	}

	#[test]
	fn the_editor_alone_is_why_the_box_exists() {
		// The same editor with its own padding and no box draws the line it
		// scrolled past above its own area. Should this fail after an iced
		// update, the renderer clips by itself and the box's layer can go.
		let page = page(false);
		let top = MARGIN as usize;
		assert!(
			inked(&page).iter().any(|row| *row < top),
			"the editor now clips its own text"
		);
	}
}
