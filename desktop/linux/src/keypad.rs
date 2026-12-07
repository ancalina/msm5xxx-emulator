use gtk::{glib, graphene, pango, prelude::*, subclass::prelude::*};
use std::cell::RefCell;

struct Cell {
    widget: gtk::Widget,
    column: usize,
    columns: usize,
    row: i32,
    rows: i32,
}
mod pad {
    use super::*;
    #[derive(Default)]
    pub struct Keypad {
        pub(super) cells: RefCell<Vec<Cell>>,
    }
    #[glib::object_subclass]
    impl ObjectSubclass for Keypad {
        const NAME: &'static str = "MsmKeypad";
        type Type = super::Keypad;
        type ParentType = gtk::Widget;
        fn class_init(class: &mut Self::Class) {
            class.set_css_name("phone-keypad");
        }
    }
    impl ObjectImpl for Keypad {
        fn dispose(&self) {
            for cell in self.cells.take() {
                cell.widget.unparent();
            }
        }
    }
    impl Keypad {
        pub(super) fn dimensions(&self) -> ([i32; 7], Vec<i32>) {
            let cells = self.cells.borrow();
            let count = cells.iter().map(|c| c.row + c.rows).max().unwrap_or(0) as usize;
            let mut widths = [0; 7];
            let mut heights = vec![0; count];
            for cell in cells.iter() {
                let needed = cell.widget.measure(gtk::Orientation::Horizontal, -1).1
                    - (cell.columns as i32 - 1) * 4;
                let width = (needed + cell.columns as i32 - 1) / cell.columns as i32;
                for value in &mut widths[cell.column..cell.column + cell.columns] {
                    *value = (*value).max(width);
                }
                if cell.rows == 1 {
                    heights[cell.row as usize] = heights[cell.row as usize]
                        .max(cell.widget.measure(gtk::Orientation::Vertical, -1).1);
                }
            }
            for cell in cells.iter().filter(|c| c.rows > 1) {
                let rows = &mut heights[cell.row as usize..(cell.row + cell.rows) as usize];
                let needed = cell.widget.measure(gtk::Orientation::Vertical, -1).1
                    - (cell.rows - 1) * 4
                    - rows.iter().sum::<i32>();
                if needed > 0 {
                    let extra = (needed + cell.rows - 1) / cell.rows;
                    for height in rows {
                        *height += extra;
                    }
                }
            }
            let key_width = *widths[1..].iter().max().unwrap();
            widths[1..].fill(key_width);
            (widths, heights)
        }
    }
    impl WidgetImpl for Keypad {
        fn snapshot(&self, snapshot: &gtk::Snapshot) {
            for cell in self.cells.borrow().iter().filter(|c| c.widget.is_visible()) {
                self.obj().snapshot_child(&cell.widget, snapshot);
            }
        }

        fn measure(&self, orientation: gtk::Orientation, _: i32) -> (i32, i32, i32, i32) {
            let (widths, heights) = self.dimensions();
            let size = if orientation == gtk::Orientation::Horizontal {
                widths.iter().sum::<i32>() + 24
            } else {
                heights.iter().sum::<i32>() + (heights.len() as i32 - 1).max(0) * 4
            };
            (size, size, -1, -1)
        }
        fn size_allocate(&self, width: i32, _: i32, _: i32) {
            let (natural, heights) = self.dimensions();
            let extra = (width - natural.iter().sum::<i32>() - 24).max(0);
            let key_width = natural[1] + extra / 6;
            // Keep the six front columns equal; put rounding pixels in the side column.
            let mut widths = [key_width; 7];
            widths[0] = width - 24 - key_width * 6;
            for cell in self.cells.borrow().iter().filter(|c| c.widget.is_visible()) {
                let x = widths[..cell.column].iter().sum::<i32>() + cell.column as i32 * 4;
                let y = heights[..cell.row as usize].iter().sum::<i32>() + cell.row * 4;
                cell.widget.allocate(
                    widths[cell.column..cell.column + cell.columns]
                        .iter()
                        .sum::<i32>()
                        + (cell.columns as i32 - 1) * 4,
                    heights[cell.row as usize..(cell.row + cell.rows) as usize]
                        .iter()
                        .sum::<i32>()
                        + (cell.rows - 1) * 4,
                    -1,
                    Some(
                        gtk::gsk::Transform::new()
                            .translate(&graphene::Point::new(x as f32, y as f32)),
                    ),
                );
            }
        }
    }
}
glib::wrapper! { pub struct Keypad(ObjectSubclass<pad::Keypad>) @extends gtk::Widget, @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget; }
impl Keypad {
    pub fn new() -> Self {
        glib::Object::builder()
            .property("margin-start", 8)
            .property("margin-end", 8)
            .property("margin-top", 8)
            .property("margin-bottom", 8)
            .property("valign", gtk::Align::End)
            .build()
    }
    pub fn clear(&self) {
        for cell in self.imp().cells.take() {
            cell.widget.unparent();
        }
        self.queue_resize();
    }
    pub fn content_width(&self) -> i32 {
        self.imp().dimensions().0.iter().sum::<i32>() + 24
    }
    // shortcut: container styling is margin-only; include CSS padding here if container padding is introduced.
    pub fn opening_width(&self) -> i32 {
        self.content_width() + self.margin_start() + self.margin_end()
    }
    pub fn attach(
        &self,
        widget: &impl IsA<gtk::Widget>,
        column: i32,
        row: i32,
        columns: i32,
        rows: i32,
    ) {
        widget.set_parent(self);
        self.imp().cells.borrow_mut().push(Cell {
            widget: widget.clone().upcast(),
            column: column as usize,
            columns: columns as usize,
            row,
            rows,
        });
        self.queue_resize();
    }
    #[cfg(debug_assertions)]
    pub fn cells(&self) -> Vec<serde_json::Value> {
        self.imp().cells.borrow().iter().filter(|c| c.rows == 1 && c.widget.is_visible()).map(|c| {
            let bounds = c.widget.compute_bounds(self).unwrap();
            serde_json::json!({"column":c.column,"row":c.row,"width":bounds.width(),"height":bounds.height()})
        }).collect()
    }
}

mod counter {
    use super::*;
    #[derive(Default)]
    pub struct Counter {
        pub label: gtk::Label,
    }
    #[glib::object_subclass]
    impl ObjectSubclass for Counter {
        const NAME: &'static str = "MsmCounter";
        type Type = super::Counter;
        type ParentType = gtk::Widget;
    }
    impl ObjectImpl for Counter {
        fn constructed(&self) {
            self.parent_constructed();
            self.label.set_parent(&*self.obj());
            self.label.set_xalign(0.);
            self.label.set_css_classes(&["caption", "monospace"]);
            self.obj().set_overflow(gtk::Overflow::Hidden);
        }
        fn dispose(&self) {
            self.label.unparent();
        }
    }
    impl WidgetImpl for Counter {
        fn snapshot(&self, snapshot: &gtk::Snapshot) {
            self.obj().snapshot_child(&self.label, snapshot);
        }

        fn measure(&self, orientation: gtk::Orientation, _: i32) -> (i32, i32, i32, i32) {
            let size = if orientation == gtk::Orientation::Horizontal {
                0
            } else {
                self.label.create_pango_layout(Some("0")).pixel_size().1
            };
            (size, size, -1, -1)
        }
        fn size_allocate(&self, width: i32, height: i32, _: i32) {
            let layout = self.label.create_pango_layout(Some(&self.label.text()));
            let full_width = layout.pixel_size().0;
            let font = self.label.pango_context().font_description().unwrap();
            let font_size = font.size() as f64 / pango::SCALE as f64;
            let dpi = self.obj().settings().gtk_xft_dpi() as f64 / 1024.;
            let floor_size = if font.is_size_absolute() {
                7. * (if dpi > 0. { dpi } else { 96. }) / 72.
            } else {
                7.
            };
            let floor = (floor_size / font_size).min(1.);
            let scale = (width as f64 / full_width.max(1) as f64).clamp(floor, 1.);
            let attrs = pango::AttrList::new();
            attrs.insert(pango::AttrFloat::new_scale(scale));
            self.label.set_attributes(Some(&attrs));
            self.label.allocate(width, height, -1, None);
        }
    }
}
glib::wrapper! { pub struct Counter(ObjectSubclass<counter::Counter>) @extends gtk::Widget, @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget; }
impl Counter {
    pub fn new(description: &str) -> Self {
        let obj: Self = glib::Object::new();
        obj.set_tooltip_text(Some(description));
        obj.set_label("—");
        obj
    }
    pub fn label(&self) -> &gtk::Label {
        &self.imp().label
    }
    pub fn set_label(&self, value: &str) {
        self.imp().label.set_label(value);
        self.imp().label.set_tooltip_text(Some(&format!(
            "{}\n{value}",
            self.tooltip_text().unwrap_or_default()
        )));
        self.queue_allocate();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spans_allocate_equal_front_columns_and_nested_navigation() {
        gtk::init().unwrap();
        let pad = Keypad::new();
        let side = gtk::Button::with_label("Vol+");
        let menu = gtk::Button::with_label("Menu");
        let soft = gtk::Button::with_label("Soft L");
        let call = gtk::Button::with_label("Call");
        let clear = gtk::Button::with_label("Clear");
        let nav = gtk::Grid::builder().row_homogeneous(true).build();
        for (column, row) in [(1, 0), (0, 1), (1, 1), (2, 1), (1, 2)] {
            nav.attach(&gtk::Button::with_label("OK"), column, row, 1, 1);
        }
        pad.attach(&side, 0, 1, 1, 1);
        pad.attach(&menu, 1, 1, 1, 1);
        pad.attach(&soft, 1, 0, 3, 1);
        pad.attach(&call, 1, 3, 2, 1);
        pad.attach(&clear, 3, 3, 2, 1);
        pad.attach(&nav, 2, 1, 4, 2);
        let width = pad.opening_width();
        let height = pad.measure(gtk::Orientation::Vertical, -1).1;
        pad.allocate(width, height, -1, None);
        let menu_width = menu.compute_bounds(&pad).unwrap().width();
        assert_eq!(
            call.compute_bounds(&pad).unwrap().width(),
            menu_width * 2. + 4.
        );
        assert_eq!(
            soft.compute_bounds(&pad).unwrap().width(),
            menu_width * 3. + 8.
        );
        assert_eq!(nav.width() as f32, menu_width * 4. + 12.);
        assert!(nav.height() >= nav.measure(gtk::Orientation::Vertical, -1).1);
        let left = call.compute_bounds(&pad).unwrap();
        let right = clear.compute_bounds(&pad).unwrap();
        assert_eq!(right.x(), left.x() + left.width() + 4.);
        let bounds = nav.compute_bounds(&pad).unwrap();
        assert!(bounds.y() + bounds.height() + 4. <= left.y());
    }
}
