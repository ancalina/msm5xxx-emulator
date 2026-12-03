//! Raw input matrix pad: one button per detected row/column contact, in its own window.
use crate::emulator::Emulator;
use adw::prelude::*;
use gtk::glib;
use serde_json::{Value, json};
use std::rc::Rc;

fn cell_label(code: &Value) -> String {
    match code.as_u64() {
        Some(c @ 0x30..=0x39) | Some(c @ 0x2a) | Some(c @ 0x23) => char::from(c as u8).to_string(),
        Some(0x50) => "SEND".into(),
        Some(0x51) => "END".into(),
        Some(0x52) => "CLR".into(),
        Some(c) => format!("0x{c:02x}"),
        None => "–".into(),
    }
}

impl Emulator {
    pub fn matrix_window(self: &Rc<Self>) {
        glib::spawn_future_local(glib::clone!(
            #[weak(rename_to=this)]
            self,
            async move {
                let result = this.backend.call("session.matrix", json!({})).await;
                match result {
                    Ok(grid) => this.show_matrix(&grid),
                    Err(e) => this.error(&e),
                }
            }
        ));
    }

    fn show_matrix(self: &Rc<Self>, grid: &Value) {
        let text = self.text.borrow().clone();
        let title = text.tr("Input Matrix");
        let window = adw::Window::builder()
            .transient_for(&self.window)
            .title(&title)
            .resizable(false)
            .build();
        let header = adw::HeaderBar::new();
        let view = adw::ToolbarView::new();
        view.add_top_bar(&header);
        let (Some(rows), Some(columns), Some(codes)) = (
            grid["rows"].as_i64(),
            grid["columns"].as_i64(),
            grid["codes"].as_array(),
        ) else {
            let page = adw::StatusPage::builder()
                .title(&title)
                .description(text.tr("No input matrix was detected for this firmware."))
                .build();
            view.set_content(Some(&page));
            window.set_content(Some(&view));
            window.present();
            return;
        };
        let table = gtk::Grid::builder()
            .row_spacing(4)
            .column_spacing(4)
            .margin_top(12)
            .margin_bottom(12)
            .margin_start(12)
            .margin_end(12)
            .build();
        for c in 0..columns {
            let label = gtk::Label::new(Some(&format!("{} {c}", text.tr("Column"))));
            label.add_css_class("dim-label");
            table.attach(&label, c as i32 + 1, 0, 1, 1);
        }
        for r in 0..rows {
            let label = gtk::Label::new(Some(&format!("{} {r}", text.tr("Row"))));
            label.add_css_class("dim-label");
            label.set_xalign(1.0);
            table.attach(&label, 0, r as i32 + 1, 1, 1);
            for c in 0..columns {
                let code = &codes[r as usize][c as usize];
                let button = gtk::Button::with_label(&cell_label(code));
                button.set_size_request(64, 40);
                let name = format!("{} {r}, {} {c}: {}", text.tr("Row"), text.tr("Column"), cell_label(code));
                crate::widgets::name(&button, &name);
                button.set_tooltip_text(Some(&name));
                let click = gtk::GestureClick::new();
                for pressed in [true, false] {
                    let send = glib::clone!(
                        #[weak(rename_to=this)]
                        self,
                        move || {
                            glib::spawn_future_local(async move {
                                let params = json!({"row":r,"column":c,"pressed":pressed});
                                if let Err(e) = this.backend.call("session.contact", params).await {
                                    this.error(&e);
                                }
                            });
                        }
                    );
                    if pressed {
                        click.connect_pressed(move |_, _, _, _| send());
                    } else {
                        let again = send.clone();
                        click.connect_released(move |_, _, _, _| send());
                        click.connect_cancel(move |_, _| again());
                    }
                }
                button.add_controller(click);
                table.attach(&button, c as i32 + 1, r as i32 + 1, 1, 1);
            }
        }
        let note = gtk::Label::builder()
            .label(text.tr("Hold a cell to close that row and column contact."))
            .wrap(true)
            .max_width_chars(40)
            .margin_bottom(12)
            .build();
        note.add_css_class("dim-label");
        let content = gtk::Box::new(gtk::Orientation::Vertical, 0);
        content.append(&table);
        content.append(&note);
        view.set_content(Some(&content));
        window.set_content(Some(&view));
        window.present();
    }
}
