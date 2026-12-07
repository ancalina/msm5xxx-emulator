//! Physical matrix contacts and per-firmware keypad roles.
use crate::emulator::Emulator;
use adw::prelude::*;
use gtk::{gdk, glib};
use serde_json::{Value, json};
use std::{
    cell::{Cell, RefCell},
    rc::{Rc, Weak},
    time::Duration,
};

fn cell_name(code: &Value) -> String {
    match code.as_u64() {
        Some(c @ 0x30..=0x39) | Some(c @ 0x2a) | Some(c @ 0x23) => char::from(c as u8).to_string(),
        Some(0x50) => "SEND".into(),
        Some(0x51) => "END".into(),
        Some(0x52) => "CLR".into(),
        _ => "–".into(),
    }
}

struct MatrixPad {
    emulator: Weak<Emulator>,
    window: adw::Window,
    edit: gtk::ToggleButton,
    reset: gtk::Button,
    note: gtk::Label,
    grid: Value,
    roles: Vec<Value>,
    bindings: RefCell<Value>,
    cells: Vec<(i64, i64, gtk::Button)>,
    held: Cell<Option<(i64, i64)>>,
    generation: Cell<u64>,
}

impl Emulator {
    pub fn matrix_window(self: &Rc<Self>) {
        self.release_all();
        glib::spawn_future_local(glib::clone!(
            #[weak(rename_to=this)]
            self,
            async move {
                let result = async {
                    let grid = this.backend.call("session.matrix", json!({})).await?;
                    let bindings = this
                        .backend
                        .call("session.matrix_bindings", json!({}))
                        .await?;
                    let layout = this
                        .backend
                        .call("ui.layout", json!({"all_keys":true}))
                        .await?;
                    Ok::<_, String>((grid, bindings, layout))
                }
                .await;
                match result {
                    Ok((grid, bindings, layout)) => MatrixPad::show(&this, grid, bindings, layout),
                    Err(e) => this.error(&e),
                }
            }
        ));
    }
}

impl MatrixPad {
    fn show(emulator: &Rc<Emulator>, grid: Value, bindings: Value, layout: Value) {
        let text = emulator.text.borrow().clone();
        let window = adw::Window::builder()
            .transient_for(&emulator.window)
            .destroy_with_parent(true)
            .title(text.tr("Input Matrix"))
            .default_width(600)
            .default_height(700)
            .build();
        let header = adw::HeaderBar::new();
        let view = adw::ToolbarView::new();
        view.add_top_bar(&header);
        let (Some(rows), Some(columns)) = (grid["rows"].as_i64(), grid["columns"].as_i64()) else {
            let page = adw::StatusPage::builder()
                .title(text.tr("Input Matrix"))
                .description(text.tr("No input matrix was detected for this firmware."))
                .build();
            view.set_content(Some(&page));
            window.set_content(Some(&view));
            window.present();
            return;
        };
        let edit = gtk::ToggleButton::with_label(&text.tr("Edit Bindings"));
        let reset = gtk::Button::with_label(&text.tr("Reset All"));
        reset.set_visible(false);
        header.pack_start(&reset);
        header.pack_end(&edit);
        let table = gtk::Grid::builder()
            .row_spacing(4)
            .column_spacing(4)
            .margin_top(12)
            .margin_bottom(12)
            .margin_start(12)
            .margin_end(12)
            .halign(gtk::Align::Center)
            .build();
        for c in 0..columns {
            let label = gtk::Label::new(Some(&format!("{} {c}", text.tr("Column"))));
            label.add_css_class("dim-label");
            table.attach(&label, c as i32 + 1, 0, 1, 1);
        }
        let mut cells = Vec::new();
        for r in 0..rows {
            let label = gtk::Label::new(Some(&format!("{} {r}", text.tr("Row"))));
            label.add_css_class("dim-label");
            table.attach(&label, 0, r as i32 + 1, 1, 1);
            for c in 0..columns {
                let button = gtk::Button::new();
                button.set_size_request(100, 80);
                table.attach(&button, c as i32 + 1, r as i32 + 1, 1, 1);
                cells.push((r, c, button));
            }
        }
        let note = gtk::Label::builder()
            .wrap(true)
            .max_width_chars(60)
            .margin_bottom(12)
            .margin_start(12)
            .margin_end(12)
            .build();
        note.add_css_class("dim-label");
        let content = gtk::Box::new(gtk::Orientation::Vertical, 0);
        content.append(&table);
        content.append(&note);
        let scroll = gtk::ScrolledWindow::builder().child(&content).build();
        view.set_content(Some(&scroll));
        window.set_content(Some(&view));
        let pad = Rc::new(Self {
            emulator: Rc::downgrade(emulator),
            window,
            edit,
            reset,
            note,
            grid,
            roles: layout["keys"].as_array().cloned().unwrap_or_default(),
            bindings: RefCell::new(bindings),
            cells,
            held: Cell::new(None),
            generation: Cell::new(0),
        });
        pad.render();
        pad.edit.connect_toggled(glib::clone!(
            #[weak]
            pad,
            move |_| {
                pad.release();
                if let Some(emulator) = pad.emulator.upgrade() {
                    emulator.release_all();
                }
                pad.render();
            }
        ));
        pad.reset.connect_clicked(glib::clone!(
            #[weak]
            pad,
            move |_| pad.reset_all()
        ));
        for (r, c, button) in &pad.cells {
            let (r, c) = (*r, *c);
            let click = gtk::GestureClick::builder()
                .button(gdk::BUTTON_PRIMARY)
                .propagation_phase(gtk::PropagationPhase::Capture)
                .build();
            click.connect_pressed(glib::clone!(
                #[weak]
                pad,
                #[weak]
                button,
                move |gesture, _, _, _| {
                    gesture.set_state(gtk::EventSequenceState::Claimed);
                    button.grab_focus();
                    if pad.edit.is_active() {
                        pad.choose(r, c);
                    } else {
                        pad.press(r, c);
                    }
                }
            ));
            click.connect_released(glib::clone!(
                #[weak]
                pad,
                move |_, _, _, _| pad.release()
            ));
            click.connect_cancel(glib::clone!(
                #[weak]
                pad,
                move |_, _| pad.release()
            ));
            button.add_controller(click);
            button.connect_clicked(glib::clone!(
                #[weak]
                pad,
                move |_| {
                    if pad.edit.is_active() {
                        pad.choose(r, c);
                    } else {
                        pad.press(r, c);
                        let generation = pad.generation.get();
                        glib::spawn_future_local(glib::clone!(
                            #[weak]
                            pad,
                            async move {
                                glib::timeout_future(Duration::from_millis(150)).await;
                                if generation == pad.generation.get() {
                                    pad.release();
                                }
                            }
                        ));
                    }
                }
            ));
        }
        pad.window.connect_is_active_notify(glib::clone!(
            #[weak]
            pad,
            move |window| {
                if !window.is_active() {
                    pad.release();
                }
            }
        ));
        // Keep state until the window closes; all other signal handlers hold weak references.
        let keep_alive = Rc::new(RefCell::new(Some(pad.clone())));
        let on_destroy = keep_alive.clone();
        pad.window.connect_destroy(move |_| {
            if let Some(pad) = on_destroy.take() {
                pad.release();
            }
        });
        pad.window.connect_close_request(move |_| {
            if let Some(pad) = keep_alive.take() {
                pad.release();
            }
            glib::Propagation::Proceed
        });
        pad.window.present();
    }

    fn render(&self) {
        let Some(emulator) = self.emulator.upgrade() else {
            return;
        };
        let text = emulator.text.borrow().clone();
        self.edit.set_label(&text.tr(if self.edit.is_active() {
            "Done"
        } else {
            "Edit Bindings"
        }));
        self.reset.set_visible(self.edit.is_active());
        self.reset.set_sensitive(
            self.bindings
                .borrow()
                .as_array()
                .into_iter()
                .flatten()
                .any(|b| b["source"] == "user"),
        );
        self.note.set_label(&text.tr(if self.edit.is_active() {
            "Choose a cell to assign a keypad key. Reset removes matrix assignments."
        } else {
            "Hold a cell to close that row and column contact."
        }));
        for (r, c, button) in &self.cells {
            let code = &self.grid["codes"][*r as usize][*c as usize];
            let name = cell_name(code);
            let code = code
                .as_u64()
                .map(|n| format!("0x{n:02X}"))
                .unwrap_or_else(|| text.tr("Unknown Code"));
            let binding = self
                .bindings
                .borrow()
                .as_array()
                .into_iter()
                .flatten()
                .filter(|b| b["row"].as_i64() == Some(*r) && b["column"].as_i64() == Some(*c))
                .map(|b| {
                    let role = self.roles.iter().find(|key| key["bit"] == b["bit"]);
                    let label = role
                        .and_then(|key| key["accessible_name"].as_str())
                        .unwrap_or("?");
                    let source = text.tr(if b["source"] == "detected" {
                        "Detected"
                    } else {
                        "User Assigned"
                    });
                    format!("{label} ({source})")
                })
                .collect::<Vec<_>>()
                .join("\n");
            let binding = if binding.is_empty() {
                text.tr("Unbound")
            } else {
                binding
            };
            let content = gtk::Box::new(gtk::Orientation::Vertical, 2);
            let title = gtk::Label::new(Some(&name));
            title.add_css_class("title-2");
            let value = gtk::Label::new(Some(&code));
            value.set_css_classes(&["caption", "dim-label"]);
            let role = gtk::Label::new(Some(&binding));
            role.set_css_classes(&["caption", "dim-label"]);
            content.append(&title);
            content.append(&value);
            content.append(&role);
            button.set_child(Some(&content));
            let access = format!(
                "{name}, {code}, {} {r}, {} {c}, {binding}",
                text.tr("Row"),
                text.tr("Column")
            );
            crate::widgets::name(button, &access);
            button.set_tooltip_text(Some(&access));
        }
    }

    fn contact(&self, r: i64, c: i64, pressed: bool) {
        let Some(emulator) = self.emulator.upgrade() else {
            return;
        };
        glib::spawn_future_local(async move {
            match emulator
                .backend
                .call(
                    "session.contact",
                    json!({"row":r,"column":c,"pressed":pressed}),
                )
                .await
            {
                Err(e) => emulator.error(&e),
                Ok(value) if pressed && value == false => emulator.error(
                    &emulator
                        .text
                        .borrow()
                        .tr("The matrix contact could not be closed."),
                ),
                _ => (),
            }
        });
    }
    fn press(&self, r: i64, c: i64) {
        self.release();
        self.generation.set(self.generation.get() + 1);
        self.held.set(Some((r, c)));
        for (row, column, button) in &self.cells {
            if (*row, *column) == (r, c) {
                button.set_state_flags(gtk::StateFlags::ACTIVE, false);
            }
        }
        self.contact(r, c, true);
    }
    fn release(&self) {
        self.generation.set(self.generation.get() + 1);
        for (_, _, button) in &self.cells {
            button.unset_state_flags(gtk::StateFlags::ACTIVE);
        }
        if let Some((r, c)) = self.held.take() {
            self.contact(r, c, false);
        }
    }

    fn choose(self: &Rc<Self>, row: i64, column: i64) {
        self.release();
        let Some(emulator) = self.emulator.upgrade() else {
            return;
        };
        emulator.release_all();
        let text = emulator.text.borrow().clone();
        let dialog = adw::AlertDialog::builder().heading(text.tr("Assign Keypad Key"))
            .body(text.tr("Assigning a key moves its user binding to this cell. Reset keeps existing key layout mappings.")).build();
        let labels: Vec<_> = std::iter::once(text.tr("Reset Cell"))
            .chain(
                self.roles
                    .iter()
                    .map(|key| key["accessible_name"].as_str().unwrap_or("?").to_owned()),
            )
            .collect();
        let strings: Vec<_> = labels.iter().map(String::as_str).collect();
        let chooser = adw::ComboRow::builder()
            .title(text.tr("Keypad Key"))
            .model(&gtk::StringList::new(&strings))
            .build();
        if let Some(binding) = self
            .bindings
            .borrow()
            .as_array()
            .into_iter()
            .flatten()
            .find(|b| b["source"] == "user" && b["row"] == row && b["column"] == column)
            && let Some(index) = self
                .roles
                .iter()
                .position(|key| key["bit"] == binding["bit"])
        {
            chooser.set_selected(index as u32 + 1);
        }
        let group = adw::PreferencesGroup::new();
        group.add(&chooser);
        let error = gtk::Label::builder()
            .wrap(true)
            .visible(false)
            .css_classes(["error"])
            .build();
        let content = gtk::Box::new(gtk::Orientation::Vertical, 8);
        content.append(&group);
        content.append(&error);
        dialog.set_extra_child(Some(&content));
        dialog.add_response("cancel", &text.tr("Cancel"));
        dialog.add_response("apply", &text.tr("Apply"));
        dialog.set_close_response("cancel");
        dialog.set_default_response(Some("apply"));
        dialog.set_response_appearance("apply", adw::ResponseAppearance::Suggested);
        glib::spawn_future_local(glib::clone!(
            #[weak(rename_to=pad)]
            self,
            async move {
                loop {
                    if dialog.clone().choose_future(Some(&pad.window)).await != "apply" {
                        break;
                    }
                    let bit = chooser
                        .selected()
                        .checked_sub(1)
                        .and_then(|n| pad.roles.get(n as usize))
                        .map(|key| key["bit"].clone());
                    match emulator
                        .backend
                        .call(
                            "session.set_matrix_binding",
                            json!({"row":row,"column":column,"bit":bit}),
                        )
                        .await
                    {
                        Ok(bindings) => {
                            pad.updated(bindings).await;
                            break;
                        }
                        Err(e) => {
                            error.set_label(&e);
                            error.set_visible(true);
                        }
                    }
                }
            }
        ));
    }

    fn reset_all(self: &Rc<Self>) {
        self.release();
        let Some(emulator) = self.emulator.upgrade() else {
            return;
        };
        emulator.release_all();
        let text = emulator.text.borrow().clone();
        let dialog = adw::AlertDialog::builder().heading(text.tr("Reset All Bindings?"))
            .body(text.tr("Remove all matrix key assignments for this firmware. Existing key layout mappings are kept.")).build();
        dialog.add_response("cancel", &text.tr("Cancel"));
        dialog.add_response("reset", &text.tr("Reset All"));
        dialog.set_close_response("cancel");
        dialog.set_response_appearance("reset", adw::ResponseAppearance::Destructive);
        glib::spawn_future_local(glib::clone!(
            #[weak(rename_to=pad)]
            self,
            async move {
                if dialog.choose_future(Some(&pad.window)).await == "reset" {
                    match emulator
                        .backend
                        .call("session.reset_matrix_bindings", json!({}))
                        .await
                    {
                        Ok(bindings) => pad.updated(bindings).await,
                        Err(e) => emulator.error(&e),
                    }
                }
            }
        ));
    }
    async fn updated(self: &Rc<Self>, bindings: Value) {
        self.bindings.replace(bindings);
        self.render();
        if let Some(emulator) = self.emulator.upgrade()
            && let Err(e) = emulator.refresh_matrix_keys().await
        {
            emulator.error(&e);
        }
    }
}
