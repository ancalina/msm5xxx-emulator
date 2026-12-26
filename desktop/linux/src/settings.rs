use crate::{App, backend::Backend, emulator::Emulator, i18n::Text, library::Library, widgets};
use adw::prelude::*;
use gtk::{gio, glib};
use serde_json::{Value, json};
use std::{
    cell::{Cell, RefCell},
    rc::{Rc, Weak},
};

enum Field {
    Entry(adw::EntryRow),
    Choice(adw::ComboRow, Vec<String>),
}
impl Field {
    fn set_sensitive(&self, enabled: bool) {
        match self {
            Self::Entry(row) => row.set_sensitive(enabled),
            Self::Choice(row, _) => row.set_sensitive(enabled),
        }
    }
    fn value(&self) -> String {
        match self {
            Self::Entry(row) => row.text().trim().to_owned(),
            Self::Choice(row, choices) => choices
                .get(row.selected() as usize)
                .cloned()
                .unwrap_or_default(),
        }
    }
}
pub fn show_library(library: &Rc<Library>) {
    glib::spawn_future_local(glib::clone!(
        #[weak]
        library,
        async move {
            match library.backend.call("settings.get", json!({})).await {
                Ok(values) => {
                    let dialog = build(
                        &library.window,
                        library.backend.clone(),
                        library.text.borrow().clone(),
                        values,
                        None,
                        library.app.clone(),
                    );
                    dialog.present(Some(&library.window));
                }
                Err(e) => library.error(&e),
            }
        }
    ));
}
pub fn show_emulator(emulator: &Rc<Emulator>) {
    emulator.release_all();
    glib::spawn_future_local(glib::clone!(
        #[weak]
        emulator,
        async move {
            let values = match emulator.backend.call("settings.get", json!({})).await {
                Ok(v) => v,
                Err(e) => {
                    emulator.error(&e);
                    return;
                }
            };
            let hardware = emulator.backend.call("session.settings", json!({})).await;
            if emulator.closing.get() {
                return;
            }
            emulator.settings.replace(values.clone());
            let dialog = build(
                &emulator.window,
                emulator.backend.clone(),
                emulator.text.borrow().clone(),
                values,
                Some((emulator.clone(), hardware)),
                emulator.app.clone(),
            );
            dialog.connect_closed(glib::clone!(
                #[weak]
                emulator,
                move |_| emulator.refresh_settings()
            ));
            dialog.present(Some(&emulator.window));
        }
    ));
}
fn build(
    parent: &adw::ApplicationWindow,
    backend: Rc<Backend>,
    text: Text,
    values: Value,
    session: Option<(Rc<Emulator>, Result<Value, String>)>,
    app: Weak<App>,
) -> adw::PreferencesDialog {
    let error_owner = parent.downgrade();
    let dialog = adw::PreferencesDialog::builder()
        .title(text.tr("Settings"))
        .search_enabled(session.is_some())
        .content_width(600)
        .content_height(680)
        .build();
    let page = adw::PreferencesPage::builder()
        .title(text.tr("General"))
        .name("general")
        .icon_name("preferences-system-symbolic")
        .build();
    crate::updates::add_settings(
        &page,
        &dialog,
        backend.clone(),
        app.clone(),
        &text,
        values["check_updates_on_start"].as_bool().unwrap_or(true),
    );
    let boot = adw::PreferencesGroup::builder()
        .title(text.tr("Boot Settings"))
        .description(text.tr("Changes take effect the next time a phone boots."))
        .build();
    for (key, label) in [
        ("persistent_state", "Save Device State"),
        ("virtual_network", "Virtual Network (Calls Unavailable)"),
        ("network_host_time", "Use Computer Clock for Network Time"),
        ("experimental_rex", "Experimental Static REX Controller"),
        ("uim_card_present", "Card Present"),
    ] {
        let row = adw::SwitchRow::builder()
            .title(text.tr(label))
            .active(values[key].as_bool().unwrap_or(key == "uim_card_present"))
            .build();
        let changing = Rc::new(Cell::new(false));
        row.connect_active_notify(glib::clone!(
            #[strong]
            error_owner,
            #[strong]
            backend,
            #[weak]
            dialog,
            #[strong]
            text,
            move |row| {
                if changing.get() {
                    return;
                }
                let active = row.is_active();
                row.set_sensitive(false);
                glib::spawn_future_local(glib::clone!(
                    #[strong]
                    error_owner,
                    #[strong]
                    backend,
                    #[strong]
                    text,
                    #[strong]
                    dialog,
                    #[strong]
                    row,
                    #[strong]
                    changing,
                    async move {
                        if let Err(e) = backend
                            .call("settings.set", json!({"key":key,"value":active}))
                            .await
                        {
                            changing.set(true);
                            row.set_active(!active);
                            changing.set(false);
                            settings_message(
                                &dialog,
                                &error_owner,
                                &text,
                                &text.tr("Settings Error"),
                                &e,
                            );
                        }
                        row.set_sensitive(true);
                    }
                ));
            }
        ));
        boot.add(&row);
    }
    for (key, label, minimum, maximum) in [
        ("network_signal", "Signal Strength (%)", 0.0, 100.0),
        ("network_sid", "SID (0–32767; -1 = Automatic)", -1.0, 32767.0),
        ("network_nid", "NID (0–65535; -1 = Automatic)", -1.0, 65535.0),
        ("uim_sid", "Home SID", 0.0, 32767.0),
        ("uim_nid", "Home NID", 0.0, 65535.0),
    ] {
        let row = adw::SpinRow::with_range(minimum, maximum, 1.0);
        row.set_title(&text.tr(label));
        row.set_value(values[key].as_i64().unwrap_or(if key == "network_signal" { 100 } else { -1 }) as f64);
        let saved = Rc::new(Cell::new(row.value()));
        let changing = Rc::new(Cell::new(false));
        row.connect_value_notify(glib::clone!(
            #[strong] backend,
            #[strong] error_owner,
            #[strong] text,
            #[weak] dialog,
            move |row| {
                if changing.get() { return; }
                let value = row.value().round() as i64;
                changing.set(true);
                row.set_value(value as f64);
                changing.set(false);
                if value == saved.get() as i64 { return; }
                row.set_sensitive(false);
                glib::spawn_future_local(glib::clone!(
                    #[strong] backend,
                    #[strong] error_owner,
                    #[strong] text,
                    #[strong] dialog,
                    #[strong] row,
                    #[strong] saved,
                    #[strong] changing,
                    async move {
                        match backend.call("settings.set", json!({"key":key,"value":value})).await {
                            Ok(_) => saved.set(value as f64),
                            Err(e) => {
                                changing.set(true);
                                row.set_value(saved.get());
                                changing.set(false);
                                settings_message(&dialog, &error_owner, &text, &text.tr("Settings Error"), &e);
                            }
                        }
                        row.set_sensitive(true);
                    }
                ));
            }
        ));
        boot.add(&row);
    }
    let card = adw::PreferencesGroup::builder()
        .title(text.tr("UIM Card"))
        .description(text.tr("Test card profile. Values are stored in the user settings."))
        .build();
    for (key, label) in [("uim_mdn", "MDN"), ("uim_imsi", "IMSI"), ("uim_min", "MIN")] {
        let row = adw::EntryRow::builder().title(text.tr(label))
            .text(values[key].as_str().unwrap_or("")).show_apply_button(true).build();
        let saved = Rc::new(RefCell::new(row.text().to_string()));
        row.connect_apply(glib::clone!(#[strong] backend, #[strong] error_owner, #[strong] text,
            #[weak] dialog, #[strong] saved, move |row| {
                let value = row.text().to_string();
                if value == *saved.borrow() { return; }
                row.set_sensitive(false);
                glib::spawn_future_local(glib::clone!(#[strong] backend, #[strong] error_owner,
                    #[strong] text, #[strong] dialog, #[strong] row, #[strong] saved, async move {
                        match backend.call("settings.set", json!({"key":key,"value":value})).await {
                            Ok(_) => *saved.borrow_mut() = value,
                            Err(e) => { row.set_text(&saved.borrow()); settings_message(&dialog, &error_owner, &text, &text.tr("Settings Error"), &e); }
                        }
                        row.set_sensitive(true);
                    }));
            }));
        card.add(&row);
    }
    let pin_row = adw::ActionRow::builder().title(text.tr("PIN")).build();
    let pin = gtk::PasswordEntry::new();
    pin.set_show_peek_icon(false);
    pin.set_text(values["uim_pin"].as_str().unwrap_or(""));
    pin_row.add_suffix(&pin);
    let pin_apply = gtk::Button::with_label(&text.tr("Apply"));
    pin_row.add_suffix(&pin_apply);
    pin_apply.connect_clicked(glib::clone!(#[strong] backend, #[strong] error_owner,
        #[strong] text, #[weak] dialog, #[strong] pin, #[weak] pin_row, move |_| {
            let value = pin.text().to_string();
            pin_row.set_sensitive(false);
            glib::spawn_future_local(glib::clone!(#[strong] backend, #[strong] error_owner,
                #[strong] text, #[strong] dialog, #[strong] pin_row,
                #[strong] value, async move {
                    if let Err(e) = backend.call("settings.set", json!({"key":"uim_pin","value":value})).await {
                        settings_message(&dialog, &error_owner, &text, &text.tr("Settings Error"), &e);
                    }
                    pin_row.set_sensitive(true);
                }));
        }));
    card.add(&pin_row);
    for (key, label) in [
        ("uim_phonebook", "Phonebook (Name|number, one per line)"),
        ("uim_sms", "SMS records (hex, one per line)"),
    ] {
        let row = adw::ExpanderRow::builder().title(text.tr(label)).build();
        let editor_row = adw::ActionRow::new();
        let view = gtk::TextView::builder().wrap_mode(gtk::WrapMode::WordChar)
            .height_request(100).build();
        let buffer = view.buffer();
        buffer.set_text(values[key].as_str().unwrap_or(""));
        let scroll = gtk::ScrolledWindow::builder().child(&view).hexpand(true).min_content_height(100).build();
        editor_row.add_suffix(&scroll);
        let apply = gtk::Button::with_label(&text.tr("Apply"));
        editor_row.add_suffix(&apply);
        row.add_row(&editor_row);
        apply.connect_clicked(glib::clone!(#[strong] backend, #[strong] error_owner,
            #[strong] text, #[weak] dialog, #[strong] buffer, move |apply| {
                let value = buffer.text(&buffer.start_iter(), &buffer.end_iter(), true).to_string();
                apply.set_sensitive(false);
                glib::spawn_future_local(glib::clone!(#[strong] backend, #[strong] error_owner,
                    #[strong] text, #[strong] dialog, #[strong] apply, #[strong] value, async move {
                        if let Err(e) = backend.call("settings.set", json!({"key":key,"value":value})).await {
                            settings_message(&dialog, &error_owner, &text, &text.tr("Settings Error"), &e);
                        }
                        apply.set_sensitive(true);
                    }));
            }));
        card.add(&row);
    }
    let zones = gtk::StringList::new(&[]);
    zones.append(&text.tr("Automatic"));
    for offset in -32i32..=31 {
        let minutes = offset.abs() * 30;
        zones.append(&format!("UTC{}{:02}:{:02}", if offset < 0 { "-" } else { "+" }, minutes / 60, minutes % 60));
    }
    let zone = adw::ComboRow::builder()
        .title(text.tr("Network Time Zone"))
        .model(&zones)
        .selected((values["network_timezone"].as_i64().unwrap_or(-33) + 33) as u32)
        .build();
    let saved_zone = Rc::new(Cell::new(zone.selected()));
    let zone_changing = Rc::new(Cell::new(false));
    zone.connect_selected_notify(glib::clone!(
        #[strong] backend,
        #[strong] error_owner,
        #[strong] text,
        #[weak] dialog,
        move |row| {
            let selected = row.selected();
            if zone_changing.get() || selected == u32::MAX || selected == saved_zone.get() { return; }
            row.set_sensitive(false);
            glib::spawn_future_local(glib::clone!(
                #[strong] backend,
                #[strong] error_owner,
                #[strong] text,
                #[strong] dialog,
                #[strong] row,
                #[strong] saved_zone,
                #[strong] zone_changing,
                async move {
                    let value = selected as i64 - 33;
                    match backend.call("settings.set", json!({"key":"network_timezone","value":value})).await {
                        Ok(_) => saved_zone.set(selected),
                        Err(e) => {
                            zone_changing.set(true);
                            row.set_selected(saved_zone.get());
                            zone_changing.set(false);
                            settings_message(&dialog, &error_owner, &text, &text.tr("Settings Error"), &e);
                        }
                    }
                    row.set_sensitive(true);
                }
            ));
        }
    ));
    boot.add(&zone);
    let time = adw::EntryRow::builder()
        .title(text.tr("Network Start Time (Blank = Off)"))
        .text(values["network_start_time"].as_str().unwrap_or(""))
        .show_apply_button(true)
        .build();
    time.set_tooltip_text(Some(&text.tr("YYYY-MM-DD HH:MM")));
    let hardware_ready = session.as_ref().is_some_and(|(_, result)| result.is_ok());
    let is_session = session.is_some();
    let session_weak = session
        .as_ref()
        .map(|(emulator, _)| Rc::downgrade(emulator));
    let apply = gio::SimpleAction::new("apply", None);
    let saved_time = Rc::new(RefCell::new(time.text().trim().to_owned()));
    let time_pending = Rc::new(Cell::new(false));
    let hardware_pending = Rc::new(Cell::new(false));
    let time_notice = adw::ActionRow::builder()
        .title(text.tr("Apply the network time or restore its saved value before restarting"))
        .visible(false)
        .build();
    let hardware_time_notice = adw::ActionRow::builder()
        .title(text.tr("Apply the network time or restore its saved value before restarting"))
        .visible(false)
        .build();
    let sync_apply: Rc<dyn Fn()> = Rc::new(glib::clone!(
        #[weak]
        apply,
        #[weak]
        time,
        #[weak]
        time_notice,
        #[weak]
        hardware_time_notice,
        #[strong]
        saved_time,
        #[strong]
        time_pending,
        #[strong]
        hardware_pending,
        move || {
            let dirty = time.text().trim() != saved_time.borrow().as_str();
            let idle = session_weak
                .as_ref()
                .and_then(Weak::upgrade)
                .is_some_and(|emulator| !emulator.busy.get() && !emulator.closing.get());
            time_notice.set_visible(is_session && (dirty || time_pending.get()));
            hardware_time_notice.set_visible(is_session && (dirty || time_pending.get()));
            apply.set_enabled(
                hardware_ready && idle && !dirty && !time_pending.get() && !hardware_pending.get(),
            );
        }
    ));
    time.connect_changed(glib::clone!(
        #[strong]
        sync_apply,
        move |_| sync_apply()
    ));
    sync_apply();
    if let Some(owner_action) = parent
        .lookup_action("settings")
        .and_downcast::<gio::SimpleAction>()
    {
        let handler = owner_action.connect_enabled_notify(glib::clone!(
            #[strong]
            sync_apply,
            move |_| sync_apply()
        ));
        let handler = Cell::new(Some(handler));
        dialog.connect_closed(move |_| {
            if let Some(handler) = handler.take() {
                owner_action.disconnect(handler);
            }
        });
    }
    time.connect_apply(glib::clone!(
        #[strong]
        error_owner,
        #[strong]
        backend,
        #[weak]
        dialog,
        #[strong]
        text,
        #[strong]
        saved_time,
        #[strong]
        time_pending,
        #[strong]
        sync_apply,
        move |row| {
            if time_pending.replace(true) {
                return;
            }
            row.set_sensitive(false);
            sync_apply();
            let value = row.text().trim().to_owned();
            glib::spawn_future_local(glib::clone!(
                #[strong]
                error_owner,
                #[strong]
                backend,
                #[strong]
                dialog,
                #[strong]
                row,
                #[strong]
                text,
                #[strong]
                saved_time,
                #[strong]
                time_pending,
                #[strong]
                sync_apply,
                async move {
                    if let Err(e) = backend
                        .call(
                            "settings.set",
                            json!({"key":"network_start_time","value":value.clone()}),
                        )
                        .await
                    {
                        settings_message(
                            &dialog,
                            &error_owner,
                            &text,
                            &text.tr("Settings Error"),
                            &e,
                        );
                        row.add_css_class("error");
                    } else {
                        *saved_time.borrow_mut() = value;
                        row.remove_css_class("error");
                    }
                    time_pending.set(false);
                    row.set_sensitive(true);
                    sync_apply();
                }
            ));
        }
    ));
    boot.add(&time);
    boot.add(&time_notice);
    page.add(&boot);
    page.add(&card);
    let battery_group = adw::PreferencesGroup::builder()
        .description(text.tr("Changes apply immediately on supported phones."))
        .build();
    let choices: Vec<String> = std::iter::once(text.tr("Default"))
        .chain((0..=100).map(|level| format!("{level}%")))
        .collect();
    let model = gtk::StringList::new(&choices.iter().map(String::as_str).collect::<Vec<_>>());
    let saved_battery = Rc::new(Cell::new(
        (values["battery_level"].as_i64().unwrap_or(-1) + 1) as u32,
    ));
    let battery = adw::ComboRow::builder()
        .title(text.tr("Battery level"))
        .model(&model)
        .selected(saved_battery.get())
        .enable_search(true)
        .build();
    let updating_battery = Rc::new(Cell::new(false));
    battery.connect_selected_notify(glib::clone!(
        #[strong]
        backend,
        #[strong]
        text,
        #[strong]
        error_owner,
        #[strong]
        app,
        #[weak]
        dialog,
        move |row| {
            if updating_battery.get() {
                return;
            }
            let selected = row.selected();
            row.set_sensitive(false);
            glib::spawn_future_local(glib::clone!(
                #[strong]
                backend,
                #[strong]
                text,
                #[strong]
                error_owner,
                #[strong]
                app,
                #[strong]
                dialog,
                #[strong]
                row,
                #[strong]
                saved_battery,
                #[strong]
                updating_battery,
                async move {
                    match backend
                        .call(
                            "settings.set",
                            json!({"key":"battery_level","value":i64::from(selected)-1}),
                        )
                        .await
                    {
                        Ok(_) => {
                            saved_battery.set(selected);
                            if let Some(app) = app.upgrade() {
                                if let Err(error) =
                                    app.refresh_battery(&backend, i64::from(selected) - 1).await
                                {
                                    settings_message(
                                        &dialog,
                                        &error_owner,
                                        &text,
                                        &text.tr("Settings Error"),
                                        &error,
                                    );
                                }
                            }
                        }
                        Err(error) => {
                            updating_battery.set(true);
                            row.set_selected(saved_battery.get());
                            updating_battery.set(false);
                            settings_message(
                                &dialog,
                                &error_owner,
                                &text,
                                &text.tr("Settings Error"),
                                &error,
                            );
                        }
                    }
                    row.set_sensitive(true);
                }
            ));
        }
    ));
    battery_group.add(&battery);
    page.add(&battery_group);
    let appearance = adw::PreferencesGroup::new();
    let languages = ["auto", "ko", "en"];
    let model = gtk::StringList::new(&[
        &text.tr("Automatic (System)"),
        &text.tr("Korean"),
        &text.tr("English"),
    ]);
    let language = adw::ComboRow::builder()
        .title(text.tr("Language"))
        .model(&model)
        .selected(
            languages
                .iter()
                .position(|s| Some(*s) == values["ui_language"].as_str())
                .unwrap_or(0) as u32,
        )
        .build();
    let language_saved = Rc::new(Cell::new(language.selected()));
    let language_changing = Rc::new(Cell::new(false));
    let icon_changing = Rc::new(Cell::new(false));
    let icon = adw::ComboRow::builder()
        .title(text.tr("App Icon"))
        .model(&gtk::StringList::new(&[
            &text.tr("Full"),
            &text.tr("Simple (MSM5)"),
        ]))
        .selected(u32::from(crate::icons::simple()))
        .build();
    let hardware_emulator = session
        .as_ref()
        .map(|(emulator, _)| Rc::downgrade(emulator));
    let session_hardware = session
        .as_ref()
        .and_then(|(_, hardware)| hardware.as_ref().ok().cloned());
    let hardware_field_titles = Rc::new(std::cell::RefCell::new(std::collections::HashMap::<
        String,
        gtk::Widget,
    >::new()));
    let hardware_group_titles = Rc::new(std::cell::RefCell::new(
        Vec::<(Vec<String>, gtk::Widget)>::new(),
    ));
    let dialog_language = Rc::new(std::cell::RefCell::new((
        values["ui_language"].as_str().unwrap_or("auto").to_owned(),
        text.language(),
    )));
    let dialog_weak = dialog.downgrade();
    if let Some(app) = app.upgrade() {
        let action = app.language.clone();
        let handler = action.connect_state_notify(glib::clone!(
            #[weak]
            dialog,
            #[strong]
            dialog_language,
            #[strong]
            dialog_weak,
            #[strong]
            language,
            #[strong]
            language_changing,
            #[strong]
            language_saved,
            #[strong]
            icon,
            #[strong]
            icon_changing,
            #[strong]
            text,
            #[strong]
            hardware_emulator,
            #[strong]
            session_hardware,
            #[strong]
            hardware_field_titles,
            #[strong]
            hardware_group_titles,
            #[strong]
            error_owner,
            move |action| {
                let Some((requested, effective)) = action
                    .state()
                    .and_then(|state| state.get::<(String, String)>())
                else {
                    return;
                };
                let target_state = (requested.clone(), effective.clone());
                let previous = dialog_language.replace(target_state.clone());
                if previous == target_state {
                    return;
                }
                let old_text = Text::new(&previous.1);
                let new_text = Text::new(&effective);
                text.set_language(&effective);
                // shortcut: Read single-line POT msgids only; parse PO continuation strings if UI messages span lines.
                let translations = include_str!("../po/msm5xxx.pot")
                    .lines()
                    .filter_map(|line| line.strip_prefix("msgid "))
                    .filter_map(|value| serde_json::from_str::<String>(value).ok())
                    .filter(|msgid| !msgid.is_empty() && !msgid.contains('\n'))
                    .map(|msgid| (old_text.tr(&msgid), new_text.tr(&msgid)))
                    .collect::<std::collections::HashMap<_, _>>();
                let mut pending = vec![dialog.clone().upcast::<gtk::Widget>()];
                while let Some(widget) = pending.pop() {
                    for property in ["title", "description", "tooltip-text"] {
                        if widget.find_property(property).is_some_and(|spec| {
                            spec.value_type() == String::static_type()
                                && spec.flags().contains(
                                    glib::ParamFlags::READABLE | glib::ParamFlags::WRITABLE,
                                )
                                && !spec.flags().contains(glib::ParamFlags::CONSTRUCT_ONLY)
                        }) && let Ok(Some(value)) =
                            widget.property_value(property).get::<Option<String>>()
                            && let Some(translated) = translations.get(&value)
                        {
                            widget.set_property(property, translated);
                        }
                    }
                    let mut child = widget.first_child();
                    while let Some(node) = child {
                        child = node.next_sibling();
                        pending.push(node);
                    }
                }

                let selected = languages
                    .iter()
                    .position(|candidate| *candidate == requested.as_str())
                    .unwrap_or(0) as u32;
                language_changing.set(true);
                language.set_model(Some(&gtk::StringList::new(&[
                    &new_text.tr("Automatic (System)"),
                    &new_text.tr("Korean"),
                    &new_text.tr("English"),
                ])));
                language.set_selected(selected);
                language_saved.set(selected);
                language_changing.set(false);
                let selected = icon.selected();
                icon_changing.set(true);
                icon.set_model(Some(&gtk::StringList::new(&[
                    &new_text.tr("Full"),
                    &new_text.tr("Simple (MSM5)"),
                ])));
                icon.set_selected(selected);
                icon_changing.set(false);

                if let (Some(emulator), Some(old_hardware)) = (
                    hardware_emulator.as_ref().and_then(std::rc::Weak::upgrade),
                    session_hardware.clone(),
                ) {
                    let dialog_language = dialog_language.clone();
                    let hardware_field_titles = hardware_field_titles.clone();
                    let hardware_group_titles = hardware_group_titles.clone();
                    let error_owner = error_owner.clone();
                    let dialog_weak = dialog_weak.clone();
                    let target_state = target_state.clone();
                    let new_text = new_text.clone();
                    glib::spawn_future_local(async move {
                        let result = emulator.backend.call("session.settings", json!({})).await;
                        if *dialog_language.borrow() != target_state
                            || dialog_weak.upgrade().is_none()
                        {
                            return;
                        }
                        match result {
                            Ok(new_hardware) => {
                                let new_sections = new_hardware["sections"]
                                    .as_array()
                                    .cloned()
                                    .unwrap_or_default();
                                for old_section in
                                    old_hardware["sections"].as_array().into_iter().flatten()
                                {
                                    let names = old_section["fields"]
                                        .as_array()
                                        .into_iter()
                                        .flatten()
                                        .filter_map(|field| {
                                            field["name"].as_str().map(str::to_owned)
                                        })
                                        .collect::<Vec<_>>();
                                    for name in &names {
                                        let new_field = new_sections
                                            .iter()
                                            .flat_map(|section| {
                                                section["fields"].as_array().into_iter().flatten()
                                            })
                                            .find(|field| field["name"] == *name);
                                        if let Some(label) =
                                            new_field.and_then(|field| field["label"].as_str())
                                            && let Some(widget) =
                                                hardware_field_titles.borrow().get(name)
                                        {
                                            widget.set_property("title", label);
                                        }
                                    }
                                    if let Some(section) = new_sections.iter().find(|section| {
                                        section["fields"].as_array().into_iter().flatten().any(
                                            |field| {
                                                field["name"].as_str().is_some_and(|name| {
                                                    names.iter().any(|n| n == name)
                                                })
                                            },
                                        )
                                    }) && let Some(title) = section["title"].as_str()
                                        && let Some((_, widget)) = hardware_group_titles
                                            .borrow()
                                            .iter()
                                            .find(|(group_names, _)| group_names == &names)
                                    {
                                        widget.set_property("title", title);
                                    }
                                }
                            }
                            Err(error) => {
                                if let Some(dialog) = dialog_weak.upgrade() {
                                    settings_message(
                                        &dialog,
                                        &error_owner,
                                        &new_text,
                                        &new_text.tr("Settings Error"),
                                        &error,
                                    );
                                }
                            }
                        }
                    });
                }
            }
        ));
        let close_action = action.clone();
        let handler = Rc::new(std::cell::RefCell::new(Some(handler)));
        let close_handler = handler.clone();
        dialog.connect_closed(move |_| {
            if let Some(handler) = close_handler.borrow_mut().take() {
                close_action.disconnect(handler);
            }
        });
    }
    language.connect_selected_notify(glib::clone!(
        #[strong]
        error_owner,
        #[strong]
        language_saved,
        #[strong]
        language_changing,
        #[strong]
        backend,
        #[strong]
        app,
        #[weak]
        dialog,
        #[strong]
        text,
        move |row| {
            if language_changing.get() {
                return;
            }
            let selected = row.selected();
            let Some(value) = languages.get(selected as usize).copied() else {
                return;
            };
            row.set_sensitive(false);
            glib::spawn_future_local(glib::clone!(
                #[strong]
                error_owner,
                #[strong]
                language_saved,
                #[strong]
                language_changing,
                #[strong]
                backend,
                #[strong]
                app,
                #[strong]
                dialog,
                #[strong]
                row,
                #[strong]
                text,
                async move {
                    match backend
                        .call("settings.set", json!({"key":"ui_language","value":value}))
                        .await
                    {
                        Ok(_) => {
                            language_saved.set(selected);
                            let result = match app.upgrade() {
                                Some(app) => app.refresh_language(&backend).await,
                                None => Err("The application is closing".into()),
                            };
                            if let Err(error) = result {
                                settings_message(
                                    &dialog,
                                    &error_owner,
                                    &text,
                                    &text.tr("Settings Error"),
                                    &error,
                                );
                            }
                        }
                        Err(e) => {
                            language_changing.set(true);
                            row.set_selected(language_saved.get());
                            language_changing.set(false);
                            settings_message(
                                &dialog,
                                &error_owner,
                                &text,
                                &text.tr("Settings Error"),
                                &e,
                            );
                        }
                    }
                    row.set_sensitive(true);
                }
            ));
        }
    ));
    appearance.add(&language);
    icon.connect_selected_notify(glib::clone!(
        #[strong]
        error_owner,
        #[strong]
        icon_changing,
        #[weak]
        dialog,
        #[strong]
        text,
        move |row| {
            if icon_changing.get() {
                return;
            }
            let previous = u32::from(crate::icons::simple());
            let simple = row.selected() == 1;
            row.set_sensitive(false);
            glib::spawn_future_local(glib::clone!(
                #[strong]
                error_owner,
                #[strong]
                icon_changing,
                #[strong]
                dialog,
                #[strong]
                text,
                #[strong]
                row,
                async move {
                    if let Err(e) = crate::icons::save(simple).await {
                        icon_changing.set(true);
                        row.set_selected(previous);
                        icon_changing.set(false);
                        settings_message(
                            &dialog,
                            &error_owner,
                            &text,
                            &text.tr("Settings Error"),
                            &text.tr(&e),
                        );
                    }
                    row.set_sensitive(true);
                }
            ));
        }
    ));
    appearance.add(&icon);
    page.add(&appearance);
    dialog.add(&page);
    if let Some((emulator, hardware)) = session {
        let fields = Rc::new(std::cell::RefCell::new(Vec::<(String, Field)>::new()));
        let hardware_page = adw::PreferencesPage::builder()
            .title(text.tr("Hardware"))
            .name("hardware")
            .icon_name("computer-symbolic")
            .build();
        let hardware_ready = hardware.is_ok();
        if let Ok(hardware) = &hardware {
            for section in hardware["sections"].as_array().unwrap_or(&vec![]) {
                let group = adw::PreferencesGroup::builder()
                    .title(section["title"].as_str().unwrap_or(""))
                    .build();
                let section_names = section["fields"]
                    .as_array()
                    .unwrap_or(&vec![])
                    .iter()
                    .filter_map(|field| field["name"].as_str().map(str::to_owned))
                    .collect::<Vec<_>>();
                for field in section["fields"].as_array().unwrap_or(&vec![]) {
                    let title = field["label"].as_str().unwrap_or("");
                    let value = field["value"].as_str().unwrap_or("");
                    let name = field["name"].as_str().unwrap_or("").to_owned();
                    if let Some(choices) = field["choices"].as_array() {
                        let choices: Vec<String> = choices
                            .iter()
                            .filter_map(|v| v.as_str().map(str::to_owned))
                            .collect();
                        let strings = gtk::StringList::new(
                            &choices.iter().map(String::as_str).collect::<Vec<_>>(),
                        );
                        let row = adw::ComboRow::builder()
                            .title(title)
                            .model(&strings)
                            .selected(choices.iter().position(|s| s == value).unwrap_or(0) as u32)
                            .build();
                        group.add(&row);
                        hardware_field_titles
                            .borrow_mut()
                            .insert(name.clone(), row.clone().upcast());
                        fields
                            .borrow_mut()
                            .push((name, Field::Choice(row, choices)));
                    } else {
                        let row = adw::EntryRow::builder().title(title).text(value).build();
                        group.add(&row);
                        hardware_field_titles
                            .borrow_mut()
                            .insert(name.clone(), row.clone().upcast());
                        fields.borrow_mut().push((name, Field::Entry(row)));
                    }
                }
                hardware_group_titles
                    .borrow_mut()
                    .push((section_names, group.clone().upcast()));
                hardware_page.add(&group);
            }
        }
        if let Err(message) = hardware {
            let group = adw::PreferencesGroup::builder()
                .description(&message)
                .build();
            hardware_page.add(&group);
        }
        dialog.add(&hardware_page);
        let time_guidance = adw::PreferencesGroup::new();
        time_guidance.add(&hardware_time_notice);
        hardware_page.add(&time_guidance);
        sync_apply();
        let action_group = gio::SimpleActionGroup::new();
        action_group.add_action(&apply);
        dialog.insert_action_group("settings", Some(&action_group));
        let mut apply_rows = Vec::new();
        for page in [&page, &hardware_page] {
            let actions = adw::PreferencesGroup::new();
            let row = adw::ButtonRow::builder()
                .title(text.tr("Apply and Restart"))
                .start_icon_name("view-refresh-symbolic")
                .action_name("settings.apply")
                .build();
            row.add_css_class("suggested-action");
            apply_rows.push(row.downgrade());
            actions.add(&row);
            page.add(&actions);
        }
        let apply_rows = Rc::new(apply_rows);
        apply.connect_activate(glib::clone!(
            #[strong]
            apply_rows,
            #[strong]
            error_owner,
            #[weak]
            dialog,
            #[weak]
            emulator,
            #[strong]
            backend,
            #[strong]
            text,
            #[strong]
            time,
            #[strong]
            saved_time,
            #[strong]
            time_pending,
            #[strong]
            hardware_pending,
            #[strong]
            sync_apply,
            move |action, _| {
                if !hardware_ready
                    || emulator.busy.get()
                    || emulator.closing.get()
                    || time_pending.get()
                    || hardware_pending.get()
                    || time.text().trim() != saved_time.borrow().as_str()
                {
                    sync_apply();
                    return;
                }
                hardware_pending.set(true);
                time.set_sensitive(false);
                sync_apply();
                emulator.release_all();
                emulator.busy.set(true);
                emulator.update_controls();
                action.set_enabled(false);
                for row in apply_rows.iter().filter_map(glib::WeakRef::upgrade) {
                    row.set_title(&text.tr("Applying Settings…"));
                }
                for (_, field) in fields.borrow().iter() {
                    field.set_sensitive(false);
                }
                let values: serde_json::Map<String, Value> = fields
                    .borrow()
                    .iter()
                    .map(|(name, field)| (name.clone(), json!(field.value())))
                    .collect();
                glib::spawn_future_local(glib::clone!(
                    #[strong]
                    fields,
                    #[strong]
                    apply_rows,
                    #[strong]
                    error_owner,
                    #[strong]
                    dialog,
                    #[strong]
                    emulator,
                    #[strong]
                    time,
                    #[strong]
                    hardware_pending,
                    #[strong]
                    sync_apply,
                    #[strong]
                    backend,
                    #[strong]
                    text,
                    async move {
                        match backend
                            .call("session.apply_settings", json!({"values":values}))
                            .await
                        {
                            Ok(_) => {
                                emulator.busy.set(false);
                                dialog.close();
                                emulator.restart();
                            }
                            Err(e) => {
                                emulator.busy.set(false);
                                emulator.update_controls();
                                hardware_pending.set(false);
                                time.set_sensitive(true);
                                sync_apply();
                                for (_, field) in fields.borrow().iter() {
                                    field.set_sensitive(true);
                                }
                                for row in apply_rows.iter().filter_map(glib::WeakRef::upgrade) {
                                    row.set_title(&text.tr("Apply and Restart"));
                                }
                                settings_message(
                                    &dialog,
                                    &error_owner,
                                    &text,
                                    &text.tr("Settings Error"),
                                    &e,
                                );
                            }
                        }
                    }
                ));
            }
        ));
    }
    dialog
}

fn settings_message(
    dialog: &adw::PreferencesDialog,
    owner: &glib::WeakRef<adw::ApplicationWindow>,
    text: &Text,
    heading: &str,
    body: &str,
) {
    if dialog.is_mapped() {
        widgets::alert(dialog, text, heading, body);
    } else if let Some(parent) = owner.upgrade() {
        widgets::alert(&parent, text, heading, body);
    }
}
