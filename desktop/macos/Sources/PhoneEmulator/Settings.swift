import SwiftUI

struct ApplicationSettings: View {
    @ObservedObject var library: LibraryModel
    var body: some View {
        Group {
            if let model = library.settingsEmulator, !model.session.closed {
                DeviceSettings(session: model.session, library: library)
                    .id(model.session.firmware.id)
            } else {
                GeneralSettings(library: library).frame(width: 560, height: 540)
            }
        }
        .focusedSceneValue(\.desktopScene, .settings)
        .background {
            #if DEBUG
            WindowAccessor { library.settingsWindow = $0 }
                .frame(width: 0, height: 0).allowsHitTesting(false)
            #endif
        }
    }
}

struct GeneralSettings: View {
    @ObservedObject private var appearance = AppPreferences.shared
    @ObservedObject var library: LibraryModel
    @State private var networkDraft: [String: String] = [:]
    @State private var uimDraft: [String: String] = [:]
    var body: some View {
        Form {
            Section {
                settingToggle("persistent_state")
                settingToggle("virtual_network")
                settingToggle("network_host_time")
                ForEach(["network_signal", "network_sid", "network_nid"], id: \.self) { key in
                    LabeledContent(L(key)) {
                        HStack {
                            TextField("", text: Binding(
                                get: { networkDraft[key] ?? String(library.settings[key]?.int ?? (key == "network_signal" ? 100 : -1)) },
                                set: { networkDraft[key] = $0 }))
                                .accessibilityLabel(Text(L(key)))
                            Button(L("apply")) {
                                if let value = Int(networkDraft[key] ?? "") { save(key, .number(Double(value))) }
                            }.disabled(Int(networkDraft[key] ?? "") == nil)
                        }
                    }.disabled(library.generalSettingsSaving)
                }
                Picker(L("network_timezone"), selection: Binding(
                    get: { library.settings["network_timezone"]?.int ?? -33 },
                    set: { save("network_timezone", .number(Double($0))) })) {
                    Text(L("network_automatic")).tag(-33)
                    ForEach(-32..<32, id: \.self) { offset in
                        let minutes = abs(offset) * 30
                        Text(String(format: "UTC%@%02d:%02d", offset < 0 ? "-" : "+", minutes / 60, minutes % 60)).tag(offset)
                    }
                }.disabled(library.generalSettingsSaving)
                HStack(alignment: .firstTextBaseline) {
                    TextField(L("network_start_time"), text: Binding(
                        get: { library.networkTimeDraft ?? library.settings["network_start_time"]?.string ?? "" },
                        set: { library.networkTimeDraft = $0 }
                    ))
                        .disabled(library.generalSettingsSaving)
                        .accessibilityLabel(Text(L("network_start_time")))
                        .help(L("time_format"))
                        .accessibilityHint(L("time_format"))
                    Button(L("apply")) { saveTime() }.disabled(library.generalSettingsSaving)
                }
                settingToggle("experimental_rex")
            } footer: { Text(L("settings_notice")) }
            Section {
                settingToggle("uim_card_present")
                ForEach(["uim_mdn", "uim_imsi", "uim_min", "uim_sid", "uim_nid",
                         "uim_pin", "uim_phonebook", "uim_sms"], id: \.self) { key in
                    cardField(key)
                }
            } footer: { Text(L("settings_notice")) }
            Section {
                Picker(L("battery_level"), selection: Binding(
                    get: { library.settings["battery_level"]?.int ?? -1 },
                    set: { save("battery_level", .integer($0)) })) {
                    Text(L("battery_default")).tag(-1)
                    ForEach(0...100, id: \.self) { Text("\($0)%").tag($0) }
                }.disabled(library.generalSettingsSaving)
            } footer: { Text(L("battery_live")) }
            Section {
                Picker(L("ui_language"), selection: Binding(get: { library.settings["ui_language"]?.string ?? "auto" }, set: { save("ui_language", .string($0)) })) {
                    Text(L("auto_system")).tag("auto")
                    Text(L("korean")).tag("ko")
                    Text(L("english_language")).tag("en")
                }
                .disabled(library.generalSettingsSaving)
            } footer: { Text(L("language_notice")) }
            Section {
                Picker(L("app_icon"), selection: Binding(get: { appearance.iconStyle }, set: { style in
                    Task { do { try await appearance.setIcon(style) } catch { library.generalSettingsError = error.localizedDescription } }
                })) {
                    Text(L("icon_full")).tag(AppIconStyle.full)
                    Text(L("icon_simple")).tag(AppIconStyle.simple)
                }
            }
            UpdatePreferences()
            if library.generalSettingsSaving { ProgressView(L("saving")) }
            if !library.generalSettingsStatus.isEmpty {
                Text(library.generalSettingsStatus).foregroundStyle(.secondary).accessibilityLabel(library.generalSettingsStatus)
            }
            ErrorBanner(message: library.generalSettingsError)
        }.formStyle(.grouped)
            .task {
                do { try await library.loadSettings() }
                catch { library.generalSettingsError = error.localizedDescription }
            }
    }
    private func cardField(_ key: String) -> some View {
        let numeric = key == "uim_sid" || key == "uim_nid"
        let text = Binding<String>(
            get: { uimDraft[key] ?? (numeric ? String(library.settings[key]?.int ?? 0)
                                             : library.settings[key]?.string ?? "") },
            set: { uimDraft[key] = $0 })
        return LabeledContent(L(key)) {
            HStack {
                Group {
                    if key == "uim_pin" {
                        SecureField("", text: text)
                    } else if key == "uim_phonebook" || key == "uim_sms" {
                        TextEditor(text: text).frame(height: 66)
                    } else {
                        TextField("", text: text)
                    }
                }.accessibilityLabel(Text(L(key)))
                Button(L("apply")) {
                    if numeric {
                        if let number = Int(text.wrappedValue) { save(key, .integer(number)) }
                    } else {
                        save(key, .string(text.wrappedValue))
                    }
                }.disabled(uimDraft[key] == nil || (numeric && Int(text.wrappedValue) == nil))
            }
        }.disabled(library.generalSettingsSaving)
    }
    private func settingToggle(_ key: String) -> some View {
        Toggle(L(key), isOn: Binding(get: { library.settings[key]?.bool ?? false }, set: { save(key, .bool($0)) })).disabled(library.generalSettingsSaving)
    }
    private func save(_ key: String, _ value: JSON) {
        guard !library.generalSettingsSaving else { return }
        library.generalSettingsSaving = true
        library.generalSettingsError = ""; library.generalSettingsStatus = ""
        Task {
            defer { library.generalSettingsSaving = false }
            do {
                try await library.set(key, value: value)
                if key == "network_start_time", library.networkTimeDraft == value.string {
                    library.networkTimeDraft = nil
                }
                library.generalSettingsStatus = L("saved")
            } catch { library.generalSettingsError = error.localizedDescription }
        }
    }
    private func saveTime() {
        save("network_start_time", .string(library.networkTimeDraft ?? library.settings["network_start_time"]?.string ?? ""))
    }
}

struct DeviceSettings: View {
    @ObservedObject var session: SessionModel
    @ObservedObject var library: LibraryModel
    @State private var loading = true
    @State private var selectedTab = 1
    private var firmwareID: String { session.firmware.id }
    private var applying: Bool { library.applyingHardware.contains(firmwareID) }
    private var sections: [JSON] { library.hardwareSections[firmwareID] ?? [] }
    private var values: [String: String] {
        var values: [String: String] = [:]
        for section in sections {
            for field in section["fields"].array { values[field["name"].string] = field["value"].text }
        }
        return values.merging(library.hardwareDrafts[firmwareID] ?? [:]) { _, draft in draft }
    }
    var body: some View {
        VStack(spacing: 0) {
            Text(session.title).font(.headline).padding()
            TabView(selection: $selectedTab) {
                GeneralSettings(library: library).tag(0).tabItem { Text(L("general")) }
                VStack(spacing: 0) {
                    if loading { ProgressView(L("detecting")).padding() }
                    ErrorBanner(message: library.hardwareErrors[firmwareID] ?? "")
                    Form {
                        ForEach(sections, id: \.selfID) { section in
                            Section(section["title"].string) {
                                ForEach(section["fields"].array, id: \.selfID) { field in
                                    let name = field["name"].string
                                    let binding = Binding(get: { values[name] ?? field["value"].text }, set: {
                                        guard !applying else { return }
                                        library.hardwareDrafts[firmwareID, default: [:]][name] = $0
                                    })
                                    if field["choices"].isNull {
                                        TextField(field["label"].string, text: binding)
                                            .accessibilityLabel(Text(field["label"].string))
                                    } else {
                                        Picker(field["label"].string, selection: binding) {
                                            ForEach(field["choices"].array.map(\.string), id: \.self) { choice in Text(choice).tag(choice) }
                                        }.accessibilityLabel(Text(field["label"].string))
                                    }
                                }
                            }
                        }
                    }.formStyle(.grouped).disabled(applying)
                    HStack {
                        Spacer()
                        Button(L("apply_restart")) { apply() }.disabled(loading || applying || sections.isEmpty || session.busy)
                    }.padding()
                }.tag(1).tabItem { Text(L("hardware")) }
            }

        }.frame(width: 600, height: 640)
        .task {
            if !applying {
                do {
                    library.hardwareSections[firmwareID] = try await session.backend.call("session.settings")["sections"].array
                } catch { library.hardwareErrors[firmwareID] = error.localizedDescription }
            }
            loading = false
        }
    }
    private func apply() {
        guard !loading, !applying, !session.busy else { return }
        let id = firmwareID, submittedValues = values
        library.applyingHardware.insert(id)
        library.hardwareErrors[id] = ""
        Task {
            defer { library.applyingHardware.remove(id) }
            do {
                _ = try await session.backend.call("session.apply_settings", ["values": .object(submittedValues.mapValues(JSON.string))])
                await session.reboot()
                guard session.error.isEmpty else { library.hardwareErrors[id] = session.error; return }
                library.hardwareSections[id] = try await session.backend.call("session.settings")["sections"].array
                library.hardwareDrafts.removeValue(forKey: id)
            } catch {
                library.hardwareErrors[id] = error.localizedDescription
                session.error = error.localizedDescription
            }
        }
    }
}

struct MappingView: View {
    @ObservedObject var session: SessionModel
    let bit: Int
    let title: String
    @Environment(\.dismiss) var dismiss
    @State private var value = ""
    @State private var error = ""
    @State private var busy = true
    @State private var original: Int?
    @State private var hasOverride = false
    @FocusState private var focused: Bool
    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text(L("edit_input") + " · " + title).font(.title2)
            Text(L("original_value") + ": " + (original.map { String(format: "0x%02X", $0) } ?? L("none")))
            TextField(L("key_value"), text: $value).focused($focused)
                .disabled(busy || session.settingsWritePending)
                .accessibilityLabel(Text(L("key_value")))
                .accessibilityHint(Text(L("key_help")))
            Text(L("key_help")).font(.callout).foregroundStyle(.secondary)
            ErrorBanner(message: error.isEmpty ? session.settingsWriteError : error)
            if session.settingsWritePending {
                ProgressView(L("saving"))
                Text(L("close_keeps_applying")).font(.callout)
            } else if !session.settingsStatus.isEmpty {
                Text(session.settingsStatus).foregroundStyle(.secondary)
            }
            HStack {
                Button(L("restore_original")) { value = ""; save() }.disabled(busy || session.settingsWritePending || !hasOverride)
                Spacer()
                Button(L(session.settingsWritePending ? "close" : "cancel")) { dismiss() }.keyboardShortcut(.cancelAction)
                Button(L("apply")) { save() }.keyboardShortcut(.defaultAction).disabled(busy || session.settingsWritePending)
            }
        }.padding(24).frame(width: 420)
            .task {
                do {
                    let existing = try await session.backend.call("session.key_mapping", ["bit": .integer(bit)])
                    let detected = try await session.backend.call("session.key_default", ["bit": .integer(bit)])
                    original = detected.isNull ? nil : detected.int
                    hasOverride = !existing.isNull
                    value = (hasOverride ? existing.int : original).map { String(format: "0x%02X", $0) } ?? ""
                } catch { self.error = error.localizedDescription }
                busy = false; focused = true
            }
    }
    private func save() {
        guard !busy, !session.settingsWritePending else { return }
        let submittedValue = value, presentation = session.sheetGeneration
        busy = true; error = ""
        session.settingsWritePending = true
        session.settingsWriteError = ""; session.settingsStatus = ""
        Task {
            defer { busy = false; session.settingsWritePending = false }
            do {
                let result = try await session.backend.call("session.set_key_mapping", ["bit": .integer(bit), "value": .string(submittedValue), "clear_if_default": .bool(true)])
                if result.isNull { session.mapped.remove(bit) } else { session.mapped.insert(bit) }
                session.settingsStatus = L("edit_input") + " · " + title + ": " + L("saved")
                if session.sheetGeneration == presentation { session.sheet = nil }
            } catch {
                session.settingsWriteError = error.localizedDescription
                session.error = error.localizedDescription
            }
        }
    }
}

struct NetworkTimeView: View {
    @ObservedObject var session: SessionModel
    @ObservedObject var library: LibraryModel
    @Environment(\.dismiss) var dismiss
    @State private var value = ""
    @State private var busy = false
    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text(L("network_time_title")).font(.title2)
            TextField(L("network_start_time"), text: $value)
                .disabled(busy || session.settingsWritePending)
                .accessibilityLabel(Text(L("network_start_time")))
                .accessibilityHint(Text(L("time_format")))
            Text(L("time_format")).foregroundStyle(.secondary)
            ErrorBanner(message: session.settingsWriteError)
            if session.settingsWritePending {
                ProgressView(L("saving"))
                Text(L("close_keeps_applying")).font(.callout)
            } else if !session.settingsStatus.isEmpty {
                Text(session.settingsStatus).foregroundStyle(.secondary)
            }
            HStack {
                Spacer()
                Button(L(session.settingsWritePending ? "close" : "cancel")) { dismiss() }.keyboardShortcut(.cancelAction)
                Button(L("apply")) { apply() }.keyboardShortcut(.defaultAction).disabled(busy || session.settingsWritePending)
            }
        }.padding(24).frame(width: 440)
        .onAppear { value = library.settings["network_start_time"]?.string ?? "" }
    }
    private func apply() {
        guard !busy, !session.settingsWritePending else { return }
        let submittedValue = value, presentation = session.sheetGeneration
        busy = true
        session.settingsWritePending = true
        session.settingsWriteError = ""; session.settingsStatus = ""
        Task {
            defer { busy = false; session.settingsWritePending = false }
            do {
                try await library.setNetworkTime(submittedValue)
                _ = try await session.backend.call("session.network_time")
                session.settingsStatus = L("network_time_title") + ": " + L("saved")
                if session.sheetGeneration == presentation { session.sheet = nil }
            } catch {
                session.settingsWriteError = error.localizedDescription
                session.error = error.localizedDescription
            }
        }
    }
}
