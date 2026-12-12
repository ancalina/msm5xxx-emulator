import SwiftUI
import UniformTypeIdentifiers
import CryptoKit
import AVFoundation
import UIKit

struct ContentView: View {
    @Environment(\.scenePhase) private var scenePhase
    @StateObject private var engine = QEMUEngine()
    @StateObject private var library = FirmwareLibraryStore()
    @State private var showingLibrary = !ContentView.bypassLibraryOnLaunch()
    @State private var runningLibraryID = ""
    @AppStorage("active_library_id") private var activeLibraryID = ""
    @State private var firmware: URL?
    @State private var message = ""
    @State private var preparingFirmware = false
    @State private var refreshTimer: Timer?
    @State private var lastMaintenance = Date.distantPast
    @State private var jit = QEMUEngine.jitAvailable
    @State private var showingSettings = false
    @State private var availableVersion = ""
    @State private var showingUpdateNotice = false
    @State private var showingSettingsNotice = false
    @State private var settingsNotice = ""
    @State private var settingsApplying = false
    @State private var settingsPresentation = UUID()
    @State private var showingCapture = false
    @State private var captureImage: UIImage?
    @State private var captureFailure: String?
    @State private var captureDidDismiss = true
    @State private var capturePresentation = UUID()
    @State private var showingTime = false
    @State private var timeDraft = Date()
    @AppStorage("show_secondary") private var showingSecondary = false
    @State private var showingSwitchAlert = false
    @State private var pendingFirmwareSwitch: (() -> Void)?
    @State private var editingMapping = false
    @State private var mappingBit = 0
    @State private var mappingValue = ""
    @State private var mappingOriginal: Int?
    @State private var mappingHasOverride = false
    @State private var showingMapping = false
    @State private var keypadPage = 0
    @State private var firmwareIdentity = ""
    @State private var detailedValues: [String: String] = [:]
    private static let detailBounds = [0, 5, 13, 16, 20, 28, 33, 41]
    private static let detailFields = ["model", "chipset", "width", "height", "board_revision", "image_offset", "load_address", "flash_size", "ram_base", "ram_size", "ram_image_offset", "ram_image_size", "entry", "framebuffer_address", "framebuffer_stride", "framebuffer_format", "board_revision_register", "board_revision_value", "key_register", "key_active_low", "rex_idle_address", "rex_tick_address", "rex_tick_ms", "board_adc_value", "flash_id_address", "flash_id_value", "dmd_download_address", "primary_flash_probe_address", "secondary_flash_address", "secondary_flash_size", "secondary_flash_image", "secondary_flash_state", "secondary_flash_write_address", "flash_state", "nand_enabled", "nand_image", "nand_data_size", "nand_page_size", "nand_spare_size", "nand_pages_per_block", "nand_bus_width"]
    // Same settings and defaults as Android's settings dialog.
    @AppStorage("ui_language") private var uiLanguage = "auto"
    @AppStorage("persistent_state") private var persistentState = true
    @AppStorage("battery_level") private var batteryLevel = -1
    @AppStorage("experimental_rex") private var experimentalRex = false
    @AppStorage("virtual_network") private var virtualNetwork = false
    @AppStorage("network_host_time") private var networkHostTime = true
    @AppStorage("network_start_time_enabled") private var networkStartTimeEnabled = false
    @AppStorage("network_start_time") private var networkStartTime = 1037837100.0

    // Rows D-H of the front keypad; volume keys stay in the side column.
    private static let keypad: [[(String, Int)]] = [
        [("Call", 3), ("Clear", 2), ("End", 7)], [("1", 11), ("2", 12), ("3", 13)],
        [("4", 14), ("5", 15), ("6", 16)], [("7", 17), ("8", 18), ("9", 19)],
        [("*", 20), ("0", 21), ("#", 22)],
    ]

    private static let topKeys = [("Soft L", 23), ("Soft R", 24)]

    private static let extraKeys = ["Left function key", "Right function key", "Shortcut 1", "Shortcut 2", "Shortcut 3", "Shortcut 4"]

    private static func bypassLibraryOnLaunch() -> Bool {
        if UserDefaults.standard.bool(forKey: "pending_boot") { return true }
        guard let support = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first else { return false }
        return FileManager.default.fileExists(atPath: support.appendingPathComponent("autorun").path)
    }

    private var hasProfile: Bool {
        !firmwareIdentity.isEmpty && engine.identity == firmwareIdentity
    }

    private var settingsNeedApply: Bool {
        detailedValues != engine.activeSettings || persistentState != engine.activePersistentState
            || experimentalRex != engine.activeExperimentalRex
    }

    private func text(_ key: String) -> String {
        let language = uiLanguage == "auto"
            ? (Locale.preferredLanguages.first?.hasPrefix("ko") == true ? "ko" : "en") : uiLanguage
        let path = Bundle.main.path(forResource: language, ofType: "lproj")
        let bundle = path.flatMap { Bundle(path: $0) } ?? .main
        return String(localized: String.LocalizationValue(key), bundle: bundle)
    }

    private func detailLabel(_ key: String) -> String { text("detail." + key) }

    private var keyboardEnabled: Bool {
        engine.running && !engine.starting && !engine.paused && scenePhase == .active && !showingLibrary
            && !editingMapping && !showingSettings && !showingMapping && !showingTime && !showingCapture
    }

    private var canPresentCaptureFailure: Bool {
        scenePhase == .active && captureDidDismiss && !showingCapture && !showingSettings && !showingTime &&
        !showingMapping && !showingSettingsNotice && !showingSwitchAlert &&
        pendingFirmwareSwitch == nil && message.isEmpty
    }

    private func presentCaptureFailureIfReady() {
        guard canPresentCaptureFailure, let failure = captureFailure else { return }
        captureFailure = nil
        message = failure
    }

    var body: some View {
        Group {
            if showingLibrary {
                FirmwareLibraryView(store: library, engine: engine, text: text,
                    canClose: firmware != nil && !engine.starting,
                    preparing: preparingFirmware,
                    close: { showingLibrary = false },
                    boot: { entry in
                        let same = entry.id == runningLibraryID ||
                            (!engine.identity.isEmpty && entry.sha256 == engine.identity)
                        if same && engine.running {
                            showingLibrary = false
                            return
                        }
                        if same && engine.poweredOff {
                            UserDefaults.standard.removeObject(forKey: "pending_boot")
                            activeLibraryID = entry.id
                            engine.powerOn { success in if success { showingLibrary = false } }
                            return
                        }
                        let select = {
                            library.ensureEntry(entry)
                            library.pauseScanning()
                            let found = library.withSource(entry) { url, releaseSource in
                                importFirmware(url, sourceFinished: releaseSource) { success in
                                    if success {
                                        activeLibraryID = entry.id
                                        if engine.used { showingSwitchAlert = true }
                                        else { showingLibrary = false }
                                    } else { library.error = "Library error" }
                                }
                            }
                            if !found { library.error = "Library unavailable" }
                        }
                        if engine.running {
                            pendingFirmwareSwitch = {
                                engine.powerOff { success in if success { select() } }
                            }
                        } else { select() }
                    })
            } else {
                emulatorView
            }
        }
        .background(HardwareKeyboardInput(enabled: keyboardEnabled, transition: { bit, pressed, source in
            engine.key(bit, pressed: pressed, source: source)
        }, focusLost: { engine.releaseAllKeys() }).frame(width: 0, height: 0))
        .onChange(of: keyboardEnabled) { enabled in if !enabled { engine.releaseAllKeys() } }
        .onReceive(NotificationCenter.default.publisher(for: UIApplication.willResignActiveNotification)) { _ in
            engine.releaseAllKeys()
        }
        .onOpenURL { url in
            guard url.isFileURL else { return }
            library.importFile(url, engine: engine)
            if !engine.running && !engine.starting && !preparingFirmware { showingLibrary = true }
        }
        .onAppear(perform: pickStoredFirmware)
        .task { await checkForRelease() }
        .alert(text("New version available"), isPresented: $showingUpdateNotice) {
            Button(text("OK"), role: .cancel) { }
        } message: { Text(availableVersion) }
        .onAppear { engine.setSceneActive(scenePhase == .active); updateRefreshTimer() }
        .onDisappear { engine.releaseAllKeys(); refreshTimer?.invalidate(); refreshTimer = nil }
        .onChange(of: engine.running) { running in
            if running {
                runningLibraryID = activeLibraryID
                library.recordBoot(runningLibraryID.isEmpty ? nil : runningLibraryID, sha: engine.identity)
            } else {
                library.recordFrame(runningLibraryID.isEmpty ? nil : runningLibraryID, image: engine.frame)
            }
            UIAccessibility.post(notification: .announcement, argument: text(running ? "Booted" : "Powered off"))
            updateRefreshTimer()
        }
        .onChange(of: engine.sessionFailed) { failed in
            if failed { showingLibrary = true }
        }
        .onChange(of: scenePhase) { phase in
            engine.setSceneActive(phase == .active)
            updateRefreshTimer()
        }
        .onChange(of: networkHostTime) { _ in engine.refreshNetworkTime() }
        .onChange(of: batteryLevel) { engine.setBatteryLevel($0) }
        .onChange(of: networkStartTime) { _ in engine.refreshNetworkTime() }
        .onChange(of: engine.paused) { _ in updateRefreshTimer() }
        .onChange(of: engine.refreshInterval) { _ in updateRefreshTimer() }
        .onReceive(NotificationCenter.default.publisher(for: AVAudioSession.interruptionNotification)) { notification in
            guard let raw = notification.userInfo?[AVAudioSessionInterruptionTypeKey] as? UInt,
                  let type = AVAudioSession.InterruptionType(rawValue: raw) else { return }
            if type == .began { engine.setAudioInterrupted(true) }
            else if type == .ended {
                let options = AVAudioSession.InterruptionOptions(rawValue:
                    notification.userInfo?[AVAudioSessionInterruptionOptionKey] as? UInt ?? 0)
                engine.setAudioInterrupted(false, shouldResume: options.contains(.shouldResume))
            }
        }
        .onReceive(NotificationCenter.default.publisher(for: AVAudioSession.mediaServicesWereResetNotification)) { _ in
            engine.resetAudioServices()
        }
        .onChange(of: engine.errorDetail) { detail in
            if !detail.isEmpty { message = detail }
        }
        .sheet(isPresented: $showingCapture, onDismiss: {
            captureDidDismiss = true
            captureImage = nil
            presentCaptureFailureIfReady()
        }) {
            if let image = captureImage {
                let presentation = capturePresentation
                CaptureShare(image: image) { error in
                    if let error = error {
                        captureFailure = text("Unable to share capture") + "\n" + error.localizedDescription
                    }
                    if capturePresentation == presentation { showingCapture = false }
                }
            }
        }
        .onChange(of: canPresentCaptureFailure) { ready in
            if ready { presentCaptureFailureIfReady() }
        }
        .onChange(of: captureFailure) { _ in presentCaptureFailureIfReady() }
        .alert(text(showingSwitchAlert ? "Reopen the app to switch firmware"
                    : pendingFirmwareSwitch != nil ? "Choose firmware" : "Error"),
               isPresented: Binding(
                get: { showingSwitchAlert || pendingFirmwareSwitch != nil || !message.isEmpty },
                set: { if !$0 { showingSwitchAlert = false; pendingFirmwareSwitch = nil; message = "" } })) {
            if let select = pendingFirmwareSwitch {
                Button(text("Start")) { pendingFirmwareSwitch = nil; select() }
                Button(text("Cancel"), role: .cancel) { pendingFirmwareSwitch = nil }
            } else {
                Button(text("OK"), role: .cancel) { showingSwitchAlert = false; message = "" }
            }
        } message: {
            if pendingFirmwareSwitch != nil { Text(text("Confirm firmware")) }
            else if !message.isEmpty {
                Text(text(message) + (engine.sessionFailed && engine.used && !engine.usesFreshSessions
                    ? "\n\n" + text("Older iOS failure notice") : ""))
            }
        }
    }

    private func updateRefreshTimer() {
        refreshTimer?.invalidate(); refreshTimer = nil
        guard scenePhase == .active, engine.running, !engine.paused else { return }
        let timer = Timer(timeInterval: engine.refreshInterval, repeats: true) { _ in refreshTick() }
        RunLoop.main.add(timer, forMode: .common)
        refreshTimer = timer
    }

    private func refreshTick() {
        engine.refresh()
        guard Date().timeIntervalSince(lastMaintenance) >= 2 else { return }
        lastMaintenance = Date()
        if let frame = engine.frame,
           let support = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first,
           FileManager.default.fileExists(atPath: support.appendingPathComponent("autorun").path) {
            DispatchQueue.global(qos: .utility).async {
                try? UIImage(cgImage: frame).pngData()?.write(to: support.appendingPathComponent("frame.png"), options: .atomic)
            }
        }
        let now = QEMUEngine.jitAvailable
        if now != jit || QEMUEngine.codeSigningFlags & 0x1000_0000 != 0 && !now {
            jit = now
            NSLog("MSM5xEmu JIT %@ (cs flags 0x%08x)", now ? "available" : "unavailable", QEMUEngine.codeSigningFlags)
        }
    }

    private var statusBlock: some View {
        VStack(alignment: .leading, spacing: 2) {
            if engine.starting { Text(text("Starting…")) }
            else if engine.sessionFailed || !message.isEmpty { Text(text("Error")) }
            else if engine.paused { Text(text("Paused")) }
            Text(localizedMetrics)
                .accessibilityElement(children: .ignore)
                .accessibilityLabel(localizedMetrics)
        }
        .font(.system(size: 10)).foregroundColor(.gray).lineLimit(4)
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
    }

    @ViewBuilder private var moreControl: some View {
        if editingMapping {
            Button(text("Done editing")) { editingMapping = false }
                .frame(maxWidth: .infinity).frame(height: 44)
        } else {
            Menu {
                Toggle(text("Virtual network"), isOn: Binding(
                    get: { virtualNetwork },
                    set: { value in
                        guard value != virtualNetwork else { return }
                        virtualNetwork = value
                    }))
                Button(text("Start")) { run() }.disabled(engine.running || engine.starting || (engine.used && !engine.poweredOff) || firmware == nil)
                Button(text("Stop emulator")) {
                    engine.powerOff { success in if success { showingLibrary = true } }
                }.disabled(!engine.running)
                Button(text("Reboot emulator")) { engine.reboot() }.disabled(!engine.running)
                if engine.audioNeedsResume {
                    Button(text("Resume audio")) { engine.resumeAudio() }
                        .disabled(!engine.running || engine.starting || engine.paused)
                }
                Button(text("Choose firmware…")) { showingLibrary = true }
                Button(text("Capture")) {
                    guard let frame = engine.frame else {
                        message = text("Unable to capture display")
                        return
                    }
                    captureImage = UIImage(cgImage: frame)
                    capturePresentation = UUID()
                    captureDidDismiss = false
                    showingCapture = true
                }.disabled(engine.frame == nil || showingCapture || !captureDidDismiss)
                Menu {
                    ForEach([-1, 100, 75, 50, 25, 10, 5, 0], id: \.self) { level in
                        Button { batteryLevel = level } label: {
                            let title = level == -1 ? text("battery_default") : "\(level)%"
                            if batteryLevel == level { Label(title, systemImage: "checkmark") }
                            else { Text(title) }
                        }
                    }
                } label: {
                    Text(text("battery_level") + ": " + (batteryLevel == -1 ? text("battery_default") : "\(batteryLevel)%"))
                }
                Button(text("Edit key input")) { editingMapping = true }.disabled(!engine.running)
                Menu(text("Time")) {
                    Button {
                        networkHostTime = true
                        networkStartTimeEnabled = false
                    } label: {
                        if networkHostTime { Label(text("Host time"), systemImage: "checkmark").accessibilityAddTraits(.isSelected) }
                        else { Text(text("Host time")) }
                    }
                    Button {
                        timeDraft = Date(timeIntervalSince1970: networkStartTime)
                        showingTime = true
                    } label: {
                        if !networkHostTime { Label(text("Set time…"), systemImage: "checkmark").accessibilityAddTraits(.isSelected) }
                        else { Text(text("Set time…")) }
                    }
                }
                Button(text("Settings…")) { settingsPresentation = UUID(); showingSettings = true }
                ForEach(28..<29, id: \.self) { bit in
                    if engine.inputBits.contains(bit) {
                        Button(text(Self.extraKeys[bit - 23])) {
                            engine.key(bit, pressed: true)
                            DispatchQueue.main.asyncAfter(deadline: .now() + 0.15) {
                                engine.key(bit, pressed: false)
                            }
                        }.disabled(!engine.running || engine.starting || engine.paused)
                    }
                }
            } label: {
                Image(systemName: "ellipsis").font(.title2).foregroundColor(.white)
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                    .background(Color(white: 0.33))
            }
            .frame(height: 44)
            .accessibilityLabel(text("More actions"))
            .accessibilityHint(text("Menu hint"))
        }
    }

    private var pageIndicator: some View {
        HStack(spacing: 5) {
            ForEach(0..<2) { page in
                Circle().fill(page == keypadPage ? Color.white : Color.gray).frame(width: 6, height: 6)
            }
        }
        .frame(maxWidth: .infinity, minHeight: 12)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(text(keypadPage == 0 ? "Keypad page" : "Matrix page"))
        .accessibilityAdjustableAction { direction in
            if direction == .increment { keypadPage = 1 }
            else if direction == .decrement { keypadPage = 0 }
        }
    }

    private var navigationKeys: some View {
        GeometryReader { geometry in
            // Six equal columns with five existing 2 pt gaps; the pad spans four.
            let columnWidth = (geometry.size.width - 10) / 6
            HStack(spacing: 2) {
                VStack(spacing: 2) {
                    key(text("Menu"), 0)
                    key(text("Short 1"), 25)
                    Color.clear
                }
                .frame(width: columnWidth)
                VStack(spacing: 2) {
                    key("▲", 1).frame(width: (columnWidth * 4 + 2) / 3)
                    HStack(spacing: 2) {
                        key("◀", 4)
                        key("OK", 5)
                        key("▶", 6)
                    }
                    key("▼", 9).frame(width: (columnWidth * 4 + 2) / 3)
                }
                .frame(width: columnWidth * 4 + 6)
                VStack(spacing: 2) {
                    key(text("Short 2"), 26)
                    key(text("Short 3"), 27)
                    Color.clear
                }
                .frame(width: columnWidth)
            }
        }
    }

    private var emulatorView: some View {
        GeometryReader { available in
            let screenHeight = engine.frame.map {
                available.size.width * CGFloat($0.height) / CGFloat($0.width)
            } ?? 0
            let keypadHeight = CGFloat(HandsetInputState.keypadHeight(
                availableHeight: Double(available.size.height), screenHeight: Double(screenHeight)))
            // Soft row is 0.8 of a row; the pad takes three of the eight equal rows; eight 2 pt gaps.
            let topHeight = max(32, (keypadHeight - 16) / 8.8 * 0.8)
            let rowHeight = (keypadHeight - 16 - topHeight) / 8
            VStack(spacing: 2) {
                ZStack {
                    Color.black
                    if let frame = engine.frame {
                        Image(decorative: frame, scale: 1).resizable().interpolation(.none)
                            .aspectRatio(contentMode: .fit)
                    } else {
                        Text(firmware?.lastPathComponent ?? text("No firmware")).foregroundColor(.gray)
                    }
                }
                .frame(maxHeight: .infinity)
                .accessibilityElement(children: .ignore)
                .accessibilityLabel(text("Phone screen"))

                GeometryReader { geometry in
                    TabView(selection: $keypadPage) {
                    HStack(spacing: 2) {
                        VStack(spacing: 2) {
                            key(text("Vol+"), 10).frame(height: 44)
                            key(text("Vol-"), 8).frame(height: 44)
                            Button(text(engine.foldOpen ? "Close fold" : "Open fold")) { engine.toggleFold() }
                                .buttonStyle(HandsetKeyStyle(dimmed: !engine.running || !engine.foldSupported))
                                .disabled(!engine.running || !engine.foldSupported)
                                .frame(height: 44)
                            statusBlock
                            pageIndicator
                            moreControl
                        }
                        .frame(width: geometry.size.width / 3)
                        VStack(spacing: 2) {
                            HStack(spacing: 2) {
                                ForEach(Self.topKeys, id: \.1) { item in
                                    let (label, bit) = item
                                    key(text(label), bit)
                                }
                            }
                            .frame(height: topHeight)
                            navigationKeys
                                .frame(height: rowHeight * 3 + 4)
                            ForEach(0..<Self.keypad.count, id: \.self) { row in
                                HStack(spacing: 2) {
                                    ForEach(0..<3, id: \.self) { column in
                                        let (label, bit) = Self.keypad[row][column]
                                        key(text(label), bit)
                                    }
                                }
                                .frame(height: rowHeight)
                            }
                        }
                    }.tag(0)
                    MatrixPage(engine: engine, text: text, active: keypadPage == 1,
                               rowHeight: rowHeight, indicator: AnyView(pageIndicator)).tag(1)
                    }
                    .tabViewStyle(.page(indexDisplayMode: .never))
                }
                .frame(height: keypadHeight)
                .padding(.horizontal, 2)
            }
        }
        .environment(\.locale, Locale(identifier: uiLanguage == "auto" ? Locale.current.identifier : uiLanguage))
        .background(Color(white: 0.07).ignoresSafeArea())
        .overlay {
            if showingSecondary && engine.secondaryAvailable {
                GeometryReader { proxy in
                    FloatingDisplay(frame: engine.secondaryFrame,
                        title: engine.secondaryPreview ? text("Preview: colors and orientation unverified") : text("Additional display"),
                        bounds: proxy.size)
                }
            }
            if preparingFirmware { ProgressView(text("Library loading")) }
        }
        .sheet(isPresented: $showingTime) {
            NavigationView {
                Form {
                    DatePicker(text("Set time…"), selection: $timeDraft,
                        in: Date(timeIntervalSince1970: 315964800)...Date(timeIntervalSince1970: 5813520000),
                        displayedComponents: [.date, .hourAndMinute])
                }.navigationTitle(text("Time"))
                    .toolbar {
                        ToolbarItem(placement: .cancellationAction) {
                            Button(text("Cancel"), role: .cancel) { showingTime = false }
                        }
                        ToolbarItem(placement: .confirmationAction) {
                            Button(text("Save")) {
                                networkStartTime = timeDraft.timeIntervalSince1970
                                networkHostTime = false
                                networkStartTimeEnabled = true
                                showingTime = false
                            }
                        }
                    }
            }
        }
        .sheet(isPresented: $showingMapping) {
            NavigationView {
                Form {
                    Text(text("Original value") + ": " + (mappingOriginal.map { String(format: "0x%02X", $0) } ?? text("none")))
                    TextField(text("Event code"), text: $mappingValue).autocapitalization(.none)
                    Button(text("Restore original")) {
                        engine.setMapping(mappingBit, value: nil) { accepted in
                            if accepted { showingMapping = false }
                            else { message = text("Input mapping rejected") }
                        }
                    }.disabled(!mappingHasOverride)
                    Button(text("Save")) {
                        let raw = mappingValue.trimmingCharacters(in: .whitespacesAndNewlines)
                        let number = Self.parseEventCode(raw)
                        guard raw.isEmpty || number != nil else {
                            message = text("Invalid event code"); return
                        }
                        engine.setMapping(mappingBit, value: number == mappingOriginal ? nil : number) { accepted in
                            if accepted { showingMapping = false }
                            else { message = text("Input mapping rejected") }
                        }
                    }
                }.navigationTitle(text("Input mapping"))
                    .toolbar { Button(text("Cancel")) { showingMapping = false } }
            }
        }
        .sheet(isPresented: $showingSettings) {
            NavigationView {
                Form {
                    AppIconPicker(text: text)
                    NetworkControlsView(text: text)
                    Toggle(text("Persistent device state"), isOn: $persistentState)
                    Section(footer: Text(text("battery_live"))) {
                        Picker(text("battery_level"), selection: $batteryLevel) {
                            Text(text("battery_default")).tag(-1)
                            ForEach(0...100, id: \.self) { Text("\($0)%").tag($0) }
                        }
                    }
                    Picker(text("UI language"), selection: $uiLanguage) {
                        Text(text("Auto (System)")).tag("auto")
                        Text(text("Korean")).tag("ko")
                        Text(text("English")).tag("en")
                    }
                    Toggle(text("Additional display"), isOn: $showingSecondary)
                        .disabled(!engine.secondaryAvailable)
                    Section(text("Detailed settings")) {
                        Toggle(text("Experimental static REX controller"), isOn: $experimentalRex)
                    }.disabled(!hasProfile)
                    if hasProfile {
                        Section {
                            if engine.running {
                                Button(text("Apply and restart session")) {
                                    let submittedValues = detailedValues
                                    let submittedPersistentState = persistentState
                                    let submittedExperimentalRex = experimentalRex
                                    let presentation = settingsPresentation
                                    settingsApplying = true
                                    settingsNotice = ""
                                    engine.applySettings(submittedValues, persistentState: submittedPersistentState,
                                                         experimentalRex: submittedExperimentalRex) { result in
                                        settingsApplying = false
                                        switch result {
                                        case .success(true):
                                            settingsNotice = "Settings applied"
                                            if showingSettings && settingsPresentation == presentation { showingSettings = false }
                                            else if showingSettings { showingSettingsNotice = true }
                                        case .success(false):
                                            settingsNotice = "Settings require reopening"
                                            if showingSettings { showingSettingsNotice = true }
                                        case .failure(let error):
                                            settingsNotice = error.localizedDescription
                                            if showingSettings { showingSettingsNotice = true }
                                        }
                                    }
                                }.disabled(!settingsNeedApply || settingsApplying)
                            }
                            Text(text(!engine.usesFreshSessions && engine.used
                                      ? "Older iOS settings notice"
                                      : engine.running ? "Settings saved for next start" : "Settings saved while stopped"))
                                .font(.footnote).foregroundColor(.secondary)
                        }
                    }
                    if settingsApplying {
                        Section {
                            ProgressView(text("Applying settings"))
                            Text(text("Settings may close while applying")).font(.footnote)
                        }
                    } else if !settingsNotice.isEmpty {
                        Text(text(settingsNotice)).font(.footnote).foregroundColor(.secondary)
                    }
                    ForEach(0..<7, id: \.self) { section in
                        Section(text("section." + String(section))) {
                            ForEach(Self.detailFields[Self.detailBounds[section]..<Self.detailBounds[section + 1]], id: \.self) { name in
                                TextField(detailLabel(name), text: Binding(
                                    get: { detailedValues[name] ?? "" },
                                    set: { value in
                                        detailedValues[name] = value.isEmpty ? nil : value
                                        UserDefaults.standard.set(detailedValues, forKey: "details.\(firmwareIdentity)")
                                    }))
                                    .autocapitalization(.none)
                            }
                        }.disabled(!hasProfile)
                    }
                }
                .disabled(engine.starting || settingsApplying)
                .navigationTitle(text("Settings"))
                .toolbar { Button(text("Done")) { showingSettings = false } }
                .alert(text("Settings"), isPresented: $showingSettingsNotice) {
                    Button(text("OK"), role: .cancel) { }
                } message: { Text(text(settingsNotice)) }
            }
        }


    }

    private var localizedMetrics: String {
        engine.metrics.replacingOccurrences(of: "Run ", with: text("Run") + " ")
            .replacingOccurrences(of: "Frame ", with: text("Frame") + " ")
    }

    private func checkForRelease() async {
        guard let url = URL(string: "https://api.github.com/repos/ancalina/msm5xxx-emulator/releases/latest"),
              let current = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String else { return }
        do {
            var request = URLRequest(url: url)
            request.timeoutInterval = 10
            request.setValue("application/vnd.github+json", forHTTPHeaderField: "Accept")
            let (data, response) = try await URLSession.shared.data(for: request)
            guard (response as? HTTPURLResponse)?.statusCode == 200,
                  let release = try JSONSerialization.jsonObject(with: data) as? [String: Any],
                  let tag = release["tag_name"] as? String,
                  let version = newerRelease(tag, than: current) else { return }
            await MainActor.run { availableVersion = version; showingUpdateNotice = true }
        } catch { return }
    }

    private static func parseEventCode(_ source: String) -> Int? {
        var value = source.lowercased()
        if value.isEmpty { return nil }
        var sign = 1
        let logHex = value.count > 1 && value.hasPrefix("0")
            && !value.hasPrefix("0x") && !value.hasPrefix("0o") && !value.hasPrefix("0b")
        if !logHex && (value.hasPrefix("+") || value.hasPrefix("-")) {
            if value.hasPrefix("-") { sign = -1 }
            value.removeFirst()
        }
        var radix = logHex ? 16 : 10
        if !logHex && value.hasPrefix("0x") { radix = 16; value.removeFirst(2) }
        else if !logHex && value.hasPrefix("0o") { radix = 8; value.removeFirst(2) }
        else if !logHex && value.hasPrefix("0b") { radix = 2; value.removeFirst(2) }
        else if !logHex && value.count > 1 && value.hasPrefix("0")
                    && value.replacingOccurrences(of: "_", with: "").contains(where: { $0 != "0" }) { return nil }
        guard let number = Int(value.replacingOccurrences(of: "_", with: ""), radix: radix) else { return nil }
        let result = number * sign
        return (0...255).contains(result) ? result : nil
    }

    private func run() {
        message = ""
        guard let firmware = firmware else { return }
        if engine.poweredOff && engine.identity == firmwareIdentity {
            engine.powerOn { _ in }
            return
        }
        engine.start(firmware, persistentState: persistentState, experimentalRex: experimentalRex,
                     virtualNetwork: virtualNetwork, networkHostTime: networkHostTime,
                     networkStartTime: networkStartTimeEnabled ? networkStartTime : nil)
    }

    @ViewBuilder private func key(_ label: String, _ bit: Int) -> some View {
        if editingMapping {
            Button(label) {
                mappingBit = bit
                let key = "keymap.\(engine.identity).\(bit)"
                let saved = UserDefaults.standard.object(forKey: key) as? Int
                mappingHasOverride = saved != nil
                engine.matrixRequest("key_default", parameters: ["bit": bit]) { result in
                    switch result {
                    case .success(let detected):
                        mappingOriginal = detected as? Int
                        mappingValue = (saved ?? mappingOriginal).map { String(format: "0x%02X", $0) } ?? ""
                        showingMapping = true
                    case .failure(let error): message = error.localizedDescription
                    }
                }
            }.frame(maxWidth: .infinity, maxHeight: .infinity)
                .accessibilityLabel(spokenKey(bit, fallback: label))
                .accessibilityHint(text("Reassign hint"))
        } else {
            PhoneKey(label: label, accessibilityName: spokenKey(bit, fallback: label), enabled: engine.running && !engine.starting && !engine.paused && (engine.inputBits.contains(bit) || UserDefaults.standard.object(forKey: "keymap.\(engine.identity).\(bit)") != nil),
                     transition: { engine.key(bit, pressed: $0) })
        }
    }

    private func spokenKey(_ bit: Int, fallback: String) -> String {
        switch bit {
        case 23...27: return text(Self.extraKeys[bit - 23])
        case 10: return text("Volume up")
        case 8: return text("Volume down")
        case 1: return text("Up")
        case 9: return text("Down")
        case 4: return text("Left")
        case 6: return text("Right")
        default: return fallback
        }
    }

    /// Reuse a firmware already in Application Support/firmware (imported earlier or copied in over
    /// SSH); an `autorun` file next to that folder starts it without touching the screen.
    private func pickStoredFirmware() {
        guard firmware == nil, !engine.used, !preparingFirmware,
              let support = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first else { return }
        let pending = UserDefaults.standard.bool(forKey: "pending_boot")
        let marker = FileManager.default.fileExists(atPath: support.appendingPathComponent("autorun").path)
        if !pending && !marker {
            showingLibrary = true
            return
        }
        showingLibrary = false
        preparingFirmware = true
        DispatchQueue.global(qos: .userInitiated).async {
            do {
                let directory = support.appendingPathComponent("firmware")
                let names = try FileManager.default.contentsOfDirectory(atPath: directory.path)
                guard let name = names.filter({ !$0.hasPrefix(".") }).sorted().first else {
                    throw NSError(domain: "Firmware", code: 1, userInfo: [NSLocalizedDescriptionKey: "Firmware is unavailable"])
                }
                let url = directory.appendingPathComponent(name)
                let identity = try Self.fingerprint(url)
                DispatchQueue.main.async {
                    preparingFirmware = false
                    firmware = url
                    firmwareIdentity = identity
                    detailedValues = UserDefaults.standard.dictionary(forKey: "details.\(identity)") as? [String: String] ?? [:]
                    if pending { UserDefaults.standard.removeObject(forKey: "pending_boot") }
                    if marker { activeLibraryID = "" }
                    run()
                }
            } catch {
                DispatchQueue.main.async {
                    preparingFirmware = false; showingLibrary = true
                    NSLog("MSM5xEmu: %@", error.localizedDescription); message = text("Error")
                }
            }
        }
    }

    private static func fingerprint(_ firmware: URL) throws -> String {
        guard let stream = InputStream(url: firmware) else { throw CocoaError(.fileReadUnknown) }
        stream.open()
        defer { stream.close() }
        var hash = SHA256()
        var buffer = [UInt8](repeating: 0, count: 65536)
        while true {
            let count = stream.read(&buffer, maxLength: buffer.count)
            if count < 0 { throw stream.streamError ?? CocoaError(.fileReadUnknown) }
            if count == 0 { break }
            hash.update(data: Data(buffer.prefix(count)))
        }
        return hash.finalize().map { String(format: "%02x", $0) }.joined()
    }

    private func supportStagingURL() -> URL {
        FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    }

    /// Copy the picked image into the app container; the original is never modified.
    private func importFirmware(_ url: URL, sourceFinished: @escaping () -> Void = {}, completion: @escaping (Bool) -> Void) {
        guard !preparingFirmware else { sourceFinished(); completion(false); return }
        preparingFirmware = true
        let scoped = url.startAccessingSecurityScopedResource()
        let staged = supportStagingURL()
        DispatchQueue.global(qos: .userInitiated).async {
            defer {
                if scoped { url.stopAccessingSecurityScopedResource() }
                sourceFinished()
            }
            do {
                try coordinatedFileRead(at: url) { source in
                    try FileManager.default.copyItem(at: source, to: staged)
                }
                let identity = try Self.fingerprint(staged)
                DispatchQueue.main.async {
                    let commit = {
                        DispatchQueue.global(qos: .userInitiated).async {
                            let fm = FileManager.default
                            let backup = Self.temporaryDirectory()
                            var moved: [(URL, URL)] = []
                            do {
                                let dir = try fm.url(for: .applicationSupportDirectory, in: .userDomainMask,
                                                     appropriateFor: nil, create: true).appendingPathComponent("firmware", isDirectory: true)
                                try fm.createDirectory(at: dir, withIntermediateDirectories: true)
                                try fm.createDirectory(at: backup, withIntermediateDirectories: true)
                                for old in try fm.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil) {
                                    let saved = backup.appendingPathComponent(old.lastPathComponent)
                                    try fm.moveItem(at: old, to: saved); moved.append((saved, old))
                                }
                                let target = dir.appendingPathComponent(url.lastPathComponent)
                                try fm.moveItem(at: staged, to: target)
                                try? fm.removeItem(at: backup)
                                DispatchQueue.main.async {
                                    preparingFirmware = false; firmware = target; firmwareIdentity = identity
                                    detailedValues = UserDefaults.standard.dictionary(forKey: "details.\(identity)") as? [String: String] ?? [:]
                                    if engine.used {
                                        UserDefaults.standard.set(true, forKey: "pending_boot")
                                    }
                                    completion(true)
                                    if !engine.used { run() }
                                }
                            } catch {
                                var restored = true
                                for (saved, original) in moved.reversed() {
                                    do { try fm.moveItem(at: saved, to: original) } catch { restored = false }
                                }
                                try? fm.removeItem(at: staged)
                                if restored { try? fm.removeItem(at: backup) }
                                DispatchQueue.main.async { preparingFirmware = false; NSLog("MSM5xEmu: %@", error.localizedDescription); message = text("Error"); completion(false) }
                            }
                        }
                    }
                    commit()
                }
            } catch {
                try? FileManager.default.removeItem(at: staged)
                DispatchQueue.main.async { preparingFirmware = false; NSLog("MSM5xEmu: %@", error.localizedDescription); message = text("Error"); completion(false) }
            }
        }
    }

    private static func temporaryDirectory() -> URL {
        FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
    }
}


private struct HandsetKeyStyle: ButtonStyle {
    let dimmed: Bool
    @Environment(\.isEnabled) private var enabled
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.system(size: 13))
            .lineLimit(1).minimumScaleFactor(0.7)
            .foregroundColor(enabled && !dimmed ? .white : .gray)
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .background(Color(white: configuration.isPressed && enabled && !dimmed ? 0.44 : 0.18))
            .contentShape(Rectangle())
    }
}

private struct PhoneKey: View {
    let label: String
    let accessibilityName: String
    let enabled: Bool
    let transition: (Bool) -> Void
    @State private var pressed = false
    @State private var touching = false
    @State private var downAt = Date.distantPast
    @State private var touchCount = 0
    var body: some View {
        Text(label)
            .font(.system(size: 13))
            .lineLimit(1).minimumScaleFactor(0.7)
            .foregroundColor(enabled ? .white : .gray)
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .background(Color(white: pressed ? 0.44 : 0.18))
            .contentShape(Rectangle())
            .gesture(DragGesture(minimumDistance: 0)
                .onChanged { _ in
                    guard enabled && !touching else { return }
                    touching = true; touchCount += 1
                    if !pressed { pressed = true; downAt = Date(); transition(true) }
                }
                .onEnded { _ in
                    touching = false
                    let touch = touchCount
                    // Quick taps stay down 150 ms (as on Android) so periodic keypad scans see them.
                    let wait = max(0, 0.15 - Date().timeIntervalSince(downAt))
                    DispatchQueue.main.asyncAfter(deadline: .now() + wait) {
                        if touch == touchCount && !touching && pressed { pressed = false; transition(false) }
                    }
                })
            .accessibilityLabel(accessibilityName)
            .accessibilityAddTraits(.isButton)
            .accessibilityAction {
                if enabled { transition(true); transition(false) }
            }
            .onDisappear { if pressed { pressed = false; transition(false) } }
            .onChange(of: enabled) { enabled in
                if !enabled && pressed { pressed = false; transition(false) }
            }
    }
}

private struct CaptureShare: UIViewControllerRepresentable {
    let image: UIImage
    let finished: (Error?) -> Void
    func makeUIViewController(context: Context) -> UIActivityViewController {
        let controller = UIActivityViewController(activityItems: [image], applicationActivities: nil)
        controller.completionWithItemsHandler = { _, _, _, error in
            DispatchQueue.main.async { finished(error) }
        }
        return controller
    }
    func updateUIViewController(_ controller: UIActivityViewController, context: Context) {}
}

private struct FloatingDisplay: View {
    let frame: CGImage?
    let title: String
    let bounds: CGSize
    @AppStorage("secondary_x") private var savedX = 12.0
    @AppStorage("secondary_y") private var savedY = 12.0
    @AppStorage("secondary_width") private var savedWidth = 160.0
    @AppStorage("secondary_height") private var savedHeight = 160.0
    // Position and size live in @State while dragging; storage is written only when a gesture ends.
    @State private var origin = CGPoint(x: 12, y: 12)
    @State private var size = CGSize(width: 160, height: 160)
    @State private var loaded = false
    @State private var dragStart: CGPoint?
    @State private var resizeStart: CGSize?

    private func clamped(_ point: CGPoint, _ size: CGSize) -> CGPoint {
        CGPoint(x: min(max(point.x, 0), max(0, bounds.width - size.width)),
                y: min(max(point.y, 0), max(0, bounds.height - size.height)))
    }

    private func clamped(_ size: CGSize) -> CGSize {
        CGSize(width: min(max(size.width, 100), max(100, bounds.width)),
               height: min(max(size.height, 80), max(80, bounds.height)))
    }

    var body: some View {
        VStack(spacing: 0) {
            Text(title).font(.caption).lineLimit(1).foregroundColor(.white)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.horizontal, 8).frame(height: 32)
                .background(Color(white: 0.2))
                .contentShape(Rectangle())
                .gesture(DragGesture(coordinateSpace: .global)
                    .onChanged { value in
                        let start = dragStart ?? origin
                        dragStart = start
                        origin = clamped(CGPoint(x: start.x + value.translation.width,
                                                 y: start.y + value.translation.height), size)
                    }
                    .onEnded { _ in
                        dragStart = nil
                        savedX = Double(origin.x); savedY = Double(origin.y)
                    })
            ZStack(alignment: .bottomTrailing) {
                Color.black
                if let frame = frame {
                    Image(decorative: frame, scale: 1).resizable().interpolation(.none)
                        .aspectRatio(contentMode: .fit)
                }
                Image(systemName: "arrow.up.left.and.arrow.down.right")
                    .font(.caption).foregroundColor(.white).padding(8)
                    .background(Color(white: 0.2))
                    .contentShape(Rectangle())
                    .gesture(DragGesture(coordinateSpace: .global)
                        .onChanged { value in
                            let start = resizeStart ?? size
                            resizeStart = start
                            size = clamped(CGSize(width: start.width + value.translation.width,
                                                  height: start.height + value.translation.height))
                            origin = clamped(origin, size)
                        }
                        .onEnded { _ in
                            resizeStart = nil
                            savedWidth = Double(size.width); savedHeight = Double(size.height)
                        })
            }
        }
        .frame(width: size.width, height: size.height)
        .overlay(Rectangle().stroke(Color(white: 0.35)))
        .offset(x: origin.x, y: origin.y)
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        .onAppear {
            guard !loaded else { return }
            loaded = true
            size = clamped(CGSize(width: savedWidth, height: savedHeight))
            origin = clamped(CGPoint(x: savedX, y: savedY), size)
        }
    }
}

// A responder in this scene receives physical keyboard edges without installing
// global shortcuts that could consume typing in settings or library dialogs.
private struct HardwareKeyboardInput: UIViewRepresentable {
    let enabled: Bool
    let transition: (Int, Bool, String) -> Void
    let focusLost: () -> Void

    func makeUIView(context: Context) -> KeyboardView { KeyboardView() }
    func updateUIView(_ view: KeyboardView, context: Context) {
        view.transition = transition
        view.focusLost = focusLost
        view.inputEnabled = enabled
        view.updateFocus()
    }
    static func dismantleUIView(_ view: KeyboardView, coordinator: ()) {
        view.inputEnabled = false
        view.releaseKeys()
        view.resignFirstResponder()
    }

    final class KeyboardView: UIView {
        var transition: ((Int, Bool, String) -> Void)?
        var focusLost: (() -> Void)?
        var inputEnabled = false
        private var held: [Int: Int] = [:]
        private var observers: [NSObjectProtocol] = []
        override var canBecomeFirstResponder: Bool { inputEnabled }

        override init(frame: CGRect) {
            super.init(frame: frame)
            isUserInteractionEnabled = true
            let center = NotificationCenter.default
            observers.append(center.addObserver(forName: UIApplication.willResignActiveNotification,
                object: nil, queue: .main) { [weak self] _ in self?.releaseKeys() })
            observers.append(center.addObserver(forName: UIWindow.didResignKeyNotification,
                object: nil, queue: .main) { [weak self] notification in
                    guard let self = self, let window = notification.object as? UIWindow,
                          window === self.window else { return }
                    self.releaseKeys()
                    self.focusLost?()
                })
            observers.append(center.addObserver(forName: UIWindow.didBecomeKeyNotification,
                object: nil, queue: .main) { [weak self] _ in self?.updateFocus() })
        }
        required init?(coder: NSCoder) { fatalError("init(coder:) is unavailable") }
        deinit { for observer in observers { NotificationCenter.default.removeObserver(observer) } }

        override func didMoveToWindow() {
            super.didMoveToWindow()
            if window == nil { releaseKeys() }
            updateFocus()
        }
        func updateFocus() {
            if inputEnabled && window?.isKeyWindow == true {
                if !isFirstResponder { becomeFirstResponder() }
            } else {
                releaseKeys()
                if isFirstResponder { resignFirstResponder() }
            }
        }
        override func resignFirstResponder() -> Bool {
            releaseKeys()
            focusLost?()
            return super.resignFirstResponder()
        }
        func releaseKeys() {
            let keys = held
            held.removeAll()
            for (code, bit) in keys { transition?(bit, false, "keyboard.\(code)") }
        }
        private func bit(for key: UIKey) -> Int? {
            if !key.modifierFlags.intersection([.command, .control, .alternate]).isEmpty { return nil }
            return HandsetInputState.keyboardBit(usage: key.keyCode.rawValue, characters: key.characters)
        }

        override func pressesBegan(_ presses: Set<UIPress>, with event: UIPressesEvent?) {
            var remaining = Set<UIPress>()
            for press in presses {
                guard inputEnabled, let key = press.key, let bit = bit(for: key) else {
                    remaining.insert(press); continue
                }
                let code = key.keyCode.rawValue
                if held[code] == nil {
                    held[code] = bit
                    transition?(bit, true, "keyboard.\(code)")
                }
            }
            if !remaining.isEmpty { super.pressesBegan(remaining, with: event) }
        }
        private func end(_ presses: Set<UIPress>) -> Set<UIPress> {
            var remaining = Set<UIPress>()
            for press in presses {
                if let code = press.key?.keyCode.rawValue, let bit = held.removeValue(forKey: code) {
                    transition?(bit, false, "keyboard.\(code)")
                } else { remaining.insert(press) }
            }
            return remaining
        }
        override func pressesEnded(_ presses: Set<UIPress>, with event: UIPressesEvent?) {
            let remaining = end(presses)
            if !remaining.isEmpty { super.pressesEnded(remaining, with: event) }
        }
        override func pressesCancelled(_ presses: Set<UIPress>, with event: UIPressesEvent?) {
            let remaining = end(presses)
            if !remaining.isEmpty { super.pressesCancelled(remaining, with: event) }
        }
    }
}


struct AppIconPicker: View {
    let text: (String) -> String
    @Environment(\.scenePhase) private var scenePhase
    @State private var selected = UIApplication.shared.alternateIconName ?? "AppIcon"
    @State private var changing = false
    @State private var failure = false

    var body: some View {
        Picker(text("App icon"), selection: $selected) {
            Text(text("Full chip marking")).tag("AppIcon")
            Text(text("Simple (MSM5)")).tag("Simple")
        }
        .disabled(changing || !UIApplication.shared.supportsAlternateIcons)
        .onAppear { selected = UIApplication.shared.alternateIconName ?? "AppIcon" }
        .onChange(of: scenePhase) { phase in
            if phase == .active && !changing {
                selected = UIApplication.shared.alternateIconName ?? "AppIcon"
            }
        }
        .onChange(of: selected) { name in
            let iconName: String? = name == "AppIcon" ? nil : name
            guard iconName != UIApplication.shared.alternateIconName else { return }
            changing = true
            UIApplication.shared.setAlternateIconName(iconName) { error in
                DispatchQueue.main.async {
                    selected = UIApplication.shared.alternateIconName ?? "AppIcon"
                    changing = false
                    failure = error != nil
                }
            }
        }
        .alert(text("App icon"), isPresented: $failure) {
            Button(text("OK"), role: .cancel) { }
        } message: { Text(text("Could not change the app icon.")) }
    }
}

private struct MatrixPage: View {
    @ObservedObject var engine: QEMUEngine
    let text: (String) -> String
    let active: Bool
    let rowHeight: CGFloat
    let indicator: AnyView
    @Environment(\.scenePhase) private var scenePhase
    @State private var grid: [[Int?]]?
    @State private var roles: [[String: Any]] = []
    @State private var bindings: [[String: Any]] = []
    @State private var editing = false
    @State private var selected: MatrixCell?
    @State private var held: MatrixCell?
    @State private var loaded = false
    @State private var error = ""
    @State private var confirmReset = false

    private struct MatrixCell: Identifiable, Equatable {
        let row: Int
        let column: Int
        var id: String { "\(row)-\(column)" }
    }

    private func request(_ method: String, _ parameters: [String: Any] = [:],
                         done: @escaping (Any) -> Void = { _ in }) {
        engine.matrixRequest(method, parameters: parameters) { result in
            switch result {
            case .success(let value): done(value)
            case .failure(let failure): error = failure.localizedDescription
            }
        }
    }

    private func refresh() {
        request("matrix") { value in
            loaded = true
            guard let matrix = value as? [String: Any], let rows = matrix["rows"] as? Int,
                  let columns = matrix["columns"] as? Int, let codes = matrix["codes"] as? [[Any]],
                  rows >= 0, columns >= 0, codes.count == rows,
                  codes.allSatisfy({ $0.count == columns }) else { grid = nil; return }
            grid = codes.map { $0.map { $0 as? Int } }
        }
        request("bindings") { bindings = $0 as? [[String: Any]] ?? [] }
        request("layout", ["all_keys": true]) { value in
            roles = (value as? [String: Any])?["keys"] as? [[String: Any]] ?? []
        }
        request("keys")
    }

    private func release() {
        guard let cell = held else { return }
        held = nil
        contact(cell, false)
    }

    private func contact(_ cell: MatrixCell, _ pressed: Bool) {
        request("contact", ["row": cell.row, "column": cell.column, "pressed": pressed]) { value in
            if value as? Bool != true { error = text("Matrix contact rejected") }
        }
    }

    private func description(_ cell: MatrixCell, code: Int?) -> String {
        let value = code.map { String(format: "0x%02X", $0) } ?? "–"
        let name: String
        if let code = code, (0x30...0x39).contains(code), let scalar = UnicodeScalar(code) {
            name = String(Character(scalar))
        } else {
            name = [0x2a: "*", 0x23: "#", 0x50: "SEND", 0x51: "END", 0x52: "CLR"][code ?? -1] ?? "–"
        }
        let routes = bindings.filter { ($0["row"] as? Int) == cell.row && ($0["column"] as? Int) == cell.column }
            .map { binding -> String in
                let bit = binding["bit"] as? Int ?? -1
                let role = roles.first { ($0["bit"] as? Int) == bit }
                return "\(role?["accessible_name"] as? String ?? String(bit)) (\(text(binding["source"] as? String ?? "")))"
            }.joined(separator: ", ")
        return "\(value)\n\(name)" + (routes.isEmpty ? "" : "\n\(routes)")
    }

    var body: some View {
        GeometryReader { geometry in
            HStack(spacing: 2) {
                VStack(spacing: 2) {
                    Button(text(editing ? "Done" : "Edit")) { release(); editing.toggle() }
                        .buttonStyle(HandsetKeyStyle(dimmed: grid == nil)).disabled(grid == nil)
                        .frame(height: 44)
                    if editing {
                        Button(text("Reset All")) { confirmReset = true }
                            .buttonStyle(HandsetKeyStyle(dimmed: false)).frame(height: 44)
                    }
                    Spacer()
                    indicator
                }.frame(width: geometry.size.width / 3)
                ScrollView([.horizontal, .vertical]) {
                    if let grid = grid {
                        VStack(alignment: .leading, spacing: 2) {
                            ForEach(grid.indices, id: \.self) { row in
                                HStack(spacing: 2) {
                                    ForEach(grid[row].indices, id: \.self) { column in
                                        let cell = MatrixCell(row: row, column: column)
                                        let label = description(cell, code: grid[row][column])
                                        MatrixContactButton(label: label,
                                            accessibility: "\(text("Row")) \(row), \(text("Column")) \(column): \(label)",
                                            down: {
                                                if editing { selected = cell }
                                                else if active && held == nil { held = cell; contact(cell, true) }
                                            }, up: { if held == cell { release() } })
                                            .frame(width: (geometry.size.width * 2 / 3 - 6) / 3, height: rowHeight)
                                    }
                                }
                            }
                        }
                    } else if loaded { Text(text("No input matrix detected")).foregroundColor(.white) }
                    else { ProgressView() }
                }
            }
        }
            .confirmationDialog(text("Reset all matrix assignments?"), isPresented: $confirmReset) {
                Button(text("Reset All"), role: .destructive) { request("reset") { _ in refresh() } }
                Button(text("Cancel"), role: .cancel) { }
            } message: { Text(text("Only user matrix assignments are removed.")) }
            .sheet(item: $selected) { cell in
                NavigationView {
                    List {
                        Button(text("Reset cell")) {
                            selected = nil
                            request("set", ["row": cell.row, "column": cell.column, "bit": NSNull()]) { _ in refresh() }
                        }
                        ForEach(roles.indices, id: \.self) { index in
                            if let bit = roles[index]["bit"] as? Int {
                                Button(roles[index]["accessible_name"] as? String ?? String(bit)) {
                                    selected = nil
                                    request("set", ["row": cell.row, "column": cell.column, "bit": bit]) { _ in refresh() }
                                }
                            }
                        }
                    }.navigationTitle(text("Choose role"))
                        .toolbar { Button(text("Cancel")) { selected = nil } }
                }
            }
            .alert(text("Input Matrix"), isPresented: Binding(get: { !error.isEmpty }, set: { if !$0 { error = "" } })) {
                Button(text("OK")) { error = "" }
            } message: { Text(error) }
            .onAppear { if active { refresh() } }
            .onChange(of: active) { active in if active { refresh() } else { release() } }
            .onChange(of: engine.running) { running in
                if running && active { refresh() } else if !running { release() }
            }
            .onDisappear { release() }
            .onChange(of: scenePhase) { if $0 != .active { release() } }
    }
}

private struct MatrixContactButton: UIViewRepresentable {
    let label: String
    let accessibility: String
    let down: () -> Void
    let up: () -> Void

    func makeCoordinator() -> Coordinator { Coordinator() }
    func makeUIView(context: Context) -> UIButton {
        let button = AccessibleMatrixButton(type: .system)
        button.coordinator = context.coordinator
        button.titleLabel?.numberOfLines = 0
        button.titleLabel?.textAlignment = .center
        button.backgroundColor = UIColor(white: 0.18, alpha: 1)
        button.setTitleColor(.white, for: .normal)
        button.titleLabel?.font = .systemFont(ofSize: 13)
        button.titleLabel?.adjustsFontSizeToFitWidth = true
        button.titleLabel?.minimumScaleFactor = 0.7
        button.addTarget(context.coordinator, action: #selector(Coordinator.down), for: .touchDown)
        button.addTarget(context.coordinator, action: #selector(Coordinator.up), for: [.touchUpInside, .touchUpOutside, .touchCancel])
        return button
    }
    func updateUIView(_ button: UIButton, context: Context) {
        button.setTitle(label, for: .normal)
        button.accessibilityLabel = accessibility
        context.coordinator.onDown = down
        context.coordinator.onUp = up
    }
    static func dismantleUIView(_ button: UIButton, coordinator: Coordinator) { coordinator.onUp?() }
    final class AccessibleMatrixButton: UIButton {
        weak var coordinator: Coordinator?
        override var isHighlighted: Bool {
            didSet { backgroundColor = UIColor(white: isHighlighted ? 0.44 : 0.18, alpha: 1) }
        }
        private var keyboardHeld = false
        override func pressesBegan(_ presses: Set<UIPress>, with event: UIPressesEvent?) {
            if presses.contains(where: { [40, 44].contains(Int($0.key?.keyCode.rawValue ?? 0)) }) {
                if !keyboardHeld { keyboardHeld = true; coordinator?.down() }
            } else { super.pressesBegan(presses, with: event) }
        }
        override func pressesEnded(_ presses: Set<UIPress>, with event: UIPressesEvent?) {
            if keyboardHeld { keyboardHeld = false; coordinator?.up() }
            else { super.pressesEnded(presses, with: event) }
        }
        override func pressesCancelled(_ presses: Set<UIPress>, with event: UIPressesEvent?) {
            if keyboardHeld { keyboardHeld = false; coordinator?.up() }
            else { super.pressesCancelled(presses, with: event) }
        }
        override func resignFirstResponder() -> Bool {
            if keyboardHeld { keyboardHeld = false; coordinator?.up() }
            return super.resignFirstResponder()
        }
        override func accessibilityActivate() -> Bool {
            coordinator?.down()
            coordinator?.up()
            return true
        }
    }
    final class Coordinator: NSObject {
        var onDown: (() -> Void)?
        var onUp: (() -> Void)?
        private var downAt = Date.distantPast
        private var sequence = 0
        @objc func down() { sequence += 1; downAt = Date(); onDown?() }
        @objc func up() {
            let current = sequence
            let delay = max(0, 0.15 - Date().timeIntervalSince(downAt))
            DispatchQueue.main.asyncAfter(deadline: .now() + delay) {
                if current == self.sequence { self.onUp?() }
            }
        }
    }
}
