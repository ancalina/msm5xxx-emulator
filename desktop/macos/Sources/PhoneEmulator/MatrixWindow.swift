import SwiftUI
import AppKit

@MainActor final class MatrixWindow: NSObject, NSWindowDelegate, ObservableObject {
    let session: SessionModel
    private var window: NSWindow?
    @Published var grid: JSON = .null
    @Published var bindings: [JSON] = []
    @Published var roles: [JSON] = []
    @Published var edit = false
    @Published var message = ""
    private var held: (Int, Int)?
    private var contactTask: Task<Void, Never>?

    init(session: SessionModel) { self.session = session }
    func show() {
        if let window { window.makeKeyAndOrderFront(nil); return }
        session.releaseKeyboard(); session.releaseAll()
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 700, height: 600), styleMask: [.titled, .closable, .resizable, .miniaturizable], backing: .buffered, defer: false)
        window.title = L("matrix_title"); window.isReleasedWhenClosed = false; window.delegate = self
        window.contentView = NSHostingView(rootView: MatrixView(model: self))
        if let parent = NSApp.keyWindow { window.setFrameTopLeftPoint(NSPoint(x: parent.frame.maxX + 16, y: parent.frame.maxY)) }
        else { window.center() }
        self.window = window; window.makeKeyAndOrderFront(nil)
        Task { await load() }
    }
    func windowDidResignKey(_ notification: Notification) { release() }
    func windowWillClose(_ notification: Notification) { release(); window = nil }
    func close() { window?.close() }
    func load() async {
        do {
            grid = try await session.backend.call("session.matrix")
            bindings = try await session.backend.call("session.matrix_bindings").array
            roles = try await session.backend.call("ui.layout", ["all_keys": .bool(true)])["keys"].array
        } catch { message = error.localizedDescription }
    }
    func refresh() async {
        do {
            bindings = try await session.backend.call("session.matrix_bindings").array
            session.available = Set(try await session.backend.call("session.keys").array.map(\.int))
            session.layout = try await session.backend.call("ui.layout")
            session.keypad = KeypadMetrics(layout: session.layout); session.onGeometry?()
            roles = try await session.backend.call("ui.layout", ["all_keys": .bool(true)])["keys"].array
        } catch { message = error.localizedDescription }
    }
    func change(row: Int, column: Int, bit: Int?) {
        release(); session.releaseAll()
        Task {
            do {
                _ = try await session.backend.call("session.set_matrix_binding", ["row": .integer(row), "column": .integer(column), "bit": bit.map(JSON.integer) ?? .null])
                await refresh()
            } catch { message = error.localizedDescription }
        }
    }
    func reset() {
        release(); session.releaseAll()
        Task {
            do { _ = try await session.backend.call("session.reset_matrix_bindings"); await refresh() }
            catch { message = error.localizedDescription }
        }
    }
    private func contact(_ row: Int, _ column: Int, _ pressed: Bool) {
        let previous = contactTask
        contactTask = Task {
            await previous?.value
            do {
                let result = try await session.backend.call("session.contact", ["row": .integer(row), "column": .integer(column), "pressed": .bool(pressed)])
                if !result.bool { message = L("matrix_rejected") }
            } catch { message = error.localizedDescription }
        }
    }
    func press(_ row: Int, _ column: Int) {
        guard !edit, session.running else { return }
        release(); held = (row, column); contact(row, column, true)
    }
    func release() {
        if let (row, column) = held { held = nil; contact(row, column, false) }
    }
    func description(_ row: Int, _ column: Int) -> String {
        let rows = grid["codes"].array
        let values = row < rows.count ? rows[row].array : []
        let code = column < values.count ? values[column] : .null
        let value = code.isNull ? L("matrix_unknown") : String(format: "0x%02X", code.int)
        let names: [Int: String] = [0x2a: "*", 0x23: "#", 0x50: "SEND", 0x51: "END", 0x52: "CLR"]
        let name = (0x30...0x39).contains(code.int) && !code.isNull ? String(code.int - 0x30) : (code.isNull ? "–" : names[code.int] ?? "–")
        let matches = bindings.filter { $0["row"].int == row && $0["column"].int == column }.map { binding in
            let role = roles.first { $0["bit"].int == binding["bit"].int }?["accessible_name"].string ?? "?"
            let source = binding["source"].string
            return "\(role) (\(L("matrix_source_" + source)))"
        }
        return "\(name) · \(value)\n" + (matches.isEmpty ? L("matrix_unbound") : matches.joined(separator: "\n"))
    }
}

struct MatrixView: View {
    @ObservedObject var model: MatrixWindow
    @State private var selection: MatrixCell?
    @State private var resetConfirmation = false
    var body: some View {
        VStack {
            HStack {
                if model.edit { Button(L("matrix_reset_all")) { resetConfirmation = true } }
                Spacer()
                Button(L(model.edit ? "matrix_done" : "matrix_edit")) { model.release(); model.session.releaseAll(); model.edit.toggle() }
            }.padding()
            if !model.message.isEmpty { Text(model.message).foregroundStyle(.red).textSelection(.enabled) }
            if model.grid.isNull { Text(L("matrix_unavailable")).padding() }
            else {
                ScrollView([.horizontal, .vertical]) {
                    Grid(horizontalSpacing: 5, verticalSpacing: 5) {
                        GridRow {
                            Text("")
                            ForEach(0..<max(0, model.grid["columns"].int), id: \.self) { Text("\(L("matrix_column")) \($0)") }
                        }
                        ForEach(0..<max(0, model.grid["rows"].int), id: \.self) { row in
                            GridRow {
                                Text("\(L("matrix_row")) \(row)")
                                ForEach(0..<max(0, model.grid["columns"].int), id: \.self) { column in
                                    let text = model.description(row, column)
                                    MatrixButton(title: text, accessibility: "\(L("matrix_row")) \(row), \(L("matrix_column")) \(column), \(text)", down: {
                                        if model.edit { selection = MatrixCell(row: row, column: column) }
                                        else { model.press(row, column) }
                                    }, up: { model.release() })
                                    .frame(minWidth: 110, minHeight: 72)
                                }
                            }
                        }
                    }.padding()
                }
            }
        }
        .sheet(item: $selection) { cell in MatrixChooser(model: model, cell: cell) }
        .alert(L("matrix_reset_title"), isPresented: $resetConfirmation) {
            Button(L("matrix_reset_all"), role: .destructive) { model.reset() }
            Button(L("cancel"), role: .cancel) { }
        } message: { Text(L("matrix_reset_message")) }
        .onChange(of: model.session.running) { _, running in if !running { model.release() } }
    }
}
struct MatrixCell: Identifiable { let row: Int, column: Int; var id: String { "\(row):\(column)" } }
struct MatrixChooser: View {
    @ObservedObject var model: MatrixWindow
    let cell: MatrixCell
    @Environment(\.dismiss) private var dismiss
    @State private var bit = -1
    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text(L("matrix_choose")).font(.headline)
            Picker(L("matrix_role"), selection: $bit) {
                Text(L("matrix_reset_cell")).tag(-1)
                ForEach(model.roles.indices, id: \.self) { index in
                    Text(model.roles[index]["accessible_name"].string).tag(model.roles[index]["bit"].int)
                }
            }
            HStack { Spacer(); Button(L("cancel")) { dismiss() }; Button(L("matrix_apply")) { model.change(row: cell.row, column: cell.column, bit: bit < 0 ? nil : bit); dismiss() }.keyboardShortcut(.defaultAction) }
        }.padding().frame(width: 400)
        .onAppear { bit = model.bindings.first { $0["row"].int == cell.row && $0["column"].int == cell.column && $0["source"].string == "user" }?["bit"].int ?? -1 }
    }
}

struct MatrixButton: NSViewRepresentable {
    let title: String, accessibility: String
    let down: () -> Void, up: () -> Void
    func makeNSView(context: Context) -> MatrixContactButton { MatrixContactButton() }
    func updateNSView(_ button: MatrixContactButton, context: Context) {
        button.title = title; button.toolTip = accessibility; button.setAccessibilityLabel(accessibility)
        button.down = down; button.up = up
    }
}
final class MatrixContactButton: NSButton {
    var down: () -> Void = {}, up: () -> Void = {}
    override init(frame frameRect: NSRect) { super.init(frame: frameRect); bezelStyle = .rounded; setButtonType(.momentaryPushIn) }
    required init?(coder: NSCoder) { super.init(coder: coder) }
    override func mouseDown(with event: NSEvent) { down(); super.mouseDown(with: event); up() }
    override func keyDown(with event: NSEvent) { if event.keyCode == 49 || event.keyCode == 36 { if !event.isARepeat { down() } } else { super.keyDown(with: event) } }
    override func keyUp(with event: NSEvent) { if event.keyCode == 49 || event.keyCode == 36 { up() } else { super.keyUp(with: event) } }
    override func accessibilityPerformPress() -> Bool { down(); up(); return true }
}
