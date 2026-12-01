#if canImport(SwiftUI) && canImport(UIKit)
import SwiftUI
import UIKit

/// Shared interactive state so the pass-through window knows which screen
/// regions are "live": only the floating button while the panel is closed, and
/// the whole overlay while it is open. Kept outside SwiftUI so `hitTest` (called
/// by UIKit on every touch) can read it synchronously.
final class MemForgeOverlayState: ObservableObject {
    static let shared = MemForgeOverlayState()
    @Published var panelOpen = false
    /// Button centre in the SwiftUI layout space; stays in sync while dragged.
    @Published var buttonCenter = CGPoint(x: 44, y: 160)
    /// The button's REAL on-screen frame in window/global coordinates, reported
    /// by the SwiftUI layer via GeometryReader. hitTest matches against this so
    /// it stays correct regardless of safe-area insets (Dynamic Island etc.).
    var buttonFrame: CGRect = .zero
    let buttonDiameter: CGFloat = 52
}

/// Pass-through UIWindow hosting the floating draggable MemForge button & overlay panel.
final class MemForgePassthroughWindow: UIWindow {
    override func hitTest(_ point: CGPoint, with event: UIEvent?) -> UIView? {
        let state = MemForgeOverlayState.shared

        // Panel open: the dimming layer + panel must receive every touch
        // (taps outside the panel dismiss it, taps inside drive the controls).
        if state.panelOpen {
            return super.hitTest(point, with: event)
        }

        // Panel closed: ONLY the floating button is interactive; everything else
        // passes through to the game underneath.
        //
        // NOTE: a SwiftUI UIHostingView returns ITSELF as the hit view for its
        // own controls, so the old `hit == rootViewController.view ? nil` check
        // swallowed the button tap too and the menu never opened. We gate on the
        // button's REAL global frame (reported by GeometryReader) rather than on
        // the SwiftUI layout point, which is offset by the safe-area inset.
        let d = state.buttonDiameter
        let base = state.buttonFrame == .zero
            ? CGRect(x: state.buttonCenter.x - d / 2, y: state.buttonCenter.y - d / 2, width: d, height: d)
            : state.buttonFrame
        let touchRect = base.insetBy(dx: -12, dy: -12) // a little slop for easy tapping
        if touchRect.contains(point) {
            return super.hitTest(point, with: event)
        }
        return nil // pass through to the game
    }
}

private var gOverlayWindow: MemForgePassthroughWindow?

@_cdecl("MemForgeInstallOverlayWindow")
public func MemForgeInstallOverlayWindow() {
    DispatchQueue.main.async {
        guard gOverlayWindow == nil else { return }
        guard let scene = UIApplication.shared.connectedScenes
            .compactMap({ $0 as? UIWindowScene })
            .first(where: { $0.activationState == .foregroundActive }) ??
            UIApplication.shared.connectedScenes.compactMap({ $0 as? UIWindowScene }).first
        else { return }

        let win = MemForgePassthroughWindow(windowScene: scene)
        win.frame = scene.screen.bounds
        win.windowLevel = .alert + 100
        win.backgroundColor = .clear
        win.isUserInteractionEnabled = true
        let host = UIHostingController(rootView: MemForgeOverlayRootView())
        host.view.backgroundColor = .clear
        win.rootViewController = host
        win.isHidden = false
        gOverlayWindow = win
        NSLog("[MemForge] Overlay window installed frame=%@ level=%.0f",
              NSCoder.string(for: win.frame), win.windowLevel.rawValue)
    }
}

struct MemForgeOverlayRootView: View {
    @ObservedObject private var state = MemForgeOverlayState.shared
    @State private var toastText: String?

    var body: some View {
        ZStack {
            if state.panelOpen {
                Color.black.opacity(0.35)
                    .ignoresSafeArea()
                    .onTapGesture { state.panelOpen = false }
                MemForgePanelView(isOpen: $state.panelOpen)
                    .frame(maxWidth: 420, maxHeight: 620)
                    .background(.ultraThinMaterial)
                    .clipShape(RoundedRectangle(cornerRadius: 16, style: .continuous))
                    .shadow(radius: 20)
                    .padding(16)
            }

            // Floating draggable trigger button
            Button(action: {
                NSLog("[MemForge] floating button tapped; panelOpen -> %@", state.panelOpen ? "false" : "true")
                withAnimation(.spring()) { state.panelOpen.toggle() }
            }) {
                ZStack {
                    Circle()
                        .fill(LinearGradient(colors: [.blue, .indigo], startPoint: .topLeading, endPoint: .bottomTrailing))
                        .frame(width: 52, height: 52)
                        .shadow(color: .black.opacity(0.4), radius: 6)
                    Image(systemName: state.panelOpen ? "xmark" : "cpu.fill")
                        .font(.system(size: 20, weight: .bold))
                        .foregroundColor(.white)
                }
            }
            // Report the button's real on-screen frame (global/window space) so
            // the window's hitTest zone lines up exactly with what is drawn.
            // Must be applied BEFORE .position so it measures the 52pt button,
            // not the full-screen parent that .position expands to.
            .background(
                GeometryReader { geo -> Color in
                    let f = geo.frame(in: .global)
                    DispatchQueue.main.async { state.buttonFrame = f }
                    return Color.clear
                }
            )
            .position(state.buttonCenter)
            // simultaneousGesture + a non-zero minimumDistance keeps a plain tap
            // flowing to the Button (toggles the menu) while still allowing drag.
            .simultaneousGesture(
                DragGesture(minimumDistance: 12)
                    .onChanged { v in state.buttonCenter = v.location }
            )

            if let toast = toastText {
                VStack {
                    Text(toast)
                        .font(.caption.bold())
                        .padding(.horizontal, 14)
                        .padding(.vertical, 8)
                        .background(Color.black.opacity(0.8))
                        .foregroundColor(.white)
                        .clipShape(Capsule())
                    Spacer()
                }
                .padding(.top, 54)
            }
        }
        .onReceive(NotificationCenter.default.publisher(for: Notification.Name("MemForgeToastNotification"))) { note in
            if let msg = note.userInfo?["message"] as? String {
                toastText = msg
                DispatchQueue.main.asyncAfter(deadline: .now() + 2.5) {
                    if toastText == msg { toastText = nil }
                }
            }
        }
    }
}

struct MemForgePanelView: View {
    @Binding var isOpen: Bool
    @State private var selectedTab = 0

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                Image(systemName: "cpu.fill").foregroundColor(.blue)
                Text("MemForge").font(.headline.bold())
                Spacer()
                Text(MemForgeBridge.shared.detectedEngineName())
                    .font(.caption2)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 3)
                    .background(Color.blue.opacity(0.2))
                    .clipShape(Capsule())
                Button(action: { isOpen = false }) {
                    Image(systemName: "xmark.circle.fill").foregroundColor(.secondary)
                }
            }
            .padding(12)
            Divider()

            TabView(selection: $selectedTab) {
                ScannerTabView().tabItem { Label("Scan", systemImage: "magnifyingglass") }.tag(0)
                HexTabView().tabItem { Label("Hex", systemImage: "memorychip") }.tag(1)
                ModMenuTabView().tabItem { Label("Menu", systemImage: "slider.horizontal.3") }.tag(2)
                Il2CppTabView().tabItem { Label("IL2CPP", systemImage: "cube.transparent") }.tag(3)
                LuaTabView().tabItem { Label("Lua", systemImage: "terminal") }.tag(4)
                McpSettingsTabView().tabItem { Label("MCP", systemImage: "network") }.tag(5)
            }
        }
    }
}

struct ScannerTabView: View {
    @State private var query = "500"
    @State private var type = "int32"
    @State private var hitCount = 0
    @State private var hits: [[String: String]] = []
    @State private var editValue = "9999"

    var body: some View {
        VStack(spacing: 8) {
            HStack {
                TextField("Value", text: $query).textFieldStyle(.roundedBorder)
                Picker("Type", selection: $type) {
                    Text("Auto").tag("auto")
                    Text("i32").tag("int32")
                    Text("f32").tag("float")
                    Text("f64").tag("double")
                    Text("i64").tag("int64")
                    Text("AOB").tag("pattern")
                }.pickerStyle(.menu)
            }
            HStack {
                Button("First") {
                    if type == "auto" {
                        let res = MemForgeBridge.shared.firstScanAuto(query)
                        hitCount = (res["count"] as? NSNumber)?.intValue ?? 0
                        // Lock in the detected type so Next/Changed refine correctly.
                        if let detected = res["type"] as? String { type = detected }
                    } else {
                        hitCount = MemForgeBridge.shared.firstScanValue(query, type: type, mode: type == "pattern" ? "pattern" : "exact")
                    }
                    hits = MemForgeBridge.shared.scanResultsOffset(0, limit: 40)
                }.buttonStyle(.borderedProminent)
                Button("Next") {
                    hitCount = MemForgeBridge.shared.nextScanValue(query, type: type, mode: "exact")
                    hits = MemForgeBridge.shared.scanResultsOffset(0, limit: 40)
                }.buttonStyle(.bordered)
                Button("Changed") {
                    hitCount = MemForgeBridge.shared.nextScanValue("", type: type, mode: "changed")
                    hits = MemForgeBridge.shared.scanResultsOffset(0, limit: 40)
                }.buttonStyle(.bordered)
                Button("Undo") { _ = MemForgeBridge.shared.undoLastWrite() }.buttonStyle(.bordered)
            }
            Text("Hits: \(hitCount)").font(.caption).foregroundColor(.secondary)
            List(hits.indices, id: \.self) { idx in
                let h = hits[idx]
                HStack {
                    VStack(alignment: .leading) {
                        Text(h["address"] ?? "").font(.caption.monospaced())
                        Text(h["hex"] ?? "").font(.caption2.monospaced()).foregroundColor(.secondary)
                    }
                    Spacer()
                    Button("Set \(editValue)") {
                        try? MemForgeBridge.shared.writeValue(editValue, type: type, atAddressHex: h["address"] ?? "")
                    }.buttonStyle(.bordered).font(.caption)
                }
            }.listStyle(.plain)
        }
        .padding(10)
        // The C++ scanner keeps results across the menu being closed/reopened;
        // SwiftUI @State does not, so restore the hit list and count on appear.
        .onAppear {
            let c = MemForgeBridge.shared.scanResultCount()
            if c > 0 {
                hitCount = c
                hits = MemForgeBridge.shared.scanResultsOffset(0, limit: 40)
            }
        }
    }
}

struct HexTabView: View {
    @State private var address = "0x100000000"
    @State private var dump = ""

    var body: some View {
        VStack(spacing: 8) {
            HStack {
                TextField("0xAddress", text: $address).textFieldStyle(.roundedBorder).font(.caption.monospaced())
                Button("Read") {
                    dump = MemForgeBridge.shared.readHexDump(atAddressHex: address, length: 256)
                }.buttonStyle(.borderedProminent)
            }
            ScrollView {
                Text(dump.isEmpty ? "Enter address and tap Read" : dump)
                    .font(.system(.caption2, design: .monospaced))
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
        }.padding(10)
    }
}

struct ModMenuTabView: View {
    @State private var entries: [[String: Any]] = []
    @State private var speed: Double = 1.0

    var body: some View {
        VStack(spacing: 10) {
            HStack {
                Text(String(format: "Speed: %.2fx", speed)).font(.caption.bold())
                Slider(value: $speed, in: 0.25...5.0, step: 0.25) { _ in
                    MemForgeBridge.shared.setSpeedMultiplier(speed)
                }
            }
            List(entries.indices, id: \.self) { idx in
                let e = entries[idx]
                let id = e["id"] as? String ?? ""
                let label = e["label"] as? String ?? id
                let on = e["enabled"] as? Bool ?? false
                Toggle(label, isOn: Binding(
                    get: { on },
                    set: { newVal in
                        _ = MemForgeBridge.shared.toggleMenuEntry(id, enabled: newVal)
                        entries = MemForgeBridge.shared.listMenuEntries()
                    }
                ))
            }.listStyle(.plain)
            Button("Refresh Menu") { entries = MemForgeBridge.shared.listMenuEntries() }
                .buttonStyle(.bordered)
        }
        .padding(10)
        .onAppear { entries = MemForgeBridge.shared.listMenuEntries() }
    }
}

struct Il2CppTabView: View {
    @State private var query = ""
    @State private var dumpSummary = ""
    @State private var matches: [[String: Any]] = []

    var body: some View {
        VStack(spacing: 8) {
            if !MemForgeBridge.shared.isIl2CppAvailable() {
                Text("Not a Unity/IL2CPP app — IL2CPP tools safely disabled.")
                    .font(.caption).foregroundColor(.secondary).padding()
            } else {
                HStack {
                    Button("Dump Runtime") {
                        let res = MemForgeBridge.shared.runIl2CppDump()
                        dumpSummary = "\(res["classes"] ?? 0) classes, \(res["fields"] ?? 0) fields"
                    }.buttonStyle(.borderedProminent)
                    Text(dumpSummary).font(.caption2).foregroundColor(.secondary)
                }
                HStack {
                    TextField("Filter class/field/method", text: $query).textFieldStyle(.roundedBorder)
                    Button("Search") { matches = MemForgeBridge.shared.searchIl2CppDump(query) }
                        .buttonStyle(.bordered)
                }
                List(matches.indices, id: \.self) { idx in
                    let m = matches[idx]
                    VStack(alignment: .leading) {
                        Text("\(m["class"] ?? "") :: \(m["name"] ?? "")").font(.caption.bold())
                        Text("\(m["kind"] ?? "")  offset: \(m["offset"] ?? 0)").font(.caption2.monospaced()).foregroundColor(.secondary)
                    }
                }.listStyle(.plain)
            }
        }.padding(10)
    }
}

struct LuaTabView: View {
    @State private var code = "log('Hello from MemForge Lua 5.4!')"
    @State private var runId = ""
    @State private var logs: [String] = []

    var body: some View {
        VStack(spacing: 8) {
            TextEditor(text: $code)
                .font(.system(.caption, design: .monospaced))
                .frame(height: 150)
                .overlay(RoundedRectangle(cornerRadius: 8).stroke(Color.gray.opacity(0.3)))
            HStack {
                Button("Run") {
                    runId = MemForgeBridge.shared.runLuaCode(code, name: "editor.lua")
                    DispatchQueue.main.asyncAfter(deadline: .now() + 0.3) {
                        logs = MemForgeBridge.shared.luaRunLogs(runId)
                    }
                }.buttonStyle(.borderedProminent)
                Button("Stop") { MemForgeBridge.shared.stopLuaRun(runId) }.buttonStyle(.bordered)
                Button("Save") { _ = MemForgeBridge.shared.saveLuaScript("user_script.lua", code: code) }.buttonStyle(.bordered)
                Button("Logs") { logs = MemForgeBridge.shared.luaRunLogs(runId) }.buttonStyle(.bordered)
            }
            ScrollView {
                VStack(alignment: .leading, spacing: 2) {
                    ForEach(logs.indices, id: \.self) { idx in
                        Text(logs[idx]).font(.system(.caption2, design: .monospaced))
                    }
                }.frame(maxWidth: .infinity, alignment: .leading)
            }
        }.padding(10)
    }
}

/// iOS 15-compatible replacement for `LabeledContent` (which requires iOS 16).
struct MemForgeInfoRow: View {
    let title: String
    let value: String

    var body: some View {
        HStack {
            Text(title)
            Spacer()
            Text(value)
                .foregroundColor(.secondary)
                .multilineTextAlignment(.trailing)
        }
    }
}

struct McpSettingsTabView: View {
    @State private var allowLAN = MemForgeBridge.shared.allowLAN()
    @State private var confirmWrites = MemForgeBridge.shared.requireWriteConfirmation()
    @State private var writeMethod = MemForgeBridge.shared.activeWriteMethod()
    @State private var stealthAll = MemForgeBridge.shared.isStealthEnabled()

    var body: some View {
        Form {
            Section("MCP Server") {
                MemForgeInfoRow(title: "Status", value: MemForgeBridge.shared.isMcpRunning() ? "Running" : "Stopped")
                MemForgeInfoRow(title: "Endpoint", value: MemForgeBridge.shared.mcpEndpointURL())
                VStack(alignment: .leading) {
                    Text("Bearer Token (tap to copy)").font(.caption).foregroundColor(.secondary)
                    Text(MemForgeBridge.shared.mcpAuthToken())
                        .font(.system(.caption2, design: .monospaced))
                        .onTapGesture { UIPasteboard.general.string = MemForgeBridge.shared.mcpAuthToken() }
                }
                Toggle("Allow LAN Connections", isOn: $allowLAN)
                    .onChange(of: allowLAN) { v in MemForgeBridge.shared.setAllowLAN(v) }
                Toggle("Confirm MCP Writes", isOn: $confirmWrites)
                    .onChange(of: confirmWrites) { v in MemForgeBridge.shared.setRequireWriteConfirmation(v) }
            }
            Section("Memory Write Method (3e)") {
                Picker("Strategy", selection: $writeMethod) {
                    Text("A: No Protect / GOT").tag("got")
                    Text("B: Direct RTLD").tag("rtld")
                    Text("C: Neutralize Detector").tag("patch_detector")
                    Text("D: Restore-after-Write").tag("restore")
                }.onChange(of: writeMethod) { v in MemForgeBridge.shared.setWriteMethod(v) }
            }
            Section("Stealth Layer (3h — Offline Games)") {
                Toggle("Enable All Stealth Hooks", isOn: $stealthAll)
                    .onChange(of: stealthAll) { v in MemForgeBridge.shared.setStealthEnabledAll(v) }
            }
        }
    }
}
#endif
