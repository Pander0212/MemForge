#if canImport(SwiftUI) && canImport(UIKit)
import SwiftUI
import UIKit

// MARK: - Models

struct ScanHitItem: Identifiable {
    var id: String { "\(address)|\(type)" }
    let address: String
    let moduleOffset: String
    let type: String
    let scanValue: String
    let liveValue: String
    let hex: String
    let frozen: Bool
    let freezeMode: String
    let favorite: Bool
    let label: String

    init(dict: [String: Any]) {
        self.address      = dict["address"] as? String ?? ""
        self.moduleOffset = dict["moduleOffset"] as? String ?? ""
        self.type         = dict["type"] as? String ?? "int32"
        self.scanValue    = dict["scanValue"] as? String ?? ""
        self.liveValue    = dict["liveValue"] as? String ?? ""
        self.hex          = dict["hex"] as? String ?? ""
        self.frozen       = (dict["frozen"] as? NSNumber)?.boolValue ?? (dict["frozen"] as? Bool ?? false)
        self.freezeMode   = dict["freezeMode"] as? String ?? "="
        self.favorite     = (dict["favorite"] as? NSNumber)?.boolValue ?? (dict["favorite"] as? Bool ?? false)
        self.label        = dict["label"] as? String ?? ""
    }
}

struct FavoriteItem: Identifiable {
    var id: String { address }
    let address: String
    let moduleOffset: String
    let label: String
    let type: String
    let savedValue: String
    let liveValue: String
    let hex: String
    let frozen: Bool
    let freezeMode: String
    let isSaved: Bool

    init(dict: [String: Any]) {
        self.address      = dict["address"] as? String ?? ""
        self.moduleOffset = dict["moduleOffset"] as? String ?? ""
        self.label        = dict["label"] as? String ?? ""
        self.type         = dict["type"] as? String ?? "int32"
        self.savedValue   = dict["savedValue"] as? String ?? ""
        self.liveValue    = dict["liveValue"] as? String ?? ""
        self.hex          = dict["hex"] as? String ?? ""
        self.frozen       = (dict["frozen"] as? NSNumber)?.boolValue ?? (dict["frozen"] as? Bool ?? false)
        self.freezeMode   = dict["freezeMode"] as? String ?? "="
        self.isSaved      = (dict["isSaved"] as? NSNumber)?.boolValue ?? (dict["isSaved"] as? Bool ?? true)
    }
}

struct EditorTarget: Identifiable {
    var id: String { "\(address)|\(type)" }
    let address: String
    let moduleOffset: String
    let initialType: String
    let initialValue: String
    let initialFrozen: Bool
    let initialFreezeMode: String
    let initialFavorite: Bool
    let initialLabel: String
}

// MARK: - Overlay Window & Global State

final class MemForgeOverlayState: ObservableObject {
    static let shared = MemForgeOverlayState()

    @Published var panelOpen = false {
        didSet {
            MemForgeSyncWindowKeyState(open: panelOpen)
        }
    }
    @Published var selectedTab: Int = 0
    @Published var hexInspectAddress: String = "0x100000000"
    @Published var toastText: String?
    @Published var buttonCenter = CGPoint(x: 44, y: 160)

    /// Real global on-screen frame reported by GeometryReader for accurate hit-testing.
    var buttonFrame: CGRect = .zero
    let buttonDiameter: CGFloat = 52

    func showToast(_ message: String) {
        DispatchQueue.main.async {
            self.toastText = message
            DispatchQueue.main.asyncAfter(deadline: .now() + 2.2) {
                if self.toastText == message {
                    self.toastText = nil
                }
            }
        }
    }

    func inspectInHex(_ address: String) {
        hexInspectAddress = address
        selectedTab = 2
    }
}

/// Pass-through UIWindow hosting the floating draggable MemForge button & overlay panel.
final class MemForgePassthroughWindow: UIWindow {
    override func hitTest(_ point: CGPoint, with event: UIEvent?) -> UIView? {
        let state = MemForgeOverlayState.shared

        // When panel or any modal sheet/alert is open, accept touches normally.
        if state.panelOpen || self.rootViewController?.presentedViewController != nil {
            return super.hitTest(point, with: event)
        }

        // Panel closed: ONLY the floating button receives touches; everything else
        // passes straight through to the host game underneath.
        let d = state.buttonDiameter
        let base = state.buttonFrame == .zero
            ? CGRect(x: state.buttonCenter.x - d / 2, y: state.buttonCenter.y - d / 2, width: d, height: d)
            : state.buttonFrame
        let touchRect = base.insetBy(dx: -12, dy: -12)
        if touchRect.contains(point) {
            return super.hitTest(point, with: event)
        }
        return nil
    }
}

private var gOverlayWindow: MemForgePassthroughWindow?
private weak var gPreviousHostKeyWindow: UIWindow?
private var gSceneObserverInstalled = false

private func MemForgeSyncWindowKeyState(open: Bool) {
    DispatchQueue.main.async {
        guard let overlay = gOverlayWindow else { return }
        if open {
            if let scene = overlay.windowScene {
                for w in scene.windows where w !== overlay && w.isKeyWindow {
                    gPreviousHostKeyWindow = w
                    break
                }
            }
            overlay.makeKey()
            MemForgeBridge.shared.logUIEvent("Overlay panel opened")
        } else {
            overlay.endEditing(true)
            if let hostWin = gPreviousHostKeyWindow, !hostWin.isHidden {
                hostWin.makeKey()
            } else if let scene = overlay.windowScene {
                scene.windows.first(where: { $0 !== overlay && !$0.isHidden })?.makeKey()
            }
            MemForgeBridge.shared.logUIEvent("Overlay panel closed")
        }
    }
}

@_cdecl("MemForgeInstallOverlayWindow")
public func MemForgeInstallOverlayWindow() {
    DispatchQueue.main.async {
        guard gOverlayWindow == nil else { return }
        let scenes = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }
        guard let scene = scenes.first(where: { $0.activationState == .foregroundActive }) ?? scenes.first else {
            if !gSceneObserverInstalled {
                gSceneObserverInstalled = true
                NotificationCenter.default.addObserver(
                    forName: UIScene.didActivateNotification,
                    object: nil,
                    queue: .main
                ) { _ in
                    MemForgeInstallOverlayWindow()
                }
                NotificationCenter.default.addObserver(
                    forName: UIApplication.didBecomeActiveNotification,
                    object: nil,
                    queue: .main
                ) { _ in
                    MemForgeInstallOverlayWindow()
                }
            }
            return
        }

        let win = MemForgePassthroughWindow(windowScene: scene)
        win.frame = scene.screen.bounds
        // Slightly below .alert so SwiftUI Picker(.menu) popovers and UIAlertController
        // appear ABOVE the overlay rather than hidden behind it.
        win.windowLevel = UIWindow.Level(rawValue: UIWindow.Level.alert.rawValue - 10)
        win.backgroundColor = .clear
        win.isUserInteractionEnabled = true
        let host = UIHostingController(rootView: MemForgeOverlayRootView())
        host.view.backgroundColor = .clear
        win.rootViewController = host
        win.isHidden = false
        gOverlayWindow = win
        MemForgeBridge.shared.logUIEvent("Overlay window installed (\(Int(win.frame.width))x\(Int(win.frame.height)))")
    }
}

// MARK: - Root Overlay View

struct MemForgeOverlayRootView: View {
    @ObservedObject private var state = MemForgeOverlayState.shared

    var body: some View {
        GeometryReader { screenGeo in
            ZStack {
                if state.panelOpen {
                    Color.black.opacity(0.42)
                        .ignoresSafeArea()
                        .onTapGesture {
                            withAnimation(.spring(response: 0.28, dampingFraction: 0.85)) {
                                state.panelOpen = false
                            }
                        }

                    MemForgePanelView(isOpen: $state.panelOpen)
                        .frame(
                            maxWidth: min(screenGeo.size.width - 20, 480),
                            maxHeight: min(screenGeo.size.height - 48, 680)
                        )
                        .background(.ultraThinMaterial)
                        .clipShape(RoundedRectangle(cornerRadius: 18, style: .continuous))
                        .overlay(
                            RoundedRectangle(cornerRadius: 18, style: .continuous)
                                .stroke(Color.white.opacity(0.18), lineWidth: 1)
                        )
                        .shadow(color: .black.opacity(0.45), radius: 22)
                        .padding(.horizontal, 10)
                }

                // Floating draggable trigger button
                Button(action: {
                    withAnimation(.spring(response: 0.28, dampingFraction: 0.85)) {
                        state.panelOpen.toggle()
                    }
                }) {
                    ZStack {
                        Circle()
                            .fill(
                                LinearGradient(
                                    colors: state.panelOpen ? [.indigo, .purple] : [.blue, .indigo],
                                    startPoint: .topLeading,
                                    endPoint: .bottomTrailing
                                )
                            )
                            .frame(width: state.buttonDiameter, height: state.buttonDiameter)
                            .overlay(Circle().stroke(Color.white.opacity(0.35), lineWidth: 1.2))
                            .shadow(color: .black.opacity(0.45), radius: 6, y: 2)
                        Image(systemName: state.panelOpen ? "xmark" : "cpu.fill")
                            .font(.system(size: 20, weight: .bold))
                            .foregroundColor(.white)
                    }
                }
                .background(
                    GeometryReader { geo -> Color in
                        let f = geo.frame(in: .global)
                        DispatchQueue.main.async { state.buttonFrame = f }
                        return Color.clear
                    }
                )
                .position(state.buttonCenter)
                .simultaneousGesture(
                    DragGesture(minimumDistance: 10)
                        .onChanged { v in
                            let r = state.buttonDiameter / 2 + 4
                            let clampedX = min(max(v.location.x, r), max(r, screenGeo.size.width - r))
                            let clampedY = min(max(v.location.y, r + 16), max(r + 16, screenGeo.size.height - r - 12))
                            state.buttonCenter = CGPoint(x: clampedX, y: clampedY)
                        }
                )

                if let toast = state.toastText {
                    VStack {
                        Text(toast)
                            .font(.caption.bold())
                            .padding(.horizontal, 14)
                            .padding(.vertical, 8)
                            .background(Color.black.opacity(0.86))
                            .foregroundColor(.white)
                            .clipShape(Capsule())
                            .shadow(radius: 6)
                        Spacer()
                    }
                    .padding(.top, 46)
                    .allowsHitTesting(false)
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
        .ignoresSafeArea()
        .onReceive(NotificationCenter.default.publisher(for: Notification.Name("MemForgeToastNotification"))) { note in
            if let msg = note.userInfo?["message"] as? String {
                state.showToast(msg)
            }
        }
    }
}

// MARK: - Main Panel & Pill Tab Bar

private struct MemForgeTabSpec: Identifiable {
    let id: Int
    let title: String
    let icon: String
}

private let kOverlayTabs: [MemForgeTabSpec] = [
    MemForgeTabSpec(id: 0, title: "Scan",   icon: "magnifyingglass"),
    MemForgeTabSpec(id: 1, title: "Saved",  icon: "star.fill"),
    MemForgeTabSpec(id: 2, title: "Hex",    icon: "memorychip"),
    MemForgeTabSpec(id: 3, title: "Menu",   icon: "slider.horizontal.3"),
    MemForgeTabSpec(id: 4, title: "IL2CPP", icon: "cube.transparent"),
    MemForgeTabSpec(id: 5, title: "Lua",    icon: "terminal"),
    MemForgeTabSpec(id: 6, title: "MCP",    icon: "network"),
    MemForgeTabSpec(id: 7, title: "Logs",   icon: "doc.text.magnifyingglass")
]

struct MemForgePanelView: View {
    @Binding var isOpen: Bool
    @ObservedObject private var state = MemForgeOverlayState.shared
    @State private var freezeBadgeCount: Int = 0

    var body: some View {
        VStack(spacing: 0) {
            // Header
            HStack(spacing: 8) {
                Image(systemName: "cpu.fill").foregroundColor(.blue)
                Text("MemForge").font(.headline.bold())

                if freezeBadgeCount > 0 {
                    HStack(spacing: 3) {
                        Image(systemName: "snowflake")
                        Text("\(freezeBadgeCount)")
                    }
                    .font(.caption2.bold())
                    .padding(.horizontal, 7)
                    .padding(.vertical, 3)
                    .background(Color.cyan.opacity(0.22))
                    .foregroundColor(.cyan)
                    .clipShape(Capsule())
                }

                Spacer()

                Text(MemForgeBridge.shared.detectedEngineName())
                    .font(.caption2.bold())
                    .padding(.horizontal, 8)
                    .padding(.vertical, 3)
                    .background(Color.blue.opacity(0.18))
                    .clipShape(Capsule())

                Button(action: {
                    UIApplication.shared.sendAction(#selector(UIResponder.resignFirstResponder), to: nil, from: nil, for: nil)
                }) {
                    Image(systemName: "keyboard.chevron.compact.down")
                        .font(.subheadline)
                        .foregroundColor(.secondary)
                }

                Button(action: { isOpen = false }) {
                    Image(systemName: "xmark.circle.fill")
                        .font(.title3)
                        .foregroundColor(.secondary)
                }
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 9)

            // Scrollable horizontal pill bar (keeps all 8 tabs 1-tap accessible on iPhone)
            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: 6) {
                    ForEach(kOverlayTabs) { tab in
                        let active = (state.selectedTab == tab.id)
                        Button(action: { state.selectedTab = tab.id }) {
                            HStack(spacing: 4) {
                                Image(systemName: tab.icon)
                                    .font(.system(size: 11, weight: .semibold))
                                Text(tab.title)
                                    .font(.system(size: 12, weight: active ? .bold : .medium))
                            }
                            .padding(.horizontal, 10)
                            .padding(.vertical, 6)
                            .background(active ? Color.blue : Color.secondary.opacity(0.14))
                            .foregroundColor(active ? .white : .primary)
                            .clipShape(Capsule())
                        }
                        .buttonStyle(.plain)
                    }
                }
                .padding(.horizontal, 10)
                .padding(.bottom, 8)
            }

            Divider()

            // Active Tab Content
            Group {
                switch state.selectedTab {
                case 0: ScannerTabView(onFreezeChanged: refreshFreezeBadge)
                case 1: SavedFavoritesTabView(onFreezeChanged: refreshFreezeBadge)
                case 2: HexTabView()
                case 3: ModMenuTabView()
                case 4: Il2CppTabView()
                case 5: LuaTabView()
                case 6: McpSettingsTabView()
                case 7: LogsTabView()
                default: ScannerTabView(onFreezeChanged: refreshFreezeBadge)
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
        .onAppear { refreshFreezeBadge() }
        .onChange(of: state.selectedTab) { _ in refreshFreezeBadge() }
    }

    private func refreshFreezeBadge() {
        freezeBadgeCount = MemForgeBridge.shared.activeFreezeCount()
    }
}

// MARK: - Tab 0: Scanner (iGameGod / GameGuardian Workflow)

private let kScanTypes: [(label: String, tag: String)] = [
    ("Auto (All)", "auto"),
    ("i32 (Dword)", "int32"),
    ("f32 (Float)", "float"),
    ("f64 (Double)", "double"),
    ("i64 (Qword)", "int64"),
    ("i16 (Word)", "int16"),
    ("i8 (Byte)", "int8"),
    ("u32 (UDword)", "uint32"),
    ("UTF-8 Text", "utf8"),
    ("AOB Hex", "aob")
]

struct ScannerTabView: View {
    var onFreezeChanged: () -> Void = {}

    @State private var valueText = ""
    @State private var maxValueText = ""
    @State private var scanType = "auto"
    @State private var firstMode = "exact"
    @State private var refineMode = "exact"

    @State private var hitCount: Int = 0
    @State private var pageOffset: Int = 0
    private let pageSize: Int = 100
    @State private var hits: [ScanHitItem] = []
    @State private var selectedAddresses: Set<String> = []
    @State private var statusMessage: String = ""
    @State private var liveAutoRefresh: Bool = false

    @State private var editingTarget: EditorTarget?
    @State private var showBatchEditSheet = false

    private let liveTimer = Timer.publish(every: 1.0, on: .main, in: .common).autoconnect()

    private var hasActiveScan: Bool { hitCount > 0 }

    private var currentModeNeedsValue: Bool {
        if !hasActiveScan {
            return firstMode != "unknown"
        }
        return refineMode == "exact" || refineMode == "increased_by" || refineMode == "decreased_by" || refineMode == "fuzzy"
    }

    var body: some View {
        VStack(spacing: 7) {
            // Row 1: Value Input + Type + Condition Mode
            HStack(spacing: 6) {
                if currentModeNeedsValue {
                    HStack(spacing: 4) {
                        TextField(inputPlaceholder, text: $valueText)
                            .font(.system(.subheadline, design: .monospaced))
                            .autocapitalization(.none)
                            .disableAutocorrection(true)
                            .keyboardType(scanType == "utf8" || scanType == "aob" ? .default : .numbersAndPunctuation)
                        if !valueText.isEmpty {
                            Button(action: { valueText = "" }) {
                                Image(systemName: "xmark.circle.fill")
                                    .foregroundColor(.secondary)
                                    .font(.caption)
                            }
                            .buttonStyle(.plain)
                        }
                    }
                    .padding(.horizontal, 8)
                    .padding(.vertical, 6)
                    .background(Color.secondary.opacity(0.12))
                    .clipShape(RoundedRectangle(cornerRadius: 8))

                    if !hasActiveScan && firstMode == "range" {
                        TextField("Max", text: $maxValueText)
                            .font(.system(.subheadline, design: .monospaced))
                            .keyboardType(.numbersAndPunctuation)
                            .padding(.horizontal, 8)
                            .padding(.vertical, 6)
                            .frame(width: 82)
                            .background(Color.secondary.opacity(0.12))
                            .clipShape(RoundedRectangle(cornerRadius: 8))
                    }
                } else {
                    Text(hasActiveScan ? "Compare vs previous scan" : "Snapshot all writable RAM")
                        .font(.caption)
                        .foregroundColor(.secondary)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(.horizontal, 6)
                }

                // Type Selector
                Menu {
                    ForEach(kScanTypes, id: \.tag) { item in
                        Button(action: { scanType = item.tag }) {
                            HStack {
                                Text(item.label)
                                if scanType == item.tag { Image(systemName: "checkmark") }
                            }
                        }
                    }
                } label: {
                    HStack(spacing: 3) {
                        Text(shortTypeLabel(scanType))
                            .font(.caption.bold())
                        Image(systemName: "chevron.down")
                            .font(.system(size: 9, weight: .bold))
                    }
                    .padding(.horizontal, 8)
                    .padding(.vertical, 7)
                    .background(Color.blue.opacity(0.16))
                    .foregroundColor(.blue)
                    .clipShape(RoundedRectangle(cornerRadius: 8))
                }

                // Mode Selector
                Menu {
                    if !hasActiveScan {
                        Button("= Exact Value")   { firstMode = "exact" }
                        Button("? Unknown Initial") { firstMode = "unknown"; if scanType == "auto" { scanType = "int32" } }
                        Button("≈ Fuzzy Float")   { firstMode = "fuzzy" }
                        Button("a..b Range")      { firstMode = "range"; if scanType == "auto" { scanType = "int32" } }
                        Button("AOB Hex Pattern") { firstMode = "pattern"; scanType = "aob" }
                    } else {
                        Button("= Exact Value")     { refineMode = "exact" }
                        Button("!= Changed")        { refineMode = "changed" }
                        Button("== Unchanged")      { refineMode = "unchanged" }
                        Button("> Increased")       { refineMode = "greater" }
                        Button("< Decreased")       { refineMode = "less" }
                        Button("+Δ Increased By")   { refineMode = "increased_by" }
                        Button("-Δ Decreased By")   { refineMode = "decreased_by" }
                        Button("≈ Fuzzy Float")     { refineMode = "fuzzy" }
                    }
                } label: {
                    HStack(spacing: 3) {
                        Text(shortModeLabel)
                            .font(.caption.bold())
                        Image(systemName: "chevron.down")
                            .font(.system(size: 9, weight: .bold))
                    }
                    .padding(.horizontal, 8)
                    .padding(.vertical, 7)
                    .background(Color.indigo.opacity(0.16))
                    .foregroundColor(.indigo)
                    .clipShape(RoundedRectangle(cornerRadius: 8))
                }
            }

            // Row 2: Scan / Refine / Reset / Live / Undo Buttons
            HStack(spacing: 6) {
                Button(action: performResetScan) {
                    Label("New", systemImage: "arrow.counterclockwise")
                        .font(.caption.bold())
                }
                .buttonStyle(.bordered)
                .tint(.red)

                if !hasActiveScan {
                    Button(action: performFirstScan) {
                        Label("First Scan", systemImage: "magnifyingglass")
                            .font(.caption.bold())
                            .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.borderedProminent)
                } else {
                    Button(action: performRefineScan) {
                        Label("Refine (\(shortModeLabel))", systemImage: "line.3.horizontal.decrease.circle.fill")
                            .font(.caption.bold())
                            .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.borderedProminent)
                }

                Button(action: reloadVisiblePage) {
                    Image(systemName: "arrow.clockwise")
                        .font(.caption.bold())
                }
                .buttonStyle(.bordered)

                Button(action: { liveAutoRefresh.toggle() }) {
                    Image(systemName: liveAutoRefresh ? "bolt.fill" : "bolt.slash")
                        .font(.caption.bold())
                        .foregroundColor(liveAutoRefresh ? .yellow : .secondary)
                }
                .buttonStyle(.bordered)

                Button(action: {
                    if MemForgeBridge.shared.undoLastWrite() {
                        MemForgeOverlayState.shared.showToast("Undid last write")
                        reloadVisiblePage()
                    } else {
                        MemForgeOverlayState.shared.showToast("Nothing to undo")
                    }
                }) {
                    Image(systemName: "arrow.uturn.backward")
                        .font(.caption.bold())
                }
                .buttonStyle(.bordered)
            }

            // Row 3: Status + Batch Actions + Pagination
            HStack(spacing: 6) {
                if !hits.isEmpty {
                    Button(action: toggleSelectAllOnPage) {
                        Image(systemName: allOnPageSelected ? "checkmark.circle.fill" : "circle")
                            .foregroundColor(allOnPageSelected ? .blue : .secondary)
                            .font(.subheadline)
                    }
                    .buttonStyle(.plain)
                }

                Text(statusMessage.isEmpty ? "Hits: \(hitCount)" : statusMessage)
                    .font(.caption2)
                    .foregroundColor(.secondary)
                    .lineLimit(1)

                Spacer()

                if !hits.isEmpty {
                    Button(action: { showBatchEditSheet = true }) {
                        Label(selectedAddresses.isEmpty ? "Edit Page" : "Edit (\(selectedAddresses.count))",
                              systemImage: "pencil.and.outline")
                            .font(.caption2.bold())
                    }
                    .buttonStyle(.bordered)

                    if hitCount > pageSize {
                        HStack(spacing: 4) {
                            Button(action: {
                                pageOffset = max(0, pageOffset - pageSize)
                                reloadVisiblePage()
                            }) {
                                Image(systemName: "chevron.left").font(.caption2.bold())
                            }
                            .disabled(pageOffset == 0)

                            Text("\(pageOffset / pageSize + 1)/\(max(1, (hitCount + pageSize - 1) / pageSize))")
                                .font(.caption2.monospacedDigit())
                                .foregroundColor(.secondary)

                            Button(action: {
                                if pageOffset + pageSize < hitCount {
                                    pageOffset += pageSize
                                    reloadVisiblePage()
                                }
                            }) {
                                Image(systemName: "chevron.right").font(.caption2.bold())
                            }
                            .disabled(pageOffset + pageSize >= hitCount)
                        }
                    }
                }
            }

            Divider()

            // Results List
            if hits.isEmpty {
                VStack(spacing: 8) {
                    Spacer()
                    Image(systemName: "magnifyingglass.circle")
                        .font(.system(size: 34))
                        .foregroundColor(.secondary.opacity(0.6))
                    Text(hitCount == 0
                         ? "Enter your in-game value (e.g. coins, HP, gems) and tap First Scan.\nChange the value in-game, enter the new value, and tap Refine!"
                         : "No results on this page.")
                        .font(.caption)
                        .foregroundColor(.secondary)
                        .multilineTextAlignment(.center)
                        .padding(.horizontal, 20)
                    Spacer()
                }
            } else {
                List {
                    ForEach(hits) { item in
                        ScanHitRowView(
                            item: item,
                            isSelected: selectedAddresses.contains(item.address),
                            onToggleSelect: {
                                if selectedAddresses.contains(item.address) {
                                    selectedAddresses.remove(item.address)
                                } else {
                                    selectedAddresses.insert(item.address)
                                }
                            },
                            onTapEdit: {
                                openEditor(for: item)
                            },
                            onToggleFreeze: {
                                let newFreeze = !item.frozen
                                let ok = MemForgeBridge.shared.setFreeze(
                                    addressHex: item.address,
                                    value: item.liveValue == "<unreadable>" ? "" : item.liveValue,
                                    type: item.type,
                                    mode: item.freezeMode,
                                    label: item.label,
                                    enabled: newFreeze
                                )
                                if ok {
                                    MemForgeOverlayState.shared.showToast(
                                        newFreeze ? "Frozen \(item.liveValue) @ \(item.address)" : "Unfroze \(item.address)"
                                    )
                                    onFreezeChanged()
                                    reloadVisiblePage()
                                }
                            },
                            onToggleFavorite: {
                                if item.favorite {
                                    _ = MemForgeBridge.shared.removeFavorite(addressHex: item.address)
                                    MemForgeOverlayState.shared.showToast("Removed from Saved")
                                } else {
                                    _ = MemForgeBridge.shared.addFavorite(
                                        addressHex: item.address,
                                        label: item.label,
                                        type: item.type,
                                        value: item.liveValue == "<unreadable>" ? item.scanValue : item.liveValue,
                                        freeze: item.frozen,
                                        freezeMode: item.freezeMode
                                    )
                                    MemForgeOverlayState.shared.showToast("Saved to Favorites ⭐")
                                }
                                reloadVisiblePage()
                            }
                        )
                        .listRowInsets(EdgeInsets(top: 5, leading: 6, bottom: 5, trailing: 6))
                        .listRowBackground(Color.clear)
                    }
                }
                .listStyle(.plain)
            }
        }
        .padding(10)
        .onAppear {
            let c = MemForgeBridge.shared.scanResultCount()
            hitCount = c
            if c > 0 {
                scanType = MemForgeBridge.shared.activeScanType()
                reloadVisiblePage()
            }
        }
        .onReceive(liveTimer) { _ in
            if liveAutoRefresh && !hits.isEmpty && editingTarget == nil && !showBatchEditSheet {
                reloadVisiblePage()
            }
        }
        .sheet(item: $editingTarget) { target in
            AddressEditorSheet(
                target: target,
                onCompleted: {
                    onFreezeChanged()
                    reloadVisiblePage()
                }
            )
        }
        .sheet(isPresented: $showBatchEditSheet) {
            BatchEditSheet(
                items: targetItemsForBatch,
                defaultType: scanType == "auto" ? (hits.first?.type ?? "int32") : scanType,
                onCompleted: {
                    onFreezeChanged()
                    reloadVisiblePage()
                }
            )
        }
    }

    // MARK: Scanner Helpers

    private var inputPlaceholder: String {
        if scanType == "aob" || (!hasActiveScan && firstMode == "pattern") {
            return "AOB e.g. 1F 20 ?? D6"
        }
        if hasActiveScan && (refineMode == "increased_by" || refineMode == "decreased_by") {
            return "Delta (Δ)"
        }
        if !hasActiveScan && firstMode == "range" {
            return "Min"
        }
        return "Value (e.g. 500)"
    }

    private var shortModeLabel: String {
        let m = hasActiveScan ? refineMode : firstMode
        switch m {
        case "exact":        return "="
        case "unknown":      return "?"
        case "fuzzy":        return "≈"
        case "range":        return "a..b"
        case "pattern":      return "AOB"
        case "changed":      return "!="
        case "unchanged":    return "=="
        case "greater":      return ">"
        case "less":         return "<"
        case "increased_by": return "+Δ"
        case "decreased_by": return "-Δ"
        default:             return "="
        }
    }

    private func shortTypeLabel(_ t: String) -> String {
        switch t {
        case "auto":   return "Auto"
        case "int32":  return "i32"
        case "float":  return "f32"
        case "double": return "f64"
        case "int64":  return "i64"
        case "int16":  return "i16"
        case "int8":   return "i8"
        case "uint32": return "u32"
        case "utf8":   return "UTF8"
        case "aob":    return "AOB"
        default:       return t
        }
    }

    private var allOnPageSelected: Bool {
        !hits.isEmpty && hits.allSatisfy { selectedAddresses.contains($0.address) }
    }

    private var targetItemsForBatch: [ScanHitItem] {
        if selectedAddresses.isEmpty { return hits }
        return hits.filter { selectedAddresses.contains($0.address) }
    }

    private func toggleSelectAllOnPage() {
        if allOnPageSelected {
            for h in hits { selectedAddresses.remove(h.address) }
        } else {
            for h in hits { selectedAddresses.insert(h.address) }
        }
    }

    private func performResetScan() {
        MemForgeBridge.shared.resetScan()
        hitCount = 0
        pageOffset = 0
        hits = []
        selectedAddresses.removeAll()
        statusMessage = "New scan ready"
    }

    private func performFirstScan() {
        UIApplication.shared.sendAction(#selector(UIResponder.resignFirstResponder), to: nil, from: nil, for: nil)
        pageOffset = 0
        selectedAddresses.removeAll()
        let count = MemForgeBridge.shared.firstScanValue(
            valueText,
            maxValue: maxValueText,
            type: scanType,
            mode: firstMode
        )
        if count < 0 {
            statusMessage = "Invalid value for \(shortTypeLabel(scanType))"
            MemForgeOverlayState.shared.showToast(statusMessage)
            return
        }
        hitCount = count
        statusMessage = "Found \(count) hits"
        reloadVisiblePage()
    }

    private func performRefineScan() {
        UIApplication.shared.sendAction(#selector(UIResponder.resignFirstResponder), to: nil, from: nil, for: nil)
        pageOffset = 0
        selectedAddresses.removeAll()
        let count = MemForgeBridge.shared.nextScanValue(
            valueText,
            type: scanType,
            mode: refineMode
        )
        if count < 0 {
            statusMessage = "Enter a valid \(shortModeLabel) value"
            MemForgeOverlayState.shared.showToast(statusMessage)
            return
        }
        hitCount = count
        scanType = MemForgeBridge.shared.activeScanType()
        statusMessage = "Refined to \(count) hits"
        reloadVisiblePage()
    }

    private func reloadVisiblePage() {
        hitCount = MemForgeBridge.shared.scanResultCount()
        if hitCount == 0 {
            hits = []
            return
        }
        if pageOffset >= hitCount {
            pageOffset = max(0, ((hitCount - 1) / pageSize) * pageSize)
        }
        let raw = MemForgeBridge.shared.scanResultsOffset(pageOffset, limit: pageSize)
        hits = raw.map { ScanHitItem(dict: $0) }
    }

    private func openEditor(for item: ScanHitItem) {
        editingTarget = EditorTarget(
            address: item.address,
            moduleOffset: item.moduleOffset,
            initialType: item.type == "pattern" ? "int32" : item.type,
            initialValue: (item.liveValue == "<unreadable>" || item.liveValue.isEmpty) ? item.scanValue : item.liveValue,
            initialFrozen: item.frozen,
            initialFreezeMode: item.freezeMode,
            initialFavorite: item.favorite,
            initialLabel: item.label
        )
    }
}

// MARK: - Scan Hit Row

private struct ScanHitRowView: View {
    let item: ScanHitItem
    let isSelected: Bool
    let onToggleSelect: () -> Void
    let onTapEdit: () -> Void
    let onToggleFreeze: () -> Void
    let onToggleFavorite: () -> Void

    var body: some View {
        HStack(spacing: 8) {
            Button(action: onToggleSelect) {
                Image(systemName: isSelected ? "checkmark.circle.fill" : "circle")
                    .foregroundColor(isSelected ? .blue : .secondary.opacity(0.6))
                    .font(.system(size: 16))
            }
            .buttonStyle(.plain)

            // Tapping the main info area opens the full value editor dialog
            Button(action: onTapEdit) {
                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: 6) {
                        Text(item.liveValue.isEmpty ? item.hex : item.liveValue)
                            .font(.system(size: 15, weight: .bold, design: .monospaced))
                            .foregroundColor(valueChanged ? .orange : .primary)
                            .lineLimit(1)

                        if valueChanged && !item.scanValue.isEmpty {
                            Text("(was \(item.scanValue))")
                                .font(.caption2.monospaced())
                                .foregroundColor(.secondary)
                                .lineLimit(1)
                        }

                        Text(item.type)
                            .font(.system(size: 10, weight: .semibold, design: .monospaced))
                            .padding(.horizontal, 5)
                            .padding(.vertical, 1)
                            .background(Color.blue.opacity(0.16))
                            .foregroundColor(.blue)
                            .clipShape(Capsule())

                        if item.frozen {
                            Text("❄️\(item.freezeMode)")
                                .font(.system(size: 10, weight: .bold))
                                .padding(.horizontal, 5)
                                .padding(.vertical, 1)
                                .background(Color.cyan.opacity(0.22))
                                .foregroundColor(.cyan)
                                .clipShape(Capsule())
                        }
                    }

                    HStack(spacing: 6) {
                        if !item.label.isEmpty {
                            Text(item.label)
                                .font(.caption2.bold())
                                .foregroundColor(.yellow)
                        }
                        Text(item.moduleOffset.isEmpty ? item.address : "\(item.address) · \(item.moduleOffset)")
                            .font(.system(size: 10, design: .monospaced))
                            .foregroundColor(.secondary)
                            .lineLimit(1)
                    }

                    if !item.hex.isEmpty {
                        Text("HEX: \(item.hex)")
                            .font(.system(size: 9, design: .monospaced))
                            .foregroundColor(.secondary.opacity(0.75))
                            .lineLimit(1)
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)

            // Quick 1-tap actions: Freeze, Star, Edit
            HStack(spacing: 6) {
                Button(action: onToggleFreeze) {
                    Image(systemName: "snowflake")
                        .font(.system(size: 13, weight: .bold))
                        .frame(width: 28, height: 28)
                        .background(item.frozen ? Color.cyan : Color.secondary.opacity(0.14))
                        .foregroundColor(item.frozen ? .black : .cyan)
                        .clipShape(Circle())
                }
                .buttonStyle(.plain)

                Button(action: onToggleFavorite) {
                    Image(systemName: item.favorite ? "star.fill" : "star")
                        .font(.system(size: 13, weight: .bold))
                        .frame(width: 28, height: 28)
                        .background(item.favorite ? Color.yellow.opacity(0.25) : Color.secondary.opacity(0.14))
                        .foregroundColor(item.favorite ? .yellow : .secondary)
                        .clipShape(Circle())
                }
                .buttonStyle(.plain)

                Button(action: onTapEdit) {
                    Image(systemName: "pencil")
                        .font(.system(size: 13, weight: .bold))
                        .frame(width: 28, height: 28)
                        .background(Color.blue.opacity(0.18))
                        .foregroundColor(.blue)
                        .clipShape(Circle())
                }
                .buttonStyle(.plain)
            }
        }
    }

    private var valueChanged: Bool {
        !item.scanValue.isEmpty && item.liveValue != item.scanValue && item.liveValue != "<unreadable>"
    }
}

// MARK: - Single Address Editor Sheet (Edit Value + Freeze Mode + Favorite Name)

private let kEditableTypes: [(label: String, tag: String)] = [
    ("int32 (Dword)", "int32"),
    ("float (f32)", "float"),
    ("double (f64)", "double"),
    ("int64 (Qword)", "int64"),
    ("int16 (Word)", "int16"),
    ("int8 (Byte)", "int8"),
    ("uint32", "uint32"),
    ("UTF-8 Text", "utf8")
]

struct AddressEditorSheet: View {
    let target: EditorTarget
    var onCompleted: () -> Void

    @Environment(\.presentationMode) private var presentationMode

    @State private var valueString: String = ""
    @State private var selectedType: String = "int32"
    @State private var freezeEnabled: Bool = false
    @State private var freezeMode: String = "="
    @State private var saveAsFavorite: Bool = false
    @State private var favoriteLabel: String = ""
    @State private var livePreview: String = ""
    @State private var errorText: String = ""

    var body: some View {
        NavigationView {
            Form {
                Section(header: Text("Address Info")) {
                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(target.address)
                                .font(.system(.subheadline, design: .monospaced).bold())
                            if !target.moduleOffset.isEmpty {
                                Text(target.moduleOffset)
                                    .font(.system(.caption2, design: .monospaced))
                                    .foregroundColor(.secondary)
                            }
                        }
                        Spacer()
                        Button("Copy") {
                            UIPasteboard.general.string = target.address
                            MemForgeOverlayState.shared.showToast("Copied \(target.address)")
                        }
                        .font(.caption.bold())

                        Button("Hex") {
                            presentationMode.wrappedValue.dismiss()
                            MemForgeOverlayState.shared.inspectInHex(target.address)
                        }
                        .font(.caption.bold())
                    }

                    HStack {
                        Text("Current Live Value")
                            .font(.caption)
                            .foregroundColor(.secondary)
                        Spacer()
                        Text(livePreview)
                            .font(.system(.subheadline, design: .monospaced).bold())
                        Button(action: refreshLivePreview) {
                            Image(systemName: "arrow.clockwise").font(.caption)
                        }
                    }
                }

                Section(header: Text("New Value & Type")) {
                    TextField("Enter new value", text: $valueString)
                        .font(.system(.title3, design: .monospaced).bold())
                        .keyboardType(selectedType == "utf8" ? .default : .numbersAndPunctuation)
                        .autocapitalization(.none)
                        .disableAutocorrection(true)

                    // Quick math & preset buttons
                    ScrollView(.horizontal, showsIndicators: false) {
                        HStack(spacing: 6) {
                            ForEach(["0", "100", "9999", "999999"], id: \.self) { preset in
                                Button(preset) { valueString = preset }
                                    .buttonStyle(.bordered)
                                    .font(.caption.monospaced())
                            }
                            Button("+100")  { applyMath { $0 + 100 } }.buttonStyle(.bordered).font(.caption)
                            Button("+1000") { applyMath { $0 + 1000 } }.buttonStyle(.bordered).font(.caption)
                            Button("×2")    { applyMath { $0 * 2 } }.buttonStyle(.bordered).font(.caption)
                            Button("×10")   { applyMath { $0 * 10 } }.buttonStyle(.bordered).font(.caption)
                        }
                    }

                    Picker("Value Type", selection: $selectedType) {
                        ForEach(kEditableTypes, id: \.tag) { t in
                            Text(t.label).tag(t.tag)
                        }
                    }
                    .onChange(of: selectedType) { _ in
                        refreshLivePreview()
                    }
                }

                Section(header: Text("Freeze (Lock Value)")) {
                    Toggle("Freeze Value ❄️", isOn: $freezeEnabled)
                    if freezeEnabled {
                        Picker("Freeze Condition", selection: $freezeMode) {
                            Text("= Lock Exact").tag("=")
                            Text(">= Min Floor").tag(">=")
                            Text("<= Max Cap").tag("<=")
                        }
                        .pickerStyle(.segmented)
                    }
                }

                Section(header: Text("Favorites / Saved List")) {
                    Toggle("Save to Favorites ⭐", isOn: $saveAsFavorite)
                    if saveAsFavorite {
                        TextField("Label (e.g. Coins, Player HP, Gems)", text: $favoriteLabel)
                            .autocapitalization(.words)
                    }
                }

                if !errorText.isEmpty {
                    Section {
                        Text(errorText)
                            .font(.caption)
                            .foregroundColor(.red)
                    }
                }
            }
            .navigationTitle("Edit Memory")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") {
                        presentationMode.wrappedValue.dismiss()
                    }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Apply") {
                        applyChanges()
                    }
                }
            }
        }
        .navigationViewStyle(.stack)
        .onAppear {
            valueString    = target.initialValue
            selectedType   = target.initialType
            freezeEnabled  = target.initialFrozen
            freezeMode     = target.initialFreezeMode.isEmpty ? "=" : target.initialFreezeMode
            saveAsFavorite = target.initialFavorite
            favoriteLabel  = target.initialLabel
            refreshLivePreview()
        }
    }

    private func refreshLivePreview() {
        livePreview = MemForgeBridge.shared.readLiveValue(atAddressHex: target.address, type: selectedType)
    }

    private func applyMath(_ op: (Double) -> Double) {
        let normalized = valueString.replacingOccurrences(of: ",", with: ".")
        guard let cur = Double(normalized) else { return }
        let res = op(cur)
        if selectedType == "float" || selectedType == "double" {
            valueString = String(format: "%g", res)
        } else {
            valueString = String(Int64(res))
        }
    }

    private func applyChanges() {
        errorText = ""
        do {
            try MemForgeBridge.shared.writeValue(valueString, type: selectedType, atAddressHex: target.address)
        } catch {
            errorText = error.localizedDescription
            return
        }

        _ = MemForgeBridge.shared.setFreeze(
            addressHex: target.address,
            value: valueString,
            type: selectedType,
            mode: freezeMode,
            label: favoriteLabel,
            enabled: freezeEnabled
        )

        if saveAsFavorite {
            _ = MemForgeBridge.shared.addFavorite(
                addressHex: target.address,
                label: favoriteLabel,
                type: selectedType,
                value: valueString,
                freeze: freezeEnabled,
                freezeMode: freezeMode
            )
        } else if target.initialFavorite && !saveAsFavorite {
            _ = MemForgeBridge.shared.removeFavorite(addressHex: target.address)
        }

        MemForgeOverlayState.shared.showToast("Updated \(target.address) → \(valueString)")
        onCompleted()
        presentationMode.wrappedValue.dismiss()
    }
}

// MARK: - Batch Edit Sheet (Edit / Freeze / Save Multiple Scan Hits)

struct BatchEditSheet: View {
    let items: [ScanHitItem]
    let defaultType: String
    var onCompleted: () -> Void

    @Environment(\.presentationMode) private var presentationMode

    @State private var valueString = ""
    @State private var selectedType = "int32"
    @State private var freezeAll = false
    @State private var freezeMode = "="
    @State private var saveAllToFavorites = false
    @State private var labelPrefix = "Batch"
    @State private var errorText = ""

    var body: some View {
        NavigationView {
            Form {
                Section(header: Text("Batch Target (\(items.count) Addresses)")) {
                    TextField("New Value for all \(items.count) addresses", text: $valueString)
                        .font(.system(.title3, design: .monospaced).bold())
                        .keyboardType(selectedType == "utf8" ? .default : .numbersAndPunctuation)

                    HStack(spacing: 6) {
                        ForEach(["0", "100", "9999", "999999"], id: \.self) { preset in
                            Button(preset) { valueString = preset }
                                .buttonStyle(.bordered)
                                .font(.caption.monospaced())
                        }
                    }

                    Picker("Write Type", selection: $selectedType) {
                        ForEach(kEditableTypes, id: \.tag) { t in
                            Text(t.label).tag(t.tag)
                        }
                    }
                }

                Section(header: Text("Batch Freeze & Save")) {
                    Toggle("Freeze All \(items.count) Addresses ❄️", isOn: $freezeAll)
                    if freezeAll {
                        Picker("Condition", selection: $freezeMode) {
                            Text("= Exact").tag("=")
                            Text(">= Min").tag(">=")
                            Text("<= Max").tag("<=")
                        }
                        .pickerStyle(.segmented)
                    }

                    Toggle("Save All to Favorites ⭐", isOn: $saveAllToFavorites)
                    if saveAllToFavorites {
                        TextField("Label Prefix", text: $labelPrefix)
                    }
                }

                if !errorText.isEmpty {
                    Section {
                        Text(errorText).font(.caption).foregroundColor(.red)
                    }
                }
            }
            .navigationTitle("Batch Edit (\(items.count))")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { presentationMode.wrappedValue.dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Write All") { applyBatch() }
                }
            }
        }
        .navigationViewStyle(.stack)
        .onAppear {
            selectedType = defaultType
            if let first = items.first, first.liveValue != "<unreadable>" {
                valueString = first.liveValue
            }
        }
    }

    private func applyBatch() {
        let addrs = items.map { $0.address }
        let written = MemForgeBridge.shared.batchWriteAddresses(addrs, value: valueString, type: selectedType)
        if written < 0 {
            errorText = "Invalid value '\(valueString)' for type \(selectedType)"
            return
        }

        if freezeAll || saveAllToFavorites {
            for (idx, it) in items.enumerated() {
                let lbl = "\(labelPrefix) #\(idx + 1)"
                if freezeAll {
                    _ = MemForgeBridge.shared.setFreeze(
                        addressHex: it.address,
                        value: valueString,
                        type: selectedType,
                        mode: freezeMode,
                        label: lbl,
                        enabled: true
                    )
                }
                if saveAllToFavorites {
                    _ = MemForgeBridge.shared.addFavorite(
                        addressHex: it.address,
                        label: lbl,
                        type: selectedType,
                        value: valueString,
                        freeze: freezeAll,
                        freezeMode: freezeMode
                    )
                }
            }
        }

        MemForgeOverlayState.shared.showToast("Updated \(written)/\(addrs.count) addresses")
        onCompleted()
        presentationMode.wrappedValue.dismiss()
    }
}

// MARK: - Tab 1: Saved Favorites & Active Freezes

struct SavedFavoritesTabView: View {
    var onFreezeChanged: () -> Void = {}

    @State private var favorites: [FavoriteItem] = []
    @State private var editingTarget: EditorTarget?
    @State private var showAddManualSheet = false

    private let refreshTimer = Timer.publish(every: 1.0, on: .main, in: .common).autoconnect()

    var body: some View {
        VStack(spacing: 8) {
            HStack(spacing: 6) {
                Button(action: { showAddManualSheet = true }) {
                    Label("Add Address", systemImage: "plus.circle.fill")
                        .font(.caption.bold())
                }
                .buttonStyle(.borderedProminent)

                Button(action: {
                    MemForgeBridge.shared.unfreezeAll()
                    onFreezeChanged()
                    reloadFavorites()
                    MemForgeOverlayState.shared.showToast("Unfroze all addresses")
                }) {
                    Label("Unfreeze All", systemImage: "snowflake.slash")
                        .font(.caption.bold())
                }
                .buttonStyle(.bordered)

                Spacer()

                Button(action: reloadFavorites) {
                    Image(systemName: "arrow.clockwise").font(.caption.bold())
                }
                .buttonStyle(.bordered)

                if !favorites.isEmpty {
                    Button(action: {
                        MemForgeBridge.shared.unfreezeAll()
                        MemForgeBridge.shared.clearFavorites()
                        onFreezeChanged()
                        reloadFavorites()
                    }) {
                        Image(systemName: "trash").font(.caption.bold()).foregroundColor(.red)
                    }
                    .buttonStyle(.bordered)
                }
            }

            Divider()

            if favorites.isEmpty {
                VStack(spacing: 8) {
                    Spacer()
                    Image(systemName: "star.circle")
                        .font(.system(size: 34))
                        .foregroundColor(.secondary.opacity(0.6))
                    Text("No saved or frozen addresses yet.\nTap ⭐ or ❄️ on any Scan result, or tap 'Add Address' above.")
                        .font(.caption)
                        .foregroundColor(.secondary)
                        .multilineTextAlignment(.center)
                        .padding(.horizontal, 20)
                    Spacer()
                }
            } else {
                List {
                    ForEach(favorites) { fav in
                        HStack(spacing: 8) {
                            Button(action: { openEditor(fav) }) {
                                VStack(alignment: .leading, spacing: 3) {
                                    HStack(spacing: 6) {
                                        Text(fav.label.isEmpty ? fav.address : fav.label)
                                            .font(.subheadline.bold())
                                            .lineLimit(1)
                                        Text(fav.type)
                                            .font(.system(size: 10, weight: .semibold, design: .monospaced))
                                            .padding(.horizontal, 5)
                                            .padding(.vertical, 1)
                                            .background(Color.blue.opacity(0.16))
                                            .foregroundColor(.blue)
                                            .clipShape(Capsule())
                                    }

                                    HStack(spacing: 6) {
                                        Text("Live: \(fav.liveValue)")
                                            .font(.system(size: 13, weight: .bold, design: .monospaced))
                                            .foregroundColor(fav.frozen ? .cyan : .primary)
                                        if fav.frozen {
                                            Text("(\(fav.freezeMode) \(fav.savedValue))")
                                                .font(.caption2.monospaced())
                                                .foregroundColor(.cyan)
                                        }
                                    }

                                    Text(fav.moduleOffset.isEmpty ? fav.address : "\(fav.address) · \(fav.moduleOffset)")
                                        .font(.system(size: 10, design: .monospaced))
                                        .foregroundColor(.secondary)
                                        .lineLimit(1)
                                }
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .contentShape(Rectangle())
                            }
                            .buttonStyle(.plain)

                            // Freeze toggle
                            Button(action: {
                                let nextFreeze = !fav.frozen
                                let val = fav.savedValue.isEmpty
                                    ? (fav.liveValue == "<unreadable>" ? "" : fav.liveValue)
                                    : fav.savedValue
                                _ = MemForgeBridge.shared.setFreeze(
                                    addressHex: fav.address,
                                    value: val,
                                    type: fav.type,
                                    mode: fav.freezeMode,
                                    label: fav.label,
                                    enabled: nextFreeze
                                )
                                onFreezeChanged()
                                reloadFavorites()
                            }) {
                                Image(systemName: "snowflake")
                                    .font(.system(size: 13, weight: .bold))
                                    .frame(width: 30, height: 30)
                                    .background(fav.frozen ? Color.cyan : Color.secondary.opacity(0.14))
                                    .foregroundColor(fav.frozen ? .black : .cyan)
                                    .clipShape(Circle())
                            }
                            .buttonStyle(.plain)

                            Button(action: { openEditor(fav) }) {
                                Image(systemName: "pencil")
                                    .font(.system(size: 13, weight: .bold))
                                    .frame(width: 30, height: 30)
                                    .background(Color.blue.opacity(0.18))
                                    .foregroundColor(.blue)
                                    .clipShape(Circle())
                            }
                            .buttonStyle(.plain)

                            Button(action: {
                                _ = MemForgeBridge.shared.removeFreeze(addressHex: fav.address)
                                _ = MemForgeBridge.shared.removeFavorite(addressHex: fav.address)
                                onFreezeChanged()
                                reloadFavorites()
                            }) {
                                Image(systemName: "trash")
                                    .font(.system(size: 12, weight: .bold))
                                    .frame(width: 28, height: 28)
                                    .background(Color.red.opacity(0.15))
                                    .foregroundColor(.red)
                                    .clipShape(Circle())
                            }
                            .buttonStyle(.plain)
                        }
                        .listRowInsets(EdgeInsets(top: 6, leading: 6, bottom: 6, trailing: 6))
                        .listRowBackground(Color.clear)
                    }
                }
                .listStyle(.plain)
            }
        }
        .padding(10)
        .onAppear { reloadFavorites() }
        .onReceive(refreshTimer) { _ in
            if editingTarget == nil && !showAddManualSheet {
                reloadFavorites()
            }
        }
        .sheet(item: $editingTarget) { target in
            AddressEditorSheet(target: target) {
                onFreezeChanged()
                reloadFavorites()
            }
        }
        .sheet(isPresented: $showAddManualSheet) {
            ManualAddFavoriteSheet {
                onFreezeChanged()
                reloadFavorites()
            }
        }
    }

    private func reloadFavorites() {
        let raw = MemForgeBridge.shared.listFavorites()
        favorites = raw.map { FavoriteItem(dict: $0) }
    }

    private func openEditor(_ fav: FavoriteItem) {
        editingTarget = EditorTarget(
            address: fav.address,
            moduleOffset: fav.moduleOffset,
            initialType: fav.type,
            initialValue: fav.liveValue == "<unreadable>" ? fav.savedValue : fav.liveValue,
            initialFrozen: fav.frozen,
            initialFreezeMode: fav.freezeMode,
            initialFavorite: fav.isSaved,
            initialLabel: fav.label
        )
    }
}

struct ManualAddFavoriteSheet: View {
    var onSaved: () -> Void
    @Environment(\.presentationMode) private var presentationMode

    @State private var addressHex = "0x"
    @State private var label = ""
    @State private var type = "int32"
    @State private var value = ""
    @State private var freeze = false
    @State private var freezeMode = "="
    @State private var errorMsg = ""

    var body: some View {
        NavigationView {
            Form {
                Section(header: Text("Address & Name")) {
                    TextField("0xAddress (e.g. 0x104A281C0)", text: $addressHex)
                        .font(.system(.body, design: .monospaced))
                        .autocapitalization(.none)
                        .disableAutocorrection(true)
                    TextField("Label (e.g. Coins, HP)", text: $label)
                    Picker("Value Type", selection: $type) {
                        ForEach(kEditableTypes, id: \.tag) { t in
                            Text(t.label).tag(t.tag)
                        }
                    }
                }

                Section(header: Text("Optional Write & Freeze")) {
                    TextField("Leave blank to keep current memory value", text: $value)
                        .font(.system(.body, design: .monospaced))
                        .keyboardType(.numbersAndPunctuation)
                    Toggle("Freeze Immediately ❄️", isOn: $freeze)
                    if freeze {
                        Picker("Condition", selection: $freezeMode) {
                            Text("= Exact").tag("=")
                            Text(">= Min").tag(">=")
                            Text("<= Max").tag("<=")
                        }
                        .pickerStyle(.segmented)
                    }
                }

                if !errorMsg.isEmpty {
                    Section {
                        Text(errorMsg).font(.caption).foregroundColor(.red)
                    }
                }
            }
            .navigationTitle("Add Address")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { presentationMode.wrappedValue.dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Save") {
                        if !value.isEmpty {
                            do {
                                try MemForgeBridge.shared.writeValue(value, type: type, atAddressHex: addressHex)
                            } catch {
                                errorMsg = error.localizedDescription
                                return
                            }
                        }
                        let ok = MemForgeBridge.shared.addFavorite(
                            addressHex: addressHex,
                            label: label,
                            type: type,
                            value: value,
                            freeze: freeze,
                            freezeMode: freezeMode
                        )
                        if !ok {
                            errorMsg = "Invalid hex address"
                            return
                        }
                        onSaved()
                        presentationMode.wrappedValue.dismiss()
                    }
                }
            }
        }
        .navigationViewStyle(.stack)
    }
}

// MARK: - Tab 2: Hex Inspector

struct HexTabView: View {
    @ObservedObject private var state = MemForgeOverlayState.shared
    @State private var byteLength: Int = 256
    @State private var dump = ""

    var body: some View {
        VStack(spacing: 8) {
            HStack(spacing: 6) {
                TextField("0xAddress", text: $state.hexInspectAddress)
                    .textFieldStyle(.roundedBorder)
                    .font(.system(.caption, design: .monospaced))
                    .autocapitalization(.none)
                    .disableAutocorrection(true)

                Picker("Bytes", selection: $byteLength) {
                    Text("64B").tag(64)
                    Text("256B").tag(256)
                    Text("512B").tag(512)
                    Text("1KB").tag(1024)
                }
                .pickerStyle(.menu)

                Button("Read") {
                    readDump()
                }
                .buttonStyle(.borderedProminent)
            }

            HStack(spacing: 8) {
                Button("-0x100") { stepAddress(-0x100) }.buttonStyle(.bordered).font(.caption2.monospaced())
                Button("+0x100") { stepAddress(0x100) }.buttonStyle(.bordered).font(.caption2.monospaced())
                Spacer()
                if !dump.isEmpty {
                    Button("Copy Dump") {
                        UIPasteboard.general.string = dump
                        state.showToast("Hex dump copied")
                    }
                    .buttonStyle(.bordered)
                    .font(.caption2)
                }
            }

            ScrollView([.vertical, .horizontal]) {
                Text(dump.isEmpty ? "Enter an address (or tap 'Hex' inside Edit Memory) and tap Read." : dump)
                    .font(.system(size: 11, design: .monospaced))
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(6)
            }
            .background(Color.secondary.opacity(0.08))
            .clipShape(RoundedRectangle(cornerRadius: 8))
        }
        .padding(10)
        .onAppear {
            if state.hexInspectAddress != "0x100000000" {
                readDump()
            }
        }
    }

    private func readDump() {
        dump = MemForgeBridge.shared.readHexDump(atAddressHex: state.hexInspectAddress, length: byteLength)
    }

    private func stepAddress(_ delta: Int64) {
        let cleaned = state.hexInspectAddress.trimmingCharacters(in: .whitespacesAndNewlines)
            .replacingOccurrences(of: "0x", with: "")
            .replacingOccurrences(of: "0X", with: "")
        guard let base = UInt64(cleaned, radix: 16) else { return }
        let next = delta >= 0 ? base &+ UInt64(delta) : (base > UInt64(-delta) ? base &- UInt64(-delta) : 0)
        state.hexInspectAddress = String(format: "0x%llX", next)
        readDump()
    }
}

// MARK: - Tab 3: Mod Menu & Crash-Free Speed Changer

struct ModMenuTabView: View {
    @State private var entries: [[String: Any]] = []
    @State private var speed: Double = 1.0
    @State private var sliderDrafts: [String: Double] = [:]

    private let speedPresets: [Double] = [0.5, 1.0, 1.5, 2.0, 3.0, 5.0, 10.0]

    var body: some View {
        VStack(spacing: 10) {
            // Speed Changer Card
            VStack(alignment: .leading, spacing: 6) {
                HStack {
                    Image(systemName: "speedometer")
                        .foregroundColor(.blue)
                    Text(String(format: "Game Speed: %.2fx", speed))
                        .font(.subheadline.bold().monospacedDigit())
                    Spacer()
                    if abs(speed - 1.0) > 0.01 {
                        Button("Reset 1x") {
                            applySpeed(1.0)
                        }
                        .font(.caption.bold())
                        .buttonStyle(.bordered)
                    }
                }

                Slider(value: $speed, in: 0.25...10.0, step: 0.25) { editing in
                    if !editing {
                        applySpeed(speed)
                    }
                }

                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 6) {
                        ForEach(speedPresets, id: \.self) { preset in
                            let selected = abs(speed - preset) < 0.05
                            Button(action: { applySpeed(preset) }) {
                                Text(preset == floor(preset) ? String(format: "%.0fx", preset) : String(format: "%.1fx", preset))
                                    .font(.caption.bold())
                                    .padding(.horizontal, 10)
                                    .padding(.vertical, 5)
                                    .background(selected ? Color.blue : Color.secondary.opacity(0.15))
                                    .foregroundColor(selected ? .white : .primary)
                                    .clipShape(Capsule())
                            }
                            .buttonStyle(.plain)
                        }
                    }
                }
            }
            .padding(10)
            .background(Color.secondary.opacity(0.1))
            .clipShape(RoundedRectangle(cornerRadius: 12))

            // Declarative Mod-Menu Entries
            if entries.isEmpty {
                VStack(spacing: 6) {
                    Spacer()
                    Text("No custom mod-menu entries loaded yet.")
                        .font(.caption)
                        .foregroundColor(.secondary)
                    Text("Import a JSON CheatTable or add entries via MCP / Lua.")
                        .font(.caption2)
                        .foregroundColor(.secondary)
                    Spacer()
                }
            } else {
                List(entries.indices, id: \.self) { idx in
                    let e = entries[idx]
                    let id = e["id"] as? String ?? ""
                    let label = e["label"] as? String ?? id
                    let kind = e["kind"] as? String ?? "toggle_patch"
                    let on = (e["enabled"] as? NSNumber)?.boolValue ?? (e["enabled"] as? Bool ?? false)

                    if kind == "slider" {
                        let sMin = (e["sliderMin"] as? NSNumber)?.doubleValue ?? 0.0
                        let sMax = (e["sliderMax"] as? NSNumber)?.doubleValue ?? 100.0
                        let sCur = sliderDrafts[id] ?? ((e["sliderVal"] as? NSNumber)?.doubleValue ?? sMin)
                        VStack(alignment: .leading, spacing: 4) {
                            HStack {
                                Text(label).font(.caption.bold())
                                Spacer()
                                Text(String(format: "%.2f", sCur)).font(.caption.monospacedDigit())
                            }
                            Slider(
                                value: Binding(
                                    get: { sliderDrafts[id] ?? sCur },
                                    set: { sliderDrafts[id] = $0 }
                                ),
                                in: sMin...max(sMin + 0.01, sMax)
                            ) { editing in
                                if !editing, let finalVal = sliderDrafts[id] {
                                    _ = MemForgeBridge.shared.setMenuSliderValue(finalVal, forEntry: id)
                                    entries = MemForgeBridge.shared.listMenuEntries()
                                }
                            }
                        }
                    } else if kind == "lua_button" {
                        HStack {
                            Text(label).font(.subheadline)
                            Spacer()
                            Button("Run") {
                                _ = MemForgeBridge.shared.triggerMenuButton(id)
                                MemForgeOverlayState.shared.showToast("Executed \(label)")
                            }
                            .buttonStyle(.borderedProminent)
                            .font(.caption.bold())
                        }
                    } else {
                        Toggle(label, isOn: Binding(
                            get: { on },
                            set: { newVal in
                                _ = MemForgeBridge.shared.toggleMenuEntry(id, enabled: newVal)
                                entries = MemForgeBridge.shared.listMenuEntries()
                            }
                        ))
                    }
                }
                .listStyle(.plain)
            }

            HStack {
                Button("Refresh Menu") {
                    entries = MemForgeBridge.shared.listMenuEntries()
                }
                .buttonStyle(.bordered)
                .font(.caption)

                Button("Copy JSON") {
                    UIPasteboard.general.string = MemForgeBridge.shared.exportModMenuJSON()
                    MemForgeOverlayState.shared.showToast("Copied Mod-Menu JSON")
                }
                .buttonStyle(.bordered)
                .font(.caption)

                Button("Paste JSON") {
                    if let str = UIPasteboard.general.string, MemForgeBridge.shared.importModMenuJSON(str) {
                        entries = MemForgeBridge.shared.listMenuEntries()
                        MemForgeOverlayState.shared.showToast("Imported Mod-Menu JSON")
                    } else {
                        MemForgeOverlayState.shared.showToast("Clipboard does not contain valid Mod-Menu JSON")
                    }
                }
                .buttonStyle(.bordered)
                .font(.caption)
            }
        }
        .padding(10)
        .onAppear {
            speed = MemForgeBridge.shared.speedMultiplier()
            entries = MemForgeBridge.shared.listMenuEntries()
        }
    }

    private func applySpeed(_ target: Double) {
        speed = target
        MemForgeBridge.shared.setSpeedMultiplier(target)
        MemForgeOverlayState.shared.showToast(String(format: "Speed set to %.2fx", target))
    }
}

// MARK: - Tab 4: IL2CPP Browser

struct Il2CppTabView: View {
    @State private var query = ""
    @State private var dumpSummary = ""
    @State private var matches: [[String: Any]] = []

    var body: some View {
        VStack(spacing: 8) {
            if !MemForgeBridge.shared.isIl2CppAvailable() {
                VStack(spacing: 8) {
                    Spacer()
                    Image(systemName: "cube.transparent")
                        .font(.system(size: 32))
                        .foregroundColor(.secondary)
                    Text("Not a Unity/IL2CPP app (or IL2CPP still initializing).")
                        .font(.caption)
                        .foregroundColor(.secondary)
                    Spacer()
                }
            } else {
                HStack {
                    Button("Dump Runtime") {
                        let res = MemForgeBridge.shared.runIl2CppDump()
                        if let err = res["error"] as? String {
                            dumpSummary = "Error: \(err)"
                        } else {
                            dumpSummary = "\(res["classes"] ?? 0) classes, \(res["fields"] ?? 0) fields"
                        }
                    }
                    .buttonStyle(.borderedProminent)
                    .font(.caption.bold())

                    Text(dumpSummary)
                        .font(.caption2)
                        .foregroundColor(.secondary)
                        .lineLimit(2)
                }

                HStack {
                    TextField("Filter class / field / method", text: $query)
                        .textFieldStyle(.roundedBorder)
                        .font(.caption)
                        .autocapitalization(.none)
                        .disableAutocorrection(true)
                    Button("Search") {
                        matches = MemForgeBridge.shared.searchIl2CppDump(query)
                    }
                    .buttonStyle(.bordered)
                    .font(.caption.bold())
                }

                List(matches.indices, id: \.self) { idx in
                    let m = matches[idx]
                    let cls = m["class"] as? String ?? ""
                    let name = m["name"] as? String ?? ""
                    let kind = m["kind"] as? String ?? ""
                    let off = (m["offset"] as? NSNumber)?.uint64Value ?? 0
                    let offHex = String(format: "0x%llX", off)
                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("\(cls) :: \(name)").font(.caption.bold())
                            Text("\(kind)  offset: \(offHex)")
                                .font(.caption2.monospaced())
                                .foregroundColor(.secondary)
                        }
                        Spacer()
                        Button("Copy") {
                            UIPasteboard.general.string = offHex
                            MemForgeOverlayState.shared.showToast("Copied \(offHex)")
                        }
                        .font(.caption2)
                        .buttonStyle(.bordered)
                    }
                }
                .listStyle(.plain)
            }
        }
        .padding(10)
    }
}

// MARK: - Tab 5: Lua Scripting

struct LuaTabView: View {
    @State private var code = "log('Hello from MemForge Lua 5.4!')"
    @State private var runId = ""
    @State private var logs: [String] = []

    var body: some View {
        VStack(spacing: 8) {
            TextEditor(text: $code)
                .font(.system(.caption, design: .monospaced))
                .frame(height: 155)
                .overlay(RoundedRectangle(cornerRadius: 8).stroke(Color.gray.opacity(0.3)))

            HStack {
                Button("Run") {
                    runId = MemForgeBridge.shared.runLuaCode(code, name: "editor.lua")
                    DispatchQueue.main.asyncAfter(deadline: .now() + 0.25) {
                        logs = MemForgeBridge.shared.luaRunLogs(runId)
                    }
                }
                .buttonStyle(.borderedProminent)
                .font(.caption.bold())

                Button("Stop") {
                    MemForgeBridge.shared.stopLuaRun(runId)
                }
                .buttonStyle(.bordered)
                .font(.caption)

                Button("Save") {
                    if MemForgeBridge.shared.saveLuaScript("user_script.lua", code: code) {
                        MemForgeOverlayState.shared.showToast("Saved user_script.lua")
                    }
                }
                .buttonStyle(.bordered)
                .font(.caption)

                Button("Logs") {
                    logs = MemForgeBridge.shared.luaRunLogs(runId)
                }
                .buttonStyle(.bordered)
                .font(.caption)
            }

            ScrollView {
                VStack(alignment: .leading, spacing: 2) {
                    ForEach(logs.indices, id: \.self) { idx in
                        Text(logs[idx])
                            .font(.system(.caption2, design: .monospaced))
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }
        }
        .padding(10)
    }
}

// MARK: - Tab 6: MCP & Stealth Settings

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
            Section(header: Text("MCP Server")) {
                MemForgeInfoRow(title: "Status", value: MemForgeBridge.shared.isMcpRunning() ? "Running" : "Stopped")
                MemForgeInfoRow(title: "Endpoint", value: MemForgeBridge.shared.mcpEndpointURL())
                VStack(alignment: .leading, spacing: 3) {
                    Text("Bearer Token (tap to copy)").font(.caption).foregroundColor(.secondary)
                    Text(MemForgeBridge.shared.mcpAuthToken())
                        .font(.system(.caption2, design: .monospaced))
                        .onTapGesture {
                            UIPasteboard.general.string = MemForgeBridge.shared.mcpAuthToken()
                            MemForgeOverlayState.shared.showToast("Copied MCP Bearer Token")
                        }
                }
                Toggle("Allow LAN Connections", isOn: $allowLAN)
                    .onChange(of: allowLAN) { v in MemForgeBridge.shared.setAllowLAN(v) }
                Toggle("Confirm MCP Writes", isOn: $confirmWrites)
                    .onChange(of: confirmWrites) { v in MemForgeBridge.shared.setRequireWriteConfirmation(v) }
            }
            Section(header: Text("Memory Write Method")) {
                Picker("Strategy", selection: $writeMethod) {
                    Text("A: No Protect / Direct").tag("got")
                    Text("B: Mach vm_write").tag("rtld")
                    Text("C: Neutralize Detector").tag("patch_detector")
                    Text("D: Restore-after-Write").tag("restore")
                }
                .onChange(of: writeMethod) { v in MemForgeBridge.shared.setWriteMethod(v) }
            }
            Section(header: Text("Stealth Layer")) {
                Toggle("Enable All Stealth Hooks", isOn: $stealthAll)
                    .onChange(of: stealthAll) { v in MemForgeBridge.shared.setStealthEnabledAll(v) }
            }
        }
    }
}

// MARK: - Tab 7: Persistent Debug Logs

struct LogsTabView: View {
    @State private var lines: [String] = []
    @State private var fileReady: Bool = false
    @State private var filePath: String = ""
    @State private var fileBytes: Int = 0
    @State private var traceEnabled: Bool = true

    var body: some View {
        VStack(spacing: 8) {
            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 6) {
                    Circle()
                        .fill(fileReady ? Color.green : Color.red)
                        .frame(width: 8, height: 8)
                    Text(fileReady ? "Disk Log Active (\(formatBytes(fileBytes)))" : "Disk Sink Inactive")
                        .font(.caption.bold())
                    Spacer()
                    Toggle("Trace", isOn: $traceEnabled)
                        .labelsHidden()
                        .onChange(of: traceEnabled) { v in
                            MemForgeBridge.shared.setDebugTraceEnabled(v)
                            refreshLogs()
                        }
                    Text("Trace").font(.caption2).foregroundColor(.secondary)
                }

                if !filePath.isEmpty {
                    Text(filePath)
                        .font(.system(size: 9, design: .monospaced))
                        .foregroundColor(.secondary)
                        .lineLimit(2)
                        .onTapGesture {
                            UIPasteboard.general.string = filePath
                            MemForgeOverlayState.shared.showToast("Copied log file path")
                        }
                }
            }
            .padding(8)
            .background(Color.secondary.opacity(0.1))
            .clipShape(RoundedRectangle(cornerRadius: 10))

            HStack(spacing: 6) {
                Button("Refresh") { refreshLogs() }
                    .buttonStyle(.borderedProminent)
                    .font(.caption.bold())

                Button("Copy") {
                    UIPasteboard.general.string = MemForgeBridge.shared.fullDebugLogText()
                    MemForgeOverlayState.shared.showToast("Copied debug log to clipboard")
                }
                .buttonStyle(.bordered)
                .font(.caption)

                Button("Share") { shareLogFile() }
                    .buttonStyle(.bordered)
                    .font(.caption)

                Spacer()

                Button("Clear") {
                    MemForgeBridge.shared.clearLogs()
                    refreshLogs()
                }
                .buttonStyle(.bordered)
                .tint(.red)
                .font(.caption)
            }

            ScrollView {
                LazyVStack(alignment: .leading, spacing: 3) {
                    ForEach(lines.indices, id: \.self) { idx in
                        Text(lines[idx])
                            .font(.system(size: 10, design: .monospaced))
                            .foregroundColor(colorForLogLine(lines[idx]))
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }
                }
                .padding(6)
            }
            .background(Color.black.opacity(0.22))
            .clipShape(RoundedRectangle(cornerRadius: 8))
        }
        .padding(10)
        .onAppear { refreshLogs() }
    }

    private func refreshLogs() {
        fileReady    = MemForgeBridge.shared.isDebugLogFileReady()
        filePath     = MemForgeBridge.shared.debugLogFilePath()
        fileBytes    = MemForgeBridge.shared.debugLogBytesWritten()
        traceEnabled = MemForgeBridge.shared.isDebugTraceEnabled()
        lines        = MemForgeBridge.shared.formattedLogs(250)
    }

    private func formatBytes(_ b: Int) -> String {
        if b < 1024 { return "\(b) B" }
        if b < 1024 * 1024 { return String(format: "%.1f KB", Double(b) / 1024.0) }
        return String(format: "%.2f MB", Double(b) / (1024.0 * 1024.0))
    }

    private func colorForLogLine(_ line: String) -> Color {
        if line.contains("[ERROR]") { return .red }
        if line.contains("[WARN]")  { return .orange }
        return .primary
    }

    private func shareLogFile() {
        let path = MemForgeBridge.shared.debugLogFilePath()
        var items: [Any] = []
        if !path.isEmpty && FileManager.default.fileExists(atPath: path) {
            items.append(URL(fileURLWithPath: path))
        } else {
            items.append(MemForgeBridge.shared.fullDebugLogText())
        }
        guard let presenter = gOverlayWindow?.rootViewController else { return }
        var top = presenter
        while let next = top.presentedViewController { top = next }
        let avc = UIActivityViewController(activityItems: items, applicationActivities: nil)
        if let pop = avc.popoverPresentationController {
            pop.sourceView = top.view
            pop.sourceRect = CGRect(x: top.view.bounds.midX, y: top.view.bounds.midY, width: 1, height: 1)
        }
        top.present(avc, animated: true)
    }
}
#endif
