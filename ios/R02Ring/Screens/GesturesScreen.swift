import SwiftUI
#if os(iOS)
import UIKit
#endif

/// Where the Gestures tab pushes to.
enum GesturesRoute: Hashable {
    case mappings, access
}

/// Gestures (redesign): the mappings panel with a live 3D hand, the access panel,
/// and the Health/Gesture switch at the bottom. Mappings and Access push.
struct GesturesScreen: View {
    @EnvironmentObject private var model: AppModel
    @Binding var tab: Tab
    @State private var path: [GesturesRoute] = []

    var body: some View {
        NavigationStack(path: $path) {
            Screen(tab: $tab) {
                VStack(spacing: 0) {
                    ScreenHeader(title: "Gestures") {
                        BatteryPill(percent: model.ring.batteryPercent)
                    }
                    Hairline().padding(.top, 14)
                    Button { path.append(.mappings) } label: {
                        GestureHeroPanel(mappings: model.gestureMappings,
                                         live: model.gestureModeSnapshot.gestureActive)
                    }
                    .buttonStyle(RowPressStyle())
                    .frame(maxHeight: .infinity)
                    Hairline()
                    Button { path.append(.access) } label: {
                        GestureAccessPanel(items: accessItems)
                    }
                    .buttonStyle(RowPressStyle())
                    Hairline()
                    GestureModeControl(coordinator: model.modes, ringManager: model.ringManager)
                        .padding(.horizontal, Tok.side)
                        .padding(.vertical, 14)
                }
            }
            .hideNavigationBar()
            .navigationDestination(for: GesturesRoute.self) { route in
                Group {
                    switch route {
                    case .mappings: GestureMappingsScreen(tab: $tab)
                    case .access: GestureAccessScreen(tab: $tab)
                    }
                }
                .hideNavigationBar()
            }
        }
    }

    private var accessItems: [GestureAccessItem] {
        GestureAccessItem.summary(mappings: model.gestureMappings,
                                  music: model.musicAuthorization,
                                  notifications: model.notificationAuthorization,
                                  hidVersion: model.ringHIDVersion)
    }
}

// MARK: - Hero

/// The mappings panel: a large 3D hand playing each assigned gesture in turn.
struct GestureHeroPanel: View {
    var mappings: GestureMappings
    /// A Gesture session is running: ripples behind the hand, accent caption.
    var live: Bool
    /// Rendering tests pin the shown gesture; nil cycles on the clock.
    var pinned: Int? = nil

    static let slot: Double = 2.6

    private var assigned: [GestureID] {
        GestureID.allCases.filter { mappings[$0] != .none }
    }

    var body: some View {
        let list = assigned.isEmpty ? [GestureID.flick_right] : assigned
        VStack(alignment: .leading, spacing: 0) {
            HStack(alignment: .firstTextBaseline) {
                Text("Gestures").labelType(10).foregroundStyle(Tok.muted)
                Spacer(minLength: 8)
                Text("\(assigned.count) / \(GestureID.allCases.count) assigned ›")
                    .font(.mono(11)).foregroundStyle(Tok.accent)
            }
            TimelineView(.periodic(from: .now, by: Self.slot)) { timeline in
                let index = pinned ?? Int(timeline.date.timeIntervalSinceReferenceDate / Self.slot) % list.count
                let gesture = list[index % list.count]
                VStack(alignment: .leading, spacing: 0) {
                    ZStack {
                        if live { Ripples() }
                        GestureTile(gesture: gesture, width: 340)
                    }
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                    HStack(alignment: .firstTextBaseline, spacing: 10) {
                        Text(gesture.rawValue).font(.mono(13))
                        Spacer(minLength: 8)
                        Text(assigned.isEmpty ? "No gestures assigned" : "→ \(mappings[gesture].title)")
                            .font(.mono(12))
                            .foregroundStyle(live ? Tok.accent : Tok.muted)
                            .lineLimit(1)
                            .minimumScaleFactor(0.8)
                    }
                    HStack(spacing: 5) {
                        ForEach(list.indices, id: \.self) { i in
                            Rectangle().fill(i == index % list.count ? Tok.accent : Tok.hairline).frame(height: 2)
                        }
                    }
                    .padding(.top, 10)
                }
            }
            .padding(.top, 8)
        }
        .padding(.horizontal, Tok.side)
        .padding(.top, 16)
        .padding(.bottom, 14)
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        .contentShape(Rectangle())
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("Gestures, \(assigned.count) of \(GestureID.allCases.count) assigned")
        .accessibilityHint("Opens your gesture mappings")
        .accessibilityAddTraits(.isButton)
    }
}

/// Rings expanding behind the hand while a session listens.
private struct Ripples: View {
    var body: some View {
        TimelineView(.animation) { timeline in
            let t = timeline.date.timeIntervalSinceReferenceDate
            ZStack {
                ForEach(0..<3, id: \.self) { k in
                    let f = (t / 1.5 + Double(k) / 3).truncatingRemainder(dividingBy: 1)
                    Circle()
                        .stroke(Tok.accent, lineWidth: 1)
                        .frame(width: 120 + f * 130, height: 120 + f * 130)
                        .opacity((1 - f) * 0.5)
                }
            }
        }
        .accessibilityHidden(true)
    }
}

// MARK: - Access

/// One tile on the Gestures home and one row on the Access screen.
struct GestureAccessItem: Identifiable, Equatable {
    enum Icon { case music, bell, bluetooth, cursor, tap }
    enum Status { case ok, attention, setup, off }

    var id: String
    var name: String
    var icon: Icon
    var status: Status
    var detail: String

    /// The four tiles on the home panel: the permission a mapping needs most,
    /// ring controls, AssistiveTouch and Back Tap.
    static func summary(mappings: GestureMappings, music: PermissionState,
                        notifications: PermissionState, hidVersion: Int) -> [GestureAccessItem] {
        let required = mappings.requiredPermissions
        let notes = permission(.notifications, notifications, required: required)
        let first = required.contains(.notifications) && !required.contains(.appleMusic)
            ? notes : permission(.appleMusic, music, required: required)
        return [first, controls(hidVersion), assistiveTouch, backTap]
    }

    static func permission(_ p: GesturePermission, _ state: PermissionState,
                           required: Set<GesturePermission>) -> GestureAccessItem {
        let needed = required.contains(p)
        let status: Status
        let detail: String
        switch state {
        case .authorized: status = .ok; detail = "Allowed"
        case .notDetermined: status = needed ? .attention : .off; detail = needed ? "Allow access" : "Not needed"
        case .denied: status = needed ? .attention : .off; detail = "Turned off"
        case .restricted: status = .off; detail = "Restricted"
        }
        return GestureAccessItem(id: p.rawValue, name: p.title, icon: p == .appleMusic ? .music : .bell,
                                 status: status, detail: detail)
    }

    static func controls(_ hidVersion: Int) -> GestureAccessItem {
        GestureAccessItem(id: "hid", name: "Bluetooth controls", icon: .bluetooth,
                          status: hidVersion > 0 ? .ok : .off,
                          detail: hidVersion > 0 ? "On · V\(hidVersion)" : "Needs HID firmware")
    }

    static let assistiveTouch = GestureAccessItem(id: "assistive", name: "AssistiveTouch", icon: .cursor,
                                                  status: .setup, detail: "Set up")
    static let switchControl = GestureAccessItem(id: "switch", name: "Switch Control", icon: .cursor,
                                                 status: .setup, detail: "Set up")
    static let backTap = GestureAccessItem(id: "backtap", name: "Back Tap", icon: .tap,
                                           status: .setup, detail: "Set up")

    var tint: Color {
        switch status {
        case .ok: return Tok.accent
        case .attention: return Tok.warn
        case .setup, .off: return Tok.dim
        }
    }
}

struct GestureAccessIcon: View {
    var icon: GestureAccessItem.Icon
    var body: some View {
        Image(systemName: {
            switch icon {
            case .music: return "music.note"
            case .bell: return "bell"
            case .bluetooth: return "dot.radiowaves.left.and.right"
            case .cursor: return "cursorarrow"
            case .tap: return "iphone.gen3"
            }
        }())
        .font(.system(size: 15, weight: .light))
        .accessibilityHidden(true)
    }
}

/// The access panel: a 2×2 of what gestures can reach, needs-attention first.
struct GestureAccessPanel: View {
    var items: [GestureAccessItem]

    private var attention: Int { items.filter { $0.status == .attention }.count }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(alignment: .firstTextBaseline) {
                Text("Access").labelType(10).foregroundStyle(Tok.muted)
                Spacer(minLength: 8)
                Text(attention == 0 ? "All set ›" : "\(attention) needs attention ›")
                    .font(.mono(11)).foregroundStyle(Tok.accent)
            }
            LazyVGrid(columns: [GridItem(.flexible(), spacing: 8), GridItem(.flexible(), spacing: 8)], spacing: 8) {
                ForEach(items) { item in
                    VStack(alignment: .leading, spacing: 10) {
                        GestureAccessIcon(icon: item.icon)
                            .foregroundStyle(item.status == .attention ? Tok.warn : Tok.muted)
                        VStack(alignment: .leading, spacing: 3) {
                            Text(item.name).font(.mono(11)).lineLimit(1).minimumScaleFactor(0.8)
                            HStack(spacing: 5) {
                                Circle().fill(item.tint).frame(width: 5, height: 5)
                                Text(item.detail).font(.mono(10))
                                    .foregroundStyle(item.status == .attention ? Tok.warn : Tok.muted)
                                    .lineLimit(1)
                            }
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.horizontal, 12)
                    .padding(.vertical, 10)
                    .overlay {
                        Rectangle().strokeBorder(item.status == .attention ? Tok.warn : Tok.hairline,
                                                 lineWidth: Tok.hairlineWidth)
                    }
                }
            }
        }
        .padding(.horizontal, Tok.side)
        .padding(.vertical, 16)
        .contentShape(Rectangle())
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(attention == 0 ? "Access, all set" : "Access, \(attention) needs attention")
        .accessibilityHint("Opens app and control access")
        .accessibilityAddTraits(.isButton)
    }
}

// MARK: - Pushed screens

/// `‹ GESTURES ········ [██▁] 72%` then a serif title, for the two pushed screens.
private struct PushedHeader: View {
    var title: String
    var subtitle: String
    @EnvironmentObject private var model: AppModel
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack {
                Button { dismiss() } label: {
                    Text("‹ Gestures").labelType().foregroundStyle(Tok.accent)
                        .frame(minHeight: Tok.tapTarget)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .accessibilityLabel("Back to Gestures")
                Spacer(minLength: 8)
                BatteryPill(percent: model.ring.batteryPercent)
            }
            .padding(.horizontal, Tok.side)
            Text(title).font(.serif(34)).accessibilityAddTraits(.isHeader)
                .padding(.horizontal, Tok.side)
            Text(subtitle).font(.mono(11)).foregroundStyle(Tok.muted)
                .padding(.horizontal, Tok.side)
                .padding(.top, 4)
                .padding(.bottom, 16)
        }
    }
}

struct GestureMappingsScreen: View {
    @EnvironmentObject private var model: AppModel
    @Binding var tab: Tab
    @State private var picking: GestureID?
    @State private var confirmsReset = false

    var body: some View {
        Screen(tab: $tab) {
            VStack(spacing: 0) {
                PushedHeader(title: "Mappings", subtitle: "Tap a gesture to change what it does")
                ScrollView {
                    VStack(spacing: 0) {
                        GestureMappingGrid(mappings: model.gestureMappings) { picking = $0 }
                        SettingsRow(title: "Reset all mappings") {
                            Text(changed == 0 ? "All on defaults" : "\(changed) changed ›")
                                .font(.mono(11)).foregroundStyle(changed == 0 ? Tok.dim : Tok.accent)
                        } action: { confirmsReset = true }
                        .disabled(changed == 0)
                        .padding(.horizontal, Tok.side)
                    }
                    .padding(.bottom, 20)
                }
                .scrollIndicators(.hidden)
            }
        }
        .sheet(item: $picking) { gesture in
            GesturePickerHost(gesture: gesture).environmentObject(model)
        }
        .confirmationDialog("Reset all mappings?", isPresented: $confirmsReset, titleVisibility: .visible) {
            Button("Reset to defaults", role: .destructive) { model.resetAllMappings() }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("Every gesture goes back to its default action.")
        }
    }

    private var changed: Int { model.gestureMappings.overrides.count }
}

struct GestureAccessScreen: View {
    @EnvironmentObject private var model: AppModel
    @Binding var tab: Tab
    @State private var sheet: AccessSheet?

    private enum AccessSheet: String, Identifiable {
        case backTap, ringControls
        var id: String { rawValue }
    }

    var body: some View {
        Screen(tab: $tab) {
            VStack(spacing: 0) {
                PushedHeader(title: "Access", subtitle: "Apps and controls your gestures can reach")
                ScrollView {
                    VStack(alignment: .leading, spacing: 0) {
                        group("Apps") {
                            ForEach(GesturePermission.allCases) { permissionRow($0) }
                        }
                        group("Ring as keyboard & mouse") {
                            row(GestureAccessItem.controls(model.ringHIDVersion), value: nil) {}
                                .disabled(true)
                            row(GestureAccessItem.assistiveTouch, value: "Set up ›") { sheet = .ringControls }
                            row(GestureAccessItem.switchControl, value: "Set up ›") { sheet = .ringControls }
                        }
                        group("Shortcuts") {
                            row(GestureAccessItem.backTap, value: "Set up ›") { sheet = .backTap }
                        }
                    }
                    .padding(.horizontal, Tok.side)
                    .padding(.bottom, 24)
                }
                .scrollIndicators(.hidden)
            }
        }
        .sheet(item: $sheet) { sheet in
            switch sheet {
            case .backTap: BackTapGuideSheet()
            case .ringControls: RingControlsGuideSheet()
            }
        }
    }

    private func group<Content: View>(_ title: String, @ViewBuilder _ content: () -> Content) -> some View {
        VStack(alignment: .leading, spacing: 0) {
            Text(title).labelType(10).foregroundStyle(Tok.muted)
                .accessibilityAddTraits(.isHeader)
                .padding(.bottom, 8)
            Hairline()
            content()
        }
        .padding(.top, 22)
    }

    private func row(_ item: GestureAccessItem, value: String?, action: @escaping () -> Void) -> some View {
        SettingsRow(title: item.name) {
            Text(value ?? item.detail).font(.mono(11))
                .foregroundStyle(value != nil ? Tok.accent : item.status == .ok ? Tok.text : Tok.dim)
        } action: { action() }
    }

    private func permissionRow(_ permission: GesturePermission) -> some View {
        let state = permission == .appleMusic ? model.musicAuthorization : model.notificationAuthorization
        let item = GestureAccessItem.permission(permission, state, required: model.gestureMappings.requiredPermissions)
        let value: String
        let color: Color
        switch state {
        case .authorized: value = "Allowed"; color = Tok.text
        case .notDetermined: value = "Allow ›"; color = item.status == .attention ? Tok.warn : Tok.accent
        case .denied: value = "Settings ›"; color = item.status == .attention ? Tok.warn : Tok.accent
        case .restricted: value = "Restricted"; color = Tok.dim
        }
        return SettingsRow(title: permission.title) {
            Text(value).font(.mono(11)).foregroundStyle(color)
        } action: {
            switch state {
            case .notDetermined: Task { await model.requestPermission(permission) }
            case .denied:
                #if os(iOS)
                if let url = URL(string: UIApplication.openSettingsURLString) { UIApplication.shared.open(url) }
                #endif
            case .authorized, .restricted: break
            }
        }
        .accessibilityHint(state == .denied ? "Opens R02 in the Settings app"
                           : state == .notDetermined ? "Asks for \(permission.title) access" : "")
    }
}

// MARK: - Sheet hosts

/// Observes the model so the picker reflects permission changes while open.
struct GesturePickerHost: View {
    @EnvironmentObject private var model: AppModel
    var gesture: GestureID

    var body: some View {
        GestureActionPickerSheet(
            gesture: gesture,
            current: model.gestureMappings[gesture],
            permissions: [.appleMusic: model.musicAuthorization,
                          .notifications: model.notificationAuthorization],
            availableHIDVersion: model.ringHIDVersion,
            choose: { action in
                model.setMapping(action, for: gesture)
                guard let permission = action.info.permission else { return }
                let state = permission == .appleMusic ? model.musicAuthorization : model.notificationAuthorization
                if state == .notDetermined { Task { await model.requestPermission(permission) } }
            },
            restoreDefault: { model.resetMapping(gesture) }
        )
    }
}

struct GestureDiagnosticsHost: View {
    @EnvironmentObject private var model: AppModel

    var body: some View {
        GestureDiagnosticsSheet(
            ready: model.gestureReady,
            recording: model.diagnosticRecording,
            prompt: model.diagnosticPrompt,
            progress: model.diagnosticProgress,
            captureName: model.diagnosticCaptureName,
            start: { model.startGestureDiagnosticWorkflow() },
            cancel: { model.cancelGestureDiagnosticWorkflow() }
        )
    }
}

/// File counts for the log rows, read without flushing the open journal.
struct GestureLogCount {
    var events = 0
    var journals = 0
    var total: Int { events + journals }

    mutating func refresh() {
        events = GestureEventLog.files().count
        journals = GestureSessionJournal.files().count
    }
}

// MARK: - Mode switch

/// Reads the model, coordinator and link, and owns the switch's own request.
private struct GestureModeControl: View {
    @EnvironmentObject private var model: AppModel
    @ObservedObject var coordinator: UnifiedModeCoordinator
    /// Observed so link changes (connecting, ready) refresh the status line.
    @ObservedObject var ringManager: RingManager
    @State private var requesting = false

    var body: some View {
        let mode = coordinator.status?.mode
        let snapshot = model.gestureModeSnapshot
        let button = GestureSessionButton(
            mode: mode, available: coordinator.available, transition: model.gestureTransition,
            requesting: requesting || model.gestureStartPending,
            attachInFlight: model.modeAttachInFlight || (snapshot.link == .ready && !snapshot.connectionSetupComplete),
            healing: model.gestureHealing != nil
        )
        GestureModeSwitchView(
            button: button,
            status: GestureModeSwitchView.statusLine(button: button, snapshot: snapshot,
                                                     gestureStatus: model.gestureStatus),
            requestMessage: model.panelRequestMessage ?? model.intentStartMessage,
            lastDispatch: model.lastDispatch?.summary,
            charging: coordinator.status?.charging ?? model.ring.charging,
            tap: request
        )
        .onChange(of: mode) { _, next in
            // A failed entry passes through entering and returns to Health, so only
            // `.gesture` makes an earlier failure message moot.
            guard next == .gesture else { return }
            model.clearPanelRequestMessage()
            model.clearIntentStartMessage()
        }
        .onDisappear { model.clearPanelRequestMessage() }
    }

    private func request(_ state: GestureSessionButton) {
        let enable = state.requestsGesture
        model.panelRequestBegan()
        if enable { requesting = true }
        Task {
            let outcome = await model.requestGestureSession(enable, source: .app)
            if enable { requesting = false }
            model.panelRequestFinished(outcome)
        }
    }
}

/// The two-sided mode switch: Health on the left, Gesture on the right, from plain values.
struct GestureModeSwitchView: View {
    var button: GestureSessionButton
    var status: String
    var requestMessage: String?
    var lastDispatch: String?
    var charging: Bool
    var tap: (GestureSessionButton) -> Void

    /// The line under the switch: the actual reason Start is unavailable, what
    /// a waiting start waits for, or the session status.
    static func statusLine(button: GestureSessionButton, snapshot: GestureModeSnapshot,
                           gestureStatus: String) -> String {
        switch button {
        case .unavailable: return snapshot.unavailableReason
        case .waiting: return GestureStartReadiness.evaluate(snapshot).waitingNote
        default: return gestureStatus
        }
    }

    /// Which side is lit: Gesture while a session runs or is entering.
    var gestureLit: Bool { [.stop, .reconnecting, .starting].contains(button) }

    private var gestureSub: String {
        switch button {
        case .start: return "start session"
        case .waiting, .starting: return "starting…"
        case .stop: return "listening"
        case .stopping: return "returning…"
        case .preparing: return "preparing…"
        case .unavailable: return "unavailable"
        case .reconnecting: return "reconnecting…"
        }
    }

    var body: some View {
        VStack(spacing: 8) {
            HStack(spacing: 0) {
                side(title: "Health", sub: gestureLit ? "tap to return" : "tracking", lit: !gestureLit,
                     enabled: gestureLit || button == .waiting,
                     label: button == .waiting ? "Cancel start" : "Return to Health") {
                    if !button.requestsGesture, button.isEnabled { tap(button) }
                }
                side(title: "Gesture", sub: gestureSub, lit: gestureLit,
                     enabled: button == .start, label: button.title, live: button == .stop,
                     progress: button.showsProgress) {
                    if button == .start { tap(button) }
                }
            }
            .overlay { Rectangle().strokeBorder(button == .unavailable ? Tok.hairline : Tok.accent,
                                                lineWidth: Tok.hairlineWidth) }

            VStack(spacing: 4) {
                if let requestMessage {
                    Text(requestMessage).font(.mono(11)).foregroundStyle(Tok.text)
                }
                if button == .stop, let lastDispatch {
                    Text(lastDispatch).font(.mono(11)).foregroundStyle(Tok.accent)
                        .accessibilityLabel("Last gesture: \(lastDispatch)")
                } else {
                    Text(status).font(.mono(10)).foregroundStyle(Tok.muted)
                }
                if charging {
                    Text("On the charger · take the ring off to start").font(.mono(10)).foregroundStyle(Tok.warn)
                }
            }
            .multilineTextAlignment(.center)
            .fixedSize(horizontal: false, vertical: true)
            .frame(maxWidth: .infinity)
        }
    }

    private func side(title: String, sub: String, lit: Bool, enabled: Bool, label: String,
                      live: Bool = false, progress: Bool = false,
                      action: @escaping () -> Void) -> some View {
        Button(action: action) {
            VStack(spacing: 5) {
                Text(title).font(.mono(13, .medium)).tracking(13 * 0.12).textCase(.uppercase)
                HStack(spacing: 6) {
                    if live { LiveBars() }
                    else if progress && lit == false && title == "Gesture" {
                        ProgressView().controlSize(.mini).tint(Tok.accent)
                    }
                    Text(sub).font(.mono(9)).opacity(0.85)
                }
                .frame(height: 12)
            }
            .foregroundStyle(lit ? Tok.ink : (button == .unavailable ? Tok.dim : Tok.accent))
            .frame(maxWidth: .infinity, minHeight: 64)
            .background(lit ? Tok.accent : Color.clear)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .allowsHitTesting(enabled)
        .accessibilityLabel(title == "Gesture" ? button.title : label)
        .accessibilityValue(lit ? "Current mode" : "")
        .accessibilityHint(enabled ? button.hint : "")
        .accessibilityAddTraits(lit ? [.isButton, .isSelected] : .isButton)
    }
}

/// Seven small bars moving while the ring streams.
private struct LiveBars: View {
    var body: some View {
        TimelineView(.animation(minimumInterval: 1 / 20)) { timeline in
            let t = timeline.date.timeIntervalSinceReferenceDate
            HStack(alignment: .bottom, spacing: 2) {
                ForEach(0..<7, id: \.self) { i in
                    Rectangle().frame(width: 2, height: 3 + 7 * abs(sin(t * 5.5 + Double(i) * 0.9)))
                }
            }
            .frame(height: 10, alignment: .bottom)
        }
        .accessibilityHidden(true)
    }
}

// MARK: - Session button
/// What the Start/Return button offers. Pure, so it is unit-tested.
enum GestureSessionButton: Equatable {
    /// Health, mode control available.
    case start
    /// A start (from R02 or a Shortcut) is waiting for the ring; tapping
    /// withdraws it, since a stop request cancels waiting starts.
    case waiting
    /// Entering Gesture; tapping cancels, since a stop during entry is honored.
    case starting
    case stop
    case stopping
    /// Mode control is being attached or recovered, or the ring is being identified.
    case preparing
    case unavailable
    /// The session is still on and re-entering Gesture (a heal); tapping
    /// turns gestures off.
    case reconnecting

    /// `requesting`: any start is pending (the model's or this panel's own).
    /// `attachInFlight`: mode control is being attached, recovered or identified.
    /// `healing`: a desired session is reconnecting; it wins over the heal's
    /// own stop and entry transitions.
    init(mode: RingRuntimeMode?, available: Bool, transition: GestureTransition?,
         requesting: Bool, attachInFlight: Bool, healing: Bool = false) {
        if healing { self = .reconnecting }
        else if transition == .leaving || mode == .returningHealth { self = .stopping }
        else if transition == .entering || mode == .enteringGesture { self = .starting }
        else if mode == .gesture { self = .stop }
        else if requesting { self = .waiting }
        else if !available { self = attachInFlight ? .preparing : .unavailable }
        else { self = mode == .health ? .start : .unavailable }
    }

    var title: String {
        switch self {
        case .start, .unavailable: return "Start Gesture session"
        case .waiting, .starting: return "Cancel start"
        case .stop, .reconnecting: return "Return to Health"
        case .stopping: return "Returning to Health…"
        case .preparing: return "Preparing gesture control…"
        }
    }

    var isEnabled: Bool { [.start, .waiting, .starting, .stop, .reconnecting].contains(self) }
    var showsProgress: Bool { [.waiting, .starting, .stopping, .preparing, .reconnecting].contains(self) }
    /// A tap asks for Gesture; otherwise it asks for Health.
    var requestsGesture: Bool { self == .start }

    var hint: String {
        switch self {
        case .start: return "Streams motion from the ring and turns on gesture actions"
        case .waiting, .starting: return "Cancels the start and keeps the ring in Health"
        case .stop: return "Ends the session and returns the ring to Health"
        case .reconnecting: return "Gestures are reconnecting; tap to return to Health"
        case .stopping, .preparing: return "Please wait"
        case .unavailable: return "Needs the unified firmware and a connected ring"
        }
    }
}

// MARK: - Grid

/// The eleven gesture cells, 2-up. Plain values in, so tests render it without a model.
struct GestureMappingGrid: View {
    var mappings: GestureMappings
    var select: (GestureID) -> Void

    private let columns = [GridItem(.flexible(), spacing: 0),
                           GridItem(.flexible(), spacing: 0)]

    var body: some View {
        VStack(spacing: 0) {
            Hairline()
            LazyVGrid(columns: columns, spacing: 0) {
                ForEach(Array(GestureID.allCases.enumerated()), id: \.element.id) { i, id in
                    GestureCell(id: id, action: mappings[id], showsRightRule: i.isMultiple(of: 2)) {
                        select(id)
                    }
                }
            }
        }
    }
}

/// One 104pt cell: the animation, a disclosure chevron, the gesture id, its action and badge.
struct GestureCell: View {
    var id: GestureID
    var action: GestureActionID
    /// Only the left column draws the vertical rule, so no stray line lands on the screen edge.
    var showsRightRule: Bool
    var select: () -> Void = {}

    var body: some View {
        Button(action: select) {
            VStack(alignment: .leading, spacing: 0) {
                HStack(alignment: .top) {
                    GestureTile(gesture: id)
                    Spacer(minLength: 0)
                    Text("›").font(.mono(11)).foregroundStyle(Tok.dim)
                }
                Spacer(minLength: 0)
                Text(id.rawValue).font(.mono(11))
                HStack(alignment: .center, spacing: 6) {
                    Text(action.title)
                        .font(.mono(10))
                        .foregroundStyle(action == .none ? Tok.dim : Tok.muted)
                        .lineLimit(1)
                        .minimumScaleFactor(0.8)
                    Spacer(minLength: 0)
                    if let kind = ActionBadge.Kind(action: action) {
                        ActionBadge(kind: kind)
                    }
                }
                .padding(.top, 3)
            }
            .padding(.horizontal, 12)
            .padding(.top, 6)
            .padding(.bottom, 10)
            .frame(height: 104, alignment: .topLeading)
            .contentShape(Rectangle())
        }
        .buttonStyle(RowPressStyle())
        .overlay(alignment: .bottom) { Hairline() }
        .overlay(alignment: .trailing) {
            if showsRightRule {
                Rectangle().fill(Tok.hairline).frame(width: Tok.hairlineWidth)
            }
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("\(id.title), \(action.spokenSummary)")
        .accessibilityHint("Choose the action for this gesture")
        .accessibilityAddTraits(.isButton)
    }
}
