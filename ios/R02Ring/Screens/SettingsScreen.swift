import SwiftUI
#if os(iOS)
import UIKit
#endif

/// Settings: the user tag, then Ring, Gesture session, App and Research groups.
struct SettingsScreen: View {
    @EnvironmentObject private var model: AppModel
    @Binding var tab: Tab
    @State private var showsRing = false
    @State private var exportURLs: [URL] = []
    @State private var showsExport = false
    @State private var showsModePicker = false
    @State private var pendingFirmware: BundledFirmware?
    @State private var showsDiagnostics = false
    @State private var confirmsLogDelete = false
    @State private var logs = GestureLogCount()

    var body: some View {
        Screen(tab: $tab) {
            VStack(spacing: 0) {
                ScreenHeader(title: "Settings") {
                    BatteryPill(percent: model.ring.batteryPercent)
                }
                ScrollView {
                    VStack(alignment: .leading, spacing: 0) {
                        userTag.padding(.top, 26)
                        rows
                        VStack(alignment: .leading, spacing: 10) {
                            Button {} label: {
                                Text("Sign out").font(.mono(11)).foregroundStyle(Tok.muted)
                            }
                            .buttonStyle(.plain)
                            Text(model.appVersion).font(.mono(10)).foregroundStyle(Tok.dim)
                        }
                        .padding(.top, 28)
                        .padding(.bottom, 16)
                    }
                    .padding(.horizontal, Tok.side)
                }
                .scrollIndicators(.hidden)
            }
        }
        .sheet(isPresented: $showsRing) { ringSheet }
        #if os(iOS)
        .sheet(isPresented: $showsExport) { ActivityView(items: exportURLs) }
        #endif
        .sheet(isPresented: $showsDiagnostics) { GestureDiagnosticsHost().environmentObject(model) }
        .onAppear { logs.refresh() }
        .onChange(of: model.lastSessionSummary) { _, _ in logs.refresh() }
        .confirmationDialog("Delete gesture logs?", isPresented: $confirmsLogDelete, titleVisibility: .visible) {
            Button("Delete \(logs.total == 1 ? "1 file" : "\(logs.total) files")", role: .destructive) {
                model.deleteGestureEventLogs()
                logs.refresh()
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("Event and lifecycle logs are removed. A running session keeps its open log. Share them first if you need them for labeling.")
        }
        .confirmationDialog("Firmware maintenance", isPresented: $showsModePicker, titleVisibility: .visible) {
            ForEach(model.firmwareOptions) { image in
                Button(optionLabel(image)) { pendingFirmware = image }
                    .disabled(!image.installEnabled)
            }
            if model.firmwareOptions.isEmpty {
                Button("No compatible firmware available") {}
                    .disabled(true)
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text(model.firmwareRoutingMessage)
        }
        .alert(item: $pendingFirmware) { image in
            Alert(
                title: Text("Install \(image.label)?"),
                message: Text(firmwareWarning(image)),
                primaryButton: .destructive(Text("Flash firmware")) {
                    Task { await model.switchFirmware(to: image) }
                },
                secondaryButton: .cancel()
            )
        }
    }

    private var userTag: some View {
        HStack(spacing: 14) {
            Text(model.user.initials)
                .font(.mono(15))
                .tracking(15 * 0.04)
                .foregroundStyle(Tok.accent)
                .frame(width: 52, height: 52)
                .overlay { Circle().strokeBorder(Tok.dim, lineWidth: Tok.hairlineWidth) }

            VStack(alignment: .leading, spacing: 4) {
                Text(model.user.name).font(.mono(14))
                Text(model.user.email)
                    .font(.mono(11))
                    .foregroundStyle(Tok.muted)
                    .lineLimit(1)
                    .truncationMode(.tail)
            }
            Spacer(minLength: 0)
        }
        .accessibilityElement(children: .combine)
    }

    private var rows: some View {
        VStack(alignment: .leading, spacing: 0) {
            GroupLabel(title: "Ring")
            SettingsRow(title: "Ring") {
                Text(model.connectionLabel)
                    .labelType(10)
                    .foregroundStyle(model.ring.linked ? Tok.accent : Tok.muted)
            } action: { showsRing = true }

            SettingsRow(title: "Firmware maintenance") {
                if model.isFirmwareSwitching {
                    ProgressView(value: model.firmwareProgress)
                        .tint(Tok.accent)
                        .frame(width: 72)
                } else {
                    Text("\(model.firmwareMode.title) ›")
                        .font(.mono(11)).foregroundStyle(Tok.muted)
                }
            } action: {
                guard !model.isFirmwareSwitching else { return }
                showsModePicker = true
            }

            SettingsRow(title: "Heart-rate logging", isButton: false) {
                RingToggle(isOn: Binding(
                    get: { model.heartRateLogging },
                    set: { enabled in Task { await model.setHeartRateLogging(enabled) } }
                ))
                .accessibilityLabel("Heart-rate logging")
                .disabled(!model.healthSyncEnabled || !model.heartRateSettingsKnown)
                .opacity(model.healthSyncEnabled ? 1 : 0.45)
            }

            GroupLabel(title: "Gesture session")
            SettingsRow(title: "Session timer", isButton: false) {
                OptionMenu(label: "Session timer", selection: $model.gestureAutoReturn,
                           options: GestureAutoReturn.allCases, title: \.title)
            }
            SettingsRow(title: "Pause when idle", isButton: false) {
                OptionMenu(label: "Pause when idle", selection: $model.gestureIdlePause,
                           options: GestureIdlePause.allCases, title: \.title)
            }
            SettingsRow(title: "Keep active in background", isButton: false) {
                RingToggle(isOn: $model.keepGesturesInBackground)
                    .accessibilityLabel("Keep gestures active in background")
                    .accessibilityHint("The ring streams at 25 Hz and can't deep-sleep while gestures stay on")
            }
            SettingsRow(title: "Haptics", isButton: false) {
                RingToggle(isOn: $model.haptics)
                    .accessibilityLabel("Haptics")
            }

            GroupLabel(title: "App")
            SettingsRow(title: "Appearance", isButton: false) {
                OptionMenu(label: "Appearance", selection: $model.appearance,
                           options: AppAppearance.allCases, title: \.title)
            }
            SettingsRow(title: "Units") {
                Text("\(model.units.rawValue) ›")
                    .font(.mono(11)).foregroundStyle(Tok.muted)
            } action: {
                model.units = model.units == .metric ? .imperial : .metric
            }
            SettingsRow(title: "Export data") {
                Text("›").font(.mono(11)).foregroundStyle(Tok.muted)
            } action: {
                do {
                    exportURLs = try model.exportFiles()
                    showsExport = !exportURLs.isEmpty
                } catch {
                    model.syncMessage = error.localizedDescription
                }
            }

            GroupLabel(title: "Research")
            SettingsRow(title: "Event logs") {
                Text(logs.total > 0 ? "Share ›" : "Empty")
                    .font(.mono(11)).foregroundStyle(logs.total > 0 ? Tok.accent : Tok.dim)
            } action: {
                exportURLs = model.gestureEventLogFiles()
                logs.refresh()
                showsExport = !exportURLs.isEmpty
            }
            .disabled(logs.total == 0)
            .accessibilityHint(logs.total > 0 ? "Shares the event and lifecycle logs" : "No logs yet")
            SettingsRow(title: "Waveform diagnostics") {
                Text(model.diagnosticRecording ? "Recording ›" : "›").font(.mono(11)).foregroundStyle(Tok.muted)
            } action: { showsDiagnostics = true }
            .accessibilityHint("Opens the cross-ring waveform capture")
            SettingsRow(title: "Delete event logs") {
                Text("Delete").font(.mono(11))
                    .foregroundStyle(logs.total > 0 ? Tok.danger : Tok.dim)
            } action: { confirmsLogDelete = true }
            .disabled(logs.total == 0)
        }
    }

    private func optionLabel(_ image: BundledFirmware) -> String {
        guard let reason = image.disabledReason else { return image.label }
        return "\(image.label) (\(reason))"
    }

    private func firmwareWarning(_ image: BundledFirmware) -> String {
        if image.targetVersion == FirmwareIdentity.rt12colUnifiedHIDV10Version {
            return "This installs experimental RT12COL V10 with Keyboard as the primary Bluetooth HID application, plus mouse wheel, swipes, media, volume and navigation. The app saves pending health history first. After reboot, forget the ring in iPhone Bluetooth settings and reconnect it so iOS replaces the cached V9 report map. Keyboard and Consumer controls do not need AssistiveTouch; mouse input may. V10 HID behavior and Health return are not yet physically validated."
        }
        if image.targetVersion == FirmwareIdentity.rt12colUnifiedHIDV9Version {
            return "V9 remains recognized when already installed, but is superseded as an install target because iOS classified its Keyboard usage as secondary. Upgrade to V10 or use the exact V8 rollback."
        }
        if image.targetVersion == FirmwareIdentity.rt12colUnifiedHIDVersion {
            return "This installs experimental RT12COL V8 with ring-sent Bluetooth HID swipes and controls. Swipes require AssistiveTouch. The app will save pending health history first. Keep the app open and the ring nearby; physical HID behavior and Health return are not yet validated."
        }
        switch image.mode {
        case .gesture:
            return "The app will sync pending health history first. Heart-rate and blood-oxygen tracking will stop while Gesture mode is active. Keep the app open and the ring nearby."
        case .health:
            return "This restores stock health tracking. Gesture recognition will be unavailable until you switch back. Keep the app open and the ring nearby."
        case .unified:
            return "This installs the experimental size-neutral Health-default image. Offline safety checks pass, but its RT12COL behavior is not yet validated on-ring. The app will save pending health history first; Gesture sessions then switch without another firmware transfer."
        case .unknown:
            return ""
        }
    }

    private var ringSheet: some View {
        ZStack {
            Tok.ink.ignoresSafeArea()
            VStack(alignment: .leading, spacing: 18) {
                HStack {
                    Text("Ring").font(.serif(34))
                    Spacer()
                    BatteryPill(percent: model.ring.batteryPercent)
                }
                Hairline()
                infoRow("Status", model.connectionLabel)
                infoRow("Device", model.ring.id)
                infoRow("Hardware", model.ring.hardware)
                infoRow("Firmware", model.ring.firmware)
                if !model.firmwareSightings.isEmpty {
                    VStack(alignment: .leading, spacing: 6) {
                        Text("Firmware history").labelType(10).foregroundStyle(Tok.muted)
                        ForEach(model.firmwareSightings) { sighting in
                            VStack(alignment: .leading, spacing: 2) {
                                Text(sighting.firmware).font(.mono(12))
                                Text("\(sighting.hardware) · \(sighting.classification)")
                                    .font(.mono(10)).foregroundStyle(Tok.muted)
                                Text("\(sighting.firstSeen.formatted(date: .abbreviated, time: .omitted))"
                                     + " – \(sighting.lastSeen.formatted(date: .abbreviated, time: .shortened))"
                                     + " · \(sighting.connections)×")
                                    .font(.mono(10)).foregroundStyle(Tok.dim)
                            }
                        }
                    }
                    .accessibilityElement(children: .combine)
                }
                infoRow("Last sync", model.syncMessage)
                if let duration = model.lastFirmwareSwitchDuration {
                    infoRow("Last mode switch", String(format: "%.1f s", duration))
                }
                if let duration = model.lastFirmwareTransferDuration {
                    infoRow("DFU transfer", String(format: "%.1f s", duration))
                }
                Spacer()
                if model.ringManager.pairedIdentifier == nil {
                    OutlineButton(title: "Add R02") {
                        showsRing = false
                        model.beginPairing()
                    }
                } else {
                    Button("Forget ring") {
                        showsRing = false
                        model.forgetRing()
                    }
                    .font(.mono(11))
                    .foregroundStyle(Tok.danger)
                    .frame(maxWidth: .infinity, minHeight: 44)
                }
            }
            .padding(Tok.side)
        }
        .foregroundStyle(Tok.text)
        .presentationDetents([.medium, .large])
    }

    private func infoRow(_ label: String, _ value: String) -> some View {
        HStack(alignment: .firstTextBaseline) {
            Text(label).labelType(10).foregroundStyle(Tok.muted)
            Spacer()
            Text(value).font(.mono(11)).multilineTextAlignment(.trailing)
        }
    }
}
