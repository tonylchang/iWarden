import SwiftUI
import WardenAPI

/// Read-only list of the account's registered devices/sessions — where the
/// account is signed in. Vaultwarden has no per-device revoke, so the one
/// remedy — the master-password-gated "Log Out All Sessions" — is offered
/// below the list (UX-34), the natural place to look after spotting an
/// unknown device. Same sheet as Settings → Account.
struct DevicesView: View {
    let model: AppModel

    @State private var devices: [Device]?
    @State private var errorMessage: String?
    @State private var isLoading = false

    var body: some View {
        Group {
            if let devices {
                if devices.isEmpty {
                    ContentUnavailableView(
                        "No Devices",
                        systemImage: "laptopcomputer.and.iphone",
                        description: Text("No registered devices were returned for this account.")
                    )
                } else {
                    List {
                        Section {
                            ForEach(devices) { device in
                                row(device)
                            }
                        } footer: {
                            Text("Devices that have signed in to this account.")
                        }
                        Section {
                            // A push, not a sheet: a sheet presented from a
                            // view pushed inside the Settings sheet doesn't
                            // reliably present on macOS (Round 13 A.2 class;
                            // Round 23 G.4). Pushing works — it's how this
                            // view itself was reached.
                            NavigationLink("Log Out All Sessions…") {
                                LogOutSessionsForm(model: model)
                                    .navigationTitle("Log Out Sessions")
                                    .inlineNavigationTitle()
                            }
                            .accessibilityIdentifier("devices-log-out-all-sessions")
                        } footer: {
                            Text("Don't recognize a device? This signs out every session on this list, including this one. There is no per-device sign-out.")
                        }
                    }
                    .harborScreen()
                }
            } else if let errorMessage {
                ContentUnavailableView {
                    Label("Couldn't Load Devices", systemImage: "exclamationmark.triangle")
                } description: {
                    Text(errorMessage)
                } actions: {
                    Button("Retry") { Task { await load() } }
                }
            } else {
                ProgressView().frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
        #if os(macOS)
        .frame(minWidth: 420, minHeight: 420)
        #endif
        .navigationTitle("Devices")
        .inlineNavigationTitle()
        .task { await load() }
    }

    private func row(_ device: Device) -> some View {
        let isCurrent = device.identifier == model.currentDeviceIdentifier
        return VStack(alignment: .leading, spacing: 3) {
            HStack(spacing: 6) {
                Text(device.name ?? "Device").lineLimit(1)
                if isCurrent {
                    Text("This device")
                        .font(.caption2.weight(.semibold))
                        .foregroundStyle(.tint)
                }
            }
            HStack(spacing: 6) {
                Text(Self.typeLabel(device.type))
                if let created = Self.formatted(device.creationDate) {
                    Text("· added \(created)")
                }
                if device.isTrusted == true {
                    Text("· trusted")
                }
            }
            .font(.footnote)
            .foregroundStyle(.secondary)
        }
        .accessibilityElement(children: .combine)
    }

    private func load() async {
        errorMessage = nil
        isLoading = true
        defer { isLoading = false }
        do {
            devices = try await model.accountDevices() ?? []
        } catch {
            errorMessage = "Couldn't load your devices. Check your connection and try again."
        }
    }

    private static func typeLabel(_ type: Int?) -> String {
        switch type.flatMap(DeviceType.init) {
        case .iOS: "iOS"
        case .macOsDesktop: "macOS"
        case .android: "Android"
        case .windowsDesktop: "Windows"
        case .linuxDesktop: "Linux"
        case .chromeExtension, .firefoxExtension, .operaExtension, .edgeExtension: "Browser extension"
        case .chromeBrowser, .firefoxBrowser, .operaBrowser, .edgeBrowser, .safariBrowser: "Web"
        case .macOsCLI, .windowsCLI, .linuxCLI: "CLI"
        default: "Device"
        }
    }

    private static func formatted(_ iso: String?) -> String? {
        guard let date = ISO8601Parsing.date(from: iso) else { return nil }
        return date.formatted(date: .abbreviated, time: .omitted)
    }
}
