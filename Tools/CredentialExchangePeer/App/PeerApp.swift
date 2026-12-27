@preconcurrency import AuthenticationServices
import Observation
import SwiftUI

@MainActor @Observable
final class PeerModel {
    private(set) var status = "Ready. Transfer generated fixtures only."
    private(set) var busy = false
    private var operation = UUID()
    private var work: Task<Void, Never>?

    func cancel() {
        operation = UUID(); work?.cancel(); work = nil; busy = false
        status = "Cancelled. No received credential data was saved."
    }
    private func fail(_ error: any Error, for id: UUID) {
        guard operation == id else { return }
        busy = false; work = nil
        let ns = error as NSError
        status = "System operation ended: \(ns.domain):\(ns.code). Transfer success is unverified."
    }
    func export(using manager: ASCredentialExportManager) {
        cancel(); let id = operation; busy = true; status = "Waiting for the system transfer interface…"
        work = Task {
            do {
                let options = try await manager.requestExport()
                try Task.checkCancellation()
                guard operation == id, options.formatVersion == .v1 else { return }
                try await manager.exportCredentials(GeneratedFixture.payload())
                try Task.checkCancellation()
                guard operation == id else { return }
                busy = false; work = nil
                status = "Generated credentials handed to the system. Verify import in the destination app."
            } catch { fail(error, for: id) }
        }
    }
    func receive(_ activity: NSUserActivity) {
        cancel(); let id = operation
        guard activity.activityType == ASCredentialExchangeActivity,
              let token = activity.userInfo?[ASCredentialImportToken] as? UUID else {
            status = "Rejected missing or malformed system import token."; return
        }
        busy = true; status = "Receiving the generated fixture from the system…"
        work = Task {
            do {
                let payload = try await ASCredentialImportManager().importCredentials(token: token)
                try Task.checkCancellation()
                guard operation == id else { return }
                try GeneratedFixture.verify(payload)
                busy = false; work = nil
                status = "System import verified: fixture password matches and transferred passkey signs correctly."
            } catch { fail(error, for: id) }
        }
    }
}

@main
struct PeerApp: App {
    @State private var model = PeerModel()
    @NSApplicationDelegateAdaptor(PeerActivityDelegate.self) private var activityDelegate
    var body: some Scene {
        WindowGroup("iWarden Generated Fixture Peer") {
            PeerView(model: model)
                .onAppear { activityDelegate.connect { model.receive($0) } }
                .onDisappear { model.cancel() }
        }.defaultSize(width: 560, height: 300)
    }
}

private struct PeerView: View {
    let model: PeerModel
    @Environment(\.credentialExportManager) private var manager
    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            Text("Generated Credentials Only").font(.title2.bold())
            Text("This test peer exchanges one public password/passkey fixture for localhost. Select only the dedicated test destination; keep personal vaults out of this flow.")
            Text(model.status).textSelection(.enabled)
            HStack {
                Button("Transfer Generated Fixture…") { model.export(using: manager) }.disabled(model.busy)
                Button("Cancel") { model.cancel() }
            }
            Text("No vault, Keychain, suggestion index, or credential file is read or written by this peer.")
                .font(.caption).foregroundStyle(.secondary)
        }.padding(24)
    }
}
