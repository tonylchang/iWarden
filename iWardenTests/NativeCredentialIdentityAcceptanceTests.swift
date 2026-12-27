import AuthenticationServices
import Foundation
import XCTest

/// Real platform metadata characterization, never a browser assertion or a
/// personal-store test. The separate Acceptance identity is mandatory.
@MainActor
final class NativeCredentialIdentityAcceptanceTests: XCTestCase {
    private struct Observation: Encodable {
        let name: String
        let requested: Int
        let observed: Int
        let usernames: Int
        let handles: Int
        let credentialIDs: Int
    }

    func testDedicatedPasskeyIdentityUniqueness() async throws {
        try XCTSkipUnless(
            ProcessInfo.processInfo.environment["IWARDEN_RUN_DEDICATED_IDENTITY_ACCEPTANCE"] == "1",
            "Explicit dedicated-provider metadata acceptance opt-in required")
        try XCTSkipUnless(Bundle.main.bundleIdentifier == "net.1x0.iWarden.Acceptance",
            "Never query or mutate the production provider's identity store")
        let store = ASCredentialIdentityStore.shared
        let state = await store.state()
        try XCTSkipUnless(state.isEnabled, "The dedicated test provider must already be enabled")

        var observations: [Observation] = []
        for (name, sameUser, sameHandle) in [
            ("distinct-users-and-handles", false, false),
            ("same-user-and-handle", true, true),
            ("same-user-distinct-handles", true, false),
            ("distinct-users-same-handle", false, true),
        ] {
            let rp = "generated-" + UUID().uuidString.lowercased() + ".iwarden.test"
            let identities = (0..<2).map { index in
                ASPasskeyCredentialIdentity(relyingPartyIdentifier: rp,
                    userName: "generated-user-\(sameUser ? 0 : index)",
                    credentialID: Data([UInt8(index + 1)]),
                    userHandle: Data([UInt8(sameHandle ? 1 : index + 1)]),
                    recordIdentifier: "generated-identity-probe:\(UUID().uuidString)")
            }
            // The random generated RP is the only scope queried. Cleanup
            // removes only the exact records created by this probe.
            let service = ASCredentialServiceIdentifier(identifier: rp, type: .domain)
            let before = await store.credentialIdentities(forService: service, credentialIdentityTypes: .passkey)
            XCTAssertTrue(before.isEmpty, "Probe scope unexpectedly already exists")
            guard before.isEmpty else { throw CancellationError() }
            do {
                try await store.saveCredentialIdentities(identities as [any ASCredentialIdentity])
                var entries: [any ASCredentialIdentity] = []
                // Allow bounded index propagation; this is not a UI/auth poll.
                for _ in 0..<30 {
                    entries = await store.credentialIdentities(forService: service, credentialIdentityTypes: .passkey)
                    if entries.count == identities.count { break }
                    try await Task.sleep(for: .milliseconds(100))
                }
                let passkeys = entries.compactMap { $0 as? ASPasskeyCredentialIdentity }
                let records = Set(identities.compactMap(\.recordIdentifier))
                XCTAssertEqual(passkeys.count, entries.count)
                XCTAssertTrue(passkeys.allSatisfy { entry in
                    entry.relyingPartyIdentifier == rp && entry.recordIdentifier.map(records.contains) == true
                }, "Returned metadata escaped the generated probe scope")
                XCTAssertLessThanOrEqual(passkeys.count, identities.count)
                observations.append(Observation(name: name, requested: identities.count, observed: passkeys.count,
                    usernames: Set(passkeys.map(\.userName)).count,
                    handles: Set(passkeys.map(\.userHandle)).count,
                    credentialIDs: Set(passkeys.map(\.credentialID)).count))
                try await store.removeCredentialIdentities(identities as [any ASCredentialIdentity])
            } catch {
                try? await store.removeCredentialIdentities(identities as [any ASCredentialIdentity])
                throw error
            }
            let remaining = await store.credentialIdentities(forService: service, credentialIdentityTypes: .passkey)
            XCTAssertTrue(remaining.isEmpty, "Generated probe metadata was not removed")
        }
        let report = try JSONEncoder().encode(observations)
        let attachment = XCTAttachment(data: report, uniformTypeIdentifier: "public.json")
        attachment.name = "dedicated-identity-uniqueness-counts"
        attachment.lifetime = .keepAlways
        add(attachment)
        // An empty store cannot characterize uniqueness, even when save did
        // not throw. Do not certify such a platform run as acceptance.
        try XCTSkipUnless(observations.contains { $0.observed > 0 },
            "Save returned without retained probe metadata; native store characterization is inconclusive")
    }
}
