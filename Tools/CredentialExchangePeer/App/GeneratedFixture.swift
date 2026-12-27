import AuthenticationServices
import CryptoKit
import Foundation

/// Deliberately public deterministic test key/data. Never use these credentials
/// with a real account. Cold-launch verification reconstructs this known vector;
/// no imported or generated credential is persisted by the peer.
enum GeneratedFixture {
    static let username = "iwarden-generated-fixture"
    static let password = "PUBLIC TEST FIXTURE ONLY — not a real password"
    static let credentialID = Data("iwarden-native-fixture-key-v1".utf8)
    static let userHandle = Data("iwarden-native-fixture-user-v1".utf8)
    static func key() throws -> P256.Signing.PrivateKey {
        try P256.Signing.PrivateKey(rawRepresentation: Data(repeating: 1, count: 32))
    }
    static func payload() throws -> ASExportedCredentialData {
        let field: (String, ASImportableEditableField.FieldType) -> ASImportableEditableField = {
            .init(id: nil, fieldType: $1, value: $0)
        }
        let item = ASImportableItem(id: Data("generated-fixture-item".utf8),
            created: Date(timeIntervalSince1970: 1_800_000_000), lastModified: Date(timeIntervalSince1970: 1_800_000_000),
            title: "GENERATED FIXTURE — localhost", scope: .init(urls: [URL(string: "http://localhost")!]),
            credentials: [
                .basicAuthentication(.init(userName: field(username, .string), password: field(password, .concealedString))),
                .passkey(.init(credentialID: credentialID, relyingPartyIdentifier: "localhost",
                    userName: username, userDisplayName: "Generated Fixture", userHandle: userHandle,
                    key: try key().derRepresentation)),
            ])
        return ASExportedCredentialData(accounts: [.init(id: Data("generated-fixture-account".utf8),
            userName: username, email: "fixture@iwarden.test", collections: [], items: [item])],
            formatVersion: .v1, exporterRelyingPartyIdentifier: "localhost",
            exporterDisplayName: "iWarden Generated Fixture Peer", timestamp: .now)
    }

    enum Failure: Error { case unexpectedData }
    static func verify(_ payload: ASExportedCredentialData) throws {
        // Reject everything outside this public fixture. Never display imported
        // usernames, passwords, private keys, or arbitrary error descriptions.
        guard payload.formatVersion == .v1, payload.accounts.count == 1,
              payload.accounts[0].items.count == 1 else { throw Failure.unexpectedData }
        let credentials = payload.accounts[0].items[0].credentials
        guard credentials.count == 2 else { throw Failure.unexpectedData }
        var passwordMatched = false, passkeyMatched = false
        for credential in credentials {
            switch credential {
            case .basicAuthentication(let login):
                guard !passwordMatched, login.userName?.value == username,
                      login.password?.value == password else { throw Failure.unexpectedData }
                passwordMatched = true
            case .passkey(let passkey):
                guard !passkeyMatched, passkey.credentialID == credentialID,
                      passkey.userHandle == userHandle, passkey.relyingPartyIdentifier == "localhost"
                else { throw Failure.unexpectedData }
                let receivedKey = try P256.Signing.PrivateKey(derRepresentation: passkey.key)
                let challenge = Data(UUID().uuidString.utf8)
                let signature = try receivedKey.signature(for: challenge)
                guard try key().publicKey.isValidSignature(signature, for: challenge) else { throw Failure.unexpectedData }
                passkeyMatched = true
            default: throw Failure.unexpectedData
            }
        }
        guard passwordMatched, passkeyMatched else { throw Failure.unexpectedData }
    }
}
