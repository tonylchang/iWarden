#if os(macOS)
import Foundation
import AuthenticationServices
import CryptoKit
import WardenAPI
import WardenCrypto
import WardenTestSupport
import XCTest
@testable import WardenPortability

/// Requires the disposable fixture and an unlocked, isolated official CLI.
/// Ordinary package CI still runs the checked-in official export corpus.
final class LiveOfficialClientTests: XCTestCase {
    private func setup() async throws -> (WardenClient, MasterPasswordLoginResult, [PortableItem]) {
        guard ProcessInfo.processInfo.environment["IWARDEN_BW_CLI"] != nil,
              ProcessInfo.processInfo.environment["BW_SESSION"] != nil else {
            throw XCTSkip("Run scripts/with_vaultwarden_fixture.sh scripts/check_bitwarden_compatibility.sh")
        }
        try await LiveVaultwarden.requireServer()
        let client = WardenClient(environment: .selfHosted(LiveVaultwarden.baseURL), session: LiveVaultwarden.session)
        let login = try await client.loginWithMasterPassword(email: "compatibility-user@iwarden.test",
            masterPassword: "fixture master password 2026!", deviceIdentifier: UUID().uuidString)
        let url = try XCTUnwrap(Bundle.module.url(forResource: "bitwarden-2026.2-plaintext", withExtension: "json", subdirectory: "Fixtures"))
        let source = try BitwardenJSONImporter().parse(Data(contentsOf: url))
        let credentials = source.items.filter { $0.sshKey != nil || !($0.login?.passkeys.isEmpty ?? true) }
        XCTAssertEqual(credentials.count, 2)
        return (client, login, credentials)
    }

    private func cli(_ arguments: [String], input: Data? = nil) throws -> Data {
        let path = try XCTUnwrap(ProcessInfo.processInfo.environment["IWARDEN_BW_CLI"])
        let process = Process()
        process.executableURL = URL(fileURLWithPath: path)
        process.arguments = arguments
        let output = Pipe()
        let error = Pipe()
        let stdin = Pipe()
        process.standardOutput = output
        process.standardError = error
        process.standardInput = input == nil ? FileHandle.nullDevice : stdin
        let ended = DispatchSemaphore(value: 0)
        process.terminationHandler = { _ in ended.signal() }
        try process.run()
        if let input {
            stdin.fileHandleForWriting.write(input)
            try stdin.fileHandleForWriting.close()
        }
        guard ended.wait(timeout: .now() + 45) == .success else {
            process.terminate()
            _ = ended.wait(timeout: .now() + 2)
            throw NSError(domain: "OfficialCLI.Timeout", code: 1)
        }
        let data = output.fileHandleForReading.readDataToEndOfFile()
        let diagnostics = error.fileHandleForReading.readDataToEndOfFile()
        guard process.terminationStatus == 0 else {
            // Generated fixture only. Keep the first diagnostic line so an
            // upstream rejection is actionable without logging any DTO.
            let firstLine = String(decoding: diagnostics, as: UTF8.self).split(separator: "\n").first.map { String($0.prefix(200)) } ?? "no diagnostic"
            throw NSError(domain: "OfficialCLI.Command", code: Int(process.terminationStatus),
                userInfo: [NSLocalizedDescriptionKey: "Official CLI \(arguments.first ?? "command") failed: \(firstLine)"])
        }
        return data
    }

    func testOfficialClientReadsAndEditsNativePerItemKeyCredentials() async throws {
        let (client, login, source) = try await setup()
        var created: [(String, PortableItem)] = []
        for var item in source {
            item.name = "Native interop \(UUID())"
            let contentKey = try SymmetricCryptoKey.generate()
            var request = try CipherEncoder(userKey: contentKey).encode(item)
            request.key = try login.userKey.encrypt(contentKey.keyMaterial).serialized
            let cipher = try await client.createCipher(request, accessToken: login.token.accessToken)
            created.append((cipher.id, item))
        }
        _ = try cli(["sync"])
        for (id, var expected) in created {
            var object = try XCTUnwrap(JSONSerialization.jsonObject(with: cli(["get", "item", id])) as? [String: Any])
            let plain = try JSONSerialization.data(withJSONObject: ["encrypted": false, "items": [object]])
            XCTAssertEqual(try BitwardenJSONImporter().parse(plain).items.first, expected)
            expected.name += " edited by official CLI"
            object["name"] = expected.name
            let input = try JSONSerialization.data(withJSONObject: object).base64EncodedData() + Data("\n".utf8)
            _ = try cli(["edit", "item", id], input: input)
            let sync = try await client.sync(accessToken: login.token.accessToken)
            let cipher = try XCTUnwrap(sync.ciphers.first { $0.id == id })
            XCTAssertEqual(try CipherDecoder(userKey: login.userKey).decodeItem(cipher, folderNames: [:]), expected)
        }
    }

    func testOfficialClientImportsNativeJsonWithoutLosingCredentials() async throws {
        let (client, login, source) = try await setup()
        let items = source.map { original in
            var item = original
            item.name = "JSON interop \(UUID())"
            return item
        }
        let export = try BitwardenJSONExporter(mode: .unencrypted).serialize(PortableVault(items: items))
        let file = FileManager.default.temporaryDirectory.appendingPathComponent("native-interop-\(UUID()).json")
        try export.write(to: file, options: [.atomic])
        defer { try? FileManager.default.removeItem(at: file) }
        _ = try cli(["import", "bitwardenjson", file.path])
        let sync = try await client.sync(accessToken: login.token.accessToken)
        let restored = try CipherDecoder(userKey: login.userKey).decode(ciphers: sync.ciphers, folders: sync.folders)
        for item in items {
            XCTAssertEqual(restored.items.first { $0.name == item.name }, item)
        }
    }

    func testAllFreshOfficialExportFormatsImportIdentically() async throws {
        let (_, login, _) = try await setup()
        let root = URL(fileURLWithPath: try XCTUnwrap(ProcessInfo.processInfo.environment["IWARDEN_FIXTURE_ARTIFACTS"]))
        func data(_ kind: String) throws -> Data {
            try Data(contentsOf: root.appendingPathComponent("official-\(kind).json"))
        }
        func normalized(_ vault: PortableVault) -> PortableVault {
            PortableVault(folders: vault.folders.sorted { $0.name < $1.name }, items: vault.items.sorted { $0.name < $1.name })
        }
        let importer = BitwardenJSONImporter()
        let expected = normalized(try importer.parse(data("plaintext")))
        XCTAssertGreaterThanOrEqual(expected.items.count, 12)
        XCTAssertEqual(normalized(try importer.parse(data("account"), unlock: .userKey(login.userKey))), expected)
        XCTAssertEqual(normalized(try importer.parse(data("password"), unlock: .password("fixture export password"))), expected)
    }

    func testNativeCEFPasskeysSurviveServerAndOfficialClientRoundTrip() async throws {
        let (client, login, _) = try await setup()
        let sync = try await client.sync(accessToken: login.token.accessToken)
        let source = try XCTUnwrap(CipherDecoder(userKey: login.userKey).decode(ciphers: sync.ciphers, folders: sync.folders)
            .items.first { $0.name == "iWarden Fixture Passkey" })
        let exported = try CredentialExchangeAdapter.write(.init(items: [source]), accountID: sync.profile.id, email: sync.profile.email)
        XCTAssertEqual(exported.data.accounts[0].items[0].credentials.filter {
            if case .passkey = $0 { return true }; return false
        }.count, 2)
        var imported = try CredentialExchangeAdapter.read(exported.data).vault.items[0]
        imported.name = "Native CEF interop \(UUID())"
        let itemKey = try SymmetricCryptoKey.generate()
        var request = try CipherEncoder(userKey: itemKey).encode(imported)
        request.key = try login.userKey.encrypt(itemKey.keyMaterial).serialized
        let created = try await client.createCipher(request, accessToken: login.token.accessToken)
        _ = try cli(["sync"])
        let object = try JSONSerialization.jsonObject(with: cli(["get", "item", created.id]))
        let bytes = try JSONSerialization.data(withJSONObject: ["encrypted": false, "items": [object]])
        let restored = try XCTUnwrap(BitwardenJSONImporter().parse(bytes).items.first)
        XCTAssertEqual(restored, imported)
        let nativeAgain = try CredentialExchangeAdapter.write(.init(items: [restored]), accountID: sync.profile.id, email: sync.profile.email)
        for (original, roundTrip) in zip(exported.data.accounts[0].items[0].credentials, nativeAgain.data.accounts[0].items[0].credentials) {
            if case .passkey(let a) = original, case .passkey(let b) = roundTrip {
                XCTAssertEqual(a, b)
                let key = try P256.Signing.PrivateKey(derRepresentation: b.key)
                let message = Data(repeating: 7, count: 69)
                XCTAssertTrue(key.publicKey.isValidSignature(try key.signature(for: message), for: message))
                XCTAssertTrue(restored.login?.passkeys.contains { $0.credentialId == BitwardenCredentialIdentifier.encode(b.credentialID) } == true)
            }
        }
        try await client.permanentlyDeleteCipher(id: created.id, accessToken: login.token.accessToken)
    }
}
#endif
