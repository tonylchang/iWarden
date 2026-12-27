import CryptoKit
import Foundation
import WardenCrypto
import XCTest
@testable import WardenPortability

/// These files were produced by the unmodified official Bitwarden CLI, not
/// this package's exporter. See Fixtures/README.md for provenance/test keys.
final class OfficialExportFixtureTests: XCTestCase {
    private func data(_ kind: String) throws -> Data {
        let url = try XCTUnwrap(Bundle.module.url(forResource: "bitwarden-2026.2-\(kind)",
            withExtension: "json", subdirectory: "Fixtures"))
        return try Data(contentsOf: url)
    }

    func testOfficialAccountAndPasswordExportsMatchOfficialPlaintext() throws {
        let importer = BitwardenJSONImporter()
        let expected = try importer.parse(data("plaintext"))
        XCTAssertEqual(expected.items.count, 12)
        let key = try SymmetricCryptoKey(keyMaterial: Data(SHA512.hash(data:
            Data("iwarden fixture user key compatibility-user@iwarden.test".utf8))))
        // The official client's encrypted export uses storage order, while
        // its plaintext export sorts the same records by name.
        func normalized(_ vault: PortableVault) -> PortableVault {
            PortableVault(folders: vault.folders.sorted { $0.name < $1.name },
                items: vault.items.sorted { $0.name < $1.name })
        }
        XCTAssertEqual(normalized(try importer.parse(data("account"), unlock: .userKey(key))), normalized(expected))
        XCTAssertEqual(normalized(try importer.parse(data("password"), unlock: .password("fixture export password"))), normalized(expected))
    }

    func testOfficialCredentialMaterialIsUsableAfterImport() throws {
        let vault = try BitwardenJSONImporter().parse(data("plaintext"))
        let credentials = vault.items.flatMap { $0.login?.passkeys ?? [] }
        XCTAssertEqual(credentials.count, 2)
        for credential in credentials {
            var base64 = credential.keyValue.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
            base64 += String(repeating: "=", count: (4 - base64.count % 4) % 4)
            let der = try XCTUnwrap(Data(base64Encoded: base64))
            let key = try P256.Signing.PrivateKey(derRepresentation: der)
            let challenge = Data(repeating: 7, count: 32)
            XCTAssertTrue(key.publicKey.isValidSignature(try key.signature(for: challenge), for: challenge))
            XCTAssertTrue(try XCTUnwrap(credential.creationDate).contains("T"))
        }
        let ssh = try XCTUnwrap(vault.items.compactMap(\.sshKey).first)
        XCTAssertEqual(try SshKey(openSSHPrivateKey: ssh.privateKey).fingerprintSHA256, ssh.keyFingerprint)
    }

    func testReExportPreservesOfficialPasskeyAndSshFieldShapes() throws {
        let source = try data("plaintext")
        let vault = try BitwardenJSONImporter().parse(source)
        let encoded = try BitwardenJSONExporter(mode: .unencrypted).serialize(vault)
        let original = try XCTUnwrap(JSONSerialization.jsonObject(with: source) as? [String: Any])
        let output = try XCTUnwrap(JSONSerialization.jsonObject(with: encoded) as? [String: Any])
        let originalItems = try XCTUnwrap(original["items"] as? [[String: Any]])
        let outputItems = try XCTUnwrap(output["items"] as? [[String: Any]])
        for (before, after) in zip(originalItems, outputItems) {
            if let ssh = before["sshKey"] as? NSDictionary {
                XCTAssertEqual(after["sshKey"] as? NSDictionary, ssh)
            }
            if let login = before["login"] as? [String: Any], let passkeys = login["fido2Credentials"] as? NSArray,
               passkeys.count > 0 {
                XCTAssertEqual((after["login"] as? [String: Any])?["fido2Credentials"] as? NSArray, passkeys)
            }
        }
    }
}
