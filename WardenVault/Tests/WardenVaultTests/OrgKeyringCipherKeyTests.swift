import XCTest
import WardenCrypto
@testable import WardenVault

/// The per-cipher-key overload of `OrgKeyring.contentKey`: an item that carries
/// its own wrapped key ("cipher key encryption", the current Bitwarden default)
/// must decrypt under that unwrapped key, not the org/user key directly.
final class OrgKeyringCipherKeyTests: XCTestCase {
    /// Wraps `key`'s raw material under `wrappingKey`, as a cipher's `key`
    /// EncString is stored.
    private func wrap(_ key: SymmetricCryptoKey, under wrappingKey: SymmetricCryptoKey) throws -> String {
        try key.withKeyMaterial { try wrappingKey.encrypt($0).serialized }
    }

    func testUnwrapsThePerCipherKeyForAPersonalItem() throws {
        let userKey = try SymmetricCryptoKey.generate()
        let perCipherKey = try SymmetricCryptoKey.generate()
        let wrapped = try wrap(perCipherKey, under: userKey)
        // A field the item stores is encrypted under its own per-cipher key.
        let field = try perCipherKey.encrypt(Data("s3cret".utf8)).serialized

        let resolved = OrgKeyring().contentKey(
            forOrganization: nil, cipherKey: wrapped, userKey: userKey
        )
        let unwrapped = try XCTUnwrap(resolved)
        XCTAssertEqual(try unwrapped.decryptUTF8(EncString(parsing: field)), "s3cret")
        // The user key alone must NOT decrypt it — proving the overload didn't
        // just hand back the base key (the EncString-2 MAC fails first).
        XCTAssertThrowsError(try userKey.decryptUTF8(EncString(parsing: field)))
    }

    func testFallsBackToTheBaseKeyWhenNoPerCipherKey() throws {
        let userKey = try SymmetricCryptoKey.generate()
        let field = try userKey.encrypt(Data("plain".utf8)).serialized

        let resolved = OrgKeyring().contentKey(
            forOrganization: nil, cipherKey: nil, userKey: userKey
        )
        let base = try XCTUnwrap(resolved)
        XCTAssertEqual(try base.decryptUTF8(EncString(parsing: field)), "plain")
    }

    func testMalformedPerCipherKeyFailsClosed() throws {
        let userKey = try SymmetricCryptoKey.generate()
        let resolved = OrgKeyring().contentKey(
            forOrganization: nil, cipherKey: "not-an-encstring", userKey: userKey
        )
        XCTAssertNil(resolved, "corruption must not be treated as an absent content key")
    }
}
