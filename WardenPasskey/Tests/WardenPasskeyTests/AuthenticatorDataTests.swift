import CryptoKit
import Foundation
import XCTest
@testable import WardenPasskey

final class AuthenticatorDataTests: XCTestCase {
    private let rpId = "example.com"

    func testNoAttestationLayout() {
        let authData = AuthenticatorData.build(
            rpId: rpId,
            flags: [.userPresence, .userVerification],
            signCount: 0x01020304
        )

        // 32 (rpIdHash) + 1 (flags) + 4 (signCount) = 37 bytes.
        XCTAssertEqual(authData.count, 37)

        let expectedHash = Data(SHA256.hash(data: Data(rpId.utf8)))
        XCTAssertEqual(authData.prefix(32), expectedHash)

        let bytes = [UInt8](authData)
        XCTAssertEqual(bytes[32], 0x05)                       // UP | UV, no AT
        XCTAssertEqual(Array(bytes[33..<37]), [0x01, 0x02, 0x03, 0x04])
    }

    func testAttestedCredentialDataLayout() throws {
        let aaguid = PasskeyAuthenticator.bitwardenAAGUID
        let credentialId = Data((0..<20).map { UInt8($0) })
        let key = P256.Signing.PrivateKey()
        let cose = try COSEKey.es256(publicKey: key.publicKey)

        let attested = try AuthenticatorData.attestedCredentialData(
            aaguid: aaguid,
            credentialId: credentialId,
            cosePublicKey: cose
        )
        let authData = AuthenticatorData.build(
            rpId: rpId,
            flags: [.userPresence, .userVerification],
            signCount: 0,
            attestedCredentialData: attested
        )

        // 37 base + 16 aaguid + 2 idLen + 20 id + cose.
        XCTAssertEqual(authData.count, 37 + 16 + 2 + credentialId.count + cose.count)

        let bytes = [UInt8](authData)
        XCTAssertEqual(bytes[32], 0x45)                       // AT | UV | UP

        // rpIdHash matches SHA256(rpId).
        XCTAssertEqual(authData.prefix(32), Data(SHA256.hash(data: Data(rpId.utf8))))

        // Attested block: aaguid, then a 2-byte big-endian id length.
        let attestedStart = 37
        XCTAssertEqual(Array(bytes[attestedStart..<attestedStart + 16]), [UInt8](aaguid))
        let idLen = Int(bytes[attestedStart + 16]) << 8 | Int(bytes[attestedStart + 17])
        XCTAssertEqual(idLen, credentialId.count)
        let idStart = attestedStart + 18
        XCTAssertEqual(Array(bytes[idStart..<idStart + credentialId.count]), [UInt8](credentialId))

        // The remaining bytes are the COSE key verbatim.
        XCTAssertEqual(authData.suffix(cose.count), cose)
    }

    func testATFlagForcedConsistentWithPayload() throws {
        // Passing AT without attested data: the flag is cleared.
        let noAttested = AuthenticatorData.build(
            rpId: rpId,
            flags: [.userPresence, .attestedCredentialData],
            signCount: 0
        )
        XCTAssertEqual([UInt8](noAttested)[32] & 0x40, 0)

        // Passing attested data without AT in flags: the flag is set.
        let attested = try AuthenticatorData.attestedCredentialData(
            aaguid: PasskeyAuthenticator.bitwardenAAGUID,
            credentialId: Data([1, 2, 3, 4]),
            cosePublicKey: try COSEKey.es256(x: Data(repeating: 1, count: 32),
                                             y: Data(repeating: 2, count: 32))
        )
        let withAttested = AuthenticatorData.build(
            rpId: rpId,
            flags: [.userPresence],
            signCount: 0,
            attestedCredentialData: attested
        )
        XCTAssertEqual([UInt8](withAttested)[32] & 0x40, 0x40)
    }

    func testRejectsWrongAAGUIDLength() {
        XCTAssertThrowsError(try AuthenticatorData.attestedCredentialData(
            aaguid: Data(repeating: 0, count: 15),
            credentialId: Data([1]),
            cosePublicKey: Data()
        )) { error in
            XCTAssertEqual(error as? PasskeyError, .invalidAAGUIDLength(actual: 15))
        }
    }

    func testRejectsEmptyCredentialId() {
        XCTAssertThrowsError(try AuthenticatorData.attestedCredentialData(
            aaguid: PasskeyAuthenticator.bitwardenAAGUID,
            credentialId: Data(),
            cosePublicKey: Data()
        )) { error in
            XCTAssertEqual(error as? PasskeyError, .invalidCredentialIdLength(actual: 0))
        }
    }
}
