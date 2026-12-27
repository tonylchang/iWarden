import CryptoKit
import Security
import Foundation
import XCTest
@testable import WardenCrypto

/// Reference vectors generated with the system `ssh-keygen` (unencrypted keys):
///
///     ssh-keygen -t ed25519 -N "" -C iwarden-test-ed25519 -f k_ed
///     ssh-keygen -t ecdsa -b 256 -N "" -C iwarden-test-ecdsa -f k_ec
///     ssh-keygen -l -f k_ed.pub   # SHA256 fingerprint
///
/// The public-key base64 and the `SHA256:` fingerprint below are ssh-keygen's
/// own output, so parsing + public-key encoding + fingerprinting are checked
/// against OpenSSH, not against our own re-implementation. Signing is checked by
/// decoding the SSH signature blob and verifying it with CryptoKit's public key.
final class SshKeyTests: XCTestCase {
    // MARK: Ed25519

    private let ed25519PEM = """
    -----BEGIN OPENSSH PRIVATE KEY-----
    b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
    QyNTUxOQAAACBLFAe7jqFCa0Je98bkgF1Tx/w7C/KUhZWvbkxVZHv9ggAAAJgTDn7LEw5+
    ywAAAAtzc2gtZWQyNTUxOQAAACBLFAe7jqFCa0Je98bkgF1Tx/w7C/KUhZWvbkxVZHv9gg
    AAAEAlQQpsjEsfOL5U+qHGX7yYd8/MphoIgvnG/fgWnBRaL0sUB7uOoUJrQl73xuSAXVPH
    /DsL8pSFla9uTFVke/2CAAAAFGl3YXJkZW4tdGVzdC1lZDI1NTE5AQ==
    -----END OPENSSH PRIVATE KEY-----
    """
    private let ed25519PubB64 = "AAAAC3NzaC1lZDI1NTE5AAAAIEsUB7uOoUJrQl73xuSAXVPH/DsL8pSFla9uTFVke/2C"
    private let ed25519Fingerprint = "SHA256:oex8ipM/hp74xWdFFaMI/bqVT4+i4LMkHRtVZBDFvEk"

    // MARK: ECDSA P-256

    private let ecdsaPEM = """
    -----BEGIN OPENSSH PRIVATE KEY-----
    b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAaAAAABNlY2RzYS
    1zaGEyLW5pc3RwMjU2AAAACG5pc3RwMjU2AAAAQQT8KrYopxztchUAQJOXtbk2moiBxmqW
    NTTcPG87qDqL/eZLpdOnZPIg0irDEuPNvUitnGVAkTP0C+oankotdJk9AAAAsHXI9Q91yP
    UPAAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBPwqtiinHO1yFQBA
    k5e1uTaaiIHGapY1NNw8bzuoOov95kul06dk8iDSKsMS4829SK2cZUCRM/QL6hqeSi10mT
    0AAAAhAJNhpRQo4KJMMxYpLLhPx9+xRQP3rSkLOw4iIIQCOXrpAAAAEml3YXJkZW4tdGVz
    dC1lY2RzYQECAwQF
    -----END OPENSSH PRIVATE KEY-----
    """
    private let ecdsaPubB64 = "AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBPwqtiinHO1yFQBAk5e1uTaaiIHGapY1NNw8bzuoOov95kul06dk8iDSKsMS4829SK2cZUCRM/QL6hqeSi10mT0="
    private let ecdsaFingerprint = "SHA256:LODAx7ipJAHtKGisH24WEiY4k4kxvx0t2T0NM7qTiG4"

    // MARK: ECDSA P-384

    private let ecdsaP384PEM = """
    -----BEGIN OPENSSH PRIVATE KEY-----
    b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAiAAAABNlY2RzYS
    1zaGEyLW5pc3RwMzg0AAAACG5pc3RwMzg0AAAAYQTBVnAQcmgg+W7KrE7bmGQgZi37o+Vm
    TRnxLLQWYA90oNuF5O7xttVegowrSoMJl5K02Fh4h0GWXfdx1Zd6ZFHTD1TB34mVRVj8R6
    fuvupJYwYx8S/LMa/ufRCBqbj7GvAAAADgZWwZ7WVsGe0AAAATZWNkc2Etc2hhMi1uaXN0
    cDM4NAAAAAhuaXN0cDM4NAAAAGEEwVZwEHJoIPluyqxO25hkIGYt+6PlZk0Z8Sy0FmAPdK
    DbheTu8bbVXoKMK0qDCZeStNhYeIdBll33cdWXemRR0w9Uwd+JlUVY/Een7r7qSWMGMfEv
    yzGv7n0Qgam4+xrwAAAAMA+nHqq+NQqx/C/r35N+W0tl/l2oi3mI5Aw4uDQcI9ZWjTdMGt
    h6tsrEkwYEVneFhQAAABFpd2FyZGVuLXRlc3QtcDM4NAECAwQFBgc=
    -----END OPENSSH PRIVATE KEY-----
    """
    private let ecdsaP384PubB64 = "AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBMFWcBByaCD5bsqsTtuYZCBmLfuj5WZNGfEstBZgD3Sg24Xk7vG21V6CjCtKgwmXkrTYWHiHQZZd93HVl3pkUdMPVMHfiZVFWPxHp+6+6kljBjHxL8sxr+59EIGpuPsa8A=="
    private let ecdsaP384Fingerprint = "SHA256:3xghxA3lAQM79P8wTpvuQGuMvfA4gzKZ9QtsNMjBjfA"

    // MARK: RSA

    private let rsaPEM = """
    -----BEGIN OPENSSH PRIVATE KEY-----
    b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAABFwAAAAdzc2gtcn
    NhAAAAAwEAAQAAAQEAvPCLdKEBPxL/8zyYXLn2HSuY1L8qTV8a7FspKbnuqJk/WBPlDWFD
    MztBlH/x9HttWBoqcrXJnvkgOdR1Ef3J9UXtKMm98jWh5Ja8NRxSr1CpSouCnKRW2qX9VV
    QAZRxdaMBLl5No84zSIjo6J+4xdBthqMbR2HRrJHZ+1JXMqh+4GWaCRWdXbrNp5b3gfyPC
    zpgbSXpptiZFJD66a0I4gpd1PdKF3LA+QUTGLNT/yrtbIaVXCiDUy3V67X5SIDIxlKEj0v
    Qu+oXgVa8HIxV/TdB/Cd1JL9gacXpHkDIjawLb4Zs+EYg1eZqMYnyvxtZj29wSWNWdSjcg
    B0UwNViyOQAAA8jbAFyL2wBciwAAAAdzc2gtcnNhAAABAQC88It0oQE/Ev/zPJhcufYdK5
    jUvypNXxrsWykpue6omT9YE+UNYUMzO0GUf/H0e21YGipytcme+SA51HUR/cn1Re0oyb3y
    NaHklrw1HFKvUKlKi4KcpFbapf1VVABlHF1owEuXk2jzjNIiOjon7jF0G2GoxtHYdGskdn
    7UlcyqH7gZZoJFZ1dus2nlveB/I8LOmBtJemm2JkUkPrprQjiCl3U90oXcsD5BRMYs1P/K
    u1shpVcKINTLdXrtflIgMjGUoSPS9C76heBVrwcjFX9N0H8J3Ukv2BpxekeQMiNrAtvhmz
    4RiDV5moxifK/G1mPb3BJY1Z1KNyAHRTA1WLI5AAAAAwEAAQAAAQBJi0BdR4aarKSgY4fT
    IDeipyO4PCkVMN3j/qAJM+yoB+7WM/hGuwNTX89pJFxkE98+GgFH4Wb30HUwzXg8ZpNEO9
    HSvKSJMUMxHVNpQPsWbslW0PMoUffU6COyIR5+PQpHCgLin2iM1NW+qPeWL2tkjHv5HFr2
    bGqAKPe5fA3Mchx9RyoDBKSsfp/53Hmce90+WtUTelGirttUpFuiDYwWLqvVg74+ezO2n/
    YwSQagN6tJ4vElHpGzH7PzB0hCM2sbyUk/YCwh8t1CCnTjcj36w02TDLtpwSR2Z9gZNcpN
    yifd9PEI2WWDNFiaTx3AT2GPol8830mhpW02NLUSXMk5AAAAgQCZten8/ZNVxydRegW6jS
    6zEoAB/D2ocUxeCumfyYfACTK+TDx7MRP5g8HLStDUeJDNLdw1/wr47UrUsB+mdJ5Nh43D
    sbDf7VQL2RMaDnf21ZWtBU9IY7TTmW8TWonvG1r8RY+9XYF7MMjF2bMngfh7fL5xsZBe+x
    Sp/2IGFyUzPgAAAIEA71TScZSLDjsCS+m6oFK93u+RAVUjkYnD5cShhZTADnFGqpH8IdU0
    cCy1LFbv93D4Z//bN7UjS03sxsobY5kfBNG3fP4Rq0dzxx80BF/V6KHTCgzi+PzMfqFnsU
    6Aiy8AsCsXZ5BVDFuj+2dw9YkwcmqcwYVk6rUPpSHXuEqq2J8AAACBAMoZQnIC3LsH3WNX
    6Ujf2qnTL3Lsk/fa0ASUTWxUMtLxrUGwE5u+K+HPuOC+CeSh885yjRj4EQmVcawFutkT0B
    sgmR5DzPGLYZX7fvm2OzgMk6ljjisfysdPas/jgPLRKxP35ZJTvFbaENxWyomn3s3oRDRF
    6tyuaZV5KvY65w4nAAAAEGl3YXJkZW4tdGVzdC1yc2EBAg==
    -----END OPENSSH PRIVATE KEY-----
    """
    private let rsaPubB64 = "AAAAB3NzaC1yc2EAAAADAQABAAABAQC88It0oQE/Ev/zPJhcufYdK5jUvypNXxrsWykpue6omT9YE+UNYUMzO0GUf/H0e21YGipytcme+SA51HUR/cn1Re0oyb3yNaHklrw1HFKvUKlKi4KcpFbapf1VVABlHF1owEuXk2jzjNIiOjon7jF0G2GoxtHYdGskdn7UlcyqH7gZZoJFZ1dus2nlveB/I8LOmBtJemm2JkUkPrprQjiCl3U90oXcsD5BRMYs1P/Ku1shpVcKINTLdXrtflIgMjGUoSPS9C76heBVrwcjFX9N0H8J3Ukv2BpxekeQMiNrAtvhmz4RiDV5moxifK/G1mPb3BJY1Z1KNyAHRTA1WLI5"
    private let rsaFingerprint = "SHA256:pdX8wXe6w2O6UYn1mzddwpli34h/YSskM/HXQ0rQByU"

    func testRsaPublicKeyAndFingerprint() throws {
        let key = try SshKey(openSSHPrivateKey: rsaPEM)
        XCTAssertEqual(key.algorithm, .rsa)
        XCTAssertEqual(key.publicKeyBlob.base64EncodedString(), rsaPubB64)
        XCTAssertEqual(key.fingerprintSHA256, rsaFingerprint)
    }

    /// rsa-sha2-256 and -512 (per flags) both produce signatures that verify
    /// under the reconstructed RSA public key.
    func testRsaSignatureVerifies() throws {
        let key = try SshKey(openSSHPrivateKey: rsaPEM)
        // Reconstruct the RSA public key (SecKey) from the SSH public blob.
        var pub = SshWire.Reader(key.publicKeyBlob)
        _ = try pub.readString()                                     // "ssh-rsa"
        let e = try pub.readString(), n = try pub.readString()       // mpint e, n
        let publicKey = try makeRSAPublicKey(n: n, e: e)

        for (flags, secAlgo): (UInt32, SecKeyAlgorithm) in [
            (2, .rsaSignatureMessagePKCS1v15SHA256),
            (4, .rsaSignatureMessagePKCS1v15SHA512),
        ] {
            let message = Data("rsa transcript flags=\(flags)".utf8)
            let blob = try key.signature(over: message, flags: flags)
            var reader = SshWire.Reader(blob)
            XCTAssertEqual(try reader.readStringUTF8(), flags == 4 ? "rsa-sha2-512" : "rsa-sha2-256")
            let sig = try reader.readString()
            XCTAssertTrue(
                SecKeyVerifySignature(publicKey, secAlgo, message as CFData, sig as CFData, nil),
                "flags \(flags) signature must verify"
            )
        }
    }

    /// Reconstruct an RSA public SecKey from mpint n, e (strip mpint sign bytes,
    /// build PKCS#1 RSAPublicKey DER).
    private func makeRSAPublicKey(n: Data, e: Data) throws -> SecKey {
        func trim(_ d: Data) -> [UInt8] { var b = Array(d); while b.first == 0 { b.removeFirst() }; return b }
        func derInt(_ m: [UInt8]) -> [UInt8] {
            var b = m; if let f = b.first, f & 0x80 != 0 { b.insert(0, at: 0) }
            return [0x02] + derLen(b.count) + b
        }
        func derLen(_ k: Int) -> [UInt8] {
            if k < 0x80 { return [UInt8(k)] }
            var v = k, out = [UInt8](); while v > 0 { out.insert(UInt8(v & 0xFF), at: 0); v >>= 8 }
            return [UInt8(0x80 | out.count)] + out
        }
        let body = derInt(trim(n)) + derInt(trim(e))
        let der = Data([0x30] + derLen(body.count) + body)
        let attrs: [CFString: Any] = [kSecAttrKeyType: kSecAttrKeyTypeRSA, kSecAttrKeyClass: kSecAttrKeyClassPublic]
        guard let key = SecKeyCreateWithData(der as CFData, attrs as CFDictionary, nil) else {
            throw CryptoError.invalidSshKey(reason: "test RSA pubkey import failed")
        }
        return key
    }

    // MARK: Parsing / public key / fingerprint

    func testEd25519PublicKeyAndFingerprint() throws {
        let key = try SshKey(openSSHPrivateKey: ed25519PEM)
        XCTAssertEqual(key.algorithm, .ed25519)
        XCTAssertEqual(key.publicKeyAuthorizedLine, "ssh-ed25519 \(ed25519PubB64)")
        XCTAssertEqual(key.publicKeyBlob.base64EncodedString(), ed25519PubB64)
        XCTAssertEqual(key.fingerprintSHA256, ed25519Fingerprint)
    }

    func testEcdsaPublicKeyAndFingerprint() throws {
        let key = try SshKey(openSSHPrivateKey: ecdsaPEM)
        XCTAssertEqual(key.algorithm, .ecdsaP256)
        XCTAssertEqual(key.publicKeyAuthorizedLine, "ecdsa-sha2-nistp256 \(ecdsaPubB64)")
        XCTAssertEqual(key.publicKeyBlob.base64EncodedString(), ecdsaPubB64)
        XCTAssertEqual(key.fingerprintSHA256, ecdsaFingerprint)
    }

    func testEcdsaP384PublicKeyAndFingerprint() throws {
        let key = try SshKey(openSSHPrivateKey: ecdsaP384PEM)
        XCTAssertEqual(key.algorithm, .ecdsaP384)
        XCTAssertEqual(key.publicKeyAuthorizedLine, "ecdsa-sha2-nistp384 \(ecdsaP384PubB64)")
        XCTAssertEqual(key.publicKeyBlob.base64EncodedString(), ecdsaP384PubB64)
        XCTAssertEqual(key.fingerprintSHA256, ecdsaP384Fingerprint)
    }

    func testEcdsaP384SignatureVerifies() throws {
        let key = try SshKey(openSSHPrivateKey: ecdsaP384PEM)
        let message = Data("ssh transcript — p384".utf8)
        let blob = try key.signature(over: message)

        var reader = SshWire.Reader(blob)
        XCTAssertEqual(try reader.readStringUTF8(), "ecdsa-sha2-nistp384")
        var inner = SshWire.Reader(try reader.readString())
        XCTAssertTrue(reader.isAtEnd)
        let r = try mpintMagnitude(inner.readString(), width: 48)
        let s = try mpintMagnitude(inner.readString(), width: 48)
        XCTAssertTrue(inner.isAtEnd)

        var pub = SshWire.Reader(key.publicKeyBlob)
        _ = try pub.readString()                                     // "ecdsa-sha2-nistp384"
        _ = try pub.readString()                                     // "nistp384"
        let q = try pub.readString()                                 // 0x04 || X || Y
        let publicKey = try P384.Signing.PublicKey(x963Representation: q)
        let signature = try P384.Signing.ECDSASignature(rawRepresentation: r + s)
        XCTAssertTrue(publicKey.isValidSignature(signature, for: message))
    }

    // MARK: Signing round-trips (decode the SSH blob, verify with CryptoKit)

    func testEd25519SignatureVerifies() throws {
        let key = try SshKey(openSSHPrivateKey: ed25519PEM)
        let message = Data("ssh transcript hash — ed25519".utf8)
        let blob = try key.signature(over: message)

        var reader = SshWire.Reader(blob)
        XCTAssertEqual(try reader.readStringUTF8(), "ssh-ed25519")
        let sig = try reader.readString()
        XCTAssertTrue(reader.isAtEnd, "no trailing bytes after the signature")
        XCTAssertEqual(sig.count, 64)

        // Reconstruct the public key from the SSH public-key blob and verify.
        var pub = SshWire.Reader(key.publicKeyBlob)
        _ = try pub.readString()                                     // "ssh-ed25519"
        let pubBytes = try pub.readString()
        let publicKey = try Curve25519.Signing.PublicKey(rawRepresentation: pubBytes)
        XCTAssertTrue(publicKey.isValidSignature(sig, for: message))
    }

    func testEcdsaSignatureVerifies() throws {
        let key = try SshKey(openSSHPrivateKey: ecdsaPEM)
        let message = Data("ssh transcript hash — ecdsa".utf8)
        let blob = try key.signature(over: message)

        var reader = SshWire.Reader(blob)
        XCTAssertEqual(try reader.readStringUTF8(), "ecdsa-sha2-nistp256")
        var inner = SshWire.Reader(try reader.readString())
        XCTAssertTrue(reader.isAtEnd)
        let r = try mpintMagnitude(inner.readString(), width: 32)
        let s = try mpintMagnitude(inner.readString(), width: 32)
        XCTAssertTrue(inner.isAtEnd)

        var pub = SshWire.Reader(key.publicKeyBlob)
        _ = try pub.readString()                                     // "ecdsa-sha2-nistp256"
        _ = try pub.readString()                                     // "nistp256"
        let q = try pub.readString()                                 // 0x04 || X || Y
        let publicKey = try P256.Signing.PublicKey(x963Representation: q)
        let signature = try P256.Signing.ECDSASignature(rawRepresentation: r + s)
        XCTAssertTrue(publicKey.isValidSignature(signature, for: message))
    }

    /// Two independent messages must yield different signatures (sanity that we
    /// sign the message, not a constant).
    func testSignatureDependsOnMessage() throws {
        let key = try SshKey(openSSHPrivateKey: ed25519PEM)
        let a = try key.signature(over: Data("one".utf8))
        let b = try key.signature(over: Data("two".utf8))
        XCTAssertNotEqual(a, b)
    }

    // MARK: Rejections

    func testRejectsGarbage() {
        XCTAssertThrowsError(try SshKey(openSSHPrivateKey: "not a key"))
    }

    func testRejectsNonOpenSSHPEM() {
        let pem = "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----"
        XCTAssertThrowsError(try SshKey(openSSHPrivateKey: pem))
    }

    func testRejectsPassphraseEncryptedKey() throws {
        // A key whose cipher/kdf are not "none" must be refused: the vault, not
        // an SSH passphrase, is the custody boundary.
        let encrypted = try sshKeygenEncryptedEd25519()
        XCTAssertThrowsError(try SshKey(openSSHPrivateKey: encrypted)) { error in
            guard case CryptoError.invalidSshKey = error else { return XCTFail("wrong error: \(error)") }
        }
    }

    // MARK: helpers

    /// An SSH mpint back to a fixed-width big-endian magnitude, for CryptoKit's
    /// raw r||s representation.
    private func mpintMagnitude(_ bytes: Data, width: Int) throws -> Data {
        var b = bytes
        while b.first == 0x00 { b = b.dropFirst() }
        XCTAssertLessThanOrEqual(b.count, width)
        return Data(repeating: 0, count: width - b.count) + b
    }

    /// Builds a passphrase-encrypted ed25519 key on the fly so the rejection
    /// test doesn't hard-code a second vector. Skips if ssh-keygen is absent.
    private func sshKeygenEncryptedEd25519() throws -> String {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("iwarden-sshtest-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let keyPath = dir.appendingPathComponent("enc")
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/bin/ssh-keygen")
        proc.arguments = ["-t", "ed25519", "-N", "passphrase123", "-f", keyPath.path, "-q"]
        do { try proc.run() } catch { throw XCTSkip("ssh-keygen unavailable: \(error)") }
        proc.waitUntilExit()
        guard proc.terminationStatus == 0 else { throw XCTSkip("ssh-keygen failed") }
        return try String(contentsOf: keyPath, encoding: .utf8)
    }
}
