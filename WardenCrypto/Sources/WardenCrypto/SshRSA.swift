import Foundation
import Security

/// RSA support for the ssh-agent. OpenSSH stores an RSA private key as
/// `(n, e, d, iqmp, p, q)`, but `SecKey` wants a full PKCS#1 `RSAPrivateKey`
/// that also carries the CRT exponents `dp = d mod (p-1)` and `dq = d mod
/// (q-1)`. We derive those (pure big-integer arithmetic, not crypto), assemble
/// the PKCS#1 DER, and hand the actual signing to Apple's vetted `SecKey` — no
/// hand-rolled RSA. The signature hash follows the agent's sign flags
/// (rsa-sha2-256 / rsa-sha2-512), since bare `ssh-rsa` (SHA-1) is rejected by
/// modern servers.
enum SshRSA {
    /// The RSA parts needed to build the key and the SSH public blob.
    struct Components: @unchecked Sendable {
        let n: Data     // modulus (big-endian, minimal)
        let e: Data     // public exponent
        /// PKCS#1 RSAPrivateKey DER, for SecKey import. Held in `SecureBytes`
        /// so the private key material (d, p, q, dp, dq, iqmp) is scrubbed
        /// when the last reference is released — a plain `Data` would leave
        /// the full private key in freed heap memory for the session.
        let der: SecureBytes
        /// The imported SecKey, cached at parse time. `SecKey` is an immutable,
        /// thread-safe CF object (hence `@unchecked Sendable`). Caching avoids
        /// re-importing the DER on every signature — significant for an
        /// ssh-agent that signs frequently.
        let secKey: SecKey
    }

    /// Largest plausible RSA component, in bytes. A 16384-bit modulus is 2048
    /// bytes and nothing bigger is a real key; the SSH wire reader's own limit
    /// is 256 KiB, which is about field framing rather than key sanity.
    static let maxComponentBytes = 2048

    /// Assembles the components from the OpenSSH private-key fields, computing
    /// the CRT exponents. Inputs are big-endian mpint magnitudes.
    static func components(n: Data, e: Data, d: Data, iqmp: Data, p: Data, q: Data) throws -> Components {
        // `BigInt.mod` is bit-by-bit long division that allocates per bit, so
        // its cost is quadratic in the operand sizes. Left unbounded, a crafted
        // key whose `d` and `p` are padded to the 256 KiB wire cap turns the
        // two CRT derivations below into roughly twenty minutes of frozen main
        // thread. Reject implausible sizes before doing any arithmetic.
        for (name, field) in [("n", n), ("e", e), ("d", d), ("iqmp", iqmp), ("p", p), ("q", q)] {
            guard field.count <= maxComponentBytes else {
                throw CryptoError.invalidSshKey(
                    reason: "RSA component \(name) is \(field.count) bytes, over the \(maxComponentBytes)-byte limit"
                )
            }
        }
        let dp = BigInt.mod(d, BigInt.subtractOne(p))
        let dq = BigInt.mod(d, BigInt.subtractOne(q))
        var derData = Data(DER.sequence([
            DER.integer([0]),          // version
            DER.integer(Array(n)),
            DER.integer(Array(e)),
            DER.integer(Array(d)),
            DER.integer(Array(p)),
            DER.integer(Array(q)),
            DER.integer(dp),
            DER.integer(dq),
            DER.integer(Array(iqmp)),
        ]))
        // Capture into SecureBytes (which scrubs on deinit), then wipe the
        // transient copy — it contains the full private key.
        let secureDER = SecureBytes(derData)
        derData.zeroize()

        // Import the SecKey once, at parse time. Previously sign() re-imported
        // the DER on every signature — wasteful for an ssh-agent under load.
        var importError: Unmanaged<CFError>?
        let attributes: [CFString: Any] = [
            kSecAttrKeyType: kSecAttrKeyTypeRSA,
            kSecAttrKeyClass: kSecAttrKeyClassPrivate,
        ]
        var derCopy = secureDER.data
        defer { derCopy.zeroize() }
        guard let secKey = SecKeyCreateWithData(derCopy as CFData, attributes as CFDictionary, &importError) else {
            throw CryptoError.invalidSshKey(reason: "RSA key import failed")
        }

        return Components(n: n, e: e, der: secureDER, secKey: secKey)
    }

    /// The SSH signature algorithm name for a `SIGN_REQUEST`'s flags.
    /// `SSH_AGENT_RSA_SHA2_256 = 2`, `SSH_AGENT_RSA_SHA2_512 = 4`.
    /// Returns nil when no SHA-2 flag is set — bare `ssh-rsa` (SHA-1) is
    /// refused rather than silently produced, since modern servers reject it
    /// and SHA-1 signatures are a downgrade.
    static func signatureAlgorithm(forFlags flags: UInt32) -> (name: String, secKey: SecKeyAlgorithm)? {
        if flags & 4 != 0 { return ("rsa-sha2-512", .rsaSignatureMessagePKCS1v15SHA512) }
        if flags & 2 != 0 { return ("rsa-sha2-256", .rsaSignatureMessagePKCS1v15SHA256) }
        return nil // SHA-1 (ssh-rsa) refused — caller must require SHA-2 flags
    }

    /// Signs `message` with the cached SecKey, returning the raw RSA signature
    /// bytes (the caller wraps them in the SSH signature blob).
    static func sign(secKey: SecKey, message: Data, algorithm: SecKeyAlgorithm) throws -> Data {
        var error: Unmanaged<CFError>?
        guard let signature = SecKeyCreateSignature(secKey, algorithm, message as CFData, &error) else {
            throw CryptoError.invalidSshKey(reason: "RSA signing failed")
        }
        return signature as Data
    }
}

/// Minimal big-endian big-integer arithmetic — just the modulo and subtract-one
/// needed to derive the CRT exponents. Not constant-time; it only touches the
/// (already-decrypted, in-memory) key components, and the sensitive RSA
/// operation itself is done by SecKey.
enum BigInt {
    /// `a - 1` for a positive big-endian magnitude.
    static func subtractOne(_ a: Data) -> [UInt8] {
        var bytes = Array(a)
        var i = bytes.count - 1
        while i >= 0 {
            if bytes[i] > 0 { bytes[i] -= 1; break }
            bytes[i] = 0xFF; i -= 1
        }
        return normalize(bytes)
    }

    /// `dividend mod divisor`, big-endian, via binary long division.
    static func mod(_ dividend: Data, _ divisor: [UInt8]) -> [UInt8] {
        let d = normalize(divisor)
        guard !d.isEmpty else { return [] }                 // mod 0 → 0 (not reachable here)
        var rem: [UInt8] = []
        for byte in dividend {
            for shift in stride(from: 7, through: 0, by: -1) {
                let bit = (byte >> UInt8(shift)) & 1
                rem = shiftLeftOne(rem, addingBit: bit)
                if compare(rem, d) >= 0 { rem = subtract(rem, d) }
            }
        }
        return rem.isEmpty ? [0] : rem
    }

    // MARK: helpers (big-endian, minimal — no leading zeros)

    private static func normalize(_ a: [UInt8]) -> [UInt8] {
        var bytes = a
        while bytes.first == 0 { bytes.removeFirst() }
        return bytes
    }

    /// `a * 2 + bit`.
    private static func shiftLeftOne(_ a: [UInt8], addingBit bit: UInt8) -> [UInt8] {
        var result = [UInt8]()
        result.reserveCapacity(a.count + 1)
        var carry = bit
        for byte in a.reversed() {
            let doubled = UInt16(byte) << 1 | UInt16(carry)
            result.append(UInt8(doubled & 0xFF))
            carry = UInt8(doubled >> 8)
        }
        if carry != 0 { result.append(carry) }
        return normalize(result.reversed())
    }

    /// -1 / 0 / 1 for a<b / a==b / a>b.
    private static func compare(_ a: [UInt8], _ b: [UInt8]) -> Int {
        if a.count != b.count { return a.count < b.count ? -1 : 1 }
        for (x, y) in zip(a, b) where x != y { return x < y ? -1 : 1 }
        return 0
    }

    /// `a - b`, requires `a >= b`.
    private static func subtract(_ a: [UInt8], _ b: [UInt8]) -> [UInt8] {
        var result = [UInt8]()
        result.reserveCapacity(a.count)
        var borrow = 0
        let bPadded = [UInt8](repeating: 0, count: a.count - b.count) + b
        for (x, y) in zip(a, bPadded).reversed() {
            var diff = Int(x) - Int(y) - borrow
            if diff < 0 { diff += 256; borrow = 1 } else { borrow = 0 }
            result.append(UInt8(diff))
        }
        return normalize(result.reversed())
    }
}

/// Just enough ASN.1 DER to build a PKCS#1 `RSAPrivateKey`.
private enum DER {
    /// An unsigned INTEGER: minimal big-endian, with a leading `0x00` when the
    /// high bit is set so it isn't read as negative.
    static func integer(_ magnitude: [UInt8]) -> [UInt8] {
        var bytes = magnitude
        while bytes.first == 0 && bytes.count > 1 { bytes.removeFirst() }
        if let first = bytes.first, first & 0x80 != 0 { bytes.insert(0, at: 0) }
        return [0x02] + length(bytes.count) + bytes
    }

    static func sequence(_ elements: [[UInt8]]) -> [UInt8] {
        let body = elements.flatMap { $0 }
        return [0x30] + length(body.count) + body
    }

    /// DER definite-length encoding.
    private static func length(_ n: Int) -> [UInt8] {
        if n < 0x80 { return [UInt8(n)] }
        var value = n
        var bytes = [UInt8]()
        while value > 0 { bytes.insert(UInt8(value & 0xFF), at: 0); value >>= 8 }
        return [UInt8(0x80 | bytes.count)] + bytes
    }
}
