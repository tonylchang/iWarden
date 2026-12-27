import CryptoKit
import Foundation

/// An SSH private key parsed from the OpenSSH format Bitwarden stores in an
/// SSH-key cipher's `privateKey` field, able to produce the public-key blob,
/// the `SHA256:` fingerprint, and an SSH-format signature.
///
/// The signature path is the load-bearing one for the ssh-agent
/// (`docs/design/SSH_AGENT_SECURITY.md`): the agent holds the key and returns
/// signatures; the private key never crosses the socket. This type is that
/// hold-and-sign, with **no** API that emits raw private bytes.
///
/// Phase 1 supports Ed25519, ECDSA P-256/P-384 (native to CryptoKit), and RSA
/// (CRT exponents derived in `SshRSA.swift`, signing delegated to SecKey).
public struct SshKey: Sendable {
    public enum Algorithm: String, Sendable {
        case ed25519 = "ssh-ed25519"
        case ecdsaP256 = "ecdsa-sha2-nistp256"
        case ecdsaP384 = "ecdsa-sha2-nistp384"
        case rsa = "ssh-rsa"
    }

    private enum PrivateKey: Sendable {
        case ed25519(Curve25519.Signing.PrivateKey)
        case ecdsaP256(P256.Signing.PrivateKey)
        case ecdsaP384(P384.Signing.PrivateKey)
        case rsa(SshRSA.Components)
    }

    public let algorithm: Algorithm
    private let key: PrivateKey

    /// Parses an unencrypted `openssh-key-v1` private key (the form Bitwarden
    /// stores — the vault already encrypts it at rest, so the SSH-level cipher
    /// is `none`). A passphrase-encrypted key is rejected: the vault is the key
    /// custody boundary, not an SSH passphrase.
    public init(openSSHPrivateKey pem: String) throws {
        let blob = try Self.decodePEM(pem)
        var reader = SshWire.Reader(blob)

        let magic = try reader.readFixedBytes(15)                    // "openssh-key-v1\0"
        guard magic == Data("openssh-key-v1\u{0}".utf8) else {
            throw CryptoError.invalidSshKey(reason: "not an openssh-key-v1 blob")
        }
        let cipher = try reader.readStringUTF8()
        let kdf = try reader.readStringUTF8()
        _ = try reader.readString()                                  // kdfoptions
        guard cipher == "none", kdf == "none" else {
            throw CryptoError.invalidSshKey(reason: "passphrase-encrypted SSH keys are not supported")
        }
        let keyCount = try reader.readUInt32()
        guard keyCount == 1 else { throw CryptoError.invalidSshKey(reason: "expected exactly one key, got \(keyCount)") }
        _ = try reader.readString()                                  // public key (re-derived below)

        var priv = SshWire.Reader(try reader.readString())           // the (unencrypted) private section
        let check1 = try priv.readUInt32(), check2 = try priv.readUInt32()
        guard check1 == check2 else { throw CryptoError.invalidSshKey(reason: "private-section checkints differ") }

        let keyType = try priv.readStringUTF8()
        switch Algorithm(rawValue: keyType) {
        case .ed25519:
            _ = try priv.readString()                                // public key (32)
            var secret = try priv.readString()                       // seed(32) || public(32)
            defer { secret.zeroize() }
            guard secret.count == 64 else { throw CryptoError.invalidSshKey(reason: "ed25519 private length \(secret.count)") }
            var seed = Data(secret.prefix(32))
            defer { seed.zeroize() }
            self.algorithm = .ed25519
            self.key = .ed25519(try Curve25519.Signing.PrivateKey(rawRepresentation: seed))
        case .ecdsaP256:
            let curve = try priv.readStringUTF8()
            guard curve == "nistp256" else { throw CryptoError.invalidSshKey(reason: "unexpected ECDSA curve \(curve)") }
            _ = try priv.readString()                                // public point Q
            var scalar = try SshWire.fixedWidth(try priv.readString(), count: 32)
            defer { scalar.zeroize() }
            self.algorithm = .ecdsaP256
            self.key = .ecdsaP256(try P256.Signing.PrivateKey(rawRepresentation: scalar))
        case .ecdsaP384:
            let curve = try priv.readStringUTF8()
            guard curve == "nistp384" else { throw CryptoError.invalidSshKey(reason: "unexpected ECDSA curve \(curve)") }
            _ = try priv.readString()                                // public point Q
            var scalar = try SshWire.fixedWidth(try priv.readString(), count: 48)
            defer { scalar.zeroize() }
            self.algorithm = .ecdsaP384
            self.key = .ecdsaP384(try P384.Signing.PrivateKey(rawRepresentation: scalar))
        case .rsa:
            // Private RSA fields: n, e, d, iqmp, p, q (mpints).
            let n = try priv.readString()
            let e = try priv.readString()
            var d = try priv.readString(); defer { d.zeroize() }
            var iqmp = try priv.readString(); defer { iqmp.zeroize() }
            var p = try priv.readString(); defer { p.zeroize() }
            var q = try priv.readString(); defer { q.zeroize() }
            self.algorithm = .rsa
            self.key = .rsa(try SshRSA.components(
                n: Self.trimLeadingZeros(n), e: Self.trimLeadingZeros(e), d: d,
                iqmp: iqmp, p: p, q: q
            ))
        default:
            throw CryptoError.invalidSshKey(reason: "unsupported SSH key type \(keyType)")
        }
    }

    /// An mpint magnitude may carry a leading `0x00` sign byte; strip it for the
    /// SSH public-key encoding (which re-adds it via mpint) and for DER.
    private static func trimLeadingZeros(_ data: Data) -> Data {
        var bytes = data
        while bytes.first == 0, bytes.count > 1 { bytes = bytes.dropFirst() }
        return Data(bytes)
    }

    /// The SSH public-key blob (RFC 4253) — the exact bytes hashed for the
    /// fingerprint and listed by the agent's `REQUEST_IDENTITIES`.
    public var publicKeyBlob: Data {
        switch key {
        case .ed25519(let k):
            return SshWire.string(algorithm.rawValue) + SshWire.string(k.publicKey.rawRepresentation)
        case .ecdsaP256(let k):
            // rawRepresentation is X||Y (64); the SSH point is 0x04 || X || Y.
            let q = Data([0x04]) + k.publicKey.rawRepresentation
            return SshWire.string(algorithm.rawValue) + SshWire.string("nistp256") + SshWire.string(q)
        case .ecdsaP384(let k):
            let q = Data([0x04]) + k.publicKey.rawRepresentation     // X||Y (96) → 0x04||X||Y
            return SshWire.string(algorithm.rawValue) + SshWire.string("nistp384") + SshWire.string(q)
        case .rsa(let c):
            // ssh-rsa public blob: string "ssh-rsa" || mpint e || mpint n.
            return SshWire.string(algorithm.rawValue) + SshWire.mpint(c.e) + SshWire.mpint(c.n)
        }
    }

    /// The `authorized_keys` line without the trailing comment:
    /// `ssh-ed25519 AAAA…` / `ecdsa-sha2-nistp256 AAAA…`.
    public var publicKeyAuthorizedLine: String {
        "\(algorithm.rawValue) \(publicKeyBlob.base64EncodedString())"
    }

    /// The OpenSSH `SHA256:` fingerprint — base64 of SHA-256 over the public-key
    /// blob, unpadded, exactly as `ssh-keygen -l` prints it.
    public var fingerprintSHA256: String {
        let digest = SHA256.hash(data: publicKeyBlob)
        let b64 = Data(digest).base64EncodedString().replacingOccurrences(of: "=", with: "")
        return "SHA256:\(b64)"
    }

    /// An SSH signature blob over `data` (RFC 4253 §6.6): `string algorithm ||
    /// string signature`. This is what the agent returns for a `SIGN_REQUEST`.
    /// The private key is used only here, transiently. `flags` are the agent
    /// `SIGN_REQUEST` flags; they matter only for RSA, where they choose
    /// rsa-sha2-256 / rsa-sha2-512 (Ed25519/ECDSA ignore them).
    public func signature(over data: Data, flags: UInt32 = 0) throws -> Data {
        switch key {
        case .ed25519(let k):
            let sig = try k.signature(for: data)                     // 64 raw bytes
            return SshWire.string(algorithm.rawValue) + SshWire.string(sig)
        case .ecdsaP256(let k):
            // ecdsa-sha2-nistp256 signs SHA-256(data); CryptoKit hashes with
            // SHA-256 internally for `signature(for: Data)`. The inner blob is
            // `mpint r || mpint s`.
            let raw = try k.signature(for: data).rawRepresentation   // r(32) || s(32)
            return SshWire.string(algorithm.rawValue) + Self.ecdsaSignatureBlob(raw)
        case .ecdsaP384(let k):
            // ecdsa-sha2-nistp384 signs SHA-384(data) (CryptoKit's default for
            // P384); same `mpint r || mpint s` inner form.
            let raw = try k.signature(for: data).rawRepresentation   // r(48) || s(48)
            return SshWire.string(algorithm.rawValue) + Self.ecdsaSignatureBlob(raw)
        case .rsa(let c):
            guard let algo = SshRSA.signatureAlgorithm(forFlags: flags) else {
                // No SHA-2 flag set — refuse rather than produce a SHA-1
                // signature that modern servers reject.
                throw CryptoError.invalidSshKey(reason: "RSA signatures require SHA-2 flags (rsa-sha2-256 or rsa-sha2-512)")
            }
            let raw = try SshRSA.sign(secKey: c.secKey, message: data, algorithm: algo.secKey)
            return SshWire.string(algo.name) + SshWire.string(raw)
        }
    }

    /// Packs an ECDSA raw `r||s` (equal halves) as the SSH signature body
    /// `string(mpint r || mpint s)`.
    private static func ecdsaSignatureBlob(_ raw: Data) -> Data {
        let half = raw.count / 2
        let r = raw.prefix(half), s = raw.suffix(half)
        let inner = SshWire.mpint(Data(r)) + SshWire.mpint(Data(s))
        return SshWire.string(inner)
    }

    // MARK: - PEM

    private static let pemBegin = "-----BEGIN OPENSSH PRIVATE KEY-----"
    private static let pemEnd = "-----END OPENSSH PRIVATE KEY-----"

    private static func decodePEM(_ pem: String) throws -> Data {
        guard let b = pem.range(of: pemBegin), let e = pem.range(of: pemEnd), b.upperBound <= e.lowerBound else {
            throw CryptoError.invalidSshKey(reason: "missing OpenSSH PEM armor")
        }
        let body = pem[b.upperBound..<e.lowerBound]
            .split(whereSeparator: \.isNewline)
            .joined()
        guard let data = Data(base64Encoded: body) else {
            throw CryptoError.invalidSshKey(reason: "PEM body is not valid base64")
        }
        return data
    }

    /// Wraps an `openssh-key-v1` blob in PEM armor exactly as `ssh-keygen`
    /// writes it: base64 wrapped at 70 columns, trailing newline.
    static func armoredPEM(_ blob: Data) -> String {
        let base64 = Array(blob.base64EncodedString())
        let lines = stride(from: 0, to: base64.count, by: 70).map {
            String(base64[$0..<min($0 + 70, base64.count)])
        }
        return "\(pemBegin)\n\(lines.joined(separator: "\n"))\n\(pemEnd)\n"
    }

    /// Re-armors pasted OpenSSH private-key text into canonical PEM, repairing
    /// the whitespace mangling paste fields inflict (newlines stripped or
    /// collapsed to spaces). Returns nil when the armor is missing or the body
    /// is not base64 — it validates *shape* only; parse with
    /// ``init(openSSHPrivateKey:)`` to validate the key itself.
    public static func normalizedPEM(_ text: String) -> String? {
        guard let b = text.range(of: pemBegin), let e = text.range(of: pemEnd),
              b.upperBound <= e.lowerBound else { return nil }
        let body = String(text[b.upperBound..<e.lowerBound].filter { !$0.isWhitespace })
        guard !body.isEmpty, let blob = Data(base64Encoded: body) else { return nil }
        return armoredPEM(blob)
    }
}
