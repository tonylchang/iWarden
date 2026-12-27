import CryptoKit
import Foundation

/// The signature algorithm a passkey uses. Stored passkeys are
/// self-describing — the PKCS#8 `keyValue` carries the algorithm OID — so
/// assertion-time dispatch detects the algorithm from the key bytes rather
/// than trusting a metadata field.
public enum PasskeyAlgorithm: String, Sendable, CaseIterable {
    /// ECDSA over P-256 with SHA-256 (COSE alg -7). The WebAuthn default.
    case es256 = "ES256"
    /// EdDSA over Ed25519 (COSE alg -8). Smaller keys, faster signatures.
    case edDSA = "EdDSA"

    /// Bitwarden `keyAlgorithm` metadata value stored alongside the credential.
    public var bitwardenKeyAlgorithm: String {
        switch self {
        case .es256: return "ECDSA"
        case .edDSA: return "EdDSA"
        }
    }

    /// Bitwarden `keyCurve` metadata value.
    public var bitwardenKeyCurve: String {
        switch self {
        case .es256: return "P-256"
        case .edDSA: return "Ed25519"
        }
    }

    /// The COSE algorithm identifier (RFC 9053): ES256 = -7, EdDSA = -8.
    public var coseIdentifier: Int {
        switch self {
        case .es256: return -7
        case .edDSA: return -8
        }
    }

    /// Picks the algorithm for a new passkey from the COSE identifiers the
    /// relying party offers (as delivered by the system, which may already
    /// have intersected them with what the platform supports). The user's
    /// preference wins when offered; otherwise the other supported algorithm
    /// is used, ES256 first. Returns nil when neither is offered: an empty
    /// list means "nothing we can mint", never "no constraint" (minting
    /// anyway wrote unusable credentials to the vault; Round 2 finding C.4).
    public static func negotiate(preferred: PasskeyAlgorithm, offered: [Int]) -> PasskeyAlgorithm? {
        if offered.contains(preferred.coseIdentifier) { return preferred }
        return [PasskeyAlgorithm.es256, .edDSA].first { offered.contains($0.coseIdentifier) }
    }

    /// Detects the algorithm from a PKCS#8 DER private key. Ed25519 has a
    /// fixed 48-byte RFC 8410 structure; anything else is attempted as P-256
    /// (CryptoKit's P-256 init validates the DER and throws on mismatch).
    public static func detect(fromPKCS8 der: Data) -> PasskeyAlgorithm {
        Ed25519Credential.isEd25519PKCS8(der) ? .edDSA : .es256
    }
}

/// A headless WebAuthn/FIDO2 authenticator: creates ("register") and uses
/// ("assert") passkeys, producing the exact byte structures Apple's AutoFill
/// APIs and relying parties expect. Supports P-256 (ES256) and Ed25519 (EdDSA).
///
/// It holds no state and no secrets; the caller owns storage of the private
/// key (as PKCS#8 base64url — Bitwarden's `keyValue`).
public struct PasskeyAuthenticator: Sendable {
    /// Bitwarden's authenticator AAGUID (`d548826e-79b4-db40-a3d8-11116f7e8349`),
    /// reused so passkeys round-trip with the user's other Bitwarden clients.
    public static let bitwardenAAGUID = Data([
        0xd5, 0x48, 0x82, 0x6e, 0x79, 0xb4, 0xdb, 0x40,
        0xa3, 0xd8, 0x11, 0x11, 0x6f, 0x7e, 0x83, 0x49,
    ])

    /// The 16-byte AAGUID stamped into attested credential data.
    public let aaguid: Data

    /// Creates an authenticator. Defaults to Bitwarden's AAGUID for cross-client
    /// parity. Throws if a custom AAGUID is not 16 bytes.
    public init(aaguid: Data = PasskeyAuthenticator.bitwardenAAGUID) throws {
        guard aaguid.count == 16 else { throw PasskeyError.invalidAAGUIDLength(actual: aaguid.count) }
        self.aaguid = aaguid
    }

    /// The result of ``makeCredential(rpId:userHandle:credentialId:signCount:userPresence:userVerification:backupEligible:backupState:)`` —
    /// everything registration needs to persist and to answer the RP.
    public struct CredentialRegistration: Sendable {
        /// The new credential id (16–32 random bytes unless supplied).
        public let credentialId: Data
        /// The private key as PKCS#8 DER — store base64url as `keyValue`.
        public let privateKeyPKCS8: Data
        /// The credential public key as COSE_Key CBOR.
        public let publicKeyCOSE: Data
        /// The registration authenticatorData (AT flag set).
        public let authenticatorData: Data
        /// The "none"-format attestation object (CBOR) returned to the RP.
        public let attestationObject: Data

        /// `credentialId` as unpadded base64url.
        public var credentialIdBase64URL: String { credentialId.base64URLEncodedString }
        /// `privateKeyPKCS8` as unpadded base64url — Bitwarden's `keyValue`.
        public var privateKeyPKCS8Base64URL: String { privateKeyPKCS8.base64URLEncodedString }
    }

    /// The result of ``assert(privateKeyPKCS8:rpId:clientDataHash:signCount:userPresence:userVerification:backupEligible:backupState:)``.
    public struct AssertionResult: Sendable {
        /// The assertion authenticatorData (no AT flag).
        public let authenticatorData: Data
        /// The signature over `authenticatorData ‖ clientDataHash`. Format
        /// depends on the key algorithm: DER-encoded ECDSA-SHA256 for P-256,
        /// raw 64-byte Ed25519 for EdDSA.
        public let signature: Data
    }

    /// Registers a new passkey: generates a keypair in the requested
    /// algorithm and builds its attested credential data, registration
    /// authenticatorData, and a "none" attestation object.
    ///
    /// - Parameters:
    ///   - algorithm: the signature algorithm (default `.es256`).
    ///   - rpId: the relying-party id (site domain).
    ///   - userHandle: the WebAuthn user handle (retained by the caller for
    ///     storage; not embedded in attested data).
    ///   - credentialId: an explicit id, or `nil` to generate 32 random bytes.
    ///   - signCount: the initial counter (Bitwarden uses 0).
    ///   - userPresence / userVerification / backupEligible / backupState:
    ///     flag bits. Defaults model a synced, verified, discoverable passkey.
    public func makeCredential(
        algorithm: PasskeyAlgorithm = .es256,
        rpId: String,
        userHandle: Data,
        credentialId: Data? = nil,
        signCount: UInt32 = 0,
        userPresence: Bool = true,
        userVerification: Bool = true,
        backupEligible: Bool = true,
        backupState: Bool = true
    ) throws -> CredentialRegistration {
        _ = userHandle // Retained by the caller; not part of attested data.
        let id = try credentialId ?? Self.randomCredentialId()
        guard (1...0xFFFF).contains(id.count) else {
            throw PasskeyError.invalidCredentialIdLength(actual: id.count)
        }

        let privateKeyPKCS8: Data
        let cosePublicKey: Data
        switch algorithm {
        case .es256:
            let privateKey = P256Credential.generate()
            privateKeyPKCS8 = P256Credential.exportPKCS8(privateKey)
            cosePublicKey = try COSEKey.es256(publicKey: privateKey.publicKey)
        case .edDSA:
            let privateKey = Ed25519Credential.generate()
            privateKeyPKCS8 = Ed25519Credential.exportPKCS8(privateKey)
            cosePublicKey = try COSEKey.edDSA(publicKey: privateKey.publicKey)
        }

        let attested = try AuthenticatorData.attestedCredentialData(
            aaguid: aaguid,
            credentialId: id,
            cosePublicKey: cosePublicKey
        )
        var flags = Self.flags(
            userPresence: userPresence,
            userVerification: userVerification,
            backupEligible: backupEligible,
            backupState: backupState
        )
        flags.insert(.attestedCredentialData)
        let authData = AuthenticatorData.build(
            rpId: rpId,
            flags: flags,
            signCount: signCount,
            attestedCredentialData: attested
        )
        let attestationObject = Attestation.noneAttestationObject(authenticatorData: authData)

        return CredentialRegistration(
            credentialId: id,
            privateKeyPKCS8: privateKeyPKCS8,
            publicKeyCOSE: cosePublicKey,
            authenticatorData: authData,
            attestationObject: attestationObject
        )
    }

    /// Produces an assertion for an existing passkey: rebuilds
    /// authenticatorData (no attested credential data) and signs
    /// `authenticatorData ‖ clientDataHash`. The algorithm is detected from
    /// the PKCS#8 key bytes — Ed25519 keys have a fixed RFC 8410 prefix,
    /// everything else is attempted as P-256.
    ///
    /// - Parameters:
    ///   - privateKeyPKCS8: the stored PKCS#8 private key (`keyValue`, decoded).
    ///   - clientDataHash: the SHA-256 of clientDataJSON supplied by the system.
    public func assert(
        privateKeyPKCS8: Data,
        rpId: String,
        clientDataHash: Data,
        signCount: UInt32 = 0,
        userPresence: Bool = true,
        userVerification: Bool = true,
        backupEligible: Bool = true,
        backupState: Bool = true
    ) throws -> AssertionResult {
        guard clientDataHash.count == 32 else {
            throw PasskeyError.invalidInput(reason: "clientDataHash must be 32 bytes")
        }
        let flags = Self.flags(
            userPresence: userPresence,
            userVerification: userVerification,
            backupEligible: backupEligible,
            backupState: backupState
        )
        let authData = AuthenticatorData.build(
            rpId: rpId,
            flags: flags,
            signCount: signCount,
            attestedCredentialData: nil
        )
        let signed = authData + clientDataHash

        let signature: Data
        switch PasskeyAlgorithm.detect(fromPKCS8: privateKeyPKCS8) {
        case .es256:
            let privateKey = try P256Credential.importPKCS8(privateKeyPKCS8)
            signature = try P256Credential.sign(signed, with: privateKey)
        case .edDSA:
            let privateKey = try Ed25519Credential.importPKCS8(privateKeyPKCS8)
            signature = try Ed25519Credential.sign(signed, with: privateKey)
        }
        return AssertionResult(authenticatorData: authData, signature: signature)
    }

    // MARK: Helpers

    private static func flags(
        userPresence: Bool,
        userVerification: Bool,
        backupEligible: Bool,
        backupState: Bool
    ) -> AuthenticatorData.Flags {
        var flags: AuthenticatorData.Flags = []
        if userPresence { flags.insert(.userPresence) }
        if userVerification { flags.insert(.userVerification) }
        if backupEligible { flags.insert(.backupEligible) }
        if backupState { flags.insert(.backupState) }
        return flags
    }

    /// 32 cryptographically random bytes for a credential id.
    private static func randomCredentialId() throws -> Data {
        var bytes = [UInt8](repeating: 0, count: 32)
        let status = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
        guard status == errSecSuccess else {
            throw PasskeyError.invalidInput(reason: "SecRandomCopyBytes failed (\(status))")
        }
        return Data(bytes)
    }
}
