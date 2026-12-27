import Foundation

/// A passkey (FIDO2/WebAuthn credential) stored inside a Login cipher, matching
/// Bitwarden's `login.fido2Credentials[]` shape. Credential values are EncString
/// ciphertext under the content key; `creationDate` is plain ISO-8601 metadata.
/// This layer treats them as opaque
/// strings so they round-trip verbatim — the app decrypts only for display and
/// for signing an assertion.
///
/// `keyValue` is the sensitive part: the P-256 private key (PKCS#8, base64url).
public struct Fido2Credential: Codable, Hashable, Sendable {
    public var credentialId: String?
    public var keyType: String?
    public var keyAlgorithm: String?
    public var keyCurve: String?
    public var keyValue: String?
    public var rpId: String?
    public var userHandle: String?
    public var userName: String?
    public var userDisplayName: String?
    public var counter: String?
    public var rpName: String?
    public var discoverable: String?
    public var creationDate: String?

    public init(
        credentialId: String? = nil,
        keyType: String? = nil,
        keyAlgorithm: String? = nil,
        keyCurve: String? = nil,
        keyValue: String? = nil,
        rpId: String? = nil,
        userHandle: String? = nil,
        userName: String? = nil,
        userDisplayName: String? = nil,
        counter: String? = nil,
        rpName: String? = nil,
        discoverable: String? = nil,
        creationDate: String? = nil
    ) {
        self.credentialId = credentialId
        self.keyType = keyType
        self.keyAlgorithm = keyAlgorithm
        self.keyCurve = keyCurve
        self.keyValue = keyValue
        self.rpId = rpId
        self.userHandle = userHandle
        self.userName = userName
        self.userDisplayName = userDisplayName
        self.counter = counter
        self.rpName = rpName
        self.discoverable = discoverable
        self.creationDate = creationDate
    }

    /// Transforms only encrypted credential fields. Date metadata must never
    /// be encrypted/re-wrapped with them (the official clients parse a Date).
    public func mapEncryptedFields(_ transform: (String) throws -> String) rethrows -> Self {
        try Self(credentialId: credentialId.map(transform), keyType: keyType.map(transform),
            keyAlgorithm: keyAlgorithm.map(transform), keyCurve: keyCurve.map(transform),
            keyValue: keyValue.map(transform), rpId: rpId.map(transform),
            userHandle: userHandle.map(transform), userName: userName.map(transform),
            userDisplayName: userDisplayName.map(transform), counter: counter.map(transform),
            rpName: rpName.map(transform), discoverable: discoverable.map(transform), creationDate: creationDate)
    }
}
