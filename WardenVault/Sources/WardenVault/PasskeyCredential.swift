import Foundation
import WardenCrypto
import WardenPasskey

/// A stored passkey as the AutoFill extension matches and asserts it. The
/// relying party, account name, and ids are decrypted for matching and
/// display; the private key (`keyValue`) stays EncString ciphertext until an
/// assertion is actually signed — so an unlock never materializes every
/// passkey's private key in memory at once.
public struct PasskeyCredential: Identifiable, Sendable, Equatable {
    /// The owning cipher's id.
    public let id: String
    /// The login's name, for display.
    public let name: String
    /// The relying-party id (the site's domain).
    public let rpId: String
    /// The account name at the relying party.
    public let userName: String
    /// The raw credential id.
    public let credentialId: Data
    public var selectionIdentifier: String { id + ":" + credentialId.base64EncodedString() }
    /// The raw WebAuthn user handle.
    public let userHandle: Data
    /// EncString of the PKCS#8 private key (base64url plaintext inside).
    let encryptedKeyValue: String
    /// Owning organization for a shared passkey (nil for personal items), so
    /// assertion-time decryption resolves the right content key.
    public let organizationId: String?
    /// The item's own wrapped content key (Bitwarden per-cipher key
    /// encryption), or nil when the fields decrypt directly under the
    /// org/user key. The private key unwraps under this at assertion time.
    public let encryptedKey: String?

    public init(
        id: String,
        name: String,
        rpId: String,
        userName: String,
        credentialId: Data,
        userHandle: Data,
        encryptedKeyValue: String,
        organizationId: String? = nil,
        encryptedKey: String? = nil
    ) {
        self.id = id
        self.name = name
        self.rpId = rpId
        self.userName = userName
        self.credentialId = credentialId
        self.userHandle = userHandle
        self.encryptedKeyValue = encryptedKeyValue
        self.organizationId = organizationId
        self.encryptedKey = encryptedKey
    }

    /// Signs a WebAuthn assertion over `clientDataHash`. The private key is
    /// decrypted at the last moment. Throws when the key can't be decrypted or
    /// the signature can't be produced.
    public func assertion(
        clientDataHash: Data,
        userKey: SymmetricCryptoKey,
        userVerified: Bool = true
    ) throws -> PasskeyAssertion {
        guard let parsed = try? EncString(parsing: encryptedKeyValue),
              let keyValueBase64URL = try? userKey.decryptUTF8(parsed) else {
            throw PasskeyCredentialError.privateKeyUnavailable
        }
        let pkcs8 = try Data(base64URLEncoded: keyValueBase64URL)
        let result = try PasskeyAuthenticator().assert(
            privateKeyPKCS8: pkcs8,
            rpId: rpId,
            clientDataHash: clientDataHash,
            userVerification: userVerified
        )
        return PasskeyAssertion(
            credentialId: credentialId,
            userHandle: userHandle,
            relyingParty: rpId,
            authenticatorData: result.authenticatorData,
            signature: result.signature
        )
    }
}

/// The parameters the system supplies for a passkey assertion (from an
/// `ASPasskeyCredentialRequest`).
public struct PasskeyAssertionRequest: Sendable, Equatable {
    public let relyingPartyIdentifier: String
    public let credentialId: Data
    public let recordIdentifier: String?
    public let clientDataHash: Data
    public let userVerificationRequired: Bool

    public init(
        relyingPartyIdentifier: String,
        credentialId: Data,
        clientDataHash: Data,
        userVerificationRequired: Bool = true,
        recordIdentifier: String? = nil
    ) {
        self.recordIdentifier = recordIdentifier
        self.relyingPartyIdentifier = relyingPartyIdentifier
        self.credentialId = credentialId
        self.clientDataHash = clientDataHash
        self.userVerificationRequired = userVerificationRequired
    }
}

/// The parameters of a *generic* passkey request ("More from iWarden…" /
/// `ASPasskeyCredentialRequestParameters`): no specific credential id — the
/// extension finds the matching passkeys itself.
public struct PasskeyParametersRequest: Sendable, Equatable {
    public let relyingPartyIdentifier: String
    public let clientDataHash: Data
    /// When non-empty, the relying party restricts which credential ids may
    /// answer (WebAuthn `allowCredentials`).
    public let allowedCredentialIds: [Data]
    public let userVerificationRequired: Bool

    public init(
        relyingPartyIdentifier: String,
        clientDataHash: Data,
        allowedCredentialIds: [Data] = [],
        userVerificationRequired: Bool = true
    ) {
        self.relyingPartyIdentifier = relyingPartyIdentifier
        self.clientDataHash = clientDataHash
        self.allowedCredentialIds = allowedCredentialIds
        self.userVerificationRequired = userVerificationRequired
    }
}

/// The WebAuthn assertion the AutoFill extension returns to the system.
public struct PasskeyAssertion: Sendable, Equatable {
    public let credentialId: Data
    public let userHandle: Data
    public let relyingParty: String
    public let authenticatorData: Data
    public let signature: Data
}

public enum PasskeyCredentialError: Error, Sendable {
    case privateKeyUnavailable
}
