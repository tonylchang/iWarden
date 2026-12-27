import Foundation
import WardenAPI

/// The format-agnostic intermediate representation (IR) every importer and
/// exporter maps to and from. It is a *plaintext* mirror of the app's
/// ``ItemDraft``/``VaultItem`` contract: no ciphertext or vault record ids; folders use names.
/// Each format's reader produces one of these; each writer consumes one.
public struct PortableVault: Equatable, Sendable {
    public var folders: [PortableFolder]
    public var items: [PortableItem]

    public init(folders: [PortableFolder] = [], items: [PortableItem] = []) {
        self.folders = folders
        self.items = items
    }
}

/// A folder identified by name only — ids are format-local and rebuilt on
/// export, so the IR carries the stable, human-meaningful key.
public struct PortableFolder: Equatable, Sendable {
    public var name: String

    public init(name: String) {
        self.name = name
    }
}

/// A single vault item in plaintext. Mirrors ``ItemDraft``: the five cipher
/// types, notes, favorite, master-password re-prompt, the owning folder's
/// name, and the type-specific payloads. `unmapped` is a bag for foreign
/// columns with no native home (unused on export; preserved on import).
public struct PortableItem: Equatable, Sendable {
    public var type: CipherType
    public var name: String
    public var notes: String?
    public var favorite: Bool
    /// Master-password re-prompt on view/fill (Bitwarden `reprompt`).
    public var reprompt: Bool
    public var folderName: String?
    public var login: PortableLogin?
    public var card: PortableCard?
    public var identity: PortableIdentity?
    public var sshKey: PortableSshKey?
    public var customFields: [PortableCustomField]
    public var passwordHistory: [PortablePasswordHistoryEntry]?
    /// Foreign columns that map to no native field. Empty for native
    /// (Bitwarden) sources; populated by lossy importers so nothing is
    /// silently dropped.
    public var unmapped: [String: String]

    public init(
        type: CipherType,
        name: String,
        notes: String? = nil,
        favorite: Bool = false,
        reprompt: Bool = false,
        folderName: String? = nil,
        login: PortableLogin? = nil,
        card: PortableCard? = nil,
        identity: PortableIdentity? = nil,
        sshKey: PortableSshKey? = nil,
        customFields: [PortableCustomField] = [],
        passwordHistory: [PortablePasswordHistoryEntry]? = nil,
        unmapped: [String: String] = [:]
    ) {
        self.type = type
        self.name = name
        self.notes = notes
        self.favorite = favorite
        self.reprompt = reprompt
        self.folderName = folderName
        self.login = login
        self.card = card
        self.identity = identity
        self.sshKey = sshKey
        self.customFields = customFields
        self.passwordHistory = passwordHistory
        self.unmapped = unmapped
    }
}

/// Login payload: credentials, an optional TOTP seed (raw secret or an
/// `otpauth://` URI), and zero or more URIs each with an optional match type.
public struct PortableLogin: Equatable, Sendable {
    public var username: String?
    public var password: String?
    public var totp: String?
    public var uris: [PortableURI]
    public var passkeys: [PortablePasskey]

    public init(
        username: String? = nil,
        password: String? = nil,
        totp: String? = nil,
        uris: [PortableURI] = [],
        passkeys: [PortablePasskey] = []
    ) {
        self.username = username
        self.password = password
        self.totp = totp
        self.uris = uris
        self.passkeys = passkeys
    }
}

/// Plaintext passkey interchange fields. Names and string representations
/// follow Bitwarden's Fido2CredentialExport, including string counters/flags.
public struct PortablePasskey: Equatable, Sendable {
    public var credentialId: String
    public var keyType: String
    public var keyAlgorithm: String
    public var keyCurve: String
    public var keyValue: String
    public var rpId: String
    public var userHandle: String?
    public var userName: String?
    public var userDisplayName: String?
    public var counter: String
    public var rpName: String?
    public var discoverable: String
    public var creationDate: String?

    public init(credentialId: String, keyValue: String, rpId: String,
                keyType: String = "public-key", keyAlgorithm: String = "ECDSA", keyCurve: String = "P-256",
                userHandle: String? = nil, userName: String? = nil, userDisplayName: String? = nil,
                counter: String = "0", rpName: String? = nil, discoverable: String = "true", creationDate: String? = nil) {
        self.credentialId = credentialId
        self.keyValue = keyValue
        self.rpId = rpId
        self.keyType = keyType
        self.keyAlgorithm = keyAlgorithm
        self.keyCurve = keyCurve
        self.userHandle = userHandle
        self.userName = userName
        self.userDisplayName = userDisplayName
        self.counter = counter
        self.rpName = rpName
        self.discoverable = discoverable
        self.creationDate = creationDate
    }

    init(fields: Fido2Credential) throws {
        guard let credentialId = fields.credentialId, !credentialId.isEmpty,
              let keyValue = fields.keyValue, !keyValue.isEmpty, let rpId = fields.rpId, !rpId.isEmpty,
              let keyType = fields.keyType, let keyAlgorithm = fields.keyAlgorithm,
              let keyCurve = fields.keyCurve, let counter = fields.counter, let discoverable = fields.discoverable else {
            throw PortabilityError.malformedData("passkey is missing required credential fields")
        }
        self.init(credentialId: credentialId, keyValue: keyValue, rpId: rpId,
            keyType: keyType, keyAlgorithm: keyAlgorithm, keyCurve: keyCurve,
            userHandle: fields.userHandle, userName: fields.userName, userDisplayName: fields.userDisplayName,
            counter: counter, rpName: fields.rpName, discoverable: discoverable, creationDate: fields.creationDate)
    }

    var fields: Fido2Credential {
        Fido2Credential(credentialId: credentialId, keyType: keyType, keyAlgorithm: keyAlgorithm,
            keyCurve: keyCurve, keyValue: keyValue, rpId: rpId, userHandle: userHandle,
            userName: userName, userDisplayName: userDisplayName, counter: counter,
            rpName: rpName, discoverable: discoverable, creationDate: creationDate)
    }
}

/// Plaintext OpenSSH material. Private bytes are retained only in the in-memory
/// interchange model and the explicitly selected export, like passwords.
public struct PortableSshKey: Equatable, Sendable {
    public var privateKey: String
    public var publicKey: String?
    public var keyFingerprint: String?

    public init(privateKey: String, publicKey: String? = nil, keyFingerprint: String? = nil) {
        self.privateKey = privateKey
        self.publicKey = publicKey
        self.keyFingerprint = keyFingerprint
    }
}

/// A login URI plus its Bitwarden match type (0 domain, 1 host, 2 startsWith,
/// 3 exact, 4 regex, 5 never; `nil` = account default).
public struct PortableURI: Equatable, Sendable {
    public var uri: String
    public var match: Int?

    public init(uri: String, match: Int? = nil) {
        self.uri = uri
        self.match = match
    }
}

/// The distinct kinds a custom field can carry. Raw values match Bitwarden's
/// `CustomField.type` wire constants so mapping is a cast. `boolean` values
/// are the strings `"true"`/`"false"`; `linked` fields carry no value, only a
/// `linkedId` referencing another field on the item.
public enum PortableCustomFieldKind: Int, Equatable, Sendable, CaseIterable {
    case text = 0
    case hidden = 1
    case boolean = 2
    case linked = 3
}

/// A user-defined custom field. `value` is absent for `linked` fields;
/// `linkedId` is present only for them.
public struct PortableCustomField: Equatable, Sendable {
    public var name: String
    public var value: String?
    public var kind: PortableCustomFieldKind
    public var linkedId: Int?

    public init(name: String, value: String?, kind: PortableCustomFieldKind, linkedId: Int? = nil) {
        self.name = name
        self.value = value
        self.kind = kind
        self.linkedId = linkedId
    }
}

/// A previously used password with the date it was replaced. `password` is
/// plaintext in the IR (encrypted only at export time).
public struct PortablePasswordHistoryEntry: Equatable, Sendable {
    public var lastUsedDate: String
    public var password: String

    public init(lastUsedDate: String, password: String) {
        self.lastUsedDate = lastUsedDate
        self.password = password
    }
}

/// Card details in plaintext, mirroring ``Cipher/Card``.
public struct PortableCard: Equatable, Sendable {
    public var cardholderName: String?
    public var brand: String?
    public var number: String?
    public var expMonth: String?
    public var expYear: String?
    public var code: String?

    public init(
        cardholderName: String? = nil,
        brand: String? = nil,
        number: String? = nil,
        expMonth: String? = nil,
        expYear: String? = nil,
        code: String? = nil
    ) {
        self.cardholderName = cardholderName
        self.brand = brand
        self.number = number
        self.expMonth = expMonth
        self.expYear = expYear
        self.code = code
    }
}

/// Identity details in plaintext, mirroring ``Cipher/Identity``.
public struct PortableIdentity: Equatable, Sendable {
    public var title: String?
    public var firstName: String?
    public var middleName: String?
    public var lastName: String?
    public var address1: String?
    public var address2: String?
    public var address3: String?
    public var city: String?
    public var state: String?
    public var postalCode: String?
    public var country: String?
    public var company: String?
    public var email: String?
    public var phone: String?
    public var ssn: String?
    public var username: String?
    public var passportNumber: String?
    public var licenseNumber: String?

    public init() {}
}
