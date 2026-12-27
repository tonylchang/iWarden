import Foundation
import Security
import WardenAPI
import WardenCrypto

/// Serializes a ``PortableVault`` into Bitwarden's `.json` export shape — the
/// supported interchange fields (all five types, passkeys, SSH, uris+match, totp, card,
/// identity, custom fields incl. boolean/linked, passwordHistory, reprompt,
/// favorite, folder).
///
/// Two modes:
/// - ``Mode/unencrypted``: `"encrypted": false`, every field in plaintext.
/// - ``Mode/accountEncrypted(_:)``: `"encrypted": true`, every string field an
///   EncString under the supplied user key (same-account restore), plus the
///   `encKeyValidation_DO_NOT_EDIT` marker. Numeric/boolean structural fields
///   (type, favorite, reprompt, match, linkedId) stay plaintext, matching
///   Bitwarden's schema.
///
/// Password-protected mode encrypts the entire plaintext document.
public struct BitwardenJSONExporter: VaultExporter {
    public enum Mode: Sendable {
        case unencrypted
        case accountEncrypted(SymmetricCryptoKey)
        /// Password-protected: the whole unencrypted export is encrypted as a
        /// single blob under a key derived from `password` (+ a random salt),
        /// restorable to any account. PBKDF2-SHA256, 600k iterations.
        case passwordProtected(password: String)
    }

    private let mode: Mode

    public init(mode: Mode) {
        self.mode = mode
    }

    /// The per-field encryption key, or nil when fields stay plaintext.
    /// Password-protected mode encrypts the whole document instead, so it has
    /// no per-field key here.
    private var fieldEncryptionKey: SymmetricCryptoKey? {
        switch mode {
        case .accountEncrypted(let key): return key
        case .unencrypted, .passwordProtected: return nil
        }
    }

    public func serialize(_ vault: PortableVault) throws -> Data {
        // Password-protected export encrypts the whole *unencrypted* document
        // as one blob, so build that plaintext first and wrap it.
        if case let .passwordProtected(password) = mode {
            let plaintext = try BitwardenJSONExporter(mode: .unencrypted).serialize(vault)
            return try passwordProtectedDocument(plaintext: plaintext, password: password)
        }

        // Rebuild folder ids locally and index by name so items can reference
        // them; the IR only carries names.
        var folderId: [String: String] = [:]
        var foldersJSON: [[String: Any]] = []
        for folder in vault.folders {
            let id = UUID().uuidString
            if folderId[folder.name] == nil { folderId[folder.name] = id }
            foldersJSON.append([
                "id": id,
                "name": try field(folder.name),
            ])
        }

        let itemsJSON = try vault.items.map { try itemJSON($0, folderId: folderId) }

        var root: [String: Any]
        if let key = fieldEncryptionKey {
            root = [
                "encrypted": true,
                "passwordProtected": false,
                "encKeyValidation_DO_NOT_EDIT": try encrypt(UUID().uuidString, key: key),
            ]
        } else {
            root = ["encrypted": false]
        }
        root["folders"] = foldersJSON
        root["items"] = itemsJSON

        do {
            return try JSONSerialization.data(withJSONObject: root, options: [.prettyPrinted, .sortedKeys])
        } catch {
            throw PortabilityError.serializationFailed("JSON encoding failed")
        }
    }

    // MARK: Item

    private func itemJSON(_ item: PortableItem, folderId: [String: String]) throws -> [String: Any] {
        var json: [String: Any] = [
            "id": UUID().uuidString,
            "organizationId": NSNull(),
            "collectionIds": NSNull(),
            "folderId": item.folderName.flatMap { folderId[$0] } ?? NSNull(),
            "type": item.type.rawValue,
            "reprompt": item.reprompt ? 1 : 0,
            "favorite": item.favorite,
            "name": try field(item.name),
            "notes": try optionalField(item.notes),
            // Only the sub-object matching the type is populated; the rest are
            // null, as Bitwarden's export emits them.
            "login": NSNull(),
            "card": NSNull(),
            "identity": NSNull(),
            "secureNote": NSNull(),
            "sshKey": NSNull(),
        ]

        switch item.type {
        case .login:
            json["login"] = try loginJSON(item.login ?? PortableLogin())
        case .secureNote:
            json["secureNote"] = ["type": 0]
        case .card:
            json["card"] = try cardJSON(item.card ?? PortableCard())
        case .identity:
            json["identity"] = try identityJSON(item.identity ?? PortableIdentity())
        case .sshKey:
            guard let sshKey = item.sshKey, !sshKey.privateKey.isEmpty else {
                throw PortabilityError.malformedData("SSH item is missing its private key")
            }
            json["sshKey"] = ["privateKey": try field(sshKey.privateKey),
                "publicKey": try optionalField(sshKey.publicKey),
                "keyFingerprint": try optionalField(sshKey.keyFingerprint)]
        }

        if item.customFields.isEmpty {
            json["fields"] = NSNull()
        } else {
            json["fields"] = try item.customFields.map { try customFieldJSON($0) }
        }

        if let history = item.passwordHistory, !history.isEmpty {
            json["passwordHistory"] = try history.map { entry -> [String: Any] in
                [
                    "lastUsedDate": entry.lastUsedDate,
                    "password": try field(entry.password),
                ]
            }
        } else {
            json["passwordHistory"] = NSNull()
        }

        return json
    }

    private func loginJSON(_ login: PortableLogin) throws -> [String: Any] {
        let uris: [[String: Any]] = try login.uris.map { uri in
            [
                "match": uri.match.map { $0 as Any } ?? NSNull(),
                "uri": try field(uri.uri),
            ]
        }
        var json: [String: Any] = [
            "username": try optionalField(login.username),
            "password": try optionalField(login.password),
            "totp": try optionalField(login.totp),
            "uris": uris.isEmpty ? NSNull() : uris,
        ]
        if !login.passkeys.isEmpty {
            json["fido2Credentials"] = try login.passkeys.map { passkey in
                let fields = try passkey.fields.mapEncryptedFields { value in
                    guard let key = fieldEncryptionKey else { return value }
                    return try encrypt(value, key: key)
                }
                return try JSONSerialization.jsonObject(with: JSONEncoder().encode(fields))
            }
        }
        return json
    }

    private func cardJSON(_ card: PortableCard) throws -> [String: Any] {
        [
            "cardholderName": try optionalField(card.cardholderName),
            "brand": try optionalField(card.brand),
            "number": try optionalField(card.number),
            "expMonth": try optionalField(card.expMonth),
            "expYear": try optionalField(card.expYear),
            "code": try optionalField(card.code),
        ]
    }

    private func identityJSON(_ identity: PortableIdentity) throws -> [String: Any] {
        [
            "title": try optionalField(identity.title),
            "firstName": try optionalField(identity.firstName),
            "middleName": try optionalField(identity.middleName),
            "lastName": try optionalField(identity.lastName),
            "address1": try optionalField(identity.address1),
            "address2": try optionalField(identity.address2),
            "address3": try optionalField(identity.address3),
            "city": try optionalField(identity.city),
            "state": try optionalField(identity.state),
            "postalCode": try optionalField(identity.postalCode),
            "country": try optionalField(identity.country),
            "company": try optionalField(identity.company),
            "email": try optionalField(identity.email),
            "phone": try optionalField(identity.phone),
            "ssn": try optionalField(identity.ssn),
            "username": try optionalField(identity.username),
            "passportNumber": try optionalField(identity.passportNumber),
            "licenseNumber": try optionalField(identity.licenseNumber),
        ]
    }

    private func customFieldJSON(_ customField: PortableCustomField) throws -> [String: Any] {
        // Boolean and hidden values still encrypt in encrypted mode; linked
        // fields carry a null value and a linkedId reference.
        [
            "name": try field(customField.name),
            "value": try optionalField(customField.value),
            "type": customField.kind.rawValue,
            "linkedId": customField.linkedId.map { $0 as Any } ?? NSNull(),
        ]
    }

    // MARK: Field transform

    /// Transforms a required string: plaintext, or an EncString when a
    /// per-field key is in use (account-encrypted mode).
    private func field(_ value: String) throws -> Any {
        guard let key = fieldEncryptionKey else { return value }
        return try encrypt(value, key: key)
    }

    /// Transforms an optional string, mapping `nil` to JSON null.
    private func optionalField(_ value: String?) throws -> Any {
        guard let value else { return NSNull() }
        return try field(value)
    }

    private func encrypt(_ value: String, key: SymmetricCryptoKey) throws -> String {
        do {
            return try key.encrypt(Data(value.utf8)).serialized
        } catch {
            throw PortabilityError.encryptionFailed("failed to encrypt a field for encrypted export")
        }
    }

    // MARK: Password-protected

    /// PBKDF2 iteration count for password-protected export — Bitwarden's
    /// current default.
    private static let passwordExportIterations: UInt32 = 600_000

    /// Wraps the plaintext export in Bitwarden's password-protected envelope:
    /// derive a key from `password` + a random salt (PBKDF2-SHA256, stretched
    /// with HKDF), then encrypt the whole document as one EncString `data`
    /// blob, with an `encKeyValidation` marker for password verification on
    /// import.
    private func passwordProtectedDocument(plaintext: Data, password: String) throws -> Data {
        let salt = Self.randomSaltString()
        let encKeyValidation: String
        let dataBlob: String
        do {
            let key = try MasterKey
                .derive(masterPassword: password, pbkdf2Salt: salt, iterations: Self.passwordExportIterations)
                .stretched()
            encKeyValidation = try key.encrypt(Data(UUID().uuidString.utf8)).serialized
            dataBlob = try key.encrypt(plaintext).serialized
        } catch {
            throw PortabilityError.encryptionFailed("password-protected export key derivation failed")
        }

        let root: [String: Any] = [
            "encrypted": true,
            "passwordProtected": true,
            "salt": salt,
            "kdfType": 0,
            "kdfIterations": Int(Self.passwordExportIterations),
            "kdfMemory": NSNull(),
            "kdfParallelism": NSNull(),
            "encKeyValidation_DO_NOT_EDIT": encKeyValidation,
            "data": dataBlob,
        ]
        do {
            return try JSONSerialization.data(withJSONObject: root, options: [.prettyPrinted, .sortedKeys])
        } catch {
            throw PortabilityError.serializationFailed("JSON encoding failed")
        }
    }

    /// A random 16-byte salt, base64-encoded. Bitwarden uses the salt string
    /// verbatim as PBKDF2 input (UTF-8), so any stable string works; 16 random
    /// bytes matches its behavior.
    private static func randomSaltString() -> String {
        var bytes = [UInt8](repeating: 0, count: 16)
        if SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes) != errSecSuccess {
            // Fall back to the system RNG (cryptographically secure on Apple
            // platforms) so salt generation never silently produces zeros.
            var generator = SystemRandomNumberGenerator()
            bytes = (0..<16).map { _ in UInt8.random(in: .min ... .max, using: &generator) }
        }
        return Data(bytes).base64EncodedString()
    }
}
