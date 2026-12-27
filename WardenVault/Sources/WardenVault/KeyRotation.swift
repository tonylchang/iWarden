import Foundation
import WardenAPI
import WardenCrypto

/// Builds the `rotate-user-account-keys` request payload. Every personal
/// vault item keeps its raw sync shape. Direct account-key fields are
/// re-encrypted and independent content keys are re-wrapped. Org-owned
/// ciphers stay under their org key and are excluded.
public enum KeyRotation {
    /// The master-password unlock block: the new protected user key plus the
    /// (unchanged, for a rotation) KDF and master-key auth hash.
    public struct MasterPasswordUnlock: Sendable {
        public let kdfType: Int
        public let kdfIterations: Int
        public let kdfMemory: Int?
        public let kdfParallelism: Int?
        public let email: String
        public let masterKeyAuthenticationHash: String
        public let masterKeyEncryptedUserKey: String

        public init(
            kdfType: Int, kdfIterations: Int, kdfMemory: Int?, kdfParallelism: Int?,
            email: String, masterKeyAuthenticationHash: String, masterKeyEncryptedUserKey: String
        ) {
            self.kdfType = kdfType
            self.kdfIterations = kdfIterations
            self.kdfMemory = kdfMemory
            self.kdfParallelism = kdfParallelism
            self.email = email
            self.masterKeyAuthenticationHash = masterKeyAuthenticationHash
            self.masterKeyEncryptedUserKey = masterKeyEncryptedUserKey
        }
    }

    public enum RotationError: LocalizedError {
        case malformedSync, unsupportedAccountKey, unreadableField, unwrappedAttachment, incompleteSnapshot

        public var errorDescription: String? {
            switch self {
            case .malformedSync:
                "The server returned vault data iWarden couldn't verify. Sync and review the vault before changing its key."
            case .unsupportedAccountKey:
                "iWarden can't safely rotate this account's encryption format. Use an official Bitwarden app."
            case .unreadableField:
                "iWarden couldn't verify some encrypted vault data. Review the vault before changing its key."
            case .unwrappedAttachment:
                "A legacy attachment still depends on this account key. Save a copy and replace that attachment before changing the key."
            case .incompleteSnapshot:
                "The server's vault is missing records from the recovery copy."
            }
        }
    }

    /// Assembles the JSON payload. `rawSync` is the raw `/sync` response body.
    public static func buildPayload(
        rawSync: Data,
        oldUserKey: SymmetricCryptoKey,
        newUserKey: SymmetricCryptoKey,
        masterPasswordUnlock: MasterPasswordUnlock,
        accountPublicKey: String,
        userKeyEncryptedAccountPrivateKey: String,
        oldMasterKeyAuthenticationHash: String
    ) throws -> Data {
        let snapshot = try Snapshot(rawSync)
        guard oldUserKey.withKeyMaterial({ $0.count == 64 }), newUserKey.withKeyMaterial({ $0.count == 64 }) else {
            throw RotationError.unsupportedAccountKey
        }
        let ciphers = try snapshot.ciphers.map { cipher in
            try rotateCipher(cipher, profileId: snapshot.profileId, old: oldUserKey, new: newUserKey)
        }
        let folders = try snapshot.folders.map { folder -> [String: Any] in
            guard let name = try optionalString(folder["name"]) else { throw RotationError.malformedSync }
            try validateField(name, with: oldUserKey)
            return try folder.mapValues { try reencrypt($0, old: oldUserKey, new: newUserKey) }
        }
        let sends = try snapshot.sends.map { try rotateSend($0, old: oldUserKey, new: newUserKey) }

        let mpu = masterPasswordUnlock
        let payload: [String: Any] = [
            "oldMasterKeyAuthenticationHash": oldMasterKeyAuthenticationHash,
            "accountUnlockData": [
                "masterPasswordUnlockData": [
                    "kdfType": mpu.kdfType,
                    "kdfIterations": mpu.kdfIterations,
                    "kdfMemory": mpu.kdfMemory.map { $0 as Any } ?? NSNull(),
                    "kdfParallelism": mpu.kdfParallelism.map { $0 as Any } ?? NSNull(),
                    "email": mpu.email,
                    "masterKeyAuthenticationHash": mpu.masterKeyAuthenticationHash,
                    "masterKeyEncryptedUserKey": mpu.masterKeyEncryptedUserKey,
                ],
                "emergencyAccessUnlockData": [],
                "organizationAccountRecoveryUnlockData": [],
                // Vaultwarden 1.38.0 requires both lists. iWarden can't rewrap
                // these keys, so they stay empty, and the server refuses the
                // rotation if the account has any.
                "passkeyUnlockData": [],
                "deviceKeyUnlockData": [],
            ],
            "accountKeys": [
                "accountPublicKey": accountPublicKey,
                "userKeyEncryptedAccountPrivateKey": userKeyEncryptedAccountPrivateKey,
            ],
            "accountData": [
                "ciphers": ciphers,
                "folders": folders,
                "sends": sends,
            ],
        ]
        return try JSONSerialization.data(withJSONObject: payload)
    }

    private struct Snapshot {
        let profileId: String
        let ciphers: [[String: Any]]
        let folders: [[String: Any]]
        let sends: [[String: Any]]

        init(_ raw: Data) throws {
            guard let root = try JSONSerialization.jsonObject(with: raw) as? [String: Any],
                  let profile = root["profile"] as? [String: Any], let id = profile["id"] as? String,
                  !id.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { throw RotationError.malformedSync }
            profileId = id
            ciphers = try objects(root["ciphers"]).filter { cipher in
                guard let organization = try optionalString(cipher["organizationId"]) else { return true }
                guard !organization.isEmpty else { throw RotationError.malformedSync }
                return false
            }
            folders = try objects(root["folders"])
            sends = try objects(root["sends"])
        }
    }

    /// Reconciliation needs the saved inventory and readable personal data
    /// under the reported key. Additional records from later edits are allowed.
    public static func validateRecoverySnapshot(original: Data, current: Data, userKey: SymmetricCryptoKey) throws {
        let saved = try Snapshot(original)
        let latest = try Snapshot(current)
        guard saved.profileId == latest.profileId else { throw RotationError.incompleteSnapshot }
        let ciphers = try retaining(saved.ciphers, in: latest.ciphers)
        _ = try retaining(saved.folders, in: latest.folders)
        _ = try retaining(saved.sends, in: latest.sends)
        for oldCipher in saved.ciphers {
            guard let id = oldCipher["id"] as? String, let currentCipher = ciphers[id] else { throw RotationError.incompleteSnapshot }
            _ = try retaining(objects(oldCipher["attachments"]), in: objects(currentCipher["attachments"]))
        }
        for cipher in latest.ciphers {
            let wrapping = try optionalString(cipher["key"])
            let key = try wrapping.map { try unwrapKey($0, with: userKey) } ?? userKey
            try validateCipherFields(cipher, with: key)
            for attachment in try objects(cipher["attachments"]) {
                try validateField(attachment["fileName"], with: key)
                if let attachmentWrapping = try optionalString(attachment["key"]) {
                    _ = try unwrapKey(attachmentWrapping, with: key)
                } else if wrapping == nil {
                    throw RotationError.unwrappedAttachment
                }
            }
        }
        for folder in latest.folders {
            guard let name = try optionalString(folder["name"]) else { throw RotationError.malformedSync }
            try validateField(name, with: userKey)
        }
        for send in latest.sends {
            var material = try sendMaterial(send, with: userKey)
            defer { material.zeroize() }
            try validateSendFields(send, material: material)
        }
    }

    private static func retaining(_ previous: [[String: Any]], in current: [[String: Any]]) throws -> [String: [String: Any]] {
        func index(_ records: [[String: Any]]) throws -> [String: [String: Any]] {
            var result: [String: [String: Any]] = [:]
            for record in records {
                guard let id = record["id"] as? String, !id.isEmpty, result[id] == nil else {
                    throw RotationError.malformedSync
                }
                result[id] = record
            }
            return result
        }
        let currentById = try index(current)
        let previousIds = try index(previous).keys
        guard Set(previousIds).isSubset(of: currentById.keys) else { throw RotationError.incompleteSnapshot }
        return currentById
    }

    private static func rotateCipher(_ cipher: [String: Any], profileId: String,
                                     old: SymmetricCryptoKey, new: SymmetricCryptoKey) throws -> [String: Any] {
        if let owner = try optionalString(cipher["encryptedFor"]), owner != profileId {
            throw RotationError.malformedSync
        }
        var updated = cipher
        updated["encryptedFor"] = profileId
        updated.removeValue(forKey: "attachments2")
        let attachments = try objects(updated.removeValue(forKey: "attachments"))

        let wrapping = try optionalString(cipher["key"])
        let contentKey = try wrapping.map { try unwrapKey($0, with: old) } ?? old
        try validateCipherFields(cipher, with: contentKey)
        if wrapping != nil {
            // Everything under the cipher key, including attachment data,
            // remains usable when that same key is wrapped for the new account.
            for attachment in attachments {
                try validateField(attachment["fileName"], with: contentKey)
                if let attachmentWrapping = try optionalString(attachment["key"]) {
                    _ = try unwrapKey(attachmentWrapping, with: contentKey)
                }
            }
            updated["key"] = try contentKey.withKeyMaterial { try new.encrypt($0).serialized }
            return updated
        }
        updated = try updated.mapValues { try reencrypt($0, old: old, new: new) }
        if !attachments.isEmpty {
            updated["attachments2"] = try rotateAttachments(attachments, old: old, new: new)
        }
        return updated
    }

    private static func rotateAttachments(_ attachments: [[String: Any]], old: SymmetricCryptoKey,
                                          new: SymmetricCryptoKey) throws -> [String: [String: String]] {
        var updates: [String: [String: String]] = [:]
        for attachment in attachments {
            guard let id = try optionalString(attachment["id"]), !id.isEmpty, updates[id] == nil,
                  let fileName = try optionalString(attachment["fileName"]) else { throw RotationError.malformedSync }
            // The endpoint can update metadata. It cannot rewrite a file
            // encrypted directly with the account key.
            guard let wrapping = try optionalString(attachment["key"]) else { throw RotationError.unwrappedAttachment }
            let attachmentKey = try unwrapKey(wrapping, with: old)
            let name: String
            do { name = try old.decryptUTF8(EncString(parsing: fileName)) }
            catch { throw RotationError.unreadableField }
            updates[id] = [
                "fileName": try new.encrypt(Data(name.utf8)).serialized,
                "key": try attachmentKey.withKeyMaterial { try new.encrypt($0).serialized },
            ]
        }
        return updates
    }

    private static func rotateSend(_ send: [String: Any], old: SymmetricCryptoKey,
                                   new: SymmetricCryptoKey) throws -> [String: Any] {
        var material = try sendMaterial(send, with: old)
        defer { material.zeroize() }
        try validateSendFields(send, material: material)
        var updated = send
        updated["key"] = try new.encrypt(material).serialized
        return updated
    }

    private static func sendMaterial(_ send: [String: Any], with key: SymmetricCryptoKey) throws -> Data {
        guard let wrapping = try optionalString(send["key"]) else { throw RotationError.malformedSync }
        do { return try key.decrypt(EncString(parsing: wrapping)) }
        catch { throw RotationError.unreadableField }
    }

    private static func validateSendFields(_ send: [String: Any], material: Data) throws {
        let key: SymmetricCryptoKey
        do { key = try SendKey.deriveKey(fromMaterial: material) }
        catch { throw RotationError.unreadableField }
        try validateField(send["name"], with: key)
        try validateField(send["notes"], with: key)
        try validateField(object(send["text"])?["text"], with: key)
        try validateField(object(send["file"])?["fileName"], with: key)
    }

    private static func objects(_ value: Any?) throws -> [[String: Any]] {
        if value == nil || value is NSNull { return [] }
        guard let array = value as? [[String: Any]] else { throw RotationError.malformedSync }
        return array
    }

    private static func object(_ value: Any?) throws -> [String: Any]? {
        if value == nil || value is NSNull { return nil }
        guard let result = value as? [String: Any] else { throw RotationError.malformedSync }
        return result
    }

    private static func optionalString(_ value: Any?) throws -> String? {
        if value == nil || value is NSNull { return nil }
        guard let string = value as? String else { throw RotationError.malformedSync }
        return string
    }

    private static func validateField(_ value: Any?, with key: SymmetricCryptoKey) throws {
        guard let field = try optionalString(value) else { return }
        do { _ = try key.decryptUTF8(EncString(parsing: field)) }
        catch { throw RotationError.unreadableField }
    }

    private static func validateCipherFields(_ cipher: [String: Any], with key: SymmetricCryptoKey) throws {
        try validateField(cipher["name"], with: key)
        try validateField(cipher["notes"], with: key)
        let knownFields = [
            "card": ["cardholderName", "brand", "number", "expMonth", "expYear", "code"],
            "identity": ["title", "firstName", "middleName", "lastName", "address1", "address2", "address3", "city", "state",
                         "postalCode", "country", "company", "email", "phone", "ssn", "username", "passportNumber", "licenseNumber"],
            "sshKey": ["privateKey", "publicKey", "keyFingerprint"],
        ]
        for (name, fields) in knownFields {
            guard let value = try object(cipher[name]) else { continue }
            for field in fields { try validateField(value[field], with: key) }
        }
        if let login = try object(cipher["login"]) {
            for field in ["username", "password", "totp"] { try validateField(login[field], with: key) }
            for uri in try objects(login["uris"]) {
                try validateField(uri["uri"], with: key)
                try validateField(uri["uriChecksum"], with: key)
            }
            for passkey in try objects(login["fido2Credentials"]) {
                let credential = try JSONDecoder().decode(Fido2Credential.self, from: JSONSerialization.data(withJSONObject: passkey))
                _ = try credential.mapEncryptedFields { field in
                    try validateField(field, with: key)
                    return field
                }
                if let date = credential.creationDate, (try? EncString(parsing: date)) != nil {
                    try validateField(date, with: key)
                }
            }
        }
        for field in try objects(cipher["fields"]) {
            try validateField(field["name"], with: key)
            if field["type"] as? Int != 3 { try validateField(field["value"], with: key) }
        }
        for entry in try objects(cipher["passwordHistory"]) {
            try validateField(entry["password"], with: key)
        }
    }

    private static func unwrapKey(_ wrapping: String, with key: SymmetricCryptoKey) throws -> SymmetricCryptoKey {
        do { return try key.unwrapKey(EncString(parsing: wrapping)) }
        catch { throw RotationError.unreadableField }
    }

    /// Recursively re-encrypts every type-2 EncString that decrypts under the
    /// old user key. Anything else (RSA/type strings, plaintext, fields under
    /// a different key such as a Send's own key) is left verbatim.
    static func reencrypt(_ value: Any, old: SymmetricCryptoKey, new: SymmetricCryptoKey) throws -> Any {
        if let string = value as? String {
            if let enc = try? EncString(parsing: string), case .aesCbc256Hmac = enc,
               var plaintext = try? old.decrypt(enc) {
                defer { plaintext.zeroize() }
                return try new.encrypt(plaintext).serialized
            }
            return string
        }
        if let dictionary = value as? [String: Any] {
            return try dictionary.mapValues { try reencrypt($0, old: old, new: new) }
        }
        if let array = value as? [Any] {
            return try array.map { try reencrypt($0, old: old, new: new) }
        }
        return value
    }
}
