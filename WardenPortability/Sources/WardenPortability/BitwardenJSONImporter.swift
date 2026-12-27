import Foundation
import WardenAPI
import WardenCrypto

/// Parses Bitwarden `.json` vault exports into the ``PortableVault`` IR, in all
/// three shapes: unencrypted, account-encrypted (same-account restore), and
/// password-protected (any account, via a password). The read-side inverse of
/// ``BitwardenJSONExporter``.
public struct BitwardenJSONImporter: VaultImporter {
    /// How to unlock an encrypted export.
    public enum Unlock: Sendable {
        case none
        /// The current account's user key, for an account-encrypted export.
        case userKey(SymmetricCryptoKey)
        /// The export password, for a password-protected export.
        case password(String)
    }

    /// A file's protection shape, so callers can prompt appropriately before
    /// parsing.
    public enum Protection: Sendable, Equatable {
        case unencrypted
        case accountEncrypted
        case passwordProtected
    }

    /// Hard cap on accepted input, matching the defensive posture elsewhere.
    private static let maxInputBytes = 64 * 1024 * 1024

    public init() {}

    /// `VaultImporter` conformance — parses an *unencrypted* export. Use
    /// ``parse(_:unlock:)`` for encrypted files.
    public func parse(_ data: Data) throws -> PortableVault {
        try parse(data, unlock: .none)
    }

    /// Inspects a file's protection shape without decrypting it.
    public static func inspect(_ data: Data) throws -> Protection {
        let root = try object(from: data)
        guard root["encrypted"] as? Bool == true else { return .unencrypted }
        return (root["passwordProtected"] as? Bool == true) ? .passwordProtected : .accountEncrypted
    }

    public func parse(_ data: Data, unlock: Unlock) throws -> PortableVault {
        let root = try Self.object(from: data)
        let encrypted = root["encrypted"] as? Bool ?? false

        // Password-protected: derive the key, decrypt the whole blob, then
        // parse the resulting unencrypted export.
        if encrypted, root["passwordProtected"] as? Bool == true {
            guard case let .password(password) = unlock else {
                throw PortabilityError.malformedData("this file is password-protected; a password is required")
            }
            let plaintext = try decryptPasswordProtected(root, password: password)
            return try parse(plaintext, unlock: .none)
        }

        // Field decoder: identity for unencrypted, decrypt for account-encrypted.
        let decode: (Any?) throws -> String?
        if encrypted {
            guard case let .userKey(key) = unlock else {
                throw PortabilityError.malformedData("this file is account-encrypted; the account key is required")
            }
            // Validate the key up front so a different-account file fails
            // clearly rather than importing a vault of undecryptable fields.
            if let validation = root["encKeyValidation_DO_NOT_EDIT"] as? String {
                guard (try? key.decryptUTF8(try EncString(parsing: validation))) != nil else {
                    throw PortabilityError.malformedData("this encrypted export is from a different account")
                }
            }
            decode = { value in
                guard let value, !(value is NSNull) else { return nil }
                guard let serialized = value as? String else {
                    throw PortabilityError.malformedData("encrypted field is not a string")
                }
                do { return try key.decryptUTF8(EncString(parsing: serialized)) }
                catch { throw PortabilityError.decryptionFailed }
            }
        } else {
            decode = { $0 as? String }
        }

        return try buildVault(root, decode: decode)
    }

    // MARK: Structure

    private func buildVault(_ root: [String: Any], decode: (Any?) throws -> String?) throws -> PortableVault {
        var folderNamesById: [String: String] = [:]
        var folders: [PortableFolder] = []
        for folder in root["folders"] as? [[String: Any]] ?? [] {
            let name = try decode(folder["name"]) ?? "(unable to decrypt)"
            if let id = folder["id"] as? String { folderNamesById[id] = name }
            folders.append(PortableFolder(name: name))
        }
        let items = try (root["items"] as? [[String: Any]] ?? [])
            .compactMap { try item($0, decode: decode, folderNames: folderNamesById) }
        return PortableVault(folders: folders, items: items)
    }

    private func item(_ json: [String: Any], decode: (Any?) throws -> String?, folderNames: [String: String]) throws -> PortableItem? {
        guard let type = CipherType(rawValue: json["type"] as? Int ?? 1) else {
            throw PortabilityError.unsupportedFormat("unsupported cipher type")
        }

        var portable = try PortableItem(
            type: type,
            name: decode(json["name"]) ?? "(unnamed)",
            notes: decode(json["notes"]),
            favorite: json["favorite"] as? Bool ?? false,
            reprompt: (json["reprompt"] as? Int ?? 0) == 1,
            folderName: (json["folderId"] as? String).flatMap { folderNames[$0] }
        )

        if let login = json["login"] as? [String: Any] {
            let uris: [PortableURI] = try (login["uris"] as? [[String: Any]] ?? []).compactMap { uri in
                guard let value = try decode(uri["uri"]) else { return nil }
                return PortableURI(uri: value, match: uri["match"] as? Int)
            }
            portable.login = try PortableLogin(
                username: decode(login["username"]),
                password: decode(login["password"]),
                totp: decode(login["totp"]),
                uris: uris,
                passkeys: credentialObjects(login["fido2Credentials"]).map { object in
                    let encrypted = try JSONDecoder().decode(Fido2Credential.self,
                        from: JSONSerialization.data(withJSONObject: object))
                    let plain = try encrypted.mapEncryptedFields { value in
                        guard let field = try decode(value) else { throw PortabilityError.decryptionFailed }
                        return field
                    }
                    return try PortablePasskey(fields: plain)
                }
            )
        }

        if let card = json["card"] as? [String: Any] {
            portable.card = try PortableCard(
                cardholderName: decode(card["cardholderName"]),
                brand: decode(card["brand"]),
                number: decode(card["number"]),
                expMonth: decode(card["expMonth"]),
                expYear: decode(card["expYear"]),
                code: decode(card["code"])
            )
        }

        if let identity = json["identity"] as? [String: Any] {
            var mapped = PortableIdentity()
            mapped.title = try decode(identity["title"])
            mapped.firstName = try decode(identity["firstName"])
            mapped.middleName = try decode(identity["middleName"])
            mapped.lastName = try decode(identity["lastName"])
            mapped.address1 = try decode(identity["address1"])
            mapped.address2 = try decode(identity["address2"])
            mapped.address3 = try decode(identity["address3"])
            mapped.city = try decode(identity["city"])
            mapped.state = try decode(identity["state"])
            mapped.postalCode = try decode(identity["postalCode"])
            mapped.country = try decode(identity["country"])
            mapped.company = try decode(identity["company"])
            mapped.email = try decode(identity["email"])
            mapped.phone = try decode(identity["phone"])
            mapped.ssn = try decode(identity["ssn"])
            mapped.username = try decode(identity["username"])
            mapped.passportNumber = try decode(identity["passportNumber"])
            mapped.licenseNumber = try decode(identity["licenseNumber"])
            portable.identity = mapped
        }

        if type == .sshKey {
            guard let ssh = json["sshKey"] as? [String: Any],
                  let privateKey = try decode(ssh["privateKey"]), !privateKey.isEmpty else {
                throw PortabilityError.malformedData("SSH item is missing its private key")
            }
            portable.sshKey = try PortableSshKey(privateKey: privateKey,
                publicKey: decode(ssh["publicKey"]), keyFingerprint: decode(ssh["keyFingerprint"]))
        }

        portable.customFields = try (json["fields"] as? [[String: Any]] ?? []).map { field in
            let kind = PortableCustomFieldKind(rawValue: field["type"] as? Int ?? 0) ?? .text
            let value = try (kind == .linked ? nil : decode(field["value"]))
            return try PortableCustomField(
                name: decode(field["name"]) ?? "",
                value: value,
                kind: kind,
                linkedId: field["linkedId"] as? Int
            )
        }

        let history = try (json["passwordHistory"] as? [[String: Any]] ?? []).compactMap { entry -> PortablePasswordHistoryEntry? in
            guard let password = try decode(entry["password"]) else { return nil }
            return PortablePasswordHistoryEntry(lastUsedDate: entry["lastUsedDate"] as? String ?? "", password: password)
        }
        portable.passwordHistory = history.isEmpty ? nil : history

        return portable
    }

    private func credentialObjects(_ value: Any?) throws -> [[String: Any]] {
        guard let value, !(value is NSNull) else { return [] }
        guard let objects = value as? [[String: Any]] else {
            throw PortabilityError.malformedData("passkey credentials must be an array of objects")
        }
        return objects
    }

    // MARK: Password-protected

    private func decryptPasswordProtected(_ root: [String: Any], password: String) throws -> Data {
        guard let salt = root["salt"] as? String,
              let iterationsInt = root["kdfIterations"] as? Int,
              let iterations = UInt32(exactly: iterationsInt),
              let dataBlob = root["data"] as? String else {
            throw PortabilityError.malformedData("password-protected export is missing salt, kdfIterations, or data")
        }
        guard (root["kdfType"] as? Int ?? 0) == 0 else {
            throw PortabilityError.unsupportedFormat("only PBKDF2 password-protected exports are supported")
        }
        // The file is untrusted input and the derive below runs *before* the
        // password is validated, so an unbounded count is a free hang: 2^32-1
        // iterations is ~24 minutes of pegged CPU with no cancel path. Every
        // server-driven KDF already goes through these bounds; this was the one
        // route that skipped them.
        guard iterations >= KdfBounds.minPbkdf2Iterations, iterations <= KdfBounds.maxPbkdf2Iterations else {
            throw PortabilityError.malformedData(
                "export declares \(iterations) KDF iterations, outside the accepted "
                    + "\(KdfBounds.minPbkdf2Iterations)–\(KdfBounds.maxPbkdf2Iterations)"
            )
        }

        let key: SymmetricCryptoKey
        do {
            key = try MasterKey
                .derive(masterPassword: password, pbkdf2Salt: salt, iterations: iterations)
                .stretched()
        } catch {
            throw PortabilityError.malformedData("could not derive the export key")
        }

        // Validate the password via encKeyValidation before decrypting the
        // payload, so a wrong password fails clearly.
        if let validation = root["encKeyValidation_DO_NOT_EDIT"] as? String {
            guard (try? key.decryptUTF8(try EncString(parsing: validation))) != nil else {
                throw PortabilityError.malformedData("incorrect password")
            }
        }

        do {
            return try key.decrypt(try EncString(parsing: dataBlob))
        } catch {
            throw PortabilityError.malformedData("incorrect password or corrupt file")
        }
    }

    private static func object(from data: Data) throws -> [String: Any] {
        guard data.count <= maxInputBytes else {
            throw PortabilityError.inputTooLarge(bytes: data.count)
        }
        guard let parsed = try? JSONSerialization.jsonObject(with: data),
              let root = parsed as? [String: Any] else {
            throw PortabilityError.malformedData("not a valid Bitwarden JSON export")
        }
        return root
    }
}
