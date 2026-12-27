import Foundation
import WardenAPI
import WardenCrypto

/// Decrypts server ciphers into the plaintext interchange model. A missing
/// optional field remains nil; a present field that cannot decrypt aborts the
/// export. Per-item keys resolve through the same primitive as the main vault.
public struct CipherDecoder {
    private let userKey: SymmetricCryptoKey

    private let organizationKeys: [String: SymmetricCryptoKey]

    public init(userKey: SymmetricCryptoKey, organizationKeys: [String: SymmetricCryptoKey] = [:]) {
        self.userKey = userKey
        self.organizationKeys = organizationKeys
    }

    /// Decrypts folder names into an id → plaintext-name map.
    public func folderNames(from folders: [Folder]) throws -> [String: String] {
        var map: [String: String] = [:]
        for folder in folders {
            map[folder.id] = try Self.decrypt(folder.name, using: userKey)
        }
        return map
    }

    /// Decodes an unlocked vault: decrypts folder names, then every non-trashed
    /// cipher, resolving each item's folder id to its name.
    public func decode(ciphers: [Cipher], folders: [Folder]) throws -> PortableVault {
        let names = try folderNames(from: folders)
        let portableFolders = folders.map { PortableFolder(name: names[$0.id] ?? "(unable to decrypt)") }
        let items = try ciphers.compactMap { try decodeItem($0, folderNames: names) }
        return PortableVault(folders: portableFolders, items: items)
    }

    /// Decodes a single cipher, or `nil` if it is in the trash.
    public func decodeItem(_ cipher: Cipher, folderNames: [String: String]) throws -> PortableItem? {
        guard cipher.deletedDate == nil else { return nil }

        guard let type = cipher.cipherType else {
            throw PortabilityError.unsupportedFormat("unsupported cipher type")
        }
        let base: SymmetricCryptoKey
        if let organization = cipher.organizationId {
            guard let key = organizationKeys[organization] else { throw PortabilityError.decryptionFailed }
            base = key
        } else { base = userKey }
        let contentKey: SymmetricCryptoKey
        do { contentKey = try base.contentKey(wrappedKey: cipher.key) }
        catch { throw PortabilityError.decryptionFailed }
        func decrypt(_ field: String?) throws -> String? {
            try Self.decrypt(field, using: contentKey)
        }
        guard let name = try decrypt(cipher.name) else { throw PortabilityError.decryptionFailed }
        var item = try PortableItem(
            type: type,
            name: name,
            notes: decrypt(cipher.notes),
            favorite: cipher.favorite ?? false,
            reprompt: cipher.reprompt == 1,
            folderName: cipher.folderId.flatMap { folderNames[$0] }
        )

        if let login = cipher.login {
            let uris: [PortableURI] = try (login.uris ?? []).compactMap { uri in
                guard let plain = try decrypt(uri.uri) else { return nil }
                return PortableURI(uri: plain, match: uri.match)
            }
            item.login = try PortableLogin(
                username: decrypt(login.username),
                password: decrypt(login.password),
                totp: decrypt(login.totp),
                uris: uris,
                passkeys: (login.fido2Credentials ?? []).map { credential in
                    do {
                        var plain = try credential.mapEncryptedFields { try contentKey.decryptUTF8(EncString(parsing: $0)) }
                        // Older iWarden versions encrypted date metadata.
                        if let date = plain.creationDate, let encrypted = try? EncString(parsing: date) {
                            plain.creationDate = try contentKey.decryptUTF8(encrypted)
                        }
                        return try PortablePasskey(fields: plain)
                    } catch {
                        throw PortabilityError.decryptionFailed
                    }
                }
            )
        }

        if type == .sshKey {
            guard let source = cipher.sshKey, let privateKey = try decrypt(source.privateKey), !privateKey.isEmpty else {
                throw PortabilityError.decryptionFailed
            }
            item.sshKey = try PortableSshKey(privateKey: privateKey,
                publicKey: decrypt(source.publicKey), keyFingerprint: decrypt(source.keyFingerprint))
        }

        if let card = cipher.card {
            item.card = try PortableCard(
                cardholderName: decrypt(card.cardholderName),
                brand: decrypt(card.brand),
                number: decrypt(card.number),
                expMonth: decrypt(card.expMonth),
                expYear: decrypt(card.expYear),
                code: decrypt(card.code)
            )
        }

        if let identity = cipher.identity {
            var mapped = PortableIdentity()
            mapped.title = try decrypt(identity.title)
            mapped.firstName = try decrypt(identity.firstName)
            mapped.middleName = try decrypt(identity.middleName)
            mapped.lastName = try decrypt(identity.lastName)
            mapped.address1 = try decrypt(identity.address1)
            mapped.address2 = try decrypt(identity.address2)
            mapped.address3 = try decrypt(identity.address3)
            mapped.city = try decrypt(identity.city)
            mapped.state = try decrypt(identity.state)
            mapped.postalCode = try decrypt(identity.postalCode)
            mapped.country = try decrypt(identity.country)
            mapped.company = try decrypt(identity.company)
            mapped.email = try decrypt(identity.email)
            mapped.phone = try decrypt(identity.phone)
            mapped.ssn = try decrypt(identity.ssn)
            mapped.username = try decrypt(identity.username)
            mapped.passportNumber = try decrypt(identity.passportNumber)
            mapped.licenseNumber = try decrypt(identity.licenseNumber)
            item.identity = mapped
        }

        item.customFields = try (cipher.fields ?? []).map { field in
            guard let kind = PortableCustomFieldKind(rawValue: field.type ?? 0) else {
                throw PortabilityError.unsupportedFormat("unsupported custom field type")
            }
            // Linked fields carry no value, only a linkedId; every other kind
            // stores an EncString value.
            let value = try (kind == .linked ? nil : decrypt(field.value))
            return try PortableCustomField(
                name: decrypt(field.name) ?? "",
                value: value,
                kind: kind,
                linkedId: field.linkedId
            )
        }

        if let history = cipher.passwordHistory, !history.isEmpty {
            let entries = try history.compactMap { entry -> PortablePasswordHistoryEntry? in
                guard let password = try decrypt(entry.password) else { return nil }
                return PortablePasswordHistoryEntry(lastUsedDate: entry.lastUsedDate, password: password)
            }
            item.passwordHistory = entries.isEmpty ? nil : entries
        }

        return item
    }

    private static func decrypt(_ serialized: String?, using key: SymmetricCryptoKey) throws -> String? {
        guard let serialized else { return nil }
        do { return try key.decryptUTF8(EncString(parsing: serialized)) }
        catch { throw PortabilityError.decryptionFailed }
    }
}
