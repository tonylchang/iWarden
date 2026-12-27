import Foundation
import WardenAPI
import WardenCrypto

/// Encrypts a plaintext ``PortableItem`` into a ``CipherWriteRequest`` under a
/// user key — the write-side twin of ``CipherDecoder`` and the packaged mirror
/// of the app's `VaultService.makeWriteRequest`.
///
/// Folder assignment is left to the caller (the import coordinator resolves
/// folder names to server ids, or maps them via the bulk-import
/// `folderRelationships`), so `folderId` is not set here.
public struct CipherEncoder {
    private let userKey: SymmetricCryptoKey

    public init(userKey: SymmetricCryptoKey) {
        self.userKey = userKey
    }

    /// Encrypts one item. Throws ``PortabilityError/encryptionFailed`` when the
    /// required name can't be encrypted.
    public func encode(_ item: PortableItem) throws -> CipherWriteRequest {
        guard let name = try encrypt(item.name) else {
            throw PortabilityError.encryptionFailed("could not encrypt item name")
        }

        var request = CipherWriteRequest(
            type: item.type.rawValue,
            name: name,
            notes: try encrypt(item.notes),
            favorite: item.favorite,
            folderId: nil,
            organizationId: nil,
            reprompt: item.reprompt ? 1 : 0,
            fields: try customFields(item.customFields),
            lastKnownRevisionDate: nil
        )

        switch item.type {
        case .login:
            let login = item.login ?? PortableLogin()
            let uris: [CipherWriteRequest.UriWrite] = try login.uris.compactMap { uri in
                guard !uri.uri.isEmpty else { return nil }
                return try .encrypting(uri.uri, match: uri.match, using: userKey)
            }
            request.login = .init(
                username: try encrypt(login.username),
                password: try encrypt(login.password),
                totp: try encrypt(login.totp),
                uris: uris.isEmpty ? nil : uris,
                fido2Credentials: login.passkeys.isEmpty ? nil : try login.passkeys.map { passkey in
                    try passkey.fields.mapEncryptedFields { try userKey.encrypt(Data($0.utf8)).serialized }
                }
            )
            request.passwordHistory = try passwordHistory(item.passwordHistory)
        case .sshKey:
            guard let sshKey = item.sshKey, !sshKey.privateKey.isEmpty else {
                throw PortabilityError.malformedData("SSH item is missing its private key")
            }
            func encryptPresent(_ value: String) throws -> String { try userKey.encrypt(Data(value.utf8)).serialized }
            request.sshKey = try Cipher.SshKey(privateKey: encryptPresent(sshKey.privateKey),
                publicKey: sshKey.publicKey.map(encryptPresent), keyFingerprint: sshKey.keyFingerprint.map(encryptPresent))
        case .secureNote:
            request.secureNote = .init()
        case .card:
            let card = item.card ?? PortableCard()
            request.card = Cipher.Card(
                cardholderName: try encrypt(card.cardholderName),
                brand: try encrypt(card.brand),
                number: try encrypt(card.number),
                expMonth: try encrypt(card.expMonth),
                expYear: try encrypt(card.expYear),
                code: try encrypt(card.code)
            )
        case .identity:
            let source = item.identity ?? PortableIdentity()
            var identity = Cipher.Identity()
            identity.title = try encrypt(source.title)
            identity.firstName = try encrypt(source.firstName)
            identity.middleName = try encrypt(source.middleName)
            identity.lastName = try encrypt(source.lastName)
            identity.address1 = try encrypt(source.address1)
            identity.address2 = try encrypt(source.address2)
            identity.address3 = try encrypt(source.address3)
            identity.city = try encrypt(source.city)
            identity.state = try encrypt(source.state)
            identity.postalCode = try encrypt(source.postalCode)
            identity.country = try encrypt(source.country)
            identity.company = try encrypt(source.company)
            identity.email = try encrypt(source.email)
            identity.phone = try encrypt(source.phone)
            identity.ssn = try encrypt(source.ssn)
            identity.username = try encrypt(source.username)
            identity.passportNumber = try encrypt(source.passportNumber)
            identity.licenseNumber = try encrypt(source.licenseNumber)
            request.identity = identity
        }

        return request
    }

    private func customFields(_ fields: [PortableCustomField]) throws -> [CustomField]? {
        guard !fields.isEmpty else { return nil }
        return try fields.map { field in
            // Linked fields carry no value, only a linkedId reference; every
            // other kind stores an EncString value.
            let value = field.kind == .linked ? nil : try encrypt(field.value)
            return CustomField(
                type: field.kind.rawValue,
                name: try encrypt(field.name),
                value: value,
                linkedId: field.linkedId
            )
        }
    }

    private func passwordHistory(_ history: [PortablePasswordHistoryEntry]?) throws -> [PasswordHistoryEntry]? {
        guard let history, !history.isEmpty else { return nil }
        let entries = try history.compactMap { entry -> PasswordHistoryEntry? in
            guard let password = try encrypt(entry.password) else { return nil }
            return PasswordHistoryEntry(lastUsedDate: entry.lastUsedDate, password: password)
        }
        return entries.isEmpty ? nil : entries
    }

    /// Encrypts a non-empty string to an EncString; nil or empty maps to nil.
    private func encrypt(_ value: String?) throws -> String? {
        guard let value, !value.isEmpty else { return nil }
        do {
            return try userKey.encrypt(Data(value.utf8)).serialized
        } catch {
            throw PortabilityError.encryptionFailed("failed to encrypt a field")
        }
    }
}
