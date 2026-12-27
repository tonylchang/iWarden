import AuthenticationServices
import CryptoKit
import Foundation
import WardenCrypto
import WardenAPI

/// Apple's native CEF 1.0 boundary. Plaintext exists only in the caller's
/// active transfer; neither this adapter nor the system managers need a file.
public enum CredentialExchangeAdapter {
    public enum Failure: LocalizedError, Equatable {
        case tooLarge, malformed, duplicateIdentifier, invalidPasskey
        public var errorDescription: String? {
            switch self {
            case .tooLarge: "This transfer is too large. Select fewer items and try again."
            case .malformed: "The credential transfer contains invalid data."
            case .duplicateIdentifier: "The credential transfer contains conflicting identifiers."
            case .invalidPasskey: "A passkey contains unsupported or invalid credential data. No transfer was created."
            }
        }
    }

    public struct Imported: Sendable {
        public let vault: PortableVault
        /// Counts and field names only: never include secrets in disclosures.
        public let omissions: [String]
        public let sourceAccounts: Int
    }

    public struct Exported: Sendable {
        public let data: ASExportedCredentialData
        public let omissions: [String]
        public init(data: ASExportedCredentialData, omissions: [String]) {
            self.data = data; self.omissions = omissions
        }
    }

    private struct Disclosures {
        var counts: [String: Int] = [:]
        mutating func add(_ description: String, _ count: Int = 1) {
            if count > 0 { counts[description, default: 0] += count }
        }
        var messages: [String] {
            counts.keys.sorted().compactMap { key in
                counts[key].map { "\($0) \(key)" }
            }
        }
    }

    public static func read(_ data: ASExportedCredentialData, importedAt: Date = Date()) throws -> Imported {
        guard data.accounts.count <= 32,
              data.accounts.reduce(0, { $0 + $1.items.count }) <= 10_000 else { throw Failure.tooLarge }
        // The OS has already decoded the payload. Bound our processing before
        // copying fields, including unknown credentials and newer extensions.
        try ExchangeBudget.validate(data)
        guard importedAt.timeIntervalSince1970.isFinite else { throw Failure.malformed }
        let dateFormatter = ISO8601DateFormatter()
        dateFormatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        let importDate = dateFormatter.string(from: importedAt)
        var disclosures = Disclosures()
        var vault = PortableVault()
        var accountIDs = Set<Data>()
        for account in data.accounts {
            try Task.checkCancellation()
            guard !account.id.isEmpty, accountIDs.insert(account.id).inserted else { throw Failure.duplicateIdentifier }
            var itemIDs = Set<Data>()
            for item in account.items {
                guard !item.id.isEmpty, itemIDs.insert(item.id).inserted else { throw Failure.duplicateIdentifier }
            }
            var memberships: [Data: String] = [:]
            var collectionIDs = Set<Data>()
            func visit(_ collection: ASImportableCollection, parent: String?, depth: Int) throws {
                guard depth <= 8 else { throw Failure.tooLarge }
                guard !collection.id.isEmpty, collectionIDs.insert(collection.id).inserted else { throw Failure.duplicateIdentifier }
                let name = parent.map { $0 + " / " + collection.title } ?? collection.title
                if !vault.folders.contains(where: { $0.name == name }) { vault.folders.append(.init(name: name)) }
                else { disclosures.add("same-named collection(s) combined") }
                if parent != nil { disclosures.add("nested collection(s) flattened to folder paths") }
                if collection.subtitle != nil || collection.created != nil || collection.lastModified != nil {
                    disclosures.add("collection(s)' descriptions or dates")
                }
                for link in collection.items {
                    guard link.account == nil || link.account == account.id, itemIDs.contains(link.item) else {
                        disclosures.add("cross-account or missing collection link(s)"); continue
                    }
                    if memberships[link.item] != nil { disclosures.add("additional folder membership(s)") }
                    else { memberships[link.item] = name }
                }
                for child in collection.subcollections { try visit(child, parent: name, depth: depth + 1) }
            }
            for collection in account.collections { try visit(collection, parent: nil, depth: 0) }
            for item in account.items {
                try Task.checkCancellation()
                var login = PortableLogin()
                var hasLogin = false, hasBasic = false, hasTOTP = false
                var notes: [String] = []
                for credential in item.credentials {
                    switch credential {
                    case .basicAuthentication(let basic):
                        guard !hasBasic else { disclosures.add("additional password credential(s)"); continue }
                        hasBasic = true; hasLogin = true
                        login.username = basic.userName?.value; login.password = basic.password?.value
                        if basic.userName?.label != nil || basic.password?.label != nil { disclosures.add("password field label(s)") }
                    case .note(let note):
                        notes.append(note.content.value)
                        if note.content.label != nil { disclosures.add("note field label(s)") }
                    case .totp(let totp):
                        guard !hasTOTP else { disclosures.add("additional verification code(s)"); continue }
                        guard !totp.secret.isEmpty, totp.period > 0, (1...9).contains(totp.digits) else { throw Failure.malformed }
                        login.totp = totpURI(totp); hasTOTP = true; hasLogin = true
                    case .passkey(let passkey):
                        try validatePasskey(passkey)
                        if #available(iOS 26.4, macOS 26.4, *), passkey.fido2Extensions != nil {
                            // Extension data can be essential to the passkey's
                            // behavior. Do not export an apparently equivalent key.
                            disclosures.add("passkey(s) with unsupported FIDO extensions"); continue
                        }
                        login.passkeys.append(.init(credentialId: BitwardenCredentialIdentifier.encode(passkey.credentialID),
                            keyValue: base64URL(passkey.key), rpId: passkey.relyingPartyIdentifier,
                            userHandle: base64URL(passkey.userHandle), userName: passkey.userName,
                            userDisplayName: passkey.userDisplayName, creationDate: importDate))
                        hasLogin = true
                    default: disclosures.add("unsupported credential(s), such as cards, identities or custom fields")
                    }
                }
                if !item.tags.isEmpty { disclosures.add("item(s)' tags") }
                if item.subtitle != nil || item.created != nil || item.lastModified != nil { disclosures.add("item(s)' subtitles or dates") }
                if #available(iOS 26.4, macOS 26.4, *), !item.extensions.isEmpty { disclosures.add("item(s)' extension data") }
                if let scope = item.scope {
                    login.uris = scope.urls.map { .init(uri: $0.absoluteString) }
                    disclosures.add("Android application association(s)", scope.androidApps.count)
                }
                guard hasLogin || !notes.isEmpty else { disclosures.add("item(s) with no supported credentials"); continue }
                if notes.count > 1 { disclosures.add("item(s)' multiple notes combined with blank lines") }
                if !hasLogin, !(item.scope?.urls.isEmpty ?? true) { disclosures.add("note(s)' website associations") }
                vault.items.append(.init(type: hasLogin ? .login : .secureNote, name: item.title,
                    notes: notes.isEmpty ? nil : notes.joined(separator: "\n\n"), favorite: item.favorite,
                    folderName: memberships[item.id], login: hasLogin ? login : nil))
            }
        }
        if data.accounts.count > 1 { disclosures.add("source account(s) combined into the selected destination", data.accounts.count) }
        return Imported(vault: vault, omissions: disclosures.messages, sourceAccounts: data.accounts.count)
    }

    public static func write(_ vault: PortableVault, accountID: String, email: String,
                             timestamp: Date = Date()) throws -> Exported {
        guard vault.items.count <= 10_000, vault.folders.count <= 10_000 else { throw Failure.tooLarge }
        // Bound strings before base64 decoding or constructing native copies.
        var strings = vault.folders.map(\.name) + [accountID, email]
        for item in vault.items {
            guard (item.login?.passkeys.count ?? 0) <= 1024, item.customFields.count <= 1024,
                  (item.passwordHistory?.count ?? 0) <= 1024 else { throw Failure.tooLarge }
            strings += [item.name] + [item.notes, item.folderName].compactMap { $0 }
            strings += item.unmapped.flatMap { [$0.key, $0.value] }
            strings += item.customFields.flatMap { [$0.name, $0.value ?? ""] }
            strings += (item.passwordHistory ?? []).flatMap { [$0.password, $0.lastUsedDate] }
            if let login = item.login {
                strings += [login.username, login.password, login.totp].compactMap { $0 }
                strings += login.uris.map(\.uri)
                strings += login.passkeys.flatMap { [$0.credentialId, $0.keyValue, $0.rpId, $0.userHandle ?? "",
                    $0.userName ?? "", $0.userDisplayName ?? "", $0.rpName ?? "", $0.creationDate ?? ""] }
            }
        }
        try ExchangeBudget.validate(strings)
        var disclosures = Disclosures()
        var items: [ASImportableItem] = []
        var links: [String: [ASImportableLinkedItem]] = [:]
        for item in vault.items {
            try Task.checkCancellation()
            guard item.type == .login || item.type == .secureNote else {
                disclosures.add("unsupported item(s), including cards, identities and SSH keys"); continue
            }
            var credentials: [ASImportableCredential] = []
            if let login = item.login {
                if login.username != nil || login.password != nil {
                    credentials.append(.basicAuthentication(.init(
                        userName: login.username.map { field($0, type: .string) },
                        password: login.password.map { field($0, type: .concealedString) })))
                }
                if let totp = login.totp {
                    if let mapped = nativeTOTP(totp) { credentials.append(.totp(mapped)) }
                    else { disclosures.add("unsupported or invalid verification code(s)") }
                }
                for passkey in login.passkeys {
                    guard passkey.keyType == "public-key", passkey.keyAlgorithm == "ECDSA", passkey.keyCurve == "P-256",
                          passkey.counter == "0", passkey.discoverable == "true",
                          let handle = passkey.userHandle, let userName = passkey.userName,
                          let displayName = passkey.userDisplayName else {
                        disclosures.add("passkey(s) with unsupported algorithms, counters or missing account information"); continue
                    }
                    guard let id = BitwardenCredentialIdentifier.decode(passkey.credentialId), let key = decodeBase64URL(passkey.keyValue),
                          let userHandle = decodeBase64URL(handle) else { throw Failure.invalidPasskey }
                    let native = ASImportableCredential.Passkey(credentialID: id, relyingPartyIdentifier: passkey.rpId,
                        userName: userName, userDisplayName: displayName, userHandle: userHandle, key: key)
                    try validatePasskey(native)
                    credentials.append(.passkey(native))
                    if passkey.rpName != nil || passkey.creationDate != nil { disclosures.add("passkey(s)' display metadata or dates") }
                }
            }
            if let note = item.notes { credentials.append(.note(.init(content: field(note, type: .string)))) }
            guard !credentials.isEmpty else { disclosures.add("item(s) with no supported credentials"); continue }
            var urls: [URL] = []
            for uri in item.login?.uris ?? [] {
                guard uri.match != 5 else { disclosures.add("website association(s) set to never match"); continue }
                // The CEF scope cannot encode Bitwarden's matching policy.
                // Omit restricted policies rather than widening them silently.
                guard uri.match == nil || uri.match == 0 || uri.match == 1 else {
                    disclosures.add("website association(s) with restricted matching rules"); continue
                }
                guard let url = URL(string: uri.uri), ["https", "http"].contains(url.scheme?.lowercased() ?? ""), url.host != nil else {
                    disclosures.add("unsupported website association(s)"); continue
                }
                urls.append(url)
                disclosures.add("website association(s)' Bitwarden match settings, including account defaults")
            }
            let id = Data(UUID().uuidString.utf8)
            // The 26.0 initializer requires dates; the fields themselves are
            // optional. Do not invent creation/modification dates.
            var native = ASImportableItem(id: id, created: timestamp, lastModified: timestamp, title: item.name,
                favorite: item.favorite, scope: urls.isEmpty ? nil : .init(urls: urls), credentials: credentials)
            native.created = nil; native.lastModified = nil
            items.append(native)
            if let folder = item.folderName { links[folder, default: []].append(.init(item: id)) }
            if item.reprompt { disclosures.add("item(s)' master-password re-prompt setting") }
            disclosures.add("custom field(s)", item.customFields.count)
            disclosures.add("password history entry/entries", item.passwordHistory?.count ?? 0)
            disclosures.add("unmapped field(s)", item.unmapped.count)
        }
        let names = Set(vault.folders.map(\.name)).union(links.keys).sorted()
        let collections = names.map { name in
            ASImportableCollection(id: Data(UUID().uuidString.utf8), created: nil, lastModified: nil,
                title: name, items: links[name] ?? [])
        }
        let data = ASExportedCredentialData(accounts: [.init(id: Data(accountID.utf8), userName: email, email: email,
            collections: collections, items: items)], formatVersion: .v1,
            exporterRelyingPartyIdentifier: "iwarden.app", exporterDisplayName: "iWarden", timestamp: timestamp)
        try ExchangeBudget.validate(data)
        return Exported(data: data, omissions: disclosures.messages)
    }

    private static func field(_ value: String, type: ASImportableEditableField.FieldType) -> ASImportableEditableField {
        .init(id: nil, fieldType: type, value: value)
    }

    private static func validatePasskey(_ passkey: ASImportableCredential.Passkey) throws {
        guard !passkey.credentialID.isEmpty, passkey.credentialID.count <= 1023,
              !passkey.userHandle.isEmpty, passkey.userHandle.count <= 64,
              !passkey.relyingPartyIdentifier.isEmpty, passkey.relyingPartyIdentifier.utf8.count <= 253,
              passkey.key.count <= 1024, hasPKCS8Envelope(passkey.key),
              (try? P256.Signing.PrivateKey(derRepresentation: passkey.key)) != nil else { throw Failure.invalidPasskey }
    }

    /// CryptoKit also accepts bare SEC1 keys. CEF specifically requires the
    /// PKCS#8 envelope: a version followed by an algorithm SEQUENCE. Inspect
    /// only that framing; CryptoKit validates the actual algorithm and key.
    private static func hasPKCS8Envelope(_ data: Data) -> Bool {
        let bytes = Array(data)
        guard bytes.count > 8, bytes[0] == 0x30 else { return false }
        var offset = 2, length = Int(bytes[1])
        if length >= 128 {
            let count = length & 0x7f
            guard (1...2).contains(count), bytes.count > 2 + count, bytes[2] != 0 else { return false }
            length = 0
            for i in 0..<count { length = length * 256 + Int(bytes[2 + i]) }
            guard length >= 128 else { return false }
            offset += count
        }
        return length == bytes.count - offset && bytes.count > offset + 3
            && bytes[offset] == 0x02 && bytes[offset + 1] == 0x01
            && bytes[offset + 2] <= 1 && bytes[offset + 3] == 0x30
    }

    private static func totpURI(_ totp: ASImportableCredential.TOTP) -> String {
        var uri = URLComponents()
        uri.scheme = "otpauth"; uri.host = "totp"
        uri.path = "/" + (totp.userName ?? "")
        uri.queryItems = [.init(name: "secret", value: base32(totp.secret)),
            .init(name: "algorithm", value: totp.algorithm.rawValue.uppercased()),
            .init(name: "digits", value: String(totp.digits)), .init(name: "period", value: String(totp.period))]
        if let issuer = totp.issuer { uri.queryItems?.append(.init(name: "issuer", value: issuer)) }
        return uri.string!
    }

    private static func nativeTOTP(_ text: String) -> ASImportableCredential.TOTP? {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        let uri = URLComponents(string: trimmed)
        func query(_ name: String) -> String? { uri?.queryItems?.first { $0.name.lowercased() == name }?.value }
        if trimmed.lowercased().hasPrefix("otpauth:") {
            guard uri?.host?.lowercased() == "totp",
                  query("algorithm").map({ ["SHA1", "SHA256", "SHA512"].contains($0.uppercased()) }) ?? true,
                  query("digits").map({ Int($0).map { (1...9).contains($0) } ?? false }) ?? true,
                  query("period").map({ Double($0).map { $0.isFinite && $0 > 0 && $0 <= 65535 && $0.rounded() == $0 } ?? false }) ?? true else { return nil }
        }
        guard let generator = TotpGenerator(bitwardenField: trimmed), !generator.key.isEmpty,
              generator.period.isFinite, generator.period.rounded() == generator.period,
              generator.period > 0, generator.period <= Double(UInt16.max),
              let algorithm = ASImportableCredential.TOTP.Algorithm(rawValue: generator.algorithm.rawValue.lowercased()) else { return nil }
        let userName = uri?.scheme?.lowercased() == "otpauth" ? String((uri?.path ?? "").dropFirst()) : nil
        return .init(secret: generator.key, period: UInt16(generator.period), digits: UInt16(generator.digits),
            userName: userName, algorithm: algorithm, issuer: query("issuer"))
    }

    private static func base64URL(_ data: Data) -> String {
        data.base64EncodedString().replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    }
    private static func decodeBase64URL(_ string: String) -> Data? {
        guard string.utf8.allSatisfy({ (65...90).contains($0) || (97...122).contains($0) || (48...57).contains($0) || $0 == 45 || $0 == 95 }) else { return nil }
        let padded = string.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        guard let value = Data(base64Encoded: padded + String(repeating: "=", count: (4 - padded.count % 4) % 4)), base64URL(value) == string else { return nil }
        return value
    }
    private static func base32(_ data: Data) -> String {
        let alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".utf8)
        var output: [UInt8] = [], buffer: UInt32 = 0, bits = 0
        for byte in data {
            buffer = (buffer << 8) | UInt32(byte); bits += 8
            while bits >= 5 { bits -= 5; output.append(alphabet[Int((buffer >> bits) & 31)]) }
        }
        if bits > 0 { output.append(alphabet[Int((buffer << (5 - bits)) & 31)]) }
        return String(decoding: output, as: UTF8.self)
    }
}
