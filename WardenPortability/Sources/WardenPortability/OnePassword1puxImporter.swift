import Foundation
import WardenAPI
import WardenCrypto

/// Imports a 1Password `.1pux` export — a ZIP whose `export.data` member is
/// JSON. Logins, passwords, cards, identities, SSH keys, and secure notes map to
/// the matching item type; other categories become logins. Any value without a
/// native home is kept as a custom field, including value types this importer
/// does not recognize, so nothing in the export disappears unnoticed.
///
/// File contents are not imported. Each file leaves a field naming it.
public struct OnePassword1puxImporter: VaultImporter {
    public init() {}

    public func parse(_ data: Data) throws -> PortableVault {
        let zip: ZipReader
        do {
            zip = try ZipReader(data: data)
        } catch {
            throw PortabilityError.malformedData("not a valid .1pux file")
        }

        guard let exportData = try? zip.extract(named: "export.data"),
              let root = try? JSONSerialization.jsonObject(with: exportData) as? [String: Any] else {
            throw PortabilityError.malformedData("this .1pux file has no readable export.data")
        }

        var items: [PortableItem] = []
        var folderNames: [String] = []
        var seenFolders = Set<String>()

        for account in root["accounts"] as? [[String: Any]] ?? [] {
            for vault in account["vaults"] as? [[String: Any]] ?? [] {
                let folderName = (vault["attrs"] as? [String: Any])?["name"] as? String
                if let folderName, !folderName.isEmpty, seenFolders.insert(folderName).inserted {
                    folderNames.append(folderName)
                }
                for entry in vault["items"] as? [[String: Any]] ?? [] {
                    let raw = entry["item"] as? [String: Any] ?? entry
                    if let item = mapItem(raw, folderName: folderName) {
                        items.append(item)
                    }
                }
            }
        }

        return PortableVault(folders: folderNames.map { PortableFolder(name: $0) }, items: items)
    }

    /// 1Password's category identifiers for the types with a native equivalent.
    private enum Category {
        static let card = "002", note = "003", identity = "004", sshKey = "114"
    }

    private func mapItem(_ raw: [String: Any], folderName: String?) -> PortableItem? {
        if (raw["state"] as? String) == "trashed" { return nil }

        let overview = raw["overview"] as? [String: Any] ?? [:]
        let details = raw["details"] as? [String: Any] ?? [:]
        var values = sectionValues(in: details)

        var item = PortableItem(
            type: .login,
            name: (overview["title"] as? String)?.nonEmpty ?? "(unnamed)",
            notes: (details["notesPlain"] as? String)?.nonEmpty,
            favorite: (raw["favIndex"] as? Int ?? 0) != 0,
            folderName: folderName
        )
        // An SSH key iWarden cannot use stays a login, with the key material
        // kept in fields, rather than becoming an item that cannot sign.
        switch raw["categoryUuid"] as? String {
        case Category.note: item.type = .secureNote
        case Category.card: item.type = .card; item.card = card(taking: &values)
        case Category.identity: item.type = .identity; item.identity = identity(taking: &values)
        case Category.sshKey:
            if let key = sshKey(taking: &values) { item.type = .sshKey; item.sshKey = key }
        default: break
        }

        // Values that only a login has a slot for become fields elsewhere.
        var login = PortableLogin(uris: uris(in: overview))
        var extras = takeCredentials(from: details, into: &login)
        if let index = values.firstIndex(where: { $0.key == "totp" }) {
            login.totp = values.remove(at: index).text
        }
        if item.type == .login {
            item.login = login
            item.passwordHistory = passwordHistory(in: details)
        } else {
            extras += [("username", login.username, .text), ("password", login.password, .hidden),
                       ("one-time password", login.totp, .hidden)]
                .compactMap { name, value, kind in value.map { PortableCustomField(name: name, value: $0, kind: kind) } }
            extras += login.uris.map { PortableCustomField(name: "website", value: $0.uri, kind: .text) }
        }

        item.customFields = extras + values.flatMap(\.customFields)
        if let document = details["documentAttributes"] as? [String: Any],
           let name = (document["fileName"] as? String)?.nonEmpty {
            item.customFields.append(PortableCustomField(name: "file (not imported)", value: name, kind: .text))
        }
        // iWarden keeps tags in one comma-separated text field named "tags".
        let tags = (overview["tags"] as? [String] ?? []).compactMap(\.nonEmpty)
        if !tags.isEmpty {
            item.customFields.append(PortableCustomField(name: "tags", value: tags.joined(separator: ", "), kind: .text))
        }
        return item
    }

    private func uris(in overview: [String: Any]) -> [PortableURI] {
        var uris: [PortableURI] = []
        func addURI(_ value: String?) {
            guard let value = value?.nonEmpty, !uris.contains(where: { $0.uri == value }) else { return }
            uris.append(PortableURI(uri: value, match: nil))
        }
        addURI(overview["url"] as? String)
        for entry in overview["urls"] as? [[String: Any]] ?? [] {
            addURI(entry["url"] as? String ?? entry["u"] as? String)
        }
        return uris
    }

    /// Fills the username and password, and returns the other web-form fields
    /// (which carry no designation) as custom fields. Password items have no
    /// login fields: theirs is `details.password`.
    private func takeCredentials(from details: [String: Any], into login: inout PortableLogin) -> [PortableCustomField] {
        var extras: [PortableCustomField] = []
        for field in details["loginFields"] as? [[String: Any]] ?? [] {
            let value = (field["value"] as? String)?.nonEmpty
            let designation = field["designation"] as? String
            if designation == "username", login.username == nil { login.username = value; continue }
            if designation == "password", login.password == nil { login.password = value; continue }
            let name = (field["name"] as? String)?.nonEmpty ?? (field["id"] as? String)?.nonEmpty ?? "field"
            let type = field["fieldType"] as? String
            if type == "C" {
                extras.append(PortableCustomField(name: name, value: value == nil ? "false" : "true", kind: .boolean))
            } else if let value {
                let secret = type == "P" || designation == "password"
                extras.append(PortableCustomField(name: name, value: value, kind: secret ? .hidden : .text))
            }
        }
        if let password = (details["password"] as? String)?.nonEmpty, password != login.password {
            if login.password == nil {
                login.password = password
            } else {
                extras.append(PortableCustomField(name: "password", value: password, kind: .hidden))
            }
        }
        return extras
    }

    /// The five most recent entries, the number Bitwarden clients keep.
    private func passwordHistory(in details: [String: Any]) -> [PortablePasswordHistoryEntry]? {
        let entries = (details["passwordHistory"] as? [[String: Any]] ?? []).compactMap { entry -> (Double, String)? in
            guard let password = (entry["value"] as? String)?.nonEmpty,
                  let time = (entry["time"] as? NSNumber)?.doubleValue, time.isFinite else { return nil }
            return (time, password)
        }
        guard !entries.isEmpty else { return nil }
        return entries.sorted { $0.0 > $1.0 }.prefix(5).map { time, password in
            PortablePasswordHistoryEntry(lastUsedDate: Date(timeIntervalSince1970: time).ISO8601Format(), password: password)
        }
    }

    // MARK: Section values

    /// One section field: its 1Password id, its value's type name, and the value.
    private struct SectionValue {
        let id: String
        let title: String
        let key: String
        let value: Any

        /// A readable form of the value, or nil when it is empty.
        var text: String? {
            switch key {
            case "date":
                guard let seconds = (value as? NSNumber)?.doubleValue, seconds.isFinite else { break }
                return Date(timeIntervalSince1970: seconds).formatted(.iso8601.year().month().day())
            case "monthYear":
                guard let (year, month) = yearAndMonth else { break }
                return String(format: "%02d/%04d", month, year)
            case "address":
                guard let address = value as? [String: Any] else { break }
                return ["street", "city", "state", "zip", "country"]
                    .compactMap { (address[$0] as? String)?.nonEmpty }.joined(separator: ", ").nonEmpty
            case "email":
                guard let email = value as? [String: Any] else { break }
                return (email["email_address"] as? String)?.nonEmpty
            default: break
            }
            if let string = value as? String { return string.nonEmpty }
            if value is NSNull { return nil }
            if let number = value as? NSNumber { return number.stringValue }
            guard JSONSerialization.isValidJSONObject(value),
                  let json = try? JSONSerialization.data(withJSONObject: value, options: [.sortedKeys, .withoutEscapingSlashes])
            else { return nil }
            return String(decoding: json, as: UTF8.self)
        }

        /// 1Password writes an expiry such as December 2029 as the number 202912.
        var yearAndMonth: (year: Int, month: Int)? {
            guard key == "monthYear", let number = (value as? NSNumber)?.intValue,
                  (1...12).contains(number % 100), (1...9999).contains(number / 100) else { return nil }
            return (number / 100, number % 100)
        }

        var customFields: [PortableCustomField] {
            if key == "sshKey", let ssh = value as? [String: Any] {
                let metadata = ssh["metadata"] as? [String: Any] ?? [:]
                return [(title, ssh["privateKey"], .hidden), ("public key", metadata["publicKey"], .text),
                        ("fingerprint", metadata["fingerprint"], .text)]
                    .compactMap { (name: String, value: Any?, kind: PortableCustomFieldKind) in
                        (value as? String)?.nonEmpty.map { PortableCustomField(name: name, value: $0, kind: kind) }
                    }
            }
            if key == "file", let name = ((value as? [String: Any])?["fileName"] as? String)?.nonEmpty {
                return [PortableCustomField(name: "\(title) (file not imported)", value: name, kind: .text)]
            }
            guard let text else { return [] }
            // An unrecognized type may hold a secret, so it is hidden too.
            let plain: Set = ["string", "email", "url", "phone", "date", "monthYear", "menu", "gender",
                              "address", "creditCardType", "reference"]
            return [PortableCustomField(name: title, value: text, kind: plain.contains(key) ? .text : .hidden)]
        }
    }

    private func sectionValues(in details: [String: Any]) -> [SectionValue] {
        (details["sections"] as? [[String: Any]] ?? [])
            .flatMap { $0["fields"] as? [[String: Any]] ?? [] }
            .flatMap { field -> [SectionValue] in
                let id = field["id"] as? String ?? ""
                let title = (field["title"] as? String)?.nonEmpty ?? id.nonEmpty ?? "field"
                return (field["value"] as? [String: Any] ?? [:]).sorted { $0.key < $1.key }
                    .map { SectionValue(id: id, title: title, key: $0.key, value: $0.value) }
                    .filter { !$0.customFields.isEmpty }
            }
    }

    /// Removes and returns the first field with this 1Password id.
    private func take(_ id: String, from values: inout [SectionValue]) -> SectionValue? {
        values.firstIndex { $0.id == id }.map { values.remove(at: $0) }
    }

    private func card(taking values: inout [SectionValue]) -> PortableCard {
        var card = PortableCard()
        card.cardholderName = take("cardholder", from: &values)?.text
        card.number = take("ccnum", from: &values)?.text
        card.code = take("cvv", from: &values)?.text
        card.brand = take("type", from: &values)?.text.map(Self.cardBrand)
        if let index = values.firstIndex(where: { $0.id == "expiry" && $0.yearAndMonth != nil }),
           let (year, month) = values[index].yearAndMonth {
            values.remove(at: index)
            card.expMonth = String(month)
            card.expYear = String(year)
        }
        return card
    }

    /// Bitwarden's brand names for 1Password's card type codes.
    private static func cardBrand(_ code: String) -> String {
        ["mc": "Mastercard", "visa": "Visa", "amex": "Amex", "discover": "Discover", "diners": "Diners Club",
         "jcb": "JCB", "maestro": "Maestro", "cup": "UnionPay", "unionpay": "UnionPay", "rupay": "RuPay"][code.lowercased()] ?? code
    }

    private func identity(taking values: inout [SectionValue]) -> PortableIdentity {
        var identity = PortableIdentity()
        identity.firstName = take("firstname", from: &values)?.text
        identity.middleName = take("initial", from: &values)?.text
        identity.lastName = take("lastname", from: &values)?.text
        identity.company = take("company", from: &values)?.text
        identity.phone = take("defphone", from: &values)?.text
        identity.username = take("username", from: &values)?.text
        identity.email = take("email", from: &values)?.text
        if let index = values.firstIndex(where: { $0.key == "address" }), let address = values[index].value as? [String: Any] {
            values.remove(at: index)
            identity.address1 = (address["street"] as? String)?.nonEmpty
            identity.city = (address["city"] as? String)?.nonEmpty
            identity.state = (address["state"] as? String)?.nonEmpty
            identity.postalCode = (address["zip"] as? String)?.nonEmpty
            identity.country = (address["country"] as? String)?.nonEmpty?.uppercased()
        }
        return identity
    }

    /// 1Password exports PKCS#8. Ed25519 converts to the OpenSSH form iWarden
    /// signs with; a key it cannot convert returns nil and stays in fields.
    private func sshKey(taking values: inout [SectionValue]) -> PortableSshKey? {
        guard let index = values.firstIndex(where: { $0.key == "sshKey" }),
              let pem = (values[index].value as? [String: Any])?["privateKey"] as? String else { return nil }
        let result: PortableSshKey
        if let openSSH = SshKey.normalizedPEM(pem), let key = try? SshKey(openSSHPrivateKey: openSSH) {
            result = PortableSshKey(privateKey: openSSH, publicKey: key.publicKeyAuthorizedLine,
                                    keyFingerprint: key.fingerprintSHA256)
        } else if let key = SshKeyGenerator.ed25519(pkcs8PEM: pem) {
            result = PortableSshKey(privateKey: key.privateKeyPEM, publicKey: key.publicKeyAuthorizedLine,
                                    keyFingerprint: key.fingerprintSHA256)
        } else {
            return nil
        }
        values.remove(at: index)
        return result
    }
}
