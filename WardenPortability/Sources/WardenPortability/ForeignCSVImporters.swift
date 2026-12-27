import Foundation
import WardenAPI

extension Dictionary where Key == String, Value == String {
    /// Case-insensitive lookup across candidate column names, returning the
    /// first non-empty match. Foreign exports vary in header casing.
    func column(_ names: String...) -> String? {
        let lowered = Dictionary<String, String>(
            map { ($0.key.lowercased(), $0.value) }, uniquingKeysWith: { first, _ in first }
        )
        for name in names {
            if let value = lowered[name.lowercased()]?.nonEmpty { return value }
        }
        return nil
    }
}

/// Every column whose (lowercased) name isn't in `mapped` and has a value,
/// preserved as a text custom field — matching the app's preserve-verbatim
/// ethos so foreign data is never silently dropped.
func preservedFields(_ row: [String: String], mapped: Set<String>) -> [PortableCustomField] {
    row.filter { !mapped.contains($0.key.lowercased()) && !$0.value.isEmpty }
        .map { PortableCustomField(name: $0.key, value: $0.value, kind: .text) }
        .sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
}

/// Throws unless the CSV header shares at least one signature column with the
/// expected format, so a mismatched file (e.g. the wrong source selected) is
/// rejected rather than mapped to garbage.
func requireCSVSignature(_ header: [String], anyOf signature: Set<String>, format: String) throws {
    let columns = Set(header.map { $0.lowercased() })
    guard !columns.isDisjoint(with: signature) else {
        throw PortabilityError.unsupportedFormat("this file doesn't look like a \(format) export")
    }
}

/// Distinct folder names from items, in first-seen order.
func portableFolders(from items: [PortableItem]) -> [PortableFolder] {
    var seen = Set<String>()
    var folders: [PortableFolder] = []
    for name in items.compactMap(\.folderName) where seen.insert(name).inserted {
        folders.append(PortableFolder(name: name))
    }
    return folders
}

/// LastPass CSV: `url,username,password,totp,extra,name,grouping,fav`.
/// Secure-note rows use `url == "http://sn"`.
public struct LastPassCSVImporter: VaultImporter {
    public init() {}

    public func parse(_ data: Data) throws -> PortableVault {
        let (header, rows) = try CSVReader.parseWithHeader(data)
        try requireCSVSignature(header, anyOf: ["grouping", "extra", "fav"], format: "LastPass")
        let items = rows.compactMap(item(from:))
        return PortableVault(folders: portableFolders(from: items), items: items)
    }

    private func item(from row: [String: String]) -> PortableItem? {
        let url = row.column("url")
        let isNote = url == "http://sn"
        var item = PortableItem(
            type: isNote ? .secureNote : .login,
            name: row.column("name") ?? url ?? "(unnamed)",
            notes: row.column("extra"),
            favorite: (row.column("fav") ?? "0") == "1",
            folderName: row.column("grouping")
        )
        if !isNote {
            item.login = PortableLogin(
                username: row.column("username"),
                password: row.column("password"),
                totp: row.column("totp"),
                uris: url.map { [PortableURI(uri: $0, match: nil)] } ?? []
            )
        }
        item.customFields = preservedFields(
            row, mapped: ["url", "username", "password", "totp", "extra", "name", "grouping", "fav"]
        )
        return item
    }
}

/// Apple Passwords / iCloud Keychain CSV:
/// `Title,URL,Username,Password,Notes,OTPAuth`. Every row is a login.
public struct ApplePasswordsCSVImporter: VaultImporter {
    public init() {}

    public func parse(_ data: Data) throws -> PortableVault {
        let (header, rows) = try CSVReader.parseWithHeader(data)
        try requireCSVSignature(header, anyOf: ["title", "otpauth"], format: "Apple Passwords")
        let items = rows.compactMap(item(from:))
        return PortableVault(folders: [], items: items)
    }

    private func item(from row: [String: String]) -> PortableItem? {
        let url = row.column("url")
        var item = PortableItem(
            type: .login,
            name: row.column("title") ?? url ?? "(unnamed)",
            notes: row.column("notes")
        )
        item.login = PortableLogin(
            username: row.column("username"),
            password: row.column("password"),
            // OTPAuth is an otpauth:// URI, which TotpGenerator already parses.
            totp: row.column("otpauth", "otp"),
            uris: url.map { [PortableURI(uri: $0, match: nil)] } ?? []
        )
        item.customFields = preservedFields(
            row, mapped: ["title", "url", "username", "password", "notes", "otpauth", "otp"]
        )
        return item
    }
}

/// 1Password CSV. Column names vary by export; the common login set is mapped
/// and everything else is preserved as a custom field.
public struct OnePasswordCSVImporter: VaultImporter {
    public init() {}

    public func parse(_ data: Data) throws -> PortableVault {
        let (header, rows) = try CSVReader.parseWithHeader(data)
        try requireCSVSignature(header, anyOf: ["title", "one-time password"], format: "1Password")
        let items = rows.compactMap(item(from:))
        return PortableVault(folders: [], items: items)
    }

    private func item(from row: [String: String]) -> PortableItem? {
        let url = row.column("url", "website", "urls")
        var item = PortableItem(
            type: .login,
            name: row.column("title", "name") ?? url ?? "(unnamed)",
            notes: row.column("notes", "note")
        )
        item.login = PortableLogin(
            username: row.column("username", "user name", "login username", "email"),
            password: row.column("password", "login password"),
            totp: row.column("otpauth", "one-time password", "otp"),
            uris: url.map { [PortableURI(uri: $0, match: nil)] } ?? []
        )
        item.customFields = preservedFields(
            row,
            mapped: [
                "title", "name", "url", "website", "urls", "notes", "note",
                "username", "user name", "login username", "email",
                "password", "login password", "otpauth", "one-time password", "otp",
                "type",
            ]
        )
        return item
    }
}
