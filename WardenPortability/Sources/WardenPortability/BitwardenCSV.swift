import Foundation
import WardenAPI

/// Bitwarden's CSV column set. CSV is lossy — only logins and secure notes
/// round-trip; cards and identities have no standard columns.
enum BitwardenCSVColumns {
    static let header = [
        "folder", "favorite", "type", "name", "notes", "fields", "reprompt",
        "login_uri", "login_username", "login_password", "login_totp",
    ]
}

/// Exports the vault as Bitwarden CSV. Cards and identities are not
/// representable and are skipped; ``skippedCount`` after a `serialize` reports
/// how many were dropped so the UI can warn.
public final class BitwardenCSVExporter: VaultExporter {
    public private(set) var skippedCount = 0

    public init() {}

    public func serialize(_ vault: PortableVault) throws -> Data {
        skippedCount = 0
        var rows: [[String]] = [BitwardenCSVColumns.header]
        for item in vault.items {
            switch item.type {
            case .login, .secureNote:
                rows.append(row(for: item))
            case .card, .identity, .sshKey:
                skippedCount += 1  // no CSV columns for these item types
            }
        }
        return CSVWriter.writeData(rows, trailingNewline: true)
    }

    private func row(for item: PortableItem) -> [String] {
        let login = item.login
        return [
            item.folderName ?? "",
            item.favorite ? "1" : "",
            item.type == .secureNote ? "note" : "login",
            item.name,
            item.notes ?? "",
            encodeFields(item.customFields),
            item.reprompt ? "1" : "0",
            login?.uris.first?.uri ?? "",
            login?.username ?? "",
            login?.password ?? "",
            login?.totp ?? "",
        ]
    }

    /// Bitwarden serializes custom fields into one cell as `name: value` lines.
    /// Only text and hidden values have a representation here.
    private func encodeFields(_ fields: [PortableCustomField]) -> String {
        fields.compactMap { field -> String? in
            guard field.kind == .text || field.kind == .hidden, let value = field.value else { return nil }
            return "\(field.name): \(value)"
        }.joined(separator: "\n")
    }
}

/// Imports Bitwarden CSV into the IR.
public struct BitwardenCSVImporter: VaultImporter {
    public init() {}

    public func parse(_ data: Data) throws -> PortableVault {
        let (header, rows) = try CSVReader.parseWithHeader(data)
        // Reject a file that isn't a Bitwarden CSV (e.g. a LastPass export
        // chosen under the wrong source) rather than mapping it to garbage.
        let columns = Set(header.map { $0.lowercased() })
        guard !columns.isDisjoint(with: ["login_username", "login_password", "login_uri", "reprompt"]) else {
            throw PortabilityError.unsupportedFormat("this file doesn't look like a Bitwarden CSV export")
        }
        let items = rows.compactMap(item(from:))
        let folders = orderedFolders(items)
        return PortableVault(folders: folders, items: items)
    }

    private func item(from row: [String: String]) -> PortableItem? {
        let name = row["name"]?.nonEmpty ?? row["login_uri"]?.nonEmpty ?? "(unnamed)"
        let isNote = (row["type"] ?? "").lowercased().contains("note")
        var item = PortableItem(
            type: isNote ? .secureNote : .login,
            name: name,
            notes: row["notes"]?.nonEmpty,
            favorite: row["favorite"] == "1",
            reprompt: row["reprompt"] == "1",
            folderName: row["folder"]?.nonEmpty
        )
        if !isNote {
            let uri = row["login_uri"]?.nonEmpty
            item.login = PortableLogin(
                username: row["login_username"]?.nonEmpty,
                password: row["login_password"]?.nonEmpty,
                totp: row["login_totp"]?.nonEmpty,
                uris: uri.map { [PortableURI(uri: $0, match: nil)] } ?? []
            )
        }
        item.customFields = decodeFields(row["fields"])
        return item
    }

    /// Parses the `fields` cell (`name: value` per line) back into text fields.
    private func decodeFields(_ cell: String?) -> [PortableCustomField] {
        guard let cell, !cell.isEmpty else { return [] }
        return cell.split(whereSeparator: \.isNewline).compactMap { line in
            guard let separator = line.range(of: ": ") else { return nil }
            let name = String(line[line.startIndex..<separator.lowerBound])
            let value = String(line[separator.upperBound...])
            return PortableCustomField(name: name, value: value, kind: .text)
        }
    }

    private func orderedFolders(_ items: [PortableItem]) -> [PortableFolder] {
        var seen = Set<String>()
        var folders: [PortableFolder] = []
        for name in items.compactMap(\.folderName) where seen.insert(name).inserted {
            folders.append(PortableFolder(name: name))
        }
        return folders
    }
}

extension String {
    /// Nil when the string is empty, so blank CSV cells become absent fields.
    var nonEmpty: String? { isEmpty ? nil : self }
}
