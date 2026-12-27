import Foundation
import WardenCLIProtocol

/// Renders results as either a human-readable line/table (default) or JSON
/// (`--json`). JSON encodes the wire DTOs directly, so the machine format is the
/// protocol's own shape.
enum Output {
    private static let encoder: JSONEncoder = {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        return encoder
    }()

    /// A single generated/revealed string. As plain text it is printed alone (so
    /// it pipes cleanly); as JSON it is `{"value": …}`.
    static func value(_ value: String, json: Bool) {
        json ? printJSON(["value": value]) : print(value)
    }

    /// Same shape as `value`; named separately so intent reads at the call site.
    static func secret(_ value: String, json: Bool) {
        Self.value(value, json: json)
    }

    static func ok(_ message: String, json: Bool) {
        json ? printJSON(["ok": true]) : print(message)
    }

    static func status(_ info: StatusInfo, json: Bool) {
        if json { printJSON(info); return }
        print(info.unlocked ? "unlocked" : "locked")
        if let account = info.account { print("account: \(account)") }
        if let count = info.itemCount { print("items:   \(count)") }
    }

    static func items(_ items: [ItemSummary], json: Bool) {
        if json { printJSON(items); return }
        guard !items.isEmpty else { print("No items."); return }
        for item in items {
            var line = item.name
            if let username = item.username, !username.isEmpty { line += "  (\(username))" }
            var badges: [String] = []
            if item.favorite { badges.append("★") }
            if item.hasTotp { badges.append("totp") }
            if !badges.isEmpty { line += "  [\(badges.joined(separator: " "))]" }
            print(line)
        }
    }

    static func detail(_ detail: ItemDetail, json: Bool) {
        if json { printJSON(detail); return }
        print(detail.name)
        print("  type:     \(detail.type)")
        if let username = detail.username, !username.isEmpty { print("  username: \(username)") }
        if !detail.uris.isEmpty { print("  uris:     \(detail.uris.joined(separator: ", "))") }
        if let folder = detail.folder { print("  folder:   \(folder)") }
        if detail.favorite { print("  favorite: yes") }
        if !detail.fieldNames.isEmpty { print("  fields:   \(detail.fieldNames.joined(separator: ", "))") }
        var has: [String] = []
        if detail.hasPassword { has.append("password") }
        if detail.hasTotp { has.append("totp") }
        if detail.hasNotes { has.append("notes") }
        if !has.isEmpty { print("  has:      \(has.joined(separator: ", ")) (use `password`/`totp` to read)") }
    }

    private static func printJSON<T: Encodable>(_ value: T) {
        guard let data = try? encoder.encode(value), let string = String(data: data, encoding: .utf8) else {
            FileHandle.standardError.write(Data("error: could not encode JSON output\n".utf8))
            return
        }
        print(string)
    }
}
