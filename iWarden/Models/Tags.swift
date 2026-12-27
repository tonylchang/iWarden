import Foundation
import WardenAPI
import WardenCrypto

/// The tags convention from `docs/design/TAGS.md` (Option A, confirmed
/// 2026-07-17): tags live in one reserved **text** custom field named
/// `tags` (compared case-insensitively after decryption), value a
/// comma-delimited list, encrypted like every other field. No server-side
/// registry — a tag exists iff some item carries it.
enum Tags {
    static let reservedFieldName = "tags"

    /// Whether a decrypted custom-field name is the reserved tags field.
    nonisolated static func isReservedFieldName(_ name: String?) -> Bool {
        guard let name else { return false }
        return name.trimmingCharacters(in: .whitespaces)
            .caseInsensitiveCompare(reservedFieldName) == .orderedSame
    }

    /// Canonical parse: split on commas, trim whitespace, drop empties,
    /// dedupe case-insensitively (first casing wins), sort
    /// case-insensitively.
    nonisolated static func parse(_ value: String) -> [String] {
        var seen: Set<String> = []
        var tags: [String] = []
        for piece in value.split(separator: ",") {
            let tag = piece.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !tag.isEmpty else { continue }
            let key = tag.lowercased()
            guard !seen.contains(key) else { continue }
            seen.insert(key)
            tags.append(tag)
        }
        return tags.sorted { $0.localizedCaseInsensitiveCompare($1) == .orderedAscending }
    }

    /// The index of the managed tags field — the one `tags(in:decrypt:)`
    /// adopts: the first text field (type 0) whose decrypted name is the
    /// reserved name. Later duplicates stay ordinary fields per the design's
    /// collision rule, so displays hide exactly this index and nothing else.
    /// `decrypt` is the item's content-key decrypt, so org-shared items
    /// resolve correctly.
    nonisolated static func managedFieldIndex(
        in fields: [CustomField]?,
        decrypt: (String?) -> String?
    ) -> Int? {
        fields?.firstIndex { field in
            field.type == 0 && isReservedFieldName(decrypt(field.name))
        }
    }

    /// Extracts an item's tags from its custom fields: the first text field
    /// (type 0) whose decrypted name is the reserved name, adopted per the
    /// design's collision rule. `decrypt` is the item's content-key decrypt,
    /// so org-shared items resolve correctly.
    nonisolated static func tags(
        in fields: [CustomField]?,
        decrypt: (String?) -> String?
    ) -> [String] {
        guard let fields, let index = managedFieldIndex(in: fields, decrypt: decrypt) else { return [] }
        return parse(decrypt(fields[index].value) ?? "")
    }

    /// The vault-wide tag list: the sorted case-insensitive union of every
    /// item's tags (first casing encountered wins the display form).
    nonisolated static func allTags(in items: [VaultItem]) -> [String] {
        var seen: Set<String> = []
        var union: [String] = []
        for item in items {
            for tag in item.tags {
                let key = tag.lowercased()
                guard !seen.contains(key) else { continue }
                seen.insert(key)
                union.append(tag)
            }
        }
        return union.sorted { $0.localizedCaseInsensitiveCompare($1) == .orderedAscending }
    }

    // MARK: Editor autocomplete (pure, unit-tested)

    /// Suggestions for the token currently being typed (the text after the
    /// last comma): known tags matching it case-insensitively, excluding
    /// tags already present in the field. An empty token suggests all
    /// remaining tags.
    nonisolated static func suggestions(forText text: String, from all: [String]) -> [String] {
        let existing = Set(parse(text).map { $0.lowercased() })
        let current = text.split(separator: ",", omittingEmptySubsequences: false)
            .last.map { $0.trimmingCharacters(in: .whitespaces) } ?? ""
        return all.filter { tag in
            !existing.contains(tag.lowercased())
                && (current.isEmpty || tag.range(of: current, options: .caseInsensitive) != nil)
        }
    }

    /// Replaces the in-progress token with the chosen suggestion, keeping
    /// the completed tags before it.
    nonisolated static func applyingSuggestion(_ suggestion: String, toText text: String) -> String {
        var pieces = text.split(separator: ",", omittingEmptySubsequences: false)
            .map { $0.trimmingCharacters(in: .whitespaces) }
        if pieces.isEmpty {
            pieces = [suggestion]
        } else {
            pieces[pieces.count - 1] = suggestion
        }
        return pieces.filter { !$0.isEmpty }.joined(separator: ", ")
    }
}

extension VaultItem {
    /// Case-insensitive membership, matching the parse rules.
    func hasTag(_ tag: String) -> Bool {
        tags.contains { $0.caseInsensitiveCompare(tag) == .orderedSame }
    }
}
