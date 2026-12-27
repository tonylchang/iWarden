import Foundation
import WardenAPI
import WardenSecurity

/// A reusable scaffold for new items: the item type, folder, custom-field
/// *names* (structure), and the reprompt/favorite flags. Deliberately holds no
/// secret values (no username, password, URIs) — those are per-item. Stored
/// encrypted in the Keychain (device-only), so even the structural field names
/// aren't left in plaintext, matching how iWarden treats folder names.
struct ItemTemplate: Codable, Identifiable, Equatable {
    var id: String = UUID().uuidString
    var name: String
    /// Raw ``CipherType`` value; kept as Int so the model is Codable.
    var typeRaw: Int
    var folderId: String?
    var customFieldNames: [String]
    var reprompt: Bool
    var favorite: Bool

    var type: CipherType { CipherType(rawValue: typeRaw) ?? .login }

    /// Captures the reusable structure of a draft (no secret values).
    init(name: String, draft: ItemDraft) {
        self.name = name
        self.typeRaw = draft.type.rawValue
        self.folderId = draft.folderId
        self.customFieldNames = draft.customFields
            .map { $0.name.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        self.reprompt = draft.reprompt
        self.favorite = draft.favorite
    }
}

extension ItemDraft {
    /// A fresh draft scaffolded from a template — type/folder/flags set and the
    /// template's custom-field rows pre-created with empty values.
    init(template: ItemTemplate) {
        self.init()
        self.type = template.type
        self.folderId = template.folderId
        self.reprompt = template.reprompt
        self.favorite = template.favorite
        self.customFields = template.customFieldNames.map {
            CustomFieldDraft(kind: .text, name: $0, value: "")
        }
    }
}

/// Persists item templates in the Keychain (encrypted, device-only). Templates
/// are personal workflow, not account secrets, so they're stored under one key
/// and survive across accounts.
struct TemplateStore {
    let keychain: KeychainClient
    private static let key = KeychainKey(account: "item-templates", policy: .whenUnlockedThisDeviceOnly)

    func load() -> [ItemTemplate] {
        guard let data = try? keychain.data(for: Self.key, context: nil),
              let templates = try? JSONDecoder().decode([ItemTemplate].self, from: data) else { return [] }
        return templates
    }

    func save(_ templates: [ItemTemplate]) {
        if templates.isEmpty {
            try? keychain.removeItem(for: Self.key)
        } else if let data = try? JSONEncoder().encode(templates) {
            try? keychain.set(data, for: Self.key)
        }
    }
}
