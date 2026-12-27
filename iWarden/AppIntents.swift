import AppIntents
import WardenCrypto

/// App Intents (Shortcuts / Siri / Spotlight actions).
///
/// Security boundary: no intent returns vault contents to the Shortcuts
/// ecosystem — no item entities, passwords, or TOTP codes. The generators
/// never touch the vault; Lock only removes state; Search opens the app,
/// where the normal unlock gate applies.

/// Generates a random password without opening or unlocking the vault.
/// Background-capable, and returns the password so it chains in Shortcuts.
struct GeneratePasswordIntent: AppIntent {
    static let title: LocalizedStringResource = "Generate Password"
    static let description = IntentDescription(
        "Generates a random password. Does not open or unlock your vault.",
        categoryName: "Generator"
    )
    static let openAppWhenRun = false

    @Parameter(title: "Length", default: 16, inclusiveRange: (5, 128))
    var length: Int

    @Parameter(title: "Include Symbols", default: true)
    var includeSymbols: Bool

    func perform() async throws -> some ReturnsValue<String> & ProvidesDialog {
        let password = try PasswordGenerator.password(
            options: Self.options(length: length, includeSymbols: includeSymbols)
        )
        // The dialog is what Siri speaks — never the password itself.
        return .result(value: password, dialog: "Generated a new password.")
    }

    /// Pure parameter mapping (unit-tested): app defaults plus the exposed
    /// knobs, with the length clamped to the generator's supported range.
    static func options(length: Int, includeSymbols: Bool) -> PasswordGenerator.PasswordOptions {
        var options = PasswordGenerator.PasswordOptions()
        options.length = min(max(length, 5), 128)
        options.includeSpecial = includeSymbols
        return options
    }
}

/// Generates a random passphrase (EFF wordlist); same boundary as above.
struct GeneratePassphraseIntent: AppIntent {
    static let title: LocalizedStringResource = "Generate Passphrase"
    static let description = IntentDescription(
        "Generates a random passphrase. Does not open or unlock your vault.",
        categoryName: "Generator"
    )
    static let openAppWhenRun = false

    @Parameter(title: "Words", default: 6, inclusiveRange: (3, 20))
    var words: Int

    @Parameter(title: "Capitalize", default: false)
    var capitalize: Bool

    @Parameter(title: "Include Number", default: false)
    var includeNumber: Bool

    func perform() async throws -> some ReturnsValue<String> & ProvidesDialog {
        let passphrase = try PasswordGenerator.passphrase(
            options: Self.options(words: words, capitalize: capitalize, includeNumber: includeNumber)
        )
        return .result(value: passphrase, dialog: "Generated a new passphrase.")
    }

    /// Pure parameter mapping (unit-tested).
    static func options(words: Int, capitalize: Bool, includeNumber: Bool) -> PasswordGenerator.PassphraseOptions {
        var options = PasswordGenerator.PassphraseOptions()
        options.wordCount = min(max(words, 3), 20)
        options.capitalize = capitalize
        options.includeNumber = includeNumber
        return options
    }
}

/// Locks the vault immediately — key material and plaintext drop from memory.
/// Background-capable so automations (leaving home, focus changes) can lock
/// without bringing the app forward. A locked or signed-out vault is a no-op.
struct LockVaultIntent: AppIntent {
    static let title: LocalizedStringResource = "Lock Vault"
    static let description = IntentDescription(
        "Locks the vault immediately.",
        categoryName: "Vault"
    )
    static let openAppWhenRun = false

    @MainActor
    func perform() async throws -> some ProvidesDialog {
        AppModel.shared?.lock()
        return .result(dialog: "Vault locked.")
    }
}

/// Opens the app with the vault search pre-filled. If the vault is locked the
/// query is stashed and applied right after unlock — no vault data is read or
/// returned here; the app's unlock gate is unchanged.
struct SearchVaultIntent: AppIntent {
    static let title: LocalizedStringResource = "Search Vault"
    static let description = IntentDescription(
        "Opens iWarden and searches your vault. Unlock is still required.",
        categoryName: "Vault"
    )
    static let openAppWhenRun = true

    @Parameter(title: "Search For")
    var query: String?

    @MainActor
    func perform() async throws -> some IntentResult {
        AppModel.shared?.request(.search(query ?? ""))
        return .result()
    }
}

/// Zero-setup Siri/Spotlight phrases for the intents above.
struct iWardenShortcuts: AppShortcutsProvider {
    static var appShortcuts: [AppShortcut] {
        AppShortcut(
            intent: GeneratePasswordIntent(),
            phrases: [
                "Generate a password with \(.applicationName)",
                "Make a new password with \(.applicationName)",
            ],
            shortTitle: "Generate Password",
            systemImageName: "dice"
        )
        AppShortcut(
            intent: GeneratePassphraseIntent(),
            phrases: ["Generate a passphrase with \(.applicationName)"],
            shortTitle: "Generate Passphrase",
            systemImageName: "text.word.spacing"
        )
        AppShortcut(
            intent: LockVaultIntent(),
            phrases: [
                "Lock \(.applicationName)",
                "Lock my \(.applicationName) vault",
            ],
            shortTitle: "Lock Vault",
            systemImageName: "lock.fill"
        )
        AppShortcut(
            intent: SearchVaultIntent(),
            phrases: ["Search \(.applicationName)"],
            shortTitle: "Search Vault",
            systemImageName: "magnifyingglass"
        )
    }
}
