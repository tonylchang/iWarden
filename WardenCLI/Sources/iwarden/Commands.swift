import Foundation
import WardenCLIProtocol
import WardenCrypto

/// Command implementations. Each returns a process exit code (0 = success).
/// `generate` needs no backend (pure `WardenCrypto`); the rest drive a
/// `VaultBackend`.
enum Commands {
    // MARK: generate (no vault)

    /// Mode is inferred from the options: `--pattern` → template, `--words` →
    /// passphrase, `--pronounceable` → pronounceable, otherwise a password.
    static func generate(_ args: Args) throws -> Int32 {
        let json = args.flags.contains("json")
        let value: String

        if let pattern = args.options["pattern"] {
            var options = PasswordGenerator.TemplateOptions()
            options.pattern = pattern
            value = try PasswordGenerator.template(options: options)
        } else if let words = args.options["words"] {
            guard let count = Int(words), count > 0 else {
                throw CLIError(.badRequest, "--words needs a positive number")
            }
            var options = PasswordGenerator.PassphraseOptions()
            options.wordCount = count
            value = try PasswordGenerator.passphrase(options: options)
        } else if args.flags.contains("pronounceable") {
            var options = PasswordGenerator.PronounceableOptions()
            if let syllables = args.options["syllables"] {
                guard let count = Int(syllables), count > 0 else {
                    throw CLIError(.badRequest, "--syllables needs a positive number")
                }
                options.syllableCount = count
            }
            value = try PasswordGenerator.pronounceable(options: options)
        } else {
            var options = PasswordGenerator.PasswordOptions()
            if let length = args.options["length"] {
                guard let n = Int(length), n > 0 else {
                    throw CLIError(.badRequest, "--length needs a positive number")
                }
                options.length = n
            }
            value = try PasswordGenerator.password(options: options)
        }

        Output.value(value, json: json)
        return 0
    }

    // MARK: vault-backed

    static func status(_ args: Args, _ backend: VaultBackend) throws -> Int32 {
        Output.status(try backend.status(), json: args.flags.contains("json"))
        return 0
    }

    static func list(_ args: Args, _ backend: VaultBackend) throws -> Int32 {
        let filter = ListFilter(
            type: args.options["type"],
            folder: args.options["folder"],
            search: args.options["search"] ?? args.positionals.first
        )
        Output.items(try backend.list(filter), json: args.flags.contains("json"))
        return 0
    }

    static func get(_ args: Args, _ backend: VaultBackend) throws -> Int32 {
        let query = try queryOrPick(args, backend)
        Output.detail(try backend.get(query), json: args.flags.contains("json"))
        return 0
    }

    static func password(_ args: Args, _ backend: VaultBackend) throws -> Int32 {
        let query = try queryOrPick(args, backend)
        Output.secret(try backend.reveal(query, .password), json: args.flags.contains("json"))
        return 0
    }

    static func totp(_ args: Args, _ backend: VaultBackend) throws -> Int32 {
        let query = try queryOrPick(args, backend)
        Output.secret(try backend.totp(query), json: args.flags.contains("json"))
        return 0
    }

    static func lock(_ args: Args, _ backend: VaultBackend) throws -> Int32 {
        try backend.lock()
        Output.ok("Vault locked.", json: args.flags.contains("json"))
        return 0
    }

    /// Auto-type an item into the frontmost app (macOS). Order matters: the
    /// Accessibility gate and the wrong-window refusal run *before* any secret is
    /// fetched, so we never Touch-ID-prompt only to refuse.
    static func type(_ args: Args, _ backend: VaultBackend) throws -> Int32 {
        let query = try requireQuery(args, verb: "type")
        let detail = try backend.get(query)   // resolves the item; throws notFound/ambiguous
        let sequence = buildSequence(args)

        // --dry-run: preview the sequence without granting Accessibility, revealing
        // a secret, or typing anything. Safe to run anywhere.
        if args.flags.contains("dry-run") {
            let reveals = sequence.contains(.password) ? " (would reveal the password via Touch ID)" : ""
            print("would auto-type \(detail.name): \(AutoType.describe(sequence))\(reveals)")
            return 0
        }

        try AutoType.ensureAccessibility()
        let target = try AutoType.currentTarget()
        let password = sequence.contains(.password) ? try backend.reveal(query, .password) : ""
        let username = detail.username ?? ""
        if sequence.contains(.username), username.isEmpty {
            FileHandle.standardError.write(Data("note: \"\(detail.name)\" has no username; typing the rest\n".utf8))
        }
        FileHandle.standardError.write(Data("auto-typing \(detail.name) → \(target.name)\n".utf8))
        AutoType.run(sequence, username: username, password: password, target: target)
        return 0
    }

    /// The keystroke sequence for `type`: `--sequence` verbatim, else the default
    /// `{user}{tab}{pass}` (or `{pass}` with `--password-only`), plus `{return}`
    /// when `--submit` is set.
    private static func buildSequence(_ args: Args) -> [AutoType.Token] {
        if let custom = args.options["sequence"] { return AutoType.parse(custom) }
        let base = args.flags.contains("password-only") ? "{pass}" : "{user}{tab}{pass}"
        return AutoType.parse(args.flags.contains("submit") ? base + "{return}" : base)
    }

    /// Copy the running binary onto the PATH (default /usr/local/bin). No vault
    /// or socket involved — a convenience so `iwarden` isn't a `swift build` away.
    static func install(_ args: Args) throws -> Int32 {
        let prefix = args.options["prefix"] ?? "/usr/local/bin"
        guard let source = Bundle.main.executablePath else {
            throw CLIError(.internalError, "couldn't locate the running iwarden binary")
        }
        let destination = prefix + "/iwarden"
        let fileManager = FileManager.default
        // Installing over ourselves: removing the destination first would delete
        // the source, leaving nothing to copy. Detect it and no-op instead.
        let resolvedSource = URL(fileURLWithPath: source).resolvingSymlinksInPath().standardizedFileURL
        let resolvedDest = URL(fileURLWithPath: destination).resolvingSymlinksInPath().standardizedFileURL
        if resolvedSource == resolvedDest {
            print("iwarden is already installed at \(destination) (nothing to do).")
            return 0
        }
        do {
            try fileManager.createDirectory(atPath: prefix, withIntermediateDirectories: true)
            if fileManager.fileExists(atPath: destination) { try fileManager.removeItem(atPath: destination) }
            try fileManager.copyItem(atPath: source, toPath: destination)
            try fileManager.setAttributes([.posixPermissions: 0o755], ofItemAtPath: destination)
        } catch {
            throw CLIError(.denied, """
                couldn't install to \(prefix): \(error.localizedDescription). \
                Try `sudo iwarden install`, or `iwarden install --prefix ~/.local/bin`.
                """)
        }
        print("Installed iwarden → \(destination)")
        if !pathContains(prefix) {
            print("note: \(prefix) is not on your PATH. Add it to use `iwarden` directly.")
        }
        return 0
    }

    private static func pathContains(_ directory: String) -> Bool {
        (ProcessInfo.processInfo.environment["PATH"] ?? "")
            .split(separator: ":").contains { $0 == Substring(directory) }
    }

    private static func requireQuery(_ args: Args, verb: String) throws -> String {
        guard let query = args.positionals.first, !query.isEmpty else {
            throw CLIError(.badRequest, "`\(verb)` needs an item name or search query")
        }
        return query
    }

    /// The positional query, or — when none is given — an interactive fuzzy pick
    /// over the vault's items (needs a terminal). Returns the chosen item's name.
    private static func queryOrPick(_ args: Args, _ backend: VaultBackend) throws -> String {
        if let query = args.positionals.first, !query.isEmpty { return query }
        let items = try backend.list(ListFilter())
        guard let chosen = try Picker.choose(from: items) else {
            throw CLIError(.denied, "no item selected")
        }
        return chosen.name
    }
}
