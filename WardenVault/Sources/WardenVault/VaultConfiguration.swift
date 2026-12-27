import Foundation
import CryptoKit
import WardenSecurity
import WardenStore

/// Shared identifiers so the app and the AutoFill extension read and write
/// the same encrypted vault cache and keychain items.
public struct VaultConfiguration: Sendable {
    public let appGroupIdentifier: String
    public let keychainAccessGroup: String
    public let keychainService: String
    /// Debug-only isolation for demo/capture runs: when set, the vault cache
    /// and the active-account marker live under this directory (and keychain
    /// items under a separate service) instead of the shared App Group, so a
    /// scripted session can never read or clobber the user's real state.
    public let ephemeralStoreDirectory: URL?

    /// The OS suggestion index is scoped to the installed provider, not to a
    /// cache or Keychain service. Captures using the installed identity cannot
    /// access it; a distinct DEBUG acceptance provider owns a separate index.
    public var allowsSystemCredentialPublishing: Bool {
        #if DEBUG
        if isDedicatedAcceptanceProvider { return true }
        #endif
        return ephemeralStoreDirectory == nil
    }

    /// Local agents belong to the production vault or the separately signed
    /// Acceptance app. A temporary capture using the production identity must
    /// never open a socket beside the installed vault.
    public var localAgentAppGroupIdentifier: String? {
        #if DEBUG
        if isDedicatedAcceptanceProvider { return appGroupIdentifier }
        #endif
        return ephemeralStoreDirectory == nil ? appGroupIdentifier : nil
    }
    #if DEBUG
    private var isDedicatedAcceptanceProvider = false
    static let acceptanceBundleIdentifier = "net.1x0.iWarden.Acceptance"
    static func isAcceptanceBundle(_ identifier: String?) -> Bool {
        guard let identifier else { return false }
        return identifier == acceptanceBundleIdentifier || identifier.hasPrefix(acceptanceBundleIdentifier + ".")
    }
    #endif

    public init(
        appGroupIdentifier: String,
        keychainAccessGroup: String,
        keychainService: String = "net.1x0.iWarden",
        ephemeralStoreDirectory: URL? = nil
    ) {
        self.appGroupIdentifier = appGroupIdentifier
        self.keychainAccessGroup = keychainAccessGroup
        if let ephemeralStoreDirectory {
            let material = keychainService + "\n" + ephemeralStoreDirectory.standardizedFileURL.path
            let scope = SHA256.hash(data: Data(material.utf8)).map { String(format: "%02x", $0) }.joined()
            self.keychainService = keychainService + ".isolated." + scope
        } else {
            self.keychainService = keychainService
        }
        self.ephemeralStoreDirectory = ephemeralStoreDirectory
    }

    /// The production configuration shared by both targets. The keychain
    /// access group is written without the app-id prefix; the system
    /// resolves it against the target's `keychain-access-groups` entitlement.
    public static let shared: VaultConfiguration = {
        #if DEBUG
        if let isolated = isolatedUITestConfiguration(
            arguments: ProcessInfo.processInfo.arguments,
            environment: ProcessInfo.processInfo.environment,
            temporaryDirectory: FileManager.default.temporaryDirectory
        ) { return isolated }
        // The app test host must never inspect or migrate the installed vault.
        // Xcode supplies XCTestConfigurationFilePath to hosted unit tests.
        if ProcessInfo.processInfo.environment["XCTestConfigurationFilePath"] != nil {
            return VaultConfiguration(
                appGroupIdentifier: "group.net.1x0.iWarden",
                keychainAccessGroup: "net.1x0.iWarden.shared",
                keychainService: "net.1x0.iWarden.tests.\(ProcessInfo.processInfo.processIdentifier)",
                ephemeralStoreDirectory: FileManager.default.temporaryDirectory
                    .appending(path: "iWarden-tests-\(ProcessInfo.processInfo.processIdentifier)")
            )
        }
        // A dedicated validation build carries this UUID in every app/extension
        // Info.plist. Unlike launch environment variables it survives OS cold
        // launches and is visible to the separately launched extension.
        let acceptanceRun = Bundle.main.object(forInfoDictionaryKey: "IWardenSystemAcceptanceRunID") as? String
        if let run = acceptanceRun ?? (isAcceptanceBundle(Bundle.main.bundleIdentifier) ? UUID().uuidString : nil) {
            let group = isAcceptanceBundle(Bundle.main.bundleIdentifier)
                ? "group." + acceptanceBundleIdentifier : "group.net.1x0.iWarden"
            return systemAcceptanceConfiguration(runIdentifier: run,
                groupDirectory: FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: group),
                temporaryDirectory: FileManager.default.temporaryDirectory,
                bundleIdentifier: Bundle.main.bundleIdentifier)
        }
        // The directory must be inside the app sandbox (e.g. the container's
        // tmp/) or the store open will fail. Extensions never see this env
        // var, so they keep using the real App Group.
        if let dir = ProcessInfo.processInfo.environment["IWARDEN_DEBUG_STORE_DIR"] {
            return VaultConfiguration(
                appGroupIdentifier: "group.net.1x0.iWarden",
                keychainAccessGroup: "net.1x0.iWarden.shared",
                keychainService: "net.1x0.iWarden.debug-capture",
                ephemeralStoreDirectory: URL(fileURLWithPath: dir, isDirectory: true)
            )
        }
        #endif
        return VaultConfiguration(
            appGroupIdentifier: "group.net.1x0.iWarden",
            keychainAccessGroup: "net.1x0.iWarden.shared"
        )
    }()

    #if DEBUG
    /// A UI test's reset flag must never reach the normal cache, tokens or
    /// account marker, even when the runner supplies no launch environment.
    /// A validated run ID can keep an explicit test workflow in one namespace;
    /// arbitrary paths/service names are never accepted from this variable.
    static func isolatedUITestConfiguration(arguments: [String], environment: [String: String],
                                            temporaryDirectory: URL) -> VaultConfiguration? {
        guard arguments.contains("IWARDEN_UITEST_RESET") else { return nil }
        let run = environment["IWARDEN_UI_TEST_RUN_ID"].flatMap(UUID.init(uuidString:)) ?? UUID()
        let suffix = run.uuidString.lowercased()
        return VaultConfiguration(appGroupIdentifier: "group.net.1x0.iWarden",
            keychainAccessGroup: "net.1x0.iWarden.shared",
            keychainService: "net.1x0.iWarden.ui-tests.\(suffix)",
            ephemeralStoreDirectory: temporaryDirectory.appendingPathComponent("iWarden-ui-tests-\(suffix)", isDirectory: true))
    }

    static func systemAcceptanceConfiguration(runIdentifier: String, groupDirectory: URL?,
                                               temporaryDirectory: URL, bundleIdentifier: String? = nil) -> VaultConfiguration {
        // A malformed test marker still isolates instead of falling through
        // to the installed vault. Build tooling must verify the expected UUID.
        let run = (UUID(uuidString: runIdentifier) ?? UUID()).uuidString.lowercased()
        let dedicated = isAcceptanceBundle(bundleIdentifier)
        let namespace = dedicated ? acceptanceBundleIdentifier : "net.1x0.iWarden"
        var configuration = VaultConfiguration(appGroupIdentifier: "group." + namespace,
            keychainAccessGroup: namespace + ".shared",
            keychainService: "net.1x0.iWarden.system-acceptance.\(run)",
            ephemeralStoreDirectory: (groupDirectory ?? temporaryDirectory)
                .appendingPathComponent("NativeAcceptance-\(run)", isDirectory: true))
        // Only a separately identified DEBUG provider may publish generated
        // suggestions. A marker added to the installed app cannot opt it in.
        configuration.isDedicatedAcceptanceProvider = dedicated
        return configuration
    }
    #endif

    @MainActor
    public func makeStore() throws -> VaultStore {
        if let ephemeralStoreDirectory {
            try FileManager.default.createDirectory(
                at: ephemeralStoreDirectory, withIntermediateDirectories: true)
            return try VaultStore(
                directURL: ephemeralStoreDirectory.appending(path: "iWardenVault.store"))
        }
        return try VaultStore(appGroupIdentifier: appGroupIdentifier)
    }

    public func sessionLockDirectory() throws -> URL {
        if let ephemeralStoreDirectory { return ephemeralStoreDirectory.appendingPathComponent("SessionLocks") }
        guard let group = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: appGroupIdentifier) else {
            throw TokenVault.Failure.coordinationUnavailable
        }
        return group.appendingPathComponent("SessionLocks")
    }

    public func makeTokenVault() -> TokenVault {
        TokenVault(keychain: makeKeychain(), coordinationDirectory: try? sessionLockDirectory(), requiresCoordination: true)
    }

    public func makeVaultKeyStore(keychain: (any KeychainClient)? = nil) -> VaultKeyStore {
        VaultKeyStore(keychain: keychain ?? makeKeychain(), coordinationDirectory: try? sessionLockDirectory(),
                      requiresCoordination: true)
    }

    /// Isolated stores also isolate settings, including auto-lock and unlock
    /// offer flags. Production keeps the existing app preferences domain.
    public func makePreferences() -> UserDefaults {
        guard ephemeralStoreDirectory != nil else { return .standard }
        guard let preferences = UserDefaults(suiteName: keychainService) else {
            preconditionFailure("Could not create isolated preferences")
        }
        return preferences
    }

    // MARK: Active account (multi-account)

    private static let activeProfileIdKey = "iwarden.active-profile-id"

    /// The profile id of the account the app has marked active, shared with
    /// the extensions through the App Group so AutoFill/Share act on the same
    /// account the user switched to (not just the first cached row). The id is
    /// an opaque, non-secret identifier. Isolated app/extension builds use a
    /// unique key in the shared domain; they cannot repoint the installed vault.
    private var activeProfileDefaults: UserDefaults? {
        return UserDefaults(suiteName: appGroupIdentifier)
    }

    private var activeProfileKey: String {
        ephemeralStoreDirectory == nil ? Self.activeProfileIdKey : Self.activeProfileIdKey + "." + keychainService
    }

    public var activeProfileId: String? {
        activeProfileDefaults?.string(forKey: activeProfileKey)
    }

    public func setActiveProfileId(_ id: String?) {
        let defaults = activeProfileDefaults
        if let id {
            defaults?.set(id, forKey: activeProfileKey)
        } else {
            defaults?.removeObject(forKey: activeProfileKey)
        }
    }

    public func makeKeychain() -> SystemKeychain {
        // Resolve the app-identifier prefix at runtime; fall back to no
        // access group (app-local keychain) if resolution fails, so unlock
        // still works even if sharing with the extension can't be set up.
        let group = KeychainAccessGroup.resolved(suffix: keychainAccessGroup)
        return SystemKeychain(service: keychainService, accessGroup: group)
    }
}
