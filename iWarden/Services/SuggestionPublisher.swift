import Foundation
import WardenVault

/// Decides when the system's AutoFill suggestions need rebuilding.
///
/// Building them reads and decrypts every login, and the session changes far
/// more often than its items do (coming online, a renewed token, a sync), so
/// this rebuilds only for a different account or item set. It also builds
/// nothing while iWarden isn't enabled as an AutoFill provider.
@MainActor
final class SuggestionPublisher {
    /// What a set of suggestions is built from.
    struct Source: Equatable {
        let account: VaultAccountContext
        let itemsRevision: UUID
    }

    private let isEnabled: () async -> Bool
    /// The last source handled, or being handled.
    private var source: Source?
    /// What the system is known to hold; nil while a publish is unconfirmed.
    private var published: [CredentialSuggestion]?
    private var token = 0

    init(isEnabled: @escaping () async -> Bool) { self.isEnabled = isEnabled }

    /// Rebuilds and publishes the suggestions if `source` is new. `publish`
    /// returns whether the system accepted them.
    @discardableResult
    func update(source: Source, build: @escaping @MainActor () -> [CredentialSuggestion]?,
                publish: @escaping @MainActor ([CredentialSuggestion]) async throws -> Bool) -> Task<Void, Never>? {
        guard source != self.source else { return nil }
        self.source = source
        token += 1
        let token = token
        return Task {
            guard await isEnabled() else {
                if token == self.token { published = nil }
                return
            }
            guard token == self.token else { return }
            guard let suggestions = build() else {
                self.source = nil
                return
            }
            guard suggestions != published else { return }
            // Until this lands, what the system holds is unknown.
            published = nil
            do {
                if try await publish(suggestions), token == self.token { published = suggestions }
            } catch {
                if token == self.token { self.source = nil } // the next session change retries
            }
        }
    }

    /// The vault locked: abandon unfinished work. Published suggestions stay,
    /// so AutoFill can offer them and unlock on demand.
    func stop() {
        token += 1
        source = nil
    }

    /// The suggestions were, or are about to be, removed from the system.
    func reset() {
        stop()
        published = nil
    }

    /// Lets the next update try again if nothing is known to be published. The
    /// user may have just enabled iWarden in system settings, which the app
    /// can only discover by asking.
    func retryIfUnpublished() {
        if published == nil { source = nil }
    }
}
