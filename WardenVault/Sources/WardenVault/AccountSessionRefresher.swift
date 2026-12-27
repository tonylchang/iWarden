import Foundation
import WardenAPI
import WardenSecurity
import WardenStore

/// App and extensions serialize refreshes across processes with an async
/// per-account refresh lease (``TokenVault/refreshLockURL(scope:)``), held from
/// reading the predecessor token through committing its rotation.
///
/// The lease must span the network calls. On a server with one-time refresh
/// tokens, a lock-free loser receives `invalid_grant` while the winner is
/// still validating its new token (profile/sync round trips). The loser then
/// sees an unchanged stored token, concludes it is dead, and deletes it; the
/// winner's compare-and-swap fails and both processes end up signed out. The
/// async lease has a 30 s timeout, so a stalled server delays other refreshes
/// rather than blocking them indefinitely. (The "never hold it around network
/// requests" guidance applies to the synchronous `ProcessFileLock.withLock`
/// custody transactions, not to this lease.)
///
/// Inside the lease, three further checks guard against changes that do not
/// take it (sign-in, sign-out, direct token writes):
/// 1. **Compare-and-swap commit**: `replaceRefreshToken(ifCurrent:)` only
///    succeeds if the token hasn't changed since we read it. A stale refresh
///    result can never overwrite a newer token.
/// 2. **Concurrent-rotation detection**: when the server rejects our token
///    (`invalid_grant`) but the stored token has changed, we retry with the
///    newer token. When the compare-and-swap fails but the stored token equals
///    our rotation, the same rotation is already committed and our access token
///    is valid, so we return it. Any other unexpected token change (new login,
///    sign-out) throws `accountChanged`.
/// 3. **Bounded retries**: at most 3 attempts, and the same predecessor token
///    is never tried twice, preventing infinite loops.
@MainActor
public struct AccountSessionRefresher {
    public enum Failure: Error { case notAuthenticated, accountChanged }
    private let store: VaultStore
    private let tokens: TokenVault
    private let makeClient: @Sendable (ServerEnvironment) -> WardenClient
    public init(store: VaultStore, tokens: TokenVault,
                makeClient: @escaping @Sendable (ServerEnvironment) -> WardenClient = { WardenClient(environment: $0) }) {
        self.store = store
        self.tokens = tokens
        self.makeClient = makeClient
    }

    public func refresh(account: VaultAccountContext, authorization: SessionAuthorization) async throws -> IdentityTokenResponse {
        try await refreshWithProfile(account: account, authorization: authorization).token
    }

    /// As ``refresh(account:authorization:)``, with the profile it fetched to
    /// prove ownership, which lists the account's current organizations.
    public func refreshWithProfile(account: VaultAccountContext, authorization: SessionAuthorization) async throws
        -> (token: IdentityTokenResponse, profile: Profile) {
        // Shared account-security access is held throughout: account security
        // changes (key rotation, sign-out) require exclusive access and must
        // not interleave with a refresh.
        let security = try await store.acquireSharedAccountSecurityAccess()
        defer { security?.release() }
        try authorization.check()
        try account.validate(in: store)

        // Cross-process refresh lease, held across the network calls through
        // the commit (see the type comment for why it must span them).
        let scope = [account.profileId, account.apiBaseURL.absoluteString, account.identityBaseURL.absoluteString].joined(separator: "\n")
        let lease = try await ProcessFileLock.acquire(at: tokens.refreshLockURL(scope: scope))
        defer { lease.release() }

        var triedPredecessors: Set<String> = []
        for _ in 0..<3 {
            try authorization.check()
            try account.validate(in: store)

            // Read the current token. TokenVault serializes this internally.
            guard let predecessor = try tokens.refreshToken(profileId: account.profileId) else {
                throw Failure.notAuthenticated
            }
            guard !triedPredecessors.contains(predecessor) else {
                // Same token offered again — a concurrent process keeps
                // rotating under us. Stop rather than loop forever.
                throw Failure.accountChanged
            }
            triedPredecessors.insert(predecessor)

            let client = makeClient(account.environment)

            // --- Network calls: the refresh lease is held ---

            let token: IdentityTokenResponse
            do {
                token = try await client.refresh(refreshToken: predecessor)
            } catch WardenAPIError.refreshTokenExpired {
                // The server rejected this token. Either it is genuinely
                // expired, or another process already rotated it. Re-read:
                // if the token changed, retry with the newer one; if it is
                // unchanged, the token is genuinely dead.
                try authorization.check()
                try account.validate(in: store)
                let current = try tokens.refreshToken(profileId: account.profileId)
                if current != nil, current != predecessor {
                    continue // Another process rotated — retry with the new token.
                }
                try tokens.removeRefreshToken(profileId: account.profileId, ifCurrent: predecessor)
                throw Failure.notAuthenticated
            }

            try authorization.check()
            try account.validate(in: store)

            let profile = try await client.profile(accessToken: token.accessToken)
            try authorization.check()
            try account.validate(in: store)
            guard profile.id == account.profileId,
                  profile.email.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == account.email.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() else {
                try tokens.removeRefreshToken(profileId: account.profileId, ifCurrent: predecessor)
                throw Failure.notAuthenticated
            }

            let matchesKey: Bool
            if let unlock = token.masterPasswordUnlock {
                matchesKey = try unlock.matches(parameters: account.unlockParameters,
                    wrappedUserKey: account.protectedUserKey, email: account.email)
            } else if let key = profile.key {
                matchesKey = key == account.protectedUserKey && (token.key == nil || token.key == key)
            } else {
                // Current profile responses can omit the deprecated key. Require
                // equivalent authenticated sync proof, never just an account id.
                let sync = try await client.sync(accessToken: token.accessToken)
                try authorization.check()
                try account.validate(in: store)
                let sameAccount = sync.profile.id == account.profileId
                    && sync.profile.email.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                        == account.email.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                if let unlock = sync.masterPasswordUnlock {
                    matchesKey = try sameAccount && unlock.matches(parameters: account.unlockParameters,
                        wrappedUserKey: account.protectedUserKey, email: account.email)
                        && (token.key == nil || token.key == account.protectedUserKey)
                } else {
                    matchesKey = sameAccount && sync.protectedUserKey == account.protectedUserKey
                        && (token.key == nil || token.key == account.protectedUserKey)
                }
            }
            guard matchesKey else {
                try tokens.removeRefreshToken(profileId: account.profileId, ifCurrent: predecessor)
                throw Failure.notAuthenticated
            }

            // --- Commit: compare-and-swap (TokenVault serializes internally) ---

            if let rotated = token.refreshToken {
                let committed = try tokens.replaceRefreshToken(rotated, profileId: account.profileId, ifCurrent: predecessor)
                if committed {
                    do { try account.validate(in: store) }
                    catch {
                        try? tokens.removeRefreshToken(profileId: account.profileId, ifCurrent: rotated)
                        throw error
                    }
                    try authorization.check()
                    return (token, profile)
                }
                // Compare-and-swap failed — the stored token changed during our
                // refresh. If another process committed the *same* rotation (it
                // used the same predecessor and the server returned the same
                // rotated token), our access token is valid — return it.
                // Otherwise the token changed for an unrelated reason (new
                // login, sign-out, different rotation): fail rather than
                // retry with a token we know nothing about.
                let current = try tokens.refreshToken(profileId: account.profileId)
                if current == rotated {
                    try authorization.check()
                    return (token, profile)
                }
                throw Failure.accountChanged
            } else if try tokens.refreshToken(profileId: account.profileId) != predecessor {
                throw Failure.accountChanged
            }

            try authorization.check()
            return (token, profile)
        }

        throw Failure.accountChanged
    }
}
