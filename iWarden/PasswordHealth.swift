import CryptoKit
import Foundation
import WardenCrypto

/// On-device password-health report over the unlocked vault's logins.
///
/// Passwords are decrypted only transiently — to score strength and to group
/// reuse by SHA-256 — and never retained: the report keeps only derived
/// findings (item id, name, flags), never plaintext or the hashes. Runs
/// entirely on-device with no network, matching the confidentiality posture.
struct PasswordHealth {
    struct Finding: Identifiable, Equatable {
        let id: String   // vault item id
        let name: String
        let iconName: String
        var isWeak = false
        var isReused = false
        var isStale = false
        var isUnsecured = false
    }

    /// A set of logins that look like the same account entered more than once
    /// (same name + username). Merge candidates.
    struct DuplicateGroup: Identifiable, Equatable {
        /// The (normalized) grouping key.
        let id: String
        let name: String
        /// Item ids in the group, in vault order.
        let itemIds: [String]
    }

    var weak: [Finding] = []
    var reused: [Finding] = []
    var stale: [Finding] = []
    var unsecured: [Finding] = []
    var duplicates: [DuplicateGroup] = []
    var totalLogins = 0

    var issueCount: Int { weak.count + reused.count + stale.count + unsecured.count + duplicates.count }
    var isAllClear: Bool { totalLogins > 0 && issueCount == 0 }

    /// Distinct logins carrying at least one flagged issue — a login counts
    /// once even if it is both weak and reused, so the score reflects "how many
    /// of my logins need attention", not a raw finding tally.
    var unhealthyLoginCount: Int {
        var ids = Set<String>()
        for finding in weak { ids.insert(finding.id) }
        for finding in reused { ids.insert(finding.id) }
        for finding in stale { ids.insert(finding.id) }
        for finding in unsecured { ids.insert(finding.id) }
        for group in duplicates { ids.formUnion(group.itemIds) }
        return ids.count
    }

    var healthyLoginCount: Int { max(0, totalLogins - unhealthyLoginCount) }

    /// A 0–100 vault-health score: the share of logins with no flagged issue.
    /// An empty vault scores 100 (nothing to fix). Breach findings are online
    /// and opt-in, so they are deliberately **not** folded in — the score
    /// stays a stable, offline measure.
    var healthScore: Int {
        guard totalLogins > 0 else { return 100 }
        return Int((Double(healthyLoginCount) / Double(totalLogins) * 100).rounded())
    }

    /// Builds the report. `staleAfter` flags logins not updated within the
    /// window (default one year); it uses the item's `revisionDate`, so it
    /// reads as "not updated in over a year" rather than a precise
    /// password-age — the server stores no password-change timestamp.
    static func build(
        session: VaultSession,
        now: Date = Date(),
        staleAfter: TimeInterval = 365 * 24 * 3600
    ) -> PasswordHealth {
        // Archived logins are "put away" — excluded from the report, like the
        // vault list and AutoFill.
        let logins = session.items.filter { $0.type == .login && !$0.isArchived }
        var findings: [String: Finding] = [:]
        var groups: [String: [String]] = [:] // password hash → item ids
        var dupeGroups: [String: [String]] = [:] // name+username → item ids

        for item in logins {
            // A duplicate is the same account entered twice: same name and
            // username (case-insensitive), both present.
            let name = item.name.trimmingCharacters(in: .whitespacesAndNewlines)
            let username = (item.username ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            if !name.isEmpty, !username.isEmpty {
                dupeGroups["\(name.lowercased())\u{0}\(username.lowercased())", default: []].append(item.id)
            }
        }

        for item in logins {
            var finding = Finding(id: item.id, name: item.name, iconName: item.iconName)
            if let password = session.revealPassword(for: item), !password.isEmpty {
                if PasswordStrength.isWeak(password) { finding.isWeak = true }
                groups[hash(password), default: []].append(item.id)
            }
            if hasInsecureURI(item, session: session) { finding.isUnsecured = true }
            if let revised = parseDate(item.revisionDate), now.timeIntervalSince(revised) > staleAfter {
                finding.isStale = true
            }
            findings[item.id] = finding
        }

        // A password shared by two or more logins is reused.
        for ids in groups.values where ids.count >= 2 {
            for id in ids { findings[id]?.isReused = true }
        }

        // Duplicate groups (2+ items), each ordered by the vault's ordering,
        // and the groups themselves ordered by their first member.
        let order = Dictionary(uniqueKeysWithValues: logins.enumerated().map { ($0.element.id, $0.offset) })
        let duplicates: [DuplicateGroup] = dupeGroups.values
            .filter { $0.count >= 2 }
            .map { ids in
                let sortedIds = ids.sorted { (order[$0] ?? 0) < (order[$1] ?? 0) }
                let name = sortedIds.first.flatMap { id in logins.first { $0.id == id }?.name } ?? ""
                return DuplicateGroup(id: sortedIds.joined(separator: "|"), name: name, itemIds: sortedIds)
            }
            .sorted { ($0.itemIds.first.flatMap { order[$0] } ?? 0) < ($1.itemIds.first.flatMap { order[$0] } ?? 0) }

        // Preserve the vault's ordering within each section.
        let ordered = logins.compactMap { findings[$0.id] }
        return PasswordHealth(
            weak: ordered.filter(\.isWeak),
            reused: ordered.filter(\.isReused),
            stale: ordered.filter(\.isStale),
            unsecured: ordered.filter(\.isUnsecured),
            duplicates: duplicates,
            totalLogins: logins.count
        )
    }

    /// Hex SHA-256 of a password — used only to group identical passwords
    /// without holding plaintext; never surfaced or stored on the report.
    private static func hash(_ password: String) -> String {
        SHA256.hash(data: Data(password.utf8)).map { String(format: "%02x", $0) }.joined()
    }

    /// True when any of the item's URIs uses cleartext `http://`. Checks the
    /// primary (already-decrypted) URI and decrypts the extras with the
    /// item's content key.
    private static func hasInsecureURI(_ item: VaultItem, session: VaultSession) -> Bool {
        func insecure(_ uri: String?) -> Bool {
            guard let uri else { return false }
            return uri.lowercased().hasPrefix("http://")
        }
        if insecure(item.uri) { return true }
        return item.extraEncryptedURIs.contains { insecure(session.decryptField($0.uri, for: item)) }
    }

    private static func parseDate(_ iso: String?) -> Date? {
        ISO8601Parsing.date(from: iso)
    }
}
