import CryptoKit
import Foundation
import WardenAPI

/// Checks the unlocked vault's login passwords against the Have I Been Pwned
/// "Pwned Passwords" range API using **k-anonymity**: only the first five
/// hexadecimal characters of each password's SHA-1 hash ever leave the device.
/// The password, its full hash, and the suffix match all stay local.
///
/// This is the **only** part of iWarden that contacts a host other than the
/// user's own vault server, so it is opt-in and runs solely on explicit user
/// action (Security Report → Check for Breaches). Passwords are decrypted only
/// transiently — to hash them — and never retained; the result keeps only
/// derived findings (item id, name, breach count).
enum BreachCheck {
    struct Finding: Identifiable, Equatable {
        let id: String       // vault item id
        let name: String
        /// How many times the password appears across known breaches.
        let count: Int
    }

    struct Result: Equatable {
        /// Compromised logins, most-breached first.
        var findings: [Finding] = []
        /// Distinct passwords checked (identical passwords count once).
        var checkedCount = 0
        /// A network error prevented (some of) the check.
        var networkFailed = false
    }

    private static let host = "https://api.pwnedpasswords.com"
    private static let maxConcurrentRequests = 8

    /// Runs the check over the session's non-archived logins. Dedupes by full
    /// SHA-1 so an identical password costs one request, and by 5-char prefix
    /// so the range endpoint is hit once per prefix.
    static func run(session: VaultSession, urlSession: URLSession = .shared) async -> Result {
        let logins = session.items.filter { $0.type == .login && !$0.isArchived }

        // Full uppercase-hex SHA-1 → the items sharing that password. The
        // plaintext is hashed and dropped inside this loop; nothing keeps it.
        var itemsByHash: [String: [VaultItem]] = [:]
        for item in logins {
            guard let password = session.revealPassword(for: item), !password.isEmpty else { continue }
            let digest = Insecure.SHA1.hash(data: Data(password.utf8))
            let hex = digest.map { String(format: "%02X", $0) }.joined()
            itemsByHash[hex, default: []].append(item)
        }

        let prefixes = Set(itemsByHash.keys.map { String($0.prefix(5)) })
        var breachCounts: [String: Int] = [:]   // full hash → count
        var networkFailed = false

        // Bounded-concurrency fan-out over the distinct prefixes.
        await withTaskGroup(of: RangeResult?.self) { group in
            var pending = prefixes.makeIterator()
            var inFlight = 0
            for _ in 0..<maxConcurrentRequests {
                guard let prefix = pending.next() else { break }
                group.addTask { await fetchRange(prefix, urlSession: urlSession) }
                inFlight += 1
            }
            while inFlight > 0 {
                let result = await group.next() ?? nil
                inFlight -= 1
                switch result {
                case let .some(range):
                    for (suffix, count) in range.suffixCounts {
                        breachCounts[range.prefix + suffix] = count
                    }
                case .none:
                    networkFailed = true
                }
                if let prefix = pending.next() {
                    group.addTask { await fetchRange(prefix, urlSession: urlSession) }
                    inFlight += 1
                }
            }
        }

        var findings: [Finding] = []
        for (hash, items) in itemsByHash {
            guard let count = breachCounts[hash], count > 0 else { continue }
            for item in items {
                findings.append(Finding(id: item.id, name: item.name, count: count))
            }
        }
        findings.sort { $0.count > $1.count }
        return Result(findings: findings, checkedCount: itemsByHash.count, networkFailed: networkFailed)
    }

    private struct RangeResult {
        let prefix: String
        /// 35-char hash suffix → breach count, padding (count 0) rows dropped.
        let suffixCounts: [String: Int]
    }

    /// `GET /range/{prefix}` with `Add-Padding` (HIBP mixes in zero-count
    /// decoy rows so response size can't reveal how many real suffixes a
    /// prefix has). Returns nil on any transport/HTTP error.
    private static func fetchRange(_ prefix: String, urlSession: URLSession) async -> RangeResult? {
        guard let url = URL(string: "\(host)/range/\(prefix)") else { return nil }
        var request = URLRequest(url: url)
        request.setValue("true", forHTTPHeaderField: "Add-Padding")
        request.setValue("iWarden-Password-Manager", forHTTPHeaderField: "User-Agent")
        request.timeoutInterval = 20
        // Always hit the network: a breach check must reflect current HIBP
        // data, and serving a stale cached range while offline would report a
        // "safe" result instead of the honest network error the user expects.
        request.cachePolicy = .reloadIgnoringLocalCacheData
        do {
            let (data, response) = try await urlSession.data(for: request)
            guard let http = response as? HTTPURLResponse, http.statusCode == 200,
                  let text = String(data: data, encoding: .utf8) else { return nil }
            var suffixCounts: [String: Int] = [:]
            for line in text.split(whereSeparator: \.isNewline) {
                let parts = line.split(separator: ":", maxSplits: 1)
                guard parts.count == 2,
                      let count = Int(parts[1].trimmingCharacters(in: .whitespaces)),
                      count > 0 else { continue }   // count 0 → padding decoy
                suffixCounts[parts[0].uppercased()] = count
            }
            return RangeResult(prefix: prefix, suffixCounts: suffixCounts)
        } catch {
            return nil
        }
    }
}
