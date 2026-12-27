import Foundation
import LocalAuthentication
@testable import WardenSecurity

/// In-memory KeychainClient that records the access policy each item was
/// stored with, so custody logic can be tested headlessly.
final class FakeKeychain: KeychainClient, @unchecked Sendable {
    private let lock = NSLock()
    private var storage: [String: Data] = [:]
    private var policies: [String: KeychainAccessPolicy] = [:]
    private var failures: Set<String> = []

    func fail(_ operation: String, account: String) {
        _ = lock.withLock { failures.insert(operation + "|" + account) }
    }

    private func check(_ operation: String, account: String) throws {
        if failures.contains(operation + "|" + account) {
            throw WardenSecurityError.keychain(status: -36)
        }
    }

    func set(_ data: Data, for key: KeychainKey) throws {
        try lock.withLock {
            try check("write", account: key.account)
            storage[key.account] = data
            policies[key.account] = key.policy
        }
    }

    func data(for key: KeychainKey, context: LAContext?) throws -> Data? {
        try lock.withLock {
            try check("read", account: key.account)
            return storage[key.account]
        }
    }

    func containsItem(for key: KeychainKey) throws -> Bool {
        lock.withLock { storage[key.account] != nil }
    }

    func removeItem(for key: KeychainKey) throws {
        try lock.withLock {
            try check("delete", account: key.account)
            storage[key.account] = nil
            policies[key.account] = nil
        }
    }

    func policy(forAccount account: String) -> KeychainAccessPolicy? {
        lock.withLock { policies[account] }
    }

    var count: Int {
        lock.withLock { storage.count }
    }
}
