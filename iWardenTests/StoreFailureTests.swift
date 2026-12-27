import CoreData
import SwiftData
import WardenAPI
@testable import WardenStore
import WardenVault
import XCTest
@testable import iWarden

@MainActor
final class StoreFailureTests: XCTestCase {
    private func model(prepare: (URL) throws -> Void) throws -> AppModel {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("store-failure-\(UUID())")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        addTeardownBlock { try? FileManager.default.removeItem(at: directory) }
        try prepare(directory.appending(path: "iWardenVault.store"))
        return AppModel(configuration: VaultConfiguration(appGroupIdentifier: "unused", keychainAccessGroup: "unused",
            keychainService: "store-failure-\(UUID())", ephemeralStoreDirectory: directory), keychain: MemoryKeychain())
    }

    func testAStoreThatOpensReportsNoFailure() throws {
        XCTAssertNil(try model { _ in }.storeFailure)
    }

    func testAStoreFromANewerVersionAsksForAnUpdate() throws {
        let model = try model { url in
            // A schema this build has never seen, marked as a later version.
            let schema = Schema(versionedSchema: FutureSchema.self)
            _ = try ModelContainer(for: schema, migrationPlan: FuturePlan.self,
                                   configurations: [ModelConfiguration(schema: schema, url: url)])
        }
        XCTAssertEqual(model.storeFailure, .newerVersion)
        XCTAssertNil(model.reopeningStore())
    }

    func testADamagedStoreIsReportedAsUnreadable() throws {
        let model = try model { try Data("this is not a database".utf8).write(to: $0) }
        XCTAssertEqual(model.storeFailure, .unreadable)
        XCTAssertNil(model.reopeningStore(), "it is still damaged")
    }

    /// As on an iPhone that restarted and hasn't been unlocked yet.
    func testAStoreThatBecomesReadableReplacesTheFailure() throws {
        var url: URL!
        let blocked = try model {
            url = $0
            let kdf = try JSONDecoder().decode(PreloginResponse.self, from: Data(#"{"kdf":0,"kdfIterations":600000}"#.utf8))
            let sync = try JSONDecoder().decode(SyncResponse.self, from: Data(
                #"{"profile":{"id":"p","email":"p@test.invalid","key":"2.k|k|k"},"folders":[],"ciphers":[]}"#.utf8))
            try autoreleasepool {
                try VaultStore(directURL: url).saveSession(profileId: "p", email: "p@test.invalid",
                    environment: .selfHosted(URL(string: "https://test.invalid")!), kdf: kdf, protectedUserKey: "2.k|k|k",
                    encryptedPrivateKey: nil, sync: sync, syncDate: .now)
            }
            try setPermissions(0, besides: url)
        }
        XCTAssertEqual(blocked.storeFailure, .unreadable)
        XCTAssertNil(blocked.reopeningStore())
        try setPermissions(0o600, besides: url)
        let reopened = try XCTUnwrap(blocked.reopeningStore())
        XCTAssertNil(reopened.storeFailure)
        guard case .locked(let account) = reopened.state else { return XCTFail("the account is back, ready to unlock") }
        XCTAssertEqual(account.email, "p@test.invalid")
        XCTAssertNil(reopened.reopeningStore(), "a working model is never replaced")
    }

    private func setPermissions(_ mode: Int, besides url: URL) throws {
        let directory = url.deletingLastPathComponent()
        for name in try FileManager.default.contentsOfDirectory(atPath: directory.path) where name.hasPrefix(url.lastPathComponent) {
            try FileManager.default.setAttributes([.posixPermissions: mode], ofItemAtPath: directory.appending(path: name).path)
        }
    }
}

private enum FutureSchema: VersionedSchema {
    static var versionIdentifier: Schema.Version { Schema.Version(9999, 0, 0) }
    static var models: [any PersistentModel.Type] { [StoredFutureThing.self] }

    @Model final class StoredFutureThing {
        var name: String
        init(name: String) { self.name = name }
    }
}

private enum FuturePlan: SchemaMigrationPlan {
    static var schemas: [any VersionedSchema.Type] { [FutureSchema.self] }
    static var stages: [MigrationStage] { [] }
}
