import Foundation
import SwiftData
import WardenAPI
import XCTest
@testable import WardenStore

@MainActor
final class VaultStoreTests: XCTestCase {
    private static let syncJSON = #"""
    {"object":"sync",
     "profile":{"id":"profile-1","email":"user@example.com","name":"user","key":"2.k|k|k","privateKey":"2.p|p|p"},
     "folders":[{"id":"f1","name":"2.n|n|n"}],
     "ciphers":[
        {"id":"c1","type":1,"name":"2.a|b|c","notes":null,
         "login":{"username":"2.u|u|u","password":"2.w|w|w","totp":null,"uris":[{"uri":"2.r|r|r","match":null}]},
         "favorite":true,"folderId":"f1","revisionDate":"2026-07-04T00:00:00Z"},
        {"id":"c2","type":2,"name":"2.s|s|s","notes":"2.t|t|t","login":null,"favorite":false,"folderId":null}
     ]}
    """#

    private static let resyncJSON = #"""
    {"object":"sync",
     "profile":{"id":"profile-1","email":"user@example.com","name":"user","key":"2.k|k|k","privateKey":"2.p|p|p"},
     "folders":[],
     "ciphers":[{"id":"c1","type":1,"name":"2.updated|x|y","notes":null,
                 "login":{"username":"2.u|u|u","password":"2.w2|w2|w2","totp":null,"uris":[]},
                 "favorite":false,"folderId":null,"revisionDate":"2026-07-05T00:00:00Z"}]}
    """#

    private func decodeSync(_ json: String) throws -> SyncResponse {
        try JSONDecoder().decode(SyncResponse.self, from: Data(json.utf8))
    }

    private func makeStore() throws -> VaultStore {
        try VaultStore(inMemory: true)
    }

    private func saveFixtureSession(_ store: VaultStore, kdfJSON: String = #"{"kdf":0,"kdfIterations":600000,"kdfMemory":null,"kdfParallelism":null}"#) throws {
        let sync = try decodeSync(Self.syncJSON)
        let kdf = try JSONDecoder().decode(PreloginResponse.self, from: Data(kdfJSON.utf8))
        try store.saveSession(
            profileId: "profile-1",
            email: "user@example.com",
            environment: .selfHosted(URL(string: "http://localhost:8888")!),
            kdf: kdf,
            protectedUserKey: "2.k|k|k",
            encryptedPrivateKey: "2.p|p|p",
            sync: sync,
            syncDate: Date(timeIntervalSince1970: 1_800_000_000)
        )
    }

    func testSaveSessionRoundTrip() throws {
        let store = try makeStore()
        try saveFixtureSession(store)

        let account = try XCTUnwrap(store.account())
        XCTAssertEqual(account.profileId, "profile-1")
        XCTAssertEqual(account.email, "user@example.com")
        XCTAssertEqual(account.protectedUserKey, "2.k|k|k")
        XCTAssertEqual(account.encryptedPrivateKey, "2.p|p|p")
        XCTAssertEqual(account.apiBaseURL, "http://localhost:8888/api")
        XCTAssertEqual(try account.kdfConfiguration(), .pbkdf2(iterations: 600_000))
        XCTAssertNotNil(account.serverEnvironment)

        let ciphers = try store.ciphers(profileId: "profile-1")
        XCTAssertEqual(ciphers.count, 2)
        let login = try XCTUnwrap(ciphers.first { $0.cipherId == "c1" })
        XCTAssertEqual(login.type, 1)
        XCTAssertEqual(login.name, "2.a|b|c")
        XCTAssertEqual(login.username, "2.u|u|u")
        XCTAssertEqual(login.password, "2.w|w|w")
        XCTAssertEqual(login.uri, "2.r|r|r")
        XCTAssertTrue(login.favorite)
        XCTAssertEqual(login.folderId, "f1")

        let folders = try store.folders(profileId: "profile-1")
        XCTAssertEqual(folders.count, 1)
        XCTAssertEqual(folders.first?.name, "2.n|n|n")
    }

    func testArgon2KdfRoundTrip() throws {
        let store = try makeStore()
        try saveFixtureSession(store, kdfJSON: #"{"kdf":1,"kdfIterations":3,"kdfMemory":16,"kdfParallelism":4}"#)
        let account = try XCTUnwrap(store.account())
        XCTAssertEqual(
            try account.kdfConfiguration(),
            .argon2id(iterations: 3, memoryMiB: 16, parallelism: 4)
        )
    }

    func testReplaceVaultUpdatesContents() throws {
        let store = try makeStore()
        try saveFixtureSession(store)
        try store.replaceVault(
            profileId: "profile-1",
            sync: try decodeSync(Self.resyncJSON),
            syncDate: Date(timeIntervalSince1970: 1_800_100_000)
        )

        let ciphers = try store.ciphers(profileId: "profile-1")
        XCTAssertEqual(ciphers.count, 1)
        XCTAssertEqual(ciphers.first?.name, "2.updated|x|y")
        XCTAssertEqual(try store.folders(profileId: "profile-1").count, 0)
        XCTAssertEqual(
            try store.account()?.lastSyncDate,
            Date(timeIntervalSince1970: 1_800_100_000)
        )
    }

    /// A second account with realistic globally-distinct ids (profile-2 owns
    /// cipher `c9`, folder `f9`), mirroring how Bitwarden ids never collide
    /// across accounts.
    private func saveSecondAccount(_ store: VaultStore) throws {
        var json = Self.resyncJSON.replacingOccurrences(of: "profile-1", with: "profile-2")
        json = json.replacingOccurrences(of: "\"c1\"", with: "\"c9\"")
            .replacingOccurrences(of: "\"f1\"", with: "\"f9\"")
        try store.saveSession(
            profileId: "profile-2", email: "other@example.com", environment: .bitwardenUS,
            kdf: try decodeKdf(), protectedUserKey: "2.other|other|other",
            encryptedPrivateKey: nil, sync: try decodeSync(json), syncDate: .distantPast
        )
    }

    func testSaveSessionKeepsOtherAccounts() throws {
        let store = try makeStore()
        try saveFixtureSession(store)   // profile-1: c1 + c2
        try saveSecondAccount(store)    // profile-2: c9

        // Both accounts coexist (multi-account); each keeps its own vault.
        XCTAssertEqual(Set(try store.accounts().map(\.profileId)), ["profile-1", "profile-2"])
        XCTAssertEqual(try store.ciphers(profileId: "profile-1").count, 2)
        XCTAssertEqual(try store.ciphers(profileId: "profile-2").count, 1)
        XCTAssertEqual(try store.account(profileId: "profile-2")?.email, "other@example.com")
    }

    func testAccountPrefersTheLatestSyncThenTheLowestProfileId() throws {
        let store = try makeStore()
        try saveSecondAccount(store)    // profile-2, synced in the distant past
        try saveFixtureSession(store)   // profile-1, synced later
        XCTAssertEqual(try store.account()?.profileId, "profile-1")

        for date in [nil, Date(timeIntervalSince1970: 1_700_000_000)] {
            for order in [["b", "a", "c"], ["c", "b", "a"], ["a", "c", "b"]] {
                let tied = try makeStore()
                for id in order {
                    tied.container.mainContext.insert(StoredAccount(profileId: id, email: "\(id)@example.com",
                        apiBaseURL: "https://example.test/api", identityBaseURL: "https://example.test/identity",
                        kdfType: 0, kdfIterations: 600_000, kdfMemory: nil, kdfParallelism: nil,
                        protectedUserKey: "2.k|k|k", encryptedPrivateKey: nil, lastSyncDate: date))
                }
                try tied.container.mainContext.save()
                XCTAssertEqual(try tied.account()?.profileId, "a", "inserted as \(order)")
            }
        }
    }

    func testSaveSessionReplacesOnlyItsOwnAccount() throws {
        let store = try makeStore()
        try saveFixtureSession(store)   // profile-1: c1 + c2
        try saveSecondAccount(store)    // profile-2: c9
        try saveFixtureSession(store)   // re-save profile-1 only

        XCTAssertEqual(Set(try store.accounts().map(\.profileId)), ["profile-1", "profile-2"])
        XCTAssertEqual(try store.ciphers(profileId: "profile-1").count, 2)
        XCTAssertEqual(try store.ciphers(profileId: "profile-2").count, 1, "the other account is untouched")
    }

    func testDeleteAccountRemovesOnlyThatAccount() throws {
        let store = try makeStore()
        try saveFixtureSession(store)   // profile-1
        try saveSecondAccount(store)    // profile-2

        try store.deleteAccount(profileId: "profile-1")

        XCTAssertEqual(try store.accounts().map(\.profileId), ["profile-2"])
        XCTAssertEqual(try store.ciphers(profileId: "profile-1").count, 0, "its vault is gone")
        XCTAssertEqual(try store.ciphers(profileId: "profile-2").count, 1, "the other account is untouched")
    }

    private func decodeKdf() throws -> PreloginResponse {
        try JSONDecoder().decode(
            PreloginResponse.self,
            from: Data(#"{"kdf":0,"kdfIterations":100000,"kdfMemory":null,"kdfParallelism":null}"#.utf8)
        )
    }

    func testClearWipesEverything() throws {
        let store = try makeStore()
        try saveFixtureSession(store)
        try store.clear()
        XCTAssertNil(try store.account())
        XCTAssertEqual(try store.ciphers(profileId: "profile-1").count, 0)
        XCTAssertEqual(try store.folders(profileId: "profile-1").count, 0)
    }

    func testPersistsAllURIsWithMatchAndReprompt() throws {
        let json = #"""
        {"object":"sync",
         "profile":{"id":"profile-1","email":"user@example.com","name":"user","key":"2.k|k|k","privateKey":"2.p|p|p"},
         "folders":[],
         "ciphers":[{"id":"c1","type":1,"name":"2.a|b|c","reprompt":1,"organizationId":"org-1",
            "login":{"username":null,"password":null,"totp":null,
                     "uris":[{"uri":"2.first|x|y","match":null},{"uri":"2.second|x|y","match":5}]},
            "favorite":false,"folderId":null}]}
        """#
        let store = try makeStore()
        let sync = try decodeSync(json)
        let kdf = try JSONDecoder().decode(PreloginResponse.self, from: Data(
            #"{"kdf":0,"kdfIterations":600000,"kdfMemory":null,"kdfParallelism":null}"#.utf8))
        try store.saveSession(
            profileId: "profile-1", email: "user@example.com",
            environment: .bitwardenUS, kdf: kdf,
            protectedUserKey: "2.k|k|k", encryptedPrivateKey: nil,
            sync: sync, syncDate: Date(timeIntervalSince1970: 1_800_000_000)
        )
        let cipher = try XCTUnwrap(try store.ciphers(profileId: "profile-1").first)
        XCTAssertEqual(cipher.reprompt, 1)
        XCTAssertEqual(cipher.organizationId, "org-1")
        XCTAssertEqual(cipher.uris.count, 2)
        XCTAssertEqual(cipher.uris.map(\.uri), ["2.first|x|y", "2.second|x|y"])
        XCTAssertEqual(cipher.uris.last?.match, 5) // "never" survives the round trip
    }

    func testCorruptKdfIterationsThrowsInsteadOfTrapping() throws {
        let store = try makeStore()
        try saveFixtureSession(store)
        let account = try XCTUnwrap(store.account())
        account.kdfIterations = -1
        XCTAssertThrowsError(try account.kdfConfiguration()) { error in
            guard case WardenStoreError.corruptAccount = error else {
                return XCTFail("expected corruptAccount, got \(error)")
            }
        }
    }

    func testOnDiskStoreRoundTripsAndIsBackupExcluded() throws {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("iwarden-store-test-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let storeURL = directory.appendingPathComponent("Vault.store")

        let store = try VaultStore(directURL: storeURL)
        try saveFixtureSession(store)
        XCTAssertEqual(try store.ciphers(profileId: "profile-1").count, 2)

        // The store file exists and is flagged out of backups.
        XCTAssertTrue(FileManager.default.fileExists(atPath: storeURL.path))
        let values = try storeURL.resourceValues(forKeys: [.isExcludedFromBackupKey])
        XCTAssertEqual(values.isExcludedFromBackup, true)
    }

    /// Opening an existing on-disk store must succeed and preserve the account
    /// + vault. This is the path that broke in Round 15: a model change without
    /// a schema-version bump made `ModelContainer(for:migrationPlan:)` throw, so
    /// the app couldn't read the cached account (→ full sign-in every launch).
    func testStoreReopensExistingFilePreservingData() throws {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("iwarden-reopen-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let storeURL = directory.appendingPathComponent("Vault.store")

        // First launch: write an account + vault, then drop the store.
        try autoreleasepool {
            let store = try VaultStore(directURL: storeURL)
            try saveFixtureSession(store)
        }

        // Second launch: a fresh VaultStore over the same file must open and
        // still see the cached account and its ciphers.
        let reopened = try VaultStore(directURL: storeURL)
        XCTAssertEqual(try reopened.account()?.profileId, "profile-1")
        XCTAssertEqual(try reopened.ciphers(profileId: "profile-1").count, 2)
    }

    /// Directly exercises the v5→v6 migration: build a real store at the frozen
    /// V5 schema, insert a cipher, then open it with the app's `VaultStore` (V6
    /// + migration plan). If V5 and V6 were identical (the Round 16 crash), the
    /// lightweight stage is degenerate and `ModelContainer` init throws here.
    func testMigratesV5StoreToV6PreservingData() throws {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("iwarden-v5-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let storeURL = directory.appendingPathComponent("Vault.store")

        // Write a v5-schema store (the pre-creationDate/archivedDate shape).
        try autoreleasepool {
            let schema = Schema(versionedSchema: VaultSchemaV5.self)
            let container = try ModelContainer(
                for: schema, configurations: [ModelConfiguration(schema: schema, url: storeURL)]
            )
            let context = ModelContext(container)
            let cipher = VaultSchemaV5.StoredCipher(
                cipherId: "c1", accountProfileId: "p1", type: 1, favorite: false
            )
            cipher.name = "2.a|b|c"
            context.insert(cipher)
            try context.save()
        }

        // Open with the app's store — this runs the v5→v6 lightweight migration.
        let store = try VaultStore(directURL: storeURL)
        let ciphers = try store.ciphers(profileId: "p1")
        XCTAssertEqual(ciphers.map(\.cipherId), ["c1"], "the v5 cipher survives migration")
        XCTAssertNil(ciphers.first?.creationDate, "the new v6 column defaults to nil")
        XCTAssertNil(ciphers.first?.archivedDate)
    }

    /// The live store schema must be the latest in the migration plan, so
    /// adding a model change without bumping the version (the Round 15 bug) is
    /// harder to reintroduce silently.
    func testMigrationPlanCoversTheCurrentSchema() {
        XCTAssertEqual(
            VaultMigrationPlan.schemas.last?.versionIdentifier,
            VaultSchemaV18.versionIdentifier
        )
    }

    /// An older app sharing the device with a newer one's store must be able to
    /// say so, and must leave the store as it was for the newer one.
    func testAStoreFromANewerVersionIsNamedAndLeftAlone() throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("iwarden-newer-\(UUID())")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let url = directory.appendingPathComponent("Vault.store")
        try autoreleasepool {
            let store = try VaultStore(directURL: url)
            try saveFixtureSession(store)
        }
        func openAsNewerVersion() throws -> Int {
            let schema = Schema(versionedSchema: FutureVaultSchema.self)
            let container = try ModelContainer(for: schema, migrationPlan: FutureMigrationPlan.self,
                                               configurations: [ModelConfiguration(schema: schema, url: url)])
            return try ModelContext(container).fetchCount(FetchDescriptor<StoredCipher>())
        }
        let items = try autoreleasepool { try openAsNewerVersion() }
        XCTAssertGreaterThan(items, 0)
        for _ in 1...2 {
            XCTAssertThrowsError(try VaultStore(directURL: url)) {
                guard case VaultStoreError.createdByNewerVersion = $0 else { return XCTFail("\($0)") }
            }
        }
        XCTAssertEqual(try autoreleasepool { try openAsNewerVersion() }, items)
    }

    func testADamagedStoreIsNotBlamedOnANewerVersion() throws {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("iwarden-damaged-\(UUID()).store")
        defer { try? FileManager.default.removeItem(at: url) }
        let damaged = Data("this is not a database".utf8)
        try damaged.write(to: url)
        XCTAssertThrowsError(try VaultStore(directURL: url)) {
            if case VaultStoreError.createdByNewerVersion = $0 { XCTFail("nothing shows a newer version wrote this") }
        }
        XCTAssertEqual(try Data(contentsOf: url), damaged)
    }

    func testMigratesV11AccountAndPersistsExplicitSaltInV12() throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("iwarden-v11-salt-\(UUID())")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let url = directory.appendingPathComponent("Vault.store")
        try autoreleasepool {
            let schema = Schema(versionedSchema: VaultSchemaV11.self)
            let container = try ModelContainer(for: schema, configurations: [ModelConfiguration(schema: schema, url: url)])
            let account = VaultSchemaV11.StoredAccount(profileId: "legacy", email: "User@Example.test",
                apiBaseURL: "https://example.test/api", identityBaseURL: "https://example.test/identity",
                kdfType: 0, kdfIterations: 100000, kdfMemory: nil, kdfParallelism: nil,
                protectedUserKey: "encrypted-key", encryptedPrivateKey: "encrypted-private", lastSyncDate: .now,
                serverRevisionMs: 123)
            container.mainContext.insert(account)
            try container.mainContext.save()
        }
        try autoreleasepool {
            let store = try VaultStore(directURL: url)
            let account = try XCTUnwrap(store.account(profileId: "legacy"))
            XCTAssertNil(account.masterPasswordSalt)
            XCTAssertEqual(account.derivationSalt, "user@example.test")
            XCTAssertEqual(account.protectedUserKey, "encrypted-key")
            XCTAssertEqual(account.serverRevisionMs, 123)
            account.masterPasswordSalt = "Unnormalized+Salt="
            try store.container.mainContext.save()
        }
        let store = try VaultStore(directURL: url)
        XCTAssertEqual(try store.account(profileId: "legacy")?.derivationSalt, "Unnormalized+Salt=")
    }

    func testFreshLoginStoresItsOwnDerivationSalt() throws {
        let store = try makeStore()
        try saveFixtureSession(store, kdfJSON: #"{"kdfSettings":{"kdfType":0,"iterations":100000},"salt":"Literal+Salt="}"#)
        XCTAssertEqual(try store.account(profileId: "profile-1")?.masterPasswordSalt, "Literal+Salt=")
    }

    func testMigratesV12AccountWithoutChangingItsUnlockMetadata() throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("iwarden-v12-auth-\(UUID())")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let url = directory.appendingPathComponent("Vault.store")
        try autoreleasepool {
            let schema = Schema(versionedSchema: VaultSchemaV12.self)
            let container = try ModelContainer(for: schema, configurations: [ModelConfiguration(schema: schema, url: url)])
            container.mainContext.insert(VaultSchemaV12.StoredAccount(profileId: "v12", email: "User@Example.test",
                apiBaseURL: "https://example.test/api", identityBaseURL: "https://example.test/identity",
                kdfType: 0, kdfIterations: 100000, kdfMemory: nil, kdfParallelism: nil,
                protectedUserKey: "generated-ciphertext", encryptedPrivateKey: nil, lastSyncDate: nil,
                masterPasswordSalt: " Literal+V12= "))
            try container.mainContext.save()
        }
        let store = try VaultStore(directURL: url)
        let account = try XCTUnwrap(store.account(profileId: "v12"))
        XCTAssertNil(account.authenticationKdfJSON)
        XCTAssertEqual(account.protectedUserKey, "generated-ciphertext")
        XCTAssertEqual(account.derivationSalt, " Literal+V12= ")
        XCTAssertEqual(try account.authenticationParameters().derivationSalt(email: account.email), account.derivationSalt)
    }

    func testSeparateAuthenticationAndUnlockSettingsSurviveStoreReopen() throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("iwarden-split-auth-\(UUID())")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let url = directory.appendingPathComponent("Vault.store")
        try autoreleasepool {
            let store = try VaultStore(directURL: url)
            try store.saveSession(profileId: "profile-1", email: "user@example.com", environment: .bitwardenUS,
                kdf: PreloginResponse(configuration: .pbkdf2(iterations: 200000), salt: " Unlock= "),
                protectedUserKey: "ciphertext", encryptedPrivateKey: nil, sync: decodeSync(Self.syncJSON), syncDate: .now,
                authenticationKdf: PreloginResponse(configuration: .pbkdf2(iterations: 100000), salt: " Auth= "))
        }
        let store = try VaultStore(directURL: url)
        let account = try XCTUnwrap(store.account(profileId: "profile-1"))
        XCTAssertEqual(try account.kdfConfiguration(), .pbkdf2(iterations: 200000))
        XCTAssertEqual(account.derivationSalt, " Unlock= ")
        XCTAssertEqual(try account.authenticationParameters().kdfConfiguration(), .pbkdf2(iterations: 100000))
        XCTAssertEqual(try account.authenticationParameters().masterPasswordSalt, " Auth= ")
        account.authenticationKdfJSON = Data("{}".utf8)
        XCTAssertThrowsError(try account.authenticationParameters(), "Corrupt auth metadata must not use unlock parameters")
    }

    /// `currentSchemaVersion` (which the app compares against the cache's
    /// last-synced version to force a post-migration backfill) must track the
    /// live schema, so a version bump can't silently leave it stale.
    func testCurrentSchemaVersionTracksTheMigrationPlanHead() {
        let v = VaultMigrationPlan.schemas.last!.versionIdentifier
        XCTAssertEqual(VaultStore.currentSchemaVersion, "\(v.major).\(v.minor).\(v.patch)")
    }

    /// Directly exercises v10→v11 (the per-cipher `StoredCipher.key` column):
    /// build a real v10-schema store with the frozen pre-`key` cipher, open it
    /// with the app's VaultStore (V11 + plan), and confirm the row survives and
    /// its new `key` reads as nil. If V10 and V11 were identical (a missing
    /// freeze), the lightweight stage would be degenerate and `ModelContainer`
    /// init would throw here.
    func testMigratesV10StoreToV11PreservingData() throws {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("iwarden-v10-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let storeURL = directory.appendingPathComponent("Vault.store")

        try autoreleasepool {
            let schema = Schema(versionedSchema: VaultSchemaV10.self)
            let container = try ModelContainer(
                for: schema, configurations: [ModelConfiguration(schema: schema, url: storeURL)]
            )
            let context = ModelContext(container)
            let cipher = VaultSchemaV10.StoredCipher(
                cipherId: "cip-1", accountProfileId: "p1", type: 1, favorite: false
            )
            cipher.name = "2.a|b|c"
            cipher.organizationId = "org-1"
            context.insert(cipher)
            try context.save()
        }

        let store = try VaultStore(directURL: storeURL)
        let ciphers = try store.ciphers(profileId: "p1")
        XCTAssertEqual(ciphers.map(\.cipherId), ["cip-1"], "the v10 cipher survives v10→v11")
        XCTAssertNil(ciphers.first?.key, "an existing row carries the new key column as nil")
    }

    /// Directly exercises v8→v9 (the custom-icon cache table): build a real
    /// v8-schema store, open it with the app's VaultStore (V9 + plan), confirm
    /// the row survives and the new table works.
    func testMigratesV8StoreToV9PreservingData() throws {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("iwarden-v8-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let storeURL = directory.appendingPathComponent("Vault.store")

        try autoreleasepool {
            let schema = Schema(versionedSchema: VaultSchemaV8.self)
            let container = try ModelContainer(
                for: schema, configurations: [ModelConfiguration(schema: schema, url: storeURL)]
            )
            let context = ModelContext(container)
            // V8 now uses the frozen VaultSchemaV9.StoredCipher (that snapshot
            // holds the pre-per-account-uniqueness shape the live model moved on
            // from at V10).
            let cipher = VaultSchemaV9.StoredCipher(
                cipherId: "c1", accountProfileId: "p1", type: 1, favorite: false
            )
            cipher.name = "2.a|b|c"
            context.insert(cipher)
            try context.save()
        }

        let store = try VaultStore(directURL: storeURL)
        XCTAssertEqual(try store.ciphers(profileId: "p1").map(\.cipherId), ["c1"], "the v8 cipher survives migration")
        XCTAssertNil(try store.icon(profileId: "p1", itemId: "c1"), "the new icon table starts empty")
    }

    /// v9→v10 (single-attribute `.unique(id)` → composite
    /// `#Unique(accountProfileId, id)`): build a real v9 store with an org, a
    /// collection, and an org cipher, then open it with the app's VaultStore
    /// (V10 + plan) and confirm every row survives the migration.
    func testMigratesV9StoreToV10PreservingData() throws {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("iwarden-v9-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let storeURL = directory.appendingPathComponent("Vault.store")

        try autoreleasepool {
            let schema = Schema(versionedSchema: VaultSchemaV9.self)
            let container = try ModelContainer(
                for: schema, configurations: [ModelConfiguration(schema: schema, url: storeURL)]
            )
            let context = ModelContext(container)
            context.insert(VaultSchemaV9.StoredOrganization(
                orgId: "org-1", accountProfileId: "p1", name: "Shared", wrappedKey: "4.k|k|k"
            ))
            context.insert(VaultSchemaV9.StoredCollection(
                collectionId: "col-1", accountProfileId: "p1", organizationId: "org-1",
                name: "2.c|c|c", readOnly: false
            ))
            let cipher = VaultSchemaV9.StoredCipher(
                cipherId: "cip-1", accountProfileId: "p1", type: 1, favorite: false
            )
            cipher.organizationId = "org-1"
            context.insert(cipher)
            try context.save()
        }

        let store = try VaultStore(directURL: storeURL)
        XCTAssertEqual(try store.organizations(profileId: "p1").map(\.orgId), ["org-1"], "org survives v9→v10")
        XCTAssertEqual(try store.collections(profileId: "p1").map(\.collectionId), ["col-1"], "collection survives")
        XCTAssertEqual(try store.ciphers(profileId: "p1").map(\.cipherId), ["cip-1"], "org cipher survives")
    }

    /// v16→v17 (`StoredFolder` `.unique(folderId)` → composite
    /// `#Unique(accountProfileId, folderId)`): build a real v16 store using the
    /// frozen `VaultSchemaV1.StoredFolder`, open it through the app's
    /// VaultStore (V17 + plan), and confirm the rows survive. Then reopen the
    /// migrated file and insert the same folder id for a second account: this
    /// only succeeds if the old global unique constraint was actually dropped.
    func testMigratesV16StoreToV17PreservingDataAndRelaxingFolderUniqueness() throws {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("iwarden-v16-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let storeURL = directory.appendingPathComponent("Vault.store")

        try autoreleasepool {
            let schema = Schema(versionedSchema: VaultSchemaV16.self)
            let container = try ModelContainer(
                for: schema, configurations: [ModelConfiguration(schema: schema, url: storeURL)]
            )
            let context = ModelContext(container)
            context.insert(VaultSchemaV1.StoredFolder(folderId: "fold-1", accountProfileId: "p1", name: "2.f|f|f"))
            context.insert(VaultSchemaV17.StoredCipher(
                cipherId: "cip-1", accountProfileId: "p1", type: 1, name: "2.n|n|n", notes: nil,
                username: nil, password: nil, totp: nil, uri: nil, favorite: false, folderId: "fold-1",
                revisionDate: nil, deletedDate: nil
            ))
            try context.save()
        }

        try autoreleasepool {
            let store = try VaultStore(directURL: storeURL)
            XCTAssertEqual(try store.folders(profileId: "p1").map(\.folderId), ["fold-1"], "folder survives v16→v17")
            XCTAssertEqual(try store.folders(profileId: "p1").map(\.name), ["2.f|f|f"])
            XCTAssertEqual(try store.ciphers(profileId: "p1").map(\.cipherId), ["cip-1"], "cipher survives v16→v17")
        }

        let schema = Schema(versionedSchema: VaultSchemaV18.self)
        let container = try ModelContainer(
            for: schema, configurations: [ModelConfiguration(schema: schema, url: storeURL)]
        )
        let context = ModelContext(container)
        context.insert(StoredFolder(folderId: "fold-1", accountProfileId: "p2", name: "2.g|g|g"))
        try context.save()
        for (account, name) in [("p1", "2.f|f|f"), ("p2", "2.g|g|g")] {
            let rows = try context.fetch(FetchDescriptor<StoredFolder>(
                predicate: #Predicate { $0.accountProfileId == account }
            ))
            XCTAssertEqual(rows.map(\.folderId), ["fold-1"], "\(account) keeps its own folder row")
            XCTAssertEqual(rows.map(\.name), [name], "\(account)'s row was not overwritten by the other account")
        }
    }

    /// v17 to v18 (`StoredCipher.passwordHistoryJSON`), on disk, for each older
    /// version that shares the frozen cipher shape: the row survives, the new
    /// column reads nil, and it can then be filled and read back.
    func testMigratesFrozenCipherVersionsToV18AndStoresPasswordHistory() throws {
        for version: any VersionedSchema.Type in [VaultSchemaV11.self, VaultSchemaV13.self, VaultSchemaV16.self, VaultSchemaV17.self] {
            let label = "from \(version.versionIdentifier)"
            let directory = FileManager.default.temporaryDirectory
                .appendingPathComponent("iwarden-v18-\(UUID().uuidString)", isDirectory: true)
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
            defer { try? FileManager.default.removeItem(at: directory) }
            let storeURL = directory.appendingPathComponent("Vault.store")
            try autoreleasepool {
                let schema = Schema(versionedSchema: version)
                let container = try ModelContainer(
                    for: schema, configurations: [ModelConfiguration(schema: schema, url: storeURL)]
                )
                let context = ModelContext(container)
                let cipher = VaultSchemaV17.StoredCipher(
                    cipherId: "cip-1", accountProfileId: "p1", type: 1, name: "2.n|n|n", notes: nil,
                    username: "2.u|u|u", password: "2.p|p|p", totp: nil, uri: nil, favorite: true, folderId: nil,
                    revisionDate: "2026-01-01T00:00:00Z", deletedDate: nil
                )
                cipher.key = "2.k|k|k"
                context.insert(cipher)
                try context.save()
            }
            try autoreleasepool {
                let store = try VaultStore(directURL: storeURL)
                let migrated = try XCTUnwrap(store.ciphers(profileId: "p1").first, label)
                XCTAssertEqual(migrated.username, "2.u|u|u", label)
                XCTAssertEqual(migrated.key, "2.k|k|k", label)
                XCTAssertNil(migrated.passwordHistory, label)
                try store.upsertCipher(profileId: "p1", cipher: JSONDecoder().decode(Cipher.self, from: Data(#"""
                {"id":"cip-1","type":1,"name":"2.n|n|n","login":{"password":"2.p|p|p"},
                 "passwordHistory":[{"lastUsedDate":"2025-01-01T00:00:00Z","password":"2.o|o|o"}]}
                """#.utf8)))
            }
            let store = try VaultStore(directURL: storeURL)
            XCTAssertEqual(try store.ciphers(profileId: "p1").first?.passwordHistory?.map(\.password), ["2.o|o|o"], label)
        }
    }

    /// The actual fix: under the composite `#Unique(accountProfileId, id)`, two
    /// locally-cached accounts that share an organization on one server can hold
    /// the *same* org / collection / cipher ids without one upsert-overwriting
    /// the other (the bug the old single-attribute `.unique(id)` caused).
    func testCompositeUniqueLetsAccountsShareTheSameOrgIds() throws {
        let schema = Schema(versionedSchema: VaultSchemaV10.self)
        let container = try ModelContainer(
            for: schema, configurations: [ModelConfiguration(schema: schema, isStoredInMemoryOnly: true)]
        )
        let context = ModelContext(container)
        for account in ["p1", "p2"] {
            context.insert(StoredOrganization(
                orgId: "org-1", accountProfileId: account, name: "Shared", wrappedKey: "4.\(account)"
            ))
            context.insert(StoredCollection(
                collectionId: "col-1", accountProfileId: account, organizationId: "org-1",
                name: "2.c|c|c", readOnly: false
            ))
        }
        try context.save()

        for account in ["p1", "p2"] {
            let orgs = try context.fetch(FetchDescriptor<StoredOrganization>(
                predicate: #Predicate { $0.accountProfileId == account }
            ))
            XCTAssertEqual(orgs.map(\.orgId), ["org-1"], "\(account) keeps its shared org row")
            let collections = try context.fetch(FetchDescriptor<StoredCollection>(
                predicate: #Predicate { $0.accountProfileId == account }
            ))
            XCTAssertEqual(collections.map(\.collectionId), ["col-1"], "\(account) keeps its shared collection")
        }
    }

    func testIconCacheUpsertReplaceAndDelete() throws {
        let store = try makeStore()
        XCTAssertNil(try store.icon(profileId: "p1", itemId: "c1"))

        try store.upsertIcon(profileId: "p1", itemId: "c1", attachmentId: "a1", encryptedPNG: "2.i|i|i")
        XCTAssertEqual(try store.icon(profileId: "p1", itemId: "c1")?.encryptedPNG, "2.i|i|i")

        // Upsert replaces, not duplicates.
        try store.upsertIcon(profileId: "p1", itemId: "c1", attachmentId: "a2", encryptedPNG: "2.j|j|j")
        let row = try store.icon(profileId: "p1", itemId: "c1")
        XCTAssertEqual(row?.attachmentId, "a2")
        XCTAssertEqual(row?.encryptedPNG, "2.j|j|j")

        try store.deleteIcon(profileId: "p1", itemId: "c1")
        XCTAssertNil(try store.icon(profileId: "p1", itemId: "c1"))
    }

    /// Icons are per-account and wiped with their account.
    func testIconsAreScopedAndDieWithTheirAccount() throws {
        let store = try makeStore()
        try saveFixtureSession(store)
        try store.upsertIcon(profileId: "profile-1", itemId: "c1", attachmentId: "a1", encryptedPNG: "2.i|i|i")
        try store.deleteAccount(profileId: "profile-1")
        XCTAssertNil(try store.icon(profileId: "profile-1", itemId: "c1"), "the account's icons go with it")
    }

    /// Directly exercises v6→v7 (the offline-queue table): build a real
    /// v6-schema store, then open it with the app's VaultStore (V7 + plan).
    func testMigratesV6StoreToV7PreservingData() throws {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("iwarden-v6-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let storeURL = directory.appendingPathComponent("Vault.store")

        try autoreleasepool {
            let schema = Schema(versionedSchema: VaultSchemaV6.self)
            let container = try ModelContainer(
                for: schema, configurations: [ModelConfiguration(schema: schema, url: storeURL)]
            )
            let context = ModelContext(container)
            let cipher = VaultSchemaV6.StoredCipher(
                cipherId: "c1", accountProfileId: "p1", type: 1, favorite: false
            )
            cipher.name = "2.a|b|c"
            context.insert(cipher)
            try context.save()
        }

        let store = try VaultStore(directURL: storeURL)
        XCTAssertEqual(try store.ciphers(profileId: "p1").map(\.cipherId), ["c1"])
        XCTAssertEqual(try store.pendingWrites(profileId: "p1").count, 0, "the new queue table starts empty")
    }

    /// Directly exercises v7→v8 (the SSH-key cache column): build a real
    /// v7-schema store, then open it with the app's VaultStore (V8 + plan) and
    /// confirm the row survives and the new column defaults to nil.
    func testMigratesV7StoreToV8PreservingData() throws {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("iwarden-v7-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let storeURL = directory.appendingPathComponent("Vault.store")

        try autoreleasepool {
            let schema = Schema(versionedSchema: VaultSchemaV7.self)
            let container = try ModelContainer(
                for: schema, configurations: [ModelConfiguration(schema: schema, url: storeURL)]
            )
            let context = ModelContext(container)
            let cipher = VaultSchemaV6.StoredCipher(          // V7 reuses V6's cipher shape
                cipherId: "c1", accountProfileId: "p1", type: 1, favorite: false
            )
            cipher.name = "2.a|b|c"
            context.insert(cipher)
            try context.save()
        }

        let store = try VaultStore(directURL: storeURL)
        let ciphers = try store.ciphers(profileId: "p1")
        XCTAssertEqual(ciphers.map(\.cipherId), ["c1"], "the v7 cipher survives migration")
        XCTAssertNil(ciphers.first?.sshKeyJSON, "the new v8 column defaults to nil")
        XCTAssertNil(ciphers.first?.sshKey)
    }

    /// A round-trip of the SSH-key payload through the cache: an SSH-key cipher
    /// caches its sshKey and reads back byte-identical (so a cache-rebuilt
    /// session after an offline unlock can serve the key to the agent).
    func testSshKeyPayloadRoundTripsThroughCache() throws {
        let store = try makeStore()
        let cipher = try JSONDecoder().decode(Cipher.self, from: Data(#"""
        {"id":"ssh1","type":5,"name":"2.n|n|n",
         "sshKey":{"privateKey":"2.pk|pk|pk","publicKey":"2.pub|pub|pub","keyFingerprint":"2.fp|fp|fp"}}
        """#.utf8))
        try store.upsertCipher(profileId: "p1", cipher: cipher)
        let cached = try store.ciphers(profileId: "p1").first(where: { $0.cipherId == "ssh1" })
        XCTAssertEqual(cached?.sshKey?.privateKey, "2.pk|pk|pk")
        XCTAssertEqual(cached?.sshKey?.publicKey, "2.pub|pub|pub")
        XCTAssertEqual(cached?.sshKey?.keyFingerprint, "2.fp|fp|fp")
    }

    // MARK: Offline-write queue

    func testPendingWriteQueueOrderAndRemoval() throws {
        let store = try makeStore()
        _ = try store.appendPendingWrite(
            accountProfileId: "p1", operation: .create, cipherId: "local-1",
            payloadJSON: "{\"name\":\"2.a|b|c\"}", baseRevisionDate: nil
        )
        let second = try store.appendPendingWrite(
            accountProfileId: "p1", operation: .update, cipherId: "c9",
            payloadJSON: "{\"name\":\"2.d|e|f\"}", baseRevisionDate: "2026-07-19T00:00:00Z"
        )
        _ = try store.appendPendingWrite(
            accountProfileId: "p1", operation: .softDelete, cipherId: "c9",
            payloadJSON: nil, baseRevisionDate: nil
        )

        let queued = try store.pendingWrites(profileId: "p1")
        XCTAssertEqual(queued.map(\.sequence), [0, 1, 2], "drain order is append order")
        XCTAssertEqual(queued.map(\.operation), [
            PendingWriteOperation.create.rawValue,
            PendingWriteOperation.update.rawValue,
            PendingWriteOperation.softDelete.rawValue,
        ])

        try store.removePendingWrite(writeId: second.writeId)
        XCTAssertEqual(try store.pendingWrites(profileId: "p1").map(\.sequence), [0, 2])
    }

    /// Queue rows are per-account, survive a vault refresh (resync must never
    /// drop unpushed edits), and are removed with their account.
    func testPendingWritesSurviveResyncAndDieWithTheirAccount() throws {
        let store = try makeStore()
        try saveFixtureSession(store)   // profile-1
        try saveSecondAccount(store)    // profile-2
        _ = try store.appendPendingWrite(
            accountProfileId: "profile-1", operation: .update, cipherId: "c1",
            payloadJSON: "{}", baseRevisionDate: nil
        )
        _ = try store.appendPendingWrite(
            accountProfileId: "profile-2", operation: .create, cipherId: "local-1",
            payloadJSON: "{}", baseRevisionDate: nil
        )

        // A resync-style vault refresh must not touch the queue.
        try store.replaceVault(profileId: "profile-1", sync: try decodeSync(Self.resyncJSON), syncDate: .now)
        XCTAssertEqual(try store.pendingWrites(profileId: "profile-1").count, 1)

        // Removing one account removes only ITS queue.
        try store.deleteAccount(profileId: "profile-1")
        XCTAssertEqual(try store.pendingWrites(profileId: "profile-1").count, 0)
        XCTAssertEqual(try store.pendingWrites(profileId: "profile-2").count, 1)
    }

    /// An edit queued before history was stored carries none. Showing it over
    /// a fresh pull must not hide the server's list from the next edit.
    func testAQueuedEditKeepsTheServersPasswordHistoryInTheCache() throws {
        let store = try makeStore()
        try saveFixtureSession(store)
        let history = #""passwordHistory":[{"lastUsedDate":"2026-01-01T00:00:00Z","password":"2.old|x|x"}]"#
        for (serverKey, expected) in [("null", ["2.old|x|x"]), (#""2.other|x|x""#, nil)] as [(String, [String]?)] {
            try store.upsertCipher(profileId: "profile-1", cipher: JSONDecoder().decode(Cipher.self,
                from: Data(#"{"id":"edited","type":1,"name":"2.a|a|a","key":\#(serverKey),\#(history)}"#.utf8)))
            _ = try store.appendPendingWrite(accountProfileId: "profile-1", operation: .update, cipherId: "edited",
                payloadJSON: #"{"type":1,"name":"2.b|b|b"}"#, baseRevisionDate: nil)
            try store.reapplyPendingWrites(profileId: "profile-1")
            let row = try XCTUnwrap(store.ciphers(profileId: "profile-1").first { $0.cipherId == "edited" })
            XCTAssertEqual(row.name, "2.b|b|b")
            XCTAssertEqual(row.passwordHistory?.map(\.password), expected)
        }
    }

    /// A single-cipher upsert makes a write outside a full sync (e.g. a
    /// passkey registered in the extension) visible immediately, and replaces
    /// rather than duplicates on a repeat.
    func testUpsertCipherInsertsAndReplaces() throws {
        let store = try makeStore()
        try saveFixtureSession(store)
        let before = try store.ciphers(profileId: "profile-1").count

        let cipher = try JSONDecoder().decode(
            Cipher.self,
            from: Data(#"{"id":"new1","type":1,"name":"2.x|x|x","login":{"username":"2.u|u|u"}}"#.utf8)
        )
        try store.upsertCipher(profileId: "profile-1", cipher: cipher)
        XCTAssertEqual(try store.ciphers(profileId: "profile-1").count, before + 1)

        // Upserting the same id replaces, not duplicates.
        let updated = try JSONDecoder().decode(
            Cipher.self,
            from: Data(#"{"id":"new1","type":1,"name":"2.y|y|y"}"#.utf8)
        )
        try store.upsertCipher(profileId: "profile-1", cipher: updated)
        let matches = try store.ciphers(profileId: "profile-1").filter { $0.cipherId == "new1" }
        XCTAssertEqual(matches.count, 1)
        XCTAssertEqual(matches.first?.name, "2.y|y|y")
    }

    /// Two accounts can legitimately cache the same organization cipher. An
    /// update must replace only the requesting account's row, in either order.
    func testUpsertPreservesOtherAccountsWithTheSameCipherId() throws {
        let store = try makeStore()
        func cipher(_ name: String) throws -> Cipher {
            try JSONDecoder().decode(Cipher.self, from: JSONSerialization.data(withJSONObject: [
                "id": "shared", "type": 1, "name": name, "organizationId": "org-1",
            ]))
        }
        for profile in ["A", "B", "C"] {
            store.container.mainContext.insert(StoredCipher(accountProfileId: profile, cipher: try cipher(profile)))
        }
        try store.container.mainContext.save()

        for profile in ["A", "B", "A"] {
            try store.upsertCipher(profileId: profile, cipher: try cipher("updated-" + profile))
            for other in ["A", "B", "C"] {
                let rows = try store.ciphers(profileId: other)
                XCTAssertEqual(rows.count, 1, "\(other) must keep its copy when \(profile) updates")
                if other == "C" { XCTAssertEqual(rows.first?.name, "C") }
                if other == profile { XCTAssertEqual(rows.first?.name, "updated-" + profile) }
            }
        }
    }

    func testSyncPreservesUnsentOptimisticEditsCreatesAndDeletes() throws {
        let store = try makeStore()
        try saveFixtureSession(store)
        _ = try store.appendPendingWrite(accountProfileId: "profile-1", operation: .update,
            cipherId: "c1", payloadJSON: #"{"type":1,"name":"local-edit"}"#, baseRevisionDate: "base")
        _ = try store.appendPendingWrite(accountProfileId: "profile-1", operation: .create,
            cipherId: "local-new", payloadJSON: #"{"type":2,"name":"local-create"}"#, baseRevisionDate: nil)
        _ = try store.appendPendingWrite(accountProfileId: "profile-1", operation: .softDelete,
            cipherId: "c2", payloadJSON: nil, baseRevisionDate: nil)
        try store.replaceVault(profileId: "profile-1", sync: decodeSync(Self.syncJSON), syncDate: .now)
        for savingSession in [false, true] {
            if savingSession { try saveFixtureSession(store) }
            let rows = try store.ciphers(profileId: "profile-1")
            XCTAssertEqual(rows.first { $0.cipherId == "c1" }?.name, "local-edit")
            XCTAssertEqual(rows.first { $0.cipherId == "local-new" }?.name, "local-create")
            XCTAssertNotNil(rows.first { $0.cipherId == "c2" }?.deletedDate)
            XCTAssertEqual(try store.pendingWrites(profileId: "profile-1").count, 3)
        }
    }

    /// A stored revision says the cached rows are exactly the server's. It must
    /// not outlive them: a refused or dropped edit leaves its row behind.
    func testUnsentEditsClearTheStoredRevisionUntilACleanPull() throws {
        let store = try makeStore()
        try saveFixtureSession(store)
        try saveSecondAccount(store)
        let sync = try decodeSync(Self.syncJSON)
        func revision() throws -> Int64? { try store.account(profileId: "profile-1")?.serverRevisionMs }
        func pull(_ profileId: String = "profile-1", revision: Int64) throws {
            try store.replaceVault(profileId: profileId, sync: sync, syncDate: .now, serverRevisionMs: revision)
        }
        try pull(revision: 1)
        try pull("profile-2", revision: 7)
        try store.reapplyPendingWrites(profileId: "profile-1")
        XCTAssertEqual(try revision(), 1, "nothing unsent, so nothing changed")

        let write = try store.appendPendingWrite(accountProfileId: "profile-1", operation: .update,
            cipherId: "c1", payloadJSON: #"{"type":1,"name":"local-edit"}"#, baseRevisionDate: nil)
        try store.reapplyPendingWrites(profileId: "profile-1")
        XCTAssertNil(try revision())
        try pull(revision: 2)
        XCTAssertNil(try revision(), "this pull still shows the edit")
        try store.saveSession(profileId: "profile-1", email: "user@example.com", environment: .bitwardenUS,
            kdf: try decodeKdf(), protectedUserKey: "2.key|key|key", encryptedPrivateKey: nil,
            sync: sync, syncDate: .now, serverRevisionMs: 2)
        XCTAssertNil(try revision(), "so does signing in again")

        try store.removePendingWrite(writeId: write.writeId)
        XCTAssertNil(try revision(), "the edit's row is still there")
        try pull(revision: 2)
        XCTAssertEqual(try revision(), 2)
        XCTAssertEqual(try store.account(profileId: "profile-2")?.serverRevisionMs, 7, "other accounts are unaffected")
    }

    /// Organizations, collections, and cipher collection memberships persist
    /// so org keys unwrap and shared items display during offline unlocks.
    func testOrganizationsAndCollectionsPersist() throws {
        let store = try makeStore()
        let syncJSON = """
        {"profile":{"id":"profile-1","email":"user@example.com","name":null,"key":null,
                    "privateKey":"2.p|p|p",
                    "organizations":[{"id":"org1","name":"Family","key":"4.abc=","enabled":true,"status":2}]},
         "folders":[],
         "collections":[{"id":"col1","organizationId":"org1","name":"2.c|c|c","readOnly":true}],
         "ciphers":[{"id":"c9","type":1,"name":"2.o|o|o","organizationId":"org1","collectionIds":["col1"]}]}
        """
        let sync = try JSONDecoder().decode(SyncResponse.self, from: Data(syncJSON.utf8))
        let kdf = try JSONDecoder().decode(
            PreloginResponse.self,
            from: Data(#"{"kdf":0,"kdfIterations":600000,"kdfMemory":null,"kdfParallelism":null}"#.utf8)
        )
        try store.saveSession(
            profileId: "profile-1", email: "user@example.com",
            environment: .selfHosted(URL(string: "http://localhost:8888")!),
            kdf: kdf, protectedUserKey: "2.k|k|k", encryptedPrivateKey: "2.p|p|p",
            sync: sync, syncDate: Date(timeIntervalSince1970: 1_800_000_000)
        )

        let organizations = try store.organizations(profileId: "profile-1")
        XCTAssertEqual(organizations.count, 1)
        XCTAssertEqual(organizations.first?.orgId, "org1")
        XCTAssertEqual(organizations.first?.name, "Family")
        XCTAssertEqual(organizations.first?.wrappedKey, "4.abc=")

        let collections = try store.collections(profileId: "profile-1")
        XCTAssertEqual(collections.count, 1)
        XCTAssertEqual(collections.first?.organizationId, "org1")
        XCTAssertEqual(collections.first?.name, "2.c|c|c")
        XCTAssertEqual(collections.first?.readOnly, true)

        let cipher = try XCTUnwrap(store.ciphers(profileId: "profile-1").first { $0.cipherId == "c9" })
        XCTAssertEqual(cipher.collectionIds, ["col1"])

        // replaceVault with an org-less sync clears them.
        let emptySync = try JSONDecoder().decode(
            SyncResponse.self,
            from: Data(#"{"profile":{"id":"profile-1","email":"user@example.com","name":null,"key":null,"privateKey":null},"folders":[],"ciphers":[]}"#.utf8)
        )
        try store.replaceVault(profileId: "profile-1", sync: emptySync, syncDate: .now)
        XCTAssertTrue(try store.organizations(profileId: "profile-1").isEmpty)
        XCTAssertTrue(try store.collections(profileId: "profile-1").isEmpty)
    }
}

/// Stands in for the next release: today's schema plus one table.
private enum FutureVaultSchema: VersionedSchema {
    static var versionIdentifier: Schema.Version {
        Schema.Version(VaultSchemaV18.versionIdentifier.major + 1, 0, 0)
    }
    static var models: [any PersistentModel.Type] { VaultSchemaV18.models + [StoredFutureThing.self] }

    @Model final class StoredFutureThing {
        var name: String
        init(name: String) { self.name = name }
    }
}

private enum FutureMigrationPlan: SchemaMigrationPlan {
    static var schemas: [any VersionedSchema.Type] { [VaultSchemaV18.self, FutureVaultSchema.self] }
    static var stages: [MigrationStage] {
        [.lightweight(fromVersion: VaultSchemaV18.self, toVersion: FutureVaultSchema.self)]
    }
}
