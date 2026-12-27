import Foundation
import SQLite3
import XCTest
import WardenAPI
import WardenCrypto
import WardenSecurity
import WardenStore
import WardenVault
@testable import iWarden

/// Opt-in generated-data acceptance against the owned NativeAcceptance relay.
/// The relay holds a successful response AFTER the real Vaultwarden commit.
@MainActor
final class PendingWriteLiveTests: XCTestCase {
    /// Read-only verification AFTER the separate normal signed app's actual
    /// recovery/restart check. Does not simulate that UI or authenticate.
    func testNativeRecoveryReceiptAndCandidateCacheSurviveAppRestart() throws {
        guard let run = ProcessInfo.processInfo.environment["IWARDEN_ROTATION_VERIFY_NATIVE_RUN_ID"] else {
            throw XCTSkip("Requires the completed generated normal-app recovery run")
        }
        guard let uuid = UUID(uuidString: run), uuid.uuidString.lowercased() != "3e242e80-5a9d-4098-a1c3-cf27230b1a8f",
              Bundle.main.bundleIdentifier == "net.1x0.iWarden.Acceptance",
              let expectedCount = ProcessInfo.processInfo.environment["IWARDEN_ROTATION_EXPECTED_CIPHERS"].flatMap(Int.init),
              let group = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: "group.net.1x0.iWarden.Acceptance") else {
            return XCTFail("Requires the dedicated generated run and explicit expected item count")
        }
        let url = group.appending(path: "NativeAcceptance-" + uuid.uuidString.lowercased()).appending(path: "iWardenVault.store")
        guard FileManager.default.fileExists(atPath: url.path) else { return XCTFail("No generated normal-app store") }
        let store = try VaultStore(directURL: url)
        let accounts = try store.accounts()
        guard accounts.count == 1, let account = accounts.first,
              account.email == "native-two@iwarden.test", account.apiBaseURL == "http://localhost:61825/api" else {
            return XCTFail("Refusing a cache outside the one generated rotation account")
        }
        XCTAssertNil(try store.keyRotationAttempt(profileId: account.profileId))
        let copies = try store.keyRotationRecoveryCopies(profileId: account.profileId)
        XCTAssertEqual(copies.count, 1)
        let receipt = try JSONDecoder().decode(KeyRotationAttempt.self, from: XCTUnwrap(copies.first))
        XCTAssertEqual(receipt.account.profileId, account.profileId)
        XCTAssertEqual(receipt.candidateProtectedUserKey, account.protectedUserKey)
        XCTAssertEqual(try store.ciphers(profileId: account.profileId).count, expectedCount)
        let attachment = XCTAttachment(data: try XCTUnwrap(copies.first), uniformTypeIdentifier: "public.json")
        attachment.name = "native-reconciled-rotation-receipt.json"; attachment.lifetime = .keepAlways
        add(attachment)
    }

    func testLostRealRotationReconcilesCandidateWithoutRepeatingMutation() async throws {
        guard ProcessInfo.processInfo.environment["IWARDEN_ROTATION_RECOVERY_SCRATCH"] == "1" else {
            throw XCTSkip("Requires an expendable generated rotation scratch fixture")
        }
        let origin = URL(string: "http://localhost:61825")!
        let (marker, response) = try await URLSession.shared.data(from: origin.appending(path: "__iwarden_fixture__/rotation-scratch"))
        guard (response as? HTTPURLResponse)?.statusCode == 200,
              (try JSONSerialization.jsonObject(with: marker) as? [String: String])?["mode"] == "generated-rotation-scratch" else {
            return XCTFail("Refusing a rotation without the scratch fixture marker")
        }
        var nativeStoreDirectory: URL?
        if let run = ProcessInfo.processInfo.environment["IWARDEN_ROTATION_NATIVE_RUN_ID"] {
            guard let uuid = UUID(uuidString: run), uuid.uuidString.lowercased() != "3e242e80-5a9d-4098-a1c3-cf27230b1a8f",
                  Bundle.main.bundleIdentifier == "net.1x0.iWarden.Acceptance",
                  let group = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: "group.net.1x0.iWarden.Acceptance") else {
                return XCTFail("Native input requires the signed dedicated provider and a new run UUID")
            }
            let destination = group.appending(path: "NativeAcceptance-" + uuid.uuidString.lowercased())
            guard !FileManager.default.fileExists(atPath: destination.path) else {
                return XCTFail("Refusing to overwrite an existing native acceptance run")
            }
            try FileManager.default.createDirectory(at: destination, withIntermediateDirectories: false,
                                                    attributes: [.posixPermissions: 0o700])
            nativeStoreDirectory = destination
        }
        let directory = FileManager.default.temporaryDirectory.appending(path: "iwarden-live-rotation-\(UUID())")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let store = try VaultStore(directURL: directory.appending(path: "vault.store"))
        let configuration = VaultConfiguration(appGroupIdentifier: "unused", keychainAccessGroup: "unused",
            keychainService: "generated-rotation-live", ephemeralStoreDirectory: directory)
        let model = AppModel(configuration: configuration, store: store, keychain: MemoryKeychain())
        model.sceneDidEnterBackground()
        defer { model.lock() }
        await model.signIn(server: .selfHosted, selfHostedURL: origin.absoluteString,
            email: "native-two@iwarden.test", masterPassword: "fixture master password 2026!")
        guard case .unlocked(let before) = model.state, let profileId = before.profileId else {
            return XCTFail("Generated account did not sign in")
        }
        let beforeNames = Dictionary(uniqueKeysWithValues: before.allItems.map { ($0.id, $0.name) })
        let request = try XCTUnwrap(model.accountSecurityRequest())
        let error = await model.rotateAccountKey(masterPassword: "fixture master password 2026!", request: request)
        XCTAssertNotNil(error, "The actual committed response must be lost")
        XCTAssertFalse(model.isUnlocked)
        let attempt = try XCTUnwrap(store.keyRotationAttempt(profileId: profileId))
        XCTAssertTrue(model.keyRotationNeedsRecovery)
        XCTAssertFalse(try model.encryptedKeyRotationRecoveryCopy().isEmpty)
        if let output = nativeStoreDirectory {
            // A ciphertext-only generated input for a separately signed normal
            // app's cold recovery check, never a replacement for that app/UI.
            let database = output.appending(path: "iWardenVault.store")
            try snapshotStore(directory.appending(path: "vault.store"), to: database)
            let encoder = JSONEncoder(); encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
            let databaseAttachment = XCTAttachment(data: try Data(contentsOf: database), uniformTypeIdentifier: "public.data")
            databaseAttachment.name = "generated-rotation-vault.store"; databaseAttachment.lifetime = .keepAlways
            add(databaseAttachment)
            let metadata = XCTAttachment(data: try encoder.encode(attempt), uniformTypeIdentifier: "public.json")
            metadata.name = "generated-encrypted-rotation-attempt.json"; metadata.lifetime = .keepAlways
            add(metadata)
        }
        model.beginKeyRotationRecovery()
        await model.signIn(server: .selfHosted, selfHostedURL: origin.absoluteString,
            email: "native-two@iwarden.test", masterPassword: "fixture master password 2026!")
        guard case .unlocked(let after) = model.state else { return XCTFail("Candidate reconciliation did not open the generated vault") }
        XCTAssertEqual(after.profileId, profileId)
        XCTAssertTrue(Dictionary(uniqueKeysWithValues: after.allItems.map { ($0.id, $0.name) }) == beforeNames)
        XCTAssertNil(try store.keyRotationAttempt(profileId: profileId))
        XCTAssertEqual(try store.account(profileId: profileId)?.protectedUserKey, attempt.candidateProtectedUserKey)
        let copy = try XCTUnwrap(store.keyRotationRecoveryCopies(profileId: profileId).first)
        XCTAssertEqual(try JSONDecoder().decode(KeyRotationAttempt.self, from: copy).attemptId, attempt.attemptId)
    }

    private func snapshotStore(_ source: URL, to destination: URL) throws {
        guard !FileManager.default.fileExists(atPath: destination.path) else { throw CocoaError(.fileWriteFileExists) }
        var reader: OpaquePointer?, writer: OpaquePointer?
        defer { sqlite3_close(reader); sqlite3_close(writer) }
        guard sqlite3_open_v2(source.path, &reader, SQLITE_OPEN_READONLY, nil) == SQLITE_OK,
              sqlite3_open_v2(destination.path, &writer, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nil) == SQLITE_OK,
              let backup = sqlite3_backup_init(writer, "main", reader, "main") else { throw CocoaError(.fileReadCorruptFile) }
        let status = sqlite3_backup_step(backup, -1)
        let finished = sqlite3_backup_finish(backup)
        guard status == SQLITE_DONE, finished == SQLITE_OK else { throw CocoaError(.fileWriteUnknown) }
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: destination.path)
    }

    func testCommittedCreateWithCancelledReplyIsNotRepeatedAfterReopening() async throws {
        guard ProcessInfo.processInfo.environment["IWARDEN_WRITE_RECOVERY_LIVE"] == "1" else {
            throw XCTSkip("Requires the owned generated fixture with --hold-write-response")
        }
        let environment = ServerEnvironment.selfHosted(URL(string: "http://localhost:61825")!)
        let writer = WardenClient(environment: environment)
        let reader = WardenClient(environment: environment)
        let login = try await writer.loginWithMasterPassword(email: "native-two@iwarden.test",
            masterPassword: "fixture master password 2026!", deviceIdentifier: UUID().uuidString)
        let initial = try await reader.sync(accessToken: login.token.accessToken)
        let directory = FileManager.default.temporaryDirectory.appending(path: "iwarden-live-delivery-\(UUID())")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let url = directory.appending(path: "vault.store")
        let store = try VaultStore(directURL: url)
        let wrapping = try XCTUnwrap(login.token.key)
        try store.saveSession(profileId: initial.profile.id, email: initial.profile.email, environment: environment,
            kdf: login.unlockParameters, protectedUserKey: wrapping, encryptedPrivateKey: login.token.privateKey,
            sync: initial, syncDate: .now, authenticationKdf: login.prelogin)
        let account = try VaultAccountContext(XCTUnwrap(store.account(profileId: initial.profile.id)))
        let session = VaultSession(client: writer, accessToken: login.token.accessToken,
            profileId: initial.profile.id, userKey: login.userKey, email: initial.profile.email, items: [], folders: [],
            accountContext: account)
        var draft = ItemDraft()
        draft.name = "Generated write recovery \(UUID())"
        draft.password = "generated fixture credential"
        let work = Task { try await VaultService(store: store).createItem(draft: draft, name: draft.name, session: session) }
        defer { work.cancel() }
        let deadline = ContinuousClock.now + .seconds(15)
        var serverId: String?
        while ContinuousClock.now < deadline {
            if let attempt = try store.pendingWriteAttempt(profileId: initial.profile.id),
               let payload = attempt.payloadJSON {
                let sent = try JSONDecoder().decode(CipherWriteRequest.self, from: Data(payload.utf8))
                let actual = try await reader.sync(accessToken: login.token.accessToken)
                serverId = actual.ciphers.first(where: { $0.name == sent.name })?.id
                if serverId != nil { break }
            }
            try await Task.sleep(for: .milliseconds(30))
        }
        let committed = try XCTUnwrap(serverId, "An independent read must prove the actual backend commit before cancellation")
        work.cancel()
        do {
            _ = try await work.value
            XCTFail("The held confirmation must not have completed")
        } catch SyncService.PendingWriteFailure.uncertain {}
        let reopened = try VaultStore(directURL: url)
        XCTAssertNotNil(try reopened.pendingWriteAttempt(profileId: initial.profile.id))
        let sync = SyncService(store: reopened, tokenVault: TokenVault(keychain: MemoryKeychain()))
        do {
            _ = try await sync.drainPendingWrites(session: session, client: writer, accessToken: login.token.accessToken)
            XCTFail("Reopening cannot authorize a second create")
        } catch SyncService.PendingWriteFailure.uncertain {}
        let final = try await reader.sync(accessToken: login.token.accessToken)
        XCTAssertEqual(Set(final.ciphers.map(\.id)).subtracting(initial.ciphers.map(\.id)), [committed])
        XCTAssertEqual(try reopened.pendingWrites(profileId: initial.profile.id).count, 1)
    }
}
