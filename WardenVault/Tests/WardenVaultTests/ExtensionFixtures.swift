import Foundation
import LocalAuthentication
import WardenAPI
import WardenCrypto
import WardenSecurity
import WardenStore
@testable import WardenVault

/// In-memory KeychainClient so quick-unlock paths can be exercised without a
/// real keychain.
final class FakeKeychain: KeychainClient, @unchecked Sendable {
    private let lock = NSLock()
    private var storage: [String: Data] = [:]

    func set(_ data: Data, for key: KeychainKey) throws {
        lock.withLock { storage[key.account] = data }
    }
    func data(for key: KeychainKey, context: LAContext?) throws -> Data? {
        lock.withLock { storage[key.account] }
    }
    func containsItem(for key: KeychainKey) throws -> Bool {
        lock.withLock { storage[key.account] != nil }
    }
    func removeItem(for key: KeychainKey) throws {
        lock.withLock { storage[key.account] = nil }
    }
}

/// One cached account with two logins (example.com / bank.test) and a secure
/// note, all encrypted under a fresh user key — the shared stage for the
/// extension's model and snapshot tests.
struct ExtensionFixture {
    static let email = "vault@example.com"
    static let password = "correct horse battery staple"

    let store: VaultStore
    let keychain: FakeKeychain
    let userKey: SymmetricCryptoKey

    @MainActor
    static func make(at url: URL? = nil) throws -> ExtensionFixture {
        let masterKey = try MasterKey.derive(
            masterPassword: password, email: email, kdf: .pbkdf2(iterations: 5000)
        )
        let userKey = try SymmetricCryptoKey.generate()
        let protectedUserKey = try masterKey.stretched().encrypt(userKey.keyMaterial).serialized

        func enc(_ value: String) throws -> String {
            try userKey.encrypt(Data(value.utf8)).serialized
        }
        let ciphersJSON = """
        [
          {"id":"c1","type":1,"name":"\(try enc("Example"))","notes":null,
           "login":{"username":"\(try enc("alice"))","password":"\(try enc("s3cret"))","totp":null,
                    "uris":[{"uri":"\(try enc("https://example.com"))","match":null}]},
           "favorite":false,"folderId":null},
          {"id":"c2","type":1,"name":"\(try enc("Bank"))","notes":null,
           "login":{"username":"\(try enc("bob"))","password":"\(try enc("hunter2"))","totp":null,
                    "uris":[{"uri":"\(try enc("https://bank.test"))","match":null}]},
           "favorite":false,"folderId":null},
          {"id":"c3","type":2,"name":"\(try enc("A Note"))","notes":"\(try enc("secret note"))","login":null,
           "favorite":false,"folderId":null}
        ]
        """
        let syncJSON = """
        {"object":"sync",
         "profile":{"id":"p1","email":"\(email)","name":"v","key":"\(protectedUserKey)","privateKey":null},
         "folders":[],"ciphers":\(ciphersJSON)}
        """
        let sync = try JSONDecoder().decode(SyncResponse.self, from: Data(syncJSON.utf8))
        let kdf = try JSONDecoder().decode(
            PreloginResponse.self,
            from: Data(#"{"kdf":0,"kdfIterations":5000,"kdfMemory":null,"kdfParallelism":null}"#.utf8)
        )
        let store = try VaultStore(inMemory: url == nil, directURL: url)
        try store.saveSession(
            profileId: "p1",
            email: email,
            environment: .selfHosted(URL(string: "http://localhost:8888")!),
            kdf: kdf,
            protectedUserKey: protectedUserKey,
            encryptedPrivateKey: nil,
            sync: sync,
            syncDate: Date(timeIntervalSince1970: 1_800_000_000)
        )
        return ExtensionFixture(store: store, keychain: FakeKeychain(), userKey: userKey)
    }
}
