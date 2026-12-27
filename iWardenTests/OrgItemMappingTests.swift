import WardenAPI
import WardenCrypto
import WardenVault
import XCTest
@testable import iWarden

/// Org-owned items must decrypt under the org key, and items of an org whose
/// key didn't unwrap must surface as undecryptable — never run through the
/// wrong key (the MAC would reject it, but the intent is explicit).
final class OrgItemMappingTests: XCTestCase {
    private func syncJSON(userKey: SymmetricCryptoKey, orgKey: SymmetricCryptoKey) throws -> SyncResponse {
        func enc(_ value: String, _ key: SymmetricCryptoKey) throws -> String {
            try key.encrypt(Data(value.utf8)).serialized
        }
        let json = """
        {"profile":{"id":"p1","email":"a@b.c","name":null,"key":null,"privateKey":null},
         "folders":[],
         "collections":[
           {"id":"col1","organizationId":"org1","name":"\(try enc("Shared Things", orgKey))","readOnly":true}
         ],
         "ciphers":[
           {"id":"c1","type":1,"name":"\(try enc("Personal", userKey))",
            "login":{"username":"\(try enc("me", userKey))"}},
           {"id":"c2","type":1,"name":"\(try enc("Org Item", orgKey))","organizationId":"org1",
            "collectionIds":["col1"],
            "login":{"username":"\(try enc("us", orgKey))"}},
           {"id":"c3","type":1,"name":"\(try enc("Mystery", orgKey))","organizationId":"org-unknown"}
         ]}
        """
        return try JSONDecoder().decode(SyncResponse.self, from: Data(json.utf8))
    }

    func testOrgItemsDecryptWithOrgKeyAndUnknownOrgsStayOpaque() throws {
        let userKey = try SymmetricCryptoKey.generate()
        let orgKey = try SymmetricCryptoKey.generate()
        let sync = try syncJSON(userKey: userKey, orgKey: orgKey)
        let keyring = OrgKeyring(keys: ["org1": orgKey])

        let items = VaultItem.items(from: sync, userKey: userKey, keyring: keyring)
        let byId = Dictionary(uniqueKeysWithValues: items.map { ($0.id, $0) })

        XCTAssertEqual(byId["c1"]?.name, "Personal")
        XCTAssertEqual(byId["c1"]?.username, "me")
        XCTAssertEqual(byId["c2"]?.name, "Org Item")
        XCTAssertEqual(byId["c2"]?.username, "us")
        XCTAssertEqual(byId["c2"]?.collectionIds, ["col1"])
        XCTAssertEqual(byId["c2"]?.isOrgItem, true)
        // Unknown org: no key resolved → opaque, not mis-decrypted.
        XCTAssertEqual(byId["c3"]?.name, "(unable to decrypt)")
    }

    func testWithoutKeyringOrgItemsAreOpaque() throws {
        let userKey = try SymmetricCryptoKey.generate()
        let orgKey = try SymmetricCryptoKey.generate()
        let sync = try syncJSON(userKey: userKey, orgKey: orgKey)

        let items = VaultItem.items(from: sync, userKey: userKey)
        let byId = Dictionary(uniqueKeysWithValues: items.map { ($0.id, $0) })
        XCTAssertEqual(byId["c1"]?.name, "Personal")
        XCTAssertEqual(byId["c2"]?.name, "(unable to decrypt)")
    }

    func testCollectionsDecryptUnderOrgKey() throws {
        let userKey = try SymmetricCryptoKey.generate()
        let orgKey = try SymmetricCryptoKey.generate()
        let sync = try syncJSON(userKey: userKey, orgKey: orgKey)
        let keyring = OrgKeyring(keys: ["org1": orgKey])

        let collections = VaultCollection.collections(from: sync, keyring: keyring, userKey: userKey)
        XCTAssertEqual(collections.map(\.name), ["Shared Things"])
        XCTAssertEqual(collections.first?.readOnly, true)
    }

    /// Round 23 D.5/E.1: a confirmed org (status 2) in the profile must
    /// populate `session.organizations`, and — with its key held and a
    /// writable collection — `writableOrganizations`. These drive the item
    /// detail's Organization row, the editor's Ownership default, and the
    /// Move-to-Organization action. The other org tests inject the keyring
    /// directly and never exercise `VaultOrganization.list`, so this gap went
    /// untested.
    private func syncWithConfirmedOrg(
        userKey: SymmetricCryptoKey, orgKey: SymmetricCryptoKey, readOnly: Bool
    ) throws -> SyncResponse {
        func enc(_ v: String, _ k: SymmetricCryptoKey) throws -> String {
            try k.encrypt(Data(v.utf8)).serialized
        }
        let json = """
        {"profile":{"id":"p1","email":"a@b.c","name":null,"key":null,"privateKey":null,
          "organizations":[{"id":"org1","name":"Acme Org","key":"orgkey","enabled":true,"status":2}]},
         "folders":[],
         "collections":[
           {"id":"col1","organizationId":"org1","name":"\(try enc("Team", orgKey))","readOnly":\(readOnly)}
         ],
         "ciphers":[
           {"id":"c2","type":1,"name":"\(try enc("Org Item", orgKey))","organizationId":"org1",
            "collectionIds":["col1"],"login":{"username":"\(try enc("us", orgKey))"}}
         ]}
        """
        return try JSONDecoder().decode(SyncResponse.self, from: Data(json.utf8))
    }

    func testConfirmedOrgPopulatesOrganizationsAndWritable() throws {
        let userKey = try SymmetricCryptoKey.generate()
        let orgKey = try SymmetricCryptoKey.generate()
        let sync = try syncWithConfirmedOrg(userKey: userKey, orgKey: orgKey, readOnly: false)

        // The list the item-detail Organization row reads.
        let orgs = VaultOrganization.list(from: sync.profile)
        XCTAssertEqual(orgs.map(\.id), ["org1"], "a confirmed (status 2) org must be listed")
        XCTAssertEqual(orgs.first?.name, "Acme Org")

        let keyring = OrgKeyring(keys: ["org1": orgKey])
        let session = VaultSession(
            client: nil, accessToken: nil, profileId: "p1", userKey: userKey,
            email: "a@b.c", items: VaultItem.items(from: sync, userKey: userKey, keyring: keyring),
            folders: [], orgKeyring: keyring,
            collections: VaultCollection.collections(from: sync, keyring: keyring, userKey: userKey),
            organizations: orgs
        )
        // Drives the editor Ownership default and Move-to-Organization.
        XCTAssertEqual(session.writableOrganizations.map(\.organization.id), ["org1"],
                       "org key held + a writable collection ⇒ writable")
        XCTAssertEqual(session.writableOrganizations.first?.collections.map(\.name), ["Team"])
    }

    func testReadOnlyCollectionMakesOrgNonWritableButStillListed() throws {
        let userKey = try SymmetricCryptoKey.generate()
        let orgKey = try SymmetricCryptoKey.generate()
        let sync = try syncWithConfirmedOrg(userKey: userKey, orgKey: orgKey, readOnly: true)
        let keyring = OrgKeyring(keys: ["org1": orgKey])
        let session = VaultSession(
            client: nil, accessToken: nil, profileId: "p1", userKey: userKey,
            email: "a@b.c", items: [], folders: [], orgKeyring: keyring,
            collections: VaultCollection.collections(from: sync, keyring: keyring, userKey: userKey),
            organizations: VaultOrganization.list(from: sync.profile)
        )
        // The Organization row still shows (org is listed)…
        XCTAssertEqual(session.organizations.map(\.id), ["org1"])
        // …but write affordances are correctly withheld.
        XCTAssertTrue(session.writableOrganizations.isEmpty)
    }

    func testSessionResolvesItemContentKeys() throws {
        let userKey = try SymmetricCryptoKey.generate()
        let orgKey = try SymmetricCryptoKey.generate()
        let sync = try syncJSON(userKey: userKey, orgKey: orgKey)
        let keyring = OrgKeyring(keys: ["org1": orgKey])
        let items = VaultItem.items(from: sync, userKey: userKey, keyring: keyring)
        let session = VaultSession(
            client: nil, accessToken: nil, profileId: "p1", userKey: userKey,
            email: "a@b.c", items: items, folders: [], orgKeyring: keyring, collections: []
        )
        let byId = Dictionary(uniqueKeysWithValues: items.map { ($0.id, $0) })

        XCTAssertEqual(session.contentKey(for: try XCTUnwrap(byId["c1"])), userKey)
        XCTAssertEqual(session.contentKey(for: try XCTUnwrap(byId["c2"])), orgKey)
        XCTAssertNil(session.contentKey(for: try XCTUnwrap(byId["c3"])))
    }
}
