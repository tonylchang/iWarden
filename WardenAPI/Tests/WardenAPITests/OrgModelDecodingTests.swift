import Foundation
import XCTest
@testable import WardenAPI

final class OrgModelDecodingTests: XCTestCase {
    func testProfileDecodesOrganizations() throws {
        let json = """
        {"id":"p1","email":"a@b.c","name":"a","key":"2.k|k|k","privateKey":"2.p|p|p",
         "organizations":[
           {"id":"org1","name":"Family","key":"4.abc=","enabled":true,"status":2,"type":0}
         ]}
        """
        let profile = try JSONDecoder().decode(Profile.self, from: Data(json.utf8))
        let org = try XCTUnwrap(profile.organizations?.first)
        XCTAssertEqual(org.id, "org1")
        XCTAssertEqual(org.name, "Family")
        XCTAssertEqual(org.key, "4.abc=")
        XCTAssertEqual(org.status, 2)
    }

    func testSyncDecodesCollectionsAndCipherCollectionIds() throws {
        let json = """
        {"profile":{"id":"p1","email":"a@b.c","name":null,"key":null,"privateKey":null},
         "folders":[],
         "collections":[
           {"id":"col1","organizationId":"org1","name":"2.c|c|c","readOnly":false,"hidePasswords":false}
         ],
         "ciphers":[
           {"id":"c1","type":1,"name":"2.n|n|n","organizationId":"org1","collectionIds":["col1"]}
         ]}
        """
        let sync = try JSONDecoder().decode(SyncResponse.self, from: Data(json.utf8))
        let collection = try XCTUnwrap(sync.collections?.first)
        XCTAssertEqual(collection.organizationId, "org1")
        XCTAssertEqual(collection.name, "2.c|c|c")
        XCTAssertEqual(sync.ciphers.first?.collectionIds, ["col1"])
    }

    func testProfileWithoutOrganizationsDecodesNil() throws {
        let profile = try JSONDecoder().decode(
            Profile.self,
            from: Data(#"{"id":"p1","email":"a@b.c","name":null,"key":null,"privateKey":null}"#.utf8)
        )
        XCTAssertNil(profile.organizations)
    }
}
