import AuthenticationServices
import CryptoKit
import Foundation

/// Independent reference authenticator for the PUBLIC generated vector only.
/// Reconstructs that known key; it never reads or persists imported credentials.
enum ReferencePasskey {
    enum Failure: Error { case unsupportedRequest }

    static func matches(rpID: String, allowed: [Data]) -> Bool {
        rpID == "localhost" && (allowed.isEmpty || allowed.contains(GeneratedFixture.credentialID))
    }

    static func assertion(rpID: String, allowed: [Data], clientDataHash: Data) throws -> ASPasskeyAssertionCredential {
        guard matches(rpID: rpID, allowed: allowed), clientDataHash.count == 32 else {
            throw Failure.unsupportedRequest
        }
        // UP + UV + backup eligibility/state; software credentials use zero
        // counters. This reference implementation shares no product signer code.
        let auth = Data(SHA256.hash(data: Data("localhost".utf8))) + Data([0x1d, 0, 0, 0, 0])
        let signature = try GeneratedFixture.key().signature(for: auth + clientDataHash)
        return ASPasskeyAssertionCredential(userHandle: GeneratedFixture.userHandle,
            relyingParty: "localhost", signature: signature.derRepresentation,
            clientDataHash: clientDataHash, authenticatorData: auth,
            credentialID: GeneratedFixture.credentialID)
    }
}
