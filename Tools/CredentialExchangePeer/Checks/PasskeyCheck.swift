import AuthenticationServices
import CryptoKit
import Foundation

@main @MainActor
struct PasskeyCheck {
    static func main() throws {
        let hash = Data(SHA256.hash(data: Data("public fixture challenge".utf8)))
        let credential = try ReferencePasskey.assertion(rpID: "localhost",
            allowed: [GeneratedFixture.credentialID], clientDataHash: hash)
        precondition(credential.credentialID == GeneratedFixture.credentialID)
        precondition(credential.userHandle == GeneratedFixture.userHandle && credential.clientDataHash == hash)
        precondition(credential.authenticatorData == Data(SHA256.hash(data: Data("localhost".utf8))) + Data([0x1d, 0, 0, 0, 0]))
        let signature = try P256.Signing.ECDSASignature(derRepresentation: credential.signature)
        let publicKey = try GeneratedFixture.key().publicKey
        precondition(publicKey.isValidSignature(signature,
            for: credential.authenticatorData + hash))
        precondition(!publicKey.isValidSignature(signature,
            for: credential.authenticatorData + Data(repeating: 0, count: 32)))
        for (rpID, allowed, clientHash) in [
            ("other.localhost", [Data](), hash),
            ("localhost", [Data("different credential".utf8)], hash),
            ("localhost", [Data](), Data()),
        ] {
            do {
                _ = try ReferencePasskey.assertion(rpID: rpID, allowed: allowed, clientDataHash: clientHash)
                fatalError("Unsupported reference request produced an assertion")
            } catch ReferencePasskey.Failure.unsupportedRequest {}
        }
        print("Reference assertion/key binding and wrong-RP, wrong-ID, wrong-hash controls passed. Browser/user verification is separate.")
    }
}
