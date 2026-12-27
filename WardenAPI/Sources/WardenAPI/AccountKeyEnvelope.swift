import Foundation

/// V1 account-key envelopes carry the same user-key-wrapped RSA key used by
/// legacy responses. Signing keys/security state identify a different crypto
/// protocol; never silently reinterpret that account as V1.
struct AccountKeyEnvelope: Decodable {
    let wrappedPrivateKey: String

    private enum CodingKeys: String, CodingKey {
        case publicKeyEncryptionKeyPair, signatureKeyPair, securityState
    }
    private struct EncryptionKeyPair: Decodable {
        let publicKey: String
        let wrappedPrivateKey: String
    }

    init(from decoder: Decoder) throws {
        let values = try decoder.container(keyedBy: CodingKeys.self)
        for key in [CodingKeys.signatureKeyPair, .securityState] {
            if values.contains(key), try !values.decodeNil(forKey: key) {
                throw WardenAPIError.unsupportedAccountEncryption
            }
        }
        let pair = try values.decode(EncryptionKeyPair.self, forKey: .publicKeyEncryptionKeyPair)
        guard !pair.publicKey.isEmpty, !pair.wrappedPrivateKey.isEmpty else {
            throw WardenAPIError.invalidServerResponse("incomplete account encryption keys")
        }
        wrappedPrivateKey = pair.wrappedPrivateKey
    }
}

extension KeyedDecodingContainer {
    /// The identity API uses PascalCase while profiles use camelCase. Reject
    /// ambiguous duplicates; a malformed modern envelope never falls back.
    func accountKeys(_ primary: Key, alias: Key) throws -> AccountKeyEnvelope? {
        guard !(contains(primary) && contains(alias)) else {
            throw WardenAPIError.invalidServerResponse("duplicate account encryption keys")
        }
        return try decodeIfPresent(AccountKeyEnvelope.self, forKey: contains(primary) ? primary : alias)
    }
}
