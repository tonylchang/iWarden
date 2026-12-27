import Foundation
import WardenCrypto

/// Unlock derivation is independent of the prelogin authentication derivation.
/// The salt is literal UTF-8, not an email to normalize or base64 to decode.
public struct MasterPasswordUnlockData: Decodable, Equatable, Sendable {
    public let parameters: PreloginResponse
    public let wrappedUserKey: String

    public init(from decoder: Decoder) throws {
        let values = try decoder.container(keyedBy: PasswordWireKey.self)
        let salt = try values.required(String.self, "salt")
        guard !salt.isEmpty else { throw WardenAPIError.invalidServerResponse("empty unlock salt") }
        let kdf = try values.required(UnlockKdf.self, "kdf")
        let configuration = try KdfConfiguration.validated(kdf: kdf.type, iterations: kdf.iterations,
            memoryMiB: kdf.memory, parallelism: kdf.parallelism)
        parameters = PreloginResponse(configuration: configuration, salt: salt)
        let encrypted = try values.optional(String.self, "masterKeyEncryptedUserKey")
        let wrapped = try values.optional(String.self, "masterKeyWrappedUserKey")
        guard let key = wrapped ?? encrypted, !key.isEmpty,
              encrypted == nil || wrapped == nil || encrypted == wrapped else {
            throw WardenAPIError.invalidServerResponse("missing or conflicting wrapped user key")
        }
        _ = try EncString(parsing: key)
        wrappedUserKey = key
    }

    public func matches(parameters expected: PreloginResponse, wrappedUserKey: String, email: String) throws -> Bool {
        let actualKdf = try parameters.kdfConfiguration()
        let expectedKdf = try expected.kdfConfiguration()
        return self.wrappedUserKey == wrappedUserKey
            && parameters.derivationSalt(email: email) == expected.derivationSalt(email: email)
            && actualKdf == expectedKdf
    }
}

private struct UnlockKdf: Decodable {
    let type: Int
    let iterations: UInt32
    let memory: UInt32?
    let parallelism: UInt32?
    init(from decoder: Decoder) throws {
        let values = try decoder.container(keyedBy: PasswordWireKey.self)
        type = try values.required(Int.self, "kdfType")
        iterations = try values.required(UInt32.self, "iterations")
        memory = try values.optional(UInt32.self, "memory")
        parallelism = try values.optional(UInt32.self, "parallelism")
    }
}

struct UserDecryptionData: Decodable {
    let hasMasterPassword: Bool?
    let masterPasswordUnlock: MasterPasswordUnlockData?
    init(from decoder: Decoder) throws {
        let values = try decoder.container(keyedBy: PasswordWireKey.self)
        hasMasterPassword = try values.optional(Bool.self, "hasMasterPassword")
        guard hasMasterPassword != false else { throw WardenAPIError.unsupportedAccountUnlock }
        masterPasswordUnlock = try values.optional(MasterPasswordUnlockData.self, "masterPasswordUnlock")
    }
}

private struct PasswordWireKey: CodingKey {
    let stringValue: String
    var intValue: Int? { nil }
    init(_ value: String) { stringValue = value }
    init?(stringValue: String) { self.init(stringValue) }
    init?(intValue: Int) { return nil }
}

extension KeyedDecodingContainer {
    func decodeAliasedIfPresent<T: Decodable>(_ type: T.Type, primary: Key, alias: Key) throws -> T? {
        guard !(contains(primary) && contains(alias)) else {
            throw WardenAPIError.invalidServerResponse("ambiguous password unlock fields")
        }
        return try decodeIfPresent(type, forKey: contains(primary) ? primary : alias)
    }
}

private extension KeyedDecodingContainer where Key == PasswordWireKey {
    func optional<T: Decodable>(_ type: T.Type, _ name: String) throws -> T? {
        let upper = name.prefix(1).uppercased() + name.dropFirst()
        return try decodeAliasedIfPresent(type, primary: .init(name), alias: .init(upper))
    }
    func required<T: Decodable>(_ type: T.Type, _ name: String) throws -> T {
        guard let value = try optional(type, name) else {
            throw WardenAPIError.invalidServerResponse("incomplete password unlock data")
        }
        return value
    }
}
