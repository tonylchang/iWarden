import CommonCrypto
import Foundation

/// PBKDF2-HMAC-SHA-256 via CommonCrypto.
///
/// The password parameter is generic over `ContiguousBytes` so
/// `SecureBytes`-held key material reaches CCKeyDerivationPBKDF directly,
/// without an intermediate (unscrubbed) `Data` copy.
enum Pbkdf2 {
    static func deriveKey(password: some ContiguousBytes, salt: Data, iterations: UInt32, outputByteCount: Int) throws -> Data {
        guard iterations >= 1 else {
            throw CryptoError.invalidKdfParameters(reason: "PBKDF2 iterations must be >= 1")
        }
        var output = Data(count: outputByteCount)
        let status = output.withUnsafeMutableBytes { outputBytes in
            password.withUnsafeBytes { passwordBytes in
                salt.withUnsafeBytes { saltBytes in
                    CCKeyDerivationPBKDF(
                        CCPBKDFAlgorithm(kCCPBKDF2),
                        passwordBytes.bindMemory(to: CChar.self).baseAddress, passwordBytes.count,
                        saltBytes.bindMemory(to: UInt8.self).baseAddress, salt.count,
                        CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256),
                        iterations,
                        outputBytes.bindMemory(to: UInt8.self).baseAddress, outputByteCount
                    )
                }
            }
        }
        guard status == kCCSuccess else { throw CryptoError.keyDerivationFailed }
        return output
    }
}
