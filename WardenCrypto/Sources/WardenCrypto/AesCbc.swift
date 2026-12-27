import CommonCrypto
import Foundation

/// One-shot AES-256-CBC with PKCS#7 padding via CommonCrypto.
///
/// CryptoKit does not expose CBC mode, so this wraps Apple's CommonCrypto
/// primitive. Callers must verify the MAC *before* decrypting
/// (encrypt-then-MAC), which is what `SymmetricCryptoKey` does; a padding
/// failure after a valid MAC therefore indicates corruption, not an oracle.
///
/// The key parameter is generic over `ContiguousBytes` so `SecureBytes`-held
/// keys reach CCCrypt directly, without an intermediate (unscrubbed) `Data`
/// copy.
enum AesCbc {
    static func encrypt(key: some ContiguousBytes, iv: Data, plaintext: Data) throws -> Data {
        try crypt(CCOperation(kCCEncrypt), key: key, iv: iv, input: plaintext, failure: .encryptionFailed)
    }

    static func decrypt(key: some ContiguousBytes, iv: Data, ciphertext: Data) throws -> Data {
        // CCCrypt accepts misaligned ciphertext and returns empty output
        // instead of failing; reject it explicitly.
        guard !ciphertext.isEmpty, ciphertext.count.isMultiple(of: kCCBlockSizeAES128) else {
            throw CryptoError.decryptionFailed
        }
        return try crypt(CCOperation(kCCDecrypt), key: key, iv: iv, input: ciphertext, failure: .decryptionFailed)
    }

    private static func crypt(
        _ operation: CCOperation,
        key: some ContiguousBytes,
        iv: Data,
        input: Data,
        failure: CryptoError
    ) throws -> Data {
        guard iv.count == kCCBlockSizeAES128 else { throw failure }

        var output = Data(count: input.count + kCCBlockSizeAES128)
        var outputLength = 0
        let status: Int32 = try output.withUnsafeMutableBytes { outputBytes in
            try key.withUnsafeBytes { keyBytes in
                guard keyBytes.count == kCCKeySizeAES256 else {
                    throw CryptoError.invalidKeyLength(actual: keyBytes.count)
                }
                return iv.withUnsafeBytes { ivBytes in
                    input.withUnsafeBytes { inputBytes in
                        CCCrypt(
                            operation,
                            CCAlgorithm(kCCAlgorithmAES),
                            CCOptions(kCCOptionPKCS7Padding),
                            keyBytes.baseAddress, keyBytes.count,
                            ivBytes.baseAddress,
                            inputBytes.baseAddress, input.count,
                            outputBytes.baseAddress, outputBytes.count,
                            &outputLength
                        )
                    }
                }
            }
        }
        guard status == kCCSuccess else { throw failure }
        return Data(output.prefix(outputLength))
    }
}
