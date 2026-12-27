import CryptoKit
import Foundation

/// Bitwarden's account fingerprint phrase: five EFF-wordlist words derived
/// from the account's public key and user id. Two clients that decrypted the
/// same account keys produce the same phrase, so users can compare them out of
/// band to confirm identity (and that a client isn't talking to an imposter).
///
/// Algorithm (matches Bitwarden's crypto service):
///   prk  = SHA-256(publicKeySPKI)
///   okm  = HKDF-Expand(prk, info = userId UTF-8, L = 32)      // SHA-256
///   n    = big-endian integer of okm
///   for i in 0..<5:  word = wordlist[n mod 7776];  n /= 7776
public enum Fingerprint {
    /// The five-word phrase for `userId` (the account/user GUID) and the
    /// account's SPKI-DER public key. Empty only if the wordlist resource is
    /// missing (it ships in the bundle).
    public static func phrase(userId: String, publicKeySPKI: Data) -> [String] {
        let prk = Data(SHA256.hash(data: publicKeySPKI))
        let okm = HKDF<SHA256>.expand(
            pseudoRandomKey: prk, info: Data(userId.utf8), outputByteCount: 32
        )
        let material = okm.withUnsafeBytes { Data($0) }
        return hashPhrase(material, wordCount: 5)
    }

    /// Maps a big-endian byte string to `wordCount` words by repeated
    /// division by the wordlist size (least-significant word first, matching
    /// Bitwarden's bigint `mod`/`divide` loop).
    static func hashPhrase(_ hash: Data, wordCount: Int) -> [String] {
        guard let words = try? Wordlist.effLarge(), !words.isEmpty else { return [] }
        var digits = Array(hash)
        var phrase: [String] = []
        for _ in 0..<wordCount {
            let (quotient, remainder) = divmod(digits, by: words.count)
            digits = quotient
            phrase.append(words[remainder])
        }
        return phrase
    }

    /// Long division of a big-endian base-256 integer by `divisor`, returning
    /// the base-256 quotient and the integer remainder. Each quotient digit is
    /// `< 256` because `acc < divisor * 256`, so the `UInt8` cast never traps.
    private static func divmod(_ bytes: [UInt8], by divisor: Int) -> ([UInt8], Int) {
        var quotient: [UInt8] = []
        quotient.reserveCapacity(bytes.count)
        var remainder = 0
        for byte in bytes {
            let acc = remainder << 8 | Int(byte)
            quotient.append(UInt8(acc / divisor))
            remainder = acc % divisor
        }
        return (quotient, remainder)
    }
}
