import Foundation

/// Public test vector generated independently with Python hashlib/HMAC and
/// OpenSSL AES-CBC. Password, salts and the 00...3f user key are test data.
public enum PasswordUnlockFixture {
    public static let password = "generated split-derivation password!"
    public static let authenticationSalt = " Auth+Salt= "
    public static let unlockSalt = " Unlock+Salt= "
    public static let wrappedUserKey = "2.QEFCQ0RFRkdISUpLTE1OTw==|lPQ54QA4cR/NMEfGQyUu8olDoqZLoFFqJwATk79V+riaQ++8PT80zqwUyYSacAA/ZeTt5IzpzoG2o3paZOfweVkTlvd9onhZeiXC/FHx8cY=|lZi/BK1gj/9wQPXFqw3dtmQUW8ErHGax8jEmjkHHPR4="
    public static let legacyWrappedUserKey = "2.QEFCQ0RFRkdISUpLTE1OTw==|znl70Vx+tgOQtTZeWn453aFkWqV7KSwUtwmbrcuSIbx1c6RHlFmB8bULDxJRVDwXFnHCCrDj6e24My5RF5G4HOSfiqwh6rDHx7eX/frtahM=|sLiVPX+wsknnUQGGQx3aZCzVQj4wmErW8JRXtTprKLQ="
    public static let authenticationHash = "QcUtbVGmiDedOR82uVITE2tQspy3/AQRZdKpFa3y1uc="
    public static var userKey: Data { Data(0..<64) }
    public static var authentication: [String: Any] {
        ["kdf": 0, "kdfIterations": 100000, "salt": authenticationSalt]
    }
    public static func unlock(pascalCase: Bool = false) -> [String: Any] {
        let kdf: [String: Any] = ["kdfType": 0, "iterations": 200000]
        let fields: [String: Any] = ["salt": unlockSalt, "kdf": kdf,
            "masterKeyEncryptedUserKey": wrappedUserKey, "masterKeyWrappedUserKey": wrappedUserKey]
        return pascalCase ? capitalized(fields) : fields
    }
    private static func capitalized(_ fields: [String: Any]) -> [String: Any] {
        Dictionary(uniqueKeysWithValues: fields.map { key, value in
            (key.prefix(1).uppercased() + key.dropFirst(),
             (value as? [String: Any]).map(capitalized) ?? value)
        })
    }
}
