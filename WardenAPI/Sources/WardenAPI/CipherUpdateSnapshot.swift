import Foundation

/// A freshly fetched cipher plus its full encrypted JSON. Narrow updates keep
/// extension fields a newer server/client added, rather than dropping them via
/// a lossy decode/re-encode through an older model.
public struct CipherUpdateSnapshot: Sendable {
    public let cipher: Cipher
    let data: Data
}
