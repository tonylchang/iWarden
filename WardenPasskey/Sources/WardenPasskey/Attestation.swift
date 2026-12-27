import Foundation

/// Builds WebAuthn attestation objects (§6.5).
///
/// Only the "none" format is implemented — universally accepted, requires no
/// signing key, and matches Bitwarden's authenticator. Packed/self attestation
/// can follow if a relying party ever demands it.
public enum Attestation {
    /// Encodes a "none"-format attestation object as CBOR:
    ///
    ///     { "fmt": "none", "attStmt": {}, "authData": <authenticatorData> }
    public static func noneAttestationObject(authenticatorData: Data) -> Data {
        let map = CBORValue.map([
            .init(.textString("fmt"), .textString("none")),
            .init(.textString("attStmt"), .map([])),
            .init(.textString("authData"), .byteString(authenticatorData)),
        ])
        return CBOREncoder.encode(map)
    }
}
