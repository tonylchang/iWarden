import CryptoKit
import Foundation

/// Encodes public keys as COSE_Key (RFC 8152 / RFC 9052) CBOR maps, the form
/// embedded in WebAuthn attested credential data.
///
/// P-256 (ES256) emits:
///     { 1: 2, 3: -7, -1: 1, -2: <x (32B)>, -3: <y (32B)> }
///      kty  EC2  alg ES256 crv P-256   x           y
///
/// Ed25519 (EdDSA) emits (RFC 9053 §2.2):
///     { 1: 1, 3: -8, -1: 6, -2: <x (32B)> }
///      kty  OKP  alg EdDSA crv Ed25519  x
public enum COSEKey {
    // COSE label / value constants (RFC 9052 §7, RFC 9053 §2).
    private static let labelKty = 1
    private static let labelAlg = 3
    private static let labelCrv = -1
    private static let labelX = -2
    private static let labelY = -3
    private static let ktyEC2 = 2
    private static let ktyOKP = 1
    private static let algES256 = -7
    private static let algEdDSA = -8
    private static let crvP256 = 1
    private static let crvEd25519 = 6

    /// Encodes the raw affine coordinates `x` and `y` (32 bytes each) as a
    /// COSE ES256 public key. Throws if either coordinate is the wrong length.
    public static func es256(x: Data, y: Data) throws -> Data {
        guard x.count == 32 else { throw PasskeyError.invalidCoordinateLength(actual: x.count) }
        guard y.count == 32 else { throw PasskeyError.invalidCoordinateLength(actual: y.count) }
        let map = CBORValue.map([
            .init(.int(labelKty), .int(ktyEC2)),
            .init(.int(labelAlg), .int(algES256)),
            .init(.int(labelCrv), .int(crvP256)),
            .init(.int(labelX), .byteString(x)),
            .init(.int(labelY), .byteString(y)),
        ])
        return CBOREncoder.encode(map)
    }

    /// Encodes a CryptoKit P-256 public key. The 64-byte `rawRepresentation`
    /// is the uncompressed point `x ‖ y`.
    public static func es256(publicKey: P256.Signing.PublicKey) throws -> Data {
        let raw = publicKey.rawRepresentation
        guard raw.count == 64 else { throw PasskeyError.invalidCoordinateLength(actual: raw.count) }
        return try es256(x: raw.prefix(32), y: raw.suffix(32))
    }

    /// Encodes a 32-byte Ed25519 public key as a COSE EdDSA key (RFC 9053
    /// §2.2). OKP keys carry only the `x` coordinate — there is no `y`.
    public static func edDSA(x: Data) throws -> Data {
        guard x.count == 32 else { throw PasskeyError.invalidCoordinateLength(actual: x.count) }
        let map = CBORValue.map([
            .init(.int(labelKty), .int(ktyOKP)),
            .init(.int(labelAlg), .int(algEdDSA)),
            .init(.int(labelCrv), .int(crvEd25519)),
            .init(.int(labelX), .byteString(x)),
        ])
        return CBOREncoder.encode(map)
    }

    /// Encodes a CryptoKit Ed25519 public key.
    public static func edDSA(publicKey: Curve25519.Signing.PublicKey) throws -> Data {
        try edDSA(x: publicKey.rawRepresentation)
    }
}
