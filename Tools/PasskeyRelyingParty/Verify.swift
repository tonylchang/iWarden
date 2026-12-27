import CryptoKit
import Foundation

// Developer-only localhost RP verifier, supporting ES256/none attestation.
// CBOR.swift is compiled into this tool; no application or OS store is accessed.
struct VerificationRequest: Codable {
    var kind: String
    var challenge: String
    var origin: String
    var rpID: String
    var id: String
    var clientDataJSON: String
    var attestationObject: String?
    var authenticatorData: String?
    var signature: String?
    var publicKey: String?
    var userHandle: String?
    var expectedUserHandle: String?
    var previousCount: UInt32?
}
struct VerifiedCredential: Codable { var id: String; var publicKey: String; var signCount: UInt32 }
enum Rejected: Error { case invalid }
func require(_ condition: Bool) throws { if !condition { throw Rejected.invalid } }
func decode(_ text: String?) throws -> Data {
    guard let text, text.utf8.count <= 100_000 else { throw Rejected.invalid }
    let base64 = text.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
    guard let data = Data(base64Encoded: base64 + String(repeating: "=", count: (4 - base64.count % 4) % 4))
    else { throw Rejected.invalid }
    return data
}
func encode(_ data: Data) -> String {
    data.base64EncodedString().replacingOccurrences(of: "+", with: "-")
        .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
}

func verify(_ request: VerificationRequest) throws -> VerifiedCredential {
    let identifier = try decode(request.id), clientData = try decode(request.clientDataJSON)
    try require((1...1023).contains(identifier.count) && clientData.count <= 16_384)
    guard let origin = URL(string: request.origin), origin.scheme == "http", origin.host == "localhost",
          request.rpID == "localhost",
          let client = try JSONSerialization.jsonObject(with: clientData) as? [String: Any]
    else { throw Rejected.invalid }
    try require(client["type"] as? String == (request.kind == "register" ? "webauthn.create" : "webauthn.get"))
    try require(client["origin"] as? String == request.origin)
    if let crossed = client["crossOrigin"] { try require((crossed as? Bool) == false) }
    try require(try decode(client["challenge"] as? String) == decode(request.challenge))
    let challenge = try decode(request.challenge)
    try require((16...64).contains(challenge.count))
    let auth: Data
    var registration: CBORValue?
    if request.kind == "register" {
        let object = try decode(request.attestationObject)
        try require(object.count <= 65_536)
        registration = try CBORDecoder.decode(object)
        guard case .byteString(let bytes) = registration?[textKey: "authData"],
              registration?[textKey: "fmt"] == .textString("none"),
              registration?[textKey: "attStmt"] == .map([]) else { throw Rejected.invalid }
        auth = bytes
    } else {
        try require(request.kind == "assert")
        auth = try decode(request.authenticatorData)
    }
    try require(auth.count >= 37 && auth.prefix(32) == Data(SHA256.hash(data: Data(request.rpID.utf8))))
    let flags = auth[32]
    try require(flags & 0x05 == 0x05 && flags & 0x80 == 0) // UP/UV; no unsupported extensions.
    try require(flags & 0x10 == 0 || flags & 0x08 != 0) // Backup state requires eligibility.
    let count = auth[33...36].reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
    if registration != nil {
        try require(flags & 0x40 != 0 && auth.count >= 55)
        let length = (Int(auth[53]) << 8) | Int(auth[54])
        try require(length > 0 && auth.count > 55 + length)
        try require(Data(auth[55..<(55 + length)]) == identifier)
        let cose = try CBORDecoder.decode(Data(auth.dropFirst(55 + length)))
        guard cose[intKey: 1] == .int(2), cose[intKey: 3] == .int(-7), cose[intKey: -1] == .int(1),
              case .byteString(let x) = cose[intKey: -2], case .byteString(let y) = cose[intKey: -3],
              x.count == 32, y.count == 32 else { throw Rejected.invalid }
        let publicKey = try P256.Signing.PublicKey(x963Representation: Data([4]) + x + y)
        return VerifiedCredential(id: encode(identifier), publicKey: encode(publicKey.x963Representation), signCount: count)
    }
    try require(auth.count == 37 && flags & 0x40 == 0)
    if let user = request.userHandle, !user.isEmpty {
        try require(try decode(user) == decode(request.expectedUserHandle))
    }
    if let previous = request.previousCount, previous != 0 || count != 0 { try require(count > previous) }
    let key = try P256.Signing.PublicKey(x963Representation: decode(request.publicKey))
    let signature = try P256.Signing.ECDSASignature(derRepresentation: decode(request.signature))
    try require(key.isValidSignature(signature, for: auth + Data(SHA256.hash(data: clientData))))
    return VerifiedCredential(id: encode(identifier), publicKey: encode(key.x963Representation), signCount: count)
}

func selfCheck() throws {
    let key = try P256.Signing.PrivateKey(rawRepresentation: Data(repeating: 1, count: 32))
    let id = Data("iwarden-native-fixture-key-v1".utf8), challenge = Data(repeating: 7, count: 32)
    let rpHash = Data(SHA256.hash(data: Data("localhost".utf8)))
    let client = try JSONSerialization.data(withJSONObject: ["type": "webauthn.get", "challenge": encode(challenge),
                                                           "origin": "http://localhost:8000", "crossOrigin": false])
    let auth = rpHash + Data([5, 0, 0, 0, 0])
    let signature = try key.signature(for: auth + Data(SHA256.hash(data: client)))
    var request = VerificationRequest(kind: "assert", challenge: encode(challenge), origin: "http://localhost:8000",
        rpID: "localhost", id: encode(id), clientDataJSON: encode(client), authenticatorData: encode(auth),
        signature: encode(signature.derRepresentation), publicKey: encode(key.publicKey.x963Representation))
    _ = try verify(request)
    for bad in ["challenge", "origin", "signature", "verification", "rpHash", "counter"] {
        var changed = request
        if bad == "challenge" { changed.challenge = encode(Data(repeating: 8, count: 32)) }
        if bad == "origin" { changed.origin = "http://localhost:8001" }
        if bad == "signature" { changed.signature = encode(Data(repeating: 0, count: 70)) }
        if bad == "counter" { changed.previousCount = 1 }
        if bad == "verification" || bad == "rpHash" {
            var changedAuth = auth
            if bad == "verification" { changedAuth[32] = 1 } else { changedAuth[0] ^= 1 }
            changed.authenticatorData = encode(changedAuth)
            changed.signature = encode(try key.signature(for: changedAuth + Data(SHA256.hash(data: client))).derRepresentation)
        }
        do { _ = try verify(changed); fatalError("invalid assertion accepted") } catch {}
    }
    let raw = key.publicKey.rawRepresentation
    let cose = CBOREncoder.encode(.map([.init(.int(1), .int(2)), .init(.int(3), .int(-7)),
        .init(.int(-1), .int(1)), .init(.int(-2), .byteString(raw.prefix(32))), .init(.int(-3), .byteString(raw.suffix(32)))]))
    let attested = rpHash + Data([0x45, 0, 0, 0, 0]) + Data(repeating: 0, count: 16) + Data([0, UInt8(id.count)]) + id + cose
    let registration = CBOREncoder.encode(.map([.init(.textString("fmt"), .textString("none")),
        .init(.textString("attStmt"), .map([])), .init(.textString("authData"), .byteString(attested))]))
    request.kind = "register"
    request.clientDataJSON = encode(try JSONSerialization.data(withJSONObject: ["type": "webauthn.create",
        "challenge": encode(challenge), "origin": "http://localhost:8000"]))
    request.attestationObject = encode(registration)
    let registered = try verify(request)
    try require(registered.publicKey == encode(key.publicKey.x963Representation))
    print("Native registration/assertion verifier and six negative controls passed")
}

@main struct Verifier {
    static func main() {
        do {
            if CommandLine.arguments.dropFirst().first == "--self-check" { try selfCheck(); return }
            if CommandLine.arguments.dropFirst().first == "--fixture-public-key" {
                let key = try P256.Signing.PrivateKey(rawRepresentation: Data(repeating: 1, count: 32))
                print(encode(key.publicKey.x963Representation)); return
            }
            let input = FileHandle.standardInput.readDataToEndOfFile()
            try require(input.count <= 131_072)
            let verified = try verify(JSONDecoder().decode(VerificationRequest.self, from: input))
            FileHandle.standardOutput.write(try JSONEncoder().encode(verified))
        } catch {
            FileHandle.standardError.write(Data("WebAuthn verification rejected\n".utf8))
            exit(1)
        }
    }
}
