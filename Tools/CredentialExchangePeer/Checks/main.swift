import AuthenticationServices
import Foundation

// Native smoke/negative controls for the independent public fixture; no OS
// manager, provider registration, or personal credential store is involved.
var payload = try GeneratedFixture.payload()
try GeneratedFixture.verify(payload)
let roundTrip = try JSONDecoder().decode(ASExportedCredentialData.self, from: JSONEncoder().encode(payload))
try GeneratedFixture.verify(roundTrip)
payload.accounts[0].items[0].credentials.removeLast()
do {
    try GeneratedFixture.verify(payload)
    fatalError("incomplete fixture was accepted")
} catch GeneratedFixture.Failure.unexpectedData {}
payload = try GeneratedFixture.payload()
if case var .passkey(passkey) = payload.accounts[0].items[0].credentials[1] {
    passkey.relyingPartyIdentifier = "wrong.example.test"
    payload.accounts[0].items[0].credentials[1] = .passkey(passkey)
}
do {
    try GeneratedFixture.verify(payload)
    fatalError("wrong relying party was accepted")
} catch GeneratedFixture.Failure.unexpectedData {}
print("Public fixture native encode/decode/signature checks and negative controls passed")
