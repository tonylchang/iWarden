import Foundation

/// One key the agent can offer, as seen over the wire: the SSH public-key blob
/// and a human comment (the vault item's name). No private material.
public struct SshAgentIdentity: Sendable, Equatable {
    public let publicKeyBlob: Data
    public let comment: String
    public init(publicKeyBlob: Data, comment: String) {
        self.publicKeyBlob = publicKeyBlob
        self.comment = comment
    }
}

/// Where the agent gets keys and signatures — implemented by the app over the
/// unlocked vault. Deliberately the *only* capability surface the protocol has:
/// list, and sign-with-confirmation. There is no add/remove/unlock, so the
/// protocol physically cannot mutate anything.
///
/// Both calls must reflect lock state: a locked vault returns **no** identities
/// and signs **nothing** (`sign` → nil). `sign` also returns nil when the key
/// is unknown or the user declines the per-use confirmation — the protocol maps
/// any nil to `SSH_AGENT_FAILURE`, so refusal and "locked" are indistinguishable
/// on the wire (as they should be).
public protocol SshAgentKeySource: Sendable {
    func identities() async -> [SshAgentIdentity]
    /// Sign `data` with the key named by `publicKeyBlob` after user
    /// confirmation. `flags` are the agent sign flags (rsa-sha2-*, irrelevant to
    /// Ed25519/ECDSA). Returns the SSH signature blob (`string algo || string
    /// sig`), or nil to refuse.
    func sign(publicKeyBlob: Data, data: Data, flags: UInt32) async -> Data?
}

/// The SSH agent protocol (draft-miller-ssh-agent), reduced to the two
/// operations iWarden supports. Everything else — `ADD_IDENTITY`,
/// `REMOVE_IDENTITY`, `REMOVE_ALL`, `LOCK`, `UNLOCK`, extensions — is answered
/// with `SSH_AGENT_FAILURE`, so the socket is read + sign only and can never
/// change vault state (`docs/design/SSH_AGENT_SECURITY.md` §5).
///
/// `respond` operates on a single message **body** (the `type` byte + contents,
/// i.e. one agent message with its outer length prefix already stripped) and
/// returns the response body. Length framing is the transport's job. The parse
/// is bounds-checked via `SshWire.Reader`; any malformed input yields `FAILURE`,
/// never a trap.
public enum SshAgentProtocol {
    // Request numbers we handle.
    static let requestIdentities: UInt8 = 11
    static let signRequest: UInt8 = 13
    // Response numbers.
    static let failure: UInt8 = 5
    static let identitiesAnswer: UInt8 = 12
    static let signResponse: UInt8 = 14

    private static var failureBody: Data { Data([failure]) }

    public static func respond(toBody body: Data, source: SshAgentKeySource) async -> Data {
        guard let type = body.first else { return failureBody }
        let contents = Data(body.dropFirst())

        switch type {
        case requestIdentities:
            let ids = await source.identities()
            var out = Data([identitiesAnswer])
            out += SshWire.uint32(UInt32(ids.count))
            for id in ids {
                out += SshWire.string(id.publicKeyBlob)
                out += SshWire.string(Data(id.comment.utf8))
            }
            return out

        case signRequest:
            var reader = SshWire.Reader(contents)
            guard let keyBlob = try? reader.readString(),
                  let data = try? reader.readString(),
                  let flags = try? reader.readUInt32() else {
                return failureBody
            }
            guard let signature = await source.sign(publicKeyBlob: keyBlob, data: data, flags: flags) else {
                return failureBody
            }
            return Data([signResponse]) + SshWire.string(signature)

        default:
            // ADD/REMOVE/LOCK/UNLOCK/extensions — all refused.
            return failureBody
        }
    }
}
