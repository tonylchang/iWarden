import Foundation
import WardenAPI
import WardenCrypto

/// Builds a self-contained, in-memory demo vault: a fresh runtime key and a
/// handful of seeded items covering every type the app supports. Nothing here
/// touches the network, the App Group, or the on-disk cache — the resulting
/// `VaultSession` has no client, no token, and no `profileId`, so it can only
/// be browsed (`AppModel` gates every write on `session.isDemo`).
///
/// This exists so App Review (and anyone evaluating the app) can see the full
/// feature set without a server or an account. iWarden is a client for a
/// self-hosted Bitwarden-compatible server; a request that never reaches such
/// a server was the recurring Guideline 2.1 rejection, and a demo mode is the
/// alternative Apple names for exactly that case.
enum DemoVault {
    static let email = "demo@iwarden.app"

    /// Constructs the demo session. Throws only if the CSPRNG key generation
    /// or field encryption fails, which does not happen in practice.
    static func makeSession() throws -> VaultSession {
        let key = try SymmetricCryptoKey.generate()

        // Encrypt a plaintext field under the demo key, in the same type-2
        // EncString form the app stores for real items, so reveal/copy/TOTP
        // all run their normal decrypt paths.
        func enc(_ plaintext: String) -> String? {
            guard let serialized = try? key.encrypt(Data(plaintext.utf8)).serialized else { return nil }
            return serialized
        }

        let now = ISO8601DateFormatter().string(from: Date(timeIntervalSince1970: 1_770_000_000))
        let workFolder = "demo-folder-work"
        let personalFolder = "demo-folder-personal"

        var items: [VaultItem] = [
            item(
                id: "demo-login-fixture", type: .login,
                name: "iWarden Demo Login", username: "demo-user",
                uri: "https://demo.iwarden.app", encryptedPassword: enc("s7dR2!wq-Nv48Lm"),
                favorite: true, folderId: workFolder, firstURIMatch: nil
            ),
            item(
                id: "demo-login-totp", type: .login,
                name: "Demo Login with 2FA", username: "totp-demo",
                uri: "https://accounts.demo.app", encryptedPassword: enc("Qp9#tL2vX!m4Rk8s"),
                folderId: workFolder, encryptedTotp: enc("JBSWY3DPEHPK3PXP")
            ),
            item(
                id: "demo-login-tagged", type: .login,
                name: "Streaming Service", username: "demo@iwarden.app",
                uri: "https://watch.demo.app", encryptedPassword: enc("f3!Kd9wZ-qP1nT6y"),
                folderId: personalFolder, tags: ["personal"]
            ),
            item(
                id: "demo-card", type: .card,
                name: "Demo Rewards Card", folderId: personalFolder,
                card: Cipher.Card(
                    cardholderName: enc("Demo User"), brand: enc("Visa"),
                    number: enc("4242424242424242"), expMonth: enc("11"),
                    expYear: enc("2030"), code: enc("123")
                )
            ),
            item(
                id: "demo-identity", type: .identity,
                name: "Demo Identity", folderId: personalFolder,
                identity: demoIdentity(enc)
            ),
            item(
                id: "demo-note", type: .secureNote,
                name: "Recovery Notes",
                notes: "Back up your master password somewhere safe. iWarden never stores it, so a lost master password cannot be recovered.",
                folderId: personalFolder
            ),
            item(
                id: "demo-sshkey", type: .sshKey,
                name: "Demo SSH Key",
                sshKey: Cipher.SshKey(
                    privateKey: enc("-----BEGIN OPENSSH PRIVATE KEY-----\nDEMO KEY, NOT A REAL SECRET\n-----END OPENSSH PRIVATE KEY-----"),
                    publicKey: enc("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAADEMODEMODEMO demo@iwarden.app"),
                    keyFingerprint: enc("SHA256:DemoFingerprintValueForTheSampleVault0000000")
                )
            ),
            item(
                id: "demo-passkey", type: .login,
                name: "Passkey Demo", username: "demo@iwarden.app",
                uri: "https://webauthn.demo.app",
                fido2Credentials: [demoPasskey(enc, createdAt: now)]
            ),
        ]
        // Stamp creation/revision dates so "recently added" sorting behaves.
        items = items.map {
            var copy = $0
            copy.creationDate = now
            return copy
        }

        let folders = [
            VaultFolder(id: personalFolder, name: "Personal"),
            VaultFolder(id: workFolder, name: "Work"),
        ]

        return VaultSession(
            client: nil,
            accessToken: nil,
            profileId: nil,
            userKey: key,
            email: email,
            items: items,
            folders: folders,
            isDemo: true
        )
    }

    // MARK: - Item construction

    /// The vault item memberwise initializer takes many fields; this wrapper
    /// supplies empty defaults so each demo item lists only what it uses.
    private static func item(
        id: String,
        type: CipherType,
        name: String,
        username: String? = nil,
        uri: String? = nil,
        notes: String? = nil,
        encryptedPassword: String? = nil,
        favorite: Bool = false,
        folderId: String? = nil,
        revisionDate: String? = nil,
        encryptedTotp: String? = nil,
        firstURIMatch: Int? = nil,
        card: Cipher.Card? = nil,
        identity: Cipher.Identity? = nil,
        sshKey: Cipher.SshKey? = nil,
        fido2Credentials: [Fido2Credential]? = nil,
        tags: [String] = []
    ) -> VaultItem {
        var vaultItem = VaultItem(
            id: id,
            type: type,
            name: name,
            username: username,
            uri: uri,
            notes: notes,
            encryptedPassword: encryptedPassword,
            favorite: favorite,
            folderId: folderId,
            revisionDate: revisionDate,
            encryptedTotp: encryptedTotp,
            firstURIMatch: firstURIMatch,
            extraEncryptedURIs: [],
            passwordHistory: nil,
            customFields: nil,
            reprompt: nil,
            organizationId: nil,
            card: card,
            identity: identity,
            fido2Credentials: fido2Credentials,
            attachments: nil,
            collectionIds: nil,
            tags: tags
        )
        vaultItem.sshKey = sshKey
        return vaultItem
    }

    private static func demoIdentity(_ enc: (String) -> String?) -> Cipher.Identity {
        var identity = Cipher.Identity()
        identity.title = enc("Ms")
        identity.firstName = enc("Demo")
        identity.lastName = enc("User")
        identity.email = enc("demo@iwarden.app")
        identity.phone = enc("+1 555 0100")
        identity.address1 = enc("1 Demo Street")
        identity.city = enc("San Francisco")
        identity.state = enc("CA")
        identity.postalCode = enc("94105")
        identity.country = enc("United States")
        return identity
    }

    private static func demoPasskey(_ enc: (String) -> String?, createdAt: String) -> Fido2Credential {
        Fido2Credential(
            credentialId: enc(base64URL(16)),
            keyType: enc("public-key"),
            keyAlgorithm: enc("ECDSA"),
            keyCurve: enc("P-256"),
            keyValue: enc("demo-key-not-usable-for-signing"),
            rpId: enc("webauthn.demo.app"),
            userHandle: enc(base64URL(16)),
            userName: enc("demo@iwarden.app"),
            userDisplayName: enc("Demo User"),
            counter: enc("0"),
            rpName: enc("WebAuthn Demo"),
            discoverable: enc("true"),
            creationDate: createdAt
        )
    }

    /// A deterministic-length base64url token for the passkey ids. The demo
    /// passkey is never asserted, so the bytes only need to be well-formed.
    private static func base64URL(_ count: Int) -> String {
        var rng = SystemRandomNumberGenerator()
        let bytes = Data((0..<count).map { _ in UInt8.random(in: .min ... .max, using: &rng) })
        return bytes.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }
}
