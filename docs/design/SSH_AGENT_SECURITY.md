# SSH Key Type + ssh-agent — Security Review

Status: **review conducted 2026-07-21; accepted 2026-07-21; Phase 1 implemented
and verified on real hardware 2026-07-21.** Owner decisions locked at
acceptance: **(§7) in-process agent** for Phase 1 (standalone helper deferred);
**(§3) strict per-use Touch ID** on every signature, no approval caching in v1;
**(scope) Phase 1 = Ed25519 + ECDSA P-256**, RSA/P-384 deferred. Shipped as the
`WardenCrypto` SSH primitives (`SshKey`, `SshWire`, `SshAgentProtocol`,
`SshAgentFraming`), the macOS `WardenVault.SshAgentServer`, the app-side
`VaultSshKeySource` + `SshAgentController`, and the SSH-key item type (cipher
type 5, cached via schema V8). The Round 21 human pass confirmed list/sign,
Touch ID confirm-on-use (approve and decline), lock coupling, and refuse-mutate.
`FEATURES.md`
lists "SSH key item type + ssh-agent" **[sec-gate]** with the hint *"Agent needs
confirm-on-use and restricted socket permissions."* This document is that review.
It evaluates the feature against the posture in `CONTEXT.md` (confidentiality
over implementation speed; no added attack surface without clear benefit) and
`STACK.md` (Apple-native only, zero third-party runtime dependencies), and — as
with `WIDGETS_SECURITY.md` — it is willing to return REJECT or a narrowed scope
if the surface can't be made safe.

This is the highest-surface feature adopted from the community batch: it opens a
**local IPC endpoint** that other processes on the machine talk to. It deserves
the most conservative design of any feature shipped so far.

## The one property everything rests on

An ssh-agent does **not** hand private keys to its clients. The agent holds the
key; a client (`ssh`, `git`) sends a *challenge* and the agent returns a
*signature*. The private key never crosses the socket. This is the whole reason
ssh-agent exists, and it is the load-bearing security property here:

> **The private key never leaves the agent process. Clients receive signatures,
> never key material.**

The `FEATURES.md` shorthand "served to the terminal" is imprecise and must not
drive the implementation — nothing serves the *key* anywhere. Any design that
would expose private bytes over the socket is out of bounds by definition.

## Scope

**macOS only.** `SSH_AUTH_SOCK` and a Unix-domain agent socket that arbitrary
local processes connect to is a desktop concept; iOS has no third-party `ssh`
client to consume it. The SSH-key *item type* (store, view public key,
fingerprint, copy) can exist read-only on iOS for parity, but the **agent** ships
on macOS alone.

**Key algorithms, in order of adoption:**

| Algorithm | Backing API | Phase |
| --- | --- | --- |
| Ed25519 | `CryptoKit.Curve25519.Signing` | 1 (default) |
| ECDSA P-256 | `CryptoKit.P256.Signing` | 1 |
| ECDSA P-384 | `CryptoKit.P384.Signing` | 2 |
| RSA (rsa-sha2-256/512) | `Security.SecKey` | 3, only if demand warrants |

Ed25519 and ECDSA are native to CryptoKit and satisfy the Apple-native rule with
no new primitive. RSA needs `SecKey` (still Apple-native) and larger blobs; it is
deferred so Phase 1 ships the modern default without dragging RSA in first.

## Bitwarden compatibility

Bitwarden defines an SSH-key cipher (`type` 5) carrying an `sshKey` object with
`privateKey`, `publicKey`, and `keyFingerprint`, each an EncString under the
user/org key like every other field. iWarden stores and reads that shape so keys
round-trip with other clients — the private key sits in the vault encrypted
exactly like a password, no new at-rest data class, no new storage protection to
reason about. JSON import/export preserves private/public key material and
fingerprints across plaintext, account-encrypted, and password-protected modes.
CSV omits SSH keys and requires an explicit omission acknowledgement.
See `IMPORT_EXPORT.md` and `COMPATIBILITY.md` for verified scope.

## The chosen design

### 1. Keys live in the vault, decrypted only to sign

An SSH key is an ordinary encrypted cipher. The private key is decrypted **only**
transiently, in memory, at the moment of a signature, and released immediately
after. It is never cached decrypted, never written to disk, never added to the
system ssh-agent, never placed on the pasteboard. This is the same discipline as
password reveal and attachment preview.

### 2. The socket, and who can reach it

The agent listens on a Unix-domain socket inside the app's **App Group
container** (a stable, sandbox-legal path). The user points their shell at it:
`export SSH_AUTH_SOCK=<app-group>/agent.sock`. Socket file mode is **0600**,
owned by the user; the containing directory is user-only. This is the
"restricted socket permissions" the sec-gate names.

Honest limitation: filesystem permissions gate by **user, not by process.** Any
process running as the same user can `connect()` to the socket — exactly like
the stock `ssh-agent`, `gpg-agent`, and every other agent. Unix sockets carry no
usable app-level identity of the peer (`SO_PEERCRED`/`LOCAL_PEERPID` gives a pid,
which is spoofable-by-reuse and not an authorization primitive). **We therefore
do not rely on socket ACLs to decide whether a signature is legitimate.** That
decision is made by the human, per request — see (3).

### 3. Confirm-on-use is the actual access control

Every `SIGN_REQUEST` blocks on an explicit user approval — a
`LocalAuthentication` prompt (Touch ID, falling back to the login password)
naming the **key** and, where derivable, the **client** asking. No signature is
produced without a fresh, per-signature human approval. Consequences:

- A malicious local process can *connect* and *ask*, but cannot obtain a
  signature — it cannot satisfy the biometric prompt. The connect is worthless
  without the human.
- There is **no** "approve for N minutes" or "don't ask again" in the initial
  design. Per-use confirmation is the whole defense; caching approvals would
  hand it back. (A future, explicitly-owner-approved "session approval" could be
  considered, but not in v1.)
- Approval UI must name what is being signed clearly enough that a user can
  refuse an out-of-context request ("iWarden wants to sign with key *deploy-ed25519*").

### 4. The agent refuses when the vault is locked

The agent answers `REQUEST_IDENTITIES` with keys **only** while the vault is
unlocked; locked, it returns an empty identity list and refuses all signs. Keys
are decryptable only under the unlocked session, so a locked vault is a hard
stop, consistent with every other secret in the app. Auto-lock/timeout tears the
agent's key access down with the session.

As of November 2026, suspended authentication also carries both the vault
session's revocable authorization and a material-generation authorization.
Lock, disable, account replacement, or key replacement invalidates pending
requests synchronously before the source actor processes its queued update.
Approving an old prompt cannot sign, even after the same key is reloaded.
An unchanged background-sync key set keeps its existing authorization.
Deterministic delayed-authentication tests cover these interleavings; this
hardening pass did not repeat the earlier physical Touch ID/SSH handshake.

### 5. A minimal protocol subset — refuse everything else

We implement exactly two client operations and hard-refuse the rest:

| Message | Handled? |
| --- | --- |
| `SSH_AGENTC_REQUEST_IDENTITIES` | yes — list public keys of unlocked vault SSH items |
| `SSH_AGENTC_SIGN_REQUEST` | yes — confirm-on-use, then sign in memory |
| `ADD_IDENTITY` / `ADD_ID_CONSTRAINED` | **refused** — keys come from the vault, never added over the wire |
| `REMOVE_IDENTITY` / `REMOVE_ALL` | **refused** — the socket cannot mutate the vault |
| `LOCK` / `UNLOCK` | **refused** — locking is the app's job, not a socket command |
| extensions | **refused** by default |

The socket is therefore **read + sign only**; it can never modify vault state.
This shrinks the parseable attack surface to two message types and makes the
agent incapable of being a vault-mutation vector.

### 6. Hardening the parser

The agent parses attacker-controlled bytes off a local socket, so the framing
parser is treated as hostile input: hard length caps on every field and on total
message size, no allocation driven by an unvalidated length prefix, bounded
concurrent connections, per-connection timeouts, and reject-and-close on any
malformed frame. Unit-tested with truncated, oversized, and garbage frames. The
signature primitives themselves are CryptoKit/`SecKey` — no hand-rolled crypto.

### 7. Where the agent runs

The agent must answer while the user is in a terminal, i.e. when the main app may
not be foreground. Two options, to be settled in the design PR:

- **(a) In-process**, hosted by the running app (simplest; agent is up only while
  the app runs). Ship this first.
- **(b) A separate login-item helper** (Secretive's `SecretAgent` model) so the
  socket survives the main app being closed. More moving parts, its own
  entitlements and lock-state IPC. Deferred unless users need agent-without-app.

Either way the helper/host holds **no** decrypted keys at rest; it reaches into
the unlocked session for each sign and prompts.

## Threat analysis

- **Local malware requests a signature.** Connects to the socket, sends
  `SIGN_REQUEST`. Mitigated by confirm-on-use: no signature without the live
  biometric prompt. The user sees an unexpected prompt naming a key they aren't
  actively using and denies. *Residual:* a user who reflexively approves prompts
  can be socially engineered — inherent to any confirm-on-use agent; mitigated by
  a clear prompt that names the key.
- **Key exfiltration over the socket.** Impossible by construction — no message
  returns private bytes; the private key never crosses the boundary (§"one
  property").
- **Signature as an oracle.** An approved sign is scoped to the exact challenge
  bytes presented; we sign what SSH asks (a transcript hash), add no chosen-data
  signing path, and gate each behind approval. No blind-signing extension.
- **Vault-mutation via the socket.** Impossible — add/remove/lock are refused;
  the socket is read+sign only (§5).
- **Malformed-frame RCE/DoS.** Bounded, validated parser; CryptoKit for crypto;
  reject-and-close (§6).
- **Locked-vault access.** Empty identities, all signs refused (§4).
- **Snapshot/backgrounding.** Approval UI is app UI, covered by the existing
  `PrivacyScreen`; no key material is rendered.
- **Socket squatting / stale socket.** On start, if the path exists, verify
  ownership+mode and that no live agent is bound before replacing; refuse to
  serve on a path we don't own.

## Required invariants (checklist for the implementation PRs)

1. Private key bytes never cross the socket — no message type returns them.
2. Private keys are decrypted only transiently in memory, per signature, and
   released; never cached decrypted, never on disk, never on the pasteboard,
   never added to the system agent.
3. Every `SIGN_REQUEST` blocks on a fresh `LocalAuthentication` approval that
   names the key; no approval caching in v1.
4. Locked vault ⇒ empty identity list and all signs refused.
5. `ADD`/`REMOVE`/`LOCK`/extensions are refused; the socket cannot mutate the
   vault.
6. Socket is 0600, user-owned, in the App Group container; startup verifies
   ownership/mode and refuses a path it doesn't own.
7. The framing parser enforces hard size/length caps, allocates nothing on an
   unvalidated length, times out and closes on malformed input; covered by
   hostile-input unit tests.
8. All signing goes through CryptoKit/`SecKey`; no hand-rolled crypto; verified
   against reference vectors and by a real `ssh`/`git` handshake on the VM.
9. macOS-only agent; the iOS item type is view/store only.
10. Any `WardenStore` change for the SSH-key type gets a versioned-schema bump +
    frozen prior-version snapshot + migration test (existing rule).

## Verdict (reviewer recommendation)

**Conditional ALLOW**, macOS-only, under the design above and gated on the ten
invariants — most importantly: keys never cross the socket, confirm-on-use on
every signature with no approval caching, refuse-all beyond list+sign, and a
hardened parser. The feature's core is *safer* than it first sounds precisely
because a correct ssh-agent exposes signatures rather than keys; the real risk is
the local IPC surface, and the mitigations above (per-use human approval as the
authorization primitive, a two-message read+sign-only protocol, a hostile-input
parser, lock coupling) reduce it to a level consistent with the app's posture.

Ship **Phase 1** (Ed25519 + ECDSA P-256, in-process agent, list+sign) behind
these invariants; defer P-384/RSA and the standalone helper to later phases with
their own review of the added surface.

**Accepted 2026-07-21** with the three decisions recorded in the status line
above, and **implemented the same day** in stages: SSH key crypto foundation
(reference-vector tested) → Bitwarden SSH-key item type (type 5) → agent protocol
core → macOS Unix-socket transport → vault-backed key source + confirm-on-use →
Settings toggle + lifecycle → offline caching (schema V8). Verified end-to-end on
real Touch ID hardware (Round 21). RSA/P-384 and a standalone login-item helper
remain deferred to later phases with their own review of the added surface.
