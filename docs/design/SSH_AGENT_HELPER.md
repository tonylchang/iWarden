# SSH Agent — Standalone Login-Item Helper (Phase 2 sub-stage) — Design & Security Note

Status: **design accepted 2026-07-21; implementation deferred.** The in-process
agent (Phase 1) already covers the common case (it serves whenever iWarden is
running, which for a menu-bar-capable app can be always), so the standalone
helper — a thin socket relay whose only gain is surviving a full app quit — is
recorded here as the agreed design and parked until there's demand for
agent-without-the-app-foreground. Build it under the eight invariants below. The
accepted ssh-agent review (`SSH_AGENT_SECURITY.md` §7) shipped Phase 1 as an
**in-process** agent and deferred the standalone helper "to later phases with
their own review of the added surface." This is that review. It evaluates the
helper against the same posture (`CONTEXT.md`: confidentiality over speed, no
new attack surface without clear benefit; `STACK.md`: Apple-native only).

## The problem the helper solves — and its hard limit

Today the agent socket lives in the **main app process**: it exists only while
iWarden is running with the toggle on. Quit iWarden and `SSH_AUTH_SOCK` breaks
(connection refused); a shell opened before the app was running never had it.

A **login-item helper** decouples the socket's lifetime from the app: it starts
at login and keeps one stable socket up for every shell, always.

**The load-bearing constraint** (why this is subtle for iWarden and trivial for
Secretive): our SSH keys are **EncStrings in the Bitwarden vault**, decryptable
only under the unlocked user key — *not* Secure-Enclave keys the helper could use
on its own. So the helper **cannot sign by itself.** It must reach into the main
app's unlocked session for every operation. Consequences:

- Helper running, app **not** running (or locked) → the helper lists **no
  identities** and **refuses** every sign. It genuinely cannot do otherwise —
  there are no decrypted keys anywhere to serve.
- The helper's only value is a **stable, always-present socket** that forwards
  to the app's unlocked session when the app *is* running and unlocked. It is a
  convenience (no "the socket died when I quit the app"), not new capability.

This bounds the design: **the helper holds no key material, ever.** It is a dumb
socket front-end that forwards to the app.

## Architecture

```
  ssh / git ──unix socket──▶  iWardenSSHAgentHelper (login item)
                                     │  XPC (code-signing-pinned)
                                     ▼
                              iWarden.app  ── VaultSshKeySource
                                            (unlocked session + Touch ID)
```

1. **Helper** (`iWardenSSHAgentHelper`, a bundled login-item executable,
   `LSUIElement`, no UI): hosts the Unix socket in the App Group container
   (reusing `SshAgentServer` + `SshAgentProtocol` + `SshAgentFraming` unchanged)
   with a key source whose `identities()`/`sign()` **forward over XPC** to the
   main app. Registered/unregistered via **`SMAppService.loginItem`**.
2. **App XPC listener**: a `NSXPCListener` (Mach service in the App Group) that
   answers `identities()` and `sign(blob:data:flags:)` by driving the existing
   `VaultSshKeySource` — i.e. Touch ID confirm-on-use, unlocked-session keys.
   When the vault is locked or no session exists, it returns empty / nil, so the
   protocol's normal "locked ⇒ nothing" behavior holds end to end.
3. **Toggle** (Settings): choose **In-app agent** (Phase 1, socket lives with the
   app) or **Background agent** (the helper). Default stays **in-app**; the
   helper is opt-in. Turning the helper on registers the login item and stops the
   in-app socket (one socket path, one owner, no conflict).

The socket, framing, protocol, and confirm-on-use are **exactly** Phase 1's,
reused verbatim. The only new code is the XPC channel and the login-item
lifecycle.

## Security analysis

- **Helper holds no secrets.** It never sees a private key, a user key, or a
  decrypted anything — only opaque list/sign requests and signature *results* it
  passes straight back to the socket. Compromising the helper yields nothing a
  local process couldn't already attempt against the socket directly.
- **XPC peer is code-signing-pinned.** The listener accepts a connection only
  from a peer satisfying iWarden's designated requirement (team `6S59K4Y6Z7`,
  the helper's identifier) via `setCodeSigningRequirement(_:)` (or an audit-token
  `SecCode` check on older OS). A rogue local process cannot impersonate the
  helper to the app, nor a fake app to the helper. This is the new trust edge and
  it is pinned on both ends.
- **Confirm-on-use is unchanged and stays in the app.** Every sign still routes
  through `VaultSshKeySource` → a fresh Touch ID prompt in the *app* process (the
  one that owns the vault). The helper cannot bypass or cache it; it only relays.
- **Locked / app-absent ⇒ nothing.** No session in the app ⇒ empty identities,
  refused signs. The helper adds no path to keys that the lock gate doesn't
  govern.
- **Read + sign only** survives: the helper speaks the same two-message protocol;
  add/remove/lock are still refused at the protocol layer.
- **Socket** is still 0600, user-owned, in the App Group container, with the
  no-hijack startup check — now owned by the helper.
- **New process = new surface**, acknowledged: a login item that is always
  running. Mitigated by (a) no secrets in it, (b) the pinned XPC edge, (c) it
  being a thin, protocol-only relay reusing audited Phase-1 code. The app's own
  attack surface is unchanged.

## Required invariants (checklist for the implementation PR)

1. The helper never holds or logs key material — private keys, the user key, or
   decrypted data. It relays list/sign only.
2. The XPC listener pins the peer to iWarden's code-signing requirement; the
   helper pins the app's. Reject unpinned peers.
3. Every sign still triggers a fresh Touch ID in the app; no caching; the helper
   cannot sign without the app.
4. Locked vault / no session ⇒ empty identities and refused signs, end to end.
5. Add/remove/lock still refused (same `SshAgentProtocol`).
6. One socket owner at a time: enabling the helper stops the in-app socket and
   vice-versa; no two processes bind the path.
7. Socket 0600, user-owned, App Group container, no-hijack startup check.
8. Login item registered/removed via `SMAppService`; removing it tears down the
   socket. macOS only.

## Verdict (reviewer recommendation)

**Conditional ALLOW**, opt-in, under the design above and the eight invariants —
most importantly: the helper holds no key material and only relays, the XPC edge
is code-signing-pinned both ways, and confirm-on-use + the lock gate stay in the
app unchanged. The helper adds a thin always-running relay, not new access to
keys; its worst-case compromise gains an attacker nothing beyond what the local
socket already exposes.

**Implementation note:** this needs Xcode-project surgery (a new bundled
login-item target, embedded in the app, its own entitlements + `SMAppService`
registration, and a Mach XPC service). That target/embed/entitlement wiring is
the main integration risk and will land as its own PR after this note is
accepted; the reusable pieces (the XPC protocol + a forwarding `SshAgentKeySource`
and the app-side listener wrapping `VaultSshKeySource`) can be built and unit
tested first.
