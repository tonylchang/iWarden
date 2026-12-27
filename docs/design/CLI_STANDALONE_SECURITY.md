# iWarden CLI — Standalone (headless) backend: design & threat model

Status: **deferred by decision (2026-08-02) — designed, not planned.** The
app-mediated CLI covers on-your-Mac use, so this headless backend isn't being
built now; it's captured here to pick up quickly if a concrete CI / SSH /
no-GUI-app need ever appears. The `VaultBackend` seam (`--backend app|direct`) is
already in place, so adding it later is a drop-in, not a rewrite — the
`--backend direct` stub throws until then. The five open decisions below get
settled at that point. The app-mediated backend that ships today is covered by
`docs/design/CLI.md`; nothing here changes it.

## Why a second backend

The app-mediated CLI only works while iWarden is running and unlocked, so it
can't serve **CI pipelines, SSH sessions, or headless machines** — the exact
places a scripting CLI is most wanted. The standalone backend authenticates to
the server itself and holds its own session, so `iwarden` works with no app
present. This is the model Bitwarden's `bw` uses.

The cost is the whole reason this needs a review: a **vault-decrypting capability
lives outside the app** — in the user's environment or keychain, usable **without
Touch ID and without the app**. That is a materially larger surface than
app-mediated, and it is opt-in and clearly labelled.

## The model (`bw`-parity)

```
iwarden login      # prelogin (KDF params) → authenticate → store tokens +
                   #   the encrypted vault cache (ciphertexts only)
iwarden unlock     # prompt master password (no-echo TTY) → derive master key →
                   #   unwrap the user key → emit a SESSION KEY:
                   #     export IWARDEN_SESSION="…"
iwarden status     # reports: logged in? unlocked (session valid)?
iwarden lock       # forget the session key
iwarden logout     # clear tokens + cache + session
# then the existing read commands, routed through DirectBackend:
IWARDEN_SESSION=… iwarden password "GitHub" --backend direct
```

Reads (`list`/`get`/`password`/`totp`) keep the same `VaultBackend` interface and
output — `DirectBackend` decrypts from the local cache using the session key
instead of asking the app. No command or output code changes; that is the point
of the seam.

## What is stored, and where

| Item | Persisted? | Protection | Rationale |
| --- | --- | --- | --- |
| Access / refresh tokens | yes | **login Keychain** (proposed) | needed to sync headless; grant only *encrypted* API data on their own |
| Encrypted vault cache | yes | file, `0600`; ciphertext only | same class as the app's offline cache — useless without the key |
| Wrapped user key (`key`) | yes (in cache) | ciphertext (needs master pw) | unwrapping needs the master password every `unlock` |
| **Unwrapped user key** | **never** | in-memory only, per command | the actual decryption key |
| **Session key** | **no** (default) | env var (`IWARDEN_SESSION`); optional Keychain-behind-biometric | the `unlock`-derived key; the core exposure |
| Master password | never | no-echo TTY read, transient | derives the master key, then dropped |

The **session key** is the crux: whoever holds it can decrypt the vault from the
cache, with no app and no biometric, until it's cleared or expires.

## Threat model

- **Session-key theft.** An env var is readable by the user's other processes,
  can leak into CI logs, and survives in shell history if echoed. *Mitigations:*
  env-var-only by default (never written to disk); a configurable **session TTL**
  after which `DirectBackend` rejects it and forces re-`unlock`; `iwarden lock`;
  an optional **Keychain-behind-biometric** store (Touch ID to release the
  session key, `bw`'s biometric-unlock model) for interactive Macs.
- **Persisted-token theft.** Tokens grant *encrypted* sync data and token
  refresh; combined with a stolen session key they yield the full vault.
  *Mitigation:* store in the **login Keychain**, not a plaintext file; `logout`
  clears them.
- **Cache at rest.** Ciphertext only, `0600`, same posture as the app's hardened
  offline cache; a stolen cache is inert without the session key.
- **KDF-downgrade.** The CLI MUST apply the same prelogin **KDF-downgrade pin**
  the app uses (a malicious server can't force weak KDF params). Reuse
  `WardenAPI`'s prelogin path verbatim.
- **No per-use biometric.** Headless means no Touch ID per read — assurance
  reduces to "possession of the session key." This is inherent to the CI use
  case and must be stated plainly in the docs and the `unlock` output.
- **Master-password handling.** Read via a no-echo TTY prompt (never a flag, to
  keep it out of `ps`/history); Argon2id/PBKDF2 per the account KDF via
  `WardenCrypto`; dropped after deriving the key.

## Open decisions (need your sign-off before code)

1. **Token storage:** login Keychain (recommended) vs. a `0600` file (more
   `bw`-like, more portable, less safe).
2. **Session-key storage:** env-var-only default (recommended) — plus an
   *optional* Keychain-behind-biometric mode for interactive Macs?
3. **Session TTL:** default timeout (e.g. 15 min? 1 h? never?) after which reads
   force a re-`unlock`.
4. **Biometric on `unlock`:** offer Touch ID to *gate* deriving the session on a
   capable Mac, or keep `unlock` pure master-password (required for pure CI)?
5. **Secret reads in direct mode are NOT Touch-ID-gated** (no app). Confirm that
   trade is acceptable and that we document it prominently.

## Non-goals / unchanged

- The **app-mediated backend is untouched** and remains the default; secret reads
  there stay Touch-ID-gated.
- **Auto-type (`iwarden type`)** stays app-mediated only for now (it wants the
  live app + Touch ID); a headless auto-type is out of scope here.
- No new server capability is required — this is a client using existing
  Bitwarden/Vaultwarden auth + sync.

## Implementation sketch (once approved)

Reuse the security-critical code: `WardenAPI` (prelogin/login/sync, KDF pin),
`WardenCrypto` (KDF, user-key unwrap, EncString decrypt, TOTP). New in the CLI:
a small session orchestrator (login → keys → sync → cache), an encrypted local
store, and the `login`/`unlock`/`lock`/`logout` commands + `DirectBackend`
conforming to the existing `VaultBackend`. Estimated the largest of the CLI
phases; lands behind `--backend direct` with its own tests.
