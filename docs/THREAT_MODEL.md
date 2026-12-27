# Threat Model: Custom Crypto and Memory Handling

This document explains two deliberate, security-relevant engineering choices:
implementing Argon2id and BLAKE2b from scratch in Swift, and the
"best-effort" scope of in-memory secret scrubbing. It records why they are
acceptable, what keeps them honest, and what would trigger revisiting them.

## Why custom Argon2id / BLAKE2b exist

The project's standing Apple-native constraint requires an entirely Apple-native app: Apple-provided APIs first,
no Bitwarden Rust SDK, no third-party crypto dependencies. Apple provides no
Argon2 or BLAKE2 primitive, and Bitwarden-compatible key derivation requires
Argon2id (which internally requires BLAKE2b). The remaining primitives —
PBKDF2, AES-CBC, HMAC, HKDF, SHA-256 — all use CommonCrypto/CryptoKit; only
Argon2id and BLAKE2b are in-repo Swift (`WardenCrypto/Sources/WardenCrypto/
Argon2.swift`, `Blake2b.swift`).

### Risks accepted

- **Correctness bugs.** A silent divergence from the reference would either
  break Bitwarden compatibility (loud) or, worse, weaken derivation (quiet).
- **Side channels.** Swift is not a constant-time language: bounds checks,
  ARC, and the optimizer can introduce timing variation the C references
  don't have.
- **No external audit.** The reference implementations have years of
  scrutiny; this Swift port has focused tests and review, not an audit.

### Mitigations in place

- **Pinned standard vectors.** RFC 9106 test vectors pin Argon2d/i/id
  (both the data-dependent and data-independent indexing paths); RFC 7693 /
  official vectors pin BLAKE2b (`Argon2Tests`, `Blake2bTests`).
- **Differential testing against the C references.** A CI job
  (`.github/workflows/crypto-reference-check.yml` →
  `scripts/check_crypto_references.sh`) compiles the upstream C reference
  implementations (phc-winner-argon2 at its release tag; BLAKE2/BLAKE2 ref)
  and cross-checks randomized parameter/input combinations against the Swift
  implementations via the `warden-crypto-vectors` executable. This catches
  parameter-space edges fixed vectors can't, and any upstream behavior
  change.
- **End-to-end compatibility fixtures.** `VaultwardenIntegrationTests` log
  in and decrypt real vaults created by an independent implementation, so a
  KDF divergence cannot silently pass.
- **Timing-sensitive comparisons are explicit.** All secret comparisons go
  through `constantTimeEquals` / CryptoKit verifiers; MAC verification
  happens before any ciphertext touch (encrypt-then-MAC).
- **Argon2's timing profile is inherently input-shaped.** Argon2id's second
  half is data-dependent *by design* (that is its GPU resistance); the
  local-attacker timing side channel this implies is the same one the
  reference implementation has.

### What would trigger wrapping the vetted C reference instead

Vendoring `phc-winner-argon2` as an SPM C target remains the documented
fallback (it is third-party code, so it needs an explicit exception to the
no-third-party-dependency constraint). Triggers to reconsider:

- the differential job ever finds a mismatch that isn't a trivial bug;
- KDF performance becomes a product problem (the C code is ~2× faster);
- a security review or audit recommends it;
- organization/sharing features raise the stakes of derivation bugs.

## Memory scrubbing: what "best-effort" means

Memory handling is treated as a high-risk area, and the feature commitment is
preventing secrets from lingering "where practical". The implementation
(`SecureBytes`, `Data.zeroize()`, `withKeyMaterial(_:)`) draws the line as
follows.

### Covered

- **Long-lived keys** (`MasterKey`, `SymmetricCryptoKey`, including the
  session-long vault user key) live in `SecureBytes`: a heap buffer wiped
  with `memset_s` (not elidable by the optimizer) when the last reference is
  released — e.g. on vault lock or when the AutoFill extension exits.
- **Hot crypto paths take no key copies**: AES/HMAC/HKDF/PBKDF2 consume keys
  through `ContiguousBytes` directly from the canonical buffer.
- **Owned intermediates** — KDF outputs, unwrapped key blobs, keychain
  reads, quick-unlock enrollment copies — are zeroized right after their
  contents move into `SecureBytes` (`zeroize()` while uniquely referenced,
  so the wipe happens in place, not on a CoW copy).
- **Argon2 working state** (the multi-MiB memory array, H0, input buffer)
  is scrubbed before return.

### Explicitly not covered (and why)

- **Plaintext in `String`**: decrypted usernames, passwords being displayed,
  TOTP seeds, editor drafts. Swift strings are immutable, CoW, and copied
  freely by SwiftUI/Foundation; scrubbing them would require rebuilding the
  UI layer on raw buffers for marginal benefit.
- **Copies made inside Apple APIs**: `SecItemAdd`, `AES.GCM.seal`,
  URLSession buffers, SwiftData. Not reachable from Swift. (CryptoKit's own
  `SymmetricKey` zeroizes itself.)
- **Suspended-process RAM**: while the app is backgrounded-but-unlocked, the
  session key is legitimately in memory; the auto-lock timeout (or
  "Immediately", which drops the key on backgrounding) bounds this window.
- **OS-level copies**: iOS memory compression; encrypted at rest by the
  hardware, out of scope here.

### Residual threat this addresses

Zeroing narrows the window for *freed-memory recovery*: forensic tooling or
a same-process read primitive scraping deallocated heap pages for key bytes
after lock. It does not defend against an attacker who can read process
memory *while* the vault is unlocked — nothing in-process can.

Session revocation and task cancellation reduce the lifetime of work holding
keys, but cancellation is cooperative. A suspended authenticator or an Apple
API can retain references until it returns. The revocable authorization blocks
the pending SSH/CLI operation from using those keys after lock; it does not
promise immediate erasure of every captured reference. See the SSH and CLI
security notes in `design/` for the tested boundaries.

## PIN attempt persistence

PIN unlock reserves an attempt in the Keychain before evaluating the guess.
Unreadable, malformed, or unwritable counters stop the attempt; a successful
PIN must clear its counter before releasing the unwrapped key. If disabling
the PIN fails on the final wrong guess, the exhausted persisted counter still
blocks future guesses. Failure-injection tests cover these paths.

The app and extension now serialize PIN verification, enrollment, removal,
counter reset and legacy migration through native advisory file locks in their
shared App Group. A per-account lease covers the reservation, local KDF and
result; process death releases the lease without erasing the reservation.
Missing/unusable coordination fails closed. Advisory availability/count reads
do not wait for the KDF; actual unlock rechecks state under the lease. There is
no Keychain compare-and-swap assumption or distributed lock service.

Two separate native test processes reproduced the old lost-counter race and
verify the corrected count, final-attempt exclusion and process-death recovery
using a generated file-backed Keychain substitute. Cancellation and persistence
failures are covered separately. These guarantees require cooperating upgraded
processes using the same directory; they do not prevent offline attacks on a
copied PIN wrap, malicious code with equivalent Keychain access, or an older
running binary that ignores the lease. PIN contention between the
signed app and its extension is covered by these process tests, not by a test on
physical devices.

## Account security actions and accepted personal edits

Rotation, global logout and deletion confirmations carry revocable original
account/session/request ownership. A deferred callback cannot retarget a fresh
unlock; disappearance clears input and revokes the confirmation. Cancellation
cannot roll back a mutation already received by the server.

For persistent stores, these actions acquire an exclusive native security
lease then the delivery lease, revalidate ownership and inspect actual stored
personal intents/attempts after waiting. Pending changes refuse the action.
Leases remain held through server work and local cleanup. Queue append and
personal delivery use shared security access: later edits can queue during a
normal save, but cannot be accepted during an exclusive security action.
Missing persistent coordination refuses the action. Lock files contain no
secrets and are never unlinked while waiters may hold the inode.

V15 additionally journals encrypted original recovery material before rotation
is transmitted. The journal survives process death and fences cached unlock,
personal-write acceptance/delivery, ordinary cache replacement and removal.
V16 candidate reconciliation verifies the original account/endpoints/setup,
candidate key and RSA pair, removes old quick-unlock custody, then archives the
encrypted recovery record and replaces the cache/removes the fence in one save.
Normal sign-in holds shared security access during credential/cache persistence.
Unknown/unreadable records fail closed. Old-key-only authentication cannot clear
uncertainty: an outstanding server mutation could still commit later.

This coordination is advisory: it covers upgraded iWarden processes that share
the same directory, not an older running copy. Imports, passkey registration,
online item and folder changes, Send, and Emergency Access also hold the lease.
Unknown future encrypted fields cannot be verified in advance. The behavior is
covered by automated tests, live tests against generated servers, and a recovery
and restart check in the Mac app.

## Related decisions

- No TLS certificate pinning (see CHANGELOG discussion, 2026-07): primary
  audience is self-hosted; cloud pins would brick logins on CDN cert
  rotation; official clients don't pin either.
- Vendored public-suffix snapshot with a curated fallback if the resource
  cannot load (see `PublicSuffixList.swift` and `design/PUBLIC_SUFFIX_LIST.md`).
