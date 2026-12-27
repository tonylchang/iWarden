# Security Review: Emergency Access

Status: **APPROVED for release** (2026-07-19), with the hardening fixes in this
review's PR applied. This is the review `FEATURES.md` required before wider
release of the confirm/verification UX; it covers the whole feature.

Reviewed implementation: `EmergencyAccessView.swift` (invite / confirm /
approve / takeover), `EmergencyRecoveryView.swift` (grantee View),
`WardenAPI/EmergencyAccess.swift` + client endpoints,
`WardenCrypto/{RsaPrivateKey,Fingerprint,MasterKey}`. Live-verified flows:
Rounds 11, 13, 14 (fingerprint parity confirmed against the web vault).

## Threat model

1. **Malicious or compromised server** — tries to obtain the grantor's user
   key, or to grant access to an attacker instead of the chosen grantee.
2. **Malicious grantee** — tries to gain access early (before the wait) or
   beyond the granted type (View → writes / takeover).
3. **Local attacker on the grantee's device** — tries to recover a grantor's
   vault from caches after a View session.
4. **User error** — confirming without verifying; misunderstanding Takeover.

## The confirm gate (the single most important control)

The only step that shares key material is **Confirm**: the grantor's user key
is RSA-OAEP-SHA1-encrypted to the grantee's public key (a type-4 `EncString`)
and uploaded. The public key comes **from the server**, so a malicious server
could substitute its own key — the defense is the **fingerprint phrase**:

- `Fingerprint.phrase(userId: granteeId, publicKeySPKI:)` — a hash of the
  claimed identity *and* the key bytes. A substituted key produces a phrase
  that cannot match the one the grantee reads from their own device (second
  pre-image infeasible), so the out-of-band comparison fails. Parity with
  Bitwarden's phrase was verified live (Round 11 E.2/E.3), so grantees can
  read theirs from any official client.
- The UI makes verification blocking and explicit: the phrase is shown
  prominently (selectable; VoiceOver reads it word-by-word), the footer
  instructs an out-of-band check through a trusted channel, and **Confirm &
  Grant Access is disabled** until the "I verified this phrase" toggle is on.
- **Residual risk (accepted):** the toggle is self-attested — a user can lie
  to themselves. This is inherent to any fingerprint ceremony (Bitwarden,
  Signal, SSH all share it); the UI cannot verify the human conversation. The
  gate is UI-level only, but the app offers no other path to `POST /confirm`.

## What the server ever holds

- The wrapped user key (RSA ciphertext to the grantee) from Confirm on; the
  unwrapped user key **never** leaves the client. Verified against the code:
  the only key material sent is `RsaPublicKey.encrypt(...)` output (confirm)
  and `MasterKey.encryptUserKey(...)` output (takeover) — both ciphertext.
- **The wait period is server-enforced, not cryptographic.** After Confirm, a
  compromised server could hand the wrapped key to the (already-confirmed)
  grantee before `waitTimeDays` elapses, or approve early. This is inherited
  from Bitwarden's design and is why the invite footer spells out what each
  type ultimately allows: the trust decision happens at Confirm, and the wait
  is a courtesy window, not a guarantee against the *server*. Documented here
  deliberately — no code change can remove it without redesigning the
  protocol.

## Grantee View (someone else's vault on this device)

- The grantor's key and decrypted items live **only in SwiftUI `@State`**
  (memory) for the lifetime of the view; they are **never** written to
  `VaultStore`, never enter `session.items`, and therefore can never reach
  AutoFill suggestions, the credential-identity store, widgets, search, the
  security report, or export. Dismissing the view (or locking, which tears
  down the UI) drops them.
- The view is **read-only by construction**: no editor, no write endpoints are
  reachable from it. Copy uses `Clipboard.copyExpiring` (60-second clear),
  same as the main vault.
- Grantor items' master-password-reprompt flags are not re-prompted here — by
  design: reprompt is a *device-side* UX gate for the vault owner's own
  screen; the grantee holds full cryptographic access to the shared vault and
  their own session was already unlocked.

## Takeover

- Runs entirely client-side: fetch wrapped key → unwrap with this account's
  RSA private key → derive a new master key (grantor's email + server-reported
  KDF) → re-wrap the user key → send `newMasterPasswordHash` (a server-auth
  hash, not the password) + the wrapped key. The new password never leaves the
  device in any recoverable form.
- Gated behind an explicit destructive-styled confirmation that states the
  consequences; 8-char minimum with confirmation field.
- Transient key material (the unwrapped grantor key, the new master key) is
  scope-local and dropped on return, consistent with the app-wide handling;
  Swift value semantics make byte-exact scrubbing best-effort everywhere, and
  this path introduces no *additional* retention.

## Findings from this review (fixed in the accompanying PR)

All four fail **closed** (MAC validation rejects a wrong key, so no
cross-account decryption was possible — features broke rather than leaked):

1. `accountRsaPrivateKey()` read the **first** cached account's protected
   private key instead of the active account's — under multi-account, every
   emergency-access flow (confirm fingerprints, View unwrap, takeover) broke
   for non-first accounts. Now keyed by the session's `profileId`.
2. `accountFingerprint()` — same `.first` bug for the phrase's `userId`; now
   the active account's.
3. `rotateAccountKey` read the first account's KDF (wrong-KDF derivation made
   the correct master password verify as wrong). Now the active account's.
4. `pinnedKdf(forEmail:)` only matched the first account, silently dropping
   the KDF-downgrade pin for other accounts. Now searches all cached accounts.
5. (Hygiene) terminal `signOut()` now removes **every** account's refresh
   token, not just the first's, so no orphaned tokens outlive their accounts.

**Tracked follow-up (separate change):** the AutoFill extension resolves "the
account" as the store's first row; after switching accounts in the app it can
serve the previous account's logins. Functional, not a key-confidentiality
issue (each account's cache decrypts only with its own key) — fix is sharing
`activeProfileId` with the extension via the App Group.

## Verdict

**APPROVED.** The confirm ceremony is correctly constructed (identity-bound
fingerprint, blocking verification, minimal shared material), grantee View is
memory-only and read-only, and takeover is client-side. Residual risks — the
self-attested toggle and the server-enforced wait — are inherent to the
protocol and now documented. The multi-account findings above are fixed.
