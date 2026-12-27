# Durable recovery for an interrupted account-key rotation

Status: **shipped.** iWarden saves an encrypted snapshot and both key wrappings
before it sends a rotation, and keeps the original as a receipt once the new key
is verified and the cache is replaced. Both steps have automated tests, plus a
check in the Mac app with generated data. The sections below are the original
plan and its follow-up notes.

## Required user experience

Before sending rotation, persist enough encrypted recovery state to survive
process death. Once transmission might have begun, display an account-specific
“Check key rotation” state. Preserve the old cached vault and necessary key
wrappings; do not silently delete them, resume old-key writes, repeat the old
payload, or report that a network error means nothing changed. Other cached
accounts remain usable. The app and extensions must agree on this state.

Offer a fresh online account check and an encrypted recovery-copy export.
Wrong password, network failure, cancellation or a changed account must retain
the recovery state. A fresh matching-account snapshot under the candidate key
can establish that this rotation committed. A snapshot showing the old key
alone cannot establish that an outstanding server operation will never commit;
do not clear uncertainty merely after a timeout or a successful old-key login.
Define that unresolved case explicitly before offering destructive recovery.

## First implementation unit: durable intent and enforcement

1. Introduce a separate versioned rotation-attempt entity in a new store schema,
   with a real V14 migration control. Keep frozen historical schemas intact.
   Bind attempt UUID, profile, normalized server endpoints and unlock/auth
   parameters to the original account. Retain the original and candidate
   protected user-key wrappings and an encrypted recovery snapshot/payload
   digest. Store no plaintext user key, master password, bearer/refresh token
   or master-password authentication hash. The rotation payload contains
   authentication hashes: **never persist that raw JSON unencrypted**.
2. Under exclusive security access then delivery access, revalidate ownership,
   require no accepted personal changes and build/validate the complete payload.
   Durably save the attempt BEFORE calling the mutation API. If persistence
   fails, send nothing. Record any recovery snapshot as authenticated ciphertext
   under a recoverable account key, with explicit size/file-protection limits.
3. Preserve that durable attempt through transport failure, task cancellation,
   form dismissal, lock/switch, late success and process death. A proven success
   may update its outcome, but cannot silently remove the original account's
   fence if cleanup was interrupted. No catch branch may interpret “request
   canceled” as “server did not commit.”
4. Enforce the persisted fence from fresh contexts at personal queue acceptance,
   delivery, refresh ownership and cached password/PIN/biometric unlock. Audit
   the main app and both extensions' existing unlocked sessions, fill/assertion,
   registration, imports, other online-only mutations, sync/cache replacement,
   quick-unlock enrollment and account removal. Existing in-memory session
   revocation cannot invalidate another process. Decide whether a persisted
   account epoch is needed; do not claim whole-client quarantine until each
   entry point is covered. Fail closed on unreadable/unwritable state.
5. Keep lock ordering explicit: security before delivery; any custody/token
   operations must not acquire these in reverse order. The existing shared
   security mode must still permit later edits during ordinary personal saves.
   Do not unlink lock files to “recover” a crashed process.

## Second unit: authoritative reconciliation and native recovery controls

Fresh authentication must match the original profile and both endpoints and
verify current unlock settings, key wrapping and snapshot ownership. Distinguish
the expected candidate key, the old key and an unexpected third key. A third
key or unsupported account mode requires retained recovery and explicit help;
it must not be accepted merely because a token was obtained.

An authoritative candidate-key snapshot must be fully validated before replacing
the old cache. Fence resolution and canonical cache replacement need one durable
store transaction. `SessionService.completeOnlineLogin` currently treats cache
saving as best effort; that is insufficient for recovery. A failed transaction
or custody cleanup must retain the journal and original encrypted recovery
material. Do not release a write-capable session before durable reconciliation.
Audit per-item keys, attachments, Sends, recovery/sharing envelopes and unknown
encrypted fields independently; the current recursive builder is not proof of
complete rotation fidelity.

November 27. Reconciliation verifies the original personal inventory against
the raw authenticated response and checks known fields and content keys before
touching canonical cache or custody. A mixed or incomplete snapshot remains
locked. An intact old-key snapshot also remains locked. It cannot rule out an
in-flight server request. The proof permits additional records and does not
establish equality of every surviving record or validate unknown future fields.

November 28. A generated storage fault interrupted a valid rotation after
the folder write and before the cipher and account-key writes. The actual
HTTPS snapshots from Vaultwarden 1.37.5 and 1.36.0 had the candidate-key
folder and old-key login. The verifier rejected the snapshot with either
key. Hosted tests separately retain the journal, original cache, and
quick-unlock custody after mixed snapshots.

December 25. A clear refusal no longer strands the account. When the server
answers a rotation with a 4xx status other than 408, the app reads a new
snapshot before releasing its exclusive access. It removes the attempt only if
that snapshot has the original protected user key and private key, and
`validateRecoverySnapshot` passes with the original key. The refusal alone is
not proof, because of the partial writes described above. A lost reply, 408,
5xx, or failed check keeps the attempt. An old-key snapshot seen later, during
recovery sign-in, still cannot clear it.

The recovery screen now offers Sign Out, which removes the attempt, the cached
vault and the account's credentials after a warning to save a recovery copy.
Other sign-outs still refuse. Checked in the app against Vaultwarden 1.38.0: an
account with a trusted device was refused with HTTP 400, stayed unlocked, and
could save, sync and unlock again.

Scope recovery UI to the affected account. Keep old-key cached use restricted
while unresolved and clearly explain network requirements. Preserve typed
passwords only for the active operation, revoke stale requests and clear input
on disappearance. Do not change the user's PIN/biometric settings or enroll new
credentials without the required human step. Do not make irreversible account
removal the default way out of a recovery warning.

## Validation before calling this complete

- Controlled app tests: before-send persistence failure; no-send cancellation;
  commit/lost reply; held reply plus lock/switch/same-account re-unlock; late
  success; wrong password/account/server; unexpected key; malformed journal;
  failed reconciliation/cache/custody writes. Preserve unrelated accounts.
- Separate native processes: terminate at each journal/send/commit/cleanup
  boundary; reopen the real persistent store and prove the fence survives.
  Exercise competing signed app/extension access separately from a file-backed
  Keychain substitute. No acceptance of old-key writes while fenced.
- Generated backend: one deliberately lost successful rotation acknowledgment,
  independent fresh authentication proving the candidate key, no blind retry,
  preserved RSA pair and exact item/folder IDs. Test an uncommitted/ambiguous
  response separately; a mocked HTTP error cannot prove a backend rollback.
- Real normal signed Mac recovery screens and keyboard/accessibility behavior,
  both supported HTTPS server versions, migration regression, hosted suite,
  iOS build and signed Release audit. Device/cloud/distribution claims require
  their own actual acceptance; unavailable hardware/accounts stay explicit.

Use only expendable generated scratch fixtures for mutation checks. Never
restore a rotated scratch fork as the canonical native-acceptance backup or
launch the normal Acceptance app against it. The scratch fixture must be
identified before the test authenticates or transmits a rotation request.
