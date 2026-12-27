# Security Review: Offline Editing

Status: **APPROVED for implementation** (2026-07-19). This is the gating
security note required by the spec's `[sec-gate]` marker; the implementation
must match it, and deviations reopen the review.

## What is stored, exactly

A queued write is the **already-encrypted** `CipherWriteRequest` the online
path would have POSTed: every content field (name, username, password, notes,
URIs, custom fields, TOTP) is an EncString — AES-256-CBC + HMAC under the
user key — before it is queued. The queue stores that ciphertext JSON plus
non-secret routing metadata (operation, cipher id, revision date, timestamps).

**No plaintext ever touches disk.** The plaintext draft exists only in the
editor's memory (unchanged from today: `pendingItemDrafts` is in-memory and
cleared on lock); encryption happens at save time on the same code path as
online writes (`VaultService.makeWriteRequest`), so there is no second,
offline-only crypto path to audit.

## Where, and under what protection

Queue rows live in the existing vault cache (`VaultStore`), inheriting its
hardening: App Group container, `completeUntilFirstUserAuthentication` file
protection, excluded from backups, SwiftData-versioned. A queued edit is
byte-for-byte as sensitive as a cached cipher — the same wrapped-key model
guards both.

## Lifetime decisions

- **Survives lock — deliberately.** The earlier one-line scoping said "wiped
  on logout/lock"; this review supersedes it for *lock*: wiping on lock would
  destroy the user's offline work on every 5-minute timeout while providing
  no confidentiality benefit — the queued ciphertext is exactly as protected
  locked as the cached vault it sits beside, and the key needed to read
  either leaves memory at lock. (Plaintext *drafts* are still wiped on lock;
  they are a different, plaintext artifact.)
- **Wiped on sign-out / account removal**, with the rest of that account's
  cache (`deleteAccount` — per-account, isolation-tested).
- **Removed on successful push**, then a resync re-canonicalizes the cache.

## Threat analysis

- **Device theft / filesystem attacker:** reads ciphertext only, same as the
  cached vault. No new material class is introduced.
- **Malicious/compromised server:** receives exactly what an online write
  would have sent — ciphertext requests. The drain adds no new trust. The
  server's revision check is relied on for conflicts, but a server that lies
  about revisions could already reorder/reject online writes today; the
  conflicted-copy policy means lies cause duplicates, not silent loss.
- **Cross-account:** queue rows are keyed by `accountProfileId`, drained only
  for the account whose session is online. A refreshed token's profile is
  checked **before** it can drain writes; a later guarded sync also verifies
  snapshot ownership. Account removal deletes its rows.
- **Replay/duplication:** a create that reaches the server without a
  confirmed response may be re-sent on the next drain (duplicate item).
  Accepted for v1 — visible, lossless, and fixable with the merge tool; noted
  in the design.
- **Downgrade of scope:** org items, attachments, folders, Sends, archive and
  moves stay online-only; the offline branch refuses anything with an
  `organizationId` as a defensive backstop (mirroring `canEdit`'s posture).

## Required invariants (checklist for the implementation PRs)

1. Every value in `payloadJSON` is EncString ciphertext — enforced by
   construction (the payload is a `CipherWriteRequest` built by
   `makeWriteRequest`), asserted in tests by scanning a queued payload for
   known plaintext.
2. Queue rows are per-`accountProfileId`; `deleteAccount` removes them
   (isolation test).
3. The offline branch is unreachable for org-owned targets (test).
4. The drain never writes another account's data (existing
   profile verification covers refreshed tokens before the drain;
   `syncBelongs` also guards the post-drain resync).
5. Schema change ships as V7 with a migration stage and a real-migration test
   (per the SwiftData schema rule).

## November 2026 lifecycle hardening

`SessionWorkQueue` owns the actual running and queued sync tasks. Lock,
account replacement, and sign-out revoke their shared session authorization
and cancel those tasks. Guards after network awaits prevent stale results
from replacing cache or session state, including a later unlock of the same
account. Old cleanup cannot remove a newer task's ownership handle.

A confirmed server response acknowledges only the immutable queue IDs sent
with that action, even if lock occurs while waiting. Revocation stops the
next action. A response lost after the server accepted a create can still
lead to a duplicate on retry; cancellation cannot roll back remote writes.

Cache replacement, including a fresh login, overlays remaining encrypted
queued edits, creates, and deletions in sequence order. A successful pull
after a failed drain therefore preserves those local intents. Tests exercise
revocation at the URLSession boundary and the production persistent-store
methods; this is bounded lifecycle coverage, not a review of every online
write path or cross-process refresh coordination.

## Verdict

**APPROVED.** Offline editing adds no new secret-material class, no new
crypto path, and no new server trust: it persists the same ciphertext the
network would have carried, in the same hardened store, with per-account
isolation and lossless conflict handling.
