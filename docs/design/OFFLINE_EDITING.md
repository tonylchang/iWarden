# Design: Offline Editing

Status: **Shipped.** This is the original design, kept for its rationale. See also
`OFFLINE_EDITING_SECURITY.md`.

At the time, every vault write requires a connection (`VaultService` throws
`NotOnline`); an offline (cache-unlocked) session is read-only. This adds
create / edit / favorite / soft-delete while offline, queued locally and
pushed when the session comes back online.

## Core idea: queue the *encrypted request*, not the draft

The write pipeline already turns a plaintext draft into a fully encrypted
`CipherWriteRequest` **client-side** (`VaultService.makeWriteRequest`) — the
network is only needed to POST it. Offline, we run the exact same encryption
and persist the resulting ciphertext request into a queue in the vault cache.
Nothing new is invented cryptographically, and **no plaintext ever touches
disk** — a queued write has exactly the sensitivity of a cached cipher.

## Scope (v1)

- **In:** personal items — create, update (incl. favorite/restore-password,
  which ride the standard write path), and soft-delete.
- **Out (stay online-only):** org-owned items (permissions + org-key conflict
  surface), attachments (server-side blob flow), folders, Sends, moves
  (org/unshare), archive (server endpoint, no request body to queue), key
  rotation, emergency access. The UI keeps its current gating for these.

## Storage

`StoredPendingWrite` (new `@Model`, vault-cache schema **V7**; a new table —
no existing model changes, so no frozen snapshot is needed, per the
schema-change rule):

| Field | Meaning |
| --- | --- |
| `writeId` (unique) | UUID of the queue entry |
| `accountProfileId` | owning account (per-account isolation, like ciphers) |
| `sequence` | monotonic order within the account |
| `operation` | `create` / `update` / `softDelete` |
| `cipherId` | target id; for creates, a local placeholder `local-<uuid>` |
| `payloadJSON` | the encoded `CipherWriteRequest` — every value EncString ciphertext |
| `baseRevisionDate` | the item's `revisionDate` when the edit was made (conflict detection) |
| `queuedAt` | for display ("N pending changes") |

Lifetime: until successfully pushed; removed with the account
(`deleteAccount`/sign-out) like the rest of its cache. **Survives lock** — see
the security note for why that is the correct posture.

## Offline write path

Two ways a write goes offline, both funnelling into the same queue:

- **Cold** — the session was unlocked from cache with no live client
  (`session.canSync == false`): `VaultService` queues directly.
- **Warm** — the session was online at unlock (so it keeps its client and
  `canSync` stays `true`) but the server has since become unreachable. The
  online write attempt then fails with a **`URLError`**, and `VaultService`
  diverts that to the queue. This is the common real case (Wi-Fi drops, VPN
  down, self-hosted host asleep, server restarting) — keying on the request
  *failing* rather than a network-*path* monitor is deliberate: a path monitor
  reports the interface as up for "network up, this server unreachable" and
  would never engage. The distinction that matters is connectivity vs.
  rejection: a **reachable** server that rejects a write throws
  `WardenAPIError.httpFailure` (a 401 belongs to token refresh, a 400 is a real
  rejection) and is **not** queued — only `URLError` is. `VaultService` returns
  a `WriteOutcome` (`.sent` / `.queued`) so the caller refreshes from the cache
  rather than firing an online resync that would also fail and mask the queued
  edit.

In either case `VaultService` (instead of throwing):

1. Builds the encrypted request exactly as online (the user key is in memory;
   org targets are out of scope, so the content key is always the user key).
2. Appends a `StoredPendingWrite`.
3. Applies the change **optimistically to the cache** so the UI updates:
   update/soft-delete via the existing `upsertCipher`-style helpers; create
   inserts a synthetic cipher under the `local-` id.
4. The vault shows a passive "pending changes" indicator (count) whenever the
   queue is non-empty — including the warm case, where `canSync` is still true,
   so the footer keys off the pending count, not only `!canSync`.

## Reconcile on reconnect

On any online transition (login, `attemptOnlineUpgrade`, foreground refresh),
drain the account's queue **in sequence order** before the routine resync.

A session that unlocked from cache **while the server was unreachable** has no
live client (`canSync == false`), and the online upgrade is otherwise a one-shot
at unlock — so foreground activation (and manual ⌘R) **re-attempt** that upgrade
via `attemptOnlineUpgradeAndDrain`; on success the queue drains. Without this a
cold session's queue would sit until the next unlock even after connectivity
returned (Round 18a A.6). A warm session (was online at unlock, server went away
mid-use) keeps its client, so `refresh()` drains it directly.

The drain steps:

- **create** → `POST /ciphers`; the local placeholder row is replaced by the
  post-drain resync.
- **update** → `PUT /ciphers/{id}` with
  `lastKnownRevisionDate = baseRevisionDate`, so the server's own optimistic
  concurrency check detects conflicts.
- **softDelete** → `PUT /ciphers/{id}/delete`; a 404 (already gone) is a
  no-op success.

**Conflict policy (v1): lossless last-writer-wins.** If the server rejects an
update because the item changed since `baseRevisionDate` (or the item was
deleted), the server version stays authoritative and the queued edit is
**re-posted as a new item** named `"<name> (offline edit)"` — nothing is ever
silently lost, and the user merges by hand (the duplicate-merge tool helps).
This mirrors how file-sync tools handle conflicted copies and avoids building
a field-level merge UI for v1.

- A network failure mid-drain stops the drain; the remainder retries on the
  next online transition (entries are idempotent-ish: creates that reached the
  server but weren't confirmed could duplicate — accepted v1 risk, noted).
- **Prompt reconnect drain.** While the queue is non-empty, a quiet background
  retry attempts the drain every ~10 s, so edits push soon after the server is
  reachable again without a foreground/⌘R (Round 18a A.6 saw the push socket's
  reconnect backoff lag the drain ~60–85 s; and in the warm case the session
  never learns it went offline, so nothing else notices reconnection). The retry
  is silent (no spinner/error) and self-terminates when the queue drains or the
  vault locks. `NWPathMonitor` is deliberately not used — it can't see
  "network up, this server unreachable" (the loopback path stays satisfied).
- After a full drain: one resync reconciles the cache (and clears `local-`
  placeholders).

## Phasing

- **A — docs** (this + the security note).
- **B — storage.** Schema V7 + `StoredPendingWrite` + queue CRUD on
  `VaultStore` (+ migration + real-migration test, per the schema rule).
- **C — offline writes.** The `VaultService`/`AppModel` offline branch,
  optimistic cache apply, pending indicator. Editor un-gated when offline for
  in-scope operations.
- **D — reconcile.** The drain (order, conflict-copy, partial-failure), wired
  into the online transitions; live rig tests (edit offline → reconnect →
  server state correct; conflicting edit → conflicted copy).
