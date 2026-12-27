# Custom Item/Folder Icons — Security Review

Status: **review conducted and accepted 2026-07-22 — Option C (attachment-based
sync) with an on-enable user disclosure. Implementation proceeds behind the
seven invariants.**
`FEATURES.md` lists "Custom icons for items/folders" **[sec-gate]**:
*"user-supplied images are a new encrypted data class; strip EXIF/metadata and
encrypt like attachments."* This is that review — the **last** of the four
sec-gated Tier-3 items. It evaluates the feature against `CONTEXT.md`
(confidentiality over speed; no new attack surface without clear benefit) and
`STACK.md` (Apple-native only).

## What it is

Let a user pick an image to show for a vault item (and/or folder) instead of the
default type glyph or the server-fetched website favicon. The image comes from
the Photos picker or a file — **user-supplied, therefore untrusted and
potentially sensitive** (a screenshot, an ID photo, something with location EXIF).

Two new concerns versus website icons (public favicons fetched from the server's
icon service and cached in the clear): the image is (1) a **new encrypted data
class** and (2) carries **metadata** (EXIF GPS/device/time) that must not leak.

## Where icons live — the storage decision

Bitwarden's data model has **no icon field**, so there is no *native* place to
sync a custom icon. Three options were weighed:

| Option | Syncs? | Verdict |
| --- | --- | --- |
| A. Local-only encrypted `StoredIcon` row | no (per-device) | rejected — poor UX (re-pick on every device) |
| B. A reserved custom field carrying the base64 image | yes, but rides in **every full `/sync`** (10s of KB/icon on every device), risks server field/cipher size limits, and shows a base64 blob as a custom field in **other vendors' clients** (which iWarden can't control) | rejected |
| **C. A Bitwarden attachment on the item + a scoped encrypted local cache** | **yes** | **chosen** |

**Chosen: C — the icon is a Bitwarden attachment.** Attachments are the format's
designed home for binary blobs: only attachment *metadata* rides in `/sync`, the
bytes are fetched on demand, and in another client the icon shows as a benign
named attachment (e.g. `.iwarden-icon.png`), not garbage in a field. It syncs
across devices without bloating sync or hitting field-size limits.

The one cost is a **narrow, deliberate exception** to the "attachment content is
**never** cached" invariant: to render the icon in the vault list offline we keep
a **downscaled, encrypted local copy**. That invariant exists to protect
*sensitive attachment content* (ID scans, documents); an icon the user chose to
display is a different intent. The exception is scoped to icon attachments only,
downscaled, encrypted under the user key — and **disclosed to the user when they
enable the feature** (see invariant 7).

## The chosen design

1. **Ingest → downscale → re-encode (strips metadata).** The picked image is
   decoded, downscaled to an icon (≤ 256×256), and **re-encoded to PNG** via
   ImageIO. A fresh encode from decoded pixels carries **no source metadata** —
   EXIF, GPS, maker notes are gone by construction, not by field-stripping. Bytes
   are capped (reject > a few hundred KB after downscale).
2. **Store as an attachment.** The downscaled PNG is uploaded as an attachment on
   the cipher via the existing attachment path (per-attachment key wrapped by the
   user/org key, binary `EncArrayBuffer`, the two-step `attachment/v2` upload) —
   the same code the attachment feature already uses. A reserved attachment file
   name (e.g. `.iwarden-icon.png`) marks it as iWarden's icon so it is treated as
   the icon, not shown in the ordinary attachments list.
3. **Cache a downscaled encrypted copy locally.** On upload (and on first
   download from another device), the ≤ 256×256 PNG is `EncString`-encrypted
   under the account user key and stored in a new `StoredIcon` cache row
   (`profileId`, `itemId`, `attachmentId`, `encryptedPNG`) so the list renders
   **offline** without re-downloading. New table only — **schema V9**, a
   lightweight add (no existing model changes shape, so no frozen snapshot needed,
   unlike V8). Content is fetched from the server only when not cached.
4. **Decrypt only in memory to display.** The list/detail decrypts the cached
   icon into a `Data` → `Image`, like the attachment preview. Never written
   decrypted to disk, never on the pasteboard.
5. **Lifecycle.** The cached copy is decryptable only while unlocked (under the
   user key), per-`profileId`, wiped with the account on sign-out / delete.
   Removing the icon deletes the attachment server-side and the cache row.
6. **No new network surface.** Upload/download go through the existing attachment
   endpoints; nothing new is contacted.

## Why this satisfies the sec-gate

- **Encrypted like the vault.** In transit/at rest server-side it's an ordinary
  attachment (per-attachment key); the local cache copy is EncString AES-256-CBC+
  HMAC under the user key — same protection as every cached cipher. A new data
  *class*, not a new protection *level*.
- **Metadata cannot leak.** The stored bytes are a fresh ImageIO PNG re-encode of
  downscaled pixels; source EXIF/GPS cannot survive. Pinned by a test that feeds
  an EXIF-laden image and asserts the output PNG has none.
- **No decrypted image on disk.** Decrypt-to-display only, released after render
  (attachment-preview discipline). Backgrounding is covered by the existing
  privacy shield / macOS capture exclusion.
- **No sync bloat, no field pollution.** Only attachment metadata rides in
  `/sync`; other clients see a benign named attachment, not a base64 field.
- **Hostile-image parsing** runs in Apple's system decoders (ImageIO) — the same
  ones attachment preview and website icons already use.
- **Bounded size** (downscale + byte cap) bounds the cache row and decoded-memory
  footprint.
- **The caching exception is scoped and disclosed** — icons only, downscaled,
  encrypted, with the user told when they turn the feature on.

## Residual risks (documented, accepted)

- **Scoped caching exception** — a downscaled encrypted icon copy is cached
  (unlike other attachment content). Justified by intent (icons are meant to
  display) and bounded (≤ 256×256, encrypted, icon attachments only); disclosed.
- **Decoded-image memory** can exceed the stored size (bitmap expansion), bounded
  by the ≤ 256×256 downscale — trivially small.
- **User picks a sensitive image as an icon** — their choice; we strip metadata,
  encrypt it, and it travels only through the account's own attachment storage.

## Required invariants (checklist for the implementation PR)

1. Ingested images are downscaled (≤ 256×256) and **re-encoded** to PNG; the
   stored bytes carry no source metadata (EXIF/GPS) — pinned by a test.
2. The icon is stored as a cipher attachment via the existing attachment
   encryption path; the local cache copy is EncString-encrypted under the account
   user key; never plaintext on disk; decrypt-to-display only; never on the
   pasteboard.
3. New `StoredIcon` cache table only; **schema V9** lightweight migration; the
   migration-plan-covers-current-schema test updated; a real V8→V9 migration test.
4. Per-`profileId` isolation; cache wiped with the account on sign-out / delete;
   removing the icon deletes the attachment server-side and the cache row.
5. Byte cap enforced after downscale; oversized input rejected with a clear error.
6. Icon attachments use a reserved name and are excluded from the ordinary
   attachments UI (shown as the icon, not a downloadable file).
7. **User disclosure:** enabling custom icons surfaces plain wording that the icon
   is stored as an encrypted attachment on the item **and** a downscaled encrypted
   copy is cached on-device for offline display. No silent caching.

## Verdict (reviewer recommendation)

**Conditional ALLOW**, attachment-based (Option C), under the design above and the
seven invariants — most importantly: downscale-and-re-encode kills metadata, the
icon rides the existing per-attachment encryption, the local copy is encrypted
under the user key, decrypt-to-display only, and the one caching exception is
scoped, bounded, and **disclosed to the user**. The feature reuses the audited
attachment path and a system-decoder render we already run; it adds a scoped
encrypted cache row, not a new sync surface or protection level.

Awaiting final owner sign-off. On acceptance, build behind these invariants.
