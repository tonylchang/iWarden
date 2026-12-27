# In-App Attachment Preview — Security Review

Status: review conducted 2026-07-20. `FEATURES.md` lists "View attachments
without downloading" **[sec-gate]**: *"Decrypted content must not persist
unencrypted on disk (ephemeral/encrypted temp or in-memory render; excluded
from backups; wiped promptly)."* This document is that review. It evaluates the
feature against the posture in `CONTEXT.md` (confidentiality over implementation
speed; no added attack surface without clear benefit) and `STACK.md`
(Apple-native only, zero third-party runtime dependencies).

## What is being rendered, and from where

Attachments are fetched over the network in the binary `EncArrayBuffer` form and
decrypted **client-side** to a `Data` in memory — this path already exists as
`AppModel.downloadAttachment(_:from:) -> (fileName, data)`, today feeding only a
user-initiated `.fileExporter` "Save" (an explicit, user-chosen write to a
location the user picks). Attachments hold exactly the sensitive material this
app protects — ID scans, recovery-code images, key files, PDFs of statements —
and, like notes, are **not** trustworthy merely for being in the vault: they
arrive from other clients via sync and from org members via shared collections.

## The core requirement and the chosen design

The sec-gate's hard line is **no decrypted content on disk**. The obvious way to
preview arbitrary files — `QLPreviewController`/`QLPreviewPanel` — takes a file
**URL**, which would force writing plaintext to a temp file. That is exactly
what we will **not** do.

Instead, preview is **memory-only**, rendered directly from the decrypted `Data`
for the types Apple can render without a file:

| Type (by decrypted filename extension) | Renderer | Disk? |
| --- | --- | --- |
| Images (png, jpg/jpeg, gif, heic, heif, webp, bmp, tiff) | `Image(uiImage:/nsImage:)` from `Data` | none |
| PDF | `PDFKit.PDFView` with `PDFDocument(data:)` | none |
| Plain text (txt, log, csv, json, md, xml, yaml) | decode UTF-8 → `Text` in a scroll view | none |
| **Everything else** | **no in-app preview** — keep the existing "Save" | n/a |

Type is decided from the **decrypted** filename's extension (attachments carry
no MIME type; only an encrypted `fileName`). Anything not in the renderable set
is **not** previewed — the user keeps the current explicit Save flow — so no
unrenderable blob is ever materialised to disk on our initiative.

## Why this satisfies the sec-gate

1. **No plaintext on disk, ever, for preview.** No temp file, no QuickLook-by-URL,
   no cache. The decrypted `Data` exists only in RAM. "Excluded from backups"
   and "wiped promptly" are satisfied vacuously — there is nothing on disk to
   exclude or wipe.
2. **Lifetime-scoped in memory.** The decrypted `Data` is held only by the
   preview view's state and released when the preview is dismissed. It is never
   copied into the cache, a `@Model`, `UserDefaults`, or the pasteboard.
3. **Snapshot / backgrounding covered by existing machinery.** The app-switcher
   privacy shield (`PrivacyScreen`) and macOS occlusion handling already obscure
   the whole app when it resigns active, so a previewed image/PDF is not left in
   the app-switcher snapshot — same protection revealed passwords get.
4. **Locking.** Preview is reachable only from an unlocked item detail; an
   auto-lock/timeout tears down the unlocked UI (and the held `Data` with it).
5. **No new export surface.** Preview is **view-only**: no "copy image", no
   share sheet, no "open in…" from the preview. Saving stays the deliberate,
   separate `.fileExporter` action it already is.
6. **Memory bound.** Decrypted size is bounded by the same
   `WardenClient.maxResponseBytes` (50 MB) cap the download already enforces;
   preview adds no new unbounded buffer. A very large image still costs its
   decoded footprint in RAM — acceptable and no worse than the existing
   download-to-`Data` path.

## Residual risks (documented, accepted)

- **Decoded image memory** can exceed the file size (bitmap expansion). Bounded
  by the 50 MB content cap; extreme cases degrade to a memory warning, not a
  disk leak.
- **Malformed/hostile file parsing** runs in Apple's image/PDF decoders
  (ImageIO, PDFKit) — the same system decoders the OS uses everywhere, not a
  third-party parser. We pass `Data` straight to them; we add no custom parsing.
- **Unrenderable types are not previewed.** A deliberate scope limit, not a gap:
  it keeps the no-disk guarantee absolute rather than reaching for a temp-file
  QuickLook path.

## Verdict

**ALLOW**, memory-only, under the design above: in-memory rendering for
image/PDF/text from the already-decrypted `Data`; **no** temp-file or
QuickLook-by-URL path; view-only (no copy/share/open-in); unrenderable types
fall back to the existing explicit Save. This keeps "no decrypted content on
disk" absolute while delivering the feature users actually want (glance at an
attachment without exporting it).

Outcome **accepted 2026-07-20** and shipped as `AttachmentPreviewView`
(image via `Image(data:)`, PDF via `PDFKit.PDFDocument(data:)`, text as
non-selectable `Text`; a per-attachment Preview action in the item detail),
exactly under the ALLOW conditions — no temp file, no QuickLook-by-URL, no
copy/share, and the decrypted `Data` released when the sheet dismisses.
