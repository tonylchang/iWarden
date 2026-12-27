# True Tags — Design Options (M3/M4 candidate)

Status: **Shipped.** This is the original design, kept for its rationale. Written July 17, 2026. From the Core Vault UX Refinements list
in `spec/elements/FEATURES.md`: "True tags as a personal organizational
concept distinct from folders and from organization collections." This
document exists to settle **where tag data lives** before any code is
written; that one choice determines cross-client compatibility, offline
behavior, and edit-survival.

## The core problem

The Bitwarden server protocol has **no tags field on ciphers**. `Cipher`
(`WardenAPI/Sources/WardenAPI/Models.swift`) carries name, notes, type
payloads, `folderId` (single-membership), `collectionIds` (org-owned only),
and `fields: [CustomField]`. There is nowhere official to put a tag list, so
any implementation is a convention layered on top of the protocol. The
candidate homes:

- **A** — encode tags in a reserved `CustomField` on the cipher (server-side,
  synced, encrypted like every field).
- **B** — a local-only SwiftData table keyed by `cipherId` (invisible to the
  server).
- **C** — abuse folders as pseudo-tags (rejected below).

Requirements a real tags feature must meet: many tags per item (unlike
folders), personal (orthogonal to org collections), survives edits from
iWarden and from official clients, works offline from the cache, and syncs
across the user's devices.

## Option A — reserved custom field (recommended)

### Mechanics

- One custom field per tagged item: **type 0 (text)**, name `tags` (exact,
  compared case-insensitively after decryption), value a comma-delimited
  list: `finance, work, shared-with-spouse`. Name and value are EncString
  ciphertext under the item's content key, like every other field — the
  server and a network observer learn nothing, not even that tags exist.
- Canonical form on write: split on commas, trim whitespace, drop empties,
  dedupe case-insensitively (first casing wins), sort. Commas are forbidden
  inside a tag name (they are the delimiter); the editor rejects them.
- The vault-wide tag list is the union of every item's parsed tags, derived
  in memory at session build time (see Hybrid, below). No server-side tag
  registry exists or is needed — a tag "exists" iff some item carries it.

### Why the plumbing already works

- **Edit-survival in iWarden**: `VaultService.makeWriteRequest` already
  round-trips custom fields through `ItemDraft.customFields`, with the
  `preserved` pattern for kinds the editor doesn't touch. The tags field
  rides the existing echo-back machinery; the only change is that the editor
  filters it out of the visible custom-field rows and re-injects it from the
  tag UI on save.
- **Edit-survival in official clients**: Bitwarden clients preserve custom
  fields they don't understand (same contract we rely on for boolean/linked
  fields). An edit from the web vault or the official iOS app keeps the tags
  field intact.
- **Cache**: zero schema change. `StoredCipher.fieldsJSON` already persists
  the full field list, so tags survive offline unlocks with **no
  WardenStore schema bump and no migration**.
- **Sync**: tags travel inside the cipher, so multi-device sync, revision
  conflict detection (`lastKnownRevisionDate`), and server-side trash all
  apply for free.
- **Import/export**: `WardenPortability` round-trips custom fields verbatim
  (Bitwarden JSON is lossless; foreign imports preserve unmapped columns as
  custom fields). Tags survive an export→reimport cycle with no new code.

### Costs and failure modes

- **Visible in official clients** as an ordinary text field named `tags`
  with value `finance, work`. This is cosmetic, legible, and arguably a
  feature: the user can read and even edit their tags from the web vault.
  It is not hidden-type (type 1) because tags are not secrets and masking
  them elsewhere would only look broken.
- **Deletable in official clients**: a user who deletes the field there
  loses those tags. Explicit action, acceptable.
- **Collision with a pre-existing user field named "tags"**: first
  case-insensitive text-field match wins and is adopted as the tags field;
  any later duplicates remain ordinary custom fields. If the adopted value
  is prose rather than a tag list, the parse yields odd tags and the tag
  editor shows exactly what it parsed — self-correcting, not data-losing.
  A namespaced name (`iw:tags`) would avoid adoption entirely, but plain
  `tags` is the name other protocol-level tag conventions converge on and
  reads cleanly in other clients; the adoption rule makes the collision
  benign. (Editor rule either way: a user may not create a *new* custom
  field named `tags`; the editor routes them to the tag UI.)
- **Hostile echo**: a third-party client that drops unknown custom fields on
  edit would drop tags too. Official clients don't; this is the same
  exposure our boolean/linked/passkey preservation already accepts.
- **Per-item decrypt cost**: field *names* are encrypted, so finding the
  tags field means decrypting field names at session build. `VaultItem`
  mapping already decrypts name/username/URI per item; adding the fields
  pass is a bounded increment, measured once during mapping, not per
  keystroke.
- **Org-shared items**: all mutations are gated off on org items in the
  current version, so tags on org items are **read-only display** for now —
  if a shared cipher carries a `tags` field it decrypts under the org
  content key (the `VaultItem.items` mappers already select the right key)
  and its chips render, but the tag editor is disabled exactly like the rest
  of the editor. When org writes land, tags come along automatically. Note
  the semantic wrinkle: a tags field on a shared cipher is shared with the
  whole collection, not personal. Acceptable for now; a personal overlay
  for org items would be an Option-B-shaped follow-up if ever demanded.

## Option B — local-only SwiftData table

### Mechanics

A new `@Model StoredTag { cipherId, accountProfileId, name }` (or a
JSON-list column keyed by `cipherId`) in WardenStore, requiring a schema
version bump with the store's frozen-model lightweight-migration pattern.
Tag names could be stored encrypted under the user key to keep the
cache-encrypted-at-rest property.

### Costs and failure modes

- **No sync.** Tags exist on one device only. For a product whose entire
  pitch is a synced vault, a per-device organizational scheme is a broken
  promise the first time the user picks up their other device.
- **Lost on sign-out/reinstall.** The cache is wiped; tags go with it, and
  nothing server-side can restore them.
- **Orphaning.** Items deleted or purged from another client leave dangling
  tag rows; sync must garbage-collect `cipherId`s that no longer exist.
- **Invisible to other clients** — the one genuine advantage (no cosmetic
  field in the web vault), and it applies cleanly to read-only org items.
- **Not covered by export.** A Bitwarden JSON export would silently omit
  tags unless the exporter is taught to merge them in, and no importer on
  any other client would restore them.

Verdict: the durability and sync losses outweigh the cosmetic win. Rejected
as the primary store; noted as the only viable shape for a future
*personal* overlay on read-only org items.

## Option C — folders as pseudo-tags (rejected)

Name-prefixed folders (`#finance`, `#work`) surfaced as a Tags section.
`folderId` is single-valued: one folder per item, so an item can never carry
two tags — which is the entire point of tags versus folders. It would also
pollute every other client's folder tree with pseudo-folders. Rejected
without further analysis.

## Hybrid — A for storage, in-memory index for speed

Not a separate storage option: Option A plus a derived index. At session
build (`VaultItem.items(from:)` / `(fromStored:)`), parse each item's tags
once into a `tags: [String]` property on `VaultItem`, and derive the sorted
unique tag list for the sidebar from the items array. Nothing new is
persisted — the index is recomputed from `fieldsJSON`/sync on every unlock,
so it can never drift from the source of truth. This is the recommended
shape.

## UI sketch

- **Sidebar**: a "Tags" section between Collections and Folders in
  `VaultView.sidebar`, one row per known tag (`tag.fill`/`number` symbol),
  hidden when no tags exist — same pattern as the Folders section. New
  `Collection.tag(String)` case; `applyingFilters` gains
  `case .tag(let name): items.filter { $0.tags.containsIgnoringCase(name) }`.
- **Item detail**: a chip row (capsule labels) under the name/folder header
  when the item has tags; tapping a chip jumps the sidebar to that tag.
- **Editor**: phase 1 is a single "Tags" text field taking a comma-separated
  list (normalized on save); a token/chip editor with autocomplete from the
  known-tag list is a later refinement, not a blocker. The custom-fields
  section never shows the reserved field.

## Filtering semantics

- Sidebar selection is single-select, so the base interaction is one tag at
  a time — no ambiguity.
- If a multi-tag filter is added later (toolbar menu like the existing type
  filter): **AND** (progressive narrowing). The type filter uses OR only
  because an item has exactly one type, making OR the sole sensible choice
  there; items carry many tags, and selecting `work` + `finance` to mean
  "work AND finance" is the narrowing users reach for. Tags compose with
  the collection, type filter, and search exactly as today's facets do.

## Phased implementation (Option A)

- **PR1 — read path.** Tag parse/normalize helpers (+ unit tests),
  `VaultItem.tags` derived at map time (user-key and org-key paths),
  sidebar Tags section with `Collection.tag`, filtering, detail chips.
  No writes; tags authored by hand in any client already render.
- **PR2 — write path.** Editor tags field, reserved-field filtering in
  `ItemDraft.from`, injection in `makeWriteRequest`, the collision/adoption
  rule, the no-new-field-named-tags editor guard. Tests for round-trip and
  for preservation of a user's colliding field.
- **PR3 — polish.** Tag autocomplete in the editor, tap-chip-to-filter,
  possible multi-tag AND filter. Rename/delete-a-tag bulk operations are
  deliberately deferred: each is one online cipher write per affected item
  (no bulk tag endpoint exists), so they need progress/partial-failure UX.

## Decision

**Recommendation: Option A with the in-memory index (the Hybrid).** It is
the only option that syncs, survives reinstall, survives edits from every
official client, exports/imports for free, and requires no store migration —
at the price of one visible, legible custom field in other clients. Option B
fails the sync test that defines the product; Option C fails multi-membership.

Decision (2026-07-17): **Option A confirmed** by the owner. All three phases shipped 2026-07-17 (PR1 read, PR2 write, PR3 polish); bulk rename/delete-a-tag remains deliberately deferred as noted.
