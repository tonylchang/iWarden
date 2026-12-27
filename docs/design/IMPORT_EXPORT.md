# Import / Export — Design & Plan (Milestone 3 #1)

Original plan: 2026-07-15. The mapping and UI are implemented; the roadmap below
is retained as design history. The following export constraints were verified
during the November 9, 2026 hardening work.

## Current export guarantees and limits

- Exports use a fresh, account-checked server snapshot. Organization keys and
  wrapped per-item keys are resolved before field decryption. An unreadable
  present field, key, folder, or unsupported type aborts the export instead of
  substituting an empty secret.
- JSON preserves the supported login, note, card, identity, SSH, and passkey
  fields across plaintext, account-encrypted, and password-protected modes.
  Attachments, organization/collection ownership, and archive status are
  omitted. Shared
  items become personal items in the export.
- CSV also omits SSH keys, passkeys, cards/identities, additional login URLs,
  password history, and boolean/linked custom fields.
- The app lists detected omissions and requires **Export with These Omissions**
  before opening the save dialog. Cancelling drops the prepared document.
  Unencrypted exports retain their separate plaintext confirmation.
- Revoking the originating session prevents a pending export fetch from
  producing a document. This does not retract a file already saved by the user.

Passkey creation dates remain plain metadata while credential fields encrypt.
Older iWarden-encrypted dates can be recovered during export. Native cipher
writes generate encrypted URL checksums, required by other clients when an
item has its own encryption key. Independent official CLI export samples are
part of ordinary package CI; live CLI checks also cover native import and edit.

See `docs/COMPATIBILITY.md` for tested versions and known limits.

## Goal

Let users export their iWarden vault to a file and import from Bitwarden and
common competitors, staying 100% Apple-native (no third-party runtime deps;
Foundation JSON + a hand-written CSV reader + a Foundation-only zip reader),
and honoring the project's strict security posture (see `spec/elements/CONTEXT.md`).

Target formats (from `FEATURES.md`): Bitwarden JSON, CSV, 1Password (CSV +
`.1pux`), LastPass (CSV), Apple Passwords (CSV), iCloud Keychain (= Apple
Passwords CSV).

## Locked decisions

1. **New leaf package `WardenPortability`** (deps: `WardenCrypto`, `WardenAPI`)
   holds all parsing/serialization/mapping — headless-testable, reuses the
   crypto + cipher model. Register it in `iWarden.xcodeproj/project.pbxproj`
   (both the `XCLocalSwiftPackageReference` list and the app target's package
   product deps), alongside the existing five packages.
2. **Export-first** (read-only, no write-path risk) before import.
3. **Encrypted export from the gate**: encrypted is the default; plaintext
   sits behind a destructive confirmation.
4. **Bitwarden JSON first** (round-trips the supported interchange fields — the correctness
   baseline), then CSV, then foreign importers.
5. **M3 scope** = Bitwarden JSON + CSV + foreign importers (LastPass,
   1Password CSV + `.1pux`, Apple Passwords).
6. **Import via the bulk `POST /api/ciphers/import` endpoint** (chunked for
   large vaults), with a **per-item `createCipher` fallback** when the bulk
   endpoint is rejected (404/405/501/size). Online-only (the write path
   throws when offline).
7. **macOS entitlement**: add `com.apple.security.files.user-selected.read-write`
   to `iWarden-macOS.entitlements` (required for sandboxed file pickers).

## Architecture

- **Format-agnostic intermediate representation (IR)** — the hub every format
  maps to/from:
  - `PortableVault { folders: [PortableFolder]; items: [PortableItem] }`
  - `PortableFolder { name: String }` (names, not ids)
  - `PortableItem`: plaintext mirror of `ItemDraft` (type, name, notes,
    favorite, reprompt, folderName?, login{username,password,totp,uris:[(uri,match?)]},
    card, identity, customFields:[(name,value,kind)], passwordHistory) **plus**
    `unmapped: [String:String]` for foreign columns with no home (preserved as
    custom text fields — matches the app's preserve-verbatim ethos).
- **Protocols** (a `PortableFormat` enum selects the impl):
  - `protocol VaultImporter { func parse(_ data: Data) throws -> PortableVault }`
  - `protocol VaultExporter { func serialize(_ vault: PortableVault) throws -> Data }`
  - `enum PortableFormat` with `displayName`, `fileExtensions`, `utType`, `direction`.
- **Crypto bridge** (packaged twins of `VaultService.makeWriteRequest`):
  - `CipherEncoder`: `PortableItem` → `CipherWriteRequest` given a `SymmetricCryptoKey`.
  - `CipherDecoder`: `Cipher` (+ folder-id→name map) → `PortableItem`.
- **`CSVReader`/`CSVWriter`**: RFC 4180 (quoted fields, embedded
  commas/newlines/quotes), defensive (row/column/size caps).
- **`ZipReader`**: minimal Foundation-only central-directory + DEFLATE
  reader (via the `Compression` framework) for `.1pux`.
- **App orchestration** (`iWarden/Services/`): `ExportService` and
  `ImportCoordinator` (parse → folder plan → bulk/chunk import → fallback →
  resync → result summary).

## Data mapping

- **Bitwarden JSON**: supported fields (four types, uris+match, totp, card,
  identity, custom fields incl. boolean/linked, passwordHistory, reprompt,
  favorite, folder). The identity map through the IR; the correctness baseline.
- **Bitwarden CSV**: login/note round-trip; cards/identities are not
  representable — on export, count + surface them (never emit corrupt rows).
- **LastPass CSV** (`url,username,password,totp,extra,name,grouping,fav`):
  grouping→folder, extra→notes, fav→favorite; secure-note rows
  (`url==http://sn`) best-effort.
- **Apple Passwords / iCloud Keychain CSV** (`Title,URL,Username,Password,Notes,OTPAuth`):
  OTPAuth (`otpauth://`)→totp (our `TotpGenerator` already accepts otpauth); all logins.
- **1Password CSV**: common login set; rest → notes/custom fields.
  **`.1pux`** (zip→`export.data` JSON): categories→types, overview.urls→uris,
  TOTP, sections→custom fields.
- **Unmapped fields**: preserved as custom text fields (name=source column);
  the import summary reports how many were preserved. Un-representable data on
  lossy export (card→CSV) is counted + surfaced, never silently dropped.

## Import write path

- Build a folder plan up front: match IR folder names case-insensitively to
  existing folders; new names go in the import payload's `folders[]` with
  `folderRelationships` (cipherIndex→folderIndex); items into *existing*
  folders get `folderId` set directly on the cipher.
- Encrypt each item with the **session user key** via `CipherEncoder`.
- **Bulk**: `POST /api/ciphers/import` with `{ciphers, folders, folderRelationships}`,
  chunked (~500–1000/req) under size/timeout caps. Atomic on Bitwarden;
  best-effort on Vaultwarden (verify).
- **Fallback**: on bulk rejection, loop `createCipher` per item, continue past
  per-item failures, accumulate `ImportResult { imported, skipped, failed }`.
- Optional opt-in dedupe (skip name+username+uri matches) so retries after a
  partial import don't duplicate.
- Trigger the app's existing `resync` after import.
- Online-only: gate behind `session.canSync`.

## Export

Three modes, escalating security:
1. **Unencrypted** Bitwarden JSON (plaintext — behind destructive confirmation).
2. **Account-encrypted** JSON (EncStrings under the current user key;
   same-account restore) — the **default**.
3. **Password-protected** JSON: derive an export key via `MasterKey`/KDF
   (PBKDF2 600k default), emit salt/kdf params; restorable anywhere.

Security UX: encrypted is the default; the plaintext option requires an
explicit, destructive-styled confirmation ("This file contains every password
in plain text…"). Build export bytes, hand to `fileExporter`, drop the
plaintext IR/`Data` immediately; never log values.

## UI

- New `SettingsView` **"Data"** section: `Import` (gated on `session.canSync`)
  and `Export` navigation links.
- `ImportView`: format picker, per-format footer, `.fileImporter`, progress,
  result summary (imported/skipped/failed).
- `ExportView`: mode picker (encrypted default), export-password field for
  mode 3, plaintext confirmation, `.fileExporter`.
- macOS: also expose via File-menu commands. iOS: security-scoped URLs
  (`startAccessingSecurityScopedResource`).

## Security specifics

- Defensive parsing: hard input-size cap; CSV row/column/nesting caps; bounded
  `JSONDecoder`; no force-unwraps on untrusted input; typed errors, never a
  crash on hostile files.
- No secrets in logs/crash reports (route through the app's existing
  no-credential error discipline; report counts/reasons, never values).
- Prefer in-memory `Data` end-to-end; if `.1pux` unzip needs a temp path, use
  a protected temp dir and delete immediately; never write plaintext export to
  a temp path (write straight to the chosen destination).
- No pasteboard involvement.

## Testing

- New `WardenPortabilityTests`: round-trip (IR→bytes→IR; IR→encode→decode),
  decode synthetic real-export samples per format, encrypted-export→decrypt
  (+ wrong-password negative), and adversarial-parse (truncated/oversized/
  malformed → typed error, no crash). All headless, no server.
- Extend `scripts/setup_vaultwarden_fixtures.py` as needed for an end-to-end
  import→sync→decrypt→compare test in `VaultwardenIntegrationTests` under the
  existing `requireServer()`→`XCTSkip` (skip-on-CI) guard.

## Phased PR roadmap

- **PR1** — Foundations + Bitwarden JSON **export** (encrypted default +
  plaintext-with-confirmation). Creates the package, IR, `PortableFormat`,
  `VaultExporter`, `CipherDecoder`, the JSON exporter, `ExportService`/
  `ExportView`, the Settings "Data" section, the macOS entitlement, and the
  pbxproj registration. Plus `WardenPortabilityTests`.
- **PR1.5** — Password-protected export (KDF-derived export key).
- **PR2** — Bitwarden JSON **import**: `WardenClient.importCiphers` (bulk +
  fallback), `CipherEncoder`, `ImportCoordinator`, `ImportView`, folder plan,
  partial-failure summary, online-only gating.
- **PR3** — Generic CSV both directions: `CSVReader`/`CSVWriter` + Bitwarden CSV.
- **PR4** — Foreign CSV importers: LastPass, Apple Passwords, 1Password CSV.
- **PR5** — 1Password `.1pux`: `ZipReader` + `export.data` mapping.

## Open items / risks

- Verify Vaultwarden's `/ciphers/import` transaction behavior (atomic vs.
  best-effort).
- `.1pux` zip: Foundation-only reader (central directory + `Compression`
  DEFLATE) — the one genuinely novel bit of work.
- Confirm the dedupe heuristic (name+username+uri) before shipping import.
- Bulk chunk size / server size + rate limits to tune against real servers.
