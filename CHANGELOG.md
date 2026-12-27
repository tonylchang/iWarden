# Changelog

All notable changes to iWarden are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project
follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed

- **Sort and filter share one button on iPad.** Sorting, the type filter, and
  the tag filter now open from a single menu above the item list.

- **New license.** The source code is now under a noncommercial version of the
  MIT license, in place of the AGPL.

### Fixed

- **The list title fits again on iPad.** On iOS 27 the toolbar buttons squeezed
  "All Items" down to "Al...".

- **A selected item's initial is easy to see on the Mac.** Items without a
  website icon show their initial in white on the highlight, like the text.

## [1.3.5] - 2026-12-25

### Fixed

- **The Mac item list stays put when you click.** Scrolling past the
  highlighted item and clicking another one could make the list jump far past
  the item you clicked.

- **Opening an item from elsewhere shows it in the list.** Items opened from
  the menu bar, the Security Report, or a Favorites widget, and logins you just
  saved a verification code to, now scroll into view. If a search or filter
  would hide the item, iWarden clears it.

## [1.3.4] - 2026-12-25

### Added

- **Ed25519 passkeys.** Settings can now make Ed25519 the type for new
  passkeys. P-256 stays the default because it works in every Bitwarden app;
  other Bitwarden apps can't sign in with an Ed25519 passkey, and system
  credential exchange exports skip it. If a website doesn't offer the chosen
  type, iWarden uses the other one, and says so before saving an Ed25519
  passkey you didn't choose.

- **Fuller 1Password import.** `.1pux` files now bring in cards, identities,
  password items, SSH keys, and password history as their own types. Values
  iWarden has no place for become custom fields. SSH keys it can't convert,
  such as RSA keys in 1Password's own format, are kept as hidden fields.

### Changed

- **One full sync after updating.** The first time each account is unlocked,
  iWarden downloads its vault again to fill in password history. Until that
  finishes, online-only actions such as organization edits and attachments are
  unavailable. Personal edits still save and are sent afterward.

- **Less work when nothing changed.** Returning to the app or reconnecting now
  asks the server whether the vault changed before downloading it again. The
  Sync button still always downloads everything. AutoFill suggestions are
  rebuilt only when items change, and only while iWarden is turned on for
  AutoFill. The item list also responds faster in large vaults.

- **"Move to My Vault" needs a connection.** The shared original goes to the
  trash only after the server accepts the personal copy. If the reply is lost,
  the original stays, and trying again can leave a second personal copy.

- **Unknown item types are read-only.** An item type this version doesn't
  recognize can be viewed but not edited or deleted. Editing one used to
  rewrite it as a login.

- **Removing a passkey is easier to find.** Each passkey in a login has a
  visible delete button, in addition to the swipe and context menu actions.

### Fixed

- **Edits keep password history.** An update replaces the whole item on the
  server, and iWarden left the history out of edits made from its local copy,
  which erased it. History is now stored on the device and sent with every
  edit, keeping the five newest passwords. Edits still waiting to sync from an
  earlier version, or made before the first sync after updating, are combined
  with the server's history before they are sent. History that was already
  erased can't be recovered.

- **Moving items keeps more of their data.** "Move to My Vault" now carries
  passkeys, SSH keys, custom fields, and password history. Attachments still
  aren't copied, and the confirmation says so. Moving an item to an organization
  re-encrypts its attachment names and keys, and stops before sending anything
  if one can't be converted.

- **Merging duplicates waits for the server.** Organization copies are kept
  while the merged login is still waiting to sync, and iWarden asks you to
  merge them again afterward.

- **Several offline edits to one item arrive as one update.** The second edit
  no longer turns into a false "(offline edit)" copy.

- **Saving after a sign-in expires.** iWarden renews the session and retries
  the save once, and only if the server had accepted none of it. If the session
  can't be renewed, personal edits stay queued.

- **Items created offline keep working if a sync fails.** When a new item was
  sent but the sync after it failed, the item on screen kept a temporary ID, so
  deleting it had no effect on the server.

- **Large attachments have time to finish.** File transfers can run for up to
  4 hours instead of 90 seconds. A transfer that stalls for 30 seconds still
  stops.

- **Verification codes with an invalid period no longer crash the app.**
  Periods must be between 1 second and 1 day. Setup links outside that range
  are refused.

- **A clear message when the vault data can't be opened.** iWarden used to show
  the sign-in screen and then fail every sync with "Something went wrong." It
  now says so at launch, and asks you to update if a newer version upgraded the
  data on this device. If the problem was temporary, returning to iWarden opens
  the vault.

- **Sends and key rotation work with Vaultwarden 1.38.0.** That version
  requires details iWarden didn't send, so it refused every new Send and every
  change of the account's encryption key. Accounts with trusted devices, or
  with passkeys that unlock the vault, should still rotate their key in an
  official Bitwarden app.

- **A refused key rotation no longer locks you out.** If the server refuses to
  rotate the encryption key, iWarden checks that nothing changed, tells you what
  the server said, and leaves the vault open. If a rotation can't be confirmed,
  the account stays locked as before, but you can now sign out from that screen
  after a warning.

- **The Mac app survives a dropped SSH or command-line connection.** A client
  that disconnected early could close the app.

### Security

- **AutoFill compares IP addresses in full.** A login saved for `10.0.1.10` was
  also offered on `192.168.1.10`, because only the last two numbers were
  compared.

- **Stronger PIN protection.** New PINs use 32 MiB of memory for key
  derivation, up from 16 MiB. An existing PIN keeps working and gets the
  stronger setting when you change it.

- **The notification token stays out of URLs.** iWarden sends it in a request
  header, because URLs can end up in server logs. Self-hosted servers that
  don't accept the header (Vaultwarden before 1.29.2) still get it in the URL.

- **Stricter SSH and command-line sockets (macOS).** The agents refuse to start
  if they can't restrict their socket to your user account, and they never
  delete a file or socket they don't own.

- **No SHA-1 signatures from the SSH agent.** Requests to sign with an RSA key
  using SHA-1 are refused; SHA-256 and SHA-512 are unchanged.

## [1.3.3 and earlier]

These versions weren't listed separately, and some were TestFlight builds only.
This section covers the changes after 0.2.0 and before 1.3.4.

### Added

- **Set up verification codes from the system.** Choose iWarden under
  **Set Up Codes In**, then open a verification-code setup link. Review the
  service and account, then save it to an existing login or create a new one.
  Replacing a login's existing setup key requires explicit confirmation.

- **The system knows iWarden can create passkeys.** The app now declares it, so
  iWarden can be offered when a website or app asks you to create one.

- **A demo vault, no account needed.** The sign-in screen now offers "Try
  the Demo Vault": a seeded, read-only vault (logins, a card, an identity, a
  secure note, an SSH key, a passkey, a verification code, favorites, and
  folders) built entirely in memory under a fresh runtime key. It never
  contacts a server, writes nothing to disk, and publishes nothing to
  AutoFill, the widgets, or the SSH agent, so it can show what iWarden does
  without a Bitwarden or Vaultwarden account. A standing banner marks the
  session and exits back to sign-in.

- **Click any field to copy it.** In an item's detail view, clicking
  anywhere on a field row copies its value to the expiring clipboard, with
  the row's copy icon flashing to a checkmark as confirmation. Hidden
  fields and the password copy without revealing them; the verification
  code row copies the current code; the website row keeps its link, with
  the copy icon still one click away.

- **The app icon follows the accent (iOS/iPadOS).** Picking an accent now
  recolors the app icon to match: the same key mark on that accent's
  gradient, in all eight colors, swapped as real alternate Icon Composer
  icons and re-synced at launch so an accent picked before this feature
  catches up. Only an explicit pick moves the icon: fresh installs keep
  the neutral graphite icon alongside the grape default accent. The Mac
  deliberately stays graphite everywhere, because the OS has no persistent
  alternate-icon API, and a Dock-only runtime swap would flash at launch
  and clash with the surfaces that always show the bundle icon (Touch ID
  sheet, Finder, notifications). watchOS has no alternate icons and stays
  on the default.

- **Command-line tool (`iwarden`, macOS).** A CLI to script the vault:
  `list` / `get` / `status` / `lock`, `password` / `totp` (each a fresh
  Touch-ID-gated read), `type` (**auto-type** — post the login as keystrokes into
  the frontmost app, reaching what AutoFill can't: RDP/VMs/terminals), and
  `generate` (no vault needed), all with `--json`. Auto-type lives in the CLI on
  purpose — a sandboxed App Store build can't post cross-app keystrokes — and is
  gated by Accessibility permission plus a wrong-window refusal on top of the
  Touch ID reveal; `type --dry-run` previews the keystroke sequence without
  revealing or typing anything.
  **App-mediated:** a thin socket client of the running, unlocked app over a
  0600 App-Group Unix socket, mirroring the shipped ssh-agent's trust model —
  no credential, token, or key ever lives in the CLI process or on disk, and the
  app answers only while unlocked. Enabled from **Settings → Command-Line Tool**.
  Built so a future standalone (server-direct) backend drops in behind
  `--backend` without touching the command layer. Design + threat model in
  `docs/design/CLI.md`.

- **Vault health score.** The Security Report now leads with a 0–100 gauge —
  the share of your logins with no flagged issue — plus a rating (Excellent /
  Needs attention / At risk) and an "N of M logins healthy" line, so vault
  health reads at a glance. A login counts once even if it's both weak and
  reused; the score is offline-only (the opt-in breach check isn't folded in).
- **Verification codes (authenticator view).** A screen listing every login
  with a one-time-code (TOTP) seed — each with its live code, a countdown ring,
  and tap-to-copy — reached from the vault footer / More menu, so all your codes
  are in one place instead of one item at a time. Seeds decrypt once (into a
  generator held only while the sheet is open); the per-second tick recomputes
  codes without re-decrypting, and copies go to the 60-second expiring clipboard.
- **Large type.** A login's detail row and the generator gain a Large Type
  action that shows the password full-size and color-coded by character class
  (letters, digits, symbols) — for reading it aloud or typing it into another
  device, where `O`/`0` and `l`/`1` are easy to confuse. The value is passed in
  already-decrypted, held only while the sheet is open, and persisted nowhere.
- **macOS menu-bar quick access.** A status-bar `MenuBarExtra` to search the
  vault and copy a login's username, password, or verification code to the
  60-second expiring clipboard — or open the app, generate a password, or lock
  — all behind the same unlock gate as every other surface. It shows a locked
  state (with an *Open iWarden* button) until the vault is unlocked. The menu
  holds no secret material: it lists only non-secret item names, decrypts a
  field transiently straight to the clipboard on copy, and honors the
  master-password re-prompt flag (re-prompt items route into the app instead).
  Always shown when the app is running; a hide toggle is a follow-up.
- **Breach monitoring (Have I Been Pwned).** The Security Report gains an
  opt-in **Compromised Passwords** check against the HIBP *Pwned Passwords*
  database, using **k-anonymity**: each password is SHA-1'd on-device and only
  the first five hex characters of the hash are sent — never the password, the
  full hash, or the login. Requests use `Add-Padding` so response size reveals
  nothing, identical passwords cost one request, and results (the login plus
  its breach count, deep-linked to the item) are ephemeral. It is the only
  iWarden feature that contacts a host other than the user's own server, so it
  stays off until the user taps *Check for Breaches* and confirms a one-time
  consent.
- **Generator pattern templates.** A fourth password-generator mode,
  **Template**, generates a value that matches a site's exact format rule from
  a pattern of placeholder tokens: `A` uppercase, `a` lowercase, `9` digit,
  `#` symbol, `x` letter/digit, `*` any — and `\` escapes the next character to
  a literal. Anything that isn't a token passes through verbatim, so
  `Aaaa-9999` yields e.g. `Bxbd-3613`. CSPRNG-backed, with per-placeholder
  strength. The mode picker became a menu to fit the four modes.
- **Import and export (Milestone 3).** A new `WardenPortability` package plus
  export/import UI, all Apple-native (Foundation JSON/CSV + a Foundation-only
  ZIP reader; no third-party dependencies).
  - **Export**: Bitwarden JSON — account-encrypted (default), password-protected
    (PBKDF2-SHA256 600k → HKDF, matching Bitwarden's format), or unencrypted —
    and Bitwarden CSV. Plaintext formats sit behind a destructive confirmation.
  - **Import**: Bitwarden JSON (all three shapes), Bitwarden CSV, LastPass CSV,
    Apple Passwords / iCloud Keychain CSV, and 1Password (CSV and `.1pux`).
    Foreign importers preserve unmapped columns as custom fields; each format
    validates a signature column so a mismatched file is rejected rather than
    mapped to garbage. An optional opt-in "skip items already in my vault"
    de-duplicates on re-import (matched by name + username + URI).
  - Import uses the bulk `POST /ciphers/import` endpoint with a per-item
    `createCipher` fallback when the server doesn't support it.
  - Re-import de-duplication: an opt-in "skip items already in my vault" toggle
    matches on name + username + first URI (case-insensitive).
- **Passkeys (Milestone 3).** Full WebAuthn/FIDO2 passkey support in a new
  `WardenPasskey` package (Foundation + CryptoKit only): CBOR/COSE encoding,
  P-256 credentials, and Bitwarden's AAGUID / `fido2Credentials` format, so a
  passkey created in iWarden also works in the user's other Bitwarden clients.
  - **Assertion**: sign in to a site with a stored passkey through AutoFill.
  - **Registration**: create a passkey through AutoFill; it is stored as a new
    login and syncs. The private key is generated on-device and only ever
    leaves as ciphertext inside the cipher.
  - **Management**: a login's passkeys are shown in item detail and can be
    removed there (swipe or context menu, with confirmation).
- **Vault UX**: the search field auto-focuses when the vault opens (macOS),
  item detail shows an absolute "last updated" timestamp, and a toolbar filter
  menu narrows the list to any combination of item types at once.
- **File attachments (Milestone 3).** Attach files to vault items with
  Bitwarden-compatible crypto: each attachment gets its own key wrapped by the
  user key, and content travels in the binary `EncArrayBuffer` form. Add from
  item detail (up to 500 MB), download-and-save with on-demand decryption,
  and remove with confirmation. Attachment metadata is cached for offline
  listing; content is never cached. Verified byte-identical against
  Vaultwarden by an automated live round-trip test.
- **Tags.** Items tagged via the reserved `tags` custom field
  (comma-delimited, encrypted like every field; the convention other
  clients preserve on edit) now surface: a Tags section in the sidebar
  filters the vault, item detail shows tag chips, and tags on org-shared
  items decrypt under the org key. Tags authored by hand in any Bitwarden
  client light up immediately. The editor has a Tags field (comma-
  separated): the reserved field is managed by the tag UI — hidden from
  the custom-field rows, canonicalized and written first on save, cleared
  when the last tag is removed — new custom fields named `tags` are routed
  into the tag set instead of duplicating it, and pre-existing duplicate
  fields are left untouched. Polish: the editor autocompletes from the
  known-tag list, tapping a chip in item detail jumps to that tag, and a
  toolbar tag filter narrows with AND semantics alongside the type filter
  and search.
- **Notes Markdown (display-only).** Notes render inline Markdown (bold,
  italic, code, strikethrough) through Apple's parser under the accepted
  security review: links and image references are stripped after parsing
  (inert by construction — nothing to tap, nothing to fetch), the editor
  and stored payload stay raw text, a "Copy Notes" action puts the exact
  stored bytes on the expiring clipboard, and a raw/rendered toggle shows
  the source. Oversized or unparseable notes fall back to plain text.
- **Share extension.** "Save to iWarden" in the system share sheet: sharing
  a page prefills a new-login form (URL + page title), the normal unlock
  gate applies, and the login is written online to the vault and mirrored
  into the local cache so it AutoFills immediately — no app launch needed.
  Every screen carries a visible dismissal (the AutoFill dead-end lesson,
  applied from day one), and the sandboxed extension ships with its network
  entitlement from the start.
- **Organizations and collections (Milestone 3).** Items shared from an
  organization decrypt and display: the user's RSA-wrapped org keys
  unwrap at unlock (online and offline — the wrapped keys and private key
  live in the encrypted cache), a Collections section appears in the
  sidebar. Shared items can be edited and moved between collections when
  the user's collection permissions allow it (gated on org key availability
  and a writable collection); items in read-only collections are marked
  with a "Shared (read-only)" badge. An org whose key can't be unwrapped
  shows its items as undecryptable rather than ever trying the wrong key.
  Shared logins also AutoFill: the extension unwraps org keys from the
  cache and decrypts a shared login's password under its org key at fill
  time. Verified live against a Vaultwarden fixture org created by the
  independent Python implementation.
- **Bitwarden Send — text Sends (Milestone 3).** Share text through an
  expiring encrypted link: the decryption key travels only in the link's
  fragment (the server never sees it), recipients need no account, and an
  optional password (PBKDF2-hashed client-side) and view limit gate access.
  Create/copy-link/list/delete from the vault sidebar; the copied link
  self-clears from the clipboard after 60 seconds. Key derivation is pinned
  against independent reference vectors and the full lifecycle — including
  anonymous access with only the link secret — is live-verified against
  Vaultwarden, and the key derivation matches the deployed web-vault
  client's `makeSendKey` byte-for-byte. File Sends are also implemented
  (file picker, 500 MB limit); the file-Send live lifecycle test requires
  the trusted HTTPS fixture.
- **App Intents / Siri Shortcuts.** Four zero-setup actions: Generate Password
  and Generate Passphrase (background, never touch the vault; the result
  chains in Shortcuts and is never spoken), Lock Vault (background, for
  automations), and Search Vault (opens the app with search pre-filled; the
  unlock gate is unchanged). No intent returns vault contents to Shortcuts.
- **SSH key item type + ssh-agent (macOS)** [security-gated;
  `docs/design/SSH_AGENT_SECURITY.md`]. A first-class SSH-key item (Bitwarden
  cipher type 5, showing the public key and fingerprint; the private key is
  never displayed or copyable) and an **in-process ssh-agent** on a Unix socket
  in the App Group container. Point a terminal at it with
  `SSH_AUTH_SOCK=…/ssh-agent.sock` and `ssh`/`git` sign through iWarden.
  - **Read + sign only**: the agent lists identities and signs; add/remove/lock
    are refused, so the socket can never mutate the vault. A correct agent
    returns signatures, not keys — the private key never crosses the socket.
  - **Confirm-on-use**: every signature needs a fresh Touch ID approval naming
    the key, with no caching. A locked vault lists nothing and signs nothing.
  - Ed25519 + ECDSA P-256 via CryptoKit (RSA/P-384 and a standalone helper
    deferred). Socket is 0600, user-owned, with a no-hijack startup check and a
    hostile-input-safe framing parser. Crypto is reference-vector tested against
    `ssh-keygen`; the whole flow was verified on real Touch ID hardware.
  - SSH keys are cached (**schema V8**) so the agent serves them from a
    cache-rebuilt session after an offline unlock. macOS only; the iOS item type
    is view/store.
- **Apple Watch TOTP app** [security-gated;
  `docs/design/APPLE_WATCH_TOTP_SECURITY.md`]. A watchOS companion app that
  shows verification codes for vault logins on the wrist. Remote-viewer
  design: the Watch holds no seed, key, or vault data — it asks the paired
  iPhone over WatchConnectivity, and the phone answers **only while its vault
  is unlocked**, returning the computed code, never the seed. Codes are
  fetched per item with a live rotation countdown and are wiped the moment
  the watch app leaves the foreground (wrist-down); a locked phone yields
  "Unlock iWarden on your iPhone." Complications were rejected by the
  security review (they render outside the unlock gate and persist in
  snapshot archives). Verified on physical hardware.
- **Usability round (July 2026).** A screen-by-screen usability and flow
  review of every surface, then the
  fixes:
  - **iPhone tab bar**: compact width now uses a system tab bar (Vault /
    Generator / Send / Settings) instead of hiding the global actions behind
    the sidebar footer; the appearance picker moved into Settings.
  - **Trash view**: a conditional Trash collection in the sidebar with
    per-item Restore and Delete Permanently and the 30-day auto-purge note —
    recovering a trashed item no longer requires another Bitwarden client.
  - **macOS keyboard shortcuts**: menu-bar Item commands — Copy Username
    ⇧⌘U, Copy Password ⇧⌘C, Copy Verification Code ⇧⌘T — plus ⇧⌘G for the
    generator; sheets honor Return/Escape; the vault window gets a real
    default size on unlock; menu and toolbar "New Item" agree while offline.
  - **Generator**: an in-memory history of generated values (cleared on
    lock, never persisted) and a strength label on the current output.
  - **Sort by last used**: a locally tracked last-used timestamp
    (fill/copy/view; metadata only, per-profile, never synced) joins the
    sort menu.
  - **AutoFill extension**: an empty or non-matching vault can create the
    login inline, prefilled from the requesting service, instead of
    dead-ending; search also matches URLs/domains; the passkey picker gains
    search and inline retry; a PIN lockout switches to the master-password
    field automatically.
  - **Share extension**: PIN unlock (parity with AutoFill); both extensions
    show "still opening" copy on slow vault opens.
  - **Security Report**: finding rows now open their items directly.
  - **Item detail and editor**: rebalanced detail toolbar (Favorite, Edit,
    More); CVV and SSN masked in the editor; a strength meter under the
    editor's password field; linked custom fields name their target; byte
    counts drop spurious decimals.
  - **Login/unlock**: the 2FA challenge scrolls into view; the system
    password-manager popover no longer offers to fill iWarden's own unlock
    secrets; disabled primary buttons render disabled.
  - **Settings and widget**: an About row (version/build); Devices offers
    Log Out All Sessions; the widget's empty state opens the app, and
    truncated favorites show "+N more".

### Changed

- **Faster vault list and search.** Typing in search, scrolling, and opening
  items do less repeated work, which matters most in large vaults.

- **Search ignores accents.** Searching for "cafe" now finds "café" in the
  vault, the menu bar, and AutoFill. Search was already case-insensitive.

- **Grape is the new default accent; graphite is the shipped icon.** The
  default accent moves from teal to grape (`#8A3FD1` light / `#B478F0`
  dark) across the `AccentChoice` default and the static `AccentColor`
  assets (app and watch), while the primary app icon and its rendered set
  (App Store 1024, mac sizes, watch) ship in neutral graphite (`#4A5568` /
  `#9AA6B8`). The two are deliberately decoupled: surfaces that can never
  follow the picker (macOS's Touch ID sheet above all, which always badges
  the bundle icon) stay a neutral gray that sits next to any accent. The
  marketing site moves off teal onto the grape ramp, with accents, brand
  tile, and neutrals re-tinted to match. Teal remains in the accent
  picker; a previously picked accent is unaffected.

### Fixed

- **Selecting an item starts with a clean detail view.** Parts of the previous
  item's view could carry over, and on the Mac the list could scroll the item
  you clicked out of sight.

- **AutoFill no longer opens with "Face ID unlock failed" already on
  screen.** The extension requested the biometric prompt from inside
  `prepareCredentialList`, before the system had presented its sheet, and
  LocalAuthentication refuses to show UI for a context that is not yet
  visible. That refusal is a non-cancel `LAError`, so the unlock screen
  appeared with the failure text pre-painted and a tap on "Unlock with
  Face ID" was needed to get the prompt at all. The auto-prompt now fires
  from the unlock view's appearance (the same timing the app's lock screen
  uses), and a prompt that was dismissed or could not be shown
  (`appCancel`, `notInteractive`, `invalidContext`) leaves the screen
  untouched; genuine biometric failures still report.

- **A server address typed without `https://` now works.** The self-hosted
  Server URL field rejected `vault.example.com` as malformed and demanded a
  scheme, which is exactly what nobody types on a phone keyboard. A bare
  host (with or without a port) is now read as `https://` + host; explicit
  `http://` is still refused for anything but localhost, so the change adds
  no cleartext path. This is what stopped App Review from signing in to the
  demo server on Aug 25, 2026. The error text now names the expected form.

- **AutoFill search is visible.** The credential and passkey pickers have
  always filtered by name, username, and URL, but the search field was
  effectively undiscoverable: on iOS it stayed collapsed in the navigation-bar
  drawer until the list was dragged down, and on macOS it attached to a window
  toolbar the extension panel doesn't have, so it never rendered at all. The
  field is now pinned visible on iOS and drawn as an in-content search bar at
  the top of the macOS panel.
- **Re-prompt no longer flashes the privacy shield over the item.** Opening a
  master-password-re-prompt item presents the system Touch ID dialog, which
  resigns the app active — which had slammed the app-switcher privacy overlay
  (a blank panel with a lock glyph) over the whole window while the prompt was
  up, so the item's own "Protected Item" gate never showed. The overlay is now
  suppressed for the duration of the app's own authentication prompt; capture
  exclusion (`sharingType = .none`) is unaffected and stays on throughout.
- **VoiceOver can focus a Verification Codes row.** The row collapses its
  contents into one accessibility element (`children: .ignore`), which dropped
  the underlying button's role — so on macOS VoiceOver skipped the row entirely.
  It now re-declares `.isButton`, so VoiceOver lands on it and reads the name,
  username, and the code (digits spoken individually) with its countdown.
- **macOS screen-capture privacy.** While the vault is unlocked, every app
  window and sheet is excluded from window-server capture
  (`NSWindow.sharingType = .none`) — screenshots, screen recording, screen
  sharing, and backgrounded Mission Control — in addition to the on-screen
  shield overlay when the app isn't frontmost. This closes an exposure where a
  backgrounded window (e.g. an open attachment preview) was visible in Mission
  Control. Known macOS limit: Mission Control invoked directly from the active
  window still shows the live vault (no public API overrides it).

### Security

Findings from a full security audit of the crypto, network, AutoFill, state,
and input-handling layers. Key derivation, keychain protection classes,
encrypt-then-MAC, the KDF-downgrade pins, and the zero-knowledge boundary all
held; these are the gaps around them.

- **AutoFill matched credentials across registrants on ~150 ccTLDs
  (critical).** `PublicSuffixList` derived its rules from a hand-written
  cross-product of 28 second-level labels × 66 countries. Spain was not among
  them, so `com.es` was never treated as a public suffix and a credential saved
  for `mibanco.com.es` was offered — ranked first — on `evil.com.es`, an
  open-registration domain costing about $10. The same held for `com.co`,
  `co.at`, and the free `eu.org`, and for free dynamic DNS (`duckdns.org`,
  `hopto.org`) and regional cloud endpoints (`s3.<region>.amazonaws.com`,
  `blob.core.windows.net`, which all collapsed to `amazonaws.com` /
  `windows.net`). This fired under the `.domain` rule — the default for every
  URI — so no misconfiguration was required. The list's own header argued it
  "errs on the side of more segmentation, which fails safe"; that holds for
  over-generation but not for omission, which fails **open**. Replaced with the
  real publicsuffix.org list, vendored verbatim (ICANN + PRIVATE sections) and
  parsed lazily, plus `scripts/refresh_public_suffix_list.sh` and
  table-driven regression tests. See `docs/design/PUBLIC_SUFFIX_LIST.md`.
- **A ~5 KB WebSocket frame crashed the app (high).** `MessagePack.read`
  recursed once per nesting level with no depth cap — the breadth channel was
  capped right beside it, the stack channel was not. Repeated `0x91` overflowed
  the 512 KiB stack of a cooperative-pool thread and killed the process with an
  uncatchable SIGBUS; since the push socket reconnects on every unlock and
  foreground, a hostile server could do this on every launch. Added a depth
  budget and set `maximumMessageSize` to 64 KiB. Same fix applied to the CBOR
  decoder, which had the same shape (latent — no production path decodes CBOR
  yet) plus an unbounded array/map pre-allocation.
- **`startsWith` URI matching widened past the authority (high).** It was a raw
  string prefix, and `normalized()` strips the trailing slash — so a carefully
  saved `https://good.com/` was a prefix of `https://good.com.evil.com`. Now
  requires an identical host[:port] and a prefix ending on a URL delimiter.
- **Match-rule hardening.** `regex` matches must now start at position 0 and
  span the authority (an unanchored pattern was satisfiable from the query
  string); `domain`/`host` refuse an `https` → `http` downgrade; a backslash in
  the authority fails closed, since WHATWG and RFC 3986 disagree about the host.
- **Clipboard.** On macOS the 60-second clear was a `DispatchQueue` closure
  inside the process, so quitting or crashing within the window left the
  password on the pasteboard indefinitely; it now also clears on app
  termination and on vault lock, uses a wall-clock deadline so sleep cannot
  stretch the window, and writes with `.currentHostOnly` to keep the item off
  Universal Clipboard. Revealed secrets are no longer `.textSelection`-enabled:
  the system Copy that enabled bypassed the expiring/local-only path entirely.
- **Server-driven logout is now scoped.** A `LogOut` push called `signOut()`,
  which wipes the cache, tokens, quick-unlock enrollment, and queued offline
  writes of *every* account — so a hostile self-hosted server used by one
  account could destroy an unrelated account's local state on another server.
  It now honours the payload's `UserId` and affects only the account whose
  socket delivered it.
- **Response size limits now bound allocation, not just parsing.**
  `session.data(for:)` fully buffered the body before the cap was checked;
  responses stream through a bounded reader that aborts mid-download, and
  attachment downloads (previously with no pre-check at all, and permitting
  cleartext `http`) go through the same path.
- **Import and export.** Import files can no longer set an unbounded PBKDF2
  iteration count (4.29 billion rounds froze the UI for ~24 minutes, and the
  derive ran *before* the password was validated); parsing moved off the main
  actor behind a file-size pre-check; exported CSV neutralizes spreadsheet
  formula injection, with the exact inverse in the Bitwarden CSV importer so
  round-trips stay lossless; and RSA components in an SSH key are bounded
  before the quadratic CRT derivation.
- **iPad multi-window app-switcher exposure.** The privacy shield covered only
  the first foreground scene, leaving every other window's snapshot showing the
  unlocked vault. Now per-scene, on scene-level notifications.
- **macOS auto-lock now fires while away.** The idle tick skipped every check
  while the screen was locked or the machine asleep, so the timeout was only
  *evaluated* on return — the vault key and decrypted items stayed resident for
  as long as the Mac sat locked, which is precisely the stolen-device case.
- **At-rest metadata.** The favicon cache wrote one `<domain>.png` per vault
  domain — a plaintext index of every site the user had credentials for, beside
  a store that deliberately keeps URIs as ciphertext — and nothing ever deleted
  it, so it outlived sign-out. Filenames are now digests and the cache is
  cleared on sign-out and account removal. The favorites widget sidecar is
  excluded from device backups, matching the vault store beside it. Removing an
  account now also purges its entries from the OS AutoFill identity store.
- **AutoFill correctness.** A targeted passkey assertion matched on credential
  id alone, ignoring the requested relying party; a login whose password failed
  to decrypt filled the empty string instead of failing closed. Locking now
  cancels in-flight sync work that captured the session, so the key is actually
  released rather than held until the network call ends. The SSH agent's
  identity listing no longer discloses vault item names to any local process,
  and emergency-access confirmation scrubs its copy of the user key.

## [0.2.0] - 2026-07-09

The first tagged release. It delivers **Milestone 1** (the iOS and iPadOS core
client) and **Milestone 2** (the native macOS app), together with a full
security-audit hardening pass across the crypto engine, key custody, network
client, local cache, AutoFill matcher, and app lifecycle.

### Security

- **KDF pinning against post-login downgrade.** Prelogin is unauthenticated,
  so beyond the absolute `KdfBounds` floor a MITM could report weaker (but
  still in-bounds) KDF parameters on a later sign-in of an established
  account to capture a cheaper-to-crack authorization hash. A sign-in whose
  reported KDF is weaker than the parameters cached at a prior login is now
  refused. A legitimate KDF *type* change is still allowed.
- **KDF downgrade defense.** Server-reported KDF parameters are now bounded to
  a safe range (`WardenAPI.KdfBounds`): PBKDF2 iterations must be ≥ 100,000
  (Bitwarden's pre-2023 client default; prelogin is unauthenticated, so the
  legacy 5,000 floor left a MITM downgrade worth ~120× in offline cracking
  cost) and Argon2id parameters must fall within Bitwarden's accepted limits.
  A malicious or man-in-the-middled server can no longer downgrade key
  derivation to a brute-forceable cost, and absurd parameters can no longer
  exhaust memory. Already-cached accounts still unlock offline regardless.
- **In-memory key hygiene.** `MasterKey` and `SymmetricCryptoKey` are now
  backed by `SecureBytes`, which zeroes its buffer (via `memset_s`) when the
  key is released — e.g. on vault lock — instead of leaving key bytes in freed
  heap memory. Crypto operations consume keys through `ContiguousBytes`
  without intermediate `Data` copies, and owned intermediate key buffers
  (KDF outputs, unwrapped key material) are scrubbed after use. Biometric/PIN
  enrollment hands the key to the keychain layer through
  `withKeyMaterial(_:)`, which scrubs its single transient copy instead of
  leaving unscrubbed accessor copies behind. Best-effort by design: plaintext
  held in `String` (decrypted fields, TOTP seeds) remains out of reach.
- **AutoFill no longer decrypts every password at unlock.** The extension
  decrypts only ranking fields (name, username, URIs); the password of the one
  credential the user picks is decrypted at fill time, shrinking the window in
  which vault passwords exist as plaintext in memory.
- **Regex URI matching is cost-bounded.** A catastrophically backtracking
  pattern (e.g. from a shared vault item) previously could hang the AutoFill
  extension until the system killed it; matching now enforces pattern/subject
  size caps and a wall-clock budget, failing closed on exhaustion.
- **Response size cap enforced on the actual body.** The 50 MB response limit
  now also checks the buffered size, not just the (spoofable, often absent)
  declared Content-Length.
- **Vault item website links restricted to http/https.** A stored
  `javascript:`/`data:` URI renders as text instead of a tappable link.
- **Public-suffix-aware AutoFill matching.** The credential matcher now computes
  the registrable domain using a public suffix list, so a credential stored for
  `mybank.co.uk` is no longer offered on `phish.co.uk` (and likewise for
  `*.github.io`, `*.herokuapp.com`, and other shared suffixes). Host extraction
  fails closed: an unparseable or bare-suffix identifier yields no match instead
  of matching broadly.
- **Per-URI match types honored.** Bitwarden's per-URI match setting — including
  `never` — is now persisted and enforced by both AutoFill and QuickType, and is
  echoed back on edits instead of being silently dropped.
- **PIN unlock attempt limiting.** PIN unlock now enforces a persistent
  consecutive-failure limit; after the limit is reached, PIN unlock is disabled
  and the master password is required. A malformed/tampered wrapped-key blob is
  distinguished from a wrong PIN and does not count against the limit. Wrapped
  KDF parameters read from storage are bounded to prevent an allocation DoS.
- **App-switcher snapshot privacy now covers sheets.** The privacy shield is
  rendered in a dedicated high-level window, so plaintext secrets in presented
  sheets (item editor, generator) no longer appear in the app-switcher snapshot.
- **Two-factor "remember this device" token cleared on sign-out**, so a later
  login from the device is challenged for a second factor.
- **Auto-lock hardened against clock manipulation.** The idle timer uses a
  monotonic clock; moving the device clock backward can no longer defer a lock.
  With the "Immediately" timeout, the in-memory vault key is now dropped when the
  app is backgrounded rather than on return.
- **Encrypted vault cache excluded from iCloud/iTunes backups** and marked with
  an explicit file-protection class, so the wrapped key and KDF parameters do
  not leave the device via backups.
- **Cleartext `http://` self-hosted servers rejected** for any non-loopback host
  (`ServerEnvironment.selfHosted(validating:)`), preventing credentials from
  transiting in the clear.
- **Server-supplied identifiers validated before use in request paths**, so a
  malicious sync response cannot redirect an authenticated request to another
  endpoint.
- **Timing-safe key comparison.** `MasterKey` and `SymmetricCryptoKey` now use
  constant-time equality for secret key material.

### Fixed

- **macOS item editor: fields and websites could not be removed** — deleting a
  custom field or website URI while editing on macOS didn't take.
- **macOS appearance selector** floated mid-window on the empty detail pane and
  produced a mixed light/dark window when returning to the System appearance;
  it now sits flush in the window's bottom-right corner and tracks appearance
  correctly.
- **Biometric unlock could not be re-enabled after a Face ID re-enrollment**:
  the invalidated keychain item lingered in a state invisible to deletes but
  colliding with adds. The recreate path now retries through it, and any
  remaining failure surfaces its Keychain status instead of silently
  snapping the toggle off. (Found by the on-device checklist.)
- **Login form fields could sit under the keyboard on iPhone**; the focused
  field now scrolls into view.
- **TOTP crash on 10-digit codes.** Computing `10^digits` for a synced item with
  `digits = 10` overflowed `UInt32` and crashed the app when rendering the code.
  The truncation modulus is now computed in a wider type, the parser rejects
  out-of-range digit counts, and pre-epoch dates and non-positive periods no
  longer trap.
- **Fresh-install auto-lock default.** A new install now correctly defaults to a
  5-minute timeout instead of "Immediately" (an absent preference had collided
  with the `Immediately` raw value).
- **Refresh-token expiry is distinguished from transient failures**, so a
  revoked session logs out while a temporary server error is left retryable.
- **Corrupt persisted KDF values throw** instead of trapping the process
  (including the AutoFill extension) on a narrowing conversion.

### Changed

- **Biometry-gated keychain items are recreated on write** instead of
  updated: `SecItemUpdate` cannot change `kSecAttrAccessControl`, and value
  updates on ACL items demand authentication — the old path could fail,
  prompt unexpectedly, or keep a stale ACL after biometric re-enrollment.
  The delete/add window fails safe (quick unlock absent, re-derivable).
- **AppModel split into services.** `SessionService`, `UnlockService`,
  `SyncService`, and `VaultService` are stateless and return values;
  AppModel remains a thin @Observable coordinator with an unchanged
  view-facing surface.
- **CI moved to Xcode Cloud** (shared scheme + `iWarden.xctestplan` for the
  app test targets; `ci_scripts/ci_post_clone.sh` runs every package's tests
  via `swift test`); GitHub Actions retains the weekly crypto differential
  job and a per-PR package test workflow. Copy/reveal icons in item detail
  rows are smaller and secondary-colored.
- The network client uses a private, ephemeral `URLSession` with explicit
  request/resource timeouts and no on-disk cache, and rejects responses that
  declare an oversized body.
- Keychain writes are atomic (add-or-update) rather than delete-then-add,
  removing a window where a crash could lose the refresh token.
- The AutoFill extension's PIN unlock now runs the Argon2id KDF genuinely off
  the main actor, so it no longer freezes the extension UI.
- The password generator accepts `minimumNumbers`/`minimumSpecial` of `0`
  ("allowed but not required"), matching Bitwarden's option semantics.
- The on-disk cache now uses a versioned SwiftData schema with a migration plan.
- Failures to apply file-protection/backup-exclusion hardening to the vault
  cache are now logged instead of silently swallowed, and the deliberate
  `completeUntilFirstUserAuthentication` protection class is documented in
  code.
- The keychain access-group probe item is deleted after the app-identifier
  prefix has been resolved, leaving no residue in the keychain.
- New-device-verification detection also recognizes snake_case server wording.

### Added

- **Native macOS app (Milestone 2).** A native SwiftUI Mac app sharing the iOS
  codebase and the five Warden packages — not a Mac Catalyst port. Core scope
  mirrors v1: sign-in with 2FA, vault browse/search/edit, sync, encrypted local
  cache, Touch ID and PIN quick unlock, the password generator, and clipboard
  auto-clear via `NSPasteboard`.
- **macOS AutoFill credential provider** for Safari and system Passwords,
  reusing the shared WardenVault extension model and view.
- **macOS auto-lock keyed to the platform lifecycle** — the vault locks on
  screen lock, sleep, and the configured idle timeout.
- **Menu bar commands and keyboard shortcuts** for common actions on macOS.
- **Window hide-on-inactive privacy** on macOS, the platform-appropriate
  replacement for the iOS app-switcher snapshot shield.
- **Layered app icon** built in Icon Composer, supporting light, dark, tinted,
  and clear appearances.
- **Master-password re-prompt.** Items flagged with Bitwarden's re-prompt
  now require re-authentication (device-owner: biometrics or passcode)
  before they are revealed in the app or filled by AutoFill, even with the
  vault unlocked; the flag is also editable in the item editor. Fails closed
  on a device with no passcode.
- **Multiple website URIs per login**, each with its own Bitwarden match
  type (base domain, host, starts-with, exact, regex, never), editable in
  the item editor — previously only the first URI was editable and extras
  round-tripped invisibly. Improves AutoFill match accuracy.
- **Custom fields.** The item editor can add, edit, and delete custom fields
  as cleartext (text) or sensitive (hidden, masked like passwords) values;
  the detail view shows them with reveal/expiring-copy for hidden fields.
  Boolean and linked fields created by other clients display read-only and
  round-trip verbatim. Fields now persist in the offline cache too
  (schema V2, lightweight migration) — previously they only existed on
  freshly synced sessions.
- **RSA keypair decryption.** `RsaPrivateKey` unwraps the PKCS#8 private key
  delivered at login with the user key (including a minimal DER unwrapper,
  since `SecKeyCreateWithData` wants PKCS#1) and decrypts RSA EncStrings
  (types 3/4, OAEP SHA-256/SHA-1) — the primitive organization key sharing
  builds on. Deprecated HMAC variants (types 5/6) are refused, matching
  Bitwarden's SDK. Verified against a live Vaultwarden-generated key; not
  held in the session until organizations land, per the memory-hygiene
  posture. This closes the last unimplemented Milestone 1 crypto criterion.
- **Quick-unlock offer on first unlock.** The first unlocked session shows a
  one-time sheet offering Face ID/Touch ID and PIN unlock together. Both are
  strictly opt-in — nothing is enrolled without the user's say-so — and the
  controls mirror Settings, which stays the source of truth afterwards.
- **Monogram item icons.** Vault entries (app list, detail header, AutoFill
  picker) show the entry's initial on a stably-colored tinted square — the
  privacy-preserving alternative to favicon fetching, which would leak vault
  domains off-device.
- **Favorites filter** in the vault list's filter menu, which now also
  appears for accounts without folders.
- **App test suites.** `iWardenTests` (snapshot tests via an in-repo,
  Apple-native tolerance-based comparator; references under `__Snapshots__/`,
  re-recorded with the `iWarden-RecordSnapshots` test plan) and
  `iWardenUITests` (login screen validation everywhere, plus a full
  sign-in → PIN offer → lock → unlock round trip against the fixture
  Vaultwarden, self-skipping without it). The AutoFill extension's model and
  view moved into WardenVault, where `ExtensionModelTests` covers its
  unlock/rank/direct-fill/on-demand-decrypt flows against an in-memory vault.
- **Continuous crypto differential checking.** A weekly GitHub workflow
  cross-checks the Swift Argon2id and BLAKE2b against the compiled upstream
  C reference implementations over randomized inputs
  (`scripts/check_crypto_references.sh`, `warden-crypto-vectors`).
- **docs/THREAT_MODEL.md** documenting the rationale, assurance story, and
  accepted risks for the custom Argon2/BLAKE2b and the best-effort memory
  scrubbing boundary; **docs/XCODE_CLOUD.md** with the CI setup walkthrough.
- **Email two-factor login.** A manually entered code was always submitted as
  authenticator TOTP (provider 0), so email-2FA accounts were rejected even
  with a correct code. The login flow now reads the challenge's provider list,
  lets the user pick between authenticator and email when both are offered,
  submits the code under the right provider id, and requests the emailed code
  via `two-factor/send-email-login` (with resend) — servers do not reliably
  send it unprompted. Email-only accounts get the code requested automatically
  when the challenge appears.
- Regression and adversarial tests across all packages: KDF-bounds enforcement,
  lookalike/multi-part-TLD and userinfo AutoFill matching, PIN lockout, TOTP
  overflow, `http://` rejection, on-disk cache hardening, and per-URI match
  handling.
- ~~GitHub Actions CI running the unit tests of all five packages on every push
  and pull request~~ — superseded: CI moved to Xcode Cloud (see above);
  GitHub Actions retains the weekly crypto differential check and a per-PR
  package test workflow (integration tests still run locally against the
  fixture Vaultwarden container).
- Public-suffix snapshot extended with current multi-tenant hosting platforms
  (ngrok, trycloudflare, webflow, readthedocs, Amplify, Streamlit, Hugging
  Face Spaces, Deno Deploy, Supabase), with a pinned test asserting every
  known-hostile suffix stays segmented.
- A ReDoS regression test proving a catastrophic regex fails closed within the
  match budget.
