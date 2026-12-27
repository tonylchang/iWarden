# Home Screen and Lock Screen Widgets — Security Review

Status: review conducted 2026-07-17. `FEATURES.md` lists "Home Screen and
Lock Screen widgets for favorite items or TOTP codes" as an M4 candidate
under Apple Ecosystem Depth; this document is the security design review
that decides whether that feature can exist under the posture in
`CONTEXT.md` (confidentiality over implementation speed, no leaking of
sensitive metadata, no added attack surface without clear benefit) and the
stack rules in `STACK.md` (Apple-native only). The candidate framework is
WidgetKit — there is no other Apple-native way to put content on the Home
or Lock Screen — so this review is really about whether vault content can
survive contact with WidgetKit's execution and persistence model.

## How widgets actually run

Facts about WidgetKit that drive everything below:

- A widget is a **separate extension process** the *system* launches on its
  own schedule. It has no interactive UI: it cannot present an unlock
  screen, cannot evaluate an `LAContext` biometric prompt, and gets a
  strictly budgeted number of timeline refreshes per day (tens, not
  thousands — nowhere near one per 30 seconds).
- The widget does not render live. The extension produces **timeline
  entries**, which WidgetKit **archives to disk** in system-owned
  containers, along with pre-rendered snapshots, so the Home/Lock Screen
  can draw the widget without waking the extension. Whatever data an entry
  carries is persisted in plaintext by the system, in files the app cannot
  choose a file-protection class for, cannot exclude from backup, and
  cannot deterministically delete (contrast `VaultStore.hardenStoreFile`,
  which does exactly those things for the app's own cache).
- Rendered content displays **regardless of the app's state**: Home Screen
  widgets to anyone holding the *device-unlocked* phone, Lock Screen
  (accessory) widgets on raise-to-wake **before any authentication**.
  Opt-in redaction exists (`.privacySensitive()` masks marked views while
  the device is locked), but it is display-side only: it does nothing
  about the plaintext in the archives, and it lifts on device unlock —
  which is not vault unlock. On macOS (in scope since M2), desktop
  widgets render whenever the desktop is visible.
- Data flows one way: since the widget process cannot unlock anything, the
  **app must hand it plaintext** (App Group file, shared `UserDefaults`,
  or a non-interactive Keychain item) for the widget to have anything to
  show while the vault is locked — which is most of the time.

## What the unlock gate currently guarantees

The feature must be measured against invariants the codebase actually
maintains, not against what other password managers ship:

- `AppModel` is a strict state machine (`signedOut` / `locked` /
  `unlocked`). `lock()` "drops key material and plaintext from memory";
  the default timeout is five minutes, and `.immediately` drops the key
  the moment the app backgrounds (`sceneDidEnterBackground`). macOS locks
  on screen lock, sleep, session switch, and idle (`MacAutoLock`).
- The cache is **EncString ciphertext at rest** (`VaultStore`), hardened
  with `completeUntilFirstUserAuthentication` and backup exclusion. No
  plaintext vault content is ever written to disk by the app.
- The user key exists unwrapped only transiently, and only after
  biometry, PIN (attempt-limited), or the master password
  (`VaultKeyStore`, `VaultUnlocker`). There is deliberately no
  non-interactive path to the key.
- `PrivacyScreen` shields the UI before the app-switcher snapshot is
  captured, because even a *system screenshot* of unlocked content was
  judged unacceptable.
- Precedent: the App Intents feature shipped (2026-07-16) with a recorded
  exclusion of "any intent returning vault contents (item entities,
  passwords, TOTP) to the Shortcuts ecosystem", and even Search Vault
  keeps the unlock gate. AutoFill's QuickType publishing was likewise
  scoped to non-secret metadata with an explicit justification.

A widget that displays vault content inverts every one of these: it is a
standing plaintext copy, outside the gate, on system-managed disk, on a
screen that never locks the vault.

## Flavor (a): favorite item names

**What it exposes.** Item names are vault content — encrypted at rest like
every other field — and they are high-value metadata: which banks,
employers, exchanges, and services this person has accounts with. That is
reconnaissance material for targeted phishing and coercion, and precisely
the "sensitive metadata" `CONTEXT.md` forbids leaking. On the Lock Screen
it is readable by anyone who picks up the device; on the Home Screen by
anyone the device is unlocked for (a border agent, a snooping partner, a
thief exploiting a stolen passcode — device unlock is a far weaker gate
than the vault's own, which re-locks after five minutes).

**Where it persists.** For the widget to show names while the vault is
locked, the app must export them in plaintext to shared storage, and
WidgetKit then re-persists them in its timeline archives and rendered
snapshots — system containers with none of the `VaultStore` hardening: no
EncString, no backup exclusion, no chosen protection class. `lock()`
stops meaning "plaintext is gone"; even `signOut()` stops meaning "vault
data left the device", because the app can only *request*
`reloadAllTimelines()` and cannot force when (or whether, under budget)
archived snapshots are actually re-rendered and the old ones discarded.

**The configuration trap.** Letting the user pick which favorites to show
uses a widget configuration intent — which also runs unlocked, and must
enumerate item names to offer choices. The picker itself requires the
same standing plaintext export it was meant to scope down.

**Verdict: REJECT on the Lock Screen unconditionally.** On the Home Screen,
see the open question below — this is the one genuine judgment call in this
review.

### The open question: is a Home-Screen names launcher acceptable?

A second, independent analysis reached a more permissive conclusion for a
**Home-Screen-only, opt-in favorites launcher** showing item names (not
secrets, no TOTP), and its argument is not dismissable:

- **The QuickType precedent.** iWarden *already* exports login metadata
  (names, usernames, URIs) out of the vault to a system store:
  `AppModel.updateCredentialIdentities()` publishes `ASCredentialIdentity`
  records to the OS AutoFill store, which **persist while the vault is
  locked** and are **removed on sign-out**. If that export was judged
  acceptable (it was, with justification), a favorites-names widget fed
  from a *hardened App Group sidecar* written at sync/lock, marked
  `.privacySensitive()`, and torn down on `signOut()`/`lock()`, is
  arguably the same exposure the app already accepts — not a new one.
- It would be **Home Screen only** (never Lock Screen, where there is no
  device-unlock gate at all) and **opt-in per item**.

The counter (this document's primary position) stands on two points the
QuickType precedent does *not* cover: WidgetKit re-persists entries in
system archives with *weaker* controls than the AutoFill store (no
deterministic purge on the app's schedule), and the configuration intent
must still enumerate names to build the picker.

**This is the owner's call**, and it is narrow: TOTP and passwords are
rejected either way (below); the only decision is *Home-Screen favorite
item names, yes or no*. If yes, the conditions are the sidecar +
`privacySensitive()` + Home-Screen-only + per-item opt-in + teardown on
lock/sign-out. If no, the only "favorites" shape is the content-free
launcher (flavor (c)).

## Flavor (b): TOTP codes

There are only two ways a widget can show a rotating code, and both are
rejected.

**Seed in the widget.** The extension holds the decrypted TOTP seed
(`TotpGenerator` requires the raw key) and computes codes. The seed must
then live in an App Group container or a Keychain item readable *without
user interaction* — widgets cannot prompt — i.e. a long-lived decrypted
vault secret custodied outside `VaultKeyStore`'s entire design, in which
key material exists only behind biometry, an attempt-limited PIN, or the
master password. This is not a mitigable weakness; it is the deliberate
removal of the unlock gate for a credential.

**Precomputed code timeline.** The app computes codes at unlock time and
hands WidgetKit a timeline of dated entries. WidgetKit's refresh budget
makes this the standard technique — and it means *hours of future TOTP
codes serialized in plaintext* into the system's timeline archives,
readable on the Lock Screen without authentication and recoverable from
disk long after the vault locks. This is strictly worse than the display
problem alone.

Either way, the displayed codes defeat the *purpose* of TOTP: it is a
possession-plus-presence factor, and a Lock Screen widget hands the
current code to whoever is holding the device — the exact attacker 2FA
exists to stop. iWarden already concentrates passwords and TOTP on one
device (as Bitwarden does), but today both sit behind the vault gate; the
widget removes the gate from one factor entirely. Functionally it is also
poor (budgeted refreshes mean stale codes), so the posture cost buys a
bad experience.

**Verdict: REJECT outright, all mechanisms, both screens.** No condition
set fixes "a second factor rendered and persisted outside authentication".
The forthcoming Apple Watch TOTP line item in `FEATURES.md` must not
inherit a pass from anywhere: a WidgetKit-based complication has exactly
the timeline-persistence problem above and this verdict applies to it; a
full Watch app has a different custody model (on-wrist state, its own
store) and needs its own review.

## Flavor (c): content-free action widgets

The shape that survives: widgets that contain **no vault-derived data** —
static launchers mirroring the already-approved App Intents surface.
Open Search, Open Password Generator, Lock Vault (the intent precedent
shows lock-as-background-action is fine), or simply Open iWarden, drawn
with fixed labels and SF Symbols. Deep links may target *screens*
(search, the favorites filter, the generator), never *items*: a per-item
deep link needs the item's name on the widget to be useful, which is
flavor (a) again.

Exposure: the fact that iWarden is installed — already visible from the
app icon. Timeline entries carry nothing secret, so WidgetKit's
persistence model becomes irrelevant. Nothing renders differently locked
or unlocked, so the state machine, `lock()` semantics, and `signOut()`
guarantees are untouched.

**Verdict: ALLOW**, under conditions:

- The widget extension target must not read the vault: it does not link
  `WardenStore`/`WardenVault`/`WardenCrypto` and does not open the App
  Group store or the shared Keychain access group. No code path from
  ciphertext to a timeline entry exists to misuse.
- Timelines are static (one entry, `.never` reload policy) and contain
  only fixed strings and symbols — no counts, no account email, no
  server name, nothing derived from sync state.
- Taps route through the same command plumbing as the App Intents
  (`AppModel.request(_:)`), so the unlock gate is enforced by the
  existing state machine, not re-implemented in the widget.
- A test pins the timeline-entry payload to its static contents, so a
  future "just add the item name" change trips a failing test and a
  re-review, not a silent regression.

## Verdict

**REJECT** — the feature as named in `FEATURES.md`:

- TOTP codes in any widget, by any mechanism (resident decrypted seed or
  precomputed code timelines), on any screen.
- Any vault content — item names included — on the Lock Screen.
- Favorite-item widgets that export, persist, or render item names or any
  other vault-derived data (including via configuration intents).

The disqualifier is structural, not implementational: WidgetKit renders
outside the unlock gate and persists entry data in system archives the
app cannot encrypt, harden, or reliably purge. No condition list restores
the invariants (`lock()` drops plaintext; ciphertext-only at rest;
key material only behind biometry/PIN/master password) once vault content
enters a timeline.

**ALLOW** — content-free action widgets (flavor (c)) under the four
conditions above.

**OWNER DECISION** — a Home-Screen-only, opt-in favorite-**names** launcher
(the open question above). Both an independent analysis (allow, on the
QuickType precedent) and this document's primary position (reject, on the
weaker persistence controls) are recorded; TOTP and passwords are rejected
regardless.

Can the feature clear review? **As specified — "widgets for favorite items
or TOTP codes" — no** (TOTP and passwords are out). What *can* ship is
(c) unconditionally, plus optionally the (a) names launcher and (b) stats
if the owner accepts the names exposure. `FEATURES.md` should be rescoped
via `/spec-update` accordingly; per the operating rules the current spec
text and this review are in conflict until the owner decides.

Review outcome (2026-07-17): owner **accepted** the favorite-**names**
launcher on the QuickType precedent, and it shipped the same day. As built,
it honors every constraint the analysis attached to an "allow":

- A dedicated `WidgetExtension` links **only** `WardenShared` (a new
  Foundation-only package — no `WardenVault`/`WardenCrypto`/`WardenStore`,
  no keychain access group, no network entitlement). The widget process has
  no path to keys, ciphertext, or the server; it can only read one App
  Group file.
- The app writes a non-secret sidecar (`favorites-widget.json`) holding just
  `{id, name}` for favorited items — mirroring the QuickType identity store
  that AutoFill already exports. Written on `.unlocked` and on each sync,
  kept while `.locked` (names redacted at display by `.privacySensitive()`),
  cleared on `.signedOut`. Favoriting is the per-item opt-in.
- Home-Screen families only (`.systemSmall`/`.systemMedium`); never an
  accessory/Lock-Screen family. Each row is a deep link
  (`iwarden://item/<id>`) that routes through the normal command path and
  therefore the unlock gate — the widget launches the app, it does not
  reveal anything.
- TOTP, passwords, and any Lock-Screen surface remain **rejected** and
  unbuilt.

Implementation note: `WidgetCenter` is called from `WardenShared`
(`WidgetRefresh`), not the app target, so `import WidgetKit` never widens
the app module's SwiftUI overload set — importing it there tips heavy vault
`body` expressions past the type-checker's budget.
