# Apple Watch — Glanceable TOTP — Security Review

Status: **accepted and shipped.** `FEATURES.md`
(Apple Ecosystem Depth) lists "Apple Watch app or complication for glanceable
TOTP codes." Rendering TOTP off the primary device is the same exposure the
widget review scrutinized (`WIDGETS_SECURITY.md`, which **REJECTED** TOTP in
widgets), so this feature gets its own review. It is evaluated against
`CONTEXT.md` (confidentiality over speed; no new attack surface without clear
benefit) and `STACK.md` (Apple-native only).

## The exposure, and why the Watch is not automatically the Widget

TOTP is a **second factor**. Showing it somewhere the vault-unlock gate doesn't
reach turns "something you have (the seed, behind the vault)" into "anyone with
the screen." The widget review's disqualifier was **structural**: WidgetKit
renders outside the unlock gate and **persists** timeline entries in system
archives the app can't purge. Two questions decide the Watch:

1. **Does the Watch surface persist the code / seed?**
2. **Is it gated?**

This splits cleanly into two very different Watch surfaces:

| Surface | Persists? | Gated? | Verdict |
| --- | --- | --- | --- |
| **A complication** (always-on watch face) | **Yes** — ClockKit/WidgetKit timelines are precomputed and archived, exactly like a Home-Screen widget; always visible on the wrist | No | **REJECT** — same structural failure as the TOTP widget |
| **A watchOS app** (opened deliberately, fetches on demand) | **No** — if we never store the seed or code on the Watch | Yes — the Watch's own wrist-detect gate **plus** "phone vault unlocked" | **conditional ALLOW** |

So: **no TOTP complication** (it is the widget problem on the wrist). A watchOS
**app** can be safe, under the design below.

## The chosen design (watchOS app, on-demand, no seeds on the Watch)

1. **No TOTP seed ever lives on the Watch.** Seeds stay in the iPhone vault. The
   Watch app holds no vault key and no seed at rest.
2. **Codes are fetched on demand from the unlocked iPhone.** When the user opens
   the Watch app and picks an item, the Watch asks the paired iPhone over
   **WatchConnectivity**; the iPhone **only answers while its vault is unlocked**,
   computes the current TOTP (the seed is decrypted transiently on the *phone*,
   as it already is for on-phone TOTP), and returns the **code + remaining
   seconds** — not the seed. Phone locked / no session ⇒ the Watch shows "Unlock
   iWarden on your iPhone," never a code.
3. **The Watch never persists the code.** It's held in the view for its ~30s
   validity, shown with the countdown, and dropped when the app leaves the
   foreground. No ClockKit timeline, no cache, no complication.
4. **The item list on the Watch is non-secret names only.** Which logins *have*
   a TOTP (names), like the favorites launcher — no passwords, no seeds. Picking
   one triggers the on-demand fetch. (Whether even names sync is an owner call;
   the conservative default is to fetch the list on demand too, while unlocked.)
5. **Wrist-off wipes.** On `WKExtension` resign-active / wrist-off, clear the
   displayed code.

Net: the Watch is a **remote viewer** of a code the phone computes while
unlocked — it adds no new at-rest secret and no un-gated surface.

## Why this satisfies the posture

- **No new at-rest secret.** No seed, no key, no code stored on the Watch — the
  invariant the widget broke (content in an unpurgeable archive) simply never
  occurs; there is nothing to persist.
- **Gated twice.** The code exists on the Watch only when *both* the phone vault
  is unlocked *and* the user actively opened the Watch app on-wrist.
- **Same trust boundary as on-phone TOTP.** The seed is decrypted only on the
  phone, transiently, exactly as it is for the phone's own TOTP view — the Watch
  just displays the already-computed result. No widening of where seeds live.
- **WatchConnectivity is a local, encrypted, Apple-brokered link** between the
  user's own paired devices — not a network service or a new external surface.
- **Apple-native** (`WatchConnectivity`, SwiftUI watchOS target) — no third-party
  anything.

## Residual risks (documented, accepted)

- **Shoulder-surfing the wrist** while the code is shown — inherent to any
  glanceable authenticator; bounded by on-demand display + the ~30s window +
  wrist-off wipe. No worse than glancing at the phone's TOTP view.
- **A code is transmitted phone→watch** over WatchConnectivity (Apple-encrypted,
  device-local). We send the *code*, never the seed, so a compromised link
  leaks one 30-second code, not the factor.
- **Watch app list of names** is the same names-metadata exposure the favorites
  widget accepted (owner-approved), and can be fetched-on-demand rather than
  synced to avoid even that.

## Required invariants (checklist for the implementation PR)

1. No TOTP seed or vault key is ever stored on the Watch, at rest or cached.
2. The iPhone answers a code request **only** while its vault is unlocked; locked
   / no session ⇒ no code.
3. The phone sends the **code + remaining seconds**, never the seed.
4. The Watch never persists the code; it is dropped on foreground-exit / wrist-off.
5. **No TOTP complication / ClockKit timeline** — the watchOS app only.
6. WatchConnectivity only (no network); Apple-native watchOS target.

## Verdict (reviewer recommendation)

**Conditional ALLOW** for a **watchOS app** that displays TOTP **fetched on
demand from the unlocked iPhone**, holding no seed/key/code at rest and no
complication — under the six invariants. **REJECT the always-on complication**
for TOTP, for the same structural reason widgets were rejected (persisted,
un-gated timeline).

**Implementation note:** this needs a new **watchOS app target** embedded in the
project (its own bundle id, entitlements, WatchConnectivity session on both
sides) — pbxproj surgery that is the main integration risk and lands as its own
PR after acceptance. The reusable, testable pieces (the WatchConnectivity
request/response message contract and the phone-side "only answer while unlocked,
send code not seed" handler) can be built and unit-tested first.
