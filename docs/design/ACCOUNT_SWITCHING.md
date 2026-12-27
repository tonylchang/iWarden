# Design: Account Switching (multiple accounts)

Status: **Shipped.** This is the original design, kept for its rationale.

Lets one person keep several accounts on the device (e.g. personal + work) and
switch between them, common for a password manager. When this was
written, iWarden held a single account; the single-account assumptions run through the security-critical
auth/key-storage layer, so isolation is the heart of this work.

## Core stance: at most one account unlocked at a time

Switching **locks the current account** (drops its in-memory keys) and makes
the target account **active but locked**; the user then quick-unlocks it
(biometrics/PIN) or enters the master password. iWarden deliberately does **not**
hold multiple unlocked vaults' keys in RAM at once — a smaller attack surface,
and quick-unlock keeps the switch fast. This also means the existing
auto-lock/timeout already "locks all": there is only ever one unlocked account.

## Per-account isolation (the load-bearing invariant)

Every piece of account state is keyed by the account's **profileId**, and no
code path may read one account's material with another's key:

| Concern | Today (single-account) | Multi-account |
| --- | --- | --- |
| Refresh token (`TokenVault`) | fixed key `auth.refresh-token` | `auth.refresh-token.<profileId>` |
| Quick-unlock keys (`VaultKeyStore`) | fixed `vault-key.biometric` / `.pin` | `vault-key.biometric.<profileId>` / `.pin.<profileId>` |
| PIN failure counter | fixed | per-profileId |
| Cached vault (`VaultStore`) | one `StoredAccount` (`account()` = `.first`) | many rows; `accounts()`, `account(profileId:)` |
| Two-factor remember token | already keyed by email | unchanged |
| Device identifier | one per device | unchanged (device-global) |
| Active account | implicit (the only one) | persisted `activeProfileId` |

`profileId` is the Bitwarden account id — stable, non-secret, and already the
`accountProfileId` foreign key on every `StoredCipher`/`StoredFolder`, so the
cipher/folder cache is already multi-account; only the account row, tokens, and
quick-unlock keys need per-account keying.

## Components

### `WardenSecurity`
- **`TokenVault`** — `setRefreshToken`/`refreshToken`/`removeRefreshToken` take
  a `profileId`. Migration: on first multi-account launch, an existing
  unkeyed `auth.refresh-token` is re-homed under the current account's
  profileId (one-time), then removed.
- **`VaultKeyStore`** — biometric/PIN keys and the PIN failure counter take a
  `profileId`. `removeAllQuickUnlock(profileId:)` clears just that account.
  Same one-time migration for existing keys.

### `WardenStore`
- **`VaultStore`** — `accounts() -> [StoredAccount]`, `account(profileId:)`,
  `deleteAccount(profileId:)` (removes the row + its ciphers/folders). The
  existing `account()` becomes "the active account" resolved by the caller.

### App
- **`AccountsModel`** (new, owned by `AppModel`) — the list of known accounts
  (email, profileId, environment, KDF, which unlock methods are enrolled) and
  the `activeProfileId`. Backed by the `StoredAccount` rows.
- **`AppModel`** — `switchTo(profileId:)` (lock current → set active → present
  locked state), `addAccount()` (routes to the sign-in flow for a new account),
  `removeAccount(profileId:)`. Unlock/sign-in already produce a `profileId`;
  they now write tokens/keys under it and register the account.

### UI
- An **account switcher** (a menu on the vault/lock screen showing the active
  account's email, the other accounts, "Add Account", and "Sign Out").
- **Add Account** reuses `LoginView`; on success the new account becomes active
  and unlocked.

## Security review checklist (gate for the storage PR)

- **No cross-account key read.** A profileId is required to fetch any token or
  quick-unlock key; there is no unkeyed fallback that could return another
  account's material. Covered by isolation tests (unlock account A's key must
  fail under account B's profileId).
- **Switching scrubs keys.** `switchTo` drops the outgoing session's in-memory
  user/org keys (the existing lock path) before the target is presented.
- **Removing an account is complete.** `deleteAccount` removes the row, cached
  ciphers/folders, refresh token, quick-unlock keys, and PIN counter for that
  profileId — and nothing of any other account.
- **Timeout still locks.** With one-unlocked-at-a-time, the existing
  auto-lock/idle policy already locks the only unlocked account; verify a
  switch doesn't leave a stale unlocked session.
- **Migration is lossless and one-way.** The existing single account keeps its
  refresh token and quick-unlock enrollment after the re-home migration.

## Phasing

- **A — this doc.** ✅ (#83)
- **B — storage/token/key isolation.** ✅ Per-profileId `TokenVault` +
  `VaultKeyStore` + multi-account `VaultStore`, one-time migration, isolation
  tests (#86/#87/#88).
- **C — switcher + add-account UI.** ✅ `AppModel` active-account plumbing
  (`activeProfileId`, `knownAccounts`, `switchTo`/`addAccount`/`removeAccount`/
  `signOutActiveAccount`) and the `AccountSwitcherMenu` on the lock screen and
  in Settings.
- **D — lock-all-on-timeout & polish.** ✅ Timeout log-out signs out just the
  active account and `lock()` respects it; at-most-one-unlocked is inherent. The
  quick-unlock enrollment offer, quick-unlock keys, and the 2FA "remember this
  device" token are all per-account, so each account gets its own offer and
  removing one leaves the others' state intact.

**Account switching is complete** (A–D).

## Open questions

- Show a per-account unlocked badge in the switcher, or keep it minimal? (Lean
  minimal: active + locked others.)
- Cap the number of accounts? (No hard cap; the UI lists them.)
