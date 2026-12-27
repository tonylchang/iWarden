# Design: Biometric Unlock (no OS-password fallback)

Status: **Shipped.** iWarden's Touch ID / Face ID unlock is a convenience gate
over the vault's *own* credentials — it never falls back to the device's
macOS/iOS **account password**. This is the behavior 1Password ships and the
one Bitwarden has been unable to deliver on macOS for years.

## The problem (why this matters)

On macOS, the naive Touch ID integration presents a system prompt with a "Use
Password…" button that falls back to the **macOS account password**. If that's
allowed, anyone who knows the login password of a stolen Mac can open the
vault without ever knowing the master password — the biometric "protection"
adds nothing against that threat.

Bitwarden is stuck here because its desktop app is **Electron**:
`systemPreferences.promptTouchID()` doesn't give them control over the
fallback, so fixing it needs a native module and upstream changes (a
multi-year open request). iWarden is **100% native Swift**, so we simply
implement it correctly.

## How iWarden enforces biometrics-only

Two independent layers, either of which alone prevents the OS-password path:

1. **Evaluation policy** — `UnlockService.unlockWithBiometrics` evaluates
   `UnlockService.biometricUnlockPolicy`, which is
   `.deviceOwnerAuthenticationWithBiometrics` (**biometrics only**). This
   policy's system prompt has **no** "Use Password…" affordance.
   `.deviceOwnerAuthentication` — the policy that *does* accept the device
   passcode / account password — is deliberately not used for unlock.

2. **Keychain access control** — the wrapped vault key is stored under
   `SecAccessControlCreateWithFlags(…, .biometryCurrentSet, …)`
   (`WardenSecurity/Keychain.swift`). The key is retrievable **only** by
   biometrics; the OS cannot release it for an account password. `.biometry
   CurrentSet` also **invalidates the stored key if the enrolled biometric set
   changes** (a finger/face added or removed), so enrolling a new biometric
   can't silently gain vault access — stricter than 1Password's default.

**On failure**, `unlockWithBiometrics` returns `nil` and the app stays on the
unlock screen offering iWarden's **master password / PIN** — never the OS
password.

## Item re-prompt

The per-item master-password re-prompt (Bitwarden's "reprompt";
`VaultItemDetailView.authenticateReprompt`) applies the same posture: it
prefers `.deviceOwnerAuthenticationWithBiometrics` when biometrics are
available, and only **degrades to `.deviceOwnerAuthentication` (passcode)**
where the device has no biometrics enrolled — so the feature stays usable on a
Mac without Touch ID rather than being impossible to satisfy. On the theft
threat (biometrics enrolled), it is biometrics-only.

## Regression protection

- `VaultKeyStoreTests.testBiometricEnableDisable` pins the biometric key's
  Keychain policy to `.biometryCurrentSet`.
- `BiometricUnlockPolicyTests` pins `UnlockService.biometricUnlockPolicy` to
  `.deviceOwnerAuthenticationWithBiometrics` and asserts it is *not*
  `.deviceOwnerAuthentication`.

A refactor that weakens either layer fails a test.

## Not covered

- The actual biometric prompt can't be exercised headlessly (no hardware in
  CI/Simulator); the on-device behavior is verified by the VM/device tester.
- Biometric **lockout** (too many failed matches) is a temporary OS state; the
  standard recovery is the device passcode, which the item re-prompt's
  degraded path allows. Vault *unlock* never degrades — the user uses the
  master password / PIN instead.
