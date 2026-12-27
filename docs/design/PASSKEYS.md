# Passkeys (FIDO2 / WebAuthn) — Design & Plan (Milestone 3 #2)

Status: **Shipped.** This is the original design, kept for its rationale.
Written July 15, 2026.

## Goal

Store passkeys in the Bitwarden vault and use them as a system credential
provider on iOS and macOS: **assert** (sign in) an existing passkey and
**register** (create) new ones, filling through Apple's AutoFill APIs. Stay
100% Apple-native (CryptoKit P-256 + a hand-rolled CBOR encoder; no third-party
runtime deps) and keep private keys encrypted at rest.

Bitwarden stores passkeys inside a Login cipher, so a passkey created on iWarden
syncs to the user's other Bitwarden clients and vice versa.

## Format — Bitwarden `login.fido2Credentials[]`

Each credential (every field an EncString under the user key when synced):

| Field | Meaning |
| --- | --- |
| `credentialId` | the credential id (base64url) |
| `keyType` | `"public-key"` |
| `keyAlgorithm` | `"ECDSA"` |
| `keyCurve` | `"P-256"` |
| `keyValue` | the private key, PKCS#8 (base64url) — the sensitive part |
| `rpId` | relying-party id (the site's domain) |
| `userHandle` | the WebAuthn user handle (base64url) |
| `userName` | account name at the RP |
| `userDisplayName` | display name |
| `counter` | signature counter (Bitwarden uses `"0"` — no per-use increment) |
| `rpName` | relying-party display name |
| `discoverable` | `"true"`/`"false"` (resident key) |
| `creationDate` | ISO-8601 |

We reuse Bitwarden's authenticator **AAGUID** `d548826e-79b4-db40-a3d8-11116f7e8349`
for client compatibility.

## Apple AutoFill surface (iOS 17+ / macOS 14+; we target 26)

- **Assertion**: `provideCredentialWithoutUserInteraction(for:)` and
  `prepareInterfaceToProvideCredential(for:)` now also receive an
  `ASPasskeyCredentialRequest`. We build an `ASPasskeyAssertionCredential`
  (authenticatorData + signature over `authenticatorData ‖ clientDataHash`,
  the system supplies `clientDataHash`).
- **Registration**: `prepareInterface(forPasskeyRegistration:)` receives an
  `ASPasskeyCredentialRequest`; we generate a P-256 keypair, store it in the
  vault, and return an `ASPasskeyRegistrationCredential` (attestationObject).
- **Discovery**: register `ASPasskeyCredentialIdentity` in the credential store
  (alongside the existing password identities) so the system offers stored
  passkeys.
- Register iWarden as a passkey creation option by setting `ProvidesPasskeys`
  to true in the app's top-level `ASCredentialProviderExtensionCapabilities`
  dictionary and in the extension's corresponding dictionary under
  `NSExtension.NSExtensionAttributes`. The release audit checks both bundles.
  On iPhone and iPad, enable iWarden under **Settings → General → AutoFill &
  Passwords** before testing the system passkey creation picker.
  [Apple passkey registration guide](https://developer.apple.com/documentation/authenticationservices/ascredentialproviderviewcontroller/prepareinterface(forpasskeyregistration:))

## WebAuthn building blocks (new `WardenPasskey` package)

A dedicated leaf package (deps: `WardenCrypto`, `WardenAPI`), headless-tested
against WebAuthn/RFC vectors:

- **P-256** keygen + ECDSA-SHA256 signing via CryptoKit `P256.Signing`.
- **COSE** public-key encoding (the `-7` ES256 key in `authData`).
- **CBOR** — a minimal encoder (and just-enough decoder) — no third-party dep.
- **authenticatorData** builder (rpIdHash ‖ flags ‖ counter ‖ attestedCredentialData?).
- **attestationObject** — "none" attestation first (self/packed optional later).
- **assertion** — sign `authData ‖ clientDataHash`, return DER→raw as WebAuthn needs.
- PKCS#8 import/export of the P-256 private key to/from `keyValue`.

## Architecture

- **Storage** (`WardenAPI`/`WardenStore`/app): add `fido2Credentials` to
  `Cipher.Login`, `CipherWriteRequest.LoginWrite`, `StoredCipher`, and the
  app's `VaultItem`/`ItemDraft` — decrypt for display/use, **echo verbatim on
  edit** (same preserve-ethos as custom/linked fields), so editing a login
  never drops its passkey.
- **Crypto**: `WardenPasskey` (above).
- **AutoFill**: extend `WardenVault` (the shared AutoFill model) + the
  `AutoFillExtension` to handle passkey assertion/registration, and register
  passkey credential identities during sync.
- **App**: show a "Passkey" section on a login's detail (RP, username, created);
  allow deleting a passkey; (later) create in-app.

## Phased roadmap

- **PR1 — Storage + read-only display.** Parse/preserve `fido2Credentials`
  through the model and cache; show a read-only "Passkey" row on login detail;
  ensure edits echo it back. No crypto, no AutoFill. Low-risk foundation.
- **PR2 — `WardenPasskey` crypto package.** P-256, COSE, CBOR,
  authenticatorData, attestation("none"), assertion signing, PKCS#8 ↔ keyValue.
  Headless tests vs. WebAuthn vectors. No app wiring.
- **PR3 — AutoFill assertion (sign in).** Register `ASPasskeyCredentialIdentity`
  for stored passkeys; handle the passkey assertion request; unlock → sign →
  `ASPasskeyAssertionCredential`. The Info.plist passkey capability lands here.
- **PR4 — AutoFill registration (create).** `prepareInterface(forPasskeyRegistration:)`:
  generate the keypair, build attestation, write the new passkey into the vault
  (bulk-safe single cipher update), return `ASPasskeyRegistrationCredential`.
- **PR5 — In-app management + polish.** Delete a passkey; surface it in search;
  export/import already carry it verbatim (verify); accessibility + tests.

Each phase builds/tests independently and ships as its own reviewed PR.

## Key decisions to confirm before coding

1. **Bitwarden interop vs. own authenticator.** Recommend **reusing Bitwarden's
   AAGUID + format** so passkeys round-trip with the user's other Bitwarden
   clients. (Alternative: our own AAGUID — cleaner identity, breaks cross-client
   parity.)
2. **Attestation**: start with **"none"** (universally accepted, simplest);
   defer packed/self-attestation. OK?
3. **Discoverable (resident) keys**: support **discoverable** passkeys (the
   modern default; what sites request). Non-discoverable can follow.
4. **Counter**: mirror Bitwarden and keep `counter = 0` (no per-assertion
   increment), avoiding a cipher write on every login.
5. **Scope of M3 passkeys**: land **assertion + registration + storage** (PR1–4)
   as the M3 passkey deliverable; in-app management (PR5) can be M3 or M4.
6. **CryptoKit for P-256** is allowed under STACK (Apple framework) — confirm
   that's fine rather than reimplementing ECDSA in Swift.

## Risks / open items

- CBOR + attestation formatting is the fiddly part; pin against real WebAuthn
  test vectors and a live round-trip (create on iWarden → assert on a real RP).
- macOS AutoFill passkey UX differs subtly from iOS; test both.
- Verifying assertion/registration end-to-end needs a real RP (e.g. webauthn.io)
  on a device/VM, not just unit tests.
