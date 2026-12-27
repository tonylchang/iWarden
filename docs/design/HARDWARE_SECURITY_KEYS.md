# Design: Hardware Security Keys (2FA)

Status: **Shipped** (2026-07-18). Yubico OTP + native FIDO2/WebAuthn.

iWarden supports hardware security keys as a **two-step login** factor via two
complementary Bitwarden providers, chosen so at least one path works with any
server:

| Provider | Method | Server support | How the token is produced |
| --- | --- | --- | --- |
| 3 | Yubico OTP | **Any** (cloud + self-hosted) | The key emits a 44-char OTP (USB/Lightning HID types it, or paste) |
| 7 | FIDO2 / WebAuthn | Cloud only (see constraint) | Native AuthenticationServices assertion |

## The platform constraint (why OTP is the universal path)

Apple's `ASAuthorizationSecurityKeyPublicKeyCredentialProvider(relyingParty
Identifier:)` requires the relying-party id to be listed in the app's
**Associated Domains** entitlement (`webcredentials:<domain>`). For 2FA the
relying party is the *server's* WebAuthn domain. That's declarable for
Bitwarden cloud (`bitwarden.com`, `bitwarden.eu`) but **cannot** cover
arbitrary self-hosted domains — the app can't pre-declare every user's server.

Bitwarden's own iOS app works around this with an in-app WKWebView "webauthn
connector." iWarden deliberately does **not** embed a web view in the login
flow (confidentiality posture), so provider 7 is scoped to cloud, and Yubico
OTP (provider 3) is the universally-compatible fallback.

## Provider 3 — Yubico OTP

No API change: the OTP is submitted through the existing token path
(`twoFactorProvider=3`, `twoFactorToken=<otp>`). A HID key that emits the OTP
followed by Enter auto-submits. Surfaced as `TwoFactorMethod.yubiKeyOTP`.

## Provider 7 — FIDO2/WebAuthn

**Challenge** — the login 2FA challenge body carries `TwoFactorProviders2["7"]`,
a WebAuthn `PublicKeyCredentialRequestOptions` object (Vaultwarden adds
`status`/`errorMessage`). `WardenAPI.SecurityKeyChallenge` parses it tolerantly
(flattened or nested under `publicKey`; base64url or padded base64):
`challenge`, `rpId` (or `rp.id`), `allowCredentials[].id`, `userVerification`
(default `discouraged`).

**Assertion → token** — `SecurityKeyAuthenticator` (app target) runs an
`ASAuthorizationController` security-key assertion and yields a
`SecurityKeyAssertion` (credentialID, authenticatorData, clientDataJSON,
signature, userHandle). `SecurityKeyAssertion.twoFactorToken()` formats the
Bitwarden `PublicKeyCredential` JSON that becomes `twoFactorToken`:

```json
{
  "id": "<base64url credentialID>",
  "rawId": "<base64url credentialID>",
  "type": "public-key",
  "extensions": {},
  "response": {
    "authenticatorData": "<base64url>",
    "clientDataJSON": "<base64url>",
    "signature": "<base64url>",
    "userHandle": "<base64url, omitted when absent>"
  }
}
```

All byte fields are unpadded base64url. `clientDataJSON` uses the standard
casing (Vaultwarden also accepts `clientDataJson`). Verified against
Vaultwarden's `PublicKeyCredentialCopy` deserializer.

## Testing

- **Unit** — `SecurityKey2FATests` (challenge parse incl. nested/defaults/reject,
  token format incl. omitted user handle) and `TwoFactorMethodTests`
  (provider-id parity, native-prompt gating).
- **On-device** — the actual key tap (provider 7) can't run headlessly or in
  the Simulator and requires a physical FIDO2 key against a cloud account; the
  VM/device tester validates it. OTP (provider 3) is exercisable directly.

## Not pursued

- **Unlock via security key** — the WebAuthn PRF extension (deriving a vault
  key from the key) isn't exposed through AuthenticationServices for arbitrary
  relying parties. 2FA only.
- **NFC OTP read on iOS** — a convenience deferred behind the NFC capability
  (adds provisioning surface); the HID/paste path already works cross-platform.
