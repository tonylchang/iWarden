# iWarden

**A native password manager for iPhone, iPad, Mac, and Apple Watch. It works with [Bitwarden](https://bitwarden.com/) and [Vaultwarden](https://github.com/dani-garcia/vaultwarden), so your vault lives on the server *you* choose.**

[![License: MIT Noncommercial](https://img.shields.io/badge/license-MIT%20Noncommercial-blue.svg)](LICENSE)
![Platforms](https://img.shields.io/badge/platforms-iOS%20·%20iPadOS%20·%20macOS%20·%20watchOS-lightgrey)
![No subscription](https://img.shields.io/badge/pricing-no%20subscription-brightgreen)

**[iwarden.ns47.com](https://iwarden.ns47.com)** · [Report a vulnerability](SECURITY.md) · [Threat model](docs/THREAT_MODEL.md)

<p align="center">
  <img src="docs/screenshots/01-vault.png" width="840" alt="iWarden vault on macOS, a three-pane layout with sidebar, item list, and detail">
</p>

iWarden is built entirely with Apple frameworks: SwiftUI, Face ID and Touch ID, system AutoFill, and the Keychain. It has no Electron, no Mac Catalyst, and no third-party runtime dependencies. There are no iWarden servers, no analytics, and no telemetry.

See [compatibility and known limits](docs/COMPATIBILITY.md) for the servers and account types it has been tested with.

## Screenshots

<table>
  <tr>
    <td width="50%"><img src="docs/screenshots/02-codes.png" alt="Verification codes for every login that has one, on macOS"></td>
    <td width="50%"><img src="docs/screenshots/03-generator.png" alt="On-device password generator with strength estimate"></td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/screenshots/04-security.png" alt="Security Report with a vault health score, reused passwords, and an opt-in breach check"></td>
    <td width="50%"><img src="docs/screenshots/05-ipad.png" alt="The vault on iPad, with a passkey and a live verification code"></td>
  </tr>
</table>

## Why iWarden

The official Bitwarden apps are free and work with Vaultwarden, but the desktop app runs on Electron. iWarden takes a different approach:

- **Native:** SwiftUI on all four Apple platforms, using the system's own AutoFill, biometrics, and Keychain.
- **Your server, no subscription:** keep your vault on Bitwarden or on a server you host.
- **Reviewable security:** the source code is available, with a [threat model](docs/THREAT_MODEL.md) and [security reviews](docs/design/README.md) for individual features. The cryptography is tested against published reference vectors. It has not had an independent audit.

## Features

**Apps**
- iPhone, iPad, Mac, and Apple Watch, with a Mac menu bar window and one-time codes on the watch.
- More than one account, with quick switching.
- A built-in demo vault that shows the app without an account or a server.

**Your vault**
- Logins, cards, identities, secure notes, SSH keys, and passkeys, with folders, tags, and attachments.
- An encrypted offline copy. Items are decrypted only in memory, and edits made offline sync later.
- Organizations and collections, Bitwarden Send, emergency access, and SSO (OIDC).

**Filling and signing in**
- System AutoFill for passwords and passkeys on iOS and macOS.
- A Share extension to save logins from Safari and other apps.

**Protection**
- Face ID, Touch ID, or PIN unlock, auto-lock, and an optional master password prompt for each item.
- The unlocked vault is hidden from screenshots, screen recording, and screen sharing.
- A Security Report with a health score and an optional breach check against Have I Been Pwned. Only the first five characters of each password's hash are sent.

**Moving in and out**
- Import from Bitwarden, 1Password, LastPass, and Apple Passwords.
- Transfer passwords and passkeys to and from other apps with Apple's credential exchange. See [known limits](docs/COMPATIBILITY.md).

**Power tools**
- An SSH agent on the Mac: `ssh` and `git` sign through iWarden, with approval for each signature.
- The `iwarden` command line tool, which can also type credentials into apps that AutoFill cannot reach.
- A generator for passwords, passphrases, pronounceable passwords, and patterns.

## The `iwarden` CLI (macOS)

A companion tool that talks to the running, unlocked app over a local socket. It stores no credentials or keys, and reading a secret asks for Touch ID.

```sh
iwarden generate --length 24            # generate a password (no vault needed)
iwarden list --type login               # non-secret summaries
iwarden password "GitHub"               # print a password        (Touch ID)
iwarden type "GitHub" --submit          # auto-type user⇥pass↵ into the frontmost app
```

Install with `scripts/install-iwarden.sh` after building.

## Architecture

The app, its extensions, and the CLI share a set of local Swift packages. Security-sensitive logic lives in the packages, so it can be tested without the app.

| Module | Responsibility |
| --- | --- |
| `WardenCrypto` | Bitwarden-compatible primitives: PBKDF2, Argon2id, BLAKE2b, AES-CBC+HMAC, HKDF, EncString parsing, RSA-OAEP (PKCS#8), TOTP, and the password generator. Pinned to RFC + independently generated reference vectors; key material lives in self-zeroing buffers. |
| `WardenSecurity` | Keychain storage, conditional token rotation, native process coordination, biometric key custody, PIN key wrapping (Argon2id → AES-GCM) with attempt limiting, and the auto-lock policy. |
| `WardenStore` | The encrypted local vault cache (SwiftData), versioned schema + file protection. |
| `WardenAPI` | The stateless Bitwarden/Vaultwarden HTTP client: prelogin, login, refresh, sync, writes, and the push-notifications hub. |
| `WardenVault` | Unlock orchestration, the AutoFill UI model, credential matching, the ssh-agent, and the CLI socket server. |
| `WardenPasskey` | WebAuthn assertion/registration and passkey management. |
| `WardenPortability` | Native CEF 1.0 mapping through AuthenticationServices, plus file parsers for Bitwarden JSON/CSV, LastPass, 1Password (`.1pux`), and Apple Passwords, with RFC-4180 CSV + ZIP codecs. |
| `WardenCLIProtocol` / `iwarden` | The CLI wire contract and the `iwarden` executable. |

The app and its extensions share an App Group (vault cache) and a Keychain access group (quick-unlock keys), so AutoFill reads the same encrypted vault the app synced. iWarden has **zero third-party runtime dependencies**; [`docs/PERFORMANCE.md`](docs/PERFORMANCE.md) documents the measured cost/benefit of the all-native crypto engine.

## Building

Requires Xcode 26 or later. Open `iWarden.xcodeproj` and build the `iWarden` scheme, or:

```sh
xcodebuild build -scheme iWarden -destination 'platform=macOS'
xcodebuild build -scheme iWarden -destination 'platform=iOS Simulator,name=iPhone 17 Pro'
```

To run a signed build, choose your own development team and change the bundle identifiers, App Group, and Keychain group to ones you control. Without that, AutoFill and quick unlock will not work. On iOS, test those features on a real device.

## Testing

Each package has an XCTest suite covering the security-critical paths (`cd WardenCrypto && swift test`). The app adds snapshot and sign-in tests through the shared scheme. `WardenAPI` also has integration tests that run against a local Vaultwarden server. A separate Python and OpenSSL implementation creates the test accounts, so the tests decrypt data that iWarden did not encrypt. They skip when the server is not running.

```sh
docker run -d --name iwarden-vaultwarden -e SIGNUPS_ALLOWED=true \
    -v iwarden-vaultwarden-data:/data -p 8888:80 vaultwarden/server:latest
python3 scripts/setup_vaultwarden_fixtures.py
cd WardenAPI && swift test
```

For isolated HTTPS tests, including binary transfers and independent official
Bitwarden CLI import/edit checks, run from the repository root:

```sh
scripts/with_vaultwarden_fixture.sh scripts/check_bitwarden_compatibility.sh
```

This requires Docker, OpenSSL, Python, npm/Node, and Xcode. It generates a local
test CA trusted only by test connections, seeds disposable accounts, and removes
the container on exit. Node and the official CLI are test tools outside the app;
the app retains its Apple-native runtime. Checked-in official export samples
also run through the normal WardenPortability tests without a server or CLI.

## Privacy & security

Your vault stays encrypted on your device and syncs only with the server you choose. The one exception is the optional breach check described above.

- [Privacy policy](https://iwarden.ns47.com/docs/privacy.html)
- [Threat model](docs/THREAT_MODEL.md)
- [Design notes and security reviews](docs/design/README.md)
- [Report a vulnerability](SECURITY.md)

## License

iWarden is available under the [MIT Noncommercial License](LICENSE) © 2026 Tony Chang. You may use, modify, and share the code for noncommercial purposes. Commercial use, including selling a copy or a modified version, needs written permission. This is not an open source license as the Open Source Initiative defines the term, because it restricts commercial use.

- **Name and icon:** these are not covered by the license. If you share a modified version, give it a different name and icon. See [TRADEMARK.md](TRADEMARK.md).
- **Third-party data:** two bundled data files keep their own licenses. See [THIRD_PARTY.md](THIRD_PARTY.md).
- **Contributing:** see [CONTRIBUTING.md](CONTRIBUTING.md).

iWarden is an independent app. It is not affiliated with, sponsored by, or endorsed by Bitwarden or Vaultwarden.
