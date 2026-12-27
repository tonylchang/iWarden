# Generated-data native credential exchange peer

Developer-only Swift/Apple-framework app and credential-provider extension, not
part of the iWarden product or its package graph. Uses distinct bundle IDs:

- `net.1x0.iWarden.CredentialExchangePeer`
- `net.1x0.iWarden.CredentialExchangePeer.Provider`

The peer has no App Group, shared Keychain group, vault database, suggestion-index
client, or credential-file persistence. Its deterministic **public test key and
password must never be used with real accounts**. Its independent native CEF
constructor supplies one password/P-256 passkey login for `localhost`. Incoming
data is accepted only when it matches that fixture and the transferred private
key can sign a fresh challenge verified with the expected public key. This
cryptographic check alone is not a browser relying-party assertion.

The SwiftUI app uses the actual native import/export managers. The extension
advertises CEF 1.0 and can serve only the public localhost reference passkey after
explicit selection and fresh device-owner verification. Password requests, other
relying parties, unknown credential IDs and registration requests are cancelled.
Cancellation invalidates owned tasks; UI errors report only domain/code. Import
and export data are not printed, written to disk or shown in the UI. Cold-launch
verification reconstructs the public vector, not a stored secret payload.

Generate/build with the installed XcodeGen developer tool:

```sh
xcodegen generate --spec Tools/CredentialExchangePeer/project.yml
xcodebuild build -project Tools/CredentialExchangePeer/CredentialExchangePeer.xcodeproj \
  -scheme CredentialExchangePeer -configuration Debug -destination 'platform=macOS' \
  -derivedDataPath /tmp/iwarden-native-peer
```

The two AutoFill-enabled identities require appropriate development signing
profiles. Do not bypass provisioning, strip required entitlements, or copy the
production identity to make a fixture appear valid. The initial build correctly
stopped because the wildcard profile lacked AutoFill. With isolated
signing set up, the actual signed peer/app-extension build
and strict signature checks then passed.
The initial host handoffs exposed a SwiftUI activity-delivery gap in both apps.
Native AppKit entry points now deliver recognized activities to the existing
models, retaining only type/UUID until connection. Actual peer-to-Acceptance import
and transferred-key Safari assertion passed. Reverse export selected only that
fixture and cold-launched the peer, which verified the received password and
private-key signatures. These are actual OS-manager results, outside XCTest;
physical devices and other apps are not covered. See
[compatibility and known limits](../../docs/COMPATIBILITY.md).

An unsigned compile check uses `CODE_SIGNING_ALLOWED=NO` and does **not** establish
that the OS will run or trust this provider. That build passed, as did the native
fixture check:

```sh
xcrun swiftc -swift-version 6 -target arm64-apple-macos26.0 \
  Tools/CredentialExchangePeer/App/GeneratedFixture.swift \
  Tools/CredentialExchangePeer/Checks/main.swift -o /tmp/iwarden-peer-check
/tmp/iwarden-peer-check
```

For iWarden itself, `scripts/build_system_acceptance.py` now builds a separate
generated project using `net.1x0.iWarden.Acceptance` plus `.AutoFill` and `.Share`,
and only `group.net.1x0.iWarden.Acceptance` / the matching shared Keychain group.
Widgets/watch are omitted from this scoped Mac fixture. A single UUID is embedded
before build in every app/extension Info.plist; generated projects and outputs
never alter production project/source files. The test URL scheme is separate too.
Ordinary isolated captures still cannot publish suggestions. Only DEBUG bundles
with the exact dedicated acceptance identity or its dot-separated children may
publish to their separate provider index; lookalikes and production IDs cannot
enable that exception with a test marker. Release excludes this exception.

```sh
python3 scripts/build_system_acceptance.py --compile-only \
  --output test-results/new-acceptance-compile --derived-data /tmp/new-acceptance
```

The compile-only artifact is explicitly unsigned/uninstalled in its manifest.
With the user's November 13 approval, a fresh output directory and
`--allow-provisioning-updates` were used to obtain signing records for the separate
identities. The builder verifies
actual signatures, matching teams, exact groups, expected identities and absence
of XCTest temporary exceptions before declaring a build signed. It also checks
that each embedded provisioning profile authorizes the signed App Group,
Keychain and AutoFill claims. A valid code seal alone is insufficient: an early
signed artifact lacked group authorization and failed native persistence. The
builder now enables automatic App Group registration for the approved test group.
It never installs, enables a provider, registers a device or launches an app.

The user canceled VM work; continue on the host with generated data. Apple
Passwords and the production iWarden provider remain outside this workflow.
LaunchServices may retain older test copies: verify the actual extension process
path and registered copy before accepting a native result. Do not remove a
production registration to resolve duplicate test artifacts. Native picker,
token and relying-party/device results must be recorded separately from build
success and these fixture checks.

API reference: [Apple credential export](https://developer.apple.com/documentation/authenticationservices/ascredentialexportmanager),
[Apple credential import](https://developer.apple.com/documentation/AuthenticationServices/ASCredentialImportManager).

Fixture-side activity ownership checks (injected callbacks, not OS acceptance):

```sh
xcrun swiftc -swift-version 6 -target arm64-apple-macos26.0 \
  Tools/CredentialExchangePeer/App/PeerActivityDelegate.swift \
  Tools/CredentialExchangePeer/Checks/ActivityCheck.swift -o /tmp/iwarden-peer-activity-check
/tmp/iwarden-peer-activity-check
```

They cover cold queuing, latest ownership, duplicate/replayed activities, unrelated
types, warm delivery, foreign-field filtering and malformed authorization.

## Optional reference-provider browser check

The separate provider now supports an independent Swift/CryptoKit assertion for
`GeneratedFixture`'s **preseeded public key**. It never queries the OS identity
index, reads a vault/Keychain, persists credentials or serves a real password.
It accepts only exact `localhost`, the known credential ID (or a discoverable
request), and a 32-byte system client-data hash. The UI requires a deliberate
Use Generated Passkey action and native owner authentication. Disappearance or
cancellation invalidates owned work and its authentication context.

This is a reference-vector browser interoperability check. The native import
path independently proves that the received fixture private key matches that
vector. The reference provider reconstructs the known key; it is **not a second
full vault client receiving/storing arbitrary exported keys**, and cannot certify
another official Bitwarden provider. Enabling it is a separate system permission,
not implied by signing or successful CEF transfer. The user approved and enabled
it on November 13. Safari selected More from CredentialExchangePeer, required
owner authentication and passed the independent relying-party assertion. This
certifies the public-vector browser check only; it does not imply arbitrary-key
custody or official-client acceptance.

Headless assertion binding and negative controls (not actual browser evidence):

```sh
xcrun swiftc -swift-version 6 -target arm64-apple-macos26.0 \
  Tools/CredentialExchangePeer/App/GeneratedFixture.swift \
  Tools/CredentialExchangePeer/Provider/ReferencePasskey.swift \
  Tools/CredentialExchangePeer/Checks/PasskeyCheck.swift -o /tmp/iwarden-reference-passkey-check
/tmp/iwarden-reference-passkey-check
```
