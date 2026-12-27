# Local generated-data relying party

Developer-only website for actual Safari/OS password-fill, passkey registration
and assertion checks. Never bundled into the application. Uses public fixture
credentials and an in-memory public-key registry; no real account is created.

The Python standard library serves HTTP on **127.0.0.1 only**. Use the printed
`http://localhost:<port>` origin: both the Host header and POST Origin must match.
No system trust, TLS configuration or browser security setting is changed.
The site's JavaScript calls the browser's actual WebAuthn API; it is test-site
glue, not a JavaScript runtime in iWarden. Do not expose this fixture publicly.

Verification is native Swift/CryptoKit, reusing the product's bounded CBOR codec.
It checks ES256/none-attestation registration, credential ID/public-key binding,
exact challenge and origin, localhost RP hash, user presence/verification,
supported flags, assertion signatures, user handle and counter progression.
The HTTP layer binds assertions to registered IDs, expires challenges after two
minutes and consumes them once. The transferred-fixture button uses the known
public vector from `CredentialExchangePeer`; only a **real OS/browser assertion**
after native import closes that acceptance gate.

Passwords/private keys and browser response bodies are never logged or saved.
The optional report contains only operation names, verification results and
timestamps. Registration public keys and challenges live only in memory. On
restart, create a new test passkey or use the public transferred fixture vector.

```sh
xcrun swiftc -swift-version 6 -target arm64-apple-macos26.0 \
  WardenPasskey/Sources/WardenPasskey/CBOR.swift Tools/PasskeyRelyingParty/Verify.swift \
  -o /tmp/iwarden-rp-verify
/tmp/iwarden-rp-verify --self-check
python3 Tools/PasskeyRelyingParty/server.py --verifier /tmp/iwarden-rp-verify \
  --report /tmp/iwarden-rp-events.json
```

Open the printed localhost URL **on the host Mac that runs this server**.
Use only the separately signed iWarden Acceptance provider and generated-data
vault. Keep personal Passwords data out of this workflow.
Stop the server with Control-C; it leaves no account/private-key store behind.

Actual host Safari password fill, passkey registration and passkey assertion
passed on November 13 using Acceptance. The independent verifier also accepted
the imported public-vector key through Acceptance and the separate native
reference signer. On November 14 the official Bitwarden Firefox extension asserted a fresh
native-created random key, and native iWarden asserted an official-created key
after server sync. Both actual signatures passed. On November 15, distinct
username/handle controls also passed direct Safari suggestions for native-created
and official-created keys, official assertion of the native key, host-quit/account-
switch persistence and cancelled-unlock recovery. Repeated-identity behavior
remains a separate characterization question. See
[compatibility and known limits](../../docs/COMPATIBILITY.md). Those results are separate from the
headless self-checks below.

Native self-check: registration and assertion vectors pass; altered challenge,
origin, signature, user verification, RP hash and counter are rejected. The
headless HTTP check verifies page/script serving, Host/Origin rejection, missing
registration, public password comparison, nonce replay, wrong credential IDs and
malformed bodies. **These are fixture checks, not successful browser/OS flows.**
Actual native provider, credential exchange, second-client and device results
must be recorded with their corresponding UI/OS evidence.

This is a deliberately limited test fixture, not a production authentication
service or a substitute for independent interoperability/security review.

Repeated registrations issue fresh challenges without inheriting a previous key
ID. Assertion challenges still bind to the exact selected ID/key and expire once
consumed. The three HTTP routing/identity controls use a verifier stub, independently of
the native verifier and actual browser checks:

```sh
python3 -m unittest discover -s Tools/PasskeyRelyingParty -v
```

By default the fixture reuses a username/user handle across registrations.
For an independent identity control, launch separate instances with
`--account generated-control-a` and `--account generated-control-b`. Each label
sets a distinct public username and stable derived user handle. The reference
transferred-key and password-fill operations retain their original public vector.
Assertion verification remains bound to the selected account's handle. A missing
direct suggestion alone does not prove that a key cannot be recovered or used.
