# Recoverable native acceptance fixture

Developer-only Python/Docker tooling, outside the product build. Restores a
**copy** of the generated two-account native-acceptance backup; it refuses other
account sets. Never use personal vaults. The app runtime remains Apple native.

```sh
python3 Tools/NativeAcceptance/server.py \
  --backup test-results/native-client-acceptance-reset/vaultwarden-recovery \
  --output test-results/new-native-acceptance \
  --hold-import-response 75
```

Use a new output directory every time. Requires Docker, Python 3.11+ and an
OpenSSL supporting `req -addext`. The pinned Vaultwarden image must be available.
Both listeners and the backend bind **127.0.0.1 only**. The native app retains its
original `http://localhost:61825` origin and cached-account identity. The printed
HTTPS origin uses a random port and advertises matching API/identity URLs for
official clients requiring HTTPS. Notification WebSocket requests return 503;
this fixture requires manual sync and cannot certify push notifications.

A fresh two-day CA/localhost certificate is generated. The runner **does not
install software, launch a browser or modify any trust store**. A CLI can use its
own `NODE_EXTRA_CA_CERTS`/`SSL_CERT_FILE`. An interactive official-extension check
needs separate approval for a new isolated browser profile, extension permissions
and CA trust restricted to that profile. Never add this CA to macOS trust or a
personal browser profile, disable certificate validation or bypass a browser
security warning. [Bitwarden's official extension documentation](https://bitwarden.com/help/getting-started-browserext/)
and [passkey documentation](https://bitwarden.com/help/storing-passkeys/) describe
the official browser-client path. Pin the marketplace version/hash in ignored
evidence; browser verification of its publisher/signature remains mandatory.

The optional hold applies only to a **successful backend response** to
`POST /api/ciphers/import`. The server has already committed when
`events.json` records `import-acknowledgment-held`; the client is still waiting.
Lock or cancel through the real app at that point, then verify the app does not
report completion or send later writes. Reconnect/sync the original account and
check the committed result. An interrupted request is **not** proof that zero
items were saved. Holds expire after the requested delay (maximum 120 seconds)
and release immediately when the runner stops. Omit the flag for normal flows.

`state.json` records origins, resource paths/counts and the exact owned container.
`events.json` contains only fixed operation labels, HTTP status and timestamps;
the relay logs no request paths, headers or payloads. Bodies are bounded at 2 MiB.
Only the configured loopback backend is reachable through it; foreign Host,
absolute targets, duplicate lengths and chunked framing are rejected.

Stop with Control-C. The runner stops only its container, takes a consistent
SQLite snapshot in `recovery/`, preserves its RSA key, verifies the two fixture
accounts, then removes that exact container and records `running: false`.
It never deletes output, prunes Docker or stops shared infrastructure. If recovery
fails, keep the stopped container/data and resolve the error before removing it.
Do not mount any evidence backup read-write.

```sh
python3 -m unittest discover -s Tools/NativeAcceptance -v
```

The ten tests exercise real loopback HTTP/TLS, rejection before writes,
acknowledgment holding after a stub backend commits, CA-scoped TLS verification,
configuration transport rewriting and generated-account-only backup recovery.
They are fixture tests, **not** native UI, official-client or real-server
acceptance. Record those results separately.

The hosted `NativeCredentialIdentityAcceptanceTests` probe is separate from
these HTTP/TLS tests. It requires both
`IWARDEN_RUN_DEDICATED_IDENTITY_ACCEPTANCE=1` and the exact
`net.1x0.iWarden.Acceptance` host ID before accessing the real Apple identity
store. It uses fresh generated RP scopes, saves metadata without private keys,
compares username/user-handle uniqueness and removes only its own records. It
attaches counts to the result bundle; it skips as **inconclusive** if no saved
entries are observed. It cannot certify Safari suggestions or credential use.
Use an isolated dedicated test-host run configuration,
never the production provider or a personal vault. The normal signed-app
browser checks remain a separate acceptance step.

## Destructive rotation scratch control

`--drop-rotation-response` closes only a successful rotation response, AFTER
the real backend has answered. Rejections remain visible; other requests and
the HTTPS reader are unaffected. `events.json` records fixed rotation labels
and status, never request bodies or credentials. The fixture advertises a
fixed scratch-mode marker so the opt-in test refuses a normal fixture BEFORE
authenticating or sending a mutation.

Restore a new expendable COPY from the latest canonical generated backup,
with an unmistakable name such as `rotation-SCRATCH-never-restore`. Keep the
normal Acceptance app/extension closed. Run only:

```sh
IWARDEN_ROTATION_FAULT_SCRATCH=1 swift test --package-path WardenVault \
  --filter RotationFaultLiveTests
```

This changes the second generated account's key. It verifies loss of a
successful reply, authoritative fresh-login recovery of the candidate key,
the preserved RSA pair and item/folder IDs. It does not certify AppModel's
durable recovery, all encrypted-field fidelity or native UI. Stop the runner
and retain its scratch recovery separately; NEVER promote the rotated fork to
the canonical native-acceptance backup. Continue normal acceptance from the
original untouched backup. Omit this flag for all ordinary native checks.
