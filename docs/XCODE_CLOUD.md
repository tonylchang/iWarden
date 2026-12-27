# Xcode Cloud CI

iWarden's primary CI runs on Xcode Cloud, configured through App Store Connect
(not versioned in this repository). This document describes what it runs.

## Pipeline

1. **`ci_scripts/ci_post_clone.sh`** — runs `swift test` for every local Swift
   package before the app builds:
   `WardenCrypto`, `WardenAPI`, `WardenSecurity`, `WardenStore`, `WardenVault`,
   `WardenPortability`, `WardenPasskey`, `WardenShared`, `WardenCLIProtocol`.
   Also runs `swift build` for `WardenCLI` (which has no test target).
   A failure in any package fails the workflow.

2. **App scheme tests** — the shared `iWarden` scheme runs `iWardenTests` and
   `iWardenUITests` via `iWarden.xctestplan`.

## What self-skips in CI

- **Live Vaultwarden interop tests** (`VaultwardenIntegrationTests`,
  `*LiveTests` suites) — `XCTSkip` when no server is reachable. Xcode Cloud
  runs no Vaultwarden server. These are exercised in local runs with
  `scripts/with_vaultwarden_fixture.sh`.
- **Snapshot tests** — skip when reference images are absent from the
  checkout. Snapshots are recorded locally via the `iWarden-RecordSnapshots`
  test plan.
- **Official CLI interop** (`LiveOfficialClientTests`) — skips unless
  `IWARDEN_BW_CLI` and `BW_SESSION` are set.

## GitHub Actions

Two GitHub Actions workflows are included. They run only when Actions is turned
on for the repository:

- **`crypto-reference-check.yml`** — weekly (Monday 06:17 UTC) differential
  check of the from-scratch Argon2id and BLAKE2b against the upstream C
  reference implementations over randomized inputs. This stays on GitHub
  Actions because it clones and compiles third-party C references, which is
  awkward in Xcode Cloud's `ci_scripts` environment.
- **`package-tests.yml`** — runs every package's `swift test` on each push
  and pull request, giving visible per-PR feedback.

## Local equivalent

```sh
for pkg in WardenCrypto WardenAPI WardenSecurity WardenStore WardenVault \
           WardenPortability WardenPasskey WardenShared WardenCLIProtocol; do
    (cd "$pkg" && swift test)
done
swift build --package-path WardenCLI
```
