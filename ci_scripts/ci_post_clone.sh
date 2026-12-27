#!/bin/sh
# Xcode Cloud step: run the Swift packages' test suites before the app
# builds. The app scheme's test plan covers iWardenTests/iWardenUITests;
# package suites run here via swift test (they are plain SPM packages, and
# this mirrors how they run locally). A failure fails the workflow.
#
# VaultwardenIntegrationTests XCTSkip themselves without a local server.
set -e
cd "$CI_PRIMARY_REPOSITORY_PATH"
for package in WardenCrypto WardenAPI WardenSecurity WardenStore WardenVault WardenPortability WardenPasskey WardenShared WardenCLIProtocol; do
    echo "==> swift test: $package"
    if [ "$package" = WardenSecurity ]; then
        # Unoptimized Argon2id is slow enough to exceed the PIN tests' limits.
        swift test --package-path "$package" -c release -Xswiftc -enable-testing
    else
        swift test --package-path "$package"
    fi
done

# The companion CLI has no test target; keep its production executable building.
swift build --package-path WardenCLI
