#!/bin/sh
# Xcode Cloud pre-build step: stamp a unique, increasing build number on
# archive actions so TestFlight / App Store never reject a duplicate upload.
#
# The project pins CURRENT_PROJECT_VERSION = 1 (CFBundleVersion derives from it)
# and does NOT use apple-generic versioning, so `agvtool` is a no-op here —
# rewrite the build setting directly instead. CI_BUILD_NUMBER is Xcode Cloud's
# monotonic per-workflow counter. Only archives need it; build/test actions
# must not mutate the checkout, so this is a no-op for them.
set -e

if [ "$CI_XCODEBUILD_ACTION" != "archive" ]; then
    echo "Not an archive action ($CI_XCODEBUILD_ACTION); leaving build number at its pinned value."
    exit 0
fi

cd "$CI_PRIMARY_REPOSITORY_PATH"
echo "Stamping CURRENT_PROJECT_VERSION = $CI_BUILD_NUMBER across all targets"
# Xcode Cloud runs on macOS -> BSD sed (-i '').
sed -i '' -E "s/CURRENT_PROJECT_VERSION = [0-9]+;/CURRENT_PROJECT_VERSION = ${CI_BUILD_NUMBER};/g" \
    iWarden.xcodeproj/project.pbxproj
echo "Set on $(grep -c "CURRENT_PROJECT_VERSION = ${CI_BUILD_NUMBER};" iWarden.xcodeproj/project.pbxproj) configs."
