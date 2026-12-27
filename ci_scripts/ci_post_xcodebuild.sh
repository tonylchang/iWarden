#!/bin/sh
# Xcode Cloud post-build step: attach release notes to the TestFlight build.
#
# When the workflow's action is an Archive with TestFlight distribution,
# Xcode Cloud publishes the contents of TestFlight/WhatToTest.<locale>.txt
# as the build's "What to Test" notes. This generates that file from the
# commits since the previous tag, so every TestFlight build carries real
# notes without manual entry.
#
# No-op for non-archive actions (nothing to attach to).
set -e

if [ "$CI_XCODEBUILD_ACTION" != "archive" ]; then
    echo "Not an archive action ($CI_XCODEBUILD_ACTION); skipping release notes."
    exit 0
fi

REPO="$CI_PRIMARY_REPOSITORY_PATH"
NOTES_DIR="$REPO/TestFlight"
NOTES_FILE="$NOTES_DIR/WhatToTest.en-US.txt"
mkdir -p "$NOTES_DIR"

cd "$REPO"

# The previous tag reachable from HEAD, if any; otherwise the last 20 commits.
PREVIOUS_TAG="$(git describe --tags --abbrev=0 HEAD^ 2>/dev/null || true)"
if [ -n "$PREVIOUS_TAG" ]; then
    RANGE="$PREVIOUS_TAG..HEAD"
    HEADER="Changes since $PREVIOUS_TAG:"
else
    RANGE="HEAD~20..HEAD"
    HEADER="Recent changes:"
fi

{
    echo "$HEADER"
    echo
    # Subject lines only, excluding merge and chore/ci noise.
    git log --no-merges --pretty=format:'%s' "$RANGE" 2>/dev/null \
        | grep -viE '^(chore|ci|docs\(ci\)):' \
        | sed 's/^/• /' \
        | head -40
} > "$NOTES_FILE"

echo "Wrote release notes to $NOTES_FILE:"
cat "$NOTES_FILE"
