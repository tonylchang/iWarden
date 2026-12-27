#!/usr/bin/env bash
# Refreshes the vendored Public Suffix List.
#
# publicsuffix.org asks that the list be pulled from the canonical URL only,
# not from VCS mirrors, so that is the only source here. See
# docs/design/PUBLIC_SUFFIX_LIST.md.
set -euo pipefail

URL="https://publicsuffix.org/list/public_suffix_list.dat"
DEST="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/WardenVault/Sources/WardenVault/Resources/public_suffix_list.dat"
TMP="$(mktemp)"
trap 'rm -f "$TMP"' EXIT

echo "Fetching $URL"
curl -sSL --fail --max-time 120 -o "$TMP" "$URL"

# The list is a security boundary: a truncated or error-page response must not
# silently replace it, because missing rules fail *open* (two registrants under
# an absent suffix would share a base domain and cross-match).
rules="$(grep -cvE '^(//|$)' "$TMP" || true)"
if [ "$rules" -lt 8000 ]; then
    echo "Refusing to install: only $rules rules parsed (expected >8000)." >&2
    echo "The download was probably truncated or an error page." >&2
    exit 1
fi
if ! grep -q '^// ===BEGIN ICANN DOMAINS===' "$TMP"; then
    echo "Refusing to install: ICANN section marker missing." >&2
    exit 1
fi
if ! grep -q '^// ===BEGIN PRIVATE DOMAINS===' "$TMP"; then
    echo "Refusing to install: PRIVATE section marker missing (needed to keep" >&2
    echo "one tenant's github.io/duckdns.org credential off another's)." >&2
    exit 1
fi

old_version="$(grep -m1 '^// VERSION:' "$DEST" 2>/dev/null || echo '// VERSION: (none)')"
new_version="$(grep -m1 '^// VERSION:' "$TMP" || echo '// VERSION: (unknown)')"

cp "$TMP" "$DEST"

echo "Installed $rules rules -> $DEST"
echo "  was: $old_version"
echo "  now: $new_version"
echo
echo "Next: swift test --package-path WardenVault --filter CredentialMatcher"
