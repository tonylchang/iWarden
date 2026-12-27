#!/usr/bin/env bash
# Build and install the iWarden CLI (`iwarden`) on macOS.
#
#   scripts/install-iwarden.sh [PREFIX]
#
# PREFIX defaults to /usr/local/bin (falls back to sudo if it isn't writable).
# The CLI is non-sandboxed on purpose — it talks to the running, unlocked app
# over a local socket. See docs/design/CLI.md.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
pkg="$repo_root/WardenCLI"
prefix="${1:-/usr/local/bin}"

echo "Building iwarden (release)…"
( cd "$pkg" && swift build -c release )
bin="$(cd "$pkg" && swift build -c release --show-bin-path)/iwarden"

echo "Installing → $prefix/iwarden"
if mkdir -p "$prefix" 2>/dev/null && cp "$bin" "$prefix/iwarden" 2>/dev/null; then
    chmod 755 "$prefix/iwarden"
else
    echo "  $prefix needs elevated permissions; retrying with sudo…"
    sudo mkdir -p "$prefix"
    sudo cp "$bin" "$prefix/iwarden"
    sudo chmod 755 "$prefix/iwarden"
fi

echo "Done. Enable Settings → Command-Line Tool in iWarden, then: iwarden status"
case ":$PATH:" in
    *":$prefix:"*) ;;
    *) echo "note: $prefix is not on your PATH. Add it to use \`iwarden\` directly." ;;
esac
