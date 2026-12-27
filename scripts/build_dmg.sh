#!/usr/bin/env bash
#
# build_dmg.sh — produce a Developer ID-signed macOS DMG of iWarden for VM
# testing, plus its SHA-256. Archives the Release build (all three appex
# targets — AutoFill, Share, Widget — need -allowProvisioningUpdates on BOTH
# archive and export), exports with the developer-id method, wraps the .app in
# a DMG, and prints the checksum + a codesign sanity check.
#
# Usage:  scripts/build_dmg.sh
#
# Env overrides:
#   OUT_DIR   where the DMG lands            (default ~/iWarden-builds)
#   TEAM_ID   signing team                   (default 6S59K4Y6Z7)
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${OUT_DIR:-$HOME/iWarden-builds}"
TEAM_ID="${TEAM_ID:-6S59K4Y6Z7}"
SHA="$(git -C "$REPO_DIR" rev-parse --short=7 HEAD)"
DIRTY=""
git -C "$REPO_DIR" diff --quiet || DIRTY="-dirty"
WORK="$(mktemp -d)"
ARCHIVE="$WORK/iWarden.xcarchive"
EXPORT="$WORK/export"
PLIST="$WORK/ExportOptions.plist"
STAGE="$WORK/dmg"
DMG="$OUT_DIR/iWarden-macOS-${SHA}${DIRTY}.dmg"

log() { printf '\n[dmg] %s\n' "$*"; }
die() { printf '[dmg] error: %s\n' "$*" >&2; exit 1; }
trap 'rm -rf "$WORK"' EXIT

[ -z "$DIRTY" ] || log "warning: working tree is dirty — the DMG name is tagged -dirty and won't match a clean commit."

log "archiving (Release, Developer ID)…"
xcodebuild -project "$REPO_DIR/iWarden.xcodeproj" \
  -scheme iWarden -configuration Release \
  -destination 'generic/platform=macOS' \
  -archivePath "$ARCHIVE" \
  archive -allowProvisioningUpdates >/dev/null || die "archive failed"

cat > "$PLIST" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>method</key><string>developer-id</string>
    <key>teamID</key><string>${TEAM_ID}</string>
    <key>signingStyle</key><string>automatic</string>
</dict>
</plist>
EOF

log "exporting (developer-id)…"
xcodebuild -exportArchive \
  -archivePath "$ARCHIVE" \
  -exportPath "$EXPORT" \
  -exportOptionsPlist "$PLIST" \
  -allowProvisioningUpdates >/dev/null || die "export failed"

APP="$EXPORT/iWarden.app"
[ -d "$APP" ] || die "exported app not found at $APP"

log "packaging DMG…"
mkdir -p "$STAGE" "$OUT_DIR"
cp -R "$APP" "$STAGE/"
ln -s /Applications "$STAGE/Applications"
rm -f "$DMG"
hdiutil create -volname "iWarden" -srcfolder "$STAGE" -ov -format UDZO "$DMG" >/dev/null || die "hdiutil create failed"

log "verifying…"
hdiutil verify "$DMG" >/dev/null && echo "  hdiutil verify: VALID"
codesign --verify --deep --strict --verbose=1 "$APP" 2>&1 | sed 's/^/  /' || true
echo "  --- nested extensions ---"
for ext in AutoFill Share Widget; do
  appex=$(/usr/bin/find "$APP/Contents/PlugIns" -maxdepth 1 -name "*.appex" 2>/dev/null | grep -i "$ext" || true)
  [ -n "$appex" ] && { printf '  %s: ' "$(basename "$appex")"; codesign --verify --strict "$appex" 2>&1 && echo "valid" || echo "INVALID"; }
done
echo "  --- signing identity ---"
codesign -dvv "$APP" 2>&1 | grep -E "Authority=Developer ID|TeamIdentifier|Identifier=" | sed 's/^/  /' || true

CHECKSUM="$(shasum -a 256 "$DMG" | awk '{print $1}')"
log "DONE"
echo "  DMG:      $DMG"
echo "  SHA-256:  $CHECKSUM"
echo "  Commit:   $(git -C "$REPO_DIR" rev-parse HEAD)"
LATEST_PLAN="$(ls "$REPO_DIR"/docs/TEST_PLAN_MACOS_*.md 2>/dev/null | sort -V | tail -1)"
echo "  Test plan: ${LATEST_PLAN#"$REPO_DIR"/}"
