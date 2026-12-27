#!/usr/bin/env bash
# Run inside with_vaultwarden_fixture.sh. All CLI state and credentials belong
# to the disposable fixture; npm/Node are test tools, never app dependencies.
set -euo pipefail
: "${VAULTWARDEN_URL:?Run inside scripts/with_vaultwarden_fixture.sh}"
: "${IWARDEN_FIXTURE_ARTIFACTS:?Fixture artifact directory is required}"
compat_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
compat_cli_version=2026.10.1
if [ -z "${IWARDEN_BW_CLI:-}" ]; then
  npm install --prefix "$IWARDEN_FIXTURE_ARTIFACTS/cli-tool" --no-audit --no-fund \
    "@bitwarden/cli@$compat_cli_version" > "$IWARDEN_FIXTURE_ARTIFACTS/cli-install.log" 2>&1
  export IWARDEN_BW_CLI="$IWARDEN_FIXTURE_ARTIFACTS/cli-tool/node_modules/.bin/bw"
fi
export BITWARDENCLI_APPDATA_DIR="$IWARDEN_FIXTURE_ARTIFACTS/cli-state"
export BW_NOINTERACTION=true
export IWARDEN_FIXTURE_PASSWORD='fixture master password 2026!'
"$IWARDEN_BW_CLI" --version > "$IWARDEN_FIXTURE_ARTIFACTS/cli-version"
"$IWARDEN_BW_CLI" config server "$VAULTWARDEN_URL" > "$IWARDEN_FIXTURE_ARTIFACTS/cli-config.log"
export BW_SESSION
BW_SESSION="$("$IWARDEN_BW_CLI" login compatibility-user@iwarden.test --passwordenv IWARDEN_FIXTURE_PASSWORD --raw)"
"$IWARDEN_BW_CLI" sync > "$IWARDEN_FIXTURE_ARTIFACTS/cli-sync.log"
"$IWARDEN_BW_CLI" export --format json --output "$IWARDEN_FIXTURE_ARTIFACTS/official-plaintext.json" > "$IWARDEN_FIXTURE_ARTIFACTS/cli-export.log"
"$IWARDEN_BW_CLI" export --format encrypted_json --output "$IWARDEN_FIXTURE_ARTIFACTS/official-account.json" >> "$IWARDEN_FIXTURE_ARTIFACTS/cli-export.log"
"$IWARDEN_BW_CLI" export --format encrypted_json --password 'fixture export password' \
  --output "$IWARDEN_FIXTURE_ARTIFACTS/official-password.json" >> "$IWARDEN_FIXTURE_ARTIFACTS/cli-export.log"
# Some upstream CLI failures return an empty result with a zero exit status.
# Missing/empty outputs must fail this gate rather than certify no data.
python3 - <<'PY'
import json, os
from pathlib import Path
root=Path(os.environ['IWARDEN_FIXTURE_ARTIFACTS'])
for kind in ['plaintext','account','password']:
    data=json.loads((root/f'official-{kind}.json').read_text())
    if kind!='password':
        assert len(data['items']) >= 12, 'Official export is missing fixture records'
PY
cd "$compat_root"
CI=1 swift test --package-path WardenAPI --scratch-path "${IWARDEN_API_SCRATCH:-$compat_root/WardenAPI/.build}" \
  > "$IWARDEN_FIXTURE_ARTIFACTS/api-tests.log" 2>&1
CI=1 swift test --package-path WardenVault --scratch-path "${IWARDEN_VAULT_SCRATCH:-$compat_root/WardenVault/.build}" \
  > "$IWARDEN_FIXTURE_ARTIFACTS/vault-tests.log" 2>&1
CI=1 swift test --package-path WardenPortability --scratch-path "${IWARDEN_PORTABILITY_SCRATCH:-$compat_root/WardenPortability/.build}" \
  > "$IWARDEN_FIXTURE_ARTIFACTS/portability-tests.log" 2>&1
"$IWARDEN_BW_CLI" logout > "$IWARDEN_FIXTURE_ARTIFACTS/cli-logout.log"
echo "HTTPS and official-client compatibility checks passed. Evidence: $IWARDEN_FIXTURE_ARTIFACTS"
