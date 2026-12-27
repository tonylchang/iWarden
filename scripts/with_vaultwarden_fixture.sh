#!/usr/bin/env bash
# Runs a command against an isolated, seeded HTTPS Vaultwarden. No system
# trust changes, user vaults, fixed ports, or persistent Docker volumes.
# Usage: scripts/with_vaultwarden_fixture.sh [command [args...]]
# Default command: all API and Vault package tests.
set -euo pipefail

fixture_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
fixture_id="$(uuidgen | tr '[:upper:]' '[:lower:]')"
fixture_dir="${IWARDEN_FIXTURE_ARTIFACTS:-$fixture_root/test-results/compatibility-$fixture_id}"
fixture_image="${VAULTWARDEN_IMAGE:-vaultwarden/server:1.37.5}"
fixture_container="iwarden-compat-$fixture_id"
fixture_started=false
mkdir -p "$fixture_dir"
fixture_dir="$(cd "$fixture_dir" && pwd)"
export IWARDEN_FIXTURE_ARTIFACTS="$fixture_dir"
chmod 700 "$fixture_dir"

fixture_cleanup() {
  if [ "$fixture_started" = true ]; then
    docker logs "$fixture_container" > "$fixture_dir/server.log" 2>&1 || true
    docker rm -f "$fixture_container" >/dev/null 2>&1 || true
  fi
}
trap fixture_cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

for fixture_tool in docker openssl python3 curl; do
  command -v "$fixture_tool" >/dev/null || { echo "Missing fixture tool: $fixture_tool" >&2; exit 1; }
done
docker info >/dev/null

# A fresh CA and leaf per run. Clients trust this CA in their own test session
# (or NODE_EXTRA_CA_CERTS/SSL_CERT_FILE), never the machine's trust store.
openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 2 \
  -subj '/CN=iWarden Disposable Test CA' \
  -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign,cRLSign' \
  -addext 'subjectKeyIdentifier=hash' \
  -keyout "$fixture_dir/ca-key.pem" -out "$fixture_dir/ca.pem" > "$fixture_dir/tls.log" 2>&1
openssl req -newkey rsa:2048 -nodes -sha256 -subj '/CN=localhost' \
  -keyout "$fixture_dir/server-key.pem" -out "$fixture_dir/server.csr" >> "$fixture_dir/tls.log" 2>&1
cat > "$fixture_dir/server.ext" <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:localhost,IP:127.0.0.1
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid,issuer
EOF
openssl x509 -req -in "$fixture_dir/server.csr" -CA "$fixture_dir/ca.pem" \
  -CAkey "$fixture_dir/ca-key.pem" -CAcreateserial -out "$fixture_dir/server.pem" \
  -days 2 -sha256 -extfile "$fixture_dir/server.ext" >> "$fixture_dir/tls.log" 2>&1
chmod 600 "$fixture_dir/"*key.pem

fixture_port="$(python3 - <<'PY'
import socket
with socket.socket() as sock:
    sock.bind(('127.0.0.1', 0))
    print(sock.getsockname()[1])
PY
)"
export VAULTWARDEN_URL="https://127.0.0.1:$fixture_port"
export VAULTWARDEN_CA_CERTIFICATE="$fixture_dir/ca.pem"
export SSL_CERT_FILE="$VAULTWARDEN_CA_CERTIFICATE"
export NODE_EXTRA_CA_CERTS="$VAULTWARDEN_CA_CERTIFICATE"
export VAULTWARDEN_TOTP_SECRET_FILE="$fixture_dir/totp-secrets.json"

docker run -d --name "$fixture_container" \
  -p "127.0.0.1:$fixture_port:8000" \
  -v "$fixture_dir:/fixture:ro" \
  -e 'ROCKET_TLS={certs="/fixture/server.pem",key="/fixture/server-key.pem"}' \
  -e ROCKET_PORT=8000 -e "DOMAIN=$VAULTWARDEN_URL" \
  -e I_REALLY_WANT_VOLATILE_STORAGE=true -e SIGNUPS_ALLOWED=true \
  -e LOGIN_RATELIMIT_MAX_BURST=1000 -e ADMIN_RATELIMIT_MAX_BURST=1000 \
  -e UNAUTHENTICATED_RATELIMIT_MAX_BURST=1000 \
  "$fixture_image" > "$fixture_dir/container-id"
fixture_started=true
fixture_ready=false
for fixture_attempt in $(seq 1 50); do
  if curl --silent --fail --cacert "$VAULTWARDEN_CA_CERTIFICATE" "$VAULTWARDEN_URL/alive" > /dev/null; then
    fixture_ready=true
    break
  fi
  sleep 0.2
done
if [ "$fixture_ready" != true ]; then
  echo "HTTPS fixture failed to start; see $fixture_dir/server.log" >&2
  exit 1
fi

fixture_python="${FIXTURE_PYTHON:-}"
if [ -z "$fixture_python" ]; then
  python3 -m venv "$fixture_dir/venv"
  fixture_python="$fixture_dir/venv/bin/python"
  "$fixture_python" -m pip install --disable-pip-version-check 'argon2-cffi==25.1.0' > "$fixture_dir/python-dependencies.log" 2>&1
fi
"$fixture_python" -c 'import argon2' # missing Argon2 must not silently reduce coverage
"$fixture_python" "$fixture_root/scripts/setup_vaultwarden_fixtures.py" "$VAULTWARDEN_URL" > "$fixture_dir/seed.log" 2>&1
docker image inspect "$fixture_image" --format '{{json .RepoDigests}}' > "$fixture_dir/image-digests.json"
printf '%s\n' "$VAULTWARDEN_URL" > "$fixture_dir/server-url"
echo "Seeded HTTPS fixture: $VAULTWARDEN_URL"
echo "Evidence: $fixture_dir"

cd "$fixture_root"
if [ "$#" -gt 0 ]; then
  "$@"
else
  CI=1 swift test --package-path WardenAPI
  CI=1 swift test --package-path WardenVault
fi
