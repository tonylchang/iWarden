#!/usr/bin/env bash
#
# rig_host.sh — bring up the host-side Vaultwarden fixture rig for iWarden VM
# testing: Colima (Docker runtime) + a seeded Vaultwarden container on
# 127.0.0.1:8889, relayed onto the VM-facing gateway 192.168.64.1:8888 with
# socat. The VM points iWarden's Self-hosted URL at http://192.168.64.1:8888;
# the browser web-vault checks front this with Caddy inside the VM
# (scripts/tls_relay_vm.sh).
#
# Usage:
#   scripts/rig_host.sh start     # colima + container + seed + relay (default)
#   scripts/rig_host.sh stop      # stop the relay + container (data volume kept)
#   scripts/rig_host.sh status    # show each piece's state
#   scripts/rig_host.sh nuke      # stop + delete the data volume (fresh fixtures)
#
# Env overrides:
#   VW_LOCAL_PORT   host loopback port for Vaultwarden (default 8889)
#   VW_RELAY_IP     VM-facing bind IP                  (default 192.168.64.1)
#   VW_RELAY_PORT   VM-facing relay port               (default 8888)
#   VW_DOMAIN       optional Vaultwarden DOMAIN (e.g. https://localhost:8443)
set -euo pipefail

VW_LOCAL_PORT="${VW_LOCAL_PORT:-8889}"
VW_RELAY_IP="${VW_RELAY_IP:-192.168.64.1}"
VW_RELAY_PORT="${VW_RELAY_PORT:-8888}"
CONTAINER="iwarden-vaultwarden"
VOLUME="iwarden-vaultwarden-data"
NETWORK="iwarden-rig"
# SSO / Keycloak (opt-in; see the `sso` subcommand and docs/design/SSO.md).
KC_CONTAINER="iwarden-keycloak"
KC_LOCAL_PORT="${KC_LOCAL_PORT:-8890}"
KC_RELAY_PORT="${KC_RELAY_PORT:-8890}"
# The OIDC issuer is a *hostname* (not an IP) so both sides resolve the same
# issuer STRING to the right place:
#   • Vaultwarden container → Docker embedded DNS → the Keycloak container
#     (a --network-alias on Keycloak; no host round-trip).
#   • VM browser → its /etc/hosts (`192.168.64.1 iwarden-sso.test`) → the socat
#     relay → Keycloak.
# An IP-literal issuer can't work: Vaultwarden dials it directly, bypassing
# /etc/hosts, and the VM-facing 192.168.64.1 isn't routable from Colima.
SSO_ISSUER_HOST="${SSO_ISSUER_HOST:-iwarden-sso.test}"
# Keycloak serves HTTPS so the WHOLE browser flow is same-scheme (Round 19 found
# a mixed-scheme HTTP-Keycloak/HTTPS-Vaultwarden flow dropped Keycloak's
# AUTH_SESSION_ID cookie → login always failed). Keycloak has a self-signed cert
# for SSO_ISSUER_HOST; the Vaultwarden container trusts its CA for the
# backchannel, and the VM browser must trust the same CA (see the test plan).
SSO_ISSUER="${SSO_ISSUER:-https://${SSO_ISSUER_HOST}:${KC_RELAY_PORT}/realms/iwarden}"
SSO_CLIENT_SECRET="${SSO_CLIENT_SECRET:-iwarden-sso-secret}"
REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# Rig TLS material (self-signed; generated on demand, gitignored). The CA is
# shared to the VM via the repo folder so the browser can trust it.
SSO_CERT_DIR="${SSO_CERT_DIR:-$REPO_DIR/scripts/keycloak/certs}"

log() { printf '[rig] %s\n' "$*"; }
die() { printf '[rig] error: %s\n' "$*" >&2; exit 1; }

ensure_tools() {
  for t in colima docker socat python3; do
    command -v "$t" >/dev/null 2>&1 || die "$t not found — brew install colima docker socat python@3.12"
  done
}

ensure_colima() {
  if ! colima status >/dev/null 2>&1; then
    log "starting Colima (Docker runtime)…"
    colima start
  fi
  docker info >/dev/null 2>&1 || die "Docker not reachable even after colima start"
}

ensure_container() {
  if docker ps -a --format '{{.Names}}' | grep -qx "$CONTAINER"; then
    docker start "$CONTAINER" >/dev/null
    log "container $CONTAINER started (existing data volume kept)."
  else
    log "creating container ${CONTAINER}…"
    local domain_args=()
    [ -n "${VW_DOMAIN:-}" ] && domain_args=(-e "DOMAIN=${VW_DOMAIN}")
    docker run -d --name "$CONTAINER" \
      -e SIGNUPS_ALLOWED=true \
      -e LOGIN_RATELIMIT_MAX_BURST=100 \
      -e ADMIN_RATELIMIT_MAX_BURST=100 \
      ${domain_args[@]+"${domain_args[@]}"} \
      -v "$VOLUME:/data" \
      -p "127.0.0.1:${VW_LOCAL_PORT}:80" \
      vaultwarden/server:latest >/dev/null
  fi

  log "waiting for Vaultwarden on 127.0.0.1:${VW_LOCAL_PORT}…"
  for _ in $(seq 1 30); do
    if curl -fsS --max-time 3 "http://127.0.0.1:${VW_LOCAL_PORT}/alive" >/dev/null 2>&1; then
      log "Vaultwarden is up."
      return 0
    fi
    sleep 1
  done
  die "Vaultwarden did not become healthy on 127.0.0.1:${VW_LOCAL_PORT}"
}

seed_fixtures() {
  log "seeding fixtures…"
  python3 "$REPO_DIR/scripts/setup_vaultwarden_fixtures.py" "http://127.0.0.1:${VW_LOCAL_PORT}"
}

relay_running() {
  pgrep -f "socat TCP-LISTEN:${VW_RELAY_PORT},bind=${VW_RELAY_IP}" >/dev/null 2>&1
}

start_relay() {
  if relay_running; then
    log "relay already running on ${VW_RELAY_IP}:${VW_RELAY_PORT}."
    return 0
  fi
  # The VM-facing IP (bridge100) only exists while the macOS virtualization
  # network is up — i.e. when the test VM is running. Warn but don't fail the
  # whole bring-up if it isn't there yet.
  if ! ifconfig 2>/dev/null | grep -q "inet ${VW_RELAY_IP} "; then
    log "warning: ${VW_RELAY_IP} is not currently a local interface — start the test VM, then rerun 'start' to bring the relay up."
    return 0
  fi
  nohup socat "TCP-LISTEN:${VW_RELAY_PORT},bind=${VW_RELAY_IP},fork,reuseaddr" \
    "TCP:127.0.0.1:${VW_LOCAL_PORT}" >/tmp/iwarden-socat.log 2>&1 &
  sleep 1
  relay_running && log "relay up: ${VW_RELAY_IP}:${VW_RELAY_PORT} -> 127.0.0.1:${VW_LOCAL_PORT}." \
    || die "socat relay failed to start (see /tmp/iwarden-socat.log)"
}

cmd_start() {
  ensure_tools; ensure_colima; ensure_container; seed_fixtures; start_relay
  log "done. iWarden Self-hosted URL for the VM: http://${VW_RELAY_IP}:${VW_RELAY_PORT}"
  log "note: relay + Colima are uptime-bound — they stop on sleep/logout; rerun 'start' to restore. Data survives in the '$VOLUME' volume."
}

# --- SSO / Keycloak (opt-in) ------------------------------------------------
#
# Brings up a Keycloak IdP with the `iwarden` realm (client `vaultwarden`,
# user sso-user) and reconfigures Vaultwarden with the SSO_* env so the two
# speak OIDC. The issuer is a hostname resolved via Docker DNS on Vaultwarden's
# side and via /etc/hosts + the socat relay on the VM's side (see SSO_ISSUER
# above). See docs/design/SSO.md.

ensure_network() {
  docker network inspect "$NETWORK" >/dev/null 2>&1 || docker network create "$NETWORK" >/dev/null
}

# Generate the rig's self-signed TLS material once: a CA, a server cert for the
# issuer host (SAN), and a CA bundle for Vaultwarden (the container image's
# system CAs + our CA, so the SSO backchannel over HTTPS validates while other
# TLS still works).
ensure_sso_certs() {
  mkdir -p "$SSO_CERT_DIR"
  if [ ! -f "$SSO_CERT_DIR/server.crt" ] || [ ! -f "$SSO_CERT_DIR/ca.crt" ]; then
    log "generating rig TLS certs for ${SSO_ISSUER_HOST}…"
    openssl genrsa -out "$SSO_CERT_DIR/ca.key" 2048 2>/dev/null
    openssl req -x509 -new -nodes -key "$SSO_CERT_DIR/ca.key" -sha256 -days 3650 \
      -subj "/CN=iWarden SSO Rig CA" -out "$SSO_CERT_DIR/ca.crt" 2>/dev/null
    openssl genrsa -out "$SSO_CERT_DIR/server.key" 2048 2>/dev/null
    openssl req -new -key "$SSO_CERT_DIR/server.key" -subj "/CN=${SSO_ISSUER_HOST}" \
      -out "$SSO_CERT_DIR/server.csr" 2>/dev/null
    printf 'subjectAltName=DNS:%s,DNS:localhost,IP:127.0.0.1\n' "$SSO_ISSUER_HOST" > "$SSO_CERT_DIR/san.cnf"
    # LEAF must be <= 398 days: since Sept 2020 Apple rejects any TLS *server*
    # cert with a longer validity, and it is not overridable by trusting the
    # root — Round 19 found a 3650-day leaf silently failed every browser SSO
    # attempt. The 10-year CA above is fine; only the leaf is capped. Keep
    # ca.key so the leaf can be reissued without regenerating (and re-trusting)
    # the CA.
    openssl x509 -req -in "$SSO_CERT_DIR/server.csr" -CA "$SSO_CERT_DIR/ca.crt" \
      -CAkey "$SSO_CERT_DIR/ca.key" -CAcreateserial -days 397 -sha256 \
      -extfile "$SSO_CERT_DIR/san.cnf" -out "$SSO_CERT_DIR/server.crt" 2>/dev/null
  fi
  # (Re)build Vaultwarden's trust bundle = image system CAs + our CA.
  if [ ! -f "$SSO_CERT_DIR/vw-ca-bundle.crt" ]; then
    docker run --rm vaultwarden/server:latest cat /etc/ssl/certs/ca-certificates.crt > "$SSO_CERT_DIR/vw-ca-bundle.crt" 2>/dev/null \
      || die "couldn't read the Vaultwarden image CA bundle"
    cat "$SSO_CERT_DIR/ca.crt" >> "$SSO_CERT_DIR/vw-ca-bundle.crt"
  fi
}

ensure_keycloak() {
  ensure_network
  ensure_sso_certs
  if docker ps -a --format '{{.Names}}' | grep -qx "$KC_CONTAINER"; then
    docker start "$KC_CONTAINER" >/dev/null
    log "keycloak $KC_CONTAINER started."
  else
    log "creating keycloak $KC_CONTAINER (HTTPS, importing the iwarden realm)…"
    # Serve HTTPS on KC_LOCAL_PORT so the issuer scheme+port is identical on
    # every path (Docker DNS backchannel, socat relay, VM browser). The
    # --network-alias lets the Vaultwarden container resolve the issuer host over
    # Docker DNS; the self-signed cert covers that host (SAN).
    docker run -d --name "$KC_CONTAINER" --network "$NETWORK" \
      --network-alias "$SSO_ISSUER_HOST" \
      -p "127.0.0.1:${KC_LOCAL_PORT}:${KC_LOCAL_PORT}" \
      -e KEYCLOAK_ADMIN=admin -e KEYCLOAK_ADMIN_PASSWORD=admin \
      -e KC_HTTPS_PORT="${KC_LOCAL_PORT}" \
      -e KC_HTTPS_CERTIFICATE_FILE=/certs/server.crt \
      -e KC_HTTPS_CERTIFICATE_KEY_FILE=/certs/server.key \
      -e KC_HOSTNAME="https://${SSO_ISSUER_HOST}:${KC_RELAY_PORT}" \
      -e KC_HOSTNAME_BACKCHANNEL_DYNAMIC=true \
      -v "$REPO_DIR/scripts/keycloak:/opt/keycloak/data/import:ro" \
      -v "$SSO_CERT_DIR:/certs:ro" \
      quay.io/keycloak/keycloak:26.0 \
      start-dev --import-realm >/dev/null
  fi
  log "waiting for Keycloak (HTTPS) on 127.0.0.1:${KC_LOCAL_PORT}…"
  for _ in $(seq 1 60); do
    curl -fsS --cacert "$SSO_CERT_DIR/ca.crt" --resolve "${SSO_ISSUER_HOST}:${KC_LOCAL_PORT}:127.0.0.1" --max-time 3 \
      "https://${SSO_ISSUER_HOST}:${KC_LOCAL_PORT}/realms/iwarden/.well-known/openid-configuration" >/dev/null 2>&1 \
      && { log "keycloak realm 'iwarden' is up (HTTPS)."; return 0; }
    sleep 1
  done
  die "Keycloak realm did not become ready on https://127.0.0.1:${KC_LOCAL_PORT}"
}

# Recreate the Vaultwarden container with the SSO_* env (the base container
# has none). Data volume is preserved. Joining $NETWORK lets Vaultwarden resolve
# the issuer host (SSO_ISSUER_HOST) to the Keycloak container over Docker DNS.
recreate_vaultwarden_with_sso() {
  ensure_network
  ensure_sso_certs
  docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
  # SSO REQUIRES DOMAIN, and it must equal the ORIGIN the app points at — not
  # just any registered redirect URI. Vaultwarden binds the SSO session to the
  # authorize-request origin and rejects a callback that comes back on a
  # different one ("SSO session binding mismatch"). Since the whole flow is now
  # HTTPS (Keycloak too), the app uses https://localhost:8443 (the VM Caddy from
  # scripts/tls_relay_vm.sh) — so DOMAIN must be that, and that oidc-signin
  # callback is a registered redirect URI in the realm. SSL_CERT_FILE points
  # Vaultwarden at a CA bundle that trusts the rig's Keycloak cert so the SSO
  # backchannel (discovery + token) validates over HTTPS.
  local sso_domain="${VW_DOMAIN:-https://localhost:8443}"
  docker run -d --name "$CONTAINER" --network "$NETWORK" \
    -e DOMAIN="${sso_domain}" \
    -e SIGNUPS_ALLOWED=true \
    -e LOGIN_RATELIMIT_MAX_BURST=100 -e ADMIN_RATELIMIT_MAX_BURST=100 \
    -e SSO_ENABLED=true \
    -e SSO_ONLY=false \
    -e SSO_PKCE=true \
    -e SSO_AUTHORITY="${SSO_ISSUER}" \
    -e SSO_CLIENT_ID=vaultwarden \
    -e SSO_CLIENT_SECRET="${SSO_CLIENT_SECRET}" \
    -e SSO_SIGNUPS_MATCH_EMAIL=true \
    -e SSL_CERT_FILE=/certs/vw-ca-bundle.crt \
    -v "$SSO_CERT_DIR:/certs:ro" \
    -v "$VOLUME:/data" \
    -p "127.0.0.1:${VW_LOCAL_PORT}:80" \
    vaultwarden/server:latest >/dev/null
  for _ in $(seq 1 30); do
    curl -fsS --max-time 3 "http://127.0.0.1:${VW_LOCAL_PORT}/alive" >/dev/null 2>&1 && return 0
    sleep 1
  done
  die "Vaultwarden (SSO) did not become healthy"
}

start_keycloak_relay() {
  if pgrep -f "socat TCP-LISTEN:${KC_RELAY_PORT},bind=${VW_RELAY_IP}" >/dev/null 2>&1; then
    log "keycloak relay already running."; return 0
  fi
  if ! ifconfig 2>/dev/null | grep -q "inet ${VW_RELAY_IP} "; then
    log "warning: ${VW_RELAY_IP} isn't a local interface yet — start the VM, then rerun 'sso'."
    return 0
  fi
  nohup socat "TCP-LISTEN:${KC_RELAY_PORT},bind=${VW_RELAY_IP},fork,reuseaddr" \
    "TCP:127.0.0.1:${KC_LOCAL_PORT}" >/tmp/iwarden-socat-kc.log 2>&1 &
  sleep 1
  log "keycloak relay up: ${VW_RELAY_IP}:${KC_RELAY_PORT} -> 127.0.0.1:${KC_LOCAL_PORT}."
}

cmd_sso() {
  ensure_tools; ensure_colima
  ensure_keycloak
  recreate_vaultwarden_with_sso
  seed_fixtures
  start_relay
  start_keycloak_relay
  log "SSO rig up (all-HTTPS). issuer: ${SSO_ISSUER}"
  log "VM setup 1: scripts/tls_relay_vm.sh start (Caddy → https://localhost:8443 for Vaultwarden)."
  log "VM setup 2: add '${VW_RELAY_IP} ${SSO_ISSUER_HOST}' to the test VM's /etc/hosts."
  log "VM setup 3: trust the rig CA so the browser accepts Keycloak's cert:"
  log "            sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain '${SSO_CERT_DIR}/ca.crt'"
  log "VM: iWarden Self-hosted URL https://localhost:8443 (must equal DOMAIN so SSO session-binding matches)."
  log "SSO login → Keycloak (user sso-user@iwarden.test). Verify: scripts/rig_host.sh sso-verify"
}

cmd_sso_verify() {
  printf '[rig] keycloak discovery (loopback, HTTPS): '
  curl -fsS --cacert "$SSO_CERT_DIR/ca.crt" --resolve "${SSO_ISSUER_HOST}:${KC_LOCAL_PORT}:127.0.0.1" --max-time 3 \
    "https://${SSO_ISSUER_HOST}:${KC_LOCAL_PORT}/realms/iwarden/.well-known/openid-configuration" \
    | python3 -c "import json,sys; d=json.load(sys.stdin); print('issuer', d['issuer'])" 2>/dev/null || echo "unreachable"
  printf '[rig] vaultwarden SSO env: '
  docker exec "$CONTAINER" printenv SSO_AUTHORITY 2>/dev/null || echo "(none — run 'sso' first)"
  printf '[rig] container -> issuer discovery (Docker DNS): '
  # The Vaultwarden image ships curl (no wget). Confirm the discovery doc's
  # issuer matches SSO_AUTHORITY — that exact-match is what Vaultwarden enforces.
  docker exec "$CONTAINER" sh -c \
    "curl -fsS -m 3 ${SSO_ISSUER}/.well-known/openid-configuration" 2>/dev/null \
    | python3 -c "import json,sys; d=json.load(sys.stdin); print('issuer', d['issuer'], '(MATCH)' if d['issuer']=='${SSO_ISSUER}' else '(MISMATCH)')" 2>/dev/null \
    || echo "unreachable"
  # The VM-facing relays: the host can't curl its own vmnet IP (routing), so
  # check the socat LISTENERs exist — Round 19 stalled when the Keycloak relay
  # was silently down and this check would have caught it.
  printf '[rig] VM-facing relays (socat LISTEN on %s): ' "${VW_RELAY_IP}"
  local kc_up vw_up
  lsof -nP -iTCP@"${VW_RELAY_IP}":"${KC_RELAY_PORT}" -sTCP:LISTEN >/dev/null 2>&1 && kc_up="keycloak:${KC_RELAY_PORT} up" || kc_up="keycloak:${KC_RELAY_PORT} DOWN"
  lsof -nP -iTCP@"${VW_RELAY_IP}":"${VW_RELAY_PORT}" -sTCP:LISTEN >/dev/null 2>&1 && vw_up="vaultwarden:${VW_RELAY_PORT} up" || vw_up="vaultwarden:${VW_RELAY_PORT} DOWN"
  echo "${vw_up}, ${kc_up}"
  # Apple rejects TLS server certs valid >398 days (Round 19). Assert the leaf
  # is within that window, since Safari won't accept it otherwise and no CA
  # trust can override it.
  printf '[rig] keycloak leaf cert validity (Apple caps at 398d): '
  if [ -f "$SSO_CERT_DIR/server.crt" ]; then
    local days
    days=$(python3 - "$SSO_CERT_DIR/server.crt" <<'PY' 2>/dev/null
import subprocess, sys, datetime
out = subprocess.check_output(["openssl","x509","-in",sys.argv[1],"-noout","-dates"]).decode()
d = {k:v for k,v in (l.split("=",1) for l in out.strip().splitlines())}
fmt = "%b %d %H:%M:%S %Y %Z"
nb = datetime.datetime.strptime(d["notBefore"].strip(), fmt)
na = datetime.datetime.strptime(d["notAfter"].strip(), fmt)
print((na-nb).days)
PY
)
    if [ -n "$days" ] && [ "$days" -le 398 ]; then echo "${days}d OK"; else echo "${days:-?}d — TOO LONG, Safari will reject"; fi
  else
    echo "(no cert)"
  fi
}

# Revert to the plain (no-SSO) Vaultwarden.
cmd_sso_off() {
  docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
  pkill -f "socat TCP-LISTEN:${KC_RELAY_PORT},bind=${VW_RELAY_IP}" 2>/dev/null || true
  docker stop "$KC_CONTAINER" >/dev/null 2>&1 || true
  ensure_container; seed_fixtures; start_relay
  log "SSO disabled; plain Vaultwarden restored."
}

cmd_stop() {
  pkill -f "socat TCP-LISTEN:${VW_RELAY_PORT},bind=${VW_RELAY_IP}" 2>/dev/null && log "relay stopped." || log "relay not running."
  docker stop "$CONTAINER" >/dev/null 2>&1 && log "container stopped (data kept)." || log "container not running."
  log "Colima left running (stop it yourself with 'colima stop' if desired)."
}

cmd_status() {
  printf '[rig] colima:    '; colima status >/dev/null 2>&1 && echo "running" || echo "stopped"
  printf '[rig] container: '; docker ps --format '{{.Names}}' 2>/dev/null | grep -qx "$CONTAINER" && echo "running" || echo "stopped"
  printf '[rig] alive:     '; curl -fsS --max-time 3 "http://127.0.0.1:${VW_LOCAL_PORT}/alive" >/dev/null 2>&1 && echo "200 OK" || echo "unreachable"
  printf '[rig] relay:     '; relay_running && echo "up (${VW_RELAY_IP}:${VW_RELAY_PORT})" || echo "down"
}

cmd_nuke() {
  cmd_stop
  docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
  docker volume rm "$VOLUME" >/dev/null 2>&1 && log "data volume removed." || log "no data volume to remove."
}

case "${1:-start}" in
  start)      cmd_start ;;
  stop)       cmd_stop ;;
  status)     cmd_status ;;
  nuke)       cmd_nuke ;;
  sso)        cmd_sso ;;
  sso-verify) cmd_sso_verify ;;
  sso-off)    cmd_sso_off ;;
  *)          die "unknown command '${1:-}' — use start | stop | status | nuke | sso | sso-verify | sso-off" ;;
esac
