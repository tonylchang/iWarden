#!/usr/bin/env bash
#
# tls_relay_vm.sh — run INSIDE the iWarden test VM to put a trusted HTTPS
# origin in front of the host's plain Vaultwarden relay.
#
# Vaultwarden Web 2026.4.x refuses to log in over http:// (even localhost), so
# the browser cross-client checks need real TLS. Caddy runs locally, mints a
# local CA, installs it into THIS VM's keychain, and reverse-proxies an
# https://localhost:PORT origin to the existing host relay. The host side is
# untouched; iWarden itself keeps using the plain http relay.
#
# Usage:
#   scripts/tls_relay_vm.sh start     # write config, trust CA, start (default)
#   scripts/tls_relay_vm.sh stop      # stop the Caddy daemon
#   scripts/tls_relay_vm.sh status    # is it running / reachable?
#
# Env overrides:
#   LISTEN_PORT   local HTTPS port to serve      (default 8443)
#   UPSTREAM      host relay host:port to proxy  (default 192.168.64.1:8888)
#   CADDY_DIR     where the Caddyfile is written (default ~/caddy)
#
# After `start`, use https://localhost:${LISTEN_PORT} for every web-vault step.
set -euo pipefail

LISTEN_PORT="${LISTEN_PORT:-8443}"
UPSTREAM="${UPSTREAM:-192.168.64.1:8888}"
CADDY_DIR="${CADDY_DIR:-$HOME/caddy}"
CADDYFILE="$CADDY_DIR/Caddyfile"
ORIGIN="https://localhost:${LISTEN_PORT}"

log() { printf '[tls-relay] %s\n' "$*"; }
die() { printf '[tls-relay] error: %s\n' "$*" >&2; exit 1; }

need_caddy() {
  command -v caddy >/dev/null 2>&1 || die "caddy not found — install it first: brew install caddy"
}

cmd_start() {
  need_caddy

  # Confirm the host relay the browser ultimately talks to is actually up, so a
  # later "can't reach server" isn't misread as a TLS problem.
  if ! curl -fsS --max-time 5 "http://${UPSTREAM}/alive" >/dev/null 2>&1; then
    log "warning: http://${UPSTREAM}/alive did not respond — is the host socat relay + Vaultwarden running?"
  fi

  mkdir -p "$CADDY_DIR"
  cat > "$CADDYFILE" <<EOF
localhost:${LISTEN_PORT} {
    reverse_proxy ${UPSTREAM}
}
EOF
  log "wrote $CADDYFILE (localhost:${LISTEN_PORT} -> ${UPSTREAM})"

  # Start Caddy FIRST: `caddy trust` reads the local CA via the admin API on
  # :2019, which only exists once the daemon is running — trusting before start
  # always fails on a clean machine. Re-runnable: drop any prior daemon first.
  caddy stop >/dev/null 2>&1 || true
  caddy start --config "$CADDYFILE" --adapter caddyfile

  # Install Caddy's local CA into the VM System keychain so the browser sees a
  # trusted cert (no interstitial for the agent). Needs admin; harmless to
  # repeat.
  log "trusting Caddy's local CA (may prompt for admin)…"
  sudo caddy trust || die "caddy trust failed — the browser will warn until the local CA is trusted"

  log "up: use ${ORIGIN} for all web-vault steps (login, Sends, org items, tags)."
  log "iWarden itself stays on the plain relay (http://${UPSTREAM})."
}

cmd_stop() {
  need_caddy
  caddy stop >/dev/null 2>&1 || true
  log "stopped."
}

cmd_status() {
  need_caddy
  if curl -fsS --max-time 5 -o /dev/null "${ORIGIN}/alive"; then
    log "reachable: ${ORIGIN} (TLS terminating to ${UPSTREAM})."
  else
    log "not reachable at ${ORIGIN} — run '$0 start' (and check the host relay)."
    exit 1
  fi
}

case "${1:-start}" in
  start)  cmd_start ;;
  stop)   cmd_stop ;;
  status) cmd_status ;;
  *)      die "unknown command '${1:-}' — use start | stop | status" ;;
esac
