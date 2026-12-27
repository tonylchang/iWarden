# Design: SSO login (OIDC)

Status: **Shipped.** This is the original design, kept for its rationale. It also covers
the test rig, which puts a real identity provider (Keycloak) in front of a
Vaultwarden server (`scripts/rig_host.sh sso`).

Lets an organization member sign in through their company IdP (Keycloak, Entra,
Okta, Google Workspace, …) instead of typing a Vaultwarden password. Vaultwarden
1.36+ ships OIDC SSO; iWarden speaks the same client protocol the official
Bitwarden clients use, so a self-hosted Vaultwarden with SSO configured works
with no server changes.

## Scope: SSO authenticates; the master password still decrypts

SSO proves **who you are** to the server and yields the API tokens. It does
**not**, on its own, hand iWarden the vault decryption key. With Vaultwarden's
default SSO (no Key Connector, no trusted-device encryption) the account still
has a master password: after the SSO round-trip, iWarden runs the **normal**
prelogin → KDF → user-key unlock it already does for password login. Concretely,
`POST /identity/accounts/prelogin` for an SSO user returns real KDF params
(observed: `kdf=0`, `iterations=600000`), and the token response carries the
same protected `Key`/`PrivateKey` as a password login.

So SSO is an **alternate authentication front door**, not a new crypto path:
the confidentiality-first key handling (client-side decrypt, keys never leave
the device) is untouched. Key Connector / trusted-device encryption are
explicitly **out of scope** for this milestone (they change the key-custody
model and need their own security review).

`SSO_ONLY=false` in the rig: password login and SSO both work, so existing
fixture accounts and the offline/multi-account suites are unaffected.

## The Vaultwarden SSO protocol (empirically established against the rig)

Vaultwarden acts as an **OIDC proxy** in front of the real IdP. The client never
talks to the IdP directly; it talks to Vaultwarden's `/identity` endpoints, and
Vaultwarden brokers the IdP leg. Verified against Vaultwarden (web-vault
2025.12.0 API) + Keycloak 26 in the rig:

1. **Client → Vaultwarden authorize.** iWarden opens
   `GET /identity/connect/authorize` with `client_id=desktop` (macOS) /
   `mobile` (iOS), `response_type=code`, `scope=api offline_access`, a fresh
   `state`, its **own** PKCE `code_challenge`/`code_challenge_method=S256`, and
   `redirect_uri=iwarden://sso-callback`.
2. **Vaultwarden → IdP (307).** Vaultwarden responds `307` to the IdP's
   authorize endpoint, rewriting the request to its realm client:
   `client_id=vaultwarden`, **its own** callback
   `redirect_uri=$DOMAIN/identity/connect/oidc-signin`, `scope=openid email
   profile`, and its own PKCE `code_challenge` + `nonce`. It preserves the
   client's `state` (wrapped). iWarden just follows the redirect — it does **not**
   construct the IdP URL itself.
3. **User authenticates at the IdP** (Keycloak login page). The IdP redirects to
   Vaultwarden's `oidc-signin` callback with a code; Vaultwarden exchanges it
   **server-side** (backchannel to the IdP token endpoint) and matches/creates
   the local account (`SSO_SIGNUPS_MATCH_EMAIL=true` matches by verified email).
4. **Vaultwarden → client callback.** Vaultwarden redirects back to the client's
   `iwarden://sso-callback` with an authorization `code` + `state`.
5. **Client → token.** iWarden `POST /identity/connect/token` with
   `grant_type=authorization_code`, the `code`, its PKCE `code_verifier`,
   `redirect_uri=iwarden://sso-callback`, `client_id`. The response is the usual
   token bundle (access/refresh + protected keys + KDF).
6. **Unlock as normal:** prelogin KDF → derive the master key from the master
   password → decrypt the user key. (Password entry stays in iWarden; the IdP
   only did authentication.)

**Two independent PKCE pairs are in play** — the client↔Vaultwarden pair (ours)
and the Vaultwarden↔IdP pair (Vaultwarden's). iWarden only manages the first.

### `DOMAIN` must match a registered redirect URI (rig gotcha, now handled)

In step 2 Vaultwarden builds its IdP callback as
`$DOMAIN/identity/connect/oidc-signin`. That URI must be **registered on the
realm client**, or the IdP rejects the redirect. With `DOMAIN` unset Vaultwarden
defaults to `http://localhost` (port 80), which is not registered → Keycloak
"Invalid parameter: redirect_uri". The rig therefore sets `DOMAIN` to the
VM-facing relay URL (`http://192.168.64.1:8888`), whose `oidc-signin` callback is
one of the realm's registered redirect URIs. Confirmed: with `DOMAIN` set, the
authorize leg returns the Keycloak login page (redirect_uri + PKCE accepted).

## iWarden client design (next phase)

- **`ASWebAuthenticationSession`** drives steps 1–4: it opens the system browser
  session, follows Vaultwarden's 307 to the IdP, lets the user authenticate, and
  hands back the final `iwarden://sso-callback?code=…&state=…`. **No embedded
  `WKWebView`** — consistent with the confidentiality posture (the IdP page runs
  in the isolated system session, credentials never touch iWarden's process, and
  the ephemeral session option avoids cookie persistence where desired).
- **Custom URL scheme** `iwarden://sso-callback` as the `callbackURLScheme`. This
  is the *client* redirect Vaultwarden echoes back; it is **not** registered with
  the IdP (only Vaultwarden's own `oidc-signin` is), so iWarden owns it freely.
- **PKCE S256** generated per attempt (CryptoKit SHA-256 of a random verifier);
  `state` validated on return to bind the callback to the request.
- **Token exchange + unlock** reuse the existing `WardenAPI` token path and the
  existing prelogin/KDF/user-key unlock — SSO only replaces "collect password →
  password grant" with "browser round-trip → auth-code grant"; the master
  password is still collected in-app to derive the key.
- **Entry point:** a "Log in with SSO" affordance on the sign-in screen that
  takes the org's SSO identifier / self-hosted URL, mirroring Bitwarden's
  identifier-first flow.

The client build lands as its own phased PR with a focused test seam (the OIDC
URL construction, PKCE, and state validation are unit-testable without a live
browser; the full round-trip is exercised on the VM against this rig).

## The test rig (`scripts/rig_host.sh sso`)

Adds an opt-in Keycloak IdP alongside the existing Vaultwarden fixture:

- **Keycloak 26** (`quay.io/keycloak/keycloak:26.0`, `start-dev --import-realm`),
  realm imported from `scripts/keycloak/iwarden-realm.json`: realm `iwarden`,
  confidential client `vaultwarden` (secret `iwarden-sso-secret`, PKCE S256),
  registered redirect URIs for all three access paths (`127.0.0.1:8889`,
  `192.168.64.1:8888`, `localhost:8443`), and a test user
  `sso-user@iwarden.test`.
- **Vaultwarden recreated** with the `SSO_*` env (`SSO_ENABLED=true`,
  `SSO_ONLY=false`, `SSO_PKCE=true`, `SSO_AUTHORITY=<issuer>`,
  `SSO_CLIENT_ID=vaultwarden`, `SSO_CLIENT_SECRET`, `SSO_SIGNUPS_MATCH_EMAIL=true`)
  plus `DOMAIN` (see gotcha above). The data volume is preserved; fixtures are
  re-seeded. `sso-off` reverts to the plain container.

### All-HTTPS, and issuer reachability: one hostname, resolved two ways

The whole browser flow is **same-scheme HTTPS**. Round 19 found that a
mixed-scheme flow (HTTPS Vaultwarden, plain-HTTP Keycloak) dropped Keycloak's
`AUTH_SESSION_ID` login cookie in `ASWebAuthenticationSession`, so the login
always failed *"Invalid username or password"* even with correct credentials
(proven by a curl repro). Keycloak serves HTTPS with a self-signed cert for the
issuer host; the Vaultwarden container trusts the rig CA (`SSL_CERT_FILE`) for
its backchannel, and the VM browser trusts the same CA.

The issuer string must be **identical** on every path (Vaultwarden validates the
discovery-document `issuer` equals `SSO_AUTHORITY` exactly). It is a **hostname**,
`https://iwarden-sso.test:8890/realms/iwarden`, resolved differently per consumer:

| Consumer | Resolves `iwarden-sso.test` via | To |
| --- | --- | --- |
| Vaultwarden container | Docker embedded DNS (a `--network-alias` on Keycloak) | the Keycloak container's HTTPS port directly (no host round-trip) |
| VM browser | the VM's `/etc/hosts` (`192.168.64.1 iwarden-sso.test`) | the `socat` relay `192.168.64.1:8890 → 127.0.0.1:8890` → Keycloak (TCP passthrough; the browser terminates TLS at Keycloak) |

An **IP-literal issuer cannot work**: Vaultwarden dials the issuer as a literal,
bypassing `/etc/hosts`, and the VM-facing `192.168.64.1` is not routable from the
Colima network. The hostname + Docker-DNS alias is what makes the container→issuer
leg reachable (and the cert's SAN covers the hostname). Keycloak runs with
`KC_HOSTNAME=https://iwarden-sso.test:8890` and
`KC_HOSTNAME_BACKCHANNEL_DYNAMIC=true`, serving HTTPS on port `8890` internally so
the issuer scheme+port is identical on every path.

Vaultwarden's browser origin is `https://localhost:8443` (the VM Caddy relay,
`scripts/tls_relay_vm.sh`); `DOMAIN` is set to it so the SSO session binding
matches (see the gotcha above). The socat relay is raw TCP, so it passes the
browser's TLS through to Keycloak unchanged.

### Verify

`scripts/rig_host.sh sso-verify` checks the legs that break silently: Keycloak
HTTPS discovery issuer (loopback, CA-validated), Vaultwarden's `SSO_AUTHORITY`
env, the **container → issuer** discovery over Docker DNS with an **exact issuer
match** (proving TLS trust too), and that both VM-facing socat relays are
listening. The interactive credential-entry leg is finalized on a live VM run.

### VM setup

Three steps (the `sso` command prints them): run `scripts/tls_relay_vm.sh start`
(Vaultwarden HTTPS at `https://localhost:8443`); add `192.168.64.1 iwarden-sso.test`
to `/etc/hosts`; and **trust the rig CA** (`scripts/keycloak/certs/ca.crt`, shared
via the repo folder) so the browser accepts Keycloak's cert. iWarden's Self-hosted
URL is `https://localhost:8443`.

## Security considerations

- **No new key custody.** SSO does not introduce Key Connector or trusted-device
  encryption; the vault key is still derived from the master password on-device.
  Key Connector/TDE are deferred with their own review.
- **System browser, not embedded.** `ASWebAuthenticationSession` isolates the IdP
  page from iWarden; the app never sees IdP credentials or cookies.
- **PKCE everywhere.** iWarden uses S256 on the client↔Vaultwarden leg;
  `SSO_PKCE=true` enforces it on the Vaultwarden↔IdP leg. `state` is validated to
  bind each callback to its request.
- **Rig secrets are non-production.** The realm client secret, admin creds, and
  fixture user password live only in the local rig and carry no production
  weight; they must never be reused for a real deployment.
