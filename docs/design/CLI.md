# iWarden CLI (`iwarden`)

Status: **app-mediated phase functional** (2026-08-02). Scope addition beyond
the original `FEATURES.md` (a CLI was never planned); recorded here and in
`FEATURES.md` under *Apple Ecosystem Depth*. macOS only — there is no shell on
iOS. `status`/`list`/`get`/`lock`/`generate` are verified end-to-end against the
running app, and the `password`/`totp` Touch ID reveal is **hardware-verified
(2026-08-02)** — approve prints the secret, cancel returns `denied`, and a locked
vault refuses with no prompt. The standalone (server-direct) backend is a later
phase with its own threat model.

## Goal

A command-line tool for scripting the vault: list/get items, print a password
or TOTP code, generate passwords — from a terminal, a shell script, or an editor
plugin. The parity target is 1Password's `op` and Bitwarden's `bw`, adapted to
iWarden's confidentiality-first posture.

## Two auth models — and why we start app-mediated

A password-manager CLI has to answer one hard question: **where does the
decryption capability live?**

- **App-mediated (this phase).** The CLI holds *nothing*. It is a thin client of
  the already-running iWarden.app, reached over a Unix-domain socket in the App
  Group container — the exact model the shipped macOS **ssh-agent** uses
  (`SSH_AGENT_SECURITY.md`). The app answers only while its vault is unlocked;
  secret reads (`password`, `totp`) require a fresh Touch ID confirmation in the
  app. No token, key, or master password ever touches the CLI process, its
  environment, or the disk. Cost: it only works while the app is running and
  unlocked — no headless/CI/over-SSH use.
- **Standalone / disconnected (a future phase).** The CLI authenticates to the
  server itself and holds a session (the `bw` model: `login` → `unlock` → a
  session key in the environment/keychain, an encrypted local cache). This
  enables CI and SSH sessions, at the cost of a vault-decrypting capability that
  lives outside the app and outside Touch ID — a materially larger surface that
  needs its own threat model before it ships.

We build app-mediated first: it reuses infrastructure we have already
security-reviewed, ships fast, and is fully testable without hardware. **But the
code is structured so the disconnected model is a drop-in, not a rewrite** (see
*The seam* below).

## The seam (leaving the door open)

Everything above the transport is backend-agnostic:

```
                       ┌─────────────────────────────┐
   argv ──► parse ──► Command ──► VaultBackend (protocol) ──► render ──► stdout
                       (pure)          ▲
                                       │  today
                         ┌─────────────┴───────────────┐
                         │        future                │
                  AppSocketBackend                DirectBackend
                  (app over socket)             (server-direct, bw-style)
```

- **`VaultBackend`** is the single protocol the command layer talks to:
  `status / list / get / reveal / totp / lock`. Its methods are defined in terms
  of the neutral wire DTOs (`ItemSummary`, `ItemDetail`, …), never in terms of
  the app or a socket.
- **`AppSocketBackend`** is the only implementation today. **`DirectBackend`** is
  a documented stub selected by `--backend direct`; wiring it up later touches no
  command and no output code.
- **`generate`** takes *no* backend — it calls `WardenCrypto.PasswordGenerator`
  directly, so it works with the app closed and is the natural first command to
  prove the package.

## Wire protocol (`WardenCLIProtocol`)

A tiny, versioned, length-prefixed JSON protocol shared by both sides (the app is
the server, the CLI is the client), so there is exactly one definition of the
messages.

- **Framing:** a 4-byte big-endian length prefix followed by a JSON body (mirrors
  `SshAgentFraming`, JSON instead of SSH wire types). A frame cap rejects
  oversized bodies.
- **`CLIRequest`** = `{ version, command }`; **`CLIResponse`** =
  `{ version, result | error }`.
- **Non-secret vs secret.** `list`/`get`/`status` return only non-secret metadata
  (names, usernames, URIs, which fields *exist*, folder, favorite). Actual
  secrets — a password, a TOTP code, a hidden custom field — come only through
  `reveal`/`totp`, which the app gates behind Touch ID. This keeps the
  "names are non-secret, secrets need auth" line the widget/AutoFill precedents
  already draw.

## Socket & trust model (app side, mirrors the ssh-agent)

- Path: `~/Library/Group Containers/group.net.1x0.iWarden/cli-agent.sock`
  (overridable for the CLI with `IWARDEN_CLI_SOCK`), created **0600**, user-owned.
- **No-hijack:** a pre-existing path is replaced only after confirming it is not a
  live socket (connect-refused) — identical to `SshAgentServer.replaceStaleSocketIfSafe`.
- **Unlock-gated:** a locked vault answers `status` (locked) and refuses
  everything else. `reveal`/`totp` additionally require a fresh Touch ID
  confirmation naming the item, with no caching — the ssh-agent's per-signature
  rule.
- The socket server is off by default and enabled from Settings (like the
  ssh-agent), so the surface exists only when the user opts in.
- Pending secret reads are tied to one unlock's revocable authorization.
  After authentication, the app rechecks that exact session and reads the
  current item. Lock, switch, sign-out, or re-unlock of the same account
  rejects the old request; an item removed while prompting cannot be read.

## MVP command set

| Command | Backend? | Auth | Notes |
| --- | --- | --- | --- |
| `iwarden generate [--length N] [--words N] [--pattern P] [--json]` | none | — | pure `WardenCrypto`; works app-closed |
| `iwarden status [--json]` | yes | none | running? unlocked? item count |
| `iwarden list [--type T] [--folder F] [--search Q] [--json]` | yes | unlock | non-secret summaries |
| `iwarden get <query> [--json]` | yes | unlock | non-secret detail + which secrets exist |
| `iwarden password <query>` | yes | unlock + Touch ID | prints the password to stdout |
| `iwarden totp <query>` | yes | unlock + Touch ID | prints the current code |
| `iwarden lock` | yes | none | locks the app's vault |
| `iwarden type <query>` | yes | unlock + Touch ID + Accessibility | macOS: auto-types the login into the frontmost app |

`--json` everywhere for scripting; human-readable default. `run -- <cmd>`
secret-injection is an explicit phase-2 follow-up.

## Auto-type (`iwarden type`)

The #1 Bitwarden feature request (auto-type, 891 votes) — typing credentials as
synthetic keystrokes into the frontmost app, reaching what AutoFill can't (RDP /
VNC / Citrix, VMs, terminals, legacy apps). **It lives in the CLI on purpose:** a
sandboxed Mac App Store build cannot post cross-app keystrokes, so putting
auto-type in the non-sandboxed `iwarden` binary keeps that capability *out of the
shipped app entirely* — the App Store build stays 100% AutoFill and sandbox-clean.
(Feasibility proven: a non-sandboxed `CGEvent` typer, `AXIsProcessTrusted`, lands
keystrokes in another app.)

Flow: resolve the item → fetch username (non-secret) + password (Touch-ID-gated
reveal over the socket) → post the sequence to the frontmost app → wipe. Sequence
defaults to `{user}{tab}{pass}`; `--password-only`, `--submit` (append Return), or
`--sequence "{user}{tab}{pass}{return}"`. The user binds it to a hotkey with their
own launcher (Raycast / Alfred / skhd / Karabiner) — a no-arg fuzzy picker is a
later addition.

**Every layer is opt-in / guarded:**
- **Accessibility required.** Types nothing unless `AXIsProcessTrusted`; the OS
  forces the user to grant it in System Settings, and it's revocable. This is the
  hard, OS-enforced opt-in — no entitlement or code can bypass it.
- **Wrong-window refusal.** Refuses to type into a terminal or iWarden itself
  (never dump a password into a shell), prints the target app name, and
  re-activates the intended app before typing (the Touch ID prompt can steal
  focus). All checks run **before** any secret is fetched, so it never
  Touch-ID-prompts only to refuse.
- **Secret handling.** The password is fetched Touch-ID-gated, held transiently in
  the CLI **only** while typing, never placed on the clipboard, never logged.
- **Residual risk.** If the user triggers with a non-denylisted *wrong* app
  focused, it types there — inherent to auto-type; the user controls focus, and
  the target name is printed. KeePass-style per-item window-title matching is a
  possible future tightening.

## Security note (app-mediated phase)

New secret-egress surface, but a small delta over the reviewed ssh-agent because
it reuses that trust model:

- **No secrets in the CLI or on disk.** The CLI process holds only whatever a
  single command prints; there is no persisted session, token, or key. Secrets
  reach it solely as a command's stdout, at the user's explicit invocation.
- **stdout / shell-history exposure.** `password`/`totp` print to stdout by
  design (that is the point of a CLI); the risk is the user's own
  redirection/history, the same as `pbcopy`/`op read`. Documented; the values are
  not logged by the app.
- **Socket hijack** is handled by the ssh-agent's 0600 + no-hijack check, reused
  verbatim.
- **Unlock + Touch ID gating** means a locked Mac, or a Mac whose vault is locked,
  yields nothing; every secret read is a fresh, named Touch ID prompt.
- **DoS / abuse:** the server bounds frame size and serves one connection at a
  time on a background queue, like the ssh-agent.

The disconnected/standalone phase is explicitly **out of scope for this note**
and will get its own (`CLI_STANDALONE_SECURITY.md`) before any code.
