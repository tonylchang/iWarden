# Design: Push-Based Sync

Status: **Shipped.** This is the original design, kept for its rationale. Author date: 2026-07-17.

Goal: near-immediate vault updates from other devices / shared vaults, instead
of syncing only at unlock, after local writes, and on manual ⌘R. Bitwarden and
Vaultwarden push change events over a **SignalR WebSocket "notifications
hub"**; a connected client receives a small message and pulls a fresh sync.

## Bitwarden model

- The server exposes a notifications hub (cloud:
  `notifications.bitwarden.com` / `.eu`; self-hosted: `<base>/notifications/
  hub`). Clients connect with SignalR over WebSocket, authenticated with the
  account access token (Bearer header on negotiate, or `?access_token=` on the
  socket URL).
- The server pushes typed messages (`SyncCipherUpdate`, `SyncCipherCreate`,
  `SyncCipherDelete`, `SyncFolder*`, `SyncVault`, `SyncSettings`,
  `LogOut`, …). Clients react by pulling `/sync` (or a targeted refresh) and
  reconciling. `LogOut` forces a sign-out.
- SignalR framing: a one-time negotiate/handshake (`{"protocol":"json",
  "version":1}`), then newline/`0x1e`-delimited JSON messages, plus
  ping keep-alives.

## What iWarden already has

- **Lifecycle hooks (centralized).** `ContentView` routes `scenePhase`
  `.active`/`.background` to `AppModel.sceneDidBecomeActive/EnterBackground`;
  `MacAutoLock` fans in screen-lock/sleep/session-inactive; and
  `.onChange(of: model.isUnlocked)` is a single lock↔unlock hinge. A socket
  connects on active+unlocked and tears down on background/lock — the signals
  all exist.
- **Sync entry points.** `AppModel.refresh()` → `resync()` →
  `SyncService.resync(...)`. A push message just needs to call an equivalent.
  `SyncService.attemptOnlineUpgrade` already models change detection via
  `client.accountRevisionDate` vs `account.serverRevisionMs` — the same guard
  a push can use to skip no-op pulls.
- **Auth reuse.** `WardenClient` attaches `Bearer <accessToken>` per request
  and refreshes via `refresh(refreshToken:)`; the hub handshake reuses both.
- **Online+unlocked state.** `state == .unlocked(session)` with
  `session.canSync == true` is exactly the gate the connection must observe;
  it must drop when `state` leaves `.unlocked` (`lock()`/`signOut()`/
  `applyTimeout()`).

## Gaps to close

1. **No notifications URL.** Add a derived `notificationsBaseURL` to
   `ServerEnvironment` (parallel to the existing derived `iconsBaseURL` /
   `webVaultBaseURL`): cloud → `notifications.bitwarden.com`/`.eu`;
   self-hosted → `apiBaseURL.deletingLastPathComponent()
   .appendingPathComponent("notifications")` + `/hub`.
2. **No WebSocket layer anywhere.** No `URLSessionWebSocketTask` usage exists.
   Build a new **stateful** connection type — an `actor` or `@MainActor`
   `NotificationsClient` — *not* inside the stateless `WardenClient`.
   - Needs its **own** `URLSession`: the shared one is
     `.ephemeral` with 30s request / 90s resource timeouts, hostile to a
     long-lived socket.
   - Implements the minimal SignalR-over-WebSocket subset by hand (negotiate,
     handshake frame, `0x1e`-delimited JSON parse, ping/keepalive) — **no
     third-party SignalR library** (STACK.md forbids runtime deps; the repo
     already hand-rolls comparable protocol code).
3. **No server-initiated path into sync.** Wire the client's decoded messages
   to `AppModel`: most → debounced `resync()`; `LogOut` → `signOut()`.

## Proposed architecture

```
AppModel (.unlocked + canSync)
  │  on active/unlock → connect;  on background/lock/signout → disconnect
  ▼
NotificationsClient (actor)
  ├─ own long-lived URLSession + URLSessionWebSocketTask
  ├─ negotiate (POST .../hub/negotiate?access_token=…) → transport
  ├─ WebSocket connect (notificationsBaseURL + auth)
  ├─ SignalR handshake + ping loop
  ├─ receive loop → decode message → AsyncStream<Notification>
  └─ auto-reconnect w/ backoff; token refresh on 401
        │
        ▼
AppModel consumes the stream:
  Sync* → coalesced resync();  LogOut → signOut()
```

- **Resilience.** Exponential backoff reconnect; suspend the socket in the
  background; on reconnect, always do one `resync()` to catch missed events
  (the socket is an optimization, not the source of truth — on-demand sync
  stays the correctness backstop).
- **Coalescing.** Debounce bursts (e.g. a multi-item change) into a single
  `resync()`.
- **Battery/network.** Only while foreground + unlocked + online; never a
  background-running socket. This also satisfies the related "battery-
  conscious background refresh" line by *not* polling.

## Security & confidentiality

- The hub only carries **change signals and ids**, never secret content —
  iWarden still pulls and decrypts via the normal path. Confirm we never trust
  message contents as authoritative vault data.
- The socket carries the access token (Bearer/query param over TLS) — same
  exposure as existing API calls; ensure the token is never logged.
- Must not keep the connection (or token) alive past `lock()`.
- Honor `LogOut` messages (remote sign-out / deauth) promptly.

## Effort estimate

Medium. The lifecycle wiring and sync entry points already exist; the real
work is the hand-written SignalR-subset client on `URLSessionWebSocketTask`
(negotiate + framing + keepalive + reconnect/backoff + token refresh) and its
tests. Testable against the Vaultwarden rig, which implements the same hub
(its WebSocket notifications speak the Bitwarden SignalR subset).

## Verified protocol (empirical, against Vaultwarden 1.36 rig, 2026-07-17)

Probed the running rig with a `URLSessionWebSocketTask` + a real token and a
cross-device change. Findings (these override the JSON assumption above):

- **Endpoint & auth.** `GET wss://<host>/notifications/hub?access_token=<jwt>`
  → **101** upgrade. No SignalR `negotiate` step (that path 404s); connect the
  socket directly. `anonymous-hub` does not exist.
- **Protocol is MessagePack, not JSON.** The handshake frame is still JSON +
  record-separator (`{"protocol":"messagepack","version":1}`), but all
  hub messages are **MessagePack** binary frames, each prefixed with a
  **LEB128 varint length**. The server does not ack the handshake and is
  silent until an event occurs.
- **Notification shape.** A push is a SignalR **Invocation**:
  `[1, {}, nil, "ReceiveMessage", [ {ContextId, Type, Payload{Id, UserId,
  RevisionDate}} ]]` — msgType 1, empty headers, nil invocationId, target
  `ReceiveMessage`, one argument map. `Type` is Bitwarden's
  `NotificationType` int (…, 7 = SyncFolderCreate, **11 = LogOut**, etc.).
- **Originating device is excluded** — the device that made the change gets
  no push; only *other* devices of the user do. (Testing needs two device
  ids.)

Captured a real folder-create frame (Type 7) as a decoder test vector.

Implication: the client needs a **hand-written minimal MessagePack decoder**
(arrays/maps/ints/strings/bin/timestamp-ext) plus the varint framing — the
JSON hub protocol is not offered. Client behavior: `Type == 11` → `signOut()`;
any other type → coalesced `resync()`.

## Open questions / risks

- **Vaultwarden hub specifics.** Vaultwarden's `/notifications/hub` supports
  WebSocket; confirm its exact negotiate/message shape against the rig before
  committing to the framing (it implements a subset — validate empirically).
- Targeted refresh vs full `/sync` per message type — start with "any Sync*
  → full resync" (simple, correct) and optimize later.
- APNs push (true background wake) is a separate, larger effort (a push
  server + entitlement); this design is a **foreground live socket** only,
  which covers the "near-immediate while in use" goal without server infra.
