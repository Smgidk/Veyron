# Veyron Multiplayer Game Server

Handles WebSocket multiplayer on `/ws` (plus a legacy line-based TCP listener
on port 4000) for Veyron.

## Authentication

Every connection must send `Join` as its first message:

```json
{ "Join": { "session_token": "<token from the account server>" } }
```

The server verifies the HMAC-SHA256 token with `VEYRON_SESSION_SECRET` (the
same value as the account server). Missing, expired, or tampered tokens get an
`Error` message and are disconnected. The player's account ID and username are
taken only from the verified token; usernames sent by clients are ignored.
After a successful join, the connection cannot change its identity.

## Environment variables

| Variable | Purpose |
| --- | --- |
| `PORT` | Public HTTP/WebSocket port. Defaults to `10000` in local development. When set, `VEYRON_SESSION_SECRET` (at least 32 characters) is required and the server refuses to start without it. |
| `VEYRON_SESSION_SECRET` | Must match the account server's `VEYRON_SESSION_SECRET`. |
| `VEYRON_ADMIN_TOKEN` | Optional. Enables `POST /admin/moderate`. Keep it secret and equal to the account server's admin token if you want one shared admin secret. |

## Routes

- `GET /healthz` returns `ok`
- `GET /ws` WebSocket multiplayer endpoint
- `POST /admin/moderate` with `Authorization: Bearer <VEYRON_ADMIN_TOKEN>` and
  JSON body `{"action": "mute" | "unmute" | "kick", "user_id": 123}`.
  The route returns 404 when `VEYRON_ADMIN_TOKEN` is unset.
  - `mute`: blocks that account's chat messages while the server is running.
  - `unmute`: allows chat again.
  - `kick`: disconnects every active connection for that account.

## Limits and privacy

- Snapshots are broadcast on a fixed 50 ms tick and coalesced per connection,
  so a burst of player-state updates cannot flood other clients.
- Each connection has a bounded outbox, a maximum of 16 queued batches, and
  per-connection limits on total messages, player state, and chat.
- At most 256 connections are accepted at once (WebSocket and TCP combined).
- A connection that does not join within 10 seconds is closed, and a client
  that stops reading is disconnected after a 5-second write timeout. Incoming
  frames or lines over 4096 bytes are rejected without growing memory.
- Chat messages are trimmed, limited to 200 characters, relayed live to
  connected players, and are **not** written to server logs or stored as chat
  history.
- Join/leave messages in logs contain only account ID and username.
