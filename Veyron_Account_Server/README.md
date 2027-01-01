# Veyron Account Server

This small server handles registration, login, account sessions, account
deletion, and public username search for Veyron.

## What it stores

- Username
- Email address (stored lowercase, unique case-insensitively)
- Password hash (Argon2id, never the password itself)
- User ID
- The terms version accepted, and when it was accepted
- When the player confirmed they are at least 16 years old
- Anonymous visitor totals (number of visitors and total visits; no visitor profiles)

Accepted passwords are 8–64 characters; usernames are 3–20 letters, numbers,
or underscores. Emails must be valid addresses up to 254 characters.

The public GitHub document linked to the server contains only:

| User ID | Username |
| ---: | --- |

Email addresses never appear in the public document. The server stores its
SQLite database on the local disk and mirrors it to a private GitHub repository
so accounts survive restarts on Render's free plan. The private backup contains
email addresses, password hashes, and the terms/age acceptance records, so the
backup repository must stay private.

## Run it locally

```powershell
cd Veyron_Account_Server
cargo run
```

It listens on `http://127.0.0.1:3000` by default. Without `PORT` set it uses
the local development session secret, so it can be paired with the game server
running in local development mode.

## Environment variables

| Variable | Purpose |
| --- | --- |
| `PORT` | Public port. When set, the server listens on `0.0.0.0:<PORT>` instead of the local address. In this mode `VEYRON_SESSION_SECRET`, `VEYRON_GITHUB_TOKEN`, and `VEYRON_ACCOUNTS_BACKUP_REPO` are required, and the server refuses to start without them. |
| `VEYRON_DATABASE_FILE` | Path to the SQLite database. On Render's free plan use a local path such as `/app/veyron_accounts_live.db`. |
| `VEYRON_ACCOUNTS_BACKUP_REPO` | Private GitHub repository used to restore and back up accounts, for example `Smgidk/veyron-accounts-data`. |
| `VEYRON_GITHUB_TOKEN` | Fine-grained GitHub token with **Contents: Read and write** access limited to `Smgidk/Veyron` and `Smgidk/veyron-accounts-data`. Do not use a broad personal/classic/OAuth token with access to every repository. |
| `VEYRON_SESSION_SECRET` | Random secret of at least 32 characters used to sign 24-hour login session tokens. The multiplayer game server must use the exact same value. |
| `VEYRON_ALLOWED_ORIGINS` | Comma-separated exact browser origins allowed to call the API. Default: `https://smgidk.github.io,http://127.0.0.1:8123,http://localhost:8123`. |
| `VEYRON_ADMIN_TOKEN` | Optional. When set, enables `POST /admin/delete-account` with `Authorization: Bearer <token>`. Use the same token for the game server's moderation route. |
| `VEYRON_GITHUB_API_BASE` | Optional, for local mock tests only. Default: `https://api.github.com`. |

Generate a session secret with a password manager or a command such as:

```powershell
[Convert]::ToBase64String((1..48 | ForEach-Object { Get-Random -Maximum 256 }))
```

## Connect the browser build

The browser client reads the account server address from `window.VEYRON_ACCOUNT_URL`
in `web/index.html`. It can also be changed in the browser with:

```js
localStorage.setItem("veyron-account-url", "https://your-account-server.example");
```

After changing it, reload the page.

## Endpoints

- `GET /health` returns `ok`
- `POST /register` requires JSON fields:
  `username`, `email`, `password`, `accepted_terms` (must be `true`),
  `age_confirmed` (must be `true`), and `terms_version` (must match the
  server's `CURRENT_TERMS_VERSION`, currently `2026-12-20`).
  On success returns `session_token`, `user_id`, `username`, and `email`.
- `POST /login` with `username` (username or email address) and `password`.
  On success returns a fresh `session_token` valid for 24 hours.
- `POST /visit` counts a game page load and returns
  `{"success": true, "visitors": N, "visits": M}`. Repeat page loads from the
  same IP within 12 hours still add to `visits` but not to `visitors`; that
  in-memory dedupe resets when the server restarts, so `visitors` is
  approximate. Both counters are saved in the private account backup.
- `GET /users/search?q=<text>` returns up to 8 matching players as
  `{"success": true, "users": [{"id": 2, "username": "Frogo23"}]}`. Matching
  is case-insensitive on username only (prefix matches first, then other
  contains matches) and never searches or returns emails. Queries longer than
  20 characters or empty queries return an empty list. Rate limited to 120
  requests per 10 minutes per IP and 600 per minute globally.
- `POST /admin/delete-account` with `Authorization: Bearer <VEYRON_ADMIN_TOKEN>`
  and JSON body `{"identifier": "<username or email>"}`. Deletion removes the
  account from the live database, the private backup, and the public
  `ACCOUNTS.md` list.

## Account deletion requests

Users email `ecivtm@gmail.com` from their registered address. Verify the request,
then have an administrator call `POST /admin/delete-account` with the verified
username or email. The route is hidden (404) when `VEYRON_ADMIN_TOKEN` is unset.

## Session tokens and the multiplayer server

Session tokens are HMAC-SHA256 signed and contain the account ID, canonical
username, issue time, and expiry. The browser sends the token in its WebSocket
`Join` message; the multiplayer server verifies it with the shared
`VEYRON_SESSION_SECRET` and rejects missing, expired, or tampered tokens.
Treat the token like a password: it is only sent over WSS/HTTPS and expires
after 24 hours.

## Account list and backup timing

- Registration and deletion update the private backup first. If that fails, the
  local change is rolled back with an error instead of silently losing data.
- The public `ACCOUNTS.md` list is updated after the backup succeeds. If GitHub
  is temporarily unavailable, the account action still succeeds and a guarded
  background retry keeps updating the list until it succeeds.
- On startup the server restores/merges the private backup into the local
  database. In `PORT` mode it refuses to start if the backup cannot be read or
  written, to avoid overwriting the only copy with an empty database.
- Visitor counters are written to the same private backup shortly after new
  visits, so they survive Render restarts without creating one GitHub commit
  per page load.

## Deploy on Render

The repository root contains `render.yaml`. It builds this folder with
`Veyron_Account_Server/Dockerfile` on Render's free plan.

1. Create a fine-grained GitHub token limited to **Contents: Read and write** on
   `Smgidk/Veyron` and `Smgidk/veyron-accounts-data`. Replace the old broad
   token in Render's dashboard.
2. Push the project to GitHub.
3. In Render, choose **New → Blueprint** and select the repository.
4. Set the secret environment variables: `VEYRON_GITHUB_TOKEN`,
   `VEYRON_SESSION_SECRET`, and optionally `VEYRON_ADMIN_TOKEN`. Use the same
   `VEYRON_SESSION_SECRET` and `VEYRON_ADMIN_TOKEN` in the game server service.
5. After deployment, copy the public `https://...onrender.com` URL.
6. Put that URL in `web/index.html` as `window.VEYRON_ACCOUNT_URL`, or set it
   in the browser with:

```js
localStorage.setItem("veyron-account-url", "https://your-url.onrender.com");
```

Free web services spin down after 15 minutes without traffic, so the first
login after a quiet period can take about a minute. Accounts are restored from
the private backup repository whenever the service starts again.
