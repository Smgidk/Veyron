# Veyron Account Server

This small server handles registration and login for Veyron.

## What it stores

- Username
- Email address
- Password hash (never the password itself)
- User ID

The public GitHub document linked to the server contains only:

| User ID | Username |
| ---: | --- |

Email addresses stay private. The server stores its SQLite database on the
local disk and mirrors it to a private GitHub repository so accounts survive
restarts on Render's free plan.

## Run it locally

```powershell
cd Veyron_Account_Server
cargo run
```

It listens on `http://127.0.0.1:3000` by default.

## Environment variables

| Variable | Purpose |
| --- | --- |
| `PORT` | Public port. When set, the server listens on `0.0.0.0:<PORT>` instead of the local address. |
| `VEYRON_DATABASE_FILE` | Path to the SQLite database. On Render's free plan use a local path such as `/app/veyron_accounts.db`. |
| `VEYRON_ACCOUNTS_BACKUP_REPO` | Private GitHub repository used to restore and back up accounts, for example `Smgidk/veyron-accounts-data`. |
| `VEYRON_GITHUB_TOKEN` | GitHub token with Contents read/write access to `smgidk/Veyron` and the backup repository. When set, new accounts are added to `ACCOUNTS.md` and the backup automatically. |

## Connect the browser build

The browser client reads the account server address from `window.VEYRON_ACCOUNT_URL`
in `web/index.html`. It can also be changed in the browser with:

```js
localStorage.setItem("veyron-account-url", "https://your-account-server.example");
```

After changing it, reload the page.

## Endpoints

- `GET /health` returns `ok`
- `POST /register` with `username`, `email`, and `password`
- `POST /login` with `username` (or email) and `password`

## Deploy on Render

The repository root contains `render.yaml`. It builds this folder with
`Veyron_Account_Server/Dockerfile` on Render's free plan.

1. Push the project to GitHub.
2. In Render, choose **New → Blueprint** and select the repository.
3. When Render asks for `VEYRON_GITHUB_TOKEN`, paste a GitHub token with
   **Contents: Read and write** access to `smgidk/Veyron` and
   `Smgidk/veyron-accounts-data`.
4. After deployment, copy the public `https://...onrender.com` URL.
5. Put that URL in `web/index.html` as `window.VEYRON_ACCOUNT_URL`, or set it
   in the browser with:

```js
localStorage.setItem("veyron-account-url", "https://your-url.onrender.com");
```

Free web services spin down after 15 minutes without traffic, so the first
login after a quiet period can take about a minute. Accounts are restored from
the private backup repository whenever the service starts again.

