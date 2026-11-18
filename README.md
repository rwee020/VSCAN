# VSCAN

VSCAN scans installed software against NICS vulnerability information and provides a LINE Messaging API webhook.

## Project structure

```text
backend/
  app/        FastAPI application and scan/database logic
  scripts/    Database checks and vulnerability data import jobs
data/         Local software inventory JSON
frontend/     Planned LINE LIFF web client
archive/      Archived scraper
main.py       Backward-compatible FastAPI entry point
run.bat       Windows development launcher
```

## Requirements

- Python 3.11+
- PostgreSQL
- LINE Messaging API channel credentials

## Setup

1. Create and activate a virtual environment:

   ```powershell
   python -m venv .venv
   .venv\Scripts\activate
   ```

2. Install dependencies:

   ```powershell
   pip install -r requirements.txt
   ```

3. Create `.env` from the example if it does not already exist, then fill in its values:

   ```powershell
   if (-not (Test-Path .env)) { Copy-Item .env.example .env }
   ```

4. Start the API with `run.bat`, or run:

   ```powershell
   python -m uvicorn backend.app.main:app --host 0.0.0.0 --port 8000 --reload
   ```

The legacy command `python -m uvicorn main:app` is also supported.

## Environment variables

- `DB_NAME`
- `DB_USER`
- `DB_PASSWORD`
- `DB_HOST`
- `DB_PORT`
- `LINE_CHANNEL_SECRET`
- `LINE_CHANNEL_ACCESS_TOKEN`
- `LINE_LOGIN_CHANNEL_ID`
- `LINE_LOGIN_CHANNEL_SECRET`
- `LIFF_ID`
- `VSCAN_JWT_SECRET` (use a randomly generated secret with at least 32 bytes)
- `PUBLIC_BASE_URL`

## LIFF frontend

The LIFF client is served by the existing FastAPI app:

- Page: `/liff/`
- JavaScript modules: `/liff/js/`
- Stylesheets: `/liff/css/`
- Demo data: `/liff/json/`
- Public configuration: `/liff/config` (returns only `LIFF_ID`)

The public page URL is
`https://demo.wke.csie.ncnu.edu.tw/vscan/liff/`. The FastAPI app does not set
a fixed `root_path`: the current IIS proxy mapping is expected to strip
`/vscan` before forwarding requests (for example,
`/vscan/liff/config` to `/liff/config`). This also keeps local direct access
to `/liff/...` working. If the deployed proxy instead forwards the `/vscan`
prefix unchanged, configure Uvicorn's `--root-path /vscan` to match that
behavior. No IIS configuration is included in this repository.

LINE Login channel secrets and Messaging API credentials remain on the server.
LIFF exchanges the LINE ID Token with `POST /api/auth/line`. The backend
verifies it with LINE, upserts the identity into the separate `member` table,
and returns a 60-minute VSCAN JWT whose subject is `member.id`. Protected
endpoints use the Bearer token and `GET /api/auth/me` returns the member
profile. The frontend keeps the JWT in memory and obtains a new one after LIFF
login; it does not persist the token.

The legacy LINE Bot upload flow continues to use `users` and `upload_file`.
Their tables, data, and relationship are not changed by LIFF authentication.
The same LINE user may therefore have distinct IDs in `users` and `member`;
these IDs must not be interchanged. Apply the `member` table creation statement
in `psql/createtables.sql` manually before deploying the authentication
endpoint. The SQL file is documentation only and is not run by the application.

## Authentication tests

Run tests with `python -m pytest backend/tests -q`. The PostgreSQL integration
test requires `VSCAN_TEST_DATABASE_URL` to point to a dedicated database whose
name contains `test`. It creates and drops a uniquely named temporary schema;
it never falls back to the application's `DB_*` settings.
