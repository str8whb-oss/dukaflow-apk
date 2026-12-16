# DukaFlow

## Overview

DukaFlow is a multi-tenant shop catalogue, stock and debts (debtor/creditor) ledger app for Kenyan hardware, auto spares and wholesale shops.

### Set up the environment

1. Copy the example file and fill in the values:
   ```bash
   cp .env.example .env
   ```
2. Generate a strong secret key and put it in `.env`:
   ```bash
   python -c "import secrets; print(secrets.token_hex(32))"
   ```
   Set `SECRET_KEY=` to that value.
3. Generate the Master Control password hash:
   ```bash
   python -c "from werkzeug.security import generate_password_hash; print(generate_password_hash('use-a-long-unique-password'))"
   ```
   Set `SUPER_ADMIN_USERNAME` and `SUPER_ADMIN_PASSWORD_HASH` in `.env`.
4. Optional: set `APP_ENV=production`, `SESSION_COOKIE_SECURE=1`, `MPESA_PAYBILL`, `SUPPORT_WHATSAPP`, and `DATABASE_URL` (PostgreSQL) as needed.

### Install and run

```bash
python -m venv .venv
.venv/Scripts/pip install -r requirements.txt   # Windows
# or: .venv/bin/pip install -r requirements.txt  # macOS/Linux
.venv/Scripts/python app.py                     # http://127.0.0.1:5000
```

The demo shop (`savannah-hardware`) is seeded automatically on an empty database. Staff PIN: `2468`. Owner override PIN: `1357`.

New shops can be created by anyone at `/start`; Master Control lists every shop created.

### Production notes

- Set `APP_ENV=production` (or `FLASK_ENV=production`) and a `SECRET_KEY` of at least 32 characters.
- Set `SESSION_COOKIE_SECURE=1` when served over HTTPS.
- Use PostgreSQL via `DATABASE_URL` for multi-worker deployments.
- Use a shared rate-limit backend (`RATELIMIT_STORAGE_URI=redis://...`) when running several workers.
