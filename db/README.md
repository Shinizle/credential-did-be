# Database Migrations

This project uses [golang-migrate](https://github.com/golang-migrate/migrate) to manage PostgreSQL schema migrations.

There are **two ways** to run migrations — pick whichever works for you.

---

## Option A — Go runner (no external tools needed, recommended on Windows)

The project includes a built-in migration runner at `cmd/migrate/main.go`.
It reads your `.env` file automatically, so no extra setup is needed.

```powershell
# From the backend/ directory:

# Apply all pending migrations
go run ./cmd/migrate up

# Roll back the last migration
go run ./cmd/migrate down

# Roll back ALL migrations
go run ./cmd/migrate down all

# Check current version
go run ./cmd/migrate version

# Force-set version (fixes a "dirty" state after a failed migration)
go run ./cmd/migrate force 1
```

---

## Option B — migrate CLI

### Installing on Windows

**Option 1 — Scoop (easiest):**
```powershell
scoop install migrate
```

**Option 2 — Go install:**
```powershell
go install -tags 'postgres' github.com/golang-migrate/migrate/v4/cmd/migrate@latest
```

**Option 3 — Download binary:**
Go to https://github.com/golang-migrate/migrate/releases, download
`migrate.windows-amd64.zip`, extract, and add to your PATH.

### Running with the CLI

Set your DSN first (PowerShell):
```powershell
$env:POSTGRES_DSN = "postgres://appuser:apppassword@localhost:5432/issuer_credential_db?sslmode=disable"
```

Then run:
```powershell
# Apply all pending migrations
migrate -path db/migrations -database $env:POSTGRES_DSN up

# Roll back last migration
migrate -path db/migrations -database $env:POSTGRES_DSN down 1

# Check version
migrate -path db/migrations -database $env:POSTGRES_DSN version
```

Or use the PowerShell helper script from the `backend/` directory:
```powershell
.\db\migrate.ps1 up
.\db\migrate.ps1 down
.\db\migrate.ps1 version
```

---

## Creating New Migrations

```powershell
# Using the migrate CLI:
migrate create -ext sql -dir db/migrations -seq add_profile_table

# Or using the Makefile (if you have make installed via Scoop/Chocolatey):
make migrate-create name=add_profile_table
```

This creates two files:
- `db/migrations/NNNNNN_add_profile_table.up.sql`
- `db/migrations/NNNNNN_add_profile_table.down.sql`

Always write the `.down.sql` to keep migrations reversible.

---

## Migration Files

| Version | Name                        | Description                              |
|---------|-----------------------------|------------------------------------------|
| 000001  | create_users_table          | Users table with email/phone support     |
| 000002  | create_otp_codes_table      | OTP codes table with channel/purpose     |
| 000003  | create_refresh_tokens_table | Refresh tokens linked to users           |

---

## Quick Start (Windows)

```powershell
# 1. Start dependencies
docker compose up -d

# 2. Copy env file
Copy-Item backend\.env.example backend\.env

# 3. Run migrations (no extra tools needed)
cd backend
go run ./cmd/migrate up

# 4. Start the server
go run ./cmd/api
```
