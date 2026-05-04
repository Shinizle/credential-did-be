# PowerShell script to run database migrations on Windows
# Usage: .\migrate.ps1 up|down|version

param(
    [Parameter(Mandatory=$true)]
    [ValidateSet("up", "down", "version", "force")]
    [string]$Action,
    
    [Parameter(Mandatory=$false)]
    [string]$Version
)

# Load .env file if it exists
$envFile = Join-Path $PSScriptRoot "..\..\.env"
if (Test-Path $envFile) {
    Get-Content $envFile | ForEach-Object {
        if ($_ -match '^\s*([^#][^=]+)=(.*)$') {
            $key = $matches[1].Trim()
            $value = $matches[2].Trim()
            [Environment]::SetEnvironmentVariable($key, $value, "Process")
        }
    }
}

# Get POSTGRES_DSN from environment or use default
$POSTGRES_DSN = $env:POSTGRES_DSN
if (-not $POSTGRES_DSN) {
    $POSTGRES_DSN = "postgres://appuser:apppassword@localhost:5432/issuer_credential_db?sslmode=disable"
    Write-Host "Using default POSTGRES_DSN: $POSTGRES_DSN" -ForegroundColor Yellow
}

$migrationsPath = Join-Path $PSScriptRoot "migrations"

# Check if migrate CLI is installed
$migrateCmd = Get-Command migrate -ErrorAction SilentlyContinue
if (-not $migrateCmd) {
    Write-Host "ERROR: 'migrate' CLI not found!" -ForegroundColor Red
    Write-Host ""
    Write-Host "Install options:" -ForegroundColor Yellow
    Write-Host "1. Using Scoop (recommended):"
    Write-Host "   scoop install migrate"
    Write-Host ""
    Write-Host "2. Using Go:"
    Write-Host "   go install -tags 'postgres' github.com/golang-migrate/migrate/v4/cmd/migrate@latest"
    Write-Host ""
    Write-Host "3. Download binary from:"
    Write-Host "   https://github.com/golang-migrate/migrate/releases"
    exit 1
}

# Run migration command
switch ($Action) {
    "up" {
        Write-Host "Running all pending migrations..." -ForegroundColor Green
        migrate -path $migrationsPath -database $POSTGRES_DSN up
    }
    "down" {
        Write-Host "Rolling back last migration..." -ForegroundColor Yellow
        migrate -path $migrationsPath -database $POSTGRES_DSN down 1
    }
    "version" {
        Write-Host "Checking current migration version..." -ForegroundColor Cyan
        migrate -path $migrationsPath -database $POSTGRES_DSN version
    }
    "force" {
        if (-not $Version) {
            Write-Host "ERROR: Version number required for 'force' action" -ForegroundColor Red
            Write-Host "Usage: .\migrate.ps1 force -Version 1"
            exit 1
        }
        Write-Host "Forcing migration version to $Version..." -ForegroundColor Yellow
        migrate -path $migrationsPath -database $POSTGRES_DSN force $Version
    }
}

if ($LASTEXITCODE -eq 0) {
    Write-Host "Migration completed successfully!" -ForegroundColor Green
} else {
    Write-Host "Migration failed with exit code: $LASTEXITCODE" -ForegroundColor Red
    exit $LASTEXITCODE
}
