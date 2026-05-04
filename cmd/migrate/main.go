// cmd/migrate is a standalone migration runner that uses golang-migrate as a library.
// It requires no external CLI tools — just run: go run ./cmd/migrate up
//
// Usage:
//
//	go run ./cmd/migrate up       — apply all pending migrations
//	go run ./cmd/migrate down     — rollback last migration
//	go run ./cmd/migrate down all — rollback all migrations
//	go run ./cmd/migrate version  — print current migration version
//	go run ./cmd/migrate force 1  — force set version (use after fixing a dirty state)
package main

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strconv"

	"github.com/golang-migrate/migrate/v4"
	_ "github.com/golang-migrate/migrate/v4/database/postgres"
	_ "github.com/golang-migrate/migrate/v4/source/file"
)

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	// Load .env if present (simple key=value parser, no external deps)
	loadDotEnv(".env")

	dsn := os.Getenv("POSTGRES_DSN")
	if dsn == "" {
		dsn = "postgres://appuser:apppassword@localhost:5432/issuer_credential_db?sslmode=disable"
		slog.Warn("POSTGRES_DSN not set, using default", slog.String("dsn", dsn))
	}

	// golang-migrate expects the DSN without the query string for the postgres driver
	// but actually it works fine as-is. We just need to ensure the path is correct.
	migrationsPath := "file://db/migrations"

	m, err := migrate.New(migrationsPath, dsn)
	if err != nil {
		slog.Error("failed to initialize migrate", slog.Any("error", err))
		os.Exit(1)
	}
	defer m.Close()

	action := os.Args[1]

	switch action {
	case "up":
		slog.Info("running all pending migrations...")
		if err := m.Up(); err != nil {
			if errors.Is(err, migrate.ErrNoChange) {
				slog.Info("no pending migrations — database is up to date")
				return
			}
			slog.Error("migration up failed", slog.Any("error", err))
			os.Exit(1)
		}
		slog.Info("all migrations applied successfully")

	case "down":
		if len(os.Args) >= 3 && os.Args[2] == "all" {
			slog.Info("rolling back ALL migrations...")
			if err := m.Down(); err != nil {
				if errors.Is(err, migrate.ErrNoChange) {
					slog.Info("no migrations to roll back")
					return
				}
				slog.Error("migration down failed", slog.Any("error", err))
				os.Exit(1)
			}
			slog.Info("all migrations rolled back")
		} else {
			slog.Info("rolling back last migration...")
			if err := m.Steps(-1); err != nil {
				if errors.Is(err, migrate.ErrNoChange) {
					slog.Info("no migrations to roll back")
					return
				}
				slog.Error("migration rollback failed", slog.Any("error", err))
				os.Exit(1)
			}
			slog.Info("last migration rolled back")
		}

	case "version":
		version, dirty, err := m.Version()
		if err != nil {
			if errors.Is(err, migrate.ErrNilVersion) {
				slog.Info("no migrations have been applied yet (version: nil)")
				return
			}
			slog.Error("failed to get version", slog.Any("error", err))
			os.Exit(1)
		}
		slog.Info("current migration version",
			slog.Uint64("version", uint64(version)),
			slog.Bool("dirty", dirty),
		)

	case "force":
		if len(os.Args) < 3 {
			fmt.Fprintln(os.Stderr, "error: 'force' requires a version number")
			fmt.Fprintln(os.Stderr, "usage: go run ./cmd/migrate force <version>")
			os.Exit(1)
		}
		v, err := strconv.Atoi(os.Args[2])
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: invalid version number %q\n", os.Args[2])
			os.Exit(1)
		}
		if err := m.Force(v); err != nil {
			slog.Error("force version failed", slog.Any("error", err))
			os.Exit(1)
		}
		slog.Info("forced migration version", slog.Int("version", v))

	default:
		fmt.Fprintf(os.Stderr, "unknown action: %q\n\n", action)
		printUsage()
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Println(`Usage: go run ./cmd/migrate <action> [args]

Actions:
  up           Apply all pending migrations
  down         Roll back the last migration
  down all     Roll back all migrations
  version      Print current migration version
  force <n>    Force set version to n (fixes dirty state)

Environment:
  POSTGRES_DSN  PostgreSQL connection string
                Default: postgres://appuser:apppassword@localhost:5432/issuer_credential_db?sslmode=disable

Examples:
  go run ./cmd/migrate up
  go run ./cmd/migrate down
  go run ./cmd/migrate version
  go run ./cmd/migrate force 1`)
}

// loadDotEnv reads a .env file and sets environment variables.
// It is intentionally simple — no external library needed.
func loadDotEnv(filename string) {
	data, err := os.ReadFile(filename)
	if err != nil {
		// .env is optional; silently skip if not found
		return
	}

	lines := splitLines(string(data))
	for _, line := range lines {
		// Skip comments and empty lines
		if len(line) == 0 || line[0] == '#' {
			continue
		}
		// Find the first '='
		for i, ch := range line {
			if ch == '=' {
				key := line[:i]
				value := line[i+1:]
				// Only set if not already set in the environment
				if os.Getenv(key) == "" {
					os.Setenv(key, value)
				}
				break
			}
		}
	}
}

func splitLines(s string) []string {
	var lines []string
	start := 0
	for i, ch := range s {
		if ch == '\n' {
			line := s[start:i]
			// Trim carriage return for Windows line endings
			if len(line) > 0 && line[len(line)-1] == '\r' {
				line = line[:len(line)-1]
			}
			lines = append(lines, line)
			start = i + 1
		}
	}
	if start < len(s) {
		lines = append(lines, s[start:])
	}
	return lines
}
