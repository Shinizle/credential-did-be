package main

import (
	"bufio"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/caarlos0/env/v11"

	"github.com/issuer-credential-app/backend/internal/config"
	"github.com/issuer-credential-app/backend/internal/database"
	"github.com/issuer-credential-app/backend/internal/queue"
	"github.com/issuer-credential-app/backend/internal/server"
)

func main() {
	// ── Load .env file (if present) ───────────────────────────────────────────
	// caarlos0/env reads from OS environment variables only, so we load the
	// .env file manually before parsing config. Variables already set in the
	// environment take precedence over the .env file.
	loadDotEnv(".env")

	// ── Config ────────────────────────────────────────────────────────────────
	cfg := &config.Config{}
	if err := env.Parse(cfg); err != nil {
		slog.Error("failed to parse config", slog.Any("error", err))
		os.Exit(1)
	}

	// ── Logger ────────────────────────────────────────────────────────────────
	var logger *slog.Logger
	if cfg.AppEnv == "production" {
		logger = slog.New(slog.NewJSONHandler(os.Stdout, nil))
	} else {
		logger = slog.New(slog.NewTextHandler(os.Stdout, nil))
	}
	slog.SetDefault(logger)

	logger.Info("starting application",
		slog.String("app", cfg.AppName),
		slog.String("env", cfg.AppEnv),
		slog.String("port", cfg.AppPort),
	)

	// ── Database connections ──────────────────────────────────────────────────
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	pgPool, err := database.NewPostgresPool(ctx, cfg.PostgresDSN)
	if err != nil {
		logger.Error("failed to connect to postgres", slog.Any("error", err))
		os.Exit(1)
	}
	defer pgPool.Close()
	logger.Info("connected to postgres")

	mongoClient, err := database.NewMongoClient(ctx, cfg.MongoURI)
	if err != nil {
		logger.Error("failed to connect to mongodb", slog.Any("error", err))
		os.Exit(1)
	}
	defer func() {
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer shutdownCancel()
		if err := mongoClient.Disconnect(shutdownCtx); err != nil {
			logger.Error("error disconnecting from mongodb", slog.Any("error", err))
		}
	}()
	logger.Info("connected to mongodb")

	// ── Queue client ──────────────────────────────────────────────────────────
	asynqClient := queue.NewAsynqClient(cfg.RedisAddr)
	defer asynqClient.Close()
	logger.Info("asynq client initialized", slog.String("redis_addr", cfg.RedisAddr))

	// ── HTTP server ───────────────────────────────────────────────────────────
	srv := server.NewServer(cfg, logger, pgPool, mongoClient, asynqClient)
	httpSrv := srv.HTTPServer()

	// Start server in a goroutine so we can listen for shutdown signals.
	go func() {
		logger.Info("http server listening", slog.String("addr", httpSrv.Addr))
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("http server error", slog.Any("error", err))
			os.Exit(1)
		}
	}()

	// ── Graceful shutdown ─────────────────────────────────────────────────────
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	<-quit

	logger.Info("shutting down server...")

	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer shutdownCancel()

	if err := httpSrv.Shutdown(shutdownCtx); err != nil {
		logger.Error("server forced to shutdown", slog.Any("error", err))
		os.Exit(1)
	}

	logger.Info("server exited gracefully")
}

// loadDotEnv reads a .env file and sets environment variables.
// Variables already present in the environment are NOT overwritten,
// so real env vars always take precedence over the .env file.
func loadDotEnv(filename string) {
	f, err := os.Open(filename)
	if err != nil {
		// .env is optional — silently skip if not found
		return
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())

		// Skip empty lines and comments
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		// Split on the first '=' only
		parts := strings.SplitN(line, "=", 2)
		if len(parts) != 2 {
			continue
		}

		key := strings.TrimSpace(parts[0])
		value := strings.TrimSpace(parts[1])

		// Don't overwrite variables already set in the environment
		if os.Getenv(key) == "" {
			os.Setenv(key, value)
		}
	}
}
