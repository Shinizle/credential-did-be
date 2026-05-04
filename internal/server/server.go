package server

import (
	"context"
	"log/slog"
	"net/http"
	"strings"

	"github.com/hibiken/asynq"
	"github.com/jackc/pgx/v5/pgxpool"
	"go.mongodb.org/mongo-driver/mongo"

	"github.com/issuer-credential-app/backend/internal/config"
	"github.com/issuer-credential-app/backend/internal/middleware"
	"github.com/issuer-credential-app/backend/internal/modules/activity"
	"github.com/issuer-credential-app/backend/internal/modules/aliases"
	"github.com/issuer-credential-app/backend/internal/modules/auth"
	authrepo "github.com/issuer-credential-app/backend/internal/modules/auth/repository"
	authsvc "github.com/issuer-credential-app/backend/internal/modules/auth/service"
	"github.com/issuer-credential-app/backend/internal/modules/credentials"
	"github.com/issuer-credential-app/backend/internal/modules/guardians"
	"github.com/issuer-credential-app/backend/internal/modules/health"
	"github.com/issuer-credential-app/backend/internal/modules/issuer"
	"github.com/issuer-credential-app/backend/internal/modules/notifications"
	"github.com/issuer-credential-app/backend/internal/modules/profile"
	"github.com/issuer-credential-app/backend/internal/modules/swagger"
	"github.com/issuer-credential-app/backend/internal/modules/verifier"
)

// Server holds the HTTP server and all shared dependencies.
type Server struct {
	cfg         *config.Config
	logger      *slog.Logger
	pgPool      *pgxpool.Pool
	mongoClient *mongo.Client
	asynqClient *asynq.Client
	httpServer  *http.Server
}

// NewServer creates a new Server with the provided dependencies.
func NewServer(
	cfg *config.Config,
	logger *slog.Logger,
	pgPool *pgxpool.Pool,
	mongoClient *mongo.Client,
	asynqClient *asynq.Client,
) *Server {
	s := &Server{
		cfg:         cfg,
		logger:      logger,
		pgPool:      pgPool,
		mongoClient: mongoClient,
		asynqClient: asynqClient,
	}

	mux := http.NewServeMux()
	s.RegisterRoutes(mux)

	// Chain global middleware (outermost → innermost):
	// CORS → Recovery → Logging → Router
	var handler http.Handler = mux
	handler = middleware.Logging(logger)(handler)
	handler = middleware.Recovery(logger)(handler)
	handler = middleware.CORS(middleware.CORSOptions{
		AllowedOrigins:   splitComma(cfg.CORSAllowedOrigins),
		AllowCredentials: true,
	})(handler)

	s.httpServer = &http.Server{
		Addr:    ":" + cfg.AppPort,
		Handler: handler,
	}

	return s
}

// RegisterRoutes mounts all module routes onto the mux.
func (s *Server) RegisterRoutes(mux *http.ServeMux) {
	// Health check
	healthHandler := health.NewHandler(s.logger)
	healthHandler.RegisterRoutes(mux)

	// ── Auth module ──────────────────────────────────────────────────────────
	userRepo := authrepo.NewUserRepository(s.pgPool)
	otpRepo := authrepo.NewOTPRepository(s.pgPool)

	emailSvc := authsvc.NewEmailService(
		s.cfg.SMTPHost,
		s.cfg.SMTPPort,
		s.cfg.SMTPFrom,
		s.cfg.SMTPUser,
		s.cfg.SMTPPassword,
	)
	smsSvc := authsvc.NewSMSService(s.cfg.SMSProvider)

	otpSvc := authsvc.NewOTPService(
		otpRepo,
		emailSvc,
		smsSvc,
		s.cfg.OTPExpiry,
		s.cfg.OTPLength,
		s.cfg.MaxOTPAttempts,
		s.logger,
	)

	authHandler := auth.NewHandler(
		s.logger,
		otpSvc,
		emailSvc,
		userRepo,
		s.cfg.JWTSecret,
		s.cfg.JWTExpiry,
		s.cfg.OTPExpiry,
		s.cfg.AppURL,
	)

	// ── Guardians module (wired before auth to inject creator) ───────────────
	guardianRepo := guardians.NewRepository(s.pgPool)
	guardianHandler := guardians.NewHandler(s.logger, guardianRepo)
	guardianHandler.RegisterRoutes(mux, s.cfg.JWTSecret)

	// Inject guardian creator into auth handler for complete-registration
	authHandler.SetGuardianCreator(func(ctx context.Context, userID, identifier string, name *string) error {
		_, err := guardianRepo.Create(ctx, userID, identifier, name)
		return err
	})
	authHandler.RegisterRoutes(mux)

	// ── Profile module ───────────────────────────────────────────────────────
	profileRepo := profile.NewRepository(s.pgPool)
	profileHandler := profile.NewHandler(s.logger, profileRepo)
	profileHandler.RegisterRoutes(mux, s.cfg.JWTSecret)

	// ── Credentials module ───────────────────────────────────────────────────
	credRepo := credentials.NewRepository(s.pgPool)
	credHandler := credentials.NewHandler(s.logger, credRepo)
	credHandler.RegisterRoutes(mux, s.cfg.JWTSecret)

	// ── Aliases module ───────────────────────────────────────────────────────
	aliasRepo := aliases.NewRepository(s.pgPool)
	aliasHandler := aliases.NewHandler(s.logger, aliasRepo)
	aliasHandler.RegisterRoutes(mux, s.cfg.JWTSecret)

	// ── Notifications module ─────────────────────────────────────────────────
	notifRepo := notifications.NewRepository(s.pgPool)
	notifHandler := notifications.NewHandler(s.logger, notifRepo)
	notifHandler.RegisterRoutes(mux, s.cfg.JWTSecret)

	// ── Activity module ──────────────────────────────────────────────────────
	activityHandler := activity.NewHandler(s.logger, s.pgPool)
	activityHandler.RegisterRoutes(mux, s.cfg.JWTSecret)

	// ── Issuer module ────────────────────────────────────────────────────────
	issuerRepo := issuer.NewRepository(s.pgPool)
	issuerHandler := issuer.NewHandler(s.logger, issuerRepo)
	issuerHandler.RegisterRoutes(mux, s.cfg.JWTSecret)

	// ── Verifier module ──────────────────────────────────────────────────────
	verifierRepo := verifier.NewRepository(s.pgPool)
	verifierHandler := verifier.NewHandler(s.logger, verifierRepo)
	verifierHandler.RegisterRoutes(mux, s.cfg.JWTSecret)

	// Swagger docs
	swaggerHandler := swagger.NewHandler()
	swaggerHandler.RegisterRoutes(mux)
}

// HTTPServer returns the underlying *http.Server so the caller can start and stop it.
func (s *Server) HTTPServer() *http.Server {
	return s.httpServer
}

// splitComma splits a comma-separated string into a trimmed slice.
func splitComma(s string) []string {
	parts := strings.Split(s, ",")
	result := make([]string, 0, len(parts))
	for _, p := range parts {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			result = append(result, trimmed)
		}
	}
	return result
}
