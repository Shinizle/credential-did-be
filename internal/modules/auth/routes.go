package auth

import (
	"net/http"

	"github.com/issuer-credential-app/backend/internal/middleware"
)

// RegisterRoutes mounts the auth endpoints onto the provided mux.
func (h *Handler) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/v1/auth/register", h.Register)
	mux.HandleFunc("GET /api/v1/auth/verify-email", h.VerifyEmail)
	mux.HandleFunc("POST /api/v1/auth/request-otp", h.RequestOTP)
	mux.HandleFunc("POST /api/v1/auth/verify-otp", h.VerifyOTP)

	// New endpoints
	mux.HandleFunc("POST /api/v1/auth/register-user", h.RegisterUser)
	mux.HandleFunc("POST /api/v1/auth/register-full", h.RegisterFull)
	mux.HandleFunc("POST /api/v1/auth/recover", h.Recover)

	// Org auth endpoints
	mux.HandleFunc("POST /api/v1/auth/issuer/register", h.RegisterIssuer)
	mux.HandleFunc("POST /api/v1/auth/issuer/login", h.LoginIssuer)
	mux.HandleFunc("POST /api/v1/auth/verifier/register", h.RegisterVerifier)
	mux.HandleFunc("POST /api/v1/auth/verifier/login", h.LoginVerifier)

	// Authenticated endpoint
	authMw := middleware.Auth(h.jwtSecret)
	mux.Handle("POST /api/v1/auth/complete-registration", authMw(http.HandlerFunc(h.CompleteRegistration)))
}
