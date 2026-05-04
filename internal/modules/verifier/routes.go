package verifier

import (
	"net/http"

	"github.com/issuer-credential-app/backend/internal/middleware"
)

// RegisterRoutes mounts all verifier endpoints onto the provided mux.
// All routes require a valid JWT (auth middleware is applied here).
func (h *Handler) RegisterRoutes(mux *http.ServeMux, jwtSecret string) {
	authMw := middleware.Auth(jwtSecret)

	mux.Handle("GET /api/v1/verifier/dashboard", authMw(http.HandlerFunc(h.GetDashboard)))
	// /stats is an alias for /dashboard — used by the terminal page
	mux.Handle("GET /api/v1/verifier/stats", authMw(http.HandlerFunc(h.GetDashboard)))
	mux.Handle("POST /api/v1/verifier/verify", authMw(http.HandlerFunc(h.Verify)))
	// Debug endpoint — check what credentials exist for a DID (no auth required)
	mux.HandleFunc("GET /api/v1/debug/did-credentials", h.DebugDID)

	// Policies
	mux.Handle("GET /api/v1/verifier/policies", authMw(http.HandlerFunc(h.ListPolicies)))
	mux.Handle("POST /api/v1/verifier/policies", authMw(http.HandlerFunc(h.CreatePolicy)))
	mux.Handle("GET /api/v1/verifier/policies/{id}", authMw(http.HandlerFunc(h.GetPolicy)))
	mux.Handle("PUT /api/v1/verifier/policies/{id}", authMw(http.HandlerFunc(h.UpdatePolicy)))
	mux.Handle("DELETE /api/v1/verifier/policies/{id}", authMw(http.HandlerFunc(h.DeletePolicy)))

	// Trusted issuers
	mux.Handle("GET /api/v1/verifier/trusted-issuers", authMw(http.HandlerFunc(h.ListTrustedIssuers)))
	mux.Handle("POST /api/v1/verifier/trusted-issuers", authMw(http.HandlerFunc(h.AddTrustedIssuer)))
	mux.Handle("DELETE /api/v1/verifier/trusted-issuers/{id}", authMw(http.HandlerFunc(h.DeleteTrustedIssuer)))

	// History
	mux.Handle("GET /api/v1/verifier/history", authMw(http.HandlerFunc(h.ListHistory)))

	// Profile
	mux.Handle("GET /api/v1/verifier/profile", authMw(http.HandlerFunc(h.GetProfile)))
}
