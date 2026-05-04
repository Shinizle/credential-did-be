package issuer

import (
	"net/http"

	"github.com/issuer-credential-app/backend/internal/middleware"
)

// RegisterRoutes mounts all issuer endpoints onto the provided mux.
// All routes require a valid JWT (auth middleware is applied here).
func (h *Handler) RegisterRoutes(mux *http.ServeMux, jwtSecret string) {
	authMw := middleware.Auth(jwtSecret)

	mux.Handle("GET /api/v1/issuer/dashboard", authMw(http.HandlerFunc(h.GetDashboard)))

	// Schemas
	mux.Handle("GET /api/v1/issuer/schemas", authMw(http.HandlerFunc(h.ListSchemas)))
	mux.Handle("POST /api/v1/issuer/schemas", authMw(http.HandlerFunc(h.CreateSchema)))
	mux.Handle("GET /api/v1/issuer/schemas/{id}", authMw(http.HandlerFunc(h.GetSchema)))
	mux.Handle("PUT /api/v1/issuer/schemas/{id}", authMw(http.HandlerFunc(h.UpdateSchema)))
	mux.Handle("DELETE /api/v1/issuer/schemas/{id}", authMw(http.HandlerFunc(h.DeleteSchema)))

	// Credentials
	mux.Handle("GET /api/v1/issuer/credentials", authMw(http.HandlerFunc(h.ListCredentials)))
	mux.Handle("POST /api/v1/issuer/credentials", authMw(http.HandlerFunc(h.IssueCredential)))
	mux.Handle("GET /api/v1/issuer/credentials/{id}", authMw(http.HandlerFunc(h.GetCredential)))
	mux.Handle("POST /api/v1/issuer/credentials/{id}/revoke", authMw(http.HandlerFunc(h.RevokeCredential)))

	// Batch jobs
	mux.Handle("GET /api/v1/issuer/batches", authMw(http.HandlerFunc(h.ListBatchJobs)))
	mux.Handle("POST /api/v1/issuer/batches", authMw(http.HandlerFunc(h.CreateBatchJob)))

	// Pending requests
	mux.Handle("GET /api/v1/issuer/requests", authMw(http.HandlerFunc(h.ListRequests)))
	mux.Handle("GET /api/v1/issuer/requests/{id}", authMw(http.HandlerFunc(h.GetRequest)))
	mux.Handle("POST /api/v1/issuer/requests/{id}/approve", authMw(http.HandlerFunc(h.ApproveRequest)))
	mux.Handle("POST /api/v1/issuer/requests/{id}/deny", authMw(http.HandlerFunc(h.DenyRequest)))

	// Audit log
	mux.Handle("GET /api/v1/issuer/audit-log", authMw(http.HandlerFunc(h.ListAuditLog)))

	// Profile
	mux.Handle("GET /api/v1/issuer/profile", authMw(http.HandlerFunc(h.GetProfile)))

	// Public — no auth required
	mux.HandleFunc("GET /api/v1/issuers", h.ListPublicIssuers)
}
