package credentials

import (
	"net/http"

	"github.com/issuer-credential-app/backend/internal/middleware"
)

// RegisterRoutes mounts the credentials endpoints onto the provided mux.
func (h *Handler) RegisterRoutes(mux *http.ServeMux, jwtSecret string) {
	authMw := middleware.Auth(jwtSecret)

	mux.Handle("GET /api/v1/credentials", authMw(http.HandlerFunc(h.List)))
	mux.Handle("GET /api/v1/credentials/{id}", authMw(http.HandlerFunc(h.GetByID)))
	mux.Handle("POST /api/v1/credentials", authMw(http.HandlerFunc(h.Create)))
	mux.Handle("DELETE /api/v1/credentials/{id}", authMw(http.HandlerFunc(h.Revoke)))
}
