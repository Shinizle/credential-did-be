package aliases

import (
	"net/http"

	"github.com/issuer-credential-app/backend/internal/middleware"
)

// RegisterRoutes mounts the aliases endpoints onto the provided mux.
func (h *Handler) RegisterRoutes(mux *http.ServeMux, jwtSecret string) {
	authMw := middleware.Auth(jwtSecret)

	mux.Handle("GET /api/v1/aliases", authMw(http.HandlerFunc(h.List)))
	mux.Handle("GET /api/v1/aliases/{id}", authMw(http.HandlerFunc(h.GetByID)))
	mux.Handle("POST /api/v1/aliases", authMw(http.HandlerFunc(h.Create)))
	mux.Handle("PATCH /api/v1/aliases/{id}", authMw(http.HandlerFunc(h.Update)))
	mux.Handle("DELETE /api/v1/aliases/{id}", authMw(http.HandlerFunc(h.Delete)))
}
