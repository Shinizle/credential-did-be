package notifications

import (
	"net/http"

	"github.com/issuer-credential-app/backend/internal/middleware"
)

// RegisterRoutes mounts the notifications endpoints onto the provided mux.
func (h *Handler) RegisterRoutes(mux *http.ServeMux, jwtSecret string) {
	authMw := middleware.Auth(jwtSecret)

	mux.Handle("GET /api/v1/notifications", authMw(http.HandlerFunc(h.List)))
	mux.Handle("PATCH /api/v1/notifications/{id}/read", authMw(http.HandlerFunc(h.MarkRead)))
	mux.Handle("POST /api/v1/notifications/read-all", authMw(http.HandlerFunc(h.MarkAllRead)))
}
