package profile

import (
	"net/http"

	"github.com/issuer-credential-app/backend/internal/middleware"
)

// RegisterRoutes mounts the profile endpoints onto the provided mux.
func (h *Handler) RegisterRoutes(mux *http.ServeMux, jwtSecret string) {
	authMw := middleware.Auth(jwtSecret)

	mux.Handle("GET /api/v1/profile", authMw(http.HandlerFunc(h.GetProfile)))
	mux.Handle("PATCH /api/v1/profile", authMw(http.HandlerFunc(h.UpdateProfile)))
	mux.Handle("PATCH /api/v1/profile/pin", authMw(http.HandlerFunc(h.UpdatePIN)))
	mux.Handle("GET /api/v1/profile/score", authMw(http.HandlerFunc(h.GetScore)))
}
