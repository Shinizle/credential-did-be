package activity

import (
	"net/http"

	"github.com/issuer-credential-app/backend/internal/middleware"
)

// RegisterRoutes mounts the activity endpoints onto the provided mux.
func (h *Handler) RegisterRoutes(mux *http.ServeMux, jwtSecret string) {
	authMw := middleware.Auth(jwtSecret)

	mux.Handle("GET /api/v1/activity", authMw(http.HandlerFunc(h.GetActivity)))
	mux.Handle("GET /api/v1/requests", authMw(http.HandlerFunc(h.GetRequests)))
	mux.Handle("GET /api/v1/user/my-did", authMw(http.HandlerFunc(h.GetMyDID)))
	mux.Handle("POST /api/v1/user/sync-credentials", authMw(http.HandlerFunc(h.SyncMyCredentials)))
	mux.Handle("POST /api/v1/user/request-credential", authMw(http.HandlerFunc(h.RequestCredential)))
}
