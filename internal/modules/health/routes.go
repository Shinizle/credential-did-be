package health

import (
	"net/http"
)

// RegisterRoutes mounts the health module routes onto the provided mux.
func (h *Handler) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/health", h.Check)
}
