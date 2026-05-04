package health

import (
	"log/slog"
	"net/http"

	"github.com/issuer-credential-app/backend/internal/response"
)

// Handler holds dependencies for the health module.
type Handler struct {
	logger *slog.Logger
}

// NewHandler creates a new health Handler.
func NewHandler(logger *slog.Logger) *Handler {
	return &Handler{logger: logger}
}

// healthResponse is the response body for the health check endpoint.
type healthResponse struct {
	Status  string `json:"status"`
	Service string `json:"service"`
}

// Check handles GET /api/v1/health and returns the service health status.
func (h *Handler) Check(w http.ResponseWriter, r *http.Request) {
	h.logger.InfoContext(r.Context(), "health check requested")

	response.Success(w, http.StatusOK, healthResponse{
		Status:  "ok",
		Service: "issuer-credential-app",
	})
}
