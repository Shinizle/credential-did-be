package guardians

import (
	"encoding/json"
	"log/slog"
	"net/http"

	"github.com/issuer-credential-app/backend/internal/middleware"
	"github.com/issuer-credential-app/backend/internal/response"
)

// Handler handles HTTP requests for the guardians module.
type Handler struct {
	logger *slog.Logger
	repo   Repository
}

// NewHandler creates a new guardians Handler.
func NewHandler(logger *slog.Logger, repo Repository) *Handler {
	return &Handler{logger: logger, repo: repo}
}

// List handles GET /api/v1/guardians
func (h *Handler) List(w http.ResponseWriter, r *http.Request) {
	claims, ok := middleware.ClaimsFromContext(r.Context())
	if !ok {
		response.Error(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	guardians, err := h.repo.List(r.Context(), claims.UserID)
	if err != nil {
		h.logger.ErrorContext(r.Context(), "failed to list guardians",
			slog.String("user_id", claims.UserID),
			slog.Any("error", err),
		)
		response.Error(w, http.StatusInternalServerError, "failed to list guardians")
		return
	}

	if guardians == nil {
		guardians = []*Guardian{}
	}
	response.Success(w, http.StatusOK, guardians)
}

// createGuardianRequest is the request body for POST /api/v1/guardians
type createGuardianRequest struct {
	Identifier string  `json:"identifier"`
	Name       *string `json:"name"`
}

// Create handles POST /api/v1/guardians
func (h *Handler) Create(w http.ResponseWriter, r *http.Request) {
	claims, ok := middleware.ClaimsFromContext(r.Context())
	if !ok {
		response.Error(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	var req createGuardianRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		response.Error(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if req.Identifier == "" {
		response.Error(w, http.StatusBadRequest, "identifier is required")
		return
	}

	guardian, err := h.repo.Create(r.Context(), claims.UserID, req.Identifier, req.Name)
	if err != nil {
		h.logger.ErrorContext(r.Context(), "failed to create guardian",
			slog.String("user_id", claims.UserID),
			slog.Any("error", err),
		)
		response.Error(w, http.StatusInternalServerError, "failed to create guardian")
		return
	}

	response.Success(w, http.StatusCreated, guardian)
}

// Delete handles DELETE /api/v1/guardians/{id}
func (h *Handler) Delete(w http.ResponseWriter, r *http.Request) {
	claims, ok := middleware.ClaimsFromContext(r.Context())
	if !ok {
		response.Error(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	id := r.PathValue("id")
	if id == "" {
		response.Error(w, http.StatusBadRequest, "id is required")
		return
	}

	if err := h.repo.Delete(r.Context(), id, claims.UserID); err != nil {
		h.logger.ErrorContext(r.Context(), "failed to delete guardian",
			slog.String("user_id", claims.UserID),
			slog.String("id", id),
			slog.Any("error", err),
		)
		response.Error(w, http.StatusBadRequest, err.Error())
		return
	}

	response.Success(w, http.StatusOK, map[string]string{"message": "guardian removed"})
}
