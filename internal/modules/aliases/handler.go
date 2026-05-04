package aliases

import (
	"encoding/json"
	"log/slog"
	"net/http"

	"github.com/issuer-credential-app/backend/internal/middleware"
	"github.com/issuer-credential-app/backend/internal/response"
)

// Handler handles HTTP requests for the aliases module.
type Handler struct {
	logger *slog.Logger
	repo   Repository
}

// NewHandler creates a new aliases Handler.
func NewHandler(logger *slog.Logger, repo Repository) *Handler {
	return &Handler{logger: logger, repo: repo}
}

// List handles GET /api/v1/aliases
func (h *Handler) List(w http.ResponseWriter, r *http.Request) {
	claims, ok := middleware.ClaimsFromContext(r.Context())
	if !ok {
		response.Error(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	aliases, err := h.repo.List(r.Context(), claims.UserID)
	if err != nil {
		h.logger.ErrorContext(r.Context(), "failed to list aliases",
			slog.String("user_id", claims.UserID),
			slog.Any("error", err),
		)
		response.Error(w, http.StatusInternalServerError, "failed to list aliases")
		return
	}

	if aliases == nil {
		aliases = []*Alias{}
	}
	response.Success(w, http.StatusOK, aliases)
}

// GetByID handles GET /api/v1/aliases/{id}
func (h *Handler) GetByID(w http.ResponseWriter, r *http.Request) {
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

	alias, err := h.repo.GetByID(r.Context(), id, claims.UserID)
	if err != nil {
		h.logger.ErrorContext(r.Context(), "failed to get alias",
			slog.String("user_id", claims.UserID),
			slog.String("id", id),
			slog.Any("error", err),
		)
		response.Error(w, http.StatusInternalServerError, "failed to get alias")
		return
	}
	if alias == nil {
		response.Error(w, http.StatusNotFound, "alias not found")
		return
	}

	response.Success(w, http.StatusOK, alias)
}

// createAliasRequest is the request body for POST /api/v1/aliases
type createAliasRequest struct {
	ContextLabel string `json:"context_label"`
}

// Create handles POST /api/v1/aliases
func (h *Handler) Create(w http.ResponseWriter, r *http.Request) {
	claims, ok := middleware.ClaimsFromContext(r.Context())
	if !ok {
		response.Error(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	var req createAliasRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		response.Error(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if req.ContextLabel == "" {
		response.Error(w, http.StatusBadRequest, "context_label is required")
		return
	}

	alias, err := h.repo.Create(r.Context(), claims.UserID, req.ContextLabel)
	if err != nil {
		h.logger.ErrorContext(r.Context(), "failed to create alias",
			slog.String("user_id", claims.UserID),
			slog.Any("error", err),
		)
		response.Error(w, http.StatusInternalServerError, "failed to create alias")
		return
	}

	response.Success(w, http.StatusCreated, alias)
}

// updateAliasRequest is the request body for PATCH /api/v1/aliases/{id}
type updateAliasRequest struct {
	DisclosedVCIDs []string `json:"disclosed_vc_ids"`
	IsActive       *bool    `json:"is_active"`
}

// Update handles PATCH /api/v1/aliases/{id}
func (h *Handler) Update(w http.ResponseWriter, r *http.Request) {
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

	var req updateAliasRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		response.Error(w, http.StatusBadRequest, "invalid request body")
		return
	}

	alias, err := h.repo.Update(r.Context(), id, claims.UserID, req.DisclosedVCIDs, req.IsActive)
	if err != nil {
		h.logger.ErrorContext(r.Context(), "failed to update alias",
			slog.String("user_id", claims.UserID),
			slog.String("id", id),
			slog.Any("error", err),
		)
		response.Error(w, http.StatusBadRequest, err.Error())
		return
	}
	if alias == nil {
		response.Error(w, http.StatusNotFound, "alias not found")
		return
	}

	response.Success(w, http.StatusOK, alias)
}

// Delete handles DELETE /api/v1/aliases/{id}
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
		h.logger.ErrorContext(r.Context(), "failed to delete alias",
			slog.String("user_id", claims.UserID),
			slog.String("id", id),
			slog.Any("error", err),
		)
		response.Error(w, http.StatusBadRequest, err.Error())
		return
	}

	response.Success(w, http.StatusOK, map[string]string{"message": "alias deleted"})
}
