package profile

import (
	"encoding/json"
	"log/slog"
	"net/http"

	"github.com/issuer-credential-app/backend/internal/middleware"
	"github.com/issuer-credential-app/backend/internal/response"
)

// Handler handles HTTP requests for the profile module.
type Handler struct {
	logger *slog.Logger
	repo   Repository
}

// NewHandler creates a new profile Handler.
func NewHandler(logger *slog.Logger, repo Repository) *Handler {
	return &Handler{logger: logger, repo: repo}
}

// GetProfile handles GET /api/v1/profile
func (h *Handler) GetProfile(w http.ResponseWriter, r *http.Request) {
	claims, ok := middleware.ClaimsFromContext(r.Context())
	if !ok {
		response.Error(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	profile, err := h.repo.GetProfile(r.Context(), claims.UserID)
	if err != nil {
		h.logger.ErrorContext(r.Context(), "failed to get profile",
			slog.String("user_id", claims.UserID),
			slog.Any("error", err),
		)
		response.Error(w, http.StatusInternalServerError, "failed to get profile")
		return
	}
	if profile == nil {
		response.Error(w, http.StatusNotFound, "profile not found")
		return
	}

	response.Success(w, http.StatusOK, profile)
}

// updateProfileRequest is the request body for PATCH /api/v1/profile
type updateProfileRequest struct {
	FullName        *string `json:"full_name"`
	Phone           *string `json:"phone"`
	StorageProvider *string `json:"storage_provider"`
}

// UpdateProfile handles PATCH /api/v1/profile
func (h *Handler) UpdateProfile(w http.ResponseWriter, r *http.Request) {
	claims, ok := middleware.ClaimsFromContext(r.Context())
	if !ok {
		response.Error(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	var req updateProfileRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		response.Error(w, http.StatusBadRequest, "invalid request body")
		return
	}

	profile, err := h.repo.UpdateProfile(r.Context(), claims.UserID, req.FullName, req.Phone, req.StorageProvider)
	if err != nil {
		h.logger.ErrorContext(r.Context(), "failed to update profile",
			slog.String("user_id", claims.UserID),
			slog.Any("error", err),
		)
		response.Error(w, http.StatusInternalServerError, "failed to update profile")
		return
	}

	response.Success(w, http.StatusOK, profile)
}

// updatePINRequest is the request body for PATCH /api/v1/profile/pin
type updatePINRequest struct {
	OldPINHash string `json:"old_pin_hash"`
	NewPINHash string `json:"new_pin_hash"`
}

// UpdatePIN handles PATCH /api/v1/profile/pin
func (h *Handler) UpdatePIN(w http.ResponseWriter, r *http.Request) {
	claims, ok := middleware.ClaimsFromContext(r.Context())
	if !ok {
		response.Error(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	var req updatePINRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		response.Error(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if req.OldPINHash == "" || req.NewPINHash == "" {
		response.Error(w, http.StatusBadRequest, "old_pin_hash and new_pin_hash are required")
		return
	}

	if err := h.repo.UpdatePIN(r.Context(), claims.UserID, req.OldPINHash, req.NewPINHash); err != nil {
		h.logger.ErrorContext(r.Context(), "failed to update PIN",
			slog.String("user_id", claims.UserID),
			slog.Any("error", err),
		)
		response.Error(w, http.StatusBadRequest, err.Error())
		return
	}

	response.Success(w, http.StatusOK, map[string]string{"message": "PIN updated successfully"})
}

// GetScore handles GET /api/v1/profile/score
func (h *Handler) GetScore(w http.ResponseWriter, r *http.Request) {
	claims, ok := middleware.ClaimsFromContext(r.Context())
	if !ok {
		response.Error(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	breakdown, err := h.repo.GetScoreBreakdown(r.Context(), claims.UserID)
	if err != nil {
		h.logger.ErrorContext(r.Context(), "failed to get score breakdown",
			slog.String("user_id", claims.UserID),
			slog.Any("error", err),
		)
		response.Error(w, http.StatusInternalServerError, "failed to get score")
		return
	}

	response.Success(w, http.StatusOK, breakdown)
}
