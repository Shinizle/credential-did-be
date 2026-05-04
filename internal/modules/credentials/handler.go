package credentials

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"time"

	"github.com/issuer-credential-app/backend/internal/middleware"
	"github.com/issuer-credential-app/backend/internal/response"
)

// Handler handles HTTP requests for the credentials module.
type Handler struct {
	logger *slog.Logger
	repo   Repository
}

// NewHandler creates a new credentials Handler.
func NewHandler(logger *slog.Logger, repo Repository) *Handler {
	return &Handler{logger: logger, repo: repo}
}

// List handles GET /api/v1/credentials
func (h *Handler) List(w http.ResponseWriter, r *http.Request) {
	claims, ok := middleware.ClaimsFromContext(r.Context())
	if !ok {
		response.Error(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	vcs, err := h.repo.List(r.Context(), claims.UserID)
	if err != nil {
		h.logger.ErrorContext(r.Context(), "failed to list credentials",
			slog.String("user_id", claims.UserID),
			slog.Any("error", err),
		)
		response.Error(w, http.StatusInternalServerError, "failed to list credentials")
		return
	}

	if vcs == nil {
		vcs = []*VC{}
	}
	response.Success(w, http.StatusOK, vcs)
}

// GetByID handles GET /api/v1/credentials/{id}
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

	vc, err := h.repo.GetByID(r.Context(), id, claims.UserID)
	if err != nil {
		h.logger.ErrorContext(r.Context(), "failed to get credential",
			slog.String("user_id", claims.UserID),
			slog.String("id", id),
			slog.Any("error", err),
		)
		response.Error(w, http.StatusInternalServerError, "failed to get credential")
		return
	}
	if vc == nil {
		response.Error(w, http.StatusNotFound, "credential not found")
		return
	}

	response.Success(w, http.StatusOK, vc)
}

// createVCRequest is the request body for POST /api/v1/credentials
type createVCRequest struct {
	IssuerDID      string     `json:"issuer_did"`
	IssuerName     *string    `json:"issuer_name"`
	CredentialType string     `json:"credential_type"`
	Claims         string     `json:"claims"`
	Proof          *string    `json:"proof"`
	IssuedAt       *time.Time `json:"issued_at"`
	ExpiresAt      *time.Time `json:"expires_at"`
}

// Create handles POST /api/v1/credentials
func (h *Handler) Create(w http.ResponseWriter, r *http.Request) {
	claims, ok := middleware.ClaimsFromContext(r.Context())
	if !ok {
		response.Error(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	var req createVCRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		response.Error(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if req.IssuerDID == "" || req.CredentialType == "" {
		response.Error(w, http.StatusBadRequest, "issuer_did and credential_type are required")
		return
	}

	if req.Claims == "" {
		req.Claims = "{}"
	}

	issuedAt := time.Now()
	if req.IssuedAt != nil {
		issuedAt = *req.IssuedAt
	}

	vc := &VC{
		UserID:         claims.UserID,
		IssuerDID:      req.IssuerDID,
		IssuerName:     req.IssuerName,
		CredentialType: req.CredentialType,
		Claims:         req.Claims,
		Proof:          req.Proof,
		Status:         "active",
		IssuedAt:       issuedAt,
		ExpiresAt:      req.ExpiresAt,
	}

	created, err := h.repo.Create(r.Context(), vc)
	if err != nil {
		h.logger.ErrorContext(r.Context(), "failed to create credential",
			slog.String("user_id", claims.UserID),
			slog.Any("error", err),
		)
		response.Error(w, http.StatusInternalServerError, "failed to create credential")
		return
	}

	response.Success(w, http.StatusCreated, created)
}

// Revoke handles DELETE /api/v1/credentials/{id}
func (h *Handler) Revoke(w http.ResponseWriter, r *http.Request) {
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

	if err := h.repo.Revoke(r.Context(), id, claims.UserID); err != nil {
		h.logger.ErrorContext(r.Context(), "failed to revoke credential",
			slog.String("user_id", claims.UserID),
			slog.String("id", id),
			slog.Any("error", err),
		)
		response.Error(w, http.StatusBadRequest, err.Error())
		return
	}

	response.Success(w, http.StatusOK, map[string]string{"message": "credential revoked"})
}
