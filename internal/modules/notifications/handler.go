package notifications

import (
	"log/slog"
	"net/http"

	"github.com/issuer-credential-app/backend/internal/middleware"
	"github.com/issuer-credential-app/backend/internal/response"
)

// Handler handles HTTP requests for the notifications module.
type Handler struct {
	logger *slog.Logger
	repo   Repository
}

// NewHandler creates a new notifications Handler.
func NewHandler(logger *slog.Logger, repo Repository) *Handler {
	return &Handler{logger: logger, repo: repo}
}

// List handles GET /api/v1/notifications
func (h *Handler) List(w http.ResponseWriter, r *http.Request) {
	claims, ok := middleware.ClaimsFromContext(r.Context())
	if !ok {
		response.Error(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	notifs, err := h.repo.List(r.Context(), claims.UserID)
	if err != nil {
		h.logger.ErrorContext(r.Context(), "failed to list notifications",
			slog.String("user_id", claims.UserID),
			slog.Any("error", err),
		)
		response.Error(w, http.StatusInternalServerError, "failed to list notifications")
		return
	}

	if notifs == nil {
		notifs = []*Notification{}
	}
	response.Success(w, http.StatusOK, notifs)
}

// MarkRead handles PATCH /api/v1/notifications/{id}/read
func (h *Handler) MarkRead(w http.ResponseWriter, r *http.Request) {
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

	if err := h.repo.MarkRead(r.Context(), id, claims.UserID); err != nil {
		h.logger.ErrorContext(r.Context(), "failed to mark notification read",
			slog.String("user_id", claims.UserID),
			slog.String("id", id),
			slog.Any("error", err),
		)
		response.Error(w, http.StatusBadRequest, err.Error())
		return
	}

	response.Success(w, http.StatusOK, map[string]string{"message": "notification marked as read"})
}

// MarkAllRead handles POST /api/v1/notifications/read-all
func (h *Handler) MarkAllRead(w http.ResponseWriter, r *http.Request) {
	claims, ok := middleware.ClaimsFromContext(r.Context())
	if !ok {
		response.Error(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	if err := h.repo.MarkAllRead(r.Context(), claims.UserID); err != nil {
		h.logger.ErrorContext(r.Context(), "failed to mark all notifications read",
			slog.String("user_id", claims.UserID),
			slog.Any("error", err),
		)
		response.Error(w, http.StatusInternalServerError, "failed to mark notifications as read")
		return
	}

	response.Success(w, http.StatusOK, map[string]string{"message": "all notifications marked as read"})
}
