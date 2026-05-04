package activity

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"sort"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/issuer-credential-app/backend/internal/middleware"
	"github.com/issuer-credential-app/backend/internal/response"
)

// ActivityItem represents a single event in the activity feed.
type ActivityItem struct {
	ID        string    `json:"id"`
	Type      string    `json:"type"`   // "credential", "alias", "guardian"
	Action    string    `json:"action"` // "created", "revoked", "deleted", etc.
	Label     string    `json:"label"`
	CreatedAt time.Time `json:"created_at"`
}

// Handler handles HTTP requests for the activity module.
type Handler struct {
	logger *slog.Logger
	pool   *pgxpool.Pool
}

// NewHandler creates a new activity Handler.
func NewHandler(logger *slog.Logger, pool *pgxpool.Pool) *Handler {
	return &Handler{logger: logger, pool: pool}
}

// GetActivity handles GET /api/v1/activity
// Returns a combined feed of recent VC, alias, and guardian events.
func (h *Handler) GetActivity(w http.ResponseWriter, r *http.Request) {
	claims, ok := middleware.ClaimsFromContext(r.Context())
	if !ok {
		response.Error(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	items, err := h.fetchActivityFeed(r.Context(), claims.UserID)
	if err != nil {
		h.logger.ErrorContext(r.Context(), "failed to fetch activity feed",
			slog.String("user_id", claims.UserID),
			slog.Any("error", err),
		)
		response.Error(w, http.StatusInternalServerError, "failed to fetch activity")
		return
	}

	if items == nil {
		items = []ActivityItem{}
	}
	response.Success(w, http.StatusOK, items)
}

// GetRequests handles GET /api/v1/requests
// Returns pending verification requests (notifications where type='request' and is_read=false).
func (h *Handler) GetRequests(w http.ResponseWriter, r *http.Request) {
	claims, ok := middleware.ClaimsFromContext(r.Context())
	if !ok {
		response.Error(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	requests, err := h.fetchPendingRequests(r.Context(), claims.UserID)
	if err != nil {
		h.logger.ErrorContext(r.Context(), "failed to fetch pending requests",
			slog.String("user_id", claims.UserID),
			slog.Any("error", err),
		)
		response.Error(w, http.StatusInternalServerError, "failed to fetch requests")
		return
	}

	if requests == nil {
		requests = []pendingRequest{}
	}
	response.Success(w, http.StatusOK, requests)
}

// GetMyDID handles GET /api/v1/user/my-did
// Returns the authenticated user's DID so it can be shared with verifiers.
func (h *Handler) GetMyDID(w http.ResponseWriter, r *http.Request) {
	claims, ok := middleware.ClaimsFromContext(r.Context())
	if !ok {
		response.Error(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	var did string
	err := h.pool.QueryRow(r.Context(),
		`SELECT COALESCE(did, '') FROM users WHERE id = $1`, claims.UserID,
	).Scan(&did)
	if err != nil || did == "" {
		response.Error(w, http.StatusNotFound, "no DID found — complete registration first")
		return
	}

	response.Success(w, http.StatusOK, map[string]string{"did": did})
}

// SyncMyCredentials handles POST /api/v1/user/sync-credentials
// Pulls all credentials issued to the user's DID from issued_credentials
// and copies them into verifiable_credentials (the user-facing table).
func (h *Handler) SyncMyCredentials(w http.ResponseWriter, r *http.Request) {
	claims, ok := middleware.ClaimsFromContext(r.Context())
	if !ok {
		response.Error(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	// Get user's DID
	var did string
	if err := h.pool.QueryRow(r.Context(),
		`SELECT COALESCE(did, '') FROM users WHERE id = $1`, claims.UserID,
	).Scan(&did); err != nil || did == "" {
		response.Error(w, http.StatusBadRequest, "no DID found — complete registration first")
		return
	}

	// Find all active credentials issued to this DID that aren't in verifiable_credentials yet
	const syncQ = `
		INSERT INTO verifiable_credentials
			(user_id, issuer_did, issuer_name, credential_type, claims, status, issued_at, expires_at)
		SELECT
			$1,
			COALESCE(u.org_did, ic.issuer_id::text),
			u.org_name,
			ic.credential_type,
			ic.claims,
			ic.status,
			ic.issued_at,
			ic.expires_at
		FROM issued_credentials ic
		LEFT JOIN users u ON u.id = ic.issuer_id
		WHERE ic.subject_did = $2
		  AND NOT EXISTS (
			SELECT 1 FROM verifiable_credentials vc
			WHERE vc.user_id = $1
			  AND vc.credential_type = ic.credential_type
			  AND vc.issued_at = ic.issued_at
		  )`

	tag, err := h.pool.Exec(r.Context(), syncQ, claims.UserID, did)
	if err != nil {
		h.logger.ErrorContext(r.Context(), "failed to sync credentials",
			slog.String("user_id", claims.UserID),
			slog.Any("error", err),
		)
		response.Error(w, http.StatusInternalServerError, "sync failed")
		return
	}

	synced := tag.RowsAffected()
	response.Success(w, http.StatusOK, map[string]interface{}{
		"synced":  synced,
		"message": fmt.Sprintf("Synced %d credential(s) to your wallet", synced),
	})
}

// RequestCredential handles POST /api/v1/user/request-credential
// Allows a user to request a credential from an issuer by creating a pending_request record.
func (h *Handler) RequestCredential(w http.ResponseWriter, r *http.Request) {
	claims, ok := middleware.ClaimsFromContext(r.Context())
	if !ok {
		response.Error(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	var req struct {
		IssuerID       string  `json:"issuer_id"`
		CredentialType string  `json:"credential_type"`
		SubjectName    *string `json:"subject_name"`
		Notes          *string `json:"notes"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		response.Error(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if req.IssuerID == "" || req.CredentialType == "" {
		response.Error(w, http.StatusBadRequest, "issuer_id and credential_type are required")
		return
	}

	// Look up the user's DID and full_name
	var subjectDID, fullName string
	err := h.pool.QueryRow(r.Context(),
		`SELECT COALESCE(did, ''), COALESCE(full_name, '') FROM users WHERE id = $1`, claims.UserID,
	).Scan(&subjectDID, &fullName)
	if err != nil || subjectDID == "" {
		response.Error(w, http.StatusBadRequest, "user has no DID — complete registration first")
		return
	}

	// Use the looked-up name; fall back to what the client sent if provided
	subjectName := fullName
	if req.SubjectName != nil && *req.SubjectName != "" {
		subjectName = *req.SubjectName
	}
	var subjectNamePtr *string
	if subjectName != "" {
		subjectNamePtr = &subjectName
	}

	// Insert into pending_requests for the issuer
	var id string
	err = h.pool.QueryRow(r.Context(), `
		INSERT INTO pending_requests (issuer_id, subject_did, subject_name, credential_type, notes)
		VALUES ($1, $2, $3, $4, $5)
		RETURNING id`,
		req.IssuerID, subjectDID, subjectNamePtr, req.CredentialType, req.Notes,
	).Scan(&id)
	if err != nil {
		h.logger.ErrorContext(r.Context(), "failed to create credential request",
			slog.String("user_id", claims.UserID),
			slog.Any("error", err),
		)
		response.Error(w, http.StatusInternalServerError, "failed to submit request")
		return
	}

	response.Success(w, http.StatusCreated, map[string]string{
		"id":      id,
		"message": "Credential request submitted to issuer",
	})
}

// fetchActivityFeed queries recent events from VC, alias, and guardian tables.
func (h *Handler) fetchActivityFeed(ctx context.Context, userID string) ([]ActivityItem, error) {
	var items []ActivityItem

	// Recent credentials
	vcRows, err := h.pool.Query(ctx, `
		SELECT id, credential_type, status, created_at
		FROM verifiable_credentials
		WHERE user_id = $1
		ORDER BY created_at DESC
		LIMIT 20`, userID)
	if err != nil {
		return nil, err
	}
	defer vcRows.Close()
	for vcRows.Next() {
		var id, credType, status string
		var createdAt time.Time
		if err := vcRows.Scan(&id, &credType, &status, &createdAt); err != nil {
			return nil, err
		}
		action := "created"
		if status == "revoked" {
			action = "revoked"
		}
		items = append(items, ActivityItem{
			ID:        id,
			Type:      "credential",
			Action:    action,
			Label:     credType,
			CreatedAt: createdAt,
		})
	}
	if err := vcRows.Err(); err != nil {
		return nil, err
	}

	// Recent aliases
	aliasRows, err := h.pool.Query(ctx, `
		SELECT id, context_label, created_at
		FROM aliases
		WHERE user_id = $1
		ORDER BY created_at DESC
		LIMIT 20`, userID)
	if err != nil {
		return nil, err
	}
	defer aliasRows.Close()
	for aliasRows.Next() {
		var id, label string
		var createdAt time.Time
		if err := aliasRows.Scan(&id, &label, &createdAt); err != nil {
			return nil, err
		}
		items = append(items, ActivityItem{
			ID:        id,
			Type:      "alias",
			Action:    "created",
			Label:     label,
			CreatedAt: createdAt,
		})
	}
	if err := aliasRows.Err(); err != nil {
		return nil, err
	}

	// Recent guardians
	guardianRows, err := h.pool.Query(ctx, `
		SELECT id, guardian_identifier, status, added_at
		FROM guardians
		WHERE user_id = $1
		ORDER BY added_at DESC
		LIMIT 20`, userID)
	if err != nil {
		return nil, err
	}
	defer guardianRows.Close()
	for guardianRows.Next() {
		var id, identifier, status string
		var addedAt time.Time
		if err := guardianRows.Scan(&id, &identifier, &status, &addedAt); err != nil {
			return nil, err
		}
		items = append(items, ActivityItem{
			ID:        id,
			Type:      "guardian",
			Action:    status,
			Label:     identifier,
			CreatedAt: addedAt,
		})
	}
	if err := guardianRows.Err(); err != nil {
		return nil, err
	}

	// Sort combined feed by newest first
	sort.Slice(items, func(i, j int) bool {
		return items[i].CreatedAt.After(items[j].CreatedAt)
	})

	// Return top 50
	if len(items) > 50 {
		items = items[:50]
	}

	return items, nil
}

// pendingRequest represents a pending verification request notification.
type pendingRequest struct {
	ID          string    `json:"id"`
	Type        string    `json:"type"`
	Title       string    `json:"title"`
	Description *string   `json:"description,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
}

// fetchPendingRequests returns unread notifications of type 'request'.
func (h *Handler) fetchPendingRequests(ctx context.Context, userID string) ([]pendingRequest, error) {
	rows, err := h.pool.Query(ctx, `
		SELECT id, type, title, description, created_at
		FROM notifications
		WHERE user_id = $1 AND type = 'request' AND is_read = FALSE
		ORDER BY created_at DESC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var requests []pendingRequest
	for rows.Next() {
		var req pendingRequest
		if err := rows.Scan(&req.ID, &req.Type, &req.Title, &req.Description, &req.CreatedAt); err != nil {
			return nil, err
		}
		requests = append(requests, req)
	}
	return requests, rows.Err()
}
