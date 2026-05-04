package issuer

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/issuer-credential-app/backend/internal/middleware"
	"github.com/issuer-credential-app/backend/internal/response"
)

// Handler handles HTTP requests for the issuer module.
type Handler struct {
	logger *slog.Logger
	repo   Repository
}

// NewHandler creates a new issuer Handler.
func NewHandler(logger *slog.Logger, repo Repository) *Handler {
	return &Handler{logger: logger, repo: repo}
}

// requireIssuer checks that the request has a valid JWT with role="issuer".
// Returns the issuer's user ID, or writes an error response and returns "".
func (h *Handler) requireIssuer(w http.ResponseWriter, r *http.Request) string {
	claims, ok := middleware.ClaimsFromContext(r.Context())
	if !ok {
		response.Error(w, http.StatusUnauthorized, "unauthorized")
		return ""
	}
	if claims.Role != "issuer" {
		response.Error(w, http.StatusForbidden, "issuer role required")
		return ""
	}
	return claims.UserID
}

// ── Dashboard ────────────────────────────────────────────────────────────────

// GetDashboard handles GET /api/v1/issuer/dashboard
func (h *Handler) GetDashboard(w http.ResponseWriter, r *http.Request) {
	issuerID := h.requireIssuer(w, r)
	if issuerID == "" {
		return
	}

	stats, err := h.repo.GetDashboardStats(r.Context(), issuerID)
	if err != nil {
		h.logger.ErrorContext(r.Context(), "failed to get dashboard stats",
			slog.String("issuer_id", issuerID),
			slog.Any("error", err),
		)
		response.Error(w, http.StatusInternalServerError, "failed to get dashboard stats")
		return
	}

	response.Success(w, http.StatusOK, stats)
}

// ── Schemas ──────────────────────────────────────────────────────────────────

// ListSchemas handles GET /api/v1/issuer/schemas
func (h *Handler) ListSchemas(w http.ResponseWriter, r *http.Request) {
	issuerID := h.requireIssuer(w, r)
	if issuerID == "" {
		return
	}

	schemas, err := h.repo.ListSchemas(r.Context(), issuerID)
	if err != nil {
		h.logger.ErrorContext(r.Context(), "failed to list schemas", slog.Any("error", err))
		response.Error(w, http.StatusInternalServerError, "failed to list schemas")
		return
	}
	if schemas == nil {
		schemas = []*Schema{}
	}
	response.Success(w, http.StatusOK, schemas)
}

type createSchemaRequest struct {
	Name        string  `json:"name"`
	Description *string `json:"description"`
	Fields      string  `json:"fields"` // JSON array
}

// CreateSchema handles POST /api/v1/issuer/schemas
func (h *Handler) CreateSchema(w http.ResponseWriter, r *http.Request) {
	issuerID := h.requireIssuer(w, r)
	if issuerID == "" {
		return
	}

	var req createSchemaRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		response.Error(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if req.Name == "" {
		response.Error(w, http.StatusBadRequest, "name is required")
		return
	}
	if req.Fields == "" {
		req.Fields = "[]"
	}

	schemaID := fmt.Sprintf("schema:%s:%d", issuerID, time.Now().UnixNano())
	s := &Schema{
		IssuerID:    issuerID,
		Name:        req.Name,
		SchemaID:    schemaID,
		Description: req.Description,
		Fields:      req.Fields,
		IsActive:    true,
	}

	created, err := h.repo.CreateSchema(r.Context(), s)
	if err != nil {
		h.logger.ErrorContext(r.Context(), "failed to create schema", slog.Any("error", err))
		response.Error(w, http.StatusInternalServerError, "failed to create schema")
		return
	}
	response.Success(w, http.StatusCreated, created)
}

// GetSchema handles GET /api/v1/issuer/schemas/{id}
func (h *Handler) GetSchema(w http.ResponseWriter, r *http.Request) {
	issuerID := h.requireIssuer(w, r)
	if issuerID == "" {
		return
	}

	id := r.PathValue("id")
	if id == "" {
		response.Error(w, http.StatusBadRequest, "id is required")
		return
	}

	s, err := h.repo.GetSchemaByID(r.Context(), id, issuerID)
	if err != nil {
		h.logger.ErrorContext(r.Context(), "failed to get schema", slog.Any("error", err))
		response.Error(w, http.StatusInternalServerError, "failed to get schema")
		return
	}
	if s == nil {
		response.Error(w, http.StatusNotFound, "schema not found")
		return
	}
	response.Success(w, http.StatusOK, s)
}

type updateSchemaRequest struct {
	Name        string  `json:"name"`
	Description *string `json:"description"`
	Fields      string  `json:"fields"`
	IsActive    *bool   `json:"is_active"`
}

// UpdateSchema handles PUT /api/v1/issuer/schemas/{id}
func (h *Handler) UpdateSchema(w http.ResponseWriter, r *http.Request) {
	issuerID := h.requireIssuer(w, r)
	if issuerID == "" {
		return
	}

	id := r.PathValue("id")
	if id == "" {
		response.Error(w, http.StatusBadRequest, "id is required")
		return
	}

	existing, err := h.repo.GetSchemaByID(r.Context(), id, issuerID)
	if err != nil {
		h.logger.ErrorContext(r.Context(), "failed to get schema", slog.Any("error", err))
		response.Error(w, http.StatusInternalServerError, "failed to get schema")
		return
	}
	if existing == nil {
		response.Error(w, http.StatusNotFound, "schema not found")
		return
	}

	var req updateSchemaRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		response.Error(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if req.Name != "" {
		existing.Name = req.Name
	}
	if req.Description != nil {
		existing.Description = req.Description
	}
	if req.Fields != "" {
		existing.Fields = req.Fields
	}
	if req.IsActive != nil {
		existing.IsActive = *req.IsActive
	}

	updated, err := h.repo.UpdateSchema(r.Context(), existing)
	if err != nil {
		h.logger.ErrorContext(r.Context(), "failed to update schema", slog.Any("error", err))
		response.Error(w, http.StatusInternalServerError, "failed to update schema")
		return
	}
	response.Success(w, http.StatusOK, updated)
}

// DeleteSchema handles DELETE /api/v1/issuer/schemas/{id}
func (h *Handler) DeleteSchema(w http.ResponseWriter, r *http.Request) {
	issuerID := h.requireIssuer(w, r)
	if issuerID == "" {
		return
	}

	id := r.PathValue("id")
	if id == "" {
		response.Error(w, http.StatusBadRequest, "id is required")
		return
	}

	if err := h.repo.DeleteSchema(r.Context(), id, issuerID); err != nil {
		h.logger.ErrorContext(r.Context(), "failed to delete schema", slog.Any("error", err))
		response.Error(w, http.StatusBadRequest, err.Error())
		return
	}
	response.Success(w, http.StatusOK, map[string]string{"message": "schema deleted"})
}

// ── Credentials ──────────────────────────────────────────────────────────────

// ListCredentials handles GET /api/v1/issuer/credentials
func (h *Handler) ListCredentials(w http.ResponseWriter, r *http.Request) {
	issuerID := h.requireIssuer(w, r)
	if issuerID == "" {
		return
	}

	status := r.URL.Query().Get("status")
	creds, err := h.repo.ListCredentials(r.Context(), issuerID, status)
	if err != nil {
		h.logger.ErrorContext(r.Context(), "failed to list credentials", slog.Any("error", err))
		response.Error(w, http.StatusInternalServerError, "failed to list credentials")
		return
	}
	if creds == nil {
		creds = []*IssuedCredential{}
	}
	response.Success(w, http.StatusOK, creds)
}

type issueCredentialRequest struct {
	SubjectDID     string     `json:"subject_did"`
	SchemaID       *string    `json:"schema_id"`
	CredentialType string     `json:"credential_type"`
	Claims         string     `json:"claims"`
	ExpiresAt      *time.Time `json:"expires_at"`
}

// IssueCredential handles POST /api/v1/issuer/credentials
func (h *Handler) IssueCredential(w http.ResponseWriter, r *http.Request) {
	issuerID := h.requireIssuer(w, r)
	if issuerID == "" {
		return
	}

	var req issueCredentialRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		response.Error(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if req.SubjectDID == "" || req.CredentialType == "" {
		response.Error(w, http.StatusBadRequest, "subject_did and credential_type are required")
		return
	}
	if req.Claims == "" {
		req.Claims = "{}"
	}

	c := &IssuedCredential{
		IssuerID:       issuerID,
		SubjectDID:     req.SubjectDID,
		SchemaID:       req.SchemaID,
		CredentialType: req.CredentialType,
		Claims:         req.Claims,
		Status:         "active",
		IssuedAt:       time.Now(),
		ExpiresAt:      req.ExpiresAt,
	}

	created, err := h.repo.CreateCredential(r.Context(), c)
	if err != nil {
		h.logger.ErrorContext(r.Context(), "failed to issue credential", slog.Any("error", err))
		response.Error(w, http.StatusInternalServerError, "failed to issue credential")
		return
	}

	// Sync to user's wallet (verifiable_credentials table)
	orgDID, _ := h.repo.GetIssuerOrgDID(r.Context(), issuerID)
	if syncErr := h.repo.SyncToUserWallet(r.Context(), created, orgDID); syncErr != nil {
		h.logger.ErrorContext(r.Context(), "failed to sync credential to user wallet",
			slog.String("subject_did", created.SubjectDID),
			slog.Any("error", syncErr),
		)
		// Non-fatal — credential is still issued
	}

	// Audit log
	_ = h.repo.CreateAuditLog(r.Context(), &AuditLog{
		IssuerID:   issuerID,
		EventType:  "credential_issued",
		SubjectDID: &created.SubjectDID,
	})

	response.Success(w, http.StatusCreated, created)
}

// GetCredential handles GET /api/v1/issuer/credentials/{id}
func (h *Handler) GetCredential(w http.ResponseWriter, r *http.Request) {
	issuerID := h.requireIssuer(w, r)
	if issuerID == "" {
		return
	}

	id := r.PathValue("id")
	if id == "" {
		response.Error(w, http.StatusBadRequest, "id is required")
		return
	}

	c, err := h.repo.GetCredentialByID(r.Context(), id, issuerID)
	if err != nil {
		h.logger.ErrorContext(r.Context(), "failed to get credential", slog.Any("error", err))
		response.Error(w, http.StatusInternalServerError, "failed to get credential")
		return
	}
	if c == nil {
		response.Error(w, http.StatusNotFound, "credential not found")
		return
	}
	response.Success(w, http.StatusOK, c)
}

type revokeCredentialRequest struct {
	Reason string `json:"reason"`
}

// RevokeCredential handles POST /api/v1/issuer/credentials/{id}/revoke
func (h *Handler) RevokeCredential(w http.ResponseWriter, r *http.Request) {
	issuerID := h.requireIssuer(w, r)
	if issuerID == "" {
		return
	}

	id := r.PathValue("id")
	if id == "" {
		response.Error(w, http.StatusBadRequest, "id is required")
		return
	}

	var req revokeCredentialRequest
	_ = json.NewDecoder(r.Body).Decode(&req)

	if err := h.repo.RevokeCredential(r.Context(), id, issuerID, req.Reason); err != nil {
		h.logger.ErrorContext(r.Context(), "failed to revoke credential", slog.Any("error", err))
		response.Error(w, http.StatusBadRequest, err.Error())
		return
	}

	// Audit log
	_ = h.repo.CreateAuditLog(r.Context(), &AuditLog{
		IssuerID:  issuerID,
		EventType: "credential_revoked",
	})

	response.Success(w, http.StatusOK, map[string]string{"message": "credential revoked"})
}

// ── Batch Jobs ───────────────────────────────────────────────────────────────

// ListBatchJobs handles GET /api/v1/issuer/batches
func (h *Handler) ListBatchJobs(w http.ResponseWriter, r *http.Request) {
	issuerID := h.requireIssuer(w, r)
	if issuerID == "" {
		return
	}

	jobs, err := h.repo.ListBatchJobs(r.Context(), issuerID)
	if err != nil {
		h.logger.ErrorContext(r.Context(), "failed to list batch jobs", slog.Any("error", err))
		response.Error(w, http.StatusInternalServerError, "failed to list batch jobs")
		return
	}
	if jobs == nil {
		jobs = []*BatchJob{}
	}
	response.Success(w, http.StatusOK, jobs)
}

type createBatchJobRequest struct {
	SchemaID   *string `json:"schema_id"`
	TotalCount int     `json:"total_count"`
}

// CreateBatchJob handles POST /api/v1/issuer/batches
func (h *Handler) CreateBatchJob(w http.ResponseWriter, r *http.Request) {
	issuerID := h.requireIssuer(w, r)
	if issuerID == "" {
		return
	}

	var req createBatchJobRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		response.Error(w, http.StatusBadRequest, "invalid request body")
		return
	}

	j := &BatchJob{
		IssuerID:   issuerID,
		SchemaID:   req.SchemaID,
		TotalCount: req.TotalCount,
		Status:     "pending",
	}

	created, err := h.repo.CreateBatchJob(r.Context(), j)
	if err != nil {
		h.logger.ErrorContext(r.Context(), "failed to create batch job", slog.Any("error", err))
		response.Error(w, http.StatusInternalServerError, "failed to create batch job")
		return
	}
	response.Success(w, http.StatusCreated, created)
}

// ── Pending Requests ─────────────────────────────────────────────────────────

// ListRequests handles GET /api/v1/issuer/requests
func (h *Handler) ListRequests(w http.ResponseWriter, r *http.Request) {
	issuerID := h.requireIssuer(w, r)
	if issuerID == "" {
		return
	}

	status := r.URL.Query().Get("status")
	reqs, err := h.repo.ListRequests(r.Context(), issuerID, status)
	if err != nil {
		h.logger.ErrorContext(r.Context(), "failed to list requests", slog.Any("error", err))
		response.Error(w, http.StatusInternalServerError, "failed to list requests")
		return
	}
	if reqs == nil {
		reqs = []*PendingRequest{}
	}
	response.Success(w, http.StatusOK, reqs)
}

// GetRequest handles GET /api/v1/issuer/requests/{id}
func (h *Handler) GetRequest(w http.ResponseWriter, r *http.Request) {
	issuerID := h.requireIssuer(w, r)
	if issuerID == "" {
		return
	}

	id := r.PathValue("id")
	if id == "" {
		response.Error(w, http.StatusBadRequest, "id is required")
		return
	}

	req, err := h.repo.GetRequestByID(r.Context(), id, issuerID)
	if err != nil {
		h.logger.ErrorContext(r.Context(), "failed to get request", slog.Any("error", err))
		response.Error(w, http.StatusInternalServerError, "failed to get request")
		return
	}
	if req == nil {
		response.Error(w, http.StatusNotFound, "request not found")
		return
	}
	response.Success(w, http.StatusOK, req)
}

type approveRequestBody struct {
	CredentialType string  `json:"credential_type"`
	Claims         string  `json:"claims"`
	SchemaID       *string `json:"schema_id"`
}

// ApproveRequest handles POST /api/v1/issuer/requests/{id}/approve
func (h *Handler) ApproveRequest(w http.ResponseWriter, r *http.Request) {
	issuerID := h.requireIssuer(w, r)
	if issuerID == "" {
		return
	}

	id := r.PathValue("id")
	if id == "" {
		response.Error(w, http.StatusBadRequest, "id is required")
		return
	}

	req, err := h.repo.GetRequestByID(r.Context(), id, issuerID)
	if err != nil {
		h.logger.ErrorContext(r.Context(), "failed to get request", slog.Any("error", err))
		response.Error(w, http.StatusInternalServerError, "failed to get request")
		return
	}
	if req == nil {
		response.Error(w, http.StatusNotFound, "request not found")
		return
	}
	if req.Status != "pending" {
		response.Error(w, http.StatusBadRequest, "request is not pending")
		return
	}

	var body approveRequestBody
	_ = json.NewDecoder(r.Body).Decode(&body)

	credType := req.CredentialType
	if body.CredentialType != "" {
		credType = body.CredentialType
	}
	claims := body.Claims
	if claims == "" {
		claims = "{}"
	}

	// Issue the credential
	c := &IssuedCredential{
		IssuerID:       issuerID,
		SubjectDID:     req.SubjectDID,
		SchemaID:       body.SchemaID,
		CredentialType: credType,
		Claims:         claims,
		Status:         "active",
		IssuedAt:       time.Now(),
	}
	issued, err := h.repo.CreateCredential(r.Context(), c)
	if err != nil {
		h.logger.ErrorContext(r.Context(), "failed to issue credential for request", slog.Any("error", err))
		response.Error(w, http.StatusInternalServerError, "failed to issue credential")
		return
	}

	// Sync to user's wallet
	orgDID, _ := h.repo.GetIssuerOrgDID(r.Context(), issuerID)
	if syncErr := h.repo.SyncToUserWallet(r.Context(), issued, orgDID); syncErr != nil {
		h.logger.ErrorContext(r.Context(), "failed to sync credential to user wallet",
			slog.String("subject_did", issued.SubjectDID),
			slog.Any("error", syncErr),
		)
	}

	// Update request status
	if err := h.repo.UpdateRequestStatus(r.Context(), id, issuerID, "approved"); err != nil {
		h.logger.ErrorContext(r.Context(), "failed to update request status", slog.Any("error", err))
	}

	// Audit log
	_ = h.repo.CreateAuditLog(r.Context(), &AuditLog{
		IssuerID:   issuerID,
		EventType:  "request_approved",
		SubjectDID: &req.SubjectDID,
	})

	response.Success(w, http.StatusOK, issued)
}

// DenyRequest handles POST /api/v1/issuer/requests/{id}/deny
func (h *Handler) DenyRequest(w http.ResponseWriter, r *http.Request) {
	issuerID := h.requireIssuer(w, r)
	if issuerID == "" {
		return
	}

	id := r.PathValue("id")
	if id == "" {
		response.Error(w, http.StatusBadRequest, "id is required")
		return
	}

	req, err := h.repo.GetRequestByID(r.Context(), id, issuerID)
	if err != nil {
		h.logger.ErrorContext(r.Context(), "failed to get request", slog.Any("error", err))
		response.Error(w, http.StatusInternalServerError, "failed to get request")
		return
	}
	if req == nil {
		response.Error(w, http.StatusNotFound, "request not found")
		return
	}
	if req.Status != "pending" {
		response.Error(w, http.StatusBadRequest, "request is not pending")
		return
	}

	if err := h.repo.UpdateRequestStatus(r.Context(), id, issuerID, "denied"); err != nil {
		h.logger.ErrorContext(r.Context(), "failed to deny request", slog.Any("error", err))
		response.Error(w, http.StatusInternalServerError, "failed to deny request")
		return
	}

	// Audit log
	_ = h.repo.CreateAuditLog(r.Context(), &AuditLog{
		IssuerID:   issuerID,
		EventType:  "request_denied",
		SubjectDID: &req.SubjectDID,
	})

	response.Success(w, http.StatusOK, map[string]string{"message": "request denied"})
}

// ── Audit Log ────────────────────────────────────────────────────────────────

// ListAuditLog handles GET /api/v1/issuer/audit-log
func (h *Handler) ListAuditLog(w http.ResponseWriter, r *http.Request) {
	issuerID := h.requireIssuer(w, r)
	if issuerID == "" {
		return
	}

	limit := 50
	if l := r.URL.Query().Get("limit"); l != "" {
		if n, err := strconv.Atoi(l); err == nil && n > 0 {
			limit = n
		}
	}

	logs, err := h.repo.ListAuditLogs(r.Context(), issuerID, limit)
	if err != nil {
		h.logger.ErrorContext(r.Context(), "failed to list audit logs", slog.Any("error", err))
		response.Error(w, http.StatusInternalServerError, "failed to list audit logs")
		return
	}
	if logs == nil {
		logs = []*AuditLog{}
	}
	response.Success(w, http.StatusOK, logs)
}

// ── Profile ──────────────────────────────────────────────────────────────────

// GetProfile handles GET /api/v1/issuer/profile
func (h *Handler) GetProfile(w http.ResponseWriter, r *http.Request) {
	claims, ok := middleware.ClaimsFromContext(r.Context())
	if !ok {
		response.Error(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if claims.Role != "issuer" {
		response.Error(w, http.StatusForbidden, "issuer role required")
		return
	}

	response.Success(w, http.StatusOK, map[string]interface{}{
		"id":    claims.UserID,
		"email": claims.Email,
		"role":  claims.Role,
	})
}

// ListPublicIssuers handles GET /api/v1/issuers (public — no auth required)
// Returns all registered issuers so users can discover them and request credentials.
func (h *Handler) ListPublicIssuers(w http.ResponseWriter, r *http.Request) {
	rows, err := h.repo.ListPublicIssuers(r.Context())
	if err != nil {
		h.logger.ErrorContext(r.Context(), "failed to list public issuers", slog.Any("error", err))
		response.Error(w, http.StatusInternalServerError, "failed to list issuers")
		return
	}
	if rows == nil {
		rows = []*PublicIssuer{}
	}
	response.Success(w, http.StatusOK, rows)
}
