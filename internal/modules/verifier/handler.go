package verifier

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/issuer-credential-app/backend/internal/middleware"
	"github.com/issuer-credential-app/backend/internal/response"
)

// Handler handles HTTP requests for the verifier module.
type Handler struct {
	logger *slog.Logger
	repo   Repository
}

// NewHandler creates a new verifier Handler.
func NewHandler(logger *slog.Logger, repo Repository) *Handler {
	return &Handler{logger: logger, repo: repo}
}

// requireVerifier checks that the request has a valid JWT with role="verifier".
// Returns the verifier's user ID, or writes an error response and returns "".
func (h *Handler) requireVerifier(w http.ResponseWriter, r *http.Request) string {
	claims, ok := middleware.ClaimsFromContext(r.Context())
	if !ok {
		response.Error(w, http.StatusUnauthorized, "unauthorized")
		return ""
	}
	if claims.Role != "verifier" {
		response.Error(w, http.StatusForbidden, "verifier role required")
		return ""
	}
	return claims.UserID
}

// ── Dashboard ────────────────────────────────────────────────────────────────

// GetDashboard handles GET /api/v1/verifier/dashboard
func (h *Handler) GetDashboard(w http.ResponseWriter, r *http.Request) {
	verifierID := h.requireVerifier(w, r)
	if verifierID == "" {
		return
	}

	stats, err := h.repo.GetDashboardStats(r.Context(), verifierID)
	if err != nil {
		h.logger.ErrorContext(r.Context(), "failed to get dashboard stats", slog.Any("error", err))
		response.Error(w, http.StatusInternalServerError, "failed to get dashboard stats")
		return
	}
	response.Success(w, http.StatusOK, stats)
}

// ── Verify ───────────────────────────────────────────────────────────────────

type verifyRequest struct {
	SubjectDID string  `json:"subject_did"`
	PolicyID   *string `json:"policy_id"`
}

// Verify handles POST /api/v1/verifier/verify
func (h *Handler) Verify(w http.ResponseWriter, r *http.Request) {
	verifierID := h.requireVerifier(w, r)
	if verifierID == "" {
		return
	}

	var req verifyRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		response.Error(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if req.SubjectDID == "" {
		response.Error(w, http.StatusBadRequest, "subject_did is required")
		return
	}

	// Resolve policy
	var policy *VerificationPolicy
	var err error
	if req.PolicyID != nil && *req.PolicyID != "" {
		policy, err = h.repo.GetPolicyByID(r.Context(), *req.PolicyID, verifierID)
		if err != nil {
			h.logger.ErrorContext(r.Context(), "failed to get policy", slog.Any("error", err))
			response.Error(w, http.StatusInternalServerError, "failed to get policy")
			return
		}
		if policy == nil {
			response.Error(w, http.StatusNotFound, "policy not found")
			return
		}
	} else {
		policy, err = h.repo.GetDefaultPolicy(r.Context(), verifierID)
		if err != nil {
			h.logger.ErrorContext(r.Context(), "failed to get default policy", slog.Any("error", err))
			response.Error(w, http.StatusInternalServerError, "failed to get default policy")
			return
		}
	}

	// Get subject's VCs
	subjectVCs, err := h.repo.GetSubjectVCs(r.Context(), req.SubjectDID)
	if err != nil {
		h.logger.ErrorContext(r.Context(), "failed to get subject VCs", slog.Any("error", err))
		response.Error(w, http.StatusInternalServerError, "failed to look up subject credentials")
		return
	}

	// Build a map of active credential types the subject holds
	activeTypes := make(map[string]string) // credType -> status
	for _, vc := range subjectVCs {
		if vc.Status == "active" {
			activeTypes[vc.CredentialType] = vc.Status
		} else {
			// Record non-active status if not already overridden by an active one
			if _, exists := activeTypes[vc.CredentialType]; !exists {
				activeTypes[vc.CredentialType] = vc.Status
			}
		}
	}

	// Determine required credential types from policy
	var requiredTypes []string
	if policy != nil && policy.RequiredCreds != "" && policy.RequiredCreds != "[]" {
		_ = json.Unmarshal([]byte(policy.RequiredCreds), &requiredTypes)
	}

	// Run checks — case-insensitive matching
	checks := make([]CheckResult, 0, len(requiredTypes))
	overallPass := true
	for _, credType := range requiredTypes {
		// Try exact match first, then case-insensitive
		status, found := activeTypes[credType]
		if !found {
			// Case-insensitive fallback
			credTypeLower := strings.ToLower(strings.TrimSpace(credType))
			for k, v := range activeTypes {
				if strings.ToLower(strings.TrimSpace(k)) == credTypeLower {
					status = v
					found = true
					break
				}
			}
		}
		check := CheckResult{
			CredentialType: credType,
			Required:       true,
			Found:          found,
			Status:         status,
		}
		if !found || status != "active" {
			overallPass = false
		}
		checks = append(checks, check)
	}

	// If no required creds defined, pass by default
	result := "pass"
	if len(requiredTypes) > 0 && !overallPass {
		result = "fail"
	}

	// Generate proof hash: SHA-256 of subject_did + policy_id + timestamp
	policyIDStr := ""
	if req.PolicyID != nil {
		policyIDStr = *req.PolicyID
	}
	proofInput := fmt.Sprintf("%s:%s:%d", req.SubjectDID, policyIDStr, time.Now().UnixNano())
	proofHash := fmt.Sprintf("%x", sha256.Sum256([]byte(proofInput)))

	// Record in history
	var failureReason *string
	if result == "fail" {
		reason := "one or more required credentials are missing or inactive"
		failureReason = &reason
	}
	var policyIDForHistory *string
	if policy != nil {
		policyIDForHistory = &policy.ID
	}
	_ = h.repo.CreateHistory(r.Context(), &VerificationHistory{
		VerifierID:    verifierID,
		PolicyID:      policyIDForHistory,
		SubjectDID:    req.SubjectDID,
		Result:        result,
		FailureReason: failureReason,
		ProofHash:     &proofHash,
	})

	response.Success(w, http.StatusOK, VerificationResult{
		Result:     result,
		SubjectDID: req.SubjectDID,
		Checks:     checks,
		ProofHash:  proofHash,
	})
}

// ── Policies ─────────────────────────────────────────────────────────────────

// ListPolicies handles GET /api/v1/verifier/policies
func (h *Handler) ListPolicies(w http.ResponseWriter, r *http.Request) {
	verifierID := h.requireVerifier(w, r)
	if verifierID == "" {
		return
	}

	policies, err := h.repo.ListPolicies(r.Context(), verifierID)
	if err != nil {
		h.logger.ErrorContext(r.Context(), "failed to list policies", slog.Any("error", err))
		response.Error(w, http.StatusInternalServerError, "failed to list policies")
		return
	}
	if policies == nil {
		policies = []*VerificationPolicy{}
	}
	response.Success(w, http.StatusOK, policies)
}

type createPolicyRequest struct {
	Name          string  `json:"name"`
	Description   *string `json:"description"`
	RequiredCreds string  `json:"required_creds"` // JSON array of credential type strings
	IsDefault     bool    `json:"is_default"`
}

// CreatePolicy handles POST /api/v1/verifier/policies
func (h *Handler) CreatePolicy(w http.ResponseWriter, r *http.Request) {
	verifierID := h.requireVerifier(w, r)
	if verifierID == "" {
		return
	}

	var req createPolicyRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		response.Error(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if req.Name == "" {
		response.Error(w, http.StatusBadRequest, "name is required")
		return
	}
	if req.RequiredCreds == "" {
		req.RequiredCreds = "[]"
	}

	p := &VerificationPolicy{
		VerifierID:    verifierID,
		Name:          req.Name,
		Description:   req.Description,
		RequiredCreds: req.RequiredCreds,
		IsActive:      true,
		IsDefault:     req.IsDefault,
	}

	created, err := h.repo.CreatePolicy(r.Context(), p)
	if err != nil {
		h.logger.ErrorContext(r.Context(), "failed to create policy", slog.Any("error", err))
		response.Error(w, http.StatusInternalServerError, "failed to create policy")
		return
	}
	response.Success(w, http.StatusCreated, created)
}

// GetPolicy handles GET /api/v1/verifier/policies/{id}
func (h *Handler) GetPolicy(w http.ResponseWriter, r *http.Request) {
	verifierID := h.requireVerifier(w, r)
	if verifierID == "" {
		return
	}

	id := r.PathValue("id")
	if id == "" {
		response.Error(w, http.StatusBadRequest, "id is required")
		return
	}

	p, err := h.repo.GetPolicyByID(r.Context(), id, verifierID)
	if err != nil {
		h.logger.ErrorContext(r.Context(), "failed to get policy", slog.Any("error", err))
		response.Error(w, http.StatusInternalServerError, "failed to get policy")
		return
	}
	if p == nil {
		response.Error(w, http.StatusNotFound, "policy not found")
		return
	}
	response.Success(w, http.StatusOK, p)
}

type updatePolicyRequest struct {
	Name          string  `json:"name"`
	Description   *string `json:"description"`
	RequiredCreds string  `json:"required_creds"`
	IsActive      *bool   `json:"is_active"`
	IsDefault     *bool   `json:"is_default"`
}

// UpdatePolicy handles PUT /api/v1/verifier/policies/{id}
func (h *Handler) UpdatePolicy(w http.ResponseWriter, r *http.Request) {
	verifierID := h.requireVerifier(w, r)
	if verifierID == "" {
		return
	}

	id := r.PathValue("id")
	if id == "" {
		response.Error(w, http.StatusBadRequest, "id is required")
		return
	}

	existing, err := h.repo.GetPolicyByID(r.Context(), id, verifierID)
	if err != nil {
		h.logger.ErrorContext(r.Context(), "failed to get policy", slog.Any("error", err))
		response.Error(w, http.StatusInternalServerError, "failed to get policy")
		return
	}
	if existing == nil {
		response.Error(w, http.StatusNotFound, "policy not found")
		return
	}

	var req updatePolicyRequest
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
	if req.RequiredCreds != "" {
		existing.RequiredCreds = req.RequiredCreds
	}
	if req.IsActive != nil {
		existing.IsActive = *req.IsActive
	}
	if req.IsDefault != nil {
		existing.IsDefault = *req.IsDefault
	}

	updated, err := h.repo.UpdatePolicy(r.Context(), existing)
	if err != nil {
		h.logger.ErrorContext(r.Context(), "failed to update policy", slog.Any("error", err))
		response.Error(w, http.StatusInternalServerError, "failed to update policy")
		return
	}
	response.Success(w, http.StatusOK, updated)
}

// DeletePolicy handles DELETE /api/v1/verifier/policies/{id}
func (h *Handler) DeletePolicy(w http.ResponseWriter, r *http.Request) {
	verifierID := h.requireVerifier(w, r)
	if verifierID == "" {
		return
	}

	id := r.PathValue("id")
	if id == "" {
		response.Error(w, http.StatusBadRequest, "id is required")
		return
	}

	if err := h.repo.DeletePolicy(r.Context(), id, verifierID); err != nil {
		h.logger.ErrorContext(r.Context(), "failed to delete policy", slog.Any("error", err))
		response.Error(w, http.StatusBadRequest, err.Error())
		return
	}
	response.Success(w, http.StatusOK, map[string]string{"message": "policy deleted"})
}

// ── Trusted Issuers ──────────────────────────────────────────────────────────

// ListTrustedIssuers handles GET /api/v1/verifier/trusted-issuers
func (h *Handler) ListTrustedIssuers(w http.ResponseWriter, r *http.Request) {
	verifierID := h.requireVerifier(w, r)
	if verifierID == "" {
		return
	}

	issuers, err := h.repo.ListTrustedIssuers(r.Context(), verifierID)
	if err != nil {
		h.logger.ErrorContext(r.Context(), "failed to list trusted issuers", slog.Any("error", err))
		response.Error(w, http.StatusInternalServerError, "failed to list trusted issuers")
		return
	}
	if issuers == nil {
		issuers = []*TrustedIssuer{}
	}
	response.Success(w, http.StatusOK, issuers)
}

type addTrustedIssuerRequest struct {
	OrgName         string   `json:"org_name"`
	IssuerDID       string   `json:"issuer_did"`
	CredentialTypes []string `json:"credential_types"`
	TrustLevel      string   `json:"trust_level"`
}

// AddTrustedIssuer handles POST /api/v1/verifier/trusted-issuers
func (h *Handler) AddTrustedIssuer(w http.ResponseWriter, r *http.Request) {
	verifierID := h.requireVerifier(w, r)
	if verifierID == "" {
		return
	}

	var req addTrustedIssuerRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		response.Error(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if req.OrgName == "" || req.IssuerDID == "" {
		response.Error(w, http.StatusBadRequest, "org_name and issuer_did are required")
		return
	}
	if req.TrustLevel == "" {
		req.TrustLevel = "accredited"
	}
	if req.CredentialTypes == nil {
		req.CredentialTypes = []string{}
	}

	ti := &TrustedIssuer{
		VerifierID:      verifierID,
		OrgName:         req.OrgName,
		IssuerDID:       req.IssuerDID,
		CredentialTypes: req.CredentialTypes,
		TrustLevel:      req.TrustLevel,
		IsActive:        true,
	}

	created, err := h.repo.CreateTrustedIssuer(r.Context(), ti)
	if err != nil {
		h.logger.ErrorContext(r.Context(), "failed to add trusted issuer", slog.Any("error", err))
		response.Error(w, http.StatusInternalServerError, "failed to add trusted issuer")
		return
	}
	response.Success(w, http.StatusCreated, created)
}

// DeleteTrustedIssuer handles DELETE /api/v1/verifier/trusted-issuers/{id}
func (h *Handler) DeleteTrustedIssuer(w http.ResponseWriter, r *http.Request) {
	verifierID := h.requireVerifier(w, r)
	if verifierID == "" {
		return
	}

	id := r.PathValue("id")
	if id == "" {
		response.Error(w, http.StatusBadRequest, "id is required")
		return
	}

	if err := h.repo.DeleteTrustedIssuer(r.Context(), id, verifierID); err != nil {
		h.logger.ErrorContext(r.Context(), "failed to delete trusted issuer", slog.Any("error", err))
		response.Error(w, http.StatusBadRequest, err.Error())
		return
	}
	response.Success(w, http.StatusOK, map[string]string{"message": "trusted issuer removed"})
}

// ── History ──────────────────────────────────────────────────────────────────

// ListHistory handles GET /api/v1/verifier/history
func (h *Handler) ListHistory(w http.ResponseWriter, r *http.Request) {
	verifierID := h.requireVerifier(w, r)
	if verifierID == "" {
		return
	}

	limit := 50
	if l := r.URL.Query().Get("limit"); l != "" {
		if n, err := strconv.Atoi(l); err == nil && n > 0 {
			limit = n
		}
	}

	history, err := h.repo.ListHistory(r.Context(), verifierID, limit)
	if err != nil {
		h.logger.ErrorContext(r.Context(), "failed to list history", slog.Any("error", err))
		response.Error(w, http.StatusInternalServerError, "failed to list history")
		return
	}
	if history == nil {
		history = []*VerificationHistory{}
	}
	response.Success(w, http.StatusOK, history)
}

// ── Profile ──────────────────────────────────────────────────────────────────

// GetProfile handles GET /api/v1/verifier/profile
func (h *Handler) GetProfile(w http.ResponseWriter, r *http.Request) {
	claims, ok := middleware.ClaimsFromContext(r.Context())
	if !ok {
		response.Error(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if claims.Role != "verifier" {
		response.Error(w, http.StatusForbidden, "verifier role required")
		return
	}

	response.Success(w, http.StatusOK, map[string]interface{}{
		"id":    claims.UserID,
		"email": claims.Email,
		"role":  claims.Role,
	})
}

// DebugDID handles GET /api/v1/debug/did-credentials?did=...
// Public endpoint — returns all credentials found for a DID (for debugging).
func (h *Handler) DebugDID(w http.ResponseWriter, r *http.Request) {
	did := r.URL.Query().Get("did")
	if did == "" {
		response.Error(w, http.StatusBadRequest, "did query param required")
		return
	}

	vcs, err := h.repo.GetSubjectVCs(r.Context(), did)
	if err != nil {
		response.Error(w, http.StatusInternalServerError, err.Error())
		return
	}

	// Also check issued_credentials directly with a broader search
	allIssued, _ := h.repo.GetAllIssuedCredentials(r.Context())

	type vcInfo struct {
		CredentialType string `json:"credential_type"`
		IssuerDID      string `json:"issuer_did"`
		Status         string `json:"status"`
	}
	var list []vcInfo
	for _, vc := range vcs {
		list = append(list, vcInfo{vc.CredentialType, vc.IssuerDID, vc.Status})
	}
	if list == nil {
		list = []vcInfo{}
	}

	response.Success(w, http.StatusOK, map[string]interface{}{
		"subject_did":       did,
		"credentials":       list,
		"total":             len(list),
		"all_issued_sample": allIssued,
		"note":              "all_issued_sample shows the last 5 issued credentials and their subject_did values",
	})
}
