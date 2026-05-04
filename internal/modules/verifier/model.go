package verifier

import "time"

// VerificationPolicy defines what credentials are required for a verification check.
type VerificationPolicy struct {
	ID            string    `json:"id"`
	VerifierID    string    `json:"verifier_id"`
	Name          string    `json:"name"`
	Description   *string   `json:"description,omitempty"`
	RequiredCreds string    `json:"required_creds"` // raw JSON array of credential type strings
	IsActive      bool      `json:"is_active"`
	IsDefault     bool      `json:"is_default"`
	CreatedAt     time.Time `json:"created_at"`
}

// TrustedIssuer represents an issuer that the verifier trusts.
type TrustedIssuer struct {
	ID              string    `json:"id"`
	VerifierID      string    `json:"verifier_id"`
	OrgName         string    `json:"org_name"`
	IssuerDID       string    `json:"issuer_did"`
	CredentialTypes []string  `json:"credential_types"`
	TrustLevel      string    `json:"trust_level"`
	IsActive        bool      `json:"is_active"`
	CreatedAt       time.Time `json:"created_at"`
}

// VerificationHistory records the result of a verification check.
type VerificationHistory struct {
	ID            string     `json:"id"`
	VerifierID    string     `json:"verifier_id"`
	PolicyID      *string    `json:"policy_id,omitempty"`
	SubjectDID    string     `json:"subject_did"`
	AliasUsed     *string    `json:"alias_used,omitempty"`
	Result        string     `json:"result"` // "pass" or "fail"
	FailureReason *string    `json:"failure_reason,omitempty"`
	ProofHash     *string    `json:"proof_hash,omitempty"`
	BlockNum      *int64     `json:"block_num,omitempty"`
	CreatedAt     time.Time  `json:"created_at"`
}

// VerificationResult is the response returned from the verify endpoint.
type VerificationResult struct {
	Result     string        `json:"result"` // "pass" or "fail"
	SubjectDID string        `json:"subject_did"`
	Checks     []CheckResult `json:"checks"`
	ProofHash  string        `json:"proof_hash"`
}

// CheckResult represents the outcome of a single credential type check.
type CheckResult struct {
	CredentialType string `json:"credential_type"`
	Required       bool   `json:"required"`
	Found          bool   `json:"found"`
	Status         string `json:"status,omitempty"` // "active", "revoked", "expired", etc.
}

// DashboardStats holds aggregated stats for the verifier dashboard.
type DashboardStats struct {
	TodayPassed int `json:"today_passed"`
	TodayFailed int `json:"today_failed"`
	TotalChecks int `json:"total_checks"`
}
