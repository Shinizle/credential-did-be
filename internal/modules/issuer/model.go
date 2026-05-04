package issuer

import "time"

// Schema represents a credential schema definition.
type Schema struct {
	ID          string     `json:"id"`
	IssuerID    string     `json:"issuer_id"`
	Name        string     `json:"name"`
	SchemaID    string     `json:"schema_id"`
	Description *string    `json:"description,omitempty"`
	Fields      string     `json:"fields"` // raw JSON array
	IsActive    bool       `json:"is_active"`
	CreatedAt   time.Time  `json:"created_at"`
	UpdatedAt   time.Time  `json:"updated_at"`
}

// IssuedCredential represents a credential issued by an issuer.
type IssuedCredential struct {
	ID             string     `json:"id"`
	IssuerID       string     `json:"issuer_id"`
	SubjectDID     string     `json:"subject_did"`
	SchemaID       *string    `json:"schema_id,omitempty"`
	CredentialType string     `json:"credential_type"`
	Claims         string     `json:"claims"` // raw JSON
	Proof          *string    `json:"proof,omitempty"`
	Status         string     `json:"status"`
	IssuedAt       time.Time  `json:"issued_at"`
	ExpiresAt      *time.Time `json:"expires_at,omitempty"`
	RevokedAt      *time.Time `json:"revoked_at,omitempty"`
	RevokeReason   *string    `json:"revoke_reason,omitempty"`
	TxHash         *string    `json:"tx_hash,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
}

// BatchJob represents a batch credential issuance job.
type BatchJob struct {
	ID           string     `json:"id"`
	IssuerID     string     `json:"issuer_id"`
	SchemaID     *string    `json:"schema_id,omitempty"`
	TotalCount   int        `json:"total_count"`
	SuccessCount int        `json:"success_count"`
	FailCount    int        `json:"fail_count"`
	Status       string     `json:"status"`
	ErrorLog     *string    `json:"error_log,omitempty"`
	CreatedAt    time.Time  `json:"created_at"`
	CompletedAt  *time.Time `json:"completed_at,omitempty"`
}

// PendingRequest represents a pending credential issuance request from a user.
type PendingRequest struct {
	ID             string     `json:"id"`
	IssuerID       string     `json:"issuer_id"`
	SubjectDID     string     `json:"subject_did"`
	SubjectName    *string    `json:"subject_name,omitempty"`
	CredentialType string     `json:"credential_type"`
	Status         string     `json:"status"`
	Notes          *string    `json:"notes,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
	ReviewedAt     *time.Time `json:"reviewed_at,omitempty"`
}

// AuditLog represents an audit log entry for issuer operations.
type AuditLog struct {
	ID         string     `json:"id"`
	IssuerID   string     `json:"issuer_id"`
	EventType  string     `json:"event_type"`
	SubjectDID *string    `json:"subject_did,omitempty"`
	SchemaName *string    `json:"schema_name,omitempty"`
	Operator   *string    `json:"operator,omitempty"`
	TxHash     *string    `json:"tx_hash,omitempty"`
	BlockNum   *int64     `json:"block_num,omitempty"`
	Metadata   *string    `json:"metadata,omitempty"` // raw JSON
	CreatedAt  time.Time  `json:"created_at"`
}

// DashboardStats holds aggregated stats for the issuer dashboard.
type DashboardStats struct {
	TotalIssued    int `json:"total_issued"`
	ActiveMembers  int `json:"active_members"`
	PendingCount   int `json:"pending_count"`
	RevokedCount   int `json:"revoked_count"`
}

// PublicIssuer is the public-facing representation of an issuer org.
type PublicIssuer struct {
	ID      string  `json:"id"`
	OrgName *string `json:"org_name"`
	OrgDID  *string `json:"org_did"`
	OrgType *string `json:"org_type"`
}
