package credentials

import "time"

type VC struct {
	ID             string     `json:"id"`
	UserID         string     `json:"user_id"`
	IssuerDID      string     `json:"issuer_did"`
	IssuerName     *string    `json:"issuer_name,omitempty"`
	CredentialType string     `json:"credential_type"`
	Claims         string     `json:"claims"` // raw JSON
	Proof          *string    `json:"proof,omitempty"`
	Status         string     `json:"status"`
	IssuedAt       time.Time  `json:"issued_at"`
	ExpiresAt      *time.Time `json:"expires_at,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
}
