package profile

import "time"

type Profile struct {
	ID               string    `json:"id"`
	Email            *string   `json:"email,omitempty"`
	Phone            *string   `json:"phone,omitempty"`
	FullName         *string   `json:"full_name,omitempty"`
	NIK              *string   `json:"nik,omitempty"`
	DID              *string   `json:"did,omitempty"`
	EmailVerified    bool      `json:"email_verified"`
	IdentityScore    int       `json:"identity_score"`
	HaraTokenBalance string    `json:"hara_token_balance"`
	StorageProvider  string    `json:"storage_provider"`
	CreatedAt        time.Time `json:"created_at"`
}

type ScoreBreakdown struct {
	Score              int `json:"score"`
	VCCount            int `json:"vc_count"`
	VCPoints           int `json:"vc_points"`
	VerificationLevel  int `json:"verification_level"`
	VerificationPoints int `json:"verification_points"`
	GuardianCount      int `json:"guardian_count"`
	GuardianPoints     int `json:"guardian_points"`
	StoragePoints      int `json:"storage_points"`
}
