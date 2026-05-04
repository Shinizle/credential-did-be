package aliases

import "time"

type Alias struct {
	ID             string    `json:"id"`
	UserID         string    `json:"user_id"`
	AliasDID       string    `json:"alias_did"`
	ContextLabel   string    `json:"context_label"`
	DisclosedVCIDs []string  `json:"disclosed_vc_ids"`
	IsActive       bool      `json:"is_active"`
	CreatedAt      time.Time `json:"created_at"`
}
