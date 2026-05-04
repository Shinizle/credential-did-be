package guardians

import "time"

type Guardian struct {
	ID                 string    `json:"id"`
	UserID             string    `json:"user_id"`
	GuardianIdentifier string    `json:"guardian_identifier"`
	GuardianName       *string   `json:"guardian_name,omitempty"`
	Status             string    `json:"status"`
	AddedAt            time.Time `json:"added_at"`
}
