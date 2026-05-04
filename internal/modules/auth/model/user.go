package model

import (
	"time"
)

// User represents a registered user in the system.
type User struct {
	ID        string    `db:"id"`
	Email     *string   `db:"email"`
	Phone     *string   `db:"phone"`
	FullName  *string   `db:"full_name"`
	IsActive  bool      `db:"is_active"`
	CreatedAt time.Time `db:"created_at"`
	UpdatedAt time.Time `db:"updated_at"`

	// Registration fields
	PINHash                    *string    `db:"pin_hash"`
	DID                        *string    `db:"did"`
	DIDDocument                *string    `db:"did_document"`     // raw JSON string
	EncryptedBackup            *string    `db:"encrypted_backup"` // identity backup encrypted by private key
	EmailVerified              bool       `db:"email_verified"`
	EmailVerificationToken     *string    `db:"email_verification_token"`
	EmailVerificationExpiresAt *time.Time `db:"email_verification_expires_at"`

	// Profile fields (migration 000006)
	NIK              *string `db:"nik"`
	IdentityScore    int     `db:"identity_score"`
	HaraTokenBalance string  `db:"hara_token_balance"`
	StorageProvider  string  `db:"storage_provider"`

	// Role and org fields (migration 000011)
	Role         string  `db:"role"`
	PasswordHash *string `db:"password_hash"`
	OrgName      *string `db:"org_name"`
	OrgDID       *string `db:"org_did"`
	OrgType      *string `db:"org_type"`
}

// OTPCode represents a one-time password record.
type OTPCode struct {
	ID         string    `db:"id"`
	Identifier string    `db:"identifier"`
	Channel    string    `db:"channel"`
	Purpose    string    `db:"purpose"`
	Code       string    `db:"code"`
	IsUsed     bool      `db:"is_used"`
	Attempts   int       `db:"attempts"`
	ExpiresAt  time.Time `db:"expires_at"`
	CreatedAt  time.Time `db:"created_at"`
}
