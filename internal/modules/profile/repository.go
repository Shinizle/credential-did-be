package profile

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Repository defines the data access interface for the profile module.
type Repository interface {
	GetProfile(ctx context.Context, userID string) (*Profile, error)
	UpdateProfile(ctx context.Context, userID string, fullName, phone, storageProvider *string) (*Profile, error)
	UpdatePIN(ctx context.Context, userID, oldPINHash, newPINHash string) error
	GetScoreBreakdown(ctx context.Context, userID string) (*ScoreBreakdown, error)
}

type pgRepository struct {
	pool *pgxpool.Pool
}

// NewRepository creates a new PostgreSQL-backed profile Repository.
func NewRepository(pool *pgxpool.Pool) Repository {
	return &pgRepository{pool: pool}
}

const profileCols = `
	id, email, phone, full_name, nik, did, email_verified,
	identity_score, hara_token_balance::text, storage_provider, created_at`

// GetProfile retrieves the profile for the given user ID.
func (r *pgRepository) GetProfile(ctx context.Context, userID string) (*Profile, error) {
	q := `SELECT` + profileCols + ` FROM users WHERE id = $1 LIMIT 1`
	return scanProfile(r.pool.QueryRow(ctx, q, userID))
}

// UpdateProfile updates mutable profile fields and returns the updated profile.
func (r *pgRepository) UpdateProfile(ctx context.Context, userID string, fullName, phone, storageProvider *string) (*Profile, error) {
	q := `
		UPDATE users
		SET
			full_name        = COALESCE($2, full_name),
			phone            = COALESCE($3, phone),
			storage_provider = COALESCE($4, storage_provider),
			updated_at       = NOW()
		WHERE id = $1
		RETURNING` + profileCols
	return scanProfile(r.pool.QueryRow(ctx, q, userID, fullName, phone, storageProvider))
}

// UpdatePIN verifies the old PIN hash and replaces it with the new one.
func (r *pgRepository) UpdatePIN(ctx context.Context, userID, oldPINHash, newPINHash string) error {
	const q = `
		UPDATE users
		SET pin_hash = $3, updated_at = NOW()
		WHERE id = $1 AND pin_hash = $2`
	tag, err := r.pool.Exec(ctx, q, userID, oldPINHash, newPINHash)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return errors.New("old PIN does not match")
	}
	return nil
}

// GetScoreBreakdown computes the identity score breakdown from DB counts.
//
// Score formula:
//   - VC points:           MIN(vcCount * 4, 40)
//   - Verification points: 0 / 10 / 20 / 30 depending on phone+email verified
//   - Guardian points:     MIN(activeGuardianCount * 5, 20)
//   - Storage points:      10 if storage_provider != 'device', else 0
//   - Total = sum, capped at 100
func (r *pgRepository) GetScoreBreakdown(ctx context.Context, userID string) (*ScoreBreakdown, error) {
	const q = `
		SELECT
			u.email,
			u.phone,
			u.email_verified,
			u.storage_provider,
			COUNT(DISTINCT vc.id)                                                    AS vc_count,
			COUNT(DISTINCT g.id) FILTER (WHERE g.status = 'active')                 AS guardian_count
		FROM users u
		LEFT JOIN verifiable_credentials vc ON vc.user_id = u.id AND vc.status = 'active'
		LEFT JOIN guardians g ON g.user_id = u.id
		WHERE u.id = $1
		GROUP BY u.email, u.phone, u.email_verified, u.storage_provider`

	var (
		email           *string
		phone           *string
		emailVerified   bool
		storageProvider string
		vcCount         int
		guardianCount   int
	)

	err := r.pool.QueryRow(ctx, q, userID).Scan(
		&email, &phone, &emailVerified, &storageProvider, &vcCount, &guardianCount,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, errors.New("user not found")
		}
		return nil, err
	}

	// VC points
	vcPoints := vcCount * 4
	if vcPoints > 40 {
		vcPoints = 40
	}

	// Verification points
	verificationLevel := 0
	verificationPoints := 0
	hasPhone := phone != nil && *phone != ""
	hasEmail := email != nil && *email != ""
	if hasPhone && hasEmail && emailVerified {
		verificationLevel = 3
		verificationPoints = 30
	} else if hasEmail && emailVerified {
		verificationLevel = 2
		verificationPoints = 20
	} else if hasPhone {
		verificationLevel = 1
		verificationPoints = 10
	}

	// Guardian points
	guardianPoints := guardianCount * 5
	if guardianPoints > 20 {
		guardianPoints = 20
	}

	// Storage points
	storagePoints := 0
	if storageProvider != "device" {
		storagePoints = 10
	}

	total := vcPoints + verificationPoints + guardianPoints + storagePoints
	if total > 100 {
		total = 100
	}

	return &ScoreBreakdown{
		Score:              total,
		VCCount:            vcCount,
		VCPoints:           vcPoints,
		VerificationLevel:  verificationLevel,
		VerificationPoints: verificationPoints,
		GuardianCount:      guardianCount,
		GuardianPoints:     guardianPoints,
		StoragePoints:      storagePoints,
	}, nil
}

func scanProfile(row pgx.Row) (*Profile, error) {
	p := &Profile{}
	err := row.Scan(
		&p.ID,
		&p.Email,
		&p.Phone,
		&p.FullName,
		&p.NIK,
		&p.DID,
		&p.EmailVerified,
		&p.IdentityScore,
		&p.HaraTokenBalance,
		&p.StorageProvider,
		&p.CreatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	return p, nil
}
