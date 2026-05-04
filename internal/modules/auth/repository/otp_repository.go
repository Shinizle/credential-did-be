package repository

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/issuer-credential-app/backend/internal/modules/auth/model"
)

// OTPRepository defines the interface for OTP data access.
type OTPRepository interface {
	Create(ctx context.Context, identifier, channel, purpose, code string, expiresAt time.Time) (*model.OTPCode, error)
	FindLatestValid(ctx context.Context, identifier, purpose string) (*model.OTPCode, error)
	MarkUsed(ctx context.Context, id string) error
	IncrementAttempts(ctx context.Context, id string) error
	InvalidatePrevious(ctx context.Context, identifier, purpose string) error
}

type pgOTPRepository struct {
	pool *pgxpool.Pool
}

// NewOTPRepository creates a new PostgreSQL-backed OTPRepository.
func NewOTPRepository(pool *pgxpool.Pool) OTPRepository {
	return &pgOTPRepository{pool: pool}
}

// Create inserts a new OTP record and returns it.
func (r *pgOTPRepository) Create(ctx context.Context, identifier, channel, purpose, code string, expiresAt time.Time) (*model.OTPCode, error) {
	const q = `
		INSERT INTO otp_codes (identifier, channel, purpose, code, expires_at)
		VALUES ($1, $2::otp_channel, $3::otp_purpose, $4, $5)
		RETURNING id, identifier, channel, purpose, code, is_used, attempts, expires_at, created_at`

	row := r.pool.QueryRow(ctx, q, identifier, channel, purpose, code, expiresAt)
	return scanOTP(row)
}

// FindLatestValid retrieves the most recent unused, non-expired OTP for the given identifier and purpose.
func (r *pgOTPRepository) FindLatestValid(ctx context.Context, identifier, purpose string) (*model.OTPCode, error) {
	const q = `
		SELECT id, identifier, channel, purpose, code, is_used, attempts, expires_at, created_at
		FROM otp_codes
		WHERE identifier = $1
		  AND purpose = $2::otp_purpose
		  AND is_used = FALSE
		  AND expires_at > NOW()
		ORDER BY created_at DESC
		LIMIT 1`

	row := r.pool.QueryRow(ctx, q, identifier, purpose)
	return scanOTP(row)
}

// MarkUsed sets is_used = TRUE for the given OTP id.
func (r *pgOTPRepository) MarkUsed(ctx context.Context, id string) error {
	const q = `UPDATE otp_codes SET is_used = TRUE WHERE id = $1`
	_, err := r.pool.Exec(ctx, q, id)
	return err
}

// IncrementAttempts increments the attempts counter for the given OTP id.
func (r *pgOTPRepository) IncrementAttempts(ctx context.Context, id string) error {
	const q = `UPDATE otp_codes SET attempts = attempts + 1 WHERE id = $1`
	_, err := r.pool.Exec(ctx, q, id)
	return err
}

// InvalidatePrevious marks all previous unused OTPs for the same identifier+purpose as used.
func (r *pgOTPRepository) InvalidatePrevious(ctx context.Context, identifier, purpose string) error {
	const q = `
		UPDATE otp_codes
		SET is_used = TRUE
		WHERE identifier = $1
		  AND purpose = $2::otp_purpose
		  AND is_used = FALSE`
	_, err := r.pool.Exec(ctx, q, identifier, purpose)
	return err
}

// scanOTP reads a single OTP row into a model.OTPCode struct.
func scanOTP(row pgx.Row) (*model.OTPCode, error) {
	o := &model.OTPCode{}
	err := row.Scan(
		&o.ID,
		&o.Identifier,
		&o.Channel,
		&o.Purpose,
		&o.Code,
		&o.IsUsed,
		&o.Attempts,
		&o.ExpiresAt,
		&o.CreatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	return o, nil
}
