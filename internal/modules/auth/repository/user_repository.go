package repository

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/issuer-credential-app/backend/internal/modules/auth/model"
)

// UserRepository defines the interface for user data access.
type UserRepository interface {
	FindByEmail(ctx context.Context, email string) (*model.User, error)
	FindByPhone(ctx context.Context, phone string) (*model.User, error)
	FindByID(ctx context.Context, id string) (*model.User, error)
	FindByDID(ctx context.Context, did string) (*model.User, error)
	FindByEmailVerificationToken(ctx context.Context, token string) (*model.User, error)
	FindByEmailAndRole(ctx context.Context, email, role string) (*model.User, error)
	Upsert(ctx context.Context, email, phone *string) (*model.User, error)
	Register(ctx context.Context, email, pinHash, did, didDocument, encryptedBackup, verificationToken string) (*model.User, error)
	RegisterUser(ctx context.Context, phone, fullName, nik string) (*model.User, error)
	RegisterFull(ctx context.Context, phone, fullName, nik, pinHash, didDocument, encryptedBackup, storageProvider string) (*model.User, error)
	RegisterOrg(ctx context.Context, email, passwordHash, orgName, orgType, role string) (*model.User, error)
	MarkEmailVerified(ctx context.Context, userID string) error
	UpdateRegistration(ctx context.Context, userID, pinHash, didDocument, encryptedBackup, storageProvider string) error
	UpdateIdentityScore(ctx context.Context, userID string, score int) error
}

type pgUserRepository struct {
	pool *pgxpool.Pool
}

// NewUserRepository creates a new PostgreSQL-backed UserRepository.
func NewUserRepository(pool *pgxpool.Pool) UserRepository {
	return &pgUserRepository{pool: pool}
}

// selectCols is the standard column list used in all SELECT queries.
const selectCols = `
	id, email, phone, full_name, is_active, created_at, updated_at,
	pin_hash, did, did_document::text, encrypted_backup, email_verified,
	email_verification_token, email_verification_expires_at,
	nik, identity_score, hara_token_balance::text, storage_provider,
	role, password_hash, org_name, org_did, org_type`

// FindByEmail retrieves a user by their email address.
func (r *pgUserRepository) FindByEmail(ctx context.Context, email string) (*model.User, error) {
	q := `SELECT` + selectCols + ` FROM users WHERE email = $1 LIMIT 1`
	return scanUser(r.pool.QueryRow(ctx, q, email))
}

// FindByPhone retrieves a user by their phone number.
func (r *pgUserRepository) FindByPhone(ctx context.Context, phone string) (*model.User, error) {
	q := `SELECT` + selectCols + ` FROM users WHERE phone = $1 LIMIT 1`
	return scanUser(r.pool.QueryRow(ctx, q, phone))
}

// FindByID retrieves a user by their UUID.
func (r *pgUserRepository) FindByID(ctx context.Context, id string) (*model.User, error) {
	q := `SELECT` + selectCols + ` FROM users WHERE id = $1 LIMIT 1`
	return scanUser(r.pool.QueryRow(ctx, q, id))
}

// FindByDID retrieves a user by their DID.
func (r *pgUserRepository) FindByDID(ctx context.Context, did string) (*model.User, error) {
	q := `SELECT` + selectCols + ` FROM users WHERE did = $1 LIMIT 1`
	return scanUser(r.pool.QueryRow(ctx, q, did))
}

// FindByEmailVerificationToken retrieves a user by their email verification token.
func (r *pgUserRepository) FindByEmailVerificationToken(ctx context.Context, token string) (*model.User, error) {
	q := `SELECT` + selectCols + ` FROM users WHERE email_verification_token = $1 LIMIT 1`
	return scanUser(r.pool.QueryRow(ctx, q, token))
}

// FindByEmailAndRole retrieves a user by email and role (used for org login).
func (r *pgUserRepository) FindByEmailAndRole(ctx context.Context, email, role string) (*model.User, error) {
	q := `SELECT` + selectCols + ` FROM users WHERE email = $1 AND role = $2 LIMIT 1`
	return scanUser(r.pool.QueryRow(ctx, q, email, role))
}

// Upsert inserts a new user or updates the updated_at timestamp on conflict.
// Used by the OTP login flow.
func (r *pgUserRepository) Upsert(ctx context.Context, email, phone *string) (*model.User, error) {
	q := `
		INSERT INTO users (email, phone)
		VALUES ($1, $2)
		ON CONFLICT (email) DO UPDATE SET updated_at = NOW()
		RETURNING` + selectCols
	return scanUser(r.pool.QueryRow(ctx, q, email, phone))
}

// Register creates a new user with DID, PIN hash, encrypted backup, and email verification token.
func (r *pgUserRepository) Register(
	ctx context.Context,
	email, pinHash, did, didDocument, encryptedBackup, verificationToken string,
) (*model.User, error) {
	q := `
		INSERT INTO users (
			email, pin_hash, did, did_document, encrypted_backup,
			email_verified, email_verification_token,
			email_verification_expires_at, role
		)
		VALUES (
			$1, $2, $3, $4::jsonb, $5,
			FALSE, $6,
			NOW() + INTERVAL '24 hours', 'user'
		)
		RETURNING` + selectCols
	return scanUser(r.pool.QueryRow(ctx, q, email, pinHash, did, didDocument, encryptedBackup, verificationToken))
}

// RegisterUser creates a new user with phone, full_name, nik, and a generated DID.
func (r *pgUserRepository) RegisterUser(ctx context.Context, phone, fullName, nik string) (*model.User, error) {
	did := fmt.Sprintf("did:haraledger:%s", uuid.New().String())
	q := `
		INSERT INTO users (phone, full_name, nik, did, email_verified, role)
		VALUES ($1, $2, $3, $4, FALSE, 'user')
		RETURNING` + selectCols
	return scanUser(r.pool.QueryRow(ctx, q, phone, fullName, nik, did))
}

// RegisterFull creates a new user with all registration data in one atomic INSERT.
// Generates a did:haraledger:<uuid> and sets email_verified=TRUE (phone-based, no email needed).
func (r *pgUserRepository) RegisterFull(
	ctx context.Context,
	phone, fullName, nik, pinHash, didDocument, encryptedBackup, storageProvider string,
) (*model.User, error) {
	did := fmt.Sprintf("did:haraledger:%s", uuid.New().String())
	q := `
		INSERT INTO users (
			phone, full_name, nik, did,
			pin_hash, did_document, encrypted_backup,
			storage_provider, email_verified, role
		)
		VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7, $8, TRUE, 'user')
		RETURNING` + selectCols
	return scanUser(r.pool.QueryRow(ctx, q,
		phone, fullName, nik, did,
		pinHash, didDocument, encryptedBackup,
		storageProvider,
	))
}

// RegisterOrg creates a new org user (issuer or verifier) with email/password auth.
// Generates a did:haraledger:org-<uuid> and sets email_verified=TRUE.
func (r *pgUserRepository) RegisterOrg(
	ctx context.Context,
	email, passwordHash, orgName, orgType, role string,
) (*model.User, error) {
	orgDID := fmt.Sprintf("did:haraledger:org-%s", uuid.New().String())
	q := `
		INSERT INTO users (
			email, password_hash, org_name, org_type, org_did,
			role, email_verified
		)
		VALUES ($1, $2, $3, $4, $5, $6, TRUE)
		RETURNING` + selectCols
	return scanUser(r.pool.QueryRow(ctx, q,
		email, passwordHash, orgName, orgType, orgDID, role,
	))
}

// MarkEmailVerified sets email_verified = TRUE and clears the verification token.
func (r *pgUserRepository) MarkEmailVerified(ctx context.Context, userID string) error {
	const q = `
		UPDATE users
		SET email_verified = TRUE,
		    email_verification_token = NULL,
		    email_verification_expires_at = NULL,
		    updated_at = NOW()
		WHERE id = $1`
	_, err := r.pool.Exec(ctx, q, userID)
	return err
}

// UpdateRegistration updates pin_hash, did_document, encrypted_backup, storage_provider, and marks email_verified.
func (r *pgUserRepository) UpdateRegistration(ctx context.Context, userID, pinHash, didDocument, encryptedBackup, storageProvider string) error {
	const q = `
		UPDATE users
		SET pin_hash = $2,
		    did_document = $3::jsonb,
		    encrypted_backup = $4,
		    storage_provider = $5,
		    email_verified = TRUE,
		    updated_at = NOW()
		WHERE id = $1`
	_, err := r.pool.Exec(ctx, q, userID, pinHash, didDocument, encryptedBackup, storageProvider)
	return err
}

// UpdateIdentityScore updates the identity_score for a user.
func (r *pgUserRepository) UpdateIdentityScore(ctx context.Context, userID string, score int) error {
	const q = `UPDATE users SET identity_score = $2, updated_at = NOW() WHERE id = $1`
	_, err := r.pool.Exec(ctx, q, userID, score)
	return err
}

// scanUser reads a single user row into a model.User struct.
func scanUser(row pgx.Row) (*model.User, error) {
	u := &model.User{}
	err := row.Scan(
		&u.ID,
		&u.Email,
		&u.Phone,
		&u.FullName,
		&u.IsActive,
		&u.CreatedAt,
		&u.UpdatedAt,
		&u.PINHash,
		&u.DID,
		&u.DIDDocument,
		&u.EncryptedBackup,
		&u.EmailVerified,
		&u.EmailVerificationToken,
		&u.EmailVerificationExpiresAt,
		&u.NIK,
		&u.IdentityScore,
		&u.HaraTokenBalance,
		&u.StorageProvider,
		&u.Role,
		&u.PasswordHash,
		&u.OrgName,
		&u.OrgDID,
		&u.OrgType,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	return u, nil
}
