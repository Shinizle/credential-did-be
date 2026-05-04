package credentials

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Repository defines the data access interface for the credentials module.
type Repository interface {
	List(ctx context.Context, userID string) ([]*VC, error)
	GetByID(ctx context.Context, id, userID string) (*VC, error)
	Create(ctx context.Context, vc *VC) (*VC, error)
	Revoke(ctx context.Context, id, userID string) error
}

type pgRepository struct {
	pool *pgxpool.Pool
}

// NewRepository creates a new PostgreSQL-backed credentials Repository.
func NewRepository(pool *pgxpool.Pool) Repository {
	return &pgRepository{pool: pool}
}

const selectCols = `
	id, user_id, issuer_did, issuer_name, credential_type,
	claims::text, proof::text, status, issued_at, expires_at, created_at`

// List returns all VCs for the given user.
func (r *pgRepository) List(ctx context.Context, userID string) ([]*VC, error) {
	q := `SELECT` + selectCols + ` FROM verifiable_credentials WHERE user_id = $1 ORDER BY created_at DESC`
	rows, err := r.pool.Query(ctx, q, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var vcs []*VC
	for rows.Next() {
		vc, err := scanVC(rows)
		if err != nil {
			return nil, err
		}
		vcs = append(vcs, vc)
	}
	return vcs, rows.Err()
}

// GetByID returns a single VC by ID, scoped to the given user.
func (r *pgRepository) GetByID(ctx context.Context, id, userID string) (*VC, error) {
	q := `SELECT` + selectCols + ` FROM verifiable_credentials WHERE id = $1 AND user_id = $2 LIMIT 1`
	vc, err := scanVC(r.pool.QueryRow(ctx, q, id, userID))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	return vc, nil
}

// Create inserts a new VC record.
func (r *pgRepository) Create(ctx context.Context, vc *VC) (*VC, error) {
	q := `
		INSERT INTO verifiable_credentials
			(user_id, issuer_did, issuer_name, credential_type, claims, proof, status, issued_at, expires_at)
		VALUES ($1, $2, $3, $4, $5::jsonb, $6::jsonb, $7, $8, $9)
		RETURNING` + selectCols
	return scanVC(r.pool.QueryRow(ctx, q,
		vc.UserID,
		vc.IssuerDID,
		vc.IssuerName,
		vc.CredentialType,
		vc.Claims,
		vc.Proof,
		vc.Status,
		vc.IssuedAt,
		vc.ExpiresAt,
	))
}

// Revoke sets the status of a VC to 'revoked'.
func (r *pgRepository) Revoke(ctx context.Context, id, userID string) error {
	const q = `
		UPDATE verifiable_credentials
		SET status = 'revoked'
		WHERE id = $1 AND user_id = $2`
	tag, err := r.pool.Exec(ctx, q, id, userID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return errors.New("credential not found")
	}
	return nil
}

// vcScanner is satisfied by both pgx.Row and pgx.Rows.
type vcScanner interface {
	Scan(dest ...any) error
}

func scanVC(row vcScanner) (*VC, error) {
	vc := &VC{}
	err := row.Scan(
		&vc.ID,
		&vc.UserID,
		&vc.IssuerDID,
		&vc.IssuerName,
		&vc.CredentialType,
		&vc.Claims,
		&vc.Proof,
		&vc.Status,
		&vc.IssuedAt,
		&vc.ExpiresAt,
		&vc.CreatedAt,
	)
	if err != nil {
		return nil, err
	}
	return vc, nil
}
