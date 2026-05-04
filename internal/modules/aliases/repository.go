package aliases

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Repository defines the data access interface for the aliases module.
type Repository interface {
	List(ctx context.Context, userID string) ([]*Alias, error)
	GetByID(ctx context.Context, id, userID string) (*Alias, error)
	Create(ctx context.Context, userID, contextLabel string) (*Alias, error)
	Update(ctx context.Context, id, userID string, disclosedVCIDs []string, isActive *bool) (*Alias, error)
	Delete(ctx context.Context, id, userID string) error
}

type pgRepository struct {
	pool *pgxpool.Pool
}

// NewRepository creates a new PostgreSQL-backed aliases Repository.
func NewRepository(pool *pgxpool.Pool) Repository {
	return &pgRepository{pool: pool}
}

const selectCols = `id, user_id, alias_did, context_label, disclosed_vc_ids, is_active, created_at`

// List returns all aliases for the given user.
func (r *pgRepository) List(ctx context.Context, userID string) ([]*Alias, error) {
	q := `SELECT ` + selectCols + ` FROM aliases WHERE user_id = $1 ORDER BY created_at DESC`
	rows, err := r.pool.Query(ctx, q, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var aliases []*Alias
	for rows.Next() {
		a, err := scanAlias(rows)
		if err != nil {
			return nil, err
		}
		aliases = append(aliases, a)
	}
	return aliases, rows.Err()
}

// GetByID returns a single alias by ID, scoped to the given user.
func (r *pgRepository) GetByID(ctx context.Context, id, userID string) (*Alias, error) {
	q := `SELECT ` + selectCols + ` FROM aliases WHERE id = $1 AND user_id = $2 LIMIT 1`
	a, err := scanAlias(r.pool.QueryRow(ctx, q, id, userID))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	return a, nil
}

// Create inserts a new alias with a generated DID.
func (r *pgRepository) Create(ctx context.Context, userID, contextLabel string) (*Alias, error) {
	aliasDID := fmt.Sprintf("did:haraledger:alias-%s", uuid.New().String())
	q := `
		INSERT INTO aliases (user_id, alias_did, context_label)
		VALUES ($1, $2, $3)
		RETURNING ` + selectCols
	return scanAlias(r.pool.QueryRow(ctx, q, userID, aliasDID, contextLabel))
}

// Update modifies the disclosed_vc_ids and/or is_active fields of an alias.
func (r *pgRepository) Update(ctx context.Context, id, userID string, disclosedVCIDs []string, isActive *bool) (*Alias, error) {
	// pgx can encode []string as a PostgreSQL text[] but we need uuid[].
	// We pass the slice as-is; PostgreSQL will cast text[] → uuid[] implicitly.
	q := `
		UPDATE aliases
		SET
			disclosed_vc_ids = CASE WHEN $3::text[] IS NOT NULL THEN $3::uuid[] ELSE disclosed_vc_ids END,
			is_active        = COALESCE($4, is_active)
		WHERE id = $1 AND user_id = $2
		RETURNING ` + selectCols

	return scanAlias(r.pool.QueryRow(ctx, q, id, userID, disclosedVCIDs, isActive))
}

// Delete removes an alias.
func (r *pgRepository) Delete(ctx context.Context, id, userID string) error {
	const q = `DELETE FROM aliases WHERE id = $1 AND user_id = $2`
	tag, err := r.pool.Exec(ctx, q, id, userID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return errors.New("alias not found")
	}
	return nil
}

// aliasScanner is satisfied by both pgx.Row and pgx.Rows.
type aliasScanner interface {
	Scan(dest ...any) error
}

func scanAlias(row aliasScanner) (*Alias, error) {
	a := &Alias{}
	var vcIDs []string
	err := row.Scan(
		&a.ID,
		&a.UserID,
		&a.AliasDID,
		&a.ContextLabel,
		&vcIDs,
		&a.IsActive,
		&a.CreatedAt,
	)
	if err != nil {
		return nil, err
	}
	if vcIDs == nil {
		vcIDs = []string{}
	}
	a.DisclosedVCIDs = vcIDs
	return a, nil
}
