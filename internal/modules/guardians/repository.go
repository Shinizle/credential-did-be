package guardians

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Repository defines the data access interface for the guardians module.
type Repository interface {
	List(ctx context.Context, userID string) ([]*Guardian, error)
	Create(ctx context.Context, userID, identifier string, name *string) (*Guardian, error)
	Delete(ctx context.Context, id, userID string) error
	CountActive(ctx context.Context, userID string) (int, error)
}

type pgRepository struct {
	pool *pgxpool.Pool
}

// NewRepository creates a new PostgreSQL-backed guardians Repository.
func NewRepository(pool *pgxpool.Pool) Repository {
	return &pgRepository{pool: pool}
}

const selectCols = `id, user_id, guardian_identifier, guardian_name, status, added_at`

// List returns all guardians for the given user.
func (r *pgRepository) List(ctx context.Context, userID string) ([]*Guardian, error) {
	q := `SELECT ` + selectCols + ` FROM guardians WHERE user_id = $1 ORDER BY added_at DESC`
	rows, err := r.pool.Query(ctx, q, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var guardians []*Guardian
	for rows.Next() {
		g, err := scanGuardian(rows)
		if err != nil {
			return nil, err
		}
		guardians = append(guardians, g)
	}
	return guardians, rows.Err()
}

// Create inserts a new guardian record.
func (r *pgRepository) Create(ctx context.Context, userID, identifier string, name *string) (*Guardian, error) {
	q := `
		INSERT INTO guardians (user_id, guardian_identifier, guardian_name)
		VALUES ($1, $2, $3)
		RETURNING ` + selectCols
	return scanGuardian(r.pool.QueryRow(ctx, q, userID, identifier, name))
}

// Delete removes a guardian record.
func (r *pgRepository) Delete(ctx context.Context, id, userID string) error {
	const q = `DELETE FROM guardians WHERE id = $1 AND user_id = $2`
	tag, err := r.pool.Exec(ctx, q, id, userID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return errors.New("guardian not found")
	}
	return nil
}

// CountActive returns the number of active guardians for the given user.
func (r *pgRepository) CountActive(ctx context.Context, userID string) (int, error) {
	const q = `SELECT COUNT(*) FROM guardians WHERE user_id = $1 AND status = 'active'`
	var count int
	err := r.pool.QueryRow(ctx, q, userID).Scan(&count)
	return count, err
}

// guardianScanner is satisfied by both pgx.Row and pgx.Rows.
type guardianScanner interface {
	Scan(dest ...any) error
}

func scanGuardian(row guardianScanner) (*Guardian, error) {
	g := &Guardian{}
	err := row.Scan(
		&g.ID,
		&g.UserID,
		&g.GuardianIdentifier,
		&g.GuardianName,
		&g.Status,
		&g.AddedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	return g, nil
}
