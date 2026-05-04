package notifications

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Repository defines the data access interface for the notifications module.
type Repository interface {
	List(ctx context.Context, userID string) ([]*Notification, error)
	MarkRead(ctx context.Context, id, userID string) error
	MarkAllRead(ctx context.Context, userID string) error
	Create(ctx context.Context, userID, notifType, title string, description *string) (*Notification, error)
}

type pgRepository struct {
	pool *pgxpool.Pool
}

// NewRepository creates a new PostgreSQL-backed notifications Repository.
func NewRepository(pool *pgxpool.Pool) Repository {
	return &pgRepository{pool: pool}
}

const selectCols = `id, user_id, type, title, description, is_read, created_at`

// List returns all notifications for the given user, newest first.
func (r *pgRepository) List(ctx context.Context, userID string) ([]*Notification, error) {
	q := `SELECT ` + selectCols + ` FROM notifications WHERE user_id = $1 ORDER BY created_at DESC`
	rows, err := r.pool.Query(ctx, q, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var notifs []*Notification
	for rows.Next() {
		n, err := scanNotification(rows)
		if err != nil {
			return nil, err
		}
		notifs = append(notifs, n)
	}
	return notifs, rows.Err()
}

// MarkRead marks a single notification as read.
func (r *pgRepository) MarkRead(ctx context.Context, id, userID string) error {
	const q = `UPDATE notifications SET is_read = TRUE WHERE id = $1 AND user_id = $2`
	tag, err := r.pool.Exec(ctx, q, id, userID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return errors.New("notification not found")
	}
	return nil
}

// MarkAllRead marks all notifications for a user as read.
func (r *pgRepository) MarkAllRead(ctx context.Context, userID string) error {
	const q = `UPDATE notifications SET is_read = TRUE WHERE user_id = $1 AND is_read = FALSE`
	_, err := r.pool.Exec(ctx, q, userID)
	return err
}

// Create inserts a new notification record.
func (r *pgRepository) Create(ctx context.Context, userID, notifType, title string, description *string) (*Notification, error) {
	q := `
		INSERT INTO notifications (user_id, type, title, description)
		VALUES ($1, $2, $3, $4)
		RETURNING ` + selectCols
	return scanNotification(r.pool.QueryRow(ctx, q, userID, notifType, title, description))
}

// notifScanner is satisfied by both pgx.Row and pgx.Rows.
type notifScanner interface {
	Scan(dest ...any) error
}

func scanNotification(row notifScanner) (*Notification, error) {
	n := &Notification{}
	err := row.Scan(
		&n.ID,
		&n.UserID,
		&n.Type,
		&n.Title,
		&n.Description,
		&n.IsRead,
		&n.CreatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	return n, nil
}
