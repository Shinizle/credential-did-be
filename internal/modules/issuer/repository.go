package issuer

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Repository defines the data access interface for the issuer module.
type Repository interface {
	// Dashboard
	GetDashboardStats(ctx context.Context, issuerID string) (*DashboardStats, error)

	// Schemas
	ListSchemas(ctx context.Context, issuerID string) ([]*Schema, error)
	GetSchemaByID(ctx context.Context, id, issuerID string) (*Schema, error)
	CreateSchema(ctx context.Context, s *Schema) (*Schema, error)
	UpdateSchema(ctx context.Context, s *Schema) (*Schema, error)
	DeleteSchema(ctx context.Context, id, issuerID string) error

	// Issued credentials
	ListCredentials(ctx context.Context, issuerID, status string) ([]*IssuedCredential, error)
	GetCredentialByID(ctx context.Context, id, issuerID string) (*IssuedCredential, error)
	CreateCredential(ctx context.Context, c *IssuedCredential) (*IssuedCredential, error)
	RevokeCredential(ctx context.Context, id, issuerID, reason string) error
	// SyncToUserWallet copies an issued credential into verifiable_credentials for the subject user.
	// It resolves subject_did → user_id. If the user doesn't exist, it's a no-op.
	SyncToUserWallet(ctx context.Context, c *IssuedCredential, issuerOrgDID string) error
	// GetIssuerOrgDID returns the org_did for the given issuer user_id.
	GetIssuerOrgDID(ctx context.Context, issuerID string) (string, error)

	// Batch jobs
	ListBatchJobs(ctx context.Context, issuerID string) ([]*BatchJob, error)
	CreateBatchJob(ctx context.Context, j *BatchJob) (*BatchJob, error)
	UpdateBatchJobStatus(ctx context.Context, id, issuerID, status string, successCount, failCount int) error

	// Pending requests
	ListRequests(ctx context.Context, issuerID, status string) ([]*PendingRequest, error)
	GetRequestByID(ctx context.Context, id, issuerID string) (*PendingRequest, error)
	CreateRequest(ctx context.Context, req *PendingRequest) (*PendingRequest, error)
	UpdateRequestStatus(ctx context.Context, id, issuerID, status string) error

	// Audit log
	ListAuditLogs(ctx context.Context, issuerID string, limit int) ([]*AuditLog, error)
	CreateAuditLog(ctx context.Context, log *AuditLog) error

	// Public
	ListPublicIssuers(ctx context.Context) ([]*PublicIssuer, error)
}

type pgRepository struct {
	pool *pgxpool.Pool
}

// NewRepository creates a new PostgreSQL-backed issuer Repository.
func NewRepository(pool *pgxpool.Pool) Repository {
	return &pgRepository{pool: pool}
}

// ── Dashboard ────────────────────────────────────────────────────────────────

func (r *pgRepository) GetDashboardStats(ctx context.Context, issuerID string) (*DashboardStats, error) {
	const q = `
		SELECT
			COUNT(*) FILTER (WHERE status != 'revoked') AS total_issued,
			COUNT(DISTINCT subject_did) FILTER (WHERE status = 'active') AS active_members,
			0 AS pending_count,
			COUNT(*) FILTER (WHERE status = 'revoked') AS revoked_count
		FROM issued_credentials
		WHERE issuer_id = $1`

	stats := &DashboardStats{}
	err := r.pool.QueryRow(ctx, q, issuerID).Scan(
		&stats.TotalIssued,
		&stats.ActiveMembers,
		&stats.PendingCount,
		&stats.RevokedCount,
	)
	if err != nil {
		return nil, err
	}

	// Get pending count separately
	const pq = `SELECT COUNT(*) FROM pending_requests WHERE issuer_id = $1 AND status = 'pending'`
	if err := r.pool.QueryRow(ctx, pq, issuerID).Scan(&stats.PendingCount); err != nil {
		return nil, err
	}

	return stats, nil
}

// ── Schemas ──────────────────────────────────────────────────────────────────

const schemaCols = `id, issuer_id, name, schema_id, description, fields::text, is_active, created_at, updated_at`

func (r *pgRepository) ListSchemas(ctx context.Context, issuerID string) ([]*Schema, error) {
	q := `SELECT ` + schemaCols + ` FROM credential_schemas WHERE issuer_id = $1 ORDER BY created_at DESC`
	rows, err := r.pool.Query(ctx, q, issuerID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var schemas []*Schema
	for rows.Next() {
		s, err := scanSchema(rows)
		if err != nil {
			return nil, err
		}
		schemas = append(schemas, s)
	}
	return schemas, rows.Err()
}

func (r *pgRepository) GetSchemaByID(ctx context.Context, id, issuerID string) (*Schema, error) {
	q := `SELECT ` + schemaCols + ` FROM credential_schemas WHERE id = $1 AND issuer_id = $2 LIMIT 1`
	s, err := scanSchema(r.pool.QueryRow(ctx, q, id, issuerID))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	return s, nil
}

func (r *pgRepository) CreateSchema(ctx context.Context, s *Schema) (*Schema, error) {
	q := `
		INSERT INTO credential_schemas (issuer_id, name, schema_id, description, fields, is_active)
		VALUES ($1, $2, $3, $4, $5::jsonb, $6)
		RETURNING ` + schemaCols
	return scanSchema(r.pool.QueryRow(ctx, q,
		s.IssuerID, s.Name, s.SchemaID, s.Description, s.Fields, s.IsActive,
	))
}

func (r *pgRepository) UpdateSchema(ctx context.Context, s *Schema) (*Schema, error) {
	q := `
		UPDATE credential_schemas
		SET name = $3, description = $4, fields = $5::jsonb, is_active = $6, updated_at = NOW()
		WHERE id = $1 AND issuer_id = $2
		RETURNING ` + schemaCols
	updated, err := scanSchema(r.pool.QueryRow(ctx, q,
		s.ID, s.IssuerID, s.Name, s.Description, s.Fields, s.IsActive,
	))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	return updated, nil
}

func (r *pgRepository) DeleteSchema(ctx context.Context, id, issuerID string) error {
	const q = `DELETE FROM credential_schemas WHERE id = $1 AND issuer_id = $2`
	tag, err := r.pool.Exec(ctx, q, id, issuerID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return errors.New("schema not found")
	}
	return nil
}

// ── Issued Credentials ───────────────────────────────────────────────────────

const credCols = `
	id, issuer_id, subject_did, schema_id::text, credential_type,
	claims::text, proof::text, status, issued_at, expires_at,
	revoked_at, revoke_reason, tx_hash, created_at`

func (r *pgRepository) ListCredentials(ctx context.Context, issuerID, status string) ([]*IssuedCredential, error) {
	var (
		rows pgx.Rows
		err  error
	)
	if status != "" {
		q := `SELECT ` + credCols + ` FROM issued_credentials WHERE issuer_id = $1 AND status = $2 ORDER BY created_at DESC`
		rows, err = r.pool.Query(ctx, q, issuerID, status)
	} else {
		q := `SELECT ` + credCols + ` FROM issued_credentials WHERE issuer_id = $1 ORDER BY created_at DESC`
		rows, err = r.pool.Query(ctx, q, issuerID)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var creds []*IssuedCredential
	for rows.Next() {
		c, err := scanCredential(rows)
		if err != nil {
			return nil, err
		}
		creds = append(creds, c)
	}
	return creds, rows.Err()
}

func (r *pgRepository) GetCredentialByID(ctx context.Context, id, issuerID string) (*IssuedCredential, error) {
	q := `SELECT ` + credCols + ` FROM issued_credentials WHERE id = $1 AND issuer_id = $2 LIMIT 1`
	c, err := scanCredential(r.pool.QueryRow(ctx, q, id, issuerID))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	return c, nil
}

func (r *pgRepository) CreateCredential(ctx context.Context, c *IssuedCredential) (*IssuedCredential, error) {
	q := `
		INSERT INTO issued_credentials
			(issuer_id, subject_did, schema_id, credential_type, claims, proof, status, issued_at, expires_at, tx_hash)
		VALUES ($1, $2, $3, $4, $5::jsonb, $6::jsonb, $7, $8, $9, $10)
		RETURNING ` + credCols
	return scanCredential(r.pool.QueryRow(ctx, q,
		c.IssuerID, c.SubjectDID, c.SchemaID, c.CredentialType,
		c.Claims, c.Proof, c.Status, c.IssuedAt, c.ExpiresAt, c.TxHash,
	))
}

func (r *pgRepository) RevokeCredential(ctx context.Context, id, issuerID, reason string) error {
	const q = `
		UPDATE issued_credentials
		SET status = 'revoked', revoked_at = NOW(), revoke_reason = $3
		WHERE id = $1 AND issuer_id = $2`
	tag, err := r.pool.Exec(ctx, q, id, issuerID, reason)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return errors.New("credential not found")
	}
	return nil
}

// SyncToUserWallet copies an issued credential into verifiable_credentials for the subject user.
// Resolves subject_did → user_id via the users table. No-op if user not found.
func (r *pgRepository) SyncToUserWallet(ctx context.Context, c *IssuedCredential, issuerOrgDID string) error {
	// Resolve subject DID to user_id
	var userID string
	err := r.pool.QueryRow(ctx,
		`SELECT id FROM users WHERE did = $1 LIMIT 1`, c.SubjectDID,
	).Scan(&userID)
	if err != nil {
		// User not found by DID — not a fatal error, just skip sync
		return nil
	}

	// Insert into verifiable_credentials — use INSERT ... WHERE NOT EXISTS to avoid duplicates
	const q = `
		INSERT INTO verifiable_credentials
			(user_id, issuer_did, issuer_name, credential_type, claims, status, issued_at, expires_at)
		SELECT $1, $2, $3, $4, $5::jsonb, $6, $7, $8
		WHERE NOT EXISTS (
			SELECT 1 FROM verifiable_credentials
			WHERE user_id = $1 AND credential_type = $4 AND issuer_did = $2
			  AND issued_at = $7
		)`
	_, err = r.pool.Exec(ctx, q,
		userID,
		issuerOrgDID,
		nil, // issuer_name
		c.CredentialType,
		c.Claims,
		c.Status,
		c.IssuedAt,
		c.ExpiresAt,
	)
	return err
}

// GetIssuerOrgDID returns the org_did for the given issuer user_id.
func (r *pgRepository) GetIssuerOrgDID(ctx context.Context, issuerID string) (string, error) {
	var orgDID string
	err := r.pool.QueryRow(ctx,
		`SELECT COALESCE(org_did, '') FROM users WHERE id = $1 LIMIT 1`, issuerID,
	).Scan(&orgDID)
	return orgDID, err
}

// ── Batch Jobs ───────────────────────────────────────────────────────────────

const batchCols = `id, issuer_id, schema_id::text, total_count, success_count, fail_count, status, error_log, created_at, completed_at`

func (r *pgRepository) ListBatchJobs(ctx context.Context, issuerID string) ([]*BatchJob, error) {
	q := `SELECT ` + batchCols + ` FROM batch_jobs WHERE issuer_id = $1 ORDER BY created_at DESC`
	rows, err := r.pool.Query(ctx, q, issuerID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var jobs []*BatchJob
	for rows.Next() {
		j, err := scanBatchJob(rows)
		if err != nil {
			return nil, err
		}
		jobs = append(jobs, j)
	}
	return jobs, rows.Err()
}

func (r *pgRepository) CreateBatchJob(ctx context.Context, j *BatchJob) (*BatchJob, error) {
	q := `
		INSERT INTO batch_jobs (issuer_id, schema_id, total_count, status)
		VALUES ($1, $2, $3, $4)
		RETURNING ` + batchCols
	return scanBatchJob(r.pool.QueryRow(ctx, q,
		j.IssuerID, j.SchemaID, j.TotalCount, j.Status,
	))
}

func (r *pgRepository) UpdateBatchJobStatus(ctx context.Context, id, issuerID, status string, successCount, failCount int) error {
	var completedAt *time.Time
	if status == "completed" || status == "failed" {
		now := time.Now()
		completedAt = &now
	}
	const q = `
		UPDATE batch_jobs
		SET status = $3, success_count = $4, fail_count = $5, completed_at = $6
		WHERE id = $1 AND issuer_id = $2`
	tag, err := r.pool.Exec(ctx, q, id, issuerID, status, successCount, failCount, completedAt)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return errors.New("batch job not found")
	}
	return nil
}

// ── Pending Requests ─────────────────────────────────────────────────────────

const requestCols = `id, issuer_id, subject_did, subject_name, credential_type, status, notes, created_at, reviewed_at`

func (r *pgRepository) ListRequests(ctx context.Context, issuerID, status string) ([]*PendingRequest, error) {
	var (
		rows pgx.Rows
		err  error
	)
	if status != "" {
		q := `SELECT ` + requestCols + ` FROM pending_requests WHERE issuer_id = $1 AND status = $2 ORDER BY created_at DESC`
		rows, err = r.pool.Query(ctx, q, issuerID, status)
	} else {
		q := `SELECT ` + requestCols + ` FROM pending_requests WHERE issuer_id = $1 ORDER BY created_at DESC`
		rows, err = r.pool.Query(ctx, q, issuerID)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var reqs []*PendingRequest
	for rows.Next() {
		req, err := scanRequest(rows)
		if err != nil {
			return nil, err
		}
		reqs = append(reqs, req)
	}
	return reqs, rows.Err()
}

func (r *pgRepository) GetRequestByID(ctx context.Context, id, issuerID string) (*PendingRequest, error) {
	q := `SELECT ` + requestCols + ` FROM pending_requests WHERE id = $1 AND issuer_id = $2 LIMIT 1`
	req, err := scanRequest(r.pool.QueryRow(ctx, q, id, issuerID))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	return req, nil
}

func (r *pgRepository) CreateRequest(ctx context.Context, req *PendingRequest) (*PendingRequest, error) {
	q := `
		INSERT INTO pending_requests (issuer_id, subject_did, subject_name, credential_type, notes)
		VALUES ($1, $2, $3, $4, $5)
		RETURNING ` + requestCols
	return scanRequest(r.pool.QueryRow(ctx, q,
		req.IssuerID, req.SubjectDID, req.SubjectName, req.CredentialType, req.Notes,
	))
}

func (r *pgRepository) UpdateRequestStatus(ctx context.Context, id, issuerID, status string) error {
	const q = `
		UPDATE pending_requests
		SET status = $3, reviewed_at = NOW()
		WHERE id = $1 AND issuer_id = $2`
	tag, err := r.pool.Exec(ctx, q, id, issuerID, status)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return errors.New("request not found")
	}
	return nil
}

// ── Audit Log ────────────────────────────────────────────────────────────────

const auditCols = `id, issuer_id, event_type, subject_did, schema_name, operator, tx_hash, block_num, metadata::text, created_at`

func (r *pgRepository) ListAuditLogs(ctx context.Context, issuerID string, limit int) ([]*AuditLog, error) {
	if limit <= 0 {
		limit = 50
	}
	q := `SELECT ` + auditCols + ` FROM audit_logs WHERE issuer_id = $1 ORDER BY created_at DESC LIMIT $2`
	rows, err := r.pool.Query(ctx, q, issuerID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var logs []*AuditLog
	for rows.Next() {
		l, err := scanAuditLog(rows)
		if err != nil {
			return nil, err
		}
		logs = append(logs, l)
	}
	return logs, rows.Err()
}

func (r *pgRepository) CreateAuditLog(ctx context.Context, log *AuditLog) error {
	const q = `
		INSERT INTO audit_logs (issuer_id, event_type, subject_did, schema_name, operator, tx_hash, block_num, metadata)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8::jsonb)`
	_, err := r.pool.Exec(ctx, q,
		log.IssuerID, log.EventType, log.SubjectDID, log.SchemaName,
		log.Operator, log.TxHash, log.BlockNum, log.Metadata,
	)
	return err
}

// ── Scanners ─────────────────────────────────────────────────────────────────

type scanner interface {
	Scan(dest ...any) error
}

func scanSchema(row scanner) (*Schema, error) {
	s := &Schema{}
	err := row.Scan(
		&s.ID, &s.IssuerID, &s.Name, &s.SchemaID, &s.Description,
		&s.Fields, &s.IsActive, &s.CreatedAt, &s.UpdatedAt,
	)
	if err != nil {
		return nil, err
	}
	return s, nil
}

func scanCredential(row scanner) (*IssuedCredential, error) {
	c := &IssuedCredential{}
	err := row.Scan(
		&c.ID, &c.IssuerID, &c.SubjectDID, &c.SchemaID, &c.CredentialType,
		&c.Claims, &c.Proof, &c.Status, &c.IssuedAt, &c.ExpiresAt,
		&c.RevokedAt, &c.RevokeReason, &c.TxHash, &c.CreatedAt,
	)
	if err != nil {
		return nil, err
	}
	return c, nil
}

func scanBatchJob(row scanner) (*BatchJob, error) {
	j := &BatchJob{}
	err := row.Scan(
		&j.ID, &j.IssuerID, &j.SchemaID, &j.TotalCount, &j.SuccessCount,
		&j.FailCount, &j.Status, &j.ErrorLog, &j.CreatedAt, &j.CompletedAt,
	)
	if err != nil {
		return nil, err
	}
	return j, nil
}

func scanRequest(row scanner) (*PendingRequest, error) {
	req := &PendingRequest{}
	err := row.Scan(
		&req.ID, &req.IssuerID, &req.SubjectDID, &req.SubjectName,
		&req.CredentialType, &req.Status, &req.Notes, &req.CreatedAt, &req.ReviewedAt,
	)
	if err != nil {
		return nil, err
	}
	return req, nil
}

func scanAuditLog(row scanner) (*AuditLog, error) {
	l := &AuditLog{}
	err := row.Scan(
		&l.ID, &l.IssuerID, &l.EventType, &l.SubjectDID, &l.SchemaName,
		&l.Operator, &l.TxHash, &l.BlockNum, &l.Metadata, &l.CreatedAt,
	)
	if err != nil {
		return nil, err
	}
	return l, nil
}

// ListPublicIssuers returns all registered issuer organizations.
func (r *pgRepository) ListPublicIssuers(ctx context.Context) ([]*PublicIssuer, error) {
	const q = `SELECT id, org_name, org_did, org_type FROM users WHERE role = 'issuer' AND is_active = TRUE ORDER BY created_at DESC`
	rows, err := r.pool.Query(ctx, q)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var issuers []*PublicIssuer
	for rows.Next() {
		p := &PublicIssuer{}
		if err := rows.Scan(&p.ID, &p.OrgName, &p.OrgDID, &p.OrgType); err != nil {
			return nil, err
		}
		issuers = append(issuers, p)
	}
	return issuers, rows.Err()
}
