package verifier

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/lib/pq"
)

// Repository defines the data access interface for the verifier module.
type Repository interface {
	// Dashboard
	GetDashboardStats(ctx context.Context, verifierID string) (*DashboardStats, error)

	// Policies
	ListPolicies(ctx context.Context, verifierID string) ([]*VerificationPolicy, error)
	GetPolicyByID(ctx context.Context, id, verifierID string) (*VerificationPolicy, error)
	GetDefaultPolicy(ctx context.Context, verifierID string) (*VerificationPolicy, error)
	CreatePolicy(ctx context.Context, p *VerificationPolicy) (*VerificationPolicy, error)
	UpdatePolicy(ctx context.Context, p *VerificationPolicy) (*VerificationPolicy, error)
	DeletePolicy(ctx context.Context, id, verifierID string) error

	// Trusted issuers
	ListTrustedIssuers(ctx context.Context, verifierID string) ([]*TrustedIssuer, error)
	CreateTrustedIssuer(ctx context.Context, ti *TrustedIssuer) (*TrustedIssuer, error)
	DeleteTrustedIssuer(ctx context.Context, id, verifierID string) error

	// Verification history
	ListHistory(ctx context.Context, verifierID string, limit int) ([]*VerificationHistory, error)
	CreateHistory(ctx context.Context, h *VerificationHistory) error

	// Subject VCs (from verifiable_credentials table)
	GetSubjectVCs(ctx context.Context, subjectDID string) ([]subjectVC, error)
	// GetAllIssuedCredentials returns the last 5 issued credentials for debugging
	GetAllIssuedCredentials(ctx context.Context) ([]issuedSample, error)
}

// subjectVC is a minimal VC record for verification purposes.
type subjectVC struct {
	CredentialType string
	IssuerDID      string
	Status         string
}

// issuedSample is used for debugging to show what's in issued_credentials
type issuedSample struct {
	ID             string `json:"id"`
	SubjectDID     string `json:"subject_did"`
	CredentialType string `json:"credential_type"`
	Status         string `json:"status"`
}

type pgRepository struct {
	pool *pgxpool.Pool
}

// NewRepository creates a new PostgreSQL-backed verifier Repository.
func NewRepository(pool *pgxpool.Pool) Repository {
	return &pgRepository{pool: pool}
}

// ── Dashboard ────────────────────────────────────────────────────────────────

func (r *pgRepository) GetDashboardStats(ctx context.Context, verifierID string) (*DashboardStats, error) {
	const q = `
		SELECT
			COUNT(*) FILTER (WHERE result = 'pass' AND created_at >= CURRENT_DATE) AS today_passed,
			COUNT(*) FILTER (WHERE result = 'fail' AND created_at >= CURRENT_DATE) AS today_failed,
			COUNT(*) AS total_checks
		FROM verification_history
		WHERE verifier_id = $1`

	stats := &DashboardStats{}
	err := r.pool.QueryRow(ctx, q, verifierID).Scan(
		&stats.TodayPassed,
		&stats.TodayFailed,
		&stats.TotalChecks,
	)
	if err != nil {
		return nil, err
	}
	return stats, nil
}

// ── Policies ─────────────────────────────────────────────────────────────────

const policyCols = `id, verifier_id, name, description, required_creds::text, is_active, is_default, created_at`

func (r *pgRepository) ListPolicies(ctx context.Context, verifierID string) ([]*VerificationPolicy, error) {
	q := `SELECT ` + policyCols + ` FROM verification_policies WHERE verifier_id = $1 ORDER BY created_at DESC`
	rows, err := r.pool.Query(ctx, q, verifierID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var policies []*VerificationPolicy
	for rows.Next() {
		p, err := scanPolicy(rows)
		if err != nil {
			return nil, err
		}
		policies = append(policies, p)
	}
	return policies, rows.Err()
}

func (r *pgRepository) GetPolicyByID(ctx context.Context, id, verifierID string) (*VerificationPolicy, error) {
	q := `SELECT ` + policyCols + ` FROM verification_policies WHERE id = $1 AND verifier_id = $2 LIMIT 1`
	p, err := scanPolicy(r.pool.QueryRow(ctx, q, id, verifierID))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	return p, nil
}

func (r *pgRepository) GetDefaultPolicy(ctx context.Context, verifierID string) (*VerificationPolicy, error) {
	q := `SELECT ` + policyCols + ` FROM verification_policies WHERE verifier_id = $1 AND is_default = TRUE LIMIT 1`
	p, err := scanPolicy(r.pool.QueryRow(ctx, q, verifierID))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	return p, nil
}

func (r *pgRepository) CreatePolicy(ctx context.Context, p *VerificationPolicy) (*VerificationPolicy, error) {
	q := `
		INSERT INTO verification_policies (verifier_id, name, description, required_creds, is_active, is_default)
		VALUES ($1, $2, $3, $4::jsonb, $5, $6)
		RETURNING ` + policyCols
	return scanPolicy(r.pool.QueryRow(ctx, q,
		p.VerifierID, p.Name, p.Description, p.RequiredCreds, p.IsActive, p.IsDefault,
	))
}

func (r *pgRepository) UpdatePolicy(ctx context.Context, p *VerificationPolicy) (*VerificationPolicy, error) {
	q := `
		UPDATE verification_policies
		SET name = $3, description = $4, required_creds = $5::jsonb, is_active = $6, is_default = $7
		WHERE id = $1 AND verifier_id = $2
		RETURNING ` + policyCols
	updated, err := scanPolicy(r.pool.QueryRow(ctx, q,
		p.ID, p.VerifierID, p.Name, p.Description, p.RequiredCreds, p.IsActive, p.IsDefault,
	))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	return updated, nil
}

func (r *pgRepository) DeletePolicy(ctx context.Context, id, verifierID string) error {
	const q = `DELETE FROM verification_policies WHERE id = $1 AND verifier_id = $2`
	tag, err := r.pool.Exec(ctx, q, id, verifierID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return errors.New("policy not found")
	}
	return nil
}

// ── Trusted Issuers ──────────────────────────────────────────────────────────

const trustedIssuerCols = `id, verifier_id, org_name, issuer_did, credential_types, trust_level, is_active, created_at`

func (r *pgRepository) ListTrustedIssuers(ctx context.Context, verifierID string) ([]*TrustedIssuer, error) {
	q := `SELECT ` + trustedIssuerCols + ` FROM trusted_issuers WHERE verifier_id = $1 ORDER BY created_at DESC`
	rows, err := r.pool.Query(ctx, q, verifierID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var issuers []*TrustedIssuer
	for rows.Next() {
		ti, err := scanTrustedIssuer(rows)
		if err != nil {
			return nil, err
		}
		issuers = append(issuers, ti)
	}
	return issuers, rows.Err()
}

func (r *pgRepository) CreateTrustedIssuer(ctx context.Context, ti *TrustedIssuer) (*TrustedIssuer, error) {
	q := `
		INSERT INTO trusted_issuers (verifier_id, org_name, issuer_did, credential_types, trust_level, is_active)
		VALUES ($1, $2, $3, $4, $5, $6)
		RETURNING ` + trustedIssuerCols
	return scanTrustedIssuer(r.pool.QueryRow(ctx, q,
		ti.VerifierID, ti.OrgName, ti.IssuerDID,
		pq.Array(ti.CredentialTypes), ti.TrustLevel, ti.IsActive,
	))
}

func (r *pgRepository) DeleteTrustedIssuer(ctx context.Context, id, verifierID string) error {
	const q = `DELETE FROM trusted_issuers WHERE id = $1 AND verifier_id = $2`
	tag, err := r.pool.Exec(ctx, q, id, verifierID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return errors.New("trusted issuer not found")
	}
	return nil
}

// ── Verification History ─────────────────────────────────────────────────────

const historyCols = `id, verifier_id, policy_id::text, subject_did, alias_used, result, failure_reason, proof_hash, block_num, created_at`

func (r *pgRepository) ListHistory(ctx context.Context, verifierID string, limit int) ([]*VerificationHistory, error) {
	if limit <= 0 {
		limit = 50
	}
	q := `SELECT ` + historyCols + ` FROM verification_history WHERE verifier_id = $1 ORDER BY created_at DESC LIMIT $2`
	rows, err := r.pool.Query(ctx, q, verifierID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var history []*VerificationHistory
	for rows.Next() {
		h, err := scanHistory(rows)
		if err != nil {
			return nil, err
		}
		history = append(history, h)
	}
	return history, rows.Err()
}

func (r *pgRepository) CreateHistory(ctx context.Context, h *VerificationHistory) error {
	const q = `
		INSERT INTO verification_history
			(verifier_id, policy_id, subject_did, alias_used, result, failure_reason, proof_hash, block_num)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`
	_, err := r.pool.Exec(ctx, q,
		h.VerifierID, h.PolicyID, h.SubjectDID, h.AliasUsed,
		h.Result, h.FailureReason, h.ProofHash, h.BlockNum,
	)
	return err
}

// ── Subject VCs ──────────────────────────────────────────────────────────────

// GetSubjectVCs looks up credentials issued to a subject DID.
// It checks BOTH issued_credentials (from issuers) and verifiable_credentials (user-held).
func (r *pgRepository) GetSubjectVCs(ctx context.Context, subjectDID string) ([]subjectVC, error) {
	// Query issued_credentials directly by subject_did — this is the primary source
	// when an issuer has issued a credential to this DID.
	const q = `
		SELECT credential_type, issuer_id::text AS issuer_did, status
		FROM issued_credentials
		WHERE subject_did = $1
		UNION ALL
		SELECT vc.credential_type, vc.issuer_did, vc.status
		FROM verifiable_credentials vc
		JOIN users u ON u.id = vc.user_id
		WHERE u.did = $1`
	rows, err := r.pool.Query(ctx, q, subjectDID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var vcs []subjectVC
	for rows.Next() {
		var vc subjectVC
		if err := rows.Scan(&vc.CredentialType, &vc.IssuerDID, &vc.Status); err != nil {
			return nil, err
		}
		vcs = append(vcs, vc)
	}
	return vcs, rows.Err()
}

// GetAllIssuedCredentials returns the last 5 issued credentials for debugging.
func (r *pgRepository) GetAllIssuedCredentials(ctx context.Context) ([]issuedSample, error) {
	rows, err := r.pool.Query(ctx,
		`SELECT id::text, subject_did, credential_type, status FROM issued_credentials ORDER BY created_at DESC LIMIT 5`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var samples []issuedSample
	for rows.Next() {
		var s issuedSample
		if err := rows.Scan(&s.ID, &s.SubjectDID, &s.CredentialType, &s.Status); err != nil {
			return nil, err
		}
		samples = append(samples, s)
	}
	return samples, rows.Err()
}

// ── Scanners ─────────────────────────────────────────────────────────────────

type scanner interface {
	Scan(dest ...any) error
}

func scanPolicy(row scanner) (*VerificationPolicy, error) {
	p := &VerificationPolicy{}
	err := row.Scan(
		&p.ID, &p.VerifierID, &p.Name, &p.Description,
		&p.RequiredCreds, &p.IsActive, &p.IsDefault, &p.CreatedAt,
	)
	if err != nil {
		return nil, err
	}
	return p, nil
}

func scanTrustedIssuer(row scanner) (*TrustedIssuer, error) {
	ti := &TrustedIssuer{}
	err := row.Scan(
		&ti.ID, &ti.VerifierID, &ti.OrgName, &ti.IssuerDID,
		pq.Array(&ti.CredentialTypes), &ti.TrustLevel, &ti.IsActive, &ti.CreatedAt,
	)
	if err != nil {
		return nil, err
	}
	return ti, nil
}

func scanHistory(row scanner) (*VerificationHistory, error) {
	h := &VerificationHistory{}
	err := row.Scan(
		&h.ID, &h.VerifierID, &h.PolicyID, &h.SubjectDID, &h.AliasUsed,
		&h.Result, &h.FailureReason, &h.ProofHash, &h.BlockNum, &h.CreatedAt,
	)
	if err != nil {
		return nil, err
	}
	return h, nil
}
