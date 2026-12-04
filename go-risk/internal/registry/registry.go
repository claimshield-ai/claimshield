// Package registry is the SQLite store for duplicate detection: interchanges and
// claim fingerprints already received, per tenant. It is the Go counterpart of the
// Registry and Session classes in python-risk/dedup.py and uses the same schema,
// so either engine can open a file the other wrote.
//
// The driver is ncruces/go-sqlite3 (SQLite compiled to WebAssembly), so the engine
// still builds with CGO_ENABLED=0.
package registry

import (
	"context"
	"database/sql"
	"net/url"
	"path/filepath"
	"sort"
	"strings"
	"time"

	_ "github.com/ncruces/go-sqlite3/driver"

	"claimshield/gorisk/internal/risk"
)

const schema = `
CREATE TABLE IF NOT EXISTS interchange_registry (
    tenant_id      TEXT NOT NULL,
    sender_id      TEXT NOT NULL,
    receiver_id    TEXT NOT NULL,
    control_number TEXT NOT NULL,
    payload_sha256 TEXT NOT NULL,
    received_at    TEXT NOT NULL,
    PRIMARY KEY (tenant_id, sender_id, receiver_id, control_number)
);
CREATE TABLE IF NOT EXISTS claim_fingerprint (
    id             INTEGER PRIMARY KEY,
    tenant_id      TEXT NOT NULL,
    fingerprint    TEXT NOT NULL,
    claim_id       TEXT NOT NULL,
    control_number TEXT NOT NULL,
    first_seen_at  TEXT NOT NULL,
    UNIQUE (tenant_id, fingerprint)
);`

const lookupChunk = 500 // stays well under SQLite's bound-parameter limit

// Registry is safe for concurrent use.
type Registry struct{ db *sql.DB }

// Open creates or opens the registry file at path.
func Open(path string) (*Registry, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	// file:/data/x.sqlite on Linux, file:C:/x.sqlite on Windows.
	dsn := "file:" + (&url.URL{Path: filepath.ToSlash(abs)}).EscapedPath() +
		"?_pragma=busy_timeout(30000)&_pragma=journal_mode(wal)&_txlock=immediate"
	db, err := sql.Open("sqlite3", dsn)
	if err != nil {
		return nil, err
	}
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, err
	}
	return &Registry{db: db}, nil
}

// Close releases the database.
func (r *Registry) Close() error { return r.db.Close() }

type queryer interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

// Lookup answers duplicate questions for one tenant without a transaction
// (duplicateCheck "check").
type Lookup struct {
	ctx    context.Context
	q      queryer
	tenant string
}

// Check returns a read-only lookup for tenant.
func (r *Registry) Check(ctx context.Context, tenant string) *Lookup {
	return &Lookup{ctx: ctx, q: r.db, tenant: tenant}
}

func (l *Lookup) InterchangeSeen(key risk.InterchangeKey) (bool, error) {
	var one int
	err := l.q.QueryRowContext(l.ctx,
		`SELECT 1 FROM interchange_registry WHERE tenant_id=? AND sender_id=? AND receiver_id=? AND control_number=?`,
		l.tenant, key.SenderID, key.ReceiverID, key.ControlNumber).Scan(&one)
	if err == sql.ErrNoRows {
		return false, nil
	}
	return err == nil, err
}

func (l *Lookup) PriorClaims(fingerprints []string) (map[string]risk.PriorClaim, error) {
	set := map[string]bool{}
	for _, fp := range fingerprints {
		set[fp] = true
	}
	unique := make([]string, 0, len(set))
	for fp := range set {
		unique = append(unique, fp)
	}
	sort.Strings(unique)
	found := map[string]risk.PriorClaim{}
	for start := 0; start < len(unique); start += lookupChunk {
		chunk := unique[start:min(start+lookupChunk, len(unique))]
		args := []any{l.tenant}
		for _, fp := range chunk {
			args = append(args, fp)
		}
		rows, err := l.q.QueryContext(l.ctx, `SELECT fingerprint, claim_id, control_number FROM claim_fingerprint
			WHERE tenant_id=? AND fingerprint IN (?`+strings.Repeat(",?", len(chunk)-1)+`)`, args...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var fp string
			var prior risk.PriorClaim
			if err := rows.Scan(&fp, &prior.ClaimID, &prior.ControlNumber); err != nil {
				rows.Close()
				return nil, err
			}
			found[fp] = prior
		}
		if err := rows.Close(); err != nil {
			return nil, err
		}
	}
	return found, nil
}

// Tx is a write session (duplicateCheck "record"). It holds SQLite's write lock
// from lookup to Commit, so two copies of the same file sent at once cannot both pass.
type Tx struct {
	Lookup
	tx *sql.Tx
}

// Begin starts a write session for tenant.
func (r *Registry) Begin(ctx context.Context, tenant string) (*Tx, error) {
	tx, err := r.db.BeginTx(ctx, nil) // BEGIN IMMEDIATE via _txlock
	if err != nil {
		return nil, err
	}
	return &Tx{Lookup: Lookup{ctx: ctx, q: tx, tenant: tenant}, tx: tx}, nil
}

// ClaimRecord is one claim to store.
type ClaimRecord struct{ Fingerprint, ClaimID string }

// Record stores the interchange (when key is non-nil) and the claim fingerprints.
// Fingerprints already present keep their first-seen row.
func (t *Tx) Record(key *risk.InterchangeKey, payloadSHA256 string, claims []ClaimRecord) error {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	control := ""
	if key != nil {
		control = key.ControlNumber
		if _, err := t.tx.ExecContext(t.ctx, `INSERT OR IGNORE INTO interchange_registry VALUES (?,?,?,?,?,?)`,
			t.tenant, key.SenderID, key.ReceiverID, control, payloadSHA256, now); err != nil {
			return err
		}
	}
	stmt, err := t.tx.PrepareContext(t.ctx, `INSERT OR IGNORE INTO claim_fingerprint
		(tenant_id, fingerprint, claim_id, control_number, first_seen_at) VALUES (?,?,?,?,?)`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, c := range claims {
		if _, err := stmt.ExecContext(t.ctx, t.tenant, c.Fingerprint, c.ClaimID, control, now); err != nil {
			return err
		}
	}
	return nil
}

func (t *Tx) Commit() error   { return t.tx.Commit() }
func (t *Tx) Rollback() error { return t.tx.Rollback() }
