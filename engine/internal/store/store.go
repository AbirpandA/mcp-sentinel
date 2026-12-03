// Package store persists scans, findings, matrix cells and pinned MCP tool
// baselines in a single local SQLite file (pure Go driver, no CGO).
package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"time"

	"github.com/AbirpandA/mcp-sentinel/engine/internal/model"
	_ "modernc.org/sqlite"
)

const schema = `
CREATE TABLE IF NOT EXISTS scans (
  id          TEXT PRIMARY KEY,
  started_at  TEXT NOT NULL,
  finished_at TEXT NOT NULL,
  base_url    TEXT NOT NULL,
  mcp_url     TEXT NOT NULL,
  policy_path TEXT NOT NULL,
  score       INTEGER NOT NULL,
  grade       TEXT NOT NULL,
  result_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS findings (
  scan_id             TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  id                  TEXT NOT NULL,
  severity            TEXT NOT NULL,
  owasp_mcp_id        TEXT NOT NULL,
  category            TEXT NOT NULL,
  title               TEXT NOT NULL,
  resource            TEXT NOT NULL,
  role                TEXT NOT NULL,
  rule_id             TEXT NOT NULL,
  expected            TEXT NOT NULL,
  observed            TEXT NOT NULL,
  remediation_snippet TEXT NOT NULL,
  PRIMARY KEY (scan_id, id)
);
CREATE TABLE IF NOT EXISTS matrix_cells (
  scan_id     TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  rule_id     TEXT NOT NULL,
  resource    TEXT NOT NULL,
  role        TEXT NOT NULL,
  expected    TEXT NOT NULL,
  status_code INTEGER NOT NULL,
  verdict     TEXT NOT NULL,
  detail      TEXT NOT NULL,
  PRIMARY KEY (scan_id, rule_id, role)
);
CREATE TABLE IF NOT EXISTS tool_baselines (
  target         TEXT NOT NULL,
  tool_name      TEXT NOT NULL,
  sha256         TEXT NOT NULL,
  canonical_json TEXT NOT NULL,
  pinned_at      TEXT NOT NULL,
  PRIMARY KEY (target, tool_name)
);
`

type Store struct{ db *sql.DB }

type Baseline struct {
	Tool      string
	SHA256    string
	Canonical []byte
	PinnedAt  time.Time
}

func Open(ctx context.Context, path string) (*Store, error) {
	q := url.Values{}
	q.Add("_pragma", "busy_timeout(5000)")
	q.Add("_pragma", "journal_mode(WAL)")
	q.Add("_pragma", "foreign_keys(1)")
	db, err := sql.Open("sqlite", "file:"+path+"?"+q.Encode())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1) // SQLite: serialize writers, avoid SQLITE_BUSY
	if _, err := db.ExecContext(ctx, schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrate %s: %w", path, err)
	}
	return &Store{db: db}, nil
}

func (s *Store) Close() error { return s.db.Close() }

func (s *Store) Baselines(ctx context.Context, target string) (map[string]Baseline, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT tool_name, sha256, canonical_json, pinned_at FROM tool_baselines WHERE target = ?`, target)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]Baseline{}
	for rows.Next() {
		var b Baseline
		var canon, pinned string
		if err := rows.Scan(&b.Tool, &b.SHA256, &canon, &pinned); err != nil {
			return nil, err
		}
		b.Canonical = []byte(canon)
		b.PinnedAt, _ = time.Parse(time.RFC3339, pinned)
		out[b.Tool] = b
	}
	return out, rows.Err()
}

// ReplaceBaselines atomically discards every baseline for target and pins bs.
func (s *Store) ReplaceBaselines(ctx context.Context, target string, bs []Baseline) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM tool_baselines WHERE target = ?`, target); err != nil {
		return err
	}
	for _, b := range bs {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO tool_baselines (target, tool_name, sha256, canonical_json, pinned_at) VALUES (?, ?, ?, ?, ?)`,
			target, b.Tool, b.SHA256, string(b.Canonical), b.PinnedAt.UTC().Format(time.RFC3339)); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) SaveScan(ctx context.Context, r *model.ScanResult) error {
	blob, err := json.Marshal(r)
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO scans (id, started_at, finished_at, base_url, mcp_url, policy_path, score, grade, result_json)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		r.ID, r.StartedAt.UTC().Format(time.RFC3339Nano), r.FinishedAt.UTC().Format(time.RFC3339Nano),
		r.Target.BaseURL, r.Target.MCPURL, r.Target.Policy, r.Score, r.Grade, string(blob)); err != nil {
		return err
	}
	for _, f := range r.Findings {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO findings (scan_id, id, severity, owasp_mcp_id, category, title, resource, role, rule_id, expected, observed, remediation_snippet)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			r.ID, f.ID, string(f.Severity), f.OwaspMcpID, f.Category, f.Title, f.Resource, f.Role, f.RuleID,
			f.Expected, f.Observed, f.RemediationSnippet); err != nil {
			return fmt.Errorf("insert finding %s: %w", f.ID, err)
		}
	}
	for _, c := range r.Cells {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO matrix_cells (scan_id, rule_id, resource, role, expected, status_code, verdict, detail)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
			r.ID, c.RuleID, c.Resource, c.Role, c.Expected, c.Status, string(c.Verdict), c.Detail); err != nil {
			return fmt.Errorf("insert cell %s/%s: %w", c.RuleID, c.Role, err)
		}
	}
	return tx.Commit()
}

// CountScans is used by tests and the CLI summary.
func (s *Store) CountScans(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM scans`).Scan(&n)
	return n, err
}

// ErrNotFound is returned when a scan id does not exist.
var ErrNotFound = errors.New("not found")

// ScanSummary is one row of the scan history.
type ScanSummary struct {
	ID            string         `json:"id"`
	StartedAt     time.Time      `json:"started_at"`
	FinishedAt    time.Time      `json:"finished_at"`
	Score         int            `json:"score"`
	Grade         string         `json:"grade"`
	FindingCounts map[string]int `json:"finding_counts"` // severity -> count, info excluded
}

// GetScan loads the full result of a saved scan.
func (s *Store) GetScan(ctx context.Context, id string) (*model.ScanResult, error) {
	var blob string
	err := s.db.QueryRowContext(ctx, `SELECT result_json FROM scans WHERE id = ?`, id).Scan(&blob)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	var r model.ScanResult
	if err := json.Unmarshal([]byte(blob), &r); err != nil {
		return nil, fmt.Errorf("decode scan %s: %w", id, err)
	}
	return &r, nil
}

// ListScans returns up to limit scans, newest first, with non-info finding
// counts per severity.
func (s *Store) ListScans(ctx context.Context, limit int) ([]ScanSummary, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, started_at, finished_at, score, grade FROM scans ORDER BY started_at DESC, id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	out := []ScanSummary{}
	idx := map[string]int{}
	for rows.Next() {
		var sum ScanSummary
		var started, finished string
		if err := rows.Scan(&sum.ID, &started, &finished, &sum.Score, &sum.Grade); err != nil {
			rows.Close()
			return nil, err
		}
		sum.StartedAt, _ = time.Parse(time.RFC3339Nano, started)
		sum.FinishedAt, _ = time.Parse(time.RFC3339Nano, finished)
		sum.FindingCounts = map[string]int{}
		idx[sum.ID] = len(out)
		out = append(out, sum)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	// Count only the scans being returned, not the whole history.
	counts, err := s.db.QueryContext(ctx,
		`SELECT scan_id, severity, COUNT(*) FROM findings
		 WHERE severity != 'info'
		   AND scan_id IN (SELECT id FROM scans ORDER BY started_at DESC, id DESC LIMIT ?)
		 GROUP BY scan_id, severity`, limit)
	if err != nil {
		return nil, err
	}
	defer counts.Close()
	for counts.Next() {
		var id, sev string
		var n int
		if err := counts.Scan(&id, &sev, &n); err != nil {
			return nil, err
		}
		if i, ok := idx[id]; ok {
			out[i].FindingCounts[sev] = n
		}
	}
	return out, counts.Err()
}
