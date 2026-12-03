package store

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/AbirpandA/mcp-sentinel/engine/internal/model"
)

func openTemp(t *testing.T) (*Store, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "sentinel.db")
	s, err := Open(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s, path
}

func sampleScan(id string) *model.ScanResult {
	start := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	return &model.ScanResult{
		ID: id, StartedAt: start, FinishedAt: start.Add(time.Second),
		Target: model.Target{BaseURL: "http://localhost:4000", MCPURL: "http://localhost:4000/mcp", Policy: "/p/roles.yaml"},
		Score:  70, Grade: "C", Roles: []string{"admin", "user_b"},
		Cells: []model.Cell{
			{RuleID: "r1", Resource: "GET /x", Role: "admin", Expected: "allow", Status: 200, Verdict: model.Pass},
			{RuleID: "r1", Resource: "GET /x", Role: "user_b", Expected: "deny", Status: 200, Verdict: model.Fail, Detail: "leak"},
		},
		Findings: []model.Finding{
			{ID: "AUTHZ-r1-user_b", Severity: model.High, OwaspMcpID: "MCP07", Category: model.CatAuthz, Title: "t",
				Resource: "GET /x", Role: "user_b", RuleID: "r1", Expected: "deny", Observed: "200", RemediationSnippet: "fix"},
			{ID: "DRIFT-get_invoice", Severity: model.Critical, OwaspMcpID: "MCP03", Category: model.CatSchemaDrift, Title: "d",
				Resource: "mcp:get_invoice", Expected: "pinned", Observed: "changed", RemediationSnippet: "repin",
				Diff: []model.Change{{Path: "description", Before: "a", After: "b"}}},
		},
		OwaspSummary: map[string]int{"MCP07": 1, "MCP03": 1},
	}
}

func count(t *testing.T, s *Store, table, scanID string) int {
	t.Helper()
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM `+table+` WHERE scan_id = ?`, scanID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestSaveScanPersistsAllParts(t *testing.T) {
	s, _ := openTemp(t)
	ctx := context.Background()
	in := sampleScan("scan-1")
	if err := s.SaveScan(ctx, in); err != nil {
		t.Fatal(err)
	}
	if n, _ := s.CountScans(ctx); n != 1 {
		t.Errorf("CountScans = %d", n)
	}
	if got := count(t, s, "findings", "scan-1"); got != 2 {
		t.Errorf("findings rows = %d, want 2", got)
	}
	if got := count(t, s, "matrix_cells", "scan-1"); got != 2 {
		t.Errorf("cell rows = %d, want 2", got)
	}

	var blob, grade string
	var score int
	if err := s.db.QueryRow(`SELECT result_json, score, grade FROM scans WHERE id = ?`, "scan-1").Scan(&blob, &score, &grade); err != nil {
		t.Fatal(err)
	}
	if score != 70 || grade != "C" {
		t.Errorf("score/grade = %d %s", score, grade)
	}
	var out model.ScanResult
	if err := json.Unmarshal([]byte(blob), &out); err != nil {
		t.Fatal(err)
	}
	// The full result, including drift diffs, round-trips through result_json.
	if out.ID != in.ID || len(out.Findings) != 2 || len(out.Findings[1].Diff) != 1 || out.Findings[1].Diff[0].After != "b" {
		t.Errorf("result_json round trip lost data: %+v", out)
	}

	var verdict, detail string
	var status int
	if err := s.db.QueryRow(`SELECT status_code, verdict, detail FROM matrix_cells WHERE scan_id=? AND role=?`, "scan-1", "user_b").
		Scan(&status, &verdict, &detail); err != nil {
		t.Fatal(err)
	}
	if status != 200 || verdict != "FAIL" || detail != "leak" {
		t.Errorf("cell = %d %s %s", status, verdict, detail)
	}
}

func TestSaveScanIsAtomic(t *testing.T) {
	s, _ := openTemp(t)
	ctx := context.Background()
	bad := sampleScan("scan-bad")
	bad.Findings = append(bad.Findings, bad.Findings[0]) // duplicate (scan_id, id) violates the primary key
	if err := s.SaveScan(ctx, bad); err == nil {
		t.Fatal("expected error for duplicate finding id")
	}
	if n, _ := s.CountScans(ctx); n != 0 {
		t.Errorf("scan row kept after failed save: %d", n)
	}
	if got := count(t, s, "findings", "scan-bad"); got != 0 {
		t.Errorf("finding rows kept after failed save: %d", got)
	}

	if err := s.SaveScan(ctx, sampleScan("scan-1")); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveScan(ctx, sampleScan("scan-1")); err == nil {
		t.Error("expected error when saving the same scan id twice")
	}
}

func TestBaselinesReplaceAndScopeByTarget(t *testing.T) {
	s, _ := openTemp(t)
	ctx := context.Background()
	pinned := time.Date(2026, 12, 3, 10, 0, 0, 0, time.FixedZone("IST", 5*3600+1800))
	a := "http://localhost:4000/mcp"
	b := "http://localhost:5000/mcp"

	if got, err := s.Baselines(ctx, a); err != nil || len(got) != 0 {
		t.Fatalf("empty store: %v %v", got, err)
	}
	if err := s.ReplaceBaselines(ctx, a, []Baseline{
		{Tool: "whoami", SHA256: "h1", Canonical: []byte(`{"name":"whoami"}`), PinnedAt: pinned},
		{Tool: "get_invoice", SHA256: "h2", Canonical: []byte(`{}`), PinnedAt: pinned},
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.ReplaceBaselines(ctx, b, []Baseline{{Tool: "other", SHA256: "h9", PinnedAt: pinned}}); err != nil {
		t.Fatal(err)
	}

	got, err := s.Baselines(ctx, a)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got["whoami"].SHA256 != "h1" || string(got["whoami"].Canonical) != `{"name":"whoami"}` {
		t.Errorf("baselines(a) = %+v", got)
	}
	if !got["whoami"].PinnedAt.Equal(pinned) || got["whoami"].PinnedAt.Location() != time.UTC {
		t.Errorf("pinned_at = %v, want %v stored as UTC", got["whoami"].PinnedAt, pinned)
	}

	// Replacing discards tools that are no longer pinned, only for that target.
	if err := s.ReplaceBaselines(ctx, a, []Baseline{{Tool: "whoami", SHA256: "h1b", PinnedAt: pinned}}); err != nil {
		t.Fatal(err)
	}
	got, _ = s.Baselines(ctx, a)
	if len(got) != 1 || got["whoami"].SHA256 != "h1b" {
		t.Errorf("after replace = %+v", got)
	}
	if other, _ := s.Baselines(ctx, b); len(other) != 1 || other["other"].SHA256 != "h9" {
		t.Errorf("other target affected: %+v", other)
	}
}

func TestDataSurvivesReopen(t *testing.T) {
	s, path := openTemp(t)
	ctx := context.Background()
	if err := s.SaveScan(ctx, sampleScan("scan-1")); err != nil {
		t.Fatal(err)
	}
	if err := s.ReplaceBaselines(ctx, "t", []Baseline{{Tool: "x", SHA256: "h", PinnedAt: time.Now()}}); err != nil {
		t.Fatal(err)
	}
	s.Close()

	s2, err := Open(ctx, path) // migration must be idempotent on an existing file
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	if n, _ := s2.CountScans(ctx); n != 1 {
		t.Errorf("scans after reopen = %d", n)
	}
	if bs, _ := s2.Baselines(ctx, "t"); len(bs) != 1 {
		t.Errorf("baselines after reopen = %v", bs)
	}
}

func TestOpenFailsOnUnwritablePath(t *testing.T) {
	if _, err := Open(context.Background(), filepath.Join(t.TempDir(), "missing-dir", "x.db")); err == nil {
		t.Error("expected error opening a DB in a non-existent directory")
	}
}

func TestGetScanReturnsSavedResult(t *testing.T) {
	s, _ := openTemp(t)
	ctx := context.Background()
	in := sampleScan("scan-1")
	if err := s.SaveScan(ctx, in); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetScan(ctx, "scan-1")
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != "scan-1" || got.Score != 70 || len(got.Cells) != 2 || len(got.Findings) != 2 ||
		got.Findings[1].Diff[0].After != "b" || !got.StartedAt.Equal(in.StartedAt) {
		t.Errorf("GetScan = %+v", got)
	}
	if _, err := s.GetScan(ctx, "nope"); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing scan err = %v, want ErrNotFound", err)
	}
}

func TestListScansNewestFirstWithCounts(t *testing.T) {
	s, _ := openTemp(t)
	ctx := context.Background()
	for i, id := range []string{"scan-old", "scan-new", "scan-mid"} {
		r := sampleScan(id)
		r.StartedAt = time.Date(2026, 12, 3, 10, []int{0, 20, 10}[i], 0, 0, time.UTC)
		r.FinishedAt = r.StartedAt.Add(time.Second)
		if id == "scan-new" {
			r.Findings, r.Score, r.Grade = nil, 100, "A"
		}
		if err := s.SaveScan(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	got, err := s.ListScans(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || got[0].ID != "scan-new" || got[1].ID != "scan-mid" || got[2].ID != "scan-old" {
		t.Fatalf("order = %+v", got)
	}
	if got[0].Score != 100 || got[0].Grade != "A" || len(got[0].FindingCounts) != 0 {
		t.Errorf("clean summary = %+v", got[0])
	}
	if c := got[1].FindingCounts; c["high"] != 1 || c["critical"] != 1 {
		t.Errorf("counts = %v, want high 1 critical 1", c)
	}
	if !got[2].StartedAt.Equal(time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)) || got[2].FinishedAt.Sub(got[2].StartedAt) != time.Second {
		t.Errorf("times = %v %v", got[2].StartedAt, got[2].FinishedAt)
	}
	if lim, _ := s.ListScans(ctx, 1); len(lim) != 1 || lim[0].ID != "scan-new" {
		t.Errorf("limit 1 = %+v", lim)
	}
}
