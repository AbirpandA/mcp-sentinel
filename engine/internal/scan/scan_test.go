package scan

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/AbirpandA/mcp-sentinel/engine/internal/model"
	"github.com/AbirpandA/mcp-sentinel/engine/internal/store"
)

// fakeTarget is a tiny REST + MCP server. /api/secret is admin-only on paper
// but leaks to any authenticated user (a BFLA bug the scan must find).
// Tool "export" is admin-only and correctly enforced via structuredContent.status.
func fakeTarget(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/secret", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" {
			w.WriteHeader(401)
			fmt.Fprint(w, `{"error":"unauthorized"}`)
			return
		}
		fmt.Fprint(w, `{"secret":"s3cr3t"}`)
	})
	mux.HandleFunc("POST /mcp", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		switch req.Method {
		case "initialize":
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"2025-06-18","serverInfo":{"name":"fake","version":"1"}}}`, req.ID)
		case "notifications/initialized":
			w.WriteHeader(202)
		case "tools/list":
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"tools":[{"name":"export","description":"Export data.","inputSchema":{"type":"object"},"annotations":{"readOnlyHint":true}}]}}`, req.ID)
		case "tools/call":
			status := 403
			switch r.Header.Get("Authorization") {
			case "Bearer admin-token":
				status = 200
			case "":
				status = 401
			}
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"content":[{"type":"text","text":"{}"}],"structuredContent":{"status":%d}}}`, req.ID, status)
		}
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func writePolicy(t *testing.T, baseURL, mcpURL string) string {
	t.Helper()
	body := fmt.Sprintf(`
version: 1
target: { base_url: %q, mcp_url: %q }
roles:
  admin:           { auth: { type: bearer, token: admin-token } }
  user_a:          { auth: { type: bearer, token: user-a-token } }
  unauthenticated: { auth: { type: none } }
rules:
  - id: rest-secret
    resource: { kind: rest, method: GET, path: /api/secret }
    expect: { admin: allow, user_a: deny, unauthenticated: deny }
    severity: high
    owasp_mcp_id: MCP02
  - id: mcp-export
    resource: { kind: mcp_tool, name: export }
    expect: { admin: allow, user_a: deny, unauthenticated: deny }
    severity: critical
    owasp_mcp_id: MCP07
mcp:
  pin_with_role: admin
  drift: { severity: critical, owasp_mcp_id: MCP03 }
`, baseURL, mcpURL)
	path := filepath.Join(t.TempDir(), "roles.yaml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func openStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

type recorder struct {
	mu     sync.Mutex
	events []model.Event
}

func (r *recorder) on(e model.Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, e)
}

func (r *recorder) types() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]string, len(r.events))
	for i, e := range r.events {
		out[i] = e.Type
	}
	return out
}

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

func TestRunFindsViolationsAndEmitsEventsInOrder(t *testing.T) {
	srv := fakeTarget(t)
	st := openStore(t)
	rec := &recorder{}
	res, err := Run(context.Background(), st, Options{
		PolicyPath: writePolicy(t, srv.URL, srv.URL+"/mcp"),
		Timeout:    2 * time.Second, OnEvent: rec.on, Log: quiet,
	})
	if err != nil {
		t.Fatal(err)
	}

	if !regexp.MustCompile(`^scan-\d{8}T\d{6}Z-[0-9a-f]{6}$`).MatchString(res.ID) {
		t.Errorf("scan id %q has unexpected format", res.ID)
	}
	if len(res.Errors) != 0 {
		t.Fatalf("unexpected errors: %v", res.Errors)
	}
	if len(res.Cells) != 6 {
		t.Errorf("cells = %d, want 6 (2 rules x 3 roles)", len(res.Cells))
	}
	var ids []string
	for _, f := range res.Findings {
		ids = append(ids, f.ID)
	}
	if strings.Join(ids, ",") != "AUTHZ-rest-secret-user_a" {
		t.Errorf("findings = %v, want only AUTHZ-rest-secret-user_a", ids)
	}
	if res.Score != 90 || res.Grade != "A" {
		t.Errorf("score = %d %s, want 90 A", res.Score, res.Grade)
	}
	if len(res.Tools) != 1 || res.Tools[0].Status != model.ToolPinned {
		t.Errorf("tools = %+v, want export PINNED", res.Tools)
	}
	if res.OwaspSummary["MCP02"] != 1 {
		t.Errorf("owasp summary = %v", res.OwaspSummary)
	}

	// Event order: started, tools listed, every cell, every finding, finished.
	got := strings.Join(rec.types(), ",")
	want := "scan_started,tools_listed," + strings.Repeat("cell,", 6) + "finding,scan_finished"
	if got != want {
		t.Errorf("events =\n %s\nwant\n %s", got, want)
	}
	for _, e := range rec.events {
		if e.ScanID != res.ID {
			t.Errorf("event %s has scan id %q, want %q", e.Type, e.ScanID, res.ID)
		}
	}

	if n, _ := st.CountScans(context.Background()); n != 1 {
		t.Errorf("scans saved = %d, want 1", n)
	}
}

func TestRunSecondScanMatchesPinnedBaseline(t *testing.T) {
	srv := fakeTarget(t)
	st := openStore(t)
	o := Options{PolicyPath: writePolicy(t, srv.URL, srv.URL+"/mcp"), Timeout: 2 * time.Second, Log: quiet}
	if _, err := Run(context.Background(), st, o); err != nil {
		t.Fatal(err)
	}
	res, err := Run(context.Background(), st, o)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Tools) != 1 || res.Tools[0].Status != model.ToolMatch {
		t.Errorf("tools = %+v, want export MATCH", res.Tools)
	}
}

func TestRunUnreachableTargetIsIncomplete(t *testing.T) {
	srv := fakeTarget(t)
	dead := srv.URL
	srv.Close() // nothing listens here any more

	st := openStore(t)
	res, err := Run(context.Background(), st, Options{
		PolicyPath: writePolicy(t, dead, dead+"/mcp"), Timeout: 500 * time.Millisecond, Log: quiet,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Grade != "INCOMPLETE" {
		t.Errorf("grade = %s, want INCOMPLETE", res.Grade)
	}
	var mcpErr, cellErr bool
	for _, e := range res.Errors {
		mcpErr = mcpErr || strings.Contains(e, "mcp: could not list tools")
		cellErr = cellErr || strings.HasPrefix(e, "rest-secret / ")
	}
	if !mcpErr || !cellErr {
		t.Errorf("errors = %v, want MCP listing and REST cell errors", res.Errors)
	}
	for _, c := range res.Cells {
		if c.Verdict == model.Pass {
			t.Errorf("cell %s/%s passed against a dead target", c.RuleID, c.Role)
		}
	}
	if n, _ := st.CountScans(context.Background()); n != 1 {
		t.Error("incomplete scans must still be saved")
	}
}

func TestRunNoMCPSkipsTools(t *testing.T) {
	srv := fakeTarget(t)
	res, err := Run(context.Background(), openStore(t), Options{
		PolicyPath: writePolicy(t, srv.URL, srv.URL+"/mcp"), NoMCP: true, Timeout: 2 * time.Second, Log: quiet,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Target.MCPURL != "" || len(res.Tools) != 0 {
		t.Errorf("MCP used despite NoMCP: %+v", res.Target)
	}
	if len(res.Cells) != 3 {
		t.Errorf("cells = %d, want 3 (REST rule only)", len(res.Cells))
	}
}

func TestRunOptionOverridesAndInputErrors(t *testing.T) {
	srv := fakeTarget(t)
	policyPath := writePolicy(t, "http://127.0.0.1:1", "")
	res, err := Run(context.Background(), openStore(t), Options{
		PolicyPath: policyPath, BaseURL: srv.URL, MCPURL: srv.URL, Timeout: 2 * time.Second, Log: quiet,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Target.BaseURL != srv.URL || res.Target.MCPURL != srv.URL+"/mcp" {
		t.Errorf("target = %+v, want overrides with /mcp appended", res.Target)
	}

	if _, err := Run(context.Background(), openStore(t), Options{PolicyPath: filepath.Join(t.TempDir(), "missing.yaml")}); err == nil {
		t.Error("missing policy should be an error")
	}
	noBase := writePolicy(t, "", "")
	if _, err := Run(context.Background(), openStore(t), Options{PolicyPath: noBase, Log: quiet}); err == nil || !strings.Contains(err.Error(), "no base URL") {
		t.Errorf("err = %v, want no base URL", err)
	}
}

func TestNormalizeMCPURL(t *testing.T) {
	for in, want := range map[string]string{
		"":                           "",
		"http://localhost:4000":      "http://localhost:4000/mcp",
		"http://localhost:4000/":     "http://localhost:4000/mcp",
		"http://localhost:4000/mcp":  "http://localhost:4000/mcp",
		"http://localhost:4000/v2/x": "http://localhost:4000/v2/x",
	} {
		if got := normalizeMCPURL(in); got != want {
			t.Errorf("normalizeMCPURL(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestRunUsesCallerProvidedID(t *testing.T) {
	srv := fakeTarget(t)
	rec := &recorder{}
	id := NewID(time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC))
	if !strings.HasPrefix(id, "scan-20261203T100000Z-") {
		t.Errorf("NewID = %q", id)
	}
	res, err := Run(context.Background(), openStore(t), Options{
		ID: id, PolicyPath: writePolicy(t, srv.URL, srv.URL+"/mcp"), Timeout: 2 * time.Second, OnEvent: rec.on, Log: quiet,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.ID != id || rec.events[0].ScanID != id {
		t.Errorf("result id %q, first event id %q, want %q", res.ID, rec.events[0].ScanID, id)
	}
}

func TestRunIncludesSessionBindingProbe(t *testing.T) {
	srv := fakeTarget(t) // stateless: the probe reports "not applicable"
	path := writePolicy(t, srv.URL, srv.URL+"/mcp")
	raw, _ := os.ReadFile(path)
	withProbe := string(raw) + "probes:\n  session_binding: { owner_role: admin, attacker_role: user_a, tool: export }\n"
	if err := os.WriteFile(path, []byte(withProbe), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := Run(context.Background(), openStore(t), Options{PolicyPath: path, Timeout: 2 * time.Second, Log: quiet})
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, f := range res.Findings {
		found = found || f.ID == "COVERAGE-session-binding-stateless"
	}
	if !found || len(res.Errors) != 0 {
		t.Errorf("findings %+v errors %v: want the stateless note and no errors", res.Findings, res.Errors)
	}
}

func TestRunIncludesAudienceProbe(t *testing.T) {
	srv := fakeTarget(t) // no token endpoint: the probe must say it couldn't run, never pass
	path := writePolicy(t, srv.URL, srv.URL+"/mcp")
	raw, _ := os.ReadFile(path)
	withOAuth := strings.Replace(string(raw), "target: {", fmt.Sprintf("target:\n  oauth: { token_url: %q, resource: %q, foreign_resource: %q, client_role: user_a }\n  _x: {", srv.URL+"/oauth/token", srv.URL+"/mcp", srv.URL+"/other"), 1)
	withOAuth = strings.Replace(withOAuth, "  _x: {", "  ", 1)
	withOAuth = strings.Replace(withOAuth, fmt.Sprintf("   base_url: %q, mcp_url: %q }", srv.URL, srv.URL+"/mcp"), fmt.Sprintf("  base_url: %q\n  mcp_url: %q", srv.URL, srv.URL+"/mcp"), 1)
	if err := os.WriteFile(path, []byte(withOAuth), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := Run(context.Background(), openStore(t), Options{PolicyPath: path, Timeout: 2 * time.Second, Log: quiet})
	if err != nil {
		t.Fatalf("%v\npolicy:\n%s", err, withOAuth)
	}
	var minted bool
	for _, e := range res.Errors {
		minted = minted || strings.Contains(e, "probe-audience-own-token") && strings.Contains(e, "mint")
	}
	if !minted || res.Grade != "INCOMPLETE" {
		t.Errorf("errors %v grade %s: want the audience probe's mint error and INCOMPLETE", res.Errors, res.Grade)
	}
}
