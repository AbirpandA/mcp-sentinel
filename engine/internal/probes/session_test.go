package probes

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/AbirpandA/mcp-sentinel/engine/internal/model"
	"github.com/AbirpandA/mcp-sentinel/engine/internal/policy"
)

func testRoles() policy.Roles {
	return policy.Roles{
		Order: []string{"user_a", "user_b"},
		ByName: map[string]policy.Role{
			"user_a": {Name: "user_a", Level: policy.LevelUser, Auth: policy.Auth{Type: "bearer", Token: "ta"}},
			"user_b": {Name: "user_b", Level: policy.LevelUser, Auth: policy.Auth{Type: "bearer", Token: "tb"}},
		},
	}
}

var users = map[string]string{"Bearer ta": "u-alice", "Bearer tb": "u-bob"}

// statefulServer imitates /mcp/stateful. bound: only the session's creator is
// served. stateless: no session id is ever issued.
func statefulServer(t *testing.T, bound, stateless bool) *httptest.Server {
	t.Helper()
	var mu sync.Mutex
	owners := map[string]string{}
	n := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		caller, ok := users[r.Header.Get("Authorization")]
		if !ok {
			w.WriteHeader(401)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		sid := r.Header.Get("Mcp-Session-Id")
		w.Header().Set("Content-Type", "application/json")
		switch {
		case req.Method == "initialize":
			if !stateless {
				n++
				sid = fmt.Sprintf("s%d", n)
				owners[sid] = caller
				w.Header().Set("Mcp-Session-Id", sid)
			}
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"2025-06-18","serverInfo":{"name":"f","version":"1"}}}`, req.ID)
		case req.Method == "notifications/initialized":
			w.WriteHeader(202)
		default:
			servedAs := caller
			if !stateless {
				owner, ok := owners[sid]
				if !ok || (bound && owner != caller) {
					w.WriteHeader(404)
					fmt.Fprint(w, `{"jsonrpc":"2.0","error":{"code":-32000,"message":"Session not found"},"id":null}`)
					return
				}
				servedAs = owner // the session's identity, like the sandbox
			}
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"content":[],"structuredContent":{"status":200,"body":{"id":%q}}}}`, req.ID, servedAs)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func probeCfg(url string) *policy.SessionBindingProbe {
	return &policy.SessionBindingProbe{MCPURL: url, OwnerRole: "user_a", AttackerRole: "user_b", Tool: "whoami", Arguments: map[string]any{}}
}

func TestSessionBindingDetectsHijack(t *testing.T) {
	srv := statefulServer(t, false, false)
	res := SessionBinding(context.Background(), srv.Client(), probeCfg(srv.URL), testRoles(), 2*time.Second)
	if len(res.Errors) != 0 {
		t.Fatalf("errors = %v", res.Errors)
	}
	if len(res.Findings) != 1 {
		t.Fatalf("findings = %+v", res.Findings)
	}
	f := res.Findings[0]
	if f.ID != "SESSION-HIJACK-user_b" || f.Category != model.CatSessionHijack || f.Severity != model.Critical || f.OwaspMcpID != "MCP07" || f.Role != "user_b" {
		t.Errorf("finding = %+v", f)
	}
	if !strings.Contains(f.Observed, "u-alice") || !strings.Contains(f.Expected, "401/403/404") || f.RemediationSnippet == "" {
		t.Errorf("expected/observed = %q / %q", f.Expected, f.Observed)
	}
	if f.Evidence == nil || len(f.Evidence.Hop) != 3 || f.Evidence.Hop[0].Identity != "user_a" || f.Evidence.Hop[1].Identity != "user_b" || f.Evidence.Hop[2].Identity != "u-alice" {
		t.Errorf("hop evidence = %+v", f.Evidence)
	}
	cells := map[string]model.Cell{}
	for _, c := range res.Cells {
		cells[c.Role] = c
	}
	if c := cells["user_a"]; c.Verdict != model.Pass || c.Expected != "allow" || c.RuleID != "probe-session-binding" {
		t.Errorf("owner cell = %+v", c)
	}
	if c := cells["user_b"]; c.Verdict != model.Fail || c.Expected != "deny" || c.Status != 200 {
		t.Errorf("attacker cell = %+v", c)
	}
}

func TestSessionBindingPassesWhenBound(t *testing.T) {
	srv := statefulServer(t, true, false)
	res := SessionBinding(context.Background(), srv.Client(), probeCfg(srv.URL), testRoles(), 2*time.Second)
	if len(res.Findings) != 0 || len(res.Errors) != 0 {
		t.Fatalf("findings %+v errors %v", res.Findings, res.Errors)
	}
	for _, c := range res.Cells {
		if c.Verdict != model.Pass {
			t.Errorf("cell %+v", c)
		}
		if c.Role == "user_b" && c.Status != 404 {
			t.Errorf("attacker status = %d, want 404", c.Status)
		}
	}
}

func TestSessionBindingOnStatelessServerIsNotApplicable(t *testing.T) {
	srv := statefulServer(t, false, true)
	res := SessionBinding(context.Background(), srv.Client(), probeCfg(srv.URL), testRoles(), 2*time.Second)
	if len(res.Errors) != 0 || len(res.Cells) != 0 || len(res.Findings) != 1 {
		t.Fatalf("res = %+v", res)
	}
	if f := res.Findings[0]; f.Severity != model.Info || f.Category != model.CatCoverage || !strings.Contains(f.Observed, "no Mcp-Session-Id") {
		t.Errorf("finding = %+v", f)
	}
}

func TestSessionBindingErrorsNeverPass(t *testing.T) {
	srv := statefulServer(t, true, false)
	dead := srv.URL
	srv.Close()
	res := SessionBinding(context.Background(), http.DefaultClient, probeCfg(dead), testRoles(), 500*time.Millisecond)
	if len(res.Errors) != 1 || len(res.Findings) != 0 {
		t.Fatalf("res = %+v", res)
	}
	for _, c := range res.Cells {
		if c.Verdict == model.Pass {
			t.Errorf("cell passed against a dead server: %+v", c)
		}
	}
}
