package matrix

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AbirpandA/mcp-sentinel/engine/internal/mcp"
	"github.com/AbirpandA/mcp-sentinel/engine/internal/model"
	"github.com/AbirpandA/mcp-sentinel/engine/internal/policy"
)

func roles() policy.Roles {
	return policy.Roles{
		Order: []string{"admin", "user_a", "user_b", "anon"},
		ByName: map[string]policy.Role{
			"admin":  {Name: "admin", Level: policy.LevelAdmin, Auth: policy.Auth{Type: "bearer", Token: "admin"}},
			"user_a": {Name: "user_a", Level: policy.LevelUser, Auth: policy.Auth{Type: "bearer", Token: "a"}},
			"user_b": {Name: "user_b", Level: policy.LevelUser, Auth: policy.Auth{Type: "bearer", Token: "b"}},
			"anon":   {Name: "anon", Level: policy.LevelAnonymous, Auth: policy.Auth{Type: "none"}},
		},
	}
}

func invoiceRule() policy.Rule {
	return policy.Rule{
		ID:              "inv",
		Title:           "owner only",
		Resource:        policy.Resource{Kind: policy.KindREST, Method: "GET", Path: "/invoices/{id}"},
		Params:          map[string]string{"id": "1"},
		Expect:          map[string]string{"admin": "allow", "user_a": "allow", "user_b": "deny", "anon": "deny"},
		ForbiddenFields: []string{"amount"},
		Severity:        "high",
		OwaspMcpID:      "MCP07",
	}
}

func verdicts(cells []model.Cell) map[string]model.CellVerdict {
	out := map[string]model.CellVerdict{}
	for _, c := range cells {
		out[c.Role] = c.Verdict
	}
	return out
}

func body(s string) any {
	var v any
	if err := json.Unmarshal([]byte(s), &v); err != nil {
		panic(err)
	}
	return v
}

func TestEvaluate(t *testing.T) {
	invoice := body(`{"id":"1","owner":"a","amount":100}`)
	denied := body(`{"error":"forbidden"}`)

	t.Run("bola", func(t *testing.T) {
		cells, findings := Evaluate(invoiceRule(), roles(), map[string]Observation{
			"admin": {Status: 200, Body: invoice}, "user_a": {Status: 200, Body: invoice},
			"user_b": {Status: 200, Body: invoice}, "anon": {Status: 401, Body: denied},
		})
		v := verdicts(cells)
		if v["user_b"] != model.Fail || v["admin"] != model.Pass || v["anon"] != model.Pass {
			t.Fatalf("verdicts = %v", v)
		}
		if len(findings) != 1 {
			t.Fatalf("findings = %d", len(findings))
		}
		f := findings[0]
		if f.ID != "AUTHZ-inv-user_b" || f.Severity != model.High || f.Category != model.CatAuthz {
			t.Errorf("finding = %+v", f)
		}
		if !strings.Contains(f.Observed, "amount") || !strings.Contains(f.Observed, "3/3 JSON keys") {
			t.Errorf("observed lacks structural evidence: %s", f.Observed)
		}
		if f.Expected == "" || f.RemediationSnippet == "" || f.OwaspMcpID == "" {
			t.Error("finding missing required fields")
		}
		if !strings.Contains(f.RemediationSnippet, "owner_id") {
			t.Errorf("expected an ownership (BOLA) snippet, got:\n%s", f.RemediationSnippet)
		}
	})

	t.Run("denied but leaking body", func(t *testing.T) {
		_, findings := Evaluate(invoiceRule(), roles(), map[string]Observation{
			"admin": {Status: 200, Body: invoice}, "user_a": {Status: 200, Body: invoice},
			"user_b": {Status: 403, Body: body(`{"error":"forbidden","amount":100}`)}, "anon": {Status: 401},
		})
		if len(findings) != 1 || findings[0].Category != model.CatDataLeak {
			t.Fatalf("findings = %+v", findings)
		}
	})

	t.Run("over-restrictive", func(t *testing.T) {
		_, findings := Evaluate(invoiceRule(), roles(), map[string]Observation{
			"admin": {Status: 200, Body: invoice}, "user_a": {Status: 403},
			"user_b": {Status: 403}, "anon": {Status: 401},
		})
		if len(findings) != 1 || findings[0].Category != model.CatPolicyMismatch || findings[0].Severity != model.Low {
			t.Fatalf("findings = %+v", findings)
		}
	})

	t.Run("forbidden for all roles", func(t *testing.T) {
		r := invoiceRule()
		r.ForbiddenFieldsAllRoles = []string{"ssn"}
		_, findings := Evaluate(r, roles(), map[string]Observation{
			"admin": {Status: 200, Body: body(`{"items":[{"ssn":"x"}]}`)}, "user_a": {Status: 200, Body: invoice},
			"user_b": {Status: 404}, "anon": {Status: 401},
		})
		if len(findings) != 1 || findings[0].Role != "admin" || findings[0].Category != model.CatDataLeak {
			t.Fatalf("findings = %+v", findings)
		}
	})

	t.Run("errors and inconclusive statuses are not passes", func(t *testing.T) {
		cells, findings := Evaluate(invoiceRule(), roles(), map[string]Observation{
			"admin": {Err: fmt.Errorf("connection refused")}, "user_a": {Status: 500},
			"user_b": {Status: 400}, "anon": {Status: 401},
		})
		v := verdicts(cells)
		if v["admin"] != model.Error || v["user_a"] != model.Error || v["user_b"] != model.Error || v["anon"] != model.Pass {
			t.Fatalf("verdicts = %v", v)
		}
		if len(findings) != 0 {
			t.Fatalf("errors must not become findings: %+v", findings)
		}
	})
}

// fakeTarget serves a BOLA-vulnerable REST route and an MCP endpoint whose
// export tool lacks auth. tools/call answers over SSE to exercise that path.
func fakeTarget(t *testing.T, inFlight, maxInFlight *atomic.Int32) *httptest.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /invoices/{id}", func(w http.ResponseWriter, r *http.Request) {
		n := inFlight.Add(1)
		for {
			m := maxInFlight.Load()
			if n <= m || maxInFlight.CompareAndSwap(m, n) {
				break
			}
		}
		defer inFlight.Add(-1)
		time.Sleep(20 * time.Millisecond)
		if r.Header.Get("Authorization") == "" {
			w.WriteHeader(401)
			fmt.Fprint(w, `{"error":"unauthorized"}`)
			return
		}
		fmt.Fprint(w, `{"id":"1","owner":"a","amount":100}`)
	})
	mux.HandleFunc("POST /mcp", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		json.NewDecoder(r.Body).Decode(&req)
		switch req.Method {
		case "initialize":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"2025-06-18","serverInfo":{"name":"fake","version":"1"}}}`, req.ID)
		case "notifications/initialized":
			w.WriteHeader(202)
		case "tools/call":
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprintf(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\"}\n\n")
			fmt.Fprintf(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"{\\\"salary\\\":1}\"}]}}\n\n", req.ID)
		}
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func TestRunnerEndToEnd(t *testing.T) {
	var inFlight, maxInFlight atomic.Int32
	srv := fakeTarget(t, &inFlight, &maxInFlight)

	mcpRule := policy.Rule{
		ID: "export", Resource: policy.Resource{Kind: policy.KindMCP, Name: "export", Arguments: map[string]any{}},
		Expect:          map[string]string{"admin": "allow", "user_a": "deny", "user_b": "deny", "anon": "deny"},
		ForbiddenFields: []string{"salary"}, Severity: "critical", OwaspMcpID: "MCP07",
	}
	r := &Runner{
		BaseURL: srv.URL, HTTP: srv.Client(), MCP: mcp.NewClient(srv.URL+"/mcp", srv.Client()),
		Roles: roles(), Concurrency: 2, RPS: 0, Timeout: 2 * time.Second,
	}
	var streamed int
	cells, findings := r.Run(context.Background(), []policy.Rule{invoiceRule(), mcpRule}, func(model.Cell) { streamed++ })

	if len(cells) != 8 || streamed != 8 {
		t.Fatalf("cells=%d streamed=%d, want 8", len(cells), streamed)
	}
	if got := maxInFlight.Load(); got > 2 {
		t.Errorf("concurrency limit exceeded: %d in flight", got)
	}
	ids := map[string]bool{}
	for _, f := range findings {
		ids[f.ID] = true
	}
	for _, want := range []string{"AUTHZ-inv-user_b", "AUTHZ-export-user_a", "AUTHZ-export-user_b", "AUTHZ-export-anon"} {
		if !ids[want] {
			t.Errorf("missing finding %s (got %v)", want, ids)
		}
	}
	if len(findings) != 4 {
		t.Errorf("findings = %d, want 4", len(findings))
	}
}

func TestRunnerRateLimit(t *testing.T) {
	var a, b atomic.Int32
	srv := fakeTarget(t, &a, &b)
	r := &Runner{BaseURL: srv.URL, HTTP: srv.Client(), Roles: roles(), Concurrency: 8, RPS: 20, Timeout: time.Second}
	start := time.Now()
	r.Run(context.Background(), []policy.Rule{invoiceRule()}, nil)
	// 4 checks at 20/s need at least ~3 ticks of 50ms before the last starts.
	if el := time.Since(start); el < 150*time.Millisecond {
		t.Errorf("rate limit not applied: 4 checks finished in %s", el)
	}
}

// TestRunnerStreamsEachRuleAsSoonAsItFinishes proves cells are emitted per
// rule, not after the whole matrix: the slow rule's server only answers once
// the fast rule's cells have been streamed (or gives up after 2s).
func TestRunnerStreamsEachRuleAsSoonAsItFinishes(t *testing.T) {
	release := make(chan struct{})
	var releaseOnce sync.Once
	var lateAnswers atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("GET /fast", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{}`)
	})
	mux.HandleFunc("GET /slow", func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-time.After(2 * time.Second):
			lateAnswers.Add(1)
		}
		fmt.Fprint(w, `{}`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	all := map[string]string{"admin": "allow", "user_a": "allow", "user_b": "allow", "anon": "allow"}
	slow := policy.Rule{ID: "slow", Resource: policy.Resource{Kind: policy.KindREST, Method: "GET", Path: "/slow"}, Expect: all, Severity: "low"}
	fast := policy.Rule{ID: "fast", Resource: policy.Resource{Kind: policy.KindREST, Method: "GET", Path: "/fast"}, Expect: all, Severity: "low"}

	r := &Runner{BaseURL: srv.URL, HTTP: srv.Client(), Roles: roles(), Concurrency: 8, Timeout: 5 * time.Second}
	var order []string
	cells, _ := r.Run(context.Background(), []policy.Rule{slow, fast}, func(c model.Cell) {
		order = append(order, c.RuleID)
		if c.RuleID == "fast" {
			releaseOnce.Do(func() { close(release) })
		}
	})

	if n := lateAnswers.Load(); n != 0 {
		t.Errorf("%d slow responses waited for the timeout: fast rule was not streamed before slow rule finished", n)
	}
	if want := "fast,fast,fast,fast,slow,slow,slow,slow"; strings.Join(order, ",") != want {
		t.Errorf("stream order = %v, want %s", order, want)
	}
	// Returned cells stay in policy (rule) order regardless of finish order.
	if cells[0].RuleID != "slow" || cells[4].RuleID != "fast" {
		t.Errorf("returned cells not in rule order: first=%s fifth=%s", cells[0].RuleID, cells[4].RuleID)
	}
}
