package matrix

import (
	"context"
	"encoding/json"
	"errors"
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

func tenantRoles() policy.Roles {
	r := roles()
	a, b := r.ByName["user_a"], r.ByName["user_b"]
	a.Attrs = map[string]string{"tenant": "acme"}
	b.Attrs = map[string]string{"tenant": "globex"}
	r.ByName["user_a"], r.ByName["user_b"] = a, b
	return r
}

func searchRule() policy.Rule {
	return policy.Rule{
		ID: "search", Title: "tenant-scoped search", Severity: "medium", OwaspMcpID: "MCP10",
		Resource: policy.Resource{Kind: policy.KindMCP, Name: "search_invoices"},
		Expect:   map[string]string{"admin": "allow", "user_a": "allow", "user_b": "allow", "anon": "deny"},
		RowOwner: &policy.RowOwner{Field: "tenant_id", EqualsRoleAttr: "tenant", ExemptRoles: []string{"admin"}},
	}
}

func TestEvaluateRowOwnership(t *testing.T) {
	all := body(`{"items":[{"id":"inv-1001","tenant_id":"acme"},{"id":"inv-2001","tenant_id":"globex"},{"id":"inv-3001","tenant_id":"globex"}]}`)
	globexOnly := body(`{"items":[{"id":"inv-2001","tenant_id":"globex"},{"id":"inv-3001","tenant_id":"globex"}]}`)
	obs := map[string]Observation{
		"admin":  {Status: 200, Body: all},
		"user_a": {Status: 200, Body: body(`{"items":[{"id":"inv-1001","tenant_id":"acme"}]}`)},
		"user_b": {Status: 200, Body: all, Principal: "svc-mcp"},
		"anon":   {Status: 401},
	}
	cells, findings := Evaluate(searchRule(), tenantRoles(), obs)
	v := verdicts(cells)
	if v["admin"] != model.Pass || v["user_a"] != model.Pass || v["user_b"] != model.Fail || v["anon"] != model.Pass {
		t.Fatalf("verdicts = %v (admin is exempt, alice sees only acme, bob sees acme rows)", v)
	}
	if len(findings) != 1 {
		t.Fatalf("findings = %+v", findings)
	}
	f := findings[0]
	if f.ID != "XTENANT-search-user_b" || f.Category != model.CatCrossTenant || f.Severity != model.Critical || f.OwaspMcpID != "MCP10" || f.Role != "user_b" {
		t.Errorf("finding = %+v", f)
	}
	if f.Evidence == nil || strings.Join(f.Evidence.RowsForeign, ",") != "inv-1001" {
		t.Errorf("evidence = %+v, want foreign row inv-1001", f.Evidence)
	}
	if !strings.Contains(f.Observed, "1 of 3 rows") || !strings.Contains(f.Observed, "tenant_id=acme") || !strings.Contains(f.Expected, "tenant_id = globex") {
		t.Errorf("expected/observed = %q / %q", f.Expected, f.Observed)
	}
	if f.RemediationSnippet == "" {
		t.Error("remediation missing")
	}
	// Hop evidence comes from the backend's reported principal (display only).
	if len(f.Evidence.Hop) != 2 || f.Evidence.Hop[0].Identity != "user_b" || f.Evidence.Hop[1].Identity != "svc-mcp" {
		t.Errorf("hop = %+v", f.Evidence.Hop)
	}

	// Patched: bob sees only Globex rows (including a colleague's) -> pass.
	obs["user_b"] = Observation{Status: 200, Body: globexOnly, Principal: "u-bob"}
	cells, findings = Evaluate(searchRule(), tenantRoles(), obs)
	if verdicts(cells)["user_b"] != model.Pass || len(findings) != 0 {
		t.Errorf("patched: verdicts %v findings %+v", verdicts(cells), findings)
	}
}

func TestEvaluateRowOwnershipEdgeCases(t *testing.T) {
	r := searchRule()
	// No row carries the field: nothing to prove, pass with a note.
	cells, findings := Evaluate(r, tenantRoles(), map[string]Observation{
		"admin": {Status: 200, Body: body(`{}`)}, "user_a": {Status: 200, Body: body(`{"items":[]}`)},
		"user_b": {Status: 200, Body: body(`{"items":[{"id":"x"}]}`)}, "anon": {Status: 401},
	})
	if verdicts(cells)["user_b"] != model.Pass || len(findings) != 0 {
		t.Errorf("no owned rows: %v %+v", verdicts(cells), findings)
	}
	for _, c := range cells {
		if c.Role == "user_b" && !strings.Contains(c.Detail, "no rows carry tenant_id") {
			t.Errorf("detail = %q", c.Detail)
		}
	}
	// A single object (not a list) is checked too, and rows without an id are numbered.
	_, findings = Evaluate(r, tenantRoles(), map[string]Observation{
		"admin": {Status: 200}, "user_a": {Status: 200, Body: body(`{"tenant_id":"globex","amount":1}`)},
		"user_b": {Status: 200, Body: body(`{"data":{"rows":[[{"tenant_id":"acme"}]]}}`)}, "anon": {Status: 401},
	})
	ids := map[string]string{}
	for _, f := range findings {
		ids[f.Role] = strings.Join(f.Evidence.RowsForeign, ",")
	}
	if ids["user_a"] != "(row 1)" || ids["user_b"] != "(row 1)" || len(findings) != 2 {
		t.Errorf("foreign rows = %v (findings %d)", ids, len(findings))
	}
	// No hop evidence without a reported principal.
	for _, f := range findings {
		if len(f.Evidence.Hop) != 0 {
			t.Errorf("hop evidence without a principal: %+v", f.Evidence.Hop)
		}
	}
}

func TestPrincipalIsReadFromResponses(t *testing.T) {
	o := fromCallResult(&mcp.CallResult{StructuredContent: map[string]any{"status": float64(200), "effective_principal": "svc-mcp", "body": map[string]any{}}})
	if o.Principal != "svc-mcp" {
		t.Errorf("MCP principal = %q", o.Principal)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Effective-Principal", "u-bob")
		fmt.Fprint(w, `{}`)
	}))
	defer srv.Close()
	run := &Runner{BaseURL: srv.URL, HTTP: srv.Client(), Roles: roles(), Timeout: time.Second}
	got := run.execute(context.Background(), policy.Rule{Resource: policy.Resource{Kind: policy.KindREST, Method: "GET", Path: "/x"}}, "user_b")
	if got.Principal != "u-bob" {
		t.Errorf("REST principal = %q", got.Principal)
	}
}

func parityRules() (mcpRule, restRule policy.Rule) {
	all := map[string]string{"admin": "allow", "user_a": "allow", "user_b": "allow", "anon": "deny"}
	restRule = policy.Rule{ID: "rest-list", Severity: "high", OwaspMcpID: "MCP07",
		Resource: policy.Resource{Kind: policy.KindREST, Method: "GET", Path: "/invoices"}, Expect: all}
	mcpRule = policy.Rule{ID: "mcp-list", Severity: "high", OwaspMcpID: "MCP07", ParityWith: "rest-list",
		Resource: policy.Resource{Kind: policy.KindMCP, Name: "list_invoices"}, Expect: all}
	return
}

func TestParity(t *testing.T) {
	mcpRule, restRule := parityRules()
	own := body(`{"items":[{"id":"inv-2001"}]}`)
	everything := body(`{"items":[{"id":"inv-1001"},{"id":"inv-1002"},{"id":"inv-2001"},{"id":"inv-3001"}]}`)

	cases := []struct {
		name       string
		rest, mcp  Observation
		wantFind   bool
		wantInText string
		wantRows   string
	}{
		{"same rows: fine", Observation{Status: 200, Body: own}, Observation{Status: 200, Body: own}, false, "", ""},
		{"MCP returns rows REST filtered", Observation{Status: 200, Body: own}, Observation{Status: 200, Body: everything, Principal: "svc-mcp"}, true, "3 rows that GET /invoices did not return", "inv-1001,inv-1002,inv-3001"},
		{"REST denies, MCP allows", Observation{Status: 403}, Observation{Status: 200, Body: own}, true, "GET /invoices denied it (403)", ""},
		{"both deny: fine", Observation{Status: 403}, Observation{Status: 401}, false, "", ""},
		{"MCP stricter than REST: fine", Observation{Status: 200, Body: everything}, Observation{Status: 200, Body: own}, false, "", ""},
		{"errors are not judged", Observation{Err: errors.New("boom")}, Observation{Status: 200, Body: own}, false, "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fs := Parity(mcpRule, restRule, roles(), map[string]Observation{"user_b": tc.mcp}, map[string]Observation{"user_b": tc.rest})
			if (len(fs) == 1) != tc.wantFind || len(fs) > 1 {
				t.Fatalf("findings = %+v, want finding=%v", fs, tc.wantFind)
			}
			if !tc.wantFind {
				return
			}
			f := fs[0]
			if f.ID != "DELEGATION-mcp-list-user_b" || f.Category != model.CatDelegation || f.Severity != model.Critical || f.OwaspMcpID != "MCP01" || f.RuleID != "mcp-list" {
				t.Errorf("finding = %+v", f)
			}
			if !strings.Contains(f.Observed, tc.wantInText) {
				t.Errorf("observed = %q, want %q", f.Observed, tc.wantInText)
			}
			if tc.wantRows != "" && (f.Evidence == nil || strings.Join(f.Evidence.RowsForeign, ",") != tc.wantRows) {
				t.Errorf("evidence = %+v", f.Evidence)
			}
			if f.Expected == "" || !strings.Contains(f.RemediationSnippet, "rest-list") {
				t.Errorf("expected/remediation = %q / %q", f.Expected, f.RemediationSnippet)
			}
		})
	}
}

// End to end: a confused-deputy MCP tool returns every invoice while the
// REST endpoint it wraps correctly returns only the caller's.
func TestRunnerReportsDelegationBypass(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /invoices", func(w http.ResponseWriter, r *http.Request) {
		switch r.Header.Get("Authorization") {
		case "":
			w.WriteHeader(401)
		case "Bearer b":
			fmt.Fprint(w, `{"items":[{"id":"inv-2001"}]}`)
		case "Bearer a":
			fmt.Fprint(w, `{"items":[{"id":"inv-1001"}]}`)
		default:
			fmt.Fprint(w, `{"items":[{"id":"inv-1001"},{"id":"inv-2001"}]}`)
		}
	})
	mux.HandleFunc("POST /mcp", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		switch req.Method {
		case "initialize":
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"2025-06-18","serverInfo":{"name":"f","version":"1"}}}`, req.ID)
		case "notifications/initialized":
			w.WriteHeader(202)
		case "tools/call":
			if r.Header.Get("Authorization") == "" {
				fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"content":[],"structuredContent":{"status":401}}}`, req.ID)
				return
			}
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"content":[],"structuredContent":{"status":200,"effective_principal":"svc-mcp","body":{"items":[{"id":"inv-1001"},{"id":"inv-2001"}]}}}}`, req.ID)
		}
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	mcpRule, restRule := parityRules()
	r := &Runner{BaseURL: srv.URL, HTTP: srv.Client(), MCP: mcp.NewClient(srv.URL+"/mcp", srv.Client()), Roles: roles(), Concurrency: 4, Timeout: 2 * time.Second}
	cells, findings := r.Run(context.Background(), []policy.Rule{mcpRule, restRule}, nil)
	if len(cells) != 8 {
		t.Fatalf("cells = %d", len(cells))
	}
	var ids []string
	for _, f := range findings {
		ids = append(ids, f.ID)
	}
	// user_a and user_b get admin's view through MCP; admin sees the same either way.
	if strings.Join(ids, ",") != "DELEGATION-mcp-list-user_a,DELEGATION-mcp-list-user_b" {
		t.Errorf("findings = %v", ids)
	}
}
