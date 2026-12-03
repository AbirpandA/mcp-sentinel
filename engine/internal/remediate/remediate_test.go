package remediate

import (
	"strings"
	"testing"

	"github.com/AbirpandA/mcp-sentinel/engine/internal/policy"
)

func testRoles() policy.Roles {
	return policy.Roles{
		Order: []string{"admin", "user_a", "user_b", "unauthenticated"},
		ByName: map[string]policy.Role{
			"admin":           {Name: "admin", Level: policy.LevelAdmin},
			"user_a":          {Name: "user_a", Level: policy.LevelUser},
			"user_b":          {Name: "user_b", Level: policy.LevelUser},
			"unauthenticated": {Name: "unauthenticated", Level: policy.LevelAnonymous},
		},
	}
}

var (
	ownerOnly = map[string]string{"admin": policy.Allow, "user_a": policy.Allow, "user_b": policy.Deny, "unauthenticated": policy.Deny}
	adminOnly = map[string]string{"admin": policy.Allow, "user_a": policy.Deny, "user_b": policy.Deny, "unauthenticated": policy.Deny}
	anyUser   = map[string]string{"admin": policy.Allow, "user_a": policy.Allow, "user_b": policy.Allow, "unauthenticated": policy.Deny}
)

func TestAuthzPicksFixByShape(t *testing.T) {
	cases := []struct {
		name       string
		rule       policy.Rule
		denied     string
		want       []string
		wantAbsent []string
	}{
		{
			name:   "REST ownership (BOLA) for a user",
			rule:   policy.Rule{ID: "r", Expect: ownerOnly, Resource: policy.Resource{Kind: policy.KindREST, Method: "GET", Path: "/api/invoices/{id}"}},
			denied: "user_b",
			want:   []string{"BOLA / IDOR", `router.get("/api/invoices/:id"`, "req.params.id", "record.owner_id !== req.user.id"},
		},
		{
			name:   "REST role check (BFLA)",
			rule:   policy.Rule{ID: "r", Expect: adminOnly, Resource: policy.Resource{Kind: policy.KindREST, Method: "GET", Path: "/api/admin/users"}},
			denied: "user_a",
			want:   []string{"(BFLA)", `router.get("/api/admin/users", requireRole("admin")`},
		},
		{
			name:   "REST missing authentication",
			rule:   policy.Rule{ID: "r", Expect: anyUser, Resource: policy.Resource{Kind: policy.KindREST, Method: "GET", Path: "/api/me"}},
			denied: "unauthenticated",
			want:   []string{"missing authentication", `router.get("/api/me", requireAuth, handler)`},
		},
		{
			name:       "MCP role check",
			rule:       policy.Rule{ID: "r", Expect: adminOnly, Resource: policy.Resource{Kind: policy.KindMCP, Name: "export_payroll"}},
			denied:     "user_a",
			want:       []string{`server.registerTool("export_payroll"`, `if (!["admin"].includes(caller.role))`, "verifyBearer"},
			wantAbsent: []string{"owner_id"},
		},
		{
			name:   "MCP ownership for a user",
			rule:   policy.Rule{ID: "r", Expect: ownerOnly, Resource: policy.Resource{Kind: policy.KindMCP, Name: "get_invoice"}},
			denied: "user_b",
			want:   []string{`server.registerTool("get_invoice"`, "record.owner_id !== caller.id"},
		},
		{
			name:       "MCP anonymous caller gets a role check, not ownership",
			rule:       policy.Rule{ID: "r", Expect: ownerOnly, Resource: policy.Resource{Kind: policy.KindMCP, Name: "get_invoice"}},
			denied:     "unauthenticated",
			want:       []string{`if (!["admin", "user"].includes(caller.role))`},
			wantAbsent: []string{"owner_id"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := Authz(tc.rule, testRoles(), tc.denied)
			for _, w := range tc.want {
				if !strings.Contains(got, w) {
					t.Errorf("snippet missing %q\n%s", w, got)
				}
			}
			for _, w := range tc.wantAbsent {
				if strings.Contains(got, w) {
					t.Errorf("snippet unexpectedly contains %q\n%s", w, got)
				}
			}
		})
	}
}

func TestPolicyHintIsPrepended(t *testing.T) {
	rule := policy.Rule{ID: "r", Expect: adminOnly, RemediationHint: "Check the role.",
		Resource: policy.Resource{Kind: policy.KindREST, Method: "GET", Path: "/api/admin/users"}}
	for name, got := range map[string]string{
		"Authz":       Authz(rule, testRoles(), "user_a"),
		"LeakAllowed": LeakAllowed(rule, []string{"salary_cents"}),
		"LeakDenied":  LeakDenied(rule),
	} {
		if !strings.HasPrefix(got, "// Policy hint: Check the role.\n") {
			t.Errorf("%s: hint not prepended:\n%s", name, got)
		}
	}
	rule.RemediationHint = ""
	if strings.Contains(Authz(rule, testRoles(), "user_a"), "Policy hint") {
		t.Error("empty hint should add nothing")
	}
}

func TestOtherSnippetsNameTheirSubject(t *testing.T) {
	rule := policy.Rule{ID: "rest-x", Resource: policy.Resource{Kind: policy.KindREST, Method: "GET", Path: "/api/x"}}
	cases := map[string]struct {
		got  string
		want []string
	}{
		"LeakAllowed":     {LeakAllowed(rule, []string{"salary_cents", "bank"}), []string{`"salary_cents", "bank"`, "allow-list"}},
		"LeakDenied":      {LeakDenied(rule), []string{"Denials must not carry resource data", "403"}},
		"Mismatch":        {Mismatch(rule, "user_a"), []string{`Role "user_a"`, "GET /api/x", `rule "rest-x"`}},
		"Drift":           {Drift("get_invoice"), []string{`"get_invoice"`, "--repin", "--fail-on critical"}},
		"NewTool":         {NewTool("t1"), []string{`"t1"`, "pinned_tools"}},
		"RemovedTool":     {RemovedTool("t2"), []string{`"t2"`, "--repin"}},
		"Poisoning":       {Poisoning("t3"), []string{`registerTool("t3"`, "ignore previous instructions"}},
		"DestructiveHint": {DestructiveHint("t4"), []string{`registerTool("t4"`, "destructiveHint: true"}},
		"Coverage":        {Coverage("GET /api/y"), []string{"GET /api/y has no authorization rule"}},
	}
	for name, tc := range cases {
		for _, w := range tc.want {
			if !strings.Contains(tc.got, w) {
				t.Errorf("%s: missing %q\n%s", name, w, tc.got)
			}
		}
	}
}

func TestExpressPath(t *testing.T) {
	for in, want := range map[string]string{
		"/api/invoices/{id}": "/api/invoices/:id",
		"/api/a/{x}/b/{y}":   "/api/a/:x/b/:y",
		"/api/plain":         "/api/plain",
	} {
		if got := expressPath(in); got != want {
			t.Errorf("expressPath(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCrossTenantNamesTheScope(t *testing.T) {
	mcpRule := policy.Rule{ID: "m", Resource: policy.Resource{Kind: policy.KindMCP, Name: "search_invoices"}}
	got := CrossTenant(mcpRule, "tenant_id", "tenant")
	for _, want := range []string{"MCP tool search_invoices", "tenant_id: caller.tenant", "RFC 8693", "never with a shared service account"} {
		if !strings.Contains(got, want) {
			t.Errorf("MCP snippet missing %q:\n%s", want, got)
		}
	}
	restRule := policy.Rule{ID: "r", RemediationHint: "Scope by tenant.", Resource: policy.Resource{Kind: policy.KindREST, Method: "GET", Path: "/api/invoices/search"}}
	got = CrossTenant(restRule, "tenant_id", "tenant")
	if !strings.HasPrefix(got, "// Policy hint: Scope by tenant.") || !strings.Contains(got, "GET /api/invoices/search") {
		t.Errorf("REST snippet:\n%s", got)
	}
}

func TestDelegationNamesBothTwins(t *testing.T) {
	m := policy.Rule{ID: "mcp-list", Resource: policy.Resource{Kind: policy.KindMCP, Name: "list_invoices"}}
	r := policy.Rule{ID: "rest-list", Resource: policy.Resource{Kind: policy.KindREST, Method: "GET", Path: "/api/invoices"}}
	got := Delegation(m, r)
	for _, want := range []string{`"list_invoices"`, "GET /api/invoices", "rule rest-list", "RFC 8693", `callApi("/api/invoices"`} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q:\n%s", want, got)
		}
	}
}

func TestSessionBindingSnippet(t *testing.T) {
	got := SessionBinding()
	for _, want := range []string{"ownerSub", "every* request", "CVE-2026-52869", "404"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q", want)
		}
	}
}

func TestAudienceSnippets(t *testing.T) {
	if got := TokenAudience("http://x/mcp"); !strings.Contains(got, `audience: "http://x/mcp"`) || !strings.Contains(got, "CVE-2026-111771") {
		t.Errorf("TokenAudience:\n%s", got)
	}
	if got := ProtectedResourceMetadata("http://x/mcp"); !strings.Contains(got, `resource: "http://x/mcp"`) || !strings.Contains(got, "authorization_servers") {
		t.Errorf("ProtectedResourceMetadata:\n%s", got)
	}
}
