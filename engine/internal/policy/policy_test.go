package policy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const sandboxPolicy = "../../../sandbox/roles.yaml"

func TestLoadSandboxPolicy(t *testing.T) {
	if _, err := os.Stat(sandboxPolicy); err != nil {
		t.Skip("sandbox policy not present")
	}
	p, err := Load(sandboxPolicy)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(p.Roles.Order, ","); got != "admin,user_a,user_b,unauthenticated" {
		t.Errorf("role order = %s", got)
	}
	levels := map[string]string{"admin": LevelAdmin, "user_a": LevelUser, "user_b": LevelUser, "unauthenticated": LevelAnonymous}
	for name, lvl := range levels {
		if p.Roles.ByName[name].Level != lvl {
			t.Errorf("%s level = %s, want %s", name, p.Roles.ByName[name].Level, lvl)
		}
	}
	// The demo policy grows with the sandbox; check the rules the demo relies
	// on rather than an exact count.
	ids := map[string]bool{}
	for _, r := range p.Rules {
		ids[r.ID] = true
	}
	for _, want := range []string{
		"rest-invoice-owner-only", "rest-admin-users", "rest-admin-payroll-export",
		"mcp-export-payroll-admin-only", "mcp-get-invoice-owner-only",
		"mcp-list-invoices-requires-auth", "mcp-search-invoices-requires-auth", "mcp-delete-employee-admin-only",
	} {
		if !ids[want] {
			t.Errorf("sandbox policy is missing rule %s", want)
		}
	}
	if !filepath.IsAbs(p.Target.OpenAPI) {
		t.Errorf("openapi path not resolved: %s", p.Target.OpenAPI)
	}
	if got := p.Rules[0].ConcretePath(); got != "/api/invoices/inv-1001" {
		t.Errorf("ConcretePath = %s", got)
	}
	if h := p.Roles.ByName["user_a"].Headers()["Authorization"]; h != "Bearer user-a-token" {
		t.Errorf("headers = %q", h)
	}
}

func TestValidationErrors(t *testing.T) {
	cases := map[string]string{
		"unknown role": `
roles: { admin: { auth: { type: bearer, token: x } } }
rules:
  - id: r1
    resource: { kind: rest, method: GET, path: /a }
    expect: { ghost: allow }`,
		"missing path param": `
roles: { admin: { auth: { type: bearer, token: x } } }
rules:
  - id: r1
    resource: { kind: rest, method: GET, path: "/a/{id}" }
    expect: { admin: allow }`,
		"bad verdict": `
roles: { admin: { auth: { type: bearer, token: x } } }
rules:
  - id: r1
    resource: { kind: mcp_tool, name: t }
    expect: { admin: maybe }`,
		"duplicate id": `
roles: { admin: { auth: { type: none } } }
rules:
  - { id: r1, resource: { kind: mcp_tool, name: t }, expect: { admin: allow } }
  - { id: r1, resource: { kind: mcp_tool, name: t }, expect: { admin: allow } }`,
		"bearer without token": `
roles: { admin: { auth: { type: bearer } } }`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "roles.yaml")
			if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := Load(path); err == nil {
				t.Fatal("expected a validation error")
			}
		})
	}
}

func TestTokenEnv(t *testing.T) {
	t.Setenv("SENTINEL_TEST_TOKEN", "from-env")
	path := filepath.Join(t.TempDir(), "roles.yaml")
	os.WriteFile(path, []byte(`roles: { admin: { auth: { type: bearer, token_env: SENTINEL_TEST_TOKEN } } }`), 0o600)
	p, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := p.Roles.ByName["admin"].Headers()["Authorization"]; got != "Bearer from-env" {
		t.Errorf("got %q", got)
	}
}

func loadString(t *testing.T, body string) (*Policy, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "roles.yaml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return Load(path)
}

const identityPolicy = `
target:
  base_url: http://localhost:4000
  mcp_url: http://localhost:4000/mcp
  oauth:
    token_url: http://localhost:4000/oauth/token
    resource: http://localhost:4000/mcp
    foreign_resource: http://localhost:4000/other-api
    client_role: user_b
roles:
  admin:  { auth: { type: bearer, token: a } }
  user_a: { auth: { type: bearer, token: ua }, attrs: { tenant: acme, user_id: u-alice } }
  user_b: { auth: { type: bearer, token: ub }, attrs: { tenant: globex, user_id: u-bob } }
  anon:   { auth: { type: none } }
rules:
  - id: rest-list
    resource: { kind: rest, method: GET, path: /api/invoices }
    expect: { admin: allow, user_a: allow, user_b: allow, anon: deny }
    row_owner: { field: owner_id, equals_role_attr: user_id, exempt_roles: [admin] }
  - id: mcp-list
    resource: { kind: mcp_tool, name: list_invoices }
    expect: { admin: allow, user_a: allow, user_b: allow, anon: deny }
    row_owner: { field: owner_id, equals_role_attr: user_id, exempt_roles: [admin] }
    parity_with: rest-list
probes:
  session_binding:
    mcp_url: http://localhost:4000/mcp/stateful
    owner_role: user_a
    attacker_role: user_b
    tool: whoami
`

func TestIdentityFieldsParse(t *testing.T) {
	p, err := loadString(t, identityPolicy)
	if err != nil {
		t.Fatal(err)
	}
	if got := p.Roles.ByName["user_b"].Attrs["tenant"]; got != "globex" {
		t.Errorf("user_b tenant attr = %q", got)
	}
	ro := p.Rules[0].RowOwner
	if ro == nil || ro.Field != "owner_id" || ro.EqualsRoleAttr != "user_id" || len(ro.ExemptRoles) != 1 {
		t.Errorf("row_owner = %+v", ro)
	}
	if p.Rules[1].ParityWith != "rest-list" {
		t.Errorf("parity_with = %q", p.Rules[1].ParityWith)
	}
	if o := p.Target.OAuth; o == nil || o.ClientRole != "user_b" || o.ForeignResource != "http://localhost:4000/other-api" {
		t.Errorf("oauth = %+v", o)
	}
	sb := p.Probes.SessionBinding
	if sb == nil || sb.OwnerRole != "user_a" || sb.AttackerRole != "user_b" || sb.Tool != "whoami" || sb.MCPURL != "http://localhost:4000/mcp/stateful" {
		t.Errorf("session_binding = %+v", sb)
	}
	if sb.Arguments == nil {
		t.Error("session_binding.arguments should default to an empty object")
	}
	if !p.Rules[0].RowOwner.Exempt("admin") || p.Rules[0].RowOwner.Exempt("user_a") {
		t.Error("Exempt() wrong")
	}
}

func TestIdentityFieldValidation(t *testing.T) {
	cases := map[string]struct{ from, to, want string }{
		"row_owner without field":          {"row_owner: { field: owner_id, equals_role_attr: user_id, exempt_roles: [admin] }\n  - id: mcp-list", "row_owner: { equals_role_attr: user_id, exempt_roles: [admin] }\n  - id: mcp-list", "row_owner.field"},
		"row_owner attr missing on a role": {"user_b: { auth: { type: bearer, token: ub }, attrs: { tenant: globex, user_id: u-bob } }", "user_b: { auth: { type: bearer, token: ub }, attrs: { tenant: globex } }", `role user_b has no attrs.user_id`},
		"row_owner unknown exempt role":    {"exempt_roles: [admin] }\n  - id: mcp-list", "exempt_roles: [root] }\n  - id: mcp-list", `exempt_roles: unknown role "root"`},
		"parity_with unknown rule":         {"parity_with: rest-list", "parity_with: rest-ghost", `parity_with: unknown rule "rest-ghost"`},
		"parity_with must point to REST":   {"parity_with: rest-list", "parity_with: mcp-list", "parity_with must reference a rest rule"},
		"oauth unknown client role":        {"client_role: user_b", "client_role: ghost", `target.oauth.client_role: unknown role "ghost"`},
		"oauth missing foreign resource":   {"    foreign_resource: http://localhost:4000/other-api\n", "", "target.oauth needs token_url, resource and foreign_resource"},
		"session probe same roles":         {"attacker_role: user_b", "attacker_role: user_a", "owner_role and attacker_role must differ"},
		"session probe anonymous attacker": {"attacker_role: user_b", "attacker_role: anon", "must be authenticated roles"},
		"session probe unknown owner":      {"owner_role: user_a", "owner_role: ghost", `unknown role "ghost"`},
		"session probe without tool":       {"    tool: whoami\n", "", "probes.session_binding.tool"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			body := strings.Replace(identityPolicy, tc.from, tc.to, 1)
			if body == identityPolicy {
				t.Fatalf("test setup: %q not found in policy", tc.from)
			}
			_, err := loadString(t, body)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want it to contain %q", err, tc.want)
			}
		})
	}
}

func TestParityRuleMustBeMCP(t *testing.T) {
	body := strings.Replace(identityPolicy, "    row_owner: { field: owner_id, equals_role_attr: user_id, exempt_roles: [admin] }\n  - id: mcp-list",
		"    row_owner: { field: owner_id, equals_role_attr: user_id, exempt_roles: [admin] }\n    parity_with: rest-list\n  - id: mcp-list", 1)
	if _, err := loadString(t, body); err == nil || !strings.Contains(err.Error(), "parity_with is only valid on mcp_tool rules") {
		t.Errorf("err = %v", err)
	}
}

func TestOAuthToolParses(t *testing.T) {
	body := strings.Replace(identityPolicy, "    client_role: user_b\n", "    client_role: user_b\n    tool: whoami\n", 1)
	p, err := loadString(t, body)
	if err != nil {
		t.Fatal(err)
	}
	if p.Target.OAuth.Tool != "whoami" {
		t.Errorf("oauth.tool = %q", p.Target.OAuth.Tool)
	}
}
