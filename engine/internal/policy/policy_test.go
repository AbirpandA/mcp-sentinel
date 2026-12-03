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
