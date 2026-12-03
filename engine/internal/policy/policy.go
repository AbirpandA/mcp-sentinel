// Package policy loads the developer-supplied test policy (roles.yaml).
package policy

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

const (
	Allow = "allow"
	Deny  = "deny"

	KindREST = "rest"
	KindMCP  = "mcp_tool"

	LevelAnonymous = "anonymous"
	LevelUser      = "user"
	LevelAdmin     = "admin"
)

type Policy struct {
	Version int       `yaml:"version"`
	Target  Target    `yaml:"target"`
	Roles   Roles     `yaml:"roles"`
	Rules   []Rule    `yaml:"rules"`
	MCP     MCPConfig `yaml:"mcp"`
	Probes  Probes    `yaml:"probes"`
	Path    string    `yaml:"-"` // absolute path of the policy file
}

// Probes configures identity checks that aren't plain (rule x role) calls.
type Probes struct {
	SessionBinding *SessionBindingProbe `yaml:"session_binding"`
}

// SessionBindingProbe: open a stateful MCP session as OwnerRole, then replay
// its Mcp-Session-Id with AttackerRole's credentials. The server must refuse.
type SessionBindingProbe struct {
	MCPURL       string         `yaml:"mcp_url"` // stateful endpoint; default target.mcp_url
	OwnerRole    string         `yaml:"owner_role"`
	AttackerRole string         `yaml:"attacker_role"`
	Tool         string         `yaml:"tool"` // a read-only tool, e.g. whoami
	Arguments    map[string]any `yaml:"arguments"`
}

// OAuthTarget configures the token-audience probe: mint a token for
// ForeignResource as ClientRole and check that the MCP server rejects it.
type OAuthTarget struct {
	TokenURL        string `yaml:"token_url"`
	Resource        string `yaml:"resource"`
	ForeignResource string `yaml:"foreign_resource"`
	ClientRole      string `yaml:"client_role"`
	// Tool to call with each token. Needed when the server leaves discovery
	// (tools/list) open and enforces auth per tool; empty means tools/list.
	Tool string `yaml:"tool"`
}

type Target struct {
	BaseURL string       `yaml:"base_url"`
	MCPURL  string       `yaml:"mcp_url"`
	OpenAPI string       `yaml:"openapi"` // resolved relative to the policy file
	OAuth   *OAuthTarget `yaml:"oauth"`
}

type Auth struct {
	Type     string `yaml:"type"` // none | bearer | header
	Token    string `yaml:"token"`
	TokenEnv string `yaml:"token_env"`
	Header   string `yaml:"header"`
	Value    string `yaml:"value"`
}

type Role struct {
	Name        string `yaml:"-"`
	Description string `yaml:"description"`
	// Level is anonymous | user | admin. Defaults: auth none -> anonymous,
	// role named "admin" -> admin, otherwise user. Used for auto-generated rules
	// and remediation wording.
	Level string `yaml:"level"`
	Auth  Auth   `yaml:"auth"`
	// Attrs are facts about the test identity used by row-level checks,
	// e.g. {tenant: globex, user_id: u-bob}.
	Attrs map[string]string `yaml:"attrs"`
}

// Headers returns the HTTP headers that authenticate as this role.
func (r Role) Headers() map[string]string {
	switch r.Auth.Type {
	case "bearer":
		return map[string]string{"Authorization": "Bearer " + r.Auth.Token}
	case "header":
		return map[string]string{r.Auth.Header: r.Auth.Value}
	}
	return map[string]string{}
}

// Roles preserves declaration order, which drives matrix column order.
type Roles struct {
	Order  []string
	ByName map[string]Role
}

func (r *Roles) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind != yaml.MappingNode {
		return fmt.Errorf("roles: expected a mapping (line %d)", n.Line)
	}
	r.ByName = map[string]Role{}
	for i := 0; i+1 < len(n.Content); i += 2 {
		name := n.Content[i].Value
		var role Role
		if err := n.Content[i+1].Decode(&role); err != nil {
			return fmt.Errorf("roles.%s: %w", name, err)
		}
		role.Name = name
		r.Order = append(r.Order, name)
		r.ByName[name] = role
	}
	return nil
}

type Resource struct {
	Kind      string         `yaml:"kind"`
	Method    string         `yaml:"method"`
	Path      string         `yaml:"path"`
	Name      string         `yaml:"name"`
	Arguments map[string]any `yaml:"arguments"`
}

var pathParam = regexp.MustCompile(`\{([^}/]+)\}`)

// PathParams lists the {name} placeholders in a REST path template.
func PathParams(path string) []string {
	var out []string
	for _, m := range pathParam.FindAllStringSubmatch(path, -1) {
		out = append(out, m[1])
	}
	return out
}

// Label is the short, human-readable identity of the resource (template form).
func (r Resource) Label() string {
	if r.Kind == KindMCP {
		return "mcp:" + r.Name
	}
	return r.Method + " " + r.Path
}

type Rule struct {
	ID                      string            `yaml:"id"`
	Title                   string            `yaml:"title"`
	Resource                Resource          `yaml:"resource"`
	Params                  map[string]string `yaml:"params"`
	Expect                  map[string]string `yaml:"expect"`
	ForbiddenFields         []string          `yaml:"forbidden_fields"`
	ForbiddenFieldsAllRoles []string          `yaml:"forbidden_fields_all_roles"`
	Severity                string            `yaml:"severity"`
	OwaspMcpID              string            `yaml:"owasp_mcp_id"`
	RemediationHint         string            `yaml:"remediation_hint"`
	// RowOwner requires every row returned to an allowed role to belong to it.
	RowOwner *RowOwner `yaml:"row_owner"`
	// ParityWith (MCP rules only) names the REST rule this tool wraps; the tool
	// must never grant a role more than that REST endpoint does.
	ParityWith string `yaml:"parity_with"`
	// Unsafe must be set to run a REST rule with a non-GET/HEAD/OPTIONS method.
	Unsafe    bool `yaml:"unsafe"`
	Generated bool `yaml:"-"` // produced by the planner from OpenAPI x-required-role
}

// RowOwner: any returned object carrying Field must have the value of the
// caller's Attrs[EqualsRoleAttr]. ExemptRoles (e.g. a platform admin) may see
// every row.
type RowOwner struct {
	Field          string   `yaml:"field"`
	EqualsRoleAttr string   `yaml:"equals_role_attr"`
	ExemptRoles    []string `yaml:"exempt_roles"`
}

// Exempt reports whether role may see rows owned by anyone.
func (o *RowOwner) Exempt(role string) bool {
	for _, r := range o.ExemptRoles {
		if r == role {
			return true
		}
	}
	return false
}

// ConcretePath substitutes params into the REST path template.
func (r Rule) ConcretePath() string {
	return pathParam.ReplaceAllStringFunc(r.Resource.Path, func(m string) string {
		return r.Params[m[1:len(m)-1]]
	})
}

type MCPConfig struct {
	PinWithRole string   `yaml:"pin_with_role"`
	PinnedTools []string `yaml:"pinned_tools"`
	Drift       struct {
		Severity   string `yaml:"severity"`
		OwaspMcpID string `yaml:"owasp_mcp_id"`
	} `yaml:"drift"`
	Hygiene struct {
		DestructiveToolsRequireHint bool     `yaml:"destructive_tools_require_hint"`
		FlagDescriptionPatterns     []string `yaml:"flag_description_patterns"`
	} `yaml:"hygiene"`
}

// Load reads, defaults and validates a policy file.
func Load(path string) (*Policy, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(abs)
	if err != nil {
		return nil, fmt.Errorf("read policy: %w", err)
	}
	var p Policy
	if err := yaml.Unmarshal(raw, &p); err != nil {
		return nil, fmt.Errorf("parse policy %s: %w", path, err)
	}
	p.Path = abs
	if p.Target.OpenAPI != "" && !filepath.IsAbs(p.Target.OpenAPI) {
		p.Target.OpenAPI = filepath.Join(filepath.Dir(abs), p.Target.OpenAPI)
	}
	if err := p.normalize(); err != nil {
		return nil, fmt.Errorf("policy %s: %w", path, err)
	}
	return &p, nil
}

func (p *Policy) normalize() error {
	if len(p.Roles.Order) == 0 {
		return fmt.Errorf("no roles defined")
	}
	for _, name := range p.Roles.Order {
		r := p.Roles.ByName[name]
		switch r.Auth.Type {
		case "", "none":
			r.Auth.Type = "none"
		case "bearer":
			if r.Auth.TokenEnv != "" {
				r.Auth.Token = os.Getenv(r.Auth.TokenEnv)
				if r.Auth.Token == "" {
					return fmt.Errorf("role %s: env %s is empty", name, r.Auth.TokenEnv)
				}
			}
			if r.Auth.Token == "" {
				return fmt.Errorf("role %s: bearer auth needs token or token_env", name)
			}
		case "header":
			if r.Auth.Header == "" {
				return fmt.Errorf("role %s: header auth needs header", name)
			}
		default:
			return fmt.Errorf("role %s: unknown auth type %q", name, r.Auth.Type)
		}
		if r.Level == "" {
			switch {
			case r.Auth.Type == "none":
				r.Level = LevelAnonymous
			case name == "admin":
				r.Level = LevelAdmin
			default:
				r.Level = LevelUser
			}
		}
		if r.Level != LevelAnonymous && r.Level != LevelUser && r.Level != LevelAdmin {
			return fmt.Errorf("role %s: level must be anonymous, user or admin", name)
		}
		p.Roles.ByName[name] = r
	}

	seen := map[string]bool{}
	for i := range p.Rules {
		r := &p.Rules[i]
		if err := p.ValidateRule(r); err != nil {
			return err
		}
		if seen[r.ID] {
			return fmt.Errorf("duplicate rule id %q", r.ID)
		}
		seen[r.ID] = true
	}

	byID := map[string]*Rule{}
	for i := range p.Rules {
		byID[p.Rules[i].ID] = &p.Rules[i]
	}
	for _, r := range p.Rules {
		if r.ParityWith == "" {
			continue
		}
		if r.Resource.Kind != KindMCP {
			return fmt.Errorf("rule %s: parity_with is only valid on mcp_tool rules", r.ID)
		}
		twin, ok := byID[r.ParityWith]
		if !ok {
			return fmt.Errorf("rule %s: parity_with: unknown rule %q", r.ID, r.ParityWith)
		}
		if twin.Resource.Kind != KindREST {
			return fmt.Errorf("rule %s: parity_with must reference a rest rule (%s is %s)", r.ID, twin.ID, twin.Resource.Kind)
		}
	}
	if err := p.validateIdentityProbes(); err != nil {
		return err
	}

	if p.MCP.PinWithRole == "" {
		p.MCP.PinWithRole = p.Roles.Order[0]
	}
	if _, ok := p.Roles.ByName[p.MCP.PinWithRole]; !ok {
		return fmt.Errorf("mcp.pin_with_role: unknown role %q", p.MCP.PinWithRole)
	}
	if p.MCP.Drift.Severity == "" {
		p.MCP.Drift.Severity = "critical"
	}
	if p.MCP.Drift.OwaspMcpID == "" {
		p.MCP.Drift.OwaspMcpID = "MCP03"
	}
	for _, pat := range p.MCP.Hygiene.FlagDescriptionPatterns {
		if _, err := regexp.Compile(pat); err != nil {
			return fmt.Errorf("mcp.hygiene.flag_description_patterns: %w", err)
		}
	}
	return nil
}

func (p *Policy) validateIdentityProbes() error {
	if o := p.Target.OAuth; o != nil {
		if o.TokenURL == "" || o.Resource == "" || o.ForeignResource == "" {
			return fmt.Errorf("target.oauth needs token_url, resource and foreign_resource")
		}
		role, ok := p.Roles.ByName[o.ClientRole]
		if !ok {
			return fmt.Errorf("target.oauth.client_role: unknown role %q", o.ClientRole)
		}
		if role.Level == LevelAnonymous {
			return fmt.Errorf("target.oauth.client_role must be an authenticated role")
		}
	}
	if sb := p.Probes.SessionBinding; sb != nil {
		const where = "probes.session_binding"
		if sb.Tool == "" {
			return fmt.Errorf("%s.tool is required (a read-only tool such as whoami)", where)
		}
		for _, name := range []string{sb.OwnerRole, sb.AttackerRole} {
			if _, ok := p.Roles.ByName[name]; !ok {
				return fmt.Errorf("%s: unknown role %q", where, name)
			}
		}
		if sb.OwnerRole == sb.AttackerRole {
			return fmt.Errorf("%s: owner_role and attacker_role must differ", where)
		}
		if p.Roles.ByName[sb.OwnerRole].Level == LevelAnonymous || p.Roles.ByName[sb.AttackerRole].Level == LevelAnonymous {
			return fmt.Errorf("%s: owner_role and attacker_role must be authenticated roles", where)
		}
		if sb.Arguments == nil {
			sb.Arguments = map[string]any{}
		}
	}
	return nil
}

// ValidateRule applies defaults and checks a rule against the declared roles.
func (p *Policy) ValidateRule(r *Rule) error {
	if r.ID == "" {
		return fmt.Errorf("rule without id")
	}
	where := "rule " + r.ID
	switch r.Resource.Kind {
	case KindREST:
		r.Resource.Method = strings.ToUpper(r.Resource.Method)
		if r.Resource.Method == "" || !strings.HasPrefix(r.Resource.Path, "/") {
			return fmt.Errorf("%s: rest resource needs method and a path starting with /", where)
		}
		for _, name := range PathParams(r.Resource.Path) {
			if r.Params[name] == "" {
				return fmt.Errorf("%s: missing params.%s for path %s", where, name, r.Resource.Path)
			}
		}
	case KindMCP:
		if r.Resource.Name == "" {
			return fmt.Errorf("%s: mcp_tool resource needs name", where)
		}
		if r.Resource.Arguments == nil {
			r.Resource.Arguments = map[string]any{}
		}
	default:
		return fmt.Errorf("%s: resource.kind must be %q or %q", where, KindREST, KindMCP)
	}
	if len(r.Expect) == 0 {
		return fmt.Errorf("%s: expect is empty", where)
	}
	for role, v := range r.Expect {
		if _, ok := p.Roles.ByName[role]; !ok {
			return fmt.Errorf("%s: expect references unknown role %q", where, role)
		}
		if v != Allow && v != Deny {
			return fmt.Errorf("%s: expect.%s must be allow or deny", where, role)
		}
	}
	if r.Severity == "" {
		r.Severity = "medium"
	}
	switch r.Severity {
	case "critical", "high", "medium", "low", "info":
	default:
		return fmt.Errorf("%s: invalid severity %q", where, r.Severity)
	}
	if r.OwaspMcpID == "" {
		r.OwaspMcpID = "MCP07"
	}
	if o := r.RowOwner; o != nil {
		if o.Field == "" || o.EqualsRoleAttr == "" {
			return fmt.Errorf("%s: row_owner.field and row_owner.equals_role_attr are required", where)
		}
		for _, name := range o.ExemptRoles {
			if _, ok := p.Roles.ByName[name]; !ok {
				return fmt.Errorf("%s: row_owner.exempt_roles: unknown role %q", where, name)
			}
		}
		for role, v := range r.Expect {
			if v != Allow || o.Exempt(role) {
				continue
			}
			if p.Roles.ByName[role].Attrs[o.EqualsRoleAttr] == "" {
				return fmt.Errorf("%s: row_owner: role %s has no attrs.%s (add it, or list the role in exempt_roles)", where, role, o.EqualsRoleAttr)
			}
		}
	}
	if r.Title == "" {
		r.Title = r.Resource.Label()
	}
	return nil
}

// IsSafeMethod reports whether a REST method is read-only by HTTP semantics.
func IsSafeMethod(m string) bool {
	return m == "GET" || m == "HEAD" || m == "OPTIONS"
}
