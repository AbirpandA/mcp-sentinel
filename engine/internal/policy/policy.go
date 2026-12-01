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
	Path    string    `yaml:"-"` // absolute path of the policy file
}

type Target struct {
	BaseURL string `yaml:"base_url"`
	MCPURL  string `yaml:"mcp_url"`
	OpenAPI string `yaml:"openapi"` // resolved relative to the policy file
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
	// Unsafe must be set to run a REST rule with a non-GET/HEAD/OPTIONS method.
	Unsafe    bool `yaml:"unsafe"`
	Generated bool `yaml:"-"` // produced by the planner from OpenAPI x-required-role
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
	if r.Title == "" {
		r.Title = r.Resource.Label()
	}
	return nil
}

// IsSafeMethod reports whether a REST method is read-only by HTTP semantics.
func IsSafeMethod(m string) bool {
	return m == "GET" || m == "HEAD" || m == "OPTIONS"
}
