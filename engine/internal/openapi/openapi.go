// Package openapi is a deliberately small OpenAPI 3.x reader: it extracts the
// operations the planner needs (method, path, operationId, x-required-role,
// x-sentinel-skip and path-parameter examples) and nothing else.
package openapi

import (
	"fmt"
	"os"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

type Param struct {
	Name     string
	In       string
	Required bool
	Example  string // "" when the spec gives none
}

type Operation struct {
	Method       string // upper case
	Path         string // template, e.g. /api/invoices/{id}
	OperationID  string
	RequiredRole string // x-required-role, e.g. public | user | admin | owner-or-admin
	Skip         bool   // x-sentinel-skip
	Params       []Param
}

// Key identifies an operation by method + template path.
func (o Operation) Key() string { return o.Method + " " + o.Path }

// PathExample returns the example value for a path parameter, or "".
func (o Operation) PathExample(name string) string {
	for _, p := range o.Params {
		if p.In == "path" && p.Name == name {
			return p.Example
		}
	}
	return ""
}

type rawParam struct {
	Name     string `yaml:"name"`
	In       string `yaml:"in"`
	Required bool   `yaml:"required"`
	Example  any    `yaml:"example"`
	Schema   struct {
		Example any `yaml:"example"`
	} `yaml:"schema"`
}

type rawOp struct {
	OperationID  string     `yaml:"operationId"`
	RequiredRole string     `yaml:"x-required-role"`
	Skip         bool       `yaml:"x-sentinel-skip"`
	Parameters   []rawParam `yaml:"parameters"`
}

var methods = map[string]bool{"get": true, "put": true, "post": true, "delete": true, "patch": true, "head": true, "options": true, "trace": true}

// Load parses an OpenAPI 3.x YAML or JSON document. Operations are returned
// sorted by path, then method, so planning is deterministic.
func Load(path string) ([]Operation, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read openapi: %w", err)
	}
	var doc struct {
		OpenAPI string                          `yaml:"openapi"`
		Paths   map[string]map[string]yaml.Node `yaml:"paths"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parse openapi %s: %w", path, err)
	}
	if !strings.HasPrefix(doc.OpenAPI, "3.") {
		return nil, fmt.Errorf("openapi %s: only OpenAPI 3.x is supported (got %q)", path, doc.OpenAPI)
	}

	var ops []Operation
	for p, item := range doc.Paths {
		var shared []rawParam
		if n, ok := item["parameters"]; ok {
			if err := n.Decode(&shared); err != nil {
				return nil, fmt.Errorf("openapi %s parameters: %w", p, err)
			}
		}
		for m, node := range item {
			if !methods[m] {
				continue
			}
			var ro rawOp
			if err := node.Decode(&ro); err != nil {
				return nil, fmt.Errorf("openapi %s %s: %w", m, p, err)
			}
			op := Operation{
				Method:       strings.ToUpper(m),
				Path:         p,
				OperationID:  ro.OperationID,
				RequiredRole: ro.RequiredRole,
				Skip:         ro.Skip,
			}
			for _, rp := range mergeParams(shared, ro.Parameters) {
				ex := rp.Example
				if ex == nil {
					ex = rp.Schema.Example
				}
				var exs string
				if ex != nil {
					exs = fmt.Sprint(ex)
				}
				op.Params = append(op.Params, Param{Name: rp.Name, In: rp.In, Required: rp.Required, Example: exs})
			}
			if op.OperationID == "" {
				op.OperationID = strings.ToLower(op.Method) + strings.NewReplacer("/", "_", "{", "", "}", "").Replace(p)
			}
			ops = append(ops, op)
		}
	}
	sort.Slice(ops, func(i, j int) bool {
		if ops[i].Path != ops[j].Path {
			return ops[i].Path < ops[j].Path
		}
		return ops[i].Method < ops[j].Method
	})
	return ops, nil
}

// mergeParams applies OpenAPI override semantics: operation-level params
// replace path-level params with the same name+in.
func mergeParams(shared, own []rawParam) []rawParam {
	out := append([]rawParam{}, own...)
	for _, s := range shared {
		dup := false
		for _, o := range own {
			if o.Name == s.Name && o.In == s.In {
				dup = true
				break
			}
		}
		if !dup {
			out = append(out, s)
		}
	}
	return out
}
