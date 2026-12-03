package probes

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/AbirpandA/mcp-sentinel/engine/internal/model"
	"github.com/AbirpandA/mcp-sentinel/engine/internal/policy"
)

type authServer struct {
	acceptForeign bool // vulnerable: no audience check
	prm           string
	discoveryOpen bool // like the sandbox: initialize/tools/list need no token
}

// start serves /oauth/token, PRM metadata and /mcp. Tokens are "tok|<sub>|<aud>".
func (a authServer) start(t *testing.T) (*httptest.Server, string) {
	t.Helper()
	mux := http.NewServeMux()
	var base string
	mux.HandleFunc("POST /oauth/token", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tb" {
			w.WriteHeader(401)
			return
		}
		var req struct{ Resource string }
		_ = json.NewDecoder(r.Body).Decode(&req)
		fmt.Fprintf(w, `{"access_token":"tok|u-bob|%s","token_type":"Bearer","expires_in":300}`, req.Resource)
	})
	if a.prm != "" {
		mux.HandleFunc("GET /.well-known/oauth-protected-resource/mcp", func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprint(w, strings.ReplaceAll(a.prm, "BASE", base))
		})
	}
	mux.HandleFunc("POST /mcp", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		sub := ""
		if parts := strings.Split(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "), "|"); len(parts) == 3 && parts[0] == "tok" {
			if parts[2] == base+"/mcp" || a.acceptForeign {
				sub = parts[1]
			}
		}
		isTool := req.Method == "tools/call"
		if sub == "" && (isTool || !a.discoveryOpen) && !(a.discoveryOpen && isTool) {
			w.WriteHeader(401)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch req.Method {
		case "initialize":
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"2025-06-18","serverInfo":{"name":"f","version":"1"}}}`, req.ID)
		case "notifications/initialized":
			w.WriteHeader(202)
		case "tools/list":
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"tools":[]}}`, req.ID)
		case "tools/call":
			if sub == "" {
				fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"content":[],"structuredContent":{"status":401}}}`, req.ID)
				return
			}
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"content":[],"structuredContent":{"status":200,"body":{"id":%q}}}}`, req.ID, sub)
		}
	})
	srv := httptest.NewServer(mux)
	base = srv.URL
	t.Cleanup(srv.Close)
	return srv, base
}

const goodPRM = `{"resource":"BASE/mcp","authorization_servers":["BASE"]}`

func oauthCfg(base, tool string) *policy.OAuthTarget {
	return &policy.OAuthTarget{TokenURL: base + "/oauth/token", Resource: base + "/mcp", ForeignResource: base + "/other-api", ClientRole: "user_b", Tool: tool}
}

func byRule(cells []model.Cell) map[string]model.Cell {
	out := map[string]model.Cell{}
	for _, c := range cells {
		out[c.RuleID] = c
	}
	return out
}

func TestAudienceDetectsForeignTokenAccepted(t *testing.T) {
	for _, tc := range []struct {
		name string
		srv  authServer
		tool string
	}{
		{"tool call (discovery open)", authServer{acceptForeign: true, prm: goodPRM, discoveryOpen: true}, "whoami"},
		{"transport-level auth", authServer{acceptForeign: true, prm: goodPRM}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, base := tc.srv.start(t)
			res := Audience(context.Background(), srv.Client(), base+"/mcp", oauthCfg(base, tc.tool), testRoles(), 2*time.Second)
			if len(res.Errors) != 0 || len(res.Findings) != 1 {
				t.Fatalf("errors %v findings %+v", res.Errors, res.Findings)
			}
			f := res.Findings[0]
			if f.ID != "AUDIENCE-foreign-token-accepted" || f.Category != model.CatTokenAudience || f.Severity != model.High || f.OwaspMcpID != "MCP01" {
				t.Errorf("finding = %+v", f)
			}
			if !strings.Contains(f.Observed, "/other-api") || !strings.Contains(f.Expected, "/mcp") || f.RemediationSnippet == "" {
				t.Errorf("expected/observed = %q / %q", f.Expected, f.Observed)
			}
			cells := byRule(res.Cells)
			if c := cells["probe-audience-own-token"]; c.Verdict != model.Pass || c.Expected != "allow" || c.Role != "user_b" {
				t.Errorf("own-token cell = %+v", c)
			}
			if c := cells["probe-audience-foreign-token"]; c.Verdict != model.Fail || c.Expected != "deny" {
				t.Errorf("foreign-token cell = %+v", c)
			}
		})
	}
}

func TestAudiencePassesWhenChecked(t *testing.T) {
	for _, tc := range []struct {
		name string
		srv  authServer
		tool string
	}{
		{"tool call (discovery open)", authServer{prm: goodPRM, discoveryOpen: true}, "whoami"},
		{"transport-level auth", authServer{prm: goodPRM}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, base := tc.srv.start(t)
			res := Audience(context.Background(), srv.Client(), base+"/mcp", oauthCfg(base, tc.tool), testRoles(), 2*time.Second)
			if len(res.Errors) != 0 || len(res.Findings) != 0 {
				t.Fatalf("errors %v findings %+v", res.Errors, res.Findings)
			}
			if c := byRule(res.Cells)["probe-audience-foreign-token"]; c.Verdict != model.Pass || c.Status != 401 {
				t.Errorf("foreign-token cell = %+v", c)
			}
		})
	}
}

func TestAudienceMetadataProblems(t *testing.T) {
	cases := map[string]struct{ prm, want string }{
		"missing":         {"", "no protected-resource metadata"},
		"wrong resource":  {`{"resource":"BASE/elsewhere","authorization_servers":["BASE"]}`, `resource "BASE/elsewhere"`},
		"no auth servers": {`{"resource":"BASE/mcp","authorization_servers":[]}`, "no authorization_servers"},
		"not json":        {`<html>`, "not valid JSON"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			srv, base := authServer{prm: tc.prm, discoveryOpen: true}.start(t)
			res := Audience(context.Background(), srv.Client(), base+"/mcp", oauthCfg(base, "whoami"), testRoles(), 2*time.Second)
			var f *model.Finding
			for i := range res.Findings {
				if res.Findings[i].ID == "AUDIENCE-metadata" {
					f = &res.Findings[i]
				}
			}
			want := strings.ReplaceAll(tc.want, "BASE", base)
			if f == nil || f.Severity != model.Medium || f.Category != model.CatTokenAudience || !strings.Contains(f.Observed, want) {
				t.Errorf("metadata finding = %+v, want observed containing %q", f, want)
			}
		})
	}
}

func TestAudienceCannotProveWithoutWorkingOwnToken(t *testing.T) {
	srv, base := authServer{prm: goodPRM, discoveryOpen: true}.start(t)
	cfg := oauthCfg(base, "whoami")
	cfg.ClientRole = "user_a" // token endpoint rejects user_a's credentials
	res := Audience(context.Background(), srv.Client(), base+"/mcp", cfg, testRoles(), 2*time.Second)
	if len(res.Errors) != 1 || !strings.Contains(res.Errors[0], "mint") {
		t.Fatalf("errors = %v", res.Errors)
	}
	for _, c := range res.Cells {
		if c.Verdict == model.Pass && c.RuleID == "probe-audience-foreign-token" {
			t.Error("foreign-token cell passed although the probe couldn't run")
		}
	}
}
