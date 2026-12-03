// Package remediate produces copy-pasteable fix snippets (Express + MCP
// TypeScript SDK flavoured, matching the demo target) for each finding type.
package remediate

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/AbirpandA/mcp-sentinel/engine/internal/policy"
)

var braceParam = regexp.MustCompile(`\{([^}/]+)\}`)

func expressPath(p string) string { return braceParam.ReplaceAllString(p, ":$1") }

func hint(rule policy.Rule) string {
	if rule.RemediationHint == "" {
		return ""
	}
	return "// Policy hint: " + rule.RemediationHint + "\n"
}

// allowedLevels returns the role levels the rule allows, e.g. ["admin","user"].
func allowedLevels(rule policy.Rule, roles policy.Roles) (levels []string, userAllowed bool) {
	seen := map[string]bool{}
	for _, name := range roles.Order {
		if rule.Expect[name] != policy.Allow {
			continue
		}
		lvl := roles.ByName[name].Level
		if lvl == policy.LevelUser {
			userAllowed = true
		}
		if !seen[lvl] {
			seen[lvl] = true
			levels = append(levels, lvl)
		}
	}
	return levels, userAllowed
}

func quoteList(xs []string) string {
	q := make([]string, len(xs))
	for i, x := range xs {
		q[i] = fmt.Sprintf("%q", x)
	}
	return strings.Join(q, ", ")
}

// Authz returns a fix for a role that was permitted where the policy says deny.
func Authz(rule policy.Rule, roles policy.Roles, deniedRole string) string {
	levels, userAllowed := allowedLevels(rule, roles)
	anon := roles.ByName[deniedRole].Level == policy.LevelAnonymous
	ownership := userAllowed && len(policy.PathParams(rule.Resource.Path)) > 0

	if rule.Resource.Kind == policy.KindMCP {
		var check string
		switch {
		case userAllowed && !anon:
			check = "  // Object-level check: the caller must own the requested record (or be admin).\n" +
				"  const record = await loadRecord(args);\n" +
				"  if (caller.role !== \"admin\" && record.owner_id !== caller.id) return deny(403, \"forbidden\");\n"
		default:
			check = fmt.Sprintf("  if (![%s].includes(caller.role)) return deny(403, \"forbidden\");\n", quoteList(levels))
		}
		return hint(rule) + fmt.Sprintf(`// MCP TypeScript SDK: authorize inside the tool handler. Discovery is not authorization.
server.registerTool(%q, toolConfig, async (args, extra) => {
  const caller = await verifyBearer(extra.authInfo); // validate signature, audience and expiry
  if (!caller) return deny(401, "unauthenticated");
%s  return handle(args, caller);
});

const deny = (status: number, error: string) => ({
  isError: true,
  content: [{ type: "text", text: JSON.stringify({ status, error }) }],
  structuredContent: { status, error },
});`, rule.Resource.Name, check)
	}

	path := expressPath(rule.Resource.Path)
	method := strings.ToLower(rule.Resource.Method)
	switch {
	case anon && !ownership:
		return hint(rule) + fmt.Sprintf(`// Express: require a valid identity before the handler runs (missing authentication)
const requireAuth: RequestHandler = (req, res, next) => {
  if (!req.user) return res.status(401).json({ error: "unauthorized" });
  next();
};
router.%s(%q, requireAuth, handler);`, method, path)
	case ownership:
		param := policy.PathParams(rule.Resource.Path)[0]
		return hint(rule) + fmt.Sprintf(`// Express: enforce object ownership on every read, not just authentication (BOLA / IDOR)
router.%s(%q, requireAuth, async (req, res) => {
  const record = await repo.findById(req.params.%s);
  if (!record) return res.status(404).json({ error: "not_found" });
  if (req.user.role !== "admin" && record.owner_id !== req.user.id) {
    return res.status(403).json({ error: "forbidden" }); // or 404 to avoid confirming existence
  }
  res.json(record);
});`, method, path, param)
	default:
		return hint(rule) + fmt.Sprintf(`// Express: check the caller's role, not only that they are logged in (BFLA)
const requireRole = (...allowed: string[]): RequestHandler => (req, res, next) => {
  if (!req.user) return res.status(401).json({ error: "unauthorized" });
  if (!allowed.includes(req.user.role)) return res.status(403).json({ error: "forbidden" });
  next();
};
router.%s(%q, requireRole(%s), handler);`, method, path, quoteList(levels))
	}
}

// CrossTenant fixes a resource that returns rows owned by other tenants/users.
func CrossTenant(rule policy.Rule, field, attr string) string {
	where := "the query behind " + rule.Resource.Label()
	if rule.Resource.Kind == policy.KindMCP {
		where = "the backend call made by MCP tool " + rule.Resource.Name
	}
	return hint(rule) + fmt.Sprintf(`// Scope %s to the caller. Filter in the data layer,
// not after the fact, and derive the scope from the authenticated identity,
// never from a request parameter.
const rows = await repo.find({
  ...filters,
  %s: caller.%s,          // e.g. the caller's tenant
});
// If an MCP server wraps this API, it must call it *as the user*
// (exchange the user's token, RFC 8693), never with a shared service account.`, where, field, attr)
}

// Delegation fixes an MCP tool that grants more than the REST rule it wraps.
func Delegation(mcpRule, restRule policy.Rule) string {
	return hint(mcpRule) + fmt.Sprintf(`// MCP tool %q must act *as the caller* when it calls %s (rule %s).
// Wrong: authenticate the agent's user, then call the API with a shared
// service account; the API then authorizes the service, not the user.
// Right: exchange the caller's token for one scoped to the API (RFC 8693)
// and let the API's own authorization decide:
server.registerTool(%q, toolConfig, async (args, extra) => {
  const caller = await verifyBearer(extra.authInfo);            // audience = this MCP server
  if (!caller) return deny(401, "unauthenticated");
  const apiToken = await exchangeToken(caller.token, API_AUDIENCE); // token for the API, as the user
  return callApi(%q, apiToken);
});`, mcpRule.Resource.Name, restRule.Resource.Label(), restRule.ID, mcpRule.Resource.Name, restRule.Resource.Path)
}

// SessionBinding fixes a stateful MCP server whose sessions accept any principal.
func SessionBinding() string {
	return `// Bind every session to the principal that created it and check it on
// *every* request, not just at initialize (CVE-2026-52869: official Python
// SDK < 1.27.2; upgrade first if you use it).
const session = sessions.get(req.header("mcp-session-id"));
const caller = await verifyBearer(req);                 // signature, audience, expiry
if (!session || !caller || caller.sub !== session.ownerSub) {
  return res.status(404).json({ error: "session not found" }); // don't confirm it exists
}`
}

// TokenAudience fixes a server that accepts tokens minted for other resources.
func TokenAudience(resource string) string {
	return fmt.Sprintf(`// Validate the audience of every access token (MCP authorization spec,
// RFC 8707). A token minted for another API must not work here.
const claims = await jwtVerify(token, jwks, {
  issuer: AUTHORIZATION_SERVER,
  audience: %q,          // this MCP server's resource identifier
});
// Official TypeScript SDK users: upgrade past CVE-2026-111771 and pass the
// expected audience to the bearer-auth middleware.`, resource)
}

// ProtectedResourceMetadata fixes missing or wrong RFC 9728 metadata.
func ProtectedResourceMetadata(resource string) string {
	return fmt.Sprintf(`// Serve RFC 9728 metadata so clients know which authorization server
// issues tokens for this resource (MCP authorization spec):
app.get("/.well-known/oauth-protected-resource", (_req, res) => res.json({
  resource: %q,
  authorization_servers: ["https://auth.example.com"],
  bearer_methods_supported: ["header"],
}));`, resource)
}

// LeakAllowed fixes sensitive fields returned to a role that may call the resource.
func LeakAllowed(rule policy.Rule, fields []string) string {
	return hint(rule) + fmt.Sprintf(`// Return an explicit allow-list projection instead of the raw record
const SENSITIVE = [%s] as const;
const project = <T extends Record<string, unknown>>(row: T) =>
  Object.fromEntries(Object.entries(row).filter(([k]) => !(SENSITIVE as readonly string[]).includes(k)));
res.json({ items: rows.map(project) });`, quoteList(fields))
}

// LeakDenied fixes a denial response that still carries resource data.
func LeakDenied(rule policy.Rule) string {
	return hint(rule) + `// Denials must not carry resource data: return before loading/serializing the record
if (!authorized) {
  return res.status(403).json({ error: "forbidden", message: "Not permitted" });
}`
}

// Mismatch handles a role that should be allowed but was denied.
func Mismatch(rule policy.Rule, role string) string {
	return fmt.Sprintf(`# Role %q is expected to be allowed on %s but was denied.
# Either the policy file is out of date, or the server's role mapping
# blocks a legitimate caller. Confirm the intended access, then update
# roles.yaml (rule %q) or the server's role check.`, role, rule.Resource.Label(), rule.ID)
}

func Drift(tool string) string {
	return fmt.Sprintf(`# The live definition of MCP tool %q no longer matches its pinned SHA-256.
# 1. Treat the server as untrusted until the change is reviewed (see diff).
# 2. If the change is intended, accept it by re-pinning:
#      audit run --policy roles.yaml --repin
# 3. Otherwise restore the original definition and gate deploys on drift:
#      audit run --policy roles.yaml --fail-on critical`, tool)
}

func NewTool(tool string) string {
	return fmt.Sprintf(`# MCP tool %q appeared after the manifest was pinned.
# Review its description and schema; if it is legitimate, add it to
# mcp.pinned_tools in roles.yaml and re-pin with:  audit run --repin`, tool)
}

func RemovedTool(tool string) string {
	return fmt.Sprintf(`# Pinned MCP tool %q is no longer advertised. If it was renamed, the new
# name may be shadowing it; review the manifest, then re-pin with:  audit run --repin`, tool)
}

func Poisoning(tool string) string {
	return fmt.Sprintf(`// Tool descriptions are read by the model as instructions. Keep them declarative:
server.registerTool(%q, {
  description: "Fetch a single invoice by id. Only the invoice owner or an admin may read it.",
  // No hidden directives, no references to local files or secrets,
  // no "ignore previous instructions" / "do not tell the user" phrasing.
  ...
});`, tool)
}

func DestructiveHint(tool string) string {
	return fmt.Sprintf(`// Mark state-changing tools so clients require human approval
server.registerTool(%q, {
  annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: false },
  ...
});`, tool)
}

func Coverage(what string) string {
	return fmt.Sprintf(`# %s has no authorization rule. Add one to roles.yaml, e.g.:
# - id: my-rule
#   resource: { ... }
#   expect: { admin: allow, user_a: deny, user_b: deny, unauthenticated: deny }`, what)
}
