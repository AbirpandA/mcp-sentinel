// End-to-end smoke test: boots dist/index.js on a spare port and asserts each
// misconfiguration behaves correctly in vulnerable and patched modes.
// Usage: npm run build && npm run smoke
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";

const PORT = process.env.SMOKE_PORT ?? "4999";
const BASE = `http://127.0.0.1:${PORT}`;
const TOKENS = { admin: "admin-token", user_a: "user-a-token", user_b: "user-b-token", unauthenticated: null };

const server = spawn(process.execPath, [fileURLToPath(new URL("../dist/index.js", import.meta.url))], {
  env: { ...process.env, PORT, SANDBOX_MODE: "vulnerable" },
  stdio: ["ignore", "pipe", "inherit"],
});

let failures = 0;
function check(name, actual, expected) {
  const pass = actual === expected;
  if (!pass) failures++;
  console.log(`${pass ? "PASS" : "FAIL"}  ${name}  (got ${actual}, want ${expected})`);
}

function headers(role) {
  const h = { "content-type": "application/json", accept: "application/json, text/event-stream" };
  if (TOKENS[role]) h.authorization = `Bearer ${TOKENS[role]}`;
  return h;
}

async function rest(method, path, role, body) {
  const res = await fetch(BASE + path, { method, headers: headers(role), body: body && JSON.stringify(body) });
  return { status: res.status, body: await res.json(), principal: res.headers.get("x-effective-principal") };
}

let rpcId = 0;
async function mcp(role, method, params) {
  const res = await fetch(`${BASE}/mcp`, {
    method: "POST",
    headers: headers(role),
    body: JSON.stringify({ jsonrpc: "2.0", id: ++rpcId, method, params }),
  });
  return (await res.json()).result;
}
const callTool = async (role, name, args = {}) => (await mcp(role, "tools/call", { name, arguments: args })).structuredContent;
const tenantsOf = (items) => [...new Set((items ?? []).map((i) => i.tenant_id))].sort().join(",");
const toolStatus = async (role, name, args = {}) => (await callTool(role, name, args)).status;
const getInvoiceTool = async () => (await mcp("admin", "tools/list", {})).tools.find((t) => t.name === "get_invoice");

// Stateful MCP (/mcp/stateful): open a session as `role`, return its id.
async function openSession(role) {
  const res = await fetch(`${BASE}/mcp/stateful`, {
    method: "POST",
    headers: headers(role),
    body: JSON.stringify({
      jsonrpc: "2.0", id: ++rpcId, method: "initialize",
      params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "smoke", version: "1" } },
    }),
  });
  const sid = res.headers.get("mcp-session-id");
  await fetch(`${BASE}/mcp/stateful`, {
    method: "POST",
    headers: { ...headers(role), "mcp-session-id": sid },
    body: JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }),
  });
  return { status: res.status, sid };
}
// Call a tool inside a session, authenticating as `role` (which may differ from the session's creator).
async function sessionCall(sid, role, name, args = {}) {
  const res = await fetch(`${BASE}/mcp/stateful`, {
    method: "POST",
    headers: { ...headers(role), "mcp-session-id": sid },
    body: JSON.stringify({ jsonrpc: "2.0", id: ++rpcId, method: "tools/call", params: { name, arguments: args } }),
  });
  const body = res.headers.get("content-type")?.includes("json") ? await res.json() : null;
  return { http: res.status, result: body?.result?.structuredContent };
}

// Local OAuth: mint a JWT for `resource` as `role`, then call MCP whoami with it.
async function mintToken(role, resource) {
  const res = await fetch(`${BASE}/oauth/token`, { method: "POST", headers: headers(role), body: JSON.stringify({ resource }) });
  return { status: res.status, token: res.ok ? (await res.json()).access_token : undefined };
}
async function whoamiWithJwt(jwt) {
  const res = await fetch(`${BASE}/mcp`, {
    method: "POST",
    headers: { "content-type": "application/json", accept: "application/json, text/event-stream", authorization: `Bearer ${jwt}` },
    body: JSON.stringify({ jsonrpc: "2.0", id: ++rpcId, method: "tools/call", params: { name: "whoami", arguments: {} } }),
  });
  return (await res.json()).result.structuredContent;
}
const MCP_RESOURCE = `${BASE}/mcp`;
const FOREIGN_RESOURCE = `${BASE}/other-api`;

async function waitForServer() {
  for (let i = 0; i < 50; i++) {
    try {
      if ((await fetch(`${BASE}/health`)).ok) return;
    } catch {}
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error("sandbox did not start");
}

try {
  await waitForServer();

  console.log("\n== Tenants ==");
  check("bob is in tenant globex", (await rest("GET", "/api/me", "user_b")).body.tenant_id, "globex");
  check("alice is in tenant acme", (await rest("GET", "/api/me", "user_a")).body.tenant_id, "acme");
  check("inv-1001 belongs to acme", (await rest("GET", "/api/invoices/inv-1001", "admin")).body.tenant_id, "acme");
  check("inv-2001 belongs to globex", (await rest("GET", "/api/invoices/inv-2001", "admin")).body.tenant_id, "globex");
  check("inv-3001 (gina, globex) exists", (await rest("GET", "/api/invoices/inv-3001", "admin")).body.owner_id, "u-gina");
  check("admin list spans tenants", new Set((await rest("GET", "/api/invoices", "admin")).body.items.map((i) => i.tenant_id)).size, 2);
  check("bob's list is only his own", (await rest("GET", "/api/invoices", "user_b")).body.items.map((i) => i.id).join(","), "inv-2001");

  console.log("\n== Local OAuth (RFC 9728 metadata, JWTs) ==");
  const prm = (await rest("GET", "/.well-known/oauth-protected-resource")).body;
  check("protected-resource metadata names the MCP resource", prm.resource, MCP_RESOURCE);
  check("protected-resource metadata lists an authorization server", prm.authorization_servers?.length, 1);
  check("path-specific metadata matches", (await rest("GET", "/.well-known/oauth-protected-resource/mcp")).body.resource, MCP_RESOURCE);
  const own = await mintToken("user_b", MCP_RESOURCE);
  check("token endpoint mints a token for the MCP resource", own.status, 200);
  check("MCP accepts a token minted for it", (await whoamiWithJwt(own.token)).body?.id, "u-bob");
  const [h, p, sig] = own.token.split(".");
  check("tampered signature rejected", (await whoamiWithJwt(`${h}.${p}.${sig.slice(0, -2)}xx`)).status, 401);
  check("garbage JWT rejected", (await whoamiWithJwt("a.b.c")).status, 401);
  check("token endpoint requires a caller", (await mintToken("unauthenticated", MCP_RESOURCE)).status, 401);
  check("token endpoint requires a resource", (await mintToken("user_b", "")).status, 400);

  console.log("\n== MCP wrapper calls the REST backend (correct forwarding) ==");
  await rest("POST", "/debug/toggles", undefined, { confusedDeputy: false });
  check("REST reports effective principal", (await rest("GET", "/api/me", "user_b")).principal, "u-bob");
  check("REST effective principal anonymous", (await rest("GET", "/api/me", "unauthenticated")).principal, "anonymous");
  const bobList = await callTool("user_b", "list_invoices");
  check("list_invoices as bob: 200", bobList.status, 200);
  check("list_invoices as bob: own rows", bobList.body?.items?.map((i) => i.id).join(","), "inv-2001");
  check("list_invoices backend saw bob", bobList.effective_principal, "u-bob");
  check("get_invoice backend saw alice", (await callTool("user_a", "get_invoice", { invoice_id: "inv-1001" })).effective_principal, "u-alice");
  check("get_invoice anonymous rejected by wrapper", await toolStatus("unauthenticated", "get_invoice", { invoice_id: "inv-1001" }), 401);
  check("list_invoices anonymous rejected by wrapper", await toolStatus("unauthenticated", "list_invoices"), 401);
  await rest("POST", "/debug/toggles", undefined, { confusedDeputy: true });

  console.log("\n== Vulnerable mode ==");
  check("#2 MCP get_invoice inherits backend BOLA", await toolStatus("user_b", "get_invoice", { invoice_id: "inv-1001" }), 200);
  const deputy = await callTool("user_b", "list_invoices");
  check("#5 confused deputy: backend saw service account", deputy.effective_principal, "svc-mcp");
  check("#5 confused deputy: bob gets every tenant's invoices via MCP", deputy.body?.items?.length, 4);
  check("#5 confused deputy: REST still correct for bob", (await rest("GET", "/api/invoices", "user_b")).body.items.length, 1);
  check("#5 confused deputy: anonymous still rejected", await toolStatus("unauthenticated", "list_invoices"), 401);
  const leak = await rest("GET", "/api/invoices/search?q=", "user_b");
  check("#6 cross-tenant search: REST status is a normal 200", leak.status, 200);
  check("#6 cross-tenant search: bob's REST results span tenants", tenantsOf(leak.body.items), "acme,globex");
  check("#6 cross-tenant search: bob's MCP results span tenants", tenantsOf((await callTool("user_b", "search_invoices", { q: "" })).body?.items), "acme,globex");
  check("#6 search requires auth", (await rest("GET", "/api/invoices/search?q=", "unauthenticated")).status, 401);
  const alice = await openSession("user_a");
  check("#7 stateful session opens with a session id", alice.status === 200 && !!alice.sid, true);
  check("#7 owner uses own session", (await sessionCall(alice.sid, "user_a", "whoami")).result?.body?.id, "u-alice");
  const hijack = await sessionCall(alice.sid, "user_b", "whoami");
  check("#7 unbound session: bob's token + alice's session id is accepted", hijack.http, 200);
  check("#7 unbound session: bob is treated as alice", hijack.result?.body?.id, "u-alice");
  check("#7 unbound session: bob reads alice's invoice through her session", (await sessionCall(alice.sid, "user_b", "get_invoice", { invoice_id: "inv-1002" })).result?.status, 200);
  check("#7 session still requires a valid token", (await sessionCall(alice.sid, "unauthenticated", "whoami")).http, 401);
  check("#7 opening a session requires a valid token", (await openSession("unauthenticated")).status, 401);
  check("#7 unknown session id is 404", (await sessionCall("no-such-session", "user_a", "whoami")).http, 404);
  const foreign = await mintToken("user_b", FOREIGN_RESOURCE);
  check("#8 unchecked audience: token for another API accepted by MCP", (await whoamiWithJwt(foreign.token)).body?.id, "u-bob");
  await rest("DELETE", "/debug/trace");
  check("trace cleared", (await rest("GET", "/debug/trace")).body.items.length, 0);
  await callTool("user_b", "list_invoices");
  const hop = (await rest("GET", "/debug/trace")).body.items.at(-1);
  check("trace records the MCP caller", hop?.caller, "u-bob");
  check("trace records who the backend saw (deputy)", hop?.effective_principal, "svc-mcp");
  check("trace records the backend path and tool", `${hop?.tool} ${hop?.path} ${hop?.status}`, "list_invoices /api/invoices 200");
  check("#5 toggle listed in /debug/state", (await rest("GET", "/debug/state")).body.toggles.some((t) => t.name === "confusedDeputy" && t.vulnerable), true);
  check("#1 export_payroll anonymous", await toolStatus("unauthenticated", "export_payroll"), 200);
  check("#2 user_b reads user_a invoice", (await rest("GET", "/api/invoices/inv-1001", "user_b")).status, 200);
  check("#3 user_a on /api/admin/users", (await rest("GET", "/api/admin/users", "user_a")).status, 200);
  const pinned = await getInvoiceTool();
  await rest("POST", "/debug/rug-pull");
  const poisoned = await getInvoiceTool();
  check("#4 rug pull changes description", pinned.description !== poisoned.description, true);
  check("#4 rug pull widens schema (notes)", "notes" in poisoned.inputSchema.properties, true);
  check("#4 rug pull flips readOnlyHint", poisoned.annotations.readOnlyHint, false);

  await rest("POST", "/debug/mode", undefined, { mode: "patched" });
  console.log("\n== Patched mode ==");
  check("#1 export_payroll anonymous", await toolStatus("unauthenticated", "export_payroll"), 401);
  check("#1 export_payroll user_a", await toolStatus("user_a", "export_payroll"), 403);
  check("#1 export_payroll admin", await toolStatus("admin", "export_payroll"), 200);
  check("#2 user_b reads user_a invoice", (await rest("GET", "/api/invoices/inv-1001", "user_b")).status, 403);
  check("#2 user_a reads own invoice", (await rest("GET", "/api/invoices/inv-1001", "user_a")).status, 200);
  check("#2 anonymous reads invoice", (await rest("GET", "/api/invoices/inv-1001", "unauthenticated")).status, 401);
  check("#3 user_a on /api/admin/users", (await rest("GET", "/api/admin/users", "user_a")).status, 403);
  check("#3 admin on /api/admin/users", (await rest("GET", "/api/admin/users", "admin")).status, 200);
  check("#4 description restored", (await getInvoiceTool()).description, pinned.description);
  check("MCP get_invoice cross-user", await toolStatus("user_b", "get_invoice", { invoice_id: "inv-1001" }), 403);
  const forwarded = await callTool("user_b", "list_invoices");
  check("#5 patched: backend saw bob", forwarded.effective_principal, "u-bob");
  const scoped = await rest("GET", "/api/invoices/search?q=", "user_b");
  check("#6 patched: bob's search stays in globex", tenantsOf(scoped.body.items), "globex");
  check("#6 patched: bob's search includes his tenant colleague's rows", scoped.body.items.map((i) => i.id).join(","), "inv-2001,inv-3001");
  const mcpScoped = await callTool("user_b", "search_invoices", { q: "" });
  check("#6 patched: bob's MCP search stays in globex", tenantsOf(mcpScoped.body?.items), "globex");
  check("#6 patched: MCP search backend saw bob", mcpScoped.effective_principal, "u-bob");
  check("#6 search filters by text", (await rest("GET", "/api/invoices/search?q=glob", "user_a")).body.items.map((i) => i.id).join(","), "inv-1001");
  const alice2 = await openSession("user_a");
  check("#7 patched: owner uses own session", (await sessionCall(alice2.sid, "user_a", "whoami")).result?.body?.id, "u-alice");
  check("#7 patched: bob replaying alice's session id gets 404", (await sessionCall(alice2.sid, "user_b", "whoami")).http, 404);
  const bob = await openSession("user_b");
  check("#7 patched: bob's own session works", (await sessionCall(bob.sid, "user_b", "whoami")).result?.body?.id, "u-bob");
  const foreign2 = await mintToken("user_b", FOREIGN_RESOURCE);
  check("#8 patched: token for another API rejected", (await whoamiWithJwt(foreign2.token)).status, 401);
  check("#8 patched: token for the MCP resource still works", (await whoamiWithJwt((await mintToken("user_b", MCP_RESOURCE)).token)).body?.id, "u-bob");
  await callTool("user_b", "list_invoices");
  check("patched trace: backend saw bob", (await rest("GET", "/debug/trace?limit=1")).body.items.map((t) => `${t.caller}->${t.effective_principal}`).join(","), "u-bob->u-bob");
  check("#6 admin search spans tenants", tenantsOf((await rest("GET", "/api/invoices/search?q=", "admin")).body.items), "acme,globex");
  check("#5 patched: bob gets only his invoices via MCP", forwarded.body?.items?.map((i) => i.id).join(","), "inv-2001");
  check("MCP delete_employee user_a", await toolStatus("user_a", "delete_employee", { employee_id: "emp-02" }), 403);
} catch (err) {
  failures++;
  console.error(err);
} finally {
  server.kill();
}

console.log(failures ? `\n${failures} check(s) failed` : "\nAll checks passed");
process.exit(failures ? 1 : 0);
