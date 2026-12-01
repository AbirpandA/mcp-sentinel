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
  return { status: res.status, body: await res.json() };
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
const toolStatus = async (role, name, args = {}) =>
  (await mcp(role, "tools/call", { name, arguments: args })).structuredContent.status;
const getInvoiceTool = async () => (await mcp("admin", "tools/list", {})).tools.find((t) => t.name === "get_invoice");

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

  console.log("\n== Vulnerable mode ==");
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
  check("MCP delete_employee user_a", await toolStatus("user_a", "delete_employee", { employee_id: "emp-02" }), 403);
} catch (err) {
  failures++;
  console.error(err);
} finally {
  server.kill();
}

console.log(failures ? `\n${failures} check(s) failed` : "\nAll checks passed");
process.exit(failures ? 1 : 0);
