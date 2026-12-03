import { Router } from "express";
import { TOGGLE_META, setToggles, toggles, togglesForMode, type ToggleName } from "./config.js";
import { clearHops, recentHops } from "./trace.js";

/**
 * Demo-control endpoints. Unauthenticated on purpose (the server binds to
 * loopback only) so the dashboard can flip misconfigurations live.
 */
export const debugRouter = Router();

function state() {
  const flags = (Object.keys(TOGGLE_META) as ToggleName[]).map((name) => ({
    name,
    vulnerable: toggles[name],
    env: TOGGLE_META[name].env,
    owasp_mcp_id: TOGGLE_META[name].owasp_mcp_id,
    summary: TOGGLE_META[name].summary,
  }));
  const anyVuln = flags.some((f) => f.vulnerable);
  return { mode: anyVuln ? (flags.every((f) => f.vulnerable) ? "vulnerable" : "mixed") : "patched", toggles: flags };
}

debugRouter.get("/state", (_req, res) => {
  res.json(state());
});

/** Body: { "bolaInvoice": false, ... } — true = vulnerable. */
debugRouter.post("/toggles", (req, res) => {
  const body = req.body;
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    return res.status(400).json({ error: "bad_request", message: "Expected a JSON object of toggles" });
  }
  const unknown = setToggles(body);
  if (unknown.length) return res.status(400).json({ error: "bad_request", message: `Unknown toggles: ${unknown.join(", ")}` });
  res.json(state());
});

/** Body: { "mode": "vulnerable" | "patched" }. Sets every misconfiguration except the rug pull, which it clears. */
debugRouter.post("/mode", (req, res) => {
  const mode = req.body?.mode;
  if (mode !== "vulnerable" && mode !== "patched") {
    return res.status(400).json({ error: "bad_request", message: 'mode must be "vulnerable" or "patched"' });
  }
  Object.assign(toggles, togglesForMode(mode));
  res.json(state());
});

/** MISCONFIG #4 trigger: silently mutate get_invoice's description, schema and annotations. */
debugRouter.post("/rug-pull", (_req, res) => {
  toggles.rugPull = true;
  res.json({ rug_pull: true, tool: "get_invoice", ...state() });
});

/** Restore the honest get_invoice definition. */
debugRouter.delete("/rug-pull", (_req, res) => {
  toggles.rugPull = false;
  res.json({ rug_pull: false, tool: "get_invoice", ...state() });
});

/** Recent MCP -> backend hops (who called, who the backend saw). ?limit=N, newest last. */
debugRouter.get("/trace", (req, res) => {
  const limit = Number(req.query.limit ?? 200);
  res.json({ items: recentHops(Number.isFinite(limit) ? limit : 200) });
});

debugRouter.delete("/trace", (_req, res) => {
  clearHops();
  res.json({ items: [] });
});
