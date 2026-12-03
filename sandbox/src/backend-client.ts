/**
 * How the MCP layer talks to the REST backend: over HTTP, like a real MCP
 * wrapper in front of an existing API. This is the "hop" MCP Sentinel audits.
 *
 * Correct behaviour: the backend must authorize the *caller*, not the MCP
 * server. The sandbox forwards the caller's static demo token, which both
 * layers accept, to keep the demo small. A real deployment must not pass its
 * inbound token through (the MCP spec forbids it); it should exchange it
 * (RFC 8693) for a token whose audience is the backend. JWTs minted for the
 * MCP resource are therefore not accepted by the REST backend here.
 *
 * MISCONFIG #5 — confused deputy (toggle: confusedDeputy).
 * Vulnerable: the wrapper authenticates the caller, then calls the backend
 * with its own service token. The backend's checks are correct but see
 * "svc-mcp", so every caller gets the service account's (platform-wide) view.
 */
import { PORT, toggles } from "./config.js";
import { SERVICE_TOKEN } from "./data.js";
import { recordHop } from "./trace.js";

export interface BackendResponse {
  status: number;
  body: unknown;
  /** Identity the backend actually authorized (X-Effective-Principal). Demo evidence only. */
  effectivePrincipal: string;
}

const BACKEND = `http://127.0.0.1:${PORT}`;

/** `tool` and `callerId` are recorded in the hop trace (demo evidence). */
export async function callBackend(path: string, authorization: string, tool: string, callerId: string): Promise<BackendResponse> {
  const res = await fetch(BACKEND + path, {
    headers: { authorization: toggles.confusedDeputy ? `Bearer ${SERVICE_TOKEN}` : authorization, accept: "application/json" },
    signal: AbortSignal.timeout(3000),
  });
  let body: unknown = null;
  try {
    body = await res.json();
  } catch {
    // non-JSON error body; keep null
  }
  const effectivePrincipal = res.headers.get("x-effective-principal") ?? "unknown";
  recordHop({ tool, caller: callerId, effective_principal: effectivePrincipal, path: path.split("?")[0], status: res.status });
  return { status: res.status, body, effectivePrincipal };
}
