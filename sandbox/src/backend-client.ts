/**
 * How the MCP layer talks to the REST backend: over HTTP, like a real MCP
 * wrapper in front of an existing API. This is the "hop" MCP Sentinel audits.
 *
 * Correct behaviour: forward the caller's own credentials, so the backend's
 * authorization decides what the caller may see.
 */
import { PORT } from "./config.js";

export interface BackendResponse {
  status: number;
  body: unknown;
  /** Identity the backend actually authorized (X-Effective-Principal). Demo evidence only. */
  effectivePrincipal: string;
}

const BACKEND = `http://127.0.0.1:${PORT}`;

export async function callBackend(path: string, authorization: string): Promise<BackendResponse> {
  const res = await fetch(BACKEND + path, {
    headers: { authorization, accept: "application/json" },
    signal: AbortSignal.timeout(3000),
  });
  let body: unknown = null;
  try {
    body = await res.json();
  } catch {
    // non-JSON error body; keep null
  }
  return { status: res.status, body, effectivePrincipal: res.headers.get("x-effective-principal") ?? "unknown" };
}
