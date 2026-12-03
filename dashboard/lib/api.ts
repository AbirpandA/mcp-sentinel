import type { ScanResult, ScanSummary } from "./types";

/** The local engine API (`audit serve`). Override with NEXT_PUBLIC_API_URL. */
export const API_BASE = (process.env.NEXT_PUBLIC_API_URL ?? "http://localhost:8080").replace(/\/$/, "");

export type DemoAction = "rug-pull" | "restore" | "patch" | "vulnerable";

export class ApiError extends Error {
  constructor(message: string, readonly status = 0) {
    super(message);
    this.name = "ApiError";
  }
}

async function request<T>(path: string, init: RequestInit = {}): Promise<{ status: number; body: T }> {
  let res: Response;
  try {
    res = await fetch(API_BASE + path, { ...init, headers: { "content-type": "application/json", ...init.headers } });
  } catch {
    throw new ApiError(`Can't reach the engine at ${API_BASE}. Start it with: audit serve --policy ../sandbox/roles.yaml --sandbox-url http://localhost:4000`);
  }
  const text = await res.text();
  let body: unknown = text;
  try {
    body = text ? JSON.parse(text) : null;
  } catch {
    // keep raw text
  }
  return { status: res.status, body: body as T };
}

function fail(status: number, body: unknown): never {
  const b = (body ?? {}) as { error?: string; message?: string };
  const what = [b.error, b.message].filter(Boolean).join(": ") || String(body);
  throw new ApiError(`Engine returned ${status}: ${what}`, status);
}

const enc = encodeURIComponent;

export const api = {
  /** Start a scan. If one is already running, attach to it instead. */
  async startScan(repin = false): Promise<{ id: string; alreadyRunning: boolean }> {
    const { status, body } = await request<{ id: string }>("/api/scans", { method: "POST", body: JSON.stringify({ repin }) });
    if (status === 202) return { id: body.id, alreadyRunning: false };
    if (status === 409) return { id: body.id, alreadyRunning: true };
    fail(status, body);
  },

  async listScans(limit = 50): Promise<ScanSummary[]> {
    const { status, body } = await request<ScanSummary[]>(`/api/scans?limit=${limit}`);
    if (status !== 200) fail(status, body);
    return body;
  },

  async getScan(id: string): Promise<ScanResult> {
    const { status, body } = await request<ScanResult>(`/api/scans/${enc(id)}`);
    if (status !== 200) fail(status, body);
    return body;
  },

  /** Sandbox demo controls (only available when audit serve has --sandbox-url). */
  async demo(action: DemoAction): Promise<unknown> {
    const { status, body } = await request(`/api/demo/${action}`, { method: "POST" });
    if (status < 200 || status >= 300) fail(status, body);
    return body;
  },

  async demoState(): Promise<{ mode: string; toggles: { name: string; vulnerable: boolean; owasp_mcp_id: string; summary: string }[] }> {
    const { status, body } = await request<Awaited<ReturnType<typeof api.demoState>>>("/api/demo/state", { method: "GET" });
    if (status !== 200) fail(status, body);
    return body;
  },

  streamUrl: (id: string) => `${API_BASE}/api/scans/${enc(id)}/stream`,
  reportUrl: (id: string) => `${API_BASE}/api/scans/${enc(id)}/report.md`,
};
