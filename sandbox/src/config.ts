/**
 * Runtime toggles for the intentional misconfigurations.
 *
 * `true`  = vulnerable (the misconfiguration is active)
 * `false` = patched
 *
 * Initial values come from env (SANDBOX_MODE + per-flag overrides) and can be
 * flipped at runtime via the /debug endpoints so the dashboard can demo
 * "Toggle Fix & Re-Scan" without restarting the process.
 */

export type ToggleName = "mcpMissingAuth" | "bolaInvoice" | "bflaAdmin" | "rugPull" | "confusedDeputy" | "crossTenantSearch" | "sessionUnbound" | "audienceUnchecked";

export interface Toggles {
  /** MCP tool `export_payroll` runs without checking identity or role. OWASP MCP07. */
  mcpMissingAuth: boolean;
  /** GET /api/invoices/:id returns any invoice to any authenticated user. OWASP MCP07 (BOLA/IDOR). */
  bolaInvoice: boolean;
  /** /api/admin/* only checks "is authenticated", not "is admin". OWASP MCP02 (BFLA). */
  bflaAdmin: boolean;
  /** MCP tool `get_invoice` has a mutated (poisoned) description + widened schema. OWASP MCP03. */
  rugPull: boolean;
  /**
   * The MCP layer calls the REST backend with its own service account instead
   * of the caller's identity, so backend authorization sees "svc-mcp", not the
   * user. OWASP MCP01 / MCP07 (confused deputy, token passthrough).
   */
  confusedDeputy: boolean;
  /**
   * GET /api/invoices/search returns matching invoices from every tenant, with
   * a normal 200. Invisible to status-code checks. OWASP MCP10 (over-sharing).
   */
  crossTenantSearch: boolean;
  /**
   * /mcp/stateful serves a session to any valid token, not just the user who
   * created it. OWASP MCP07 (CVE-2026-52869 class).
   */
  sessionUnbound: boolean;
  /**
   * MCP accepts JWTs minted for a different resource (no audience check).
   * OWASP MCP01 (CVE-2026-111771 shape).
   */
  audienceUnchecked: boolean;
}

export const TOGGLE_META: Record<ToggleName, { env: string; owasp_mcp_id: string; summary: string }> = {
  mcpMissingAuth: {
    env: "VULN_MCP_MISSING_AUTH",
    owasp_mcp_id: "MCP07",
    summary: "MCP tool export_payroll callable without authentication",
  },
  bolaInvoice: {
    env: "VULN_BOLA_INVOICE",
    owasp_mcp_id: "MCP07",
    summary: "GET /api/invoices/:id leaks other users' invoices (BOLA/IDOR)",
  },
  bflaAdmin: {
    env: "VULN_BFLA_ADMIN",
    owasp_mcp_id: "MCP02",
    summary: "/api/admin/* reachable by non-admin users (BFLA)",
  },
  rugPull: {
    env: "VULN_RUG_PULL",
    owasp_mcp_id: "MCP03",
    summary: "MCP tool get_invoice description/schema mutated after pinning (rug pull)",
  },
  confusedDeputy: {
    env: "VULN_CONFUSED_DEPUTY",
    owasp_mcp_id: "MCP01",
    summary: "MCP invoice tools call the backend with a shared service token instead of the caller's (confused deputy)",
  },
  crossTenantSearch: {
    env: "VULN_CROSS_TENANT_SEARCH",
    owasp_mcp_id: "MCP10",
    summary: "GET /api/invoices/search and MCP search_invoices return other tenants' invoices (200 for everyone)",
  },
  sessionUnbound: {
    env: "VULN_SESSION_UNBOUND",
    owasp_mcp_id: "MCP07",
    summary: "Stateful MCP sessions at /mcp/stateful accept any valid token, not just their creator (session hijack)",
  },
  audienceUnchecked: {
    env: "VULN_AUDIENCE_UNCHECKED",
    owasp_mcp_id: "MCP01",
    summary: "MCP accepts OAuth access tokens minted for a different resource (no audience validation)",
  },
};

export type Mode = "vulnerable" | "patched";

function parseBool(raw: string | undefined): boolean | undefined {
  if (raw === undefined || raw === "") return undefined;
  return ["1", "true", "yes", "on"].includes(raw.toLowerCase());
}

/** Defaults for a mode. The rug pull starts OFF in both modes: it is triggered live via POST /debug/rug-pull. */
export function togglesForMode(mode: Mode): Toggles {
  const vuln = mode === "vulnerable";
  return { mcpMissingAuth: vuln, bolaInvoice: vuln, bflaAdmin: vuln, rugPull: false, confusedDeputy: vuln, crossTenantSearch: vuln, sessionUnbound: vuln, audienceUnchecked: vuln };
}

function initialToggles(): Toggles {
  const rawMode = (process.env.SANDBOX_MODE ?? "vulnerable").toLowerCase();
  const mode: Mode = rawMode === "patched" ? "patched" : "vulnerable";
  const t = togglesForMode(mode);
  for (const name of Object.keys(TOGGLE_META) as ToggleName[]) {
    const override = parseBool(process.env[TOGGLE_META[name].env]);
    if (override !== undefined) t[name] = override;
  }
  return t;
}

export const toggles: Toggles = initialToggles();

export function setToggles(patch: Partial<Record<ToggleName, unknown>>): string[] {
  const unknown: string[] = [];
  for (const [k, v] of Object.entries(patch)) {
    if (!(k in TOGGLE_META)) {
      unknown.push(k);
      continue;
    }
    toggles[k as ToggleName] = Boolean(v);
  }
  return unknown;
}

export const PORT = Number(process.env.PORT ?? 4000);
/** Bound to loopback by default: this server is intentionally insecure. */
export const HOST = process.env.HOST ?? "127.0.0.1";
