import type { Finding } from "./types";

// When one cell has several findings, show the one that best explains the
// identity problem first.
const PRIORITY = ["DELEGATION_BYPASS", "SESSION_HIJACK", "TOKEN_AUDIENCE", "CROSS_TENANT_LEAK", "AUTHZ_VIOLATION", "DATA_LEAK", "POLICY_MISMATCH"];

/** The finding to open when a matrix cell is clicked, if any. */
export function findingForCell(findings: Finding[], ruleId: string, role: string): Finding | undefined {
  const rank = (c: string) => (PRIORITY.indexOf(c) + 1 || PRIORITY.length + 1);
  return findings
    .filter((f) => f.severity !== "info" && f.rule_id === ruleId && f.role === role)
    .sort((a, b) => rank(a.category) - rank(b.category))[0];
}

const SEV = ["critical", "high", "medium", "low"];

/**
 * The finding to show when a scan opens: the strongest identity explanation
 * (delegation, then session, audience, cross-tenant), then the worst of the
 * rest; ties by id so it's stable.
 */
export function defaultFinding(findings: Finding[]): Finding | undefined {
  const rank = (c: string) => (PRIORITY.indexOf(c) + 1 || PRIORITY.length + 1);
  return findings
    .filter((f) => f.severity !== "info")
    .sort((a, b) => rank(a.category) - rank(b.category) || SEV.indexOf(a.severity) - SEV.indexOf(b.severity) || a.id.localeCompare(b.id))[0];
}
