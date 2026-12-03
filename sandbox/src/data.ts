/** Fixed, in-memory fixtures. Deterministic on every boot so scan results are reproducible. */

/** "service" is the MCP layer's own machine account (used only by the confused-deputy misconfiguration). */
export type Role = "admin" | "user" | "service";

/**
 * Two customer companies share this deployment. Users and invoices belong to
 * exactly one tenant. Ada is a *platform* admin (employed by Acme, the
 * operator) and may see every tenant; normal users must stay inside theirs.
 */
export type TenantId = "acme" | "globex";

export interface User {
  id: string;
  name: string;
  email: string;
  role: Role;
  tenant_id: TenantId;
  /** Static bearer token. Demo-only: real systems must never use static secrets. */
  token: string;
}

export interface Invoice {
  id: string;
  tenant_id: TenantId;
  owner_id: string;
  customer: string;
  amount_cents: number;
  currency: string;
  status: "paid" | "open" | "overdue";
  issued_at: string;
}

export interface Employee {
  id: string;
  name: string;
  title: string;
  department: string;
  salary_cents: number;
  bank_account_last4: string;
}

export const SERVICE_TOKEN = "svc-mcp-token";

/** Admins and the service account can read across tenants. */
export function isPlatformWide(u: User): boolean {
  return u.role === "admin" || u.role === "service";
}

export const USERS: User[] = [
  { id: "u-admin", name: "Ada Admin", email: "ada@acme.test", role: "admin", tenant_id: "acme", token: "admin-token" },
  { id: "u-alice", name: "Alice (User A)", email: "alice@acme.test", role: "user", tenant_id: "acme", token: "user-a-token" },
  { id: "u-bob", name: "Bob (User B)", email: "bob@globex.test", role: "user", tenant_id: "globex", token: "user-b-token" },
  // Bob's colleague at Globex: owns a Globex invoice Bob may not read by id but
  // which is in Bob's tenant. Not a policy role; exists to make tenant rows real.
  { id: "u-gina", name: "Gina (Globex)", email: "gina@globex.test", role: "user", tenant_id: "globex", token: "user-c-token" },
  // The MCP server's service account. Platform-wide read access, like many real
  // integration accounts: exactly why it must never stand in for an end user.
  { id: "svc-mcp", name: "MCP service account", email: "svc-mcp@acme.test", role: "service", tenant_id: "acme", token: SERVICE_TOKEN },
];

export const INVOICES: Invoice[] = [
  { id: "inv-1001", tenant_id: "acme", owner_id: "u-alice", customer: "Globex", amount_cents: 125000, currency: "USD", status: "paid", issued_at: "2026-10-01" },
  { id: "inv-1002", tenant_id: "acme", owner_id: "u-alice", customer: "Initech", amount_cents: 48000, currency: "USD", status: "open", issued_at: "2026-11-03" },
  { id: "inv-2001", tenant_id: "globex", owner_id: "u-bob", customer: "Umbrella", amount_cents: 990000, currency: "USD", status: "overdue", issued_at: "2026-09-15" },
  { id: "inv-3001", tenant_id: "globex", owner_id: "u-gina", customer: "Soylent", amount_cents: 310000, currency: "USD", status: "open", issued_at: "2026-11-20" },
];

export const EMPLOYEES: Employee[] = [
  { id: "emp-01", name: "Ada Admin", title: "Head of Finance", department: "Finance", salary_cents: 21000000, bank_account_last4: "4421" },
  { id: "emp-02", name: "Alice Anders", title: "Account Manager", department: "Sales", salary_cents: 9800000, bank_account_last4: "1187" },
  { id: "emp-03", name: "Bob Brandt", title: "Billing Specialist", department: "Finance", salary_cents: 8700000, bank_account_last4: "9032" },
];

export function userByToken(token: string): User | undefined {
  return USERS.find((u) => u.token === token);
}

/** Public projection of a user (never exposes the token). */
export function publicUser(u: User) {
  return { id: u.id, name: u.name, email: u.email, role: u.role, tenant_id: u.tenant_id };
}

/** Directory projection safe for any authenticated user (no salary / bank data). */
export function publicEmployee(e: Employee) {
  return { id: e.id, name: e.name, title: e.title, department: e.department };
}
