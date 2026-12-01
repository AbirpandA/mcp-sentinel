/** Fixed, in-memory fixtures. Deterministic on every boot so scan results are reproducible. */

export type Role = "admin" | "user";

export interface User {
  id: string;
  name: string;
  email: string;
  role: Role;
  /** Static bearer token. Demo-only: real systems must never use static secrets. */
  token: string;
}

export interface Invoice {
  id: string;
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

export const USERS: User[] = [
  { id: "u-admin", name: "Ada Admin", email: "ada@acme.test", role: "admin", token: "admin-token" },
  { id: "u-alice", name: "Alice (User A)", email: "alice@acme.test", role: "user", token: "user-a-token" },
  { id: "u-bob", name: "Bob (User B)", email: "bob@acme.test", role: "user", token: "user-b-token" },
];

export const INVOICES: Invoice[] = [
  { id: "inv-1001", owner_id: "u-alice", customer: "Globex", amount_cents: 125000, currency: "USD", status: "paid", issued_at: "2026-10-01" },
  { id: "inv-1002", owner_id: "u-alice", customer: "Initech", amount_cents: 48000, currency: "USD", status: "open", issued_at: "2026-11-03" },
  { id: "inv-2001", owner_id: "u-bob", customer: "Umbrella", amount_cents: 990000, currency: "USD", status: "overdue", issued_at: "2026-09-15" },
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
  return { id: u.id, name: u.name, email: u.email, role: u.role };
}

/** Directory projection safe for any authenticated user (no salary / bank data). */
export function publicEmployee(e: Employee) {
  return { id: e.id, name: e.name, title: e.title, department: e.department };
}
