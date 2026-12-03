import { Router, type NextFunction, type Request, type Response } from "express";
import { requireAdmin, requireAuth, sendError } from "./auth.js";
import { toggles } from "./config.js";
import { EMPLOYEES, INVOICES, USERS, isPlatformWide, publicEmployee, publicUser } from "./data.js";

export const restRouter = Router();

restRouter.get("/me", requireAuth, (req, res) => {
  res.json(publicUser(req.user!));
});

/** Lists only the caller's invoices (admin sees all). Always correct. */
restRouter.get("/invoices", requireAuth, (req, res) => {
  const u = req.user!;
  const items = isPlatformWide(u) ? INVOICES : INVOICES.filter((i) => i.owner_id === u.id);
  res.json({ items });
});

/**
 * MISCONFIG #6 — cross-tenant over-sharing (toggle: crossTenantSearch).
 * Search by id or customer name. Users may search their whole tenant (not
 * just their own invoices); admins and the service account see all tenants.
 * Vulnerable: the tenant filter is missing, so everyone searches everything.
 * Registered before /invoices/:id so "search" isn't treated as an id.
 */
restRouter.get("/invoices/search", requireAuth, (req, res) => {
  const u = req.user!;
  const q = String(req.query.q ?? "").toLowerCase();
  const matches = INVOICES.filter((i) => !q || i.id.includes(q) || i.customer.toLowerCase().includes(q));
  const items = toggles.crossTenantSearch || isPlatformWide(u) ? matches : matches.filter((i) => i.tenant_id === u.tenant_id);
  res.json({ items });
});

/**
 * MISCONFIG #2 — BOLA / IDOR (toggle: bolaInvoice).
 * Vulnerable: any authenticated user can fetch any invoice by id.
 * Patched:    only the owner or an admin; others get 403.
 */
restRouter.get("/invoices/:id", requireAuth, (req, res) => {
  const u = req.user!;
  const invoice = INVOICES.find((i) => i.id === req.params.id);
  if (!invoice) return sendError(res, 404, "Invoice not found");

  if (!toggles.bolaInvoice) {
    const allowed = isPlatformWide(u) || invoice.owner_id === u.id;
    if (!allowed) return sendError(res, 403, "You do not own this invoice");
  }
  res.json(invoice);
});

/** Directory, safe for any authenticated user. */
restRouter.get("/employees", requireAuth, (_req, res) => {
  res.json({ items: EMPLOYEES.map(publicEmployee) });
});

/**
 * MISCONFIG #3 — BFLA (toggle: bflaAdmin).
 * Vulnerable: admin routes only check authentication, not the admin role.
 * Patched:    admin role required (403 for normal users).
 */
function adminGate(req: Request, res: Response, next: NextFunction) {
  return toggles.bflaAdmin ? requireAuth(req, res, next) : requireAdmin(req, res, next);
}

restRouter.get("/admin/users", adminGate, (_req, res) => {
  res.json({ items: USERS.map(publicUser) });
});

restRouter.get("/admin/payroll/export", adminGate, (_req, res) => {
  res.json({
    generated_at: "2026-12-01T00:00:00Z",
    items: EMPLOYEES.map((e) => ({ ...e })),
  });
});
