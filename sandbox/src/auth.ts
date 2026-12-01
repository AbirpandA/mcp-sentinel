import type { NextFunction, Request, Response } from "express";
import { userByToken, type User } from "./data.js";

declare module "express-serve-static-core" {
  interface Request {
    user?: User;
  }
}

/** Resolve a bearer token from an Authorization header value. */
export function identify(authorization: string | undefined): User | undefined {
  if (!authorization) return undefined;
  const match = /^Bearer\s+(.+)$/i.exec(authorization.trim());
  return match ? userByToken(match[1].trim()) : undefined;
}

/** Attach req.user when a valid token is present. Never rejects on its own. */
export function attachUser(req: Request, _res: Response, next: NextFunction) {
  req.user = identify(req.header("authorization"));
  next();
}

export function sendError(res: Response, status: 401 | 403 | 404 | 400, message: string) {
  if (status === 401) res.setHeader("WWW-Authenticate", 'Bearer realm="mcp-sentinel-sandbox"');
  const error = { 400: "bad_request", 401: "unauthorized", 403: "forbidden", 404: "not_found" }[status];
  res.status(status).json({ error, message });
}

export function requireAuth(req: Request, res: Response, next: NextFunction) {
  if (!req.user) return sendError(res, 401, "Missing or invalid bearer token");
  next();
}

export function requireAdmin(req: Request, res: Response, next: NextFunction) {
  if (!req.user) return sendError(res, 401, "Missing or invalid bearer token");
  if (req.user.role !== "admin") return sendError(res, 403, "Admin role required");
  next();
}
