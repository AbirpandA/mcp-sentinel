/**
 * A tiny, offline OAuth setup so audience validation can be tested:
 *
 *   POST /oauth/token { "resource": "<url>" }   (authenticate with a static demo token)
 *     -> { access_token: <HS256 JWT with aud = resource>, token_type, expires_in }
 *   GET /.well-known/oauth-protected-resource[/mcp]   (RFC 9728 metadata)
 *
 * MCP endpoints accept these JWTs in addition to the static demo tokens.
 *
 * MISCONFIG #8 — audience not validated (toggle: audienceUnchecked; the shape
 * of CVE-2026-111771 in the official TypeScript SDK).
 * Vulnerable: any correctly signed, unexpired token is accepted, even one
 * minted for a different API (aud = /other-api).
 * Patched:    aud must equal this MCP server's resource URL.
 *
 * Demo-only: the signing key is random per boot and HS256 is used for
 * brevity. Real deployments use an external authorization server.
 */
import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import { Router, type Request } from "express";
import { identify, sendError } from "./auth.js";
import { toggles } from "./config.js";
import { USERS, type User } from "./data.js";

const KEY = randomBytes(32);
const TTL_SECONDS = 300;

const b64url = (buf: Buffer | string) => Buffer.from(buf).toString("base64url");
const sign = (data: string) => createHmac("sha256", KEY).update(data).digest();

/** Origin as seen by the caller, e.g. http://localhost:4000. */
export function origin(req: Request): string {
  return `${req.protocol}://${req.get("host")}`;
}

/** The OAuth resource identifier of this MCP server. */
export function mcpResource(req: Request): string {
  return `${origin(req)}/mcp`;
}

export function mintJwt(sub: string, aud: string, iss: string, now = Math.floor(Date.now() / 1000)): string {
  const head = b64url(JSON.stringify({ alg: "HS256", typ: "JWT" }));
  const body = b64url(JSON.stringify({ iss, sub, aud, iat: now, exp: now + TTL_SECONDS }));
  return `${head}.${body}.${b64url(sign(`${head}.${body}`))}`;
}

const looksLikeJwt = (t: string) => t.split(".").length === 3;

/** Verify signature, expiry and (unless misconfigured) audience; return the user or undefined. */
function verifyJwt(token: string, expectedAud: string): User | undefined {
  const [head, body, sig] = token.split(".");
  let given: Buffer;
  try {
    given = Buffer.from(sig, "base64url");
  } catch {
    return undefined;
  }
  const want = sign(`${head}.${body}`);
  if (given.length !== want.length || !timingSafeEqual(given, want)) return undefined;
  let claims: { sub?: string; aud?: string; exp?: number };
  try {
    claims = JSON.parse(Buffer.from(body, "base64url").toString("utf8"));
  } catch {
    return undefined;
  }
  if (typeof claims.exp !== "number" || claims.exp < Math.floor(Date.now() / 1000)) return undefined;
  if (!toggles.audienceUnchecked && claims.aud !== expectedAud) return undefined;
  return USERS.find((u) => u.id === claims.sub);
}

/**
 * Identity for MCP requests: a JWT minted by /oauth/token (audience-checked),
 * or a static demo token.
 */
export function identifyMcp(req: Request): User | undefined {
  const authorization = req.header("authorization");
  const match = authorization ? /^Bearer\s+(.+)$/i.exec(authorization.trim()) : null;
  if (match && looksLikeJwt(match[1].trim())) return verifyJwt(match[1].trim(), mcpResource(req));
  return identify(authorization);
}

export const oauthRouter = Router();

oauthRouter.post("/oauth/token", (req, res) => {
  const user = identify(req.header("authorization"));
  if (!user) return sendError(res, 401, "Authenticate with a demo bearer token to mint an access token");
  const resource = req.body?.resource;
  if (typeof resource !== "string" || resource === "") return sendError(res, 400, "resource (RFC 8707) is required");
  res.json({ access_token: mintJwt(user.id, resource, origin(req)), token_type: "Bearer", expires_in: TTL_SECONDS });
});

const metadata = (req: Request) => ({
  resource: mcpResource(req),
  authorization_servers: [origin(req)],
  bearer_methods_supported: ["header"],
  resource_name: "Acme Billing MCP (sandbox)",
});
oauthRouter.get("/.well-known/oauth-protected-resource", (req, res) => res.json(metadata(req)));
oauthRouter.get("/.well-known/oauth-protected-resource/mcp", (req, res) => res.json(metadata(req)));
