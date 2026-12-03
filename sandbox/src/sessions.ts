/**
 * Stateful MCP over Streamable HTTP at /mcp/stateful.
 *
 * `initialize` (with a valid bearer token) creates a session whose MCP server
 * is bound to the caller's identity, the common SDK pattern. Later requests
 * carry the `Mcp-Session-Id` header.
 *
 * MISCONFIG #7 — session not bound to the principal (toggle: sessionUnbound;
 * the CVE-2026-52869 class in the official Python SDK < 1.27.2).
 * Vulnerable: any valid token plus someone else's session id is served by
 * that session, so the caller acts as the session's creator.
 * Patched:    the token's user must be the session's creator; otherwise the
 * session is reported as not found (404), without confirming it exists.
 */
import { randomUUID } from "node:crypto";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { isInitializeRequest } from "@modelcontextprotocol/sdk/types.js";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { Router, type Request, type Response } from "express";
import { identify } from "./auth.js";
import { toggles } from "./config.js";
import { buildMcpServer } from "./mcp.js";

interface Session {
  transport: StreamableHTTPServerTransport;
  server: McpServer;
  ownerId: string;
}

const MAX_SESSIONS = 100;
const sessions = new Map<string, Session>();

function rpcError(res: Response, status: number, message: string) {
  if (status === 401) res.setHeader("WWW-Authenticate", 'Bearer realm="mcp-sentinel-sandbox"');
  res.status(status).json({ jsonrpc: "2.0", error: { code: -32000, message }, id: null });
}

/** Resolve the session for this request, enforcing (or not) the principal binding. */
function lookup(req: Request, res: Response): Session | undefined {
  const sid = req.header("mcp-session-id")!;
  const session = sessions.get(sid);
  if (!session) {
    rpcError(res, 404, "Session not found");
    return undefined;
  }
  const user = identify(req.header("authorization"));
  if (!user) {
    rpcError(res, 401, "Missing or invalid bearer token");
    return undefined;
  }
  if (!toggles.sessionUnbound && user.id !== session.ownerId) {
    rpcError(res, 404, "Session not found");
    return undefined;
  }
  return session;
}

export const statefulMcpRouter = Router();

statefulMcpRouter.post("/", async (req: Request, res: Response) => {
  try {
    if (req.header("mcp-session-id")) {
      const session = lookup(req, res);
      if (session) await session.transport.handleRequest(req, res, req.body);
      return;
    }
    if (!isInitializeRequest(req.body)) return rpcError(res, 400, "Bad request: no session id and not an initialize request");
    const authorization = req.header("authorization");
    const user = identify(authorization);
    if (!user) return rpcError(res, 401, "Missing or invalid bearer token");

    if (sessions.size >= MAX_SESSIONS) {
      const oldest = sessions.keys().next().value!;
      void sessions.get(oldest)?.transport.close();
      sessions.delete(oldest);
    }
    const server = buildMcpServer(user, authorization);
    const transport: StreamableHTTPServerTransport = new StreamableHTTPServerTransport({
      sessionIdGenerator: () => randomUUID(),
      enableJsonResponse: true,
      onsessioninitialized: (id) => {
        sessions.set(id, { transport, server, ownerId: user.id });
      },
    });
    transport.onclose = () => {
      if (transport.sessionId) sessions.delete(transport.sessionId);
    };
    await server.connect(transport);
    await transport.handleRequest(req, res, req.body);
  } catch (err) {
    console.error("stateful MCP request failed:", err);
    if (!res.headersSent) rpcError(res, 500, "Internal error");
  }
});

/** End a session (same ownership rule as any other request). */
statefulMcpRouter.delete("/", async (req: Request, res: Response) => {
  if (!req.header("mcp-session-id")) return rpcError(res, 400, "Missing Mcp-Session-Id");
  const session = lookup(req, res);
  if (session) await session.transport.handleRequest(req, res);
});

statefulMcpRouter.get("/", (_req: Request, res: Response) => {
  res.status(405).set("Allow", "POST, DELETE").json({
    jsonrpc: "2.0",
    error: { code: -32000, message: "Server-initiated streams are not supported; use POST" },
    id: null,
  });
});
