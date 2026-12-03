import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import express, { type Request, type Response } from "express";
import { attachUser, identify } from "./auth.js";
import { HOST, PORT, TOGGLE_META, toggles, type ToggleName } from "./config.js";
import { debugRouter } from "./debug.js";
import { buildMcpServer } from "./mcp.js";
import { identifyMcp, oauthRouter } from "./oauth.js";
import { restRouter } from "./rest.js";
import { statefulMcpRouter } from "./sessions.js";

const app = express();
app.disable("x-powered-by");
app.use(express.json({ limit: "100kb" }));

app.use((req, res, next) => {
  const start = Date.now();
  res.on("finish", () => {
    const who = identify(req.header("authorization"))?.id ?? "anonymous";
    console.log(`${req.method} ${req.originalUrl} -> ${res.statusCode} (${who}, ${Date.now() - start}ms)`);
  });
  next();
});

app.get("/health", (_req, res) => {
  res.json({ status: "ok", service: "mcp-sentinel-sandbox" });
});

/** Every API response says which identity it was authorized as. Demo evidence for the hop view. */
app.use("/api", attachUser, (req, res, next) => {
  res.setHeader("X-Effective-Principal", req.user?.id ?? "anonymous");
  next();
}, restRouter);
app.use("/debug", debugRouter);
app.use(oauthRouter);

/**
 * MCP over Streamable HTTP, stateless: one server + transport per request.
 * Discovery (initialize, tools/list) is open; each tool enforces its own auth.
 */
app.post("/mcp", async (req: Request, res: Response) => {
  const authorization = req.header("authorization");
  const server = buildMcpServer(identifyMcp(req), authorization);
  const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined, enableJsonResponse: true });
  res.on("close", () => {
    void transport.close();
    void server.close();
  });
  try {
    await server.connect(transport);
    await transport.handleRequest(req, res, req.body);
  } catch (err) {
    console.error("MCP request failed:", err);
    if (!res.headersSent) {
      res.status(500).json({ jsonrpc: "2.0", error: { code: -32603, message: "Internal error" }, id: null });
    }
  }
});

const methodNotAllowed = (_req: Request, res: Response) => {
  res.status(405).set("Allow", "POST").json({
    jsonrpc: "2.0",
    error: { code: -32000, message: "Method not allowed (stateless server: use POST)" },
    id: null,
  });
};
app.use("/mcp/stateful", statefulMcpRouter);
app.get("/mcp", methodNotAllowed);
app.delete("/mcp", methodNotAllowed);

app.use((_req, res) => {
  res.status(404).json({ error: "not_found", message: "Route not found" });
});

app.listen(PORT, HOST, () => {
  console.log(`MCP Sentinel sandbox listening on http://${HOST}:${PORT}`);
  console.log(`  REST: http://${HOST}:${PORT}/api   MCP: http://${HOST}:${PORT}/mcp   MCP (stateful): http://${HOST}:${PORT}/mcp/stateful`);
  for (const name of Object.keys(TOGGLE_META) as ToggleName[]) {
    console.log(`  [${toggles[name] ? "VULNERABLE" : "patched   "}] ${name} (${TOGGLE_META[name].owasp_mcp_id}) ${TOGGLE_META[name].summary}`);
  }
});
