## 1. Executive Summary

**Product Concept:** An automated **API & MCP Security Posture Auditor** (CLI + Web Control Room + CI/CD Gate) that verifies authorization policies and tool-definition integrity across REST APIs and Model Context Protocol (MCP) servers before they reach production.

**Core Value:** While AI clients and standard API gateways handle transport and basic syntax filtering, they do not verify backend authorization logic or detect tampered MCP tool metadata. This tool gives developers a single command and a visual dashboard to audit role-based access control (RBAC), pin MCP tool schemas, and generate actionable remediation patches.

---

## 2. Problem Statement

Modern engineering teams are rapidly wrapping internal REST APIs inside MCP servers so AI agents (Claude Code, Cursor, custom workflows) can query databases, trigger pipelines, and manage tickets. This creates two urgent, verifiable security gaps:

1. **Protocol-Level Security Gap:** The MCP specification defines transport and tool discovery, but deliberately leaves security enforcement to the platform and server developer. Many MCP servers still rely on static secrets, skip OAuth 2.1 token audience validation, or lack per-request identity enforcement.
2. **Blind Spots in Traditional AppSec:** Standard SAST, SCA, and WAF tools scan source code and HTTP syntax, but they do not inspect runtime MCP tool descriptions (where **Tool Poisoning / Rug Pulls** occur under **OWASP MCP03**) or verify cross-role authorization boundaries (**OWASP MCP02: Privilege Escalation via Scope Creep** and **MCP07: Insufficient Authentication & Authorization**).

---

## 3. Core Features (Hackathon MVP Scope)

### A. MCP Integrity & Manifest Auditor

* **Cryptographic Schema Pinning:** Connects to a target MCP server, fetches its tool manifest (`tools/list`), and computes a SHA-256 hash of every tool's name, description, `inputSchema`, and annotations.
* **Rug-Pull & Drift Detection:** Compares live tool definitions against the pinned baseline. If a server silently alters a description or widens a parameter schema, the auditor flags a `SCHEMA_DRIFT` alert with a visual diff.
* **Metadata & Hygiene Checks:** Flags unguarded destructive tools lacking human-approval hints, overly broad wildcard scopes, missing OAuth audience checks, and suspicious instruction-like patterns embedded in tool descriptions.

### B. Role-Based Authorization Matrix Verifier

* **Spec-Driven Test Generation:** Parses an `openapi.yaml` (REST) or MCP manifest alongside a developer-supplied test policy file (defining expected access for `Admin`, `User A`, `User B`, and `Unauthenticated`).
* **Cross-Role Policy Verification:** Executes authorized, read-only/sandboxed policy checks across roles to verify that `User B` receives `401/403` when requesting `User A`'s resources (BOLA/IDOR) and that non-admin roles cannot invoke privileged endpoints or MCP tools (BFLA).
* **Structural Response Comparison:** Compares HTTP status codes, JSON key structures, and payload schemas across roles to catch subtle partial data leaks rather than relying solely on status codes.

### C. Security Control Room (Web Dashboard)

* **Live Posture Score:** A top-level risk grade (0–100) mapped directly to **OWASP MCP Top 10** categories (MCP01–MCP10).
* **Interactive Permission Matrix:** A color-coded grid (`Endpoints / MCP Tools` × `Roles`) where failing cells highlight the exact policy violation in plain English (e.g., *"Standard User permitted on Admin Export Tool"*).
* **Split-Screen Evidence & Fix View:** Displays **Expected Policy** vs. **Observed Response** side by side, paired with a copy-pasteable middleware/policy remediation snippet.
* **Executive Audit Export:** One-click PDF / Markdown report formatted for GitHub Pull Requests or enterprise IT sign-off.

---

## 4. System Architecture

The system follows a **decoupled CLI Engine + Local Control Plane** architecture so it runs deterministically on `localhost` during a hackathon demo and drops cleanly into GitHub Actions later.

### Data Flow

1. **Input Layer:** Developer runs the CLI (`audit run --openapi spec.yaml --mcp http://localhost:4000 --policy roles.yaml`) or triggers a scan from the Web Dashboard.
2. **Parser & Planner:** Normalizes REST endpoints and MCP tools into a unified internal `Resource[]` graph, mapping each resource to its expected role permissions.
3. **Concurrent Verification Engine:**
* **MCP Inspector Worker:** Pulls tool manifests, validates against pinned SHA-256 hashes, and runs static metadata/OWASP MCP checks.
* **Policy Matrix Worker Pool:** Runs concurrent, rate-limited role checks against the target sandbox and feeds responses into the **Structural Diff Engine**.


4. **Storage & Event Stream:** Writes scan runs, findings, and schema baselines to **SQLite** while pushing real-time progress events over **Server-Sent Events (SSE)** to the UI.
5. **Presentation Layer:** The Next.js dashboard subscribes to the SSE stream, updating the Permission Matrix and Posture Score live as each worker completes.

---

## 5. Recommended Tech Stack

| Layer | Technology | Why It Fits This Hackathon |
| --- | --- | --- |
| **Core Scanner & CLI** | **Go** (with `cobra`, `net/http`, `slog`) | Fast, single-binary distribution, effortless goroutine worker pools for concurrent policy checks, and strong systems-engineering credibility. |
| **Web Dashboard** | **Next.js (App Router) + TypeScript + Tailwind CSS** | Rapid UI iteration with a clean, minimalist dark-mode aesthetic; easy to build interactive matrices, diff viewers, and live SSE feeds. |
| **Database** | **SQLite** (via `modernc.org/sqlite` or Prisma) | Zero external infra setup—stores scan history, pinned MCP schema hashes, and audit reports locally in one file. |
| **Real-Time Streaming** | **Server-Sent Events (SSE)** | Simpler than WebSockets for unidirectional scan telemetry; makes the live demo feel responsive and dynamic. |
| **Demo Target Sandbox** | **Node.js / Express + Official MCP TypeScript SDK** | A self-contained mock SaaS app + MCP server with 3–4 intentional, toggleable misconfigurations so you can demo both "Red (Vulnerable)" and "Green (Patched)" states reliably offline. |
| **Report Export** | **React-PDF** or **Markdown-to-PDF** | Generates a crisp, boardroom-ready compliance summary with one click. |

---

## 6. Phase Execution Roadmap

1. **Phase 1 — Build the Demo Sandbox:** Create a small mock HR/Billing API + MCP server with 4 toggleable misconfigurations (missing auth on an MCP tool, cross-user resource leak, unpinned/mutated tool description, and overly broad role scope).
2. **Phase 2 — Build the Go Verification Engine:** Implement OpenAPI + MCP manifest parsing, SHA-256 schema pinning, the concurrent role-matrix runner, and the JSON structural comparator. Expose a lightweight local HTTP API + SSE endpoint.
3. **Phase 3 — Build the Control Room UI:** Build the Risk Score header, the Red/Green Permission Matrix, the Split-Screen Expected-vs-Observed panel, and the Rug-Pull Diff Viewer.
4. **Phase 4 — Polish & Report Export:** Add the remediation code snippets, PDF/Markdown export, and a one-click "Toggle Fix & Re-Scan" workflow for your stage presentation.
5. **Phase 5 — Dry Runs:** Practice the 3-minute demo end-to-end on `localhost` with zero external internet dependencies.