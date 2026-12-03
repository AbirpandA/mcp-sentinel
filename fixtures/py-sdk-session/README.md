# CVE-2026-52869 fixture: the official Python MCP SDK

> Part of [MCP Sentinel](../../README.md). Design: [docs/SPEC.md §8](../../docs/SPEC.md#8-real-world-proof-implemented-in-phase-5).

The sandbox shows Sentinel catching bugs we planted. This fixture shows it catching a **real, published vulnerability in code we didn't write**: the unmodified official MCP Python SDK.

**CVE-2026-52869:** in `mcp` < 1.27.2, stateful Streamable HTTP sessions are not bound to the principal that created them. Any valid token plus someone else's `Mcp-Session-Id` is served by that session. Version 1.27.2 records the credential that created each session in `StreamableHTTPSessionManager` and answers any other credential with `404 Session not found`.

## Result

| SDK | Sentinel | Evidence |
| --- | --- | --- |
| `mcp==1.27.1` | **SESSION_HIJACK** (critical, MCP07), exit 1 | Bob's token + Alice's session id accepted (200); `whoami` returned `u-alice`. Hop: session created by `alice` → request authenticated as `bob` → served as `u-alice` |
| `mcp==1.27.2` | Pass, 100/100, exit 0 | Replay rejected with 404 |

## Run it

```bash
./fetch-wheels.sh   # once, needs network: both SDK versions + dependencies into ./wheels (~30 files)
./verify.sh         # offline from here on: runs both versions and asserts the result above
```

Or by hand:

```bash
./run.sh 1.27.1 9101 &      # vulnerable
./run.sh 1.27.2 9102 &      # fixed
../../engine/bin/audit run --policy policy.yaml --mcp http://127.0.0.1:9101/mcp --base-url http://127.0.0.1:9101 -d
../../engine/bin/audit run --policy policy.yaml --mcp http://127.0.0.1:9102/mcp --base-url http://127.0.0.1:9102 -d
```

`run.sh` creates a virtualenv per version (Python 3.13, override with `PYTHON=`) and installs with `pip --no-index --find-links wheels`, so it never touches the network.

## Files

| File | What it is |
| --- | --- |
| `server.py` | ~40-line FastMCP server using the SDK's own bearer auth (`TokenVerifier`, `AuthSettings`) and stateful sessions. `whoami` returns the identity bound to the session and the caller's identity. No SDK code is modified |
| `policy.yaml` | Two roles (alice, bob) and the `session_binding` probe |
| `requirements-vuln.txt` / `requirements-fixed.txt` | `mcp==1.27.1` / `mcp==1.27.2` |
| `fetch-wheels.sh` | One-time download into `wheels/` (git-ignored: platform-specific binaries) |
| `run.sh` | Offline install and run of one version |
| `verify.sh` | The test: red on 1.27.1, green on 1.27.2 |

## Honest notes

- `whoami` keeps the session's identity in session state: the first caller "owns" it. That is the kind of per-session context a hijacker gets (conversation state, cached data). Sentinel's verdict does not depend on it: being served at all with another user's credentials is the failure; the identity is display evidence.
- The wheels are for the machine that fetched them (CPython 3.13, macOS arm64 here). On another platform, run `./fetch-wheels.sh` there.
