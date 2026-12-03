"""CVE-2026-52869 fixture: a minimal server on the *unmodified* official MCP
Python SDK, run with either mcp==1.27.1 (vulnerable) or mcp==1.27.2 (fixed).

It uses the SDK's own bearer-token auth and stateful Streamable HTTP sessions.
Nothing in the SDK is patched; the only difference between the two runs is
the installed SDK version.

The `whoami` tool reports the identity *bound to the session* (the user who
made the session's first call) next to the identity of the current request.
On 1.27.1 another user's valid token plus a known Mcp-Session-Id is served by
that session; on 1.27.2 the SDK answers 404 "Session not found".

Demo-only static tokens; binds to 127.0.0.1.
"""
import os

from importlib.metadata import version

from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.provider import AccessToken, TokenVerifier
from mcp.server.auth.settings import AuthSettings
from mcp.server.fastmcp import Context, FastMCP

PORT = int(os.environ.get("PORT", "9101"))
BASE = f"http://127.0.0.1:{PORT}"
TOKENS = {"alice-token": "u-alice", "bob-token": "u-bob"}


class StaticTokenVerifier(TokenVerifier):
    """Accept the two demo tokens; client_id is the user id."""

    async def verify_token(self, token: str) -> AccessToken | None:
        user = TOKENS.get(token)
        return AccessToken(token=token, client_id=user, scopes=["mcp"]) if user else None


mcp = FastMCP(
    "cve-2026-52869-fixture",
    host="127.0.0.1",
    port=PORT,
    stateless_http=False,  # stateful: initialize issues Mcp-Session-Id
    json_response=True,
    token_verifier=StaticTokenVerifier(),
    auth=AuthSettings(issuer_url=BASE, resource_server_url=f"{BASE}/mcp", required_scopes=["mcp"]),
)


@mcp.tool()
def whoami(ctx: Context) -> dict:
    """Return the identity bound to this MCP session and the caller's identity."""
    session = ctx.session
    caller = get_access_token()
    caller_id = caller.client_id if caller else None
    if not hasattr(session, "fixture_owner"):
        session.fixture_owner = caller_id  # first caller owns the session's state
    return {"id": session.fixture_owner, "caller": caller_id, "sdk": version("mcp")}


if __name__ == "__main__":
    print(f"mcp=={version('mcp')} fixture on {BASE}/mcp", flush=True)
    mcp.run(transport="streamable-http")
