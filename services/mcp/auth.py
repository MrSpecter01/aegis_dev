"""Caller authentication middleware for FastMCP HTTP transports."""

import hmac
import os
from typing import Any, Optional

from mcp.server.fastmcp import FastMCP
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse


def _resolve_mcp_token(explicit_token: Optional[str] = None) -> str:
    if explicit_token is not None:
        return explicit_token.strip()
    return (os.getenv("AEGIS_MCP_AUTH_TOKEN") or "").strip()


class MCPAuthMiddleware(BaseHTTPMiddleware):
    """Require Bearer or X-API-Key token on MCP endpoints when configured (and always in production)."""

    def __init__(self, app: Any, token: Optional[str] = None) -> None:
        super().__init__(app)
        self._explicit_token = token

    async def dispatch(self, request: Request, call_next: Any) -> Any:
        if request.method == "GET" and request.url.path == "/health":
            return await call_next(request)

        expected = _resolve_mcp_token(self._explicit_token)
        env_mode = (os.getenv("AEGIS_ENV") or "").strip().lower()
        if not expected:
            allow_unauth = (
                (os.getenv("AEGIS_ALLOW_UNAUTHENTICATED_MCP") or "").strip().lower()
                in ("1", "true", "yes")
            )
            if allow_unauth and env_mode != "production":
                return await call_next(request)
            return JSONResponse(
                {
                    "detail": (
                        "MCP server misconfigured: AEGIS_MCP_AUTH_TOKEN is required "
                        "(set AEGIS_ALLOW_UNAUTHENTICATED_MCP=true only for local dev)"
                    )
                },
                status_code=503,
            )

        auth_header = request.headers.get("Authorization") or ""
        bearer = auth_header[len("Bearer "):].strip() if auth_header.startswith("Bearer ") else ""
        api_key = (request.headers.get("X-API-Key") or "").strip()
        provided = bearer or api_key

        if not provided:
            return JSONResponse({"detail": "Missing MCP authentication token"}, status_code=401)
        if not hmac.compare_digest(provided, expected):
            return JSONResponse({"detail": "Invalid MCP authentication token"}, status_code=403)

        return await call_next(request)


def wrap_mcp_with_auth(app: FastMCP, token: Optional[str] = None) -> FastMCP:
    """Attach MCPAuthMiddleware to a FastMCP instance's Starlette HTTP app."""
    orig_factory = app.streamable_http_app

    def _authed_streamable_http_app(*args: Any, **kwargs: Any) -> Any:
        starlette_app = orig_factory(*args, **kwargs)
        if not getattr(starlette_app, "_aegis_auth_wrapped", False):
            starlette_app.add_middleware(MCPAuthMiddleware, token=token)
            setattr(starlette_app, "_aegis_auth_wrapped", True)
        return starlette_app

    app.streamable_http_app = _authed_streamable_http_app  # type: ignore[method-assign]
    return app

