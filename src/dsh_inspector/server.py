"""FastMCP Streamable HTTP server with fail-closed pure-ASGI Bearer auth middleware."""

from __future__ import annotations

import hmac
import json
from typing import Any

from mcp.server.fastmcp import FastMCP

from dsh_inspector.collectors import (
    InvalidParameterError,
    build_envelope,
    collect_plugin_summary,
    collect_prompt_pipeline,
    collect_runtime_health,
    collect_sanitized_config,
    collect_topology,
)
from dsh_inspector.config import InspectorConfig
from dsh_inspector.profile import load_profile
from dsh_inspector.safe_reader import SafeReader, SecurityViolationError


class BearerAuthMiddleware:
    """Pure ASGI middleware enforcing constant-time Bearer token auth on HTTP requests.

    Avoids Starlette BaseHTTPMiddleware so SSE/Streamable HTTP responses and anyio
    task groups stream cleanly without buffering interference.
    """

    def __init__(self, app: Any, api_key: str) -> None:
        if not api_key or not api_key.strip():
            raise ValueError("BearerAuthMiddleware requires a non-empty api_key.")
        self.app = app
        self._expected_bytes = api_key.encode("utf-8")

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        auth_value: str | None = None
        for raw_name, raw_val in scope.get("headers") or ():
            if raw_name.lower() == b"authorization":
                auth_value = raw_val.decode("latin-1")
                break

        if not self._is_authorized(auth_value):
            body = json.dumps(
                {
                    "error": "unauthorized",
                    "message": "Invalid or missing Bearer token.",
                },
                ensure_ascii=False,
            ).encode("utf-8")
            await send(
                {
                    "type": "http.response.start",
                    "status": 401,
                    "headers": [
                        (b"content-type", b"application/json"),
                        (b"content-length", str(len(body)).encode("ascii")),
                        (b"www-authenticate", b"Bearer"),
                    ],
                }
            )
            await send(
                {
                    "type": "http.response.body",
                    "body": body,
                }
            )
            return

        await self.app(scope, receive, send)

    def _is_authorized(self, header_value: str | None) -> bool:
        if not header_value:
            return False
        parts = header_value.split(" ", 1)
        if len(parts) != 2 or parts[0].lower() != "bearer":
            return False
        token = parts[1].strip()
        if not token:
            return False
        return hmac.compare_digest(token.encode("utf-8"), self._expected_bytes)


def _dump_json(payload: dict[str, Any]) -> str:
    return json.dumps(payload, ensure_ascii=False, separators=(",", ":"))


def _build_runtime_context(config: InspectorConfig) -> tuple[SafeReader, Any]:
    config.validate_paths()
    profile = load_profile(config.profile_path)
    reader = SafeReader(
        dsh_root=config.dsh_root,  # type: ignore[arg-type]
        data_dir=config.dsh_data_dir,
        extra_blacklist=profile.extra_blacklist,
    )
    return reader, profile


def create_mcp_server(config: InspectorConfig) -> FastMCP:
    """Create FastMCP instance registering ONLY the 5 approved read-only tools."""
    config.validate_paths()

    mcp = FastMCP(
        "dsh-inspector-mcp",
        host=config.host,
        port=config.port,
        stateless_http=True,
    )

    @mcp.tool()
    def get_dsh_topology() -> str:
        """Get DSH core version, read-only Git status (no diff), and plugin topology."""
        reader, profile = _build_runtime_context(config)
        data, warnings = collect_topology(reader, profile)
        return _dump_json(build_envelope(data, warnings, max_chars=config.max_response_chars))

    @mcp.tool()
    def get_sanitized_config(scope: str = "all") -> str:
        """Get whitelisted core config and/or recursively sanitized plugin configs.

        Args:
            scope: 'all', 'core', or a specific discovered plugin name.
        """
        reader, profile = _build_runtime_context(config)
        try:
            data, warnings = collect_sanitized_config(reader, profile, scope=scope)
        except (InvalidParameterError, SecurityViolationError) as exc:
            return _dump_json(
                build_envelope(
                    {"error": "invalid_scope", "message": str(exc)},
                    warnings=[str(exc)],
                    max_chars=config.max_response_chars,
                )
            )
        return _dump_json(build_envelope(data, warnings, max_chars=config.max_response_chars))

    @mcp.tool()
    def get_prompt_pipeline() -> str:
        """Analyze static prompt injection hooks and template sizes respecting PROMPT_MODE."""
        reader, profile = _build_runtime_context(config)
        prompt_mode = config.get_active_prompt_mode()
        data, warnings = collect_prompt_pipeline(reader, profile, prompt_mode=prompt_mode)
        return _dump_json(build_envelope(data, warnings, max_chars=config.max_response_chars))

    @mcp.tool()
    def get_runtime_health(lines: int = 50, level: str = "WARN") -> str:
        """Observe process liveness, heartbeat state, and scrubbed recent logs.

        Args:
            lines: Number of scrubbed log lines to return (clamped to 1..200).
            level: Minimum log severity ('ERROR', 'WARN', or 'INFO').
        """
        reader, profile = _build_runtime_context(config)
        try:
            data, warnings = collect_runtime_health(reader, profile, lines=lines, level=level)
        except (InvalidParameterError, SecurityViolationError) as exc:
            return _dump_json(
                build_envelope(
                    {"error": "invalid_parameter", "message": str(exc)},
                    warnings=[str(exc)],
                    max_chars=config.max_response_chars,
                )
            )
        return _dump_json(build_envelope(data, warnings, max_chars=config.max_response_chars))

    @mcp.tool()
    def get_plugin_summary(plugin_name: str) -> str:
        """Inspect a single discovered plugin's manifest, 2-level tree, README, and exports.

        Args:
            plugin_name: Exact plugin identifier discovered by get_dsh_topology.
        """
        reader, profile = _build_runtime_context(config)
        try:
            data, warnings = collect_plugin_summary(reader, profile, plugin_name=plugin_name)
        except (InvalidParameterError, SecurityViolationError) as exc:
            return _dump_json(
                build_envelope(
                    {"error": "invalid_plugin_name", "message": str(exc)},
                    warnings=[str(exc)],
                    max_chars=config.max_response_chars,
                )
            )
        return _dump_json(build_envelope(data, warnings, max_chars=config.max_response_chars))

    return mcp


def create_app(config: InspectorConfig) -> Any:
    """Create the authenticated Streamable HTTP ASGI application (fail-closed)."""
    config.validate_for_serve()
    assert config.api_key is not None
    mcp = create_mcp_server(config)
    inner_app = mcp.streamable_http_app()
    return BearerAuthMiddleware(inner_app, api_key=config.api_key)
