"""Snapshot-first v0.2.0 FastMCP Streamable HTTP server with fail-closed Bearer auth."""

from __future__ import annotations

import asyncio
import hmac
import json
import re
import threading
from collections import OrderedDict
from collections.abc import Callable, Mapping
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from mcp.server.fastmcp import FastMCP
from mcp.server.fastmcp.exceptions import ToolError
from mcp.types import TextContent, ToolAnnotations
from pydantic import ValidationError

from dsh_inspector.config import (
    ConfigError,
    LegacyConfigMigrationError,
    load_collector_profile_config,
    resolve_server_api_key,
)
from dsh_inspector.contracts.common import SNAPSHOT_ID_PATTERN, SafeDiagnostic
from dsh_inspector.contracts.config_models import CollectorProfileConfig, McpServerConfig
from dsh_inspector.contracts.envelope import (
    ErrorCode,
    LastRefreshAttemptSummary,
    SnapshotEnvelopeMeta,
    ToolName,
)
from dsh_inspector.contracts.mcp_tools import (
    TOOL_INPUT_MODELS,
    CompareSnapshotsInput,
    GetDshTopologyInput,
    GetPluginSummaryInput,
    GetPromptPipelineInput,
    GetRuntimeHealthInput,
    GetSanitizedConfigInput,
    ListSnapshotsInput,
)
from dsh_inspector.contracts.snapshot import (
    RefreshAttemptRecord,
    RetentionPolicyInfo,
    SnapshotHistoryEntry,
    SnapshotStoreIndex,
)
from dsh_inspector.output_guard import OutputGuard, OutputGuardError
from dsh_inspector.snapshot_queries import (
    query_compare_snapshots,
    query_dsh_topology,
    query_list_snapshots,
    query_plugin_summary,
    query_prompt_pipeline,
    query_runtime_health,
    query_sanitized_config,
)
from dsh_inspector.snapshot_store import (
    LoadedSnapshotView,
    SnapshotReader,
    VerifiedHistoryView,
    sha256_digest,
)

_MAX_LIVE_CACHE_ENTRIES = 8
_SNAPSHOT_ID_RE = re.compile(SNAPSHOT_ID_PATTERN)
_READ_ONLY_ANNOTATIONS = ToolAnnotations(
    readOnlyHint=True,
    destructiveHint=False,
    idempotentHint=True,
    openWorldHint=False,
)
_TOOL_DESCRIPTIONS: dict[ToolName, str] = {
    "get_dsh_topology": (
        "Read DSH version, distribution form, ordered bundles, preset roster, and "
        "paginated plugin instance summaries from a verified architecture snapshot."
    ),
    "get_sanitized_config": (
        "Read allowlisted layer stack, loader row configs, whole-config override alerts, "
        "and preset tool governance policies. Defaults to scope='summary'."
    ),
    "get_prompt_pipeline": (
        "Read systemPrompt service config and prompt metadata/scope strip records "
        "(respects deferred_v0_3 and $DSH_HOME unreadable privacy invariants)."
    ),
    "get_runtime_health": (
        "Read safe process metrics (zero argv/command_hint), schedule summaries, and "
        "level-filtered aggregated log error counts (no raw log lines)."
    ),
    "get_plugin_summary": (
        "Inspect a single package (<pkg>, <pkg>#<subpath>, or row:<canonical_row_path>), "
        "its mounted instances, policy-redacted README status, and runtime_only marker."
    ),
    "list_snapshots": (
        "List verified snapshot history entries, LKG pointers, and last refresh status."
    ),
    "compare_snapshots": (
        "Compute a metadata-only structural diff between two verified snapshots "
        "(never exposes raw configuration values)."
    ),
}


def _utc_now(now_fn: Callable[[], datetime] | None) -> datetime:
    dt = now_fn() if now_fn is not None else datetime.now(timezone.utc)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _standalone_input_schema(tool: ToolName) -> dict[str, Any]:
    """Generate a self-contained JSON Schema with additionalProperties=false for list_tools()."""
    return TOOL_INPUT_MODELS[tool].model_json_schema()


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
        scope_type = scope.get("type")
        if scope_type == "lifespan":
            await self.app(scope, receive, send)
            return
        if scope_type == "websocket":
            await send({"type": "websocket.close", "code": 1008})
            return
        if scope_type != "http":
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


class _LiveEphemeralBackend:
    """Thread-safe bounded in-memory backend used ONLY when local operator enables mode='live'."""

    def __init__(
        self,
        collector_config: CollectorProfileConfig,
        guard: OutputGuard,
        *,
        now_fn: Callable[[], datetime] | None = None,
    ) -> None:
        self._collector_config = collector_config
        self._guard = guard
        self._now_fn = now_fn
        self._lock = threading.Lock()
        self._cache: OrderedDict[str, tuple[LoadedSnapshotView, SnapshotHistoryEntry]] = OrderedDict()
        # Separate collection order from LRU eviction order so reading an older
        # snapshot never promotes it to latest_valid_snapshot_id.
        self._collection_order: list[str] = []

    def _ordered_entries_locked(self) -> list[SnapshotHistoryEntry]:
        return [
            self._cache[sid][1]
            for sid in reversed(self._collection_order)
            if sid in self._cache
        ]

    def _build_index_locked(
        self,
        *,
        attempted_at: str,
        outcome: str,
        latest_id: str | None,
        errors: list[SafeDiagnostic],
    ) -> SnapshotStoreIndex:
        history = self._ordered_entries_locked()
        prev_id = history[1].snapshot_id if len(history) > 1 else None
        return SnapshotStoreIndex(
            schema_version="0.2.0",
            latest_valid_snapshot_id=latest_id,
            previous_valid_snapshot_id=prev_id,
            last_attempt=RefreshAttemptRecord(
                attempted_at=attempted_at,
                outcome=outcome,  # type: ignore[arg-type]
                snapshot_id=latest_id,
                errors=errors[:32],
            ),
            retention_policy=RetentionPolicyInfo(
                max_snapshots=_MAX_LIVE_CACHE_ENTRIES,
                max_age_days=1,
            ),
            history=history,
        )

    def collect_ephemeral(self) -> LoadedSnapshotView:
        # Imported lazily so default mode='snapshot' never imports collector modules.
        from dsh_inspector.native_collector import collect_architecture_snapshot

        now_dt = _utc_now(self._now_fn)
        result = collect_architecture_snapshot(
            self._collector_config,
            trigger="live_ephemeral",
            now=now_dt,
        )
        if result.is_total_failure or result.snapshot is None:
            raise OutputGuardError(
                "ERR_SNAPSHOT_UNAVAILABLE",
                "Live ephemeral snapshot collection failed.",
            )
        model, compact_json = self._guard.validate_snapshot_for_persist(result.snapshot)
        raw_bytes = compact_json.encode("utf-8")
        snap_id = model.header.snapshot_id
        outcome = "succeeded" if model.completeness == "full" else "partial_saved"
        meta = SnapshotEnvelopeMeta(
            snapshot_id=snap_id,
            collected_at=model.header.collected_at,
            age_seconds=0,
            freshness="fresh",
            completeness=model.completeness,
            mode="live",
            last_refresh_attempt=LastRefreshAttemptSummary(
                attempted_at=model.header.collected_at,
                outcome=outcome,
                error_codes=[],
            ),
        )
        warnings: list[SafeDiagnostic] = []
        if model.completeness == "partial":
            warnings.append(
                SafeDiagnostic(
                    code="WARN_SNAPSHOT_PARTIAL",
                    severity="warning",
                    component="profile_composition",
                    logical_target=snap_id,
                    summary="Snapshot completed partially; inspect component statuses for failed components.",
                )
            )
        entry = SnapshotHistoryEntry(
            snapshot_id=snap_id,
            filename=f"{snap_id}.json",
            sha256=sha256_digest(raw_bytes),
            collected_at=model.header.collected_at,
            ttl_seconds=model.header.ttl_seconds,
            completeness=model.completeness,
            target_fingerprint=model.header.target_fingerprint,
            dsh_version=model.environment.installation.dsh_version,
            byte_size=len(raw_bytes),
        )
        with self._lock:
            dummy_idx = self._build_index_locked(
                attempted_at=model.header.collected_at,
                outcome=outcome,
                latest_id=snap_id,
                errors=[],
            )
            view = LoadedSnapshotView(
                snapshot=model,
                meta=meta,
                warnings=tuple(warnings),
                index=dummy_idx,
            )
            self._cache[snap_id] = (view, entry)
            self._cache.move_to_end(snap_id)
            if snap_id in self._collection_order:
                self._collection_order.remove(snap_id)
            self._collection_order.append(snap_id)
            while len(self._cache) > _MAX_LIVE_CACHE_ENTRIES:
                evicted_id, _ = self._cache.popitem(last=False)
                if evicted_id in self._collection_order:
                    self._collection_order.remove(evicted_id)
            updated_idx = self._build_index_locked(
                attempted_at=model.header.collected_at,
                outcome=outcome,
                latest_id=snap_id,
                errors=[],
            )
            view = LoadedSnapshotView(
                snapshot=model,
                meta=meta,
                warnings=tuple(warnings),
                index=updated_idx,
            )
            self._cache[snap_id] = (view, entry)
            return view

    def load_snapshot(self, snapshot_id: str | None = None, *, now: datetime | None = None) -> LoadedSnapshotView:
        del now
        if snapshot_id is None:
            return self.collect_ephemeral()
        if _SNAPSHOT_ID_RE.fullmatch(snapshot_id) is None:
            raise OutputGuardError("ERR_INVALID_PARAMETER", "Invalid snapshot identifier format.")
        with self._lock:
            found = self._cache.get(snapshot_id)
            if found is None:
                raise OutputGuardError(
                    "ERR_SNAPSHOT_NOT_FOUND",
                    "Requested ephemeral snapshot was not found in live cache.",
                )
            self._cache.move_to_end(snapshot_id)
            return found[0]

    def inspect_verified_history(self, *, now: datetime | None = None) -> VerifiedHistoryView:
        now_str = _utc_now(lambda: now).strftime("%Y-%m-%dT%H:%M:%SZ") if now is not None else _utc_now(self._now_fn).strftime("%Y-%m-%dT%H:%M:%SZ")
        with self._lock:
            entries = tuple(self._ordered_entries_locked())
            eff_latest = entries[0].snapshot_id if entries else None
            eff_prev = entries[1].snapshot_id if len(entries) > 1 else None
            idx = self._build_index_locked(
                attempted_at=now_str,
                outcome="succeeded" if eff_latest is not None else "failed_no_valid_snapshot",
                latest_id=eff_latest,
                errors=[],
            )
            return VerifiedHistoryView(
                index=idx,
                effective_latest_snapshot_id=eff_latest,
                effective_previous_snapshot_id=eff_prev,
                verified_entries=entries,
                unreadable_snapshot_ids=(),
                warnings=(),
            )


class _LiveListReaderAdapter:
    """Adapter presenting _LiveEphemeralBackend through SnapshotReader's list interface."""

    def __init__(self, backend: _LiveEphemeralBackend) -> None:
        self._backend = backend

    def inspect_verified_history(self, *, now: datetime | None = None) -> VerifiedHistoryView:
        return self._backend.inspect_verified_history(now=now)

    def load_snapshot(self, snapshot_id: str | None = None, *, now: datetime | None = None) -> LoadedSnapshotView:
        del now
        if snapshot_id is None:
            hist = self._backend.inspect_verified_history()
            if hist.effective_latest_snapshot_id is None:
                raise OutputGuardError(
                    "ERR_SNAPSHOT_UNAVAILABLE",
                    "No ephemeral snapshot is cached yet.",
                )
            return self._backend.load_snapshot(hist.effective_latest_snapshot_id)
        return self._backend.load_snapshot(snapshot_id)


def _map_validation_error(
    tool: ToolName,
    exc: ValidationError,
) -> tuple[ErrorCode, str, dict[str, Any]]:
    errs = exc.errors()
    has_extra = any(e.get("type") == "extra_forbidden" for e in errs)
    if has_extra:
        return (
            "ERR_INVALID_PARAMETER",
            "Unexpected or unsupported tool parameter supplied.",
            {},
        )
    allowed_fields = set(TOOL_INPUT_MODELS[tool].model_fields.keys())
    first_loc = errs[0].get("loc", ()) if errs else ()
    param_name = first_loc[0] if first_loc and isinstance(first_loc[0], str) else None
    safe_details: dict[str, Any] = (
        {"parameter": param_name} if param_name in allowed_fields else {}
    )
    if tool == "get_sanitized_config" and param_name == "scope":
        return (
            "ERR_INVALID_SCOPE",
            "Requested configuration scope is not permitted or recognized.",
            safe_details,
        )
    if param_name == "cursor":
        return (
            "ERR_INVALID_CURSOR",
            "Pagination cursor is invalid, tampered, or bound to a different snapshot.",
            safe_details,
        )
    return (
        "ERR_INVALID_PARAMETER",
        "One or more request parameters failed validation.",
        safe_details,
    )


class GuardedFastMCP(FastMCP):
    """FastMCP subclass enforcing strict Pydantic input validation and OutputGuard on all 7 tools."""

    def __init__(
        self,
        config: McpServerConfig,
        *,
        reader: SnapshotReader,
        guard: OutputGuard,
        live_backend: _LiveEphemeralBackend | None = None,
        now_fn: Callable[[], datetime] | None = None,
    ) -> None:
        super().__init__(
            "dsh-inspector-mcp",
            host=config.host,
            port=config.port,
            stateless_http=True,
        )
        self._server_config = config
        self._reader = reader
        self._guard = guard
        self._live_backend = live_backend
        self._now_fn = now_fn
        self._register_frozen_tools()

    def _register_frozen_tools(self) -> None:
        def _placeholder() -> str:  # pragma: no cover - bypassed by call_tool override
            raise RuntimeError("Direct tool invocation bypassed GuardedFastMCP.call_tool.")

        for tool_name in TOOL_INPUT_MODELS:
            self.add_tool(
                _placeholder,
                name=tool_name,
                description=_TOOL_DESCRIPTIONS[tool_name],
                annotations=_READ_ONLY_ANNOTATIONS,
                structured_output=False,
            )
            tool_obj = self._tool_manager.get_tool(tool_name)
            if tool_obj is not None:
                tool_obj.parameters = _standalone_input_schema(tool_name)

    def _load_view(self, snapshot_id: str | None) -> LoadedSnapshotView:
        now_dt = _utc_now(self._now_fn)
        if self._live_backend is not None:
            return self._live_backend.load_snapshot(snapshot_id, now=now_dt)
        return self._reader.load_snapshot(snapshot_id, now=now_dt)

    def _dispatch(self, tool: ToolName, inp: Any) -> Any:
        now_dt = _utc_now(self._now_fn)
        if tool == "list_snapshots":
            list_reader: Any = (
                _LiveListReaderAdapter(self._live_backend)
                if self._live_backend is not None
                else self._reader
            )
            return query_list_snapshots(list_reader, inp, self._guard, now=now_dt)
        if tool == "compare_snapshots":
            return query_compare_snapshots(
                lambda sid: self._load_view(sid),
                inp,
                self._guard,
            )
        view = self._load_view(inp.snapshot_id)
        if tool == "get_dsh_topology":
            return query_dsh_topology(view, inp, self._guard)
        if tool == "get_sanitized_config":
            return query_sanitized_config(view, inp, self._guard)
        if tool == "get_prompt_pipeline":
            return query_prompt_pipeline(view, inp, self._guard)
        if tool == "get_runtime_health":
            return query_runtime_health(view, inp, self._guard)
        if tool == "get_plugin_summary":
            return query_plugin_summary(view, inp, self._guard)
        raise OutputGuardError("ERR_INVALID_PARAMETER", "Requested tool is not supported.")

    async def call_tool(
        self,
        name: str,
        arguments: dict[str, Any] | None = None,
    ) -> list[TextContent]:
        if name not in TOOL_INPUT_MODELS:
            raise ToolError("Requested tool is not registered on this read-only server.")
        tool: ToolName = name  # type: ignore[assignment]
        raw_args: Any = {} if arguments is None else arguments
        if not isinstance(raw_args, dict):
            err_resp = self._guard.build_error_response(
                tool,
                "ERR_INVALID_PARAMETER",
                "Tool arguments must be a JSON object.",
            )
            return [TextContent(type="text", text=err_resp.compact_json)]

        try:
            inp = TOOL_INPUT_MODELS[tool].model_validate(raw_args)
        except ValidationError as exc:
            code, msg, safe_details = _map_validation_error(tool, exc)
            err_resp = self._guard.build_error_response(
                tool,
                code,
                msg,
                details=safe_details,
            )
            return [TextContent(type="text", text=err_resp.compact_json)]

        try:
            guarded = await asyncio.to_thread(self._dispatch, tool, inp)
        except OutputGuardError as exc:
            details: dict[str, Any] = {}
            cand_sid = getattr(inp, "snapshot_id", None)
            if (
                exc.code == "ERR_SNAPSHOT_NOT_FOUND"
                and isinstance(cand_sid, str)
                and _SNAPSHOT_ID_RE.fullmatch(cand_sid) is not None
            ):
                details["snapshot_id"] = cand_sid
            guarded = self._guard.build_error_response(
                tool,
                exc.code,
                exc.summary,
                details=details or None,
            )
        except Exception:
            guarded = self._guard.build_error_response(
                tool,
                "ERR_OUTPUT_GUARD_REJECTED",
                "Request failed closed during snapshot processing.",
            )
        return [TextContent(type="text", text=guarded.compact_json)]


def _validate_server_config_object(config: Any) -> McpServerConfig:
    if not isinstance(config, McpServerConfig):
        raise LegacyConfigMigrationError(
            "v0.2.0 server requires a validated McpServerConfig (config_kind='mcp_server'). "
            "Legacy InspectorConfig is no longer supported for serve."
        )
    try:
        return McpServerConfig.model_validate(config.model_dump(by_alias=True))
    except ValidationError:
        raise ConfigError("Invalid McpServerConfig supplied to server startup.") from None


def create_mcp_server(
    config: McpServerConfig,
    *,
    now_fn: Callable[[], datetime] | None = None,
) -> GuardedFastMCP:
    """Create the v0.2.0 Snapshot-first GuardedFastMCP instance registering ONLY 7 read-only tools."""
    validated = _validate_server_config_object(config)
    guard = OutputGuard(max_chars=validated.snapshot_reader.max_response_chars)
    reader = SnapshotReader.from_server_config(validated, output_guard=guard)

    live_backend: _LiveEphemeralBackend | None = None
    if validated.mode == "live":
        assert validated.allow_live_mode is True
        assert validated.live_target_config_path is not None
        live_collector_cfg = load_collector_profile_config(Path(validated.live_target_config_path))
        live_backend = _LiveEphemeralBackend(live_collector_cfg, guard, now_fn=now_fn)

    return GuardedFastMCP(
        validated,
        reader=reader,
        guard=guard,
        live_backend=live_backend,
        now_fn=now_fn,
    )


def create_app(
    config: McpServerConfig,
    *,
    environ: Mapping[str, str] | None = None,
    now_fn: Callable[[], datetime] | None = None,
) -> Any:
    """Create the authenticated Streamable HTTP ASGI application (fail-closed)."""
    validated = _validate_server_config_object(config)
    api_key = resolve_server_api_key(validated, environ=environ)
    mcp = create_mcp_server(validated, now_fn=now_fn)
    inner_app = mcp.streamable_http_app()
    return BearerAuthMiddleware(inner_app, api_key=api_key)


__all__ = [
    "BearerAuthMiddleware",
    "GuardedFastMCP",
    "create_app",
    "create_mcp_server",
]
