"""Unified OutputGuard, deep safety audit, whole-item cursor pagination, and fail-closed responses.

Implements the v0.2.0 contract boundary between internal data producers and external
MCP callers (or persisted snapshots). Never slices raw JSON strings and guarantees
compact serialized JSON length == truncation.serialized_chars <= max_chars.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Annotated, Any, TypeVar

from pydantic import Field, StrictInt, StrictStr, ValidationError

from dsh_inspector.config import DEFAULT_MAX_RESPONSE_CHARS
from dsh_inspector.contracts._base import (
    _POSIX_HOME_PREFIX,
    _POSIX_USERS_PREFIX,
    ContractModel,
    make_regex_validator,
)
from dsh_inspector.contracts.common import (
    HEX_PREFIX_12_PATTERN,
    SAFE_CONFIG_KEY_EXCEPTIONS,
    SAFE_CONFIG_KEY_FORBID_PATTERN,
    SAFE_CONFIG_KEY_PATTERN,
    SHA256_DIGEST_PATTERN,
    SNAPSHOT_ID_PATTERN,
    ComponentId,
    ErrorCode,
    JsExpressionRef,
    RedactedPlaceholder,
    SafeDiagnostic,
    SafeSummaryText,
)
from dsh_inspector.contracts.envelope import (
    CURSOR_PATTERN,
    PaginationMeta,
    ResponseEnvelopeBase,
    SnapshotEnvelopeMeta,
    StructuredError,
    StructuredErrorDetails,
    ToolName,
    TruncationMeta,
    TruncationReason,
)
from dsh_inspector.contracts.mcp_tools import TOOL_DATA_MODELS, TOOL_RESPONSE_MODELS
from dsh_inspector.contracts.snapshot import ArchitectureSnapshot
from dsh_inspector.sanitizer import is_high_entropy_secret

T = TypeVar("T")

STORE_INDEX_CURSOR_SCOPE = "store_index"
_MAX_PLAIN_DATA_DEPTH = 64

CURSOR_SCOPE_PATTERN = (
    r"^(?:summary|bundles|core|all|(?:row|preset|bundle):[A-Za-z0-9@._:/-]+|[a-z0-9][a-z0-9-]*)$"
)
CURSOR_SCOPE_FORBID_PATTERN = r"\.\.|//|\\"
CursorScopeStr = Annotated[
    StrictStr,
    Field(min_length=1, max_length=256),
    make_regex_validator(
        CURSOR_SCOPE_PATTERN,
        forbid=((CURSOR_SCOPE_FORBID_PATTERN, 0, "Cursor scope contains forbidden path sequence."),),
    ),
]

_SNAPSHOT_ID_RE = re.compile(SNAPSHOT_ID_PATTERN)
_SHA256_DIGEST_RE = re.compile(SHA256_DIGEST_PATTERN)
_HEX_PREFIX_12_RE = re.compile(HEX_PREFIX_12_PATTERN)
_CURSOR_RE = re.compile(CURSOR_PATTERN)
_SAFE_CONFIG_KEY_RE = re.compile(SAFE_CONFIG_KEY_PATTERN)
_SAFE_CONFIG_KEY_FORBID_RE = re.compile(SAFE_CONFIG_KEY_FORBID_PATTERN)
_SAFE_CONFIG_KEY_EXCEPTIONS_SET = frozenset(SAFE_CONFIG_KEY_EXCEPTIONS)

# Defense-in-depth absolute host path detection (POSIX home/system roots, Windows drive, UNC).
_POSIX_ABS_ROOTS = (
    _POSIX_USERS_PREFIX.rstrip("/"),
    _POSIX_HOME_PREFIX.rstrip("/"),
    "/root",
    "/srv",
    "/opt",
    "/var",
    "/etc",
    "/private",
    "/tmp",
    "/Volumes",
    "/mnt",
)
_POSIX_ABS_PATH_RE = re.compile(
    r"(?<![A-Za-z0-9._-])(?:" + "|".join(re.escape(r) for r in _POSIX_ABS_ROOTS) + r")/[^\s\"'<>]*"
)
_WIN_DRIVE_PATH_RE = re.compile(r"(?:^|[\s\"'=(])[A-Za-z]:[\\/]")
_UNC_PATH_RE = re.compile(r"\\\\[A-Za-z0-9_.-]+\\")

_RAW_EXCEPTION_RE = re.compile(
    r"(?:Traceback \(most recent call last\):|"
    r"File \"[^\"]*\", line \d+|"
    r"\b(?:PermissionError|FileNotFoundError|OSError|YAMLError|ScannerError|"
    r"ParserError|ValidationError|KeyError|ValueError|RuntimeError|TypeError)\s*:)"
)
_RAW_JS_TAG_RE = re.compile(r"(?:^|\s)!!js\b")

_CREDENTIAL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("vendor_sk", re.compile(r"\bsk-[A-Za-z0-9_-]{12,}\b")),
    ("vendor_gh", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    ("vendor_gh_pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("vendor_google", re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b")),
    ("vendor_slack", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("vendor_aws", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("vendor_whsec", re.compile(r"\bwhsec_[A-Za-z0-9_-]{16,}\b")),
    ("vendor_tg_bot", re.compile(r"\b\d{6,12}:[A-Za-z0-9_-]{30,}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    ("pem_private_key", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("auth_header", re.compile(r"(?i)\b(?:proxy-)?authorization\s*[:=]\s*(?:bearer|basic|token|digest|apikey)\s+\S+")),
    ("url_userinfo", re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://[^/\s:@]+:[^/\s@]+@")),
    (
        "url_webhook",
        re.compile(
            r"(?i)https?://[^\s\"']*(?:/open-apis/bot/v2/hook/|/api/webhooks/[^/\s\"']+/|/services/[^/\s\"']+/[^/\s\"']+/|/bot\d+:)"
        ),
    ),
    (
        "url_sensitive_query",
        re.compile(
            r"(?i)[?&](?:api[_-]?key|token|access_token|refresh_token|secret|auth|sig|signature|pass|password|passwd|credential|session|cookie)="
        ),
    ),
)

_HIGH_ENTROPY_CANDIDATE_RE = re.compile(
    r"(?<![A-Za-z0-9_./\\+-])[A-Za-z0-9_+/~-]{32,}={0,2}(?![A-Za-z0-9_./\\=+-])"
)
_FORBIDDEN_PROCESS_KEYS = frozenset({"argv", "command_hint", "environ", "env"})

SAFE_ERROR_MESSAGES: dict[ErrorCode, str] = {
    "ERR_INVALID_PARAMETER": "One or more request parameters are invalid.",
    "ERR_INVALID_SCOPE": "Requested configuration scope is not permitted or recognized.",
    "ERR_UNKNOWN_TARGET_ENTITY": "Requested target entity was not found in the active snapshot.",
    "ERR_INVALID_CURSOR": "Pagination cursor is invalid, tampered, or bound to a different snapshot.",
    "ERR_SNAPSHOT_UNAVAILABLE": "No valid architecture snapshot is currently available.",
    "ERR_SNAPSHOT_NOT_FOUND": "Requested snapshot identifier was not found in the snapshot store.",
    "ERR_SNAPSHOT_CORRUPTED": "Snapshot integrity or schema validation failed.",
    "ERR_SNAPSHOT_SCHEMA_UNSUPPORTED": "Snapshot schema version is unsupported by this server.",
    "ERR_COMPONENT_COLLECTION_FAILED": "Requested component failed during collection.",
    "ERR_PARSE_STRUCTURED_FILE": "Failed to parse structured configuration file safely.",
    "ERR_SECURITY_POLICY_BLOCKED": "Output was blocked by security policy enforcement.",
    "ERR_OUTPUT_GUARD_REJECTED": "Output failed contract or safety guard validation.",
    "ERR_RESPONSE_BUDGET_EXCEEDED": "Response metadata exceeded the configured character budget.",
}


class OutputGuardError(RuntimeError):
    """Raised when output or snapshot validation fails closed."""

    def __init__(self, code: ErrorCode, summary: str, *, findings: Sequence[str] = ()) -> None:
        super().__init__(summary)
        self.code: ErrorCode = code
        self.summary = summary
        self.findings = tuple(findings)


class InvalidCursorError(OutputGuardError):
    """Raised when a pagination cursor cannot be safely decoded or verified."""

    def __init__(self, summary: str = SAFE_ERROR_MESSAGES["ERR_INVALID_CURSOR"]) -> None:
        super().__init__("ERR_INVALID_CURSOR", summary)


class CursorToken(ContractModel):
    """Structured pagination cursor bound to a specific snapshot view."""

    offset: Annotated[StrictInt, Field(ge=0)]
    snapshot_id: StrictStr
    tool: ToolName | None = None
    scope: CursorScopeStr | None = None


def _audit_cursor_token(token: CursorToken, path: str) -> list[str]:
    findings: list[str] = []
    if token.snapshot_id != STORE_INDEX_CURSOR_SCOPE and _SNAPSHOT_ID_RE.fullmatch(token.snapshot_id) is None:
        findings.append(f"{path}.snapshot_id: invalid snapshot identifier")
    if token.scope is not None:
        _check_string_safety(
            token.scope,
            f"{path}.scope",
            findings,
            allow_cursor=False,
            allow_js_tag_mention=False,
        )
        # Also reject scopes starting with an absolute path right after "row:/", "preset:/", or "bundle:/".
        if ":" in token.scope:
            prefix, target_part = token.scope.split(":", 1)
            if prefix in {"row", "preset", "bundle"} and target_part.startswith("/"):
                findings.append(f"{path}.scope: absolute path target not permitted in cursor scope")
    return findings


def encode_pagination_cursor(
    offset: int,
    snapshot_id: str,
    *,
    tool: ToolName | None = None,
    scope: str | None = None,
) -> str:
    """Encode a whole-item pagination cursor as unpadded URL-safe base64 JSON."""
    if offset < 0:
        raise InvalidCursorError("Cursor offset must be non-negative.")
    if snapshot_id != STORE_INDEX_CURSOR_SCOPE and _SNAPSHOT_ID_RE.fullmatch(snapshot_id) is None:
        raise InvalidCursorError("Cursor snapshot_id is malformed.")

    payload: dict[str, Any] = {"offset": int(offset), "snapshot_id": snapshot_id}
    if tool is not None:
        payload["tool"] = tool
    if scope is not None:
        payload["scope"] = scope

    try:
        token = CursorToken.model_validate(payload)
    except ValidationError:
        raise InvalidCursorError("Cursor payload failed contract validation.") from None
    if _audit_cursor_token(token, "cursor"):
        raise InvalidCursorError("Cursor scope failed security policy audit.")

    raw = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    encoded = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    if len(encoded) > 256 or _CURSOR_RE.fullmatch(encoded) is None:
        raise InvalidCursorError("Encoded cursor exceeds length or syntax bounds.")
    return encoded


def decode_pagination_cursor(
    cursor: str,
    *,
    expected_snapshot_id: str | None = None,
    expected_tool: ToolName | None = None,
    expected_scope: str | None = None,
) -> CursorToken:
    """Decode and strictly verify a pagination cursor token."""
    if not isinstance(cursor, str) or not (1 <= len(cursor) <= 256):
        raise InvalidCursorError()
    if _CURSOR_RE.fullmatch(cursor) is None:
        raise InvalidCursorError()

    padding = "=" * (-len(cursor) % 4)
    try:
        decoded = base64.urlsafe_b64decode((cursor + padding).encode("ascii"))
        parsed = json.loads(decoded.decode("utf-8"))
    except (binascii.Error, UnicodeDecodeError, json.JSONDecodeError, ValueError):
        raise InvalidCursorError() from None

    if not isinstance(parsed, dict):
        raise InvalidCursorError()

    try:
        token = CursorToken.model_validate(parsed)
    except ValidationError:
        raise InvalidCursorError() from None

    if _audit_cursor_token(token, "cursor"):
        raise InvalidCursorError("Cursor payload failed security policy audit.")
    if expected_snapshot_id is not None and token.snapshot_id != expected_snapshot_id:
        raise InvalidCursorError("Pagination cursor belongs to a different snapshot.")
    if expected_tool is not None and token.tool is not None and token.tool != expected_tool:
        raise InvalidCursorError("Pagination cursor belongs to a different tool.")
    if expected_scope is not None and token.scope is not None and token.scope != expected_scope:
        raise InvalidCursorError("Pagination cursor belongs to a different scope.")
    return token


def paginate_sequence(
    items: Sequence[T],
    *,
    page_size: int,
    sort_order: str,
    snapshot_id: str,
    cursor: str | None = None,
    tool: ToolName | None = None,
    scope: str | None = None,
) -> tuple[list[T], PaginationMeta, int]:
    """Slice a sequence strictly on whole-item boundaries with snapshot-bound cursor."""
    if page_size < 1 or page_size > 200:
        raise OutputGuardError("ERR_INVALID_PARAMETER", "page_size must be between 1 and 200.")

    offset = 0
    if cursor is not None:
        token = decode_pagination_cursor(
            cursor,
            expected_snapshot_id=snapshot_id,
            expected_tool=tool,
            expected_scope=scope,
        )
        offset = token.offset

    total_count = len(items)
    if offset > total_count:
        raise InvalidCursorError("Pagination cursor offset is beyond total item count.")

    page_items = list(items[offset : offset + page_size])
    returned_count = len(page_items)
    has_more = (offset + returned_count) < total_count
    omitted_after = max(0, total_count - (offset + returned_count))
    next_cursor = (
        encode_pagination_cursor(offset + returned_count, snapshot_id, tool=tool, scope=scope)
        if has_more
        else None
    )
    meta = PaginationMeta(
        page_size=page_size,
        returned_count=returned_count,
        total_count=total_count,
        has_more=has_more,
        next_cursor=next_cursor,
        sort_order=sort_order,
    )
    return page_items, meta, omitted_after


def _to_plain_data(
    obj: Any,
    *,
    _active_ids: frozenset[int] = frozenset(),
    _depth: int = 0,
) -> Any:
    if _depth > _MAX_PLAIN_DATA_DEPTH:
        raise OutputGuardError(
            "ERR_OUTPUT_GUARD_REJECTED",
            "Payload nesting exceeded maximum safe depth.",
        )
    if isinstance(obj, ContractModel):
        return obj.model_dump(by_alias=True)
    if isinstance(obj, Mapping):
        obj_id = id(obj)
        if obj_id in _active_ids:
            raise OutputGuardError(
                "ERR_OUTPUT_GUARD_REJECTED",
                "Cyclic reference detected in payload mapping.",
            )
        next_ids = _active_ids | {obj_id}
        return {
            str(k): _to_plain_data(v, _active_ids=next_ids, _depth=_depth + 1)
            for k, v in obj.items()
        }
    if isinstance(obj, list | tuple):
        obj_id = id(obj)
        if obj_id in _active_ids:
            raise OutputGuardError(
                "ERR_OUTPUT_GUARD_REJECTED",
                "Cyclic reference detected in payload sequence.",
            )
        next_ids = _active_ids | {obj_id}
        return [_to_plain_data(item, _active_ids=next_ids, _depth=_depth + 1) for item in obj]
    return obj


def _compact_json(payload: Any) -> str:
    return json.dumps(payload, ensure_ascii=False, separators=(",", ":"))


def _is_safe_config_key_str(key: str) -> bool:
    if "\n" in key or "\r" in key or not (1 <= len(key) <= 64):
        return False
    if _SAFE_CONFIG_KEY_RE.fullmatch(key) is None:
        return False
    if key in _SAFE_CONFIG_KEY_EXCEPTIONS_SET:
        return True
    return _SAFE_CONFIG_KEY_FORBID_RE.search(key) is None


def _check_string_safety(
    value: str,
    path: str,
    findings: list[str],
    *,
    allow_cursor: bool = False,
    allow_js_tag_mention: bool = False,
) -> None:
    if allow_cursor:
        try:
            token = decode_pagination_cursor(value)
        except InvalidCursorError:
            findings.append(f"{path}: invalid or unsafe pagination cursor")
            return
        token_findings = _audit_cursor_token(token, f"{path}<decoded>")
        findings.extend(token_findings)
        if not token_findings:
            _walk_safety(token.model_dump(exclude_none=True), f"{path}<decoded>", findings)
        return

    if _SHA256_DIGEST_RE.fullmatch(value) or _HEX_PREFIX_12_RE.fullmatch(value) or _SNAPSHOT_ID_RE.fullmatch(value):
        return

    if _RAW_JS_TAG_RE.search(value):
        # Allow only the benign static warning phrase "!!js evaluation" in diagnostic summaries;
        # raw JS expressions (e.g. "!!js process.env...") remain blocked everywhere.
        is_benign_mention = (
            allow_js_tag_mention
            and value.count("!!js") == 1
            and re.search(r"^\s*!!js\b", value) is None
            and re.search(r"!!js\s+evaluation\b", value) is not None
        )
        if not is_benign_mention:
            findings.append(f"{path}: raw !!js expression detected")
    if _RAW_EXCEPTION_RE.search(value):
        findings.append(f"{path}: raw exception or traceback text detected")
    if _POSIX_ABS_PATH_RE.search(value) or _WIN_DRIVE_PATH_RE.search(value) or _UNC_PATH_RE.search(value):
        findings.append(f"{path}: host absolute path detected")
    for label, pat in _CREDENTIAL_PATTERNS:
        if pat.search(value):
            findings.append(f"{path}: credential pattern '{label}' detected")

    # Check high-entropy unlabelled tokens (skipping URL/path strings already audited above).
    for match in _HIGH_ENTROPY_CANDIDATE_RE.finditer(value):
        token = match.group(0)
        if is_high_entropy_secret(token):
            findings.append(f"{path}: high-entropy unlabelled secret detected")
            break


def _audit_allowed_fields_keys(obj: Any, path: str, findings: list[str]) -> None:
    if isinstance(obj, dict):
        if "$kind" in obj:
            kind = obj.get("$kind")
            if kind == "cordis_js_expression":
                try:
                    JsExpressionRef.model_validate(obj)
                except ValidationError:
                    findings.append(f"{path}: invalid JsExpressionRef placeholder")
                return
            if kind == "redacted_value":
                try:
                    RedactedPlaceholder.model_validate(obj)
                except ValidationError:
                    findings.append(f"{path}: invalid RedactedPlaceholder placeholder")
                return
        for key, val in obj.items():
            if not isinstance(key, str) or not _is_safe_config_key_str(key):
                findings.append(f"{path}: disallowed nested config key")
            _audit_allowed_fields_keys(val, f"{path}.{key}", findings)
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            _audit_allowed_fields_keys(item, f"{path}[{idx}]", findings)


def _walk_safety(node: Any, path: str, findings: list[str], *, in_processes: bool = False) -> None:
    if isinstance(node, dict):
        # Validate JsExpressionRef placeholder never exposes raw source.
        if node.get("$kind") == "cordis_js_expression" and node.get("raw_exposed") is not False:
            findings.append(f"{path}.raw_exposed: JsExpressionRef must set raw_exposed=false")

        # Validate default-deny unknown plugins emit zero business keys.
        if node.get("policy_mode") == "default_deny_unknown_plugin":
            allowed = node.get("allowed_fields")
            if isinstance(allowed, dict) and len(allowed) > 0:
                findings.append(
                    f"{path}.allowed_fields: default_deny_unknown_plugin must emit empty allowed_fields"
                )

        # Recursively enforce SafeConfigKey inside allowed_fields maps.
        if "allowed_fields" in node and isinstance(node["allowed_fields"], dict):
            _audit_allowed_fields_keys(node["allowed_fields"], f"{path}.allowed_fields", findings)

        is_process_ctx = in_processes or path.endswith(".processes") or path.endswith(".processes.items")
        for key, val in node.items():
            key_str = str(key)
            if is_process_ctx and key_str in _FORBIDDEN_PROCESS_KEYS:
                findings.append(f"{path}.{key_str}: forbidden process field")
            if key_str == "next_cursor" and path in {"$", "$.pagination"} and isinstance(val, str):
                _check_string_safety(val, f"{path}.{key_str}", findings, allow_cursor=True)
                continue
            # Also audit string keys themselves for secrets/paths/!!js.
            if key_str not in {"$kind"}:
                if _RAW_JS_TAG_RE.search(key_str) or _RAW_EXCEPTION_RE.search(key_str):
                    findings.append(f"{path}.{key_str}: unsafe dict key")
                if _POSIX_ABS_PATH_RE.search(key_str) or _WIN_DRIVE_PATH_RE.search(key_str):
                    findings.append(f"{path}.{key_str}: host absolute path in dict key")
                for label, pat in _CREDENTIAL_PATTERNS:
                    if pat.search(key_str):
                        findings.append(f"{path}.{key_str}: credential pattern '{label}' in dict key")
            _walk_safety(val, f"{path}.{key_str}", findings, in_processes=is_process_ctx)
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            _walk_safety(item, f"{path}[{idx}]", findings, in_processes=in_processes)
    elif isinstance(node, str):
        # Allow only the benign static warning phrase "!!js evaluation" inside diagnostic summaries.
        allow_tag_mention = path.startswith("$.warnings[") and path.endswith(".summary")
        _check_string_safety(node, path, findings, allow_js_tag_mention=allow_tag_mention)


def audit_payload_safety(obj: Any) -> list[str]:
    """Run deep defense-in-depth safety checks across an entire payload tree."""
    plain = _to_plain_data(obj)
    findings: list[str] = []
    _walk_safety(plain, "$", findings)
    return findings


def _safe_error_summary(code: ErrorCode, raw_message: str | None) -> str:
    fallback = SAFE_ERROR_MESSAGES[code]
    if not raw_message:
        return fallback
    cleaned = raw_message.strip()
    if not cleaned:
        return fallback
    if len(cleaned) > 240:
        return fallback
    try:
        # Validate via Pydantic SafeSummaryText AND defense-in-depth audit.
        class _SummaryBox(ContractModel):
            text: SafeSummaryText

        _SummaryBox.model_validate({"text": cleaned})
    except ValidationError:
        return fallback
    if audit_payload_safety({"msg": cleaned}):
        return fallback
    return cleaned


def _solve_serialized_chars(envelope_dict: dict[str, Any]) -> str:
    """Converge truncation.serialized_chars to the exact compact JSON length."""
    current = max(1, int(envelope_dict["truncation"].get("serialized_chars", 1)))
    for _ in range(6):
        envelope_dict["truncation"]["serialized_chars"] = current
        compact = _compact_json(envelope_dict)
        actual = len(compact)
        if actual == current:
            return compact
        current = actual
    envelope_dict["truncation"]["serialized_chars"] = current
    return _compact_json(envelope_dict)


@dataclass(frozen=True)
class GuardedResponse:
    """Validated, safety-audited, budget-accounted MCP tool response."""

    envelope: ResponseEnvelopeBase
    compact_json: str

    @property
    def ok(self) -> bool:
        return self.envelope.ok

    @property
    def serialized_chars(self) -> int:
        return len(self.compact_json)


# Priority-ordered shrinkable list paths for whole-item budget truncation.
_SHRINKABLE_FIELDS_BY_TOOL: dict[ToolName, tuple[tuple[str, ...], ...]] = {
    "get_dsh_topology": (("plugin_instances_summary",), ("presets_roster",), ("bundles",)),
    "get_sanitized_config": (("rows",), ("presets_policy",), ("layer_stack",)),
    "get_prompt_pipeline": (("sections",), ("contexts",), ("variables",)),
    "get_runtime_health": (
        ("log_digest", "error_groups"),
        ("schedules_and_heartbeats", "items"),
        ("processes", "items"),
    ),
    "get_plugin_summary": (("mounted_instances",),),
    "list_snapshots": (("snapshots",),),
    "compare_snapshots": (
        ("loader_row_diff", "override_changed"),
        ("loader_row_diff", "state_changed"),
        ("loader_row_diff", "added"),
        ("loader_row_diff", "removed"),
        ("dependency_diff", "cordis_services_added"),
        ("dependency_diff", "cordis_services_removed"),
        ("preset_diff", "policy_changed"),
        ("bundle_diff", "origin_or_version_changed"),
        ("bundle_diff", "reordered"),
        ("bundle_diff", "added"),
        ("bundle_diff", "removed"),
        ("prompt_diff", "scope_strips_or_shadows_changed"),
        ("prompt_diff", "sections_added"),
        ("prompt_diff", "sections_removed"),
        ("prompt_diff", "contexts_added"),
        ("prompt_diff", "contexts_removed"),
        ("version_diff", "newly_incompatible"),
        ("version_diff", "resolved_incompatible"),
    ),
}


def _resolve_list_at_path(root: dict[str, Any], path: tuple[str, ...]) -> list[Any] | None:
    cur: Any = root
    for seg in path:
        if not isinstance(cur, dict) or seg not in cur:
            return None
        cur = cur[seg]
    return cur if isinstance(cur, list) else None

_COMPONENT_BY_TOOL: dict[ToolName, ComponentId] = {
    "get_dsh_topology": "installation",
    "get_sanitized_config": "loader_tree_and_presets",
    "get_prompt_pipeline": "prompt_pipeline",
    "get_runtime_health": "runtime_health",
    "get_plugin_summary": "bundles_and_packages",
    "list_snapshots": "profile_composition",
    "compare_snapshots": "profile_composition",
}


class OutputGuard:
    """Unified fail-closed Output Guard for snapshots and all 7 v0.2.0 MCP tools."""

    def __init__(self, *, max_chars: int = DEFAULT_MAX_RESPONSE_CHARS) -> None:
        if not (500 <= max_chars <= 24_000):
            raise ValueError("OutputGuard max_chars must be between 500 and 24000.")
        self.max_chars = max_chars

    def validate_snapshot_for_persist(
        self,
        snapshot: ArchitectureSnapshot | Mapping[str, Any],
    ) -> tuple[ArchitectureSnapshot, str]:
        """Validate an ArchitectureSnapshot before atomic persistence (fail closed)."""
        try:
            plain = _to_plain_data(snapshot)
            model = ArchitectureSnapshot.model_validate(plain)
        except OutputGuardError:
            raise
        except ValidationError as exc:
            raise OutputGuardError(
                "ERR_OUTPUT_GUARD_REJECTED",
                "Snapshot failed contract schema validation before persistence.",
                findings=tuple(str(e.get("loc", ())) for e in exc.errors()[:8]),
            ) from None
        except Exception:
            raise OutputGuardError(
                "ERR_OUTPUT_GUARD_REJECTED",
                "Snapshot failed safe conversion before persistence.",
            ) from None

        findings = audit_payload_safety(model)
        if findings:
            raise OutputGuardError(
                "ERR_SECURITY_POLICY_BLOCKED",
                "Snapshot failed security safety audit before persistence.",
                findings=findings,
            )

        compact = _compact_json(model.model_dump(by_alias=True))
        return model, compact

    def build_error_response(
        self,
        tool: ToolName,
        code: ErrorCode,
        message: str | None = None,
        *,
        retryable: bool = False,
        details: StructuredErrorDetails | Mapping[str, Any] | None = None,
        snapshot: SnapshotEnvelopeMeta | Mapping[str, Any] | None = None,
        warnings: Sequence[SafeDiagnostic | Mapping[str, Any]] = (),
    ) -> GuardedResponse:
        """Build a guaranteed-safe structured error envelope <= max_chars."""
        safe_details: dict[str, Any] = {}
        if details is not None:
            try:
                details_model = StructuredErrorDetails.model_validate(_to_plain_data(details))
                if not audit_payload_safety(details_model):
                    safe_details = details_model.model_dump(by_alias=True)
            except Exception:
                safe_details = {}

        safe_snapshot: dict[str, Any] | None = None
        if snapshot is not None:
            try:
                snap_model = SnapshotEnvelopeMeta.model_validate(_to_plain_data(snapshot))
                if not audit_payload_safety(snap_model):
                    safe_snapshot = snap_model.model_dump(by_alias=True)
            except Exception:
                safe_snapshot = None

        safe_warnings: list[dict[str, Any]] = []
        try:
            warn_iter = list(warnings[:32])
        except Exception:
            warn_iter = []
        for w in warn_iter:
            try:
                w_model = SafeDiagnostic.model_validate(_to_plain_data(w))
                if not audit_payload_safety(w_model):
                    safe_warnings.append(w_model.model_dump(by_alias=True))
            except Exception:
                continue

        error_model = StructuredError(
            code=code,
            message=_safe_error_summary(code, message),
            retryable=retryable,
            details=StructuredErrorDetails.model_validate(safe_details),
        )

        def _assemble(snap_val: dict[str, Any] | None, warn_val: list[dict[str, Any]]) -> tuple[dict[str, Any], str]:
            env_dict: dict[str, Any] = {
                "envelope_version": "0.2.0",
                "tool": tool,
                "ok": False,
                "snapshot": snap_val,
                "pagination": None,
                "truncation": {
                    "truncated": False,
                    "max_chars": self.max_chars,
                    "serialized_chars": 1,
                    "omitted_items_count": 0,
                    "reason": None,
                },
                "warnings": warn_val,
                "error": error_model.model_dump(by_alias=True),
                "data": None,
            }
            compact = _solve_serialized_chars(env_dict)
            return env_dict, compact

        env_dict, compact = _assemble(safe_snapshot, safe_warnings)
        # Drop warnings then snapshot metadata if even error envelope exceeds tight max_chars.
        while len(compact) > self.max_chars and safe_warnings:
            safe_warnings.pop()
            env_dict, compact = _assemble(safe_snapshot, safe_warnings)
        if len(compact) > self.max_chars and safe_snapshot is not None:
            env_dict, compact = _assemble(None, safe_warnings)

        response_cls = TOOL_RESPONSE_MODELS[tool]
        validated = response_cls.model_validate(env_dict)
        return GuardedResponse(envelope=validated, compact_json=compact)

    def _build_truncation_warning(self, tool: ToolName, summary_text: str) -> dict[str, Any]:
        default_summary = "Response truncated to satisfy character budget."
        safe_summary = summary_text.strip()
        if not safe_summary or len(safe_summary) > 240 or audit_payload_safety({"s": safe_summary}):
            safe_summary = default_summary
        return SafeDiagnostic(
            code="WARN_RESPONSE_TRUNCATED",
            severity="warning",
            component=_COMPONENT_BY_TOOL[tool],
            logical_target=None,
            summary=safe_summary,
        ).model_dump(by_alias=True)

    def build_tool_response(
        self,
        tool: ToolName,
        data: ContractModel | Mapping[str, Any],
        *,
        snapshot: SnapshotEnvelopeMeta | Mapping[str, Any] | None = None,
        pagination: PaginationMeta | Mapping[str, Any] | None = None,
        warnings: Sequence[SafeDiagnostic | Mapping[str, Any]] = (),
        cursor_context: tuple[str, str | None] | None = None,
    ) -> GuardedResponse:
        """Validate, audit, apply whole-item budget truncation, and emit exact GuardedResponse."""
        try:
            return self._build_tool_response_inner(
                tool,
                data,
                snapshot=snapshot,
                pagination=pagination,
                warnings=warnings,
                cursor_context=cursor_context,
            )
        except InvalidCursorError as exc:
            return self.build_error_response(
                tool,
                "ERR_INVALID_CURSOR",
                exc.summary,
                snapshot=snapshot,
            )
        except OutputGuardError as exc:
            return self.build_error_response(
                tool,
                exc.code,
                exc.summary,
                snapshot=snapshot,
            )
        except Exception:
            return self.build_error_response(
                tool,
                "ERR_OUTPUT_GUARD_REJECTED",
                SAFE_ERROR_MESSAGES["ERR_OUTPUT_GUARD_REJECTED"],
                snapshot=snapshot,
            )

    def _build_tool_response_inner(
        self,
        tool: ToolName,
        data: ContractModel | Mapping[str, Any],
        *,
        snapshot: SnapshotEnvelopeMeta | Mapping[str, Any] | None = None,
        pagination: PaginationMeta | Mapping[str, Any] | None = None,
        warnings: Sequence[SafeDiagnostic | Mapping[str, Any]] = (),
        cursor_context: tuple[str, str | None] | None = None,
    ) -> GuardedResponse:
        data_model_cls = TOOL_DATA_MODELS[tool]
        response_cls = TOOL_RESPONSE_MODELS[tool]

        # 1. Validate inputs against Pydantic contracts.
        try:
            data_plain = _to_plain_data(data)
            data_model = data_model_cls.model_validate(data_plain)
            data_dict = data_model.model_dump(by_alias=True)
        except ValidationError:
            return self.build_error_response(
                tool,
                "ERR_OUTPUT_GUARD_REJECTED",
                "Tool response payload failed contract schema validation.",
            )

        snap_dict: dict[str, Any] | None = None
        if snapshot is not None:
            try:
                snap_model = SnapshotEnvelopeMeta.model_validate(_to_plain_data(snapshot))
                snap_dict = snap_model.model_dump(by_alias=True)
            except ValidationError:
                return self.build_error_response(
                    tool,
                    "ERR_OUTPUT_GUARD_REJECTED",
                    "Snapshot metadata failed contract schema validation.",
                )

        pag_dict: dict[str, Any] | None = None
        if pagination is not None:
            try:
                pag_model = PaginationMeta.model_validate(_to_plain_data(pagination))
                pag_dict = pag_model.model_dump(by_alias=True)
            except ValidationError:
                return self.build_error_response(
                    tool,
                    "ERR_OUTPUT_GUARD_REJECTED",
                    "Pagination metadata failed contract schema validation.",
                )

        warn_dicts: list[dict[str, Any]] = []
        for w in warnings:
            try:
                w_model = SafeDiagnostic.model_validate(_to_plain_data(w))
                warn_dicts.append(w_model.model_dump(by_alias=True))
            except ValidationError:
                return self.build_error_response(
                    tool,
                    "ERR_OUTPUT_GUARD_REJECTED",
                    "Response diagnostic warning failed contract validation.",
                )
        if len(warn_dicts) > 32:
            return self.build_error_response(
                tool,
                "ERR_OUTPUT_GUARD_REJECTED",
                "Response warnings list exceeded maximum allowed length.",
            )

        # 2. Enforce deep defense-in-depth safety audit BEFORE serialization.
        audit_target = {
            "snapshot": snap_dict,
            "pagination": pag_dict,
            "warnings": warn_dicts,
            "data": data_dict,
        }
        findings = audit_payload_safety(audit_target)
        if findings:
            return self.build_error_response(
                tool,
                "ERR_SECURITY_POLICY_BLOCKED",
                "Response blocked by OutputGuard security policy check.",
                snapshot=snap_dict,
            )

        # 3. Determine initial pagination-based truncation metadata.
        truncated = False
        omitted_items_count = 0
        trunc_reason: TruncationReason | None = None
        if pag_dict is not None and pag_dict["has_more"]:
            truncated = True
            trunc_reason = "page_limit"
            offset_base = 0
            if pag_dict["next_cursor"]:
                try:
                    tok = decode_pagination_cursor(pag_dict["next_cursor"])
                    offset_base = max(0, tok.offset - pag_dict["returned_count"])
                except InvalidCursorError:
                    offset_base = 0
            omitted_items_count = max(
                0, pag_dict["total_count"] - (offset_base + pag_dict["returned_count"])
            )

        def _assemble(
            d_val: dict[str, Any],
            p_val: dict[str, Any] | None,
            w_val: list[dict[str, Any]],
            is_trunc: bool,
            omitted: int,
            reason: TruncationReason | None,
        ) -> tuple[dict[str, Any], str]:
            env_dict: dict[str, Any] = {
                "envelope_version": "0.2.0",
                "tool": tool,
                "ok": True,
                "snapshot": snap_dict,
                "pagination": p_val,
                "truncation": {
                    "truncated": is_trunc,
                    "max_chars": self.max_chars,
                    "serialized_chars": 1,
                    "omitted_items_count": omitted,
                    "reason": reason,
                },
                "warnings": w_val,
                "error": None,
                "data": d_val,
            }
            compact = _solve_serialized_chars(env_dict)
            return env_dict, compact

        env_dict, compact = _assemble(
            data_dict, pag_dict, warn_dicts, truncated, omitted_items_count, trunc_reason
        )

        # 4. If within budget, verify final envelope schema and return immediately.
        if len(compact) <= self.max_chars:
            try:
                validated = response_cls.model_validate(env_dict)
            except ValidationError:
                return self.build_error_response(
                    tool,
                    "ERR_OUTPUT_GUARD_REJECTED",
                    "Final response envelope failed contract validation.",
                )
            return GuardedResponse(envelope=validated, compact_json=compact)

        # 5. Exceeded budget: enforce whole-item truncation (NEVER slice raw JSON/strings).
        def _ensure_trunc_warning(w_list: list[dict[str, Any]], omitted: int) -> list[dict[str, Any]]:
            msg = f"Truncated response by removing {omitted} trailing item(s) to fit {self.max_chars} char budget."
            trunc_w = self._build_truncation_warning(tool, msg)
            filtered = [w for w in w_list if w.get("code") != "WARN_RESPONSE_TRUNCATED"]
            if len(filtered) >= 32:
                filtered = filtered[:31]
            filtered.append(trunc_w)
            return filtered

        # Track starting offset for recomputing valid next_cursor if pagination is active.
        start_offset = 0
        if pag_dict is not None and pag_dict["next_cursor"]:
            try:
                prev_tok = decode_pagination_cursor(pag_dict["next_cursor"])
                start_offset = max(0, prev_tok.offset - pag_dict["returned_count"])
            except InvalidCursorError:
                start_offset = 0

        cursor_snap_id: str | None = None
        cursor_scope: str | None = None
        if cursor_context is not None:
            cursor_snap_id, cursor_scope = cursor_context
        elif snap_dict is not None:
            cursor_snap_id = snap_dict["snapshot_id"]
        elif tool == "list_snapshots":
            cursor_snap_id = STORE_INDEX_CURSOR_SCOPE

        dropped_total = 0
        shrink_keys = _SHRINKABLE_FIELDS_BY_TOOL[tool]

        # First trim excess non-truncation warnings only after preserving one truncation warning.
        working_warnings = _ensure_trunc_warning(warn_dicts, dropped_total)
        env_dict, compact = _assemble(
            data_dict,
            pag_dict,
            working_warnings,
            True,
            omitted_items_count + dropped_total,
            "response_char_budget",
        )

        # Drop trailing whole items from shrinkable list paths until <= max_chars.
        while len(compact) > self.max_chars:
            dropped_one = False
            for path_tuple in shrink_keys:
                arr = _resolve_list_at_path(data_dict, path_tuple)
                if arr:
                    arr.pop()
                    dropped_total += 1
                    dropped_one = True
                    # Update pagination if this is the primary paginated collection.
                    if (
                        pag_dict is not None
                        and len(path_tuple) == 1
                        and path_tuple[0] in {"rows", "plugin_instances_summary", "sections", "snapshots"}
                    ):
                        new_returned = len(arr)
                        pag_dict["returned_count"] = new_returned
                        pag_dict["has_more"] = (start_offset + new_returned) < pag_dict["total_count"]
                        if pag_dict["has_more"] and cursor_snap_id is not None:
                            try:
                                pag_dict["next_cursor"] = encode_pagination_cursor(
                                    start_offset + new_returned,
                                    cursor_snap_id,
                                    tool=tool,
                                    scope=cursor_scope,
                                )
                            except InvalidCursorError:
                                pag_dict["next_cursor"] = None
                        else:
                            pag_dict["next_cursor"] = None
                    break
            if not dropped_one and tool == "get_plugin_summary":
                readme = data_dict.get("readme_excerpt")
                if isinstance(readme, dict) and readme.get("content") is not None:
                    data_dict["readme_excerpt"] = {
                        "availability": "redacted_by_policy",
                        "content": None,
                    }
                    dropped_total += 1
                    dropped_one = True
            if not dropped_one:
                break
            working_warnings = _ensure_trunc_warning(warn_dicts, dropped_total)
            env_dict, compact = _assemble(
                data_dict,
                pag_dict,
                working_warnings,
                True,
                omitted_items_count + dropped_total,
                "response_char_budget",
            )

        # If non-truncation warnings alone pushed the envelope over max_chars, drop trailing ones.
        while len(compact) > self.max_chars and len(working_warnings) > 1:
            non_trunc_idx = next(
                (i for i in range(len(working_warnings) - 1, -1, -1) if working_warnings[i]["code"] != "WARN_RESPONSE_TRUNCATED"),
                None,
            )
            if non_trunc_idx is None:
                break
            working_warnings.pop(non_trunc_idx)
            env_dict, compact = _assemble(
                data_dict,
                pag_dict,
                working_warnings,
                True,
                omitted_items_count + dropped_total,
                "response_char_budget",
            )

        # Final fail-closed fallback if even zero list items cannot fit within max_chars.
        if len(compact) > self.max_chars:
            return self.build_error_response(
                tool,
                "ERR_RESPONSE_BUDGET_EXCEEDED",
                SAFE_ERROR_MESSAGES["ERR_RESPONSE_BUDGET_EXCEEDED"],
                snapshot=snap_dict,
            )

        try:
            validated = response_cls.model_validate(env_dict)
        except ValidationError:
            return self.build_error_response(
                tool,
                "ERR_OUTPUT_GUARD_REJECTED",
                "Truncated response failed final contract validation.",
            )
        return GuardedResponse(envelope=validated, compact_json=compact)

    def guard_tool_call(
        self,
        tool: ToolName,
        handler: Callable[[], ContractModel | Mapping[str, Any]],
        *,
        snapshot: SnapshotEnvelopeMeta | Mapping[str, Any] | None = None,
        pagination: PaginationMeta | Mapping[str, Any] | None = None,
        warnings: Sequence[SafeDiagnostic | Mapping[str, Any]] = (),
        cursor_context: tuple[str, str | None] | None = None,
    ) -> GuardedResponse:
        """Execute a tool handler under fail-closed exception and output guarding."""
        try:
            data = handler()
            return self.build_tool_response(
                tool,
                data,
                snapshot=snapshot,
                pagination=pagination,
                warnings=warnings,
                cursor_context=cursor_context,
            )
        except InvalidCursorError as exc:
            return self.build_error_response(tool, "ERR_INVALID_CURSOR", exc.summary, snapshot=snapshot)
        except OutputGuardError as exc:
            return self.build_error_response(tool, exc.code, exc.summary, snapshot=snapshot)
        except ValidationError:
            return self.build_error_response(
                tool,
                "ERR_INVALID_PARAMETER",
                SAFE_ERROR_MESSAGES["ERR_INVALID_PARAMETER"],
                snapshot=snapshot,
            )
        except Exception:
            # Never leak raw exception text, stack frames, or host paths.
            return self.build_error_response(
                tool,
                "ERR_OUTPUT_GUARD_REJECTED",
                SAFE_ERROR_MESSAGES["ERR_OUTPUT_GUARD_REJECTED"],
                snapshot=snapshot,
            )


__all__ = [
    "STORE_INDEX_CURSOR_SCOPE",
    "SAFE_ERROR_MESSAGES",
    "OutputGuardError",
    "InvalidCursorError",
    "CursorToken",
    "GuardedResponse",
    "OutputGuard",
    "encode_pagination_cursor",
    "decode_pagination_cursor",
    "paginate_sequence",
    "audit_payload_safety",
]
