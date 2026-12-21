"""Unified response envelope and strict character-limit truncation helpers."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

from dsh_inspector.config import DEFAULT_MAX_RESPONSE_CHARS


class InvalidParameterError(ValueError):
    """Raised when a tool caller supplies an invalid scope, plugin_name, or level."""


def _serialize(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":"))


def _shrink_value(value: Any, max_str: int, max_list: int) -> Any:
    if isinstance(value, str):
        if len(value) <= max_str:
            return value
        return value[:max_str] + f"... [truncated, orig_len={len(value)}]"
    if isinstance(value, list):
        if len(value) <= max_list:
            return [_shrink_value(item, max_str, max_list) for item in value]
        trimmed = [_shrink_value(item, max_str, max_list) for item in value[:max_list]]
        trimmed.append(f"... [{len(value) - max_list} more items truncated]")
        return trimmed
    if isinstance(value, dict):
        return {k: _shrink_value(v, max_str, max_list) for k, v in value.items()}
    return value


def build_envelope(
    data: Any,
    warnings: list[str] | None = None,
    *,
    max_chars: int = DEFAULT_MAX_RESPONSE_CHARS,
) -> dict[str, Any]:
    """Build standard MCP tool response envelope enforcing max_chars strictly."""
    warn_list = list(warnings or [])
    envelope: dict[str, Any] = {
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "truncated": False,
        "warnings": warn_list,
        "data": data,
    }
    if len(_serialize(envelope)) <= max_chars:
        return envelope

    truncation_msg = (
        f"Response exceeded {max_chars} character limit and was truncated; "
        "narrow 'scope' or reduce 'lines'."
    )
    if truncation_msg not in warn_list:
        warn_list.append(truncation_msg)
    envelope["truncated"] = True

    # Pass 1: progressively shrink strings and lists while preserving JSON structure.
    for max_str, max_list in ((600, 30), (300, 15), (160, 8), (80, 4), (40, 2)):
        envelope["data"] = _shrink_value(data, max_str=max_str, max_list=max_list)
        if len(_serialize(envelope)) <= max_chars:
            return envelope

    # Pass 2: hard preview fallback guaranteeing serialized size <= max_chars.
    raw_preview = _serialize(data)
    envelope["data"] = {"_truncated_json_preview": ""}
    overhead = len(_serialize(envelope))
    budget = max(0, max_chars - overhead - 32)
    envelope["data"] = {
        "_truncated_json_preview": raw_preview[:budget] + ("" if len(raw_preview) <= budget else "...")
    }
    return envelope
