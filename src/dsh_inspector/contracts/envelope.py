"""v0.2.0 unified MCP tool response envelope models.

Mirrors docs/proposals/v0.2.0/schemas/response-envelope.schema.json.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Annotated, Any, ClassVar, Literal

from pydantic import Field, StrictBool, StrictInt, StrictStr, WithJsonSchema, model_validator

from dsh_inspector.contracts._base import ContractModel, make_regex_validator
from dsh_inspector.contracts.common import (
    ComponentId,
    ErrorCode,
    SafeDiagnostic,
    SafeSummaryText,
    SchemaVersion,
    SnapshotId,
    UtcTimestamp,
)
from dsh_inspector.contracts.snapshot import CompletenessLevel, RefreshOutcome

CURSOR_PATTERN = r"^[A-Za-z0-9_-]+$"

ToolName = Literal[
    "get_dsh_topology",
    "get_sanitized_config",
    "get_prompt_pipeline",
    "get_runtime_health",
    "get_plugin_summary",
    "list_snapshots",
    "compare_snapshots",
]
FreshnessStatus = Literal["fresh", "stale_ttl_expired", "stale_due_to_failed_refresh"]
TruncationReason = Literal["response_char_budget", "page_limit", "item_cap"]

CursorStr = Annotated[
    StrictStr,
    Field(min_length=1, max_length=256),
    make_regex_validator(CURSOR_PATTERN),
    WithJsonSchema({"type": "string", "minLength": 1, "maxLength": 256, "pattern": CURSOR_PATTERN}),
]


class LastRefreshAttemptSummary(ContractModel):
    attempted_at: UtcTimestamp
    outcome: RefreshOutcome
    error_codes: Annotated[list[ErrorCode], Field(max_length=16)]


class SnapshotEnvelopeMeta(ContractModel):
    snapshot_id: SnapshotId
    collected_at: UtcTimestamp
    age_seconds: Annotated[StrictInt, Field(ge=0)]
    freshness: FreshnessStatus
    completeness: CompletenessLevel
    mode: Literal["snapshot", "live"]
    last_refresh_attempt: LastRefreshAttemptSummary


class PaginationMeta(ContractModel):
    page_size: Annotated[StrictInt, Field(ge=1, le=200)]
    returned_count: Annotated[StrictInt, Field(ge=0)]
    total_count: Annotated[StrictInt, Field(ge=0)]
    has_more: StrictBool
    next_cursor: CursorStr | None
    sort_order: Annotated[StrictStr, Field(min_length=1, max_length=64)]


class TruncationMeta(ContractModel):
    truncated: StrictBool
    max_chars: Annotated[StrictInt, Field(ge=500, le=24_000)]
    serialized_chars: Annotated[StrictInt, Field(ge=1, le=24_000)]
    omitted_items_count: Annotated[StrictInt, Field(ge=0)]
    reason: TruncationReason | None


class StructuredErrorDetails(ContractModel):
    _NON_NULL_OPTIONAL_FIELDS: ClassVar[frozenset[str]] = frozenset(
        {"parameter", "component", "snapshot_id", "reason_tag"}
    )

    parameter: Annotated[StrictStr, Field(max_length=64)] | None = None
    component: ComponentId | None = None
    snapshot_id: SnapshotId | None = None
    reason_tag: Annotated[StrictStr, Field(max_length=64)] | None = None


class StructuredError(ContractModel):
    code: ErrorCode
    message: SafeSummaryText
    retryable: StrictBool
    details: StructuredErrorDetails


class ResponseEnvelopeBase(ContractModel):
    envelope_version: SchemaVersion
    tool: ToolName
    ok: StrictBool
    snapshot: SnapshotEnvelopeMeta | None
    pagination: PaginationMeta | None
    truncation: TruncationMeta
    warnings: Annotated[list[SafeDiagnostic], Field(max_length=32)]
    error: StructuredError | None
    data: Any

    @model_validator(mode="after")
    def _enforce_envelope_invariants(self) -> ResponseEnvelopeBase:
        if not self.ok:
            if self.error is None:
                raise ValueError("error must be a StructuredError when ok is false.")
            if self.data is not None:
                raise ValueError("data must be null when ok is false.")
        else:
            if self.error is not None:
                raise ValueError("error must be null when ok is true.")
            if not isinstance(self.data, Mapping | ContractModel):
                raise ValueError("data must be an object when ok is true.")
            if self.tool not in ("list_snapshots", "compare_snapshots") and self.snapshot is None:
                raise ValueError(
                    f"snapshot metadata is required when ok is true for tool '{self.tool}'."
                )
        return self


__all__ = [
    "CURSOR_PATTERN",
    "CursorStr",
    "ToolName",
    "FreshnessStatus",
    "TruncationReason",
    "LastRefreshAttemptSummary",
    "SnapshotEnvelopeMeta",
    "PaginationMeta",
    "TruncationMeta",
    "StructuredErrorDetails",
    "StructuredError",
    "ResponseEnvelopeBase",
]
