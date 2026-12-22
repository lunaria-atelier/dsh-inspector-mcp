"""v0.2.0 MCP tool input/output contracts for the 7 read-only tools.

Mirrors docs/proposals/v0.2.0/schemas/mcp-tools.schema.json.
"""

from __future__ import annotations

from typing import Annotated, ClassVar, Literal

from pydantic import Field, StrictBool, StrictInt, StrictStr, WithJsonSchema, model_validator

from dsh_inspector.contracts._base import (
    ContractModel,
    JsonNumber,
    ensure_unique_items,
    make_regex_validator,
)
from dsh_inspector.contracts.common import (
    AvailabilityStatus,
    CanonicalRowPath,
    JsExpressionRef,
    LoaderRowId,
    NpmPackageName,
    PresetId,
    SafeConfigKey,
    SafeIdentifier,
    SemVerString,
    Sha256Digest,
    SnapshotId,
    UtcTimestamp,
    WhitelistedConfigBlock,
)
from dsh_inspector.contracts.diff import SnapshotDiff
from dsh_inspector.contracts.envelope import (
    CursorStr,
    FreshnessStatus,
    ResponseEnvelopeBase,
    ToolName,
)
from dsh_inspector.contracts.snapshot import (
    BundleStatus,
    CompletenessLevel,
    DistributionForm,
    EffectiveStage,
    EnabledState,
    LayerKind,
    LayoutKind,
    LogDigestInfo,
    PackageRecord,
    PluginInstanceStateRecord,
    PluginLifecycleState,
    PresetToolPolicy,
    ProcessesHealthInfo,
    PromptContextRecord,
    PromptSectionRecord,
    PromptVariableRecord,
    RefreshAttemptRecord,
    ResolutionOrigin,
    RuntimeApplicationState,
    SchedulesHealthInfo,
    SystemPromptServiceConfig,
    TriStateBool,
)

SCOPE_PATTERN = r"^(?:summary|bundles|core|all|(?:row|preset|bundle):[A-Za-z0-9@._:/-]+)$"
PLUGIN_TARGET_PATTERN = (
    r"^(?:@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*(?:#[A-Za-z0-9_./-]+)?$|"
    r"^row:[A-Za-z0-9_.:/-]+$"
)

CursorParam = CursorStr | None
SnapshotIdParam = SnapshotId | None

ScopeStr = Annotated[
    StrictStr,
    Field(max_length=256),
    make_regex_validator(SCOPE_PATTERN),
    WithJsonSchema({"type": "string", "maxLength": 256, "pattern": SCOPE_PATTERN}),
]
PluginTargetStr = Annotated[
    StrictStr,
    Field(min_length=1, max_length=256),
    make_regex_validator(PLUGIN_TARGET_PATTERN),
    WithJsonSchema({"type": "string", "minLength": 1, "maxLength": 256, "pattern": PLUGIN_TARGET_PATTERN}),
]
DiffSectionName = Literal["version", "bundles", "loader_rows", "presets", "dependencies", "prompt"]


# --- get_dsh_topology ---


class GetDshTopologyInput(ContractModel):
    snapshot_id: SnapshotIdParam = None
    page_size: Annotated[StrictInt, Field(ge=1, le=100)] = 50
    cursor: CursorParam = None


class TopologyCounts(ContractModel):
    bundles: Annotated[StrictInt, Field(ge=0)]
    skipped_bundles: Annotated[StrictInt, Field(ge=0)]
    packages: Annotated[StrictInt, Field(ge=0)]
    loader_rows: Annotated[StrictInt, Field(ge=0)]
    plugin_instances: Annotated[StrictInt, Field(ge=0)]
    presets: Annotated[StrictInt, Field(ge=0)]


class TopologyBundleItem(ContractModel):
    bundle_name: NpmPackageName
    order_index: Annotated[StrictInt, Field(ge=0)]
    resolution_origin: ResolutionOrigin
    resolved_version: SemVerString | None
    status: BundleStatus


class TopologyPresetRosterItem(ContractModel):
    preset_id: PresetId
    loader_row_id: LoaderRowId
    order: JsonNumber | None
    enabled_state: EnabledState
    scoped_plugin_count: Annotated[StrictInt, Field(ge=0)]
    denied_global_tool_count: Annotated[StrictInt, Field(ge=0)]


class TopologyPluginInstanceSummary(ContractModel):
    static_instance_key: Annotated[StrictStr, Field(max_length=280)]
    canonical_row_path: CanonicalRowPath
    package_name: NpmPackageName | None
    effective_stage: EffectiveStage
    runtime_verified: TriStateBool


class GetDshTopologyData(ContractModel):
    dsh_version: SemVerString | None
    distribution_form: DistributionForm
    profile_name: SafeIdentifier
    layout_kind: LayoutKind
    counts: TopologyCounts
    bundles: Annotated[list[TopologyBundleItem], Field(max_length=100)]
    presets_roster: Annotated[list[TopologyPresetRosterItem], Field(max_length=100)]
    plugin_instances_summary: Annotated[list[TopologyPluginInstanceSummary], Field(max_length=100)]


class GetDshTopologyResponse(ResponseEnvelopeBase):
    tool: Literal["get_dsh_topology"] = "get_dsh_topology"
    data: GetDshTopologyData | None


# --- get_sanitized_config ---


class GetSanitizedConfigInput(ContractModel):
    scope: ScopeStr = "summary"
    snapshot_id: SnapshotIdParam = None
    page_size: Annotated[StrictInt, Field(ge=1, le=50)] = 20
    cursor: CursorParam = None


class ConfigLayerStackItem(ContractModel):
    layer_id: SafeIdentifier
    layer_order: Annotated[StrictInt, Field(ge=0)]
    layer_kind: LayerKind
    availability: AvailabilityStatus


class SanitizedConfigRowItem(ContractModel):
    canonical_row_path: CanonicalRowPath
    module_specifier: Annotated[StrictStr, Field(max_length=256)]
    declared_by_layer: SafeIdentifier
    winning_config_layer: SafeIdentifier | None
    replaces_whole_config: StrictBool
    dropped_config_keys_hint: Annotated[list[SafeConfigKey], Field(max_length=64)]
    disabled_directive: StrictBool | None | JsExpressionRef
    lifecycle: PluginLifecycleState
    runtime_application_state: RuntimeApplicationState
    whitelisted_config: WhitelistedConfigBlock


class SanitizedConfigPresetPolicyItem(ContractModel):
    preset_id: PresetId
    whole_config_overridden: StrictBool
    tool_policy: PresetToolPolicy


class GetSanitizedConfigData(ContractModel):
    scope_resolved: Annotated[StrictStr, Field(max_length=256)]
    layer_stack: Annotated[list[ConfigLayerStackItem], Field(max_length=64)]
    rows: Annotated[list[SanitizedConfigRowItem], Field(max_length=50)]
    presets_policy: Annotated[list[SanitizedConfigPresetPolicyItem], Field(max_length=50)]


class GetSanitizedConfigResponse(ResponseEnvelopeBase):
    tool: Literal["get_sanitized_config"] = "get_sanitized_config"
    data: GetSanitizedConfigData | None


# --- get_prompt_pipeline ---


class GetPromptPipelineInput(ContractModel):
    preset_id: PresetId | None = None
    snapshot_id: SnapshotIdParam = None
    page_size: Annotated[StrictInt, Field(ge=1, le=100)] = 50
    cursor: CursorParam = None


class GetPromptPipelineData(ContractModel):
    availability: AvailabilityStatus
    prompt_mode_effective: Literal["metadata", "summary_opt_in"]
    assembly_confidence: Literal["static_inferred", "runtime_verified", "unavailable"]
    system_prompt_service_config: SystemPromptServiceConfig
    sections: Annotated[list[PromptSectionRecord], Field(max_length=256)]
    contexts: Annotated[list[PromptContextRecord], Field(max_length=128)]
    variables: Annotated[list[PromptVariableRecord], Field(max_length=128)]


class GetPromptPipelineResponse(ResponseEnvelopeBase):
    tool: Literal["get_prompt_pipeline"] = "get_prompt_pipeline"
    data: GetPromptPipelineData | None


# --- get_runtime_health ---


class GetRuntimeHealthInput(ContractModel):
    snapshot_id: SnapshotIdParam = None
    min_level: Literal["INFO", "WARN", "ERROR", "CRITICAL"] = "WARN"
    limit: Annotated[StrictInt, Field(ge=1, le=50)] = 20


class GetRuntimeHealthData(ContractModel):
    availability: AvailabilityStatus
    processes: ProcessesHealthInfo
    schedules_and_heartbeats: SchedulesHealthInfo
    log_digest: LogDigestInfo


class GetRuntimeHealthResponse(ResponseEnvelopeBase):
    tool: Literal["get_runtime_health"] = "get_runtime_health"
    data: GetRuntimeHealthData | None


# --- get_plugin_summary ---


class GetPluginSummaryInput(ContractModel):
    target: PluginTargetStr
    snapshot_id: SnapshotIdParam = None


class ReadmeExcerptInfo(ContractModel):
    availability: AvailabilityStatus
    content: Annotated[StrictStr, Field(max_length=3000)] | None


class GetPluginSummaryData(ContractModel):
    package: PackageRecord
    mounted_instances: Annotated[list[PluginInstanceStateRecord], Field(max_length=64)]
    readme_excerpt: ReadmeExcerptInfo
    runtime_registrations_status: Literal["runtime_only"]


class GetPluginSummaryResponse(ResponseEnvelopeBase):
    tool: Literal["get_plugin_summary"] = "get_plugin_summary"
    data: GetPluginSummaryData | None


# --- list_snapshots ---


class ListSnapshotsInput(ContractModel):
    limit: Annotated[StrictInt, Field(ge=1, le=50)] = 10
    cursor: CursorParam = None


class ListedSnapshotItem(ContractModel):
    snapshot_id: SnapshotId
    collected_at: UtcTimestamp
    completeness: CompletenessLevel
    freshness: FreshnessStatus
    target_fingerprint: Sha256Digest
    dsh_version: SemVerString | None


class ListSnapshotsData(ContractModel):
    latest_valid_snapshot_id: SnapshotId | None
    previous_valid_snapshot_id: SnapshotId | None
    last_attempt: RefreshAttemptRecord
    snapshots: Annotated[list[ListedSnapshotItem], Field(max_length=50)]


class ListSnapshotsResponse(ResponseEnvelopeBase):
    tool: Literal["list_snapshots"] = "list_snapshots"
    data: ListSnapshotsData | None


# --- compare_snapshots ---


class CompareSnapshotsInput(ContractModel):
    _NON_NULL_OPTIONAL_FIELDS: ClassVar[frozenset[str]] = frozenset({"sections"})

    base_snapshot_id: SnapshotId
    target_snapshot_id: SnapshotId
    sections: Annotated[list[DiffSectionName], Field(max_length=6)] | None = None

    @model_validator(mode="after")
    def _validate_unique_sections(self) -> CompareSnapshotsInput:
        if self.sections is not None:
            ensure_unique_items(self.sections, label="sections")
        return self


class CompareSnapshotsResponse(ResponseEnvelopeBase):
    tool: Literal["compare_snapshots"] = "compare_snapshots"
    data: SnapshotDiff | None


TOOL_INPUT_MODELS: dict[ToolName, type[ContractModel]] = {
    "get_dsh_topology": GetDshTopologyInput,
    "get_sanitized_config": GetSanitizedConfigInput,
    "get_prompt_pipeline": GetPromptPipelineInput,
    "get_runtime_health": GetRuntimeHealthInput,
    "get_plugin_summary": GetPluginSummaryInput,
    "list_snapshots": ListSnapshotsInput,
    "compare_snapshots": CompareSnapshotsInput,
}

TOOL_DATA_MODELS: dict[ToolName, type[ContractModel]] = {
    "get_dsh_topology": GetDshTopologyData,
    "get_sanitized_config": GetSanitizedConfigData,
    "get_prompt_pipeline": GetPromptPipelineData,
    "get_runtime_health": GetRuntimeHealthData,
    "get_plugin_summary": GetPluginSummaryData,
    "list_snapshots": ListSnapshotsData,
    "compare_snapshots": SnapshotDiff,
}

TOOL_RESPONSE_MODELS: dict[ToolName, type[ResponseEnvelopeBase]] = {
    "get_dsh_topology": GetDshTopologyResponse,
    "get_sanitized_config": GetSanitizedConfigResponse,
    "get_prompt_pipeline": GetPromptPipelineResponse,
    "get_runtime_health": GetRuntimeHealthResponse,
    "get_plugin_summary": GetPluginSummaryResponse,
    "list_snapshots": ListSnapshotsResponse,
    "compare_snapshots": CompareSnapshotsResponse,
}

__all__ = [
    "SCOPE_PATTERN",
    "PLUGIN_TARGET_PATTERN",
    "CursorParam",
    "SnapshotIdParam",
    "ScopeStr",
    "PluginTargetStr",
    "DiffSectionName",
    "GetDshTopologyInput",
    "TopologyCounts",
    "TopologyBundleItem",
    "TopologyPresetRosterItem",
    "TopologyPluginInstanceSummary",
    "GetDshTopologyData",
    "GetDshTopologyResponse",
    "GetSanitizedConfigInput",
    "ConfigLayerStackItem",
    "SanitizedConfigRowItem",
    "SanitizedConfigPresetPolicyItem",
    "GetSanitizedConfigData",
    "GetSanitizedConfigResponse",
    "GetPromptPipelineInput",
    "GetPromptPipelineData",
    "GetPromptPipelineResponse",
    "GetRuntimeHealthInput",
    "GetRuntimeHealthData",
    "GetRuntimeHealthResponse",
    "GetPluginSummaryInput",
    "ReadmeExcerptInfo",
    "GetPluginSummaryData",
    "GetPluginSummaryResponse",
    "ListSnapshotsInput",
    "ListedSnapshotItem",
    "ListSnapshotsData",
    "ListSnapshotsResponse",
    "CompareSnapshotsInput",
    "CompareSnapshotsResponse",
    "TOOL_INPUT_MODELS",
    "TOOL_DATA_MODELS",
    "TOOL_RESPONSE_MODELS",
]
