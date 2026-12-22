"""v0.2.0 ArchitectureSnapshot and SnapshotStoreIndex models.

Mirrors docs/proposals/v0.2.0/schemas/architecture-snapshot.schema.json.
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
    ComponentId,
    ErrorCode,
    EvidenceRef,
    JsExpressionRef,
    LoaderRowId,
    NpmPackageName,
    ObservationMeta,
    PresetId,
    RootAlias,
    SafeConfigKey,
    SafeDiagnostic,
    SafeIdentifier,
    SafeRelativePosixPath,
    SafeSummaryText,
    SchemaVersion,
    SemVerRange,
    SemVerString,
    Sha256Digest,
    SnapshotId,
    ToolPatternIdentifier,
    UncollectedReason,
    UtcTimestamp,
    WhitelistedConfigBlock,
)

GIT_BRANCH_PATTERN = r"^[A-Za-z0-9._/-]*$"
GIT_COMMIT_SHORT_PATTERN = r"^[0-9a-f]{7,40}$"
PACKAGE_KEY_PATTERN = r"^(?:@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*@[A-Za-z0-9.+_-]+#[a-z_]+$"
STATIC_INSTANCE_KEY_PATTERN = r"^inst:[A-Za-z0-9_.:/@-]+$"
PROMPT_VARIABLE_NAME_PATTERN = r"^[a-z][a-z0-9_]{0,63}$"
PROCESS_NAME_PATTERN = r"^[A-Za-z0-9._-]+$"
SNAPSHOT_FILENAME_PATTERN = r"^snap_[0-9]{8}T[0-9]{6}Z_[0-9a-f]{8,16}\.json$"

LayoutKind = Literal["dsh_native_v2", "legacy_v1_compat", "hybrid"]
DistributionForm = Literal["npm_global", "source_checkout", "desktop_asar", "legacy_custom", "unknown"]
ResolutionOrigin = Literal["shipped", "profile_installed", "local_linked", "missing"]
EnabledState = Literal["true", "false", "conditional_js", "unknown"]
TriStateBool = Literal["true", "false", "unknown"]
RuntimeApplicationState = Literal["applied", "restart_required", "overridden", "failed", "unknown"]
EffectiveStage = Literal["installed", "configured", "enabled", "runtime_verified", "disabled", "unknown"]
BundleStatus = Literal[
    "loaded_static",
    "skipped_incompatible",
    "skipped_platform",
    "skipped_missing",
    "failed_parse",
]
LayerKind = Literal["root_cordis_yml", "bundle_patch", "profile_patch", "cli_overlay"]
CordisPlane = Literal["host", "client"]
CordisDirection = Literal["inject_required", "inject_optional", "provides", "isolates"]
RefreshOutcome = Literal[
    "succeeded",
    "partial_saved",
    "failed_kept_previous",
    "failed_no_valid_snapshot",
]
LogSeverity = Literal["INFO", "WARN", "ERROR", "CRITICAL"]
CompletenessLevel = Literal["full", "partial"]

GitBranchStr = Annotated[
    StrictStr,
    Field(max_length=64),
    make_regex_validator(GIT_BRANCH_PATTERN),
    WithJsonSchema({"type": "string", "maxLength": 64, "pattern": GIT_BRANCH_PATTERN}),
]
GitCommitShortStr = Annotated[
    StrictStr,
    make_regex_validator(GIT_COMMIT_SHORT_PATTERN),
    WithJsonSchema({"type": "string", "pattern": GIT_COMMIT_SHORT_PATTERN}),
]
PackageKeyStr = Annotated[
    StrictStr,
    Field(max_length=280),
    make_regex_validator(PACKAGE_KEY_PATTERN),
    WithJsonSchema({"type": "string", "maxLength": 280, "pattern": PACKAGE_KEY_PATTERN}),
]
StaticInstanceKeyStr = Annotated[
    StrictStr,
    Field(min_length=1, max_length=280),
    make_regex_validator(STATIC_INSTANCE_KEY_PATTERN),
    WithJsonSchema({"type": "string", "minLength": 1, "maxLength": 280, "pattern": STATIC_INSTANCE_KEY_PATTERN}),
]
PromptVariableNameStr = Annotated[
    StrictStr,
    make_regex_validator(PROMPT_VARIABLE_NAME_PATTERN),
    WithJsonSchema({"type": "string", "pattern": PROMPT_VARIABLE_NAME_PATTERN}),
]
ProcessNameStr = Annotated[
    StrictStr,
    Field(min_length=1, max_length=64),
    make_regex_validator(PROCESS_NAME_PATTERN),
    WithJsonSchema({"type": "string", "minLength": 1, "maxLength": 64, "pattern": PROCESS_NAME_PATTERN}),
]
SnapshotFilenameStr = Annotated[
    StrictStr,
    make_regex_validator(SNAPSHOT_FILENAME_PATTERN),
    WithJsonSchema({"type": "string", "pattern": SNAPSHOT_FILENAME_PATTERN}),
]


class SnapshotProducer(ContractModel):
    tool: Literal["dsh-inspector-collector"]
    collector_version: SemVerString
    collection_mode: Literal["static_only", "static_plus_proc", "static_plus_cordis_inspect"]
    trigger: Literal["manual_cli", "scheduled_timer", "live_ephemeral"]
    duration_ms: Annotated[StrictInt, Field(ge=0, le=3_600_000)]


class SnapshotTargetScope(ContractModel):
    profile_name: SafeIdentifier
    layout_kind: LayoutKind
    platform: Literal["darwin", "linux", "win32", "unknown"]
    roots_configured: Annotated[list[RootAlias], Field(min_length=1, max_length=5)]

    @model_validator(mode="after")
    def _validate_unique_roots(self) -> SnapshotTargetScope:
        ensure_unique_items(self.roots_configured, label="roots_configured")
        return self


class SnapshotHeader(ContractModel):
    snapshot_id: SnapshotId
    parent_snapshot_id: SnapshotId | None
    collected_at: UtcTimestamp
    ttl_seconds: Annotated[StrictInt, Field(ge=60, le=604_800)]
    target_fingerprint: Sha256Digest
    producer: SnapshotProducer
    target_scope: SnapshotTargetScope


class ComponentStatusRecord(ContractModel):
    component: ComponentId
    status: Literal["succeeded", "partial", "failed", "uncollected", "unsupported"]
    availability: AvailabilityStatus
    uncollected_reason: UncollectedReason | None = None
    item_count: Annotated[StrictInt, Field(ge=0)] | None
    collected_duration_ms: Annotated[StrictInt, Field(ge=0, le=3_600_000)]
    evidence_sources: Annotated[list[EvidenceRef], Field(max_length=32)]
    errors: Annotated[list[SafeDiagnostic], Field(max_length=32)]

    @model_validator(mode="after")
    def _enforce_status_invariants(self) -> ComponentStatusRecord:
        if self.status == "failed":
            if self.availability != "collection_failed":
                raise ValueError("status='failed' requires availability='collection_failed'.")
            if len(self.errors) < 1:
                raise ValueError("status='failed' requires non-empty errors list.")
        elif self.status == "succeeded":
            if self.availability == "collection_failed":
                raise ValueError("status='succeeded' must not have availability='collection_failed'.")
        elif self.status == "uncollected":
            if self.availability != "uncollected":
                raise ValueError("status='uncollected' requires availability='uncollected'.")
            if self.uncollected_reason is None:
                raise ValueError("status='uncollected' requires uncollected_reason.")
        return self


class GitMetadataInfo(ContractModel):
    availability: AvailabilityStatus
    branch: GitBranchStr | None
    commit_short: GitCommitShortStr | None
    is_dirty: StrictBool | None
    dirty_file_count: Annotated[StrictInt, Field(ge=0)] | None


class InstallationInfo(ContractModel):
    availability: AvailabilityStatus
    dsh_version: SemVerString | None
    version_source: Literal["install_package_json", "runtime_api", "legacy_version_file", "unknown"]
    distribution_form: DistributionForm
    shipped_bundles: Annotated[list[NpmPackageName], Field(max_length=128)]
    git_metadata: GitMetadataInfo | None
    observation: ObservationMeta


class SkippedBundleRecord(ContractModel):
    bundle_name: NpmPackageName
    reason_code: Literal[
        "not_found",
        "missing_bundle_declaration",
        "unsupported_platform",
        "incompatible_version",
        "invalid_patch",
        "unknown",
    ]
    summary: SafeSummaryText


class PluginManagerDirInfo(ContractModel):
    present: StrictBool
    logs_policy: Literal["hardcoded_blacklisted"]


class ActiveProfileInfo(ContractModel):
    profile_name: SafeIdentifier
    selected_bundles: Annotated[list[NpmPackageName], Field(max_length=128)]
    skipped_bundles: Annotated[list[SkippedBundleRecord], Field(max_length=128)]
    root_cordis_yml_state: Literal["empty_anchor", "non_empty_writeback", "missing", "unreadable"]
    has_profile_patch: StrictBool
    plugin_manager_dir: PluginManagerDirInfo
    observation: ObservationMeta


class WorkspaceRef(ContractModel):
    workspace_alias: SafeIdentifier
    linked_packages: Annotated[list[NpmPackageName], Field(max_length=128)]
    observation: ObservationMeta


class EnvironmentSection(ContractModel):
    installation: InstallationInfo
    active_profile: ActiveProfileInfo
    workspaces: Annotated[list[WorkspaceRef], Field(max_length=16)]


class ClientExtensionInfo(ContractModel):
    _NON_NULL_OPTIONAL_FIELDS: ClassVar[frozenset[str]] = frozenset({"external"})

    platform: SafeIdentifier
    immediately: StrictBool | None = None
    inject: Annotated[list[SafeIdentifier], Field(max_length=64)]
    external: Annotated[list[SafeIdentifier], Field(max_length=64)] | None = None


class ExportMapEntry(ContractModel):
    subpath: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    export_kind: Literal["entry", "subpath_plugin", "locale", "icon", "client", "package_json", "other"]


DependencyRangeMap = Annotated[dict[NpmPackageName, SemVerRange], Field(max_length=128)]


class NpmDependenciesInfo(ContractModel):
    dependencies: DependencyRangeMap
    peer_dependencies: DependencyRangeMap
    optional_dependencies: DependencyRangeMap


class VersionCompatibilityInfo(ContractModel):
    status: Literal["compatible", "incompatible", "unconstrained", "unknown"]
    checked_against_dsh_version: SemVerString | None
    unmet_requirements: Annotated[list[Annotated[StrictStr, Field(max_length=160)]], Field(max_length=16)]


class LocaleMetaInfo(ContractModel):
    availability: AvailabilityStatus
    title: Annotated[StrictStr, Field(max_length=120)] | None
    description: Annotated[StrictStr, Field(max_length=240)] | None
    detail_doc_declared: StrictBool


class StaticExportSymbol(ContractModel):
    name: SafeIdentifier
    kind: Literal["apply", "inject", "Config", "name", "class", "function", "const", "type"]


class StaticExportsInfo(ContractModel):
    availability: AvailabilityStatus
    symbols: Annotated[list[StaticExportSymbol], Field(max_length=64)]
    runtime_registrations_status: Literal["runtime_only"]


class ReadmeMetaInfo(ContractModel):
    present: StrictBool
    byte_length: Annotated[StrictInt, Field(ge=0)] | None
    excerpt_policy: Literal["disabled_by_default", "operator_opt_in_enabled"]


class PackageManifestSummary(ContractModel):
    manifest_kind: Literal["package_json", "legacy_manifest", "missing"]
    bundle_patches: Annotated[list[SafeRelativePosixPath], Field(max_length=16)]
    client_extension: ClientExtensionInfo | None
    supported_platforms: Annotated[
        list[Literal["darwin", "linux", "win32", "freebsd", "openbsd"]],
        Field(max_length=16),
    ]
    exports_map: Annotated[list[ExportMapEntry], Field(max_length=64)]
    engines_dsh: SemVerRange | None
    engines_node: SemVerRange | None
    npm_dependencies: NpmDependenciesInfo
    version_compatibility: VersionCompatibilityInfo
    locale_meta: LocaleMetaInfo
    static_exports: StaticExportsInfo
    readme_meta: ReadmeMetaInfo


class PackageRecord(ContractModel):
    package_key: PackageKeyStr
    package_name: NpmPackageName
    version: SemVerString | None
    resolution_origin: ResolutionOrigin
    declarer: Literal["installation", "profile", "bundle_transitive", "unknown"]
    location: EvidenceRef
    is_bundle: StrictBool
    adapter_support: Literal["native_adapter", "unknown_default_deny", "unsupported_version"]
    manifest: PackageManifestSummary


class BundleLayerRecord(ContractModel):
    bundle_name: NpmPackageName
    order_index: Annotated[StrictInt, Field(ge=0)]
    resolution_origin: ResolutionOrigin
    resolved_version: SemVerString | None
    patch_files: Annotated[list[EvidenceRef], Field(max_length=16)]
    status: BundleStatus
    inserted_row_ids: Annotated[list[LoaderRowId], Field(max_length=256)]
    overridden_row_ids: Annotated[list[LoaderRowId], Field(max_length=256)]


PatchSuppliedField = Literal[
    "id",
    "name",
    "config",
    "disabled",
    "group",
    "inject",
    "intercept",
    "isolate",
    "insert",
]


class PatchOperationRecord(ContractModel):
    _NON_NULL_OPTIONAL_FIELDS: ClassVar[frozenset[str]] = frozenset({"dropped_config_keys_hint"})

    op_index: Annotated[StrictInt, Field(ge=0)]
    op_kind: Literal["insert", "insert_into_group", "override", "disable_toggle"]
    target_row_path: CanonicalRowPath
    asserted_module: Annotated[StrictStr, Field(max_length=256)] | None = None
    replaces_whole_config: StrictBool
    supplied_fields: Annotated[list[PatchSuppliedField], Field(max_length=32)]
    dropped_config_keys_hint: Annotated[list[SafeConfigKey], Field(max_length=64)] | None = None
    unmatched_target: StrictBool


class CompositionLayerRecord(ContractModel):
    layer_id: SafeIdentifier
    layer_order: Annotated[StrictInt, Field(ge=0)]
    layer_kind: LayerKind
    availability: AvailabilityStatus
    source_ref: EvidenceRef | None
    operations: Annotated[list[PatchOperationRecord], Field(max_length=512)]


class CordisWiringInfo(ContractModel):
    inject_declared: Annotated[list[SafeIdentifier], Field(max_length=64)]
    isolate_services: Annotated[dict[SafeIdentifier, StrictBool | SafeIdentifier], Field(max_length=32)]
    has_intercept: StrictBool


class LoaderRowRecord(ContractModel):
    canonical_row_path: CanonicalRowPath
    raw_row_id: LoaderRowId
    module_specifier: Annotated[StrictStr, Field(min_length=1, max_length=256)]
    resolved_package_name: NpmPackageName | None
    subpath_export: Annotated[StrictStr, Field(max_length=128)] | None
    placement: Literal["host_root", "group_child", "preset_scoped"]
    parent_row_path: CanonicalRowPath | None
    preset_id: PresetId | None
    is_group: StrictBool
    declared_by_layer: SafeIdentifier
    overridden_by_layers: Annotated[list[SafeIdentifier], Field(max_length=32)]
    winning_config_layer: SafeIdentifier | None
    disabled_directive: StrictBool | None | JsExpressionRef
    cordis_wiring: CordisWiringInfo
    whitelisted_config: WhitelistedConfigBlock
    observation: ObservationMeta


class PluginLifecycleState(ContractModel):
    installed: TriStateBool
    configured: TriStateBool
    enabled: EnabledState
    runtime_verified: TriStateBool


class PluginInstanceStateRecord(ContractModel):
    static_instance_key: StaticInstanceKeyStr
    runtime_entry_id: Annotated[StrictStr, Field(max_length=128)] | None
    canonical_row_path: CanonicalRowPath
    package_name: NpmPackageName | None
    subpath_export: Annotated[StrictStr, Field(max_length=128)] | None
    preset_id: PresetId | None
    runtime_evidence_present: StrictBool
    lifecycle: PluginLifecycleState
    effective_stage: EffectiveStage
    runtime_application_state: RuntimeApplicationState
    observation: ObservationMeta

    @model_validator(mode="after")
    def _enforce_runtime_evidence_honesty(self) -> PluginInstanceStateRecord:
        if not self.runtime_evidence_present:
            if self.runtime_entry_id is not None:
                raise ValueError("runtime_entry_id must be null when runtime_evidence_present is false.")
            if self.lifecycle.runtime_verified != "unknown":
                raise ValueError(
                    "lifecycle.runtime_verified must be 'unknown' when runtime_evidence_present is false."
                )
            if self.runtime_application_state != "unknown":
                raise ValueError(
                    "runtime_application_state must be 'unknown' when runtime_evidence_present is false."
                )
        return self


class PresetScopedPluginRef(ContractModel):
    canonical_row_path: CanonicalRowPath
    raw_row_id: LoaderRowId
    module_specifier: Annotated[StrictStr, Field(max_length=256)]
    enabled_state: EnabledState


class MountedToolRow(ContractModel):
    canonical_row_path: CanonicalRowPath
    module_specifier: Annotated[StrictStr, Field(max_length=256)]
    enabled_state: EnabledState
    disabled_subcapabilities: Annotated[list[SafeIdentifier], Field(max_length=32)]


class ShadowedToolRecord(ContractModel):
    tool_name: SafeIdentifier
    shadowing_row_path: CanonicalRowPath
    evidence_source: Literal["preset_config", "plugin_static_ast", "plugin_runtime", "unknown"]
    override_summary: SafeSummaryText | None


class PresetToolPolicy(ContractModel):
    availability: AvailabilityStatus
    mounted_tool_rows: Annotated[list[MountedToolRow], Field(max_length=128)]
    denied_global_tools: Annotated[list[ToolPatternIdentifier], Field(max_length=128)]
    allowed_global_tools: Annotated[list[ToolPatternIdentifier], Field(max_length=128)]
    evidence_source: Literal["preset_config", "plugin_static_ast", "plugin_runtime", "none", "unknown"]
    restriction_enforcement: Literal["static_mount_only", "runtime_only", "runtime_verified"]
    shadowed_tools: Annotated[list[ShadowedToolRecord], Field(max_length=64)]
    include_sources: Annotated[list[SafeIdentifier], Field(max_length=64)]
    tool_order: Annotated[list[Annotated[StrictStr, Field(min_length=1, max_length=128)]], Field(max_length=128)]


class PresetRecord(ContractModel):
    preset_id: PresetId
    loader_row_id: LoaderRowId
    name: Annotated[StrictStr, Field(max_length=120)] | None
    description: Annotated[StrictStr, Field(max_length=240)] | None
    order: JsonNumber | None
    declared_by_layer: SafeIdentifier
    overridden_by_layers: Annotated[list[SafeIdentifier], Field(max_length=32)]
    whole_config_overridden: StrictBool
    enabled_state: EnabledState
    scoped_plugins: Annotated[list[PresetScopedPluginRef], Field(max_length=128)]
    tool_policy: PresetToolPolicy
    observation: ObservationMeta


class NpmPackageEdge(ContractModel):
    from_package: NpmPackageName
    to_package: NpmPackageName
    kind: Literal["dependency", "peer_dependency", "optional_dependency"]
    version_range: SemVerRange


class CordisServiceEdge(ContractModel):
    row_path: CanonicalRowPath
    service_name: SafeIdentifier
    plane: CordisPlane
    direction: CordisDirection
    source: Literal[
        "patch_inject",
        "static_export_inject",
        "manifest_client_inject",
        "isolate_declaration",
        "runtime_inspect",
    ]
    observation: ObservationMeta


class DependenciesSection(ContractModel):
    npm_package_edges: Annotated[list[NpmPackageEdge], Field(max_length=2000)]
    cordis_service_edges: Annotated[list[CordisServiceEdge], Field(max_length=2000)]
    runtime_service_graph_availability: AvailabilityStatus


class PromptScopeStripRef(ContractModel):
    preset_id: PresetId
    actor_row_path: CanonicalRowPath
    mechanism: Literal[
        "assemble_waterfall_strip",
        "suppress_runtime_context",
        "complete_section_supersede",
        "config_declared_strip",
    ]


class PromptScopeShadowRef(ContractModel):
    preset_id: PresetId
    actor_row_path: CanonicalRowPath


class SystemPromptServiceConfig(ContractModel):
    include_harness_identity: StrictBool | None
    include_runtime_context: StrictBool | None
    has_persona_prefix: StrictBool | None
    has_persona_suffix: StrictBool | None
    tool_order: Annotated[list[Annotated[StrictStr, Field(min_length=1, max_length=128)]], Field(max_length=128)]


class PromptSectionRecord(ContractModel):
    section_name: SafeIdentifier
    owner_row_path: CanonicalRowPath
    scope_level: Literal["global", "preset"]
    preset_id: PresetId | None
    data_origin: Literal[
        "builtin_constant",
        "inline_patch_config",
        "bundle_static_code",
        "dsh_home_private_unreadable",
        "dynamic_runtime",
    ]
    declared_order: JsonNumber | None
    is_complete_override: StrictBool | None
    is_dynamic_provider: StrictBool | None
    stripped_by: Annotated[list[PromptScopeStripRef], Field(max_length=32)]
    shadowed_by: Annotated[list[PromptScopeShadowRef], Field(max_length=32)]
    char_count_estimate: Annotated[StrictInt, Field(ge=0)] | None
    token_estimate: Annotated[StrictInt, Field(ge=0)] | None
    summary_excerpt: SafeSummaryText | None = None
    observation: ObservationMeta

    @model_validator(mode="after")
    def _enforce_scope_and_privacy_invariants(self) -> PromptSectionRecord:
        if self.scope_level == "global" and self.preset_id is not None:
            raise ValueError("preset_id must be null when scope_level='global'.")
        if self.scope_level == "preset" and self.preset_id is None:
            raise ValueError("preset_id must be a valid PresetId when scope_level='preset'.")
        if self.data_origin == "dsh_home_private_unreadable":
            if self.char_count_estimate is not None:
                raise ValueError("char_count_estimate must be null for dsh_home_private_unreadable.")
            if self.token_estimate is not None:
                raise ValueError("token_estimate must be null for dsh_home_private_unreadable.")
            if self.summary_excerpt is not None:
                raise ValueError("summary_excerpt must be null for dsh_home_private_unreadable.")
        return self


class PromptContextRecord(ContractModel):
    context_name: SafeIdentifier
    owner_row_path: CanonicalRowPath
    scope_level: Literal["global", "preset"]
    preset_id: PresetId | None
    declared_order: JsonNumber | None
    required: StrictBool | None
    stripped_by: Annotated[list[PromptScopeStripRef], Field(max_length=32)]
    shadowed_by: Annotated[list[PromptScopeShadowRef], Field(max_length=32)]
    observation: ObservationMeta

    @model_validator(mode="after")
    def _enforce_scope_invariant(self) -> PromptContextRecord:
        if self.scope_level == "global" and self.preset_id is not None:
            raise ValueError("preset_id must be null when scope_level='global'.")
        if self.scope_level == "preset" and self.preset_id is None:
            raise ValueError("preset_id must be a valid PresetId when scope_level='preset'.")
        return self


class PromptVariableRecord(ContractModel):
    variable_name: PromptVariableNameStr
    owner_row_path: CanonicalRowPath
    observation: ObservationMeta


class PromptPipelineSection(ContractModel):
    availability: AvailabilityStatus
    prompt_mode_effective: Literal["metadata", "summary_opt_in"]
    assembly_confidence: Literal["static_inferred", "runtime_verified", "unavailable"]
    system_prompt_service_config: SystemPromptServiceConfig
    sections: Annotated[list[PromptSectionRecord], Field(max_length=256)]
    contexts: Annotated[list[PromptContextRecord], Field(max_length=128)]
    variables: Annotated[list[PromptVariableRecord], Field(max_length=128)]


class ProcessRecord(ContractModel):
    """Strict P0-3 projection: zero argv, command_hint, or environment variables."""

    pid: Annotated[StrictInt, Field(ge=1)]
    process_name: ProcessNameStr
    service_unit: SafeIdentifier | None
    uptime_seconds: Annotated[StrictInt, Field(ge=0)] | None
    rss_mb: Annotated[JsonNumber, Field(ge=0), WithJsonSchema({"type": "number", "minimum": 0})] | None
    identity_confidence: Literal[
        "launchd_label_verified",
        "systemd_unit_verified",
        "pid_file_verified",
        "unverifiable",
    ]


class ProcessesHealthInfo(ContractModel):
    availability: AvailabilityStatus
    match_status: Literal["verified_running", "not_matched", "unverifiable"]
    items: Annotated[list[ProcessRecord], Field(max_length=16)]


class SchedulerConfigSummary(ContractModel):
    enabled: StrictBool | None
    max_deliveries_per_day: Annotated[StrictInt, Field(ge=0)] | None
    quiet_hours_configured: StrictBool | None
    time_zone: Annotated[StrictStr, Field(max_length=64)] | None
    silent_wake_compaction: StrictBool | None
    daily_delivered_count: Annotated[StrictInt, Field(ge=0)] | None
    default_prompt_policy: Literal["redacted_by_policy"]


class ScheduleJobRecord(ContractModel):
    job_id: SafeIdentifier
    kind: Literal["cron", "one_shot", "interval", "heartbeat", "unknown"]
    enabled: StrictBool | None
    trigger_expr: Annotated[StrictStr, Field(max_length=128)] | None = None
    jitter_seconds: Annotated[StrictInt, Field(ge=0)] | None = None
    respect_quiet_hours: StrictBool | None = None
    time_zone: Annotated[StrictStr, Field(max_length=64)] | None = None
    status: Literal["scheduled", "overdue", "in-flight", "completed", "ok", "error", "unknown"]
    next_due_at: UtcTimestamp | None
    last_run_at: UtcTimestamp | None
    run_count: Annotated[StrictInt, Field(ge=0)] | None
    target_mode: Annotated[StrictStr, Field(max_length=64)] | None = None
    prompt_payload_policy: Literal["redacted_by_policy"]
    observation: ObservationMeta


class SchedulesHealthInfo(ContractModel):
    availability: AvailabilityStatus
    uncollected_reason: UncollectedReason | None
    scheduler_config_summary: SchedulerConfigSummary | None = None
    items: Annotated[list[ScheduleJobRecord], Field(max_length=64)]


class LogErrorGroupRecord(ContractModel):
    error_category: SafeIdentifier
    level: LogSeverity
    component: SafeIdentifier
    count: Annotated[StrictInt, Field(ge=1)]
    last_seen_at: UtcTimestamp | None


class LogDigestInfo(ContractModel):
    availability: AvailabilityStatus
    raw_logs_exposed: Literal[False]
    error_groups: Annotated[list[LogErrorGroupRecord], Field(max_length=100)]


class RuntimeHealthSection(ContractModel):
    availability: AvailabilityStatus
    processes: ProcessesHealthInfo
    schedules_and_heartbeats: SchedulesHealthInfo
    log_digest: LogDigestInfo


class ArchitectureSnapshot(ContractModel):
    schema_version: SchemaVersion
    snapshot_format: Literal["dsh-architecture-snapshot"]
    header: SnapshotHeader
    completeness: CompletenessLevel
    components_status: Annotated[list[ComponentStatusRecord], Field(min_length=6, max_length=6)]
    environment: EnvironmentSection
    packages: Annotated[list[PackageRecord], Field(max_length=1000)]
    bundles: Annotated[list[BundleLayerRecord], Field(max_length=256)]
    composition_layers: Annotated[list[CompositionLayerRecord], Field(max_length=256)]
    loader_rows: Annotated[list[LoaderRowRecord], Field(max_length=2000)]
    plugin_instances: Annotated[list[PluginInstanceStateRecord], Field(max_length=2000)]
    presets: Annotated[list[PresetRecord], Field(max_length=128)]
    dependencies: DependenciesSection
    prompt_pipeline: PromptPipelineSection
    runtime_health: RuntimeHealthSection


class RefreshAttemptRecord(ContractModel):
    attempted_at: UtcTimestamp
    outcome: RefreshOutcome
    snapshot_id: SnapshotId | None
    errors: Annotated[list[SafeDiagnostic], Field(max_length=32)]


class RetentionPolicyInfo(ContractModel):
    max_snapshots: Annotated[StrictInt, Field(ge=1, le=1000)]
    max_age_days: Annotated[StrictInt, Field(ge=1, le=365)]


class SnapshotHistoryEntry(ContractModel):
    snapshot_id: SnapshotId
    filename: SnapshotFilenameStr
    sha256: Sha256Digest
    collected_at: UtcTimestamp
    ttl_seconds: Annotated[StrictInt, Field(ge=60, le=604_800)]
    completeness: CompletenessLevel
    target_fingerprint: Sha256Digest
    dsh_version: SemVerString | None
    byte_size: Annotated[StrictInt, Field(ge=1)]


class SnapshotStoreIndex(ContractModel):
    schema_version: SchemaVersion
    latest_valid_snapshot_id: SnapshotId | None
    previous_valid_snapshot_id: SnapshotId | None
    last_attempt: RefreshAttemptRecord
    retention_policy: RetentionPolicyInfo
    history: Annotated[list[SnapshotHistoryEntry], Field(max_length=1000)]


__all__ = [
    "LayoutKind",
    "DistributionForm",
    "ResolutionOrigin",
    "EnabledState",
    "TriStateBool",
    "RuntimeApplicationState",
    "EffectiveStage",
    "BundleStatus",
    "LayerKind",
    "CordisPlane",
    "CordisDirection",
    "RefreshOutcome",
    "LogSeverity",
    "CompletenessLevel",
    "SnapshotProducer",
    "SnapshotTargetScope",
    "SnapshotHeader",
    "ComponentStatusRecord",
    "GitMetadataInfo",
    "InstallationInfo",
    "SkippedBundleRecord",
    "PluginManagerDirInfo",
    "ActiveProfileInfo",
    "WorkspaceRef",
    "EnvironmentSection",
    "ClientExtensionInfo",
    "ExportMapEntry",
    "DependencyRangeMap",
    "NpmDependenciesInfo",
    "VersionCompatibilityInfo",
    "LocaleMetaInfo",
    "StaticExportSymbol",
    "StaticExportsInfo",
    "ReadmeMetaInfo",
    "PackageManifestSummary",
    "PackageRecord",
    "BundleLayerRecord",
    "PatchSuppliedField",
    "PatchOperationRecord",
    "CompositionLayerRecord",
    "CordisWiringInfo",
    "LoaderRowRecord",
    "PluginLifecycleState",
    "PluginInstanceStateRecord",
    "PresetScopedPluginRef",
    "MountedToolRow",
    "ShadowedToolRecord",
    "PresetToolPolicy",
    "PresetRecord",
    "NpmPackageEdge",
    "CordisServiceEdge",
    "DependenciesSection",
    "PromptScopeStripRef",
    "PromptScopeShadowRef",
    "SystemPromptServiceConfig",
    "PromptSectionRecord",
    "PromptContextRecord",
    "PromptVariableRecord",
    "PromptPipelineSection",
    "ProcessRecord",
    "ProcessesHealthInfo",
    "SchedulerConfigSummary",
    "ScheduleJobRecord",
    "SchedulesHealthInfo",
    "LogErrorGroupRecord",
    "LogDigestInfo",
    "RuntimeHealthSection",
    "ArchitectureSnapshot",
    "RefreshAttemptRecord",
    "RetentionPolicyInfo",
    "SnapshotHistoryEntry",
    "SnapshotStoreIndex",
]
