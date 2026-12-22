"""v0.2.0 split configuration models (CollectorProfileConfig & McpServerConfig).

Mirrors docs/proposals/v0.2.0/schemas/profile-and-config.schema.json.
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
    NpmPackageName,
    SafeIdentifier,
    SchemaVersion,
    SemVerRange,
)
from dsh_inspector.contracts.snapshot import LayoutKind

ALLOWLIST_ENTRY_PATH_PATTERN = r"^[A-Za-z][A-Za-z0-9_.*-]*$"
EXTENSION_KEY_PATTERN = r"^x_[a-z0-9_]{1,48}$"

AllowedProfileStructuralFile = Literal[
    "package.json",
    "pnpm-workspace.yaml",
    "pnpm-lock.yaml",
    "cordis.yml",
    "cordis.patch.yml",
]

HostPathString = Annotated[
    StrictStr,
    Field(min_length=1, max_length=512),
    make_regex_validator(
        r"^[^\x00\r\n]+$",
        allow_newlines=False,
    ),
]
AllowlistEntryPathStr = Annotated[
    StrictStr,
    Field(min_length=1, max_length=128),
    make_regex_validator(ALLOWLIST_ENTRY_PATH_PATTERN),
    WithJsonSchema({"type": "string", "minLength": 1, "maxLength": 128, "pattern": ALLOWLIST_ENTRY_PATH_PATTERN}),
]
ExtensionKeyStr = Annotated[
    StrictStr,
    make_regex_validator(EXTENSION_KEY_PATTERN),
    WithJsonSchema({"type": "string", "pattern": EXTENSION_KEY_PATTERN}),
]
ExtensionValue = StrictStr | JsonNumber | StrictBool | None


class DshHomePolicy(ContractModel):
    access_mode: Literal["structural_allowlist_only"]
    allowed_profile_structural_files: Annotated[
        list[AllowedProfileStructuralFile],
        Field(min_length=1, max_length=16),
    ]
    read_plugin_data_dirs: Literal[False]

    @model_validator(mode="after")
    def _validate_unique_files(self) -> DshHomePolicy:
        ensure_unique_items(
            self.allowed_profile_structural_files,
            label="allowed_profile_structural_files",
        )
        return self


class WorkspacePathEntry(ContractModel):
    workspace_alias: SafeIdentifier
    path: HostPathString


class CollectorTargetConfig(ContractModel):
    _NON_NULL_OPTIONAL_FIELDS: ClassVar[frozenset[str]] = frozenset(
        {"workspace_paths", "extra_blacklist"}
    )

    layout_kind: LayoutKind
    profile_name: SafeIdentifier
    dsh_install_path: HostPathString | None = None
    dsh_home_path: HostPathString
    profile_dir_path: HostPathString
    dsh_home_policy: DshHomePolicy
    workspace_paths: Annotated[list[WorkspacePathEntry], Field(max_length=16)] | None = None
    extra_blacklist: Annotated[
        list[Annotated[StrictStr, Field(min_length=1, max_length=128)]],
        Field(max_length=128),
    ] | None = None


class ProcessServiceTarget(ContractModel):
    service_alias: SafeIdentifier
    manager: Literal["launchd", "systemd"]
    unit_or_label: Annotated[StrictStr, Field(min_length=1, max_length=128)]


class CollectionPolicyConfig(ContractModel):
    enable_git_probe: Annotated[StrictBool, Field(json_schema_extra={"default": False})]
    enable_process_probe: Annotated[StrictBool, Field(json_schema_extra={"default": True})]
    enable_log_digest_scan: Annotated[StrictBool, Field(json_schema_extra={"default": False})]
    process_service_targets: Annotated[list[ProcessServiceTarget], Field(max_length=16)]
    pid_file_globs: Annotated[
        list[Annotated[StrictStr, Field(min_length=1, max_length=128)]],
        Field(max_length=16),
    ]
    max_file_bytes: Annotated[StrictInt, Field(ge=1024, le=4_194_304, json_schema_extra={"default": 524_288})]
    max_files_scanned: Annotated[StrictInt, Field(ge=10, le=20_000, json_schema_extra={"default": 2_000})]
    max_scan_depth: Annotated[StrictInt, Field(ge=1, le=12, json_schema_extra={"default": 6})]
    max_total_bytes: Annotated[StrictInt, Field(ge=10_240, le=134_217_728, json_schema_extra={"default": 33_554_432})]
    max_duration_seconds: Annotated[StrictInt, Field(ge=5, le=300, json_schema_extra={"default": 30})]


class DiagnosticsPolicyConfig(ContractModel):
    allow_readme_excerpts: Annotated[StrictBool, Field(json_schema_extra={"default": False})]
    allow_prompt_summaries: Annotated[StrictBool, Field(json_schema_extra={"default": False})]
    allow_structured_error_categories: Annotated[StrictBool, Field(json_schema_extra={"default": True})]
    forbid_dsh_home_content_reads: Literal[True]


class SnapshotStoreConfig(ContractModel):
    output_dir: HostPathString
    ttl_seconds: Annotated[StrictInt, Field(ge=60, le=604_800, json_schema_extra={"default": 3_600})]
    max_snapshots: Annotated[StrictInt, Field(ge=1, le=1000, json_schema_extra={"default": 20})]
    max_age_days: Annotated[StrictInt, Field(ge=1, le=365, json_schema_extra={"default": 14})]
    file_mode_octal: Annotated[Literal["0400", "0440", "0600", "0640"], Field(json_schema_extra={"default": "0440"})]


class CorePathAllowlistEntry(ContractModel):
    _NON_NULL_OPTIONAL_FIELDS: ClassVar[frozenset[str]] = frozenset({"allowed_values"})

    path: AllowlistEntryPathStr
    expected_type: Literal["boolean", "number", "string", "enum", "array", "object"]
    allowed_values: Annotated[list[StrictStr | JsonNumber | StrictBool], Field(max_length=32)] | None = None


class AdapterRegistryEntry(ContractModel):
    package_name: NpmPackageName
    version_range: SemVerRange
    adapter_id: SafeIdentifier
    enabled: StrictBool


class ConfigAllowlistsConfig(ContractModel):
    unknown_plugin_mode: Literal["default_deny"]
    core_path_allowlist: Annotated[list[CorePathAllowlistEntry], Field(max_length=256)]
    adapter_registry: Annotated[list[AdapterRegistryEntry], Field(max_length=128)]


class CollectorProfileConfig(ContractModel):
    _NON_NULL_OPTIONAL_FIELDS: ClassVar[frozenset[str]] = frozenset({"x_extensions"})

    schema_version: SchemaVersion
    config_kind: Literal["collector_profile"]
    target: CollectorTargetConfig
    collection_policy: CollectionPolicyConfig
    diagnostics_policy: DiagnosticsPolicyConfig
    snapshot_store: SnapshotStoreConfig
    config_allowlists: ConfigAllowlistsConfig
    x_extensions: dict[ExtensionKeyStr, ExtensionValue] | None = None


class ServerAuthConfig(ContractModel):
    api_key_env: Literal["INSPECTOR_API_KEY"]
    min_key_length: Annotated[StrictInt, Field(ge=24, le=256, json_schema_extra={"default": 24})]
    fail_closed: Literal[True]


class SnapshotReaderConfig(ContractModel):
    snapshot_dir: HostPathString
    max_response_chars: Annotated[StrictInt, Field(ge=500, le=24_000, json_schema_extra={"default": 12_000})]
    reject_corrupted: Literal[True]


class McpServerConfig(ContractModel):
    _NON_NULL_OPTIONAL_FIELDS: ClassVar[frozenset[str]] = frozenset({"live_target_config_path"})

    schema_version: SchemaVersion
    config_kind: Literal["mcp_server"]
    mode: Annotated[Literal["snapshot", "live"], Field(json_schema_extra={"default": "snapshot"})]
    allow_live_mode: Annotated[StrictBool, Field(json_schema_extra={"default": False})]
    host: Annotated[StrictStr, Field(min_length=1, max_length=128, json_schema_extra={"default": "127.0.0.1"})]
    port: Annotated[StrictInt, Field(ge=1, le=65535, json_schema_extra={"default": 8765})]
    auth: ServerAuthConfig
    snapshot_reader: SnapshotReaderConfig
    live_target_config_path: HostPathString | None = None

    @model_validator(mode="after")
    def _enforce_mode_boundaries(self) -> McpServerConfig:
        if self.mode == "live":
            if self.allow_live_mode is not True:
                raise ValueError("mode='live' requires allow_live_mode=true.")
            if self.host not in ("127.0.0.1", "::1"):
                raise ValueError("mode='live' requires loopback host ('127.0.0.1' or '::1').")
            if self.live_target_config_path is None:
                raise ValueError("mode='live' requires live_target_config_path.")
        elif self.mode == "snapshot":
            if self.live_target_config_path is not None:
                raise ValueError(
                    "mode='snapshot' must not define live_target_config_path."
                )
        return self


ProfileOrServerConfig = Annotated[
    CollectorProfileConfig | McpServerConfig,
    Field(discriminator="config_kind"),
]

__all__ = [
    "ALLOWLIST_ENTRY_PATH_PATTERN",
    "EXTENSION_KEY_PATTERN",
    "AllowedProfileStructuralFile",
    "HostPathString",
    "AllowlistEntryPathStr",
    "ExtensionKeyStr",
    "ExtensionValue",
    "DshHomePolicy",
    "WorkspacePathEntry",
    "CollectorTargetConfig",
    "ProcessServiceTarget",
    "CollectionPolicyConfig",
    "DiagnosticsPolicyConfig",
    "SnapshotStoreConfig",
    "CorePathAllowlistEntry",
    "AdapterRegistryEntry",
    "ConfigAllowlistsConfig",
    "CollectorProfileConfig",
    "ServerAuthConfig",
    "SnapshotReaderConfig",
    "McpServerConfig",
    "ProfileOrServerConfig",
]
