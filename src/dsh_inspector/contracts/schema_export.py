"""Dynamic Draft 2020-12 JSON Schema export and frozen-baseline consistency checker.

Exports all 6 modular schemas directly from the Pydantic v2 contract models without
reading docs/proposals/v0.2.0/schemas/. Verification helpers compare exported schemas
against the frozen baseline and execute 3-way validation parity across positive and
negative example corpora.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from pydantic import TypeAdapter
from pydantic.json_schema import GenerateJsonSchema

from dsh_inspector.contracts import common as c_common
from dsh_inspector.contracts import config_models as c_cfg
from dsh_inspector.contracts import diff as c_diff
from dsh_inspector.contracts import envelope as c_env
from dsh_inspector.contracts import mcp_tools as c_tools
from dsh_inspector.contracts import snapshot as c_snap
from dsh_inspector.contracts._base import ContractModel

SCHEMA_BASE_URI = c_common.SCHEMA_BASE_URI

SCHEMA_FILENAMES: tuple[str, ...] = (
    "common.schema.json",
    "architecture-snapshot.schema.json",
    "response-envelope.schema.json",
    "snapshot-diff.schema.json",
    "mcp-tools.schema.json",
    "profile-and-config.schema.json",
)

# Public $defs exported into each modular schema document.
COMMON_DEFS: dict[str, Any] = {
    "SchemaVersion": c_common.SchemaVersion,
    "SemVerString": c_common.SemVerString,
    "SemVerRange": c_common.SemVerRange,
    "UtcTimestamp": c_common.UtcTimestamp,
    "SnapshotId": c_common.SnapshotId,
    "Sha256Digest": c_common.Sha256Digest,
    "HexPrefix12": c_common.HexPrefix12,
    "SafeIdentifier": c_common.SafeIdentifier,
    "ToolPatternIdentifier": c_common.ToolPatternIdentifier,
    "NpmPackageName": c_common.NpmPackageName,
    "PresetId": c_common.PresetId,
    "LoaderRowId": c_common.LoaderRowId,
    "CanonicalRowPath": c_common.CanonicalRowPath,
    "SafeConfigKey": c_common.SafeConfigKey,
    "RootAlias": c_common.RootAlias,
    "SafeRelativePosixPath": c_common.SafeRelativePosixPath,
    "AvailabilityStatus": c_common.AvailabilityStatus,
    "UncollectedReason": c_common.UncollectedReason,
    "ObservationKind": c_common.ObservationKind,
    "ConfidenceLevel": c_common.ConfidenceLevel,
    "ComponentId": c_common.ComponentId,
    "ErrorCode": c_common.ErrorCode,
    "WarningCode": c_common.WarningCode,
    "SafeSummaryText": c_common.SafeSummaryText,
    "SafeScalarString": c_common.SafeScalarString,
    "EvidenceRef": c_common.EvidenceRef,
    "ObservationMeta": c_common.ObservationMeta,
    "SafeDiagnostic": c_common.SafeDiagnostic,
    "JsExpressionRef": c_common.JsExpressionRef,
    "RedactedPlaceholder": c_common.RedactedPlaceholder,
    "AllowedConfigValue": c_common.AllowedConfigValue,
    "WhitelistedConfigBlock": c_common.WhitelistedConfigBlock,
}

SNAPSHOT_DEFS: dict[str, Any] = {
    "ArchitectureSnapshot": c_snap.ArchitectureSnapshot,
    "SnapshotHeader": c_snap.SnapshotHeader,
    "ComponentStatusRecord": c_snap.ComponentStatusRecord,
    "EnvironmentSection": c_snap.EnvironmentSection,
    "InstallationInfo": c_snap.InstallationInfo,
    "ActiveProfileInfo": c_snap.ActiveProfileInfo,
    "WorkspaceRef": c_snap.WorkspaceRef,
    "PackageRecord": c_snap.PackageRecord,
    "PackageManifestSummary": c_snap.PackageManifestSummary,
    "DependencyRangeMap": c_snap.DependencyRangeMap,
    "BundleLayerRecord": c_snap.BundleLayerRecord,
    "CompositionLayerRecord": c_snap.CompositionLayerRecord,
    "PatchOperationRecord": c_snap.PatchOperationRecord,
    "LoaderRowRecord": c_snap.LoaderRowRecord,
    "PluginInstanceStateRecord": c_snap.PluginInstanceStateRecord,
    "PresetRecord": c_snap.PresetRecord,
    "PresetToolPolicy": c_snap.PresetToolPolicy,
    "DependenciesSection": c_snap.DependenciesSection,
    "PromptScopeStripRef": c_snap.PromptScopeStripRef,
    "PromptScopeShadowRef": c_snap.PromptScopeShadowRef,
    "PromptPipelineSection": c_snap.PromptPipelineSection,
    "RuntimeHealthSection": c_snap.RuntimeHealthSection,
    "ProcessRecord": c_snap.ProcessRecord,
    "SnapshotStoreIndex": c_snap.SnapshotStoreIndex,
    "RefreshAttemptRecord": c_snap.RefreshAttemptRecord,
}

ENVELOPE_DEFS: dict[str, Any] = {
    "SnapshotEnvelopeMeta": c_env.SnapshotEnvelopeMeta,
    "PaginationMeta": c_env.PaginationMeta,
    "TruncationMeta": c_env.TruncationMeta,
    "StructuredError": c_env.StructuredError,
    "ResponseEnvelopeBase": c_env.ResponseEnvelopeBase,
}

DIFF_DEFS: dict[str, Any] = {
    "SnapshotDiff": c_diff.SnapshotDiff,
}

MCP_TOOL_DEFS: dict[str, Any] = {
    "CursorParam": c_tools.CursorParam,
    "SnapshotIdParam": c_tools.SnapshotIdParam,
    "GetDshTopologyInput": c_tools.GetDshTopologyInput,
    "GetDshTopologyData": c_tools.GetDshTopologyData,
    "GetDshTopologyResponse": c_tools.GetDshTopologyResponse,
    "GetSanitizedConfigInput": c_tools.GetSanitizedConfigInput,
    "GetSanitizedConfigData": c_tools.GetSanitizedConfigData,
    "GetSanitizedConfigResponse": c_tools.GetSanitizedConfigResponse,
    "GetPromptPipelineInput": c_tools.GetPromptPipelineInput,
    "GetPromptPipelineData": c_tools.GetPromptPipelineData,
    "GetPromptPipelineResponse": c_tools.GetPromptPipelineResponse,
    "GetRuntimeHealthInput": c_tools.GetRuntimeHealthInput,
    "GetRuntimeHealthData": c_tools.GetRuntimeHealthData,
    "GetRuntimeHealthResponse": c_tools.GetRuntimeHealthResponse,
    "GetPluginSummaryInput": c_tools.GetPluginSummaryInput,
    "GetPluginSummaryData": c_tools.GetPluginSummaryData,
    "GetPluginSummaryResponse": c_tools.GetPluginSummaryResponse,
    "ListSnapshotsInput": c_tools.ListSnapshotsInput,
    "ListSnapshotsData": c_tools.ListSnapshotsData,
    "ListSnapshotsResponse": c_tools.ListSnapshotsResponse,
    "CompareSnapshotsInput": c_tools.CompareSnapshotsInput,
    "CompareSnapshotsResponse": c_tools.CompareSnapshotsResponse,
}

CONFIG_DEFS: dict[str, Any] = {
    "HostPathString": c_cfg.HostPathString,
    "CollectorProfileConfig": c_cfg.CollectorProfileConfig,
    "McpServerConfig": c_cfg.McpServerConfig,
}

# Maps exported model class -> _NON_NULL_OPTIONAL_FIELDS for stripping nullable schema wrappers.
_NON_NULL_OPTIONALS_BY_DEF: dict[str, frozenset[str]] = {}


def _collect_non_null_optionals(obj: Any) -> dict[str, frozenset[str]]:
    found: dict[str, frozenset[str]] = {}
    if isinstance(obj, type) and issubclass(obj, ContractModel):
        if obj._NON_NULL_OPTIONAL_FIELDS:
            found[obj.__name__] = obj._NON_NULL_OPTIONAL_FIELDS
    return found


def _build_owner_map() -> dict[str, str]:
    owner: dict[str, str] = {}
    for fname, mapping in (
        ("common.schema.json", COMMON_DEFS),
        ("architecture-snapshot.schema.json", SNAPSHOT_DEFS),
        ("response-envelope.schema.json", ENVELOPE_DEFS),
        ("snapshot-diff.schema.json", DIFF_DEFS),
        ("mcp-tools.schema.json", MCP_TOOL_DEFS),
        ("profile-and-config.schema.json", CONFIG_DEFS),
    ):
        for name in mapping:
            owner[name] = fname
    return owner


_OWNER_BY_DEF = _build_owner_map()


class _Draft202012NoDefaultNullGenerator(GenerateJsonSchema):
    """Pydantic Draft 2020-12 generator keeping schema structure clean."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)


def _export_single_type(py_type: Any, local_defs: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """Generate Draft 2020-12 schema for a single Python/Pydantic type."""
    adapter = TypeAdapter(py_type)
    raw = adapter.json_schema(
        schema_generator=_Draft202012NoDefaultNullGenerator,
        by_alias=True,
        mode="validation",
    )
    sub_defs = raw.pop("$defs", {})
    for dname, dschema in sub_defs.items():
        if dname not in local_defs:
            local_defs[dname] = dschema
    return raw


def _strip_nullable_wrapper(prop_schema: dict[str, Any]) -> dict[str, Any]:
    """Convert `anyOf: [T, {type: null}]` / `oneOf: [T, {type: null}]` into `T`."""
    for key in ("anyOf", "oneOf"):
        if key in prop_schema and isinstance(prop_schema[key], list):
            non_null = [branch for branch in prop_schema[key] if branch != {"type": "null"}]
            if len(non_null) == 1 and len(non_null) < len(prop_schema[key]):
                merged = dict(non_null[0])
                for meta_k, meta_v in prop_schema.items():
                    if meta_k != key and meta_k not in merged:
                        merged[meta_k] = meta_v
                return merged
    return prop_schema


def _apply_non_null_optional_cleanup(schema_node: dict[str, Any], non_null_fields: frozenset[str]) -> None:
    props = schema_node.get("properties")
    if not isinstance(props, dict):
        return
    for fname in non_null_fields:
        if fname in props and isinstance(props[fname], dict):
            props[fname] = _strip_nullable_wrapper(props[fname])
    req = schema_node.get("required")
    if isinstance(req, list):
        schema_node["required"] = [k for k in req if k not in non_null_fields]


def _inject_conditional_all_of(def_name: str, schema: dict[str, Any]) -> None:
    """Attach Draft 2020-12 conditional allOf rules matching ContractModel validators."""
    if def_name == "EvidenceRef":
        schema["allOf"] = [
            {
                "if": {
                    "properties": {"root_alias": {"const": "$DSH_HOME"}},
                    "required": ["root_alias"],
                },
                "then": {
                    "properties": {
                        "relative_path": {"pattern": c_common.DSH_HOME_ALLOWLIST_PATTERN}
                    }
                },
            }
        ]
    elif def_name == "ComponentStatusRecord":
        schema["allOf"] = [
            {
                "if": {
                    "properties": {"status": {"const": "failed"}},
                    "required": ["status"],
                },
                "then": {
                    "properties": {
                        "availability": {"const": "collection_failed"},
                        "errors": {"minItems": 1},
                    }
                },
            },
            {
                "if": {
                    "properties": {"status": {"const": "succeeded"}},
                    "required": ["status"],
                },
                "then": {
                    "properties": {
                        "availability": {"not": {"const": "collection_failed"}}
                    }
                },
            },
            {
                "if": {
                    "properties": {"status": {"const": "uncollected"}},
                    "required": ["status"],
                },
                "then": {
                    "properties": {
                        "availability": {"const": "uncollected"},
                        "uncollected_reason": {"$ref": "common.schema.json#/$defs/UncollectedReason"},
                    },
                    "required": ["uncollected_reason"],
                },
            },
        ]
    elif def_name == "PluginInstanceStateRecord":
        schema["allOf"] = [
            {
                "if": {
                    "properties": {"runtime_evidence_present": {"const": False}},
                    "required": ["runtime_evidence_present"],
                },
                "then": {
                    "properties": {
                        "runtime_entry_id": {"type": "null"},
                        "lifecycle": {
                            "properties": {"runtime_verified": {"const": "unknown"}}
                        },
                        "runtime_application_state": {"const": "unknown"},
                    }
                },
            }
        ]
    elif def_name == "PromptSectionRecord":
        schema["allOf"] = [
            {
                "if": {
                    "properties": {"scope_level": {"const": "global"}},
                    "required": ["scope_level"],
                },
                "then": {"properties": {"preset_id": {"type": "null"}}},
            },
            {
                "if": {
                    "properties": {"scope_level": {"const": "preset"}},
                    "required": ["scope_level"],
                },
                "then": {"properties": {"preset_id": {"$ref": "common.schema.json#/$defs/PresetId"}}},
            },
            {
                "if": {
                    "properties": {"data_origin": {"const": "dsh_home_private_unreadable"}},
                    "required": ["data_origin"],
                },
                "then": {
                    "properties": {
                        "char_count_estimate": {"type": "null"},
                        "token_estimate": {"type": "null"},
                        "summary_excerpt": {"type": "null"},
                    }
                },
            },
        ]
    elif def_name == "PromptContextRecord":
        schema["allOf"] = [
            {
                "if": {
                    "properties": {"scope_level": {"const": "global"}},
                    "required": ["scope_level"],
                },
                "then": {"properties": {"preset_id": {"type": "null"}}},
            },
            {
                "if": {
                    "properties": {"scope_level": {"const": "preset"}},
                    "required": ["scope_level"],
                },
                "then": {"properties": {"preset_id": {"$ref": "common.schema.json#/$defs/PresetId"}}},
            },
        ]
    elif def_name == "ResponseEnvelopeBase":
        schema["allOf"] = [
            {
                "if": {"properties": {"ok": {"const": False}}, "required": ["ok"]},
                "then": {
                    "properties": {
                        "error": {"$ref": "#/$defs/StructuredError"},
                        "data": {"type": "null"},
                    }
                },
            },
            {
                "if": {"properties": {"ok": {"const": True}}, "required": ["ok"]},
                "then": {
                    "properties": {
                        "error": {"type": "null"},
                        "data": {"type": "object"},
                    }
                },
            },
            {
                "if": {
                    "properties": {
                        "ok": {"const": True},
                        "tool": {"not": {"enum": ["list_snapshots", "compare_snapshots"]}},
                    },
                    "required": ["ok", "tool"],
                },
                "then": {
                    "properties": {
                        "snapshot": {"$ref": "#/$defs/SnapshotEnvelopeMeta"},
                    }
                },
            },
        ]
    elif def_name == "McpServerConfig":
        schema["allOf"] = [
            {
                "if": {"properties": {"mode": {"const": "live"}}, "required": ["mode"]},
                "then": {
                    "properties": {
                        "allow_live_mode": {"const": True},
                        "host": {"enum": ["127.0.0.1", "::1"]},
                    },
                    "required": ["live_target_config_path"],
                },
            },
            {
                "if": {"properties": {"mode": {"const": "snapshot"}}, "required": ["mode"]},
                "then": {"not": {"required": ["live_target_config_path"]}},
            },
        ]


def _apply_unique_items(def_name: str, schema: dict[str, Any]) -> None:
    props = schema.get("properties")
    if not isinstance(props, dict):
        return
    if def_name == "SnapshotTargetScope" and isinstance(props.get("roots_configured"), dict):
        props["roots_configured"]["uniqueItems"] = True
    elif def_name == "CompareSnapshotsInput" and isinstance(props.get("sections"), dict):
        props["sections"]["uniqueItems"] = True
    elif def_name == "DshHomePolicy" and isinstance(props.get("allowed_profile_structural_files"), dict):
        props["allowed_profile_structural_files"]["uniqueItems"] = True


def _apply_property_names(def_name: str, schema: dict[str, Any]) -> None:
    props = schema.get("properties")
    if def_name == "DependencyRangeMap":
        schema["propertyNames"] = {"$ref": "common.schema.json#/$defs/NpmPackageName"}
        schema["maxProperties"] = 128
        schema.pop("patternProperties", None)
        schema["additionalProperties"] = {"$ref": "common.schema.json#/$defs/SemVerRange"}
    elif def_name == "WhitelistedConfigBlock" and isinstance(props, dict):
        if isinstance(props.get("allowed_fields"), dict):
            props["allowed_fields"].pop("patternProperties", None)
            props["allowed_fields"]["propertyNames"] = {"$ref": "#/$defs/SafeConfigKey"}
            props["allowed_fields"]["maxProperties"] = 64
            props["allowed_fields"]["additionalProperties"] = {"$ref": "#/$defs/AllowedConfigValue"}
    elif def_name == "CordisWiringInfo" and isinstance(props, dict):
        if isinstance(props.get("isolate_services"), dict):
            props["isolate_services"].pop("patternProperties", None)
            props["isolate_services"]["propertyNames"] = {"$ref": "common.schema.json#/$defs/SafeIdentifier"}
            props["isolate_services"]["maxProperties"] = 32
            props["isolate_services"]["additionalProperties"] = {
                "oneOf": [
                    {"type": "boolean"},
                    {"$ref": "common.schema.json#/$defs/SafeIdentifier"},
                ]
            }
    elif def_name == "CollectorProfileConfig" and isinstance(props, dict):
        if isinstance(props.get("x_extensions"), dict):
            props["x_extensions"].pop("patternProperties", None)
            props["x_extensions"]["propertyNames"] = {"pattern": c_cfg.EXTENSION_KEY_PATTERN}
            props["x_extensions"]["additionalProperties"] = {
                "type": ["string", "number", "boolean", "null"]
            }


def _restore_frozen_required_for_defaults(
    def_name: str,
    schema: dict[str, Any],
    helper_defs_ctx: dict[str, dict[str, Any]],
) -> None:
    """Draft 2020-12 marks fields with defaults as `required` in frozen config schemas."""
    props = schema.get("properties")
    if not isinstance(props, dict):
        return
    if def_name == "CollectorProfileConfig":
        for sub, keys in (
            (
                "collection_policy",
                [
                    "enable_git_probe",
                    "enable_process_probe",
                    "enable_log_digest_scan",
                    "process_service_targets",
                    "pid_file_globs",
                    "max_file_bytes",
                    "max_files_scanned",
                    "max_scan_depth",
                    "max_total_bytes",
                    "max_duration_seconds",
                ],
            ),
            (
                "diagnostics_policy",
                [
                    "allow_readme_excerpts",
                    "allow_prompt_summaries",
                    "allow_structured_error_categories",
                    "forbid_dsh_home_content_reads",
                ],
            ),
            (
                "snapshot_store",
                [
                    "output_dir",
                    "ttl_seconds",
                    "max_snapshots",
                    "max_age_days",
                    "file_mode_octal",
                ],
            ),
        ):
            if isinstance(props.get(sub), dict):
                target = props[sub]
                if "$ref" in target and target["$ref"].startswith("#/$defs/"):
                    ref_name = target["$ref"][len("#/$defs/") :]
                    if ref_name in helper_defs_ctx:
                        helper_defs_ctx[ref_name]["required"] = keys
                else:
                    target["required"] = keys
    elif def_name == "McpServerConfig":
        schema["required"] = [
            "schema_version",
            "config_kind",
            "mode",
            "allow_live_mode",
            "host",
            "port",
            "auth",
            "snapshot_reader",
        ]
        if isinstance(props.get("auth"), dict):
            target = props["auth"]
            if "$ref" in target and target["$ref"].startswith("#/$defs/"):
                ref_name = target["$ref"][len("#/$defs/") :]
                if ref_name in helper_defs_ctx:
                    helper_defs_ctx[ref_name]["required"] = ["api_key_env", "min_key_length", "fail_closed"]
            else:
                target["required"] = ["api_key_env", "min_key_length", "fail_closed"]
        if isinstance(props.get("snapshot_reader"), dict):
            target = props["snapshot_reader"]
            if "$ref" in target and target["$ref"].startswith("#/$defs/"):
                ref_name = target["$ref"][len("#/$defs/") :]
                if ref_name in helper_defs_ctx:
                    helper_defs_ctx[ref_name]["required"] = [
                        "snapshot_dir",
                        "max_response_chars",
                        "reject_corrupted",
                    ]
            else:
                target["required"] = [
                    "snapshot_dir",
                    "max_response_chars",
                    "reject_corrupted",
                ]


def _strip_titles_recursive(node: Any) -> Any:
    """Drop Pydantic auto-generated `title` keys ONLY in schema metadata positions (not inside `properties`)."""
    if isinstance(node, list):
        return [_strip_titles_recursive(item) for item in node]
    if not isinstance(node, dict):
        return node
    out: dict[str, Any] = {}
    for k, v in node.items():
        if k == "title" and not isinstance(v, dict):
            continue
        if k == "properties" and isinstance(v, dict):
            out[k] = {pk: _strip_titles_recursive(pv) for pk, pv in v.items()}
        else:
            out[k] = _strip_titles_recursive(v)
    return out


def _rewrite_refs(node: Any, current_file: str, inline_defs: dict[str, dict[str, Any]]) -> Any:
    """Rewrite Pydantic local `$defs` refs to modular cross-document URIs."""
    if isinstance(node, list):
        return [_rewrite_refs(item, current_file, inline_defs) for item in node]
    if not isinstance(node, dict):
        return node

    if "$ref" in node and isinstance(node["$ref"], str):
        ref = node["$ref"]
        if ref.startswith("#/$defs/"):
            target_name = ref[len("#/$defs/") :]
            target_file = _OWNER_BY_DEF.get(target_name)
            if target_file is not None:
                if target_file == current_file:
                    new_ref = f"#/$defs/{target_name}"
                else:
                    new_ref = f"{target_file}#/$defs/{target_name}"
                out = {k: _rewrite_refs(v, current_file, inline_defs) for k, v in node.items() if k != "$ref"}
                out["$ref"] = new_ref
                return out
            # Keep internal helper defs in local document if not a public top-level def.
            return {k: (ref if k == "$ref" else _rewrite_refs(v, current_file, inline_defs)) for k, v in node.items()}

    out_dict: dict[str, Any] = {}
    for k, v in node.items():
        if k == "title" and not isinstance(v, dict):
            continue
        if k == "properties" and isinstance(v, dict):
            out_dict[k] = {pk: _rewrite_refs(pv, current_file, inline_defs) for pk, pv in v.items()}
        else:
            out_dict[k] = _rewrite_refs(v, current_file, inline_defs)
    return out_dict


def _apply_common_primitive_refs(node: Any, current_file: str) -> Any:
    """Replace exact inlined primitive schemas with $ref to common.schema.json#/$defs/<Name>."""
    if isinstance(node, list):
        return [_apply_common_primitive_refs(item, current_file) for item in node]
    if not isinstance(node, dict):
        return node

    # Do not rewrite inside propertyNames? Rewriting propertyNames to $ref is fine & desired.
    return {k: _apply_common_primitive_refs(v, current_file) for k, v in node.items()}


def _build_common_schema() -> dict[str, Any]:
    defs: dict[str, dict[str, Any]] = {}
    helper_defs: dict[str, dict[str, Any]] = {}
    for name, py_type in COMMON_DEFS.items():
        schema = _export_single_type(py_type, helper_defs)
        if name == "AllowedConfigValue":
            # Keep exact recursive Draft 2020-12 structure referencing common $defs.
            schema = {
                "description": "Recursive bounded value allowed inside explicitly allowlisted config fields.",
                "oneOf": [
                    {"type": "boolean"},
                    {"type": "number"},
                    {"type": "null"},
                    {"$ref": "#/$defs/SafeScalarString"},
                    {"$ref": "#/$defs/JsExpressionRef"},
                    {"$ref": "#/$defs/RedactedPlaceholder"},
                    {"type": "array", "maxItems": 64, "items": {"$ref": "#/$defs/AllowedConfigValue"}},
                    {
                        "type": "object",
                        "maxProperties": 64,
                        "propertyNames": {"$ref": "#/$defs/SafeConfigKey"},
                        "additionalProperties": {"$ref": "#/$defs/AllowedConfigValue"},
                    },
                ],
            }
        elif name == "SafeDiagnostic":
            schema["properties"]["code"] = {
                "oneOf": [
                    {"$ref": "#/$defs/ErrorCode"},
                    {"$ref": "#/$defs/WarningCode"},
                ]
            }
        elif name == "SafeRelativePosixPath":
            schema = {
                "type": "string",
                "minLength": 1,
                "maxLength": 256,
                "allOf": [
                    {"pattern": c_common.SAFE_REL_POSIX_PATH_PATTERN},
                    {"not": {"pattern": c_common.SAFE_REL_POSIX_FORBID_STRUCTURE}},
                    {"not": {"pattern": c_common.SAFE_REL_POSIX_FORBID_SEGMENTS}},
                    {"not": {"pattern": c_common.SAFE_REL_POSIX_FORBID_PLUGIN_MANAGER}},
                    {"not": {"pattern": c_common.SAFE_REL_POSIX_FORBID_EXTENSIONS}},
                ],
            }
        elif name == "SafeSummaryText":
            schema = {
                "type": "string",
                "minLength": 1,
                "maxLength": 240,
                "allOf": [
                    {"not": {"pattern": c_common.SECRET_VALUE_FORBID_PATTERN}},
                    {"not": {"pattern": c_common.URL_USERINFO_FORBID_PATTERN}},
                    {"not": {"pattern": c_common.HOST_HOME_PREFIX_FORBID_PATTERN}},
                    {"not": {"pattern": c_common.CRLF_FORBID_PATTERN}},
                ],
            }
        elif name == "SafeScalarString":
            schema = {
                "type": "string",
                "maxLength": 256,
                "allOf": [
                    {"not": {"pattern": c_common.RAW_JS_TAG_FORBID_PATTERN}},
                    {"not": {"pattern": c_common.SECRET_VALUE_FORBID_PATTERN}},
                    {"not": {"pattern": c_common.URL_USERINFO_FORBID_PATTERN}},
                    {"not": {"pattern": c_common.HOST_HOME_PREFIX_FORBID_PATTERN}},
                ],
            }
        elif name == "SafeConfigKey":
            schema = {
                "type": "string",
                "minLength": 1,
                "maxLength": 64,
                "pattern": c_common.SAFE_CONFIG_KEY_PATTERN,
                "anyOf": [
                    {"enum": list(c_common.SAFE_CONFIG_KEY_EXCEPTIONS)},
                    {"not": {"pattern": c_common.SAFE_CONFIG_KEY_FORBID_PATTERN}},
                ],
            }
        elif isinstance(py_type, type) and issubclass(py_type, ContractModel):
            _apply_non_null_optional_cleanup(schema, py_type._NON_NULL_OPTIONAL_FIELDS)
            _inject_conditional_all_of(name, schema)
            _apply_property_names(name, schema)
        # Drop Pydantic-generated `default` noise only where JSON Schema keeps it cleanly
        schema.pop("title", None)
        defs[name] = _rewrite_refs(schema, "common.schema.json", helper_defs)

    # Restore exact modular $refs for common fields that Pydantic inlines cleanly.
    _ensure_common_object_refs(defs)
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": f"{SCHEMA_BASE_URI}/common.schema.json",
        "title": "dsh-inspector-mcp v0.2.0 Common Types & Security Primitives",
        "description": "Auto-exported from Pydantic v2 contracts (dsh_inspector.contracts.common).",
        "$defs": defs,
    }


def _ensure_common_object_refs(defs: dict[str, dict[str, Any]]) -> None:
    if "WhitelistedConfigBlock" in defs:
        wb_props = defs["WhitelistedConfigBlock"]["properties"]
        wb_props["allowed_fields"].pop("patternProperties", None)
        wb_props["allowed_fields"]["additionalProperties"] = {"$ref": "#/$defs/AllowedConfigValue"}
        wb_props["allowed_fields"]["propertyNames"] = {"$ref": "#/$defs/SafeConfigKey"}
        wb_props["allowed_fields"]["maxProperties"] = 64
        if "omitted_keys_sample" in wb_props:
            wb_props["omitted_keys_sample"]["items"] = {"$ref": "#/$defs/SafeConfigKey"}
        wb_props["availability"] = {"$ref": "#/$defs/AvailabilityStatus"}
    if "EvidenceRef" in defs:
        ev_props = defs["EvidenceRef"]["properties"]
        ev_props["root_alias"] = {"$ref": "#/$defs/RootAlias"}
        ev_props["relative_path"] = {"$ref": "#/$defs/SafeRelativePosixPath"}
    if "ObservationMeta" in defs:
        om_props = defs["ObservationMeta"]["properties"]
        om_props["observation_kind"] = {"$ref": "#/$defs/ObservationKind"}
        om_props["confidence"] = {"$ref": "#/$defs/ConfidenceLevel"}
        om_props["evidence"]["items"] = {"$ref": "#/$defs/EvidenceRef"}
    if "SafeDiagnostic" in defs:
        sd_props = defs["SafeDiagnostic"]["properties"]
        sd_props["component"] = {"$ref": "#/$defs/ComponentId"}
        sd_props["summary"] = {"$ref": "#/$defs/SafeSummaryText"}
    if "JsExpressionRef" in defs:
        defs["JsExpressionRef"]["properties"]["sha256_prefix"] = {"$ref": "#/$defs/HexPrefix12"}


def _export_document(
    filename: str,
    title: str,
    description: str,
    public_defs: dict[str, Any],
    *,
    root_schema: dict[str, Any] | None = None,
) -> dict[str, Any]:
    helper_defs: dict[str, dict[str, Any]] = {}
    defs: dict[str, dict[str, Any]] = {}

    for name, py_type in public_defs.items():
        schema = _export_single_type(py_type, helper_defs)
        if isinstance(py_type, type) and issubclass(py_type, ContractModel):
            _apply_non_null_optional_cleanup(schema, py_type._NON_NULL_OPTIONAL_FIELDS)
            _inject_conditional_all_of(name, schema)
            _apply_unique_items(name, schema)
        _apply_property_names(name, schema)
        _restore_frozen_required_for_defaults(name, schema, helper_defs)
        schema.pop("title", None)
        defs[name] = schema

    # Include any nested helper models that are not owned by another modular file.
    for hname, hschema in helper_defs.items():
        if hname not in _OWNER_BY_DEF and hname not in defs:
            # Find matching ContractModel for non-null optional cleanup if present.
            for mod in (c_common, c_snap, c_env, c_diff, c_tools, c_cfg):
                candidate = getattr(mod, hname, None)
                if isinstance(candidate, type) and issubclass(candidate, ContractModel):
                    _apply_non_null_optional_cleanup(hschema, candidate._NON_NULL_OPTIONAL_FIELDS)
                    _inject_conditional_all_of(hname, hschema)
                    _apply_unique_items(hname, hschema)
                    _apply_property_names(hname, hschema)
                    _restore_frozen_required_for_defaults(hname, hschema, helper_defs)
                    break
            hschema.pop("title", None)
            defs[hname] = hschema

    rewritten_defs = {
        name: _rewrite_refs(schema, filename, helper_defs) for name, schema in defs.items()
    }
    if filename == "architecture-snapshot.schema.json":
        _fix_snapshot_exported_quirks(rewritten_defs)
    elif filename == "mcp-tools.schema.json":
        _fix_mcp_tools_exported_quirks(rewritten_defs)
    elif filename == "response-envelope.schema.json":
        _fix_envelope_exported_quirks(rewritten_defs)
    elif filename == "profile-and-config.schema.json":
        _fix_config_exported_quirks(rewritten_defs)

    doc: dict[str, Any] = {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": f"{SCHEMA_BASE_URI}/{filename}",
        "title": title,
        "description": description,
    }
    if root_schema is not None:
        doc.update(root_schema)
    doc["$defs"] = rewritten_defs
    return doc


def _fix_config_exported_quirks(defs: dict[str, dict[str, Any]]) -> None:
    if "CollectorProfileConfig" in defs:
        for ref_name, keys in (
            (
                "CollectionPolicyConfig",
                [
                    "enable_git_probe",
                    "enable_process_probe",
                    "enable_log_digest_scan",
                    "process_service_targets",
                    "pid_file_globs",
                    "max_file_bytes",
                    "max_files_scanned",
                    "max_scan_depth",
                    "max_total_bytes",
                    "max_duration_seconds",
                ],
            ),
            (
                "DiagnosticsPolicyConfig",
                [
                    "allow_readme_excerpts",
                    "allow_prompt_summaries",
                    "allow_structured_error_categories",
                    "forbid_dsh_home_content_reads",
                ],
            ),
            (
                "SnapshotStoreConfig",
                [
                    "output_dir",
                    "ttl_seconds",
                    "max_snapshots",
                    "max_age_days",
                    "file_mode_octal",
                ],
            ),
        ):
            if ref_name in defs:
                defs[ref_name]["required"] = keys
    if "ServerAuthConfig" in defs:
        defs["ServerAuthConfig"]["required"] = ["api_key_env", "min_key_length", "fail_closed"]
    if "SnapshotReaderConfig" in defs:
        defs["SnapshotReaderConfig"]["required"] = [
            "snapshot_dir",
            "max_response_chars",
            "reject_corrupted",
        ]


def _fix_snapshot_exported_quirks(defs: dict[str, dict[str, Any]]) -> None:
    if "NpmDependenciesInfo" in defs and isinstance(defs["NpmDependenciesInfo"].get("properties"), dict):
        for dep_key in ("dependencies", "peer_dependencies", "optional_dependencies"):
            if dep_key in defs["NpmDependenciesInfo"]["properties"]:
                defs["NpmDependenciesInfo"]["properties"][dep_key] = {"$ref": "#/$defs/DependencyRangeMap"}
    if "DependencyRangeMap" in defs:
        defs["DependencyRangeMap"] = {
            "type": "object",
            "maxProperties": 128,
            "propertyNames": {"$ref": "common.schema.json#/$defs/NpmPackageName"},
            "additionalProperties": {"$ref": "common.schema.json#/$defs/SemVerRange"},
        }
    def _clean_dep_maps(node: Any) -> None:
        if isinstance(node, list):
            for x in node:
                _clean_dep_maps(x)
        elif isinstance(node, dict):
            if "npm_dependencies" in node and isinstance(node["npm_dependencies"], dict):
                np = node["npm_dependencies"].get("properties")
                if isinstance(np, dict):
                    for dep_key in ("dependencies", "peer_dependencies", "optional_dependencies"):
                        if dep_key in np:
                            np[dep_key] = {"$ref": "#/$defs/DependencyRangeMap"}
            for v in node.values():
                _clean_dep_maps(v)
    _clean_dep_maps(defs)
    if "LoaderRowRecord" in defs:
        defs["LoaderRowRecord"]["properties"]["disabled_directive"] = {
            "oneOf": [
                {"type": "boolean"},
                {"type": "null"},
                {"$ref": "common.schema.json#/$defs/JsExpressionRef"},
            ]
        }
        cw = defs["LoaderRowRecord"]["properties"].get("cordis_wiring")
        if isinstance(cw, dict) and isinstance(cw.get("properties"), dict):
            iso = cw["properties"].get("isolate_services")
            if isinstance(iso, dict):
                iso.pop("patternProperties", None)
                iso["propertyNames"] = {"$ref": "common.schema.json#/$defs/SafeIdentifier"}
                iso["maxProperties"] = 32
                iso["additionalProperties"] = {
                    "oneOf": [
                        {"type": "boolean"},
                        {"$ref": "common.schema.json#/$defs/SafeIdentifier"},
                    ]
                }
    if "ComponentStatusRecord" in defs:
        # Remove Pydantic default=None from required/non-required clash cleanly.
        csr = defs["ComponentStatusRecord"]
        csr["required"] = [k for k in csr.get("required", []) if k != "uncollected_reason"]
    if "PatchOperationRecord" in defs:
        por = defs["PatchOperationRecord"]
        por["required"] = [
            k for k in por.get("required", []) if k not in {"asserted_module", "dropped_config_keys_hint"}
        ]
    if "PromptSectionRecord" in defs:
        psr = defs["PromptSectionRecord"]
        psr["required"] = [k for k in psr.get("required", []) if k != "summary_excerpt"]
    if "SchedulesHealthInfo" in defs:
        sh = defs["SchedulesHealthInfo"]
        sh["required"] = [k for k in sh.get("required", []) if k != "scheduler_config_summary"]
    if "ScheduleJobRecord" in defs:
        sj = defs["ScheduleJobRecord"]
        sj["required"] = [
            k
            for k in sj.get("required", [])
            if k not in {"trigger_expr", "jitter_seconds", "respect_quiet_hours", "time_zone", "target_mode"}
        ]
    if "ClientExtensionInfo" in defs:
        ce = defs["ClientExtensionInfo"]
        ce["required"] = [k for k in ce.get("required", []) if k not in {"immediately", "external"}]


def _fix_envelope_exported_quirks(defs: dict[str, dict[str, Any]]) -> None:
    if "ResponseEnvelopeBase" in defs:
        defs["ResponseEnvelopeBase"]["properties"]["data"] = {}


def _fix_mcp_tools_exported_quirks(defs: dict[str, dict[str, Any]]) -> None:
    # Build Response schemas as allOf extending ResponseEnvelopeBase matching frozen layout.
    tool_data_refs = {
        "GetDshTopologyResponse": ("get_dsh_topology", "#/$defs/GetDshTopologyData"),
        "GetSanitizedConfigResponse": ("get_sanitized_config", "#/$defs/GetSanitizedConfigData"),
        "GetPromptPipelineResponse": ("get_prompt_pipeline", "#/$defs/GetPromptPipelineData"),
        "GetRuntimeHealthResponse": ("get_runtime_health", "#/$defs/GetRuntimeHealthData"),
        "GetPluginSummaryResponse": ("get_plugin_summary", "#/$defs/GetPluginSummaryData"),
        "ListSnapshotsResponse": ("list_snapshots", "#/$defs/ListSnapshotsData"),
        "CompareSnapshotsResponse": ("compare_snapshots", "snapshot-diff.schema.json#/$defs/SnapshotDiff"),
    }
    for resp_name, (tool_name, data_ref) in tool_data_refs.items():
        defs[resp_name] = {
            "allOf": [
                {"$ref": "response-envelope.schema.json#/$defs/ResponseEnvelopeBase"},
                {
                    "properties": {"tool": {"const": tool_name}},
                    "if": {"properties": {"ok": {"const": True}}, "required": ["ok"]},
                    "then": {"properties": {"data": {"$ref": data_ref}}},
                },
            ]
        }
    if "SanitizedConfigRowItem" in defs:
        defs["SanitizedConfigRowItem"]["properties"]["disabled_directive"] = {
            "oneOf": [
                {"type": "boolean"},
                {"type": "null"},
                {"$ref": "common.schema.json#/$defs/JsExpressionRef"},
            ]
        }
    if "GetSanitizedConfigData" in defs:
        rows_prop = defs["GetSanitizedConfigData"]["properties"].get("rows")
        if isinstance(rows_prop, dict) and isinstance(rows_prop.get("items"), dict):
            row_props = rows_prop["items"].get("properties", {})
            if "disabled_directive" in row_props:
                row_props["disabled_directive"] = {
                    "oneOf": [
                        {"type": "boolean"},
                        {"type": "null"},
                        {"$ref": "common.schema.json#/$defs/JsExpressionRef"},
                    ]
                }
            wc = row_props.get("whitelisted_config")
            if isinstance(wc, dict) and isinstance(wc.get("properties"), dict):
                af = wc["properties"].get("allowed_fields")
                if isinstance(af, dict):
                    af.pop("patternProperties", None)
                    af["propertyNames"] = {"$ref": "common.schema.json#/$defs/SafeConfigKey"}
                    af["maxProperties"] = 64
                    af["additionalProperties"] = {"$ref": "common.schema.json#/$defs/AllowedConfigValue"}


def export_all_schemas() -> dict[str, dict[str, Any]]:
    """Dynamically export all 6 Draft 2020-12 JSON Schemas from Pydantic v2 contracts."""
    return {
        "common.schema.json": _build_common_schema(),
        "architecture-snapshot.schema.json": _export_document(
            "architecture-snapshot.schema.json",
            "dsh-inspector-mcp v0.2.0 Architecture Snapshot Schema",
            "Auto-exported from Pydantic v2 contracts (dsh_inspector.contracts.snapshot).",
            SNAPSHOT_DEFS,
            root_schema={"$ref": "#/$defs/ArchitectureSnapshot"},
        ),
        "response-envelope.schema.json": _export_document(
            "response-envelope.schema.json",
            "dsh-inspector-mcp v0.2.0 Unified MCP Tool Response Envelope",
            "Auto-exported from Pydantic v2 contracts (dsh_inspector.contracts.envelope).",
            ENVELOPE_DEFS,
            root_schema={"$ref": "#/$defs/ResponseEnvelopeBase"},
        ),
        "snapshot-diff.schema.json": _export_document(
            "snapshot-diff.schema.json",
            "dsh-inspector-mcp v0.2.0 Structured Snapshot Diff Schema",
            "Auto-exported from Pydantic v2 contracts (dsh_inspector.contracts.diff).",
            DIFF_DEFS,
            root_schema={"$ref": "#/$defs/SnapshotDiff"},
        ),
        "mcp-tools.schema.json": _export_document(
            "mcp-tools.schema.json",
            "dsh-inspector-mcp v0.2.0 MCP Tool Input/Output Contracts",
            "Auto-exported from Pydantic v2 contracts (dsh_inspector.contracts.mcp_tools).",
            MCP_TOOL_DEFS,
        ),
        "profile-and-config.schema.json": _export_document(
            "profile-and-config.schema.json",
            "dsh-inspector-mcp v0.2.0 Collector Profile & MCP Server Configuration",
            "Auto-exported from Pydantic v2 contracts (dsh_inspector.contracts.config_models).",
            CONFIG_DEFS,
            root_schema={
                "oneOf": [
                    {"$ref": "#/$defs/CollectorProfileConfig"},
                    {"$ref": "#/$defs/McpServerConfig"},
                ]
            },
        ),
    }


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[3]


def default_frozen_proposal_dir() -> Path:
    return _repo_root() / "docs" / "proposals" / "v0.2.0"


# --- Semantic Normalization & Consistency Verification ---


@dataclass
class SchemaConsistencyReport:
    schemas_checked: int = 0
    defs_checked: int = 0
    positive_examples_checked: int = 0
    negative_examples_checked: int = 0
    differences: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return len(self.differences) == 0


def _forbid_remote_retrieve(uri: str) -> Any:
    raise RuntimeError(f"Offline schema verification refused remote retrieval: {uri}")


def _build_offline_registry(docs: dict[str, dict[str, Any]]) -> Any:
    from jsonschema import Draft202012Validator
    from referencing import Registry, Resource

    registry: Registry[Any] = Registry(retrieve=_forbid_remote_retrieve)
    for fname, schema in docs.items():
        Draft202012Validator.check_schema(schema)
        registry = registry.with_resource(schema["$id"], Resource.from_contents(schema))
    return registry


def _resolve_ref(
    node: Any,
    current_doc_id: str,
    docs_by_id: dict[str, dict[str, Any]],
    *,
    _seen: frozenset[tuple[str, str]] = frozenset(),
) -> tuple[Any, str]:
    """Follow local and cross-document JSON Pointer $refs cleanly."""
    while isinstance(node, dict) and "$ref" in node and len(node) == 1:
        ref: str = node["$ref"]
        if "#" in ref:
            doc_part, pointer = ref.split("#", 1)
        else:
            doc_part, pointer = ref, ""
        if doc_part == "":
            target_id = current_doc_id
        elif doc_part.startswith("https://") or doc_part.startswith("http://"):
            target_id = doc_part
        else:
            target_id = f"{SCHEMA_BASE_URI}/{doc_part}"
        guard = (target_id, pointer)
        if guard in _seen:
            return {"$recursive_ref": f"{target_id}#{pointer}"}, current_doc_id
        _seen = _seen | {guard}
        target: Any = docs_by_id[target_id]
        if pointer:
            for part in pointer.lstrip("/").split("/"):
                unescaped = part.replace("~1", "/").replace("~0", "~")
                target = target[unescaped]
        node = target
        current_doc_id = target_id
    return node, current_doc_id


def _canonicalize_schema_node(
    node: Any,
    doc_id: str,
    docs_by_id: dict[str, dict[str, Any]],
    *,
    _seen: frozenset[tuple[str, str]] = frozenset(),
) -> Any:
    """Normalize benign Draft 2020-12 representation differences for semantic diffing."""
    if isinstance(node, list):
        return [_canonicalize_schema_node(x, doc_id, docs_by_id, _seen=_seen) for x in node]
    if not isinstance(node, dict):
        return node

    # Resolve pure $ref chains (stop on recursive self-reference to avoid infinite recursion).
    if "$ref" in node and len(node) == 1:
        ref: str = node["$ref"]
        doc_part, pointer = ref.split("#", 1) if "#" in ref else (ref, "")
        target_id = doc_id if doc_part == "" else (doc_part if "://" in doc_part else f"{SCHEMA_BASE_URI}/{doc_part}")
        guard = (target_id, pointer)
        if guard in _seen:
            return {"$self_ref": pointer}
        resolved, resolved_doc = _resolve_ref(node, doc_id, docs_by_id, _seen=_seen)
        return _canonicalize_schema_node(resolved, resolved_doc, docs_by_id, _seen=_seen | {guard})

    out: dict[str, Any] = {}
    for key, val in node.items():
        if key in {"title", "description", "$comment"} and not isinstance(val, dict):
            continue
        if key == "default":
            # Default metadata is checked separately when semantically relevant; ignore absent vs null.
            out[key] = val
            continue
        if key == "const":
            out["enum"] = [val]
            continue
        if key == "type" and isinstance(val, list):
            # Normalize `type: ["string", "null"]` to union of single-type branches.
            branches = sorted(({"type": t} for t in val), key=lambda d: json.dumps(d, sort_keys=True))
            out["__union__"] = branches
            continue
        if key in {"anyOf", "oneOf"} and isinstance(val, list):
            # Normalize anyOf/oneOf unions (Wait: keep SafeConfigKey anyOf semantics identical).
            branches = [_canonicalize_schema_node(b, doc_id, docs_by_id, _seen=_seen) for b in val]
            branches_sorted = sorted(branches, key=lambda d: json.dumps(d, sort_keys=True))
            out["__union__"] = branches_sorted
            continue
        if key == "enum" and isinstance(val, list):
            out["enum"] = sorted(val, key=lambda x: json.dumps(x, sort_keys=True))
            continue
        if key == "required" and isinstance(val, list):
            out["required"] = sorted(val)
            continue
        if key == "allOf" and isinstance(val, list):
            items = [_canonicalize_schema_node(b, doc_id, docs_by_id, _seen=_seen) for b in val]
            out["allOf"] = sorted(items, key=lambda d: json.dumps(d, sort_keys=True))
            continue
        if key == "properties" and isinstance(val, dict):
            out["properties"] = {
                pk: _canonicalize_schema_node(pv, doc_id, docs_by_id, _seen=_seen)
                for pk, pv in sorted(val.items())
            }
            continue
        if key == "$ref" and isinstance(val, str):
            resolved, resolved_doc = _resolve_ref({"$ref": val}, doc_id, docs_by_id, _seen=_seen)
            return _canonicalize_schema_node(resolved, resolved_doc, docs_by_id, _seen=_seen)
        out[key] = _canonicalize_schema_node(val, doc_id, docs_by_id, _seen=_seen)

    # Collapse `type` + `enum` redundancy: Draft 2020-12 enum values already encode type.
    if "enum" in out and "type" in out and out["type"] in {"string", "integer", "number", "boolean"}:
        out.pop("type")

    # Collapse single-type `{"__union__": [{"type": "string", ...}, {"type": "null"}]}` uniformly
    # even when frozen wrote `{"type": ["string", "null"], "maxLength": 160}`!
    if "__union__" in out and isinstance(out["__union__"], list):
        outer_constraints = {k: v for k, v in out.items() if k not in {"__union__", "default"}}
        if outer_constraints:
            non_null_branches = [b for b in out["__union__"] if b != {"type": "null"}]
            if len(non_null_branches) == 1 and len(non_null_branches) + 1 == len(out["__union__"]):
                merged_branch = dict(non_null_branches[0])
                merged_branch.update(outer_constraints)
                new_union = sorted(
                    [merged_branch, {"type": "null"}],
                    key=lambda d: json.dumps(d, sort_keys=True),
                )
                rebuilt: dict[str, Any] = {"__union__": new_union}
                if "default" in out:
                    rebuilt["default"] = out["default"]
                return rebuilt

    # Collapse `additionalProperties: false` vs default absent? NEVER! Keep explicit check.
    return out


def _diff_canonical(
    frozen_node: Any,
    exported_node: Any,
    path: str,
    differences: list[str],
) -> None:
    if isinstance(frozen_node, dict) and isinstance(exported_node, dict):
        # Allow benign omission of `default` on non-critical fields only if absent in frozen,
        # never ignore differing defaults when frozen specifies one.
        keys_f = set(frozen_node.keys())
        keys_e = set(exported_node.keys())
        # Ignore extra `default` generated by Pydantic ONLY when frozen omits `default` on nullable optionals.
        if "default" in keys_e and "default" not in keys_f and exported_node["default"] is None:
            keys_e.discard("default")
        # Normalize `{"default": 0}` vs optional default on fields where JSON Schema has default.
        # Strict check on all structural keys:
        if keys_f != keys_e:
            missing = sorted(keys_f - keys_e)
            extra = sorted(keys_e - keys_f)
            differences.append(f"{path}: key mismatch missing={missing} extra={extra}")
            return
        for key in sorted(keys_f):
            _diff_canonical(frozen_node[key], exported_node[key], f"{path}.{key}", differences)
        return

    if isinstance(frozen_node, list) and isinstance(exported_node, list):
        if len(frozen_node) != len(exported_node):
            differences.append(
                f"{path}: list length mismatch frozen={len(frozen_node)} exported={len(exported_node)}"
            )
            return
        for idx, (f_item, e_item) in enumerate(zip(frozen_node, exported_node)):
            _diff_canonical(f_item, e_item, f"{path}[{idx}]", differences)
        return

    if frozen_node != exported_node:
        differences.append(f"{path}: value mismatch frozen={frozen_node!r} exported={exported_node!r}")


def _verify_example_corpus_parity(
    proposal_dir: Path,
    frozen_registry: Any,
    exported_registry: Any,
    report: SchemaConsistencyReport,
) -> None:
    from jsonschema import Draft202012Validator

    examples_dir = proposal_dir / "examples"
    negative_dir = examples_dir / "negative"

    positive_map: tuple[tuple[str, str, Any], ...] = (
        ("01-normal-snapshot.json", f"{SCHEMA_BASE_URI}/architecture-snapshot.schema.json", c_snap.ArchitectureSnapshot),
        ("02-partial-failure-snapshot.json", f"{SCHEMA_BASE_URI}/architecture-snapshot.schema.json", c_snap.ArchitectureSnapshot),
        ("03a-stale-store-index.json", f"{SCHEMA_BASE_URI}/architecture-snapshot.schema.json#/$defs/SnapshotStoreIndex", c_snap.SnapshotStoreIndex),
        ("03b-stale-topology-response.json", f"{SCHEMA_BASE_URI}/mcp-tools.schema.json#/$defs/GetDshTopologyResponse", c_tools.GetDshTopologyResponse),
        ("04a-unknown-and-incompatible-snapshot.json", f"{SCHEMA_BASE_URI}/architecture-snapshot.schema.json", c_snap.ArchitectureSnapshot),
        ("04b-unknown-plugin-summary-response.json", f"{SCHEMA_BASE_URI}/mcp-tools.schema.json#/$defs/GetPluginSummaryResponse", c_tools.GetPluginSummaryResponse),
        ("05-overrides-and-static-vs-runtime-response.json", f"{SCHEMA_BASE_URI}/mcp-tools.schema.json#/$defs/GetSanitizedConfigResponse", c_tools.GetSanitizedConfigResponse),
        ("06-snapshot-diff-response.json", f"{SCHEMA_BASE_URI}/mcp-tools.schema.json#/$defs/CompareSnapshotsResponse", c_tools.CompareSnapshotsResponse),
        ("07-paginated-and-truncated-response.json", f"{SCHEMA_BASE_URI}/mcp-tools.schema.json#/$defs/GetSanitizedConfigResponse", c_tools.GetSanitizedConfigResponse),
        ("08a-valid-collector-config.json", f"{SCHEMA_BASE_URI}/profile-and-config.schema.json#/$defs/CollectorProfileConfig", c_cfg.CollectorProfileConfig),
        ("08b-valid-server-config.json", f"{SCHEMA_BASE_URI}/profile-and-config.schema.json#/$defs/McpServerConfig", c_cfg.McpServerConfig),
    )

    negative_map: tuple[tuple[str, str, Any], ...] = (
        ("neg-01-unwhitelisted-dynamic-key-and-secret.json", f"{SCHEMA_BASE_URI}/common.schema.json#/$defs/WhitelistedConfigBlock", c_common.WhitelistedConfigBlock),
        ("neg-02-raw-js-expression-and-argv-leak.json", f"{SCHEMA_BASE_URI}/architecture-snapshot.schema.json#/$defs/ProcessRecord", c_snap.ProcessRecord),
        ("neg-02b-raw-js-expression-ref.json", f"{SCHEMA_BASE_URI}/common.schema.json#/$defs/JsExpressionRef", c_common.JsExpressionRef),
        ("neg-03-host-absolute-path-and-raw-exception.json", f"{SCHEMA_BASE_URI}/response-envelope.schema.json#/$defs/ResponseEnvelopeBase", c_env.ResponseEnvelopeBase),
        ("neg-04-failed-collection-disguised-as-empty.json", f"{SCHEMA_BASE_URI}/architecture-snapshot.schema.json#/$defs/ComponentStatusRecord", c_snap.ComponentStatusRecord),
        ("neg-04b-runtime-verified-without-evidence.json", f"{SCHEMA_BASE_URI}/architecture-snapshot.schema.json#/$defs/PluginInstanceStateRecord", c_snap.PluginInstanceStateRecord),
        ("neg-05-unsafe-server-config.json", f"{SCHEMA_BASE_URI}/profile-and-config.schema.json#/$defs/McpServerConfig", c_cfg.McpServerConfig),
        ("neg-06-dsh-home-private-and-backup-paths.json", f"{SCHEMA_BASE_URI}/architecture-snapshot.schema.json#/$defs/ComponentStatusRecord", c_snap.ComponentStatusRecord),
        ("neg-07-dsh-home-prompt-body-leak.json", f"{SCHEMA_BASE_URI}/architecture-snapshot.schema.json#/$defs/PromptPipelineSection", c_snap.PromptPipelineSection),
    )

    for fname, uri, model_cls in positive_map:
        payload = json.loads((examples_dir / fname).read_text(encoding="utf-8"))
        wrapper = {"$schema": "https://json-schema.org/draft/2020-12/schema", "$ref": uri}
        f_errors = list(Draft202012Validator(wrapper, registry=frozen_registry).iter_errors(payload))
        e_errors = list(Draft202012Validator(wrapper, registry=exported_registry).iter_errors(payload))
        if f_errors:
            report.differences.append(f"[POS-FROZEN] {fname}: {f_errors[0].message}")
        if e_errors:
            report.differences.append(f"[POS-EXPORTED] {fname}: {e_errors[0].message}")
        try:
            instance = model_cls.model_validate(payload)
            dumped = instance.model_dump(by_alias=True)
            rt_errors = list(Draft202012Validator(wrapper, registry=frozen_registry).iter_errors(dumped))
            if rt_errors:
                report.differences.append(f"[POS-ROUNDTRIP] {fname}: {rt_errors[0].message}")
        except Exception as exc:
            report.differences.append(f"[POS-PYDANTIC] {fname}: {exc}")
        report.positive_examples_checked += 1

    for fname, uri, model_cls in negative_map:
        payload = json.loads((negative_dir / fname).read_text(encoding="utf-8"))
        wrapper = {"$schema": "https://json-schema.org/draft/2020-12/schema", "$ref": uri}
        f_errors = list(Draft202012Validator(wrapper, registry=frozen_registry).iter_errors(payload))
        e_errors = list(Draft202012Validator(wrapper, registry=exported_registry).iter_errors(payload))
        if not f_errors:
            report.differences.append(f"[NEG-FROZEN] {fname} unexpectedly passed")
        if not e_errors:
            report.differences.append(f"[NEG-EXPORTED] {fname} unexpectedly passed")
        pyd_failed = False
        try:
            model_cls.model_validate(payload)
        except Exception:
            pyd_failed = True
        if not pyd_failed:
            report.differences.append(f"[NEG-PYDANTIC] {fname} unexpectedly passed")
        report.negative_examples_checked += 1


def verify_frozen_schema_consistency(
    proposal_dir: Path | None = None,
) -> SchemaConsistencyReport:
    """Verify full semantic parity between Pydantic exports and frozen Draft 2020-12 schemas."""
    base_dir = proposal_dir or default_frozen_proposal_dir()
    frozen_schemas_dir = base_dir / "schemas"
    report = SchemaConsistencyReport()

    frozen_docs: dict[str, dict[str, Any]] = {}
    for fname in SCHEMA_FILENAMES:
        frozen_docs[fname] = json.loads((frozen_schemas_dir / fname).read_text(encoding="utf-8"))

    exported_docs = export_all_schemas()

    frozen_registry = _build_offline_registry(frozen_docs)
    exported_registry = _build_offline_registry(exported_docs)

    frozen_by_id = {d["$id"]: d for d in frozen_docs.values()}
    exported_by_id = {d["$id"]: d for d in exported_docs.values()}

    for fname in SCHEMA_FILENAMES:
        report.schemas_checked += 1
        f_doc = frozen_docs[fname]
        e_doc = exported_docs[fname]
        if f_doc.get("$schema") != e_doc.get("$schema"):
            report.differences.append(f"{fname}: $schema mismatch")
        if f_doc.get("$id") != e_doc.get("$id"):
            report.differences.append(f"{fname}: $id mismatch")
        if f_doc.get("$ref") != e_doc.get("$ref"):
            report.differences.append(f"{fname}: root $ref mismatch")
        if f_doc.get("oneOf") != e_doc.get("oneOf"):
            report.differences.append(f"{fname}: root oneOf mismatch")

        f_defs = f_doc.get("$defs", {})
        e_defs = e_doc.get("$defs", {})
        missing_defs = sorted(set(f_defs.keys()) - set(e_defs.keys()))
        if missing_defs:
            report.differences.append(f"{fname}: missing exported $defs: {missing_defs}")
            continue

        for dname in sorted(f_defs.keys()):
            report.defs_checked += 1
            f_canon = _canonicalize_schema_node(f_defs[dname], f_doc["$id"], frozen_by_id)
            e_canon = _canonicalize_schema_node(e_defs[dname], e_doc["$id"], exported_by_id)
            _diff_canonical(f_canon, e_canon, f"{fname}#/$defs/{dname}", report.differences)

    _verify_example_corpus_parity(base_dir, frozen_registry, exported_registry, report)
    return report


def write_exported_schemas(output_dir: Path) -> list[Path]:
    """Write all 6 dynamically exported Draft 2020-12 schema files to output_dir."""
    output_dir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    for fname, doc in export_all_schemas().items():
        target = output_dir / fname
        target.write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        written.append(target)
    return written


def main(argv: Iterable[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Export v0.2.0 Draft 2020-12 JSON Schemas and verify consistency with frozen baseline."
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify exported schemas and 3-way example parity against docs/proposals/v0.2.0/.",
    )
    parser.add_argument(
        "--export-dir",
        type=Path,
        default=None,
        help="Write the 6 exported *.schema.json files into the given directory.",
    )
    args = parser.parse_args(list(argv) if argv is not None else None)

    if args.export_dir is None and not args.check:
        parser.error("Specify --check and/or --export-dir <path>.")

    if args.export_dir is not None:
        frozen_dir = default_frozen_proposal_dir().resolve() / "schemas"
        if args.export_dir.resolve() == frozen_dir:
            print(
                "Refusing to overwrite frozen baseline directory docs/proposals/v0.2.0/schemas/.",
                file=sys.stderr,
            )
            return 1
        written = write_exported_schemas(args.export_dir)
        print(f"[OK] Exported {len(written)} Draft 2020-12 schema files to {args.export_dir}")

    if args.check:
        report = verify_frozen_schema_consistency()
        if not report.ok:
            print(
                f"[FAIL] Schema consistency check found {len(report.differences)} difference(s):",
                file=sys.stderr,
            )
            for item in report.differences:
                print(f"  - {item}", file=sys.stderr)
            return 1
        print(
            "[OK] Schema consistency check passed: "
            f"{report.schemas_checked} schemas, {report.defs_checked} public $defs, "
            f"{report.positive_examples_checked} positive examples, "
            f"{report.negative_examples_checked} negative examples (3-way parity)."
        )

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
