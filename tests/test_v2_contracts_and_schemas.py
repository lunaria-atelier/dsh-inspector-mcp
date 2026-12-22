"""Contract parity, dynamic schema export, and strict validation tests for v0.2.0 Phase 1."""

from __future__ import annotations

import json
import math
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator
from pydantic import TypeAdapter, ValidationError
from referencing import Registry, Resource

from dsh_inspector.contracts import (
    SCHEMA_BASE_URI,
    ArchitectureSnapshot,
    CollectorProfileConfig,
    CompareSnapshotsInput,
    ComponentStatusRecord,
    EvidenceRef,
    GetDshTopologyResponse,
    GetPluginSummaryResponse,
    GetSanitizedConfigResponse,
    JsExpressionRef,
    McpServerConfig,
    PluginInstanceStateRecord,
    ProcessRecord,
    PromptPipelineSection,
    ResponseEnvelopeBase,
    SafeConfigKey,
    SafeRelativePosixPath,
    SnapshotId,
    UtcTimestamp,
    WhitelistedConfigBlock,
)
from dsh_inspector.contracts.schema_export import (
    SCHEMA_FILENAMES,
    default_frozen_proposal_dir,
    export_all_schemas,
    main as export_main,
    verify_frozen_schema_consistency,
)
from dsh_inspector.contracts.snapshot import PromptSectionRecord, SnapshotStoreIndex

PROPOSAL_DIR = default_frozen_proposal_dir()
EXAMPLES_DIR = PROPOSAL_DIR / "examples"
NEGATIVE_DIR = EXAMPLES_DIR / "negative"

POSITIVE_CASES: list[tuple[str, str, Any]] = [
    ("01-normal-snapshot.json", f"{SCHEMA_BASE_URI}/architecture-snapshot.schema.json", ArchitectureSnapshot),
    ("02-partial-failure-snapshot.json", f"{SCHEMA_BASE_URI}/architecture-snapshot.schema.json", ArchitectureSnapshot),
    ("03a-stale-store-index.json", f"{SCHEMA_BASE_URI}/architecture-snapshot.schema.json#/$defs/SnapshotStoreIndex", SnapshotStoreIndex),
    ("03b-stale-topology-response.json", f"{SCHEMA_BASE_URI}/mcp-tools.schema.json#/$defs/GetDshTopologyResponse", GetDshTopologyResponse),
    ("04a-unknown-and-incompatible-snapshot.json", f"{SCHEMA_BASE_URI}/architecture-snapshot.schema.json", ArchitectureSnapshot),
    ("04b-unknown-plugin-summary-response.json", f"{SCHEMA_BASE_URI}/mcp-tools.schema.json#/$defs/GetPluginSummaryResponse", GetPluginSummaryResponse),
    ("05-overrides-and-static-vs-runtime-response.json", f"{SCHEMA_BASE_URI}/mcp-tools.schema.json#/$defs/GetSanitizedConfigResponse", GetSanitizedConfigResponse),
    ("06-snapshot-diff-response.json", f"{SCHEMA_BASE_URI}/mcp-tools.schema.json#/$defs/CompareSnapshotsResponse", ResponseEnvelopeBase),
    ("07-paginated-and-truncated-response.json", f"{SCHEMA_BASE_URI}/mcp-tools.schema.json#/$defs/GetSanitizedConfigResponse", GetSanitizedConfigResponse),
    ("08a-valid-collector-config.json", f"{SCHEMA_BASE_URI}/profile-and-config.schema.json#/$defs/CollectorProfileConfig", CollectorProfileConfig),
    ("08b-valid-server-config.json", f"{SCHEMA_BASE_URI}/profile-and-config.schema.json#/$defs/McpServerConfig", McpServerConfig),
]

NEGATIVE_CASES: list[tuple[str, str, Any]] = [
    ("neg-01-unwhitelisted-dynamic-key-and-secret.json", f"{SCHEMA_BASE_URI}/common.schema.json#/$defs/WhitelistedConfigBlock", WhitelistedConfigBlock),
    ("neg-02-raw-js-expression-and-argv-leak.json", f"{SCHEMA_BASE_URI}/architecture-snapshot.schema.json#/$defs/ProcessRecord", ProcessRecord),
    ("neg-02b-raw-js-expression-ref.json", f"{SCHEMA_BASE_URI}/common.schema.json#/$defs/JsExpressionRef", JsExpressionRef),
    ("neg-03-host-absolute-path-and-raw-exception.json", f"{SCHEMA_BASE_URI}/response-envelope.schema.json#/$defs/ResponseEnvelopeBase", ResponseEnvelopeBase),
    ("neg-04-failed-collection-disguised-as-empty.json", f"{SCHEMA_BASE_URI}/architecture-snapshot.schema.json#/$defs/ComponentStatusRecord", ComponentStatusRecord),
    ("neg-04b-runtime-verified-without-evidence.json", f"{SCHEMA_BASE_URI}/architecture-snapshot.schema.json#/$defs/PluginInstanceStateRecord", PluginInstanceStateRecord),
    ("neg-05-unsafe-server-config.json", f"{SCHEMA_BASE_URI}/profile-and-config.schema.json#/$defs/McpServerConfig", McpServerConfig),
    ("neg-06-dsh-home-private-and-backup-paths.json", f"{SCHEMA_BASE_URI}/architecture-snapshot.schema.json#/$defs/ComponentStatusRecord", ComponentStatusRecord),
    ("neg-07-dsh-home-prompt-body-leak.json", f"{SCHEMA_BASE_URI}/architecture-snapshot.schema.json#/$defs/PromptPipelineSection", PromptPipelineSection),
]


def _make_registry(docs: dict[str, dict[str, Any]]) -> Registry[Any]:
    def _deny(uri: str) -> Resource[Any]:
        raise RuntimeError(f"Remote retrieval forbidden: {uri}")

    reg: Registry[Any] = Registry(retrieve=_deny)
    for doc in docs.values():
        Draft202012Validator.check_schema(doc)
        reg = reg.with_resource(doc["$id"], Resource.from_contents(doc))
    return reg


def test_schema_export_matches_frozen_baseline_fully() -> None:
    report = verify_frozen_schema_consistency(PROPOSAL_DIR)
    assert report.ok, f"Schema drift detected:\n" + "\n".join(report.differences)
    assert report.schemas_checked == 6
    assert report.defs_checked == 88
    assert report.positive_examples_checked == 11
    assert report.negative_examples_checked == 9


def test_schema_export_cli_check_and_export_dir(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    rc = export_main(["--check"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "Schema consistency check passed" in out

    out_dir = tmp_path / "exported_schemas"
    rc_exp = export_main(["--export-dir", str(out_dir)])
    assert rc_exp == 0
    for fname in SCHEMA_FILENAMES:
        exported_path = out_dir / fname
        assert exported_path.is_file()
        parsed = json.loads(exported_path.read_text(encoding="utf-8"))
        Draft202012Validator.check_schema(parsed)

    # Refuses to overwrite frozen baseline directory.
    rc_deny = export_main(["--export-dir", str(PROPOSAL_DIR / "schemas")])
    assert rc_deny == 1


@pytest.mark.parametrize("fname,schema_uri,model_cls", POSITIVE_CASES)
def test_positive_examples_three_way_and_roundtrip(
    fname: str,
    schema_uri: str,
    model_cls: Any,
) -> None:
    payload = json.loads((EXAMPLES_DIR / fname).read_text(encoding="utf-8"))
    frozen_docs = {
        fn: json.loads((PROPOSAL_DIR / "schemas" / fn).read_text(encoding="utf-8"))
        for fn in SCHEMA_FILENAMES
    }
    exported_docs = export_all_schemas()
    wrapper = {"$schema": "https://json-schema.org/draft/2020-12/schema", "$ref": schema_uri}

    assert not list(Draft202012Validator(wrapper, registry=_make_registry(frozen_docs)).iter_errors(payload))
    assert not list(Draft202012Validator(wrapper, registry=_make_registry(exported_docs)).iter_errors(payload))

    instance = model_cls.model_validate(payload)
    dumped = instance.model_dump(by_alias=True)
    rt_errors = list(Draft202012Validator(wrapper, registry=_make_registry(frozen_docs)).iter_errors(dumped))
    assert not rt_errors, f"Roundtrip failed for {fname}: {rt_errors}"

    # Verify integer preservation on JSON number fields inside positive examples.
    if fname == "01-normal-snapshot.json":
        assert type(dumped["presets"][0]["order"]) is int
    if fname == "07-paginated-and-truncated-response.json":
        assert type(dumped["data"]["rows"][0]["whitelisted_config"]["allowed_fields"]["max_tokens"]) is int


@pytest.mark.parametrize("fname,schema_uri,model_cls", NEGATIVE_CASES)
def test_negative_examples_rejected_by_pydantic_and_exported_schema(
    fname: str,
    schema_uri: str,
    model_cls: Any,
) -> None:
    payload = json.loads((NEGATIVE_DIR / fname).read_text(encoding="utf-8"))
    exported_docs = export_all_schemas()
    wrapper = {"$schema": "https://json-schema.org/draft/2020-12/schema", "$ref": schema_uri}
    assert list(Draft202012Validator(wrapper, registry=_make_registry(exported_docs)).iter_errors(payload))
    with pytest.raises(ValidationError):
        model_cls.model_validate(payload)


def test_ecma262_trailing_newline_and_calendar_validation() -> None:
    snap_adapter = TypeAdapter(SnapshotId)
    ts_adapter = TypeAdapter(UtcTimestamp)

    assert snap_adapter.validate_python("snap_20261221T120000Z_a1b2c3d4") == "snap_20261221T120000Z_a1b2c3d4"
    with pytest.raises(ValidationError):
        snap_adapter.validate_python("snap_20261221T120000Z_a1b2c3d4\n")
    with pytest.raises(ValidationError):
        snap_adapter.validate_python("snap_20261221T120000Z_a1b2c3d4\r\n")

    assert ts_adapter.validate_python("2026-12-21T12:00:00.123456789Z").endswith("Z")
    with pytest.raises(ValidationError):
        ts_adapter.validate_python("2026-02-30T12:00:00Z")
    with pytest.raises(ValidationError):
        ts_adapter.validate_python("2026-12-21T12:00:00Z\n")


def test_strict_type_non_coercion_and_non_nullable_optionals() -> None:
    with pytest.raises(ValidationError):
        ProcessRecord.model_validate(
            {
                "pid": True,
                "process_name": "node",
                "service_unit": None,
                "uptime_seconds": 10,
                "rss_mb": 64.0,
                "identity_confidence": "pid_file_verified",
            }
        )
    with pytest.raises(ValidationError):
        ProcessRecord.model_validate(
            {
                "pid": 123,
                "process_name": "node",
                "service_unit": None,
                "uptime_seconds": 10,
                "rss_mb": math.nan,
                "identity_confidence": "pid_file_verified",
            }
        )
    with pytest.raises(ValidationError):
        ProcessRecord.model_validate(
            {
                "pid": 123,
                "process_name": "node",
                "service_unit": None,
                "uptime_seconds": 10,
                "rss_mb": True,
                "identity_confidence": "pid_file_verified",
            }
        )

    # Non-nullable optional field MUST reject explicit null and omit when unset.
    with pytest.raises(ValidationError):
        WhitelistedConfigBlock.model_validate(
            {
                "policy_mode": "core_schema_allowlist",
                "availability": "empty",
                "allowed_fields": {},
                "omitted_key_count": 0,
                "omitted_keys_sample": None,
            }
        )
    wb = WhitelistedConfigBlock.model_validate(
        {
            "policy_mode": "core_schema_allowlist",
            "availability": "empty",
            "allowed_fields": {},
            "omitted_key_count": 0,
        }
    )
    assert "omitted_keys_sample" not in wb.model_dump(by_alias=True)

    with pytest.raises(ValidationError):
        CompareSnapshotsInput.model_validate(
            {
                "base_snapshot_id": "snap_20261221T110000Z_001122334455",
                "target_snapshot_id": "snap_20261221T120000Z_a1b2c3d4e5f6",
                "sections": None,
            }
        )
    with pytest.raises(ValidationError):
        CompareSnapshotsInput.model_validate(
            {
                "base_snapshot_id": "snap_20261221T110000Z_001122334455",
                "target_snapshot_id": "snap_20261221T120000Z_a1b2c3d4e5f6",
                "sections": ["version", "version"],
            }
        )

    # Response subclass `tool` field MUST remain required (matching ResponseEnvelopeBase).
    topo_ex = json.loads((EXAMPLES_DIR / "03b-stale-topology-response.json").read_text(encoding="utf-8"))
    del topo_ex["tool"]
    with pytest.raises(ValidationError):
        GetDshTopologyResponse.model_validate(topo_ex)


def test_cross_field_invariants_and_dsh_home_allowlist() -> None:
    # $DSH_HOME structural allowlist allows ONLY the 5 profile files.
    ok_ref = EvidenceRef.model_validate(
        {"root_alias": "$DSH_HOME", "relative_path": "profiles/web/cordis.patch.yml"}
    )
    assert ok_ref.root_alias == "$DSH_HOME"
    for bad_path in (
        "profiles/web/cordis.patch.yml.bak-20261221",
        "profiles/web/.plugin-manager/logs/pnpm.log",
        ".credentials.yaml",
        "vendor-cookie.txt",
        "wake-schedule.json",
        "personas/alice.md",
        "attachments/img.png",
        "cache/data.json",
        "runs.jsonl",
        "debug.log",
    ):
        with pytest.raises(ValidationError):
            EvidenceRef.model_validate({"root_alias": "$DSH_HOME", "relative_path": bad_path})

    # SafeConfigKey allows safe exceptions and rejects sensitive names.
    key_adapter = TypeAdapter(SafeConfigKey)
    assert key_adapter.validate_python("max_tokens") == "max_tokens"
    assert key_adapter.validate_python("auth_mode") == "auth_mode"
    for bad_key in ("api_secret_token", "clientPassword", "webhookUrl", "bearer_value"):
        with pytest.raises(ValidationError):
            key_adapter.validate_python(bad_key)

    # SafeRelativePosixPath rejects backups, logs, and .plugin-manager/**
    rel_adapter = TypeAdapter(SafeRelativePosixPath)
    for bad_rel in (
        "../secret.yaml",
        ".plugin-manager/logs/github-connection-1.log",
        "cordis.patch.yml.bak-123",
        "state/runs.jsonl",
        "state/foo.orig",
        "state/foo~",
    ):
        with pytest.raises(ValidationError):
            rel_adapter.validate_python(bad_rel)

    # PromptSectionRecord global vs preset and dsh_home_private_unreadable invariants.
    base_sec = {
        "section_name": "test:section",
        "owner_row_path": "preset-a/row",
        "scope_level": "global",
        "preset_id": "preset-a",
        "data_origin": "builtin_constant",
        "declared_order": 10,
        "is_complete_override": False,
        "is_dynamic_provider": False,
        "stripped_by": [],
        "shadowed_by": [],
        "char_count_estimate": 10,
        "token_estimate": 3,
        "observation": {"observation_kind": "static_declared", "confidence": "high", "evidence": []},
    }
    with pytest.raises(ValidationError):
        PromptSectionRecord.model_validate(base_sec)

    base_sec["scope_level"] = "preset"
    base_sec["data_origin"] = "dsh_home_private_unreadable"
    with pytest.raises(ValidationError):
        PromptSectionRecord.model_validate(base_sec)

    base_sec["char_count_estimate"] = None
    base_sec["token_estimate"] = None
    base_sec["summary_excerpt"] = None
    assert PromptSectionRecord.model_validate(base_sec).data_origin == "dsh_home_private_unreadable"

    # ComponentStatusRecord invariants.
    with pytest.raises(ValidationError):
        ComponentStatusRecord.model_validate(
            {
                "component": "prompt_pipeline",
                "status": "succeeded",
                "availability": "collection_failed",
                "item_count": 0,
                "collected_duration_ms": 1,
                "evidence_sources": [],
                "errors": [],
            }
        )
    with pytest.raises(ValidationError):
        ComponentStatusRecord.model_validate(
            {
                "component": "prompt_pipeline",
                "status": "uncollected",
                "availability": "uncollected",
                "item_count": None,
                "collected_duration_ms": 0,
                "evidence_sources": [],
                "errors": [],
            }
        )

    # PluginInstanceStateRecord runtime evidence honesty.
    with pytest.raises(ValidationError):
        PluginInstanceStateRecord.model_validate(
            {
                "static_instance_key": "inst:foo",
                "runtime_entry_id": None,
                "canonical_row_path": "foo",
                "package_name": None,
                "subpath_export": None,
                "preset_id": None,
                "runtime_evidence_present": False,
                "lifecycle": {
                    "installed": "true",
                    "configured": "true",
                    "enabled": "true",
                    "runtime_verified": "true",
                },
                "effective_stage": "enabled",
                "runtime_application_state": "unknown",
                "observation": {"observation_kind": "static_declared", "confidence": "high", "evidence": []},
            }
        )
