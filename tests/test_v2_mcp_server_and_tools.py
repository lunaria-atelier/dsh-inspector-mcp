"""End-to-end v0.2.0 Snapshot-first MCP Server & all 7 read-only tools tests."""

from __future__ import annotations

import asyncio
import copy
import json
import os
import shutil
import socket
import stat
import subprocess
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import httpx
import pytest
import uvicorn
from jsonschema import Draft202012Validator
from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client
from referencing import Registry, Resource

from dsh_inspector.contracts.common import SafeDiagnostic
from dsh_inspector.contracts.config_models import McpServerConfig, SnapshotStoreConfig
from dsh_inspector.contracts.mcp_tools import TOOL_RESPONSE_MODELS
from dsh_inspector.contracts.schema_export import (
    SCHEMA_BASE_URI,
    SCHEMA_FILENAMES,
    default_frozen_proposal_dir,
)
from dsh_inspector.native_collector import collect_architecture_snapshot
from dsh_inspector.output_guard import OutputGuardError, STORE_INDEX_CURSOR_SCOPE, encode_pagination_cursor
from dsh_inspector.server import BearerAuthMiddleware, create_app, create_mcp_server
from dsh_inspector.snapshot_diff import compute_snapshot_diff
from dsh_inspector.snapshot_store import SnapshotReader, SnapshotStore

PROPOSAL_DIR = default_frozen_proposal_dir()
EXAMPLES_DIR = PROPOSAL_DIR / "examples"
REPO_ROOT = PROPOSAL_DIR.parents[2]
MOCK_DSH_V2 = REPO_ROOT / "tests" / "fixtures" / "mock_dsh_v2"
TOKEN = "v2-test-bearer-token-1234567890"
ALL_SEVEN_TOOLS = {
    "get_dsh_topology",
    "get_sanitized_config",
    "get_prompt_pipeline",
    "get_runtime_health",
    "get_plugin_summary",
    "list_snapshots",
    "compare_snapshots",
}
RESPONSE_SCHEMA_NAMES = {
    "get_dsh_topology": "GetDshTopologyResponse",
    "get_sanitized_config": "GetSanitizedConfigResponse",
    "get_prompt_pipeline": "GetPromptPipelineResponse",
    "get_runtime_health": "GetRuntimeHealthResponse",
    "get_plugin_summary": "GetPluginSummaryResponse",
    "list_snapshots": "ListSnapshotsResponse",
    "compare_snapshots": "CompareSnapshotsResponse",
}


def _frozen_registry() -> Registry[Any]:
    reg: Registry[Any] = Registry(retrieve=lambda uri: (_ for _ in ()).throw(RuntimeError(uri)))
    for fn in SCHEMA_FILENAMES:
        doc = json.loads((PROPOSAL_DIR / "schemas" / fn).read_text(encoding="utf-8"))
        reg = reg.with_resource(doc["$id"], Resource.from_contents(doc))
    return reg


def _assert_frozen_response(tool: str, raw_json: str, *, max_chars: int = 12_000) -> dict[str, Any]:
    assert len(raw_json) <= max_chars
    payload = json.loads(raw_json)
    assert payload["tool"] == tool
    assert payload["truncation"]["serialized_chars"] == len(raw_json)
    assert "_truncated_json_preview" not in raw_json
    TOOL_RESPONSE_MODELS[tool].model_validate(payload)  # type: ignore[index]
    wrapper = {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$ref": f"{SCHEMA_BASE_URI}/mcp-tools.schema.json#/$defs/{RESPONSE_SCHEMA_NAMES[tool]}",
    }
    errors = list(Draft202012Validator(wrapper, registry=_frozen_registry()).iter_errors(payload))
    assert not errors, f"Frozen schema failed for {tool}: {errors[0].message}"
    return payload


def _tamper_text(path: Path, text: str) -> None:
    orig_mode = stat.S_IMODE(path.stat().st_mode)
    if os.name == "posix":
        os.chmod(path, orig_mode | stat.S_IWUSR)
    else:
        os.chmod(path, stat.S_IREAD | stat.S_IWRITE)
    try:
        path.write_text(text, encoding="utf-8")
    finally:
        os.chmod(path, orig_mode)


def _tamper_bytes(path: Path, data: bytes) -> None:
    orig_mode = stat.S_IMODE(path.stat().st_mode)
    if os.name == "posix":
        os.chmod(path, orig_mode | stat.S_IWUSR)
    else:
        os.chmod(path, stat.S_IREAD | stat.S_IWRITE)
    try:
        path.write_bytes(data)
    finally:
        os.chmod(path, orig_mode)


def _make_store(store_dir: Path, *, max_snapshots: int = 10) -> SnapshotStore:
    return SnapshotStore(
        SnapshotStoreConfig(
            output_dir=str(store_dir),
            ttl_seconds=3600,
            max_snapshots=max_snapshots,
            max_age_days=14,
            file_mode_octal="0440",
        )
    )


def _make_server_cfg(
    store_dir: Path,
    *,
    mode: str = "snapshot",
    allow_live_mode: bool = False,
    host: str = "127.0.0.1",
    port: int = 8765,
    max_response_chars: int = 12_000,
    live_target_config_path: str | None = None,
) -> McpServerConfig:
    raw: dict[str, Any] = {
        "schema_version": "0.2.0",
        "config_kind": "mcp_server",
        "mode": mode,
        "allow_live_mode": allow_live_mode,
        "host": host,
        "port": port,
        "auth": {
            "api_key_env": "INSPECTOR_API_KEY",
            "min_key_length": 24,
            "fail_closed": True,
        },
        "snapshot_reader": {
            "snapshot_dir": str(store_dir),
            "max_response_chars": max_response_chars,
            "reject_corrupted": True,
        },
    }
    if live_target_config_path is not None:
        raw["live_target_config_path"] = live_target_config_path
    return McpServerConfig.model_validate(raw)


def _load_normal_snap(
    snap_id: str,
    collected_at: str,
    *,
    completeness: str = "full",
) -> dict[str, Any]:
    snap = json.loads((EXAMPLES_DIR / "01-normal-snapshot.json").read_text(encoding="utf-8"))
    snap["header"]["snapshot_id"] = snap_id
    snap["header"]["collected_at"] = collected_at
    snap["completeness"] = completeness
    return snap


async def _call_tool_json(mcp: Any, tool: str, args: dict[str, Any] | None = None, *, max_chars: int = 12_000) -> dict[str, Any]:
    blocks = await mcp.call_tool(tool, args)
    assert len(blocks) == 1
    return _assert_frozen_response(tool, blocks[0].text, max_chars=max_chars)


@pytest.mark.asyncio
async def test_all_seven_tools_scopes_targets_diff_and_cursors(tmp_path: Path) -> None:
    store_dir = tmp_path / "snaps"
    store = _make_store(store_dir)
    t1 = datetime(2026, 12, 23, 1, 0, 0, tzinfo=timezone.utc)
    t2 = t1 + timedelta(minutes=10)

    s1_id = "snap_20261223T010000Z_0000000000a1"
    s2_id = "snap_20261223T011000Z_0000000000b2"
    s1 = _load_normal_snap(s1_id, "2026-12-23T01:00:00Z")
    s2 = _load_normal_snap(s2_id, "2026-12-23T01:10:00Z")

    # Modify s2 across all 6 diff dimensions while inserting a canary value in allowed_fields
    # to verify compare_snapshots NEVER emits configuration values.
    s2["header"]["target_fingerprint"] = "sha256:" + ("2" * 64)
    s2["environment"]["installation"]["dsh_version"] = "0.2.3"
    s2["packages"][2]["manifest"]["version_compatibility"]["status"] = "incompatible"
    s2["packages"][2]["manifest"]["engines_dsh"] = "^0.1.0"
    s2["bundles"][2]["order_index"] = 3
    s2["bundles"][3]["order_index"] = 2
    s2["loader_rows"][0]["whitelisted_config"]["allowed_fields"]["includeHarnessIdentity"] = False
    s2["loader_rows"][4]["disabled_directive"] = True
    s2["presets"][0]["tool_policy"]["denied_global_tools"].append("legacy_shell_v2")
    s2["dependencies"]["cordis_service_edges"].append(
        {
            "row_path": "fictional-diagram-tools",
            "service_name": "diagramRenderer",
            "plane": "client",
            "direction": "provides",
            "source": "manifest_client_inject",
            "observation": {"observation_kind": "static_declared", "confidence": "high", "evidence": []},
        }
    )
    # Add a $DSH_HOME unreadable prompt section and a normal section to verify privacy & filtering.
    s2["prompt_pipeline"]["sections"].extend(
        [
            {
                "section_name": "fictional:private-persona",
                "owner_row_path": "preset-standard",
                "scope_level": "preset",
                "preset_id": "standard",
                "data_origin": "dsh_home_private_unreadable",
                "declared_order": 10,
                "is_complete_override": False,
                "is_dynamic_provider": True,
                "stripped_by": [],
                "shadowed_by": [],
                "char_count_estimate": None,
                "token_estimate": None,
                "summary_excerpt": None,
                "observation": {"observation_kind": "static_inferred", "confidence": "low", "evidence": []},
            },
            {
                "section_name": "fictional:global-header",
                "owner_row_path": "system-prompt",
                "scope_level": "global",
                "preset_id": None,
                "data_origin": "builtin_constant",
                "declared_order": 1,
                "is_complete_override": False,
                "is_dynamic_provider": False,
                "stripped_by": [],
                "shadowed_by": [],
                "char_count_estimate": 42,
                "token_estimate": 12,
                "summary_excerpt": None,
                "observation": {"observation_kind": "static_declared", "confidence": "high", "evidence": []},
            },
        ]
    )
    # Seed log error groups at INFO/WARN/ERROR/CRITICAL levels.
    s2["runtime_health"]["log_digest"]["error_groups"] = [
        {"error_category": "CAT_INFO", "level": "INFO", "component": "loader", "count": 5, "last_seen_at": None},
        {"error_category": "CAT_WARN", "level": "WARN", "component": "loader", "count": 2, "last_seen_at": None},
        {"error_category": "CAT_ERR", "level": "ERROR", "component": "loader", "count": 4, "last_seen_at": None},
        {"error_category": "CAT_CRIT", "level": "CRITICAL", "component": "loader", "count": 1, "last_seen_at": None},
    ]

    assert store.persist_snapshot(s1, now=t1).outcome == "succeeded"
    assert store.persist_snapshot(s2, now=t2).outcome == "succeeded"

    mcp = create_mcp_server(
        _make_server_cfg(store_dir),
        now_fn=lambda: t2 + timedelta(seconds=30),
    )

    tools = await mcp.list_tools()
    assert {t.name for t in tools} == ALL_SEVEN_TOOLS
    for t in tools:
        assert t.annotations is not None and t.annotations.readOnlyHint is True
        assert t.inputSchema.get("additionalProperties") is False

    # 1. Topology + pagination cursor binding
    topo_p1 = await _call_tool_json(mcp, "get_dsh_topology", {"page_size": 2})
    assert topo_p1["ok"] is True
    assert topo_p1["snapshot"]["snapshot_id"] == s2_id
    assert topo_p1["pagination"]["has_more"] is True
    c_topo = topo_p1["pagination"]["next_cursor"]
    topo_p2 = await _call_tool_json(mcp, "get_dsh_topology", {"page_size": 2, "cursor": c_topo})
    assert topo_p2["ok"] is True
    assert topo_p2["pagination"]["returned_count"] == 1

    # Cross-snapshot, cross-tool, cross-scope, and missing-tool cursor tampering MUST fail.
    bad_snap_c = await _call_tool_json(mcp, "get_dsh_topology", {"snapshot_id": s1_id, "cursor": c_topo})
    assert bad_snap_c["error"]["code"] == "ERR_INVALID_CURSOR"
    bad_tool_c = await _call_tool_json(mcp, "get_sanitized_config", {"scope": "all", "cursor": c_topo})
    assert bad_tool_c["error"]["code"] == "ERR_INVALID_CURSOR"
    legacy_c_no_tool = encode_pagination_cursor(1, s2_id)
    bad_missing_tool = await _call_tool_json(mcp, "get_dsh_topology", {"cursor": legacy_c_no_tool})
    assert bad_missing_tool["error"]["code"] == "ERR_INVALID_CURSOR"

    # 2. All get_sanitized_config scopes
    cfg_sum = await _call_tool_json(mcp, "get_sanitized_config", {})
    assert cfg_sum["data"]["scope_resolved"] == "summary"
    cfg_core = await _call_tool_json(mcp, "get_sanitized_config", {"scope": "core"})
    assert cfg_core["data"]["scope_resolved"] == "summary"
    assert any(w["code"] == "WARN_DEPRECATED_SCOPE_ALIAS" for w in cfg_core["warnings"])
    cfg_bundles = await _call_tool_json(mcp, "get_sanitized_config", {"scope": "bundles"})
    assert cfg_bundles["data"]["rows"] == []
    assert all(ly["layer_kind"] == "bundle_patch" for ly in cfg_bundles["data"]["layer_stack"])
    cfg_all = await _call_tool_json(mcp, "get_sanitized_config", {"scope": "all", "page_size": 2})
    assert cfg_all["pagination"]["has_more"] is True
    c_cfg = cfg_all["pagination"]["next_cursor"]
    bad_scope_c = await _call_tool_json(mcp, "get_sanitized_config", {"scope": "summary", "cursor": c_cfg})
    assert bad_scope_c["error"]["code"] == "ERR_INVALID_CURSOR"
    cfg_row = await _call_tool_json(mcp, "get_sanitized_config", {"scope": "row:fictional-diagram-tools"})
    assert len(cfg_row["data"]["rows"]) == 1
    assert cfg_row["data"]["rows"][0]["replaces_whole_config"] is True
    assert cfg_row["data"]["rows"][0]["dropped_config_keys_hint"] == ["legacy_format"]
    cfg_preset = await _call_tool_json(mcp, "get_sanitized_config", {"scope": "preset:standard"})
    assert len(cfg_preset["data"]["presets_policy"]) == 1
    cfg_bundle = await _call_tool_json(mcp, "get_sanitized_config", {"scope": "bundle:@fictional-org/dsh-diagram-helper"})
    assert len(cfg_bundle["data"]["rows"]) == 1
    cfg_miss = await _call_tool_json(mcp, "get_sanitized_config", {"scope": "preset:does-not-exist"})
    assert cfg_miss["error"]["code"] == "ERR_UNKNOWN_TARGET_ENTITY"

    # 3. get_prompt_pipeline (2 pre-existing global sections + 1 added global + 1 added preset = 4)
    pp_all = await _call_tool_json(mcp, "get_prompt_pipeline", {"preset_id": "standard"})
    assert pp_all["ok"] is True
    assert len(pp_all["data"]["sections"]) == 4
    priv = next(sec for sec in pp_all["data"]["sections"] if sec["section_name"] == "fictional:private-persona")
    assert priv["char_count_estimate"] is None and priv["token_estimate"] is None and priv["summary_excerpt"] is None
    pp_miss = await _call_tool_json(mcp, "get_prompt_pipeline", {"preset_id": "missing"})
    assert pp_miss["error"]["code"] == "ERR_UNKNOWN_TARGET_ENTITY"

    # 4. get_runtime_health (level filtering & limit cap, zero argv)
    rh = await _call_tool_json(mcp, "get_runtime_health", {"min_level": "ERROR", "limit": 1})
    assert len(rh["data"]["log_digest"]["error_groups"]) == 1
    assert rh["data"]["log_digest"]["error_groups"][0]["level"] == "CRITICAL"
    assert any(w["code"] == "WARN_RESPONSE_TRUNCATED" for w in rh["warnings"])
    assert "argv" not in json.dumps(rh)
    assert "command_hint" not in json.dumps(rh)

    # 5. get_plugin_summary (all 3 target forms)
    ps_pkg = await _call_tool_json(mcp, "get_plugin_summary", {"target": "@fictional-org/dsh-diagram-helper"})
    assert ps_pkg["data"]["readme_excerpt"]["availability"] == "redacted_by_policy"
    assert ps_pkg["data"]["readme_excerpt"]["content"] is None
    assert ps_pkg["data"]["runtime_registrations_status"] == "runtime_only"
    ps_sub = await _call_tool_json(mcp, "get_plugin_summary", {"target": "@fictional-org/dsh-diagram-helper#tools"})
    assert len(ps_sub["data"]["mounted_instances"]) == 1
    ps_root = await _call_tool_json(mcp, "get_plugin_summary", {"target": "@fictional-org/dsh-diagram-helper#."})
    assert ps_root["ok"] is True
    ps_bad_sub = await _call_tool_json(mcp, "get_plugin_summary", {"target": "@fictional-org/dsh-diagram-helper#nonexistent"})
    assert ps_bad_sub["ok"] is False
    assert ps_bad_sub["error"]["code"] == "ERR_UNKNOWN_TARGET_ENTITY"
    ps_row = await _call_tool_json(mcp, "get_plugin_summary", {"target": "row:preset-standard/tool-subagent-fork"})
    assert ps_row["data"]["package"]["package_name"] == "@deepseek-ai/dsh-tool-subagent"
    assert len(ps_row["data"]["mounted_instances"]) == 1
    ps_miss = await _call_tool_json(mcp, "get_plugin_summary", {"target": "@missing/pkg"})
    assert ps_miss["error"]["code"] == "ERR_UNKNOWN_TARGET_ENTITY"

    # 6. list_snapshots (pagination with STORE_INDEX_CURSOR_SCOPE)
    ls_p1 = await _call_tool_json(mcp, "list_snapshots", {"limit": 1})
    assert ls_p1["data"]["latest_valid_snapshot_id"] == s2_id
    assert ls_p1["data"]["previous_valid_snapshot_id"] == s1_id
    assert ls_p1["pagination"]["has_more"] is True
    ls_p2 = await _call_tool_json(mcp, "list_snapshots", {"limit": 1, "cursor": ls_p1["pagination"]["next_cursor"]})
    assert ls_p2["data"]["snapshots"][0]["snapshot_id"] == s1_id
    bad_idx_c = encode_pagination_cursor(1, STORE_INDEX_CURSOR_SCOPE, tool="get_dsh_topology", scope="snapshots")
    assert (await _call_tool_json(mcp, "list_snapshots", {"cursor": bad_idx_c}))["error"]["code"] == "ERR_INVALID_CURSOR"

    # 7. compare_snapshots (all 6 sections + subset filter + zero config values)
    diff_full = await _call_tool_json(
        mcp,
        "compare_snapshots",
        {"base_snapshot_id": s1_id, "target_snapshot_id": s2_id},
    )
    d = diff_full["data"]
    assert d["identical_fingerprint"] is False
    assert d["version_diff"]["dsh_version_changed"] is True
    assert d["version_diff"]["newly_incompatible"][0]["package_name"] == "@fictional-org/dsh-diagram-helper"
    assert d["bundle_diff"]["reordered"]
    assert d["loader_row_diff"]["state_changed"]
    assert d["loader_row_diff"]["override_changed"][0]["changed_allowlisted_keys"] == ["includeHarnessIdentity"]
    assert "mermaid" not in json.dumps(d)
    assert "false" not in json.dumps(d["loader_row_diff"]["override_changed"])
    assert d["preset_diff"]["policy_changed"][0]["denied_global_tools_added"] == ["legacy_shell_v2"]
    assert any(e["plane"] == "client" for e in d["dependency_diff"]["cordis_services_added"])
    assert "fictional:private-persona" in d["prompt_diff"]["sections_added"]

    diff_subset = await _call_tool_json(
        mcp,
        "compare_snapshots",
        {"base_snapshot_id": s1_id, "target_snapshot_id": s2_id, "sections": ["version"]},
    )
    assert diff_subset["data"]["version_diff"]["dsh_version_changed"] is True
    assert diff_subset["data"]["bundle_diff"]["reordered"] == []
    assert diff_subset["data"]["prompt_diff"]["sections_added"] == []


@pytest.mark.asyncio
async def test_snapshot_mode_isolation_degradation_and_no_live_fallback(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    store_dir = tmp_path / "isolated_store"
    # Even if collector module is patched to explode, snapshot mode MUST NEVER call it.
    import dsh_inspector.native_collector as nc

    def _forbid_collector(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("Snapshot mode MUST NEVER invoke collect_architecture_snapshot!")

    monkeypatch.setattr(nc, "collect_architecture_snapshot", _forbid_collector)

    mcp = create_mcp_server(_make_server_cfg(store_dir))

    # 1. Missing store -> ERR_SNAPSHOT_UNAVAILABLE (never empty ok=true, never live fallback).
    missing = await _call_tool_json(mcp, "get_dsh_topology", {})
    assert missing["ok"] is False and missing["error"]["code"] == "ERR_SNAPSHOT_UNAVAILABLE"

    # 2. Extra parameter attempting mode switching -> rejected without echoing canary.
    extra = await _call_tool_json(
        mcp,
        "get_sanitized_config",
        {"mode": "live", "secret_arg": "sk-reflectionCanary1234567890"},
    )
    assert extra["ok"] is False and extra["error"]["code"] == "ERR_INVALID_PARAMETER"
    assert "sk-reflectionCanary1234567890" not in json.dumps(extra)
    assert "secret_arg" not in json.dumps(extra)

    # 3. Unknown tool raises ToolError without echoing tool name.
    with pytest.raises(Exception) as ei:
        await mcp.call_tool("read_secret_file_canary", {})
    assert "read_secret_file_canary" not in str(ei.value)

    # 4. Partial snapshot + TTL expired + failed refresh LKG + unsupported schema + corruption.
    store = _make_store(store_dir)
    t0 = datetime(2026, 12, 23, 0, 0, 0, tzinfo=timezone.utc)
    s_part = _load_normal_snap("snap_20261223T000000Z_0000000000c1", "2026-12-23T00:00:00Z", completeness="partial")
    store.persist_snapshot(s_part, now=t0)

    mcp_ttl = create_mcp_server(_make_server_cfg(store_dir), now_fn=lambda: t0 + timedelta(hours=2))
    ttl_resp = await _call_tool_json(mcp_ttl, "get_dsh_topology", {})
    assert ttl_resp["snapshot"]["freshness"] == "stale_ttl_expired"
    codes = {w["code"] for w in ttl_resp["warnings"]}
    assert {"WARN_SNAPSHOT_STALE_TTL", "WARN_SNAPSHOT_PARTIAL"} <= codes

    store.record_failed_attempt(
        [
            SafeDiagnostic(
                code="ERR_COMPONENT_COLLECTION_FAILED",
                severity="error",
                component="profile_composition",
                logical_target="$DSH_PROFILE",
                summary="Collector failed.",
            )
        ],
        attempted_at=t0 + timedelta(hours=2, minutes=1),
    )
    lkg_resp = await _call_tool_json(mcp_ttl, "get_dsh_topology", {})
    assert lkg_resp["snapshot"]["freshness"] == "stale_due_to_failed_refresh"
    assert any(w["code"] == "WARN_SNAPSHOT_STALE_REFRESH_FAILED" for w in lkg_resp["warnings"])

    # Corrupt index -> ERR_SNAPSHOT_CORRUPTED (cross-platform 0440 safe)
    idx_path = store_dir / "index.json"
    _tamper_text(idx_path, "{broken json")
    corrupt_resp = await _call_tool_json(mcp_ttl, "get_dsh_topology", {})
    assert corrupt_resp["error"]["code"] == "ERR_SNAPSHOT_CORRUPTED"

    # Unsupported schema version (0.1.0 AND 0.2.1!) -> ERR_SNAPSHOT_SCHEMA_UNSUPPORTED
    _tamper_text(idx_path, '{"schema_version":"0.1.0"}')
    unsup_resp = await _call_tool_json(mcp_ttl, "list_snapshots", {})
    assert unsup_resp["error"]["code"] == "ERR_SNAPSHOT_SCHEMA_UNSUPPORTED"

    _tamper_text(idx_path, '{"schema_version":"0.2.1"}')
    unsup_021_resp = await _call_tool_json(mcp_ttl, "list_snapshots", {})
    assert unsup_021_resp["error"]["code"] == "ERR_SNAPSHOT_SCHEMA_UNSUPPORTED"


@pytest.mark.asyncio
async def test_tight_budget_truncation_and_live_mode_explicit_local_only(tmp_path: Path) -> None:
    store_dir = tmp_path / "budget_store"
    store = _make_store(store_dir)
    s1 = _load_normal_snap("snap_20261223T020000Z_0000000000d1", "2026-12-23T02:00:00Z")
    store.persist_snapshot(s1)

    # Tight budget 500 -> fails closed with ERR_RESPONSE_BUDGET_EXCEEDED <= 500 chars.
    mcp_tiny = create_mcp_server(_make_server_cfg(store_dir, max_response_chars=500))
    tiny_resp = await _call_tool_json(mcp_tiny, "get_sanitized_config", {"scope": "all"}, max_chars=500)
    assert tiny_resp["ok"] is False and tiny_resp["error"]["code"] == "ERR_RESPONSE_BUDGET_EXCEEDED"

    # Explicit local live mode works against copied mock_dsh_v2 with ephemeral cache.
    copied = tmp_path / "mock_live"
    shutil.copytree(MOCK_DSH_V2, copied)
    col_raw = json.loads((EXAMPLES_DIR / "08a-valid-collector-config.json").read_text(encoding="utf-8"))
    col_raw["target"]["dsh_install_path"] = str(copied / "checkout")
    col_raw["target"]["dsh_home_path"] = str(copied / "dsh_home")
    col_raw["target"]["profile_dir_path"] = str(copied / "dsh_home" / "profiles" / "web")
    col_raw["target"]["workspace_paths"] = [
        {"workspace_alias": "fictional-plugins-ws", "path": str(copied / "workspaces" / "fictional-plugins-ws")}
    ]
    col_raw["collection_policy"]["enable_process_probe"] = False
    col_raw["snapshot_store"]["output_dir"] = str(tmp_path / "unused_live_store")
    col_path = tmp_path / "live_collector.json"
    col_path.write_text(json.dumps(col_raw), encoding="utf-8")

    live_cfg = _make_server_cfg(
        tmp_path / "unused_live_store",
        mode="live",
        allow_live_mode=True,
        host="127.0.0.1",
        live_target_config_path=str(col_path),
    )
    mcp_live = create_mcp_server(live_cfg)
    topo_live = await _call_tool_json(mcp_live, "get_dsh_topology", {"page_size": 2})
    assert topo_live["ok"] is True
    assert topo_live["snapshot"]["mode"] == "live"
    live_snap_id = topo_live["snapshot"]["snapshot_id"]
    assert not (tmp_path / "unused_live_store").exists()

    # Subsequent cursor call locks onto cached ephemeral snapshot_id without hitting disk.
    ls_live = await _call_tool_json(mcp_live, "list_snapshots", {"limit": 5})
    assert ls_live["data"]["latest_valid_snapshot_id"] == live_snap_id

    # P3-M1: Second live collection -> reading older snapshot A by ID MUST NOT change latest/previous.
    t_b = datetime(2026, 12, 23, 2, 10, 0, tzinfo=timezone.utc)
    mcp_live._now_fn = lambda: t_b
    if mcp_live._live_backend is not None:
        mcp_live._live_backend._now_fn = lambda: t_b
    topo_live_b = await _call_tool_json(mcp_live, "get_dsh_topology", {"page_size": 2})
    live_snap_b = topo_live_b["snapshot"]["snapshot_id"]
    assert live_snap_b != live_snap_id
    ls_before_read = await _call_tool_json(mcp_live, "list_snapshots", {"limit": 5})
    assert ls_before_read["data"]["latest_valid_snapshot_id"] == live_snap_b
    assert ls_before_read["data"]["previous_valid_snapshot_id"] == live_snap_id

    # Read older snapshot A explicitly -> LRU touches A, but collection order keeps B latest.
    old_read = await _call_tool_json(mcp_live, "get_dsh_topology", {"snapshot_id": live_snap_id})
    assert old_read["ok"] is True
    assert old_read["snapshot"]["snapshot_id"] == live_snap_id
    ls_after_read = await _call_tool_json(mcp_live, "list_snapshots", {"limit": 5})
    assert ls_after_read["data"]["latest_valid_snapshot_id"] == live_snap_b
    assert ls_after_read["data"]["previous_valid_snapshot_id"] == live_snap_id


def test_cli_serve_scrubs_dsh_credentials_and_rejects_live_non_loopback(tmp_path: Path) -> None:
    store_dir = tmp_path / "srv_store"
    srv_cfg = _make_server_cfg(store_dir)
    cfg_path = tmp_path / "server.json"
    cfg_path.write_text(srv_cfg.model_dump_json(by_alias=True), encoding="utf-8")

    env = dict(os.environ)
    env["INSPECTOR_API_KEY"] = TOKEN
    env["DSH_API_KEY"] = "sk-dshEnvLeakCanary1234567890"
    env["OPENAI_API_KEY"] = "sk-openaiEnvLeakCanary1234567890"
    env["PROMPT_MODE"] = "summary"

    probe_code = (
        "import json, os, sys, uvicorn; "
        "captured = {}; "
        "uvicorn.run = lambda app, host, port: captured.update("
        "keys=sorted(os.environ.keys()), host=host, port=port, "
        "bad_mods=[m for m in ('dsh_inspector.native_collector', 'dsh_inspector.safe_reader', "
        "'dsh_inspector.process_probe', 'dsh_inspector.discover', 'dsh_inspector.allowlist', "
        "'dsh_inspector.cordis_yaml', 'dsh_inspector.collectors', 'dsh_inspector.profile') if m in sys.modules]"
        "); "
        "from dsh_inspector.cli import main; "
        f"rc = main(['serve', '--config', {str(cfg_path)!r}]); "
        "print(json.dumps({'rc': rc, **captured}))"
    )
    proc = subprocess.run(
        [sys.executable, "-c", probe_code],
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    data = json.loads(proc.stdout.strip().splitlines()[-1])
    assert data["rc"] == 0
    # P1: Real CLI serve entrypoint MUST NOT eagerly import collector/raw-reading modules.
    assert data["bad_mods"] == []
    for forbidden in ("DSH_API_KEY", "OPENAI_API_KEY", "PROMPT_MODE", "INSPECTOR_API_KEY"):
        assert forbidden not in data["keys"]

    # Reject --host 0.0.0.0 override when mode='live'.
    col_cfg = json.loads((EXAMPLES_DIR / "08a-valid-collector-config.json").read_text(encoding="utf-8"))
    col_path = tmp_path / "dummy_col.json"
    col_path.write_text(json.dumps(col_cfg), encoding="utf-8")
    live_cfg = _make_server_cfg(
        store_dir,
        mode="live",
        allow_live_mode=True,
        host="127.0.0.1",
        live_target_config_path=str(col_path),
    )
    live_path = tmp_path / "live_server.json"
    live_path.write_text(live_cfg.model_dump_json(by_alias=True), encoding="utf-8")
    proc_bad = subprocess.run(
        [sys.executable, "-m", "dsh_inspector.cli", "serve", "--config", str(live_path), "--host", "0.0.0.0"],
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert proc_bad.returncode == 1


@pytest.mark.asyncio
async def test_p3_h1_compare_snapshots_handles_js_and_redacted_placeholders(tmp_path: Path) -> None:
    store_dir = tmp_path / "placeholder_diff_store"
    store = _make_store(store_dir)
    t0 = datetime(2026, 12, 23, 8, 0, 0, tzinfo=timezone.utc)

    js_a = {
        "$kind": "cordis_js_expression",
        "expression_class": "context_check",
        "raw_exposed": False,
        "byte_length": 34,
        "sha256_prefix": "111111111111",
    }
    js_b = {
        "$kind": "cordis_js_expression",
        "expression_class": "context_check",
        "raw_exposed": False,
        "byte_length": 38,
        "sha256_prefix": "222222222222",
    }
    red_a = {"$kind": "redacted_value", "reason": "policy_withheld", "configured": True}
    red_b = {"$kind": "redacted_value", "reason": "url_masked", "configured": True}

    s1_id = "snap_20261223T080000Z_0000000000a1"
    s2_id = "snap_20261223T080500Z_0000000000a2"
    s1 = _load_normal_snap(s1_id, "2026-12-23T08:00:00Z")
    s2 = _load_normal_snap(s2_id, "2026-12-23T08:05:00Z")

    s1["loader_rows"][0]["whitelisted_config"]["allowed_fields"].update(
        {
            "jsSame": copy.deepcopy(js_a),
            "jsChanged": copy.deepcopy(js_a),
            "redSame": copy.deepcopy(red_a),
            "redChanged": copy.deepcopy(red_a),
            "listSame": [copy.deepcopy(js_a), copy.deepcopy(red_a)],
            "listChanged": [copy.deepcopy(js_a), copy.deepcopy(red_a)],
            "nestedSame": {"inner": copy.deepcopy(red_a)},
            "nestedChanged": {"inner": copy.deepcopy(red_a)},
            "nullSame": None,
        }
    )
    s2["loader_rows"][0]["whitelisted_config"]["allowed_fields"].update(
        {
            "jsSame": copy.deepcopy(js_a),
            "jsChanged": copy.deepcopy(js_b),
            "redSame": copy.deepcopy(red_a),
            "redChanged": copy.deepcopy(red_b),
            "listSame": [copy.deepcopy(js_a), copy.deepcopy(red_a)],
            "listChanged": [copy.deepcopy(js_b), copy.deepcopy(red_a)],
            "nestedSame": {"inner": copy.deepcopy(red_a)},
            "nestedChanged": {"inner": copy.deepcopy(red_b)},
            "nullSame": None,
        }
    )

    res1 = store.persist_snapshot(s1, now=t0)
    res2 = store.persist_snapshot(s2, now=t0 + timedelta(minutes=5))
    assert res1.outcome == "succeeded" and res2.outcome == "succeeded"

    # Identical snapshot with placeholders must also diff cleanly with zero changed keys.
    v1 = store.load_snapshot(s1_id, now=t0)
    same_diff = compute_snapshot_diff(v1.snapshot, v1.snapshot)
    assert same_diff.loader_row_diff.override_changed == []

    # End-to-end call_tool("compare_snapshots") succeeds and reports ONLY changed key names.
    mcp = create_mcp_server(_make_server_cfg(store_dir), now_fn=lambda: t0 + timedelta(minutes=6))
    resp = await _call_tool_json(
        mcp,
        "compare_snapshots",
        {"base_snapshot_id": s1_id, "target_snapshot_id": s2_id},
    )
    assert resp["ok"] is True
    overrides = resp["data"]["loader_row_diff"]["override_changed"]
    assert len(overrides) == 1
    assert overrides[0]["changed_allowlisted_keys"] == [
        "jsChanged",
        "listChanged",
        "nestedChanged",
        "redChanged",
    ]
    dumped = json.dumps(resp["data"])
    assert "cordis_js_expression" not in dumped
    assert "redacted_value" not in dumped
    assert "111111111111" not in dumped
    assert "222222222222" not in dumped


@pytest.mark.asyncio
async def test_p3_l1_l2_n2_n5_auth_ws_rotation_imports_and_prompt_cap(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # P3-L1: BearerAuthMiddleware explicitly closes websocket scopes without invoking inner app.
    inner_called = False

    async def _inner(scope: dict[str, Any], receive: Any, send: Any) -> None:
        nonlocal inner_called
        inner_called = True

    sent: list[dict[str, Any]] = []

    async def _send(msg: dict[str, Any]) -> None:
        sent.append(msg)

    async def _recv() -> dict[str, Any]:
        return {"type": "websocket.connect"}

    mw = BearerAuthMiddleware(_inner, TOKEN)
    await mw({"type": "websocket", "path": "/mcp", "headers": []}, _recv, _send)
    assert not inner_called
    assert sent == [{"type": "websocket.close", "code": 1008}]

    # P3-L2: Explicit snapshot_id rotated out between load_index and file read -> ERR_SNAPSHOT_NOT_FOUND.
    store_dir = tmp_path / "rot_race_store"
    store = _make_store(store_dir, max_snapshots=1)
    t0 = datetime(2026, 12, 23, 9, 0, 0, tzinfo=timezone.utc)
    s1_id = "snap_20261223T090000Z_0000000000b1"
    s2_id = "snap_20261223T090500Z_0000000000b2"
    store.persist_snapshot(_load_normal_snap(s1_id, "2026-12-23T09:00:00Z"), now=t0)

    reader = SnapshotReader(store_dir)
    orig_verify = reader._verify_entry
    rotated_once = False

    def _rotate_before_verify(entry: Any, *, need_model: bool) -> Any:
        nonlocal rotated_once
        if not rotated_once and entry.snapshot_id == s1_id:
            rotated_once = True
            store.persist_snapshot(_load_normal_snap(s2_id, "2026-12-23T09:05:00Z"), now=t0 + timedelta(minutes=5))
        return orig_verify(entry, need_model=need_model)

    monkeypatch.setattr(reader, "_verify_entry", _rotate_before_verify)
    with pytest.raises(OutputGuardError) as ei_rot:
        reader.load_snapshot(s1_id, now=t0 + timedelta(minutes=6))
    assert ei_rot.value.code == "ERR_SNAPSHOT_NOT_FOUND"

    # P3-N2: Snapshot mode server creation does NOT import collector/YAML/allowlist modules.
    cfg_path = tmp_path / "snap_srv_imports.json"
    cfg_path.write_text(_make_server_cfg(store_dir).model_dump_json(by_alias=True), encoding="utf-8")
    probe = (
        "import json, sys; from pathlib import Path; "
        "from dsh_inspector.config import load_mcp_server_config; "
        "from dsh_inspector.server import create_mcp_server; "
        f"cfg = load_mcp_server_config(Path({str(cfg_path)!r}), require_api_key=False); "
        "create_mcp_server(cfg); "
        "mods = [m for m in ('dsh_inspector.native_collector', 'dsh_inspector.safe_reader', "
        "'dsh_inspector.process_probe', 'dsh_inspector.discover', 'dsh_inspector.allowlist', "
        "'dsh_inspector.cordis_yaml') if m in sys.modules]; "
        "print(json.dumps(mods))"
    )
    proc = subprocess.run([sys.executable, "-c", probe], capture_output=True, text=True, timeout=15, check=False)
    assert proc.returncode == 0, proc.stderr
    assert json.loads(proc.stdout.strip().splitlines()[-1]) == []

    # P3-N5: Defensive query_prompt_pipeline cap emits WARN_RESPONSE_TRUNCATED if > 128 variables.
    from dsh_inspector.contracts.mcp_tools import GetPromptPipelineInput
    from dsh_inspector.output_guard import OutputGuard
    from dsh_inspector.snapshot_queries import query_prompt_pipeline

    v2 = reader.load_snapshot(s2_id, now=t0 + timedelta(minutes=6))
    var0 = v2.snapshot.prompt_pipeline.variables[0].model_copy(
        update={"observation": v2.snapshot.prompt_pipeline.variables[0].observation.model_copy(update={"evidence": []})}
    )
    many_vars = [var0.model_copy(update={"variable_name": f"v{i:03d}"}) for i in range(135)]
    pp_many = v2.snapshot.prompt_pipeline.model_construct(
        availability=v2.snapshot.prompt_pipeline.availability,
        prompt_mode_effective=v2.snapshot.prompt_pipeline.prompt_mode_effective,
        assembly_confidence=v2.snapshot.prompt_pipeline.assembly_confidence,
        system_prompt_service_config=v2.snapshot.prompt_pipeline.system_prompt_service_config,
        sections=v2.snapshot.prompt_pipeline.sections,
        contexts=v2.snapshot.prompt_pipeline.contexts,
        variables=many_vars,
    )
    snap_many = v2.snapshot.model_construct(
        **{**{f: getattr(v2.snapshot, f) for f in v2.snapshot.__class__.model_fields}, "prompt_pipeline": pp_many}
    )
    from dsh_inspector.snapshot_store import LoadedSnapshotView

    view_many = LoadedSnapshotView(snapshot=snap_many, meta=v2.meta, warnings=v2.warnings, index=v2.index)
    pp_resp = query_prompt_pipeline(view_many, GetPromptPipelineInput(), OutputGuard(max_chars=24000))
    assert pp_resp.ok is True and pp_resp.envelope.data is not None
    assert len(pp_resp.envelope.data.variables) == 128
    assert any(w.code == "WARN_RESPONSE_TRUNCATED" for w in pp_resp.envelope.warnings)


def test_h1_index_payload_identity_and_metadata_consistency_and_021_rejected(tmp_path: Path) -> None:
    """H1: Reject A/B payload swaps, metadata mismatches, inconsistent indexes, and 0.2.1 payloads."""
    from dsh_inspector.snapshot_store import sha256_digest

    store_dir = tmp_path / "h1_store"
    store = _make_store(store_dir, max_snapshots=5)
    t0 = datetime(2026, 12, 23, 10, 0, 0, tzinfo=timezone.utc)
    sa_id = "snap_20261223T100000Z_0000000000a1"
    sb_id = "snap_20261223T100500Z_0000000000b2"
    sa = _load_normal_snap(sa_id, "2026-12-23T10:00:00Z")
    sb = _load_normal_snap(sb_id, "2026-12-23T10:05:00Z")
    sb["environment"]["installation"]["dsh_version"] = "0.9.9"
    store.persist_snapshot(sa, now=t0)
    store.persist_snapshot(sb, now=t0 + timedelta(minutes=5))

    reader = SnapshotReader(store_dir)
    # Warm cache with B first so we also prove cache key cannot be tricked by identical (sha256, size).
    assert reader.load_snapshot(sb_id, now=t0 + timedelta(minutes=6)).snapshot.header.snapshot_id == sb_id

    idx_path = store_dir / "index.json"
    orig_idx_bytes = idx_path.read_bytes()
    sa_path = store_dir / f"{sa_id}.json"
    sb_bytes = (store_dir / f"{sb_id}.json").read_bytes()

    # 1. Exact H1 repro: overwrite A.json with B's bytes & sync A's digest/size in index.json.
    _tamper_bytes(sa_path, sb_bytes)
    idx_data = json.loads(orig_idx_bytes.decode("utf-8"))
    for entry in idx_data["history"]:
        if entry["snapshot_id"] == sa_id:
            entry["sha256"] = sha256_digest(sb_bytes)
            entry["byte_size"] = len(sb_bytes)
    _tamper_text(idx_path, json.dumps(idx_data))

    with pytest.raises(OutputGuardError) as ei_swap:
        reader.load_snapshot(sa_id, now=t0 + timedelta(minutes=6))
    assert ei_swap.value.code == "ERR_SNAPSHOT_CORRUPTED"
    # Read-only inspect_verified_history also MUST NOT treat swapped A as verified_intact.
    hist = reader.inspect_verified_history(now=t0 + timedelta(minutes=6))
    assert [e.snapshot_id for e in hist.verified_entries] == [sb_id]

    # 2. Metadata mismatch on valid B payload (tampered dsh_version in index.json).
    bad_meta_idx = json.loads(orig_idx_bytes.decode("utf-8"))
    for entry in bad_meta_idx["history"]:
        if entry["snapshot_id"] == sb_id:
            entry["dsh_version"] = "0.1.0"
    _tamper_text(idx_path, json.dumps(bad_meta_idx))
    with pytest.raises(OutputGuardError) as ei_meta:
        reader.load_snapshot(sb_id, now=t0 + timedelta(minutes=6))
    assert ei_meta.value.code == "ERR_SNAPSHOT_CORRUPTED"

    # 3. Inconsistent SnapshotStoreIndex cases: duplicate ID, dangling latest, previous == latest, bad last_attempt.
    dup_idx = json.loads(orig_idx_bytes.decode("utf-8"))
    dup_idx["history"].append(copy.deepcopy(dup_idx["history"][0]))
    _tamper_text(idx_path, json.dumps(dup_idx))
    with pytest.raises(OutputGuardError) as ei_dup:
        reader.load_index()
    assert ei_dup.value.code == "ERR_SNAPSHOT_CORRUPTED"

    dangling_idx = json.loads(orig_idx_bytes.decode("utf-8"))
    dangling_idx["latest_valid_snapshot_id"] = "snap_20261223T109999Z_ffffffffffff"
    _tamper_text(idx_path, json.dumps(dangling_idx))
    with pytest.raises(OutputGuardError) as ei_dang:
        reader.load_index()
    assert ei_dang.value.code == "ERR_SNAPSHOT_CORRUPTED"

    same_prev_idx = json.loads(orig_idx_bytes.decode("utf-8"))
    same_prev_idx["previous_valid_snapshot_id"] = same_prev_idx["latest_valid_snapshot_id"]
    _tamper_text(idx_path, json.dumps(same_prev_idx))
    with pytest.raises(OutputGuardError) as ei_prev:
        reader.load_index()
    assert ei_prev.value.code == "ERR_SNAPSHOT_CORRUPTED"

    bad_attempt_idx = json.loads(orig_idx_bytes.decode("utf-8"))
    bad_attempt_idx["last_attempt"]["snapshot_id"] = None
    _tamper_text(idx_path, json.dumps(bad_attempt_idx))
    with pytest.raises(OutputGuardError) as ei_att:
        reader.load_index()
    assert ei_att.value.code == "ERR_SNAPSHOT_CORRUPTED"

    # 4. Payload with schema_version 0.2.1 returns ERR_SNAPSHOT_SCHEMA_UNSUPPORTED (not CORRUPTED).
    v021_payload = json.loads(sb_bytes.decode("utf-8"))
    v021_payload["schema_version"] = "0.2.1"
    v021_bytes = json.dumps(v021_payload, separators=(",", ":")).encode("utf-8")
    _tamper_bytes(store_dir / f"{sb_id}.json", v021_bytes)
    v021_idx = json.loads(orig_idx_bytes.decode("utf-8"))
    for entry in v021_idx["history"]:
        if entry["snapshot_id"] == sb_id:
            entry["sha256"] = sha256_digest(v021_bytes)
            entry["byte_size"] = len(v021_bytes)
    _tamper_text(idx_path, json.dumps(v021_idx))
    with pytest.raises(OutputGuardError) as ei_ver:
        reader.load_snapshot(sb_id, now=t0 + timedelta(minutes=6))
    assert ei_ver.value.code == "ERR_SNAPSHOT_SCHEMA_UNSUPPORTED"


def test_p1_hard_truncation_warnings_and_untruncated_diff_summary_counts(tmp_path: Path) -> None:
    """P1: Hard caps across topology, config, plugin_summary, and compare_snapshots emit WARN_RESPONSE_TRUNCATED."""
    from dsh_inspector.contracts.mcp_tools import (
        CompareSnapshotsInput,
        GetDshTopologyInput,
        GetPluginSummaryInput,
        GetSanitizedConfigInput,
    )
    from dsh_inspector.output_guard import OutputGuard
    from dsh_inspector.snapshot_diff import compute_snapshot_diff_with_warnings
    from dsh_inspector.snapshot_queries import (
        query_compare_snapshots,
        query_dsh_topology,
        query_plugin_summary,
        query_sanitized_config,
    )
    from dsh_inspector.snapshot_store import LoadedSnapshotView

    store_dir = tmp_path / "cap_store"
    store = _make_store(store_dir)
    t0 = datetime(2026, 12, 23, 11, 0, 0, tzinfo=timezone.utc)
    s1_id = "snap_20261223T110000Z_0000000000e1"
    s2_id = "snap_20261223T110500Z_0000000000e2"
    store.persist_snapshot(_load_normal_snap(s1_id, "2026-12-23T11:00:00Z"), now=t0)
    store.persist_snapshot(_load_normal_snap(s2_id, "2026-12-23T11:05:00Z"), now=t0 + timedelta(minutes=5))

    reader = SnapshotReader(store_dir)
    v1 = reader.load_snapshot(s1_id, now=t0 + timedelta(minutes=6))
    v2 = reader.load_snapshot(s2_id, now=t0 + timedelta(minutes=6))
    guard = OutputGuard(max_chars=24000)

    def _clone_snap(snap: Any, **updates: Any) -> Any:
        fields = {f: getattr(snap, f) for f in snap.__class__.model_fields}
        fields.update(updates)
        return snap.model_construct(**fields)

    # 1. get_dsh_topology: >100 bundles and >100 presets each emit WARN_RESPONSE_TRUNCATED.
    b0 = v1.snapshot.bundles[0]
    p0 = v1.snapshot.presets[0]
    many_bundles = [b0.model_copy(update={"bundle_name": f"@f/b-{i:03d}", "order_index": i}) for i in range(105)]
    snap_topo_b = _clone_snap(v1.snapshot, bundles=many_bundles, presets=[p0], plugin_instances=[])
    topo_resp_b = query_dsh_topology(
        LoadedSnapshotView(snapshot=snap_topo_b, meta=v1.meta, warnings=(), index=v1.index),
        GetDshTopologyInput(),
        guard,
    )
    assert topo_resp_b.ok is True and topo_resp_b.envelope.data is not None
    assert len(topo_resp_b.envelope.data.bundles) == 100
    assert any(w.code == "WARN_RESPONSE_TRUNCATED" and "bundles" in w.summary for w in topo_resp_b.envelope.warnings)

    many_presets = [p0.model_copy(update={"preset_id": f"p-{i:03d}", "order": i}) for i in range(105)]
    snap_topo_p = _clone_snap(v1.snapshot, bundles=[b0], presets=many_presets, plugin_instances=[])
    topo_resp_p = query_dsh_topology(
        LoadedSnapshotView(snapshot=snap_topo_p, meta=v1.meta, warnings=(), index=v1.index),
        GetDshTopologyInput(),
        guard,
    )
    assert topo_resp_p.ok is True and topo_resp_p.envelope.data is not None
    assert len(topo_resp_p.envelope.data.presets_roster) == 100
    assert any(w.code == "WARN_RESPONSE_TRUNCATED" and "presets" in w.summary for w in topo_resp_p.envelope.warnings)

    # 2. get_sanitized_config: >64 layers and >50 presets each emit WARN_RESPONSE_TRUNCATED.
    ly0 = v1.snapshot.composition_layers[0]
    many_layers = [ly0.model_copy(update={"layer_id": f"ly-{i:03d}", "layer_order": i}) for i in range(70)]
    snap_cfg_ly = _clone_snap(v1.snapshot, composition_layers=many_layers, presets=[], loader_rows=[])
    cfg_resp_ly = query_sanitized_config(
        LoadedSnapshotView(snapshot=snap_cfg_ly, meta=v1.meta, warnings=(), index=v1.index),
        GetSanitizedConfigInput(scope="all"),
        guard,
    )
    assert cfg_resp_ly.ok is True and cfg_resp_ly.envelope.data is not None
    assert len(cfg_resp_ly.envelope.data.layer_stack) == 64
    assert any(
        w.code == "WARN_RESPONSE_TRUNCATED" and "composition layers" in w.summary
        for w in cfg_resp_ly.envelope.warnings
    )

    slim_presets = [
        p0.model_copy(
            update={
                "preset_id": f"pr-{i:03d}",
                "tool_policy": p0.tool_policy.model_copy(
                    update={
                        "mounted_tool_rows": [],
                        "denied_global_tools": [],
                        "shadowed_tools": [],
                        "include_sources": [],
                        "tool_order": [],
                    }
                ),
            }
        )
        for i in range(55)
    ]
    snap_cfg_pr = _clone_snap(v1.snapshot, composition_layers=[ly0], presets=slim_presets, loader_rows=[])
    cfg_resp_pr = query_sanitized_config(
        LoadedSnapshotView(snapshot=snap_cfg_pr, meta=v1.meta, warnings=(), index=v1.index),
        GetSanitizedConfigInput(scope="all"),
        guard,
    )
    assert cfg_resp_pr.ok is True and cfg_resp_pr.envelope.data is not None
    assert len(cfg_resp_pr.envelope.data.presets_policy) == 50
    assert any(
        w.code == "WARN_RESPONSE_TRUNCATED" and "preset policies" in w.summary
        for w in cfg_resp_pr.envelope.warnings
    )

    # 3. get_plugin_summary: 70 mounted instances -> capped at 64 + WARN_RESPONSE_TRUNCATED.
    inst0 = next(i for i in v1.snapshot.plugin_instances if i.package_name == "@fictional-org/dsh-diagram-helper")
    slim_inst = inst0.model_copy(update={"observation": inst0.observation.model_copy(update={"evidence": []})})
    many_insts = [
        slim_inst.model_copy(
            update={
                "static_instance_key": f"inst:row-{i:03d}",
                "canonical_row_path": f"row-{i:03d}",
            }
        )
        for i in range(70)
    ]
    snap_ps = _clone_snap(v1.snapshot, plugin_instances=many_insts)
    ps_resp = query_plugin_summary(
        LoadedSnapshotView(snapshot=snap_ps, meta=v1.meta, warnings=(), index=v1.index),
        GetPluginSummaryInput(target="@fictional-org/dsh-diagram-helper"),
        guard,
    )
    assert ps_resp.ok is True and ps_resp.envelope.data is not None
    assert 0 < len(ps_resp.envelope.data.mounted_instances) <= 64
    assert any(w.code == "WARN_RESPONSE_TRUNCATED" for w in ps_resp.envelope.warnings)

    # 4. compare_snapshots: 70 added presets & 70 newly incompatible pkgs -> untruncated summary_counts + WARN_RESPONSE_TRUNCATED.
    pkg0 = v2.snapshot.packages[0]
    incompat_pkgs = [
        pkg0.model_copy(
            update={
                "package_key": f"k-{i:03d}",
                "package_name": f"@f/inc-{i:03d}",
                "manifest": pkg0.manifest.model_copy(
                    update={
                        "version_compatibility": pkg0.manifest.version_compatibility.model_copy(
                            update={"status": "incompatible"}
                        )
                    }
                ),
            }
        )
        for i in range(70)
    ]
    snap_base = _clone_snap(v1.snapshot, presets=[], packages=[])
    snap_target = _clone_snap(
        v2.snapshot,
        presets=[p0.model_copy(update={"preset_id": f"np-{i:03d}"}) for i in range(70)],
        packages=incompat_pkgs,
    )
    diff, diff_warns = compute_snapshot_diff_with_warnings(snap_base, snap_target, sections=["version", "presets"])
    assert len(diff.preset_diff.added) == 64
    assert diff.summary_counts.presets_changed == 70
    assert len(diff.version_diff.newly_incompatible) == 64
    assert diff.summary_counts.newly_incompatible_packages == 70
    assert any(w.code == "WARN_RESPONSE_TRUNCATED" and "added presets" in w.summary for w in diff_warns)
    assert any(w.code == "WARN_RESPONSE_TRUNCATED" and "newly incompatible" in w.summary for w in diff_warns)

    # Also verify query_compare_snapshots surfaces those truncation warnings in the envelope.
    views = {
        s1_id: LoadedSnapshotView(snapshot=snap_base, meta=v1.meta, warnings=(), index=v1.index),
        s2_id: LoadedSnapshotView(snapshot=snap_target, meta=v2.meta, warnings=(), index=v2.index),
    }
    cmp_resp = query_compare_snapshots(
        lambda sid: views[sid],
        CompareSnapshotsInput(base_snapshot_id=s1_id, target_snapshot_id=s2_id, sections=["version", "presets"]),
        guard,
    )
    assert cmp_resp.ok is True and cmp_resp.envelope.data is not None
    assert cmp_resp.envelope.data.summary_counts.presets_changed == 70
    assert cmp_resp.envelope.data.summary_counts.newly_incompatible_packages == 70
    assert any(w.code == "WARN_RESPONSE_TRUNCATED" for w in cmp_resp.envelope.warnings)
