"""Tests for v0.2.0 split configuration loaders (CollectorProfileConfig & McpServerConfig)."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest
import yaml
from jsonschema import Draft202012Validator
from pydantic import ValidationError
from referencing import Registry, Resource

from dsh_inspector.config import (
    ConfigError,
    InspectorConfig,
    LegacyConfigMigrationError,
    load_collector_profile_config,
    load_mcp_server_config,
    resolve_server_api_key,
)
from dsh_inspector.contracts import (
    SCHEMA_BASE_URI,
    CollectorProfileConfig,
    McpServerConfig,
)
from dsh_inspector.contracts.schema_export import (
    SCHEMA_FILENAMES,
    default_frozen_proposal_dir,
    export_all_schemas,
)

EXAMPLES_DIR = default_frozen_proposal_dir() / "examples"
NEGATIVE_DIR = EXAMPLES_DIR / "negative"
REPO_ROOT = default_frozen_proposal_dir().parents[2]


def test_load_valid_collector_and_server_configs_json_and_yaml(tmp_path: Path) -> None:
    col_raw = json.loads((EXAMPLES_DIR / "08a-valid-collector-config.json").read_text(encoding="utf-8"))
    srv_raw = json.loads((EXAMPLES_DIR / "08b-valid-server-config.json").read_text(encoding="utf-8"))

    # JSON inputs
    col_json = tmp_path / "collector.json"
    srv_json = tmp_path / "server.json"
    col_json.write_text(json.dumps(col_raw), encoding="utf-8")
    srv_json.write_text(json.dumps(srv_raw), encoding="utf-8")

    col_cfg = load_collector_profile_config(col_json)
    srv_cfg = load_mcp_server_config(srv_json, environ={"INSPECTOR_API_KEY": "a" * 24}, require_api_key=True)
    assert col_cfg.config_kind == "collector_profile"
    assert col_cfg.target.dsh_home_policy.read_plugin_data_dirs is False
    assert col_cfg.diagnostics_policy.forbid_dsh_home_content_reads is True
    assert col_cfg.collection_policy.enable_log_digest_scan is False
    assert srv_cfg.config_kind == "mcp_server"
    assert srv_cfg.mode == "snapshot"
    assert "live_target_config_path" not in srv_cfg.model_dump(by_alias=True)

    # YAML inputs
    col_yaml = tmp_path / "collector.yaml"
    srv_yaml = tmp_path / "server.yaml"
    col_yaml.write_text(yaml.safe_dump(col_raw), encoding="utf-8")
    srv_yaml.write_text(yaml.safe_dump(srv_raw), encoding="utf-8")
    assert load_collector_profile_config(col_yaml).target.profile_name == "web"
    assert load_mcp_server_config(srv_yaml).port == 8765


def test_reject_unsafe_server_config_and_mode_boundaries(tmp_path: Path) -> None:
    neg_path = NEGATIVE_DIR / "neg-05-unsafe-server-config.json"
    with pytest.raises(ConfigError):
        load_mcp_server_config(neg_path)

    base = json.loads((EXAMPLES_DIR / "08b-valid-server-config.json").read_text(encoding="utf-8"))

    # snapshot mode MUST NOT contain live_target_config_path.
    bad_snap = dict(base)
    bad_snap["live_target_config_path"] = "/opt/fictional/collector.yaml"
    p_bad_snap = tmp_path / "bad_snap.json"
    p_bad_snap.write_text(json.dumps(bad_snap), encoding="utf-8")
    with pytest.raises(ConfigError):
        load_mcp_server_config(p_bad_snap)

    # live mode requires allow_live_mode=true, loopback host, and live_target_config_path.
    good_live = dict(base)
    good_live["mode"] = "live"
    good_live["allow_live_mode"] = True
    good_live["host"] = "127.0.0.1"
    good_live["live_target_config_path"] = "/opt/fictional/collector.yaml"
    p_good_live = tmp_path / "good_live.json"
    p_good_live.write_text(json.dumps(good_live), encoding="utf-8")
    assert load_mcp_server_config(p_good_live).mode == "live"

    bad_live_host = dict(good_live)
    bad_live_host["host"] = "0.0.0.0"
    p_bad_host = tmp_path / "bad_live_host.json"
    p_bad_host.write_text(json.dumps(bad_live_host), encoding="utf-8")
    with pytest.raises(ConfigError):
        load_mcp_server_config(p_bad_host)

    # Unknown typo field rejected (extra="forbid").
    typo = dict(base)
    typo["extra_blacklists"] = ["secrets/**"]
    p_typo = tmp_path / "typo.json"
    p_typo.write_text(json.dumps(typo), encoding="utf-8")
    with pytest.raises(ConfigError, match="extra_blacklists"):
        load_mcp_server_config(p_typo)


def test_legacy_v1_profile_rejected_without_modification() -> None:
    legacy_path = REPO_ROOT / "dsh_profile.example.yaml"
    before = legacy_path.read_bytes()
    with pytest.raises(LegacyConfigMigrationError, match="collector_profile"):
        load_collector_profile_config(legacy_path)
    with pytest.raises(LegacyConfigMigrationError, match="mcp_server"):
        load_mcp_server_config(legacy_path)
    assert legacy_path.read_bytes() == before


def test_resolve_server_api_key_enforces_min_length_fail_closed() -> None:
    srv_cfg = load_mcp_server_config(EXAMPLES_DIR / "08b-valid-server-config.json")
    with pytest.raises(ConfigError, match="INSPECTOR_API_KEY"):
        resolve_server_api_key(srv_cfg, environ={})
    with pytest.raises(ConfigError, match="INSPECTOR_API_KEY"):
        resolve_server_api_key(srv_cfg, environ={"INSPECTOR_API_KEY": "   "})
    with pytest.raises(ConfigError, match=">= 24"):
        resolve_server_api_key(srv_cfg, environ={"INSPECTOR_API_KEY": "short-key-123"})
    token = "k" * 24
    assert resolve_server_api_key(srv_cfg, environ={"INSPECTOR_API_KEY": token}) == token


def test_missing_required_default_fields_rejected_three_way(tmp_path: Path) -> None:
    proposal_dir = default_frozen_proposal_dir()
    frozen_docs = {
        fn: json.loads((proposal_dir / "schemas" / fn).read_text(encoding="utf-8"))
        for fn in SCHEMA_FILENAMES
    }
    exported_docs = export_all_schemas()

    def _reg(docs: dict[str, dict[str, Any]]) -> Registry[Any]:
        reg: Registry[Any] = Registry(retrieve=lambda uri: (_ for _ in ()).throw(RuntimeError(uri)))
        for doc in docs.values():
            reg = reg.with_resource(doc["$id"], Resource.from_contents(doc))
        return reg

    frozen_reg = _reg(frozen_docs)
    exported_reg = _reg(exported_docs)

    def _delete_path(obj: dict[str, Any], field_path: tuple[str, ...]) -> None:
        cur: dict[str, Any] = obj
        for seg in field_path[:-1]:
            cur = cur[seg]
        del cur[field_path[-1]]

    server_base = json.loads((EXAMPLES_DIR / "08b-valid-server-config.json").read_text(encoding="utf-8"))
    server_fields: tuple[tuple[str, ...], ...] = (
        ("mode",),
        ("allow_live_mode",),
        ("host",),
        ("port",),
        ("auth", "min_key_length"),
        ("snapshot_reader", "max_response_chars"),
    )
    server_wrapper = {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$ref": f"{SCHEMA_BASE_URI}/profile-and-config.schema.json#/$defs/McpServerConfig",
    }
    for fpath in server_fields:
        mutated = copy.deepcopy(server_base)
        _delete_path(mutated, fpath)
        assert list(Draft202012Validator(server_wrapper, registry=frozen_reg).iter_errors(mutated)), fpath
        assert list(Draft202012Validator(server_wrapper, registry=exported_reg).iter_errors(mutated)), fpath
        with pytest.raises(ValidationError):
            McpServerConfig.model_validate(mutated)
        cfg_file = tmp_path / f"srv_missing_{'_'.join(fpath)}.json"
        cfg_file.write_text(json.dumps(mutated), encoding="utf-8")
        with pytest.raises(ConfigError):
            load_mcp_server_config(cfg_file)

    collector_base = json.loads((EXAMPLES_DIR / "08a-valid-collector-config.json").read_text(encoding="utf-8"))
    collector_fields: tuple[tuple[str, ...], ...] = (
        ("collection_policy", "enable_git_probe"),
        ("collection_policy", "enable_process_probe"),
        ("collection_policy", "enable_log_digest_scan"),
        ("collection_policy", "max_file_bytes"),
        ("collection_policy", "max_files_scanned"),
        ("collection_policy", "max_scan_depth"),
        ("collection_policy", "max_total_bytes"),
        ("collection_policy", "max_duration_seconds"),
        ("diagnostics_policy", "allow_readme_excerpts"),
        ("diagnostics_policy", "allow_prompt_summaries"),
        ("diagnostics_policy", "allow_structured_error_categories"),
        ("snapshot_store", "ttl_seconds"),
        ("snapshot_store", "max_snapshots"),
        ("snapshot_store", "max_age_days"),
        ("snapshot_store", "file_mode_octal"),
    )
    collector_wrapper = {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$ref": f"{SCHEMA_BASE_URI}/profile-and-config.schema.json#/$defs/CollectorProfileConfig",
    }
    for fpath in collector_fields:
        mutated = copy.deepcopy(collector_base)
        _delete_path(mutated, fpath)
        assert list(Draft202012Validator(collector_wrapper, registry=frozen_reg).iter_errors(mutated)), fpath
        assert list(Draft202012Validator(collector_wrapper, registry=exported_reg).iter_errors(mutated)), fpath
        with pytest.raises(ValidationError):
            CollectorProfileConfig.model_validate(mutated)
        cfg_file = tmp_path / f"col_missing_{'_'.join(fpath)}.json"
        cfg_file.write_text(json.dumps(mutated), encoding="utf-8")
        with pytest.raises(ConfigError):
            load_collector_profile_config(cfg_file)


def test_inspector_config_max_response_chars_upper_and_lower_bounds(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for invalid in ("499", "24001", "50000"):
        monkeypatch.setenv("INSPECTOR_MAX_RESPONSE_CHARS", invalid)
        with pytest.raises(ConfigError, match="500 and 24000"):
            InspectorConfig.from_env()

    for valid in ("500", "24000"):
        monkeypatch.setenv("INSPECTOR_MAX_RESPONSE_CHARS", valid)
        cfg = InspectorConfig.from_env()
        assert cfg.max_response_chars == int(valid)

    with pytest.raises(ConfigError, match="500 and 24000"):
        InspectorConfig(max_response_chars=499)
    with pytest.raises(ConfigError, match="500 and 24000"):
        InspectorConfig(max_response_chars=24_001)
    assert InspectorConfig(max_response_chars=24_000).max_response_chars == 24_000
