"""Tests for v0.2.0 split configuration loaders (CollectorProfileConfig & McpServerConfig)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml

from dsh_inspector.config import (
    ConfigError,
    LegacyConfigMigrationError,
    load_collector_profile_config,
    load_mcp_server_config,
    resolve_server_api_key,
)
from dsh_inspector.contracts.schema_export import default_frozen_proposal_dir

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
