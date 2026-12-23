"""Security boundary tests: path isolation, unbypassable blacklist, fail-closed auth, and 401."""

from __future__ import annotations

import json
import os
from pathlib import Path

import httpx
import pytest

from dsh_inspector.cli import main as cli_main
from dsh_inspector.collectors import (
    InvalidParameterError,
    collect_plugin_summary,
    collect_sanitized_config,
)
from dsh_inspector.config import ConfigError, InspectorConfig, LegacyConfigMigrationError
from dsh_inspector.contracts.config_models import McpServerConfig
from dsh_inspector.profile import CoreConfigSpec, DshProfile, PluginsSpec, PluginRootSpec
from dsh_inspector.safe_reader import BlacklistedPathError, PathEscapeError, SafeReader
from dsh_inspector.server import create_app


def _make_server_cfg(snapshot_dir: Path) -> McpServerConfig:
    return McpServerConfig.model_validate(
        {
            "schema_version": "0.2.0",
            "config_kind": "mcp_server",
            "mode": "snapshot",
            "allow_live_mode": False,
            "host": "127.0.0.1",
            "port": 8765,
            "auth": {
                "api_key_env": "INSPECTOR_API_KEY",
                "min_key_length": 24,
                "fail_closed": True,
            },
            "snapshot_reader": {
                "snapshot_dir": str(snapshot_dir),
                "max_response_chars": 12000,
                "reject_corrupted": True,
            },
        }
    )


def test_safe_reader_blocks_traversal_and_absolute_escape(mock_dsh_root: Path, tmp_path: Path) -> None:
    outside = tmp_path / "outside.txt"
    outside.write_text("SECRET_OUTSIDE", encoding="utf-8")
    reader = SafeReader(dsh_root=mock_dsh_root)

    with pytest.raises(PathEscapeError):
        reader.read_text("../outside.txt")
    with pytest.raises(PathEscapeError):
        reader.read_text("../../etc/passwd")
    with pytest.raises(PathEscapeError):
        reader.read_text(outside)
    with pytest.raises(PathEscapeError):
        reader.read_text("config/dsh.yaml\x00.txt")


def test_safe_reader_blocks_symlink_escape_and_alias(tmp_path: Path) -> None:
    dsh = tmp_path / "dsh"
    dsh.mkdir()
    outside = tmp_path / "outside_secret.txt"
    outside.write_text("OUTSIDE_SECRET", encoding="utf-8")
    env_file = dsh / ".env"
    env_file.write_text("API_KEY=sk-symlinksecret1234567890", encoding="utf-8")

    escape_link = dsh / "escape.txt"
    alias_link = dsh / "safe_alias.yaml"
    try:
        os.symlink(outside, escape_link)
        os.symlink(env_file, alias_link)
    except OSError:
        pytest.skip("Symlink creation not permitted in this Windows environment")

    reader = SafeReader(dsh_root=dsh)
    with pytest.raises(PathEscapeError):
        reader.read_text("escape.txt")
    with pytest.raises(BlacklistedPathError):
        reader.read_text("safe_alias.yaml")


@pytest.mark.parametrize(
    "forbidden_rel",
    [
        ".env",
        "config/secrets.yaml",
        "certs/server.key",
        "data/memory.sqlite",
        "memory/private_memory.md",
        "chat_history/dialog_001.json",
    ],
)
def test_hardcoded_blacklist_cannot_be_bypassed_by_profile(
    mock_dsh_root: Path,
    forbidden_rel: str,
) -> None:
    # Deliberately misconfigure profile to include every sensitive decoy file.
    malicious_profile = DshProfile(
        core_configs=CoreConfigSpec(globs=[forbidden_rel, "config/dsh.yaml"]),
        plugins=PluginsSpec(roots=[PluginRootSpec(path="plugins", source="builtin")]),
    )
    reader = SafeReader(dsh_root=mock_dsh_root, extra_blacklist=malicious_profile.extra_blacklist)

    with pytest.raises(BlacklistedPathError):
        reader.read_text(forbidden_rel)

    cfg_data, _ = collect_sanitized_config(reader, malicious_profile, scope="core")
    serialized = json.dumps(cfg_data, ensure_ascii=False)
    for leak in (
        "sk-dotenvsecret",
        "SuperSecretPassword123!",
        "FAKE-TEST-PRIVATE-KEY",
        "FAKE_PRIVATE_MEMORY_CONTENT",
        "SECRET_MEMORY_DECOY_TEXT",
        "PRIVATE_IM_CHAT_DECOY_MESSAGE",
    ):
        assert leak not in serialized


def test_tool_parameter_traversal_rejected(mock_dsh_root: Path, mock_profile: DshProfile) -> None:
    reader = SafeReader(dsh_root=mock_dsh_root, extra_blacklist=mock_profile.extra_blacklist)

    with pytest.raises(InvalidParameterError):
        collect_plugin_summary(reader, mock_profile, "../.env")
    with pytest.raises(InvalidParameterError):
        collect_plugin_summary(reader, mock_profile, "router_guard/../../.env")
    with pytest.raises(InvalidParameterError):
        collect_plugin_summary(reader, mock_profile, "nonexistent_plugin")

    with pytest.raises(InvalidParameterError):
        collect_sanitized_config(reader, mock_profile, "../../etc/passwd")
    with pytest.raises(InvalidParameterError):
        collect_sanitized_config(reader, mock_profile, "../.env")
    with pytest.raises(InvalidParameterError):
        collect_sanitized_config(reader, mock_profile, "unknown_scope")


def test_fail_closed_without_api_key(
    mock_dsh_root: Path,
    mock_profile_path: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("INSPECTOR_API_KEY", raising=False)
    srv_cfg = _make_server_cfg(tmp_path / "snapshots")

    # Missing, blank, and too-short keys must all fail closed.
    for env in ({}, {"INSPECTOR_API_KEY": "   "}, {"INSPECTOR_API_KEY": "too-short-key"}):
        with pytest.raises(ConfigError, match="INSPECTOR_API_KEY"):
            create_app(srv_cfg, environ=env)

    # Legacy InspectorConfig passed directly to create_app must be rejected.
    legacy_cfg = InspectorConfig(
        dsh_root=mock_dsh_root,
        profile_path=mock_profile_path,
        api_key="a" * 32,
    )
    with pytest.raises(LegacyConfigMigrationError):
        create_app(legacy_cfg)  # type: ignore[arg-type]

    # Legacy CLI flags must fail closed with migration instructions.
    rc_legacy = cli_main(
        [
            "serve",
            "--dsh-root",
            str(mock_dsh_root),
            "--profile",
            str(mock_profile_path),
        ]
    )
    assert rc_legacy == 1

    # Valid v0.2.0 config without INSPECTOR_API_KEY fails closed.
    cfg_file = tmp_path / "mcp_server.json"
    cfg_file.write_text(srv_cfg.model_dump_json(by_alias=True), encoding="utf-8")
    rc_no_key = cli_main(["serve", "--config", str(cfg_file)])
    assert rc_no_key == 1


@pytest.mark.asyncio
async def test_http_bearer_auth_returns_401(tmp_path: Path) -> None:
    srv_cfg = _make_server_cfg(tmp_path / "snapshots")
    app = create_app(srv_cfg, environ={"INSPECTOR_API_KEY": "super-secret-inspector-token-2026"})
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8765") as client:
        r_missing = await client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "initialize"})
        assert r_missing.status_code == 401
        assert r_missing.headers.get("www-authenticate") == "Bearer"

        r_scheme = await client.post(
            "/mcp",
            headers={"Authorization": "Basic dXNlcjpwYXNz"},
            json={"jsonrpc": "2.0", "id": 1, "method": "initialize"},
        )
        assert r_scheme.status_code == 401

        r_wrong = await client.post(
            "/mcp",
            headers={"Authorization": "Bearer wrong-token"},
            json={"jsonrpc": "2.0", "id": 1, "method": "initialize"},
        )
        assert r_wrong.status_code == 401
