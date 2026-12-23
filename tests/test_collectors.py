"""Tests for all 5 collectors, envelope truncation, CLI dryrun, and Streamable HTTP E2E."""

from __future__ import annotations

import asyncio
import json
import socket
import threading
import time
from pathlib import Path

import httpx
import pytest
import uvicorn
from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client

from dsh_inspector.cli import main as cli_main
from dsh_inspector.collectors import (
    build_envelope,
    collect_plugin_summary,
    collect_prompt_pipeline,
    collect_runtime_health,
    collect_sanitized_config,
    collect_topology,
)
from dsh_inspector.config import InspectorConfig
from dsh_inspector.contracts.config_models import McpServerConfig, SnapshotStoreConfig
from dsh_inspector.contracts.schema_export import default_frozen_proposal_dir
from dsh_inspector.discover import discover_profile, write_discovered_profile
from dsh_inspector.profile import DshProfile, load_profile
from dsh_inspector.safe_reader import SafeReader
from dsh_inspector.server import create_app
from dsh_inspector.snapshot_store import SnapshotStore

EXPECTED_TOOLS = {
    "get_dsh_topology",
    "get_sanitized_config",
    "get_prompt_pipeline",
    "get_runtime_health",
    "get_plugin_summary",
}
EXPECTED_V2_TOOLS = EXPECTED_TOOLS | {"list_snapshots", "compare_snapshots"}

DECOY_SECRETS = (
    "sk-dotenvsecret1234567890abcdef",
    "sk-coreprovidersecret1234567890abcd",
    "sk-prompttoken1234567890abcdef",
    "sk-logsecretkey1234567890abcdef",
    "sk-gitdiffsecret1234567890abcdef",
    "SuperSecretPassword123!",
    "RedisPass99",
    "CorpPass123",
    "aB9kL2mN8pQ4rS7tU1vW5xY3zC6dE0fG8hJ2",
    "9f8e7d6c-feishu-secret-token-12345",
    "AbCdEfGhIjKlMnOpQrStUvWxYz123456",
    "whsec_legacyWebhookSigningSecret123456789",
    "cb_tok_super_secret_9876543210abcdef",
    "PRIVATE_USER_HEARTBEAT_DECOY_DO_NOT_LEAK",
    "PRIVATE_CHAT_TEXT_IN_LOG",
    "NEVER_EXPORT_DEFAULT_SECRET",
    "MUST_BE_EXCLUDED_BY_WHITELIST",
    "MUST_BE_EXCLUDED_CORE_SECRET_98765",
    "SSN_12345",
)


def _assert_no_decoys(obj: object) -> None:
    blob = json.dumps(obj, ensure_ascii=False)
    for decoy in DECOY_SECRETS:
        assert decoy not in blob, f"Decoy secret leaked: {decoy}"


def test_topology_and_git_dirty_without_diff_leakage(
    git_mock_dsh: Path,
    tmp_path: Path,
) -> None:
    report = discover_profile(git_mock_dsh)
    profile_path = tmp_path / "profile.yaml"
    write_discovered_profile(report, profile_path, dsh_root=git_mock_dsh)
    profile = load_profile(profile_path)
    reader = SafeReader(dsh_root=git_mock_dsh, extra_blacklist=profile.extra_blacklist)

    data, _ = collect_topology(reader, profile)
    assert data["core"]["version"] == "1.4.2"
    git_info = data["core"]["git"]
    assert git_info is not None
    assert git_info["branch"] == "main"
    assert len(git_info["commit"]) >= 6
    assert git_info["is_dirty"] is True
    assert "config/dsh.yaml" in git_info["dirty_files"]
    _assert_no_decoys(data)

    plugins = {p["name"]: p for p in data["plugins"]}
    assert set(plugins.keys()) == {"router_guard", "daily_schedule", "legacy_webhook"}
    assert plugins["router_guard"]["enabled"] is True
    assert plugins["router_guard"]["source"] == "builtin"
    assert plugins["daily_schedule"]["enabled"] is True
    assert plugins["legacy_webhook"]["enabled"] is False
    assert plugins["legacy_webhook"]["source"] == "external"


def test_topology_without_git_does_not_climb_to_parent_repo(
    mock_dsh_root: Path,
    mock_profile: DshProfile,
) -> None:
    reader = SafeReader(dsh_root=mock_dsh_root, extra_blacklist=mock_profile.extra_blacklist)
    data, warnings = collect_topology(reader, mock_profile)
    # mock_dsh sits inside the viperfish git repo, so topology MUST report git=None.
    assert data["core"]["git"] is None
    assert any(".git" in w for w in warnings)


def test_sanitized_config_all_core_and_plugin_scopes(
    mock_dsh_root: Path,
    mock_profile: DshProfile,
) -> None:
    reader = SafeReader(dsh_root=mock_dsh_root, extra_blacklist=mock_profile.extra_blacklist)

    all_data, _ = collect_sanitized_config(reader, mock_profile, scope="all")
    assert all_data["core_configs"]
    core_cfg = all_data["core_configs"][0]
    assert "internal_notes" in core_cfg["omitted_keys"]
    assert "master_gateway_secret" in core_cfg["omitted_keys"]
    assert core_cfg["config"]["max_tokens"] == 8192
    assert core_cfg["config"]["providers"]["deepseek"]["backup_key"] == "[EMPTY]"
    assert core_cfg["config"]["providers"]["deepseek"]["base_url"].startswith("[REDACTED_URL:")

    rg_data, _ = collect_sanitized_config(reader, mock_profile, scope="router_guard")
    assert list(rg_data["plugin_configs"].keys()) == ["router_guard"]
    rg_cfg = rg_data["plugin_configs"]["router_guard"][0]["config"]
    assert rg_cfg["max_tokens"] == 4096
    assert rg_cfg["auth_mode"] == "bearer"
    assert rg_cfg["hotkey"] == "Ctrl+Shift+R"
    assert rg_cfg["empty_token"] == "[EMPTY]"
    assert rg_cfg["runtime_sig"].startswith("[REDACTED:high_entropy, len=")
    assert rg_cfg["redis_dsn"].startswith("[REDACTED_URL:redis://redis.internal:6379")

    _assert_no_decoys(all_data)
    _assert_no_decoys(rg_data)


def test_prompt_pipeline_metadata_vs_summary_runtime_switch(
    mock_dsh_root: Path,
    mock_profile_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("PROMPT_MODE", "metadata")
    cfg = InspectorConfig.from_env(
        dsh_root_override=mock_dsh_root,
        profile_path_override=mock_profile_path,
    )
    profile = load_profile(mock_profile_path)
    reader = SafeReader(dsh_root=mock_dsh_root, extra_blacklist=profile.extra_blacklist)

    meta_data, meta_warn = collect_prompt_pipeline(
        reader, profile, prompt_mode=cfg.get_active_prompt_mode()
    )
    assert meta_data["prompt_mode"] == "metadata"
    assert meta_data["confidence"] == "static_inferred"
    assert any("dynamic" in w.lower() for w in meta_warn)
    assert any(h["hook_name"] == "inject_core_identity" for h in meta_data["hooks"])
    base_tpl = next(t for t in meta_data["templates"] if t["file"] == "prompts/system_base.md")
    assert len(base_tpl["sections"]) == 3
    assert all("summary" not in sec for sec in base_tpl["sections"])
    assert sum(sec["token_share_pct"] for sec in base_tpl["sections"]) == pytest.approx(100.0, abs=0.2)

    # Runtime switch without reinstantiating config
    monkeypatch.setenv("PROMPT_MODE", "summary")
    summary_data, _ = collect_prompt_pipeline(
        reader, profile, prompt_mode=cfg.get_active_prompt_mode()
    )
    assert summary_data["prompt_mode"] == "summary"
    base_tpl_s = next(t for t in summary_data["templates"] if t["file"] == "prompts/system_base.md")
    assert "summary" in base_tpl_s["sections"][0]
    assert "[REDACTED:configured," in base_tpl_s["sections"][0]["summary"]
    _assert_no_decoys(meta_data)
    _assert_no_decoys(summary_data)


def test_runtime_health_lines_clamp_heartbeat_and_log_scrubbing(
    mock_dsh_root: Path,
    mock_profile: DshProfile,
) -> None:
    reader = SafeReader(dsh_root=mock_dsh_root, extra_blacklist=mock_profile.extra_blacklist)

    data, warnings = collect_runtime_health(reader, mock_profile, lines=500, level="WARN")
    assert data["logs"]["requested_lines"] == 200
    assert any("200" in w for w in warnings)
    assert data["logs"]["returned_lines"] > 0
    assert all(entry["level"] in {"WARN", "ERROR", "CRITICAL", "FATAL"} for entry in data["logs"]["entries"])

    assert data["heartbeats"]
    hb = data["heartbeats"][0]
    assert hb["stripped_chat_fields"] >= 1
    assert "last_user_message" not in hb["status"]
    assert hb["status"]["callback_token"].startswith("[REDACTED:configured,")

    _assert_no_decoys(data)


def test_plugin_summary_tree_depth_readme_cap_and_exports(
    mock_dsh_root: Path,
    mock_profile: DshProfile,
) -> None:
    reader = SafeReader(dsh_root=mock_dsh_root, extra_blacklist=mock_profile.extra_blacklist)
    data, warnings = collect_plugin_summary(reader, mock_profile, "router_guard")

    # Tree capped at 2 levels (sub/ and sub/level2/ allowed; level3/deep.py excluded)
    assert "sub/" in data["directory_tree"]
    assert "sub/level2/" in data["directory_tree"]
    assert all("deep.py" not in entry for entry in data["directory_tree"])

    # README capped at 3,000 chars
    assert data["readme"]["truncated"] is True
    assert len(data["readme"]["content"]) == 3_000
    assert any("3000" in w for w in warnings)

    # Exports omit secret default literals
    export_names = {e["name"] for e in data["exports"]}
    assert {"RouterGuard", "inject_routing_hint", "calculate_budget"} <= export_names
    _assert_no_decoys(data)


def test_envelope_truncation_enforces_max_chars() -> None:
    huge = {"items": ["x" * 400 for _ in range(100)]}
    env = build_envelope(huge, warnings=[], max_chars=12_000)
    serialized = json.dumps(env, ensure_ascii=False, separators=(",", ":"))
    assert env["truncated"] is True
    assert len(serialized) <= 12_000
    assert any("truncated" in w.lower() for w in env["warnings"])


def test_cli_dryrun_passes_zero_leak_check(
    mock_dsh_root: Path,
    mock_profile_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    rc = cli_main(
        [
            "dryrun",
            "--dsh-root",
            str(mock_dsh_root),
            "--profile",
            str(mock_profile_path),
            "--json",
        ]
    )
    assert rc == 0
    out = capsys.readouterr().out
    payload = json.loads(out)
    assert payload["leak_audit_passed"] is True
    assert set(payload["tools"].keys()) == EXPECTED_TOOLS
    _assert_no_decoys(payload)


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


@pytest.mark.asyncio
async def test_streamable_http_mcp_end_to_end(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("NO_PROXY", "127.0.0.1,localhost")
    monkeypatch.delenv("HTTP_PROXY", raising=False)
    monkeypatch.delenv("ALL_PROXY", raising=False)

    examples_dir = default_frozen_proposal_dir() / "examples"
    sample_snap = json.loads((examples_dir / "01-normal-snapshot.json").read_text(encoding="utf-8"))
    store_dir = tmp_path / "e2e_store"
    store = SnapshotStore(
        SnapshotStoreConfig(
            output_dir=str(store_dir),
            ttl_seconds=3600,
            max_snapshots=5,
            max_age_days=7,
            file_mode_octal="0440",
        )
    )
    snap_id = sample_snap["header"]["snapshot_id"]
    assert store.persist_snapshot(sample_snap).outcome == "succeeded"

    port = _find_free_port()
    token = "e2e-test-bearer-token-987654"
    cfg = McpServerConfig.model_validate(
        {
            "schema_version": "0.2.0",
            "config_kind": "mcp_server",
            "mode": "snapshot",
            "allow_live_mode": False,
            "host": "127.0.0.1",
            "port": port,
            "auth": {
                "api_key_env": "INSPECTOR_API_KEY",
                "min_key_length": 24,
                "fail_closed": True,
            },
            "snapshot_reader": {
                "snapshot_dir": str(store_dir),
                "max_response_chars": 12000,
                "reject_corrupted": True,
            },
        }
    )
    app = create_app(cfg, environ={"INSPECTOR_API_KEY": token})
    uv_config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error")
    server = uvicorn.Server(uv_config)
    server.install_signal_handlers = lambda: None  # type: ignore[method-assign]
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()

    url = f"http://127.0.0.1:{port}/mcp"
    try:
        # Wait until server binds and responds with 401 on unauthenticated request.
        deadline = time.time() + 10.0
        async with httpx.AsyncClient(trust_env=False) as http_client:
            while time.time() < deadline:
                try:
                    resp = await http_client.post(url, json={})
                    if resp.status_code == 401:
                        break
                except httpx.ConnectError:
                    await asyncio.sleep(0.1)
            else:
                pytest.fail("Uvicorn test server failed to start within 10s.")

        headers = {"Authorization": f"Bearer {token}"}
        async with streamablehttp_client(url, headers=headers) as (read_stream, write_stream, _):
            async with ClientSession(read_stream, write_stream) as session:
                init_result = await session.initialize()
                assert init_result.serverInfo.name == "dsh-inspector-mcp"

                tools_result = await session.list_tools()
                tool_names = {t.name for t in tools_result.tools}
                assert tool_names == EXPECTED_V2_TOOLS

                calls = [
                    ("get_dsh_topology", {}),
                    ("get_sanitized_config", {"scope": "summary"}),
                    ("get_prompt_pipeline", {}),
                    ("get_runtime_health", {"limit": 20, "min_level": "WARN"}),
                    ("get_plugin_summary", {"target": "@fictional-org/dsh-diagram-helper"}),
                    ("list_snapshots", {"limit": 10}),
                    (
                        "compare_snapshots",
                        {"base_snapshot_id": snap_id, "target_snapshot_id": snap_id},
                    ),
                ]
                for name, arguments in calls:
                    result = await session.call_tool(name, arguments=arguments)
                    assert result.isError is not True
                    assert result.content
                    raw_text = result.content[0].text
                    assert len(raw_text) <= 12_000
                    envelope = json.loads(raw_text)
                    assert envelope["ok"] is True
                    assert envelope["tool"] == name
                    assert envelope["truncation"]["serialized_chars"] == len(raw_text)
                    _assert_no_decoys(envelope)

                # Verify traversal call returns structured v0.2.0 error envelope without leaking data.
                bad = await session.call_tool("get_plugin_summary", arguments={"target": "../.env"})
                bad_env = json.loads(bad.content[0].text)
                assert bad_env["ok"] is False
                assert bad_env["error"]["code"] == "ERR_INVALID_PARAMETER"
                _assert_no_decoys(bad_env)
    finally:
        server.should_exit = True
        thread.join(timeout=5)
