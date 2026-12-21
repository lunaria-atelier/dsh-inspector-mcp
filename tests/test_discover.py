"""Tests for read-only directory discovery and draft profile generation."""

from __future__ import annotations

from pathlib import Path

import pytest

from dsh_inspector.discover import discover_profile, write_discovered_profile
from dsh_inspector.profile import load_profile
from dsh_inspector.safe_reader import SecurityViolationError


def test_discover_finds_layout_and_excludes_sensitive_files(
    mock_dsh_root: Path,
    tmp_path: Path,
) -> None:
    report = discover_profile(mock_dsh_root)
    out_file = tmp_path / "generated_profile.yaml"
    write_discovered_profile(report, out_file, dsh_root=mock_dsh_root)

    text = out_file.read_text(encoding="utf-8")
    profile = load_profile(out_file)

    assert "config/dsh.yaml" in report.detected_core_configs
    assert any("plugins" == r.path and r.source == "builtin" for r in profile.plugins.roots)
    assert any("ext_plugins" == r.path and r.source == "external" for r in profile.plugins.roots)
    assert "plugins/router_guard" in report.detected_plugins
    assert "plugins/daily_schedule" in report.detected_plugins
    assert "ext_plugins/legacy_webhook" in report.detected_plugins
    assert "logs/dsh.log" in report.detected_logs
    assert "state/heartbeat_status.json" in report.detected_heartbeats
    assert "prompts/system_base.md" in report.detected_prompt_templates

    # Every sensitive decoy must be excluded from core_configs and listed for human review.
    assert "config/secrets.yaml" not in report.detected_core_configs
    assert ".env" not in report.detected_core_configs
    sensitive_blob = "\n".join(report.detected_sensitive_paths)
    for decoy in (".env", "config/secrets.yaml", "certs/", "data/memory.sqlite", "memory/", "chat_history/"):
        assert decoy in sensitive_blob
    # Secret CONTENTS must never appear in the generated profile file.
    for leaked_value in ("sk-dotenvsecret", "SuperSecretPassword123!", "FAKE-TEST-PRIVATE-KEY"):
        assert leaked_value not in text


def test_discover_refuses_writing_inside_dsh_root(mock_dsh_root: Path) -> None:
    report = discover_profile(mock_dsh_root)
    with pytest.raises(SecurityViolationError):
        write_discovered_profile(
            report,
            mock_dsh_root / "dsh_profile.yaml",
            dsh_root=mock_dsh_root,
        )
