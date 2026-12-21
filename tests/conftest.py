"""Shared pytest fixtures for dsh-inspector-mcp tests."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from dsh_inspector.discover import discover_profile, write_discovered_profile
from dsh_inspector.profile import DshProfile, load_profile

MOCK_DSH_SRC = Path(__file__).resolve().parent / "fixtures" / "mock_dsh"


@pytest.fixture()
def mock_dsh_root() -> Path:
    assert MOCK_DSH_SRC.is_dir(), f"Missing fixture directory: {MOCK_DSH_SRC}"
    return MOCK_DSH_SRC


@pytest.fixture()
def mock_profile_path(mock_dsh_root: Path, tmp_path: Path) -> Path:
    report = discover_profile(mock_dsh_root)
    out_path = tmp_path / "dsh_profile.yaml"
    write_discovered_profile(report, out_path, dsh_root=mock_dsh_root)
    return out_path


@pytest.fixture()
def mock_profile(mock_profile_path: Path) -> DshProfile:
    return load_profile(mock_profile_path)


@pytest.fixture()
def git_mock_dsh(mock_dsh_root: Path, tmp_path: Path) -> Path:
    """Copy mock_dsh into tmp_path, initialize git, and introduce a dirty secret diff."""
    repo_dir = tmp_path / "git_dsh"
    shutil.copytree(mock_dsh_root, repo_dir)

    def _git(*args: str) -> None:
        subprocess.run(
            ["git", "-C", str(repo_dir), *args],
            check=True,
            capture_output=True,
            text=True,
        )

    _git("init", "-b", "main")
    _git("config", "user.email", "test@example.com")
    _git("config", "user.name", "Test User")
    _git("add", ".")
    _git("commit", "-m", "Initial mock commit")

    # Modify a tracked file with a fake secret to verify is_dirty=True with ZERO diff leakage.
    cfg_file = repo_dir / "config" / "dsh.yaml"
    cfg_file.write_text(
        cfg_file.read_text(encoding="utf-8")
        + '\n# DIFF_ONLY_SECRET=sk-gitdiffsecret1234567890abcdef\n',
        encoding="utf-8",
    )
    return repo_dir
