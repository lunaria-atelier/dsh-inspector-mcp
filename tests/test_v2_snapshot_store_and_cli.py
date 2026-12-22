"""Atomic SnapshotStore, OutputGuard gate, LKG, retention, CLI snapshot, and leak audit tests."""

from __future__ import annotations

import copy
import errno
import getpass
import json
import os
import re
import stat
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from dsh_inspector.cli import main as cli_main
from dsh_inspector.contracts.common import SafeDiagnostic
from dsh_inspector.contracts.config_models import CollectorProfileConfig, SnapshotStoreConfig
from dsh_inspector.contracts.schema_export import default_frozen_proposal_dir
from dsh_inspector.output_guard import OutputGuardError
from dsh_inspector.snapshot_store import SnapshotStore, SnapshotStoreError

PROPOSAL_DIR = default_frozen_proposal_dir()
EXAMPLES_DIR = PROPOSAL_DIR / "examples"
REPO_ROOT = PROPOSAL_DIR.parents[2]
MOCK_DSH_V2 = REPO_ROOT / "tests" / "fixtures" / "mock_dsh_v2"


def _load_sample_snapshot(
    snapshot_id: str,
    collected_at: str,
    *,
    completeness: str = "full",
) -> dict[str, Any]:
    raw = json.loads((EXAMPLES_DIR / "01-normal-snapshot.json").read_text(encoding="utf-8"))
    raw["header"]["snapshot_id"] = snapshot_id
    raw["header"]["collected_at"] = collected_at
    raw["completeness"] = completeness
    return raw


def _make_store(
    tmp_path: Path,
    *,
    max_snapshots: int = 2,
    max_age_days: int = 7,
    file_mode_octal: str = "0440",
) -> SnapshotStore:
    cfg = SnapshotStoreConfig(
        output_dir=str(tmp_path / "store"),
        ttl_seconds=3600,
        max_snapshots=max_snapshots,
        max_age_days=max_age_days,
        file_mode_octal=file_mode_octal,  # type: ignore[arg-type]
    )
    return SnapshotStore(cfg)


def test_atomic_persist_output_guard_gate_and_permissions(tmp_path: Path) -> None:
    store = _make_store(tmp_path)
    t0 = datetime(2026, 12, 22, 12, 0, 0, tzinfo=timezone.utc)
    snap1 = _load_sample_snapshot("snap_20261222T120000Z_000000000001", "2026-12-22T12:00:00Z")

    # Seed orphan temp file to confirm crash cleanup leaves valid data intact.
    orphan = store.output_dir / ".tmp_crash_999.json"
    orphan.write_text("{partial", encoding="utf-8")
    assert store.cleanup_orphan_temp_files() == 1
    assert not orphan.exists()

    res1 = store.persist_snapshot(snap1, now=t0)
    assert res1.outcome == "succeeded"
    assert res1.snapshot_id == snap1["header"]["snapshot_id"]
    snap_file = store.output_dir / f"{res1.snapshot_id}.json"
    assert snap_file.is_file()
    if os.name == "posix":
        mode = stat.S_IMODE(snap_file.stat().st_mode)
        assert mode == 0o440

    # Inject a mutated snapshot containing a secret canary -> OutputGuard MUST block write and keep LKG!
    bad = copy.deepcopy(snap1)
    bad["header"]["snapshot_id"] = "snap_20261222T120500Z_000000000002"
    bad["loader_rows"][0]["whitelisted_config"]["allowed_fields"]["format"] = "sk-persistGateCanary1234567890"
    res_bad = store.persist_snapshot(bad, now=t0 + timedelta(minutes=5))
    assert res_bad.outcome == "failed_kept_previous"
    assert res_bad.snapshot_id is None
    assert res_bad.error is not None
    assert not (store.output_dir / "snap_20261222T120500Z_000000000002.json").exists()
    assert res_bad.index.latest_valid_snapshot_id == snap1["header"]["snapshot_id"]

    # Loaded view reflects stale_due_to_failed_refresh + warning!
    view = store.load_snapshot(now=t0 + timedelta(minutes=6))
    assert view.meta.freshness == "stale_due_to_failed_refresh"
    assert any(w.code == "WARN_SNAPSHOT_STALE_REFRESH_FAILED" for w in view.warnings)

    # Verify TTL expiration freshness when latest attempt succeeded.
    res_ok2 = store.persist_snapshot(
        _load_sample_snapshot("snap_20261222T121000Z_000000000003", "2026-12-22T12:10:00Z"),
        now=t0 + timedelta(minutes=10),
    )
    assert res_ok2.outcome == "succeeded"
    view_ttl = store.load_snapshot(now=t0 + timedelta(hours=3))
    assert view_ttl.meta.freshness == "stale_ttl_expired"
    assert any(w.code == "WARN_SNAPSHOT_STALE_TTL" for w in view_ttl.warnings)


def test_failed_no_valid_snapshot_and_tamper_and_unsupported_version(tmp_path: Path) -> None:
    store = _make_store(tmp_path)
    idx = store.record_failed_attempt(
        [
            SafeDiagnostic(
                code="ERR_COMPONENT_COLLECTION_FAILED",
                severity="error",
                component="profile_composition",
                logical_target="$DSH_PROFILE",
                summary="Profile manifest unreadable.",
            )
        ]
    )
    assert idx.last_attempt.outcome == "failed_no_valid_snapshot"
    assert idx.latest_valid_snapshot_id is None
    with pytest.raises(OutputGuardError) as ei:
        store.load_snapshot()
    assert ei.value.code == "ERR_SNAPSHOT_UNAVAILABLE"

    # Persist valid snapshot, then tamper bytes on disk -> ERR_SNAPSHOT_CORRUPTED.
    snap = _load_sample_snapshot("snap_20261222T120000Z_abcdef012345", "2026-12-22T12:00:00Z")
    res = store.persist_snapshot(snap)
    snap_path = store.output_dir / f"{res.snapshot_id}.json"
    if os.name == "nt":
        os.chmod(snap_path, stat.S_IREAD | stat.S_IWRITE)
    snap_path.write_text(snap_path.read_text(encoding="utf-8") + " ", encoding="utf-8")
    with pytest.raises(OutputGuardError) as ei2:
        store.load_snapshot(res.snapshot_id)
    assert ei2.value.code == "ERR_SNAPSHOT_CORRUPTED"

    # Unsupported schema_version in index -> ERR_SNAPSHOT_SCHEMA_UNSUPPORTED.
    store.index_path.write_text('{"schema_version":"0.1.0"}', encoding="utf-8")
    with pytest.raises(OutputGuardError) as ei3:
        store.load_index()
    assert ei3.value.code == "ERR_SNAPSHOT_SCHEMA_UNSUPPORTED"


def test_bounded_retention_never_deletes_lkg(tmp_path: Path) -> None:
    store = _make_store(tmp_path, max_snapshots=2, max_age_days=7)
    base_dt = datetime(2026, 12, 22, 12, 0, 0, tzinfo=timezone.utc)

    s_old = _load_sample_snapshot("snap_20261201T120000Z_000000000001", "2026-12-01T12:00:00Z")
    store.persist_snapshot(s_old, now=base_dt - timedelta(days=21))

    # Even if older than max_age_days, LKG stays when it is the latest valid snapshot.
    s_old2 = _load_sample_snapshot("snap_20261202T120000Z_000000000002", "2026-12-02T12:00:00Z")
    r_old2 = store.persist_snapshot(s_old2, now=base_dt)
    assert r_old2.index.latest_valid_snapshot_id == s_old2["header"]["snapshot_id"]
    assert (store.output_dir / f"{s_old2['header']['snapshot_id']}.json").is_file()
    # Earlier expired snapshot was pruned.
    assert not (store.output_dir / f"{s_old['header']['snapshot_id']}.json").exists()

    # Add 3 fresh snapshots -> only max_snapshots=2 remain.
    s1 = _load_sample_snapshot("snap_20261222T100000Z_000000000011", "2026-12-22T10:00:00Z")
    s2 = _load_sample_snapshot("snap_20261222T110000Z_000000000012", "2026-12-22T11:00:00Z")
    s3 = _load_sample_snapshot("snap_20261222T120000Z_000000000013", "2026-12-22T12:00:00Z")
    store.persist_snapshot(s1, now=base_dt)
    store.persist_snapshot(s2, now=base_dt)
    r3 = store.persist_snapshot(s3, now=base_dt)
    assert len(r3.index.history) == 2
    assert r3.index.latest_valid_snapshot_id == s3["header"]["snapshot_id"]
    assert r3.index.previous_valid_snapshot_id == s2["header"]["snapshot_id"]
    assert not (store.output_dir / f"{s1['header']['snapshot_id']}.json").exists()


def test_store_refuses_output_dir_overlapping_dsh_roots(tmp_path: Path) -> None:
    dsh_home = tmp_path / "dsh_home"
    dsh_home.mkdir()
    cfg = SnapshotStoreConfig(
        output_dir=str(dsh_home / "snapshots"),
        ttl_seconds=3600,
        max_snapshots=5,
        max_age_days=7,
        file_mode_octal="0440",
    )
    with pytest.raises(SnapshotStoreError):
        SnapshotStore(cfg, protected_roots=[dsh_home])


def test_cli_snapshot_end_to_end_exit_codes(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    raw = json.loads((PROPOSAL_DIR / "examples" / "08a-valid-collector-config.json").read_text(encoding="utf-8"))
    raw["target"]["dsh_install_path"] = str(MOCK_DSH_V2 / "checkout")
    raw["target"]["dsh_home_path"] = str(MOCK_DSH_V2 / "dsh_home")
    raw["target"]["profile_dir_path"] = str(MOCK_DSH_V2 / "dsh_home" / "profiles" / "web")
    raw["target"]["workspace_paths"] = [
        {
            "workspace_alias": "fictional-plugins-ws",
            "path": str(MOCK_DSH_V2 / "workspaces" / "fictional-plugins-ws"),
        }
    ]
    raw["collection_policy"]["enable_process_probe"] = False
    raw["snapshot_store"]["output_dir"] = str(tmp_path / "cli_snaps")

    cfg_path = tmp_path / "collector.json"
    cfg_path.write_text(json.dumps(raw), encoding="utf-8")

    # 1. Valid snapshot collection -> exit 0 (succeeded, completeness=full when no component errors).
    rc_ok = cli_main(["snapshot", "--config", str(cfg_path), "--json"])
    assert rc_ok == 0
    out_ok = json.loads(capsys.readouterr().out)
    assert out_ok["ok"] is True
    assert out_ok["outcome"] == "succeeded"
    assert out_ok["completeness"] == "full"
    snap_id = out_ok["snapshot_id"]
    assert snap_id is not None

    # 2. Break profile_dir_path -> exit 2, LKG retained (failed_kept_previous).
    broken = copy.deepcopy(raw)
    broken["target"]["profile_dir_path"] = str(tmp_path / "does_not_exist")
    broken_cfg = tmp_path / "collector_broken.json"
    broken_cfg.write_text(json.dumps(broken), encoding="utf-8")
    rc_fail = cli_main(["snapshot", "--config", str(broken_cfg), "--json"])
    assert rc_fail == 2
    out_fail = json.loads(capsys.readouterr().out)
    assert out_fail["ok"] is False
    assert out_fail["outcome"] == "failed_kept_previous"
    assert out_fail["snapshot_id"] is None

    # 3. Legacy v1.0 config rejected -> exit 1.
    rc_legacy = cli_main(["snapshot", "--config", str(REPO_ROOT / "dsh_profile.example.yaml")])
    assert rc_legacy == 1
    _ = capsys.readouterr()

    # Validate CollectorProfileConfig load remained clean and zero host path leaked in JSON.
    CollectorProfileConfig.model_validate(raw)
    assert str(tmp_path) not in json.dumps(out_ok)
    assert str(tmp_path) not in json.dumps(out_fail)


def test_record_failed_attempt_promotes_older_intact_snapshot(tmp_path: Path) -> None:
    store = _make_store(tmp_path, max_snapshots=3, max_age_days=7)
    base_dt = datetime(2026, 12, 22, 12, 0, 0, tzinfo=timezone.utc)

    s1 = _load_sample_snapshot("snap_20261222T100000Z_000000000001", "2026-12-22T10:00:00Z")
    s2 = _load_sample_snapshot("snap_20261222T110000Z_000000000002", "2026-12-22T11:00:00Z")
    store.persist_snapshot(s1, now=base_dt - timedelta(hours=2))
    store.persist_snapshot(s2, now=base_dt - timedelta(hours=1))

    # Corrupt latest snapshot on disk while leaving s1 intact.
    s2_path = store.output_dir / f"{s2['header']['snapshot_id']}.json"
    if os.name == "nt":
        os.chmod(s2_path, stat.S_IREAD | stat.S_IWRITE)
    s2_path.write_text("{corrupt", encoding="utf-8")

    idx = store.record_failed_attempt(
        [
            SafeDiagnostic(
                code="ERR_COMPONENT_COLLECTION_FAILED",
                severity="error",
                component="profile_composition",
                logical_target=None,
                summary="Refresh failed.",
            )
        ],
        attempted_at=base_dt,
    )
    assert idx.last_attempt.outcome == "failed_kept_previous"
    assert idx.latest_valid_snapshot_id == s1["header"]["snapshot_id"]
    assert idx.previous_valid_snapshot_id is None
    assert [e.snapshot_id for e in idx.history] == [s1["header"]["snapshot_id"]]
    assert any(d.code == "ERR_SNAPSHOT_CORRUPTED" for d in idx.last_attempt.errors)
    assert not s2_path.exists()
    assert (store.output_dir / f".corrupt_{s2['header']['snapshot_id']}.json").is_file()
    view = store.load_snapshot(now=base_dt)
    assert view.snapshot.header.snapshot_id == s1["header"]["snapshot_id"]
    assert view.meta.freshness == "stale_due_to_failed_refresh"


def test_cli_snapshot_storage_oserror_records_failure_without_traceback(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    raw = json.loads((PROPOSAL_DIR / "examples" / "08a-valid-collector-config.json").read_text(encoding="utf-8"))
    raw["target"]["dsh_install_path"] = str(MOCK_DSH_V2 / "checkout")
    raw["target"]["dsh_home_path"] = str(MOCK_DSH_V2 / "dsh_home")
    raw["target"]["profile_dir_path"] = str(MOCK_DSH_V2 / "dsh_home" / "profiles" / "web")
    raw["target"]["workspace_paths"] = [
        {
            "workspace_alias": "fictional-plugins-ws",
            "path": str(MOCK_DSH_V2 / "workspaces" / "fictional-plugins-ws"),
        }
    ]
    raw["collection_policy"]["enable_process_probe"] = False
    raw["snapshot_store"]["output_dir"] = str(tmp_path / "cli_snaps_err")
    cfg_path = tmp_path / "collector_err.json"
    cfg_path.write_text(json.dumps(raw), encoding="utf-8")

    # Seed a valid LKG snapshot first.
    assert cli_main(["snapshot", "--config", str(cfg_path), "--json"]) == 0
    first_out = json.loads(capsys.readouterr().out)
    assert first_out["ok"] is True

    # Simulate ENOSPC only when writing snapshot payload (index updates remain writable).
    orig_write = SnapshotStore._atomic_write_bytes

    def _fail_payload_write(self: SnapshotStore, target_path: Path, raw_bytes: bytes, tmp_prefix: str) -> None:
        if target_path.name.startswith("snap_"):
            raise OSError(errno.ENOSPC, f"no space left on {tmp_path}")
        orig_write(self, target_path, raw_bytes, tmp_prefix)

    monkeypatch.setattr(SnapshotStore, "_atomic_write_bytes", _fail_payload_write)
    rc = cli_main(["snapshot", "--config", str(cfg_path), "--json"])
    captured = capsys.readouterr()
    assert rc == 1
    assert "Traceback" not in captured.err
    assert str(tmp_path) not in captured.out
    assert str(tmp_path) not in captured.err
    payload = json.loads(captured.out)
    assert payload["ok"] is False
    assert payload["outcome"] == "failed_kept_previous"
    assert "ERR_COMPONENT_COLLECTION_FAILED" in payload["error_codes"]


def test_no_workstation_path_or_username_leakage_in_phase2_files() -> None:
    patterns: list[tuple[str, re.Pattern[str]]] = [
        ("win_drive_z", re.compile(r"(?i)" + "z:" + r"\\")),
        ("win_users", re.compile(r"(?i)" + "c:\\\\" + "us" + "ers" + r"\\")),
        ("mac_users", re.compile("/" + "Us" + "ers/")),
        ("linux_home", re.compile("/" + "ho" + "me/")),
    ]
    current_user = getpass.getuser().strip()
    if len(current_user) >= 4 and current_user.lower() not in {"user", "root", "test", "admin", "runner"}:
        patterns.append(("current_user", re.compile(r"(?i)\b" + re.escape(current_user) + r"\b")))
    home_leaf = Path.home().name.strip()
    if (
        len(home_leaf) >= 4
        and home_leaf.lower() != current_user.lower()
        and home_leaf.lower() not in {"user", "root", "home", "runner"}
    ):
        patterns.append(("home_dir_leaf", re.compile(r"(?i)\b" + re.escape(home_leaf) + r"\b")))
    forbidden = tuple(patterns)
    targets = [
        REPO_ROOT / "src" / "dsh_inspector" / "safe_reader.py",
        REPO_ROOT / "src" / "dsh_inspector" / "cordis_yaml.py",
        REPO_ROOT / "src" / "dsh_inspector" / "allowlist.py",
        REPO_ROOT / "src" / "dsh_inspector" / "process_probe.py",
        REPO_ROOT / "src" / "dsh_inspector" / "native_collector.py",
        REPO_ROOT / "src" / "dsh_inspector" / "snapshot_store.py",
        REPO_ROOT / "src" / "dsh_inspector" / "cli.py",
        REPO_ROOT / "tests" / "test_v2_posix_fs_stdlib.py",
        REPO_ROOT / "tests" / "test_v2_safe_reader_and_yaml.py",
        REPO_ROOT / "tests" / "test_v2_native_collector_and_security.py",
        REPO_ROOT / "tests" / "test_v2_snapshot_store_and_cli.py",
        *sorted(p for p in (MOCK_DSH_V2).rglob("*") if p.is_file()),
    ]
    hits: list[str] = []
    for path in targets:
        text = path.read_text(encoding="utf-8")
        for lineno, line in enumerate(text.splitlines(), start=1):
            for label, pat in forbidden:
                if pat.search(line):
                    hits.append(f"{path.relative_to(REPO_ROOT).as_posix()}:{lineno} ({label})")
    assert not hits, f"Workstation leakage detected: {hits}"
