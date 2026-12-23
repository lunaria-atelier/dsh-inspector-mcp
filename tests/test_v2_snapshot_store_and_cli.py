"""Atomic SnapshotStore, OutputGuard gate, LKG, retention, CLI snapshot, and leak audit tests."""

from __future__ import annotations

import copy
import errno
import getpass
import json
import os
import re
import socket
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


def _tamper_file(path: Path, content: str) -> None:
    orig_mode = stat.S_IMODE(path.stat().st_mode)
    if os.name == "posix":
        os.chmod(path, orig_mode | stat.S_IWUSR)
    else:
        os.chmod(path, stat.S_IREAD | stat.S_IWRITE)
    try:
        path.write_text(content, encoding="utf-8")
    finally:
        os.chmod(path, orig_mode)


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
    _tamper_file(snap_path, snap_path.read_text(encoding="utf-8") + " ")
    with pytest.raises(OutputGuardError) as ei2:
        store.load_snapshot(res.snapshot_id)
    assert ei2.value.code == "ERR_SNAPSHOT_CORRUPTED"

    # Unsupported schema_version in index -> ERR_SNAPSHOT_SCHEMA_UNSUPPORTED.
    _tamper_file(store.index_path, '{"schema_version":"0.1.0"}')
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
    _tamper_file(s2_path, "{corrupt")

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


def test_record_failed_attempt_scrubs_corrupted_older_history_when_latest_intact(tmp_path: Path) -> None:
    store = _make_store(tmp_path, max_snapshots=3, max_age_days=7)
    base_dt = datetime(2026, 12, 22, 12, 0, 0, tzinfo=timezone.utc)

    s1 = _load_sample_snapshot("snap_20261222T090000Z_000000000001", "2026-12-22T09:00:00Z")
    s2 = _load_sample_snapshot("snap_20261222T100000Z_000000000002", "2026-12-22T10:00:00Z")
    s3 = _load_sample_snapshot("snap_20261222T110000Z_000000000003", "2026-12-22T11:00:00Z")
    s1_id = s1["header"]["snapshot_id"]
    s2_id = s2["header"]["snapshot_id"]
    s3_id = s3["header"]["snapshot_id"]
    store.persist_snapshot(s1, now=base_dt - timedelta(hours=3))
    store.persist_snapshot(s2, now=base_dt - timedelta(hours=2))
    store.persist_snapshot(s3, now=base_dt - timedelta(hours=1))

    # Corrupt middle entry s2 while keeping latest (s3) and oldest (s1) intact.
    s2_path = store.output_dir / f"{s2_id}.json"
    _tamper_file(s2_path, "{corrupt")

    fail_diag = SafeDiagnostic(
        code="ERR_COMPONENT_COLLECTION_FAILED",
        severity="error",
        component="profile_composition",
        logical_target=None,
        summary="Refresh failed.",
    )
    idx = store.record_failed_attempt([fail_diag], attempted_at=base_dt)
    assert idx.last_attempt.outcome == "failed_kept_previous"
    assert idx.latest_valid_snapshot_id == s3_id
    assert idx.previous_valid_snapshot_id == s1_id
    assert [e.snapshot_id for e in idx.history] == [s3_id, s1_id]
    assert any(d.code == "ERR_SNAPSHOT_CORRUPTED" and d.logical_target == s2_id for d in idx.last_attempt.errors)
    assert not s2_path.exists()
    assert (store.output_dir / f".corrupt_{s2_id}.json").is_file()

    latest_view = store.load_snapshot(idx.latest_valid_snapshot_id, now=base_dt)
    assert latest_view.snapshot.header.snapshot_id == s3_id
    assert latest_view.meta.freshness == "stale_due_to_failed_refresh"
    prev_view = store.load_snapshot(idx.previous_valid_snapshot_id, now=base_dt)
    assert prev_view.snapshot.header.snapshot_id == s1_id

    # Now also corrupt s1 while s3 remains intact -> previous becomes None and history shrinks to [s3].
    s1_path = store.output_dir / f"{s1_id}.json"
    _tamper_file(s1_path, "{corrupt")
    idx2 = store.record_failed_attempt([fail_diag], attempted_at=base_dt + timedelta(minutes=1))
    assert idx2.last_attempt.outcome == "failed_kept_previous"
    assert idx2.latest_valid_snapshot_id == s3_id
    assert idx2.previous_valid_snapshot_id is None
    assert [e.snapshot_id for e in idx2.history] == [s3_id]
    assert any(d.code == "ERR_SNAPSHOT_CORRUPTED" and d.logical_target == s1_id for d in idx2.last_attempt.errors)
    assert not s1_path.exists()
    assert (store.output_dir / f".corrupt_{s1_id}.json").is_file()


def test_persist_snapshot_filters_and_quarantines_corrupted_old_latest_and_history(tmp_path: Path) -> None:
    base_dt = datetime(2026, 12, 22, 12, 0, 0, tzinfo=timezone.utc)
    s1 = _load_sample_snapshot("snap_20261222T090000Z_000000000011", "2026-12-22T09:00:00Z")
    s2 = _load_sample_snapshot("snap_20261222T100000Z_000000000012", "2026-12-22T10:00:00Z")
    s3 = _load_sample_snapshot("snap_20261222T110000Z_000000000013", "2026-12-22T11:00:00Z")
    s1_id = s1["header"]["snapshot_id"]
    s2_id = s2["header"]["snapshot_id"]
    s3_id = s3["header"]["snapshot_id"]

    # Sub-case A: 2-snapshot repro where old latest s1 is corrupted before persisting s2.
    store_a = _make_store(tmp_path / "case_a", max_snapshots=2, max_age_days=7)
    store_a.persist_snapshot(s1, now=base_dt - timedelta(hours=2))
    s1_path_a = store_a.output_dir / f"{s1_id}.json"
    _tamper_file(s1_path_a, "{corrupt")
    res_a = store_a.persist_snapshot(s2, now=base_dt - timedelta(hours=1))
    assert res_a.outcome == "succeeded"
    assert res_a.index.latest_valid_snapshot_id == s2_id
    assert res_a.index.previous_valid_snapshot_id is None
    assert [e.snapshot_id for e in res_a.index.history] == [s2_id]
    assert not s1_path_a.exists()
    assert (store_a.output_dir / f".corrupt_{s1_id}.json").is_file()
    assert any(d.code == "ERR_SNAPSHOT_CORRUPTED" and d.logical_target == s1_id for d in res_a.index.last_attempt.errors)

    # Sub-case B: max_snapshots=2 with corrupted old latest s2 preserves intact older s1.
    store_b = _make_store(tmp_path / "case_b", max_snapshots=2, max_age_days=7)
    store_b.persist_snapshot(s1, now=base_dt - timedelta(hours=3))
    store_b.persist_snapshot(s2, now=base_dt - timedelta(hours=2))
    s2_path_b = store_b.output_dir / f"{s2_id}.json"
    _tamper_file(s2_path_b, "{corrupt")
    res_b = store_b.persist_snapshot(s3, now=base_dt - timedelta(hours=1))
    assert res_b.outcome == "succeeded"
    assert res_b.index.latest_valid_snapshot_id == s3_id
    assert res_b.index.previous_valid_snapshot_id == s1_id
    assert [e.snapshot_id for e in res_b.index.history] == [s3_id, s1_id]
    assert not s2_path_b.exists()
    assert (store_b.output_dir / f".corrupt_{s2_id}.json").is_file()
    assert any(d.code == "ERR_SNAPSHOT_CORRUPTED" and d.logical_target == s2_id for d in res_b.index.last_attempt.errors)
    prev_view_b = store_b.load_snapshot(res_b.index.previous_valid_snapshot_id, now=base_dt)
    assert prev_view_b.snapshot.header.snapshot_id == s1_id

    # Sub-case C: corrupted older entry s1 while old latest s2 remains intact.
    store_c = _make_store(tmp_path / "case_c", max_snapshots=3, max_age_days=7)
    store_c.persist_snapshot(s1, now=base_dt - timedelta(hours=3))
    store_c.persist_snapshot(s2, now=base_dt - timedelta(hours=2))
    s1_path_c = store_c.output_dir / f"{s1_id}.json"
    _tamper_file(s1_path_c, "{corrupt")
    res_c = store_c.persist_snapshot(s3, now=base_dt - timedelta(hours=1))
    assert res_c.outcome == "succeeded"
    assert res_c.index.latest_valid_snapshot_id == s3_id
    assert res_c.index.previous_valid_snapshot_id == s2_id
    assert [e.snapshot_id for e in res_c.index.history] == [s3_id, s2_id]
    assert not s1_path_c.exists()
    assert (store_c.output_dir / f".corrupt_{s1_id}.json").is_file()
    assert any(d.code == "ERR_SNAPSHOT_CORRUPTED" and d.logical_target == s1_id for d in res_c.index.last_attempt.errors)
    prev_view_c = store_c.load_snapshot(res_c.index.previous_valid_snapshot_id, now=base_dt)
    assert prev_view_c.snapshot.header.snapshot_id == s2_id


def test_persist_snapshot_rolls_back_new_file_when_index_write_fails(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    store = _make_store(tmp_path, max_snapshots=3, max_age_days=7)
    base_dt = datetime(2026, 12, 22, 12, 0, 0, tzinfo=timezone.utc)
    s1 = _load_sample_snapshot("snap_20261222T100000Z_000000000021", "2026-12-22T10:00:00Z")
    s2 = _load_sample_snapshot("snap_20261222T110000Z_000000000022", "2026-12-22T11:00:00Z")
    s1_id = s1["header"]["snapshot_id"]
    s2_id = s2["header"]["snapshot_id"]

    res1 = store.persist_snapshot(s1, now=base_dt - timedelta(hours=1))
    assert res1.outcome == "succeeded"
    assert res1.index.latest_valid_snapshot_id == s1_id

    orig_write = SnapshotStore._atomic_write_bytes

    def _fail_index_write(self: SnapshotStore, target_path: Path, raw_bytes: bytes, tmp_prefix: str) -> None:
        if target_path.name == "index.json":
            raise OSError(errno.ENOSPC, "index disk full")
        orig_write(self, target_path, raw_bytes, tmp_prefix)

    monkeypatch.setattr(SnapshotStore, "_atomic_write_bytes", _fail_index_write)
    with pytest.raises(OSError):
        store.persist_snapshot(s2, now=base_dt)

    assert not (store.output_dir / f"{s2_id}.json").exists()
    assert not list(store.output_dir.glob(".tmp_*"))
    assert (store.output_dir / f"{s1_id}.json").is_file()
    idx = store.load_index()
    assert idx.latest_valid_snapshot_id == s1_id
    assert [e.snapshot_id for e in idx.history] == [s1_id]
    view = store.load_snapshot(now=base_dt)
    assert view.snapshot.header.snapshot_id == s1_id


def test_cleanup_unreferenced_snapshots_reclaims_crash_orphans_and_preserves_referenced_and_corrupt(
    tmp_path: Path,
) -> None:
    base_dt = datetime(2026, 12, 22, 12, 0, 0, tzinfo=timezone.utc)
    s1 = _load_sample_snapshot("snap_20261222T100000Z_000000000031", "2026-12-22T10:00:00Z")
    s2 = _load_sample_snapshot("snap_20261222T110000Z_000000000032", "2026-12-22T11:00:00Z")
    s1_id = s1["header"]["snapshot_id"]
    s2_id = s2["header"]["snapshot_id"]

    # Sub-case A: orphan crash snapshot removed; referenced s1 and .corrupt_* preserved.
    store = _make_store(tmp_path / "case_a", max_snapshots=3, max_age_days=7)
    store.persist_snapshot(s1, now=base_dt - timedelta(hours=1))
    orphan_a = store.output_dir / "snap_20261222T123000Z_deadbeef0001.json"
    orphan_a.write_text("{}", encoding="utf-8")
    os.chmod(orphan_a, 0o440 if os.name == "posix" else stat.S_IREAD)
    corrupt_keep = store.output_dir / ".corrupt_snap_20261222T110000Z_000000000099.json"
    corrupt_keep.write_text("{corrupt", encoding="utf-8")

    assert store.cleanup_unreferenced_snapshots() == 1
    assert not orphan_a.exists()
    assert (store.output_dir / f"{s1_id}.json").is_file()
    assert corrupt_keep.is_file()

    # Sub-case B: fail-safe when index.json exists with unsupported schema version.
    _tamper_file(store.index_path, '{"schema_version":"0.1.0"}')
    orphan_b = store.output_dir / "snap_20261222T124000Z_deadbeef0002.json"
    orphan_b.write_text("{}", encoding="utf-8")
    assert store.cleanup_unreferenced_snapshots() == 0
    assert (store.output_dir / f"{s1_id}.json").is_file()
    assert orphan_b.is_file()

    # Sub-case C: persist_snapshot automatically sweeps unreferenced snap_*.json after index commit.
    store_c = _make_store(tmp_path / "sweep", max_snapshots=3, max_age_days=7)
    store_c.persist_snapshot(s1, now=base_dt - timedelta(hours=1))
    orphan_c = store_c.output_dir / "snap_20261222T125000Z_deadbeef0003.json"
    orphan_c.write_text("{}", encoding="utf-8")
    os.chmod(orphan_c, 0o440 if os.name == "posix" else stat.S_IREAD)

    res_c = store_c.persist_snapshot(s2, now=base_dt)
    assert res_c.outcome == "succeeded"
    assert [e.snapshot_id for e in res_c.index.history] == [s2_id, s1_id]
    assert not orphan_c.exists()


def test_persist_snapshot_same_id_retry_preserves_old_payload_on_index_failure_and_skips_identical(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    base_dt = datetime(2026, 12, 22, 12, 0, 0, tzinfo=timezone.utc)
    s1_id = "snap_20261222T100000Z_000000000041"
    s1 = _load_sample_snapshot(s1_id, "2026-12-22T10:00:00Z")
    s1_retry = _load_sample_snapshot(s1_id, "2026-12-22T10:05:00Z")
    orig_write = SnapshotStore._atomic_write_bytes

    def _fail_index_write(self: SnapshotStore, target_path: Path, raw_bytes: bytes, tmp_prefix: str) -> None:
        if target_path.name == "index.json":
            raise OSError(errno.ENOSPC, "index disk full")
        orig_write(self, target_path, raw_bytes, tmp_prefix)

    # Sub-case A: hard-link backup restores prior payload when index write fails.
    store_a = _make_store(tmp_path / "case_a", max_snapshots=3, max_age_days=7)
    store_a.persist_snapshot(s1, now=base_dt - timedelta(hours=1))
    with monkeypatch.context() as m:
        m.setattr(SnapshotStore, "_atomic_write_bytes", _fail_index_write)
        with pytest.raises(OSError):
            store_a.persist_snapshot(s1_retry, now=base_dt)

    assert not list(store_a.output_dir.glob(".tmp_*"))
    assert store_a.load_index().latest_valid_snapshot_id == s1_id
    view_a = store_a.load_snapshot(s1_id, now=base_dt)
    assert view_a.snapshot.header.collected_at == "2026-12-22T10:00:00Z"
    if os.name == "posix":
        assert stat.S_IMODE((store_a.output_dir / f"{s1_id}.json").stat().st_mode) == 0o440

    # Sub-case B: in-memory prior_bytes fallback restores payload when os.link fails.
    store_b = _make_store(tmp_path / "case_b", max_snapshots=3, max_age_days=7)
    store_b.persist_snapshot(s1, now=base_dt - timedelta(hours=1))

    def _deny_link(src: Any, dst: Any, *args: Any, **kwargs: Any) -> None:
        raise OSError(errno.EPERM, "hard link disabled")

    with monkeypatch.context() as m:
        m.setattr(os, "link", _deny_link)
        m.setattr(SnapshotStore, "_atomic_write_bytes", _fail_index_write)
        with pytest.raises(OSError):
            store_b.persist_snapshot(s1_retry, now=base_dt)

    assert not list(store_b.output_dir.glob(".tmp_*"))
    view_b = store_b.load_snapshot(s1_id, now=base_dt)
    assert view_b.snapshot.header.collected_at == "2026-12-22T10:00:00Z"

    # Sub-case C: identical bytes for an indexed snapshot_id skip payload overwrite.
    store_c = _make_store(tmp_path / "case_c", max_snapshots=3, max_age_days=7)
    store_c.persist_snapshot(s1, now=base_dt - timedelta(hours=1))
    written_targets: list[str] = []

    def _record_write(self: SnapshotStore, target_path: Path, raw_bytes: bytes, tmp_prefix: str) -> None:
        written_targets.append(target_path.name)
        orig_write(self, target_path, raw_bytes, tmp_prefix)

    with monkeypatch.context() as m:
        m.setattr(SnapshotStore, "_atomic_write_bytes", _record_write)
        res_same = store_c.persist_snapshot(copy.deepcopy(s1), now=base_dt)
    assert res_same.outcome == "succeeded"
    assert f"{s1_id}.json" not in written_targets
    assert "index.json" in written_targets

    written_fail_targets: list[str] = []

    def _record_and_fail_index(self: SnapshotStore, target_path: Path, raw_bytes: bytes, tmp_prefix: str) -> None:
        written_fail_targets.append(target_path.name)
        if target_path.name == "index.json":
            raise OSError(errno.ENOSPC, "index disk full")
        orig_write(self, target_path, raw_bytes, tmp_prefix)

    with monkeypatch.context() as m:
        m.setattr(SnapshotStore, "_atomic_write_bytes", _record_and_fail_index)
        with pytest.raises(OSError):
            store_c.persist_snapshot(copy.deepcopy(s1), now=base_dt)
    assert f"{s1_id}.json" not in written_fail_targets
    view_c = store_c.load_snapshot(s1_id, now=base_dt)
    assert view_c.snapshot.header.collected_at == "2026-12-22T10:00:00Z"

    # Sub-case D: indexed entry exists but its old payload is missing.
    store_d = _make_store(tmp_path / "case_d", max_snapshots=3, max_age_days=7)
    store_d.persist_snapshot(s1, now=base_dt - timedelta(hours=1))
    missing_path = store_d.output_dir / f"{s1_id}.json"
    if os.name != "posix":
        os.chmod(missing_path, stat.S_IREAD | stat.S_IWRITE)
    missing_path.unlink()
    with monkeypatch.context() as m:
        m.setattr(SnapshotStore, "_atomic_write_bytes", _fail_index_write)
        with pytest.raises(OSError):
            store_d.persist_snapshot(s1_retry, now=base_dt)
    assert not missing_path.exists()
    assert store_d.load_index().latest_valid_snapshot_id == s1_id


def _build_workstation_leak_patterns(
    current_user: str,
    home_path: Path,
    hostname: str,
) -> tuple[tuple[str, re.Pattern[str]], ...]:
    patterns: list[tuple[str, re.Pattern[str]]] = [
        ("win_drive_z", re.compile(r"(?i)" + "z:" + r"[\\/]")),
        ("win_users", re.compile(r"(?i)[A-Za-z]:[\\/]" + "us" + "ers" + r"[\\/]")),
        ("mac_users", re.compile("/" + "Us" + "ers/")),
        ("linux_home", re.compile("/" + "ho" + "me/")),
    ]
    posix_home = home_path.as_posix().rstrip("/")
    if len(posix_home) >= 4 and posix_home.lower() not in {"/root", "/home", "/tmp", "/var"}:
        patterns.append(
            (
                "home_path_posix",
                re.compile(re.escape(posix_home) + r"(?=$|[\\/\"'`\s,;)\]}])", re.IGNORECASE),
            )
        )
    native_home = str(home_path).rstrip("\\/")
    if (
        native_home != posix_home
        and len(native_home) >= 4
        and native_home.lower() not in {"/root", "/home", "/tmp", "/var"}
    ):
        patterns.append(
            (
                "home_path_native",
                re.compile(re.escape(native_home) + r"(?=$|[\\/\"'`\s,;)\]}])", re.IGNORECASE),
            )
        )

    user_tokens: list[str] = []
    for candidate in (current_user.strip(), home_path.name.strip()):
        if len(candidate) >= 3 and candidate.lower() not in {t.lower() for t in user_tokens}:
            user_tokens.append(candidate)

    clean_host = hostname.strip()
    check_host = len(clean_host) >= 3 and clean_host.lower() not in {"localhost", "example", "example.com"}

    for tok in user_tokens:
        esc_tok = re.escape(tok)
        patterns.append(
            (
                "tilde_user",
                re.compile(rf"(?i)(?<![A-Za-z0-9_.-])~{esc_tok}[\\/]"),
            )
        )
        patterns.append(
            (
                "user_env_assign",
                re.compile(rf"(?i)\b(?:USER|USERNAME|LOGNAME)\s*[:=]\s*['\"]?{esc_tok}(?=$|['\"\s,;])"),
            )
        )
        if check_host:
            patterns.append(
                (
                    "user_at_host",
                    re.compile(
                        rf"(?i)(?<![A-Za-z0-9_.-]){esc_tok}@{re.escape(clean_host)}(?![A-Za-z0-9_.-])"
                    ),
                )
            )
    return tuple(patterns)


def test_workstation_leak_patterns_do_not_false_positive_on_common_runner_usernames() -> None:
    sim_user = "ag" + "ent"
    sim_host = "ci-linux-01"
    sim_home = Path("/" + "ho" + "me/" + sim_user)
    patterns = _build_workstation_leak_patterns(sim_user, sim_home, sim_host)

    benign_lines = [
        "dsh-agent-preset",
        "agent_id = 'ok'",
        "my_agent",
        "~/alice/tool",
        "'C:" + "Us" + "ers\\\\alice\\\\tool'",
    ]
    for line in benign_lines:
        matched = [label for label, pat in patterns if pat.search(line)]
        assert not matched, f"Unexpected match for benign line {line!r}: {matched}"

    leak_lines = [
        "/" + "ho" + "me/" + sim_user + "/dsh",
        f"~{sim_user}/.dsh",
        f"USER={sim_user}",
        f"{sim_user}@{sim_host}",
        "C:\\" + "Us" + "ers\\" + sim_user + "\\dsh",
    ]
    for line in leak_lines:
        matched = [label for label, pat in patterns if pat.search(line)]
        assert matched, f"Expected workstation leak pattern to catch {line!r}"


def test_no_workstation_path_or_username_leakage_in_phase2_files() -> None:
    forbidden = _build_workstation_leak_patterns(
        getpass.getuser(),
        Path.home(),
        socket.gethostname(),
    )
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


def test_snapshot_store_preserves_history_on_transient_payload_read_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    base_dt = datetime(2026, 12, 22, 12, 0, 0, tzinfo=timezone.utc)
    s1 = _load_sample_snapshot("snap_20261222T100000Z_000000000051", "2026-12-22T10:00:00Z")
    s2 = _load_sample_snapshot("snap_20261222T110000Z_000000000052", "2026-12-22T11:00:00Z")
    store = _make_store(tmp_path, max_snapshots=3, max_age_days=7)
    store.persist_snapshot(s1, now=base_dt - timedelta(hours=1))
    s1_path = store.output_dir / f"{s1['header']['snapshot_id']}.json"
    original_read_bytes = Path.read_bytes

    def _fail_one_payload(path: Path) -> bytes:
        if path == s1_path:
            raise OSError(errno.EACCES, "transient sharing violation")
        return original_read_bytes(path)

    monkeypatch.setattr(Path, "read_bytes", _fail_one_payload)
    result = store.persist_snapshot(s2, now=base_dt)

    assert [entry.snapshot_id for entry in result.index.history] == [
        s2["header"]["snapshot_id"],
        s1["header"]["snapshot_id"],
    ]
    assert s1_path.is_file()
    assert not (store.output_dir / f".corrupt_{s1['header']['snapshot_id']}.json").exists()


def test_snapshot_store_cleanup_is_fail_safe_without_index_and_after_corrupt_index(tmp_path: Path) -> None:
    base_dt = datetime(2026, 12, 22, 12, 0, 0, tzinfo=timezone.utc)
    s1 = _load_sample_snapshot("snap_20261222T100000Z_000000000061", "2026-12-22T10:00:00Z")
    s2 = _load_sample_snapshot("snap_20261222T110000Z_000000000062", "2026-12-22T11:00:00Z")
    store = _make_store(tmp_path, max_snapshots=3, max_age_days=7)
    store.persist_snapshot(s1, now=base_dt - timedelta(hours=1))
    s1_path = store.output_dir / f"{s1['header']['snapshot_id']}.json"

    if os.name != "posix":
        os.chmod(store.index_path, stat.S_IREAD | stat.S_IWRITE)
    store.index_path.unlink()
    assert store.cleanup_unreferenced_snapshots() == 0
    assert s1_path.is_file()

    store.persist_snapshot(s1, now=base_dt - timedelta(hours=1))
    _tamper_file(store.index_path, '{"schema_version":"0.1.0"}')
    assert store.cleanup_unreferenced_snapshots() == 0
    result = store.persist_snapshot(s2, now=base_dt)
    assert result.outcome == "succeeded"
    # The persist path must not reclaim old payloads after replacing an unreadable index.
    assert s1_path.is_file()


def test_snapshot_store_bounds_corrupt_quarantine_retention(tmp_path: Path) -> None:
    base_dt = datetime(2026, 12, 22, 12, 0, 0, tzinfo=timezone.utc)
    s1 = _load_sample_snapshot("snap_20261222T100000Z_000000000071", "2026-12-22T10:00:00Z")
    store = _make_store(tmp_path, max_snapshots=2, max_age_days=1)
    store.persist_snapshot(s1, now=base_dt)
    corrupt_paths = [
        store.output_dir / f".corrupt_snap_20261222T0{hour}0000Z_00000000007{index}.json"
        for index, hour in enumerate((8, 9, 10), start=1)
    ]
    for path in corrupt_paths:
        path.write_text("{corrupt", encoding="utf-8")
    old_ts = base_dt.timestamp() - (2 * 86_400)
    os.utime(corrupt_paths[0], (old_ts, old_ts))

    store.cleanup_unreferenced_snapshots()

    remaining = sorted(path.name for path in store.output_dir.glob(".corrupt_*.json"))
    assert len(remaining) == 2
    assert corrupt_paths[0].name not in remaining
