"""Phase 2 reliability convergence (R-A, N-C, N-F, N-D), concurrency, templates & leak audit."""

from __future__ import annotations

import copy
import errno
import getpass
import json
import os
import plistlib
import re
import socket
import stat
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

import dsh_inspector.snapshot_store as ss_mod
from dsh_inspector.cli import main as cli_main
from dsh_inspector.config import load_collector_profile_config, load_mcp_server_config
from dsh_inspector.contracts.common import SafeDiagnostic
from dsh_inspector.contracts.config_models import SnapshotStoreConfig
from dsh_inspector.contracts.mcp_tools import GetDshTopologyInput, ListSnapshotsInput
from dsh_inspector.contracts.schema_export import default_frozen_proposal_dir
from dsh_inspector.output_guard import OutputGuard, OutputGuardError
from dsh_inspector.snapshot_queries import query_dsh_topology, query_list_snapshots
from dsh_inspector.snapshot_store import (
    SnapshotReader,
    SnapshotStore,
    SnapshotStoreLockError,
    SnapshotStoreLockTimeoutError,
)

PROPOSAL_DIR = default_frozen_proposal_dir()
EXAMPLES_DIR = PROPOSAL_DIR / "examples"
REPO_ROOT = PROPOSAL_DIR.parents[2]


def _load_sample(snap_id: str, collected_at: str, *, extra_rows: int = 0) -> dict[str, Any]:
    raw = json.loads((EXAMPLES_DIR / "01-normal-snapshot.json").read_text(encoding="utf-8"))
    raw["header"]["snapshot_id"] = snap_id
    raw["header"]["collected_at"] = collected_at
    if extra_rows > 0:
        template = copy.deepcopy(raw["loader_rows"][0])
        for i in range(extra_rows):
            row = copy.deepcopy(template)
            row["canonical_row_path"] = f"bench-row-{i:04d}"
            row["raw_row_id"] = f"bench-row-{i:04d}"
            row["whitelisted_config"]["allowed_fields"] = {
                "includeHarnessIdentity": True,
                "label": f"fictional-bench-label-{i:04d}-padding",
            }
            raw["loader_rows"].append(row)
    return raw


def _make_store(store_dir: Path, *, max_snapshots: int = 10, lock_timeout_seconds: float = 10.0) -> SnapshotStore:
    return SnapshotStore(
        SnapshotStoreConfig(
            output_dir=str(store_dir),
            ttl_seconds=3600,
            max_snapshots=max_snapshots,
            max_age_days=14,
            file_mode_octal="0440",
        ),
        lock_timeout_seconds=lock_timeout_seconds,
    )


def _tamper_bytes(path: Path, data: bytes, *, preserve_times: tuple[int, int] | None = None) -> None:
    orig_mode = stat.S_IMODE(path.stat().st_mode)
    if os.name == "posix":
        os.chmod(path, orig_mode | stat.S_IWUSR)
    else:
        os.chmod(path, stat.S_IREAD | stat.S_IWRITE)
    try:
        path.write_bytes(data)
        if preserve_times is not None:
            os.utime(path, ns=preserve_times)
    finally:
        os.chmod(path, orig_mode)


def _fail_diag() -> SafeDiagnostic:
    return SafeDiagnostic(
        code="ERR_COMPONENT_COLLECTION_FAILED",
        severity="error",
        component="profile_composition",
        logical_target=None,
        summary="Refresh failed.",
    )


def test_r_a_unreadable_latest_fallback_recovery_and_all_unreadable(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    store_dir = tmp_path / "ra_store"
    store = _make_store(store_dir, max_snapshots=5)
    t0 = datetime(2026, 12, 23, 3, 0, 0, tzinfo=timezone.utc)
    s1_id = "snap_20261223T030000Z_000000000001"
    s2_id = "snap_20261223T030500Z_000000000002"
    s1 = _load_sample(s1_id, "2026-12-23T03:00:00Z")
    s2 = _load_sample(s2_id, "2026-12-23T03:05:00Z")
    store.persist_snapshot(s1, now=t0)
    store.persist_snapshot(s2, now=t0 + timedelta(minutes=5))

    s1_path = store_dir / f"{s1_id}.json"
    s2_path = store_dir / f"{s2_id}.json"
    unreadable_set: set[Path] = {s2_path}
    orig_read = ss_mod._read_regular_file_bytes

    def _inject_io(path: Path, **kwargs: Any) -> tuple[Any, bytes | None]:
        if path in unreadable_set:
            return "io_error", None
        return orig_read(path, **kwargs)

    monkeypatch.setattr(ss_mod, "_read_regular_file_bytes", _inject_io)

    # 1. Read-only SnapshotReader falls back to s1 WITHOUT mutating index.json or quarantining s2.
    index_before = (store_dir / "index.json").read_bytes()
    reader = SnapshotReader(store_dir)
    fallback_view = reader.load_snapshot(None, now=t0 + timedelta(minutes=6))
    assert fallback_view.snapshot.header.snapshot_id == s1_id
    assert fallback_view.meta.freshness == "stale_due_to_failed_refresh"
    assert any(w.code == "WARN_SNAPSHOT_STALE_REFRESH_FAILED" for w in fallback_view.warnings)
    assert (store_dir / "index.json").read_bytes() == index_before
    assert s2_path.is_file()
    assert not list(store_dir.glob(".corrupt_*"))

    # Explicit snapshot_id lookup MUST NOT silently substitute s1 for unreadable s2.
    with pytest.raises(OutputGuardError) as ei_exp:
        reader.load_snapshot(s2_id, now=t0 + timedelta(minutes=6))
    assert ei_exp.value.code == "ERR_SNAPSHOT_UNAVAILABLE"

    # list_snapshots agrees with load_snapshot(None) read-only fallback (including item freshness!).
    ls_resp = query_list_snapshots(reader, ListSnapshotsInput(limit=10), OutputGuard(), now=t0 + timedelta(minutes=6))
    assert ls_resp.ok is True
    assert ls_resp.envelope.data is not None
    assert ls_resp.envelope.snapshot is not None
    assert ls_resp.envelope.data.latest_valid_snapshot_id == s1_id
    assert ls_resp.envelope.snapshot.freshness == "stale_due_to_failed_refresh"
    assert ls_resp.envelope.data.snapshots[0].snapshot_id == s1_id
    assert ls_resp.envelope.data.snapshots[0].freshness == "stale_due_to_failed_refresh"

    # 2. Writer record_failed_attempt promotes verified-intact s1 to LKG while keeping s2 in history!
    idx_after = store.record_failed_attempt([_fail_diag()], attempted_at=t0 + timedelta(minutes=7))
    assert idx_after.last_attempt.outcome == "failed_kept_previous"
    assert idx_after.latest_valid_snapshot_id == s1_id
    assert idx_after.previous_valid_snapshot_id is None
    assert [e.snapshot_id for e in idx_after.history] == [s2_id, s1_id]
    assert not any(d.code == "ERR_SNAPSHOT_CORRUPTED" for d in idx_after.last_attempt.errors)
    assert s2_path.is_file()
    assert not list(store_dir.glob(".corrupt_*"))

    # 3. Restore readability of s2 -> SnapshotReader immediately recovers s2!
    unreadable_set.clear()
    recovered_view = reader.load_snapshot(None, now=t0 + timedelta(minutes=8))
    assert recovered_view.snapshot.header.snapshot_id == s2_id
    assert recovered_view.meta.freshness == "stale_due_to_failed_refresh"

    # 4. All snapshots unreadable -> fail closed with ERR_SNAPSHOT_UNAVAILABLE & history preserved.
    unreadable_set.update({s1_path, s2_path})
    with pytest.raises(OutputGuardError) as ei_all:
        reader.load_snapshot(None, now=t0 + timedelta(minutes=9))
    assert ei_all.value.code == "ERR_SNAPSHOT_UNAVAILABLE"

    idx_none = store.record_failed_attempt([_fail_diag()], attempted_at=t0 + timedelta(minutes=9))
    assert idx_none.last_attempt.outcome == "failed_no_valid_snapshot"
    assert idx_none.latest_valid_snapshot_id is None
    assert [e.snapshot_id for e in idx_none.history] == [s2_id, s1_id]
    assert s1_path.is_file() and s2_path.is_file()


def test_n_c_double_failure_preserves_backup_and_recovers(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    t0 = datetime(2026, 12, 23, 4, 0, 0, tzinfo=timezone.utc)
    s1_id = "snap_20261223T040000Z_000000000011"
    s1 = _load_sample(s1_id, "2026-12-23T04:00:00Z")
    s1_retry = _load_sample(s1_id, "2026-12-23T04:05:00Z")
    orig_write = SnapshotStore._atomic_write_bytes
    orig_replace = os.replace
    orig_read_bytes = Path.read_bytes

    # Case A: prior_bytes is None + index write fails + backup os.replace fails -> .recover_* preserved!
    store_a = _make_store(tmp_path / "nc_a")
    store_a.persist_snapshot(s1, now=t0)
    s1_path_a = store_a.output_dir / f"{s1_id}.json"

    def _fail_idx(self: SnapshotStore, target: Path, raw: bytes, pfx: str) -> None:
        if target.name == "index.json":
            raise OSError(errno.ENOSPC, "index full")
        orig_write(self, target, raw, pfx)

    def _fail_read_once(path: Path) -> bytes:
        if path == s1_path_a:
            raise OSError(errno.EACCES, "transient read error")
        return orig_read_bytes(path)

    def _fail_backup_restore(src: Any, dst: Any) -> None:
        if ".recover_bak_" in str(src) and Path(dst) == s1_path_a:
            raise OSError(errno.EIO, "restore failed")
        orig_replace(src, dst)

    with monkeypatch.context() as m:
        m.setattr(SnapshotStore, "_atomic_write_bytes", _fail_idx)
        m.setattr(Path, "read_bytes", _fail_read_once)
        m.setattr(os, "replace", _fail_backup_restore)
        with pytest.raises(OSError):
            store_a.persist_snapshot(s1_retry, now=t0 + timedelta(minutes=5))

    recover_files = list(store_a.output_dir.glob(".recover_*.json"))
    assert len(recover_files) == 1
    # Cleanup routines MUST NOT delete preserved recovery backup.
    assert store_a.cleanup_orphan_temp_files() == 0
    assert recover_files[0].is_file()
    # Self-healing recovery restores original committed payload.
    assert store_a.recover_pending_backups() == 1
    restored = store_a.load_snapshot(s1_id, now=t0 + timedelta(minutes=6))
    assert restored.snapshot.header.collected_at == "2026-12-23T04:00:00Z"
    assert not list(store_a.output_dir.glob(".recover_*.json"))

    # Case B: prior_bytes present, index write fails, backup os.replace fails AND restore write fails.
    store_b = _make_store(tmp_path / "nc_b")
    store_b.persist_snapshot(s1, now=t0)
    s1_path_b = store_b.output_dir / f"{s1_id}.json"

    def _fail_idx_and_restore(self: SnapshotStore, target: Path, raw: bytes, pfx: str) -> None:
        if target.name == "index.json" or pfx.startswith("restore_"):
            raise OSError(errno.ENOSPC, "disk full")
        orig_write(self, target, raw, pfx)

    def _fail_backup_restore_b(src: Any, dst: Any) -> None:
        if ".recover_bak_" in str(src) and Path(dst) == s1_path_b:
            raise OSError(errno.EIO, "restore failed")
        orig_replace(src, dst)

    with monkeypatch.context() as m:
        m.setattr(SnapshotStore, "_atomic_write_bytes", _fail_idx_and_restore)
        m.setattr(os, "replace", _fail_backup_restore_b)
        with pytest.raises(OSError):
            store_b.persist_snapshot(s1_retry, now=t0 + timedelta(minutes=5))

    assert list(store_b.output_dir.glob(".recover_*.json"))
    # Calling cleanup_unreferenced_snapshots automatically triggers recovery.
    store_b.cleanup_unreferenced_snapshots()
    assert store_b.load_snapshot(s1_id, now=t0 + timedelta(minutes=6)).snapshot.header.collected_at == "2026-12-23T04:00:00Z"
    assert not list(store_b.output_dir.glob(".recover_*.json"))


def test_n_f_read_only_no_lock_reentrancy_timeout_and_concurrent_rotation(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    store_dir = tmp_path / "nf_store"
    store = _make_store(store_dir, max_snapshots=3, lock_timeout_seconds=0.3)
    t0 = datetime(2026, 12, 23, 5, 0, 0, tzinfo=timezone.utc)
    s0 = _load_sample("snap_20261223T050000Z_000000000020", "2026-12-23T05:00:00Z")
    store.persist_snapshot(s0, now=t0)

    # 1. Pure SnapshotReader on a clean dir with no lock file never creates .snapshot_store.lock.
    lock_file = store_dir / ".snapshot_store.lock"
    if lock_file.exists():
        lock_file.unlink()
    reader = SnapshotReader(store_dir)
    assert reader.load_snapshot(None, now=t0).snapshot.header.snapshot_id == s0["header"]["snapshot_id"]
    assert not lock_file.exists()

    # 2. Same-thread reentrancy immediately raises SnapshotStoreLockError.
    with store._store_lock():
        with pytest.raises(SnapshotStoreLockError, match="Reentrant"):
            with store._store_lock():
                pass

    # 3. Cross-thread contention hits bounded timeout cleanly, then recovers after release.
    holder_entered = threading.Event()
    release_holder = threading.Event()

    def _hold() -> None:
        with store._store_lock():
            holder_entered.set()
            release_holder.wait(timeout=5.0)

    t_holder = threading.Thread(target=_hold)
    t_holder.start()
    assert holder_entered.wait(timeout=2.0)
    try:
        with pytest.raises(SnapshotStoreLockTimeoutError):
            store.record_failed_attempt([_fail_diag()], attempted_at=t0)
    finally:
        release_holder.set()
        t_holder.join(timeout=2.0)

    # Lock works immediately after holder releases.
    assert store.record_failed_attempt([_fail_diag()], attempted_at=t0).last_attempt.outcome == "failed_kept_previous"

    # 4. Concurrent reads during continuous atomic snapshot rotation & pruning.
    stop_event = threading.Event()
    writer_errors: list[BaseException] = []
    reader_errors: list[str] = []
    read_successes = 0
    read_lock = threading.Lock()
    guard = OutputGuard()

    def _writer() -> None:
        try:
            for i in range(1, 20):
                dt = t0 + timedelta(minutes=i)
                sid = f"snap_20261223T05{i:02d}00Z_{i:012x}"
                snap = _load_sample(sid, dt.strftime("%Y-%m-%dT%H:%M:%SZ"))
                store.persist_snapshot(snap, now=dt)
                time.sleep(0.002)
        except BaseException as exc:
            writer_errors.append(exc)
        finally:
            stop_event.set()

    def _reader_worker() -> None:
        nonlocal read_successes
        while not stop_event.is_set():
            try:
                view = reader.load_snapshot(None)
                resp = query_dsh_topology(view, GetDshTopologyInput(), guard)
                if not resp.ok:
                    reader_errors.append(f"bad topology: {resp.envelope.error}")
                    return
                with read_lock:
                    read_successes += 1
            except OutputGuardError as exc:
                # Only benign race during pruning between reading index and reading rotated payload.
                if exc.code not in ("ERR_SNAPSHOT_UNAVAILABLE", "ERR_SNAPSHOT_CORRUPTED"):
                    reader_errors.append(f"unexpected code: {exc.code}")
                    return
            except Exception as exc:
                reader_errors.append(f"unexpected exc: {type(exc).__name__}: {exc}")
                return
            time.sleep(0.002)

    with ThreadPoolExecutor(max_workers=5) as ex:
        wf = ex.submit(_writer)
        rfs = [ex.submit(_reader_worker) for _ in range(4)]
        wf.result(timeout=15)
        for rf in rfs:
            rf.result(timeout=15)

    assert not writer_errors, f"Writer errors: {writer_errors}"
    assert not reader_errors, f"Reader errors: {reader_errors}"
    assert read_successes > 0

    # Clear capture unused warning
    _ = capsys.readouterr()


def test_n_d_same_mtime_size_tamper_rejected_and_benchmark(tmp_path: Path) -> None:
    t0 = datetime(2026, 12, 23, 6, 0, 0, tzinfo=timezone.utc)
    # 1. Confirm SHA-256 verification STILL catches same-(mtime, byte_size) tampering!
    tamper_store = _make_store(tmp_path / "nd_tamper", max_snapshots=5)
    sid = "snap_20261223T060000Z_000000000099"
    tamper_store.persist_snapshot(_load_sample(sid, "2026-12-23T06:00:00Z"), now=t0)
    snap_path = tamper_store.output_dir / f"{sid}.json"
    st_before = snap_path.stat()
    raw = snap_path.read_bytes()
    # Flip a benign character while preserving exact byte length AND mtime/atime (cross-platform 0440 safe).
    mutated = raw.replace(b'"Standard"', b'"Standerd"', 1)
    assert len(mutated) == len(raw)
    _tamper_bytes(snap_path, mutated, preserve_times=(st_before.st_atime_ns, st_before.st_mtime_ns))
    with pytest.raises(OutputGuardError) as ei:
        tamper_store.load_snapshot(sid, now=t0)
    assert ei.value.code == "ERR_SNAPSHOT_CORRUPTED"

    # 2. Record N-D benchmark timings (small / medium / large across history counts).
    results: list[dict[str, Any]] = []
    for extra_rows, label in ((0, "small"), (120, "medium"), (450, "large")):
        sample_bytes = len(json.dumps(_load_sample(sid, "2026-12-23T06:00:00Z", extra_rows=extra_rows)).encode("utf-8"))
        for count in (1, 5, 20):
            bstore = _make_store(tmp_path / f"bench_{label}_{count}", max_snapshots=count + 2)
            for idx in range(count):
                s_id = f"snap_20261223T06{idx:02d}00Z_{idx + 1:012x}"
                bstore.persist_snapshot(
                    _load_sample(s_id, (t0 + timedelta(minutes=idx)).strftime("%Y-%m-%dT%H:%M:%SZ"), extra_rows=extra_rows),
                    now=t0 + timedelta(minutes=idx),
                )
            next_id = f"snap_20261223T070000Z_{count + 100:012x}"
            start = time.perf_counter()
            bstore.persist_snapshot(
                _load_sample(next_id, "2026-12-23T07:00:00Z", extra_rows=extra_rows),
                now=t0 + timedelta(hours=1),
            )
            elapsed_ms = round((time.perf_counter() - start) * 1000.0, 2)
            results.append({"tier": label, "approx_bytes": sample_bytes, "history": count, "persist_ms": elapsed_ms})
    assert all(r["persist_ms"] >= 0 for r in results)
    print("N-D_BENCHMARK:", json.dumps(results))


def test_deployment_templates_examples_and_workstation_leak_audit() -> None:
    # 1. Validate example configs via strict v0.2.0 loaders.
    col_cfg = load_collector_profile_config(REPO_ROOT / "collector_profile.example.yaml")
    assert col_cfg.diagnostics_policy.forbid_dsh_home_content_reads is True
    assert col_cfg.collection_policy.enable_log_digest_scan is False
    srv_cfg = load_mcp_server_config(REPO_ROOT / "mcp_server.example.yaml")
    assert srv_cfg.mode == "snapshot" and srv_cfg.allow_live_mode is False
    assert srv_cfg.snapshot_reader.reject_corrupted is True

    # 2. Validate macOS launchd plists with plistlib.
    col_plist = plistlib.loads(
        (REPO_ROOT / "deploy" / "launchd" / "com.lunaria-atelier.dsh-inspector.collector.plist").read_bytes()
    )
    assert col_plist["UserName"] == "_dsh_collector"
    assert col_plist["Umask"] == 23
    assert "INSPECTOR_API_KEY" not in col_plist.get("EnvironmentVariables", {})

    mcp_plist = plistlib.loads(
        (REPO_ROOT / "deploy" / "launchd" / "com.lunaria-atelier.dsh-inspector.mcp.plist").read_bytes()
    )
    assert mcp_plist["UserName"] == "_dsh_mcp"
    assert mcp_plist["Umask"] == 63
    assert "INSPECTOR_API_KEY" not in mcp_plist.get("EnvironmentVariables", {})
    assert "DSH_API_KEY" not in mcp_plist.get("EnvironmentVariables", {})

    # 3. Validate Linux systemd templates contain required isolation and group directives (H2).
    col_svc = (REPO_ROOT / "deploy" / "systemd" / "dsh-inspector-collector.service").read_text(encoding="utf-8")
    assert "PrivateNetwork=yes" in col_svc
    assert "User=dsh-collector" in col_svc
    assert "Group=dsh-snapshots" in col_svc
    assert "SupplementaryGroups=dsh-collector" in col_svc
    assert "UMask=0027" in col_svc
    assert "ReadWritePaths=/var/lib/dsh-inspector/snapshots" in col_svc

    col_timer = (REPO_ROOT / "deploy" / "systemd" / "dsh-inspector-collector.timer").read_text(encoding="utf-8")
    assert "[Timer]" in col_timer and "Unit=dsh-inspector-collector.service" in col_timer

    mcp_svc = (REPO_ROOT / "deploy" / "systemd" / "dsh-inspector-mcp.service").read_text(encoding="utf-8")
    assert "User=dsh-mcp" in mcp_svc
    assert "Group=dsh-mcp" in mcp_svc
    assert "SupplementaryGroups=dsh-snapshots" in mcp_svc
    assert "ReadWritePaths=" not in mcp_svc
    assert "UnsetEnvironment=" in mcp_svc
    assert "InaccessiblePaths=<DSH_HOME_DIR>" in mcp_svc
    assert "ReadOnlyPaths=/var/lib/dsh-inspector/snapshots" in mcp_svc

    deploy_doc = (REPO_ROOT / "docs" / "deployment-and-kelivo.md").read_text(encoding="utf-8")
    assert "groupadd --system dsh-snapshots" in deploy_doc
    assert "groupadd --system dsh-collector" in deploy_doc
    assert "groupadd --system dsh-mcp" in deploy_doc

    # 4. Workstation path / username leak scan across all Phase 3 source, test, config & deploy files.
    user = getpass.getuser()
    host = socket.gethostname()
    home = Path.home()
    patterns: list[tuple[str, re.Pattern[str]]] = [
        ("win_drive_z", re.compile(r"(?i)" + "z:" + r"[\\/]")),
        ("win_users", re.compile(r"(?i)[A-Za-z]:[\\/]" + "us" + "ers" + r"[\\/]")),
        ("mac_users", re.compile("/" + "Us" + "ers/")),
        ("linux_home", re.compile("/" + "ho" + "me/")),
    ]
    posix_home = home.as_posix().rstrip("/")
    if len(posix_home) >= 4 and posix_home.lower() not in {"/root", "/home", "/tmp", "/var"}:
        patterns.append(("home_posix", re.compile(re.escape(posix_home), re.IGNORECASE)))
    if len(user) >= 3 and len(host) >= 3 and host.lower() not in {"localhost", "example", "example.com"}:
        patterns.append(("user_host", re.compile(rf"(?i){re.escape(user)}@{re.escape(host)}")))

    targets = [
        REPO_ROOT / "src" / "dsh_inspector" / "snapshot_store.py",
        REPO_ROOT / "src" / "dsh_inspector" / "snapshot_diff.py",
        REPO_ROOT / "src" / "dsh_inspector" / "snapshot_queries.py",
        REPO_ROOT / "src" / "dsh_inspector" / "server.py",
        REPO_ROOT / "src" / "dsh_inspector" / "config.py",
        REPO_ROOT / "src" / "dsh_inspector" / "cli.py",
        REPO_ROOT / "collector_profile.example.yaml",
        REPO_ROOT / "mcp_server.example.yaml",
        REPO_ROOT / ".env.example",
        *sorted(p for p in (REPO_ROOT / "deploy").rglob("*") if p.is_file()),
        REPO_ROOT / "README.md",
        REPO_ROOT / "CHANGELOG.md",
        REPO_ROOT / "docs" / "architecture-and-security.md",
        REPO_ROOT / "docs" / "deployment-and-kelivo.md",
        REPO_ROOT / "docs" / "implementation" / "v0.2.0-phase2-traceability.md",
        REPO_ROOT / "docs" / "implementation" / "v0.2.0-phase3-traceability.md",
        REPO_ROOT / "tests" / "test_v2_mcp_server_and_tools.py",
        REPO_ROOT / "tests" / "test_v2_phase2_convergence_and_concurrency.py",
    ]
    hits: list[str] = []
    for path in targets:
        for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            for label, pat in patterns:
                if pat.search(line):
                    hits.append(f"{path.relative_to(REPO_ROOT).as_posix()}:{lineno} ({label})")
    assert not hits, f"Workstation leakage found: {hits}"
