"""Atomic SnapshotStore with mandatory OutputGuard pre-persist gate, LKG, and bounded retention."""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import stat
import time
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from dsh_inspector.contracts.common import (
    SNAPSHOT_ID_PATTERN,
    SafeDiagnostic,
)
from dsh_inspector.contracts.config_models import CollectorProfileConfig, SnapshotStoreConfig
from dsh_inspector.contracts.envelope import (
    FreshnessStatus,
    LastRefreshAttemptSummary,
    SnapshotEnvelopeMeta,
)
from dsh_inspector.contracts.snapshot import (
    SNAPSHOT_FILENAME_PATTERN,
    ArchitectureSnapshot,
    RefreshAttemptRecord,
    RefreshOutcome,
    RetentionPolicyInfo,
    SnapshotHistoryEntry,
    SnapshotStoreIndex,
)
from dsh_inspector.output_guard import OutputGuard, OutputGuardError, audit_payload_safety

INDEX_FILENAME = "index.json"
_SNAPSHOT_ID_RE = re.compile(SNAPSHOT_ID_PATTERN)
_SNAPSHOT_FILENAME_RE = re.compile(SNAPSHOT_FILENAME_PATTERN)
_O_EXCL_FLAGS = os.O_WRONLY | os.O_CREAT | os.O_EXCL


class SnapshotStoreError(RuntimeError):
    """Raised when SnapshotStore configuration or directory safety checks fail."""


@dataclass(frozen=True)
class PersistResult:
    """Result of attempting to persist a snapshot or failure state into SnapshotStore."""

    outcome: RefreshOutcome
    snapshot_id: str | None
    index: SnapshotStoreIndex
    pruned_snapshot_ids: tuple[str, ...] = ()
    error: OutputGuardError | None = None


@dataclass(frozen=True)
class LoadedSnapshotView:
    """Verified snapshot plus freshness envelope metadata (PR-3 server handoff object)."""

    snapshot: ArchitectureSnapshot
    meta: SnapshotEnvelopeMeta
    warnings: tuple[SafeDiagnostic, ...]
    index: SnapshotStoreIndex


@dataclass(frozen=True)
class _SnapshotVerification:
    """Internal snapshot verification result that preserves transient I/O failures."""

    model: ArchitectureSnapshot | None = None
    io_error: bool = False


def _utc_now(now: datetime | None) -> datetime:
    if now is None:
        return datetime.now(timezone.utc)
    if now.tzinfo is None:
        return now.replace(tzinfo=timezone.utc)
    return now.astimezone(timezone.utc)


def _format_utc(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_utc(ts: str) -> datetime:
    body = ts[:-1] if ts.endswith("Z") else ts
    if "." in body:
        head, frac = body.split(".", 1)
        body = f"{head}.{frac[:6]}"
    return datetime.fromisoformat(f"{body}+00:00")


def _paths_overlap(a: Path, b: Path) -> bool:
    ra = a.resolve(strict=False)
    rb = b.resolve(strict=False)
    try:
        ra.relative_to(rb)
        return True
    except ValueError:
        pass
    try:
        rb.relative_to(ra)
        return True
    except ValueError:
        return False


def _fsync_dir(directory: Path) -> None:
    if os.name != "posix":
        return
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        dir_fd = os.open(str(directory), flags)
    except OSError:
        return
    try:
        os.fsync(dir_fd)
    except OSError:
        pass
    finally:
        os.close(dir_fd)


def _clear_readonly_for_replace_win32(path: Path) -> None:
    if os.name != "nt" or not path.exists():
        return
    try:
        os.chmod(path, stat.S_IREAD | stat.S_IWRITE)
    except OSError:
        pass


def _safe_unlink(path: Path) -> None:
    _clear_readonly_for_replace_win32(path)
    try:
        path.unlink()
    except FileNotFoundError:
        return


def _sha256_digest(raw: bytes) -> str:
    return f"sha256:{hashlib.sha256(raw).hexdigest()}"


def _is_supported_schema_version(ver: Any) -> bool:
    return isinstance(ver, str) and ver.startswith("0.2.")


def _append_corruption_diagnostics(
    base_errors: list[SafeDiagnostic],
    corrupted_ids: Sequence[str],
) -> list[SafeDiagnostic]:
    if not corrupted_ids:
        return base_errors[:32]
    corrupt_diags = [
        SafeDiagnostic(
            code="ERR_SNAPSHOT_CORRUPTED",
            severity="error",
            component="profile_composition",
            logical_target=cid,
            summary=(
                "Corrupted snapshot payload detected in store history "
                "and quarantined during integrity verification."
            ),
        )
        for cid in corrupted_ids
    ]
    corrupt_budget = min(
        len(corrupt_diags),
        32 if not base_errors else max(1, 32 - len(base_errors)),
    )
    base_budget = 32 - corrupt_budget
    return [*base_errors[:base_budget], *corrupt_diags[:corrupt_budget]]


def _validate_snapshot_id(snapshot_id: str) -> str:
    if not isinstance(snapshot_id, str) or _SNAPSHOT_ID_RE.fullmatch(snapshot_id) is None:
        raise OutputGuardError("ERR_INVALID_PARAMETER", "Invalid snapshot identifier format.")
    return snapshot_id


class SnapshotStore:
    """Atomic, OutputGuard-gated, LKG-preserving snapshot repository."""

    def __init__(
        self,
        config: SnapshotStoreConfig,
        *,
        output_guard: OutputGuard | None = None,
        protected_roots: Sequence[Path] = (),
    ) -> None:
        self.config = config
        self.output_dir = Path(config.output_dir).resolve(strict=False)
        self._file_mode = int(config.file_mode_octal, 8)
        self._output_guard = output_guard or OutputGuard()

        for root in protected_roots:
            if _paths_overlap(self.output_dir, root):
                raise SnapshotStoreError(
                    "Snapshot output_dir must not overlap protected DSH directories."
                )

        self.output_dir.mkdir(parents=True, exist_ok=True)
        if os.name == "posix":
            try:
                os.chmod(self.output_dir, 0o750)
            except OSError:
                pass

    @classmethod
    def from_collector_config(
        cls,
        collector_config: CollectorProfileConfig,
        *,
        output_guard: OutputGuard | None = None,
    ) -> SnapshotStore:
        """Build a SnapshotStore enforcing separation from all configured DSH target roots."""
        protected: list[Path] = [
            Path(collector_config.target.dsh_home_path),
            Path(collector_config.target.profile_dir_path),
        ]
        if collector_config.target.dsh_install_path:
            protected.append(Path(collector_config.target.dsh_install_path))
        for ws in collector_config.target.workspace_paths or ():
            protected.append(Path(ws.path))
        return cls(
            collector_config.snapshot_store,
            output_guard=output_guard,
            protected_roots=protected,
        )

    @property
    def index_path(self) -> Path:
        return self.output_dir / INDEX_FILENAME

    @contextmanager
    def _store_lock(self) -> Iterator[None]:
        """Acquire an exclusive cross-process lock on .snapshot_store.lock."""
        lock_path = self.output_dir / ".snapshot_store.lock"
        self.output_dir.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(lock_path), os.O_RDWR | os.O_CREAT, 0o600)
        locked = False
        try:
            if os.name == "posix":
                import fcntl

                fcntl.flock(fd, fcntl.LOCK_EX)
                locked = True
            else:
                import msvcrt

                if os.fstat(fd).st_size == 0:
                    os.write(fd, b"\0")
                os.lseek(fd, 0, os.SEEK_SET)
                deadline = time.perf_counter() + 10.0
                while True:
                    try:
                        msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                        locked = True
                        break
                    except OSError:
                        if time.perf_counter() >= deadline:
                            raise
                        time.sleep(0.05)
            yield
        finally:
            if locked:
                try:
                    if os.name == "posix":
                        import fcntl

                        fcntl.flock(fd, fcntl.LOCK_UN)
                    else:
                        import msvcrt

                        os.lseek(fd, 0, os.SEEK_SET)
                        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
                except OSError:
                    pass
            os.close(fd)

    def cleanup_orphan_temp_files(self, *, min_age_seconds: float = 0.0) -> int:
        """Remove leftover .tmp_* files created by interrupted prior writes."""
        with self._store_lock():
            now_ts = time.time()
            removed = 0
            for child in self.output_dir.iterdir():
                if child.is_file() and child.name.startswith(".tmp_"):
                    try:
                        if min_age_seconds > 0.0:
                            age = max(0.0, now_ts - child.stat().st_mtime)
                            if age < min_age_seconds:
                                continue
                        _safe_unlink(child)
                        removed += 1
                    except OSError:
                        continue
            return removed

    def _cleanup_unreferenced_snapshots_unlocked(
        self,
        referenced_filenames: set[str],
        *,
        min_age_seconds: float = 0.0,
    ) -> int:
        now_ts = time.time()
        removed = 0
        for child in self.output_dir.iterdir():
            if not child.is_file():
                continue
            if _SNAPSHOT_FILENAME_RE.fullmatch(child.name) is None:
                continue
            if child.name in referenced_filenames:
                continue
            try:
                if min_age_seconds > 0.0:
                    age = max(0.0, now_ts - child.stat().st_mtime)
                    if age < min_age_seconds:
                        continue
                _safe_unlink(child)
                removed += 1
            except OSError:
                continue
        if removed > 0:
            _fsync_dir(self.output_dir)
        return removed

    def _cleanup_corrupt_snapshots_unlocked(self) -> int:
        """Bound quarantined corrupt payloads by the store retention window and count."""
        now_ts = time.time()
        cutoff = now_ts - (self.config.max_age_days * 86_400)
        candidates: list[tuple[float, Path]] = []
        for child in self.output_dir.iterdir():
            if not child.is_file() or not child.name.startswith(".corrupt_"):
                continue
            try:
                candidates.append((child.stat().st_mtime, child))
            except OSError:
                continue
        candidates.sort(key=lambda item: item[0], reverse=True)
        removed = 0
        for index, (mtime, child) in enumerate(candidates):
            if index < self.config.max_snapshots and mtime >= cutoff:
                continue
            try:
                _safe_unlink(child)
                removed += 1
            except OSError:
                continue
        if removed > 0:
            _fsync_dir(self.output_dir)
        return removed

    def cleanup_unreferenced_snapshots(self, *, min_age_seconds: float = 0.0) -> int:
        """Remove unreferenced snap_*.json files left behind after interrupted writes."""
        with self._store_lock():
            if not self.index_path.exists():
                # Without an index there is no authoritative reference set. Preserve payloads for recovery.
                self._cleanup_corrupt_snapshots_unlocked()
                return 0
            existing = self._try_read_existing_index()
            if existing is None:
                # Fail-safe: never delete snapshot files when index.json is unreadable/unsupported.
                self._cleanup_corrupt_snapshots_unlocked()
                return 0
            referenced = {e.filename for e in existing.history}
            removed = self._cleanup_unreferenced_snapshots_unlocked(
                referenced,
                min_age_seconds=min_age_seconds,
            )
            self._cleanup_corrupt_snapshots_unlocked()
            return removed

    def _atomic_write_bytes(self, target_path: Path, raw_bytes: bytes, tmp_prefix: str) -> None:
        tmp_name = f".tmp_{tmp_prefix}_{os.getpid()}_{secrets.token_hex(4)}.json"
        tmp_path = self.output_dir / tmp_name
        fd = os.open(str(tmp_path), _O_EXCL_FLAGS, 0o600)
        try:
            written = 0
            view = memoryview(raw_bytes)
            while written < len(raw_bytes):
                written += os.write(fd, view[written:])
            os.fsync(fd)
            if os.name == "posix" and hasattr(os, "fchmod"):
                os.fchmod(fd, self._file_mode)
        except Exception:
            os.close(fd)
            _safe_unlink(tmp_path)
            raise
        os.close(fd)

        try:
            if os.name != "posix":
                # On Windows, clearing read-only on the target allows replacing an existing file.
                _clear_readonly_for_replace_win32(target_path)
                if target_path.name == INDEX_FILENAME:
                    os.chmod(tmp_path, stat.S_IREAD | stat.S_IWRITE)
                else:
                    os.chmod(tmp_path, self._file_mode)
            os.replace(tmp_path, target_path)
            _fsync_dir(self.output_dir)
        except Exception:
            _safe_unlink(tmp_path)
            raise

    def _write_index_atomic(self, index: SnapshotStoreIndex) -> None:
        validated = SnapshotStoreIndex.model_validate(index.model_dump(by_alias=True))
        findings = audit_payload_safety(validated)
        if findings:
            raise OutputGuardError(
                "ERR_SECURITY_POLICY_BLOCKED",
                "Snapshot store index failed security safety audit.",
                findings=findings,
            )
        compact = json.dumps(validated.model_dump(by_alias=True), ensure_ascii=False, separators=(",", ":"))
        self._atomic_write_bytes(self.index_path, compact.encode("utf-8"), "index")

    def _try_read_existing_index(self) -> SnapshotStoreIndex | None:
        if not self.index_path.is_file():
            return None
        try:
            raw = json.loads(self.index_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError, ValueError):
            return None
        if not isinstance(raw, dict) or not _is_supported_schema_version(raw.get("schema_version")):
            return None
        try:
            idx = SnapshotStoreIndex.model_validate(raw)
        except ValidationError:
            return None
        if audit_payload_safety(idx):
            return None
        return idx

    def _verify_snapshot_entry_on_disk(self, entry: SnapshotHistoryEntry) -> _SnapshotVerification:
        if entry.filename != f"{entry.snapshot_id}.json":
            return _SnapshotVerification()
        snap_path = self.output_dir / entry.filename
        if not snap_path.is_file():
            return _SnapshotVerification()
        try:
            raw_bytes = snap_path.read_bytes()
        except OSError:
            return _SnapshotVerification(io_error=True)
        if len(raw_bytes) != entry.byte_size or _sha256_digest(raw_bytes) != entry.sha256:
            return _SnapshotVerification()
        try:
            parsed = json.loads(raw_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
            return _SnapshotVerification()
        if not isinstance(parsed, dict) or not _is_supported_schema_version(parsed.get("schema_version")):
            return _SnapshotVerification()
        try:
            model = ArchitectureSnapshot.model_validate(parsed)
        except ValidationError:
            return _SnapshotVerification()
        if audit_payload_safety(model):
            return _SnapshotVerification()
        return _SnapshotVerification(model=model)

    def _apply_retention(
        self,
        history: list[SnapshotHistoryEntry],
        *,
        latest_id: str,
        now_dt: datetime,
    ) -> tuple[list[SnapshotHistoryEntry], list[SnapshotHistoryEntry]]:
        cutoff = now_dt - timedelta(days=self.config.max_age_days)
        kept: list[SnapshotHistoryEntry] = []
        pruned: list[SnapshotHistoryEntry] = []

        for entry in history:
            if entry.snapshot_id == latest_id:
                kept.append(entry)
                continue
            try:
                entry_dt = _parse_utc(entry.collected_at)
            except ValueError:
                pruned.append(entry)
                continue
            if entry_dt < cutoff or len(kept) >= self.config.max_snapshots:
                pruned.append(entry)
            else:
                kept.append(entry)
        return kept, pruned

    def persist_snapshot(
        self,
        snapshot: ArchitectureSnapshot | Mapping[str, Any],
        *,
        now: datetime | None = None,
    ) -> PersistResult:
        """Validate via OutputGuard (mandatory gate), write atomically, and prune history."""
        now_dt = _utc_now(now)
        with self._store_lock():
            try:
                validated_model, compact_json = self._output_guard.validate_snapshot_for_persist(snapshot)
            except OutputGuardError as exc:
                diag = SafeDiagnostic(
                    code=exc.code,
                    severity="error",
                    component="profile_composition",
                    logical_target=None,
                    summary=exc.summary[:240],
                )
                idx = self._record_failed_attempt_unlocked([diag], attempted_at=now_dt)
                return PersistResult(
                    outcome=idx.last_attempt.outcome,
                    snapshot_id=None,
                    index=idx,
                    error=exc,
                )

            raw_bytes = compact_json.encode("utf-8")
            digest = _sha256_digest(raw_bytes)
            snap_id = validated_model.header.snapshot_id
            filename = f"{snap_id}.json"
            snap_path = self.output_dir / filename

            old_index = self._try_read_existing_index()
            already_indexed = old_index is not None and any(e.snapshot_id == snap_id for e in old_index.history)
            intact_old_history, corrupted_old_entries = self._inspect_existing_history(
                old_index,
                exclude_snapshot_id=snap_id,
            )
            corrupted_old_ids = [e.snapshot_id for e in corrupted_old_entries]

            new_entry = SnapshotHistoryEntry(
                snapshot_id=snap_id,
                filename=filename,
                sha256=digest,
                collected_at=validated_model.header.collected_at,
                ttl_seconds=validated_model.header.ttl_seconds,
                completeness=validated_model.completeness,
                target_fingerprint=validated_model.header.target_fingerprint,
                dsh_version=validated_model.environment.installation.dsh_version,
                byte_size=len(raw_bytes),
            )
            dedup_history = [new_entry, *intact_old_history]
            kept_history, pruned_entries = self._apply_retention(
                dedup_history,
                latest_id=snap_id,
                now_dt=now_dt,
            )
            prev_valid = kept_history[1].snapshot_id if len(kept_history) > 1 else None

            outcome: RefreshOutcome = "succeeded" if validated_model.completeness == "full" else "partial_saved"
            attempt_errors: list[SafeDiagnostic] = []
            if outcome == "partial_saved":
                for comp in validated_model.components_status:
                    for diag in comp.errors:
                        if diag.severity == "error":
                            attempt_errors.append(diag)
                        if len(attempt_errors) >= 32:
                            break
                    if len(attempt_errors) >= 32:
                        break
            attempt_errors = _append_corruption_diagnostics(attempt_errors, corrupted_old_ids)
            new_index = SnapshotStoreIndex(
                schema_version="0.2.0",
                latest_valid_snapshot_id=snap_id,
                previous_valid_snapshot_id=prev_valid,
                last_attempt=RefreshAttemptRecord(
                    attempted_at=_format_utc(now_dt),
                    outcome=outcome,
                    snapshot_id=snap_id,
                    errors=attempt_errors,
                ),
                retention_policy=RetentionPolicyInfo(
                    max_snapshots=self.config.max_snapshots,
                    max_age_days=self.config.max_age_days,
                ),
                history=kept_history,
            )

            skip_payload_write = False
            prior_bytes: bytes | None = None
            backup_path: Path | None = None
            if already_indexed and snap_path.is_file():
                try:
                    prior_bytes = snap_path.read_bytes()
                except OSError:
                    prior_bytes = None
                if prior_bytes is not None and prior_bytes == raw_bytes:
                    skip_payload_write = True
                else:
                    cand_backup = (
                        self.output_dir
                        / f".tmp_bak_{snap_id}_{os.getpid()}_{secrets.token_hex(4)}.json"
                    )
                    try:
                        os.link(snap_path, cand_backup)
                        backup_path = cand_backup
                    except OSError:
                        backup_path = None

            if not skip_payload_write:
                try:
                    self._atomic_write_bytes(snap_path, raw_bytes, snap_id)
                except Exception:
                    if backup_path is not None and backup_path.exists():
                        try:
                            _safe_unlink(backup_path)
                        except OSError:
                            pass
                    raise

            try:
                self._write_index_atomic(new_index)
            except Exception:
                if not skip_payload_write:
                    restored = False
                    if backup_path is not None and backup_path.exists():
                        try:
                            _clear_readonly_for_replace_win32(snap_path)
                            os.replace(backup_path, snap_path)
                            if os.name != "posix":
                                os.chmod(snap_path, self._file_mode)
                            _fsync_dir(self.output_dir)
                            restored = True
                        except OSError:
                            restored = False
                    if not restored:
                        if already_indexed and prior_bytes is not None:
                            try:
                                self._atomic_write_bytes(snap_path, prior_bytes, f"restore_{snap_id}")
                            except OSError:
                                pass
                        elif not already_indexed or prior_bytes is None:
                            try:
                                _safe_unlink(snap_path)
                                _fsync_dir(self.output_dir)
                            except OSError:
                                pass
                    if backup_path is not None and backup_path.exists():
                        try:
                            _safe_unlink(backup_path)
                        except OSError:
                            pass
                raise

            backup_removed = False
            if backup_path is not None:
                try:
                    _safe_unlink(backup_path)
                    backup_removed = True
                except OSError:
                    pass
            quarantined_any = self._quarantine_entries(corrupted_old_entries)
            pruned_ids: list[str] = []
            for entry in pruned_entries:
                if entry.filename == f"{entry.snapshot_id}.json":
                    try:
                        _safe_unlink(self.output_dir / entry.filename)
                        pruned_ids.append(entry.snapshot_id)
                    except OSError:
                        continue
            if old_index is not None:
                self._cleanup_unreferenced_snapshots_unlocked({e.filename for e in kept_history})
            self._cleanup_corrupt_snapshots_unlocked()
            if backup_removed or quarantined_any or pruned_ids:
                _fsync_dir(self.output_dir)

            return PersistResult(
                outcome=outcome,
                snapshot_id=snap_id,
                index=new_index,
                pruned_snapshot_ids=tuple(pruned_ids),
            )

    def _quarantine_corrupt_snapshot_file(self, entry: SnapshotHistoryEntry) -> bool:
        if entry.filename != f"{entry.snapshot_id}.json":
            return False
        snap_path = self.output_dir / entry.filename
        if not snap_path.is_file():
            return False
        quarantine_path = self.output_dir / f".corrupt_{entry.filename}"
        try:
            _clear_readonly_for_replace_win32(snap_path)
            _clear_readonly_for_replace_win32(quarantine_path)
            os.replace(snap_path, quarantine_path)
            return True
        except OSError:
            return False

    def _quarantine_entries(self, entries: Sequence[SnapshotHistoryEntry]) -> bool:
        quarantined_any = False
        for entry in entries:
            if self._quarantine_corrupt_snapshot_file(entry):
                quarantined_any = True
        return quarantined_any

    def _inspect_existing_history(
        self,
        existing: SnapshotStoreIndex | None,
        *,
        exclude_snapshot_id: str | None = None,
    ) -> tuple[list[SnapshotHistoryEntry], list[SnapshotHistoryEntry]]:
        if existing is None or not existing.history:
            return [], []

        by_id = {e.snapshot_id: e for e in existing.history}
        ordered_candidates: list[SnapshotHistoryEntry] = []
        seen_ids: set[str] = set()
        for preferred_id in (
            existing.latest_valid_snapshot_id,
            existing.previous_valid_snapshot_id,
        ):
            if preferred_id is not None and preferred_id in by_id and preferred_id not in seen_ids:
                ordered_candidates.append(by_id[preferred_id])
                seen_ids.add(preferred_id)
        for entry in existing.history:
            if entry.snapshot_id not in seen_ids:
                ordered_candidates.append(entry)
                seen_ids.add(entry.snapshot_id)

        intact_history: list[SnapshotHistoryEntry] = []
        corrupted_entries: list[SnapshotHistoryEntry] = []
        for cand in ordered_candidates:
            if exclude_snapshot_id is not None and cand.snapshot_id == exclude_snapshot_id:
                continue
            verification = self._verify_snapshot_entry_on_disk(cand)
            if verification.model is not None or verification.io_error:
                # A transient read failure must not turn a valid LKG entry into a quarantined one.
                intact_history.append(cand)
            else:
                corrupted_entries.append(cand)
        return intact_history, corrupted_entries

    def _record_failed_attempt_unlocked(
        self,
        errors: Sequence[SafeDiagnostic],
        *,
        attempted_at: datetime | None = None,
    ) -> SnapshotStoreIndex:
        now_dt = _utc_now(attempted_at)
        safe_errors = list(errors)[:32]
        if not safe_errors:
            safe_errors = [
                SafeDiagnostic(
                    code="ERR_COMPONENT_COLLECTION_FAILED",
                    severity="error",
                    component="profile_composition",
                    logical_target=None,
                    summary="Snapshot collection failed without producing a valid snapshot.",
                )
            ]

        existing = self._try_read_existing_index()
        intact_history, corrupted_entries = self._inspect_existing_history(existing)
        corrupted_ids = [e.snapshot_id for e in corrupted_entries]
        safe_errors = _append_corruption_diagnostics(safe_errors, corrupted_ids)

        if intact_history:
            new_latest_id = intact_history[0].snapshot_id
            new_prev_id = intact_history[1].snapshot_id if len(intact_history) > 1 else None
            updated = SnapshotStoreIndex(
                schema_version="0.2.0",
                latest_valid_snapshot_id=new_latest_id,
                previous_valid_snapshot_id=new_prev_id,
                last_attempt=RefreshAttemptRecord(
                    attempted_at=_format_utc(now_dt),
                    outcome="failed_kept_previous",
                    snapshot_id=None,
                    errors=safe_errors,
                ),
                retention_policy=RetentionPolicyInfo(
                    max_snapshots=self.config.max_snapshots,
                    max_age_days=self.config.max_age_days,
                ),
                history=intact_history,
            )
        else:
            updated = SnapshotStoreIndex(
                schema_version="0.2.0",
                latest_valid_snapshot_id=None,
                previous_valid_snapshot_id=None,
                last_attempt=RefreshAttemptRecord(
                    attempted_at=_format_utc(now_dt),
                    outcome="failed_no_valid_snapshot",
                    snapshot_id=None,
                    errors=safe_errors,
                ),
                retention_policy=RetentionPolicyInfo(
                    max_snapshots=self.config.max_snapshots,
                    max_age_days=self.config.max_age_days,
                ),
                history=[],
            )
        self._write_index_atomic(updated)
        if self._quarantine_entries(corrupted_entries):
            _fsync_dir(self.output_dir)
        return updated

    def record_failed_attempt(
        self,
        errors: Sequence[SafeDiagnostic],
        *,
        attempted_at: datetime | None = None,
    ) -> SnapshotStoreIndex:
        """Record a failed refresh while preserving or promoting an intact LKG snapshot."""
        with self._store_lock():
            return self._record_failed_attempt_unlocked(errors, attempted_at=attempted_at)

    def load_index(self) -> SnapshotStoreIndex:
        """Load and strictly validate SnapshotStoreIndex (fail-closed on corruption/version)."""
        if not self.index_path.is_file():
            raise OutputGuardError(
                "ERR_SNAPSHOT_UNAVAILABLE",
                "No valid architecture snapshot index exists.",
            )
        try:
            raw = json.loads(self.index_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError, ValueError):
            raise OutputGuardError(
                "ERR_SNAPSHOT_CORRUPTED",
                "Snapshot index could not be parsed as valid JSON.",
            ) from None
        if not isinstance(raw, dict):
            raise OutputGuardError(
                "ERR_SNAPSHOT_CORRUPTED",
                "Snapshot index root must be an object.",
            )
        if not _is_supported_schema_version(raw.get("schema_version")):
            raise OutputGuardError(
                "ERR_SNAPSHOT_SCHEMA_UNSUPPORTED",
                "Snapshot index schema version is unsupported.",
            )
        try:
            idx = SnapshotStoreIndex.model_validate(raw)
        except ValidationError:
            raise OutputGuardError(
                "ERR_SNAPSHOT_CORRUPTED",
                "Snapshot index failed contract validation.",
            ) from None
        if audit_payload_safety(idx):
            raise OutputGuardError(
                "ERR_SNAPSHOT_CORRUPTED",
                "Snapshot index failed security safety audit.",
            )
        return idx

    def load_snapshot(
        self,
        snapshot_id: str | None = None,
        *,
        now: datetime | None = None,
    ) -> LoadedSnapshotView:
        """Load, integrity-verify, and compute freshness metadata for a snapshot."""
        now_dt = _utc_now(now)
        index = self.load_index()
        target_id = snapshot_id or index.latest_valid_snapshot_id
        if target_id is None:
            raise OutputGuardError(
                "ERR_SNAPSHOT_UNAVAILABLE",
                "No valid architecture snapshot is currently available.",
            )
        _validate_snapshot_id(target_id)

        entry = next((e for e in index.history if e.snapshot_id == target_id), None)
        if entry is None:
            raise OutputGuardError(
                "ERR_SNAPSHOT_NOT_FOUND",
                "Requested snapshot identifier was not found in the snapshot store.",
            )
        if entry.filename != f"{entry.snapshot_id}.json":
            raise OutputGuardError(
                "ERR_SNAPSHOT_CORRUPTED",
                "Snapshot history filename mismatch detected.",
            )
        snap_path = self.output_dir / entry.filename
        if not snap_path.is_file():
            raise OutputGuardError(
                "ERR_SNAPSHOT_CORRUPTED",
                "Snapshot payload file is missing from store.",
            )
        try:
            raw_bytes = snap_path.read_bytes()
        except OSError:
            raise OutputGuardError(
                "ERR_SNAPSHOT_CORRUPTED",
                "Snapshot payload file could not be read.",
            ) from None

        if len(raw_bytes) != entry.byte_size or _sha256_digest(raw_bytes) != entry.sha256:
            raise OutputGuardError(
                "ERR_SNAPSHOT_CORRUPTED",
                "Snapshot integrity digest or byte size mismatch.",
            )

        try:
            parsed = json.loads(raw_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
            raise OutputGuardError(
                "ERR_SNAPSHOT_CORRUPTED",
                "Snapshot payload is not valid JSON.",
            ) from None
        if not isinstance(parsed, dict):
            raise OutputGuardError(
                "ERR_SNAPSHOT_CORRUPTED",
                "Snapshot payload root must be an object.",
            )
        if not _is_supported_schema_version(parsed.get("schema_version")):
            raise OutputGuardError(
                "ERR_SNAPSHOT_SCHEMA_UNSUPPORTED",
                "Snapshot schema version is unsupported.",
            )

        try:
            model = ArchitectureSnapshot.model_validate(parsed)
        except ValidationError:
            raise OutputGuardError(
                "ERR_SNAPSHOT_CORRUPTED",
                "Snapshot payload failed contract validation.",
            ) from None
        if audit_payload_safety(model):
            raise OutputGuardError(
                "ERR_SNAPSHOT_CORRUPTED",
                "Snapshot payload failed security safety audit.",
            )

        collected_dt = _parse_utc(model.header.collected_at)
        age_seconds = max(0, int((now_dt - collected_dt).total_seconds()))
        warnings: list[SafeDiagnostic] = []

        if index.last_attempt.outcome == "failed_kept_previous" and target_id == index.latest_valid_snapshot_id:
            freshness: FreshnessStatus = "stale_due_to_failed_refresh"
            warnings.append(
                SafeDiagnostic(
                    code="WARN_SNAPSHOT_STALE_REFRESH_FAILED",
                    severity="warning",
                    component="profile_composition",
                    logical_target=target_id,
                    summary="Latest refresh failed; serving last-known-good snapshot retained from prior successful collection.",
                )
            )
        elif age_seconds > model.header.ttl_seconds:
            freshness = "stale_ttl_expired"
            warnings.append(
                SafeDiagnostic(
                    code="WARN_SNAPSHOT_STALE_TTL",
                    severity="warning",
                    component="profile_composition",
                    logical_target=target_id,
                    summary="Snapshot TTL has expired; refresh collection is recommended.",
                )
            )
        else:
            freshness = "fresh"

        if model.completeness == "partial":
            warnings.append(
                SafeDiagnostic(
                    code="WARN_SNAPSHOT_PARTIAL",
                    severity="warning",
                    component="profile_composition",
                    logical_target=target_id,
                    summary="Snapshot completed partially; inspect component statuses for failed components.",
                )
            )

        err_codes = [d.code for d in index.last_attempt.errors if d.code.startswith("ERR_")][:16]
        meta = SnapshotEnvelopeMeta(
            snapshot_id=model.header.snapshot_id,
            collected_at=model.header.collected_at,
            age_seconds=age_seconds,
            freshness=freshness,
            completeness=model.completeness,
            mode="snapshot",
            last_refresh_attempt=LastRefreshAttemptSummary(
                attempted_at=index.last_attempt.attempted_at,
                outcome=index.last_attempt.outcome,
                error_codes=err_codes,  # type: ignore[arg-type]
            ),
        )
        return LoadedSnapshotView(
            snapshot=model,
            meta=meta,
            warnings=tuple(warnings),
            index=index,
        )


__all__ = [
    "INDEX_FILENAME",
    "LoadedSnapshotView",
    "PersistResult",
    "SnapshotStore",
    "SnapshotStoreError",
]
