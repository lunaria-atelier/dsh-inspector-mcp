"""Read/write isolated SnapshotReader and atomic SnapshotStore (v0.2.0 Phase 3).

Design invariants:
- SnapshotReader is strictly read-only: zero mkdir, chmod, lock files, writes, or deletes.
- SnapshotStore handles all writes, OutputGuard pre-persist validation, atomic replace,
  recovery backups (N-C), LKG promotion (R-A), lock timeout & non-reentrancy (N-F),
  and SHA-256-verified memoization (N-D).
- Unreadable payloads (EACCES/EIO/sharing violations) are NEVER classified as content
  corruption, NEVER quarantined, and NEVER deleted solely based on errno.
"""

from __future__ import annotations

import errno
import hashlib
import json
import os
import re
import secrets
import stat
import threading
import time
from collections import OrderedDict
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Literal

from pydantic import ValidationError

from dsh_inspector.contracts.common import SNAPSHOT_ID_PATTERN, SafeDiagnostic
from dsh_inspector.contracts.config_models import (
    CollectorProfileConfig,
    McpServerConfig,
    SnapshotStoreConfig,
)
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
_RECOVER_SNAPSHOT_ID_RE = re.compile(
    r"^\.recover_(?:bak_)?(snap_[0-9]{8}T[0-9]{6}Z_[0-9a-f]{8,16})(?:_[0-9]+_[0-9a-f]+)?\.json$"
)
_O_EXCL_FLAGS = os.O_WRONLY | os.O_CREAT | os.O_EXCL
_FILE_ATTRIBUTE_REPARSE_POINT = 0x0400
_MAX_VERIFIED_DIGEST_CACHE = 256
_DEFAULT_LOCK_TIMEOUT_SECONDS = 10.0

_THREAD_HELD_LOCKS = threading.local()

EntryVerificationState = Literal[
    "verified_intact",
    "unreadable",
    "confirmed_corrupt",
    "unsupported_schema",
]


class SnapshotStoreError(RuntimeError):
    """Raised when SnapshotStore configuration or directory safety checks fail."""


class SnapshotStoreLockError(SnapshotStoreError):
    """Raised on invalid/reentrant SnapshotStore write lock usage."""


class SnapshotStoreLockTimeoutError(SnapshotStoreLockError):
    """Raised when acquiring the SnapshotStore write lock exceeds the configured timeout."""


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
    """Verified snapshot plus freshness envelope metadata."""

    snapshot: ArchitectureSnapshot
    meta: SnapshotEnvelopeMeta
    warnings: tuple[SafeDiagnostic, ...]
    index: SnapshotStoreIndex


@dataclass(frozen=True)
class VerifiedHistoryView:
    """Read-only verified view of snapshot history for list_snapshots."""

    index: SnapshotStoreIndex
    effective_latest_snapshot_id: str | None
    effective_previous_snapshot_id: str | None
    verified_entries: tuple[SnapshotHistoryEntry, ...]
    unreadable_snapshot_ids: tuple[str, ...]
    warnings: tuple[SafeDiagnostic, ...]


@dataclass(frozen=True)
class _EntryCheckResult:
    state: EntryVerificationState
    model: ArchitectureSnapshot | None = None
    file_missing: bool = False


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


_WIN_TRANSIENT_SHARE_ERRORS = frozenset({5, 32})


def _safe_unlink(path: Path) -> None:
    _clear_readonly_for_replace_win32(path)
    attempts = 25 if os.name != "posix" else 1
    for attempt in range(attempts):
        try:
            path.unlink()
            return
        except FileNotFoundError:
            return
        except OSError as exc:
            if (
                os.name != "posix"
                and getattr(exc, "winerror", None) in _WIN_TRANSIENT_SHARE_ERRORS
                and attempt + 1 < attempts
            ):
                time.sleep(0.01)
                _clear_readonly_for_replace_win32(path)
                continue
            raise


def sha256_digest(raw: bytes) -> str:
    """Compute canonical v0.2.0 sha256:<64-hex> digest."""
    return f"sha256:{hashlib.sha256(raw).hexdigest()}"


_sha256_digest = sha256_digest


def _is_supported_schema_version(ver: Any) -> bool:
    return ver == "0.2.0"


def _entry_cache_key(entry: SnapshotHistoryEntry) -> tuple[Any, ...]:
    return (
        entry.snapshot_id,
        entry.collected_at,
        entry.ttl_seconds,
        entry.completeness,
        entry.target_fingerprint,
        entry.dsh_version,
        entry.sha256,
        entry.byte_size,
    )


def _validate_index_consistency(idx: SnapshotStoreIndex) -> bool:
    """Verify SnapshotStoreIndex internal pointer, uniqueness, and attempt consistency."""
    seen_ids: set[str] = set()
    seen_filenames: set[str] = set()
    for entry in idx.history:
        if entry.filename != f"{entry.snapshot_id}.json":
            return False
        if entry.snapshot_id in seen_ids or entry.filename in seen_filenames:
            return False
        seen_ids.add(entry.snapshot_id)
        seen_filenames.add(entry.filename)

    if idx.latest_valid_snapshot_id is not None and idx.latest_valid_snapshot_id not in seen_ids:
        return False
    if idx.previous_valid_snapshot_id is not None:
        if idx.latest_valid_snapshot_id is None:
            return False
        if idx.previous_valid_snapshot_id not in seen_ids:
            return False
        if idx.previous_valid_snapshot_id == idx.latest_valid_snapshot_id:
            return False

    outcome = idx.last_attempt.outcome
    attempt_sid = idx.last_attempt.snapshot_id
    if outcome in ("succeeded", "partial_saved"):
        if attempt_sid is None or attempt_sid not in seen_ids:
            return False
    elif outcome in ("failed_kept_previous", "failed_no_valid_snapshot"):
        if attempt_sid is not None:
            return False
        if outcome == "failed_no_valid_snapshot" and idx.latest_valid_snapshot_id is not None:
            return False
    return True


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


def _is_reparse_point_win32(st: os.stat_result) -> bool:
    attrs = getattr(st, "st_file_attributes", 0)
    return bool(attrs & _FILE_ATTRIBUTE_REPARSE_POINT)


def _read_regular_file_bytes(
    path: Path,
    *,
    retries_on_oserror: int = 2,
    retry_delay_s: float = 0.005,
) -> tuple[Literal["ok", "missing", "non_regular", "io_error"], bytes | None]:
    """Read a regular non-symlink file safely, separating missing/non-regular from I/O errors."""
    attempts = max(1, retries_on_oserror + 1)
    for attempt in range(attempts):
        try:
            if os.name == "posix":
                flags = (
                    os.O_RDONLY
                    | getattr(os, "O_NOFOLLOW", 0)
                    | getattr(os, "O_NONBLOCK", 0)
                    | getattr(os, "O_CLOEXEC", 0)
                )
                try:
                    fd = os.open(str(path), flags)
                except (FileNotFoundError, NotADirectoryError):
                    return "missing", None
                except OSError as exc:
                    if exc.errno == errno.ELOOP:
                        return "non_regular", None
                    raise
                try:
                    st = os.fstat(fd)
                    if not stat.S_ISREG(st.st_mode):
                        return "non_regular", None
                    chunks: list[bytes] = []
                    while True:
                        chunk = os.read(fd, 65536)
                        if not chunk:
                            break
                        chunks.append(chunk)
                    return "ok", b"".join(chunks)
                finally:
                    os.close(fd)
            else:
                try:
                    st = os.lstat(path)
                except (FileNotFoundError, NotADirectoryError):
                    return "missing", None
                if stat.S_ISLNK(st.st_mode) or _is_reparse_point_win32(st) or not stat.S_ISREG(st.st_mode):
                    return "non_regular", None
                return "ok", path.read_bytes()
        except (FileNotFoundError, NotADirectoryError):
            return "missing", None
        except OSError:
            if attempt + 1 < attempts:
                time.sleep(retry_delay_s)
                continue
            return "io_error", None
    return "io_error", None


def _get_held_locks_set() -> set[str]:
    held = getattr(_THREAD_HELD_LOCKS, "keys", None)
    if held is None:
        held = set()
        _THREAD_HELD_LOCKS.keys = held
    return held


def _build_freshness_meta(
    model: ArchitectureSnapshot,
    index: SnapshotStoreIndex,
    *,
    now_dt: datetime,
    degraded_from_unreadable: bool = False,
) -> tuple[SnapshotEnvelopeMeta, tuple[SafeDiagnostic, ...]]:
    collected_dt = _parse_utc(model.header.collected_at)
    age_seconds = max(0, int((now_dt - collected_dt).total_seconds()))
    warnings: list[SafeDiagnostic] = []
    snap_id = model.header.snapshot_id

    if degraded_from_unreadable:
        freshness: FreshnessStatus = "stale_due_to_failed_refresh"
        warnings.append(
            SafeDiagnostic(
                code="WARN_SNAPSHOT_STALE_REFRESH_FAILED",
                severity="warning",
                component="profile_composition",
                logical_target=snap_id,
                summary=(
                    "Latest snapshot is currently unreadable; serving older verified "
                    "last-known-good snapshot without mutating store index."
                ),
            )
        )
    elif (
        index.last_attempt.outcome in ("failed_kept_previous", "failed_no_valid_snapshot")
        and (
            snap_id == index.latest_valid_snapshot_id
            or (
                index.history
                and snap_id == index.history[0].snapshot_id
                and index.latest_valid_snapshot_id is None
            )
        )
    ):
        freshness = "stale_due_to_failed_refresh"
        warnings.append(
            SafeDiagnostic(
                code="WARN_SNAPSHOT_STALE_REFRESH_FAILED",
                severity="warning",
                component="profile_composition",
                logical_target=snap_id,
                summary=(
                    "Latest refresh failed; serving last-known-good snapshot retained "
                    "from prior successful collection."
                ),
            )
        )
    elif (
        index.last_attempt.outcome == "failed_kept_previous"
        and index.history
        and index.history[0].snapshot_id == snap_id
    ):
        freshness = "stale_due_to_failed_refresh"
        warnings.append(
            SafeDiagnostic(
                code="WARN_SNAPSHOT_STALE_REFRESH_FAILED",
                severity="warning",
                component="profile_composition",
                logical_target=snap_id,
                summary=(
                    "Latest refresh failed; serving recovered verified snapshot "
                    "retained from prior successful collection."
                ),
            )
        )
    elif age_seconds > model.header.ttl_seconds:
        freshness = "stale_ttl_expired"
        warnings.append(
            SafeDiagnostic(
                code="WARN_SNAPSHOT_STALE_TTL",
                severity="warning",
                component="profile_composition",
                logical_target=snap_id,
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
                logical_target=snap_id,
                summary="Snapshot completed partially; inspect component statuses for failed components.",
            )
        )

    err_codes = [d.code for d in index.last_attempt.errors if d.code.startswith("ERR_")][:16]
    meta = SnapshotEnvelopeMeta(
        snapshot_id=snap_id,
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
    return meta, tuple(warnings)


def _verify_bytes_against_entry(
    raw_bytes: bytes,
    entry: SnapshotHistoryEntry,
    *,
    need_model: bool,
    verified_digests: OrderedDict[tuple[Any, ...], bool] | None = None,
    cache_lock: threading.Lock | None = None,
) -> _EntryCheckResult:
    actual_size = len(raw_bytes)
    if actual_size != entry.byte_size:
        return _EntryCheckResult(state="confirmed_corrupt")
    actual_sha = _sha256_digest(raw_bytes)
    if actual_sha != entry.sha256:
        return _EntryCheckResult(state="confirmed_corrupt")

    cache_key = _entry_cache_key(entry)
    if not need_model and verified_digests is not None and cache_lock is not None:
        with cache_lock:
            if cache_key in verified_digests:
                verified_digests.move_to_end(cache_key)
                return _EntryCheckResult(state="verified_intact")

    try:
        parsed = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
        return _EntryCheckResult(state="confirmed_corrupt")
    if not isinstance(parsed, dict):
        return _EntryCheckResult(state="confirmed_corrupt")
    if not _is_supported_schema_version(parsed.get("schema_version")):
        return _EntryCheckResult(state="unsupported_schema")

    try:
        model = ArchitectureSnapshot.model_validate(parsed)
    except ValidationError:
        return _EntryCheckResult(state="confirmed_corrupt")

    # Enforce strict index <-> payload identity and redundant metadata consistency (H1).
    if (
        model.header.snapshot_id != entry.snapshot_id
        or model.header.collected_at != entry.collected_at
        or model.header.ttl_seconds != entry.ttl_seconds
        or model.completeness != entry.completeness
        or model.header.target_fingerprint != entry.target_fingerprint
        or model.environment.installation.dsh_version != entry.dsh_version
    ):
        return _EntryCheckResult(state="confirmed_corrupt")

    # Audit the parsed JSON tree directly (avoids redundant model_dump traversal; N-D).
    if audit_payload_safety(parsed):
        return _EntryCheckResult(state="confirmed_corrupt")

    if verified_digests is not None and cache_lock is not None:
        with cache_lock:
            verified_digests[cache_key] = True
            verified_digests.move_to_end(cache_key)
            while len(verified_digests) > _MAX_VERIFIED_DIGEST_CACHE:
                verified_digests.popitem(last=False)

    return _EntryCheckResult(state="verified_intact", model=model)


class SnapshotReader:
    """Strictly read-only snapshot consumer with zero write, lock, or repair side effects."""

    def __init__(
        self,
        snapshot_dir: Path | str,
        *,
        output_guard: OutputGuard | None = None,
    ) -> None:
        self.snapshot_dir = Path(snapshot_dir).resolve(strict=False)
        self._output_guard = output_guard or OutputGuard()
        self._verified_digests: OrderedDict[tuple[Any, ...], bool] = OrderedDict()
        self._cache_lock = threading.Lock()

    @classmethod
    def from_server_config(
        cls,
        server_config: McpServerConfig,
        *,
        output_guard: OutputGuard | None = None,
    ) -> SnapshotReader:
        return cls(server_config.snapshot_reader.snapshot_dir, output_guard=output_guard)

    @property
    def index_path(self) -> Path:
        return self.snapshot_dir / INDEX_FILENAME

    def _record_verified_entry(self, entry: SnapshotHistoryEntry) -> None:
        key = _entry_cache_key(entry)
        with self._cache_lock:
            self._verified_digests[key] = True
            self._verified_digests.move_to_end(key)
            while len(self._verified_digests) > _MAX_VERIFIED_DIGEST_CACHE:
                self._verified_digests.popitem(last=False)

    def _verify_entry(
        self,
        entry: SnapshotHistoryEntry,
        *,
        need_model: bool,
    ) -> _EntryCheckResult:
        if entry.filename != f"{entry.snapshot_id}.json":
            return _EntryCheckResult(state="confirmed_corrupt")
        snap_path = self.snapshot_dir / entry.filename
        status, raw_bytes = _read_regular_file_bytes(snap_path)
        if status == "io_error":
            return _EntryCheckResult(state="unreadable")
        if status == "missing":
            return _EntryCheckResult(state="confirmed_corrupt", file_missing=True)
        if status != "ok" or raw_bytes is None:
            return _EntryCheckResult(state="confirmed_corrupt")
        return _verify_bytes_against_entry(
            raw_bytes,
            entry,
            need_model=need_model,
            verified_digests=self._verified_digests,
            cache_lock=self._cache_lock,
        )

    def load_index(self) -> SnapshotStoreIndex:
        """Load and strictly validate index.json without touching disk or acquiring write locks."""
        status, raw_bytes = _read_regular_file_bytes(self.index_path)
        if status == "missing":
            raise OutputGuardError(
                "ERR_SNAPSHOT_UNAVAILABLE",
                "No valid architecture snapshot index exists.",
            )
        if status == "io_error":
            raise OutputGuardError(
                "ERR_SNAPSHOT_UNAVAILABLE",
                "Snapshot store index is currently unreadable.",
            )
        if status != "ok" or raw_bytes is None:
            raise OutputGuardError(
                "ERR_SNAPSHOT_CORRUPTED",
                "Snapshot index is not a regular file.",
            )
        try:
            raw = json.loads(raw_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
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
        if not _validate_index_consistency(idx):
            raise OutputGuardError(
                "ERR_SNAPSHOT_CORRUPTED",
                "Snapshot index failed internal consistency validation.",
            )
        if audit_payload_safety(raw):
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
        _retried_rotation: bool = False,
    ) -> LoadedSnapshotView:
        """Load and integrity-verify a snapshot without mutating index or permissions."""
        now_dt = _utc_now(now)
        index = self.load_index()

        # Explicit snapshot_id lookup: strict identity match, never substitute another snapshot.
        if snapshot_id is not None:
            _validate_snapshot_id(snapshot_id)
            entry = next((e for e in index.history if e.snapshot_id == snapshot_id), None)
            if entry is None:
                raise OutputGuardError(
                    "ERR_SNAPSHOT_NOT_FOUND",
                    "Requested snapshot identifier was not found in the snapshot store.",
                )
            check = self._verify_entry(entry, need_model=True)
            if check.state == "verified_intact" and check.model is not None:
                meta, warnings = _build_freshness_meta(check.model, index, now_dt=now_dt)
                return LoadedSnapshotView(
                    snapshot=check.model,
                    meta=meta,
                    warnings=warnings,
                    index=index,
                )
            if check.state == "unreadable":
                raise OutputGuardError(
                    "ERR_SNAPSHOT_UNAVAILABLE",
                    "Requested snapshot payload is currently unreadable.",
                )
            if check.state == "unsupported_schema":
                raise OutputGuardError(
                    "ERR_SNAPSHOT_SCHEMA_UNSUPPORTED",
                    "Snapshot schema version is unsupported.",
                )
            if check.file_missing:
                fresh_index = self.load_index()
                if not any(e.snapshot_id == snapshot_id for e in fresh_index.history):
                    raise OutputGuardError(
                        "ERR_SNAPSHOT_NOT_FOUND",
                        "Requested snapshot identifier was rotated out of the snapshot store.",
                    )
            raise OutputGuardError(
                "ERR_SNAPSHOT_CORRUPTED",
                "Snapshot integrity or schema validation failed.",
            )

        # Default LKG selection with read-only R-A fallback & permission recovery.
        if not index.history:
            raise OutputGuardError(
                "ERR_SNAPSHOT_UNAVAILABLE",
                "No valid architecture snapshot is currently available.",
            )

        latest_ptr = index.latest_valid_snapshot_id
        latest_idx: int | None = None
        if latest_ptr is not None:
            latest_idx = next(
                (i for i, e in enumerate(index.history) if e.snapshot_id == latest_ptr),
                None,
            )

        degraded_from_unreadable = False
        saw_corrupt = False
        saw_unsupported = False
        saw_unreadable = False

        for i, entry in enumerate(index.history):
            if latest_idx is not None and i < latest_idx:
                # Entry is newer than latest_valid_snapshot_id (previously unreadable);
                # opportunistically recover if permissions have been restored.
                check = self._verify_entry(entry, need_model=True)
                if check.state == "verified_intact" and check.model is not None:
                    meta, warnings = _build_freshness_meta(
                        check.model,
                        index,
                        now_dt=now_dt,
                        degraded_from_unreadable=False,
                    )
                    return LoadedSnapshotView(
                        snapshot=check.model,
                        meta=meta,
                        warnings=warnings,
                        index=index,
                    )
                continue

            if latest_idx is not None and i == latest_idx:
                check = self._verify_entry(entry, need_model=True)
                if check.state == "verified_intact" and check.model is not None:
                    meta, warnings = _build_freshness_meta(
                        check.model,
                        index,
                        now_dt=now_dt,
                        degraded_from_unreadable=False,
                    )
                    return LoadedSnapshotView(
                        snapshot=check.model,
                        meta=meta,
                        warnings=warnings,
                        index=index,
                    )
                if check.state == "confirmed_corrupt":
                    if check.file_missing and not _retried_rotation:
                        fresh_index = self.load_index()
                        if fresh_index.latest_valid_snapshot_id != index.latest_valid_snapshot_id:
                            return self.load_snapshot(None, now=now_dt, _retried_rotation=True)
                    raise OutputGuardError(
                        "ERR_SNAPSHOT_CORRUPTED",
                        "Snapshot integrity or schema validation failed.",
                    )
                if check.state == "unsupported_schema":
                    raise OutputGuardError(
                        "ERR_SNAPSHOT_SCHEMA_UNSUPPORTED",
                        "Snapshot schema version is unsupported.",
                    )
                # latest_valid_snapshot_id is unreadable -> safely try older verified entries.
                degraded_from_unreadable = True
                saw_unreadable = True
                continue

            # Fallback scan for entries older than an unreadable latest_ptr, or when latest_ptr is None.
            check = self._verify_entry(entry, need_model=True)
            if check.state == "verified_intact" and check.model is not None:
                is_degraded = degraded_from_unreadable or latest_ptr is None
                meta, warnings = _build_freshness_meta(
                    check.model,
                    index,
                    now_dt=now_dt,
                    degraded_from_unreadable=is_degraded,
                )
                return LoadedSnapshotView(
                    snapshot=check.model,
                    meta=meta,
                    warnings=warnings,
                    index=index,
                )
            if check.state == "unreadable":
                saw_unreadable = True
            elif check.state == "unsupported_schema":
                saw_unsupported = True
            else:
                saw_corrupt = True

        if latest_ptr is None and saw_unreadable and not saw_corrupt and not saw_unsupported:
            raise OutputGuardError(
                "ERR_SNAPSHOT_UNAVAILABLE",
                "No readable verified architecture snapshot is currently available.",
            )
        if degraded_from_unreadable and not saw_corrupt and not saw_unsupported:
            raise OutputGuardError(
                "ERR_SNAPSHOT_UNAVAILABLE",
                "No readable verified architecture snapshot is currently available.",
            )
        if saw_unsupported and not saw_corrupt:
            raise OutputGuardError(
                "ERR_SNAPSHOT_SCHEMA_UNSUPPORTED",
                "Snapshot schema version is unsupported.",
            )
        if saw_corrupt:
            raise OutputGuardError(
                "ERR_SNAPSHOT_CORRUPTED",
                "Snapshot integrity or schema validation failed.",
            )
        raise OutputGuardError(
            "ERR_SNAPSHOT_UNAVAILABLE",
            "No valid architecture snapshot is currently available.",
        )

    def inspect_verified_history(self, *, now: datetime | None = None) -> VerifiedHistoryView:
        """Inspect history read-only for list_snapshots consistency with load_snapshot(None)."""
        del now  # Freshness per item is computed by the caller against the target timestamp.
        index = self.load_index()
        if index.latest_valid_snapshot_id is not None:
            latest_entry = next(
                (e for e in index.history if e.snapshot_id == index.latest_valid_snapshot_id),
                None,
            )
            if latest_entry is not None:
                latest_check = self._verify_entry(latest_entry, need_model=False)
                if latest_check.state == "confirmed_corrupt":
                    raise OutputGuardError(
                        "ERR_SNAPSHOT_CORRUPTED",
                        "Snapshot integrity or schema validation failed.",
                    )
                if latest_check.state == "unsupported_schema":
                    raise OutputGuardError(
                        "ERR_SNAPSHOT_SCHEMA_UNSUPPORTED",
                        "Snapshot schema version is unsupported.",
                    )

        verified_entries: list[SnapshotHistoryEntry] = []
        unreadable_ids: list[str] = []
        for entry in index.history:
            check = self._verify_entry(entry, need_model=False)
            if check.state == "verified_intact":
                verified_entries.append(entry)
            elif check.state == "unreadable":
                unreadable_ids.append(entry.snapshot_id)

        eff_latest = verified_entries[0].snapshot_id if verified_entries else None
        eff_prev = verified_entries[1].snapshot_id if len(verified_entries) > 1 else None
        warnings: list[SafeDiagnostic] = []
        if unreadable_ids:
            warnings.append(
                SafeDiagnostic(
                    code="WARN_SNAPSHOT_STALE_REFRESH_FAILED",
                    severity="warning",
                    component="profile_composition",
                    logical_target=unreadable_ids[0],
                    summary=(
                        f"{len(unreadable_ids)} snapshot history entry(ies) are currently "
                        "unreadable and preserved without modification."
                    ),
                )
            )
        return VerifiedHistoryView(
            index=index,
            effective_latest_snapshot_id=eff_latest,
            effective_previous_snapshot_id=eff_prev,
            verified_entries=tuple(verified_entries),
            unreadable_snapshot_ids=tuple(unreadable_ids),
            warnings=tuple(warnings),
        )


class SnapshotStore:
    """Atomic, OutputGuard-gated, LKG-preserving snapshot repository (writer/manager side)."""

    def __init__(
        self,
        config: SnapshotStoreConfig,
        *,
        output_guard: OutputGuard | None = None,
        protected_roots: Sequence[Path] = (),
        lock_timeout_seconds: float = _DEFAULT_LOCK_TIMEOUT_SECONDS,
    ) -> None:
        if lock_timeout_seconds <= 0:
            raise SnapshotStoreError("lock_timeout_seconds must be positive.")
        self.config = config
        self.output_dir = Path(config.output_dir).resolve(strict=False)
        self._file_mode = int(config.file_mode_octal, 8)
        self._output_guard = output_guard or OutputGuard()
        self._lock_timeout_seconds = float(lock_timeout_seconds)
        self._reader = SnapshotReader(self.output_dir, output_guard=self._output_guard)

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
        lock_timeout_seconds: float = _DEFAULT_LOCK_TIMEOUT_SECONDS,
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
            lock_timeout_seconds=lock_timeout_seconds,
        )

    @property
    def index_path(self) -> Path:
        return self.output_dir / INDEX_FILENAME

    def as_reader(self) -> SnapshotReader:
        """Return the strictly read-only SnapshotReader bound to this store directory."""
        return self._reader

    @contextmanager
    def _store_lock(self, *, timeout_seconds: float | None = None) -> Iterator[None]:
        """Acquire a non-reentrant, bounded-timeout exclusive cross-process write lock."""
        lock_path = (self.output_dir / ".snapshot_store.lock").resolve(strict=False)
        lock_key = str(lock_path)
        held_locks = _get_held_locks_set()
        if lock_key in held_locks:
            raise SnapshotStoreLockError(
                "Reentrant SnapshotStore lock acquisition is forbidden."
            )

        eff_timeout = self._lock_timeout_seconds if timeout_seconds is None else float(timeout_seconds)
        if eff_timeout <= 0:
            raise SnapshotStoreLockError("Lock timeout must be positive.")

        self.output_dir.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(lock_path), os.O_RDWR | os.O_CREAT, 0o600)
        locked = False
        deadline = time.perf_counter() + eff_timeout
        try:
            while True:
                try:
                    if os.name == "posix":
                        import fcntl

                        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    else:
                        import msvcrt

                        if os.fstat(fd).st_size == 0:
                            os.write(fd, b"\0")
                        os.lseek(fd, 0, os.SEEK_SET)
                        msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                    locked = True
                    break
                except OSError as exc:
                    is_contention = (
                        isinstance(exc, BlockingIOError)
                        or exc.errno in (errno.EAGAIN, errno.EACCES, errno.EWOULDBLOCK, errno.EDEADLK)
                        or os.name != "posix"
                    )
                    if not is_contention:
                        raise
                    if time.perf_counter() >= deadline:
                        raise SnapshotStoreLockTimeoutError(
                            "Timed out waiting for SnapshotStore write lock."
                        ) from None
                    time.sleep(0.025)

            held_locks.add(lock_key)
            yield
        finally:
            held_locks.discard(lock_key)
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
        """Remove leftover .tmp_* files created by interrupted prior writes (preserves .recover_*)."""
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

    def _recover_pending_backups_unlocked(self) -> int:
        """Restore valid .recover_* backups preserved after double-failure index commits (N-C)."""
        existing = self._try_read_existing_index()
        if existing is None:
            # Fail-safe: never remove or alter recovery backups without a readable valid index.
            return 0
        by_id = {e.snapshot_id: e for e in existing.history}
        now_ts = time.time()
        cutoff = now_ts - (self.config.max_age_days * 86_400)
        recovered = 0
        removed_stale = False

        for child in sorted(self.output_dir.iterdir(), key=lambda p: p.name):
            if not child.name.startswith(".recover_"):
                continue
            match = _RECOVER_SNAPSHOT_ID_RE.fullmatch(child.name)
            if match is None:
                continue
            status, rec_bytes = _read_regular_file_bytes(child)
            if status != "ok" or rec_bytes is None:
                continue
            snap_id = match.group(1)
            entry = by_id.get(snap_id)
            if entry is None:
                try:
                    if child.stat().st_mtime < cutoff:
                        _safe_unlink(child)
                        removed_stale = True
                except OSError:
                    continue
                continue

            # If live payload already verifies intact, drop redundant backup.
            current_check = self._reader._verify_entry(entry, need_model=False)
            if current_check.state == "verified_intact":
                try:
                    _safe_unlink(child)
                    removed_stale = True
                except OSError:
                    continue
                continue
            if current_check.state == "unreadable":
                # Preserve backup until unreadable target becomes readable again.
                continue

            rec_check = _verify_bytes_against_entry(rec_bytes, entry, need_model=False)
            if rec_check.state != "verified_intact":
                continue

            target_path = self.output_dir / entry.filename
            try:
                _clear_readonly_for_replace_win32(target_path)
                _clear_readonly_for_replace_win32(child)
                os.replace(child, target_path)
                if os.name == "posix":
                    os.chmod(target_path, self._file_mode)
                else:
                    os.chmod(target_path, self._file_mode)
                self._reader._record_verified_entry(entry)
                recovered += 1
            except OSError:
                continue

        if recovered > 0 or removed_stale:
            _fsync_dir(self.output_dir)
        return recovered

    def recover_pending_backups(self) -> int:
        """Attempt to recover any preserved .recover_* backups matching the active index."""
        with self._store_lock():
            return self._recover_pending_backups_unlocked()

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
        """Recover valid pending backups and remove unreferenced snap_*.json files."""
        with self._store_lock():
            self._recover_pending_backups_unlocked()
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
                _clear_readonly_for_replace_win32(target_path)
                if target_path.name == INDEX_FILENAME:
                    os.chmod(tmp_path, stat.S_IREAD | stat.S_IWRITE)
                else:
                    os.chmod(tmp_path, self._file_mode)
            attempts = 25 if os.name != "posix" else 1
            for attempt in range(attempts):
                try:
                    os.replace(tmp_path, target_path)
                    break
                except OSError as exc:
                    if (
                        os.name != "posix"
                        and getattr(exc, "winerror", None) in _WIN_TRANSIENT_SHARE_ERRORS
                        and attempt + 1 < attempts
                    ):
                        time.sleep(0.01)
                        _clear_readonly_for_replace_win32(target_path)
                        continue
                    raise
            _fsync_dir(self.output_dir)
        except Exception:
            _safe_unlink(tmp_path)
            raise

    def _write_index_atomic(self, index: SnapshotStoreIndex) -> None:
        dumped = index.model_dump(by_alias=True)
        validated = SnapshotStoreIndex.model_validate(dumped)
        if not _validate_index_consistency(validated):
            raise OutputGuardError(
                "ERR_SNAPSHOT_CORRUPTED",
                "Snapshot store index failed internal consistency validation.",
            )
        findings = audit_payload_safety(dumped)
        if findings:
            raise OutputGuardError(
                "ERR_SECURITY_POLICY_BLOCKED",
                "Snapshot store index failed security safety audit.",
                findings=findings,
            )
        compact = json.dumps(validated.model_dump(by_alias=True), ensure_ascii=False, separators=(",", ":"))
        self._atomic_write_bytes(self.index_path, compact.encode("utf-8"), "index")

    def _try_read_existing_index(self) -> SnapshotStoreIndex | None:
        try:
            return self._reader.load_index()
        except OutputGuardError:
            return None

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

    def _preserve_failed_backup(self, backup_path: Path, snap_id: str) -> None:
        """Preserve a recovery backup across double failures (N-C); never delete it."""
        canonical = self.output_dir / f".recover_{snap_id}.json"
        if backup_path == canonical:
            return
        try:
            _clear_readonly_for_replace_win32(backup_path)
            _clear_readonly_for_replace_win32(canonical)
            os.replace(backup_path, canonical)
            _fsync_dir(self.output_dir)
        except OSError:
            # Leave original .recover_bak_* file untouched on disk for manual/future recovery.
            return

    def persist_snapshot(
        self,
        snapshot: ArchitectureSnapshot | Mapping[str, Any],
        *,
        now: datetime | None = None,
    ) -> PersistResult:
        """Validate via OutputGuard (mandatory gate), write atomically, and prune history."""
        now_dt = _utc_now(now)
        with self._store_lock():
            self._recover_pending_backups_unlocked()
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
            retained_old_history, verified_old_entries, corrupted_old_entries = (
                self._inspect_existing_history(
                    old_index,
                    exclude_snapshot_id=snap_id,
                )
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
            dedup_history = [new_entry, *retained_old_history]
            kept_history, pruned_entries = self._apply_retention(
                dedup_history,
                latest_id=snap_id,
                now_dt=now_dt,
            )
            verified_id_set = {snap_id} | {e.snapshot_id for e in verified_old_entries}
            prev_valid = next(
                (e.snapshot_id for e in kept_history[1:] if e.snapshot_id in verified_id_set),
                None,
            )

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
                        / f".recover_bak_{snap_id}_{os.getpid()}_{secrets.token_hex(4)}.json"
                    )
                    try:
                        os.link(snap_path, cand_backup)
                        backup_path = cand_backup
                    except OSError:
                        backup_path = None
                        if prior_bytes is not None:
                            try:
                                self._atomic_write_bytes(cand_backup, prior_bytes, f"bak_{snap_id}")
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
                    if not restored and already_indexed and prior_bytes is not None:
                        try:
                            self._atomic_write_bytes(snap_path, prior_bytes, f"restore_{snap_id}")
                            restored = True
                        except OSError:
                            restored = False
                    if restored:
                        if backup_path is not None and backup_path.exists():
                            try:
                                _safe_unlink(backup_path)
                            except OSError:
                                pass
                    else:
                        # Double failure (N-C): preserve recovery backup if it exists!
                        if backup_path is not None and backup_path.exists():
                            self._preserve_failed_backup(backup_path, snap_id)
                        # Remove uncommitted new payload so it isn't mistaken for valid committed bytes.
                        if not already_indexed or prior_bytes is None or (backup_path is not None and backup_path.exists()):
                            try:
                                _safe_unlink(snap_path)
                                _fsync_dir(self.output_dir)
                            except OSError:
                                pass
                raise

            self._reader._record_verified_entry(new_entry)

            backup_removed = False
            if backup_path is not None and backup_path.exists():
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
    ) -> tuple[list[SnapshotHistoryEntry], list[SnapshotHistoryEntry], list[SnapshotHistoryEntry]]:
        """Inspect existing history preserving newest-first order (R-A).

        Returns (retained_history, verified_entries, corrupted_entries).
        Unreadable entries remain in retained_history ONLY (never promoted as LKG,
        never quarantined, never marked ERR_SNAPSHOT_CORRUPTED).
        """
        if existing is None or not existing.history:
            return [], [], []

        retained_history: list[SnapshotHistoryEntry] = []
        verified_entries: list[SnapshotHistoryEntry] = []
        corrupted_entries: list[SnapshotHistoryEntry] = []
        seen_ids: set[str] = set()

        for cand in existing.history:
            if cand.snapshot_id in seen_ids:
                continue
            seen_ids.add(cand.snapshot_id)
            if exclude_snapshot_id is not None and cand.snapshot_id == exclude_snapshot_id:
                continue
            check = self._reader._verify_entry(cand, need_model=False)
            if check.state == "verified_intact":
                retained_history.append(cand)
                verified_entries.append(cand)
            elif check.state == "unreadable":
                retained_history.append(cand)
            else:
                corrupted_entries.append(cand)
        return retained_history, verified_entries, corrupted_entries

    def _record_failed_attempt_unlocked(
        self,
        errors: Sequence[SafeDiagnostic],
        *,
        attempted_at: datetime | None = None,
    ) -> SnapshotStoreIndex:
        now_dt = _utc_now(attempted_at)
        self._recover_pending_backups_unlocked()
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
        retained_history, verified_entries, corrupted_entries = self._inspect_existing_history(existing)
        corrupted_ids = [e.snapshot_id for e in corrupted_entries]
        safe_errors = _append_corruption_diagnostics(safe_errors, corrupted_ids)

        if verified_entries:
            new_latest_id = verified_entries[0].snapshot_id
            new_prev_id = verified_entries[1].snapshot_id if len(verified_entries) > 1 else None
            outcome: RefreshOutcome = "failed_kept_previous"
        else:
            new_latest_id = None
            new_prev_id = None
            outcome = "failed_no_valid_snapshot"

        updated = SnapshotStoreIndex(
            schema_version="0.2.0",
            latest_valid_snapshot_id=new_latest_id,
            previous_valid_snapshot_id=new_prev_id,
            last_attempt=RefreshAttemptRecord(
                attempted_at=_format_utc(now_dt),
                outcome=outcome,
                snapshot_id=None,
                errors=safe_errors,
            ),
            retention_policy=RetentionPolicyInfo(
                max_snapshots=self.config.max_snapshots,
                max_age_days=self.config.max_age_days,
            ),
            history=retained_history,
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
        """Record a failed refresh while promoting the newest verified-intact LKG (R-A)."""
        with self._store_lock():
            return self._record_failed_attempt_unlocked(errors, attempted_at=attempted_at)

    def load_index(self) -> SnapshotStoreIndex:
        """Lock-free delegation to read-only SnapshotReader."""
        return self._reader.load_index()

    def load_snapshot(
        self,
        snapshot_id: str | None = None,
        *,
        now: datetime | None = None,
    ) -> LoadedSnapshotView:
        """Lock-free delegation to read-only SnapshotReader."""
        return self._reader.load_snapshot(snapshot_id=snapshot_id, now=now)


__all__ = [
    "INDEX_FILENAME",
    "LoadedSnapshotView",
    "PersistResult",
    "SnapshotReader",
    "SnapshotStore",
    "SnapshotStoreError",
    "SnapshotStoreLockError",
    "SnapshotStoreLockTimeoutError",
    "VerifiedHistoryView",
]
