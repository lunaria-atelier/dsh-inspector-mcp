"""Controlled read-only filesystem access with unbypassable blacklist, TOCTOU defense, and quotas."""

from __future__ import annotations

import errno
import fnmatch
import os
import stat
import time
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path, PurePosixPath
from typing import TYPE_CHECKING, Literal

if TYPE_CHECKING:
    from dsh_inspector.contracts.config_models import CollectorProfileConfig

DEFAULT_MAX_FILE_BYTES = 512 * 1024  # 512 KiB
DEFAULT_MAX_TAIL_BYTES = 256 * 1024  # 256 KiB

DEFAULT_ALLOWED_PROFILE_STRUCTURAL_FILES: tuple[str, ...] = (
    "package.json",
    "pnpm-workspace.yaml",
    "pnpm-lock.yaml",
    "cordis.yml",
    "cordis.patch.yml",
)

# Hardcoded, unbypassable filename blacklist (profile config CANNOT override these).
HARDCODED_FILENAME_PATTERNS: tuple[str, ...] = (
    ".env",
    ".env*",
    "*.env",
    ".anonymous-user-id",
    "asr.json",
    "wake-schedule.json",
    "*secret*",
    "*credential*",
    "*cookie*",
    "*private*",
    "*passwd*",
    "*.pem",
    "*.key",
    "*.p12",
    "*.pfx",
    "*.jks",
    "*.keystore",
    "*.kdbx",
    "*.sqlite",
    "*.sqlite*",
    "*.db",
    "*.db-*",
    "*.wal",
    "*.shm",
    "*.ldb",
    "*.bak",
    "*.bak-*",
    "*.orig",
    "*.old",
    "*.tmp",
    "*~",
    "*.jsonl",
    "id_rsa*",
    "id_ed25519*",
)

# Hardcoded, unbypassable directory blacklist (private chats, memories, credentials, keys, backups).
HARDCODED_DIR_NAMES: frozenset[str] = frozenset(
    {
        ".plugin-manager",
        "memory",
        "memories",
        "chat_history",
        "chats",
        "conversations",
        "messages",
        "sessions",
        "im_cache",
        "chat_cache",
        "dialogues",
        "transcripts",
        "user_data",
        "vector_store",
        "chromadb",
        "lancedb",
        "qdrant",
        "faiss",
        "personas",
        "character_cards",
        "characters",
        "attachments",
        "cache",
        "secrets",
        "credentials",
        "private",
        "certs",
        "keys",
        ".ssh",
        ".aws",
        ".gnupg",
    }
)

_PARENT_DIR_PATTERN_BLACKLIST: frozenset[str] = frozenset(
    {"*secret*", "*credential*", "*cookie*", "*private*", "*passwd*"}
)

_WINDOWS_RESERVED_DEVICES: frozenset[str] = frozenset(
    {
        "con",
        "prn",
        "aux",
        "nul",
        *(f"com{i}" for i in range(1, 10)),
        *(f"lpt{i}" for i in range(1, 10)),
    }
)

_FILE_ATTRIBUTE_REPARSE_POINT = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_BINARY = getattr(os, "O_BINARY", 0)
_O_NOINHERIT = getattr(os, "O_NOINHERIT", 0)
_EFTYPE = getattr(errno, "EFTYPE", -1)

QuotaKind = Literal[
    "max_files_scanned",
    "max_scan_depth",
    "max_total_bytes",
    "max_duration_seconds",
]


class SecurityViolationError(PermissionError):
    """Base exception for any path isolation or blacklist violation."""


class PathEscapeError(SecurityViolationError):
    """Raised when a path escapes configured allowed roots."""


class SymlinkNotAllowedError(PathEscapeError):
    """Raised when encountering a disallowed symlink or reparse point."""


class SpecialFileError(SecurityViolationError):
    """Raised when targeting a FIFO, socket, device node, or Windows reserved device."""


class BlacklistedPathError(SecurityViolationError):
    """Raised when accessing a hardcoded, allowlist-denied, or profile-blacklisted path."""


class FileTooLargeError(ValueError):
    """Raised when a file exceeds SafeReader's configured byte cap."""


class ScanQuotaExceededError(RuntimeError):
    """Raised when SafeReader exceeds a configured scan quota or duration limit."""

    def __init__(self, quota_kind: QuotaKind, message: str) -> None:
        super().__init__(message)
        self.quota_kind: QuotaKind = quota_kind


def _match_extra_pattern(rel_posix: str, pattern: str) -> bool:
    norm_rel = rel_posix.replace("\\", "/").lstrip("./").lower()
    norm_pat = pattern.replace("\\", "/").lstrip("./").lower()
    if not norm_pat:
        return False
    if fnmatch.fnmatch(norm_rel, norm_pat):
        return True
    if norm_pat.endswith("/**"):
        prefix = norm_pat[:-3].rstrip("/")
        if norm_rel == prefix or norm_rel.startswith(prefix + "/"):
            return True
    if "/" not in norm_pat:
        parts = PurePosixPath(norm_rel).parts
        if any(fnmatch.fnmatch(part, norm_pat) for part in parts):
            return True
    return False


def _is_windows_reserved_device_path(raw_str: str) -> bool:
    if raw_str.startswith("\\\\.\\") or raw_str.startswith("\\\\?\\"):
        return True
    if raw_str.startswith("//./") or raw_str.startswith("//?/"):
        return True
    for part in raw_str.replace("\\", "/").split("/"):
        if not part or part in (".", ".."):
            continue
        stem = part.split(".", 1)[0].rstrip(" ").lower()
        if stem in _WINDOWS_RESERVED_DEVICES:
            return True
    return False


def _is_symlink_or_reparse(st: os.stat_result) -> bool:
    if stat.S_ISLNK(st.st_mode):
        return True
    attrs = getattr(st, "st_file_attributes", 0)
    return bool(attrs & _FILE_ATTRIBUTE_REPARSE_POINT)


def _strip_win_extended_prefix(path_str: str) -> str:
    if path_str.startswith("\\\\?\\UNC\\"):
        return "\\\\" + path_str[8:]
    if path_str.startswith("\\\\?\\"):
        return path_str[4:]
    return path_str


def _windows_final_path_from_handle(handle: int) -> str | None:
    if os.name != "nt":
        return None
    import ctypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.GetFinalPathNameByHandleW.argtypes = [
        ctypes.c_void_p,
        ctypes.c_wchar_p,
        ctypes.c_uint32,
        ctypes.c_uint32,
    ]
    kernel32.GetFinalPathNameByHandleW.restype = ctypes.c_uint32
    buf_len = 1024
    for _ in range(3):
        buf = ctypes.create_unicode_buffer(buf_len)
        rc = kernel32.GetFinalPathNameByHandleW(handle, buf, buf_len, 0)
        if rc == 0:
            return None
        if rc < buf_len:
            return _strip_win_extended_prefix(buf.value)
        buf_len = rc + 16
    return None


def _windows_final_path_from_fd(fd: int) -> str | None:
    if os.name != "nt":
        return None
    import msvcrt

    return _windows_final_path_from_handle(msvcrt.get_osfhandle(fd))


def _windows_final_path_from_dir(dir_path: Path) -> str | None:
    if os.name != "nt":
        return None
    import ctypes
    import ctypes.wintypes as wt

    file_read_attributes = 0x0080
    file_share_all = 0x0001 | 0x0002 | 0x0004
    open_existing = 3
    file_flag_backup_semantics = 0x02000000
    invalid_handle_value = ctypes.c_void_p(-1).value

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateFileW.argtypes = [
        wt.LPCWSTR,
        wt.DWORD,
        wt.DWORD,
        ctypes.c_void_p,
        wt.DWORD,
        wt.DWORD,
        wt.HANDLE,
    ]
    kernel32.CreateFileW.restype = wt.HANDLE
    kernel32.CloseHandle.argtypes = [wt.HANDLE]
    kernel32.CloseHandle.restype = wt.BOOL

    handle = kernel32.CreateFileW(
        str(dir_path),
        file_read_attributes,
        file_share_all,
        None,
        open_existing,
        file_flag_backup_semantics,
        None,
    )
    if not handle or handle == invalid_handle_value:
        return None
    try:
        return _windows_final_path_from_handle(handle)
    finally:
        kernel32.CloseHandle(handle)


def _is_within_root(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def _validate_package_name_segments(package_name: str) -> tuple[str, ...] | None:
    if not package_name or "\x00" in package_name or "\\" in package_name:
        return None
    if package_name.startswith("/") or package_name.endswith("/"):
        return None
    parts = package_name.split("/")
    if len(parts) == 1:
        if parts[0] in ("", ".", "..") or parts[0].startswith("@"):
            return None
        return (parts[0],)
    if len(parts) == 2:
        scope, name = parts
        if not scope.startswith("@") or len(scope) < 2:
            return None
        if scope in ("@", "@.", "@..") or name in ("", ".", ".."):
            return None
        return (scope, name)
    return None


class SafeReader:
    """Strictly read-only IO gateway for DSH files with TOCTOU and quota defenses."""

    def __init__(
        self,
        dsh_root: Path,
        data_dir: Path | None = None,
        extra_blacklist: Sequence[str] = (),
        max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
        *,
        named_roots: Mapping[str, Sequence[Path]] | None = None,
        dsh_home_root: Path | None = None,
        profile_name: str | None = None,
        allowed_profile_structural_files: Sequence[str] = DEFAULT_ALLOWED_PROFILE_STRUCTURAL_FILES,
        forbid_log_files: bool = False,
        allow_symlinks: bool = True,
        max_files_scanned: int | None = None,
        max_scan_depth: int | None = None,
        max_total_bytes: int | None = None,
        max_duration_seconds: float | None = None,
    ) -> None:
        self.dsh_root = dsh_root.resolve(strict=True)
        self.data_dir = (data_dir or dsh_root).resolve(strict=True)
        self.extra_blacklist = tuple(p.strip() for p in extra_blacklist if p and p.strip())
        self.max_file_bytes = max_file_bytes
        self.forbid_log_files = bool(forbid_log_files)
        self.allow_symlinks = bool(allow_symlinks)
        self.max_files_scanned = max_files_scanned
        self.max_scan_depth = max_scan_depth
        self.max_total_bytes = max_total_bytes
        self.max_duration_seconds = max_duration_seconds
        self.profile_name = profile_name
        self.allowed_profile_structural_files = frozenset(allowed_profile_structural_files)
        self.dsh_home_root = dsh_home_root.resolve(strict=True) if dsh_home_root is not None else None

        # Normalize named roots (preserving insertion and allowing multiple workspace roots).
        resolved_named: dict[str, tuple[Path, ...]] = {}
        if named_roots is not None:
            for alias, raw_paths in named_roots.items():
                dedup: list[Path] = []
                for rp in raw_paths:
                    r = rp.resolve(strict=True)
                    if r not in dedup:
                        dedup.append(r)
                if dedup:
                    resolved_named[alias] = tuple(dedup)
            if self.dsh_home_root is None and "$DSH_HOME" in resolved_named:
                self.dsh_home_root = resolved_named["$DSH_HOME"][0]
        self.named_roots: dict[str, tuple[Path, ...]] = resolved_named

        # Ordered root pairs for matching: deepest (most specific) first so nested
        # $DSH_PROFILE inside $DSH_HOME resolves to $DSH_PROFILE unless $DSH_HOME is requested.
        pairs: list[tuple[str, Path]] = []
        seen_paths: set[Path] = set()
        for alias, paths in self.named_roots.items():
            for p in paths:
                pairs.append((alias, p))
                seen_paths.add(p)
        if not pairs:
            pairs.append(("$DSH_INSTALL", self.dsh_root))
            seen_paths.add(self.dsh_root)
            if self.data_dir != self.dsh_root:
                pairs.append(("$DSH_HOME", self.data_dir))
                seen_paths.add(self.data_dir)
        else:
            for fallback_alias, fallback_path in (
                ("$DSH_PROFILE", self.dsh_root),
                ("$DSH_HOME", self.data_dir),
            ):
                if fallback_path not in seen_paths:
                    pairs.append((fallback_alias, fallback_path))
                    seen_paths.add(fallback_path)

        pairs.sort(key=lambda item: len(item[1].parts), reverse=True)
        self._root_pairs: tuple[tuple[str, Path], ...] = tuple(pairs)

        # Runtime scan counters and test hook for deterministic TOCTOU simulation.
        self.files_scanned: int = 0
        self.total_bytes_read: int = 0
        self._started_monotonic: float = time.perf_counter()
        self._before_open_hook: Callable[[Path], None] | None = None
        # Approved pnpm-style symlinked package real directories -> (alias, owner_root, logical_rel).
        self._approved_pkg_roots: dict[Path, tuple[str, Path, str]] = {}

    @classmethod
    def from_collector_config(
        cls,
        config: CollectorProfileConfig,
        *,
        include_install: bool = True,
        include_workspaces: bool = True,
    ) -> SafeReader:
        """Build a hardened SafeReader directly from a v0.2.0 CollectorProfileConfig."""
        dsh_home = Path(config.target.dsh_home_path)
        profile_dir = Path(config.target.profile_dir_path)
        named: dict[str, list[Path]] = {
            "$DSH_HOME": [dsh_home],
            "$DSH_PROFILE": [profile_dir],
        }
        if include_install and config.target.dsh_install_path:
            named["$DSH_INSTALL"] = [Path(config.target.dsh_install_path)]
        if include_workspaces and config.target.workspace_paths:
            named["$DSH_WORKSPACE"] = [Path(w.path) for w in config.target.workspace_paths]

        policy = config.collection_policy
        return cls(
            dsh_root=profile_dir,
            data_dir=dsh_home,
            extra_blacklist=tuple(config.target.extra_blacklist or ()),
            max_file_bytes=policy.max_file_bytes,
            named_roots=named,
            dsh_home_root=dsh_home,
            profile_name=config.target.profile_name,
            allowed_profile_structural_files=tuple(
                config.target.dsh_home_policy.allowed_profile_structural_files
            ),
            forbid_log_files=not policy.enable_log_digest_scan,
            allow_symlinks=False,
            max_files_scanned=policy.max_files_scanned,
            max_scan_depth=policy.max_scan_depth,
            max_total_bytes=policy.max_total_bytes,
            max_duration_seconds=float(policy.max_duration_seconds),
        )

    @property
    def roots(self) -> tuple[Path, ...]:
        seen: list[Path] = []
        for _, p in self._root_pairs:
            if p not in seen:
                seen.append(p)
        return tuple(seen)

    def reset_scan_clock(self) -> None:
        """Reset high-resolution timer used for max_duration_seconds enforcement."""
        self._started_monotonic = time.perf_counter()

    def _check_duration_quota(self) -> None:
        if self.max_duration_seconds is not None:
            elapsed = time.perf_counter() - self._started_monotonic
            if elapsed > self.max_duration_seconds:
                raise ScanQuotaExceededError(
                    "max_duration_seconds",
                    f"Scan exceeded max_duration_seconds ({self.max_duration_seconds}s).",
                )

    def _check_depth_quota(self, rel_posix: str) -> None:
        if self.max_scan_depth is None or not rel_posix or rel_posix == ".":
            return
        depth = len(PurePosixPath(rel_posix).parts)
        if depth > self.max_scan_depth:
            raise ScanQuotaExceededError(
                "max_scan_depth",
                f"Path depth {depth} exceeds max_scan_depth ({self.max_scan_depth}).",
            )

    def _consume_file_quota(self) -> None:
        self.files_scanned += 1
        if self.max_files_scanned is not None and self.files_scanned > self.max_files_scanned:
            raise ScanQuotaExceededError(
                "max_files_scanned",
                f"Scan exceeded max_files_scanned ({self.max_files_scanned}).",
            )

    def _consume_bytes_quota(self, num_bytes: int) -> None:
        if num_bytes <= 0:
            return
        self.total_bytes_read += num_bytes
        if self.max_total_bytes is not None and self.total_bytes_read > self.max_total_bytes:
            raise ScanQuotaExceededError(
                "max_total_bytes",
                f"Scan exceeded max_total_bytes ({self.max_total_bytes}).",
            )

    def _matching_root_pair(
        self,
        path: Path,
        *,
        preferred_alias: str | None = None,
    ) -> tuple[str, Path] | None:
        if preferred_alias is not None:
            for alias, root in self._root_pairs:
                if alias == preferred_alias and _is_within_root(path, root):
                    return alias, root
            return None
        for alias, root in self._root_pairs:
            if _is_within_root(path, root):
                return alias, root
        return None

    def _matching_root(self, path: Path) -> Path | None:
        pair = self._matching_root_pair(path)
        return pair[1] if pair is not None else None

    def _is_dsh_home_allowlisted(self, rel_posix: str) -> bool:
        norm = rel_posix.replace("\\", "/").strip("/")
        if not norm or ".." in norm.split("/"):
            return False
        parts = PurePosixPath(norm).parts
        if len(parts) != 3 or parts[0] != "profiles":
            return False
        if self.profile_name is not None and parts[1] != self.profile_name:
            return False
        if not parts[1] or parts[1] in (".", ".."):
            return False
        return parts[2] in self.allowed_profile_structural_files

    def _enforce_dsh_home_policy(self, alias: str, root: Path, rel_posix: str) -> None:
        if alias != "$DSH_HOME":
            return
        if self.dsh_home_root is None or root != self.dsh_home_root:
            return
        if not rel_posix:
            # Bare $DSH_HOME root directory is never allowed for reading/listing content.
            raise BlacklistedPathError("Access denied by $DSH_HOME structural allowlist: <root>")
        if not self._is_dsh_home_allowlisted(rel_posix):
            raise BlacklistedPathError(
                f"Access denied by $DSH_HOME structural allowlist: {rel_posix}"
            )

    def is_blacklisted_relpath(self, rel_posix: str, *, include_extra: bool = True) -> tuple[bool, str | None]:
        """Check whether a relative POSIX path matches hardcoded or extra blacklist rules."""
        norm = rel_posix.replace("\\", "/").strip("/")
        if not norm:
            return False, None
        parts = PurePosixPath(norm).parts
        for idx, part in enumerate(parts):
            lower_part = part.lower()
            if lower_part in HARDCODED_DIR_NAMES:
                return True, f"hardcoded_dir:{lower_part}"
            if idx == len(parts) - 1:
                if self.forbid_log_files and fnmatch.fnmatch(lower_part, "*.log"):
                    return True, "hardcoded_pattern:*.log"
                for pat in HARDCODED_FILENAME_PATTERNS:
                    if fnmatch.fnmatch(lower_part, pat):
                        return True, f"hardcoded_pattern:{pat}"
            else:
                for pat in _PARENT_DIR_PATTERN_BLACKLIST:
                    if fnmatch.fnmatch(lower_part, pat):
                        return True, f"hardcoded_dir_pattern:{pat}"

        if include_extra:
            for pat in self.extra_blacklist:
                if _match_extra_pattern(norm, pat):
                    return True, f"extra_blacklist:{pat}"
        return False, None

    def _check_raw_relative_blacklist(self, raw_path: Path, base: Path, *, alias: str) -> None:
        try:
            rel = raw_path.relative_to(base)
        except ValueError:
            return
        rel_posix = rel.as_posix()
        if rel_posix == ".":
            return
        blocked, reason = self.is_blacklisted_relpath(rel_posix)
        if blocked:
            raise BlacklistedPathError(f"Access denied by blacklist ({reason}): {rel_posix}")
        if alias == "$DSH_HOME" and self.dsh_home_root is not None and base == self.dsh_home_root:
            # Allow intermediate check only if path is strictly under profiles/<profile_name> or is allowlisted.
            if not self._is_dsh_home_allowlisted(rel_posix):
                raise BlacklistedPathError(
                    f"Access denied by $DSH_HOME structural allowlist: {rel_posix}"
                )

    def relative_posix(self, path: Path) -> str:
        """Return path formatted relative to its most-specific owning root (POSIX separators)."""
        resolved = path.resolve()
        pair = self._matching_root_pair(resolved)
        if pair is None:
            raise PathEscapeError(f"Path is outside allowed roots: {path}")
        return resolved.relative_to(pair[1]).as_posix()

    def _approved_pkg_logical_rel(self, resolved: Path, *, fallback_rel: str) -> str:
        for pkg_root, (_, _, logical_pkg_rel) in self._approved_pkg_roots.items():
            if _is_within_root(resolved, pkg_root):
                inner = resolved.relative_to(pkg_root).as_posix()
                return logical_pkg_rel if inner in ("", ".") else f"{logical_pkg_rel}/{inner}"
        return fallback_rel

    def resolve_logical_ref(
        self,
        path: Path,
        *,
        preferred_alias: str | None = None,
    ) -> tuple[str, str]:
        """Return (root_alias, safe_relative_posix_path) for an allowed path."""
        resolved = path.resolve()
        for pkg_root, (pkg_alias, _, logical_pkg_rel) in self._approved_pkg_roots.items():
            if (preferred_alias is None or pkg_alias == preferred_alias) and _is_within_root(resolved, pkg_root):
                inner = resolved.relative_to(pkg_root).as_posix()
                logical = logical_pkg_rel if inner in ("", ".") else f"{logical_pkg_rel}/{inner}"
                return pkg_alias, logical
        pair = self._matching_root_pair(resolved, preferred_alias=preferred_alias)
        if pair is None:
            raise PathEscapeError(f"Path is outside allowed roots: {path}")
        alias, root = pair
        rel = resolved.relative_to(root).as_posix()
        return alias, (rel if rel else ".")

    def discover_node_modules_packages(
        self,
        base_dir: Path,
    ) -> tuple[list[tuple[str, Path, str]], list[str]]:
        """Discover package dirs under base_dir/node_modules, supporting confined pnpm links.

        Allows symlinks/junctions strictly when their resolved target stays inside
        base_dir/node_modules (e.g. .pnpm/<id>/node_modules/<pkg>) and passes blacklist
        checks. Links pointing into $DSH_WORKSPACE are skipped silently for separate
        workspace resolution; all other escaping/blacklisted links are reported as rejected.
        """
        self._check_duration_quota()
        base_root = base_dir.resolve(strict=True)
        base_pair = self._matching_root_pair(base_root)
        if base_pair is None:
            raise PathEscapeError(f"Base directory outside allowed roots: {base_root}")
        base_alias, owning_root = base_pair
        ws_roots = self.named_roots.get("$DSH_WORKSPACE", ())

        nm_dir = base_root / "node_modules"
        try:
            nm_lstat = os.lstat(nm_dir)
        except OSError:
            return [], []
        if _is_symlink_or_reparse(nm_lstat) or not stat.S_ISDIR(nm_lstat.st_mode):
            return [], []
        nm_resolved = nm_dir.resolve(strict=True)

        found: list[tuple[str, Path, str]] = []
        rejected: list[str] = []

        def _visit_pkg_entry(pkg_name: str, entry: Path) -> None:
            self._check_duration_quota()
            if _validate_package_name_segments(pkg_name) is None:
                return
            logical_pkg_rel = f"node_modules/{pkg_name}"
            if self.is_blacklisted_relpath(logical_pkg_rel)[0]:
                rejected.append(pkg_name)
                return
            try:
                lst = os.lstat(entry)
            except OSError:
                return
            if not _is_symlink_or_reparse(lst):
                if not stat.S_ISDIR(lst.st_mode):
                    return
                try:
                    _, _, validated, rel_clean = self._validate_with_root(entry, base=owning_root)
                except SecurityViolationError:
                    rejected.append(pkg_name)
                    return
                if self.max_scan_depth is not None and rel_clean:
                    if len(PurePosixPath(rel_clean).parts) > self.max_scan_depth:
                        return
                found.append((pkg_name, validated, logical_pkg_rel))
                return

            # Symlink / NTFS junction handling (pnpm isolated layout support).
            resolved_target = entry.resolve(strict=False)
            if any(_is_within_root(resolved_target, wr) for wr in ws_roots):
                # Handled separately by resolve_workspace_package_link.
                return
            if not _is_within_root(resolved_target, nm_resolved) or resolved_target == nm_resolved:
                rejected.append(pkg_name)
                return
            try:
                target_lstat = os.lstat(resolved_target)
            except OSError:
                rejected.append(pkg_name)
                return
            if _is_symlink_or_reparse(target_lstat) or not stat.S_ISDIR(target_lstat.st_mode):
                rejected.append(pkg_name)
                return
            target_rel = resolved_target.relative_to(owning_root).as_posix()
            if self.is_blacklisted_relpath(target_rel)[0]:
                rejected.append(pkg_name)
                return
            if self.max_scan_depth is not None:
                if len(PurePosixPath(logical_pkg_rel).parts) > self.max_scan_depth:
                    return
            self._approved_pkg_roots[resolved_target] = (base_alias, owning_root, logical_pkg_rel)
            found.append((pkg_name, resolved_target, logical_pkg_rel))

        for child in sorted(nm_dir.iterdir(), key=lambda p: p.name.lower()):
            self._check_duration_quota()
            if child.name.startswith("."):
                continue
            if child.name.startswith("@"):
                if child.name in ("@", "@.", "@.."):
                    continue
                try:
                    sc_lstat = os.lstat(child)
                except OSError:
                    continue
                if _is_symlink_or_reparse(sc_lstat):
                    sc_target = child.resolve(strict=False)
                    if not any(_is_within_root(sc_target, wr) for wr in ws_roots):
                        rejected.append(child.name)
                    continue
                if not stat.S_ISDIR(sc_lstat.st_mode):
                    continue
                for sub in sorted(child.iterdir(), key=lambda p: p.name.lower()):
                    if sub.name.startswith("."):
                        continue
                    _visit_pkg_entry(f"{child.name}/{sub.name}", sub)
            else:
                _visit_pkg_entry(child.name, child)

        return found, rejected

    def resolve_workspace_package_link(self, package_name: str) -> Path | None:
        """Safely resolve a @local/* or workspace symlink in $DSH_PROFILE/node_modules.

        Returns the resolved directory path ONLY if it is a symlink pointing strictly
        inside a configured $DSH_WORKSPACE root and passes blacklist checks.
        """
        segments = _validate_package_name_segments(package_name)
        if segments is None:
            raise PathEscapeError("Invalid package name for workspace link resolution.")
        profile_roots = self.named_roots.get("$DSH_PROFILE") or (self.dsh_root,)
        profile_root = profile_roots[0]
        ws_roots = self.named_roots.get("$DSH_WORKSPACE", ())

        nm_dir = profile_root / "node_modules"
        try:
            nm_lstat = os.lstat(nm_dir)
        except OSError:
            return None
        if _is_symlink_or_reparse(nm_lstat) or not stat.S_ISDIR(nm_lstat.st_mode):
            return None
        nm_resolved = nm_dir.resolve(strict=True)
        cur = nm_dir

        # Check intermediate @scope segment isn't escaping root via symlink.
        if len(segments) == 2:
            scope_dir = cur / segments[0]
            try:
                sc_lstat = os.lstat(scope_dir)
            except OSError:
                return None
            if _is_symlink_or_reparse(sc_lstat):
                resolved_scope = scope_dir.resolve(strict=False)
                if not any(_is_within_root(resolved_scope, wr) for wr in ws_roots):
                    if _is_within_root(resolved_scope, nm_resolved):
                        return None
                    raise PathEscapeError(
                        f"Scoped node_modules symlink escapes configured workspace roots: {package_name}"
                    )
                cur = scope_dir
            elif not stat.S_ISDIR(sc_lstat.st_mode):
                return None
            else:
                cur = scope_dir

        pkg_entry = cur / segments[-1]
        try:
            pkg_lstat = os.lstat(pkg_entry)
        except OSError:
            return None
        if not _is_symlink_or_reparse(pkg_lstat):
            return None

        resolved_target = pkg_entry.resolve(strict=False)
        matching_ws = next((wr for wr in ws_roots if _is_within_root(resolved_target, wr)), None)
        if matching_ws is None:
            if _is_within_root(resolved_target, nm_resolved) and resolved_target != nm_resolved:
                return None
            raise PathEscapeError(
                f"Workspace package symlink escapes configured $DSH_WORKSPACE roots: {package_name}"
            )
        rel_posix = resolved_target.relative_to(matching_ws).as_posix()
        blocked, reason = self.is_blacklisted_relpath(rel_posix)
        if blocked:
            raise BlacklistedPathError(f"Access denied by blacklist ({reason}): {rel_posix}")
        if not resolved_target.is_dir():
            return None
        return resolved_target

    def _validate_with_root(
        self,
        candidate: Path | str,
        *,
        base: Path | None = None,
        root_alias: str | None = None,
    ) -> tuple[str, Path, Path, str]:
        self._check_duration_quota()
        raw_str = str(candidate)
        if "\x00" in raw_str:
            raise PathEscapeError("Null byte detected in path.")
        if _is_windows_reserved_device_path(raw_str):
            raise SpecialFileError("Access to device path or reserved device name is denied.")

        if root_alias is not None:
            alias_roots = self.named_roots.get(root_alias)
            if not alias_roots:
                raise PathEscapeError(f"Root alias is not configured: {root_alias}")
            base_root = (base or alias_roots[0]).resolve(strict=True)
            base_pair = self._matching_root_pair(base_root, preferred_alias=root_alias)
            if base_pair is None:
                raise PathEscapeError(f"Base directory does not belong to {root_alias}.")
        else:
            base_root = (base or self.dsh_root).resolve(strict=True)
            base_pair = self._matching_root_pair(base_root)
            if base_pair is None:
                raise PathEscapeError(f"Base directory outside allowed roots: {base_root}")

        cand_path = Path(raw_str)
        full_candidate = cand_path if cand_path.is_absolute() else base_root / cand_path

        # 1. Pre-resolution check catches blacklisted symlink names and $DSH_HOME violations.
        if not cand_path.is_absolute():
            parts = PurePosixPath(raw_str.replace("\\", "/")).parts
            if ".." not in parts:
                self._check_raw_relative_blacklist(full_candidate, base_root, alias=base_pair[0])
        else:
            raw_pair = self._matching_root_pair(cand_path, preferred_alias=root_alias)
            if raw_pair is not None:
                self._check_raw_relative_blacklist(cand_path, raw_pair[1], alias=raw_pair[0])

        # 2. Resolve symlinks and enforce strict containment inside allowed roots.
        resolved = full_candidate.resolve(strict=False)
        owning_pair = self._matching_root_pair(resolved, preferred_alias=root_alias)
        if owning_pair is None:
            raise PathEscapeError(f"Path escapes allowed DSH roots: {raw_str!r}")
        owning_alias, owning_root = owning_pair

        rel_posix = resolved.relative_to(owning_root).as_posix()
        rel_clean = "" if rel_posix == "." else rel_posix

        # 3. Post-resolution check catches symlink aliases pointing to blacklisted targets.
        blocked, reason = self.is_blacklisted_relpath(rel_clean)
        if blocked:
            raise BlacklistedPathError(f"Access denied by blacklist ({reason}): {rel_clean}")

        # 4. Enforce $DSH_HOME default-deny structural allowlist when effective root is $DSH_HOME.
        self._enforce_dsh_home_policy(owning_alias, owning_root, rel_clean)

        return owning_alias, owning_root, resolved, rel_clean

    def validate_path(
        self,
        candidate: Path | str,
        base: Path | None = None,
        *,
        root_alias: str | None = None,
    ) -> Path:
        """Validate a path against traversal, symlink escapes, blacklists, and $DSH_HOME allowlist."""
        _, _, resolved, _ = self._validate_with_root(candidate, base=base, root_alias=root_alias)
        return resolved

    def _open_verified_fd(
        self,
        candidate: Path | str,
        *,
        base: Path | None = None,
        root_alias: str | None = None,
    ) -> tuple[int, os.stat_result, Path, str]:
        owning_alias, owning_root, resolved, rel_clean = self._validate_with_root(
            candidate, base=base, root_alias=root_alias
        )
        if not rel_clean:
            raise FileNotFoundError(f"Path is a directory, not a regular file: {candidate}")
        depth_rel = self._approved_pkg_logical_rel(resolved, fallback_rel=rel_clean)
        self._check_depth_quota(depth_rel)

        # Deterministic TOCTOU test hook (always None in production).
        hook = self._before_open_hook
        if hook is not None:
            hook(resolved)

        rel_parts = PurePosixPath(rel_clean).parts
        if any(p in ("", ".", "..") for p in rel_parts):
            raise PathEscapeError("Invalid normalized relative path segment.")

        if os.name == "posix":
            root_lstat = os.lstat(owning_root)
            if _is_symlink_or_reparse(root_lstat):
                raise SymlinkNotAllowedError("Owning root directory must not be a symlink.")
            root_fd = os.open(
                str(owning_root),
                os.O_RDONLY | _O_DIRECTORY | _O_CLOEXEC | _O_NOFOLLOW,
            )
            cur_fd = root_fd
            try:
                fd_root_stat = os.fstat(root_fd)
                if (fd_root_stat.st_dev, fd_root_stat.st_ino) != (
                    root_lstat.st_dev,
                    root_lstat.st_ino,
                ):
                    raise PathEscapeError("Owning root changed during open.")

                for seg in rel_parts[:-1]:
                    try:
                        next_fd = os.open(
                            seg,
                            os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC,
                            dir_fd=cur_fd,
                        )
                    except OSError as exc:
                        if exc.errno in (errno.ELOOP, errno.EMLINK, _EFTYPE):
                            raise SymlinkNotAllowedError(
                                f"Disallowed symlink in path segment: {rel_clean}"
                            ) from None
                        if exc.errno == errno.ENOTDIR:
                            try:
                                seg_st = os.lstat(seg, dir_fd=cur_fd)
                            except OSError:
                                seg_st = None
                            if seg_st is not None and _is_symlink_or_reparse(seg_st):
                                raise SymlinkNotAllowedError(
                                    f"Disallowed symlink in path segment: {rel_clean}"
                                ) from None
                        if exc.errno == errno.ENOENT:
                            raise FileNotFoundError(f"File not found: {rel_clean}") from None
                        raise
                    os.close(cur_fd)
                    cur_fd = next_fd

                leaf = rel_parts[-1]
                try:
                    leaf_fd = os.open(
                        leaf,
                        os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC,
                        dir_fd=cur_fd,
                    )
                except OSError as exc:
                    if exc.errno in (errno.ELOOP, errno.EMLINK, _EFTYPE):
                        raise SymlinkNotAllowedError(
                            f"Disallowed symlink target: {rel_clean}"
                        ) from None
                    if exc.errno == errno.ENOENT:
                        raise FileNotFoundError(f"File not found: {rel_clean}") from None
                    raise
            finally:
                os.close(cur_fd)

            try:
                st = os.fstat(leaf_fd)
                if stat.S_ISDIR(st.st_mode):
                    raise FileNotFoundError(f"Path is a directory, not a regular file: {rel_clean}")
                if not stat.S_ISREG(st.st_mode):
                    raise SpecialFileError(f"Refusing to read special non-regular file: {rel_clean}")
            except Exception:
                os.close(leaf_fd)
                raise
            return leaf_fd, st, resolved, rel_clean

        # Windows handle-verified open defense against symlinks/reparse points and TOCTOU swaps.
        cur_path = owning_root
        root_lstat = os.lstat(cur_path)
        if _is_symlink_or_reparse(root_lstat):
            raise SymlinkNotAllowedError("Owning root directory must not be a symlink.")
        for idx, seg in enumerate(rel_parts):
            cur_path = cur_path / seg
            try:
                lst = os.lstat(cur_path)
            except FileNotFoundError:
                raise FileNotFoundError(f"File not found: {rel_clean}") from None
            if _is_symlink_or_reparse(lst):
                raise SymlinkNotAllowedError(f"Disallowed symlink or reparse point: {rel_clean}")
            if idx < len(rel_parts) - 1:
                if not stat.S_ISDIR(lst.st_mode):
                    raise FileNotFoundError(f"Parent path is not a directory: {rel_clean}")
            else:
                if stat.S_ISDIR(lst.st_mode):
                    raise FileNotFoundError(f"Path is a directory, not a regular file: {rel_clean}")
                if not stat.S_ISREG(lst.st_mode):
                    raise SpecialFileError(f"Refusing to read special non-regular file: {rel_clean}")

        fd = os.open(str(cur_path), os.O_RDONLY | _O_BINARY | _O_NOINHERIT)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise SpecialFileError(f"Refusing to read special non-regular file: {rel_clean}")
            final_str = _windows_final_path_from_fd(fd)
            if final_str is None:
                raise PathEscapeError(f"Could not verify opened file handle final path: {rel_clean}")
            final_path = Path(final_str)
            root_final_str = _windows_final_path_from_dir(owning_root)
            if root_final_str is None:
                raise PathEscapeError(f"Could not verify owning root final path: {rel_clean}")
            root_final_path = Path(root_final_str)
            if os.path.normcase(str(final_path)) == os.path.normcase(str(root_final_path)):
                raise PathEscapeError(f"Opened handle resolved to owning root directory: {rel_clean}")
            try:
                final_rel = final_path.relative_to(root_final_path).as_posix()
            except ValueError:
                rf_norm = os.path.normcase(str(root_final_path)).rstrip("\\/")
                fp_norm = os.path.normcase(str(final_path))
                if not fp_norm.startswith(rf_norm + os.sep):
                    raise PathEscapeError(f"Opened handle escaped owning root: {rel_clean}") from None
                final_rel = fp_norm[len(rf_norm) + 1 :].replace("\\", "/")
            if os.path.normcase(final_rel.replace("/", os.sep)) != os.path.normcase(
                rel_clean.replace("/", os.sep)
            ):
                raise PathEscapeError(f"Opened handle target changed (TOCTOU): {rel_clean}")
            blocked, reason = self.is_blacklisted_relpath(final_rel)
            if blocked:
                raise BlacklistedPathError(f"Access denied by blacklist ({reason}): {final_rel}")
            self._enforce_dsh_home_policy(owning_alias, owning_root, final_rel)
        except Exception:
            os.close(fd)
            raise
        return fd, st, resolved, rel_clean

    def read_bytes(
        self,
        candidate: Path | str,
        base: Path | None = None,
        *,
        root_alias: str | None = None,
    ) -> bytes:
        fd, st, _, rel_clean = self._open_verified_fd(candidate, base=base, root_alias=root_alias)
        try:
            self._consume_file_quota()
            if st.st_size > self.max_file_bytes:
                raise FileTooLargeError(
                    f"File exceeds max_file_bytes ({st.st_size} > {self.max_file_bytes}): {rel_clean}"
                )
            with os.fdopen(fd, "rb", closefd=True) as fh:
                fd = -1
                chunks: list[bytes] = []
                total = 0
                while True:
                    self._check_duration_quota()
                    remaining = self.max_file_bytes + 1 - total
                    if remaining <= 0:
                        break
                    chunk = fh.read(min(65536, remaining))
                    if not chunk:
                        break
                    chunks.append(chunk)
                    total += len(chunk)
                data = b"".join(chunks)
        finally:
            if fd != -1:
                os.close(fd)
        if len(data) > self.max_file_bytes:
            raise FileTooLargeError(
                f"File grew beyond max_file_bytes ({self.max_file_bytes}): {rel_clean}"
            )
        self._consume_bytes_quota(len(data))
        self._check_duration_quota()
        return data

    def read_text(
        self,
        candidate: Path | str,
        base: Path | None = None,
        *,
        root_alias: str | None = None,
    ) -> str:
        raw = self.read_bytes(candidate, base=base, root_alias=root_alias)
        return raw.decode("utf-8", errors="replace")

    def read_tail_lines(
        self,
        candidate: Path | str,
        max_lines: int = 200,
        max_tail_bytes: int = DEFAULT_MAX_TAIL_BYTES,
        base: Path | None = None,
        *,
        root_alias: str | None = None,
    ) -> list[str]:
        """Safely read up to max_lines from the tail of a verified regular file."""
        fd, st, _, _ = self._open_verified_fd(candidate, base=base, root_alias=root_alias)
        try:
            self._consume_file_quota()
            cap = max(1, min(max_lines, 5000))
            tail_cap = max(1, min(max_tail_bytes, self.max_file_bytes))
            with os.fdopen(fd, "rb", closefd=True) as fh:
                fd = -1
                size = st.st_size
                seek_pos = max(0, size - tail_cap)
                fh.seek(seek_pos)
                chunk = fh.read(tail_cap)
        finally:
            if fd != -1:
                os.close(fd)
        self._consume_bytes_quota(len(chunk))
        self._check_duration_quota()
        text = chunk.decode("utf-8", errors="replace")
        lines = text.splitlines()
        if seek_pos > 0 and lines:
            lines = lines[1:]
        return lines[-cap:]

    def stat_regular_or_none(
        self,
        candidate: Path | str,
        *,
        base: Path | None = None,
        root_alias: str | None = None,
    ) -> int | None:
        """Return byte length of a validated non-symlink regular file, or None if absent/blocked."""
        try:
            owning_alias, owning_root, resolved, rel_clean = self._validate_with_root(
                candidate, base=base, root_alias=root_alias
            )
            if not rel_clean:
                return None
            depth_rel = self._approved_pkg_logical_rel(resolved, fallback_rel=rel_clean)
            self._check_depth_quota(depth_rel)
            target = owning_root / rel_clean
            lst = os.lstat(target)
            if _is_symlink_or_reparse(lst) or not stat.S_ISREG(lst.st_mode):
                return None
            self._enforce_dsh_home_policy(owning_alias, owning_root, rel_clean)
            return int(lst.st_size)
        except (SecurityViolationError, FileNotFoundError, OSError):
            return None

    def dir_exists_no_follow(
        self,
        base: Path,
        child_name: str,
    ) -> bool:
        """Check direct child directory existence via lstat ONLY (never traverses inside).

        Used exclusively for metadata checks such as verifying `.plugin-manager` presence
        without ever reading or entering blacklisted directories.
        """
        if (
            not child_name
            or "/" in child_name
            or "\\" in child_name
            or "\x00" in child_name
            or child_name in (".", "..")
        ):
            return False
        base_resolved = base.resolve(strict=True)
        if self._matching_root(base_resolved) is None:
            raise PathEscapeError("Base directory outside allowed roots.")
        try:
            lst = os.lstat(base_resolved / child_name)
        except OSError:
            return False
        return (not _is_symlink_or_reparse(lst)) and stat.S_ISDIR(lst.st_mode)

    def glob_files(
        self,
        pattern: str,
        base: Path | None = None,
    ) -> list[Path]:
        """Expand a glob strictly inside allowed roots, omitting blacklisted/disallowed entries."""
        self._check_duration_quota()
        norm_pat = pattern.replace("\\", "/")
        if "\x00" in norm_pat or norm_pat.startswith("/") or ".." in PurePosixPath(norm_pat).parts:
            return []

        base_root = (base or self.dsh_root).resolve(strict=True)
        base_pair = self._matching_root_pair(base_root)
        if base_pair is None:
            raise PathEscapeError(f"Glob base outside allowed roots: {base_root}")

        seen: set[Path] = set()
        results: list[Path] = []
        entries_checked = 0
        entry_cap = self.max_files_scanned * 4 if self.max_files_scanned is not None else None
        for match in base_root.glob(norm_pat):
            self._check_duration_quota()
            entries_checked += 1
            if entry_cap is not None and entries_checked > entry_cap:
                raise ScanQuotaExceededError(
                    "max_files_scanned",
                    f"Glob scan exceeded entry quota ({entry_cap}).",
                )
            if not self.allow_symlinks:
                try:
                    lst = os.lstat(match)
                except OSError:
                    continue
                if _is_symlink_or_reparse(lst) or not stat.S_ISREG(lst.st_mode):
                    continue
            try:
                _, _, resolved, rel_clean = self._validate_with_root(match, base=base_root)
            except SecurityViolationError:
                continue
            self._check_depth_quota(rel_clean)
            try:
                st = os.lstat(resolved)
            except OSError:
                continue
            if _is_symlink_or_reparse(st) or not stat.S_ISREG(st.st_mode):
                continue
            if resolved not in seen:
                seen.add(resolved)
                results.append(resolved)
        results.sort()
        return results

    def list_dir_safe(self, candidate: Path | str, base: Path | None = None) -> list[Path]:
        """List direct non-blacklisted children of a validated directory."""
        self._check_duration_quota()
        _, _, resolved_dir, rel_dir = self._validate_with_root(candidate, base=base)
        if rel_dir:
            self._check_depth_quota(rel_dir)
        try:
            dir_lst = os.lstat(resolved_dir)
        except OSError:
            return []
        if _is_symlink_or_reparse(dir_lst) or not stat.S_ISDIR(dir_lst.st_mode):
            return []
        owning_root = self._matching_root(resolved_dir)
        entries: list[Path] = []
        for child in sorted(resolved_dir.iterdir(), key=lambda p: p.name.lower()):
            self._check_duration_quota()
            if not self.allow_symlinks:
                try:
                    lst = os.lstat(child)
                except OSError:
                    continue
                if _is_symlink_or_reparse(lst):
                    continue
            try:
                _, _, validated, rel_child = self._validate_with_root(child, base=owning_root)
            except SecurityViolationError:
                continue
            if self.max_scan_depth is not None and rel_child:
                if len(PurePosixPath(rel_child).parts) > self.max_scan_depth:
                    continue
            entries.append(validated)
        return entries


__all__ = [
    "DEFAULT_ALLOWED_PROFILE_STRUCTURAL_FILES",
    "DEFAULT_MAX_FILE_BYTES",
    "DEFAULT_MAX_TAIL_BYTES",
    "HARDCODED_DIR_NAMES",
    "HARDCODED_FILENAME_PATTERNS",
    "BlacklistedPathError",
    "FileTooLargeError",
    "PathEscapeError",
    "SafeReader",
    "ScanQuotaExceededError",
    "SecurityViolationError",
    "SpecialFileError",
    "SymlinkNotAllowedError",
]
