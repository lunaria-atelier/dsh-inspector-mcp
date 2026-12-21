"""Controlled read-only filesystem access with unbypassable blacklist and path isolation."""

from __future__ import annotations

import fnmatch
from collections.abc import Sequence
from pathlib import Path, PurePosixPath

DEFAULT_MAX_FILE_BYTES = 512 * 1024  # 512 KiB
DEFAULT_MAX_TAIL_BYTES = 256 * 1024  # 256 KiB

# Hardcoded, unbypassable filename blacklist (dsh_profile.yaml CANNOT override these).
HARDCODED_FILENAME_PATTERNS: tuple[str, ...] = (
    ".env",
    ".env*",
    "*.env",
    "*secret*",
    "*credential*",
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
    "id_rsa*",
    "id_ed25519*",
)

# Hardcoded, unbypassable directory blacklist (private chats, memories, credentials, keys).
HARDCODED_DIR_NAMES: frozenset[str] = frozenset(
    {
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


class SecurityViolationError(PermissionError):
    """Base exception for any path isolation or blacklist violation."""


class PathEscapeError(SecurityViolationError):
    """Raised when a path escapes DSH_ROOT and DSH_DATA_DIR."""


class BlacklistedPathError(SecurityViolationError):
    """Raised when accessing a hardcoded or profile-blacklisted path."""


class FileTooLargeError(ValueError):
    """Raised when a file exceeds SafeReader's configured byte cap."""


def _match_extra_pattern(rel_posix: str, pattern: str) -> bool:
    norm_rel = rel_posix.replace("\\", "/").lstrip("./").lower()
    norm_pat = pattern.replace("\\", "/").lstrip("./").lower()
    if not norm_pat:
        return False
    if fnmatch.fnmatch(norm_rel, norm_pat):
        return True
    # Handle "dir/**" matching "dir" or "dir/file"
    if norm_pat.endswith("/**"):
        prefix = norm_pat[:-3].rstrip("/")
        if norm_rel == prefix or norm_rel.startswith(prefix + "/"):
            return True
    # Match basename for simple glob patterns without slashes.
    if "/" not in norm_pat:
        parts = PurePosixPath(norm_rel).parts
        if any(fnmatch.fnmatch(part, norm_pat) for part in parts):
            return True
    return False


class SafeReader:
    """Strictly read-only IO gateway for DSH files."""

    def __init__(
        self,
        dsh_root: Path,
        data_dir: Path | None = None,
        extra_blacklist: Sequence[str] = (),
        max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    ) -> None:
        self.dsh_root = dsh_root.resolve(strict=True)
        self.data_dir = (data_dir or dsh_root).resolve(strict=True)
        self.extra_blacklist = tuple(p.strip() for p in extra_blacklist if p and p.strip())
        self.max_file_bytes = max_file_bytes

    @property
    def roots(self) -> tuple[Path, ...]:
        if self.data_dir == self.dsh_root:
            return (self.dsh_root,)
        return (self.dsh_root, self.data_dir)

    def _matching_root(self, path: Path) -> Path | None:
        for root in self.roots:
            try:
                path.relative_to(root)
                return root
            except ValueError:
                continue
        return None

    def is_blacklisted_relpath(self, rel_posix: str, *, include_extra: bool = True) -> tuple[bool, str | None]:
        """Check whether a relative POSIX path matches hardcoded or extra blacklist rules."""
        norm = rel_posix.replace("\\", "/").strip("/")
        if not norm:
            return False, None
        parts = PurePosixPath(norm).parts
        # Inspect directory segments and filename against hardcoded directory names.
        for idx, part in enumerate(parts):
            lower_part = part.lower()
            if lower_part in HARDCODED_DIR_NAMES:
                return True, f"hardcoded_dir:{lower_part}"
            # Filename patterns apply primarily to the leaf, and also catch secret-named parent dirs.
            for pat in HARDCODED_FILENAME_PATTERNS:
                if idx == len(parts) - 1 and fnmatch.fnmatch(lower_part, pat):
                    return True, f"hardcoded_pattern:{pat}"
                if idx < len(parts) - 1 and pat in {"*secret*", "*credential*", "*private*", "*passwd*"}:
                    if fnmatch.fnmatch(lower_part, pat):
                        return True, f"hardcoded_dir_pattern:{pat}"

        if include_extra:
            for pat in self.extra_blacklist:
                if _match_extra_pattern(norm, pat):
                    return True, f"extra_blacklist:{pat}"
        return False, None

    def _check_raw_relative_blacklist(self, raw_path: Path, base: Path) -> None:
        try:
            rel = raw_path.relative_to(base)
        except ValueError:
            return
        blocked, reason = self.is_blacklisted_relpath(rel.as_posix())
        if blocked:
            raise BlacklistedPathError(
                f"Access denied by blacklist ({reason}): {rel.as_posix()}"
            )

    def relative_posix(self, path: Path) -> str:
        """Return path formatted relative to its owning root (POSIX separators)."""
        resolved = path.resolve()
        root = self._matching_root(resolved)
        if root is None:
            raise PathEscapeError(f"Path is outside allowed roots: {path}")
        return resolved.relative_to(root).as_posix()

    def validate_path(self, candidate: Path | str, base: Path | None = None) -> Path:
        """Validate a path against traversal, symlink escapes, and blacklists."""
        raw_str = str(candidate)
        if "\x00" in raw_str:
            raise PathEscapeError("Null byte detected in path.")

        base_root = (base or self.dsh_root).resolve(strict=True)
        if self._matching_root(base_root) is None:
            raise PathEscapeError(f"Base directory outside allowed roots: {base_root}")

        cand_path = Path(raw_str)
        full_candidate = cand_path if cand_path.is_absolute() else base_root / cand_path

        # 1. Pre-resolution check catches symlinks whose own name is blacklisted (e.g. .env).
        if not cand_path.is_absolute():
            parts = PurePosixPath(raw_str.replace("\\", "/")).parts
            if ".." not in parts:
                self._check_raw_relative_blacklist(full_candidate, base_root)
        else:
            raw_owner = self._matching_root(cand_path)
            if raw_owner is not None:
                self._check_raw_relative_blacklist(cand_path, raw_owner)

        # 2. Resolve symlinks and enforce strict containment inside DSH_ROOT or DSH_DATA_DIR.
        resolved = full_candidate.resolve(strict=False)
        owning_root = self._matching_root(resolved)
        if owning_root is None:
            raise PathEscapeError(
                f"Path escapes allowed DSH roots: {raw_str!r}"
            )

        # 3. Post-resolution check catches symlink aliases (e.g. config/safe.yaml -> ../.env).
        rel_posix = resolved.relative_to(owning_root).as_posix()
        blocked, reason = self.is_blacklisted_relpath(rel_posix)
        if blocked:
            raise BlacklistedPathError(
                f"Access denied by blacklist ({reason}): {rel_posix}"
            )
        return resolved

    def read_bytes(self, candidate: Path | str, base: Path | None = None) -> bytes:
        resolved = self.validate_path(candidate, base=base)
        if not resolved.exists() or not resolved.is_file():
            raise FileNotFoundError(f"File not found: {candidate}")
        size = resolved.stat().st_size
        if size > self.max_file_bytes:
            raise FileTooLargeError(
                f"File exceeds max_file_bytes ({size} > {self.max_file_bytes}): "
                f"{self.relative_posix(resolved)}"
            )
        with resolved.open("rb") as fh:
            data = fh.read(self.max_file_bytes + 1)
        if len(data) > self.max_file_bytes:
            raise FileTooLargeError(
                f"File grew beyond max_file_bytes ({self.max_file_bytes}): "
                f"{self.relative_posix(resolved)}"
            )
        return data

    def read_text(self, candidate: Path | str, base: Path | None = None) -> str:
        raw = self.read_bytes(candidate, base=base)
        return raw.decode("utf-8", errors="replace")

    def read_tail_lines(
        self,
        candidate: Path | str,
        max_lines: int = 200,
        max_tail_bytes: int = DEFAULT_MAX_TAIL_BYTES,
        base: Path | None = None,
    ) -> list[str]:
        """Safely read up to max_lines from the tail of a log file."""
        resolved = self.validate_path(candidate, base=base)
        if not resolved.exists() or not resolved.is_file():
            raise FileNotFoundError(f"File not found: {candidate}")
        cap = max(1, min(max_lines, 5000))
        with resolved.open("rb") as fh:
            fh.seek(0, 2)
            size = fh.tell()
            seek_pos = max(0, size - max_tail_bytes)
            fh.seek(seek_pos)
            chunk = fh.read(max_tail_bytes)
        text = chunk.decode("utf-8", errors="replace")
        lines = text.splitlines()
        if seek_pos > 0 and lines:
            # Drop potentially truncated leading line after mid-file seek.
            lines = lines[1:]
        return lines[-cap:]

    def glob_files(
        self,
        pattern: str,
        base: Path | None = None,
    ) -> list[Path]:
        """Expand a glob strictly inside allowed roots, omitting blacklisted files."""
        norm_pat = pattern.replace("\\", "/")
        if "\x00" in norm_pat or norm_pat.startswith("/") or ".." in PurePosixPath(norm_pat).parts:
            return []

        base_root = (base or self.dsh_root).resolve(strict=True)
        if self._matching_root(base_root) is None:
            raise PathEscapeError(f"Glob base outside allowed roots: {base_root}")

        seen: set[Path] = set()
        results: list[Path] = []
        for match in sorted(base_root.glob(norm_pat)):
            try:
                resolved = self.validate_path(match, base=base_root)
            except SecurityViolationError:
                continue
            if resolved.is_file() and resolved not in seen:
                seen.add(resolved)
                results.append(resolved)
        return results

    def list_dir_safe(self, candidate: Path | str, base: Path | None = None) -> list[Path]:
        """List direct non-blacklisted children of a validated directory."""
        resolved_dir = self.validate_path(candidate, base=base)
        if not resolved_dir.is_dir():
            return []
        entries: list[Path] = []
        for child in sorted(resolved_dir.iterdir(), key=lambda p: p.name.lower()):
            try:
                validated = self.validate_path(child, base=self._matching_root(resolved_dir))
            except SecurityViolationError:
                continue
            entries.append(validated)
        return entries
