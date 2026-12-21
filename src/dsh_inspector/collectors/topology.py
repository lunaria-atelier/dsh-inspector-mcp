"""Collector 1: DSH core version, read-only Git status, and plugin topology."""

from __future__ import annotations

import json
import re
import subprocess
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from dsh_inspector.profile import DshProfile
from dsh_inspector.safe_reader import SafeReader, SecurityViolationError

_SAFE_PLUGIN_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*$")


@dataclass
class DiscoveredPlugin:
    """Internal representation of a validated plugin directory."""

    name: str
    source: str
    path: Path
    relative_path: str
    manifest_path: Path | None
    manifest: dict[str, Any]
    enabled: bool | None
    version: str | None
    dependencies: list[str]
    priority: int | None


def parse_structured_file(reader: SafeReader, path: Path) -> dict[str, Any] | None:
    """Parse YAML, JSON, or TOML file safely via SafeReader."""
    text = reader.read_text(path)
    suffix = path.suffix.lower()
    parsed: Any
    if suffix in {".yaml", ".yml"}:
        parsed = yaml.safe_load(text)
    elif suffix == ".json":
        parsed = json.loads(text)
    elif suffix == ".toml":
        parsed = tomllib.loads(text)
    else:
        return None
    return parsed if isinstance(parsed, dict) else None


def _run_git_readonly(target_dir: Path, args: list[str], *, strip_output: bool = True) -> str | None:
    """Run read-only git command ONLY if target_dir itself contains .git.

    Always passes --no-optional-locks so git never touches index lock/timestamps.
    Never runs `git diff` or returns diff contents.
    """
    if not (target_dir / ".git").exists():
        return None
    try:
        completed = subprocess.run(
            ["git", "--no-optional-locks", "-C", str(target_dir), *args],
            capture_output=True,
            text=True,
            stdin=subprocess.DEVNULL,
            timeout=3,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if completed.returncode != 0:
        return None
    return completed.stdout.strip() if strip_output else completed.stdout.rstrip("\r\n")


def inspect_git_status(target_dir: Path, reader: SafeReader | None = None) -> dict[str, Any] | None:
    """Return branch, short commit hash, is_dirty bool, and modified file paths (no diff)."""
    if not (target_dir / ".git").exists():
        return None
    branch = _run_git_readonly(target_dir, ["rev-parse", "--abbrev-ref", "HEAD"])
    commit = _run_git_readonly(target_dir, ["rev-parse", "--short", "HEAD"])
    porcelain = _run_git_readonly(target_dir, ["status", "--porcelain"], strip_output=False)
    if branch is None and commit is None and porcelain is None:
        return None

    dirty_files: list[str] = []
    if porcelain:
        for raw_line in porcelain.splitlines():
            if len(raw_line) < 4:
                continue
            fpath = raw_line[3:].strip()
            if " -> " in fpath:
                fpath = fpath.split(" -> ", 1)[1].strip()
            fpath = fpath.strip('"').replace("\\", "/")
            if reader is not None:
                blocked, _ = reader.is_blacklisted_relpath(fpath, include_extra=True)
                if blocked:
                    dirty_files.append("[REDACTED_PATH:blacklisted]")
                    continue
            dirty_files.append(fpath)

    return {
        "branch": branch or "unknown",
        "commit": commit or "unknown",
        "is_dirty": bool(dirty_files),
        "dirty_files": dirty_files,
    }


def _extract_core_version(reader: SafeReader, profile: DshProfile) -> str | None:
    version_file = reader.dsh_root / "VERSION"
    if version_file.exists():
        try:
            text = reader.read_text(version_file).strip()
            if text:
                return text.splitlines()[0].strip()[:64]
        except (OSError, SecurityViolationError, ValueError):
            pass

    for pattern in profile.core_configs.globs:
        for cfg_path in reader.glob_files(pattern, base=reader.dsh_root):
            try:
                data = parse_structured_file(reader, cfg_path)
            except Exception:
                continue
            if not data:
                continue
            if isinstance(data.get("version"), str):
                return data["version"].strip()[:64]
            proj = data.get("project")
            if isinstance(proj, dict) and isinstance(proj.get("version"), str):
                return proj["version"].strip()[:64]
    return None


def _extract_enabled_sets(reader: SafeReader, profile: DshProfile) -> tuple[set[str], set[str]]:
    enabled: set[str] = set()
    disabled: set[str] = set()

    for pattern in profile.core_configs.globs:
        for cfg_path in reader.glob_files(pattern, base=reader.dsh_root):
            try:
                data = parse_structured_file(reader, cfg_path)
            except Exception:
                continue
            if not data:
                continue

            for list_key, target in (
                ("enabled_plugins", enabled),
                ("disabled_plugins", disabled),
            ):
                val = data.get(list_key)
                if isinstance(val, list):
                    target.update(str(item) for item in val)

            plugins_section = data.get("plugins")
            if isinstance(plugins_section, dict):
                for list_key, target in (
                    ("enabled_plugins", enabled),
                    ("enabled", enabled),
                    ("disabled_plugins", disabled),
                    ("disabled", disabled),
                ):
                    val = plugins_section.get(list_key)
                    if isinstance(val, list):
                        target.update(str(item) for item in val)
    return enabled, disabled


def _normalize_dependencies(manifest: dict[str, Any]) -> list[str]:
    deps = manifest.get("dependencies")
    if isinstance(deps, list):
        return [str(d) for d in deps]
    if isinstance(deps, dict):
        return sorted(str(k) for k in deps.keys())
    proj = manifest.get("project")
    if isinstance(proj, dict) and isinstance(proj.get("dependencies"), list):
        return [str(d) for d in proj["dependencies"]]
    return []


def _infer_plugin_enabled(
    plugin_name: str,
    manifest: dict[str, Any],
    plugin_dir: Path,
    reader: SafeReader,
    profile: DshProfile,
    enabled_set: set[str],
    disabled_set: set[str],
) -> bool | None:
    if plugin_name in disabled_set:
        return False
    if plugin_name in enabled_set:
        return True
    if isinstance(manifest.get("enabled"), bool):
        return manifest["enabled"]
    for cfg_pat in profile.plugins.config_globs:
        for cfg_path in reader.glob_files(cfg_pat, base=plugin_dir):
            try:
                data = parse_structured_file(reader, cfg_path)
            except Exception:
                continue
            if data and isinstance(data.get("enabled"), bool):
                return data["enabled"]
    return None


def discover_plugins(reader: SafeReader, profile: DshProfile) -> list[DiscoveredPlugin]:
    """Discover all valid, non-blacklisted plugins across declared profile roots."""
    enabled_set, disabled_set = _extract_enabled_sets(reader, profile)
    plugins: list[DiscoveredPlugin] = []
    seen_names: set[str] = set()

    for root_spec in profile.plugins.roots:
        try:
            root_dir = reader.validate_path(root_spec.path, base=reader.dsh_root)
        except SecurityViolationError:
            continue
        if not root_dir.exists() or not root_dir.is_dir():
            continue

        for child in reader.list_dir_safe(root_dir, base=reader.dsh_root):
            if not child.is_dir():
                continue
            name = child.name
            if not _SAFE_PLUGIN_NAME_RE.match(name):
                continue
            if name in seen_names:
                continue

            manifest_path: Path | None = None
            manifest: dict[str, Any] = {}
            for mfile in profile.plugins.manifest_files:
                candidate = child / mfile
                try:
                    validated = reader.validate_path(candidate, base=reader.dsh_root)
                except SecurityViolationError:
                    continue
                if validated.exists() and validated.is_file():
                    try:
                        parsed = parse_structured_file(reader, validated)
                    except Exception:
                        parsed = None
                    manifest_path = validated
                    manifest = parsed or {}
                    break

            version: str | None = None
            if isinstance(manifest.get("version"), str):
                version = manifest["version"].strip()
            elif isinstance(manifest.get("project"), dict) and isinstance(
                manifest["project"].get("version"), str
            ):
                version = manifest["project"]["version"].strip()

            raw_priority = manifest.get("priority")
            priority = raw_priority if isinstance(raw_priority, int) and not isinstance(raw_priority, bool) else None

            enabled = _infer_plugin_enabled(
                name, manifest, child, reader, profile, enabled_set, disabled_set
            )
            plugins.append(
                DiscoveredPlugin(
                    name=name,
                    source=root_spec.source,
                    path=child,
                    relative_path=reader.relative_posix(child),
                    manifest_path=manifest_path,
                    manifest=manifest,
                    enabled=enabled,
                    version=version,
                    dependencies=_normalize_dependencies(manifest),
                    priority=priority,
                )
            )
            seen_names.add(name)

    return sorted(plugins, key=lambda p: (p.priority if p.priority is not None else 9999, p.name))


def collect_topology(reader: SafeReader, profile: DshProfile) -> tuple[dict[str, Any], list[str]]:
    """Collect DSH core version, read-only Git metadata, and discovered plugin topology."""
    warnings: list[str] = []
    core_version = _extract_core_version(reader, profile)
    core_git = inspect_git_status(reader.dsh_root, reader=reader)
    if core_git is None:
        warnings.append("DSH_ROOT does not contain a .git directory; core git status unavailable.")

    discovered = discover_plugins(reader, profile)
    plugin_entries: list[dict[str, Any]] = []
    for plugin in discovered:
        entry: dict[str, Any] = {
            "name": plugin.name,
            "source": plugin.source,
            "relative_path": plugin.relative_path,
            "enabled": plugin.enabled,
            "version": plugin.version,
            "priority": plugin.priority,
            "dependencies": plugin.dependencies,
            "git": inspect_git_status(plugin.path, reader=reader),
        }
        plugin_entries.append(entry)

    data: dict[str, Any] = {
        "core": {
            "version": core_version or "unknown",
            "git": core_git,
        },
        "plugin_count": len(plugin_entries),
        "enabled_count": sum(1 for p in plugin_entries if p["enabled"] is True),
        "disabled_count": sum(1 for p in plugin_entries if p["enabled"] is False),
        "plugins": plugin_entries,
    }
    return data, warnings
