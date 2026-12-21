"""Collector 2: Whitelisted core configs and recursively sanitized plugin configs."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from dsh_inspector.collectors.response import InvalidParameterError
from dsh_inspector.collectors.topology import discover_plugins, parse_structured_file
from dsh_inspector.profile import DshProfile
from dsh_inspector.safe_reader import SafeReader, SecurityViolationError
from dsh_inspector.sanitizer import extract_whitelisted_core_config, sanitize_data


def _validate_scope(scope: str, plugin_names: set[str]) -> str:
    cleaned = scope.strip()
    if not cleaned:
        raise InvalidParameterError("Parameter 'scope' cannot be empty.")
    if ".." in cleaned or "/" in cleaned or "\\" in cleaned or "\x00" in cleaned:
        raise InvalidParameterError(
            f"Invalid scope {scope!r}: path separators and traversal are forbidden."
        )
    if cleaned in {"all", "core"}:
        return cleaned
    if cleaned not in plugin_names:
        raise InvalidParameterError(
            f"Unknown plugin scope {scope!r}. Valid scopes: 'all', 'core', "
            f"or one of {sorted(plugin_names)}."
        )
    return cleaned


def _collect_core_configs(
    reader: SafeReader,
    profile: DshProfile,
    warnings: list[str],
) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    seen: set[Path] = set()
    for base in reader.roots:
        for pattern in profile.core_configs.globs:
            for cfg_path in reader.glob_files(pattern, base=base):
                if cfg_path in seen:
                    continue
                seen.add(cfg_path)
                try:
                    raw = parse_structured_file(reader, cfg_path)
                except SecurityViolationError as exc:
                    warnings.append(f"Blocked core config access: {exc}")
                    continue
                except Exception as exc:
                    warnings.append(
                        f"Failed to parse core config {reader.relative_posix(cfg_path)}: {exc}"
                    )
                    continue
                if raw is None:
                    continue
                extracted, omitted = extract_whitelisted_core_config(
                    raw,
                    profile.core_configs.whitelist_keys,
                )
                # Defense-in-depth second pass over extracted structure.
                extracted = sanitize_data(extracted)
                results.append(
                    {
                        "file": reader.relative_posix(cfg_path),
                        "config": extracted,
                        "omitted_keys": omitted,
                    }
                )
    return results


def _collect_plugin_configs(
    reader: SafeReader,
    profile: DshProfile,
    target_plugins: list[Any],
    warnings: list[str],
) -> dict[str, list[dict[str, Any]]]:
    plugin_configs: dict[str, list[dict[str, Any]]] = {}
    for plugin in target_plugins:
        seen: set[Path] = set()
        entries: list[dict[str, Any]] = []
        for cfg_pat in profile.plugins.config_globs:
            for cfg_path in reader.glob_files(cfg_pat, base=plugin.path):
                if cfg_path in seen:
                    continue
                seen.add(cfg_path)
                try:
                    raw = parse_structured_file(reader, cfg_path)
                except SecurityViolationError as exc:
                    warnings.append(f"Blocked plugin config access ({plugin.name}): {exc}")
                    continue
                except Exception as exc:
                    warnings.append(
                        f"Failed to parse plugin config {reader.relative_posix(cfg_path)}: {exc}"
                    )
                    continue
                if raw is None:
                    continue
                entries.append(
                    {
                        "file": reader.relative_posix(cfg_path),
                        "config": sanitize_data(raw),
                    }
                )
        plugin_configs[plugin.name] = entries
    return plugin_configs


def collect_sanitized_config(
    reader: SafeReader,
    profile: DshProfile,
    scope: str = "all",
) -> tuple[dict[str, Any], list[str]]:
    """Collect whitelisted core configuration and/or sanitized plugin configurations."""
    warnings: list[str] = []
    discovered = discover_plugins(reader, profile)
    plugin_map = {p.name: p for p in discovered}
    validated_scope = _validate_scope(scope, set(plugin_map.keys()))

    data: dict[str, Any] = {"scope": validated_scope}
    if validated_scope in {"all", "core"}:
        data["core_configs"] = _collect_core_configs(reader, profile, warnings)
    if validated_scope == "all":
        data["plugin_configs"] = _collect_plugin_configs(reader, profile, discovered, warnings)
    elif validated_scope != "core":
        data["plugin_configs"] = _collect_plugin_configs(
            reader, profile, [plugin_map[validated_scope]], warnings
        )

    return data, warnings
