"""Read-only directory discovery and draft dsh_profile.yaml generation."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from dsh_inspector.profile import (
    DEFAULT_CORE_WHITELIST_KEYS,
    CoreConfigSpec,
    DshProfile,
    PluginRootSpec,
    PluginsSpec,
    PromptPipelineSpec,
    RuntimeSpec,
)
from dsh_inspector.safe_reader import SafeReader, SecurityViolationError

_SKIP_SCAN_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        "node_modules",
        ".venv",
        "venv",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        "dist",
        "build",
    }
)

_PLUGIN_ROOT_CANDIDATES: tuple[tuple[str, str], ...] = (
    ("plugins", "builtin"),
    ("builtin_plugins", "builtin"),
    ("ext_plugins", "external"),
    ("external_plugins", "external"),
    ("addons", "external"),
    ("extensions", "external"),
)

_CORE_CONFIG_DIRS: tuple[str, ...] = ("config", "configs", "settings", "etc")
_CONFIG_EXTS: frozenset[str] = frozenset({".yaml", ".yml", ".json", ".toml"})
_CODE_EXTS: frozenset[str] = frozenset({".py", ".ts", ".js"})
_TEMPLATE_EXTS: frozenset[str] = frozenset({".md", ".yaml", ".yml", ".txt"})
_LOG_DIRS: tuple[str, ...] = ("logs", "log")
_STATE_DIRS: tuple[str, ...] = ("state", "runtime", "run")


@dataclass
class DiscoveryReport:
    """Summary of read-only directory probing for human review."""

    dsh_root: Path
    data_dir: Path
    profile: DshProfile
    detected_core_configs: list[str] = field(default_factory=list)
    detected_plugin_roots: list[str] = field(default_factory=list)
    detected_plugins: list[str] = field(default_factory=list)
    detected_prompt_hooks: list[str] = field(default_factory=list)
    detected_prompt_templates: list[str] = field(default_factory=list)
    detected_logs: list[str] = field(default_factory=list)
    detected_heartbeats: list[str] = field(default_factory=list)
    detected_pid_files: list[str] = field(default_factory=list)
    detected_sensitive_paths: list[str] = field(default_factory=list)


def _add_unique(target: list[str], item: str) -> None:
    if item not in target:
        target.append(item)


def discover_profile(dsh_root: Path, data_dir: Path | None = None) -> DiscoveryReport:
    """Scan dsh_root (and optional data_dir) in strict read-only metadata mode.

    Never reads contents of any sensitive/blacklisted file.
    """
    reader = SafeReader(dsh_root=dsh_root, data_dir=data_dir)
    report = DiscoveryReport(
        dsh_root=reader.dsh_root,
        data_dir=reader.data_dir,
        profile=DshProfile(),
    )

    core_globs: list[str] = []
    plugin_roots: list[PluginRootSpec] = []
    seen_plugin_root_paths: set[str] = set()
    hook_globs: list[str] = []
    template_globs: list[str] = []
    log_globs: list[str] = []
    heartbeat_globs: list[str] = []
    pid_globs: list[str] = []
    extra_blacklist: list[str] = []

    def _scan_root(root: Path, *, is_data_dir: bool) -> None:
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            current = Path(dirpath)
            rel_dir = current.relative_to(root).as_posix()
            if rel_dir == ".":
                rel_dir = ""

            # Filter out heavy tool directories and record blacklisted directories without entering.
            pruned_dirs: list[str] = []
            for dname in sorted(dirnames):
                if dname in _SKIP_SCAN_DIRS:
                    continue
                child_rel = f"{rel_dir}/{dname}" if rel_dir else dname
                blocked, reason = reader.is_blacklisted_relpath(child_rel, include_extra=False)
                if blocked:
                    _add_unique(report.detected_sensitive_paths, f"{child_rel}/ ({reason})")
                    _add_unique(extra_blacklist, f"{child_rel}/**")
                    continue
                pruned_dirs.append(dname)
            dirnames[:] = pruned_dirs

            # Identify plugin roots at depth 0.
            if not is_data_dir and rel_dir == "":
                for cand_name, source in _PLUGIN_ROOT_CANDIDATES:
                    cand_dir = root / cand_name
                    if cand_dir.is_dir() and cand_name not in seen_plugin_root_paths:
                        seen_plugin_root_paths.add(cand_name)
                        plugin_roots.append(PluginRootSpec(path=cand_name, source=source))  # type: ignore[arg-type]
                        _add_unique(report.detected_plugin_roots, f"{cand_name} ({source})")
                        for sub in sorted(cand_dir.iterdir(), key=lambda p: p.name.lower()):
                            if sub.is_dir() and not sub.name.startswith("."):
                                sub_rel = f"{cand_name}/{sub.name}"
                                blocked, reason = reader.is_blacklisted_relpath(sub_rel, include_extra=False)
                                if blocked:
                                    _add_unique(report.detected_sensitive_paths, f"{sub_rel}/ ({reason})")
                                    continue
                                _add_unique(report.detected_plugins, sub_rel)

            parts = [p for p in rel_dir.split("/") if p]
            for fname in sorted(filenames):
                rel_file = f"{rel_dir}/{fname}" if rel_dir else fname
                blocked, reason = reader.is_blacklisted_relpath(rel_file, include_extra=False)
                if blocked:
                    _add_unique(report.detected_sensitive_paths, f"{rel_file} ({reason})")
                    _add_unique(extra_blacklist, rel_file)
                    continue

                fpath = current / fname
                suffix = fpath.suffix.lower()
                lower_name = fname.lower()

                # Core configs: root or top-level config/configs/settings dir
                if (
                    suffix in _CONFIG_EXTS
                    and (
                        rel_dir == ""
                        or (len(parts) == 1 and parts[0].lower() in _CORE_CONFIG_DIRS)
                    )
                    and lower_name not in {"package-lock.json", "tsconfig.json"}
                ):
                    _add_unique(report.detected_core_configs, rel_file)
                    glob_pat = f"{rel_dir}/*{suffix}" if rel_dir else rel_file
                    _add_unique(core_globs, glob_pat)

                # Prompt templates
                if (
                    "prompts" in [p.lower() for p in parts]
                    and suffix in _TEMPLATE_EXTS
                ):
                    _add_unique(report.detected_prompt_templates, rel_file)
                    if parts[0].lower() in {"prompts", "core"}:
                        _add_unique(template_globs, f"{parts[0]}/**/*{suffix}")
                    elif len(parts) >= 2 and parts[0] in seen_plugin_root_paths:
                        _add_unique(template_globs, f"{parts[0]}/*/prompts/**/*{suffix}")

                # Prompt hook source candidates
                if suffix in _CODE_EXTS and (
                    "prompts" in [p.lower() for p in parts]
                    or (parts and parts[0] in seen_plugin_root_paths)
                ):
                    _add_unique(report.detected_prompt_hooks, rel_file)
                    if "prompts" in [p.lower() for p in parts] and parts[0].lower() in {"prompts", "core"}:
                        _add_unique(hook_globs, f"{parts[0]}/**/*{suffix}")
                    elif parts and parts[0] in seen_plugin_root_paths:
                        _add_unique(hook_globs, f"{parts[0]}/**/*{suffix}")

                # Logs
                if suffix == ".log" or (parts and parts[0].lower() in _LOG_DIRS):
                    _add_unique(report.detected_logs, rel_file)
                    log_pat = f"{rel_dir}/*.log" if rel_dir else "*.log"
                    _add_unique(log_globs, log_pat)

                # Heartbeat / schedule state files
                if (
                    suffix in {".json", ".yaml", ".yml"}
                    and ("heartbeat" in lower_name or "schedule" in lower_name or (parts and parts[0].lower() in _STATE_DIRS))
                    and not (parts and parts[0] in seen_plugin_root_paths)
                ):
                    _add_unique(report.detected_heartbeats, rel_file)
                    hb_pat = f"{rel_dir}/*{suffix}" if rel_dir else rel_file
                    _add_unique(heartbeat_globs, hb_pat)

                # PID files
                if suffix == ".pid":
                    _add_unique(report.detected_pid_files, rel_file)
                    pid_pat = f"{rel_dir}/*.pid" if rel_dir else "*.pid"
                    _add_unique(pid_globs, pid_pat)

    _scan_root(reader.dsh_root, is_data_dir=False)
    if reader.data_dir != reader.dsh_root:
        _scan_root(reader.data_dir, is_data_dir=True)

    # Apply sensible defaults where nothing was detected so profile stays valid.
    report.profile = DshProfile(
        schema_version="1.0",
        core_configs=CoreConfigSpec(
            globs=core_globs or ["config/*.yaml", "config/*.yml", "config/*.json", "dsh.yaml"],
            whitelist_keys=list(DEFAULT_CORE_WHITELIST_KEYS),
        ),
        plugins=PluginsSpec(
            roots=plugin_roots
            or [
                PluginRootSpec(path="plugins", source="builtin"),
                PluginRootSpec(path="ext_plugins", source="external"),
            ]
        ),
        prompt_pipeline=PromptPipelineSpec(
            hook_globs=hook_globs
            or [
                "core/prompts/**/*.py",
                "prompts/**/*.py",
                "plugins/**/*.py",
                "ext_plugins/**/*.py",
                "ext_plugins/**/*.ts",
            ],
            template_globs=template_globs
            or [
                "prompts/**/*.md",
                "core/prompts/**/*.md",
                "plugins/*/prompts/**/*.md",
            ],
        ),
        runtime=RuntimeSpec(
            process_keywords=["dsh", "deepseek-harness"],
            pid_files=pid_globs or ["run/*.pid", "state/*.pid", "*.pid"],
            log_globs=log_globs or ["logs/*.log", "log/*.log", "*.log"],
            heartbeat_globs=heartbeat_globs
            or [
                "state/*heartbeat*.json",
                "state/*schedule*.json",
                "runtime/*heartbeat*.json",
            ],
        ),
        extra_blacklist=extra_blacklist,
    )
    return report


def write_discovered_profile(
    report: DiscoveryReport,
    out_path: Path,
    *,
    dsh_root: Path,
    data_dir: Path | None = None,
) -> Path:
    """Write draft dsh_profile.yaml OUTSIDE DSH_ROOT / DSH_DATA_DIR."""
    resolved_out = out_path.resolve(strict=False)
    forbidden_roots = [dsh_root.resolve(strict=False)]
    if data_dir is not None:
        forbidden_roots.append(data_dir.resolve(strict=False))

    for root in forbidden_roots:
        try:
            resolved_out.relative_to(root)
            raise SecurityViolationError(
                f"Refusing to write discovered profile inside protected DSH directory: {resolved_out}"
            )
        except ValueError:
            pass

    header_lines = [
        "# Auto-generated draft dsh_profile.yaml (review before running `serve`).",
        "# Hardcoded SafeReader blacklists always apply even if paths are edited below.",
        "#",
        f"# Detected core configs ({len(report.detected_core_configs)}): "
        + (", ".join(report.detected_core_configs) or "none"),
        f"# Detected plugin roots ({len(report.detected_plugin_roots)}): "
        + (", ".join(report.detected_plugin_roots) or "none"),
        f"# Detected plugins ({len(report.detected_plugins)}): "
        + (", ".join(report.detected_plugins) or "none"),
        f"# Detected logs ({len(report.detected_logs)}): "
        + (", ".join(report.detected_logs) or "none"),
        f"# Auto-blacklisted sensitive paths for human review ({len(report.detected_sensitive_paths)}):",
    ]
    if report.detected_sensitive_paths:
        for item in report.detected_sensitive_paths:
            header_lines.append(f"#   - {item}")
    else:
        header_lines.append("#   (none detected)")
    header_lines.append("")

    body = yaml.safe_dump(
        report.profile.model_dump(mode="python"),
        sort_keys=False,
        allow_unicode=True,
    )
    resolved_out.parent.mkdir(parents=True, exist_ok=True)
    resolved_out.write_text("\n".join(header_lines) + body, encoding="utf-8")
    return resolved_out
