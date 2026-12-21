"""Collector 5: Single plugin architecture summary (manifest, 2-level tree, README, exports)."""

from __future__ import annotations

import ast
import re
from pathlib import Path
from typing import Any

from dsh_inspector.collectors.response import InvalidParameterError
from dsh_inspector.collectors.topology import discover_plugins
from dsh_inspector.profile import DshProfile
from dsh_inspector.safe_reader import SafeReader, SecurityViolationError
from dsh_inspector.sanitizer import sanitize_data, sanitize_text

MAX_README_CHARS = 3_000
MAX_TREE_DEPTH = 2
_IGNORED_TREE_DIRS: frozenset[str] = frozenset(
    {
        "node_modules",
        ".venv",
        "venv",
        ".git",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        "dist",
        "build",
    }
)

_SAFE_MANIFEST_KEYS: tuple[str, ...] = (
    "name",
    "version",
    "description",
    "license",
    "entry",
    "main",
    "module",
    "priority",
    "hooks",
    "dependencies",
)

_TS_EXPORT_RE = re.compile(
    r"^\s*export\s+(?:default\s+)?(?:async\s+)?"
    r"(class|function|interface|type|const)\s+([A-Za-z_][A-Za-z0-9_]*)",
    re.MULTILINE,
)


def _sanitize_manifest(manifest: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key in _SAFE_MANIFEST_KEYS:
        if key in manifest:
            out[key] = sanitize_data(manifest[key])
    if "project" in manifest and isinstance(manifest["project"], dict):
        proj = manifest["project"]
        for key in ("name", "version", "description", "dependencies"):
            if key in proj and key not in out:
                out[key] = sanitize_data(proj[key])
    return out


def _build_tree(
    reader: SafeReader,
    directory: Path,
    base_dir: Path,
    depth: int = 1,
) -> list[str]:
    if depth > MAX_TREE_DEPTH:
        return []
    lines: list[str] = []
    for entry in reader.list_dir_safe(directory, base=reader.dsh_root):
        if entry.name in _IGNORED_TREE_DIRS:
            continue
        rel = entry.relative_to(base_dir).as_posix()
        if entry.is_dir():
            lines.append(f"{rel}/")
            if depth < MAX_TREE_DEPTH:
                lines.extend(_build_tree(reader, entry, base_dir, depth=depth + 1))
        else:
            lines.append(rel)
    return lines


def _format_python_args(args: ast.arguments) -> str:
    """Format function signature arguments WITHOUT emitting default literal values."""
    parts: list[str] = []
    pos_args = list(args.posonlyargs) + list(args.args)
    default_offset = len(pos_args) - len(args.defaults)
    for idx, arg in enumerate(pos_args):
        ann = f": {ast.unparse(arg.annotation)}" if arg.annotation else ""
        has_default = idx >= default_offset
        parts.append(f"{arg.arg}{ann}" + (" = ..." if has_default else ""))
    if args.vararg:
        parts.append(f"*{args.vararg.arg}")
    elif args.kwonlyargs:
        parts.append("*")
    for kw_arg, kw_def in zip(args.kwonlyargs, args.kw_defaults, strict=False):
        ann = f": {ast.unparse(kw_arg.annotation)}" if kw_arg.annotation else ""
        parts.append(f"{kw_arg.arg}{ann}" + (" = ..." if kw_def is not None else ""))
    if args.kwarg:
        parts.append(f"**{args.kwarg.arg}")
    return ", ".join(parts)


def _extract_python_exports(source: str, rel_file: str) -> list[dict[str, Any]]:
    exports: list[dict[str, Any]] = []
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return exports

    for node in tree.body:
        if isinstance(node, ast.ClassDef):
            methods = [
                f"{sub.name}({_format_python_args(sub.args)})"
                for sub in node.body
                if isinstance(sub, ast.FunctionDef | ast.AsyncFunctionDef)
                and (not sub.name.startswith("_") or sub.name == "__init__")
            ]
            exports.append(
                {
                    "kind": "class",
                    "name": node.name,
                    "signature": f"class {node.name}",
                    "methods": methods,
                    "file": rel_file,
                }
            )
        elif isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            if node.name.startswith("_"):
                continue
            prefix = "async def" if isinstance(node, ast.AsyncFunctionDef) else "def"
            ret = f" -> {ast.unparse(node.returns)}" if node.returns else ""
            decs = [ast.unparse(d).split("(", 1)[0] for d in node.decorator_list]
            exports.append(
                {
                    "kind": "hook" if any("hook" in d.lower() for d in decs) else "function",
                    "name": node.name,
                    "signature": f"{prefix} {node.name}({_format_python_args(node.args)}){ret}",
                    "decorators": decs,
                    "file": rel_file,
                }
            )
    return exports


def _extract_ts_js_exports(source: str, rel_file: str) -> list[dict[str, Any]]:
    exports: list[dict[str, Any]] = []
    for match in _TS_EXPORT_RE.finditer(source):
        kind, name = match.group(1), match.group(2)
        exports.append(
            {
                "kind": kind,
                "name": name,
                "signature": f"export {kind} {name}",
                "file": rel_file,
            }
        )
    return exports


def collect_plugin_summary(
    reader: SafeReader,
    profile: DshProfile,
    plugin_name: str,
) -> tuple[dict[str, Any], list[str]]:
    """Collect sanitized architecture summary for a single validated plugin."""
    warnings: list[str] = []
    cleaned = plugin_name.strip()
    if (
        not cleaned
        or ".." in cleaned
        or "/" in cleaned
        or "\\" in cleaned
        or "\x00" in cleaned
        or cleaned.startswith(".")
    ):
        raise InvalidParameterError(
            f"Invalid plugin_name {plugin_name!r}: must match a discovered plugin identifier."
        )

    discovered = discover_plugins(reader, profile)
    plugin_map = {p.name: p for p in discovered}
    plugin = plugin_map.get(cleaned)
    if plugin is None:
        raise InvalidParameterError(
            f"Unknown plugin {plugin_name!r}. Discovered plugins: {sorted(plugin_map.keys())}."
        )

    # Manifest
    manifest_summary = _sanitize_manifest(plugin.manifest)

    # Max 2-level directory tree
    tree = _build_tree(reader, plugin.path, plugin.path, depth=1)

    # README excerpt (sanitized & capped at 3,000 chars)
    readme_text: str | None = None
    readme_truncated = False
    readme_file: str | None = None
    for candidate_name in ("README.md", "README.txt", "README.rst", "readme.md"):
        candidate = plugin.path / candidate_name
        try:
            validated = reader.validate_path(candidate, base=reader.dsh_root)
        except SecurityViolationError:
            continue
        if validated.exists() and validated.is_file():
            try:
                raw_readme = reader.read_text(validated)
            except Exception as exc:
                warnings.append(f"Failed to read README for {plugin.name}: {exc}")
                continue
            sanitized_readme = sanitize_text(raw_readme)
            if len(sanitized_readme) > MAX_README_CHARS:
                readme_text = sanitized_readme[:MAX_README_CHARS]
                readme_truncated = True
                warnings.append(
                    f"README for plugin '{plugin.name}' truncated to {MAX_README_CHARS} chars."
                )
            else:
                readme_text = sanitized_readme
            readme_file = reader.relative_posix(validated)
            break

    # Exported interfaces from entry files
    entry_candidates: list[str] = []
    for key in ("entry", "main"):
        val = plugin.manifest.get(key)
        if isinstance(val, str) and val.strip():
            entry_candidates.append(val.strip())
    entry_candidates.extend(profile.plugins.entry_globs)

    exports: list[dict[str, Any]] = []
    seen_entries: set[Path] = set()
    for pat in entry_candidates:
        for entry_path in reader.glob_files(pat, base=plugin.path):
            if entry_path in seen_entries:
                continue
            seen_entries.add(entry_path)
            rel_posix = reader.relative_posix(entry_path)
            try:
                source = reader.read_text(entry_path)
            except Exception as exc:
                warnings.append(f"Skipped unreadable entry file {rel_posix}: {exc}")
                continue
            if entry_path.suffix.lower() == ".py":
                exports.extend(_extract_python_exports(source, rel_posix))
            elif entry_path.suffix.lower() in {".ts", ".js", ".mjs", ".cjs"}:
                exports.extend(_extract_ts_js_exports(source, rel_posix))

    data: dict[str, Any] = {
        "name": plugin.name,
        "source": plugin.source,
        "relative_path": plugin.relative_path,
        "enabled": plugin.enabled,
        "manifest": manifest_summary,
        "directory_tree": tree,
        "readme": {
            "file": readme_file,
            "truncated": readme_truncated,
            "content": readme_text,
        },
        "exports": exports,
    }
    return data, warnings
