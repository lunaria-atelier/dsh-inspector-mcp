"""Collector 3: Static prompt injection pipeline and template budget analysis."""

from __future__ import annotations

import ast
import math
import re
from pathlib import Path
from typing import Any

import yaml

from dsh_inspector.config import PromptMode
from dsh_inspector.profile import DshProfile
from dsh_inspector.safe_reader import SafeReader, SecurityViolationError
from dsh_inspector.sanitizer import sanitize_text

_HEADING_RE = re.compile(r"^(#{1,6})\s+(.+?)\s*$")
_TS_HOOK_RE = re.compile(
    r"(?:export\s+)?(?:async\s+)?function\s+([A-Za-z0-9_]*prompt[A-Za-z0-9_]*|[A-Za-z0-9_]*hook[A-Za-z0-9_]*)\s*\(",
    re.IGNORECASE,
)


def _estimate_tokens(text: str) -> int:
    if not text:
        return 0
    return max(1, math.ceil(len(text) / 4))


def _infer_plugin_from_relpath(rel_posix: str, profile: DshProfile) -> str | None:
    parts = rel_posix.split("/")
    for root_spec in profile.plugins.roots:
        root_parts = root_spec.path.split("/")
        if parts[: len(root_parts)] == root_parts and len(parts) > len(root_parts):
            return parts[len(root_parts)]
    return None


def _extract_kw_literal(call: ast.Call, names: tuple[str, ...]) -> Any:
    for kw in call.keywords:
        if kw.arg in names and isinstance(kw.value, ast.Constant):
            return kw.value.value
    return None


def _scan_python_hooks(
    source: str,
    rel_posix: str,
    plugin_name: str | None,
    hook_patterns: list[str],
) -> tuple[list[dict[str, Any]], bool]:
    hooks: list[dict[str, Any]] = []
    has_dynamic = False
    lowered_patterns = [p.lower() for p in hook_patterns]

    try:
        tree = ast.parse(source)
    except SyntaxError:
        return hooks, True

    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            fn_lower = node.name.lower()
            matched_decorator: ast.AST | None = None
            stage = "unknown"
            priority: int | None = None

            for dec in node.decorator_list:
                dec_name = ""
                if isinstance(dec, ast.Name):
                    dec_name = dec.id.lower()
                elif isinstance(dec, ast.Attribute):
                    dec_name = dec.attr.lower()
                elif isinstance(dec, ast.Call):
                    if isinstance(dec.func, ast.Name):
                        dec_name = dec.func.id.lower()
                    elif isinstance(dec.func, ast.Attribute):
                        dec_name = dec.func.attr.lower()
                    stage_val = _extract_kw_literal(dec, ("stage", "phase", "hook"))
                    if isinstance(stage_val, str):
                        stage = stage_val
                    prio_val = _extract_kw_literal(dec, ("priority", "order"))
                    if isinstance(prio_val, int) and not isinstance(prio_val, bool):
                        priority = prio_val

                if any(pat in dec_name for pat in lowered_patterns) or "hook" in dec_name:
                    matched_decorator = dec
                    break

            name_matches = any(pat in fn_lower for pat in lowered_patterns)
            if matched_decorator is None and not name_matches:
                continue

            # Detect dynamic runtime composition (loops/calls over dynamic lists).
            is_dynamic = False
            for sub in ast.walk(node):
                if isinstance(sub, ast.For | ast.AsyncFor):
                    is_dynamic = True
                    break
            if is_dynamic:
                has_dynamic = True

            # Skip trivial decorator factory definitions like `def prompt_hook(...)`.
            if matched_decorator is None and fn_lower in {"prompt_hook", "register_prompt"}:
                continue

            hooks.append(
                {
                    "plugin": plugin_name or "core",
                    "hook_name": node.name,
                    "stage": stage if stage != "unknown" else ("system_prompt" if "system_prompt" in fn_lower else "inferred"),
                    "priority": priority,
                    "source_file": rel_posix,
                    "line": node.lineno,
                    "is_dynamic": is_dynamic,
                    "confidence": "static_inferred" if (is_dynamic or priority is None) else "static_declared",
                }
            )

        elif isinstance(node, ast.Call):
            callee = ""
            if isinstance(node.func, ast.Name):
                callee = node.func.id
            elif isinstance(node.func, ast.Attribute):
                callee = node.func.attr
            if callee.lower().startswith("register_prompt") or callee.lower() == "add_prompt_hook":
                stage_val = _extract_kw_literal(node, ("stage", "phase"))
                prio_val = _extract_kw_literal(node, ("priority", "order"))
                has_dynamic = True
                hooks.append(
                    {
                        "plugin": plugin_name or "core",
                        "hook_name": callee,
                        "stage": stage_val if isinstance(stage_val, str) else "runtime_registered",
                        "priority": prio_val if isinstance(prio_val, int) and not isinstance(prio_val, bool) else None,
                        "source_file": rel_posix,
                        "line": node.lineno,
                        "is_dynamic": True,
                        "confidence": "static_inferred",
                    }
                )

    return hooks, has_dynamic


def _scan_js_ts_hooks(
    source: str,
    rel_posix: str,
    plugin_name: str | None,
    hook_patterns: list[str],
) -> tuple[list[dict[str, Any]], bool]:
    hooks: list[dict[str, Any]] = []
    has_dynamic = False
    for lineno, line in enumerate(source.splitlines(), start=1):
        match = _TS_HOOK_RE.search(line)
        if match:
            fn_name = match.group(1)
            hooks.append(
                {
                    "plugin": plugin_name or "core",
                    "hook_name": fn_name,
                    "stage": "inferred",
                    "priority": None,
                    "source_file": rel_posix,
                    "line": lineno,
                    "is_dynamic": True,
                    "confidence": "static_inferred",
                }
            )
            has_dynamic = True
            continue
        lower = line.lower()
        if any(pat.lower() in lower for pat in hook_patterns) and "(" in line and "import " not in lower:
            hooks.append(
                {
                    "plugin": plugin_name or "core",
                    "hook_name": line.strip()[:80],
                    "stage": "inferred",
                    "priority": None,
                    "source_file": rel_posix,
                    "line": lineno,
                    "is_dynamic": True,
                    "confidence": "static_inferred",
                }
            )
            has_dynamic = True
    return hooks, has_dynamic


def _split_markdown_sections(text: str) -> list[tuple[str, str]]:
    sections: list[tuple[str, str]] = []
    current_name = "preamble"
    buf: list[str] = []

    for line in text.splitlines():
        match = _HEADING_RE.match(line)
        if match:
            body = "\n".join(buf).strip()
            if body or sections:
                sections.append((current_name, body))
            current_name = match.group(2).strip()
            buf = []
        else:
            buf.append(line)

    tail = "\n".join(buf).strip()
    if tail or not sections:
        sections.append((current_name, tail))
    return sections


def _split_template_sections(path: Path, text: str) -> list[tuple[str, str]]:
    suffix = path.suffix.lower()
    if suffix == ".md":
        return _split_markdown_sections(text)
    if suffix in {".yaml", ".yml"}:
        try:
            parsed = yaml.safe_load(text)
        except Exception:
            return [(path.stem, text)]
        if isinstance(parsed, dict):
            return [(str(k), str(v)) for k, v in parsed.items()]
    return [(path.stem, text)]


def collect_prompt_pipeline(
    reader: SafeReader,
    profile: DshProfile,
    prompt_mode: PromptMode = "metadata",
) -> tuple[dict[str, Any], list[str]]:
    """Collect static prompt injection hooks and template section size statistics."""
    warnings: list[str] = []
    hooks: list[dict[str, Any]] = []
    seen_hook_files: set[Path] = set()
    any_dynamic = False

    for pattern in profile.prompt_pipeline.hook_globs:
        for file_path in reader.glob_files(pattern, base=reader.dsh_root):
            if file_path in seen_hook_files:
                continue
            seen_hook_files.add(file_path)
            rel_posix = reader.relative_posix(file_path)
            plugin_name = _infer_plugin_from_relpath(rel_posix, profile)
            try:
                source = reader.read_text(file_path)
            except SecurityViolationError as exc:
                warnings.append(f"Blocked prompt hook file: {exc}")
                continue
            except Exception as exc:
                warnings.append(f"Skipped unreadable hook file {rel_posix}: {exc}")
                continue

            suffix = file_path.suffix.lower()
            if suffix == ".py":
                found, dynamic = _scan_python_hooks(
                    source, rel_posix, plugin_name, profile.prompt_pipeline.hook_patterns
                )
            else:
                found, dynamic = _scan_js_ts_hooks(
                    source, rel_posix, plugin_name, profile.prompt_pipeline.hook_patterns
                )
            hooks.extend(found)
            if dynamic:
                any_dynamic = True

    hooks.sort(
        key=lambda h: (
            h["priority"] if h["priority"] is not None else 9999,
            h["source_file"],
            h["line"],
        )
    )

    templates: list[dict[str, Any]] = []
    seen_tpl_files: set[Path] = set()
    total_chars = 0
    total_tokens = 0
    raw_sections_accumulator: list[tuple[dict[str, Any], dict[str, Any]]] = []

    for pattern in profile.prompt_pipeline.template_globs:
        for tpl_path in reader.glob_files(pattern, base=reader.dsh_root):
            if tpl_path in seen_tpl_files:
                continue
            seen_tpl_files.add(tpl_path)
            rel_posix = reader.relative_posix(tpl_path)
            try:
                text = reader.read_text(tpl_path)
            except SecurityViolationError as exc:
                warnings.append(f"Blocked prompt template file: {exc}")
                continue
            except Exception as exc:
                warnings.append(f"Skipped unreadable template {rel_posix}: {exc}")
                continue

            file_sections: list[dict[str, Any]] = []
            file_chars = 0
            file_tokens = 0
            for sec_name, sec_body in _split_template_sections(tpl_path, text):
                char_count = len(sec_body)
                est_tokens = _estimate_tokens(sec_body)
                file_chars += char_count
                file_tokens += est_tokens
                entry: dict[str, Any] = {
                    "name": sec_name,
                    "char_count": char_count,
                    "estimated_tokens": est_tokens,
                    "token_share_pct": 0.0,
                }
                if prompt_mode == "summary":
                    excerpt = sec_body[:160].strip()
                    entry["summary"] = sanitize_text(excerpt)
                file_sections.append(entry)
                raw_sections_accumulator.append((entry, {"tokens": est_tokens}))

            total_chars += file_chars
            total_tokens += file_tokens
            templates.append(
                {
                    "file": rel_posix,
                    "char_count": file_chars,
                    "estimated_tokens": file_tokens,
                    "sections": file_sections,
                }
            )

    if total_tokens > 0:
        for entry, meta in raw_sections_accumulator:
            entry["token_share_pct"] = round((meta["tokens"] / total_tokens) * 100.0, 2)

    overall_confidence = "static_inferred" if any_dynamic or not hooks else "static_declared"
    if overall_confidence == "static_inferred":
        warnings.append(
            "Some prompt injections are assembled dynamically at runtime; execution order "
            "and final token shares are statically inferred and may differ at runtime."
        )

    data: dict[str, Any] = {
        "prompt_mode": prompt_mode,
        "confidence": overall_confidence,
        "hooks": hooks,
        "templates": templates,
        "totals": {
            "hook_count": len(hooks),
            "template_count": len(templates),
            "total_chars": total_chars,
            "total_estimated_tokens": total_tokens,
        },
    }
    return data, warnings
