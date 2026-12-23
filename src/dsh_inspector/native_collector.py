"""DSH Native v2 static collector producing frozen ArchitectureSnapshot payloads.

Reads DSH 3-tier + $DSH_HOME structural-allowlist layouts strictly through SafeReader
and non-executing CordisSafeYamlLoader. Never executes plugin code or !!js tags,
never reads private chats/memories/credentials, and honestly separates static facts
from runtime-only state.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import platform
import re
import secrets
import subprocess
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from pydantic import TypeAdapter, ValidationError

from dsh_inspector.allowlist import (
    _match_adapter_entry,
    evaluate_version_compatibility,
    is_safe_config_key,
    project_whitelisted_config,
)
from dsh_inspector.cordis_yaml import (
    CordisYamlError,
    is_js_expression_ref,
    parse_cordis_yaml,
)
from dsh_inspector.contracts.common import (
    CanonicalRowPath,
    ComponentId,
    ErrorCode,
    EvidenceRef,
    JsExpressionRef,
    LoaderRowId,
    NpmPackageName,
    ObservationMeta,
    PresetId,
    RootAlias,
    SafeDiagnostic,
    SafeIdentifier,
    SafeRelativePosixPath,
    SafeSummaryText,
    SemVerRange,
    SemVerString,
    ToolPatternIdentifier,
    UtcTimestamp,
    WarningCode,
)
from dsh_inspector.contracts.config_models import CollectorProfileConfig
from dsh_inspector.contracts.snapshot import (
    ActiveProfileInfo,
    ArchitectureSnapshot,
    BundleLayerRecord,
    BundleStatus,
    ClientExtensionInfo,
    ComponentStatusRecord,
    CompositionLayerRecord,
    CordisServiceEdge,
    CordisWiringInfo,
    DependenciesSection,
    DistributionForm,
    EffectiveStage,
    EnabledState,
    EnvironmentSection,
    ExportMapEntry,
    GitMetadataInfo,
    InstallationInfo,
    LayerKind,
    LoaderRowRecord,
    LocaleMetaInfo,
    LogDigestInfo,
    LogErrorGroupRecord,
    MountedToolRow,
    NpmDependenciesInfo,
    NpmPackageEdge,
    PackageManifestSummary,
    PackageRecord,
    PatchOperationRecord,
    PluginInstanceStateRecord,
    PluginLifecycleState,
    PluginManagerDirInfo,
    PresetRecord,
    PresetScopedPluginRef,
    PresetToolPolicy,
    PromptPipelineSection,
    PromptSectionRecord,
    ReadmeMetaInfo,
    ResolutionOrigin,
    RuntimeHealthSection,
    SchedulesHealthInfo,
    ShadowedToolRecord,
    SkippedBundleRecord,
    SnapshotHeader,
    SnapshotProducer,
    SnapshotTargetScope,
    StaticExportsInfo,
    StaticExportSymbol,
    SystemPromptServiceConfig,
    VersionCompatibilityInfo,
    WorkspaceRef,
)
from dsh_inspector.output_guard import audit_payload_safety
from dsh_inspector.process_probe import CommandRunner, probe_trusted_processes
from dsh_inspector.safe_reader import (
    SafeReader,
    ScanQuotaExceededError,
    SecurityViolationError,
)

COLLECTOR_VERSION = "0.2.0"

_SEMVER_ADAPTER = TypeAdapter(SemVerString)
_SEMVER_RANGE_ADAPTER = TypeAdapter(SemVerRange)
_NPM_NAME_ADAPTER = TypeAdapter(NpmPackageName)
_SAFE_ID_ADAPTER = TypeAdapter(SafeIdentifier)
_TOOL_PAT_ADAPTER = TypeAdapter(ToolPatternIdentifier)
_LOADER_ROW_ID_ADAPTER = TypeAdapter(LoaderRowId)
_CANONICAL_ROW_ADAPTER = TypeAdapter(CanonicalRowPath)
_PRESET_ID_ADAPTER = TypeAdapter(PresetId)
_SAFE_REL_PATH_ADAPTER = TypeAdapter(SafeRelativePosixPath)
_SAFE_SUMMARY_ADAPTER = TypeAdapter(SafeSummaryText)
_UTC_TS_ADAPTER = TypeAdapter(UtcTimestamp)

_WITHHELD_UNSAFE_TEXT = "<withheld:unsafe_text>"
_ABS_OR_FILE_SPEC_RE = re.compile(
    r"^(?:file://|/|\\\\|~(?:[\\/]|$)|\$(?:HOME|USERPROFILE)(?:[\\/]|$)|%USERPROFILE%(?:[\\/]|$)|[A-Za-z]:)",
    re.IGNORECASE,
)

_VALID_PLATFORMS = frozenset({"darwin", "linux", "win32", "freebsd", "openbsd"})
_VALID_SUPPLIED_FIELDS = frozenset(
    {"id", "name", "config", "disabled", "group", "inject", "intercept", "isolate", "insert"}
)
_STATIC_EXPORT_RE = re.compile(
    r"^\s*export\s+(?:default\s+)?(?:async\s+)?"
    r"(function|const|class|type)\s+(apply|inject|Config|name)\b",
    re.MULTILINE,
)
_STATIC_INJECT_ARRAY_RE = re.compile(
    r"export\s+const\s+inject\s*=\s*\[([^\]]*)\]",
    re.DOTALL,
)
_QUOTED_IDENT_RE = re.compile(r"""['"]([A-Za-z0-9@][A-Za-z0-9_.:/@-]{0,127})['"]""")
_COMPONENT_ORDER: tuple[ComponentId, ...] = (
    "installation",
    "profile_composition",
    "bundles_and_packages",
    "loader_tree_and_presets",
    "prompt_pipeline",
    "runtime_health",
)
_LOG_LEVEL_RE = re.compile(r"\b(INFO|WARN|WARNING|ERROR|CRITICAL|FATAL)\b", re.IGNORECASE)
_LOG_TS_RE = re.compile(r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z)")
_LOG_LEVEL_RANK = {"INFO": 10, "WARN": 20, "ERROR": 30, "CRITICAL": 40}


@dataclass
class SnapshotCollectionResult:
    """Outcome of running collect_architecture_snapshot()."""

    snapshot: ArchitectureSnapshot | None
    errors: list[SafeDiagnostic] = field(default_factory=list)
    warnings: list[SafeDiagnostic] = field(default_factory=list)

    @property
    def is_total_failure(self) -> bool:
        return self.snapshot is None


@dataclass
class _ResolvedPkgMeta:
    record: PackageRecord
    root_dir: Path
    root_alias: RootAlias
    rel_dir: str
    inject_exports: list[str]


def _utc_now(now: datetime | None) -> datetime:
    if now is None:
        return datetime.now(timezone.utc)
    if now.tzinfo is None:
        return now.replace(tzinfo=timezone.utc)
    return now.astimezone(timezone.utc)


def _format_utc(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _make_snapshot_id(dt: datetime) -> str:
    ts = dt.astimezone(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return f"snap_{ts}_{secrets.token_hex(6)}"


def _detect_platform(override: Literal["darwin", "linux", "win32", "unknown"] | None) -> Literal["darwin", "linux", "win32", "unknown"]:
    if override is not None:
        return override
    raw = platform.system().strip().lower()
    if raw in ("darwin", "macos"):
        return "darwin"
    if raw == "linux":
        return "linux"
    if raw in ("win32", "windows"):
        return "win32"
    return "unknown"


def _safe_summary(text: str, fallback: str) -> str:
    cleaned = text.replace("\r", " ").replace("\n", " ").strip()[:240]
    if not cleaned:
        return fallback
    try:
        _SAFE_SUMMARY_ADAPTER.validate_python(cleaned)
    except ValidationError:
        return fallback
    if audit_payload_safety({"s": cleaned}):
        return fallback
    return cleaned


def _make_diag(
    code: ErrorCode | WarningCode,
    severity: Literal["error", "warning"],
    component: ComponentId,
    summary: str,
    *,
    logical_target: str | None = None,
) -> SafeDiagnostic:
    safe_target: str | None = None
    if logical_target:
        cand = logical_target.strip()[:256]
        if cand and not audit_payload_safety({"t": cand}):
            safe_target = cand
    return SafeDiagnostic(
        code=code,
        severity=severity,
        component=component,
        logical_target=safe_target,
        summary=_safe_summary(summary, "Diagnostic event recorded."),
    )


def _safe_evidence(
    root_alias: RootAlias,
    relative_path: str,
    pointer: str | None = None,
) -> EvidenceRef | None:
    norm = relative_path.replace("\\", "/").lstrip("./").strip("/")
    if not norm or norm == ".":
        return None
    try:
        return EvidenceRef(root_alias=root_alias, relative_path=norm, pointer=pointer)
    except ValidationError:
        return None


def _is_valid_semver(val: Any) -> str | None:
    if not isinstance(val, str):
        return None
    s = val.strip()
    try:
        return _SEMVER_ADAPTER.validate_python(s)
    except ValidationError:
        return None


def _is_valid_semver_range(val: Any) -> str | None:
    if not isinstance(val, str):
        return None
    s = val.strip()
    try:
        return _SEMVER_RANGE_ADAPTER.validate_python(s)
    except ValidationError:
        return None


def _is_valid_npm_name(val: Any) -> str | None:
    if not isinstance(val, str):
        return None
    s = val.strip()
    try:
        return _NPM_NAME_ADAPTER.validate_python(s)
    except ValidationError:
        return None


def _is_valid_safe_id(val: Any) -> str | None:
    if not isinstance(val, str):
        return None
    s = val.strip()
    try:
        return _SAFE_ID_ADAPTER.validate_python(s)
    except ValidationError:
        return None


def _is_valid_tool_pattern(val: Any) -> str | None:
    if not isinstance(val, str):
        return None
    s = val.strip()
    try:
        return _TOOL_PAT_ADAPTER.validate_python(s)
    except ValidationError:
        return None


def _is_valid_loader_row_id(val: Any) -> str | None:
    if not isinstance(val, str):
        return None
    s = val.strip()
    try:
        return _LOADER_ROW_ID_ADAPTER.validate_python(s)
    except ValidationError:
        return None


def _is_valid_canonical_path(val: Any) -> str | None:
    if not isinstance(val, str):
        return None
    s = val.strip()
    try:
        return _CANONICAL_ROW_ADAPTER.validate_python(s)
    except ValidationError:
        return None


def _is_valid_preset_id(val: Any) -> str | None:
    if not isinstance(val, str):
        return None
    s = val.strip()
    try:
        return _PRESET_ID_ADAPTER.validate_python(s)
    except ValidationError:
        return None


def _finite_number(val: Any) -> int | float | None:
    if isinstance(val, int | float) and not isinstance(val, bool) and math.isfinite(val):
        return val
    return None


def _sanitize_free_string(
    raw: str,
    *,
    max_len: int,
    component: ComponentId,
    field_label: str,
    logical_target: str | None = None,
    diag_sinks: Sequence[list[SafeDiagnostic]] = (),
) -> str:
    full = raw.strip()
    if full and (_ABS_OR_FILE_SPEC_RE.match(full) or audit_payload_safety({"v": full})):
        diag = _make_diag(
            "WARN_SCOPE_SECTION_STRIPPED",
            "warning",
            component,
            f"Withheld unsafe text or host path in {field_label}.",
            logical_target=logical_target,
        )
        for sink in diag_sinks:
            sink.append(diag)
        return _WITHHELD_UNSAFE_TEXT
    return full[:max_len]


def _split_module_specifier(
    spec: str,
    *,
    diag_sinks: Sequence[list[SafeDiagnostic]] = (),
) -> tuple[str | None, str | None]:
    """Split an ESM module specifier into (npm_package_name, subpath_export)."""
    if (
        not spec
        or spec == _WITHHELD_UNSAFE_TEXT
        or spec == "cordis:group"
        or spec.startswith("cordis:")
        or _ABS_OR_FILE_SPEC_RE.match(spec)
    ):
        return None, None
    parts = spec.split("/")
    if spec.startswith("@"):
        if len(parts) < 2:
            return None, None
        pkg_name = f"{parts[0]}/{parts[1]}"
        sub = f"./{'/'.join(parts[2:])}" if len(parts) > 2 else None
    else:
        pkg_name = parts[0]
        sub = f"./{'/'.join(parts[1:])}" if len(parts) > 1 else None
    safe_sub: str | None = None
    if sub:
        safe_sub = _sanitize_free_string(
            sub,
            max_len=128,
            component="loader_tree_and_presets",
            field_label="subpath_export",
            diag_sinks=diag_sinks,
        )
    return _is_valid_npm_name(pkg_name), safe_sub


def _read_json_safe(
    reader: SafeReader,
    path: Path,
    *,
    base: Path,
    root_alias: RootAlias | None = None,
) -> dict[str, Any]:
    raw_text = reader.read_text(path, base=base, root_alias=root_alias)
    parsed = json.loads(raw_text)
    if not isinstance(parsed, dict):
        raise ValueError("JSON root must be an object.")
    return parsed


def _probe_git_metadata_safe(install_dir: Path) -> GitMetadataInfo | None:
    if not (install_dir / ".git").exists():
        return None
    env = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C"}

    def _run(args: list[str]) -> str | None:
        try:
            res = subprocess.run(
                [
                    "git",
                    "-c",
                    "core.fsmonitor=false",
                    "-c",
                    "core.hooksPath=/dev/null",
                    "-c",
                    "protocol.allow=never",
                    "--no-optional-locks",
                    "-C",
                    str(install_dir),
                    *args,
                ],
                capture_output=True,
                text=True,
                stdin=subprocess.DEVNULL,
                timeout=3,
                check=False,
                env=env,
            )
        except (OSError, subprocess.SubprocessError):
            return None
        return res.stdout.strip() if res.returncode == 0 else None

    branch = _run(["rev-parse", "--abbrev-ref", "HEAD"])
    commit = _run(["rev-parse", "--short", "HEAD"])
    porcelain = _run(["status", "--porcelain"])
    if branch is None and commit is None and porcelain is None:
        return None
    safe_branch = branch[:64] if branch and re.fullmatch(r"[A-Za-z0-9._/-]*", branch) else None
    safe_commit = commit if commit and re.fullmatch(r"[0-9a-f]{7,40}", commit) else None
    dirty_count = len([ln for ln in porcelain.splitlines() if ln.strip()]) if porcelain is not None else None
    return GitMetadataInfo(
        availability="present",
        branch=safe_branch,
        commit_short=safe_commit,
        is_dirty=(dirty_count > 0) if dirty_count is not None else None,
        dirty_file_count=dirty_count,
    )


def _normalize_bundle_patches(raw_pkg: Mapping[str, Any]) -> list[str]:
    dsh_block = raw_pkg.get("dsh")
    if not isinstance(dsh_block, Mapping):
        return []
    bundle_block = dsh_block.get("bundle")
    if not isinstance(bundle_block, Mapping):
        return []
    raw_patch = bundle_block.get("patch")
    candidates: list[str] = []
    if isinstance(raw_patch, str):
        candidates = [raw_patch]
    elif isinstance(raw_patch, list):
        candidates = [item for item in raw_patch if isinstance(item, str)]
    result: list[str] = []
    for item in candidates[:16]:
        norm = item.strip().replace("\\", "/")
        while norm.startswith("./"):
            norm = norm[2:]
        try:
            valid = _SAFE_REL_PATH_ADAPTER.validate_python(norm)
            if valid not in result:
                result.append(valid)
        except ValidationError:
            continue
    return result


def _extract_client_extension(raw_pkg: Mapping[str, Any]) -> ClientExtensionInfo | None:
    dsh_block = raw_pkg.get("dsh")
    if not isinstance(dsh_block, Mapping):
        return None
    client_block = dsh_block.get("client")
    if not isinstance(client_block, Mapping):
        return None
    plat = _is_valid_safe_id(client_block.get("platform"))
    if plat is None:
        return None
    inject_raw = client_block.get("inject")
    inject_ids = [
        sid
        for item in (inject_raw if isinstance(inject_raw, list) else ())
        if (sid := _is_valid_safe_id(item)) is not None
    ][:64]
    kwargs: dict[str, Any] = {
        "platform": plat,
        "immediately": client_block["immediately"]
        if isinstance(client_block.get("immediately"), bool)
        else None,
        "inject": inject_ids,
    }
    ext_raw = client_block.get("external")
    if isinstance(ext_raw, list):
        kwargs["external"] = [
            sid for item in ext_raw if (sid := _is_valid_safe_id(item)) is not None
        ][:64]
    return ClientExtensionInfo.model_validate(kwargs)


def _extract_exports_map(
    raw_pkg: Mapping[str, Any],
    *,
    diag_sinks: Sequence[list[SafeDiagnostic]] = (),
) -> list[ExportMapEntry]:
    exports_raw = raw_pkg.get("exports")
    entries: list[ExportMapEntry] = []
    if isinstance(exports_raw, str):
        entries.append(ExportMapEntry(subpath=".", export_kind="entry"))
    elif isinstance(exports_raw, Mapping):
        for key in list(exports_raw.keys())[:64]:
            if not isinstance(key, str) or not key.strip() or len(key) > 128:
                continue
            sub = _sanitize_free_string(
                key,
                max_len=128,
                component="bundles_and_packages",
                field_label="exports_map.subpath",
                diag_sinks=diag_sinks,
            )
            if sub == ".":
                kind = "entry"
            elif sub == "./package.json":
                kind = "package_json"
            elif sub == "./client" or sub.startswith("./client/"):
                kind = "client"
            elif sub.startswith("./locale"):
                kind = "locale"
            elif sub == "./icon" or sub.startswith("./icon"):
                kind = "icon"
            elif sub.startswith("./"):
                kind = "subpath_plugin"
            else:
                kind = "other"
            entries.append(ExportMapEntry(subpath=sub, export_kind=kind))
    elif isinstance(raw_pkg.get("main"), str):
        entries.append(ExportMapEntry(subpath=".", export_kind="entry"))
    return entries


def _extract_npm_deps_map(raw_map: Any) -> dict[str, str]:
    if not isinstance(raw_map, Mapping):
        return {}
    out: dict[str, str] = {}
    for k, v in raw_map.items():
        if len(out) >= 128:
            break
        pkg_name = _is_valid_npm_name(k)
        ver_range = _is_valid_semver_range(v)
        if pkg_name and ver_range:
            out[pkg_name] = ver_range
    return out


def _extract_locale_meta(
    reader: SafeReader,
    pkg_dir: Path,
    root_alias: RootAlias,
) -> LocaleMetaInfo:
    for rel in ("locale/en.json", "locales/en.json"):
        cand = pkg_dir / rel
        if reader.stat_regular_or_none(cand, base=pkg_dir, root_alias=root_alias) is None:
            continue
        try:
            data = _read_json_safe(reader, cand, base=pkg_dir, root_alias=root_alias)
        except (SecurityViolationError, OSError, ValueError):
            continue
        meta = data.get("meta") if isinstance(data.get("meta"), Mapping) else data
        if not isinstance(meta, Mapping):
            continue
        title = meta.get("title")
        desc = meta.get("description")
        safe_title = (
            title.strip()[:120]
            if isinstance(title, str) and title.strip() and not audit_payload_safety({"t": title.strip()[:120]})
            else None
        )
        safe_desc = (
            desc.strip()[:240]
            if isinstance(desc, str) and desc.strip() and not audit_payload_safety({"d": desc.strip()[:240]})
            else None
        )
        return LocaleMetaInfo(
            availability="present" if (safe_title or safe_desc) else "empty",
            title=safe_title,
            description=safe_desc,
            detail_doc_declared=bool(meta.get("detail")),
        )
    return LocaleMetaInfo(
        availability="empty",
        title=None,
        description=None,
        detail_doc_declared=False,
    )


def _extract_static_js_exports(
    reader: SafeReader,
    pkg_dir: Path,
    root_alias: RootAlias,
    raw_pkg: Mapping[str, Any],
) -> tuple[StaticExportsInfo, list[str]]:
    candidates: list[str] = []
    exports_raw = raw_pkg.get("exports")
    if isinstance(exports_raw, str):
        candidates.append(exports_raw)
    elif isinstance(exports_raw, Mapping):
        dot = exports_raw.get(".")
        if isinstance(dot, str):
            candidates.append(dot)
        elif isinstance(dot, Mapping):
            for key in ("import", "default", "module"):
                if isinstance(dot.get(key), str):
                    candidates.append(dot[key])
    if isinstance(raw_pkg.get("main"), str):
        candidates.append(raw_pkg["main"])
    candidates.extend(("index.js", "dist/index.js", "index.mjs", "src/index.js"))

    seen: set[str] = set()
    for rel in candidates:
        norm = rel.strip().replace("\\", "/")
        while norm.startswith("./"):
            norm = norm[2:]
        if not norm or norm in seen or not norm.endswith((".js", ".mjs", ".cjs")):
            continue
        seen.add(norm)
        if reader.stat_regular_or_none(pkg_dir / norm, base=pkg_dir, root_alias=root_alias) is None:
            continue
        try:
            source = reader.read_text(pkg_dir / norm, base=pkg_dir, root_alias=root_alias)
        except (SecurityViolationError, OSError, ValueError):
            continue
        symbols: list[StaticExportSymbol] = []
        seen_sym: set[tuple[str, str]] = set()
        for match in _STATIC_EXPORT_RE.finditer(source):
            sym_kind, sym_name = match.group(1), match.group(2)
            mapped_kind = sym_name if sym_name in ("apply", "inject", "Config", "name") else sym_kind
            key = (sym_name, mapped_kind)
            if key not in seen_sym:
                seen_sym.add(key)
                symbols.append(StaticExportSymbol(name=sym_name, kind=mapped_kind))  # type: ignore[arg-type]

        inject_services: list[str] = []
        arr_match = _STATIC_INJECT_ARRAY_RE.search(source)
        if arr_match:
            for item_match in _QUOTED_IDENT_RE.finditer(arr_match.group(1)):
                sid = _is_valid_safe_id(item_match.group(1))
                if sid and not audit_payload_safety({"s": sid}) and sid not in inject_services:
                    inject_services.append(sid)

        return (
            StaticExportsInfo(
                availability="present" if symbols else "empty",
                symbols=symbols[:64],
                runtime_registrations_status="runtime_only",
            ),
            inject_services[:64],
        )

    return (
        StaticExportsInfo(
            availability="empty",
            symbols=[],
            runtime_registrations_status="runtime_only",
        ),
        [],
    )


def _discover_node_modules_packages(
    reader: SafeReader,
    base_dir: Path,
) -> tuple[list[tuple[str, Path]], list[str]]:
    """List safe package dirs (including confined pnpm links) under base_dir/node_modules."""
    try:
        discovered, rejected = reader.discover_node_modules_packages(base_dir)
    except (SecurityViolationError, FileNotFoundError, OSError):
        return [], []
    found: list[tuple[str, Path]] = []
    for raw_name, pkg_dir, _ in discovered:
        pkg_name = _is_valid_npm_name(raw_name)
        if pkg_name:
            found.append((pkg_name, pkg_dir))
    return found, rejected


def _build_package_meta(
    reader: SafeReader,
    *,
    pkg_name: str,
    pkg_dir: Path,
    root_alias: RootAlias,
    resolution_origin: ResolutionOrigin,
    declarer: Literal["installation", "profile", "bundle_transitive", "unknown"],
    dsh_version: str | None,
    config: CollectorProfileConfig,
    diag_sinks: Sequence[list[SafeDiagnostic]] = (),
) -> _ResolvedPkgMeta | None:
    try:
        pkg_json_path = pkg_dir / "package.json"
        if reader.stat_regular_or_none(pkg_json_path, base=pkg_dir, root_alias=root_alias) is None:
            return None
        raw_pkg = _read_json_safe(reader, pkg_json_path, base=pkg_dir, root_alias=root_alias)
    except (SecurityViolationError, OSError, ValueError):
        return None

    alias, rel_dir = reader.resolve_logical_ref(pkg_dir, preferred_alias=root_alias)
    loc_ref = _safe_evidence(alias, rel_dir)  # type: ignore[arg-type]
    if loc_ref is None:
        return None

    resolved_name = _is_valid_npm_name(raw_pkg.get("name")) or pkg_name
    version = _is_valid_semver(raw_pkg.get("version"))
    bundle_patches = _normalize_bundle_patches(raw_pkg)
    client_ext = _extract_client_extension(raw_pkg)
    exports_map = _extract_exports_map(raw_pkg, diag_sinks=diag_sinks)

    dsh_block = raw_pkg.get("dsh") if isinstance(raw_pkg.get("dsh"), Mapping) else {}
    bundle_block = dsh_block.get("bundle") if isinstance(dsh_block.get("bundle"), Mapping) else {}
    raw_platforms = bundle_block.get("platforms") if isinstance(bundle_block.get("platforms"), list) else raw_pkg.get("os")
    supported_platforms: list[str] = []
    if isinstance(raw_platforms, list):
        for p in raw_platforms:
            if isinstance(p, str) and p.strip().lower() in _VALID_PLATFORMS:
                val = p.strip().lower()
                if val not in supported_platforms:
                    supported_platforms.append(val)

    engines = raw_pkg.get("engines") if isinstance(raw_pkg.get("engines"), Mapping) else {}
    engines_dsh = _is_valid_semver_range(engines.get("dsh"))
    engines_node = _is_valid_semver_range(engines.get("node"))
    compat = evaluate_version_compatibility(engines_dsh, dsh_version)
    if compat.unmet_requirements:
        compat = compat.model_copy(
            update={
                "unmet_requirements": [
                    _sanitize_free_string(
                        item,
                        max_len=160,
                        component="bundles_and_packages",
                        field_label="unmet_requirements",
                        logical_target=resolved_name,
                        diag_sinks=diag_sinks,
                    )
                    for item in compat.unmet_requirements
                ]
            }
        )

    adapter_entry, adapter_mismatch = _match_adapter_entry(
        resolved_name,
        version,
        config.config_allowlists,
    )
    if compat.status == "incompatible" or adapter_mismatch:
        adapter_support: Literal["native_adapter", "unknown_default_deny", "unsupported_version"] = "unsupported_version"
    elif adapter_entry is not None:
        adapter_support = "native_adapter"
    else:
        adapter_support = "unknown_default_deny"

    npm_deps = NpmDependenciesInfo(
        dependencies=_extract_npm_deps_map(raw_pkg.get("dependencies")),
        peer_dependencies=_extract_npm_deps_map(raw_pkg.get("peerDependencies")),
        optional_dependencies=_extract_npm_deps_map(raw_pkg.get("optionalDependencies")),
    )
    locale_meta = _extract_locale_meta(reader, pkg_dir, alias)  # type: ignore[arg-type]
    static_exports, inject_exports = _extract_static_js_exports(reader, pkg_dir, alias, raw_pkg)  # type: ignore[arg-type]

    readme_size = reader.stat_regular_or_none(pkg_dir / "README.md", base=pkg_dir, root_alias=alias)  # type: ignore[arg-type]
    readme_meta = ReadmeMetaInfo(
        present=readme_size is not None,
        byte_length=readme_size,
        excerpt_policy=(
            "operator_opt_in_enabled"
            if config.diagnostics_policy.allow_readme_excerpts
            else "disabled_by_default"
        ),
    )

    pkg_key = f"{resolved_name}@{version or '0.0.0'}#{resolution_origin}"
    record = PackageRecord(
        package_key=pkg_key,
        package_name=resolved_name,
        version=version,
        resolution_origin=resolution_origin,
        declarer=declarer,
        location=loc_ref,
        is_bundle=bool(bundle_patches),
        adapter_support=adapter_support,
        manifest=PackageManifestSummary(
            manifest_kind="package_json",
            bundle_patches=bundle_patches,
            client_extension=client_ext,
            supported_platforms=supported_platforms,  # type: ignore[arg-type]
            exports_map=exports_map,
            engines_dsh=engines_dsh,
            engines_node=engines_node,
            npm_dependencies=npm_deps,
            version_compatibility=compat,
            locale_meta=locale_meta,
            static_exports=static_exports,
            readme_meta=readme_meta,
        ),
    )
    return _ResolvedPkgMeta(
        record=record,
        root_dir=pkg_dir,
        root_alias=alias,  # type: ignore[arg-type]
        rel_dir=rel_dir,
        inject_exports=inject_exports,
    )


def _normalize_supplied_fields(entry: Mapping[str, Any]) -> list[str]:
    out: list[str] = []
    for k in entry.keys():
        if isinstance(k, str) and k in _VALID_SUPPLIED_FIELDS and k not in out:
            out.append(k)
    return out[:32]


def _normalize_disabled_directive(raw: Any) -> bool | None | dict[str, Any]:
    if raw is None or isinstance(raw, bool):
        return raw
    if is_js_expression_ref(raw):
        return raw
    return None


def _disabled_to_enabled_state(directive: bool | None | dict[str, Any]) -> EnabledState:
    if directive is True:
        return "false"
    if directive is False or directive is None:
        return "true"
    if is_js_expression_ref(directive):
        return "conditional_js"
    return "unknown"


def _extract_cordis_wiring(entry: Mapping[str, Any]) -> CordisWiringInfo:
    inject_raw = entry.get("inject")
    inject_list: list[str] = []
    if isinstance(inject_raw, list):
        for item in inject_raw:
            sid = _is_valid_safe_id(item)
            if sid and sid not in inject_list:
                inject_list.append(sid)
    elif isinstance(inject_raw, Mapping):
        for k in inject_raw.keys():
            sid = _is_valid_safe_id(k)
            if sid and sid not in inject_list:
                inject_list.append(sid)

    isolate_raw = entry.get("isolate")
    isolate_map: dict[str, bool | str] = {}
    if isinstance(isolate_raw, Mapping):
        for k, v in isolate_raw.items():
            if len(isolate_map) >= 32:
                break
            sid = _is_valid_safe_id(k)
            if not sid:
                continue
            if isinstance(v, bool):
                isolate_map[sid] = v
            elif isinstance(v, str) and (sv := _is_valid_safe_id(v)) is not None:
                isolate_map[sid] = sv
    return CordisWiringInfo(
        inject_declared=inject_list[:64],
        isolate_services=isolate_map,
        has_intercept=bool(entry.get("intercept")),
    )


def _extract_patch_items(parsed: Any) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Extract (insert_entries, patch_ops) from parsed Cordis patch YAML."""
    inserts: list[dict[str, Any]] = []
    ops: list[dict[str, Any]] = []
    if isinstance(parsed, list):
        for item in parsed:
            if not isinstance(item, Mapping):
                continue
            if "insert" in item and isinstance(item.get("insert"), list):
                group_target = item.get("group") if isinstance(item.get("group"), str) else None
                for child in item["insert"]:
                    if isinstance(child, Mapping):
                        cdict = dict(child)
                        if group_target and "_group_target" not in cdict:
                            cdict["_group_target"] = group_target
                        inserts.append(cdict)
            else:
                ops.append(dict(item))
    elif isinstance(parsed, Mapping):
        if isinstance(parsed.get("insert"), list):
            for child in parsed["insert"]:
                if isinstance(child, Mapping):
                    inserts.append(dict(child))
        for list_key in ("override", "overrides", "patches", "plugins"):
            if isinstance(parsed.get(list_key), list):
                for child in parsed[list_key]:
                    if isinstance(child, Mapping):
                        if list_key == "plugins":
                            inserts.append(dict(child))
                        else:
                            ops.append(dict(child))
    return inserts, ops


def _is_dsh_home_private_prompt_ref(sec_entry: Mapping[str, Any]) -> bool:
    origin = str(sec_entry.get("data_origin") or sec_entry.get("dataOrigin") or "").strip().lower()
    if origin in ("dsh_home_private_unreadable", "dsh_home", "private"):
        return True
    for k in ("source", "path", "file", "template"):
        val = sec_entry.get(k)
        if is_js_expression_ref(val) and val.get("expression_class") == "homedir_path_helper":
            return True
        if isinstance(val, str):
            low = val.lower()
            if any(tag in low for tag in ("$dsh_home", "persona", "character_card", "wake-schedule")):
                return True
    return False


def _collect_log_digest_if_enabled(
    config: CollectorProfileConfig,
    reader: SafeReader,
) -> LogDigestInfo:
    if not config.collection_policy.enable_log_digest_scan:
        return LogDigestInfo(availability="uncollected", raw_logs_exposed=False, error_groups=[])
    if not config.diagnostics_policy.allow_structured_error_categories:
        return LogDigestInfo(availability="redacted_by_policy", raw_logs_exposed=False, error_groups=[])

    # Scan ONLY non-$DSH_HOME profile logs/ directory; never expose raw log lines.
    profile_roots = reader.named_roots.get("$DSH_PROFILE", ())
    if not profile_roots:
        return LogDigestInfo(availability="empty", raw_logs_exposed=False, error_groups=[])
    counts: dict[tuple[str, str, str], list[Any]] = {}
    saw_file = False
    for log_path in reader.glob_files("logs/*.log", base=profile_roots[0]):
        saw_file = True
        try:
            lines = reader.read_tail_lines(log_path, max_lines=500)
        except (SecurityViolationError, OSError, ValueError):
            continue
        for line in lines:
            lm = _LOG_LEVEL_RE.search(line)
            if not lm:
                continue
            lvl = lm.group(1).upper()
            if lvl in ("WARNING",):
                lvl = "WARN"
            elif lvl == "FATAL":
                lvl = "CRITICAL"
            if lvl not in _LOG_LEVEL_RANK:
                continue
            tm = _LOG_TS_RE.search(line)
            ts: str | None = None
            if tm:
                try:
                    ts = _UTC_TS_ADAPTER.validate_python(tm.group(1))
                except ValidationError:
                    ts = None
            key = (f"LOG_{lvl}", lvl, "profile")
            if key not in counts:
                counts[key] = [0, ts]
            counts[key][0] += 1
            if ts and (counts[key][1] is None or ts > counts[key][1]):
                counts[key][1] = ts

    groups = [
        LogErrorGroupRecord(
            error_category=cat,
            level=lvl,  # type: ignore[arg-type]
            component=comp,
            count=meta[0],
            last_seen_at=meta[1],
        )
        for (cat, lvl, comp), meta in sorted(counts.items())
    ][:100]
    return LogDigestInfo(
        availability="present" if groups else ("empty" if saw_file else "empty"),
        raw_logs_exposed=False,
        error_groups=groups,
    )


def _compute_target_fingerprint(snapshot_dict: Mapping[str, Any]) -> str:
    stable_payload = {
        "environment": snapshot_dict.get("environment"),
        "packages": snapshot_dict.get("packages"),
        "bundles": snapshot_dict.get("bundles"),
        "composition_layers": snapshot_dict.get("composition_layers"),
        "loader_rows": snapshot_dict.get("loader_rows"),
        "plugin_instances": snapshot_dict.get("plugin_instances"),
        "presets": snapshot_dict.get("presets"),
        "dependencies": snapshot_dict.get("dependencies"),
    }
    canonical = json.dumps(stable_payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return f"sha256:{hashlib.sha256(canonical.encode('utf-8')).hexdigest()}"


def _make_component_status(
    component: ComponentId,
    status: Literal["succeeded", "partial", "failed", "uncollected", "unsupported"],
    availability: str,
    *,
    uncollected_reason: str | None = None,
    item_count: int | None = None,
    duration_ms: int = 0,
    evidence: Sequence[EvidenceRef] = (),
    errors: Sequence[SafeDiagnostic] = (),
) -> ComponentStatusRecord:
    return ComponentStatusRecord(
        component=component,
        status=status,
        availability=availability,  # type: ignore[arg-type]
        uncollected_reason=uncollected_reason,  # type: ignore[arg-type]
        item_count=item_count,
        collected_duration_ms=max(0, min(duration_ms, 3_600_000)),
        evidence_sources=list(evidence)[:32],
        errors=list(errors)[:32],
    )


def collect_architecture_snapshot(
    config: CollectorProfileConfig,
    *,
    parent_snapshot_id: str | None = None,
    trigger: Literal["manual_cli", "scheduled_timer", "live_ephemeral"] = "manual_cli",
    platform_override: Literal["darwin", "linux", "win32", "unknown"] | None = None,
    now: datetime | None = None,
    process_runner: CommandRunner | None = None,
) -> SnapshotCollectionResult:
    """Collect a DSH Native v2 ArchitectureSnapshot strictly following frozen contracts."""
    started = time.monotonic()
    collected_dt = _utc_now(now)
    eff_platform = _detect_platform(platform_override)
    errors: list[SafeDiagnostic] = []
    warnings: list[SafeDiagnostic] = []

    dsh_home_path = Path(config.target.dsh_home_path)
    profile_dir_path = Path(config.target.profile_dir_path)
    install_path = Path(config.target.dsh_install_path) if config.target.dsh_install_path else None

    if not dsh_home_path.is_dir() or not profile_dir_path.is_dir():
        err = _make_diag(
            "ERR_COMPONENT_COLLECTION_FAILED",
            "error",
            "profile_composition",
            "Configured DSH home or profile directory does not exist or is inaccessible.",
            logical_target="$DSH_PROFILE",
        )
        return SnapshotCollectionResult(snapshot=None, errors=[err], warnings=[])

    install_available = install_path is not None and install_path.is_dir()
    available_ws_entries = []
    missing_ws_aliases: list[str] = []
    for ws in (config.target.workspace_paths or []):
        if Path(ws.path).is_dir():
            available_ws_entries.append(ws)
        else:
            missing_ws_aliases.append(ws.workspace_alias)

    reader_config = config.model_copy(
        update={
            "target": config.target.model_copy(
                update={"workspace_paths": available_ws_entries or None}
            )
        }
    )
    try:
        reader = SafeReader.from_collector_config(
            reader_config,
            include_install=install_available,
            include_workspaces=bool(available_ws_entries),
        )
    except (OSError, SecurityViolationError, ValueError):
        err = _make_diag(
            "ERR_COMPONENT_COLLECTION_FAILED",
            "error",
            "profile_composition",
            "Failed to initialize hardened reader for configured target directories.",
            logical_target="$DSH_PROFILE",
        )
        return SnapshotCollectionResult(snapshot=None, errors=[err], warnings=[])

    # Determine whether profile_dir sits inside $DSH_HOME/profiles/<profile_name> for structural evidence.
    profile_in_home = False
    try:
        rel_prof_in_home = profile_dir_path.resolve().relative_to(dsh_home_path.resolve()).as_posix()
        profile_in_home = rel_prof_in_home == f"profiles/{config.target.profile_name}"
    except ValueError:
        profile_in_home = False

    # Required profile manifest check -> total failure if missing/unreadable/invalid.
    profile_pkg_path = profile_dir_path / "package.json"
    try:
        profile_pkg = _read_json_safe(
            reader,
            profile_pkg_path,
            base=profile_dir_path,
            root_alias="$DSH_PROFILE",
        )
    except ScanQuotaExceededError:
        err = _make_diag(
            "ERR_COMPONENT_COLLECTION_FAILED",
            "error",
            "profile_composition",
            "Scan quota exceeded while reading profile manifest.",
            logical_target="$DSH_PROFILE/package.json",
        )
        return SnapshotCollectionResult(snapshot=None, errors=[err], warnings=[])
    except SecurityViolationError:
        err = _make_diag(
            "ERR_SECURITY_POLICY_BLOCKED",
            "error",
            "profile_composition",
            "Profile manifest access was blocked by security policy.",
            logical_target="$DSH_PROFILE/package.json",
        )
        return SnapshotCollectionResult(snapshot=None, errors=[err], warnings=[])
    except (json.JSONDecodeError, ValueError):
        err = _make_diag(
            "ERR_PARSE_STRUCTURED_FILE",
            "error",
            "profile_composition",
            "Profile manifest could not be parsed as valid JSON object.",
            logical_target="$DSH_PROFILE/package.json",
        )
        return SnapshotCollectionResult(snapshot=None, errors=[err], warnings=[])
    except OSError:
        err = _make_diag(
            "ERR_COMPONENT_COLLECTION_FAILED",
            "error",
            "profile_composition",
            "Profile manifest is missing or unreadable.",
            logical_target="$DSH_PROFILE/package.json",
        )
        return SnapshotCollectionResult(snapshot=None, errors=[err], warnings=[])

    comp_status: dict[ComponentId, ComponentStatusRecord] = {}
    try:
        # 1. Installation component
        t0 = time.monotonic()
        install_errors: list[SafeDiagnostic] = []
        install_evidence: list[EvidenceRef] = []
        dsh_version: str | None = None
        version_source: Literal["install_package_json", "runtime_api", "legacy_version_file", "unknown"] = "unknown"
        distribution_form: DistributionForm = "unknown"
        shipped_bundles: list[str] = []
        shipped_pkg_map: dict[str, _ResolvedPkgMeta] = {}
        git_meta: GitMetadataInfo | None = None

        if install_path is None:
            comp_status["installation"] = _make_component_status(
                "installation",
                "uncollected",
                "uncollected",
                uncollected_reason="not_applicable_to_layout",
                item_count=0,
            )
        elif not install_available:
            err = _make_diag(
                "ERR_COMPONENT_COLLECTION_FAILED",
                "error",
                "installation",
                "Configured DSH install directory is missing or inaccessible.",
                logical_target="$DSH_INSTALL",
            )
            install_errors.append(err)
            errors.append(err)
            comp_status["installation"] = _make_component_status(
                "installation",
                "failed",
                "collection_failed",
                item_count=None,
                duration_ms=int((time.monotonic() - t0) * 1000),
                errors=install_errors,
            )
        else:
            try:
                inst_pkg = _read_json_safe(
                    reader,
                    install_path / "package.json",
                    base=install_path,
                    root_alias="$DSH_INSTALL",
                )
                dsh_version = _is_valid_semver(inst_pkg.get("version"))
                if dsh_version:
                    version_source = "install_package_json"
                ref = _safe_evidence("$DSH_INSTALL", "package.json", "/version")
                if ref:
                    install_evidence.append(ref)
            except (SecurityViolationError, OSError, ValueError):
                err = _make_diag(
                    "ERR_PARSE_STRUCTURED_FILE",
                    "error",
                    "installation",
                    "Failed to read or parse installation package manifest.",
                    logical_target="$DSH_INSTALL/package.json",
                )
                install_errors.append(err)
                errors.append(err)

            if ".asar" in str(install_path).lower():
                distribution_form = "desktop_asar"
            elif (install_path / ".git").exists():
                distribution_form = "source_checkout"
            else:
                distribution_form = "npm_global"

            if config.collection_policy.enable_git_probe and distribution_form == "source_checkout":
                git_meta = _probe_git_metadata_safe(install_path)

            inst_pkgs, inst_rejected = _discover_node_modules_packages(reader, install_path)
            for rej_name in inst_rejected:
                w = _make_diag(
                    "WARN_BUNDLE_SKIPPED",
                    "warning",
                    "installation",
                    "Skipped symlinked or blacklisted node_modules entry outside confined root.",
                    logical_target=rej_name,
                )
                install_errors.append(w)
                warnings.append(w)

            for pkg_name, pkg_dir in inst_pkgs:
                meta = _build_package_meta(
                    reader,
                    pkg_name=pkg_name,
                    pkg_dir=pkg_dir,
                    root_alias="$DSH_INSTALL",
                    resolution_origin="shipped",
                    declarer="installation",
                    dsh_version=dsh_version,
                    config=config,
                    diag_sinks=(warnings, install_errors),
                )
                if meta is None:
                    continue
                shipped_pkg_map[meta.record.package_name] = meta
                if meta.record.is_bundle and meta.record.package_name not in shipped_bundles:
                    shipped_bundles.append(meta.record.package_name)
            shipped_bundles.sort()

            inst_has_err = any(d.severity == "error" for d in install_errors)
            if inst_has_err and dsh_version is None:
                comp_status["installation"] = _make_component_status(
                    "installation",
                    "failed",
                    "collection_failed",
                    item_count=None,
                    duration_ms=int((time.monotonic() - t0) * 1000),
                    evidence=install_evidence,
                    errors=install_errors,
                )
            else:
                comp_status["installation"] = _make_component_status(
                    "installation",
                    "partial" if inst_has_err else "succeeded",
                    "present" if dsh_version or shipped_bundles else "empty",
                    item_count=len(shipped_bundles) + (1 if dsh_version else 0),
                    duration_ms=int((time.monotonic() - t0) * 1000),
                    evidence=install_evidence,
                    errors=install_errors,
                )

        installation_info = InstallationInfo(
            availability=(
                "collection_failed"
                if comp_status["installation"].status == "failed"
                else ("present" if dsh_version or shipped_bundles else "empty")
            ),
            dsh_version=dsh_version,
            version_source=version_source,
            distribution_form=distribution_form,
            shipped_bundles=shipped_bundles[:128],
            git_metadata=git_meta,
            observation=ObservationMeta(
                observation_kind="static_declared",
                confidence="high" if dsh_version else "low",
                evidence=install_evidence[:16],
            ),
        )

        # 2. Profile composition component
        t0 = time.monotonic()
        prof_evidence: list[EvidenceRef] = []
        prof_warnings: list[SafeDiagnostic] = []
        for missing_alias in missing_ws_aliases:
            w = _make_diag(
                "WARN_BUNDLE_SKIPPED",
                "warning",
                "profile_composition",
                "Configured workspace directory does not exist or is inaccessible.",
                logical_target=missing_alias,
            )
            prof_warnings.append(w)
            warnings.append(w)
        ref_prof = _safe_evidence("$DSH_PROFILE", "package.json", "/dsh/profile/bundles")
        if ref_prof:
            prof_evidence.append(ref_prof)
        if profile_in_home:
            ref_home = _safe_evidence(
                "$DSH_HOME",
                f"profiles/{config.target.profile_name}/package.json",
            )
            if ref_home:
                prof_evidence.append(ref_home)

        dsh_prof_block = profile_pkg.get("dsh") if isinstance(profile_pkg.get("dsh"), Mapping) else {}
        prof_inner = dsh_prof_block.get("profile") if isinstance(dsh_prof_block.get("profile"), Mapping) else {}
        raw_selected_bundles = prof_inner.get("bundles") if isinstance(prof_inner.get("bundles"), list) else []
        selected_bundles: list[str] = []
        for item in raw_selected_bundles:
            bn = _is_valid_npm_name(item)
            if bn and bn not in selected_bundles:
                selected_bundles.append(bn)

        # Check root cordis.yml state
        cordis_yml_path = profile_dir_path / "cordis.yml"
        root_cordis_parsed: Any = None
        cordis_yml_size = reader.stat_regular_or_none(
            cordis_yml_path,
            base=profile_dir_path,
            root_alias="$DSH_PROFILE",
        )
        if cordis_yml_size is None:
            root_cordis_state: Literal["empty_anchor", "non_empty_writeback", "missing", "unreadable"] = "missing"
        else:
            try:
                cordis_yml_text = reader.read_text(
                    cordis_yml_path,
                    base=profile_dir_path,
                    root_alias="$DSH_PROFILE",
                )
                root_cordis_parsed = parse_cordis_yaml(cordis_yml_text)
                if root_cordis_parsed in (None, [], {}):
                    root_cordis_state = "empty_anchor"
                else:
                    root_cordis_state = "non_empty_writeback"
                    w = _make_diag(
                        "WARN_CORDIS_ROOT_NON_EMPTY",
                        "warning",
                        "profile_composition",
                        "Profile root cordis.yml is non-empty; possible loader writeback detected.",
                        logical_target="$DSH_PROFILE/cordis.yml",
                    )
                    prof_warnings.append(w)
                    warnings.append(w)
            except (SecurityViolationError, CordisYamlError, OSError, ValueError):
                root_cordis_state = "unreadable"
                err = _make_diag(
                    "ERR_PARSE_STRUCTURED_FILE",
                    "error",
                    "profile_composition",
                    "Profile root cordis.yml exists but could not be read or parsed safely.",
                    logical_target="$DSH_PROFILE/cordis.yml",
                )
                prof_warnings.append(err)
                errors.append(err)

        # Check profile cordis.patch.yml
        profile_patch_path = profile_dir_path / "cordis.patch.yml"
        has_profile_patch = (
            reader.stat_regular_or_none(
                profile_patch_path,
                base=profile_dir_path,
                root_alias="$DSH_PROFILE",
            )
            is not None
        )
        if has_profile_patch:
            rp = _safe_evidence("$DSH_PROFILE", "cordis.patch.yml")
            if rp:
                prof_evidence.append(rp)
            if profile_in_home:
                rhp = _safe_evidence(
                    "$DSH_HOME",
                    f"profiles/{config.target.profile_name}/cordis.patch.yml",
                )
                if rhp:
                    prof_evidence.append(rhp)

        # Check .plugin-manager presence ONLY via lstat (never traverse inside).
        pm_present = reader.dir_exists_no_follow(profile_dir_path, ".plugin-manager")

        # Workspace & @local/* linked package resolution
        workspaces_out: list[WorkspaceRef] = []
        linked_pkg_map: dict[str, _ResolvedPkgMeta] = {}
        prof_deps_all: dict[str, str] = {}
        for dep_key in ("dependencies", "optionalDependencies", "devDependencies"):
            dm = profile_pkg.get(dep_key)
            if isinstance(dm, Mapping):
                for dk, dv in dm.items():
                    if isinstance(dk, str) and isinstance(dv, str):
                        prof_deps_all[dk] = dv

        ws_roots_by_alias: list[tuple[str, Path]] = [
            (ws.workspace_alias, Path(ws.path).resolve()) for ws in available_ws_entries
        ]
        # Candidate package names to probe for symlinks inside $DSH_PROFILE/node_modules
        candidate_link_names: list[str] = list(dict.fromkeys([*selected_bundles, *prof_deps_all.keys()]))
        ws_linked_by_alias: dict[str, list[str]] = {a: [] for a, _ in ws_roots_by_alias}
        ws_evidence_by_alias: dict[str, list[EvidenceRef]] = {a: [] for a, _ in ws_roots_by_alias}

        def _register_linked(pkg_name: str, target_dir: Path, ws_alias: str, ev: EvidenceRef | None) -> None:
            meta = _build_package_meta(
                reader,
                pkg_name=pkg_name,
                pkg_dir=target_dir,
                root_alias="$DSH_WORKSPACE",
                resolution_origin="local_linked",
                declarer="profile",
                dsh_version=dsh_version,
                config=config,
                diag_sinks=(warnings, prof_warnings),
            )
            if meta is None:
                return
            linked_pkg_map[meta.record.package_name] = meta
            if meta.record.package_name not in ws_linked_by_alias[ws_alias]:
                ws_linked_by_alias[ws_alias].append(meta.record.package_name)
            if ev and len(ws_evidence_by_alias[ws_alias]) < 16:
                ws_evidence_by_alias[ws_alias].append(ev)

        for cname in candidate_link_names:
            npm_name = _is_valid_npm_name(cname)
            if not npm_name:
                continue
            try:
                linked_dir = reader.resolve_workspace_package_link(npm_name)
            except SecurityViolationError:
                w = _make_diag(
                    "WARN_BUNDLE_SKIPPED",
                    "warning",
                    "profile_composition",
                    "Skipped workspace package symlink violating root isolation or blacklist.",
                    logical_target=npm_name,
                )
                prof_warnings.append(w)
                warnings.append(w)
                continue
            if linked_dir is not None:
                for ws_alias, ws_root in ws_roots_by_alias:
                    try:
                        linked_dir.relative_to(ws_root)
                        ev = _safe_evidence("$DSH_WORKSPACE", linked_dir.relative_to(ws_root).as_posix())
                        _register_linked(npm_name, linked_dir, ws_alias, ev)
                        break
                    except ValueError:
                        continue

        # Also support link:/workspace: specifiers pointing into configured workspace dirs
        # (ensures deterministic cross-platform resolution on hosts where symlinks are disabled).
        for raw_dep_name, raw_spec in prof_deps_all.items():
            npm_name = _is_valid_npm_name(raw_dep_name)
            if not npm_name or npm_name in linked_pkg_map:
                continue
            if not raw_spec.startswith(("link:", "file:")):
                continue
            rel_hint = raw_spec.split(":", 1)[1].strip().replace("\\", "/")
            if not rel_hint or rel_hint.startswith("/") or ".." in rel_hint.split("/"):
                continue
            for ws_alias, ws_root in ws_roots_by_alias:
                for cand in (ws_root / rel_hint, ws_root / npm_name.split("/")[-1]):
                    try:
                        if reader.stat_regular_or_none(cand / "package.json", base=ws_root, root_alias="$DSH_WORKSPACE") is not None:
                            ev = _safe_evidence("$DSH_WORKSPACE", f"{cand.relative_to(ws_root).as_posix()}/package.json")
                            _register_linked(npm_name, cand, ws_alias, ev)
                            break
                    except (SecurityViolationError, ValueError):
                        continue
                if npm_name in linked_pkg_map:
                    break

        # Also discover workspace package dirs matching local:* or @local/* declarations by package.json name.
        for ws_alias, ws_root in ws_roots_by_alias:
            try:
                ws_children = reader.list_dir_safe(ws_root, base=ws_root)
            except (SecurityViolationError, OSError):
                continue
            for child in ws_children:
                if not child.is_dir():
                    continue
                if reader.stat_regular_or_none(child / "package.json", base=ws_root, root_alias="$DSH_WORKSPACE") is None:
                    continue
                try:
                    raw_ws_pkg = _read_json_safe(reader, child / "package.json", base=ws_root, root_alias="$DSH_WORKSPACE")
                except (SecurityViolationError, OSError, ValueError):
                    continue
                declared_name = _is_valid_npm_name(raw_ws_pkg.get("name"))
                if not declared_name or declared_name in linked_pkg_map:
                    continue
                if declared_name in selected_bundles or declared_name in prof_deps_all:
                    ev = _safe_evidence("$DSH_WORKSPACE", f"{child.relative_to(ws_root).as_posix()}/package.json")
                    _register_linked(declared_name, child, ws_alias, ev)

        for ws_alias, _ in ws_roots_by_alias:
            linked_names = sorted(ws_linked_by_alias[ws_alias])
            if linked_names:
                workspaces_out.append(
                    WorkspaceRef(
                        workspace_alias=ws_alias,
                        linked_packages=linked_names[:128],
                        observation=ObservationMeta(
                            observation_kind="static_declared",
                            confidence="high",
                            evidence=ws_evidence_by_alias[ws_alias][:16],
                        ),
                    )
                )

        # 3. Bundles and packages resolution (priority: shipped -> local_linked -> profile_installed)
        t_bp = time.monotonic()
        bp_diags: list[SafeDiagnostic] = []
        profile_pkg_map: dict[str, _ResolvedPkgMeta] = {}
        prof_pkgs, prof_rejected = _discover_node_modules_packages(reader, profile_dir_path)
        for rej_name in prof_rejected:
            w = _make_diag(
                "WARN_BUNDLE_SKIPPED",
                "warning",
                "bundles_and_packages",
                "Skipped symlinked or blacklisted node_modules entry outside confined root.",
                logical_target=rej_name,
            )
            bp_diags.append(w)
            warnings.append(w)

        for pkg_name, pkg_dir in prof_pkgs:
            if pkg_name in linked_pkg_map:
                continue
            declarer: Literal["installation", "profile", "bundle_transitive", "unknown"] = (
                "profile" if (pkg_name in selected_bundles or pkg_name in prof_deps_all) else "bundle_transitive"
            )
            meta = _build_package_meta(
                reader,
                pkg_name=pkg_name,
                pkg_dir=pkg_dir,
                root_alias="$DSH_PROFILE",
                resolution_origin="profile_installed",
                declarer=declarer,
                dsh_version=dsh_version,
                config=config,
                diag_sinks=(warnings, bp_diags),
            )
            if meta is not None:
                profile_pkg_map[meta.record.package_name] = meta

        # Merge resolved map following DSH precedence while retaining all distinct package_keys.
        resolved_by_name: dict[str, _ResolvedPkgMeta] = {}
        all_pkg_records_by_key: dict[str, PackageRecord] = {}
        for source_map in (profile_pkg_map, linked_pkg_map, shipped_pkg_map):
            for pname, pmeta in source_map.items():
                resolved_by_name[pname] = pmeta
                all_pkg_records_by_key[pmeta.record.package_key] = pmeta.record

        all_packages = sorted(
            all_pkg_records_by_key.values(),
            key=lambda r: r.package_key,
        )[:1000]

        skipped_bundles: list[SkippedBundleRecord] = []
        bundles_out: list[BundleLayerRecord] = []
        loaded_bundle_metas: list[tuple[int, _ResolvedPkgMeta, list[tuple[EvidenceRef, Any]]]] = []
        bp_evidence: list[EvidenceRef] = []

        for order_idx, bname in enumerate(selected_bundles):
            meta = resolved_by_name.get(bname)
            if meta is None:
                skipped_bundles.append(
                    SkippedBundleRecord(
                        bundle_name=bname,
                        reason_code="not_found",
                        summary="Bundle package could not be resolved in install, workspace, or profile roots.",
                    )
                )
                bundles_out.append(
                    BundleLayerRecord(
                        bundle_name=bname,
                        order_index=order_idx,
                        resolution_origin="missing",
                        resolved_version=None,
                        patch_files=[],
                        status="skipped_missing",
                        inserted_row_ids=[],
                        overridden_row_ids=[],
                    )
                )
                diag = _make_diag(
                    "WARN_BUNDLE_SKIPPED",
                    "warning",
                    "bundles_and_packages",
                    "Selected bundle was not found in any configured root.",
                    logical_target=bname,
                )
                bp_diags.append(diag)
                warnings.append(diag)
                continue

            bp_evidence.append(meta.record.location)
            if not meta.record.manifest.bundle_patches:
                skipped_bundles.append(
                    SkippedBundleRecord(
                        bundle_name=bname,
                        reason_code="missing_bundle_declaration",
                        summary="Package does not declare dsh.bundle.patch.",
                    )
                )
                bundles_out.append(
                    BundleLayerRecord(
                        bundle_name=bname,
                        order_index=order_idx,
                        resolution_origin=meta.record.resolution_origin,
                        resolved_version=meta.record.version,
                        patch_files=[],
                        status="skipped_missing",
                        inserted_row_ids=[],
                        overridden_row_ids=[],
                    )
                )
                diag = _make_diag(
                    "WARN_BUNDLE_SKIPPED",
                    "warning",
                    "bundles_and_packages",
                    "Selected package lacks dsh.bundle.patch declaration.",
                    logical_target=bname,
                )
                bp_diags.append(diag)
                warnings.append(diag)
                continue

            if meta.record.manifest.version_compatibility.status == "incompatible":
                req = meta.record.manifest.engines_dsh or "unknown"
                skipped_bundles.append(
                    SkippedBundleRecord(
                        bundle_name=bname,
                        reason_code="incompatible_version",
                        summary=_safe_summary(
                            f"Requires engines.dsh {req} incompatible with {dsh_version or 'unknown'}.",
                            "Incompatible engines.dsh version requirement.",
                        ),
                    )
                )
                bundles_out.append(
                    BundleLayerRecord(
                        bundle_name=bname,
                        order_index=order_idx,
                        resolution_origin=meta.record.resolution_origin,
                        resolved_version=meta.record.version,
                        patch_files=[],
                        status="skipped_incompatible",
                        inserted_row_ids=[],
                        overridden_row_ids=[],
                    )
                )
                diag = _make_diag(
                    "WARN_BUNDLE_SKIPPED",
                    "warning",
                    "bundles_and_packages",
                    "Skipped due to incompatible engines.dsh version requirement.",
                    logical_target=bname,
                )
                bp_diags.append(diag)
                warnings.append(diag)
                continue

            sup_plats = meta.record.manifest.supported_platforms
            if sup_plats and eff_platform in _VALID_PLATFORMS and eff_platform not in sup_plats:
                skipped_bundles.append(
                    SkippedBundleRecord(
                        bundle_name=bname,
                        reason_code="unsupported_platform",
                        summary=f"Bundle does not support target platform {eff_platform}.",
                    )
                )
                bundles_out.append(
                    BundleLayerRecord(
                        bundle_name=bname,
                        order_index=order_idx,
                        resolution_origin=meta.record.resolution_origin,
                        resolved_version=meta.record.version,
                        patch_files=[],
                        status="skipped_platform",
                        inserted_row_ids=[],
                        overridden_row_ids=[],
                    )
                )
                diag = _make_diag(
                    "WARN_BUNDLE_SKIPPED",
                    "warning",
                    "bundles_and_packages",
                    "Skipped bundle due to unsupported target platform.",
                    logical_target=bname,
                )
                bp_diags.append(diag)
                warnings.append(diag)
                continue

            patch_refs: list[EvidenceRef] = []
            parsed_patches: list[tuple[EvidenceRef, Any]] = []
            parse_failed = False
            for patch_rel in meta.record.manifest.bundle_patches:
                patch_path = meta.root_dir / patch_rel
                full_rel = f"{meta.rel_dir}/{patch_rel}" if meta.rel_dir not in ("", ".") else patch_rel
                pref = _safe_evidence(meta.root_alias, full_rel)
                if pref is None:
                    parse_failed = True
                    break
                try:
                    ptxt = reader.read_text(patch_path, base=meta.root_dir, root_alias=meta.root_alias)
                    pyaml = parse_cordis_yaml(ptxt)
                    patch_refs.append(pref)
                    parsed_patches.append((pref, pyaml))
                except (SecurityViolationError, CordisYamlError, OSError, ValueError):
                    parse_failed = True
                    break

            if parse_failed:
                skipped_bundles.append(
                    SkippedBundleRecord(
                        bundle_name=bname,
                        reason_code="invalid_patch",
                        summary="Bundle patch YAML could not be read or parsed safely.",
                    )
                )
                bundles_out.append(
                    BundleLayerRecord(
                        bundle_name=bname,
                        order_index=order_idx,
                        resolution_origin=meta.record.resolution_origin,
                        resolved_version=meta.record.version,
                        patch_files=patch_refs[:16],
                        status="failed_parse",
                        inserted_row_ids=[],
                        overridden_row_ids=[],
                    )
                )
                err = _make_diag(
                    "ERR_PARSE_STRUCTURED_FILE",
                    "error",
                    "bundles_and_packages",
                    "Bundle patch file failed safe YAML parsing.",
                    logical_target=bname,
                )
                bp_diags.append(err)
                errors.append(err)
                continue

            bundles_out.append(
                BundleLayerRecord(
                    bundle_name=bname,
                    order_index=order_idx,
                    resolution_origin=meta.record.resolution_origin,
                    resolved_version=meta.record.version,
                    patch_files=patch_refs[:16],
                    status="loaded_static",
                    inserted_row_ids=[],
                    overridden_row_ids=[],
                )
            )
            loaded_bundle_metas.append((order_idx, meta, parsed_patches))

        active_profile = ActiveProfileInfo(
            profile_name=config.target.profile_name,
            selected_bundles=selected_bundles[:128],
            skipped_bundles=skipped_bundles[:128],
            root_cordis_yml_state=root_cordis_state,
            has_profile_patch=has_profile_patch,
            plugin_manager_dir=PluginManagerDirInfo(
                present=pm_present,
                logs_policy="hardcoded_blacklisted",
            ),
            observation=ObservationMeta(
                observation_kind="static_declared",
                confidence="high",
                evidence=prof_evidence[:16],
            ),
        )
        prof_has_err = any(d.severity == "error" for d in prof_warnings)
        comp_status["profile_composition"] = _make_component_status(
            "profile_composition",
            "partial" if prof_has_err else "succeeded",
            "present",
            item_count=len(selected_bundles),
            duration_ms=int((time.monotonic() - t0) * 1000),
            evidence=prof_evidence,
            errors=prof_warnings,
        )
        bp_has_err = any(d.severity == "error" for d in bp_diags)
        comp_status["bundles_and_packages"] = _make_component_status(
            "bundles_and_packages",
            "partial" if bp_has_err else "succeeded",
            "present" if all_packages else "empty",
            item_count=len(all_packages),
            duration_ms=int((time.monotonic() - t_bp) * 1000),
            evidence=bp_evidence[:32],
            errors=bp_diags,
        )

        # 4. Loader tree, composition layers, overrides, presets, instances & dependencies
        t_lt = time.monotonic()
        lt_errors: list[SafeDiagnostic] = []
        lt_evidence: list[EvidenceRef] = []
        composition_layers: list[CompositionLayerRecord] = []

        # Mutable row store keyed by canonical_row_path
        rows_state: dict[str, dict[str, Any]] = {}
        raw_id_index: dict[str, list[str]] = {}
        prompt_sections_raw: list[dict[str, Any]] = []
        bundle_row_cap_warned: set[tuple[int, str]] = set()

        def _append_bundle_row_id(bundle_idx: int | None, field_name: str, row_id: str) -> None:
            if bundle_idx is None:
                return
            target_list: list[str] = getattr(bundles_out[bundle_idx], field_name)
            if row_id in target_list:
                return
            if len(target_list) >= 256:
                warn_key = (bundle_idx, field_name)
                if warn_key not in bundle_row_cap_warned:
                    bundle_row_cap_warned.add(warn_key)
                    w = _make_diag(
                        "WARN_RESPONSE_TRUNCATED",
                        "warning",
                        "bundles_and_packages",
                        f"Bundle {field_name} exceeded contract limit of 256; extra entries truncated.",
                        logical_target=bundles_out[bundle_idx].bundle_name,
                    )
                    lt_errors.append(w)
                    warnings.append(w)
                return
            target_list.append(row_id)

        def _remove_descendant_rows(parent_path: str) -> None:
            direct_children = [
                cp for cp, cr in list(rows_state.items()) if cr["parent_row_path"] == parent_path
            ]
            for old_path in direct_children:
                _remove_descendant_rows(old_path)
                removed = rows_state.pop(old_path, None)
                if removed is not None:
                    old_raw_id = removed["raw_row_id"]
                    idx_list = raw_id_index.get(old_raw_id)
                    if idx_list is not None:
                        if old_path in idx_list:
                            idx_list.remove(old_path)
                        if not idx_list:
                            raw_id_index.pop(old_raw_id, None)

        def _register_row(
            entry: Mapping[str, Any],
            *,
            layer_id: str,
            ev: EvidenceRef | None,
            placement: Literal["host_root", "group_child", "preset_scoped"],
            parent_path: str | None,
            preset_id: str | None,
            bundle_idx: int | None,
        ) -> str | None:
            raw_id = _is_valid_loader_row_id(entry.get("id"))
            mod_spec_raw = entry.get("name")
            if not raw_id or not isinstance(mod_spec_raw, str) or not mod_spec_raw.strip():
                return None
            canonical = f"{parent_path}/{raw_id}" if parent_path else raw_id
            canonical = _is_valid_canonical_path(canonical)
            if not canonical:
                return None
            mod_spec = _sanitize_free_string(
                mod_spec_raw,
                max_len=256,
                component="loader_tree_and_presets",
                field_label="module_specifier",
                logical_target=canonical,
                diag_sinks=(warnings, lt_errors),
            )

            raw_cfg = entry.get("config") if isinstance(entry.get("config"), Mapping) else {}
            is_group = mod_spec == "cordis:group"
            pkg_name, subpath = _split_module_specifier(
                mod_spec,
                diag_sinks=(warnings, lt_errors),
            )
            disabled_dir = _normalize_disabled_directive(entry.get("disabled"))
            wiring = _extract_cordis_wiring(entry)

            rows_state[canonical] = {
                "canonical_row_path": canonical,
                "raw_row_id": raw_id,
                "module_specifier": mod_spec,
                "resolved_package_name": pkg_name,
                "subpath_export": subpath,
                "placement": placement,
                "parent_row_path": parent_path,
                "preset_id": preset_id,
                "is_group": is_group,
                "declared_by_layer": layer_id,
                "overridden_by_layers": [],
                "winning_config_layer": layer_id,
                "disabled_directive": disabled_dir,
                "cordis_wiring": wiring,
                "raw_config": dict(raw_cfg),
                "has_explicit_config": isinstance(entry.get("config"), Mapping),
                "whole_config_overridden": False,
                "evidence": [ev] if ev else [],
            }
            raw_id_index.setdefault(raw_id, [])
            if canonical not in raw_id_index[raw_id]:
                raw_id_index[raw_id].append(canonical)
            _append_bundle_row_id(bundle_idx, "inserted_row_ids", raw_id)

            # Capture static prompt section declarations if present inside patch config metadata.
            for sec_key in ("promptSections", "sections"):
                raw_secs = raw_cfg.get(sec_key)
                if isinstance(raw_secs, list):
                    for s_item in raw_secs:
                        if isinstance(s_item, Mapping):
                            sdict = dict(s_item)
                            sdict["_owner_row_path"] = canonical
                            sdict["_preset_id"] = preset_id
                            sdict["_ev"] = ev
                            prompt_sections_raw.append(sdict)

            # Expand nested group or preset children
            if mod_spec == "@deepseek-ai/dsh-agent-preset":
                child_preset_id = _is_valid_preset_id(raw_cfg.get("id"))
                if child_preset_id is None and raw_id.startswith("preset-"):
                    child_preset_id = _is_valid_preset_id(raw_id[len("preset-") :])
                children = raw_cfg.get("plugins")
                if isinstance(children, list):
                    for child in children:
                        if isinstance(child, Mapping):
                            _register_row(
                                child,
                                layer_id=layer_id,
                                ev=ev,
                                placement="preset_scoped",
                                parent_path=canonical,
                                preset_id=child_preset_id,
                                bundle_idx=bundle_idx,
                            )
            elif is_group:
                for list_key in ("plugins", "entries", "children"):
                    children = raw_cfg.get(list_key)
                    if isinstance(children, list):
                        for child in children:
                            if isinstance(child, Mapping):
                                _register_row(
                                    child,
                                    layer_id=layer_id,
                                    ev=ev,
                                    placement="preset_scoped" if preset_id else "group_child",
                                    parent_path=canonical,
                                    preset_id=preset_id,
                                    bundle_idx=bundle_idx,
                                )
            return mod_spec

        def _apply_layer(
            *,
            layer_id: str,
            layer_order: int,
            layer_kind: LayerKind,
            source_ref: EvidenceRef | None,
            parsed_doc: Any,
            bundle_idx: int | None,
        ) -> None:
            if source_ref:
                lt_evidence.append(source_ref)
            inserts, ops = _extract_patch_items(parsed_doc)
            patch_ops: list[PatchOperationRecord] = []
            op_idx = 0

            for ins in inserts:
                group_target = ins.pop("_group_target", None)
                parent_path = _is_valid_canonical_path(group_target) if isinstance(group_target, str) else None
                raw_id = _is_valid_loader_row_id(ins.get("id"))
                mod_spec_raw = ins.get("name") if isinstance(ins.get("name"), str) else None
                target_path = f"{parent_path}/{raw_id}" if (parent_path and raw_id) else raw_id
                if raw_id and mod_spec_raw and target_path and _is_valid_canonical_path(target_path):
                    preset_id_ctx = None
                    if parent_path and parent_path in rows_state:
                        preset_id_ctx = rows_state[parent_path]["preset_id"]
                    safe_mod_spec = _register_row(
                        ins,
                        layer_id=layer_id,
                        ev=source_ref,
                        placement="preset_scoped" if preset_id_ctx else ("group_child" if parent_path else "host_root"),
                        parent_path=parent_path,
                        preset_id=preset_id_ctx,
                        bundle_idx=bundle_idx,
                    )
                    if safe_mod_spec is not None:
                        patch_ops.append(
                            PatchOperationRecord(
                                op_index=op_idx,
                                op_kind="insert_into_group" if parent_path else "insert",
                                target_row_path=target_path,
                                asserted_module=safe_mod_spec,
                                replaces_whole_config=False,
                                supplied_fields=_normalize_supplied_fields(ins),  # type: ignore[arg-type]
                                unmatched_target=False,
                            )
                        )
                        op_idx += 1

            for op_entry in ops:
                raw_target = op_entry.get("id")
                if not isinstance(raw_target, str) or not raw_target.strip():
                    continue
                target_str = raw_target.strip()
                resolved_target: str | None = None
                if target_str in rows_state:
                    resolved_target = target_str
                elif target_str in raw_id_index and len(raw_id_index[target_str]) == 1:
                    cand_target = raw_id_index[target_str][0]
                    if cand_target in rows_state:
                        resolved_target = cand_target

                supplied = _normalize_supplied_fields(op_entry)
                has_cfg = "config" in op_entry and isinstance(op_entry.get("config"), Mapping)
                has_disabled = "disabled" in op_entry
                op_kind: Literal["insert", "insert_into_group", "override", "disable_toggle"] = (
                    "disable_toggle" if (has_disabled and not has_cfg and "name" not in op_entry) else "override"
                )
                asserted_mod: str | None = None
                if isinstance(op_entry.get("name"), str):
                    asserted_mod = _sanitize_free_string(
                        op_entry["name"],
                        max_len=256,
                        component="loader_tree_and_presets",
                        field_label="asserted_module",
                        logical_target=resolved_target or _is_valid_canonical_path(target_str),
                        diag_sinks=(warnings, lt_errors),
                    )

                if resolved_target is None:
                    safe_target_path = _is_valid_canonical_path(target_str) or "unmatched-target"
                    patch_ops.append(
                        PatchOperationRecord(
                            op_index=op_idx,
                            op_kind=op_kind,
                            target_row_path=safe_target_path,
                            asserted_module=asserted_mod,
                            replaces_whole_config=False,
                            supplied_fields=supplied,  # type: ignore[arg-type]
                            unmatched_target=True,
                        )
                    )
                    op_idx += 1
                    w = _make_diag(
                        "WARN_UNMATCHED_PATCH_TARGET",
                        "warning",
                        "loader_tree_and_presets",
                        "Patch operation target row does not exist in composed layers.",
                        logical_target=safe_target_path,
                    )
                    lt_errors.append(w)
                    warnings.append(w)
                    continue

                row = rows_state[resolved_target]
                if layer_id not in row["overridden_by_layers"]:
                    row["overridden_by_layers"].append(layer_id)
                _append_bundle_row_id(bundle_idx, "overridden_row_ids", row["raw_row_id"])
                if source_ref and source_ref not in row["evidence"] and len(row["evidence"]) < 16:
                    row["evidence"].append(source_ref)

                replaces_whole = False
                dropped_safe_keys: list[str] = []
                any_dropped = False

                if has_cfg:
                    prev_cfg = row["raw_config"] if isinstance(row["raw_config"], Mapping) else {}
                    new_cfg = dict(op_entry["config"])
                    replaces_whole = bool(prev_cfg)
                    dropped_raw = [k for k in prev_cfg.keys() if k not in new_cfg]
                    if dropped_raw:
                        any_dropped = True
                        # Filter strictly through SafeConfigKey so sensitive dropped names never leak.
                        dropped_safe_keys = sorted(
                            k for k in dropped_raw if is_safe_config_key(k)
                        )[:64]
                    # Cordis override semantics: whole-config replacement, NEVER deep merge.
                    row["raw_config"] = new_cfg
                    row["has_explicit_config"] = True
                    row["winning_config_layer"] = layer_id
                    if replaces_whole:
                        row["whole_config_overridden"] = True
                    if any_dropped:
                        if dropped_safe_keys:
                            preview = ", ".join(dropped_safe_keys[:4])
                            msg = f"Override replaces whole config and dropped previously declared field(s): {preview}."
                        else:
                            msg = "Override replaces whole config and dropped previously declared field(s) (names withheld)."
                        w = _make_diag(
                            "WARN_WHOLE_CONFIG_OVERRIDE_DROPPED_KEYS",
                            "warning",
                            "loader_tree_and_presets",
                            msg,
                            logical_target=resolved_target,
                        )
                        lt_errors.append(w)
                        warnings.append(w)

                    # Re-index preset scoped plugins if a preset row's whole config was replaced.
                    if row["module_specifier"] == "@deepseek-ai/dsh-agent-preset":
                        preset_id_ctx = _is_valid_preset_id(new_cfg.get("id")) or row["preset_id"]
                        if preset_id_ctx is None and row["raw_row_id"].startswith("preset-"):
                            preset_id_ctx = _is_valid_preset_id(row["raw_row_id"][len("preset-") :])
                        new_children = new_cfg.get("plugins")
                        if isinstance(new_children, list):
                            _remove_descendant_rows(resolved_target)
                            for child in new_children:
                                if isinstance(child, Mapping):
                                    _register_row(
                                        child,
                                        layer_id=layer_id,
                                        ev=source_ref,
                                        placement="preset_scoped",
                                        parent_path=resolved_target,
                                        preset_id=preset_id_ctx,
                                        bundle_idx=bundle_idx,
                                    )

                if has_disabled:
                    row["disabled_directive"] = _normalize_disabled_directive(op_entry.get("disabled"))
                    if not has_cfg:
                        row["winning_config_layer"] = layer_id

                op_kwargs: dict[str, Any] = {
                    "op_index": op_idx,
                    "op_kind": op_kind,
                    "target_row_path": resolved_target,
                    "asserted_module": asserted_mod,
                    "replaces_whole_config": replaces_whole,
                    "supplied_fields": supplied,
                    "unmatched_target": False,
                }
                if dropped_safe_keys:
                    op_kwargs["dropped_config_keys_hint"] = dropped_safe_keys
                patch_ops.append(PatchOperationRecord.model_validate(op_kwargs))
                op_idx += 1

            composition_layers.append(
                CompositionLayerRecord(
                    layer_id=layer_id,
                    layer_order=layer_order,
                    layer_kind=layer_kind,
                    availability="present" if patch_ops else "empty",
                    source_ref=source_ref,
                    operations=patch_ops[:512],
                )
            )

        layer_order = 0
        if root_cordis_state == "non_empty_writeback" and root_cordis_parsed is not None:
            try:
                _apply_layer(
                    layer_id=f"profile:{config.target.profile_name}:cordis.yml",
                    layer_order=layer_order,
                    layer_kind="root_cordis_yml",
                    source_ref=_safe_evidence("$DSH_PROFILE", "cordis.yml"),
                    parsed_doc=root_cordis_parsed,
                    bundle_idx=None,
                )
                layer_order += 1
            except (ValidationError, KeyError, TypeError, ValueError):
                err = _make_diag(
                    "ERR_COMPONENT_COLLECTION_FAILED",
                    "error",
                    "loader_tree_and_presets",
                    "Failed to compose root cordis.yml layer.",
                    logical_target="$DSH_PROFILE/cordis.yml",
                )
                lt_errors.append(err)
                errors.append(err)

        for bundle_idx, meta, parsed_patches in loaded_bundle_metas:
            for pref, pyaml in parsed_patches:
                lid = _is_valid_safe_id(f"bundle:{meta.record.package_name}") or f"bundle:{bundle_idx}"
                try:
                    _apply_layer(
                        layer_id=lid,
                        layer_order=layer_order,
                        layer_kind="bundle_patch",
                        source_ref=pref,
                        parsed_doc=pyaml,
                        bundle_idx=bundle_idx,
                    )
                    layer_order += 1
                except (ValidationError, KeyError, TypeError, ValueError):
                    err = _make_diag(
                        "ERR_COMPONENT_COLLECTION_FAILED",
                        "error",
                        "loader_tree_and_presets",
                        "Failed to compose bundle patch layer.",
                        logical_target=meta.record.package_name,
                    )
                    lt_errors.append(err)
                    errors.append(err)

        if has_profile_patch:
            pp_parsed: Any = None
            pp_read_ok = False
            try:
                pp_text = reader.read_text(
                    profile_patch_path,
                    base=profile_dir_path,
                    root_alias="$DSH_PROFILE",
                )
                pp_parsed = parse_cordis_yaml(pp_text)
                pp_read_ok = True
            except (SecurityViolationError, CordisYamlError, OSError, ValueError):
                err = _make_diag(
                    "ERR_PARSE_STRUCTURED_FILE",
                    "error",
                    "loader_tree_and_presets",
                    "Profile cordis.patch.yml failed safe YAML parsing.",
                    logical_target="$DSH_PROFILE/cordis.patch.yml",
                )
                lt_errors.append(err)
                errors.append(err)

            if pp_read_ok:
                lid = _is_valid_safe_id(f"profile:{config.target.profile_name}:cordis.patch.yml") or "profile:cordis.patch.yml"
                try:
                    _apply_layer(
                        layer_id=lid,
                        layer_order=layer_order,
                        layer_kind="profile_patch",
                        source_ref=_safe_evidence("$DSH_PROFILE", "cordis.patch.yml"),
                        parsed_doc=pp_parsed,
                        bundle_idx=None,
                    )
                except (ValidationError, KeyError, TypeError, ValueError):
                    err = _make_diag(
                        "ERR_COMPONENT_COLLECTION_FAILED",
                        "error",
                        "loader_tree_and_presets",
                        "Failed to compose profile cordis.patch.yml layer.",
                        logical_target="$DSH_PROFILE/cordis.patch.yml",
                    )
                    lt_errors.append(err)
                    errors.append(err)

        # Build LoaderRowRecord, PluginInstanceStateRecord, PresetRecord, and CordisServiceEdge.
        loader_rows_out: list[LoaderRowRecord] = []
        plugin_instances_out: list[PluginInstanceStateRecord] = []
        cordis_edges_out: list[CordisServiceEdge] = []
        seen_cordis_edges: set[tuple[str, str, str, str]] = set()
        presets_out: list[PresetRecord] = []

        def _add_cordis_edge(
            row_path: str,
            service_name: str,
            plane: Literal["host", "client"],
            direction: Literal["inject_required", "inject_optional", "provides", "isolates"],
            source: Literal[
                "patch_inject",
                "static_export_inject",
                "manifest_client_inject",
                "isolate_declaration",
                "runtime_inspect",
            ],
            ev_list: Sequence[EvidenceRef],
        ) -> None:
            key = (row_path, service_name, plane, direction)
            if key in seen_cordis_edges or len(cordis_edges_out) >= 2000:
                return
            seen_cordis_edges.add(key)
            cordis_edges_out.append(
                CordisServiceEdge(
                    row_path=row_path,
                    service_name=service_name,
                    plane=plane,
                    direction=direction,
                    source=source,
                    observation=ObservationMeta(
                        observation_kind="static_declared",
                        confidence="high",
                        evidence=list(ev_list)[:16],
                    ),
                )
            )

        for canonical in sorted(rows_state.keys()):
            row = rows_state[canonical]
            pkg_name = row["resolved_package_name"]
            pkg_meta = resolved_by_name.get(pkg_name) if pkg_name else None
            pkg_version = pkg_meta.record.version if pkg_meta else None
            wb = project_whitelisted_config(
                row["raw_config"],
                raw_row_id=row["raw_row_id"],
                module_specifier=row["module_specifier"],
                resolved_package_name=pkg_name,
                resolved_version=pkg_version,
                allowlists=config.config_allowlists,
            )
            if wb.policy_mode == "default_deny_unknown_plugin" and not row["is_group"]:
                w = _make_diag(
                    "WARN_UNKNOWN_PLUGIN_DEFAULT_DENY",
                    "warning",
                    "bundles_and_packages",
                    "No dedicated adapter registered; config fields withheld under default-deny policy.",
                    logical_target=pkg_name or canonical,
                )
                warnings.append(w)

            disabled_dir = row["disabled_directive"]
            obs_kind: Literal["static_composed", "static_conditional_js"] = (
                "static_conditional_js" if is_js_expression_ref(disabled_dir) else "static_composed"
            )
            obs_conf: Literal["high", "medium"] = "medium" if obs_kind == "static_conditional_js" else "high"
            ev_list = row["evidence"][:16]

            loader_rows_out.append(
                LoaderRowRecord(
                    canonical_row_path=canonical,
                    raw_row_id=row["raw_row_id"],
                    module_specifier=row["module_specifier"],
                    resolved_package_name=pkg_name,
                    subpath_export=row["subpath_export"],
                    placement=row["placement"],
                    parent_row_path=row["parent_row_path"],
                    preset_id=row["preset_id"],
                    is_group=row["is_group"],
                    declared_by_layer=row["declared_by_layer"],
                    overridden_by_layers=row["overridden_by_layers"][:32],
                    winning_config_layer=row["winning_config_layer"],
                    disabled_directive=disabled_dir,
                    cordis_wiring=row["cordis_wiring"],
                    whitelisted_config=wb,
                    observation=ObservationMeta(
                        observation_kind=obs_kind,
                        confidence=obs_conf,
                        evidence=ev_list,
                    ),
                )
            )

            # Host/client Cordis service edges
            for svc in row["cordis_wiring"].inject_declared:
                _add_cordis_edge(canonical, svc, "host", "inject_required", "patch_inject", ev_list)
            for svc in row["cordis_wiring"].isolate_services.keys():
                _add_cordis_edge(canonical, svc, "host", "isolates", "isolate_declaration", ev_list)
            if pkg_meta is not None:
                for svc in pkg_meta.inject_exports:
                    _add_cordis_edge(canonical, svc, "host", "inject_required", "static_export_inject", [pkg_meta.record.location])
                client_ext = pkg_meta.record.manifest.client_extension
                if client_ext is not None:
                    pkg_json_rel = f"{pkg_meta.rel_dir}/package.json" if pkg_meta.rel_dir not in ("", ".") else "package.json"
                    cref = _safe_evidence(pkg_meta.root_alias, pkg_json_rel, "/dsh/client/inject")
                    c_ev = [cref] if cref else [pkg_meta.record.location]
                    for svc in client_ext.inject:
                        _add_cordis_edge(canonical, svc, "client", "inject_required", "manifest_client_inject", c_ev)

            if not row["is_group"]:
                enabled_state = _disabled_to_enabled_state(disabled_dir)
                installed_state: Literal["true", "false", "unknown"] = (
                    "true" if pkg_meta is not None else ("unknown" if pkg_name is None else "false")
                )
                if enabled_state == "false":
                    eff_stage: EffectiveStage = "disabled"
                elif enabled_state == "true" and installed_state == "true":
                    eff_stage = "enabled"
                else:
                    eff_stage = "configured"
                plugin_instances_out.append(
                    PluginInstanceStateRecord(
                        static_instance_key=f"inst:{canonical}",
                        runtime_entry_id=None,
                        canonical_row_path=canonical,
                        package_name=pkg_name,
                        subpath_export=row["subpath_export"],
                        preset_id=row["preset_id"],
                        runtime_evidence_present=False,
                        lifecycle=PluginLifecycleState(
                            installed=installed_state,
                            configured="true",
                            enabled=enabled_state,
                            runtime_verified="unknown",
                        ),
                        effective_stage=eff_stage,
                        runtime_application_state="unknown",
                        observation=ObservationMeta(
                            observation_kind=obs_kind,
                            confidence=obs_conf,
                            evidence=ev_list,
                        ),
                    )
                )

            if row["module_specifier"] == "@deepseek-ai/dsh-agent-preset":
                rcfg = row["raw_config"]
                preset_id = _is_valid_preset_id(rcfg.get("id"))
                if preset_id is None and row["raw_row_id"].startswith("preset-"):
                    preset_id = _is_valid_preset_id(row["raw_row_id"][len("preset-") :])
                if preset_id is not None:
                    scoped_refs: list[PresetScopedPluginRef] = []
                    mounted_tools: list[MountedToolRow] = []
                    for cp in sorted(rows_state.keys()):
                        cr = rows_state[cp]
                        if cr["parent_row_path"] != canonical:
                            continue
                        en = _disabled_to_enabled_state(cr["disabled_directive"])
                        scoped_refs.append(
                            PresetScopedPluginRef(
                                canonical_row_path=cp,
                                raw_row_id=cr["raw_row_id"],
                                module_specifier=cr["module_specifier"],
                                enabled_state=en,
                            )
                        )
                        inject_decl = cr["cordis_wiring"].inject_declared
                        mod_low = cr["module_specifier"].lower()
                        id_low = cr["raw_row_id"].lower()
                        is_tool_row = (
                            "tools" in inject_decl
                            or "dsh-tool-" in mod_low
                            or mod_low.endswith("/tools")
                            or "-tools" in mod_low
                            or mod_low.endswith("-tool")
                            or id_low.startswith("tool-")
                            or id_low.endswith("-tools")
                        )
                        if is_tool_row:
                            mounted_tools.append(
                                MountedToolRow(
                                    canonical_row_path=cp,
                                    module_specifier=cr["module_specifier"],
                                    enabled_state=en,
                                    disabled_subcapabilities=[],
                                )
                            )
                    denied_tools = [
                        tp
                        for item in (rcfg.get("denyGlobalTools") if isinstance(rcfg.get("denyGlobalTools"), list) else ())
                        if (tp := _is_valid_tool_pattern(item)) is not None
                    ][:128]
                    allowed_tools = [
                        tp
                        for item in (rcfg.get("allowGlobalTools") if isinstance(rcfg.get("allowGlobalTools"), list) else ())
                        if (tp := _is_valid_tool_pattern(item)) is not None
                    ][:128]
                    tool_order = [
                        _sanitize_free_string(
                            t,
                            max_len=128,
                            component="loader_tree_and_presets",
                            field_label="tool_order",
                            logical_target=preset_id,
                            diag_sinks=(warnings, lt_errors),
                        )
                        for t in (rcfg.get("toolOrder") if isinstance(rcfg.get("toolOrder"), list) else ())
                        if isinstance(t, str) and t.strip()
                    ][:128]
                    has_restrict = bool(denied_tools or allowed_tools)
                    shadowed: list[ShadowedToolRecord] = []
                    if isinstance(rcfg.get("shadowedTools"), list):
                        for st_item in rcfg["shadowedTools"][:64]:
                            if not isinstance(st_item, Mapping):
                                continue
                            tname = _is_valid_safe_id(st_item.get("tool_name") or st_item.get("toolName"))
                            spath = _is_valid_canonical_path(st_item.get("shadowing_row_path") or canonical)
                            if tname and spath:
                                shadowed.append(
                                    ShadowedToolRecord(
                                        tool_name=tname,
                                        shadowing_row_path=spath,
                                        evidence_source="preset_config",
                                        override_summary=None,
                                    )
                                )
                    raw_name = rcfg.get("name")
                    raw_desc = rcfg.get("description")
                    raw_order = _finite_number(rcfg.get("order"))
                    presets_out.append(
                        PresetRecord(
                            preset_id=preset_id,
                            loader_row_id=row["raw_row_id"],
                            name=raw_name.strip()[:120] if isinstance(raw_name, str) and not audit_payload_safety({"n": raw_name}) else None,
                            description=raw_desc.strip()[:240] if isinstance(raw_desc, str) and not audit_payload_safety({"d": raw_desc}) else None,
                            order=raw_order,
                            declared_by_layer=row["declared_by_layer"],
                            overridden_by_layers=row["overridden_by_layers"][:32],
                            whole_config_overridden=row["whole_config_overridden"],
                            enabled_state=_disabled_to_enabled_state(disabled_dir),
                            scoped_plugins=scoped_refs[:128],
                            tool_policy=PresetToolPolicy(
                                availability="present",
                                mounted_tool_rows=mounted_tools[:128],
                                denied_global_tools=denied_tools,
                                allowed_global_tools=allowed_tools,
                                evidence_source="preset_config" if has_restrict else "none",
                                restriction_enforcement="runtime_only" if has_restrict else "static_mount_only",
                                shadowed_tools=shadowed,
                                include_sources=[],
                                tool_order=tool_order,
                            ),
                            observation=ObservationMeta(
                                observation_kind="static_composed",
                                confidence="high",
                                evidence=ev_list,
                            ),
                        )
                    )

        # Build npm_package_edges
        npm_edges_out: list[NpmPackageEdge] = []
        seen_npm_edges: set[tuple[str, str, str, str]] = set()
        for pkg in all_packages:
            deps = pkg.manifest.npm_dependencies
            for edge_kind, dep_map in (
                ("dependency", deps.dependencies),
                ("peer_dependency", deps.peer_dependencies),
                ("optional_dependency", deps.optional_dependencies),
            ):
                for to_pkg, vrange in sorted(dep_map.items()):
                    key = (pkg.package_name, to_pkg, edge_kind, vrange)
                    if key not in seen_npm_edges and len(npm_edges_out) < 2000:
                        seen_npm_edges.add(key)
                        npm_edges_out.append(
                            NpmPackageEdge(
                                from_package=pkg.package_name,
                                to_package=to_pkg,
                                kind=edge_kind,  # type: ignore[arg-type]
                                version_range=vrange,
                            )
                        )

        lt_has_err = any(d.severity == "error" for d in lt_errors)
        comp_status["loader_tree_and_presets"] = _make_component_status(
            "loader_tree_and_presets",
            "partial" if lt_has_err else "succeeded",
            "present" if loader_rows_out else "empty",
            item_count=len(loader_rows_out),
            duration_ms=int((time.monotonic() - t_lt) * 1000),
            evidence=lt_evidence[:32],
            errors=lt_errors,
        )

        # 5. Prompt pipeline (deferred_v0_3 for JS AST; enforces $DSH_HOME privacy null invariants)
        t_pp = time.monotonic()
        pp_diags: list[SafeDiagnostic] = []
        sp_cfg = SystemPromptServiceConfig(
            include_harness_identity=None,
            include_runtime_context=None,
            has_persona_prefix=None,
            has_persona_suffix=None,
            tool_order=[],
        )
        sp_ev: list[EvidenceRef] = []
        sp_row = next(
            (
                r
                for _, r in sorted(rows_state.items())
                if r["module_specifier"] == "@deepseek-ai/dsh-system-prompt"
            ),
            None,
        ) or rows_state.get("system-prompt")
        if sp_row is not None:
            raw_sp = sp_row["raw_config"]
            sp_cfg = SystemPromptServiceConfig(
                include_harness_identity=raw_sp.get("includeHarnessIdentity")
                if isinstance(raw_sp.get("includeHarnessIdentity"), bool)
                else None,
                include_runtime_context=raw_sp.get("includeRuntimeContext")
                if isinstance(raw_sp.get("includeRuntimeContext"), bool)
                else None,
                has_persona_prefix=("personaPrefix" in raw_sp) if isinstance(raw_sp, Mapping) else None,
                has_persona_suffix=("personaSuffix" in raw_sp) if isinstance(raw_sp, Mapping) else None,
                tool_order=[
                    _sanitize_free_string(
                        t,
                        max_len=128,
                        component="prompt_pipeline",
                        field_label="tool_order",
                        logical_target=sp_row["canonical_row_path"],
                        diag_sinks=(warnings, pp_diags),
                    )
                    for t in (raw_sp.get("toolOrder") if isinstance(raw_sp.get("toolOrder"), list) else ())
                    if isinstance(t, str) and t.strip()
                ][:128],
            )
            sp_ev = sp_row["evidence"][:8]

        prompt_sections: list[PromptSectionRecord] = []
        for sdict in prompt_sections_raw[:256]:
            sname = _is_valid_safe_id(sdict.get("name") or sdict.get("section_name"))
            if not sname:
                continue
            owner = sdict["_owner_row_path"]
            preset_ctx = sdict["_preset_id"]
            scope_level: Literal["global", "preset"] = "preset" if preset_ctx else "global"
            is_private = _is_dsh_home_private_prompt_ref(sdict)
            if is_private:
                data_origin: Literal[
                    "builtin_constant",
                    "inline_patch_config",
                    "bundle_static_code",
                    "dsh_home_private_unreadable",
                    "dynamic_runtime",
                ] = "dsh_home_private_unreadable"
                char_est = None
                tok_est = None
                summary_ex = None
            else:
                data_origin = "inline_patch_config"
                char_est = None
                tok_est = None
                summary_ex = None
            ev_list_s = [sdict["_ev"]] if sdict.get("_ev") else []
            prompt_sections.append(
                PromptSectionRecord(
                    section_name=sname,
                    owner_row_path=owner,
                    scope_level=scope_level,
                    preset_id=preset_ctx if scope_level == "preset" else None,
                    data_origin=data_origin,
                    declared_order=_finite_number(sdict.get("order")),
                    is_complete_override=sdict.get("isCompleteOverride")
                    if isinstance(sdict.get("isCompleteOverride"), bool)
                    else None,
                    is_dynamic_provider=True if is_private else None,
                    stripped_by=[],
                    shadowed_by=[],
                    char_count_estimate=char_est,
                    token_estimate=tok_est,
                    summary_excerpt=summary_ex,
                    observation=ObservationMeta(
                        observation_kind="static_inferred",
                        confidence="low",
                        evidence=ev_list_s,
                    ),
                )
            )

        prompt_pipeline = PromptPipelineSection(
            availability="uncollected",
            prompt_mode_effective=(
                "summary_opt_in" if config.diagnostics_policy.allow_prompt_summaries else "metadata"
            ),
            assembly_confidence="unavailable",
            system_prompt_service_config=sp_cfg,
            sections=prompt_sections,
            contexts=[],
            variables=[],
        )
        comp_status["prompt_pipeline"] = _make_component_status(
            "prompt_pipeline",
            "uncollected",
            "uncollected",
            uncollected_reason="deferred_v0_3",
            item_count=len(prompt_sections),
            duration_ms=int((time.monotonic() - t_pp) * 1000),
            evidence=sp_ev,
            errors=pp_diags,
        )

        # 6. Runtime health (trusted process IDs only; schedules deferred_v0_3; logs default off)
        t_rh = time.monotonic()
        processes_info, proc_evidence, proc_diags = probe_trusted_processes(
            config,
            reader,
            platform_name=eff_platform,
            command_runner=process_runner,
        )
        schedules_info = SchedulesHealthInfo(
            availability="uncollected",
            uncollected_reason="deferred_v0_3",
            scheduler_config_summary=None,
            items=[],
        )
        log_digest_info = _collect_log_digest_if_enabled(config, reader)
        rh_avail = processes_info.availability if config.collection_policy.enable_process_probe else (
            log_digest_info.availability
        )
        runtime_health = RuntimeHealthSection(
            availability=rh_avail,
            processes=processes_info,
            schedules_and_heartbeats=schedules_info,
            log_digest=log_digest_info,
        )
        comp_status["runtime_health"] = _make_component_status(
            "runtime_health",
            "succeeded" if config.collection_policy.enable_process_probe else "uncollected",
            processes_info.availability if config.collection_policy.enable_process_probe else "uncollected",
            uncollected_reason=(
                None if config.collection_policy.enable_process_probe else "disabled_in_profile"
            ),
            item_count=len(processes_info.items) + len(log_digest_info.error_groups),
            duration_ms=int((time.monotonic() - t_rh) * 1000),
            evidence=proc_evidence,
            errors=proc_diags,
        )
        ordered_components = [comp_status[cid] for cid in _COMPONENT_ORDER]
        completeness: Literal["full", "partial"] = (
            "partial"
            if any(c.status in ("failed", "partial") for c in ordered_components)
            else "full"
        )

        roots_configured: list[RootAlias] = []
        if install_path is not None:
            roots_configured.append("$DSH_INSTALL")
        roots_configured.append("$DSH_HOME")
        roots_configured.append("$DSH_PROFILE")
        if available_ws_entries:
            roots_configured.append("$DSH_WORKSPACE")
        if config.collection_policy.enable_process_probe:
            roots_configured.append("$OS_PROC")

        environment = EnvironmentSection(
            installation=installation_info,
            active_profile=active_profile,
            workspaces=workspaces_out[:16],
        )
        dependencies = DependenciesSection(
            npm_package_edges=npm_edges_out,
            cordis_service_edges=cordis_edges_out,
            runtime_service_graph_availability="uncollected",
        )

        partial_dict = {
            "environment": environment.model_dump(by_alias=True),
            "packages": [p.model_dump(by_alias=True) for p in all_packages],
            "bundles": [b.model_dump(by_alias=True) for b in bundles_out],
            "composition_layers": [c.model_dump(by_alias=True) for c in composition_layers],
            "loader_rows": [r.model_dump(by_alias=True) for r in loader_rows_out],
            "plugin_instances": [i.model_dump(by_alias=True) for i in plugin_instances_out],
            "presets": [p.model_dump(by_alias=True) for p in presets_out],
            "dependencies": dependencies.model_dump(by_alias=True),
        }
        fingerprint = _compute_target_fingerprint(partial_dict)
        total_ms = max(0, min(int((time.monotonic() - started) * 1000), 3_600_000))

        header = SnapshotHeader(
            snapshot_id=_make_snapshot_id(collected_dt),
            parent_snapshot_id=parent_snapshot_id,
            collected_at=_format_utc(collected_dt),
            ttl_seconds=config.snapshot_store.ttl_seconds,
            target_fingerprint=fingerprint,
            producer=SnapshotProducer(
                tool="dsh-inspector-collector",
                collector_version=COLLECTOR_VERSION,
                collection_mode=(
                    "static_plus_proc"
                    if config.collection_policy.enable_process_probe
                    else "static_only"
                ),
                trigger=trigger,
                duration_ms=total_ms,
            ),
            target_scope=SnapshotTargetScope(
                profile_name=config.target.profile_name,
                layout_kind=config.target.layout_kind,
                platform=eff_platform,
                roots_configured=roots_configured,
            ),
        )

        snapshot = ArchitectureSnapshot(
            schema_version="0.2.0",
            snapshot_format="dsh-architecture-snapshot",
            header=header,
            completeness=completeness,
            components_status=ordered_components,
            environment=environment,
            packages=all_packages,
            bundles=bundles_out[:256],
            composition_layers=composition_layers[:256],
            loader_rows=loader_rows_out[:2000],
            plugin_instances=plugin_instances_out[:2000],
            presets=presets_out[:128],
            dependencies=dependencies,
            prompt_pipeline=prompt_pipeline,
            runtime_health=runtime_health,
        )
        return SnapshotCollectionResult(snapshot=snapshot, errors=errors, warnings=warnings)
    except ScanQuotaExceededError:
        err = _make_diag(
            "ERR_COMPONENT_COLLECTION_FAILED",
            "error",
            "bundles_and_packages",
            "Collection aborted because a configured SafeReader scan quota was exceeded.",
        )
        return SnapshotCollectionResult(snapshot=None, errors=[err], warnings=warnings)
    except Exception:
        err = _make_diag(
            "ERR_COMPONENT_COLLECTION_FAILED",
            "error",
            "profile_composition",
            "Snapshot collection failed due to an unexpected internal error.",
        )
        return SnapshotCollectionResult(snapshot=None, errors=[err], warnings=warnings)


__all__ = [
    "COLLECTOR_VERSION",
    "SnapshotCollectionResult",
    "collect_architecture_snapshot",
]
