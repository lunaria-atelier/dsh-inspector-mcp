"""SemVer compatibility evaluation and default-deny field-level config projection."""

from __future__ import annotations

import math
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from pydantic import TypeAdapter, ValidationError

from dsh_inspector.cordis_yaml import is_js_expression_ref
from dsh_inspector.contracts.common import (
    JsExpressionRef,
    RedactedPlaceholder,
    SafeConfigKey,
    WhitelistedConfigBlock,
)
from dsh_inspector.contracts.config_models import (
    AdapterRegistryEntry,
    ConfigAllowlistsConfig,
    CorePathAllowlistEntry,
)
from dsh_inspector.contracts.snapshot import VersionCompatibilityInfo
from dsh_inspector.output_guard import audit_payload_safety
from dsh_inspector.sanitizer import SENSITIVE_KEY_SUBSTRINGS, _inspect_and_mask_url

_SAFE_CONFIG_KEY_ADAPTER = TypeAdapter(SafeConfigKey)

_SEMVER_RE = re.compile(
    r"^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z.-]+)?$"
)
_COMPARATOR_RE = re.compile(r"^(>=|<=|>|<|=|\^|~)?v?(\d+|x|X|\*)(?:\.(\d+|x|X|\*)(?:\.(\d+|x|X|\*))?)?(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z.-]+)?$")

_URL_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://")
_MAX_VALUE_DEPTH = 12
_MAX_COLLECTION_ITEMS = 64

FieldSpec = tuple[str, tuple[Any, ...] | None]

BUILTIN_CORE_SPECS: dict[str, tuple[str | None, dict[str, FieldSpec]]] = {
    "@deepseek-ai/dsh-system-prompt": (
        "core.system_prompt.v1",
        {
            "includeHarnessIdentity": ("boolean", None),
            "includeRuntimeContext": ("boolean", None),
            "toolOrder": ("array", None),
        },
    ),
    "@deepseek-ai/dsh-agent-preset": (
        "core.agent_preset.v1",
        {
            "id": ("string", None),
            "order": ("number", None),
            "denyGlobalTools": ("array", None),
            "allowGlobalTools": ("array", None),
            "toolOrder": ("array", None),
        },
    ),
    "cordis:group": (None, {}),
}

BUILTIN_ADAPTER_SPECS: dict[str, dict[str, FieldSpec]] = {
    "dsh.tool_subagent.v1": {
        "provider": ("string", None),
        "toolName": ("string", None),
        "modelSelection": ("boolean", None),
    },
    "fictional.diagram_helper.v1": {
        "max_tokens": ("number", None),
        "format": ("enum", ("mermaid", "plantuml", "graphviz", "svg")),
    },
}


@dataclass(frozen=True)
class ParsedSemVer:
    major: int
    minor: int
    patch: int
    prerelease: tuple[str, ...] = ()

    @property
    def core_tuple(self) -> tuple[int, int, int]:
        return (self.major, self.minor, self.patch)


def parse_semver(version: str) -> ParsedSemVer | None:
    """Parse a strict SemVer string (ignoring optional leading 'v' and build metadata)."""
    if not isinstance(version, str):
        return None
    match = _SEMVER_RE.fullmatch(version.strip())
    if match is None:
        return None
    major, minor, patch = int(match.group(1)), int(match.group(2)), int(match.group(3))
    pre_raw = match.group(4)
    pre = tuple(pre_raw.split(".")) if pre_raw else ()
    return ParsedSemVer(major=major, minor=minor, patch=patch, prerelease=pre)


def _compare_prerelease(a: tuple[str, ...], b: tuple[str, ...]) -> int:
    if a == b:
        return 0
    if not a:
        return 1
    if not b:
        return -1
    for ia, ib in zip(a, b, strict=False):
        if ia == ib:
            continue
        a_num = ia.isdigit()
        b_num = ib.isdigit()
        if a_num and b_num:
            return -1 if int(ia) < int(ib) else 1
        if a_num and not b_num:
            return -1
        if not a_num and b_num:
            return 1
        return -1 if ia < ib else 1
    return -1 if len(a) < len(b) else 1


def _compare_semver(a: ParsedSemVer, b: ParsedSemVer) -> int:
    if a.core_tuple != b.core_tuple:
        return -1 if a.core_tuple < b.core_tuple else 1
    return _compare_prerelease(a.prerelease, b.prerelease)


def _is_wildcard(tok: str | None) -> bool:
    return tok is None or tok in ("*", "x", "X")


def _expand_comparator(token: str) -> tuple[list[tuple[str, ParsedSemVer]], bool] | None:
    """Expand a single SemVer comparator token into (op, version) pairs and wildcard flag."""
    cleaned = token.strip()
    if not cleaned:
        return None
    if cleaned in ("*", "x", "X"):
        return [], True
    match = _COMPARATOR_RE.fullmatch(cleaned)
    if match is None:
        return None

    op = match.group(1) or "="
    maj_s, min_s, pat_s, pre_s = match.group(2), match.group(3), match.group(4), match.group(5)
    pre = tuple(pre_s.split(".")) if pre_s else ()

    if _is_wildcard(maj_s):
        return [], True

    maj = int(maj_s)
    min_w = _is_wildcard(min_s)
    pat_w = _is_wildcard(pat_s)
    mn = 0 if min_w else int(min_s)  # type: ignore[arg-type]
    pt = 0 if pat_w else int(pat_s)  # type: ignore[arg-type]

    if op == "^":
        lower = ParsedSemVer(maj, mn, pt, pre)
        if min_w:
            upper = ParsedSemVer(maj + 1, 0, 0, ("0",))
        elif pat_w:
            if maj == 0:
                upper = ParsedSemVer(0, mn + 1, 0, ("0",))
            else:
                upper = ParsedSemVer(maj + 1, 0, 0, ("0",))
        else:
            if maj > 0:
                upper = ParsedSemVer(maj + 1, 0, 0, ("0",))
            elif mn > 0:
                upper = ParsedSemVer(0, mn + 1, 0, ("0",))
            else:
                upper = ParsedSemVer(0, 0, pt + 1, ("0",))
        return [(">=", lower), ("<", upper)], False

    if op == "~":
        lower = ParsedSemVer(maj, mn, pt, pre)
        if min_w:
            upper = ParsedSemVer(maj + 1, 0, 0, ("0",))
        else:
            upper = ParsedSemVer(maj, mn + 1, 0, ("0",))
        return [(">=", lower), ("<", upper)], False

    if min_w:
        if op == "=":
            return [(">=", ParsedSemVer(maj, 0, 0)), ("<", ParsedSemVer(maj + 1, 0, 0, ("0",)))], False
        if op == ">":
            return [(">=", ParsedSemVer(maj + 1, 0, 0))], False
        if op == ">=":
            return [(">=", ParsedSemVer(maj, 0, 0))], False
        if op == "<":
            return [("<", ParsedSemVer(maj, 0, 0, ("0",)))], False
        if op == "<=":
            return [("<", ParsedSemVer(maj + 1, 0, 0, ("0",)))], False

    if pat_w:
        if op == "=":
            return [(">=", ParsedSemVer(maj, mn, 0)), ("<", ParsedSemVer(maj, mn + 1, 0, ("0",)))], False
        if op == ">":
            return [(">=", ParsedSemVer(maj, mn + 1, 0))], False
        if op == ">=":
            return [(">=", ParsedSemVer(maj, mn, 0))], False
        if op == "<":
            return [("<", ParsedSemVer(maj, mn, 0, ("0",)))], False
        if op == "<=":
            return [("<", ParsedSemVer(maj, mn + 1, 0, ("0",)))], False

    target = ParsedSemVer(maj, mn, pt, pre)
    return [(op, target)], False


def _matches_comparator_set(version: ParsedSemVer, group: str) -> bool | None:
    tokens = [t for t in re.split(r"\s+", group.strip()) if t]
    if not tokens:
        return True
    comparators: list[tuple[str, ParsedSemVer]] = []
    any_wildcard = False
    for tok in tokens:
        expanded = _expand_comparator(tok)
        if expanded is None:
            return None
        comps, is_wc = expanded
        if is_wc:
            any_wildcard = True
        comparators.extend(comps)

    if not comparators and any_wildcard:
        return True

    for op, target in comparators:
        cmp_val = _compare_semver(version, target)
        if op == "=" and cmp_val != 0:
            return False
        if op == ">=" and cmp_val < 0:
            return False
        if op == ">" and cmp_val <= 0:
            return False
        if op == "<=" and cmp_val > 0:
            return False
        if op == "<" and cmp_val >= 0:
            return False

    # npm prerelease rule: a prerelease version matches a comparator set only if
    # at least one comparator specifies a prerelease tag on the exact same core tuple.
    if version.prerelease and not any_wildcard:
        has_matching_pre_tuple = any(
            bool(target.prerelease) and target.core_tuple == version.core_tuple
            for _, target in comparators
        )
        if not has_matching_pre_tuple:
            return False
    return True


def satisfies_semver_range(version: str, range_expr: str) -> bool | None:
    """Evaluate npm-style SemVer range expression; return None if unparseable."""
    parsed_ver = parse_semver(version)
    if parsed_ver is None or not isinstance(range_expr, str):
        return None
    cleaned = range_expr.strip()
    if not cleaned:
        return None

    # Normalize spaced operators such as ">= 0.2.0" -> ">=0.2.0".
    normalized = re.sub(r"(>=|<=|>|<|=|\^|~)\s+", r"\1", cleaned)
    or_groups = normalized.split("||")
    saw_unknown = False
    for group in or_groups:
        res = _matches_comparator_set(parsed_ver, group)
        if res is True:
            return True
        if res is None:
            saw_unknown = True
    return None if saw_unknown else False


def evaluate_version_compatibility(
    engines_dsh: str | None,
    dsh_version: str | None,
) -> VersionCompatibilityInfo:
    """Compute frozen VersionCompatibilityInfo for a package's engines.dsh range."""
    if engines_dsh is None:
        return VersionCompatibilityInfo(
            status="unconstrained",
            checked_against_dsh_version=dsh_version,
            unmet_requirements=[],
        )
    if dsh_version is None:
        return VersionCompatibilityInfo(
            status="unknown",
            checked_against_dsh_version=None,
            unmet_requirements=[],
        )
    matched = satisfies_semver_range(dsh_version, engines_dsh)
    if matched is True:
        return VersionCompatibilityInfo(
            status="compatible",
            checked_against_dsh_version=dsh_version,
            unmet_requirements=[],
        )
    if matched is False:
        return VersionCompatibilityInfo(
            status="incompatible",
            checked_against_dsh_version=dsh_version,
            unmet_requirements=[f"engines.dsh: {engines_dsh}"],
        )
    return VersionCompatibilityInfo(
        status="unknown",
        checked_against_dsh_version=dsh_version,
        unmet_requirements=[],
    )


def is_safe_config_key(key: Any) -> bool:
    """Return True iff key is a string passing the frozen SafeConfigKey contract."""
    if not isinstance(key, str):
        return False
    try:
        _SAFE_CONFIG_KEY_ADAPTER.validate_python(key)
        return True
    except ValidationError:
        return False


def _redacted(reason: str, configured: bool = True) -> dict[str, Any]:
    return RedactedPlaceholder.model_validate(
        {
            "$kind": "redacted_value",
            "reason": reason,
            "configured": configured,
        }
    ).model_dump(by_alias=True)


def _is_sensitive_key_name(key: str) -> bool:
    norm = key.strip().lower().replace("-", "_")
    return any(sub in norm for sub in SENSITIVE_KEY_SUBSTRINGS)


def _check_expected_type(value: Any, expected_type: str | None, allowed_values: Sequence[Any] | None) -> bool:
    if expected_type is None:
        return True
    if expected_type == "boolean":
        return isinstance(value, bool)
    if expected_type == "number":
        return isinstance(value, int | float) and not isinstance(value, bool) and math.isfinite(value)
    if expected_type == "string":
        return isinstance(value, str)
    if expected_type == "enum":
        if not allowed_values:
            return False
        return any(type(value) is type(cand) and value == cand for cand in allowed_values)
    if expected_type == "array":
        return isinstance(value, list)
    if expected_type == "object":
        return isinstance(value, dict)
    return False


def sanitize_allowed_value(
    value: Any,
    *,
    expected_type: str | None = None,
    allowed_values: Sequence[Any] | None = None,
    depth: int = 0,
    withheld_dynamic_counter: list[int] | None = None,
) -> Any:
    """Validate and sanitize a single allowlisted config value recursively."""
    if depth > _MAX_VALUE_DEPTH:
        return _redacted("policy_withheld", configured=True)

    if is_js_expression_ref(value):
        try:
            ref = JsExpressionRef.model_validate(value)
            return ref.model_dump(by_alias=True)
        except ValidationError:
            return _redacted("policy_withheld", configured=True)

    if value is None:
        if expected_type is None:
            return None
        return _redacted("policy_withheld", configured=False)

    if not _check_expected_type(value, expected_type, allowed_values):
        return _redacted("policy_withheld", configured=True)

    if isinstance(value, bool):
        return value
    if isinstance(value, int | float):
        if not math.isfinite(value):
            return _redacted("policy_withheld", configured=True)
        return value
    if isinstance(value, str):
        if value == "":
            return ""
        if "://" in value:
            _, is_sensitive_url = _inspect_and_mask_url(value, force_mask=False, mask_all_query=False)
            if is_sensitive_url:
                return _redacted("url_masked", configured=True)
        if len(value) > 256:
            return _redacted("policy_withheld", configured=True)
        if audit_payload_safety({"v": value}):
            return _redacted("credential_pattern", configured=True)
        return value
    if isinstance(value, list):
        out_list: list[Any] = []
        for item in value[:_MAX_COLLECTION_ITEMS]:
            out_list.append(
                sanitize_allowed_value(
                    item,
                    expected_type=None,
                    depth=depth + 1,
                    withheld_dynamic_counter=withheld_dynamic_counter,
                )
            )
        return out_list
    if isinstance(value, dict):
        if expected_type not in (None, "object"):
            return _redacted("policy_withheld", configured=True)
        out_dict: dict[str, Any] = {}
        for k, v in value.items():
            if len(out_dict) >= _MAX_COLLECTION_ITEMS:
                if withheld_dynamic_counter is not None:
                    withheld_dynamic_counter[0] += 1
                continue
            if not is_safe_config_key(k):
                if withheld_dynamic_counter is not None:
                    withheld_dynamic_counter[0] += 1
                continue
            if _is_sensitive_key_name(k):
                out_dict[k] = _redacted("sensitive_key", configured=bool(v))
                continue
            out_dict[k] = sanitize_allowed_value(
                v,
                expected_type=None,
                depth=depth + 1,
                withheld_dynamic_counter=withheld_dynamic_counter,
            )
        return out_dict

    return _redacted("policy_withheld", configured=True)


def _match_adapter_entry(
    package_name: str | None,
    package_version: str | None,
    allowlists: ConfigAllowlistsConfig,
) -> tuple[AdapterRegistryEntry | None, bool]:
    """Return (matched_entry, version_incompatible_flag)."""
    if not package_name:
        return None, False
    for entry in allowlists.adapter_registry:
        if entry.package_name == package_name and entry.enabled:
            if package_version is None:
                return None, True
            ok = satisfies_semver_range(package_version, entry.version_range)
            if ok is True:
                return entry, False
            return None, True
    return None, False


def _core_entry_specs(
    raw_row_id: str,
    module_specifier: str,
    entries: Sequence[CorePathAllowlistEntry],
) -> dict[str, FieldSpec]:
    matched: dict[str, FieldSpec] = {}
    short_mod = module_specifier.rsplit("/", 1)[-1].removeprefix("dsh-")
    prefixes = {
        raw_row_id,
        raw_row_id.replace("-", "_"),
        short_mod,
        short_mod.replace("-", ""),
        short_mod.replace("-", "_"),
    }
    if module_specifier == "@deepseek-ai/dsh-system-prompt":
        prefixes.add("systemPrompt")
    if module_specifier == "@deepseek-ai/dsh-agent-preset":
        prefixes.add("preset")

    for entry in entries:
        allowed_vals = tuple(entry.allowed_values) if entry.allowed_values is not None else None
        if "." in entry.path:
            prefix, field = entry.path.split(".", 1)
            if prefix in prefixes and "." not in field and is_safe_config_key(field):
                matched[field] = (entry.expected_type, allowed_vals)
        elif is_safe_config_key(entry.path):
            matched[entry.path] = (entry.expected_type, allowed_vals)
    return matched


def _adapter_extra_specs(
    adapter_id: str,
    entries: Sequence[CorePathAllowlistEntry],
) -> dict[str, FieldSpec]:
    matched: dict[str, FieldSpec] = {}
    prefix = f"{adapter_id}."
    for entry in entries:
        if entry.path.startswith(prefix):
            field = entry.path[len(prefix) :]
            if "." not in field and is_safe_config_key(field):
                allowed_vals = tuple(entry.allowed_values) if entry.allowed_values is not None else None
                matched[field] = (entry.expected_type, allowed_vals)
    return matched


def _default_deny_block(raw_config: Mapping[str, Any] | None) -> WhitelistedConfigBlock:
    if not raw_config:
        return WhitelistedConfigBlock(
            policy_mode="default_deny_unknown_plugin",
            adapter_id=None,
            availability="empty",
            allowed_fields={},
            omitted_key_count=0,
            withheld_dynamic_key_count=0,
        )
    omitted = 0
    withheld_dynamic = 0
    for k in raw_config.keys():
        if is_safe_config_key(k):
            omitted += 1
        else:
            withheld_dynamic += 1
    return WhitelistedConfigBlock(
        policy_mode="default_deny_unknown_plugin",
        adapter_id=None,
        availability="redacted_by_policy",
        allowed_fields={},
        omitted_key_count=omitted,
        withheld_dynamic_key_count=withheld_dynamic,
    )


def project_whitelisted_config(
    raw_config: Any,
    *,
    raw_row_id: str,
    module_specifier: str,
    resolved_package_name: str | None,
    resolved_version: str | None,
    allowlists: ConfigAllowlistsConfig,
) -> WhitelistedConfigBlock:
    """Project raw row config strictly through core schema, adapter allowlist, or default-deny."""
    cfg_map = raw_config if isinstance(raw_config, Mapping) else {}

    # 1. Core built-in modules.
    if module_specifier in BUILTIN_CORE_SPECS:
        adapter_id, base_specs = BUILTIN_CORE_SPECS[module_specifier]
        specs = dict(base_specs)
        if module_specifier != "cordis:group":
            specs.update(
                _core_entry_specs(raw_row_id, module_specifier, allowlists.core_path_allowlist)
            )
        return _apply_specs(
            cfg_map,
            policy_mode="core_schema_allowlist",
            adapter_id=adapter_id,
            specs=specs,
        )

    # 2. Registered version-aware plugin adapter.
    adapter_entry, version_mismatch = _match_adapter_entry(
        resolved_package_name,
        resolved_version,
        allowlists,
    )
    if adapter_entry is not None and not version_mismatch:
        specs = dict(BUILTIN_ADAPTER_SPECS.get(adapter_entry.adapter_id, {}))
        specs.update(_adapter_extra_specs(adapter_entry.adapter_id, allowlists.core_path_allowlist))
        return _apply_specs(
            cfg_map,
            policy_mode="adapter_allowlist",
            adapter_id=adapter_entry.adapter_id,
            specs=specs,
        )

    # 3. Unknown or unsupported-version plugin -> unconditional default-deny.
    return _default_deny_block(cfg_map)


def _apply_specs(
    cfg_map: Mapping[str, Any],
    *,
    policy_mode: str,
    adapter_id: str | None,
    specs: Mapping[str, FieldSpec],
) -> WhitelistedConfigBlock:
    allowed_fields: dict[str, Any] = {}
    omitted_safe_keys: list[str] = []
    omitted_count = 0
    withheld_dynamic_counter = [0]

    for k, v in cfg_map.items():
        if not is_safe_config_key(k):
            withheld_dynamic_counter[0] += 1
            continue
        if k not in specs:
            omitted_count += 1
            if len(omitted_safe_keys) < 32:
                omitted_safe_keys.append(k)
            continue
        if len(allowed_fields) >= _MAX_COLLECTION_ITEMS:
            omitted_count += 1
            continue
        expected_type, allowed_values = specs[k]
        allowed_fields[k] = sanitize_allowed_value(
            v,
            expected_type=expected_type,
            allowed_values=allowed_values,
            depth=0,
            withheld_dynamic_counter=withheld_dynamic_counter,
        )

    availability = "present" if allowed_fields else ("redacted_by_policy" if cfg_map else "empty")
    kwargs: dict[str, Any] = {
        "policy_mode": policy_mode,
        "adapter_id": adapter_id,
        "availability": availability,
        "allowed_fields": allowed_fields,
        "omitted_key_count": omitted_count,
        "withheld_dynamic_key_count": withheld_dynamic_counter[0],
    }
    if omitted_safe_keys:
        kwargs["omitted_keys_sample"] = sorted(omitted_safe_keys)
    return WhitelistedConfigBlock.model_validate(kwargs)


__all__ = [
    "BUILTIN_ADAPTER_SPECS",
    "BUILTIN_CORE_SPECS",
    "ParsedSemVer",
    "evaluate_version_compatibility",
    "is_safe_config_key",
    "parse_semver",
    "project_whitelisted_config",
    "sanitize_allowed_value",
    "satisfies_semver_range",
]
