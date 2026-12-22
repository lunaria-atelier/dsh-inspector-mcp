"""v0.2.0 common types and security primitives matching common.schema.json."""

from __future__ import annotations

import re
from datetime import datetime
from typing import Annotated, Any, ClassVar, Literal, TypeAliasType

from pydantic import (
    AfterValidator,
    Field,
    StrictBool,
    StrictInt,
    StrictStr,
    WithJsonSchema,
    model_validator,
)

from dsh_inspector.contracts._base import (
    ContractModel,
    JsonNumber,
    build_host_home_prefix_regex,
    make_forbid_patterns_validator,
    make_regex_validator,
)

SCHEMA_BASE_URI = "https://schemas.lunaria-atelier.dev/dsh-inspector-mcp/v0.2.0"
SCHEMA_VERSION_CONST = "0.2.0"

# Exact ECMA-262 regex constants mirroring frozen common.schema.json
SEMVER_STRING_PATTERN = r"^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$"
SEMVER_RANGE_PATTERN = r"^[0-9A-Za-z.*^~<>=|+ -]+$"
UTC_TIMESTAMP_PATTERN = (
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?Z$"
)
SNAPSHOT_ID_PATTERN = r"^snap_[0-9]{8}T[0-9]{6}Z_[0-9a-f]{8,16}$"
SHA256_DIGEST_PATTERN = r"^sha256:[0-9a-f]{64}$"
HEX_PREFIX_12_PATTERN = r"^[0-9a-f]{12}$"

SAFE_IDENTIFIER_PATTERN = r"^[A-Za-z0-9@][A-Za-z0-9_.:/@-]{0,127}$"
TOOL_PATTERN_IDENTIFIER_PATTERN = r"^[A-Za-z0-9@][A-Za-z0-9_.:/@*-]{0,127}$"
IDENTIFIER_FORBID_PATTERN = r"\.\.|//|\\"

NPM_PACKAGE_NAME_PATTERN = r"^(?:@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*$"
PRESET_ID_PATTERN = r"^[a-z0-9][a-z0-9-]*$"
LOADER_ROW_ID_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$"
CANONICAL_ROW_PATH_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9_.:-]*(?:/[A-Za-z0-9][A-Za-z0-9_.:-]*)*$"

SAFE_CONFIG_KEY_PATTERN = r"^[A-Za-z][A-Za-z0-9_.-]{0,63}$"
SAFE_CONFIG_KEY_EXCEPTIONS: tuple[str, ...] = (
    "max_tokens",
    "maxTokens",
    "prompt_tokens",
    "promptTokens",
    "completion_tokens",
    "completionTokens",
    "total_tokens",
    "totalTokens",
    "token_budget",
    "tokenBudget",
    "token_limit",
    "tokenLimit",
    "auth_mode",
    "authMode",
    "auth_type",
    "authType",
    "key_name",
    "keyName",
    "hotkey",
    "keyboard",
)
_SAFE_CONFIG_KEY_EXCEPTION_SET = frozenset(SAFE_CONFIG_KEY_EXCEPTIONS)
SAFE_CONFIG_KEY_FORBID_PATTERN = (
    r"(?:[sS][eE][cC][rR][eE][tT]|[pP][aA][sS][sS][wW](?:[oO][rR][dD]|[dD])|"
    r"[tT][oO][kK][eE][nN]|[aA][pP][iI][_-]?[kK][eE][yY]|"
    r"[cC][rR][eE][dD][eE][nN][tT][iI][aA][lL]|[cC][oO][oO][kK][iI][eE]|"
    r"[pP][rR][iI][vV][aA][tT][eE]|[bB][eE][aA][rR][eE][rR]|[dD][sS][nN]|"
    r"[wW][eE][bB][hH][oO][oO][kK]|[sS][iI][gG][nN][iI][nN][gG]|"
    r"[aA][uU][tT][hH][oO][rR][iI][zZ][aA][tT][iI][oO][nN])"
)

SAFE_REL_POSIX_PATH_PATTERN = r"^[A-Za-z0-9@._-][A-Za-z0-9@._/-]{0,255}$"
SAFE_REL_POSIX_FORBID_STRUCTURE = r"^/|//|\\|:|(?:^|/)\.\.(?:/|$)"
SAFE_REL_POSIX_FORBID_SEGMENTS = (
    r"(?:^|/)(?:\.env(?:[^/]*)?|[^/]*\.env|\.anonymous-user-id|"
    r"[aA][sS][rR]\.json|[wW][aA][kK][eE]-[sS][cC][hH][eE][dD][uU][lL][eE]\.json|"
    r"[^/]*[sS][eE][cC][rR][eE][tT][^/]*|[^/]*[cC][rR][eE][dD][eE][nN][tT][iI][aA][lL][^/]*|"
    r"[^/]*[cC][oO][oO][kK][iI][eE][^/]*|[^/]*[pP][rR][iI][vV][aA][tT][eE][^/]*|"
    r"[^/]*[pP][aA][sS][sS][wW][dD][^/]*|[mM][eE][mM][oO][rR](?:[yY]|[iI][eE][sS])|"
    r"[cC][hH][aA][tT]_[hH][iI][sS][tT][oO][rR][yY]|[cC][oO][nN][vV][eE][rR][sS][aA][tT][iI][oO][nN][sS]|"
    r"[mM][eE][sS][sS][aA][gG][eE][sS]|[sS][eE][sS][sS][iI][oO][nN][sS]|"
    r"[aA][tT][tT][aA][cC][hH][mM][eE][nN][tT][sS]|[cC][aA][cC][hH][eE]|"
    r"[pP][eE][rR][sS][oO][nN][aA][sS]|[cC][hH][aA][rR][aA][cC][tT][eE][rR]_[cC][aA][rR][dD][sS]|"
    r"[cC][hH][aA][rR][aA][cC][tT][eE][rR][sS]|\.ssh|\.aws|\.gnupg|"
    r"[cC][eE][rR][tT][sS]|[kK][eE][yY][sS])(?:/|$)"
)
SAFE_REL_POSIX_FORBID_PLUGIN_MANAGER = r"(?:^|/)\.plugin-manager(?:/|$)"
SAFE_REL_POSIX_FORBID_EXTENSIONS = (
    r"(?:\.(?:[pP][eE][mM]|[kK][eE][yY]|[pP]12|[pP][fF][xX]|[jJ][kK][sS]|"
    r"[kK][eE][yY][sS][tT][oO][rR][eE]|[kK][dD][bB][xX]|[sS][qQ][lL][iI][tT][eE][0-9]*|"
    r"[dD][bB](?:-[a-zA-Z]+)?|[bB][aA][kK](?:-[^/]*)?|[oO][rR][iI][gG]|[oO][lL][dD]|"
    r"[tT][mM][pP]|[jJ][sS][oO][nN][lL]|[lL][oO][gG])|~)$"
)

DSH_HOME_ALLOWLIST_PATTERN = (
    r"^profiles/[A-Za-z0-9._-]+/(?:package\.json|pnpm-workspace\.yaml|"
    r"pnpm-lock\.yaml|cordis\.yml|cordis\.patch\.yml)$"
)
EVIDENCE_POINTER_PATTERN = r"^[A-Za-z0-9_.:/@\]\[-]*$"

SECRET_VALUE_FORBID_PATTERN = (
    r"(?:sk-[A-Za-z0-9_-]{12,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|"
    r"AIza[0-9A-Za-z_-]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|(?:AKIA|ASIA)[0-9A-Z]{16}|"
    r"whsec_[A-Za-z0-9_-]{16,}|eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}|"
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----)"
)
URL_USERINFO_FORBID_PATTERN = r"(?:[A-Za-z][A-Za-z0-9+.-]*://[^/\s:@]+:[^/\s@]+@)"
HOST_HOME_PREFIX_FORBID_PATTERN = build_host_home_prefix_regex()
RAW_JS_TAG_FORBID_PATTERN = r"^\s*!!js\b"
CRLF_FORBID_PATTERN = r"\r|\n"

_UTC_TIMESTAMP_RE = re.compile(UTC_TIMESTAMP_PATTERN)
_SAFE_CONFIG_KEY_RE = re.compile(SAFE_CONFIG_KEY_PATTERN)
_SAFE_CONFIG_KEY_FORBID_RE = re.compile(SAFE_CONFIG_KEY_FORBID_PATTERN)
_DSH_HOME_ALLOWLIST_RE = re.compile(DSH_HOME_ALLOWLIST_PATTERN)


def _validate_utc_timestamp(value: str) -> str:
    if "\n" in value or "\r" in value:
        raise ValueError("UtcTimestamp must not contain newline characters.")
    if _UTC_TIMESTAMP_RE.fullmatch(value) is None:
        raise ValueError("UtcTimestamp must be ISO-8601 UTC format ending with 'Z'.")
    # Normalize fractional seconds to <= 6 digits for datetime.fromisoformat calendar validation.
    body = value[:-1]
    if "." in body:
        head, frac = body.split(".", 1)
        body = f"{head}.{frac[:6]}"
    try:
        datetime.fromisoformat(f"{body}+00:00")
    except ValueError as exc:
        raise ValueError(f"UtcTimestamp is not a valid calendar date-time: {value!r}") from exc
    return value


def _validate_safe_config_key(value: str) -> str:
    if "\n" in value or "\r" in value:
        raise ValueError("Config key must not contain newline characters.")
    if not (1 <= len(value) <= 64):
        raise ValueError("Config key length must be in 1..64.")
    if _SAFE_CONFIG_KEY_RE.fullmatch(value) is None:
        raise ValueError(f"Config key contains disallowed characters: {value!r}")
    if value in _SAFE_CONFIG_KEY_EXCEPTION_SET:
        return value
    if _SAFE_CONFIG_KEY_FORBID_RE.search(value) is not None:
        raise ValueError(f"Config key matches sensitive key pattern: {value!r}")
    return value


# Scalar primitive type aliases
SchemaVersion = Literal["0.2.0"]

SemVerString = Annotated[
    StrictStr,
    Field(min_length=5, max_length=64),
    make_regex_validator(SEMVER_STRING_PATTERN),
    WithJsonSchema({"type": "string", "minLength": 5, "maxLength": 64, "pattern": SEMVER_STRING_PATTERN}),
]

SemVerRange = Annotated[
    StrictStr,
    Field(min_length=1, max_length=128),
    make_regex_validator(SEMVER_RANGE_PATTERN),
    WithJsonSchema({"type": "string", "minLength": 1, "maxLength": 128, "pattern": SEMVER_RANGE_PATTERN}),
]

UtcTimestamp = Annotated[
    StrictStr,
    AfterValidator(_validate_utc_timestamp),
    WithJsonSchema({"type": "string", "format": "date-time", "pattern": UTC_TIMESTAMP_PATTERN}),
]

SnapshotId = Annotated[
    StrictStr,
    make_regex_validator(SNAPSHOT_ID_PATTERN),
    WithJsonSchema({"type": "string", "pattern": SNAPSHOT_ID_PATTERN}),
]

Sha256Digest = Annotated[
    StrictStr,
    make_regex_validator(SHA256_DIGEST_PATTERN),
    WithJsonSchema({"type": "string", "pattern": SHA256_DIGEST_PATTERN}),
]

HexPrefix12 = Annotated[
    StrictStr,
    make_regex_validator(HEX_PREFIX_12_PATTERN),
    WithJsonSchema({"type": "string", "pattern": HEX_PREFIX_12_PATTERN}),
]

SafeIdentifier = Annotated[
    StrictStr,
    Field(min_length=1, max_length=128),
    make_regex_validator(
        SAFE_IDENTIFIER_PATTERN,
        forbid=((IDENTIFIER_FORBID_PATTERN, 0, "SafeIdentifier must not contain '..', '//', or '\\\\'."),),
    ),
    WithJsonSchema(
        {
            "type": "string",
            "minLength": 1,
            "maxLength": 128,
            "pattern": SAFE_IDENTIFIER_PATTERN,
            "not": {"pattern": IDENTIFIER_FORBID_PATTERN},
        }
    ),
]

ToolPatternIdentifier = Annotated[
    StrictStr,
    Field(min_length=1, max_length=128),
    make_regex_validator(
        TOOL_PATTERN_IDENTIFIER_PATTERN,
        forbid=((IDENTIFIER_FORBID_PATTERN, 0, "ToolPatternIdentifier must not contain '..', '//', or '\\\\'."),),
    ),
    WithJsonSchema(
        {
            "type": "string",
            "minLength": 1,
            "maxLength": 128,
            "pattern": TOOL_PATTERN_IDENTIFIER_PATTERN,
            "not": {"pattern": IDENTIFIER_FORBID_PATTERN},
        }
    ),
]

NpmPackageName = Annotated[
    StrictStr,
    Field(min_length=1, max_length=214),
    make_regex_validator(NPM_PACKAGE_NAME_PATTERN),
    WithJsonSchema({"type": "string", "minLength": 1, "maxLength": 214, "pattern": NPM_PACKAGE_NAME_PATTERN}),
]

PresetId = Annotated[
    StrictStr,
    Field(min_length=1, max_length=64),
    make_regex_validator(PRESET_ID_PATTERN),
    WithJsonSchema({"type": "string", "minLength": 1, "maxLength": 64, "pattern": PRESET_ID_PATTERN}),
]

LoaderRowId = Annotated[
    StrictStr,
    Field(min_length=1, max_length=128),
    make_regex_validator(LOADER_ROW_ID_PATTERN),
    WithJsonSchema({"type": "string", "minLength": 1, "maxLength": 128, "pattern": LOADER_ROW_ID_PATTERN}),
]

CanonicalRowPath = Annotated[
    StrictStr,
    Field(min_length=1, max_length=256),
    make_regex_validator(CANONICAL_ROW_PATH_PATTERN),
    WithJsonSchema({"type": "string", "minLength": 1, "maxLength": 256, "pattern": CANONICAL_ROW_PATH_PATTERN}),
]

SafeConfigKey = Annotated[
    StrictStr,
    Field(min_length=1, max_length=64),
    AfterValidator(_validate_safe_config_key),
    WithJsonSchema(
        {
            "type": "string",
            "minLength": 1,
            "maxLength": 64,
            "pattern": SAFE_CONFIG_KEY_PATTERN,
            "anyOf": [
                {"enum": list(SAFE_CONFIG_KEY_EXCEPTIONS)},
                {"not": {"pattern": SAFE_CONFIG_KEY_FORBID_PATTERN}},
            ],
        }
    ),
]

RootAlias = Literal["$DSH_INSTALL", "$DSH_HOME", "$DSH_PROFILE", "$DSH_WORKSPACE", "$OS_PROC"]

SafeRelativePosixPath = Annotated[
    StrictStr,
    Field(min_length=1, max_length=256),
    make_regex_validator(
        SAFE_REL_POSIX_PATH_PATTERN,
        forbid=(
            (SAFE_REL_POSIX_FORBID_STRUCTURE, 0, "Relative path contains forbidden traversal, root, colon, or separator."),
            (SAFE_REL_POSIX_FORBID_SEGMENTS, 0, "Relative path targets a hardcoded sensitive file or directory."),
            (SAFE_REL_POSIX_FORBID_PLUGIN_MANAGER, 0, "Relative path inside .plugin-manager is hardcoded blacklisted."),
            (SAFE_REL_POSIX_FORBID_EXTENSIONS, 0, "Relative path uses a blacklisted sensitive, backup, or log extension."),
        ),
    ),
    WithJsonSchema(
        {
            "type": "string",
            "minLength": 1,
            "maxLength": 256,
            "allOf": [
                {"pattern": SAFE_REL_POSIX_PATH_PATTERN},
                {"not": {"pattern": SAFE_REL_POSIX_FORBID_STRUCTURE}},
                {"not": {"pattern": SAFE_REL_POSIX_FORBID_SEGMENTS}},
                {"not": {"pattern": SAFE_REL_POSIX_FORBID_PLUGIN_MANAGER}},
                {"not": {"pattern": SAFE_REL_POSIX_FORBID_EXTENSIONS}},
            ],
        }
    ),
]

AvailabilityStatus = Literal[
    "present",
    "empty",
    "unknown",
    "unsupported",
    "uncollected",
    "collection_failed",
    "redacted_by_policy",
]

UncollectedReason = Literal[
    "deferred_v0_3",
    "disabled_in_profile",
    "policy_restricted",
    "not_applicable_to_layout",
]

ObservationKind = Literal[
    "static_declared",
    "static_composed",
    "static_inferred",
    "static_conditional_js",
    "runtime_observed",
    "runtime_only_unavailable",
]

ConfidenceLevel = Literal["high", "medium", "low", "unavailable"]

ComponentId = Literal[
    "installation",
    "profile_composition",
    "bundles_and_packages",
    "loader_tree_and_presets",
    "prompt_pipeline",
    "runtime_health",
]

ErrorCode = Literal[
    "ERR_INVALID_PARAMETER",
    "ERR_INVALID_SCOPE",
    "ERR_UNKNOWN_TARGET_ENTITY",
    "ERR_INVALID_CURSOR",
    "ERR_SNAPSHOT_UNAVAILABLE",
    "ERR_SNAPSHOT_NOT_FOUND",
    "ERR_SNAPSHOT_CORRUPTED",
    "ERR_SNAPSHOT_SCHEMA_UNSUPPORTED",
    "ERR_COMPONENT_COLLECTION_FAILED",
    "ERR_PARSE_STRUCTURED_FILE",
    "ERR_SECURITY_POLICY_BLOCKED",
    "ERR_OUTPUT_GUARD_REJECTED",
    "ERR_RESPONSE_BUDGET_EXCEEDED",
]

WarningCode = Literal[
    "WARN_SNAPSHOT_STALE_TTL",
    "WARN_SNAPSHOT_STALE_REFRESH_FAILED",
    "WARN_SNAPSHOT_PARTIAL",
    "WARN_RUNTIME_STATE_UNAVAILABLE",
    "WARN_STATIC_PROMPT_ESTIMATE",
    "WARN_WHOLE_CONFIG_OVERRIDE_DROPPED_KEYS",
    "WARN_UNMATCHED_PATCH_TARGET",
    "WARN_BUNDLE_SKIPPED",
    "WARN_UNKNOWN_PLUGIN_DEFAULT_DENY",
    "WARN_SCOPE_SECTION_STRIPPED",
    "WARN_SCOPE_TOOL_SHADOWED",
    "WARN_DEPRECATED_SCOPE_ALIAS",
    "WARN_RESPONSE_TRUNCATED",
    "WARN_CORDIS_ROOT_NON_EMPTY",
]

SafeSummaryText = Annotated[
    StrictStr,
    Field(min_length=1, max_length=240),
    make_forbid_patterns_validator(
        (
            (SECRET_VALUE_FORBID_PATTERN, 0, "SafeSummaryText matched forbidden credential pattern."),
            (URL_USERINFO_FORBID_PATTERN, 0, "SafeSummaryText contains URL userinfo credentials."),
            (HOST_HOME_PREFIX_FORBID_PATTERN, 0, "SafeSummaryText contains host absolute path prefix."),
            (CRLF_FORBID_PATTERN, 0, "SafeSummaryText must not contain CR/LF characters."),
        ),
        allow_newlines=False,
    ),
    WithJsonSchema(
        {
            "type": "string",
            "minLength": 1,
            "maxLength": 240,
            "allOf": [
                {"not": {"pattern": SECRET_VALUE_FORBID_PATTERN}},
                {"not": {"pattern": URL_USERINFO_FORBID_PATTERN}},
                {"not": {"pattern": HOST_HOME_PREFIX_FORBID_PATTERN}},
                {"not": {"pattern": CRLF_FORBID_PATTERN}},
            ],
        }
    ),
]

SafeScalarString = Annotated[
    StrictStr,
    Field(max_length=256),
    make_forbid_patterns_validator(
        (
            (RAW_JS_TAG_FORBID_PATTERN, 0, "SafeScalarString must not expose raw !!js expressions."),
            (SECRET_VALUE_FORBID_PATTERN, 0, "SafeScalarString matched forbidden credential pattern."),
            (URL_USERINFO_FORBID_PATTERN, 0, "SafeScalarString contains URL userinfo credentials."),
            (HOST_HOME_PREFIX_FORBID_PATTERN, 0, "SafeScalarString contains host absolute path prefix."),
        ),
        allow_newlines=True,
    ),
    WithJsonSchema(
        {
            "type": "string",
            "maxLength": 256,
            "allOf": [
                {"not": {"pattern": RAW_JS_TAG_FORBID_PATTERN}},
                {"not": {"pattern": SECRET_VALUE_FORBID_PATTERN}},
                {"not": {"pattern": URL_USERINFO_FORBID_PATTERN}},
                {"not": {"pattern": HOST_HOME_PREFIX_FORBID_PATTERN}},
            ],
        }
    ),
]

EvidencePointer = Annotated[
    StrictStr,
    Field(max_length=160),
    make_regex_validator(EVIDENCE_POINTER_PATTERN),
    WithJsonSchema({"type": "string", "maxLength": 160, "pattern": EVIDENCE_POINTER_PATTERN}),
]


class EvidenceRef(ContractModel):
    """Logical root-aliased evidence pointer enforcing $DSH_HOME structural allowlist."""

    root_alias: RootAlias
    relative_path: SafeRelativePosixPath
    pointer: EvidencePointer | None = None

    @model_validator(mode="after")
    def _enforce_dsh_home_allowlist(self) -> EvidenceRef:
        if self.root_alias == "$DSH_HOME":
            if _DSH_HOME_ALLOWLIST_RE.fullmatch(self.relative_path) is None:
                raise ValueError(
                    "$DSH_HOME evidence path violates structural allowlist: "
                    f"{self.relative_path!r}"
                )
        return self


class ObservationMeta(ContractModel):
    observation_kind: ObservationKind
    confidence: ConfidenceLevel
    evidence: Annotated[list[EvidenceRef], Field(max_length=16)]


class SafeDiagnostic(ContractModel):
    code: ErrorCode | WarningCode
    severity: Literal["error", "warning"]
    component: ComponentId
    logical_target: Annotated[StrictStr, Field(max_length=256)] | None = None
    summary: SafeSummaryText


ExpressionClass = Literal[
    "platform_check",
    "context_check",
    "path_helper",
    "homedir_path_helper",
    "builtin_module_accessor",
    "opaque",
]


class JsExpressionRef(ContractModel):
    """Non-executing structural placeholder for Cordis YAML !!js tags."""

    kind: Literal["cordis_js_expression"] = Field(alias="$kind")
    expression_class: ExpressionClass
    raw_exposed: Literal[False]
    byte_length: Annotated[StrictInt, Field(ge=0, le=65536)]
    sha256_prefix: HexPrefix12


RedactionReason = Literal["sensitive_key", "credential_pattern", "url_masked", "policy_withheld"]


class RedactedPlaceholder(ContractModel):
    """Typed placeholder replacing withheld config values."""

    kind: Literal["redacted_value"] = Field(alias="$kind")
    reason: RedactionReason
    configured: StrictBool


AllowedConfigValue = TypeAliasType(
    "AllowedConfigValue",
    StrictBool
    | JsonNumber
    | None
    | SafeScalarString
    | JsExpressionRef
    | RedactedPlaceholder
    | Annotated[list["AllowedConfigValue"], Field(max_length=64)]
    | Annotated[dict[SafeConfigKey, "AllowedConfigValue"], Field(max_length=64)],
)


class WhitelistedConfigBlock(ContractModel):
    """Default-deny allowlisted config block with recursive value safety."""

    _NON_NULL_OPTIONAL_FIELDS: ClassVar[frozenset[str]] = frozenset({"omitted_keys_sample"})

    policy_mode: Literal[
        "adapter_allowlist",
        "core_schema_allowlist",
        "default_deny_unknown_plugin",
    ]
    adapter_id: Annotated[StrictStr, Field(max_length=128)] | None = None
    availability: AvailabilityStatus
    allowed_fields: Annotated[dict[SafeConfigKey, AllowedConfigValue], Field(max_length=64)]
    omitted_key_count: Annotated[StrictInt, Field(ge=0)]
    omitted_keys_sample: Annotated[list[SafeConfigKey], Field(max_length=32)] | None = None
    withheld_dynamic_key_count: Annotated[StrictInt, Field(ge=0)] = 0


__all__ = [
    "SCHEMA_BASE_URI",
    "SCHEMA_VERSION_CONST",
    "SchemaVersion",
    "SemVerString",
    "SemVerRange",
    "UtcTimestamp",
    "SnapshotId",
    "Sha256Digest",
    "HexPrefix12",
    "SafeIdentifier",
    "ToolPatternIdentifier",
    "NpmPackageName",
    "PresetId",
    "LoaderRowId",
    "CanonicalRowPath",
    "SafeConfigKey",
    "SAFE_CONFIG_KEY_EXCEPTIONS",
    "RootAlias",
    "SafeRelativePosixPath",
    "AvailabilityStatus",
    "UncollectedReason",
    "ObservationKind",
    "ConfidenceLevel",
    "ComponentId",
    "ErrorCode",
    "WarningCode",
    "SafeSummaryText",
    "SafeScalarString",
    "EvidencePointer",
    "EvidenceRef",
    "ObservationMeta",
    "SafeDiagnostic",
    "ExpressionClass",
    "JsExpressionRef",
    "RedactionReason",
    "RedactedPlaceholder",
    "AllowedConfigValue",
    "WhitelistedConfigBlock",
]
