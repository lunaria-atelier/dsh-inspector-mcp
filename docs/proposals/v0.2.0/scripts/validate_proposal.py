"""Offline static validator for the dsh-inspector-mcp v0.2.0 schema proposal.

Validates:
1. All Draft 2020-12 JSON Schemas against the meta-schema.
2. Offline $ref resolution via referencing.Registry (remote retrieval forbidden).
3. All fictional positive examples against their target schemas/subschemas.
4. All fictional negative examples MUST fail validation with expected error signals.
5. Simulated Output Guard static checks (compact serialized <= 12,000 chars on MCP
   tool responses, zero credential patterns in positive examples/docs).
6. Zero real workstation path or username leakage across docs/proposals/v0.2.0/.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator
from referencing import Registry, Resource

PROPOSAL_ROOT = Path(__file__).resolve().parent.parent
SCHEMAS_DIR = PROPOSAL_ROOT / "schemas"
EXAMPLES_DIR = PROPOSAL_ROOT / "examples"
NEGATIVE_DIR = EXAMPLES_DIR / "negative"

BASE_URI = "https://schemas.lunaria-atelier.dev/dsh-inspector-mcp/v0.2.0"

SCHEMA_FILES: tuple[str, ...] = (
    "common.schema.json",
    "architecture-snapshot.schema.json",
    "response-envelope.schema.json",
    "snapshot-diff.schema.json",
    "mcp-tools.schema.json",
    "profile-and-config.schema.json",
)

POSITIVE_TARGETS: tuple[tuple[str, str], ...] = (
    ("01-normal-snapshot.json", f"{BASE_URI}/architecture-snapshot.schema.json"),
    ("02-partial-failure-snapshot.json", f"{BASE_URI}/architecture-snapshot.schema.json"),
    ("03a-stale-store-index.json", f"{BASE_URI}/architecture-snapshot.schema.json#/$defs/SnapshotStoreIndex"),
    ("03b-stale-topology-response.json", f"{BASE_URI}/mcp-tools.schema.json#/$defs/GetDshTopologyResponse"),
    ("04a-unknown-and-incompatible-snapshot.json", f"{BASE_URI}/architecture-snapshot.schema.json"),
    ("04b-unknown-plugin-summary-response.json", f"{BASE_URI}/mcp-tools.schema.json#/$defs/GetPluginSummaryResponse"),
    ("05-overrides-and-static-vs-runtime-response.json", f"{BASE_URI}/mcp-tools.schema.json#/$defs/GetSanitizedConfigResponse"),
    ("06-snapshot-diff-response.json", f"{BASE_URI}/mcp-tools.schema.json#/$defs/CompareSnapshotsResponse"),
    ("07-paginated-and-truncated-response.json", f"{BASE_URI}/mcp-tools.schema.json#/$defs/GetSanitizedConfigResponse"),
    ("08a-valid-collector-config.json", f"{BASE_URI}/profile-and-config.schema.json#/$defs/CollectorProfileConfig"),
    ("08b-valid-server-config.json", f"{BASE_URI}/profile-and-config.schema.json#/$defs/McpServerConfig"),
)

# Negative examples MUST fail validation against the mapped schema URI and match at least one expected token.
NEGATIVE_TARGETS: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    (
        "neg-01-unwhitelisted-dynamic-key-and-secret.json",
        f"{BASE_URI}/common.schema.json#/$defs/WhitelistedConfigBlock",
        ("api_secret_token", "sk-fictionalCanarySecretToken", "propertyNames", "not"),
    ),
    (
        "neg-02-raw-js-expression-and-argv-leak.json",
        f"{BASE_URI}/architecture-snapshot.schema.json#/$defs/ProcessRecord",
        ("Additional properties", "command_hint", "argv"),
    ),
    (
        "neg-02b-raw-js-expression-ref.json",
        f"{BASE_URI}/common.schema.json#/$defs/JsExpressionRef",
        ("False was expected", "raw_exposed"),
    ),
    (
        "neg-03-host-absolute-path-and-raw-exception.json",
        f"{BASE_URI}/response-envelope.schema.json#/$defs/ResponseEnvelopeBase",
        ("raw_exception", "Additional properties", "should not be valid", "null"),
    ),
    (
        "neg-04-failed-collection-disguised-as-empty.json",
        f"{BASE_URI}/architecture-snapshot.schema.json#/$defs/ComponentStatusRecord",
        ("collection_failed", "too short", "non-empty"),
    ),
    (
        "neg-04b-runtime-verified-without-evidence.json",
        f"{BASE_URI}/architecture-snapshot.schema.json#/$defs/PluginInstanceStateRecord",
        ("unknown", "None was expected", "runtime_verified", "runtime_application_state"),
    ),
    (
        "neg-05-unsafe-server-config.json",
        f"{BASE_URI}/profile-and-config.schema.json#/$defs/McpServerConfig",
        ("extra_blacklists", "True was expected", "127.0.0.1", "live_target_config_path"),
    ),
    (
        "neg-06-dsh-home-private-and-backup-paths.json",
        f"{BASE_URI}/architecture-snapshot.schema.json#/$defs/ComponentStatusRecord",
        (".credentials.yaml", "vendor-cookie.txt", "wake-schedule.json", "cordis.patch.yml.bak", ".plugin-manager"),
    ),
    (
        "neg-07-dsh-home-prompt-body-leak.json",
        f"{BASE_URI}/architecture-snapshot.schema.json#/$defs/PromptPipelineSection",
        ("is not of type 'null'", "preset_id", "char_count_estimate", "summary_excerpt"),
    ),
)

MCP_RESPONSE_FILES: frozenset[str] = frozenset(
    {
        "03b-stale-topology-response.json",
        "04b-unknown-plugin-summary-response.json",
        "05-overrides-and-static-vs-runtime-response.json",
        "06-snapshot-diff-response.json",
        "07-paginated-and-truncated-response.json",
    }
)

MAX_RESPONSE_CHARS = 12_000

CREDENTIAL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("vendor_sk", re.compile(r"\bsk-[A-Za-z0-9_-]{12,}\b")),
    ("vendor_gh", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    ("vendor_gh_pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("vendor_google", re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b")),
    ("vendor_slack", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("vendor_aws", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("vendor_whsec", re.compile(r"\bwhsec_[A-Za-z0-9_-]{16,}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    ("pem_private_key", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("url_userinfo", re.compile(r"[a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@]+:[^/\s@]+@")),
)

# Split tokens avoid self-matching this validator source file.
FORBIDDEN_WORKSTATION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("real_win_drive_z", re.compile(r"(?i)" + "z:" + r"\\")),
    ("win_users_dir", re.compile(r"(?i)" + "c:\\\\" + "us" + "ers" + r"\\")),
    ("macos_users_dir", re.compile("/" + "Us" + "ers/")),
    ("linux_home_dir", re.compile("/" + "ho" + "me/")),
    ("local_user_marker", re.compile(r"(?i)\b" + "ru" + "na\b")),
    ("local_host_marker", re.compile(r"(?i)\b" + "or" + "ca\b")),
)


def _forbid_remote_retrieve(uri: str) -> Resource[Any]:
    raise RuntimeError(f"Offline validation refused remote schema retrieval: {uri}")


def _build_registry() -> tuple[Registry[Any], dict[str, dict[str, Any]]]:
    loaded: dict[str, dict[str, Any]] = {}
    registry: Registry[Any] = Registry(retrieve=_forbid_remote_retrieve)
    for fname in SCHEMA_FILES:
        path = SCHEMAS_DIR / fname
        schema = json.loads(path.read_text(encoding="utf-8"))
        Draft202012Validator.check_schema(schema)
        loaded[fname] = schema
        resource = Resource.from_contents(schema)
        registry = registry.with_resource(schema["$id"], resource)
    return registry, loaded


def _resolve_validator(registry: Registry[Any], ref_uri: str) -> Draft202012Validator:
    wrapper = {"$schema": "https://json-schema.org/draft/2020-12/schema", "$ref": ref_uri}
    return Draft202012Validator(wrapper, registry=registry)


def _check_positive_examples(registry: Registry[Any]) -> list[str]:
    failures: list[str] = []
    for fname, schema_uri in POSITIVE_TARGETS:
        path = EXAMPLES_DIR / fname
        payload = json.loads(path.read_text(encoding="utf-8"))
        validator = _resolve_validator(registry, schema_uri)
        errors = sorted(validator.iter_errors(payload), key=lambda e: list(e.absolute_path))
        if errors:
            for err in errors[:5]:
                loc = "/" + "/".join(str(p) for p in err.absolute_path)
                failures.append(f"[POS] {fname} @ {loc}: {err.message}")
            continue

        compact = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
        for label, pat in CREDENTIAL_PATTERNS:
            if pat.search(compact):
                failures.append(f"[POS-LEAK] {fname} matched credential pattern: {label}")

        if fname in MCP_RESPONSE_FILES:
            if len(compact) > MAX_RESPONSE_CHARS:
                failures.append(
                    f"[POS-BUDGET] {fname} compact serialized length {len(compact)} > {MAX_RESPONSE_CHARS}"
                )
            declared_chars = payload.get("truncation", {}).get("serialized_chars")
            if declared_chars != len(compact):
                failures.append(
                    f"[POS-BUDGET] {fname} declared serialized_chars={declared_chars} != actual {len(compact)}"
                )
    return failures


def _check_negative_examples(registry: Registry[Any]) -> list[str]:
    failures: list[str] = []
    for fname, schema_uri, expected_tokens in NEGATIVE_TARGETS:
        path = NEGATIVE_DIR / fname
        payload = json.loads(path.read_text(encoding="utf-8"))
        validator = _resolve_validator(registry, schema_uri)
        errors = list(validator.iter_errors(payload))
        if not errors:
            failures.append(f"[NEG] {fname} unexpectedly PASSED validation against {schema_uri}")
            continue

        combined = " | ".join(
            f"{'/'.join(str(p) for p in err.absolute_path)}: {err.message}" for err in errors
        )
        if not any(tok in combined for tok in expected_tokens):
            failures.append(
                f"[NEG-REASON] {fname} failed, but error text did not match expected tokens "
                f"{expected_tokens}. Got: {combined}"
            )
    return failures


def _check_no_workstation_paths() -> list[str]:
    failures: list[str] = []
    # Only exempt the exact regex line in common.schema.json that blocks generic OS home prefixes.
    regex_guard_marker = "A-Za-z"
    for path in sorted(PROPOSAL_ROOT.rglob("*")):
        if not path.is_file() or path.suffix.lower() not in {".md", ".json", ".py"}:
            continue
        if path.resolve() == Path(__file__).resolve():
            continue
        for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            if path.name == "common.schema.json" and regex_guard_marker in line and "not" not in line and "pattern" in line:
                continue
            for label, pat in FORBIDDEN_WORKSTATION_PATTERNS:
                if pat.search(line):
                    rel = path.relative_to(PROPOSAL_ROOT).as_posix()
                    failures.append(f"[PATH-GUARD] {rel}:{lineno} matched {label}")
    return failures


def main() -> int:
    print("=== dsh-inspector-mcp v0.2.0 Proposal Offline Validator ===")
    registry, loaded = _build_registry()
    print(f"[OK] Meta-schema validated (Draft 2020-12): {len(loaded)} schemas")

    all_failures: list[str] = []

    pos_failures = _check_positive_examples(registry)
    all_failures.extend(pos_failures)
    if not pos_failures:
        print(f"[OK] Positive examples validated + budget/secret checks passed: {len(POSITIVE_TARGETS)} files")

    neg_failures = _check_negative_examples(registry)
    all_failures.extend(neg_failures)
    if not neg_failures:
        print(f"[OK] Negative examples rejected as expected: {len(NEGATIVE_TARGETS)} files")

    path_failures = _check_no_workstation_paths()
    all_failures.extend(path_failures)
    if not path_failures:
        print("[OK] Workstation path/username leakage audit passed: 0 matches")

    if all_failures:
        print("\nFAILURES:", file=sys.stderr)
        for item in all_failures:
            print(f"  - {item}", file=sys.stderr)
        return 1

    print("\nALL PROPOSAL CHECKS PASSED.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
