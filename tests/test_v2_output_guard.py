"""OutputGuard, whole-item cursor pagination, budget inflation, and security regression tests."""

from __future__ import annotations

import base64
import copy
import json
import re
from collections.abc import Iterator, Mapping
from pathlib import Path
from typing import Any

import pytest
import yaml
from jsonschema import Draft202012Validator
from referencing import Registry, Resource

from dsh_inspector.collectors.response import build_envelope
from dsh_inspector.contracts import (
    ArchitectureSnapshot,
    GetSanitizedConfigResponse,
    ResponseEnvelopeBase,
)
from dsh_inspector.contracts.schema_export import (
    SCHEMA_FILENAMES,
    default_frozen_proposal_dir,
)
from dsh_inspector.output_guard import (
    STORE_INDEX_CURSOR_SCOPE,
    InvalidCursorError,
    OutputGuard,
    OutputGuardError,
    audit_payload_safety,
    decode_pagination_cursor,
    encode_pagination_cursor,
    paginate_sequence,
)

PROPOSAL_DIR = default_frozen_proposal_dir()
EXAMPLES_DIR = PROPOSAL_DIR / "examples"
REPO_ROOT = PROPOSAL_DIR.parents[2]
SNAP_ID = "snap_20261221T120000Z_a1b2c3d4e5f6"


def _frozen_registry() -> Registry[Any]:
    reg: Registry[Any] = Registry(retrieve=lambda uri: (_ for _ in ()).throw(RuntimeError(uri)))
    for fname in SCHEMA_FILENAMES:
        doc = json.loads((PROPOSAL_DIR / "schemas" / fname).read_text(encoding="utf-8"))
        reg = reg.with_resource(doc["$id"], Resource.from_contents(doc))
    return reg


def _validate_against_frozen(payload: dict[str, Any], schema_uri: str) -> None:
    wrapper = {"$schema": "https://json-schema.org/draft/2020-12/schema", "$ref": schema_uri}
    errors = list(Draft202012Validator(wrapper, registry=_frozen_registry()).iter_errors(payload))
    assert not errors, f"Frozen schema validation failed: {errors[0].message}"


def _sample_snapshot_meta() -> dict[str, Any]:
    return {
        "snapshot_id": SNAP_ID,
        "collected_at": "2026-12-21T12:00:00Z",
        "age_seconds": 30,
        "freshness": "fresh",
        "completeness": "full",
        "mode": "snapshot",
        "last_refresh_attempt": {
            "attempted_at": "2026-12-21T12:00:00Z",
            "outcome": "succeeded",
            "error_codes": [],
        },
    }


def _sample_config_row(idx: int, *, format_val: str = "mermaid") -> dict[str, Any]:
    return {
        "canonical_row_path": f"fictional-row-{idx:03d}",
        "module_specifier": "@fictional-org/dsh-helper/tools",
        "declared_by_layer": "bundle:@fictional-org/dsh-helper",
        "winning_config_layer": "profile:web:cordis.patch.yml",
        "replaces_whole_config": False,
        "dropped_config_keys_hint": [],
        "disabled_directive": False,
        "lifecycle": {
            "installed": "true",
            "configured": "true",
            "enabled": "true",
            "runtime_verified": "unknown",
        },
        "runtime_application_state": "unknown",
        "whitelisted_config": {
            "policy_mode": "adapter_allowlist",
            "adapter_id": "fictional.helper.v1",
            "availability": "present",
            "allowed_fields": {
                "format": format_val,
                "max_tokens": 1024,
            },
            "omitted_key_count": 0,
            "withheld_dynamic_key_count": 0,
        },
    }


@pytest.mark.parametrize(
    "fname",
    [
        "03b-stale-topology-response.json",
        "04b-unknown-plugin-summary-response.json",
        "05-overrides-and-static-vs-runtime-response.json",
        "06-snapshot-diff-response.json",
        "07-paginated-and-truncated-response.json",
    ],
)
def test_output_guard_preserves_frozen_mcp_response_examples(fname: str) -> None:
    raw = json.loads((EXAMPLES_DIR / fname).read_text(encoding="utf-8"))
    guard = OutputGuard(max_chars=12_000)
    guarded = guard.build_tool_response(
        raw["tool"],
        raw["data"],
        snapshot=raw["snapshot"],
        pagination=raw["pagination"],
        warnings=raw["warnings"],
    )
    assert guarded.ok is True
    assert guarded.serialized_chars == len(guarded.compact_json)
    assert guarded.envelope.truncation.serialized_chars == len(guarded.compact_json)
    assert len(guarded.compact_json) <= 12_000
    assert "_truncated_json_preview" not in guarded.compact_json
    reparsed = json.loads(guarded.compact_json)
    assert reparsed["truncation"]["serialized_chars"] == len(guarded.compact_json)


def test_legacy_build_envelope_removes_truncated_json_preview() -> None:
    huge = {"items": ["q" * 500 for _ in range(80)]}
    env = build_envelope(huge, warnings=["w" * 200 for _ in range(5)], max_chars=800)
    serialized = json.dumps(env, ensure_ascii=False, separators=(",", ":"))
    assert env["truncated"] is True
    assert "_truncated_json_preview" not in serialized
    assert len(serialized) <= 800
    assert isinstance(env["data"], dict)


def test_cursor_pagination_roundtrip_and_tamper_rejection() -> None:
    # Exact compatibility with frozen example 07 cursor.
    ex07 = json.loads((EXAMPLES_DIR / "07-paginated-and-truncated-response.json").read_text(encoding="utf-8"))
    ex07_cursor = ex07["pagination"]["next_cursor"]
    tok07 = decode_pagination_cursor(ex07_cursor, expected_snapshot_id=SNAP_ID)
    assert tok07.offset == 2
    assert tok07.snapshot_id == SNAP_ID

    items = [f"item-{i:02d}" for i in range(7)]
    collected: list[str] = []
    cursor: str | None = None
    while True:
        page, meta, _ = paginate_sequence(
            items,
            page_size=3,
            sort_order="item_asc",
            snapshot_id=SNAP_ID,
            cursor=cursor,
            tool="get_sanitized_config",
            scope="all",
        )
        collected.extend(page)
        if not meta.has_more:
            assert meta.next_cursor is None
            break
        assert meta.next_cursor is not None
        cursor = meta.next_cursor
    assert collected == items

    # Tampered/mismatched cursors rejected with ERR_INVALID_CURSOR.
    valid_c = encode_pagination_cursor(3, SNAP_ID, tool="get_sanitized_config", scope="all")
    with pytest.raises(InvalidCursorError):
        decode_pagination_cursor("!!!invalid!!!")
    with pytest.raises(InvalidCursorError):
        decode_pagination_cursor(valid_c, expected_snapshot_id="snap_20261221T130000Z_deadbeef")
    with pytest.raises(InvalidCursorError):
        decode_pagination_cursor(valid_c, expected_tool="get_dsh_topology")
    with pytest.raises(InvalidCursorError):
        decode_pagination_cursor(valid_c, expected_scope="summary")

    # store_index scope allowed for list_snapshots.
    idx_c = encode_pagination_cursor(1, STORE_INDEX_CURSOR_SCOPE, tool="list_snapshots")
    assert decode_pagination_cursor(idx_c, expected_snapshot_id=STORE_INDEX_CURSOR_SCOPE).offset == 1


def test_extreme_escape_inflation_and_long_warnings_stay_within_budget() -> None:
    guard = OutputGuard(max_chars=2_200)
    nasty_val = 'quotes"\\slash\u2028中文字段😀' * 8  # < 256 chars, heavily escaped in JSON
    rows = [_sample_config_row(i, format_val=nasty_val) for i in range(15)]
    page_rows, pag, _ = paginate_sequence(
        rows,
        page_size=15,
        sort_order="canonical_row_path_asc",
        snapshot_id=SNAP_ID,
        tool="get_sanitized_config",
        scope="all",
    )
    warnings = [
        {
            "code": "WARN_UNKNOWN_PLUGIN_DEFAULT_DENY",
            "severity": "warning",
            "component": "bundles_and_packages",
            "logical_target": f"@fictional/plugin-{i}",
            "summary": "Warning payload " + ("x" * 180),
        }
        for i in range(32)
    ]
    data = {
        "scope_resolved": "all",
        "layer_stack": [
            {
                "layer_id": "profile:web:cordis.patch.yml",
                "layer_order": 0,
                "layer_kind": "profile_patch",
                "availability": "present",
            }
        ],
        "rows": page_rows,
        "presets_policy": [],
    }
    guarded = guard.build_tool_response(
        "get_sanitized_config",
        data,
        snapshot=_sample_snapshot_meta(),
        pagination=pag,
        warnings=warnings,
        cursor_context=(SNAP_ID, "all"),
    )
    assert guarded.ok is True
    assert guarded.envelope.truncation.truncated is True
    assert guarded.envelope.truncation.reason == "response_char_budget"
    assert len(guarded.compact_json) <= 2_200
    assert guarded.envelope.truncation.serialized_chars == len(guarded.compact_json)
    assert "_truncated_json_preview" not in guarded.compact_json
    parsed = json.loads(guarded.compact_json)
    GetSanitizedConfigResponse.model_validate(parsed)
    _validate_against_frozen(
        parsed,
        "https://schemas.lunaria-atelier.dev/dsh-inspector-mcp/v0.2.0/mcp-tools.schema.json#/$defs/GetSanitizedConfigResponse",
    )


def test_nested_tool_lists_truncate_by_whole_items() -> None:
    # 1. get_runtime_health truncates nested log_digest.error_groups cleanly.
    rh_guard = OutputGuard(max_chars=1_600)
    rh_data = {
        "availability": "present",
        "processes": {
            "availability": "present",
            "match_status": "verified_running",
            "items": [
                {
                    "pid": 1234,
                    "process_name": "node",
                    "service_unit": "fictional-daemon",
                    "uptime_seconds": 60,
                    "rss_mb": 128.5,
                    "identity_confidence": "launchd_label_verified",
                }
            ],
        },
        "schedules_and_heartbeats": {
            "availability": "uncollected",
            "uncollected_reason": "deferred_v0_3",
            "items": [],
        },
        "log_digest": {
            "availability": "present",
            "raw_logs_exposed": False,
            "error_groups": [
                {
                    "error_category": f"ERR_CAT_{i:02d}",
                    "level": "ERROR",
                    "component": "loader",
                    "count": i + 1,
                    "last_seen_at": "2026-12-21T12:00:00Z",
                }
                for i in range(25)
            ],
        },
    }
    rh_res = rh_guard.build_tool_response(
        "get_runtime_health",
        rh_data,
        snapshot=_sample_snapshot_meta(),
    )
    assert rh_res.ok is True
    assert rh_res.envelope.truncation.truncated is True
    assert rh_res.envelope.truncation.reason == "response_char_budget"
    assert rh_res.serialized_chars == rh_res.envelope.truncation.serialized_chars <= 1_600
    assert rh_res.envelope.data is not None
    assert len(rh_res.envelope.data.log_digest.error_groups) < 25
    assert any(
        "removing" in w.summary for w in rh_res.envelope.warnings if w.code == "WARN_RESPONSE_TRUNCATED"
    )
    _validate_against_frozen(
        json.loads(rh_res.compact_json),
        "https://schemas.lunaria-atelier.dev/dsh-inspector-mcp/v0.2.0/mcp-tools.schema.json#/$defs/GetRuntimeHealthResponse",
    )

    # 2. compare_snapshots truncates nested loader_row_diff.added cleanly.
    diff_raw = json.loads((EXAMPLES_DIR / "06-snapshot-diff-response.json").read_text(encoding="utf-8"))
    diff_data = copy.deepcopy(diff_raw["data"])
    diff_data["loader_row_diff"]["added"] = [f"preset-fictional/row-{i:03d}" for i in range(60)]
    diff_guard = OutputGuard(max_chars=2_800)
    diff_res = diff_guard.build_tool_response(
        "compare_snapshots",
        diff_data,
        snapshot=diff_raw["snapshot"],
    )
    assert diff_res.ok is True
    assert diff_res.envelope.truncation.truncated is True
    assert diff_res.envelope.truncation.reason == "response_char_budget"
    assert diff_res.serialized_chars == diff_res.envelope.truncation.serialized_chars <= 2_800
    assert len(diff_res.envelope.data.loader_row_diff.added) < 60
    _validate_against_frozen(
        json.loads(diff_res.compact_json),
        "https://schemas.lunaria-atelier.dev/dsh-inspector-mcp/v0.2.0/mcp-tools.schema.json#/$defs/CompareSnapshotsResponse",
    )


def test_budget_exceeded_fail_closed_minimal_error_envelope() -> None:
    guard = OutputGuard(max_chars=500)
    data = {
        "scope_resolved": "summary",
        "layer_stack": [
            {
                "layer_id": f"bundle:@fictional/pkg-{i:02d}",
                "layer_order": i,
                "layer_kind": "bundle_patch",
                "availability": "present",
            }
            for i in range(20)
        ],
        "rows": [_sample_config_row(0)],
        "presets_policy": [],
    }
    guarded = guard.build_tool_response(
        "get_sanitized_config",
        data,
        snapshot=_sample_snapshot_meta(),
    )
    assert guarded.ok is False
    assert guarded.envelope.error is not None
    assert guarded.envelope.error.code == "ERR_RESPONSE_BUDGET_EXCEEDED"
    assert len(guarded.compact_json) <= 500
    assert guarded.envelope.truncation.serialized_chars == len(guarded.compact_json)
    parsed = json.loads(guarded.compact_json)
    ResponseEnvelopeBase.model_validate(parsed)
    _validate_against_frozen(
        parsed,
        "https://schemas.lunaria-atelier.dev/dsh-inspector-mcp/v0.2.0/response-envelope.schema.json#/$defs/ResponseEnvelopeBase",
    )


def test_security_regressions_fail_closed_on_canaries_and_exceptions() -> None:
    guard = OutputGuard(max_chars=12_000)

    # 1. default_deny_unknown_plugin smuggling low-entropy password under innocent key.
    row_unknown = _sample_config_row(1)
    row_unknown["whitelisted_config"] = {
        "policy_mode": "default_deny_unknown_plugin",
        "adapter_id": None,
        "availability": "redacted_by_policy",
        "allowed_fields": {"innocent_val": "hunter2"},
        "omitted_key_count": 0,
        "withheld_dynamic_key_count": 0,
    }
    res_unknown = guard.build_tool_response(
        "get_sanitized_config",
        {"scope_resolved": "row:fictional-row-001", "layer_stack": [], "rows": [row_unknown], "presets_policy": []},
        snapshot=_sample_snapshot_meta(),
    )
    assert res_unknown.ok is False
    assert res_unknown.envelope.error is not None
    assert res_unknown.envelope.error.code == "ERR_SECURITY_POLICY_BLOCKED"
    assert "hunter2" not in res_unknown.compact_json

    # 2. High-entropy unlabelled token, vendor sk-, URL userinfo, raw !!js, and host path.
    for label, canary in (
        ("high_entropy", "aB9kL2mN8pQ4rS7tU1vW5xY3zC6dE0fG8hJ2"),
        ("vendor_sk", "sk-fictionalCanarySecretToken1234567890"),
        ("url_userinfo", "https://alice:pwCanary99@example.invalid/api"),
        ("raw_js", "!!js process.env.CANARY_VAL"),
        ("posix_srv", "/srv/fictional_secret/.env"),
        ("win_drive", "X:\\fictional_host\\secret\\.env"),
        ("raw_exc", "PermissionError: denied reading canary_file"),
    ):
        findings = audit_payload_safety({"value": canary})
        assert findings, f"audit_payload_safety missed {label}: {canary}"

        row_leak = _sample_config_row(2, format_val=canary)
        res = guard.build_tool_response(
            "get_sanitized_config",
            {"scope_resolved": "row:fictional-row-002", "layer_stack": [], "rows": [row_leak], "presets_policy": []},
            snapshot=_sample_snapshot_meta(),
        )
        assert res.ok is False, f"OutputGuard unexpectedly passed {label}"
        assert canary not in res.compact_json

    # 3. Raw exception in guard_tool_call MUST NOT leak exception message or path.
    def _boom() -> dict[str, Any]:
        raise PermissionError("Denied opening X:\\fictional_secret\\canary.env sk-canarySecret1234567890")

    res_exc = guard.guard_tool_call("get_dsh_topology", _boom, snapshot=_sample_snapshot_meta())
    assert res_exc.ok is False
    assert res_exc.envelope.error is not None
    assert res_exc.envelope.error.code == "ERR_OUTPUT_GUARD_REJECTED"
    for leak in ("PermissionError", "fictional_secret", "canary.env", "sk-canarySecret"):
        assert leak not in res_exc.compact_json

    # 4. Forbidden process field detected by audit_payload_safety.
    assert audit_payload_safety({"processes": {"items": [{"argv": ["--token=xyz"]}]}})


def test_validate_snapshot_for_persist_accepts_valid_and_rejects_mutated() -> None:
    guard = OutputGuard()
    for fname in ("01-normal-snapshot.json", "02-partial-failure-snapshot.json", "04a-unknown-and-incompatible-snapshot.json"):
        snap_raw = json.loads((EXAMPLES_DIR / fname).read_text(encoding="utf-8"))
        model, compact = guard.validate_snapshot_for_persist(snap_raw)
        assert isinstance(model, ArchitectureSnapshot)
        assert compact

    # Inject a canary secret into an allowed field -> rejected fail-closed.
    bad_snap = json.loads((EXAMPLES_DIR / "01-normal-snapshot.json").read_text(encoding="utf-8"))
    bad_snap["loader_rows"][0]["whitelisted_config"]["allowed_fields"]["format"] = (
        "sk-fictionalPersistCanary1234567890"
    )
    with pytest.raises(OutputGuardError) as exc_info:
        guard.validate_snapshot_for_persist(bad_snap)
    assert exc_info.value.code in {"ERR_OUTPUT_GUARD_REJECTED", "ERR_SECURITY_POLICY_BLOCKED"}

    # Inject a .bak-* evidence path -> rejected fail-closed.
    bad_snap2 = copy.deepcopy(json.loads((EXAMPLES_DIR / "01-normal-snapshot.json").read_text(encoding="utf-8")))
    bad_snap2["components_status"][0]["evidence_sources"].append(
        {"root_alias": "$DSH_PROFILE", "relative_path": "cordis.patch.yml.bak-20261221"}
    )
    with pytest.raises(OutputGuardError):
        guard.validate_snapshot_for_persist(bad_snap2)


def test_cursor_scope_validation_and_decoded_base64_safety_audit() -> None:
    # 1. encode_pagination_cursor rejects unsafe scope values.
    for unsafe_scope in (
        "sk-fictionalSecretToken1234567890",
        "row:sk-fictionalSecretToken1234567890",
        "bundle:/srv/fictional_secret/.env",
        "row:aB9kL2mN8pQ4rS7tU1vW5xY3zC6dE0fG8hJ2",
        "row:foo/../bar",
    ):
        with pytest.raises(InvalidCursorError):
            encode_pagination_cursor(2, SNAP_ID, tool="get_sanitized_config", scope=unsafe_scope)

    # 2. Hand-crafted base64url cursors hiding secrets or extra fields MUST fail safety audit.
    def _craft_cursor(payload: dict[str, Any]) -> str:
        raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")

    crafted_cases = (
        ("raw_secret_scope", {"offset": 2, "snapshot_id": SNAP_ID, "scope": "sk-fictionalSecretToken1234567890"}),
        ("row_secret_scope", {"offset": 2, "snapshot_id": SNAP_ID, "scope": "row:sk-fictionalSecretToken1234567890"}),
        ("path_scope", {"offset": 2, "snapshot_id": SNAP_ID, "scope": "bundle:/srv/fictional_secret/.env"}),
        ("extra_field", {"offset": 2, "snapshot_id": SNAP_ID, "extra": "sk-fictionalSecretToken1234567890"}),
    )
    guard = OutputGuard(max_chars=12_000)
    for label, payload in crafted_cases:
        crafted = _craft_cursor(payload)
        assert audit_payload_safety({"pagination": {"next_cursor": crafted}}), f"missed {label}"
        with pytest.raises(InvalidCursorError):
            decode_pagination_cursor(crafted, expected_snapshot_id=SNAP_ID)

        res = guard.build_tool_response(
            "get_sanitized_config",
            {"scope_resolved": "all", "layer_stack": [], "rows": [], "presets_policy": []},
            snapshot=_sample_snapshot_meta(),
            pagination={
                "page_size": 20,
                "returned_count": 0,
                "total_count": 5,
                "has_more": True,
                "next_cursor": crafted,
                "sort_order": "canonical_row_path_asc",
            },
        )
        assert res.ok is False, f"OutputGuard unexpectedly accepted crafted cursor {label}"
        assert res.envelope.error is not None
        assert res.envelope.error.code == "ERR_SECURITY_POLICY_BLOCKED"
        assert crafted not in res.compact_json
        assert "sk-fictionalSecretToken1234567890" not in res.compact_json
        assert "/srv/fictional_secret/.env" not in res.compact_json


def test_guard_tool_call_and_build_tool_response_fail_closed_on_cyclic_yaml_and_bad_mappings() -> None:
    guard = OutputGuard(max_chars=12_000)

    # 1. Cyclic YAML anchor mapping must NOT escape as RecursionError.
    cyclic_yaml = yaml.safe_load("a: &loop\n  self: *loop\n")
    cyclic_list: list[Any] = []
    cyclic_list.append(cyclic_list)
    deep_dict: dict[str, Any] = {}
    cur = deep_dict
    for _ in range(70):
        nxt: dict[str, Any] = {}
        cur["child"] = nxt
        cur = nxt

    class _ExplodingMapping(Mapping[str, Any]):
        def __getitem__(self, key: str) -> Any:
            raise RuntimeError("PermissionError: /srv/secret/.env")

        def __iter__(self) -> Iterator[str]:
            raise RuntimeError("PermissionError: /srv/secret/.env")

        def __len__(self) -> int:
            return 1

    for bad_payload in (cyclic_yaml, {"rows": cyclic_list}, deep_dict, _ExplodingMapping()):
        res_direct = guard.build_tool_response(
            "get_sanitized_config",
            bad_payload,
            snapshot=_sample_snapshot_meta(),
        )
        assert res_direct.ok is False
        assert res_direct.envelope.error is not None
        assert res_direct.envelope.error.code == "ERR_OUTPUT_GUARD_REJECTED"
        assert len(res_direct.compact_json) <= 12_000
        assert "/srv/secret/.env" not in res_direct.compact_json
        assert "PermissionError" not in res_direct.compact_json

        res_wrapped = guard.guard_tool_call(
            "get_sanitized_config",
            lambda p=bad_payload: p,
            snapshot=_sample_snapshot_meta(),
        )
        assert res_wrapped.ok is False
        assert res_wrapped.envelope.error is not None
        assert res_wrapped.envelope.error.code == "ERR_OUTPUT_GUARD_REJECTED"
        assert len(res_wrapped.compact_json) <= 12_000
        assert "/srv/secret/.env" not in res_wrapped.compact_json

    # 2. Cyclic snapshot metadata must also fail closed without raising.
    cyclic_snap: dict[str, Any] = {"self": None}
    cyclic_snap["self"] = cyclic_snap
    res_bad_snap = guard.build_tool_response(
        "get_sanitized_config",
        {"scope_resolved": "summary", "layer_stack": [], "rows": [], "presets_policy": []},
        snapshot=cyclic_snap,
    )
    assert res_bad_snap.ok is False
    assert res_bad_snap.envelope.error is not None
    assert res_bad_snap.envelope.error.code == "ERR_OUTPUT_GUARD_REJECTED"
    assert res_bad_snap.envelope.snapshot is None

    # 3. validate_snapshot_for_persist raises OutputGuardError rather than RecursionError.
    with pytest.raises(OutputGuardError) as exc_info:
        guard.validate_snapshot_for_persist(cyclic_yaml)
    assert exc_info.value.code == "ERR_OUTPUT_GUARD_REJECTED"

    # 4. Shared non-cyclic YAML anchor (DAG) MUST NOT be rejected as a cycle.
    shared_dag = yaml.safe_load("base: &b\n  format: mermaid\n  max_tokens: 1024\na: *b\n")
    assert audit_payload_safety(shared_dag) == []
    res_dag = guard.build_tool_response(
        "get_sanitized_config",
        {
            "scope_resolved": "summary",
            "layer_stack": [],
            "rows": [_sample_config_row(0, format_val=shared_dag["a"]["format"])],
            "presets_policy": [],
        },
        snapshot=_sample_snapshot_meta(),
    )
    assert res_dag.ok is True


def test_no_workstation_path_or_username_leakage_in_new_files() -> None:
    # Split markers so this test does not self-match.
    forbidden = (
        ("win_drive_z", re.compile(r"(?i)" + "z:" + r"\\")),
        ("win_users", re.compile(r"(?i)" + "c:\\\\" + "us" + "ers" + r"\\")),
        ("mac_users", re.compile("/" + "Us" + "ers/")),
        ("linux_home", re.compile("/" + "ho" + "me/")),
        ("user_marker", re.compile(r"(?i)\b" + "ru" + "na\b")),
        ("host_marker", re.compile(r"(?i)\b" + "or" + "ca\b")),
    )
    targets = [
        *sorted((REPO_ROOT / "src" / "dsh_inspector" / "contracts").rglob("*.py")),
        REPO_ROOT / "src" / "dsh_inspector" / "output_guard.py",
        REPO_ROOT / "src" / "dsh_inspector" / "config.py",
        REPO_ROOT / "src" / "dsh_inspector" / "collectors" / "response.py",
        REPO_ROOT / "docs" / "implementation" / "v0.2.0-phase1-traceability.md",
        REPO_ROOT / "tests" / "test_v2_contracts_and_schemas.py",
        REPO_ROOT / "tests" / "test_v2_config_split.py",
        REPO_ROOT / "tests" / "test_v2_output_guard.py",
    ]
    hits: list[str] = []
    for path in targets:
        text = path.read_text(encoding="utf-8")
        for lineno, line in enumerate(text.splitlines(), start=1):
            for label, pat in forbidden:
                if pat.search(line):
                    hits.append(f"{path.relative_to(REPO_ROOT).as_posix()}:{lineno} ({label})")
    assert not hits, f"Workstation leakage detected: {hits}"
