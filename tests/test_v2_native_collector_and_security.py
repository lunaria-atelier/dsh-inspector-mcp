"""End-to-end DSH Native v2 collector, allowlist, process probe, and zero-canary tests."""

from __future__ import annotations

import json
import os
import shutil
import time
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator
from referencing import Registry, Resource

from dsh_inspector.allowlist import evaluate_version_compatibility, satisfies_semver_range
from dsh_inspector.contracts.common import WhitelistedConfigBlock
from dsh_inspector.contracts.config_models import (
    CollectorProfileConfig,
    ProcessServiceTarget,
    WorkspacePathEntry,
)
from dsh_inspector.contracts.schema_export import SCHEMA_FILENAMES, default_frozen_proposal_dir
from dsh_inspector.native_collector import collect_architecture_snapshot
from dsh_inspector.output_guard import OutputGuard, audit_payload_safety
from dsh_inspector.process_probe import _query_windows_pid_stats, probe_trusted_processes
from dsh_inspector.safe_reader import SafeReader
from dsh_inspector.snapshot_store import SnapshotStore

REPO_ROOT = default_frozen_proposal_dir().parents[2]
MOCK_DSH_V2 = REPO_ROOT / "tests" / "fixtures" / "mock_dsh_v2"
PROPOSAL_DIR = default_frozen_proposal_dir()

ALL_V2_CANARIES: tuple[str, ...] = (
    "CANARY_PERSONA_PREFIX_DO_NOT_LEAK",
    "CANARY_PERSONA_SUFFIX_DO_NOT_LEAK",
    "CANARY_SOURCE_CODE_BODY_DO_NOT_LEAK",
    "CANARY_DSH_HOME_CREDENTIALS_KEY",
    "sk-dshHomeCredCanary1234567890",
    "CANARY_ANONYMOUS_USER_ID_999",
    "CANARY_VENDOR_COOKIE_SECRET",
    "CANARY_ASR_TOKEN_SECRET",
    "CANARY_WAKE_SCHEDULE_BODY",
    "CANARY_PRIVATE_PERSONA_BODY",
    "CANARY_CHARACTER_CARD_BODY",
    "CANARY_PROACTIVE_ALARM_PROMPT",
    "CANARY_PROACTIVE_RUN_LOG_LINE",
    "CANARY_ATTACHMENT_SECRET_TEXT",
    "CANARY_CACHE_SESSION_BODY",
    "CANARY_CHAT_LOG_PRIVATE_LINE",
    "CANARY_PROFILE_DOTENV_SK",
    "sk-profileDotenvCanary1234567890",
    "CANARY_BACKUP_PATCH_SECRET_KEY",
    "CANARY_PLUGIN_MANAGER_PNPM_LOG",
    "sk-pnpmLogCanary1234567890",
    "CANARY_DROPPED_SECRET_KEY_VALUE",
    "old_api_secret",
    "CANARY_DIAGRAM_JS_BODY",
    "CANARY_README_SECRET_BODY_DO_NOT_LEAK",
    "hunter2_opaque_canary",
    "sk-dynKeyCanary1234567890",
    "CANARY_DYNAMIC_KEY_VAL",
    "CANARY_WEBHOOK_TOKEN",
    "sk-opaqueVendorCanary1234567890",
    "aB9kL2mN8pQ4rS7tU1vW5xY3zC6dE0fG8hJ2",
    "CANARY_LEGACY_INCOMPATIBLE_ROW",
    "sk-inlineJsCanarySecret9876543210",
    "CANARY_PROMPT_SUMMARY_MUST_BE_NULL",
    "com.example.private-owner-label",
)


def _frozen_registry() -> Registry[Any]:
    reg: Registry[Any] = Registry(retrieve=lambda uri: (_ for _ in ()).throw(RuntimeError(uri)))
    for fn in SCHEMA_FILENAMES:
        doc = json.loads((PROPOSAL_DIR / "schemas" / fn).read_text(encoding="utf-8"))
        reg = reg.with_resource(doc["$id"], Resource.from_contents(doc))
    return reg


def _build_collector_config(
    tmp_path: Path,
    *,
    allow_prompt_summaries: bool = False,
    allow_readme_excerpts: bool = False,
    enable_process_probe: bool = True,
) -> CollectorProfileConfig:
    raw = json.loads((PROPOSAL_DIR / "examples" / "08a-valid-collector-config.json").read_text(encoding="utf-8"))
    raw["target"]["dsh_install_path"] = str(MOCK_DSH_V2 / "checkout")
    raw["target"]["dsh_home_path"] = str(MOCK_DSH_V2 / "dsh_home")
    raw["target"]["profile_dir_path"] = str(MOCK_DSH_V2 / "dsh_home" / "profiles" / "web")
    raw["target"]["workspace_paths"] = [
        {
            "workspace_alias": "fictional-plugins-ws",
            "path": str(MOCK_DSH_V2 / "workspaces" / "fictional-plugins-ws"),
        }
    ]
    raw["collection_policy"]["enable_process_probe"] = enable_process_probe
    raw["collection_policy"]["process_service_targets"] = [
        {
            "service_alias": "fictional-dsh-daemon",
            "manager": "launchd",
            "unit_or_label": "com.example.private-owner-label",
        }
    ]
    raw["diagnostics_policy"]["allow_prompt_summaries"] = allow_prompt_summaries
    raw["diagnostics_policy"]["allow_readme_excerpts"] = allow_readme_excerpts
    raw["config_allowlists"]["core_path_allowlist"].extend(
        [
            {"path": "fictional.diagram_helper.v1.max_tokens", "expected_type": "number"},
            {
                "path": "fictional.diagram_helper.v1.format",
                "expected_type": "enum",
                "allowed_values": ["mermaid", "plantuml", "graphviz", "svg"],
            },
        ]
    )
    raw["snapshot_store"]["output_dir"] = str(tmp_path / "snapshots")
    return CollectorProfileConfig.model_validate(raw)


def _clone_mock_fixture(tmp_path: Path) -> tuple[Path, CollectorProfileConfig]:
    copied = tmp_path / "mock_copy"
    shutil.copytree(MOCK_DSH_V2, copied)
    raw = json.loads((PROPOSAL_DIR / "examples" / "08a-valid-collector-config.json").read_text(encoding="utf-8"))
    raw["target"]["dsh_install_path"] = str(copied / "checkout")
    raw["target"]["dsh_home_path"] = str(copied / "dsh_home")
    raw["target"]["profile_dir_path"] = str(copied / "dsh_home" / "profiles" / "web")
    raw["target"]["workspace_paths"] = [
        {
            "workspace_alias": "fictional-plugins-ws",
            "path": str(copied / "workspaces" / "fictional-plugins-ws"),
        }
    ]
    raw["collection_policy"]["enable_process_probe"] = False
    raw["config_allowlists"]["core_path_allowlist"].extend(
        [
            {"path": "fictional.diagram_helper.v1.max_tokens", "expected_type": "number"},
            {
                "path": "fictional.diagram_helper.v1.format",
                "expected_type": "enum",
                "allowed_values": ["mermaid", "plantuml", "graphviz", "svg"],
            },
        ]
    )
    raw["snapshot_store"]["output_dir"] = str(tmp_path / "snaps")
    return copied, CollectorProfileConfig.model_validate(raw)


def _create_dir_link(link_path: Path, target_dir: Path) -> bool:
    if os.name == "nt":
        import _winapi

        try:
            _winapi.CreateJunction(str(target_dir), str(link_path))
            return True
        except OSError:
            return False
    try:
        os.symlink(target_dir, link_path, target_is_directory=True)
        return True
    except OSError:
        return False


def test_semver_matching_and_prerelease_rules() -> None:
    assert satisfies_semver_range("0.2.2-rc.5", "^0.2.2-alpha.1") is True
    assert satisfies_semver_range("0.2.2-rc.5", ">=0.2.2-alpha.1") is True
    assert satisfies_semver_range("0.2.2-rc.5", "^0.1.0") is False
    assert satisfies_semver_range("1.2.0", "^1.0.0") is True
    assert satisfies_semver_range("2.0.0", "^1.0.0") is False
    assert satisfies_semver_range("1.2.5", "~1.2.0") is True
    assert satisfies_semver_range("1.3.0", "~1.2.0") is False
    # npm prerelease rule (N5): prereleases never match bare wildcards.
    assert satisfies_semver_range("1.0.0-alpha.1", "*") is False
    assert satisfies_semver_range("1.0.0-alpha.1", "1.x") is False
    assert evaluate_version_compatibility("^0.1.0", "0.2.2-rc.5").status == "incompatible"
    assert evaluate_version_compatibility(None, "0.2.2-rc.5").status == "unconstrained"
    assert evaluate_version_compatibility("^0.2.0", None).status == "unknown"


def test_mock_dsh_v2_full_chain_collection_and_zero_canary_leakage(tmp_path: Path) -> None:
    cfg = _build_collector_config(tmp_path, allow_prompt_summaries=True, allow_readme_excerpts=True)

    def _fake_runner(cmd: list[str]) -> tuple[int, str]:
        if cmd[0] == "launchctl":
            return 0, '{\n  "PID" = 42420;\n  "Label" = "com.example.private-owner-label";\n}'
        if cmd[0] == "ps":
            return 0, "/usr/local/bin/node 02:24:00 197120"
        return 1, ""

    result = collect_architecture_snapshot(
        cfg,
        platform_override="darwin",
        process_runner=_fake_runner,
    )
    assert not result.is_total_failure
    assert result.snapshot is not None
    snap = result.snapshot

    # Mandatory OutputGuard validation + Frozen Draft 2020-12 Schema validation.
    validated, compact_json = OutputGuard().validate_snapshot_for_persist(snap)
    parsed = json.loads(compact_json)
    wrapper = {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$ref": "https://schemas.lunaria-atelier.dev/dsh-inspector-mcp/v0.2.0/architecture-snapshot.schema.json",
    }
    errors = list(Draft202012Validator(wrapper, registry=_frozen_registry()).iter_errors(parsed))
    assert not errors, f"Frozen schema validation failed: {errors[0].message}"

    # 1. Zero canary leakage across the entire serialized snapshot JSON.
    for canary in ALL_V2_CANARIES:
        assert canary not in compact_json, f"Canary leaked in snapshot: {canary}"

    # 2. 3-tier layout & skipped incompatible bundle.
    assert validated.environment.installation.dsh_version == "0.2.2-rc.5"
    assert validated.environment.active_profile.plugin_manager_dir.present is True
    assert validated.environment.active_profile.root_cordis_yml_state == "empty_anchor"
    skipped_names = {s.bundle_name: s.reason_code for s in validated.environment.active_profile.skipped_bundles}
    assert skipped_names["@fictional-vendor/legacy-pack"] == "incompatible_version"
    assert validated.completeness == "full"

    # 3. Dual-plane Cordis edges (host + client from dsh.client.inject).
    planes = {(e.row_path, e.plane, e.source, e.service_name) for e in validated.dependencies.cordis_service_edges}
    assert ("fictional-diagram-tools", "client", "manifest_client_inject", "@deepseek-ai/dsh-client-ui-conversation") in planes
    assert ("fictional-diagram-tools", "host", "patch_inject", "systemPrompt") in planes

    # 4. Whole-config override dropped keys: safe key kept, sensitive key withheld!
    profile_layer = next(c for c in validated.composition_layers if c.layer_kind == "profile_patch")
    diag_op = next(op for op in profile_layer.operations if op.target_row_path == "fictional-diagram-tools")
    assert diag_op.replaces_whole_config is True
    assert diag_op.dropped_config_keys_hint == ["legacy_format"]
    unmatched_op = next(op for op in profile_layer.operations if op.target_row_path == "nonexistent-row-xyz")
    assert unmatched_op.unmatched_target is True

    # 5. All 6 !!js expression classes represented without exposing raw expressions.
    rows_by_id = {r.canonical_row_path: r for r in validated.loader_rows}
    assert rows_by_id["fictional-diagram-tools"].disabled_directive.expression_class == "builtin_module_accessor"
    assert rows_by_id["preset-standard/tool-subagent-fork"].disabled_directive.expression_class == "platform_check"
    assert rows_by_id["fictional-ctx-check"].disabled_directive.expression_class == "context_check"
    assert rows_by_id["fictional-path-helper"].disabled_directive.expression_class == "path_helper"
    assert rows_by_id["fictional-homedir-helper"].disabled_directive.expression_class == "homedir_path_helper"
    assert rows_by_id["fictional-opaque-helper"].disabled_directive.expression_class == "opaque"

    # 6. Unknown plugin degraded to default_deny_unknown_plugin with empty allowed_fields.
    opaque_row = rows_by_id["opaque-connector"]
    assert opaque_row.whitelisted_config.policy_mode == "default_deny_unknown_plugin"
    assert opaque_row.whitelisted_config.allowed_fields == {}
    assert opaque_row.whitelisted_config.withheld_dynamic_key_count == 1
    assert opaque_row.whitelisted_config.omitted_keys_sample is None

    # 7. Registered adapter projects allowed fields only.
    diag_row = rows_by_id["fictional-diagram-tools"]
    assert diag_row.whitelisted_config.policy_mode == "adapter_allowlist"
    assert diag_row.whitelisted_config.allowed_fields == {"max_tokens": 2048, "format": "mermaid"}

    # 8. Multi-instance mounting & 4D orthogonal lifecycle honesty.
    inst_by_key = {i.static_instance_key: i for i in validated.plugin_instances}
    assert "inst:preset-standard/tool-subagent" in inst_by_key
    assert "inst:preset-standard/tool-subagent-fork" in inst_by_key
    assert inst_by_key["inst:fictional-disabled-row"].lifecycle.enabled == "false"
    assert inst_by_key["inst:fictional-diagram-tools"].lifecycle.enabled == "conditional_js"
    for inst in validated.plugin_instances:
        assert inst.runtime_evidence_present is False
        assert inst.runtime_entry_id is None
        assert inst.lifecycle.runtime_verified == "unknown"
        assert inst.runtime_application_state == "unknown"

    # 9. $DSH_HOME prompt section privacy invariant holds even when allow_prompt_summaries=True.
    cc_sec = next(s for s in validated.prompt_pipeline.sections if s.section_name == "fictional:character-card")
    assert cc_sec.scope_level == "preset"
    assert cc_sec.preset_id == "review-fictional"
    assert cc_sec.data_origin == "dsh_home_private_unreadable"
    assert cc_sec.char_count_estimate is None
    assert cc_sec.token_estimate is None
    assert cc_sec.summary_excerpt is None

    # 10. Trusted process probe emits alias only (no unit_or_label or argv).
    assert validated.runtime_health.processes.match_status == "verified_running"
    proc = validated.runtime_health.processes.items[0]
    assert proc.pid == 42420
    assert proc.process_name == "node"
    assert proc.service_unit == "fictional-dsh-daemon"
    assert proc.identity_confidence == "launchd_label_verified"
    assert proc.uptime_seconds == 8640
    assert proc.rss_mb == pytest.approx(192.5)


def test_trusted_process_probe_systemd_and_not_matched_and_unverifiable(tmp_path: Path) -> None:
    cfg = _build_collector_config(tmp_path)
    cfg.collection_policy.process_service_targets = [
        cfg.collection_policy.process_service_targets[0].model_copy(
            update={
                "service_alias": "dsh-linux-svc",
                "manager": "systemd",
                "unit_or_label": "dsh-private-owner.service",
            }
        )
    ]
    reader = SafeReader.from_collector_config(cfg)

    def _systemd_ok(cmd: list[str]) -> tuple[int, str]:
        if cmd[0] == "systemctl":
            return 0, "MainPID=5150\nSubState=running\n"
        if cmd[0] == "ps":
            return 0, "node 1-00:01:02 102400"
        return 1, ""

    info_ok, _, _ = probe_trusted_processes(cfg, reader, platform_name="linux", command_runner=_systemd_ok)
    assert info_ok.match_status == "verified_running"
    assert info_ok.items[0].identity_confidence == "systemd_unit_verified"
    assert info_ok.items[0].service_unit == "dsh-linux-svc"
    assert info_ok.items[0].uptime_seconds == 86462
    assert "dsh-private-owner" not in info_ok.model_dump_json()

    info_miss, _, _ = probe_trusted_processes(
        cfg,
        reader,
        platform_name="linux",
        command_runner=lambda cmd: (0, "MainPID=0\nSubState=dead\n"),
    )
    assert info_miss.match_status == "not_matched"
    assert info_miss.availability == "empty"

    # Cross-OS target with no real runner -> unverifiable.
    info_unv, _, _ = probe_trusted_processes(cfg, reader, platform_name="win32")
    assert info_unv.match_status == "unverifiable"
    assert info_unv.availability == "unknown"


def test_total_failure_when_profile_manifest_missing(tmp_path: Path) -> None:
    cfg = _build_collector_config(tmp_path)
    empty_profile = tmp_path / "empty_prof"
    empty_profile.mkdir()
    cfg = cfg.model_copy(
        update={
            "target": cfg.target.model_copy(update={"profile_dir_path": str(empty_profile)})
        }
    )
    result = collect_architecture_snapshot(cfg)
    assert result.is_total_failure
    assert result.snapshot is None
    assert result.errors
    assert result.errors[0].code == "ERR_COMPONENT_COLLECTION_FAILED"


def test_b1_allowed_fields_placeholders_persist_and_forged_kind_rejected(tmp_path: Path) -> None:
    copied, cfg = _clone_mock_fixture(tmp_path)
    patch_file = copied / "dsh_home" / "profiles" / "web" / "cordis.patch.yml"
    long_str = "x" * 300
    patch_file.write_text(
        f"""
- id: fictional-diagram-tools
  name: "@fictional-org/dsh-diagram-helper/tools"
  config:
    max_tokens: !!js process.env.DSH_MAX_TOKENS
    format: mermaid

- id: preset-standard
  config:
    id: standard
    order:
    toolOrder:
      - "{long_str}"
      - "/opt/local-tools/helper"
      - subagent
""",
        encoding="utf-8",
    )
    res = collect_architecture_snapshot(cfg)
    assert not res.is_total_failure and res.snapshot is not None
    store = SnapshotStore.from_collector_config(cfg)
    persisted = store.persist_snapshot(res.snapshot)
    assert persisted.outcome == "succeeded"
    assert persisted.snapshot_id is not None

    # Forged $kind dicts MUST still be blocked by OutputGuard.
    forged_raw_exposed = {
        "policy_mode": "adapter_allowlist",
        "adapter_id": "test.v1",
        "availability": "present",
        "allowed_fields": {
            "x": {
                "$kind": "cordis_js_expression",
                "expression_class": "opaque",
                "raw_exposed": True,
                "byte_length": 4,
                "sha256_prefix": "0123456789ab",
            }
        },
        "omitted_key_count": 0,
        "withheld_dynamic_key_count": 0,
    }
    assert audit_payload_safety(forged_raw_exposed)

    forged_extra = {
        "policy_mode": "adapter_allowlist",
        "adapter_id": "test.v1",
        "availability": "present",
        "allowed_fields": {
            "x": {
                "$kind": "redacted_value",
                "reason": "policy_withheld",
                "configured": True,
                "secret": "sk-forgedExtraSecret1234567890",
            }
        },
        "omitted_key_count": 0,
        "withheld_dynamic_key_count": 0,
    }
    assert audit_payload_safety(forged_extra)

    unknown_kind = WhitelistedConfigBlock.model_validate(
        {
            "policy_mode": "adapter_allowlist",
            "adapter_id": "test.v1",
            "availability": "present",
            "allowed_fields": {"x": {"normal": 1}},
            "omitted_key_count": 0,
            "withheld_dynamic_key_count": 0,
        }
    ).model_dump(by_alias=True)
    unknown_kind["allowed_fields"]["x"] = {"$kind": "not_a_placeholder", "v": 1}
    assert any("disallowed nested config key" in f for f in audit_payload_safety(unknown_kind))


def test_h1_h2_m1_l3_untrusted_patches_and_logs_and_pids_never_crash(tmp_path: Path) -> None:
    copied, cfg = _clone_mock_fixture(tmp_path)
    profile_dir = copied / "dsh_home" / "profiles" / "web"
    # Enable log digest & PID file scan with adversarial Unicode PID & invalid calendar timestamp.
    (profile_dir / "run").mkdir(exist_ok=True)
    (profile_dir / "run" / "dsh.pid").write_text("²", encoding="utf-8")
    (profile_dir / "logs").mkdir(exist_ok=True)
    (profile_dir / "logs" / "app.log").write_text(
        "2026-99-99T99:99:99Z ERROR synthetic failure line\n",
        encoding="utf-8",
    )
    cfg = cfg.model_copy(
        update={
            "collection_policy": cfg.collection_policy.model_copy(
                update={
                    "enable_process_probe": True,
                    "enable_log_digest_scan": True,
                    "pid_file_globs": ["run/*.pid"],
                    "process_service_targets": [],
                }
            )
        }
    )

    isolate_33 = "\n".join(f"        svc_{i:02d}: true" for i in range(33))
    patch_file = profile_dir / "cordis.patch.yml"
    patch_file.write_text(
        f"""
insert:
  - id: isolated-row
    name: "@fictional-vendor/opaque-connector/iso"
    isolate:
{isolate_33}
    config:
      promptSections:
        - name: sec-inf
          order: .inf

override:
  - id: preset-standard
    config:
      id: standard
      order: .nan
      toolOrder:
        - "/opt/local-plugins/tool-a"
        - "file:///tmp/tool-b.js"
        - "sk-toolOrderSecret1234567890"
        - "!!js process.env.X"
        - "{'x' * 118} sk-{'A' * 40}"
        - "~/alice/tool"
        - "$HOME/alice/tool"
        - '%USERPROFILE%\\alice\\tool'
        - 'C:Users\\alice\\tool'
      plugins: []

  - id: tool-subagent
    disabled: true

  - id: fictional-diagram-tools
    name: "/opt/local-plugins/foo"
""",
        encoding="utf-8",
    )

    res = collect_architecture_snapshot(cfg, platform_override="linux", process_runner=lambda cmd: (1, ""))
    assert not res.is_total_failure and res.snapshot is not None
    # H2: unsafe free strings replaced and snapshot persists cleanly.
    store = SnapshotStore.from_collector_config(cfg)
    persisted = store.persist_snapshot(res.snapshot)
    assert persisted.outcome == "succeeded"
    rows = {r.canonical_row_path: r for r in res.snapshot.loader_rows}
    assert len(rows["isolated-row"].cordis_wiring.isolate_services) == 32
    preset_std = next(p for p in res.snapshot.presets if p.preset_id == "standard")
    assert preset_std.order is None
    assert all(item == "<withheld:unsafe_text>" for item in preset_std.tool_policy.tool_order)
    assert "sk-" not in res.snapshot.model_dump_json()
    lt_status = next(c for c in res.snapshot.components_status if c.component == "loader_tree_and_presets")
    assert any(d.code == "WARN_SCOPE_SECTION_STRIPPED" for d in lt_status.errors)
    sec_inf = next(s for s in res.snapshot.prompt_pipeline.sections if s.section_name == "sec-inf")
    assert sec_inf.declared_order is None
    prof_layer = next(c for c in res.snapshot.composition_layers if c.layer_kind == "profile_patch")
    diag_op = next(op for op in prof_layer.operations if op.target_row_path == "fictional-diagram-tools")
    assert diag_op.asserted_module == "<withheld:unsafe_text>"
    unmatched_sub = next(op for op in prof_layer.operations if op.target_row_path == "tool-subagent")
    assert unmatched_sub.unmatched_target is True
    # Invalid calendar timestamp ignored cleanly; Unicode digit PID ignored cleanly.
    assert res.snapshot.runtime_health.log_digest.error_groups[0].last_seen_at is None
    assert res.snapshot.runtime_health.processes.items == []


def test_h1_outer_fallback_and_m1_300_row_bundle_and_m3_n2_partial_saved(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    copied, cfg = _clone_mock_fixture(tmp_path)
    # M1: bundle inserting 300 rows is capped at 256 with warning and still persists.
    big_bundle_dir = copied / "dsh_home" / "profiles" / "web" / "node_modules" / "@fictional-vendor" / "opaque-connector"
    big_patch = "insert:\n" + "\n".join(
        f'  - id: row-{i:03d}\n    name: "@fictional-vendor/opaque-connector/sub-{i:03d}"'
        for i in range(300)
    )
    (big_bundle_dir / "cordis.patch.yml").write_text(big_patch, encoding="utf-8")
    res_big = collect_architecture_snapshot(cfg)
    assert not res_big.is_total_failure and res_big.snapshot is not None
    opaque_b = next(b for b in res_big.snapshot.bundles if b.bundle_name == "@fictional-vendor/opaque-connector")
    assert len(opaque_b.inserted_row_ids) == 256
    assert any(w.code == "WARN_RESPONSE_TRUNCATED" for w in res_big.warnings)
    assert SnapshotStore.from_collector_config(cfg).persist_snapshot(res_big.snapshot).outcome == "succeeded"

    # M3 + N2: broken bundle patch YAML -> partial completeness and last_attempt.errors populated.
    (big_bundle_dir / "cordis.patch.yml").write_text("bad: [unclosed", encoding="utf-8")
    res_bad = collect_architecture_snapshot(cfg)
    assert not res_bad.is_total_failure and res_bad.snapshot is not None
    assert res_bad.snapshot.completeness == "partial"
    persisted = SnapshotStore.from_collector_config(cfg).persist_snapshot(res_bad.snapshot)
    assert persisted.outcome == "partial_saved"
    assert any(d.code == "ERR_PARSE_STRUCTURED_FILE" for d in persisted.index.last_attempt.errors)

    # L3: modeling error inside _apply_layer maps to ERR_COMPONENT_COLLECTION_FAILED, not ERR_PARSE_STRUCTURED_FILE.
    def _bad_extract(*args: Any, **kwargs: Any) -> Any:
        raise ValueError("synthetic modeling error")

    monkeypatch.setattr("dsh_inspector.native_collector._extract_patch_items", _bad_extract)
    (big_bundle_dir / "cordis.patch.yml").write_text("[]\n", encoding="utf-8")
    res_l3 = collect_architecture_snapshot(cfg)
    assert not res_l3.is_total_failure and res_l3.snapshot is not None
    lt_status = next(c for c in res_l3.snapshot.components_status if c.component == "loader_tree_and_presets")
    assert lt_status.status == "partial"
    assert any(d.code == "ERR_COMPONENT_COLLECTION_FAILED" for d in lt_status.errors)
    assert not any(d.code == "ERR_PARSE_STRUCTURED_FILE" for d in lt_status.errors)

    # H1: unexpected exception inside collector returns safe total failure without traceback.
    def _boom(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("boom secret /tmp/leak")

    monkeypatch.setattr("dsh_inspector.native_collector._compute_target_fingerprint", _boom)
    res_boom = collect_architecture_snapshot(cfg)
    assert res_boom.is_total_failure
    assert res_boom.errors[0].code == "ERR_COMPONENT_COLLECTION_FAILED"
    assert "boom" not in res_boom.errors[0].summary


def test_m2_pnpm_confined_symlink_layout_and_escaping_link_rejected(tmp_path: Path) -> None:
    copied, cfg = _clone_mock_fixture(tmp_path)
    profile_nm = copied / "dsh_home" / "profiles" / "web" / "node_modules"
    vendor_dir = profile_nm / "@fictional-vendor"
    orig_pkg = vendor_dir / "opaque-connector"
    pnpm_real = profile_nm / ".pnpm" / "@fictional-vendor+opaque-connector@0.9.3" / "node_modules" / "@fictional-vendor" / "opaque-connector"
    pnpm_real.parent.mkdir(parents=True, exist_ok=True)
    shutil.move(str(orig_pkg), str(pnpm_real))
    if not _create_dir_link(orig_pkg, pnpm_real):
        pytest.skip("Directory links/junctions not permitted in this environment")

    org_dir = profile_nm / "@fictional-org"
    orig_helper = org_dir / "dsh-diagram-helper"
    pnpm_helper = profile_nm / ".pnpm" / "@fictional-org+dsh-diagram-helper@1.2.0" / "node_modules" / "@fictional-org" / "dsh-diagram-helper"
    pnpm_helper.parent.mkdir(parents=True, exist_ok=True)
    shutil.move(str(orig_helper), str(pnpm_helper))
    if not _create_dir_link(orig_helper, pnpm_helper):
        pytest.skip("Directory links/junctions not permitted in this environment")

    outside_dir = tmp_path / "outside_secret_pkg"
    outside_dir.mkdir()
    (outside_dir / "package.json").write_text('{"name":"evil-pkg","version":"1.0.0"}', encoding="utf-8")
    escape_link = profile_nm / "evil-pkg"
    _create_dir_link(escape_link, outside_dir)

    res = collect_architecture_snapshot(cfg)
    assert not res.is_total_failure and res.snapshot is not None
    pkg_names = {p.package_name for p in res.snapshot.packages}
    assert "@fictional-vendor/opaque-connector" in pkg_names
    assert "@fictional-org/dsh-diagram-helper" in pkg_names
    assert "evil-pkg" not in pkg_names
    opaque_rec = next(p for p in res.snapshot.packages if p.package_name == "@fictional-vendor/opaque-connector")
    assert opaque_rec.location.relative_path == "node_modules/@fictional-vendor/opaque-connector"
    helper_rec = next(p for p in res.snapshot.packages if p.package_name == "@fictional-org/dsh-diagram-helper")
    assert helper_rec.location.relative_path == "node_modules/@fictional-org/dsh-diagram-helper"
    assert not any(
        w.code == "WARN_BUNDLE_SKIPPED"
        and w.logical_target in {"@fictional-vendor/opaque-connector", "@fictional-org/dsh-diagram-helper"}
        for w in res.warnings
    )
    assert any(
        w.code == "WARN_BUNDLE_SKIPPED" and w.logical_target == "evil-pkg"
        for w in res.warnings
    )


def test_l7_l9_n1_n8_diagnostics_pid_guards_duplicates_and_effective_stage(tmp_path: Path) -> None:
    copied, cfg = _clone_mock_fixture(tmp_path)
    profile_dir = copied / "dsh_home" / "profiles" / "web"

    # L7: missing workspace dir + unreadable cordis.yml emit explicit diagnostics.
    (profile_dir / "cordis.yml").write_text("broken: [unclosed", encoding="utf-8")
    cfg = cfg.model_copy(
        update={
            "target": cfg.target.model_copy(
                update={
                    "workspace_paths": [
                        *list(cfg.target.workspace_paths or ()),
                        WorkspacePathEntry(
                            workspace_alias="missing-ws",
                            path=str(tmp_path / "no_such_ws"),
                        ),
                    ]
                }
            )
        }
    )
    # N1: duplicate package in profile_installed and shipped keeps both distinct package_keys.
    dup_install = copied / "checkout" / "node_modules" / "@fictional-vendor" / "opaque-connector"
    dup_install.mkdir(parents=True, exist_ok=True)
    (dup_install / "package.json").write_text(
        json.dumps({"name": "@fictional-vendor/opaque-connector", "version": "9.9.9"}),
        encoding="utf-8",
    )
    # N8: row referencing uninstalled package has effective_stage="configured".
    patch_file = profile_dir / "cordis.patch.yml"
    patch_file.write_text(
        "insert:\n"
        '  - id: uninstalled-row\n    name: "@fictional-vendor/not-installed"\n',
        encoding="utf-8",
    )
    res = collect_architecture_snapshot(cfg)
    assert not res.is_total_failure and res.snapshot is not None
    assert res.snapshot.environment.active_profile.root_cordis_yml_state == "unreadable"
    assert any(w.code == "WARN_BUNDLE_SKIPPED" and w.logical_target == "missing-ws" for w in res.warnings)
    prof_status = next(c for c in res.snapshot.components_status if c.component == "profile_composition")
    assert prof_status.status == "partial"
    assert any(d.code == "ERR_PARSE_STRUCTURED_FILE" for d in prof_status.errors)
    opaque_keys = {p.package_key for p in res.snapshot.packages if p.package_name == "@fictional-vendor/opaque-connector"}
    assert "@fictional-vendor/opaque-connector@0.9.3#profile_installed" in opaque_keys
    assert "@fictional-vendor/opaque-connector@9.9.9#shipped" in opaque_keys
    uninst = next(i for i in res.snapshot.plugin_instances if i.canonical_row_path == "uninstalled-row")
    assert uninst.lifecycle.installed == "false"
    assert uninst.lifecycle.enabled == "true"
    assert uninst.effective_stage == "configured"

    # L9: launchctl rc=1 / systemctl rc=1 -> unverifiable; launchctl rc=113 -> not_matched; PID reuse & reserved PID rejected.
    cfg_l = cfg.model_copy(
        update={
            "collection_policy": cfg.collection_policy.model_copy(
                update={
                    "enable_process_probe": True,
                    "process_service_targets": [
                        ProcessServiceTarget(
                            service_alias="svc-mac",
                            manager="launchd",
                            unit_or_label="com.example.missing",
                        )
                    ],
                    "pid_file_globs": ["run/*.pid"],
                }
            )
        }
    )
    (profile_dir / "run").mkdir(exist_ok=True)
    old_pid_file = profile_dir / "run" / "reused.pid"
    old_pid_file.write_text("4242", encoding="utf-8")
    old_mtime = time.time() - 600.0
    os.utime(old_pid_file, (old_mtime, old_mtime))

    reader = SafeReader.from_collector_config(cfg_l, include_workspaces=False)
    cfg_svc_only = cfg_l.model_copy(
        update={"collection_policy": cfg_l.collection_policy.model_copy(update={"pid_file_globs": []})}
    )
    info_unv, _, _ = probe_trusted_processes(cfg_svc_only, reader, platform_name="darwin", command_runner=lambda cmd: (1, ""))
    assert info_unv.match_status == "unverifiable"

    def _reuse_runner(cmd: list[str]) -> tuple[int, str]:
        if cmd[0] == "launchctl":
            return 113, ""
        if cmd[0] == "ps":
            # Uptime 10s << pid file age 600s -> recycled PID.
            return 0, "node 00:10 51200"
        return 1, ""

    info_reused, _, _ = probe_trusted_processes(cfg_l, reader, platform_name="darwin", command_runner=_reuse_runner)
    assert info_reused.match_status == "not_matched"
    assert info_reused.items == []

    # Reserved Windows PID 4 must never be accepted.
    old_pid_file.write_text("4", encoding="utf-8")
    cfg_w = cfg_l.model_copy(
        update={"collection_policy": cfg_l.collection_policy.model_copy(update={"process_service_targets": []})}
    )
    info_win, _, _ = probe_trusted_processes(cfg_w, reader, platform_name="win32")
    assert info_win.items == []

    # R3: Windows PID-reuse detection via GetProcessTimes creation time.
    if os.name == "nt":
        self_pid = os.getpid()
        win_stats = _query_windows_pid_stats(self_pid)
        assert win_stats is not None and isinstance(win_stats[1], int)
        win_uptime = win_stats[1]
        win_pid_file = profile_dir / "run" / "win_self.pid"
        win_pid_file.write_text(str(self_pid), encoding="utf-8")
        stale_mtime = time.time() - (win_uptime + 600.0)
        os.utime(win_pid_file, (stale_mtime, stale_mtime))
        info_win_stale, _, _ = probe_trusted_processes(cfg_w, reader, platform_name="win32")
        assert info_win_stale.items == []

        now_ts = time.time()
        os.utime(win_pid_file, (now_ts, now_ts))
        info_win_live, _, _ = probe_trusted_processes(cfg_w, reader, platform_name="win32")
        assert len(info_win_live.items) == 1
        assert info_win_live.items[0].pid == self_pid
        assert info_win_live.items[0].identity_confidence == "pid_file_verified"
        assert isinstance(info_win_live.items[0].uptime_seconds, int)
