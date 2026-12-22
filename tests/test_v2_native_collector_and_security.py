"""End-to-end DSH Native v2 collector, allowlist, process probe, and zero-canary tests."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator
from referencing import Registry, Resource

from dsh_inspector.allowlist import evaluate_version_compatibility, satisfies_semver_range
from dsh_inspector.contracts.config_models import CollectorProfileConfig
from dsh_inspector.contracts.schema_export import SCHEMA_FILENAMES, default_frozen_proposal_dir
from dsh_inspector.native_collector import collect_architecture_snapshot
from dsh_inspector.output_guard import OutputGuard
from dsh_inspector.process_probe import probe_trusted_processes
from dsh_inspector.safe_reader import SafeReader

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
    raw["snapshot_store"]["output_dir"] = str(tmp_path / "snapshots")
    return CollectorProfileConfig.model_validate(raw)


def test_semver_matching_and_prerelease_rules() -> None:
    assert satisfies_semver_range("0.2.2-rc.5", "^0.2.2-alpha.1") is True
    assert satisfies_semver_range("0.2.2-rc.5", ">=0.2.2-alpha.1") is True
    assert satisfies_semver_range("0.2.2-rc.5", "^0.1.0") is False
    assert satisfies_semver_range("1.2.0", "^1.0.0") is True
    assert satisfies_semver_range("2.0.0", "^1.0.0") is False
    assert satisfies_semver_range("1.2.5", "~1.2.0") is True
    assert satisfies_semver_range("1.3.0", "~1.2.0") is False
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
    assert validated.completeness == "partial"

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
