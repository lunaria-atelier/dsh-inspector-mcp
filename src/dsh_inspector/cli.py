"""Unified CLI entrypoint: discover / dryrun / snapshot / serve."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Any

from dsh_inspector.config import (
    ConfigError,
    LegacyConfigMigrationError,
    load_env_file,
    load_mcp_server_config,
    resolve_server_api_key,
    scrub_server_environ,
)
from dsh_inspector.contracts.config_models import McpServerConfig

if TYPE_CHECKING:
    from dsh_inspector.config import InspectorConfig
    from dsh_inspector.snapshot_store import SnapshotStore

_LEAK_AUDIT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("vendor_sk", re.compile(r"\bsk-[A-Za-z0-9_-]{12,}\b")),
    ("vendor_gh", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    ("vendor_gh_pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("vendor_google", re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b")),
    ("vendor_slack", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("vendor_aws", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("vendor_whsec", re.compile(r"\bwhsec_[A-Za-z0-9_-]{16,}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    ("url_userinfo", re.compile(r"[a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@]+:[^/\s@]+@")),
    ("pem_header", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
)


def _scan_for_leaks(serialized_output: str) -> list[str]:
    findings: list[str] = []
    for label, pattern in _LEAK_AUDIT_PATTERNS:
        if pattern.search(serialized_output):
            findings.append(label)
    return findings


def _cmd_discover(args: argparse.Namespace) -> int:
    from dsh_inspector.discover import discover_profile, write_discovered_profile

    dsh_root = Path(args.dsh_root)
    data_dir = Path(args.data_dir) if args.data_dir else None
    out_path = Path(args.out)

    report = discover_profile(dsh_root=dsh_root, data_dir=data_dir)
    written = write_discovered_profile(
        report,
        out_path=out_path,
        dsh_root=dsh_root,
        data_dir=data_dir,
    )

    print(f"Discovered draft profile written to: {written}")
    print(f"  Core configs:       {len(report.detected_core_configs)}")
    print(f"  Plugin roots:       {len(report.detected_plugin_roots)}")
    print(f"  Plugins:            {len(report.detected_plugins)}")
    print(f"  Prompt templates:   {len(report.detected_prompt_templates)}")
    print(f"  Logs:               {len(report.detected_logs)}")
    print(f"  Heartbeats/state:   {len(report.detected_heartbeats)}")
    print(f"  Auto-blacklisted:   {len(report.detected_sensitive_paths)}")
    if report.detected_sensitive_paths:
        print("  Sensitive paths excluded (review manually):")
        for item in report.detected_sensitive_paths:
            print(f"    - {item}")
    return 0


def run_dryrun_audit(config: InspectorConfig) -> dict[str, Any]:
    """Execute all 5 collectors locally and run automated secret-pattern leak checks."""
    from dsh_inspector.collectors import (
        build_envelope,
        collect_plugin_summary,
        collect_prompt_pipeline,
        collect_runtime_health,
        collect_sanitized_config,
        collect_topology,
    )
    from dsh_inspector.profile import load_profile
    from dsh_inspector.safe_reader import SafeReader

    config.validate_paths()
    profile = load_profile(config.profile_path)
    reader = SafeReader(
        dsh_root=config.dsh_root,  # type: ignore[arg-type]
        data_dir=config.dsh_data_dir,
        extra_blacklist=profile.extra_blacklist,
    )
    prompt_mode = config.get_active_prompt_mode()

    topo_data, topo_warn = collect_topology(reader, profile)
    topo_env = build_envelope(topo_data, topo_warn, max_chars=config.max_response_chars)

    cfg_data, cfg_warn = collect_sanitized_config(reader, profile, scope="all")
    cfg_env = build_envelope(cfg_data, cfg_warn, max_chars=config.max_response_chars)

    prompt_data, prompt_warn = collect_prompt_pipeline(reader, profile, prompt_mode=prompt_mode)
    prompt_env = build_envelope(prompt_data, prompt_warn, max_chars=config.max_response_chars)

    health_data, health_warn = collect_runtime_health(reader, profile, lines=50, level="WARN")
    health_env = build_envelope(health_data, health_warn, max_chars=config.max_response_chars)

    plugin_summaries: dict[str, Any] = {}
    for plugin in topo_data.get("plugins", []):
        name = plugin["name"]
        p_data, p_warn = collect_plugin_summary(reader, profile, plugin_name=name)
        plugin_summaries[name] = build_envelope(p_data, p_warn, max_chars=config.max_response_chars)

    results: dict[str, Any] = {
        "get_dsh_topology": topo_env,
        "get_sanitized_config": cfg_env,
        "get_prompt_pipeline": prompt_env,
        "get_runtime_health": health_env,
        "get_plugin_summary": plugin_summaries,
    }
    leak_findings = _scan_for_leaks(json.dumps(results, ensure_ascii=False))
    return {
        "profile_path": str(config.profile_path),
        "dsh_root": str(config.dsh_root),
        "prompt_mode": prompt_mode,
        "leak_audit_passed": len(leak_findings) == 0,
        "leak_findings": leak_findings,
        "tools": results,
    }


def _cmd_dryrun(args: argparse.Namespace) -> int:
    from dsh_inspector.config import InspectorConfig

    env_file = Path(args.env_file) if args.env_file else None
    config = InspectorConfig.from_env(
        env_file=env_file,
        dsh_root_override=Path(args.dsh_root) if args.dsh_root else None,
        dsh_data_dir_override=Path(args.data_dir) if args.data_dir else None,
        profile_path_override=Path(args.profile) if args.profile else None,
        prompt_mode_override=args.prompt_mode,
    )
    audit = run_dryrun_audit(config)
    if args.json:
        print(json.dumps(audit, ensure_ascii=False, indent=2))
    else:
        print("=== DSH Inspector Dry-Run Audit ===")
        print(f"DSH_ROOT:     {audit['dsh_root']}")
        print(f"PROFILE:      {audit['profile_path']}")
        print(f"PROMPT_MODE:  {audit['prompt_mode']}")
        print(f"LEAK CHECK:   {'PASS (0 patterns matched)' if audit['leak_audit_passed'] else 'FAIL: ' + ', '.join(audit['leak_findings'])}")
        print()
        for tool_name, payload in audit["tools"].items():
            if tool_name == "get_plugin_summary":
                for plugin_name, p_env in payload.items():
                    print(f"--- Tool: {tool_name}({plugin_name}) ---")
                    print(json.dumps(p_env, ensure_ascii=False, indent=2))
                    print()
            else:
                print(f"--- Tool: {tool_name}() ---")
                print(json.dumps(payload, ensure_ascii=False, indent=2))
                print()
    return 0 if audit["leak_audit_passed"] else 2


def _emit_snapshot_summary(summary: dict[str, Any], *, as_json: bool) -> None:
    if as_json:
        print(json.dumps(summary, ensure_ascii=False))
    else:
        print(f"Snapshot outcome: {summary['outcome']}")
        if summary["snapshot_id"]:
            print(f"  Snapshot ID:  {summary['snapshot_id']}")
        if summary["completeness"]:
            print(f"  Completeness: {summary['completeness']}")
        if summary["error_codes"]:
            print(f"  Error codes:  {', '.join(summary['error_codes'])}")


def _best_effort_record_failure(
    store: SnapshotStore,
    summary_text: str,
) -> tuple[str, list[str]]:
    from dsh_inspector.contracts.common import SafeDiagnostic

    diag = SafeDiagnostic(
        code="ERR_COMPONENT_COLLECTION_FAILED",
        severity="error",
        component="profile_composition",
        logical_target=None,
        summary=summary_text,
    )
    try:
        idx = store.record_failed_attempt([diag])
        return (
            idx.last_attempt.outcome,
            [d.code for d in idx.last_attempt.errors if d.code.startswith("ERR_")],
        )
    except Exception:
        return "failed_no_valid_snapshot", ["ERR_COMPONENT_COLLECTION_FAILED"]


def _cmd_snapshot(args: argparse.Namespace) -> int:
    from dsh_inspector.config import load_collector_profile_config
    from dsh_inspector.native_collector import collect_architecture_snapshot
    from dsh_inspector.output_guard import OutputGuardError
    from dsh_inspector.snapshot_store import SnapshotStore, SnapshotStoreLockError

    cfg_path = Path(args.config)
    collector_cfg = load_collector_profile_config(cfg_path)
    store = SnapshotStore.from_collector_config(collector_cfg)

    try:
        store.cleanup_orphan_temp_files()
        store.cleanup_unreferenced_snapshots()
        prev_latest: str | None = None
        try:
            prev_latest = store.load_index().latest_valid_snapshot_id
        except OutputGuardError:
            prev_latest = None

        result = collect_architecture_snapshot(
            collector_cfg,
            parent_snapshot_id=prev_latest,
            trigger=args.trigger,
        )
        if result.is_total_failure or result.snapshot is None:
            index = store.record_failed_attempt(result.errors)
            outcome = index.last_attempt.outcome
            snap_id = None
            completeness = None
            error_codes = [d.code for d in index.last_attempt.errors if d.code.startswith("ERR_")]
        else:
            persisted = store.persist_snapshot(result.snapshot)
            outcome = persisted.outcome
            snap_id = persisted.snapshot_id
            completeness = result.snapshot.completeness if snap_id is not None else None
            error_codes = [d.code for d in persisted.index.last_attempt.errors if d.code.startswith("ERR_")]
    except SnapshotStoreLockError:
        try:
            existing = store.load_index()
            outcome = existing.last_attempt.outcome
            error_codes = [d.code for d in existing.last_attempt.errors if d.code.startswith("ERR_")]
        except OutputGuardError:
            outcome = "failed_no_valid_snapshot"
            error_codes = ["ERR_COMPONENT_COLLECTION_FAILED"]
        _emit_snapshot_summary(
            {
                "ok": False,
                "outcome": outcome,
                "snapshot_id": None,
                "completeness": None,
                "error_codes": error_codes,
            },
            as_json=args.json,
        )
        return 1
    except OSError:
        outcome, error_codes = _best_effort_record_failure(
            store,
            "Snapshot store I/O error prevented saving snapshot.",
        )
        _emit_snapshot_summary(
            {
                "ok": False,
                "outcome": outcome,
                "snapshot_id": None,
                "completeness": None,
                "error_codes": error_codes,
            },
            as_json=args.json,
        )
        return 1
    except Exception:
        outcome, error_codes = _best_effort_record_failure(
            store,
            "Unexpected error prevented snapshot collection or persistence.",
        )
        _emit_snapshot_summary(
            {
                "ok": False,
                "outcome": outcome,
                "snapshot_id": None,
                "completeness": None,
                "error_codes": error_codes,
            },
            as_json=args.json,
        )
        return 2

    ok = outcome in ("succeeded", "partial_saved")
    summary = {
        "ok": ok,
        "outcome": outcome,
        "snapshot_id": snap_id,
        "completeness": completeness,
        "error_codes": error_codes,
    }
    _emit_snapshot_summary(summary, as_json=args.json)
    return 0 if ok else 2


def _cmd_serve(args: argparse.Namespace) -> int:
    if any(val is not None for val in (args.dsh_root, args.data_dir, args.profile)):
        raise LegacyConfigMigrationError(
            "Legacy serve flags (--dsh-root, --data-dir, --profile) are unsupported in v0.2.0. "
            "Use --config <mcp_server.yaml|json> with a split v0.2.0 McpServerConfig "
            "(mode='snapshot' default; offline collection runs via 'dsh-inspector snapshot')."
        )

    import os

    merged_env: dict[str, str] = {}
    if args.env_file:
        merged_env.update(load_env_file(Path(args.env_file)))
    merged_env.update(os.environ)

    raw_cfg_path = args.config or merged_env.get("INSPECTOR_SERVER_CONFIG", "").strip()
    if not raw_cfg_path:
        raise ConfigError(
            "Missing v0.2.0 server configuration: pass --config <mcp_server.yaml|json> "
            "or set INSPECTOR_SERVER_CONFIG."
        )

    server_cfg = load_mcp_server_config(
        Path(raw_cfg_path),
        environ=merged_env,
        require_api_key=False,
    )
    if args.host is not None or args.port is not None:
        raw_dict = server_cfg.model_dump(by_alias=True)
        if args.host is not None:
            raw_dict["host"] = args.host
        if args.port is not None:
            raw_dict["port"] = args.port
        try:
            server_cfg = McpServerConfig.model_validate(raw_dict)
        except Exception:
            raise ConfigError(
                "Invalid host/port override for configured server mode (fail-closed)."
            ) from None

    # Fail-closed API key resolution BEFORE creating app or scrubbing process environ.
    import uvicorn

    from dsh_inspector.server import create_app

    resolve_server_api_key(server_cfg, environ=merged_env)
    app = create_app(server_cfg, environ=merged_env)
    merged_env.clear()
    del merged_env
    scrub_server_environ(os.environ)
    if server_cfg.host not in ("127.0.0.1", "::1", "localhost"):
        print(
            "Warning: MCP server is binding to a non-loopback address; "
            "terminate TLS via a trusted reverse proxy or private tunnel.",
            file=sys.stderr,
        )
    uvicorn.run(app, host=server_cfg.host, port=server_cfg.port)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dsh-inspector",
        description="Standalone read-only architecture analysis MCP server for DSH.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_disc = sub.add_parser("discover", help="Read-only scan generating draft dsh_profile.yaml.")
    p_disc.add_argument("--dsh-root", required=True, help="Path to target DSH directory.")
    p_disc.add_argument("--data-dir", default=None, help="Optional separate DSH data/log dir.")
    p_disc.add_argument(
        "--out",
        default="dsh_profile.yaml",
        help="Output path for draft profile (must be outside DSH_ROOT).",
    )
    p_disc.set_defaults(func=_cmd_discover)

    p_dry = sub.add_parser("dryrun", help="Run all 5 tools locally for human zero-leak audit.")
    p_dry.add_argument("--dsh-root", default=None, help="Override DSH_ROOT.")
    p_dry.add_argument("--data-dir", default=None, help="Override DSH_DATA_DIR.")
    p_dry.add_argument("--profile", default=None, help="Override DSH_PROFILE_PATH.")
    p_dry.add_argument(
        "--prompt-mode",
        choices=("metadata", "summary"),
        default=None,
        help="Override PROMPT_MODE.",
    )
    p_dry.add_argument("--env-file", default=None, help="Optional .env file outside DSH_ROOT.")
    p_dry.add_argument("--json", action="store_true", help="Print structured JSON output.")
    p_dry.set_defaults(func=_cmd_dryrun)

    p_snap = sub.add_parser("snapshot", help="Collect an offline v0.2.0 architecture snapshot atomically.")
    p_snap.add_argument("--config", required=True, help="Path to v0.2.0 collector_profile YAML/JSON.")
    p_snap.add_argument(
        "--trigger",
        choices=("manual_cli", "scheduled_timer"),
        default="manual_cli",
        help="Trigger label recorded in snapshot header.",
    )
    p_snap.add_argument("--json", action="store_true", help="Print safe structured JSON summary.")
    p_snap.set_defaults(func=_cmd_snapshot)

    p_srv = sub.add_parser("serve", help="Start authenticated v0.2.0 Snapshot-first MCP server.")
    p_srv.add_argument(
        "--config",
        default=None,
        help="Path to v0.2.0 mcp_server YAML/JSON (or INSPECTOR_SERVER_CONFIG env).",
    )
    p_srv.add_argument("--host", default=None, help="Override configured listening host.")
    p_srv.add_argument("--port", type=int, default=None, help="Override configured listening port.")
    p_srv.add_argument("--env-file", default=None, help="Optional dedicated server env file (INSPECTOR_API_KEY only).")
    # Deprecated v0.1.0 migration-trap flags: fail closed with split-config guidance.
    p_srv.add_argument("--dsh-root", default=None, help=argparse.SUPPRESS)
    p_srv.add_argument("--data-dir", default=None, help=argparse.SUPPRESS)
    p_srv.add_argument("--profile", default=None, help=argparse.SUPPRESS)
    p_srv.set_defaults(func=_cmd_serve)

    return parser


_KNOWN_CLI_ERROR_NAMES = frozenset(
    {
        "ProfileError",
        "SecurityViolationError",
        "SnapshotStoreError",
        "SnapshotStoreLockError",
        "SnapshotStoreLockTimeoutError",
        "OutputGuardError",
    }
)


def _is_known_cli_error(exc: BaseException) -> bool:
    if isinstance(exc, (ConfigError, FileNotFoundError)):
        return True
    return any(cls.__name__ in _KNOWN_CLI_ERROR_NAMES for cls in type(exc).__mro__)


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except Exception as exc:
        if _is_known_cli_error(exc):
            print(f"ERROR: {exc}", file=sys.stderr)
            return 1
        if getattr(args, "command", None) == "snapshot" and getattr(args, "json", False):
            _emit_snapshot_summary(
                {
                    "ok": False,
                    "outcome": "failed_no_valid_snapshot",
                    "snapshot_id": None,
                    "completeness": None,
                    "error_codes": ["ERR_COMPONENT_COLLECTION_FAILED"],
                },
                as_json=True,
            )
        else:
            print(
                f"ERROR: Unexpected failure ({type(exc).__name__}) while executing command.",
                file=sys.stderr,
            )
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
