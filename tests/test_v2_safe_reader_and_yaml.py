"""Cross-platform tests for hardened SafeReader and non-executing CordisSafeYamlLoader."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from dsh_inspector.contracts.common import JsExpressionRef
from dsh_inspector.contracts.config_models import CollectorProfileConfig
from dsh_inspector.contracts.schema_export import default_frozen_proposal_dir
from dsh_inspector.cordis_yaml import (
    CordisYamlError,
    classify_js_expression,
    parse_cordis_yaml,
)
from dsh_inspector.safe_reader import (
    BlacklistedPathError,
    FileTooLargeError,
    SafeReader,
    ScanQuotaExceededError,
    SpecialFileError,
    SymlinkNotAllowedError,
)


def _make_reader_env(tmp_path: Path) -> tuple[Path, Path, Path, Path]:
    install = tmp_path / "checkout"
    home = tmp_path / "dsh_home"
    profile = home / "profiles" / "web"
    ws = tmp_path / "ws"
    install.mkdir()
    profile.mkdir(parents=True)
    ws.mkdir()
    (profile / "package.json").write_text('{"name":"web"}', encoding="utf-8")
    return install, home, profile, ws


@pytest.mark.parametrize(
    "blocked_rel",
    [
        ".plugin-manager/logs/pnpm.log",
        "cordis.patch.yml.bak",
        "cordis.patch.yml.bak-20261221",
        "state/foo.orig",
        "state/foo.old",
        "state/foo.tmp",
        "state/foo~",
        "vendor-cookie.json",
        ".anonymous-user-id",
        "asr.json",
        "wake-schedule.json",
        "personas/alice.md",
        "character_cards/card_01.json",
        "characters/c1.json",
        "attachments/note.txt",
        "cache/session.json",
        "dsh-proactive/runs.jsonl",
        "logs/app.log",
    ],
)
def test_checklist_1_9_hardcoded_blacklists_and_log_blocking(tmp_path: Path, blocked_rel: str) -> None:
    _, home, profile, _ = _make_reader_env(tmp_path)
    target = profile / blocked_rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("CANARY_BLOCKED", encoding="utf-8")

    reader = SafeReader(
        dsh_root=profile,
        data_dir=home,
        named_roots={"$DSH_HOME": (home,), "$DSH_PROFILE": (profile,)},
        dsh_home_root=home,
        profile_name="web",
        forbid_log_files=True,
        allow_symlinks=False,
    )
    with pytest.raises(BlacklistedPathError):
        reader.read_text(blocked_rel, base=profile)


def test_dsh_home_structural_allowlist_and_nested_profile_resolution(tmp_path: Path) -> None:
    install, home, profile, ws = _make_reader_env(tmp_path)
    (home / "personas").mkdir()
    (home / "personas" / "secret.md").write_text("CANARY", encoding="utf-8")
    (home / ".credentials.yaml").write_text("k: v", encoding="utf-8")
    other_prof = home / "profiles" / "other"
    other_prof.mkdir(parents=True)
    (other_prof / "package.json").write_text("{}", encoding="utf-8")
    (profile / "cordis.patch.yml").write_text("[]", encoding="utf-8")

    base_cfg = json.loads(
        (default_frozen_proposal_dir() / "examples" / "08a-valid-collector-config.json").read_text(encoding="utf-8")
    )
    base_cfg["target"]["dsh_install_path"] = str(install)
    base_cfg["target"]["dsh_home_path"] = str(home)
    base_cfg["target"]["profile_dir_path"] = str(profile)
    base_cfg["target"]["workspace_paths"] = [{"workspace_alias": "ws1", "path": str(ws)}]
    base_cfg["snapshot_store"]["output_dir"] = str(tmp_path / "snaps")
    cfg = CollectorProfileConfig.model_validate(base_cfg)

    reader = SafeReader.from_collector_config(cfg)
    assert reader.read_text("profiles/web/package.json", root_alias="$DSH_HOME") == '{"name":"web"}'
    assert reader.read_text("profiles/web/cordis.patch.yml", root_alias="$DSH_HOME") == "[]"
    assert reader.resolve_logical_ref(profile / "package.json") == ("$DSH_PROFILE", "package.json")
    assert reader.resolve_logical_ref(profile / "package.json", preferred_alias="$DSH_HOME") == (
        "$DSH_HOME",
        "profiles/web/package.json",
    )

    for forbidden in (".credentials.yaml", "personas/secret.md", "profiles/other/package.json"):
        with pytest.raises(BlacklistedPathError):
            reader.read_text(forbidden, root_alias="$DSH_HOME")


@pytest.mark.parametrize("device_name", ["CON", "NUL", "PRN.txt", "COM1", "LPT9.json", r"\\.\pipe\test"])
def test_windows_reserved_device_names_rejected_cross_platform(tmp_path: Path, device_name: str) -> None:
    _, _, profile, _ = _make_reader_env(tmp_path)
    reader = SafeReader(dsh_root=profile)
    with pytest.raises(SpecialFileError):
        reader.read_text(device_name, base=profile)


def test_deterministic_toctou_hook_rejects_symlink_swap_when_permitted(tmp_path: Path) -> None:
    _, _, profile, _ = _make_reader_env(tmp_path)
    target = profile / "swap.json"
    target.write_text('{"ok": true}', encoding="utf-8")
    decoy = profile / "other.json"
    decoy.write_text('{"decoy": true}', encoding="utf-8")

    # Test symlink swap if OS allows symlink creation; otherwise verify hook detects deletion/missing.
    can_symlink = True
    probe_link = profile / "_probe_link"
    try:
        os.symlink(decoy, probe_link)
        probe_link.unlink()
    except OSError:
        can_symlink = False

    reader = SafeReader(dsh_root=profile, allow_symlinks=False)
    if not can_symlink:
        pytest.skip("Symlink creation not permitted in this Windows environment (covered in WSL2 Linux suite)")

    def _swap(resolved: Path) -> None:
        resolved.unlink()
        os.symlink(decoy, resolved)

    reader._before_open_hook = _swap
    with pytest.raises(SymlinkNotAllowedError):
        reader.read_text("swap.json", base=profile)


def test_all_five_quotas_enforced(tmp_path: Path) -> None:
    _, _, profile, _ = _make_reader_env(tmp_path)
    (profile / "a.txt").write_text("0123456789", encoding="utf-8")
    (profile / "b.txt").write_text("0123456789", encoding="utf-8")
    deep = profile / "d1" / "d2" / "d3" / "leaf.txt"
    deep.parent.mkdir(parents=True)
    deep.write_text("ok", encoding="utf-8")

    # 1. max_file_bytes
    r_file = SafeReader(dsh_root=profile, max_file_bytes=5)
    with pytest.raises(FileTooLargeError):
        r_file.read_text("a.txt")

    # 2. max_files_scanned
    r_count = SafeReader(dsh_root=profile, max_files_scanned=1)
    assert r_count.read_text("a.txt") == "0123456789"
    with pytest.raises(ScanQuotaExceededError) as ei:
        r_count.read_text("b.txt")
    assert ei.value.quota_kind == "max_files_scanned"

    # 3. max_scan_depth
    r_depth = SafeReader(dsh_root=profile, max_scan_depth=2)
    with pytest.raises(ScanQuotaExceededError) as ei2:
        r_depth.read_text("d1/d2/d3/leaf.txt")
    assert ei2.value.quota_kind == "max_scan_depth"

    # 4. max_total_bytes
    r_bytes = SafeReader(dsh_root=profile, max_total_bytes=15)
    assert len(r_bytes.read_text("a.txt")) == 10
    with pytest.raises(ScanQuotaExceededError) as ei3:
        r_bytes.read_text("b.txt")
    assert ei3.value.quota_kind == "max_total_bytes"

    # 5. max_duration_seconds (backdate clock deterministically instead of sleeping).
    r_dur = SafeReader(dsh_root=profile, max_duration_seconds=0.1)
    r_dur._started_monotonic -= 1.0
    with pytest.raises(ScanQuotaExceededError) as ei4:
        r_dur.read_text("a.txt")
    assert ei4.value.quota_kind == "max_duration_seconds"


def test_glob_files_enforces_lazy_entry_quota(tmp_path: Path) -> None:
    _, _, profile, _ = _make_reader_env(tmp_path)
    logs_dir = profile / "logs"
    logs_dir.mkdir()
    for i in range(12):
        (logs_dir / f"run_{i:02d}.log").write_text("ok\n", encoding="utf-8")

    reader = SafeReader(
        dsh_root=profile,
        max_files_scanned=2,
        forbid_log_files=False,
    )
    with pytest.raises(ScanQuotaExceededError) as ei:
        reader.glob_files("logs/*.log", base=profile)
    assert ei.value.quota_kind == "max_files_scanned"


def test_cordis_yaml_non_executing_js_tags_and_cycle_rejection() -> None:
    doc = """
    - id: row-1
      disabled: !!js process.getBuiltinModule('os').homedir() + '/x'
      meta_builtin: !!js process.getBuiltinModule('fs')
      meta_platform: !!js process.platform === 'darwin'
      meta_ctx: !!js ctx.get('profileContext')
      meta_path: !!js path.join(import.meta.dirname, 'sub')
      meta_opaque: !!js "const secret = 'sk-inlineYamlCanary1234567890'; secret"
      meta_short: !js "ctx.env"
    """
    parsed = parse_cordis_yaml(doc)
    row = parsed[0]
    expected_classes = {
        "disabled": "homedir_path_helper",
        "meta_builtin": "builtin_module_accessor",
        "meta_platform": "platform_check",
        "meta_ctx": "context_check",
        "meta_path": "path_helper",
        "meta_opaque": "opaque",
        "meta_short": "context_check",
    }
    for key, exp_cls in expected_classes.items():
        ref = JsExpressionRef.model_validate(row[key])
        assert ref.expression_class == exp_cls
        assert ref.raw_exposed is False
    assert "sk-inlineYamlCanary1234567890" not in json.dumps(parsed)

    # Reject unsafe python tags and cyclic YAML anchors safely without echoing payload.
    with pytest.raises(CordisYamlError) as exc1:
        parse_cordis_yaml("x: !!python/object/apply:os.system ['sk-secretCanary1234567890']")
    assert "sk-secretCanary1234567890" not in str(exc1.value)

    with pytest.raises(CordisYamlError):
        parse_cordis_yaml("a: &loop\n  self: *loop\n")

    # Benign shared non-cyclic anchor DAG stays accepted.
    dag = parse_cordis_yaml("base: &b\n  k: 1\ncopy: *b\n")
    assert dag["copy"]["k"] == 1

    # Non-scalar !!js node yields opaque placeholder without error or raw text leak.
    non_scalar = parse_cordis_yaml("fn: !!js\n  - CANARY_LIST_JS\n")
    ref_ns = JsExpressionRef.model_validate(non_scalar["fn"])
    assert ref_ns.expression_class == "opaque"
    assert "CANARY_LIST_JS" not in json.dumps(non_scalar)

    # Duplicate mapping keys are rejected (matching js-yaml 4 semantics).
    with pytest.raises(CordisYamlError):
        parse_cordis_yaml("a: 1\na: 2\n")

    # Single YAML merge key with override remains valid; duplicate merge keys are rejected.
    merged = parse_cordis_yaml("base: &b\n  a: 1\n  b: 2\nchild:\n  <<: *b\n  b: 9\n")
    assert merged["child"] == {"a": 1, "b": 9}
    with pytest.raises(CordisYamlError):
        parse_cordis_yaml("b1: &b1\n  a: 1\nb2: &b2\n  b: 2\nc:\n  <<: *b1\n  <<: *b2\n")

    # Precedence sanity: homedir wins over builtin_module_accessor.
    assert (
        classify_js_expression("process.getBuiltinModule('os').homedir()")["expression_class"]
        == "homedir_path_helper"
    )
