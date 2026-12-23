"""Metadata-only structural diff engine between two verified ArchitectureSnapshots.

Never emits raw or allowlisted configuration values, secrets, prompt bodies, or log lines.
Matches docs/proposals/v0.2.0/schemas/snapshot-diff.schema.json exactly.
"""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from typing import Any

from pydantic import BaseModel

from dsh_inspector.contracts.common import (
    SAFE_CONFIG_KEY_EXCEPTIONS,
    SAFE_CONFIG_KEY_FORBID_PATTERN,
    SAFE_CONFIG_KEY_PATTERN,
)
from dsh_inspector.contracts.diff import (
    BundleDiff,
    BundleOriginOrVersionChange,
    BundleReorderedItem,
    CordisServiceDiffEdge,
    DependencyDiff,
    DiffSummaryCounts,
    LoaderRowDiff,
    LoaderRowOverrideChange,
    LoaderRowStateChange,
    NewlyIncompatiblePackage,
    PresetDiff,
    PresetPolicyChange,
    PromptDiff,
    SnapshotDiff,
    VersionDiff,
)
from dsh_inspector.contracts.mcp_tools import DiffSectionName
from dsh_inspector.contracts.snapshot import (
    ArchitectureSnapshot,
    BundleLayerRecord,
    EnabledState,
    LoaderRowRecord,
    PresetRecord,
)

ALL_DIFF_SECTIONS: frozenset[DiffSectionName] = frozenset(
    {"version", "bundles", "loader_rows", "presets", "dependencies", "prompt"}
)


def _row_enabled_state(row: LoaderRowRecord) -> EnabledState:
    directive = row.disabled_directive
    if directive is None or directive is False:
        return "true"
    if directive is True:
        return "false"
    return "conditional_js"


_SAFE_CONFIG_KEY_RE = re.compile(SAFE_CONFIG_KEY_PATTERN)
_SAFE_CONFIG_KEY_FORBID_RE = re.compile(SAFE_CONFIG_KEY_FORBID_PATTERN)
_SAFE_CONFIG_KEY_EXCEPTION_SET = frozenset(SAFE_CONFIG_KEY_EXCEPTIONS)


def _is_safe_config_key(key: str) -> bool:
    if not isinstance(key, str) or not _SAFE_CONFIG_KEY_RE.fullmatch(key):
        return False
    if key in _SAFE_CONFIG_KEY_EXCEPTION_SET:
        return True
    return _SAFE_CONFIG_KEY_FORBID_RE.search(key) is None


def _to_json_ready(value: Any) -> Any:
    if isinstance(value, BaseModel):
        return value.model_dump(by_alias=True, mode="json")
    if isinstance(value, dict):
        return {str(k): _to_json_ready(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_to_json_ready(item) for item in value]
    return value


def _canonical_json_digest(value: Any) -> str:
    return json.dumps(_to_json_ready(value), ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _incompatible_packages_map(snapshot: ArchitectureSnapshot) -> dict[str, str | None]:
    result: dict[str, str | None] = {}
    engines_by_name: dict[str, str | None] = {}
    for pkg in snapshot.packages:
        engines_by_name.setdefault(pkg.package_name, pkg.manifest.engines_dsh)
        if pkg.manifest.version_compatibility.status == "incompatible":
            result[pkg.package_name] = pkg.manifest.engines_dsh
    for skipped in snapshot.environment.active_profile.skipped_bundles:
        if skipped.reason_code == "incompatible_version":
            result.setdefault(skipped.bundle_name, engines_by_name.get(skipped.bundle_name))
    return result


def _package_fingerprints(snapshot: ArchitectureSnapshot) -> dict[str, tuple[tuple[Any, ...], ...]]:
    grouped: dict[str, list[tuple[Any, ...]]] = {}
    for pkg in snapshot.packages:
        grouped.setdefault(pkg.package_name, []).append(
            (
                pkg.package_key,
                pkg.version,
                pkg.resolution_origin,
                pkg.is_bundle,
                pkg.adapter_support,
                pkg.manifest.engines_dsh,
                pkg.manifest.version_compatibility.status,
            )
        )
    return {name: tuple(sorted(items)) for name, items in grouped.items()}


def _bundles_by_name(snapshot: ArchitectureSnapshot) -> dict[str, BundleLayerRecord]:
    # Preserve first occurrence if a bundle name unexpectedly repeats; sorted deterministically.
    by_name: dict[str, BundleLayerRecord] = {}
    for bundle in sorted(snapshot.bundles, key=lambda b: (b.bundle_name, b.order_index)):
        by_name.setdefault(bundle.bundle_name, bundle)
    return by_name


def _rows_by_path(snapshot: ArchitectureSnapshot) -> dict[str, LoaderRowRecord]:
    return {row.canonical_row_path: row for row in snapshot.loader_rows}


def _presets_by_id(snapshot: ArchitectureSnapshot) -> dict[str, PresetRecord]:
    return {preset.preset_id: preset for preset in snapshot.presets}


def _changed_allowlisted_keys(base_row: LoaderRowRecord, target_row: LoaderRowRecord) -> list[str]:
    base_fields = base_row.whitelisted_config.allowed_fields
    target_fields = target_row.whitelisted_config.allowed_fields
    all_keys = set(base_fields.keys()) | set(target_fields.keys())
    changed: list[str] = []
    for key in sorted(all_keys):
        if not _is_safe_config_key(key):
            continue
        if key not in base_fields or key not in target_fields:
            changed.append(key)
        elif _canonical_json_digest(base_fields[key]) != _canonical_json_digest(target_fields[key]):
            changed.append(key)
    return changed[:64]


def _shadowed_tools_signature(preset: PresetRecord) -> dict[str, tuple[str, str, str | None]]:
    sigs: dict[str, tuple[str, str, str | None]] = {}
    for rec in preset.tool_policy.shadowed_tools:
        sigs[rec.tool_name] = (rec.shadowing_row_path, rec.evidence_source, rec.override_summary)
    return sigs


def _strip_shadow_signature(entry: Any) -> tuple[tuple[tuple[str, str, str], ...], tuple[tuple[str, str], ...]]:
    strips = tuple(
        sorted((s.preset_id, s.actor_row_path, s.mechanism) for s in entry.stripped_by)
    )
    shadows = tuple(
        sorted((s.preset_id, s.actor_row_path) for s in entry.shadowed_by)
    )
    return strips, shadows


def compute_snapshot_diff(
    base: ArchitectureSnapshot,
    target: ArchitectureSnapshot,
    *,
    sections: Sequence[DiffSectionName] | None = None,
) -> SnapshotDiff:
    """Compute a deterministic, metadata-only structural diff between two snapshots."""
    active_sections: frozenset[DiffSectionName] = (
        frozenset(sections) if sections is not None else ALL_DIFF_SECTIONS
    )

    identical_fingerprint = base.header.target_fingerprint == target.header.target_fingerprint

    # Count distinct changed packages independently when version or bundles are active.
    base_pkgs = _package_fingerprints(base)
    target_pkgs = _package_fingerprints(target)
    packages_changed_count = (
        sum(
            1
            for name in (set(base_pkgs.keys()) | set(target_pkgs.keys()))
            if base_pkgs.get(name) != target_pkgs.get(name)
        )
        if ("version" in active_sections or "bundles" in active_sections)
        else 0
    )

    # 1. Version diff
    if "version" in active_sections:
        dsh_from = base.environment.installation.dsh_version
        dsh_to = target.environment.installation.dsh_version
        base_incompat = _incompatible_packages_map(base)
        target_incompat = _incompatible_packages_map(target)
        newly_incompat = [
            NewlyIncompatiblePackage(package_name=name, engines_dsh=target_incompat[name])
            for name in sorted(set(target_incompat.keys()) - set(base_incompat.keys()))[:64]
        ]
        resolved_incompat = sorted(set(base_incompat.keys()) - set(target_incompat.keys()))[:64]
        version_diff = VersionDiff(
            dsh_version_from=dsh_from,
            dsh_version_to=dsh_to,
            dsh_version_changed=(dsh_from != dsh_to),
            newly_incompatible=newly_incompat,
            resolved_incompatible=resolved_incompat,
        )
    else:
        version_diff = VersionDiff(
            dsh_version_from=base.environment.installation.dsh_version,
            dsh_version_to=target.environment.installation.dsh_version,
            dsh_version_changed=False,
            newly_incompatible=[],
            resolved_incompatible=[],
        )

    # 2. Bundle diff
    changed_bundles_set: set[str] = set()
    if "bundles" in active_sections:
        b_map = _bundles_by_name(base)
        t_map = _bundles_by_name(target)
        b_added = sorted(set(t_map.keys()) - set(b_map.keys()))[:128]
        b_removed = sorted(set(b_map.keys()) - set(t_map.keys()))[:128]
        b_reordered: list[BundleReorderedItem] = []
        b_origin_ver: list[BundleOriginOrVersionChange] = []
        changed_bundles_set.update(b_added)
        changed_bundles_set.update(b_removed)
        for name in sorted(set(b_map.keys()) & set(t_map.keys())):
            old_b = b_map[name]
            new_b = t_map[name]
            if old_b.order_index != new_b.order_index:
                b_reordered.append(
                    BundleReorderedItem(
                        bundle_name=name,
                        order_from=old_b.order_index,
                        order_to=new_b.order_index,
                    )
                )
                changed_bundles_set.add(name)
            if (
                old_b.resolution_origin != new_b.resolution_origin
                or old_b.resolved_version != new_b.resolved_version
            ):
                b_origin_ver.append(
                    BundleOriginOrVersionChange(
                        bundle_name=name,
                        origin_from=old_b.resolution_origin,
                        origin_to=new_b.resolution_origin,
                        version_from=old_b.resolved_version,
                        version_to=new_b.resolved_version,
                    )
                )
                changed_bundles_set.add(name)
        bundle_diff = BundleDiff(
            added=b_added,
            removed=b_removed,
            reordered=b_reordered[:128],
            origin_or_version_changed=b_origin_ver[:128],
        )
    else:
        bundle_diff = BundleDiff(
            added=[],
            removed=[],
            reordered=[],
            origin_or_version_changed=[],
        )

    # 3. Loader row diff (strictly metadata & SafeConfigKey names, zero values)
    changed_rows_set: set[str] = set()
    if "loader_rows" in active_sections:
        br = _rows_by_path(base)
        tr = _rows_by_path(target)
        r_added = sorted(set(tr.keys()) - set(br.keys()))[:256]
        r_removed = sorted(set(br.keys()) - set(tr.keys()))[:256]
        r_state: list[LoaderRowStateChange] = []
        r_override: list[LoaderRowOverrideChange] = []
        changed_rows_set.update(r_added)
        changed_rows_set.update(r_removed)
        for path in sorted(set(br.keys()) & set(tr.keys())):
            old_r = br[path]
            new_r = tr[path]
            en_from = _row_enabled_state(old_r)
            en_to = _row_enabled_state(new_r)
            if en_from != en_to:
                r_state.append(
                    LoaderRowStateChange(
                        canonical_row_path=path,
                        enabled_from=en_from,
                        enabled_to=en_to,
                    )
                )
                changed_rows_set.add(path)
            changed_keys = _changed_allowlisted_keys(old_r, new_r)
            if (
                old_r.winning_config_layer != new_r.winning_config_layer
                or old_r.overridden_by_layers != new_r.overridden_by_layers
                or changed_keys
            ):
                r_override.append(
                    LoaderRowOverrideChange(
                        canonical_row_path=path,
                        winning_layer_from=old_r.winning_config_layer,
                        winning_layer_to=new_r.winning_config_layer,
                        changed_allowlisted_keys=changed_keys,
                    )
                )
                changed_rows_set.add(path)
        loader_row_diff = LoaderRowDiff(
            added=r_added,
            removed=r_removed,
            state_changed=r_state[:256],
            override_changed=r_override[:256],
        )
    else:
        loader_row_diff = LoaderRowDiff(
            added=[],
            removed=[],
            state_changed=[],
            override_changed=[],
        )

    # 4. Preset diff
    changed_presets_set: set[str] = set()
    if "presets" in active_sections:
        bp = _presets_by_id(base)
        tp = _presets_by_id(target)
        p_added = sorted(set(tp.keys()) - set(bp.keys()))[:64]
        p_removed = sorted(set(bp.keys()) - set(tp.keys()))[:64]
        p_changed: list[PresetPolicyChange] = []
        changed_presets_set.update(p_added)
        changed_presets_set.update(p_removed)
        for pid in sorted(set(bp.keys()) & set(tp.keys())):
            old_p = bp[pid]
            new_p = tp[pid]
            old_mounted = {m.canonical_row_path for m in old_p.tool_policy.mounted_tool_rows}
            new_mounted = {m.canonical_row_path for m in new_p.tool_policy.mounted_tool_rows}
            old_denied = set(old_p.tool_policy.denied_global_tools)
            new_denied = set(new_p.tool_policy.denied_global_tools)
            old_shadow = _shadowed_tools_signature(old_p)
            new_shadow = _shadowed_tools_signature(new_p)
            old_scoped = {s.canonical_row_path for s in old_p.scoped_plugins}
            new_scoped = {s.canonical_row_path for s in new_p.scoped_plugins}

            mounted_added = sorted(new_mounted - old_mounted)[:64]
            mounted_removed = sorted(old_mounted - new_mounted)[:64]
            denied_added = sorted(new_denied - old_denied)[:64]
            denied_removed = sorted(old_denied - new_denied)[:64]
            shadowed_changed = sorted(
                t
                for t in (set(old_shadow.keys()) | set(new_shadow.keys()))
                if old_shadow.get(t) != new_shadow.get(t)
            )[:64]
            scoped_added = sorted(new_scoped - old_scoped)[:64]
            scoped_removed = sorted(old_scoped - new_scoped)[:64]

            if (
                mounted_added
                or mounted_removed
                or denied_added
                or denied_removed
                or shadowed_changed
                or scoped_added
                or scoped_removed
            ):
                p_changed.append(
                    PresetPolicyChange(
                        preset_id=pid,
                        mounted_tools_added=mounted_added,
                        mounted_tools_removed=mounted_removed,
                        denied_global_tools_added=denied_added,
                        denied_global_tools_removed=denied_removed,
                        shadowed_tools_changed=shadowed_changed,
                        scoped_plugins_added=scoped_added,
                        scoped_plugins_removed=scoped_removed,
                    )
                )
                changed_presets_set.add(pid)
        preset_diff = PresetDiff(
            added=p_added,
            removed=p_removed,
            policy_changed=p_changed[:64],
        )
    else:
        preset_diff = PresetDiff(added=[], removed=[], policy_changed=[])

    # 5. Dependency diff (host + client planes)
    if "dependencies" in active_sections:
        base_cordis = {
            (e.row_path, e.service_name, e.plane, e.direction)
            for e in base.dependencies.cordis_service_edges
        }
        target_cordis = {
            (e.row_path, e.service_name, e.plane, e.direction)
            for e in target.dependencies.cordis_service_edges
        }
        c_added = [
            CordisServiceDiffEdge(
                row_path=item[0],
                service_name=item[1],
                plane=item[2],
                direction=item[3],
            )
            for item in sorted(target_cordis - base_cordis)[:128]
        ]
        c_removed = [
            CordisServiceDiffEdge(
                row_path=item[0],
                service_name=item[1],
                plane=item[2],
                direction=item[3],
            )
            for item in sorted(base_cordis - target_cordis)[:128]
        ]
        base_npm = {
            (e.from_package, e.to_package, e.kind, e.version_range)
            for e in base.dependencies.npm_package_edges
        }
        target_npm = {
            (e.from_package, e.to_package, e.kind, e.version_range)
            for e in target.dependencies.npm_package_edges
        }
        npm_added_count = len(target_npm - base_npm)
        npm_removed_count = len(base_npm - target_npm)
        dependency_diff = DependencyDiff(
            cordis_services_added=c_added,
            cordis_services_removed=c_removed,
            npm_edges_added_count=npm_added_count,
            npm_edges_removed_count=npm_removed_count,
        )
        dependencies_changed_count = (
            len(c_added) + len(c_removed) + npm_added_count + npm_removed_count
        )
    else:
        dependency_diff = DependencyDiff(
            cordis_services_added=[],
            cordis_services_removed=[],
            npm_edges_added_count=0,
            npm_edges_removed_count=0,
        )
        dependencies_changed_count = 0

    # 6. Prompt diff
    if "prompt" in active_sections:
        base_secs: dict[str, set[Any]] = {}
        for sec in base.prompt_pipeline.sections:
            base_secs.setdefault(sec.section_name, set()).add(_strip_shadow_signature(sec))
        target_secs: dict[str, set[Any]] = {}
        for sec in target.prompt_pipeline.sections:
            target_secs.setdefault(sec.section_name, set()).add(_strip_shadow_signature(sec))

        base_ctxs: dict[str, set[Any]] = {}
        for ctx in base.prompt_pipeline.contexts:
            base_ctxs.setdefault(ctx.context_name, set()).add(_strip_shadow_signature(ctx))
        target_ctxs: dict[str, set[Any]] = {}
        for ctx in target.prompt_pipeline.contexts:
            target_ctxs.setdefault(ctx.context_name, set()).add(_strip_shadow_signature(ctx))

        sec_added = sorted(set(target_secs.keys()) - set(base_secs.keys()))[:64]
        sec_removed = sorted(set(base_secs.keys()) - set(target_secs.keys()))[:64]
        ctx_added = sorted(set(target_ctxs.keys()) - set(base_ctxs.keys()))[:64]
        ctx_removed = sorted(set(base_ctxs.keys()) - set(target_ctxs.keys()))[:64]

        strip_shadow_changed: set[str] = set()
        for name in set(base_secs.keys()) & set(target_secs.keys()):
            if base_secs[name] != target_secs[name]:
                strip_shadow_changed.add(name)
        for name in set(base_ctxs.keys()) & set(target_ctxs.keys()):
            if base_ctxs[name] != target_ctxs[name]:
                strip_shadow_changed.add(name)
        strip_shadow_list = sorted(strip_shadow_changed)[:64]

        prompt_diff = PromptDiff(
            sections_added=sec_added,
            sections_removed=sec_removed,
            contexts_added=ctx_added,
            contexts_removed=ctx_removed,
            scope_strips_or_shadows_changed=strip_shadow_list,
        )
        prompt_changed_count = (
            len(sec_added)
            + len(sec_removed)
            + len(ctx_added)
            + len(ctx_removed)
            + len(strip_shadow_list)
        )
    else:
        prompt_diff = PromptDiff(
            sections_added=[],
            sections_removed=[],
            contexts_added=[],
            contexts_removed=[],
            scope_strips_or_shadows_changed=[],
        )
        prompt_changed_count = 0

    summary_counts = DiffSummaryCounts(
        bundles_changed=len(changed_bundles_set),
        packages_changed=packages_changed_count,
        loader_rows_changed=len(changed_rows_set),
        presets_changed=len(changed_presets_set),
        dependencies_changed=dependencies_changed_count,
        prompt_entries_changed=prompt_changed_count,
        newly_incompatible_packages=len(version_diff.newly_incompatible),
    )

    return SnapshotDiff(
        base_snapshot_id=base.header.snapshot_id,
        target_snapshot_id=target.header.snapshot_id,
        base_collected_at=base.header.collected_at,
        target_collected_at=target.header.collected_at,
        identical_fingerprint=identical_fingerprint,
        summary_counts=summary_counts,
        version_diff=version_diff,
        bundle_diff=bundle_diff,
        loader_row_diff=loader_row_diff,
        preset_diff=preset_diff,
        dependency_diff=dependency_diff,
        prompt_diff=prompt_diff,
    )


__all__ = ["ALL_DIFF_SECTIONS", "compute_snapshot_diff"]
