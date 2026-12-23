"""Pure, side-effect-free query projections for all 7 frozen v0.2.0 MCP tools.

All outputs are validated, safety-audited, and budget-accounted by OutputGuard.
Pagination cursors are strictly bound to (snapshot_id, tool, scope).
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime, timezone

from dsh_inspector.contracts.common import SafeConfigKey, SafeDiagnostic
from dsh_inspector.contracts.envelope import FreshnessStatus, ToolName
from dsh_inspector.contracts.mcp_tools import (
    CompareSnapshotsInput,
    ConfigLayerStackItem,
    GetDshTopologyData,
    GetDshTopologyInput,
    GetPluginSummaryData,
    GetPluginSummaryInput,
    GetPromptPipelineData,
    GetPromptPipelineInput,
    GetRuntimeHealthData,
    GetRuntimeHealthInput,
    GetSanitizedConfigData,
    GetSanitizedConfigInput,
    ListedSnapshotItem,
    ListSnapshotsData,
    ListSnapshotsInput,
    ReadmeExcerptInfo,
    SanitizedConfigPresetPolicyItem,
    SanitizedConfigRowItem,
    TopologyBundleItem,
    TopologyCounts,
    TopologyPluginInstanceSummary,
    TopologyPresetRosterItem,
)
from dsh_inspector.contracts.snapshot import (
    ArchitectureSnapshot,
    EnabledState,
    LoaderRowRecord,
    LogDigestInfo,
    PackageRecord,
    PluginInstanceStateRecord,
    PluginLifecycleState,
    RuntimeApplicationState,
    SnapshotHistoryEntry,
)
from dsh_inspector.output_guard import (
    STORE_INDEX_CURSOR_SCOPE,
    GuardedResponse,
    InvalidCursorError,
    OutputGuard,
    OutputGuardError,
    decode_pagination_cursor,
    paginate_sequence,
)
from dsh_inspector.snapshot_diff import compute_snapshot_diff_with_warnings
from dsh_inspector.snapshot_store import LoadedSnapshotView, SnapshotReader, _parse_utc

_LOG_LEVEL_RANK: dict[str, int] = {"INFO": 10, "WARN": 20, "ERROR": 30, "CRITICAL": 40}
_ORIGIN_PREFERENCE: dict[str, int] = {
    "local_linked": 0,
    "profile_installed": 1,
    "shipped": 2,
    "missing": 3,
}
_LIST_SNAPSHOTS_CURSOR_SCOPE = "snapshots"
_TOPOLOGY_CURSOR_SCOPE = "topology"


def _utc_now(now: datetime | None) -> datetime:
    if now is None:
        return datetime.now(timezone.utc)
    if now.tzinfo is None:
        return now.replace(tzinfo=timezone.utc)
    return now.astimezone(timezone.utc)


def _row_enabled_state(row: LoaderRowRecord) -> EnabledState:
    d = row.disabled_directive
    if d is None or d is False:
        return "true"
    if d is True:
        return "false"
    return "conditional_js"


def _verify_server_cursor(
    cursor: str | None,
    *,
    snapshot_id: str,
    tool: ToolName,
    scope: str,
) -> None:
    """Strictly require snapshot_id, tool, and scope to be present and match on server cursors."""
    if cursor is None:
        return
    tok = decode_pagination_cursor(
        cursor,
        expected_snapshot_id=snapshot_id,
        expected_tool=tool,
        expected_scope=scope,
    )
    if tok.tool != tool:
        raise InvalidCursorError("Pagination cursor is missing or mismatched tool binding.")
    if tok.scope != scope:
        raise InvalidCursorError("Pagination cursor is missing or mismatched scope binding.")


def _merge_warnings(*groups: tuple[SafeDiagnostic, ...] | list[SafeDiagnostic]) -> list[SafeDiagnostic]:
    merged: list[SafeDiagnostic] = []
    seen: set[tuple[str, str, str | None, str]] = set()
    for group in groups:
        for diag in group:
            key = (diag.code, diag.component, diag.logical_target, diag.summary)
            if key in seen:
                continue
            seen.add(key)
            merged.append(diag)
            if len(merged) >= 32:
                return merged
    return merged


def _build_override_map(
    snapshot: ArchitectureSnapshot,
) -> dict[str, tuple[bool, list[SafeConfigKey]]]:
    """Compute (replaces_whole_config, dropped_config_keys_hint) per row from composition layers."""
    replaces: dict[str, bool] = {}
    dropped: dict[str, list[SafeConfigKey]] = {}
    for layer in snapshot.composition_layers:
        for op in layer.operations:
            if op.unmatched_target:
                continue
            if op.replaces_whole_config:
                replaces[op.target_row_path] = True
            if op.dropped_config_keys_hint:
                existing = dropped.setdefault(op.target_row_path, [])
                for k in op.dropped_config_keys_hint:
                    if k not in existing and len(existing) < 64:
                        existing.append(k)
    return {
        row_path: (replaces.get(row_path, False), sorted(dropped.get(row_path, []))[:64])
        for row_path in (set(replaces.keys()) | set(dropped.keys()))
    }


def query_dsh_topology(
    view: LoadedSnapshotView,
    inp: GetDshTopologyInput,
    guard: OutputGuard,
) -> GuardedResponse:
    snap = view.snapshot
    snap_id = snap.header.snapshot_id
    _verify_server_cursor(
        inp.cursor,
        snapshot_id=snap_id,
        tool="get_dsh_topology",
        scope=_TOPOLOGY_CURSOR_SCOPE,
    )

    bundles_all = sorted(
        (
            TopologyBundleItem(
                bundle_name=b.bundle_name,
                order_index=b.order_index,
                resolution_origin=b.resolution_origin,
                resolved_version=b.resolved_version,
                status=b.status,
            )
            for b in snap.bundles
        ),
        key=lambda b: (b.order_index, b.bundle_name),
    )
    bundles_sorted = bundles_all[:100]

    presets_all = sorted(
        (
            TopologyPresetRosterItem(
                preset_id=p.preset_id,
                loader_row_id=p.loader_row_id,
                order=p.order,
                enabled_state=p.enabled_state,
                scoped_plugin_count=len(p.scoped_plugins),
                denied_global_tool_count=len(p.tool_policy.denied_global_tools),
            )
            for p in snap.presets
        ),
        key=lambda p: (
            p.order is None,
            p.order if p.order is not None else 0,
            p.preset_id,
        ),
    )
    presets_sorted = presets_all[:100]

    instances_sorted = sorted(
        (
            TopologyPluginInstanceSummary(
                static_instance_key=inst.static_instance_key,
                canonical_row_path=inst.canonical_row_path,
                package_name=inst.package_name,
                effective_stage=inst.effective_stage,
                runtime_verified=inst.lifecycle.runtime_verified,
            )
            for inst in snap.plugin_instances
        ),
        key=lambda i: i.canonical_row_path,
    )

    page_items, pagination, _ = paginate_sequence(
        instances_sorted,
        page_size=inp.page_size,
        sort_order="canonical_row_path_asc",
        snapshot_id=snap_id,
        cursor=inp.cursor,
        tool="get_dsh_topology",
        scope=_TOPOLOGY_CURSOR_SCOPE,
    )

    extra_warnings: list[SafeDiagnostic] = []
    if snap.environment.active_profile.root_cordis_yml_state == "non_empty_writeback":
        extra_warnings.append(
            SafeDiagnostic(
                code="WARN_CORDIS_ROOT_NON_EMPTY",
                severity="warning",
                component="profile_composition",
                logical_target="$DSH_PROFILE/cordis.yml",
                summary="Profile root cordis.yml contains non-empty writeback entries.",
            )
        )
    if pagination.has_more:
        extra_warnings.append(
            SafeDiagnostic(
                code="WARN_RESPONSE_TRUNCATED",
                severity="warning",
                component="installation",
                logical_target=snap_id,
                summary=(
                    f"Returned {pagination.returned_count} of {pagination.total_count} plugin instances; "
                    "pass next_cursor to fetch the next page."
                ),
            )
        )
    if len(bundles_all) > len(bundles_sorted):
        extra_warnings.append(
            SafeDiagnostic(
                code="WARN_RESPONSE_TRUNCATED",
                severity="warning",
                component="bundles_and_packages",
                logical_target=snap_id,
                summary=f"Returned {len(bundles_sorted)} of {len(bundles_all)} bundles (capped at 100).",
            )
        )
    if len(presets_all) > len(presets_sorted):
        extra_warnings.append(
            SafeDiagnostic(
                code="WARN_RESPONSE_TRUNCATED",
                severity="warning",
                component="loader_tree_and_presets",
                logical_target=snap_id,
                summary=f"Returned {len(presets_sorted)} of {len(presets_all)} presets (capped at 100).",
            )
        )

    data = GetDshTopologyData(
        dsh_version=snap.environment.installation.dsh_version,
        distribution_form=snap.environment.installation.distribution_form,
        profile_name=snap.environment.active_profile.profile_name,
        layout_kind=snap.header.target_scope.layout_kind,
        counts=TopologyCounts(
            bundles=len(snap.bundles),
            skipped_bundles=len(snap.environment.active_profile.skipped_bundles),
            packages=len(snap.packages),
            loader_rows=len(snap.loader_rows),
            plugin_instances=len(snap.plugin_instances),
            presets=len(snap.presets),
        ),
        bundles=bundles_sorted,
        presets_roster=presets_sorted,
        plugin_instances_summary=page_items,
    )
    return guard.build_tool_response(
        "get_dsh_topology",
        data,
        snapshot=view.meta,
        pagination=pagination,
        warnings=_merge_warnings(view.warnings, extra_warnings),
        cursor_context=(snap_id, _TOPOLOGY_CURSOR_SCOPE),
    )


def _lifecycle_for_row(
    row: LoaderRowRecord,
    inst_by_row: dict[str, PluginInstanceStateRecord],
    known_pkgs: set[str],
) -> tuple[PluginLifecycleState, RuntimeApplicationState]:
    inst = inst_by_row.get(row.canonical_row_path)
    if inst is not None:
        return inst.lifecycle, inst.runtime_application_state
    installed = (
        "true"
        if (row.resolved_package_name is not None and row.resolved_package_name in known_pkgs)
        else ("unknown" if row.resolved_package_name is None else "false")
    )
    return (
        PluginLifecycleState(
            installed=installed,  # type: ignore[arg-type]
            configured="true",
            enabled=_row_enabled_state(row),
            runtime_verified="unknown",
        ),
        "unknown",
    )


def query_sanitized_config(
    view: LoadedSnapshotView,
    inp: GetSanitizedConfigInput,
    guard: OutputGuard,
) -> GuardedResponse:
    snap = view.snapshot
    snap_id = snap.header.snapshot_id
    scope = inp.scope
    _verify_server_cursor(
        inp.cursor,
        snapshot_id=snap_id,
        tool="get_sanitized_config",
        scope=scope,
    )

    override_map = _build_override_map(snap)
    inst_by_row = {inst.canonical_row_path: inst for inst in snap.plugin_instances}
    known_pkgs = {pkg.package_name for pkg in snap.packages}
    extra_warnings: list[SafeDiagnostic] = []

    all_layers = sorted(
        (
            ConfigLayerStackItem(
                layer_id=layer.layer_id,
                layer_order=layer.layer_order,
                layer_kind=layer.layer_kind,
                availability=layer.availability,
            )
            for layer in snap.composition_layers
        ),
        key=lambda layer: (layer.layer_order, layer.layer_id),
    )

    rows_sorted = sorted(snap.loader_rows, key=lambda r: r.canonical_row_path)
    presets_sorted = sorted(snap.presets, key=lambda p: p.preset_id)

    selected_layers: list[ConfigLayerStackItem] = all_layers
    selected_rows: list[LoaderRowRecord] = []
    selected_presets = presets_sorted
    scope_resolved = scope

    if scope == "summary":
        selected_rows = [
            r
            for r in rows_sorted
            if r.placement == "host_root" or override_map.get(r.canonical_row_path, (False, []))[0]
        ]
    elif scope == "core":
        scope_resolved = "summary"
        extra_warnings.append(
            SafeDiagnostic(
                code="WARN_DEPRECATED_SCOPE_ALIAS",
                severity="warning",
                component="loader_tree_and_presets",
                logical_target="core",
                summary="Scope alias 'core' is deprecated; use 'summary' instead.",
            )
        )
        selected_rows = [
            r
            for r in rows_sorted
            if r.placement == "host_root" or override_map.get(r.canonical_row_path, (False, []))[0]
        ]
    elif scope == "bundles":
        selected_layers = [layer for layer in all_layers if layer.layer_kind == "bundle_patch"]
        selected_rows = []
        selected_presets = []
    elif scope == "all":
        selected_rows = rows_sorted
    elif scope.startswith("row:"):
        target_row = scope[len("row:") :]
        matched = [r for r in rows_sorted if r.canonical_row_path == target_row]
        if not matched:
            raise OutputGuardError(
                "ERR_UNKNOWN_TARGET_ENTITY",
                "Requested loader row path was not found in the active snapshot.",
            )
        selected_rows = matched
        selected_presets = []
    elif scope.startswith("preset:"):
        target_preset = scope[len("preset:") :]
        matched_presets = [p for p in presets_sorted if p.preset_id == target_preset]
        if not matched_presets:
            raise OutputGuardError(
                "ERR_UNKNOWN_TARGET_ENTITY",
                "Requested preset identifier was not found in the active snapshot.",
            )
        selected_presets = matched_presets
        preset_row_id = matched_presets[0].loader_row_id
        selected_rows = [
            r
            for r in rows_sorted
            if r.preset_id == target_preset or r.canonical_row_path == preset_row_id
        ]
    elif scope.startswith("bundle:"):
        target_bundle = scope[len("bundle:") :]
        bundle_exists = any(b.bundle_name == target_bundle for b in snap.bundles)
        layer_id = f"bundle:{target_bundle}"
        if not bundle_exists and not any(layer.layer_id == layer_id for layer in all_layers):
            raise OutputGuardError(
                "ERR_UNKNOWN_TARGET_ENTITY",
                "Requested bundle name was not found in the active snapshot.",
            )
        selected_layers = [layer for layer in all_layers if layer.layer_id == layer_id]
        selected_rows = [
            r
            for r in rows_sorted
            if r.declared_by_layer == layer_id or layer_id in r.overridden_by_layers
        ]
        selected_presets = [
            p
            for p in presets_sorted
            if p.declared_by_layer == layer_id or layer_id in p.overridden_by_layers
        ]
    else:
        raise OutputGuardError(
            "ERR_INVALID_SCOPE",
            "Requested configuration scope is not permitted or recognized.",
        )

    page_rows, pagination, _ = paginate_sequence(
        selected_rows,
        page_size=inp.page_size,
        sort_order="canonical_row_path_asc",
        snapshot_id=snap_id,
        cursor=inp.cursor,
        tool="get_sanitized_config",
        scope=scope,
    )

    row_items: list[SanitizedConfigRowItem] = []
    for r in page_rows:
        replaces_whole, dropped_keys = override_map.get(r.canonical_row_path, (False, []))
        lifecycle, runtime_app_state = _lifecycle_for_row(r, inst_by_row, known_pkgs)
        row_items.append(
            SanitizedConfigRowItem(
                canonical_row_path=r.canonical_row_path,
                module_specifier=r.module_specifier,
                declared_by_layer=r.declared_by_layer,
                winning_config_layer=r.winning_config_layer,
                replaces_whole_config=replaces_whole,
                dropped_config_keys_hint=dropped_keys,
                disabled_directive=r.disabled_directive,
                lifecycle=lifecycle,
                runtime_application_state=runtime_app_state,
                whitelisted_config=r.whitelisted_config,
            )
        )
        if replaces_whole and dropped_keys:
            extra_warnings.append(
                SafeDiagnostic(
                    code="WARN_WHOLE_CONFIG_OVERRIDE_DROPPED_KEYS",
                    severity="warning",
                    component="loader_tree_and_presets",
                    logical_target=r.canonical_row_path,
                    summary="Override replaces whole config and dropped previously declared keys.",
                )
            )
        elif r.whitelisted_config.policy_mode == "default_deny_unknown_plugin":
            extra_warnings.append(
                SafeDiagnostic(
                    code="WARN_UNKNOWN_PLUGIN_DEFAULT_DENY",
                    severity="warning",
                    component="loader_tree_and_presets",
                    logical_target=r.canonical_row_path,
                    summary="Unknown plugin config withheld under default-deny policy.",
                )
            )

    if any(r.lifecycle.enabled == "conditional_js" for r in row_items):
        extra_warnings.append(
            SafeDiagnostic(
                code="WARN_RUNTIME_STATE_UNAVAILABLE",
                severity="warning",
                component="loader_tree_and_presets",
                logical_target=snap_id,
                summary="Static analysis cannot verify runtime activation or !!js evaluation outcomes.",
            )
        )

    if pagination.has_more:
        extra_warnings.append(
            SafeDiagnostic(
                code="WARN_RESPONSE_TRUNCATED",
                severity="warning",
                component="loader_tree_and_presets",
                logical_target=scope_resolved,
                summary=(
                    f"Returned {pagination.returned_count} of {pagination.total_count} rows; "
                    "pass next_cursor to fetch the next page."
                ),
            )
        )

    capped_layers = selected_layers[:64]
    if len(selected_layers) > len(capped_layers):
        extra_warnings.append(
            SafeDiagnostic(
                code="WARN_RESPONSE_TRUNCATED",
                severity="warning",
                component="profile_composition",
                logical_target=scope_resolved,
                summary=(
                    f"Returned {len(capped_layers)} of {len(selected_layers)} composition layers "
                    "(capped at 64)."
                ),
            )
        )

    preset_policy_items = [
        SanitizedConfigPresetPolicyItem(
            preset_id=p.preset_id,
            whole_config_overridden=p.whole_config_overridden,
            tool_policy=p.tool_policy,
        )
        for p in selected_presets[:50]
    ]
    if len(selected_presets) > len(preset_policy_items):
        extra_warnings.append(
            SafeDiagnostic(
                code="WARN_RESPONSE_TRUNCATED",
                severity="warning",
                component="loader_tree_and_presets",
                logical_target=scope_resolved,
                summary=(
                    f"Returned {len(preset_policy_items)} of {len(selected_presets)} preset policies "
                    "(capped at 50)."
                ),
            )
        )

    data = GetSanitizedConfigData(
        scope_resolved=scope_resolved,
        layer_stack=capped_layers,
        rows=row_items,
        presets_policy=preset_policy_items,
    )
    return guard.build_tool_response(
        "get_sanitized_config",
        data,
        snapshot=view.meta,
        pagination=pagination,
        warnings=_merge_warnings(view.warnings, extra_warnings),
        cursor_context=(snap_id, scope),
    )


def query_prompt_pipeline(
    view: LoadedSnapshotView,
    inp: GetPromptPipelineInput,
    guard: OutputGuard,
) -> GuardedResponse:
    snap = view.snapshot
    snap_id = snap.header.snapshot_id
    scope = f"preset:{inp.preset_id}" if inp.preset_id is not None else "all"
    _verify_server_cursor(
        inp.cursor,
        snapshot_id=snap_id,
        tool="get_prompt_pipeline",
        scope=scope,
    )

    if inp.preset_id is not None:
        if not any(p.preset_id == inp.preset_id for p in snap.presets):
            raise OutputGuardError(
                "ERR_UNKNOWN_TARGET_ENTITY",
                "Requested preset identifier was not found in the active snapshot.",
            )

    pp = snap.prompt_pipeline
    sections_filtered = [
        s
        for s in pp.sections
        if inp.preset_id is None or s.scope_level == "global" or s.preset_id == inp.preset_id
    ]
    sections_sorted = sorted(
        sections_filtered,
        key=lambda s: (
            s.declared_order is None,
            s.declared_order if s.declared_order is not None else 0,
            s.section_name,
            s.owner_row_path,
        ),
    )
    contexts_all = sorted(
        (
            c
            for c in pp.contexts
            if inp.preset_id is None or c.scope_level == "global" or c.preset_id == inp.preset_id
        ),
        key=lambda c: (
            c.declared_order is None,
            c.declared_order if c.declared_order is not None else 0,
            c.context_name,
            c.owner_row_path,
        ),
    )
    contexts_filtered = contexts_all[:128]
    vars_all = sorted(pp.variables, key=lambda v: (v.variable_name, v.owner_row_path))
    vars_sorted = vars_all[:128]

    page_sections, pagination, _ = paginate_sequence(
        sections_sorted,
        page_size=inp.page_size,
        sort_order="declared_order_asc",
        snapshot_id=snap_id,
        cursor=inp.cursor,
        tool="get_prompt_pipeline",
        scope=scope,
    )

    extra_warnings: list[SafeDiagnostic] = []
    if pp.assembly_confidence == "static_inferred":
        extra_warnings.append(
            SafeDiagnostic(
                code="WARN_STATIC_PROMPT_ESTIMATE",
                severity="warning",
                component="prompt_pipeline",
                logical_target=snap_id,
                summary="Prompt pipeline assembly is statically inferred and unverified at runtime.",
            )
        )
    if any(s.stripped_by for s in page_sections) or any(c.stripped_by for c in contexts_filtered):
        extra_warnings.append(
            SafeDiagnostic(
                code="WARN_SCOPE_SECTION_STRIPPED",
                severity="warning",
                component="prompt_pipeline",
                logical_target=scope,
                summary="One or more prompt sections or contexts are stripped by preset scope rules.",
            )
        )
    if pagination.has_more:
        extra_warnings.append(
            SafeDiagnostic(
                code="WARN_RESPONSE_TRUNCATED",
                severity="warning",
                component="prompt_pipeline",
                logical_target=scope,
                summary=(
                    f"Returned {pagination.returned_count} of {pagination.total_count} prompt sections; "
                    "pass next_cursor to fetch the next page."
                ),
            )
        )
    if len(contexts_all) > len(contexts_filtered):
        extra_warnings.append(
            SafeDiagnostic(
                code="WARN_RESPONSE_TRUNCATED",
                severity="warning",
                component="prompt_pipeline",
                logical_target=scope,
                summary=(
                    f"Returned {len(contexts_filtered)} of {len(contexts_all)} prompt contexts "
                    "(capped at 128)."
                ),
            )
        )
    if len(vars_all) > len(vars_sorted):
        extra_warnings.append(
            SafeDiagnostic(
                code="WARN_RESPONSE_TRUNCATED",
                severity="warning",
                component="prompt_pipeline",
                logical_target=scope,
                summary=(
                    f"Returned {len(vars_sorted)} of {len(vars_all)} prompt variables "
                    "(capped at 128)."
                ),
            )
        )

    data = GetPromptPipelineData(
        availability=pp.availability,
        prompt_mode_effective=pp.prompt_mode_effective,
        assembly_confidence=pp.assembly_confidence,
        system_prompt_service_config=pp.system_prompt_service_config,
        sections=page_sections,
        contexts=contexts_filtered,
        variables=vars_sorted,
    )
    return guard.build_tool_response(
        "get_prompt_pipeline",
        data,
        snapshot=view.meta,
        pagination=pagination,
        warnings=_merge_warnings(view.warnings, extra_warnings),
        cursor_context=(snap_id, scope),
    )


def query_runtime_health(
    view: LoadedSnapshotView,
    inp: GetRuntimeHealthInput,
    guard: OutputGuard,
) -> GuardedResponse:
    rh = view.snapshot.runtime_health
    min_rank = _LOG_LEVEL_RANK[inp.min_level]

    filtered_groups = sorted(
        (g for g in rh.log_digest.error_groups if _LOG_LEVEL_RANK.get(g.level, 0) >= min_rank),
        key=lambda g: (-_LOG_LEVEL_RANK.get(g.level, 0), -g.count, g.component, g.error_category),
    )
    capped_groups = filtered_groups[: inp.limit]
    extra_warnings: list[SafeDiagnostic] = []
    if len(filtered_groups) > inp.limit:
        extra_warnings.append(
            SafeDiagnostic(
                code="WARN_RESPONSE_TRUNCATED",
                severity="warning",
                component="runtime_health",
                logical_target="log_digest",
                summary=f"Returned top {inp.limit} of {len(filtered_groups)} log error groups.",
            )
        )

    log_digest = LogDigestInfo(
        availability=rh.log_digest.availability,
        raw_logs_exposed=False,
        error_groups=capped_groups,
    )
    data = GetRuntimeHealthData(
        availability=rh.availability,
        processes=rh.processes,
        schedules_and_heartbeats=rh.schedules_and_heartbeats,
        log_digest=log_digest,
    )
    return guard.build_tool_response(
        "get_runtime_health",
        data,
        snapshot=view.meta,
        warnings=_merge_warnings(view.warnings, extra_warnings),
    )


def _select_preferred_package(packages: list[PackageRecord]) -> PackageRecord:
    return sorted(
        packages,
        key=lambda p: (
            _ORIGIN_PREFERENCE.get(p.resolution_origin, 9),
            p.package_key,
        ),
    )[0]


def _normalize_subpath(raw_subpath: str) -> str:
    cleaned = raw_subpath.strip()
    if cleaned in ("", "."):
        return "."
    if cleaned.startswith("./"):
        return cleaned
    if cleaned.startswith("/"):
        return f".{cleaned}"
    return f"./{cleaned}"


def query_plugin_summary(
    view: LoadedSnapshotView,
    inp: GetPluginSummaryInput,
    guard: OutputGuard,
) -> GuardedResponse:
    snap = view.snapshot
    target = inp.target
    pkg: PackageRecord | None = None
    mounted_instances: list[PluginInstanceStateRecord] = []

    if target.startswith("row:"):
        row_path = target[len("row:") :]
        matched_inst = [i for i in snap.plugin_instances if i.canonical_row_path == row_path]
        if matched_inst:
            mounted_instances = matched_inst
            pkg_name = matched_inst[0].package_name
        else:
            matched_row = next((r for r in snap.loader_rows if r.canonical_row_path == row_path), None)
            if matched_row is None:
                raise OutputGuardError(
                    "ERR_UNKNOWN_TARGET_ENTITY",
                    "Requested loader row target was not found in the active snapshot.",
                )
            pkg_name = matched_row.resolved_package_name
        if pkg_name is not None:
            candidates = [p for p in snap.packages if p.package_name == pkg_name]
            if candidates:
                pkg = _select_preferred_package(candidates)
        if pkg is None:
            raise OutputGuardError(
                "ERR_UNKNOWN_TARGET_ENTITY",
                "Package metadata for the requested row target is not available in the snapshot.",
            )
    else:
        subpath_filter: str | None = None
        if "#" in target:
            pkg_name, raw_sub = target.split("#", 1)
            subpath_filter = _normalize_subpath(raw_sub)
        else:
            pkg_name = target

        candidates = [p for p in snap.packages if p.package_name == pkg_name]
        if not candidates:
            raise OutputGuardError(
                "ERR_UNKNOWN_TARGET_ENTITY",
                "Requested package target was not found in the active snapshot.",
            )
        pkg = _select_preferred_package(candidates)
        mounted_instances = sorted(
            (
                i
                for i in snap.plugin_instances
                if i.package_name == pkg_name
                and (
                    subpath_filter is None
                    or (
                        i.subpath_export is not None
                        and _normalize_subpath(i.subpath_export) == subpath_filter
                    )
                )
            ),
            key=lambda i: i.canonical_row_path,
        )
        if (
            subpath_filter is not None
            and not mounted_instances
            and not any(_normalize_subpath(e.subpath) == subpath_filter for e in pkg.manifest.exports_map)
        ):
            raise OutputGuardError(
                "ERR_UNKNOWN_TARGET_ENTITY",
                "Requested package subpath export was not found in the active snapshot.",
            )

    # Never fabricate README body; enforce policy-honest availability.
    if pkg.manifest.readme_meta.present:
        readme_avail = (
            "redacted_by_policy"
            if pkg.manifest.readme_meta.excerpt_policy == "disabled_by_default"
            else "uncollected"
        )
    else:
        readme_avail = "empty"

    extra_warnings: list[SafeDiagnostic] = []
    if pkg.adapter_support == "unknown_default_deny":
        extra_warnings.append(
            SafeDiagnostic(
                code="WARN_UNKNOWN_PLUGIN_DEFAULT_DENY",
                severity="warning",
                component="bundles_and_packages",
                logical_target=pkg.package_name,
                summary="No dedicated adapter registered; config fields withheld under default-deny policy.",
            )
        )

    capped_instances = mounted_instances[:64]
    if len(mounted_instances) > len(capped_instances):
        extra_warnings.append(
            SafeDiagnostic(
                code="WARN_RESPONSE_TRUNCATED",
                severity="warning",
                component="bundles_and_packages",
                logical_target=pkg.package_name,
                summary=(
                    f"Returned {len(capped_instances)} of {len(mounted_instances)} mounted instances "
                    "(capped at 64)."
                ),
            )
        )

    data = GetPluginSummaryData(
        package=pkg,
        mounted_instances=capped_instances,
        readme_excerpt=ReadmeExcerptInfo(
            availability=readme_avail,  # type: ignore[arg-type]
            content=None,
        ),
        runtime_registrations_status="runtime_only",
    )
    return guard.build_tool_response(
        "get_plugin_summary",
        data,
        snapshot=view.meta,
        warnings=_merge_warnings(view.warnings, extra_warnings),
    )


def _item_freshness(
    entry: SnapshotHistoryEntry,
    *,
    effective_latest_id: str | None,
    last_attempt_outcome: str,
    degraded_from_unreadable: bool,
    active_lkg_freshness: FreshnessStatus | None,
    now_dt: datetime,
) -> FreshnessStatus:
    if entry.snapshot_id == effective_latest_id:
        if active_lkg_freshness is not None:
            return active_lkg_freshness
        if degraded_from_unreadable or last_attempt_outcome in (
            "failed_kept_previous",
            "failed_no_valid_snapshot",
        ):
            return "stale_due_to_failed_refresh"
    age_seconds = max(0, int((now_dt - _parse_utc(entry.collected_at)).total_seconds()))
    if age_seconds > entry.ttl_seconds:
        return "stale_ttl_expired"
    return "fresh"


def query_list_snapshots(
    reader: SnapshotReader,
    inp: ListSnapshotsInput,
    guard: OutputGuard,
    *,
    now: datetime | None = None,
) -> GuardedResponse:
    now_dt = _utc_now(now)
    _verify_server_cursor(
        inp.cursor,
        snapshot_id=STORE_INDEX_CURSOR_SCOPE,
        tool="list_snapshots",
        scope=_LIST_SNAPSHOTS_CURSOR_SCOPE,
    )

    history_view = reader.inspect_verified_history(now=now_dt)
    index = history_view.index

    active_meta = None
    active_warnings: tuple[SafeDiagnostic, ...] = ()
    if history_view.effective_latest_snapshot_id is not None:
        try:
            active_view = reader.load_snapshot(None, now=now_dt)
            active_meta = active_view.meta
            active_warnings = active_view.warnings
        except OutputGuardError:
            active_meta = None

    active_lkg_freshness: FreshnessStatus | None = (
        active_meta.freshness
        if active_meta is not None and active_meta.snapshot_id == history_view.effective_latest_snapshot_id
        else None
    )
    degraded_from_unreadable = bool(history_view.unreadable_snapshot_ids)

    entries_sorted = sorted(
        history_view.verified_entries,
        key=lambda e: (e.collected_at, e.snapshot_id),
        reverse=True,
    )
    listed_items = [
        ListedSnapshotItem(
            snapshot_id=e.snapshot_id,
            collected_at=e.collected_at,
            completeness=e.completeness,
            freshness=_item_freshness(
                e,
                effective_latest_id=history_view.effective_latest_snapshot_id,
                last_attempt_outcome=index.last_attempt.outcome,
                degraded_from_unreadable=degraded_from_unreadable,
                active_lkg_freshness=active_lkg_freshness,
                now_dt=now_dt,
            ),
            target_fingerprint=e.target_fingerprint,
            dsh_version=e.dsh_version,
        )
        for e in entries_sorted
    ]

    page_items, pagination, _ = paginate_sequence(
        listed_items,
        page_size=inp.limit,
        sort_order="collected_at_desc",
        snapshot_id=STORE_INDEX_CURSOR_SCOPE,
        cursor=inp.cursor,
        tool="list_snapshots",
        scope=_LIST_SNAPSHOTS_CURSOR_SCOPE,
    )

    extra_warnings: list[SafeDiagnostic] = []
    if pagination.has_more:
        extra_warnings.append(
            SafeDiagnostic(
                code="WARN_RESPONSE_TRUNCATED",
                severity="warning",
                component="profile_composition",
                logical_target=STORE_INDEX_CURSOR_SCOPE,
                summary=(
                    f"Returned {pagination.returned_count} of {pagination.total_count} snapshots; "
                    "pass next_cursor to fetch the next page."
                ),
            )
        )

    data = ListSnapshotsData(
        latest_valid_snapshot_id=history_view.effective_latest_snapshot_id,
        previous_valid_snapshot_id=history_view.effective_previous_snapshot_id,
        last_attempt=index.last_attempt,
        snapshots=page_items,
    )
    return guard.build_tool_response(
        "list_snapshots",
        data,
        snapshot=active_meta,
        pagination=pagination,
        warnings=_merge_warnings(history_view.warnings, active_warnings, extra_warnings),
        cursor_context=(STORE_INDEX_CURSOR_SCOPE, _LIST_SNAPSHOTS_CURSOR_SCOPE),
    )


def query_compare_snapshots(
    load_by_id: Callable[[str], LoadedSnapshotView],
    inp: CompareSnapshotsInput,
    guard: OutputGuard,
) -> GuardedResponse:
    base_view = load_by_id(inp.base_snapshot_id)
    target_view = load_by_id(inp.target_snapshot_id)
    diff, diff_warnings = compute_snapshot_diff_with_warnings(
        base_view.snapshot,
        target_view.snapshot,
        sections=inp.sections,
    )
    return guard.build_tool_response(
        "compare_snapshots",
        diff,
        snapshot=target_view.meta,
        warnings=_merge_warnings(base_view.warnings, target_view.warnings, diff_warnings),
    )


__all__ = [
    "query_compare_snapshots",
    "query_dsh_topology",
    "query_list_snapshots",
    "query_plugin_summary",
    "query_prompt_pipeline",
    "query_runtime_health",
    "query_sanitized_config",
]
