"""v0.2.0 metadata-only structured SnapshotDiff models.

Mirrors docs/proposals/v0.2.0/schemas/snapshot-diff.schema.json.
"""

from __future__ import annotations

from typing import Annotated

from pydantic import Field, StrictBool, StrictInt, StrictStr

from dsh_inspector.contracts._base import ContractModel
from dsh_inspector.contracts.common import (
    CanonicalRowPath,
    NpmPackageName,
    PresetId,
    SafeConfigKey,
    SafeIdentifier,
    SemVerRange,
    SemVerString,
    SnapshotId,
    ToolPatternIdentifier,
    UtcTimestamp,
)
from dsh_inspector.contracts.snapshot import (
    CordisDirection,
    CordisPlane,
    EnabledState,
    ResolutionOrigin,
)


class DiffSummaryCounts(ContractModel):
    bundles_changed: Annotated[StrictInt, Field(ge=0)]
    packages_changed: Annotated[StrictInt, Field(ge=0)]
    loader_rows_changed: Annotated[StrictInt, Field(ge=0)]
    presets_changed: Annotated[StrictInt, Field(ge=0)]
    dependencies_changed: Annotated[StrictInt, Field(ge=0)]
    prompt_entries_changed: Annotated[StrictInt, Field(ge=0)]
    newly_incompatible_packages: Annotated[StrictInt, Field(ge=0)]


class NewlyIncompatiblePackage(ContractModel):
    package_name: NpmPackageName
    engines_dsh: SemVerRange | None


class VersionDiff(ContractModel):
    dsh_version_from: SemVerString | None
    dsh_version_to: SemVerString | None
    dsh_version_changed: StrictBool
    newly_incompatible: Annotated[list[NewlyIncompatiblePackage], Field(max_length=64)]
    resolved_incompatible: Annotated[list[NpmPackageName], Field(max_length=64)]


class BundleReorderedItem(ContractModel):
    bundle_name: NpmPackageName
    order_from: Annotated[StrictInt, Field(ge=0)]
    order_to: Annotated[StrictInt, Field(ge=0)]


class BundleOriginOrVersionChange(ContractModel):
    bundle_name: NpmPackageName
    origin_from: ResolutionOrigin
    origin_to: ResolutionOrigin
    version_from: SemVerString | None
    version_to: SemVerString | None


class BundleDiff(ContractModel):
    added: Annotated[list[NpmPackageName], Field(max_length=128)]
    removed: Annotated[list[NpmPackageName], Field(max_length=128)]
    reordered: Annotated[list[BundleReorderedItem], Field(max_length=128)]
    origin_or_version_changed: Annotated[list[BundleOriginOrVersionChange], Field(max_length=128)]


class LoaderRowStateChange(ContractModel):
    canonical_row_path: CanonicalRowPath
    enabled_from: EnabledState
    enabled_to: EnabledState


class LoaderRowOverrideChange(ContractModel):
    canonical_row_path: CanonicalRowPath
    winning_layer_from: Annotated[StrictStr, Field(max_length=128)] | None
    winning_layer_to: Annotated[StrictStr, Field(max_length=128)] | None
    changed_allowlisted_keys: Annotated[list[SafeConfigKey], Field(max_length=64)]


class LoaderRowDiff(ContractModel):
    added: Annotated[list[CanonicalRowPath], Field(max_length=256)]
    removed: Annotated[list[CanonicalRowPath], Field(max_length=256)]
    state_changed: Annotated[list[LoaderRowStateChange], Field(max_length=256)]
    override_changed: Annotated[list[LoaderRowOverrideChange], Field(max_length=256)]


class PresetPolicyChange(ContractModel):
    preset_id: PresetId
    mounted_tools_added: Annotated[list[CanonicalRowPath], Field(max_length=64)]
    mounted_tools_removed: Annotated[list[CanonicalRowPath], Field(max_length=64)]
    denied_global_tools_added: Annotated[list[ToolPatternIdentifier], Field(max_length=64)]
    denied_global_tools_removed: Annotated[list[ToolPatternIdentifier], Field(max_length=64)]
    shadowed_tools_changed: Annotated[list[SafeIdentifier], Field(max_length=64)]
    scoped_plugins_added: Annotated[list[CanonicalRowPath], Field(max_length=64)]
    scoped_plugins_removed: Annotated[list[CanonicalRowPath], Field(max_length=64)]


class PresetDiff(ContractModel):
    added: Annotated[list[PresetId], Field(max_length=64)]
    removed: Annotated[list[PresetId], Field(max_length=64)]
    policy_changed: Annotated[list[PresetPolicyChange], Field(max_length=64)]


class CordisServiceDiffEdge(ContractModel):
    row_path: CanonicalRowPath
    service_name: SafeIdentifier
    plane: CordisPlane
    direction: CordisDirection


class DependencyDiff(ContractModel):
    cordis_services_added: Annotated[list[CordisServiceDiffEdge], Field(max_length=128)]
    cordis_services_removed: Annotated[list[CordisServiceDiffEdge], Field(max_length=128)]
    npm_edges_added_count: Annotated[StrictInt, Field(ge=0)]
    npm_edges_removed_count: Annotated[StrictInt, Field(ge=0)]


class PromptDiff(ContractModel):
    sections_added: Annotated[list[SafeIdentifier], Field(max_length=64)]
    sections_removed: Annotated[list[SafeIdentifier], Field(max_length=64)]
    contexts_added: Annotated[list[SafeIdentifier], Field(max_length=64)]
    contexts_removed: Annotated[list[SafeIdentifier], Field(max_length=64)]
    scope_strips_or_shadows_changed: Annotated[list[SafeIdentifier], Field(max_length=64)]


class SnapshotDiff(ContractModel):
    base_snapshot_id: SnapshotId
    target_snapshot_id: SnapshotId
    base_collected_at: UtcTimestamp
    target_collected_at: UtcTimestamp
    identical_fingerprint: StrictBool
    summary_counts: DiffSummaryCounts
    version_diff: VersionDiff
    bundle_diff: BundleDiff
    loader_row_diff: LoaderRowDiff
    preset_diff: PresetDiff
    dependency_diff: DependencyDiff
    prompt_diff: PromptDiff


__all__ = [
    "DiffSummaryCounts",
    "NewlyIncompatiblePackage",
    "VersionDiff",
    "BundleReorderedItem",
    "BundleOriginOrVersionChange",
    "BundleDiff",
    "LoaderRowStateChange",
    "LoaderRowOverrideChange",
    "LoaderRowDiff",
    "PresetPolicyChange",
    "PresetDiff",
    "CordisServiceDiffEdge",
    "DependencyDiff",
    "PromptDiff",
    "SnapshotDiff",
]
