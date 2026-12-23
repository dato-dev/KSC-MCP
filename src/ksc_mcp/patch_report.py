from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

from .inventory import Inventory, next_page_offset
from .patch_status import (
    PATCH_FIELDS,
    InstallationState,
    PatchObservation,
    PatchSummary,
    patch_observations,
    summarize_patches,
    timestamp_quality,
)
from .settings import KscScope
from .vulnerability_report import Coverage, Finding, VulnerabilityFilters, group_vulnerabilities
from .wire import JsonObject, KscError


class PatchFinding(Finding):
    patches: list[PatchObservation]
    agent_contact_quality: Literal["recent", "old", "unknown"]


class PatchFilters(VulnerabilityFilters):
    state: Literal["current", "historical", "all"] = "all"
    host_id: str | None = Field(default=None, min_length=1, max_length=256)
    instance_id: int | None = Field(default=None, gt=0, strict=True)
    instance_uid: str | None = Field(default=None, min_length=1, max_length=256)
    installation_state: InstallationState | None = None
    stale_hours: int = Field(default=24, ge=1, le=8760, strict=True)

    def matches(self, item: Finding) -> bool | None:
        if self.instance_id is not None and item.instance_id != self.instance_id:
            return False if item.instance_id is not None else None
        if self.instance_uid is not None and item.instance_uid != self.instance_uid:
            return False if item.instance_uid is not None else None
        return super().matches(item)

    def source_fields(self) -> tuple[str, ...]:
        return (*super().source_fields(), *PATCH_FIELDS)

    def includes_host(self, host_id: str) -> bool:
        return self.host_id is None or self.host_id == host_id

    def select_finding(
        self, host: JsonObject, rows: list[JsonObject], coverage: Coverage, now: datetime
    ) -> PatchFinding | None:
        item = super().select_finding(host, rows, coverage, now)
        if item is None:
            return None
        patches = patch_observations(rows, now, self.stale_hours)
        if self.installation_state not in (None, "unknown", "missing_link") and any(
            patch.state in ("unknown", "missing_link") for patch in patches
        ):
            coverage.unassessable_findings += 1
        selected = [
            patch
            for patch in patches
            if self.installation_state is None or patch.state == self.installation_state
        ]
        if not selected:
            return None
        details = item.model_dump()
        details["patch_ids"] = sorted({p.patch_id for p in selected if p.patch_id is not None})
        return PatchFinding(
            **details,
            patches=selected,
            agent_contact_quality=timestamp_quality(
                item.last_agent_connection, now, self.stale_hours
            ),
        )


class PatchReport(BaseModel):
    scope: KscScope
    group_id: int
    group_path: str | None
    include_subgroups: bool
    collected_at: datetime
    coverage: Coverage
    source: str = "v_vapm_vulnerability"
    filters: PatchFilters
    summary: PatchSummary
    items: list[PatchFinding]
    total: int
    offset: int = 0
    next_offset: int | None = None

    def page(self, offset: int, limit: int) -> PatchReport:
        items = self.items[offset : offset + limit]
        return self.model_copy(
            update={
                "items": items,
                "offset": offset,
                "next_offset": next_page_offset(offset, len(items), self.total),
                "coverage": self.coverage.model_copy(
                    update={
                        "error_host_ids": self.coverage.error_host_ids[:25],
                    }
                ),
            }
        )


async def group_patch_status(
    inventory: Inventory, group_id: int, include_subgroups: bool, filters: PatchFilters
) -> PatchReport:
    selection = await group_vulnerabilities(inventory, group_id, include_subgroups, filters)
    items = [item for item in selection.items if isinstance(item, PatchFinding)]
    if len(items) != selection.total:
        raise KscError("Unexpected patch report finding type")
    return PatchReport(
        scope=selection.scope,
        group_id=group_id,
        group_path=selection.group_path,
        include_subgroups=include_subgroups,
        collected_at=selection.collected_at,
        coverage=selection.coverage,
        filters=filters,
        total=selection.total,
        items=items,
        summary=summarize_patches([item.patches for item in items]),
    )
