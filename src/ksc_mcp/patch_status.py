from collections import Counter, defaultdict
from datetime import UTC, datetime, timedelta
from typing import Literal

from pydantic import BaseModel

from .wire import JsonObject, optional_integer, optional_text, positive_integer

InstallationState = Literal[
    "unknown",
    "not_applicable",
    "not_installed",
    "assigned",
    "installing",
    "installed",
    "failed",
    "reboot_required",
    "major_version_available",
    "missing_link",
]
INSTALLATION_STATES: dict[int, InstallationState] = {
    0: "unknown",
    1: "not_applicable",
    2: "not_installed",
    3: "assigned",
    4: "installing",
    5: "installed",
    6: "failed",
    7: "reboot_required",
    8: "major_version_available",
}
PATCH_FIELDS = (
    "nVulnHstPatchId",
    "nVulnHstPatchInstallState",
    "tmVulnHstPatchTimestamp",
    "tmPatchTime",
    "nTaskId",
    "nFixPlanState",
)


class PatchObservation(BaseModel):
    host_patch_id: int | None
    patch_id: int | None
    state_code: int | None
    state: InstallationState
    observed_at: str | None
    patch_completed_at: str | None
    task_id: int | None
    plan_state: int | None
    timestamp_quality: Literal["recent", "old", "unknown"]
    conflicting_fields: list[str]
    source_rows: int


def timestamp_quality(
    value: str | None, now: datetime, hours: int
) -> Literal["recent", "old", "unknown"]:
    if value is None:
        return "unknown"
    try:
        observation = datetime.fromisoformat(value)
        if observation.tzinfo is None:
            observation = observation.replace(tzinfo=UTC)
    except ValueError:
        return "unknown"
    if observation > now:
        return "unknown"
    return "old" if now - observation > timedelta(hours=hours) else "recent"


def patch_observations(
    rows: list[JsonObject], now: datetime, stale_hours: int
) -> list[PatchObservation]:
    # The per-host patch ID establishes the instance-level association.
    groups: dict[tuple[int | None, int | None], list[JsonObject]] = defaultdict(list)
    for row in rows:
        host_patch_id = positive_integer(row.get("nVulnHstPatchId"))
        patch_id = positive_integer(row.get("nPatchDbId")) if host_patch_id is None else None
        groups[host_patch_id, patch_id].append(row)
    result = []
    for (identifier, _), evidence in sorted(
        groups.items(), key=lambda pair: (pair[0][0] or 0, pair[0][1] or 0)
    ):
        values: JsonObject = {}
        conflicts = []
        for field in (*PATCH_FIELDS, "nPatchDbId"):
            candidates = [row[field] for row in evidence if row.get(field) is not None]
            if not candidates:
                continue
            if all(
                type(value) is type(candidates[0]) and value == candidates[0]
                for value in candidates
            ):
                values[field] = candidates[0]
            else:
                conflicts.append(field)

        patch_id = positive_integer(values.get("nPatchDbId"))
        code = optional_integer(values.get("nVulnHstPatchInstallState"))
        if identifier is None or "nPatchDbId" in conflicts:
            code = None
        observed = optional_text(values.get("tmVulnHstPatchTimestamp")) if identifier else None
        result.append(
            PatchObservation(
                host_patch_id=identifier,
                patch_id=patch_id,
                state_code=code,
                state=(INSTALLATION_STATES.get(code, "unknown") if code is not None else "unknown")
                if identifier
                else "missing_link",
                observed_at=observed,
                patch_completed_at=optional_text(values.get("tmPatchTime")),
                task_id=positive_integer(values.get("nTaskId")),
                plan_state=optional_integer(values.get("nFixPlanState")),
                timestamp_quality=timestamp_quality(observed, now, stale_hours),
                conflicting_fields=conflicts,
                source_rows=len(evidence),
            )
        )
    return result


class PatchSummary(BaseModel):
    findings: int
    by_installation_state: dict[str, int]
    by_timestamp_quality: dict[str, int]


def summarize_patches(items: list[list[PatchObservation]]) -> PatchSummary:
    observations = [patch for patches in items for patch in patches]
    return PatchSummary(
        findings=len(items),
        by_installation_state=dict(Counter(patch.state for patch in observations)),
        by_timestamp_quality=dict(Counter(patch.timestamp_quality for patch in observations)),
    )
