from collections import Counter, defaultdict
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from pydantic import BaseModel

from .wire import JsonObject

INSTALLATION_STATES = {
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
    state: str
    observed_at: str | None
    patch_completed_at: str | None
    task_id: int | None
    plan_state: int | None
    timestamp_quality: Literal["recent", "old", "unknown"]


def positive_integer(value: Any) -> int | None:
    return value if type(value) is int and value > 0 else None


def state_integer(value: Any) -> int | None:
    return value if type(value) is int else None


def text(value: Any) -> str | None:
    return value if isinstance(value, str) and value else None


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
    groups: dict[int | None, list[JsonObject]] = defaultdict(list)
    for row in rows:
        groups[positive_integer(row.get("nVulnHstPatchId"))].append(row)
    result = []
    for identifier, evidence in sorted(groups.items(), key=lambda pair: pair[0] or 0):

        def agreed(field: str, evidence: list[JsonObject] = evidence) -> Any:
            values = [row.get(field) for row in evidence if row.get(field) is not None]
            return values[0] if values and all(value == values[0] for value in values) else None

        patch_id = positive_integer(agreed("nPatchDbId"))
        code = state_integer(agreed("nVulnHstPatchInstallState")) if identifier else None
        observed = text(agreed("tmVulnHstPatchTimestamp"))
        result.append(
            PatchObservation(
                host_patch_id=identifier,
                patch_id=patch_id,
                state_code=code,
                state=INSTALLATION_STATES.get(code, "unknown") if identifier else "missing_link",
                observed_at=observed,
                patch_completed_at=text(agreed("tmPatchTime")),
                task_id=positive_integer(agreed("nTaskId")),
                plan_state=state_integer(agreed("nFixPlanState")),
                timestamp_quality=timestamp_quality(observed, now, stale_hours),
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
