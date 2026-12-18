from base64 import b64decode
from binascii import Error as BinaryDecodeError
from collections import Counter
from datetime import UTC, datetime, timedelta
from itertools import batched
from typing import Annotated, Literal

from anyio import create_task_group
from pydantic import BaseModel, ConfigDict, Field

from .inventory import (
    GROUP_PATH,
    HOST_ID,
    MAX_CONCURRENT_HOST_REQUESTS,
    HostIdentity,
    Inventory,
    next_page_offset,
)
from .wire import JsonObject, KscError, as_id

HostStatus = Literal["ok", "critical", "warning", "unknown"]
DataQuality = Literal["fresh", "stale", "unknown"]
Hours = Annotated[int, Field(ge=1, le=8760, strict=True)]
ReasonBit = Annotated[int, Field(ge=0, le=31, strict=True)]
DEFAULT_STALE_AFTER_HOURS = 24
DEFAULT_PROTECTION_PAGE_SIZE = 25

HOST_STATUSES: dict[int, HostStatus] = {0: "ok", 1: "critical", 2: "warning"}
STATUS_REASONS = {
    0: "agent_inactive_while_host_visible",
    1: "rtp_inactive_too_long",
    2: "antivirus_not_running",
    3: "detected_threats_above_threshold",
    4: "rtp_settings_mismatch",
    5: "antivirus_not_installed",
    6: "full_scan_overdue",
    7: "antivirus_bases_outdated",
    8: "network_agent_contact_overdue",
    9: "old_license",
    10: "uncured_objects_above_threshold",
    11: "reboot_overdue",
    12: "incompatible_applications",
    13: "vulnerabilities_detected",
    14: "os_update_search_overdue",
    15: "encryption_status_mismatch",
    16: "mobile_policy_mismatch",
    17: "unhandled_incidents",
    18: "managed_product_status",
    19: "disk_space_or_sync_problem",
}
HOST_VISIBLE_BIT = 0
AGENT_INSTALLED_BIT = 2
AGENT_ALIVE_BIT = 3
PROTECTION_INSTALLED_BIT = 4
RTP_STATES = {
    0: "unknown",
    1: "stopped",
    2: "suspended",
    3: "starting",
    4: "running",
    5: "running_maximum_protection",
    6: "running_maximum_speed",
    7: "running_recommended_settings",
    8: "running_custom_settings",
    9: "failed",
}
COMPONENT_STATES = {
    0: "unknown",
    1: "stopped",
    2: "paused",
    3: "starting",
    4: "running",
    9: "failed",
    10: "not_installed",
    11: "no_license",
}
COMPONENT_FIELDS = {
    "edr": "KLHST_WKS_EDR_STATUS",
    "dlp": "KLHST_WKS_DLP_STATUS",
    "email_antivirus": "KLHST_WKS_EMAIL_AV_STATUS",
    "anti_spam": "KLHST_WKS_ANTI_SPAM_STATUS",
    "collaboration_server_protection": "KLHST_WKS_COLLAB_SRVS_STATUS",
}
KNOWN_COMPONENT_IDS = {
    "59C431F07D5C4633AC7BFCB569A2B394": "anti_spam",
    "952E730B74394BB8A3DC0005FF9896DF": "dlp",
    "EC63B07296A940C59BDF8AA641D9FC21": "collaboration_server_protection",
    "AD73C0B0F9C04982A6BED48998E7BB91": "email_antivirus",
    "7275439F21EE4C799A1A6EF02CF53920": "edr",
}
PROTECTION_FIELDS = (
    "KLHST_WKS_STATUS_ID",
    "KLHST_WKS_STATUS_MASK",
    "KLHST_WKS_STATUS_HSDP",
    "KLHST_WKS_STATUS",
    "KLHST_WKS_LAST_VISIBLE",
    "KLHST_WKS_LAST_INFOUDATE",
    "KLHST_WKS_LAST_UPDATE",
    "KLHST_WKS_NAG_VERSION",
    "KLHST_WKS_RTP_AV_VERSION",
    "KLHST_WKS_RTP_AV_BASES_TIME",
    "KLHST_WKS_RTP_STATE",
    "KLHST_WKS_RTP_ERROR_CODE",
    *COMPONENT_FIELDS.values(),
)


class ProtectionFilters(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: HostStatus | None = None
    reason_bit: ReasonBit | None = None
    host_info_quality: DataQuality | None = None
    agent_contact_quality: DataQuality | None = None
    bases_quality: DataQuality | None = None


class Observation(BaseModel):
    timestamp: str | None
    age_hours: float | None = None
    quality: DataQuality = "unknown"


class StateReading(BaseModel):
    code: int | None
    state: str


class StatusReason(BaseModel):
    bit: int
    reason: str


class ReasonCount(StatusReason):
    host_count: int


class ManagedComponent(BaseModel):
    component_id: str | None
    family: str | None
    name: str | None
    status: StateReading
    version: str | None


class ManagedProductProtection(BaseModel):
    product_id: str
    version_key: str
    display_name: str | None
    product_version: str | None
    components: list[ManagedComponent] | None


class HostProtection(BaseModel):
    host: HostIdentity
    group_path: str | None
    status_code: int | None
    status: HostStatus
    status_mask: int | None
    reasons: list[StatusReason] | None
    product_status_details: str | None
    host_info: Observation
    agent_contact: Observation
    last_visible: str | None
    agent_version: str | None
    agent_state: str
    agent_installed: bool | None
    agent_alive: bool | None
    host_visible: bool | None
    protection_installed: bool | None
    protection_version: str | None
    last_antivirus_update: str | None
    antivirus_bases: Observation
    rtp: StateReading
    rtp_error_code: int | None
    components: dict[str, StateReading]
    managed_products: list[ManagedProductProtection] | None = None

    def matches(self, filters: ProtectionFilters) -> bool:
        return (
            (filters.status is None or self.status == filters.status)
            and (
                filters.reason_bit is None
                or any(reason.bit == filters.reason_bit for reason in self.reasons or ())
            )
            and (
                filters.host_info_quality is None
                or self.host_info.quality == filters.host_info_quality
            )
            and (
                filters.agent_contact_quality is None
                or self.agent_contact.quality == filters.agent_contact_quality
            )
            and (
                filters.bases_quality is None
                or self.antivirus_bases.quality == filters.bases_quality
            )
        )


class ProtectionSummary(BaseModel):
    status_counts: dict[str, int]
    reason_counts: list[ReasonCount]
    reasons_unavailable_hosts: int
    host_info_quality_counts: dict[str, int]
    agent_contact_quality_counts: dict[str, int]
    antivirus_bases_quality_counts: dict[str, int]
    agent_state_counts: dict[str, int]
    rtp_state_counts: dict[str, int]
    component_status_counts: dict[str, dict[str, int]]


class GroupProtectionReport(BaseModel):
    group_id: int
    group_path: str | None
    include_subgroups: bool
    reported_at: datetime
    stale_after_hours: int
    filters: ProtectionFilters
    total_hosts: int
    matched_hosts: int
    summary: ProtectionSummary
    hosts: list[HostProtection]
    offset: int
    next_offset: int | None

    def first_host_page(self) -> GroupProtectionReport:
        page = self.hosts[:DEFAULT_PROTECTION_PAGE_SIZE]
        return self.model_copy(
            update={
                "hosts": page,
                "next_offset": next_page_offset(0, len(page), self.matched_hosts),
            }
        )


def reason_for_bit(bit: int) -> str:
    return STATUS_REASONS.get(bit, "unknown_reason")


def observation(timestamp: str | None, now: datetime, stale_after: timedelta) -> Observation:
    if not timestamp:
        return Observation(timestamp=timestamp)
    try:
        measured_at = datetime.fromisoformat(timestamp)
    except ValueError:
        return Observation(timestamp=timestamp)
    if measured_at.tzinfo is None:
        measured_at = measured_at.replace(tzinfo=UTC)
    age = now - measured_at
    if age < timedelta(0):
        return Observation(timestamp=timestamp)
    return Observation(
        timestamp=timestamp,
        age_hours=round(age / timedelta(hours=1), 2),
        quality="stale" if age > stale_after else "fresh",
    )


def read_code(row: JsonObject, key: str) -> int | None:
    value = row.get(key)
    return value if type(value) is int else None


def read_text(row: JsonObject, key: str) -> str | None:
    value = row.get(key)
    return value if isinstance(value, str) else None


def read_flag(mask: int | None, bit: int) -> bool | None:
    return bool(mask & (1 << bit)) if mask is not None else None


def state_reading(row: JsonObject, field: str, states: dict[int, str]) -> StateReading:
    code = read_code(row, field)
    return StateReading(
        code=code, state=states.get(code, "unknown") if code is not None else "unknown"
    )


def protection_from_ksc(
    row: JsonObject, group_id: int, group_path: str | None, now: datetime, stale_after: timedelta
) -> HostProtection:
    host = HostIdentity.from_ksc(row)
    status_code = read_code(row, "KLHST_WKS_STATUS_ID")
    status = HOST_STATUSES.get(status_code, "unknown") if status_code is not None else "unknown"
    status_mask = read_code(row, "KLHST_WKS_STATUS_MASK")
    reasons = None
    if status == "ok":
        reasons = []
    elif status_mask is not None:
        reasons = [
            StatusReason(bit=bit, reason=reason_for_bit(bit))
            for bit in range(32)
            if read_flag(status_mask, bit)
        ]
    flags = read_code(row, "KLHST_WKS_STATUS")
    agent_installed = read_flag(flags, AGENT_INSTALLED_BIT)
    agent_alive = read_flag(flags, AGENT_ALIVE_BIT)
    agent_state = "unknown"
    if agent_installed is False:
        agent_state = "not_installed"
    elif agent_alive is not None:
        agent_state = "alive" if agent_alive else "inactive"
    return HostProtection(
        host=host,
        group_path=read_text(row, GROUP_PATH)
        or (group_path if host.group_id == group_id else None),
        status_code=status_code,
        status=status,
        status_mask=status_mask,
        reasons=reasons,
        product_status_details=read_text(row, "KLHST_WKS_STATUS_HSDP"),
        host_info=observation(read_text(row, "KLHST_WKS_LAST_INFOUDATE"), now, stale_after),
        agent_contact=observation(host.last_agent_connection, now, stale_after),
        last_visible=read_text(row, "KLHST_WKS_LAST_VISIBLE"),
        agent_version=read_text(row, "KLHST_WKS_NAG_VERSION"),
        agent_state=agent_state,
        agent_installed=agent_installed,
        agent_alive=agent_alive,
        host_visible=read_flag(flags, HOST_VISIBLE_BIT),
        protection_installed=read_flag(flags, PROTECTION_INSTALLED_BIT),
        protection_version=read_text(row, "KLHST_WKS_RTP_AV_VERSION"),
        last_antivirus_update=read_text(row, "KLHST_WKS_LAST_UPDATE"),
        antivirus_bases=observation(
            read_text(row, "KLHST_WKS_RTP_AV_BASES_TIME"), now, stale_after
        ),
        rtp=state_reading(row, "KLHST_WKS_RTP_STATE", RTP_STATES),
        rtp_error_code=read_code(row, "KLHST_WKS_RTP_ERROR_CODE"),
        components={
            name: state_reading(row, field, COMPONENT_STATES)
            for name, field in COMPONENT_FIELDS.items()
        },
    )


def component_family(component_id: str | None) -> str | None:
    if not component_id:
        return None
    try:
        return KNOWN_COMPONENT_IDS.get(b64decode(component_id, validate=True).hex().upper())
    except BinaryDecodeError, ValueError:
        return None


def managed_component(row: JsonObject) -> ManagedComponent:
    component_id = read_text(row, "component_id")
    return ManagedComponent(
        component_id=component_id,
        family=component_family(component_id),
        name=read_text(row, "name"),
        status=state_reading(row, "status", COMPONENT_STATES),
        version=read_text(row, "version"),
    )


async def enrich_managed_products(inventory: Inventory, detail: HostProtection) -> None:
    try:
        products = await inventory.products(detail.host.host_id)
    except KscError:
        return
    result = []
    for product in products:
        product_id = read_text(product, "product_id") or ""
        version_key = read_text(product, "version_key") or ""
        components = None
        if product_id and version_key:
            try:
                rows = await inventory.component_details(
                    detail.host.host_id, product_id, version_key
                )
                components = [managed_component(row) for row in rows]
            except KscError:
                pass
        result.append(
            ManagedProductProtection(
                product_id=product_id,
                version_key=version_key,
                display_name=read_text(product, "DisplayName"),
                product_version=read_text(product, "ConnProdVersion"),
                components=components,
            )
        )
    detail.managed_products = result


async def group_protection_report(
    inventory: Inventory,
    group_id: int,
    *,
    include_subgroups: bool,
    filters: ProtectionFilters,
    stale_after_hours: int,
    offset: int,
    limit: int | None,
) -> GroupProtectionReport:
    group = await inventory.group(group_id)
    path = read_text(group, GROUP_PATH)
    rows = await inventory.group_hosts(group_id, include_subgroups, extra_fields=PROTECTION_FIELDS)
    now = datetime.now(UTC)
    stale_after = timedelta(hours=stale_after_hours)
    unique_hosts = {as_id(row.get(HOST_ID), "HostGroup.FindHosts"): row for row in rows}
    status_counts: Counter[str] = Counter(dict.fromkeys((*HOST_STATUSES.values(), "unknown"), 0))
    reason_counts: Counter[int] = Counter()
    reasons_unavailable = 0
    qualities = dict.fromkeys(("fresh", "stale", "unknown"), 0)
    host_quality = Counter(qualities)
    agent_quality = Counter(qualities)
    bases_quality = Counter(qualities)
    agent_states: Counter[str] = Counter()
    rtp_states: Counter[str] = Counter()
    components: dict[str, Counter[str]] = {name: Counter() for name in COMPONENT_FIELDS}
    matched_hosts = 0
    details = []
    for row in unique_hosts.values():
        host = protection_from_ksc(row, group_id, path, now, stale_after)
        status_counts[host.status] += 1
        if host.reasons is None:
            reasons_unavailable += 1
        else:
            reason_counts.update(reason.bit for reason in host.reasons)
        host_quality[host.host_info.quality] += 1
        agent_quality[host.agent_contact.quality] += 1
        bases_quality[host.antivirus_bases.quality] += 1
        agent_states[host.agent_state] += 1
        rtp_states[host.rtp.state] += 1
        for name, state in host.components.items():
            components[name][state.state] += 1

        if host.matches(filters):
            if matched_hosts >= offset and (limit is None or len(details) < limit):
                details.append(host)
            matched_hosts += 1

    for batch in batched(details, MAX_CONCURRENT_HOST_REQUESTS, strict=False):
        async with create_task_group() as tasks:
            for detail in batch:
                tasks.start_soon(enrich_managed_products, inventory, detail)

    return GroupProtectionReport(
        group_id=group_id,
        group_path=path,
        include_subgroups=include_subgroups,
        reported_at=now,
        stale_after_hours=stale_after_hours,
        filters=filters,
        total_hosts=len(unique_hosts),
        matched_hosts=matched_hosts,
        summary=ProtectionSummary(
            status_counts=status_counts,
            reason_counts=[
                ReasonCount(bit=bit, reason=reason_for_bit(bit), host_count=count)
                for bit, count in sorted(reason_counts.items())
            ],
            reasons_unavailable_hosts=reasons_unavailable,
            host_info_quality_counts=host_quality,
            agent_contact_quality_counts=agent_quality,
            antivirus_bases_quality_counts=bases_quality,
            agent_state_counts=agent_states,
            rtp_state_counts=rtp_states,
            component_status_counts={name: dict(counts) for name, counts in components.items()},
        ),
        hosts=details,
        offset=offset,
        next_offset=next_page_offset(offset, len(details), matched_hosts),
    )
