from collections import Counter
from typing import Annotated, Any, Literal, get_args

from pydantic import AwareDatetime, BaseModel, Field, model_validator

from .inventory import Inventory, next_page_offset, text_filter
from .settings import KscScope
from .time_period import UtcPeriod
from .wire import JsonObject

DETECTION_VIEW = "RptViractSrvViewName"
DETECTION_ORDER = ("tmVirusFoundTime", "nEventVirus", "nVServer", "nEventResult")
MAX_DETECTION_SOURCE_ROWS = 20_000
DEFAULT_DETECTION_PAGE_SIZE = 25

DetectionOutcome = Literal[
    "cured",
    "deleted",
    "not_cured",
    "reported",
    "blocked",
    "quarantined",
    "passed",
    "password_protected_archive",
    "unresolved",
    "unknown_result",
    "source_unavailable",
    "conflicting_result",
    "multiple_results",
]

DETECTION_TYPES = {
    -1: "not_a_virus",
    0: "unknown",
    60: "virus",
    61: "trojan",
    62: "malware",
    63: "backdoor",
    64: "worm",
    65: "riskware",
    66: "adware",
    67: "pornware",
    68: "packed",
    69: "behavioral",
    70: "phishing",
    71: "malicious_link",
}
REPORT_OUTCOMES: dict[int, DetectionOutcome] = {
    1: "cured",
    2: "deleted",
    3: "not_cured",
    4: "reported",
    5: "blocked",
}
REPORT_RESULTS = {0: "not_available", **REPORT_OUTCOMES}
RESULT_EVENTS: dict[str, DetectionOutcome] = {
    "GNRL_EV_OBJECT_CURED": "cured",
    "GNRL_EV_OBJECT_DELETED": "deleted",
    "GNRL_EV_OBJECT_REPORTED": "reported",
    "GNRL_EV_PASSWD_ARCHIVE_FOUND": "password_protected_archive",
    "GNRL_EV_OBJECT_QUARANTINED": "quarantined",
    "GNRL_EV_OBJECT_NOTCURED": "not_cured",
    "GNRL_EV_OBJECT_PASSED": "passed",
    "GNRL_EV_OBJECT_BLOCKED": "blocked",
}
DETECTION_LOCALIZATIONS = {
    "EDetectionTypeLoc": DETECTION_TYPES,
    "EDetectionEngineLoc": {
        0: "Unknown",
        1: "File Anti-Virus",
        2: "Mail Anti-Virus",
        3: "Web Anti-Virus",
        4: "Instant messenger Anti-Virus",
        5: "System Watcher",
        6: "HIPS",
        7: "Firewall",
        8: "Behavior Detection",
        9: "Exploit Prevention",
        10: "On-demand scan",
        11: "AMSI Protection Provider",
    },
    "EDetectionMethodLoc": {
        0: "Unknown",
        1: "Machine learning",
        2: "KSN",
        3: "Expert",
        4: "Behavioral",
        5: "Automatic",
        6: "Sandbox",
    },
    "EViractResultLoc": REPORT_RESULTS,
}

DETECTION_OUTCOMES: tuple[DetectionOutcome, ...] = get_args(DetectionOutcome)
DetectionQuality = Literal["complete", "incomplete", "conflicting"]
DetectionIdentity = Literal[
    "identified", "missing_event_id", "ambiguous_virtual_server", "conflicting_context"
]
DETECTION_FIELDS = (
    "nEventVirus",
    "tmVirusFoundTime",
    "sHostId",
    "sHostDisplName",
    "sHostDnsName",
    "nGroupId",
    "sGroupName",
    "nVServer",
    "sVServerName",
    "sProductName",
    "sProductDisplVersion",
    "sVirusName",
    "sDetectionType",
    "nEDetectionType",
    "sObject",
    "sSha256",
)
PROCESSING_FIELDS = ("nEventResult", "sResultEvent", "nEViractResult", "sAction")


class DetectionQuery(UtcPeriod):
    start_time: Annotated[AwareDatetime, Field(description="Inclusive detection time in UTC")]
    end_time: Annotated[AwareDatetime, Field(description="Exclusive detection time in UTC")]
    host_id: Annotated[str, Field(min_length=1, max_length=256, strict=True)] | None = None
    group_id: Annotated[int, Field(ge=0, le=2_147_483_647, strict=True)] | None = None
    outcomes: (
        Annotated[list[DetectionOutcome], Field(min_length=1, max_length=len(DETECTION_OUTCOMES))]
        | None
    ) = None

    @model_validator(mode="after")
    def validate_filters(self) -> DetectionQuery:
        self.filter_text()
        return self

    def filter_text(self) -> str:
        filters = self.period_filters("tmVirusFoundTime")
        if self.host_id is not None:
            filters.append(text_filter("sHostId", self.host_id))
        if self.group_id is not None:
            filters.append(f"(nGroupId={self.group_id})")
        return f"(&{''.join(filters)})"


class ProcessingResult(BaseModel):
    result_event_id: Annotated[
        str | None, Field(description="KSC result event ID, 0 for old unresolved, null if absent")
    ]
    result_event_type: str | None
    report_result_code: int | None
    report_result: str | None
    action: str | None
    outcome: DetectionOutcome
    source_rows: int
    conflicting_fields: list[str]

    @property
    def is_linked(self) -> bool:
        return self.result_event_id not in (None, "0")


class DetectionDetail(BaseModel):
    detection_event_id: str | None
    identity_status: DetectionIdentity
    detected_at: str | None
    host_id: str | None
    host_name: str | None
    host_dns_name: str | None
    group_id: int | None
    group_name: str | None
    virtual_server_id: int | None
    virtual_server_name: str | None
    product_name: str | None
    product_version: str | None
    detection_name: str | None
    detection_type_code: int | None
    detection_type: str | None
    detection_type_raw: str | None
    object_name: str | None
    object_sha256: str | None
    outcome: DetectionOutcome
    processing_results: list[ProcessingResult]
    source_rows: int
    source_quality: DetectionQuality
    missing_fields: list[str]
    conflicting_fields: list[str]

    def matches_outcomes(self, outcomes: list[DetectionOutcome] | None) -> bool:
        if outcomes is None or self.outcome in outcomes:
            return True
        return self.outcome == "multiple_results" and any(
            result.is_linked and result.outcome in outcomes for result in self.processing_results
        )


class DetectionSummary(BaseModel):
    identified_detections: int
    unidentified_rows: int
    source_rows: int
    affected_hosts: int
    records_without_host_id: int
    records_without_host_scope: int
    outcomes: dict[DetectionOutcome, int]
    source_quality: dict[DetectionQuality, int]


class DetectionReport(BaseModel):
    query: DetectionQuery
    scope: KscScope
    source_total_rows: int
    source_row_limit: int = MAX_DETECTION_SOURCE_ROWS
    unfiltered_records: int
    total: int
    summary: DetectionSummary
    items: list[DetectionDetail]
    offset: int
    limit: int | None
    next_offset: int | None
    source: str = DETECTION_VIEW
    sort: tuple[str, ...] = DETECTION_ORDER
    coverage: str = "KSC retention, access rights and server-side limits determine coverage"
    snapshot: str = "Each request opens a new KSC cursor. Results can change between pages."

    def first_page(self) -> DetectionReport:
        items = self.items[:DEFAULT_DETECTION_PAGE_SIZE]
        return self.model_copy(
            update={
                "items": items,
                "limit": DEFAULT_DETECTION_PAGE_SIZE,
                "next_offset": next_page_offset(0, len(items), self.total),
            }
        )


def localization_params() -> JsonObject:
    return {
        parameter: {"type": "params", "value": {str(code): label for code, label in values.items()}}
        for parameter, values in DETECTION_LOCALIZATIONS.items()
    }


def integer(value: Any) -> int | None:
    return value if type(value) is int else None


def event_id(value: Any, *, allow_zero: bool = False) -> str | None:
    if type(value) is int and (value > 0 or allow_zero and value == 0):
        return str(value)
    return None


def merge_fields(rows: list[JsonObject], fields: tuple[str, ...]) -> tuple[JsonObject, list[str]]:
    merged: JsonObject = {}
    conflicts = set()
    for row in rows:
        for field in fields:
            value = row.get(field)
            if value is None or value == "":
                continue
            if field not in merged:
                merged[field] = value
            elif merged[field] != value:
                conflicts.add(field)
    return merged, sorted(conflicts)


def processing_result(rows: list[JsonObject]) -> ProcessingResult:
    data, conflicts = merge_fields(rows, PROCESSING_FIELDS)
    result_id = event_id(data.get("nEventResult"), allow_zero=True)
    result_code = integer(data.get("nEViractResult"))
    event_type = data.get("sResultEvent")
    report_result = REPORT_RESULTS.get(result_code) if result_code is not None else None
    event_result = RESULT_EVENTS.get(event_type) if isinstance(event_type, str) else None
    code_result = REPORT_OUTCOMES.get(result_code) if result_code is not None else None
    outcome: DetectionOutcome
    if result_id is None:
        outcome = "source_unavailable"
    elif result_id == "0":
        outcome = "unresolved"
    elif {"sResultEvent", "nEViractResult"}.intersection(conflicts) or (
        event_result in REPORT_OUTCOMES.values() and code_result and event_result != code_result
    ):
        outcome = "conflicting_result"
    else:
        outcome = event_result or code_result or "unknown_result"
    return ProcessingResult(
        result_event_id=result_id,
        result_event_type=event_type,
        report_result_code=result_code,
        report_result=report_result,
        action=data.get("sAction"),
        outcome=outcome,
        source_rows=len(rows),
        conflicting_fields=conflicts,
    )


def detection_detail(
    rows: list[JsonObject],
    *,
    ambiguous_scope: bool = False,
    context_conflicts: list[str] | None = None,
) -> DetectionDetail:
    data, conflicts = merge_fields(rows, DETECTION_FIELDS)
    detection_id = event_id(data.get("nEventVirus"))
    identity_status: DetectionIdentity = "identified"
    if detection_id is None:
        identity_status = "missing_event_id"
    elif ambiguous_scope:
        identity_status = "ambiguous_virtual_server"
    elif context_conflicts:
        identity_status = "conflicting_context"
        conflicts = context_conflicts
    result_groups: dict[str | None, list[JsonObject]] = {}
    for row in rows:
        result_groups.setdefault(event_id(row.get("nEventResult"), allow_zero=True), []).append(row)
    results = [processing_result(group) for group in result_groups.values()]
    outcomes = {result.outcome for result in results}
    linked_outcomes = {result.outcome for result in results if result.is_linked}
    if identity_status != "identified":
        outcome: DetectionOutcome = "source_unavailable"
    elif len(linked_outcomes) > 1:
        outcome = "multiple_results"
    elif linked_outcomes:
        outcome = next(iter(linked_outcomes))
    elif "unresolved" in outcomes:
        outcome = "unresolved"
    else:
        outcome = "source_unavailable"
    detection_type = integer(data.get("nEDetectionType"))
    detection_type_raw = data.get("sDetectionType")
    if detection_type is None and isinstance(detection_type_raw, str):
        try:
            detection_type = int(detection_type_raw)
        except ValueError:
            pass
    missing = [
        field
        for field in ("tmVirusFoundTime", "sHostId", "sProductName", "sVirusName", "nVServer")
        if field not in data
    ]
    if detection_id is None:
        missing.append("nEventVirus")
    if detection_type is None:
        missing.append("nEDetectionType")
    if any(result.result_event_id is None for result in results):
        missing.append("nEventResult")
    source_quality: DetectionQuality = "complete"
    if conflicts or any(
        result.conflicting_fields or result.outcome == "conflicting_result" for result in results
    ):
        source_quality = "conflicting"
    elif missing or "unknown_result" in outcomes:
        source_quality = "incomplete"
    return DetectionDetail(
        detection_event_id=detection_id,
        identity_status=identity_status,
        detected_at=data.get("tmVirusFoundTime"),
        host_id=data.get("sHostId"),
        host_name=data.get("sHostDisplName"),
        host_dns_name=data.get("sHostDnsName"),
        group_id=data.get("nGroupId"),
        group_name=data.get("sGroupName"),
        virtual_server_id=integer(data.get("nVServer")),
        virtual_server_name=data.get("sVServerName"),
        product_name=data.get("sProductName"),
        product_version=data.get("sProductDisplVersion"),
        detection_name=data.get("sVirusName"),
        detection_type_code=detection_type,
        detection_type=DETECTION_TYPES.get(detection_type) if detection_type is not None else None,
        detection_type_raw=detection_type_raw,
        object_name=data.get("sObject"),
        object_sha256=data.get("sSha256"),
        outcome=outcome,
        processing_results=results,
        source_rows=len(rows),
        source_quality=source_quality,
        missing_fields=missing,
        conflicting_fields=conflicts,
    )


def group_detections(rows: list[JsonObject]) -> list[DetectionDetail]:
    context_fields = ("sHostId", "sProductName")
    contexts: dict[str, list[JsonObject]] = {}
    known_scopes: dict[str, set[int]] = {}
    for row in rows:
        detection_id = event_id(row.get("nEventVirus"))
        scope = integer(row.get("nVServer"))
        if detection_id is not None:
            contexts.setdefault(detection_id, []).append(row)
            if scope is not None:
                known_scopes.setdefault(detection_id, set()).add(scope)
    ambiguous_ids = {
        event
        for event, evidence in contexts.items()
        if len(known_scopes.get(event, ())) > 1 or merge_fields(evidence, context_fields)[1]
    }

    groups: list[tuple[list[JsonObject], bool]] = []
    identified: dict[tuple[int | None, str], list[JsonObject]] = {}
    for row in rows:
        detection_id = event_id(row.get("nEventVirus"))
        if detection_id is None:
            groups.append(([row], False))
            continue
        scope = integer(row.get("nVServer"))
        if scope is None:
            scopes = known_scopes.get(detection_id, set())
            if scopes and detection_id in ambiguous_ids:
                groups.append(([row], True))
                continue
            if scopes:
                scope = next(iter(scopes))
        key = (scope, detection_id)
        if key not in identified:
            identified[key] = []
            groups.append((identified[key], False))
        identified[key].append(row)
    details = []
    for group, ambiguous in groups:
        _, conflicts = merge_fields(group, context_fields)
        if conflicts:
            # Never transfer an action to an incompatible host or product.
            details.extend(detection_detail([row], context_conflicts=conflicts) for row in group)
        else:
            details.append(detection_detail(group, ambiguous_scope=ambiguous))
    return details


def summarize(detections: list[DetectionDetail]) -> DetectionSummary:
    outcomes = Counter(item.outcome for item in detections)
    quality = Counter(item.source_quality for item in detections)
    hosts = {
        (item.virtual_server_id, item.host_id)
        for item in detections
        if item.host_id and item.virtual_server_id is not None
    }
    identified = sum(item.identity_status == "identified" for item in detections)
    return DetectionSummary(
        identified_detections=identified,
        unidentified_rows=len(detections) - identified,
        source_rows=sum(item.source_rows for item in detections),
        affected_hosts=len(hosts),
        records_without_host_id=sum(not item.host_id for item in detections),
        records_without_host_scope=sum(
            bool(item.host_id) and item.virtual_server_id is None for item in detections
        ),
        outcomes={name: outcomes[name] for name in DETECTION_OUTCOMES},
        source_quality={name: quality[name] for name in get_args(DetectionQuality)},
    )


async def detection_report(
    inventory: Inventory, query: DetectionQuery, offset: int, limit: int | None
) -> DetectionReport:
    page = await inventory.view(
        DETECTION_VIEW,
        (*DETECTION_FIELDS, *PROCESSING_FIELDS),
        sort=DETECTION_ORDER,
        filter_text=query.filter_text(),
        params=localization_params(),
        limit=MAX_DETECTION_SOURCE_ROWS,
        max_total=MAX_DETECTION_SOURCE_ROWS,
    )
    detections = group_detections(page.items)
    matched = [item for item in detections if item.matches_outcomes(query.outcomes)]
    items = matched[offset:] if limit is None else matched[offset : offset + limit]
    return DetectionReport(
        query=query,
        scope=inventory.scope,
        source_total_rows=page.total,
        unfiltered_records=len(detections),
        total=len(matched),
        summary=summarize(matched),
        items=items,
        offset=offset,
        limit=limit,
        next_offset=next_page_offset(offset, len(items), len(matched)),
    )
