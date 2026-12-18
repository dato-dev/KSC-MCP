import json
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, Literal

from loguru import logger
from pydantic import AwareDatetime, BaseModel, Field, ValidationError, model_validator

from .events import EventQuery
from .inventory import (
    FIND_LIFETIME,
    HostIdentity,
    Inventory,
    Page,
    normalize,
    take_page,
    text_filter,
)
from .settings import KscScope
from .time_period import UtcPeriod
from .wire import JsonObject, KscError

IncidentId = Annotated[int, Field(ge=0, le=2_147_483_647, strict=True)]
IncidentSeverity = Literal["information", "warning", "critical"]
IncidentHandlingStatus = Literal["handled", "unhandled", "unknown"]
INCIDENT_SEVERITY_CODES: dict[IncidentSeverity, int] = {
    "information": 1,
    "warning": 2,
    "critical": 3,
}
INCIDENT_SEVERITY_NAMES = {code: name for name, code in INCIDENT_SEVERITY_CODES.items()}
INCIDENT_METHOD = "HostGroup.FindIncidents"
INCIDENT_CHUNK_SIZE = 200
MAX_INCIDENT_EXPORT_SIZE = 10_000
INCIDENT_TIMELINE_RADIUS = timedelta(hours=1)
MAX_INCIDENT_BODY_CHARS = 16_000
MAX_APPLICATION_CONTEXT_CHARS = 16_000
RESTRICTED_PARAMETER_NAMES = (
    "password",
    "passwd",
    "token",
    "secret",
    "credential",
    "authorization",
    "privatekey",
    "binary",
    "blob",
)
INCIDENT_ORDER = (
    ("KLINCDT_IS_HANDLED", True),
    ("KLINCDT_SEVERITY", False),
    ("KLINCDT_ADDED", False),
    ("KLINCDT_ID", False),
)
INCIDENT_FIELDS = (
    "KLINCDT_ID",
    "KLINCDT_SEVERITY",
    "KLINCDT_ADDED",
    "KLINCDT_IS_HANDLED",
    "KLINCDT_TYPE",
    "KLINCDT_TYPE_DISPLAY_NAME",
    "KLHST_WKS_HOSTNAME",
    "KLHST_WKS_LID",
    "KLHST_WKS_DN",
    "KLHST_WKS_WINHOSTNAME",
    "KLHST_WKS_GROUPID",
)
INCIDENT_CARD_FIELDS = (*INCIDENT_FIELDS, "KLINCDT_BODY", "GNRL_EXTRA_PARAMS")


class IncidentQuery(UtcPeriod):
    start_time: Annotated[AwareDatetime, Field(description="Inclusive creation time in UTC")]
    end_time: Annotated[AwareDatetime, Field(description="Exclusive creation time in UTC")]
    severity: IncidentSeverity | None = None
    handled: Annotated[bool, Field(strict=True)] | None = None
    host_id: Annotated[str, Field(min_length=1, max_length=256, strict=True)] | None = None

    @model_validator(mode="after")
    def validate_filters(self) -> IncidentQuery:
        self.filter_text()
        return self

    def filter_text(self) -> str:
        filters = self.period_filters("KLINCDT_ADDED")
        if self.severity is not None:
            filters.append(f"(KLINCDT_SEVERITY={INCIDENT_SEVERITY_CODES[self.severity]})")
        if self.handled is not None:
            filters.append(f"(KLINCDT_IS_HANDLED={int(self.handled)})")
        if self.host_id is not None:
            filters.append(text_filter("KLHST_WKS_HOSTNAME", self.host_id))
        return f"(&{''.join(filters)})"


class IncidentRecord(BaseModel):
    incident_id: int
    created_at: str | None
    severity_code: int | None
    severity: IncidentSeverity | None
    handled: bool | None
    handling_status: IncidentHandlingStatus
    incident_type: str | None
    incident_type_name: str | None
    host_id: str | None
    host_db_id: str | None
    host_name: str | None
    host_netbios_name: str | None
    group_id: int | None

    @classmethod
    def from_ksc(cls, row: JsonObject) -> IncidentRecord:
        incident_id = row.get("KLINCDT_ID")
        if type(incident_id) is not int:
            raise KscError("Missing or invalid KLINCDT_ID in incident record")
        severity = row.get("KLINCDT_SEVERITY")
        handled = row.get("KLINCDT_IS_HANDLED")
        host_db_id = row.get("KLHST_WKS_LID")
        handling_status: IncidentHandlingStatus = "unknown"
        if handled is True:
            handling_status = "handled"
        elif handled is False:
            handling_status = "unhandled"
        return cls(
            incident_id=incident_id,
            created_at=row.get("KLINCDT_ADDED"),
            severity_code=severity if type(severity) is int else None,
            severity=INCIDENT_SEVERITY_NAMES.get(severity) if type(severity) is int else None,
            handled=handled if type(handled) is bool else None,
            handling_status=handling_status,
            incident_type=row.get("KLINCDT_TYPE"),
            incident_type_name=row.get("KLINCDT_TYPE_DISPLAY_NAME"),
            host_id=row.get("KLHST_WKS_HOSTNAME"),
            host_db_id=str(host_db_id) if type(host_db_id) is int else None,
            host_name=row.get("KLHST_WKS_DN"),
            host_netbios_name=row.get("KLHST_WKS_WINHOSTNAME"),
            group_id=row.get("KLHST_WKS_GROUPID"),
        )


class IncidentSelection(BaseModel):
    query: IncidentQuery
    scope: KscScope
    total: Annotated[int, Field(description="Record count reported by KSC for this query")]
    offset: int
    limit: int
    returned_count: int
    next_offset: int | None
    source: str = INCIDENT_METHOD
    sort: tuple[str, ...] = tuple(
        f"{name} {'ascending' if ascending else 'descending'}" for name, ascending in INCIDENT_ORDER
    )
    coverage: str = "Incidents retained and accessible in KSC for the selected creation period"
    snapshot: str = "Each request opens a new KSC cursor. Results can change between pages."


class IncidentPage(IncidentSelection):
    items: list[IncidentRecord]


class IncidentEventContext(BaseModel):
    incident_id: int
    notification_event_type: str = "KLSRV_EV_INCIDENT_ADDED"
    notification_id_field: str = "KLINCDT_ID"
    notification_source: str = "ConEvents"
    explicit_event_ids: list[str] | None = None
    explicit_link_status: str = "not_exposed_by_historical_view"
    timeline_relationship: str = "host_and_time_context"
    timeline_query: EventQuery | None
    timeline_unavailable_reason: str | None = None


class IncidentCard(BaseModel):
    incident: IncidentRecord
    body: str | None
    body_truncated: bool
    source_product: Annotated[
        str | None, Field(description="Product name reported by the application, if supplied")
    ]
    source_product_attribute: str | None
    application_context: JsonObject | None
    application_context_omitted_fields: list[str]
    application_context_omitted_count: int
    host: HostIdentity | None
    managed_products: list[JsonObject] | None
    event_context: IncidentEventContext
    unavailable_sections: list[str]


class IncidentCardResult(BaseModel):
    incident_id: int
    scope: KscScope
    status: Literal["found", "not_found"]
    card: IncidentCard | None = None


async def read_incident_rows(
    inventory: Inventory, filter_text: str, fields: tuple[str, ...], offset: int, limit: int
) -> Page:
    order = [
        {"type": "params", "value": {"Name": name, "Asc": asc}} for name, asc in INCIDENT_ORDER
    ]
    async with inventory.search_accessor(
        INCIDENT_METHOD,
        strFilter=filter_text,
        pFieldsToReturn=fields,
        pFieldsToOrder=order,
        lMaxLifeTime=FIND_LIFETIME,
    ) as (accessor, total):
        count = min(limit, total - offset)
        rows = []
        if accessor is not None:
            while len(rows) < count:
                rows.extend(
                    await inventory.search_chunk(
                        accessor,
                        offset + len(rows),
                        min(INCIDENT_CHUNK_SIZE, count - len(rows)),
                        preserve_binary=True,
                    )
                )
        return take_page(rows, offset, total)


async def list_incident_page(
    inventory: Inventory, query: IncidentQuery, offset: int, limit: int
) -> IncidentPage:
    page = await read_incident_rows(inventory, query.filter_text(), INCIDENT_FIELDS, offset, limit)
    items = [IncidentRecord.from_ksc(row) for row in page.items]
    return IncidentPage(
        query=query,
        scope=inventory.scope,
        total=page.total,
        offset=page.offset,
        limit=limit,
        returned_count=len(items),
        next_offset=page.next_offset,
        items=items,
    )


def incident_timeline_period(created_at: str | None) -> UtcPeriod | None:
    if created_at is None:
        return None
    try:
        created = datetime.fromisoformat(created_at)
        if created.tzinfo is None:
            created = created.replace(tzinfo=UTC)
        created = created.astimezone(UTC).replace(microsecond=0)
        return UtcPeriod(
            start_time=created - INCIDENT_TIMELINE_RADIUS,
            end_time=created + INCIDENT_TIMELINE_RADIUS,
        )
    except ValueError, OverflowError:
        return None


def incident_event_context(
    incident: IncidentRecord, period: UtcPeriod | None
) -> IncidentEventContext:
    if not incident.host_id:
        return IncidentEventContext(
            incident_id=incident.incident_id,
            timeline_query=None,
            timeline_unavailable_reason="host_id_unavailable",
        )
    period = period or incident_timeline_period(incident.created_at)
    if period is None:
        return IncidentEventContext(
            incident_id=incident.incident_id,
            timeline_query=None,
            timeline_unavailable_reason="incident_creation_time_unavailable",
        )
    try:
        query = EventQuery(
            start_time=period.start_time,
            end_time=period.end_time,
            host_id=incident.host_id,
        )
    except ValidationError:
        return IncidentEventContext(
            incident_id=incident.incident_id,
            timeline_query=None,
            timeline_unavailable_reason="invalid_host_or_period",
        )
    return IncidentEventContext(incident_id=incident.incident_id, timeline_query=query)


def restricted_application_parameter(name: str, value: Any) -> bool:
    normalized_name = normalize(name)
    if any(marker in normalized_name for marker in RESTRICTED_PARAMETER_NAMES):
        return True
    if isinstance(value, dict):
        if value.get("type") == "binary" and "value" in value:
            return True
        return any(restricted_application_parameter(key, field) for key, field in value.items())
    if isinstance(value, list):
        return any(restricted_application_parameter("", item) for item in value)
    return False


def read_application_context(extra: Any) -> tuple[JsonObject | None, list[str], int]:
    if not isinstance(extra, dict) or (extra.get("type") == "binary" and "value" in extra):
        return None, [], 0
    context: JsonObject = {}
    omitted = []
    remaining = MAX_APPLICATION_CONTEXT_CHARS
    for key, value in sorted(extra.items()):
        if restricted_application_parameter(key, value):
            omitted.append(key)
            continue
        try:
            size = len(json.dumps({key: value}, ensure_ascii=False, allow_nan=False))
        except ValueError:
            omitted.append(key)
            continue
        if size > remaining:
            omitted.append(key)
            continue
        context[key] = value
        remaining -= size
    names = []
    remaining = MAX_APPLICATION_CONTEXT_CHARS
    for key in omitted:
        size = len(json.dumps(key, ensure_ascii=False)) + 1
        if size <= remaining:
            names.append(key)
            remaining -= size
    return context, names, len(omitted)


async def build_incident_card(
    inventory: Inventory, incident_id: int, period: UtcPeriod | None
) -> IncidentCardResult:
    page = await read_incident_rows(
        inventory, f"(KLINCDT_ID={incident_id})", INCIDENT_CARD_FIELDS, 0, 1
    )
    if page.total == 0:
        return IncidentCardResult(
            incident_id=incident_id, scope=inventory.scope, status="not_found"
        )
    if page.total != 1:
        raise KscError("Incident ID matched more than one record")
    row = page.items[0]
    incident = IncidentRecord.from_ksc(row)
    if incident.incident_id != incident_id:
        raise KscError("KSC returned an unexpected incident ID")

    unavailable = []
    body = row.get("KLINCDT_BODY")
    if not isinstance(body, str):
        body = None
        unavailable.append("body")
    body_truncated = body is not None and len(body) > MAX_INCIDENT_BODY_CHARS

    application_context, omitted_fields, omitted_count = read_application_context(
        row.get("GNRL_EXTRA_PARAMS")
    )
    if application_context is None:
        unavailable.append("application_context")
    elif omitted_count:
        unavailable.append("application_context_partial")
    # KSC's generic incident schema has no product field. Preserve provenance only if
    # the application explicitly supplied a product name in its additional parameters.
    source_product = application_context.get("product_name") if application_context else None
    if not isinstance(source_product, str) or not source_product.strip():
        source_product = None
        unavailable.append("source_product")

    host = None
    managed_products = None
    if incident.host_id:
        try:
            host = HostIdentity.from_ksc(await inventory.host(incident.host_id))
            if host.host_id.casefold() != incident.host_id.casefold():
                raise KscError("KSC returned an unexpected host ID for incident")
        except KscError, ValidationError:
            host = None
            unavailable.append("host")
            logger.bind(event="incident_card_section_unavailable", section="host").warning(
                "Incident host context is unavailable"
            )
        try:
            managed_products = await inventory.products(incident.host_id)
        except KscError:
            unavailable.append("managed_products")
            logger.bind(
                event="incident_card_section_unavailable", section="managed_products"
            ).warning("Incident host product context is unavailable")
    else:
        unavailable.extend(("host", "managed_products"))

    event_context = incident_event_context(incident, period)
    if event_context.timeline_query is None:
        unavailable.append("event_context")

    return IncidentCardResult(
        incident_id=incident_id,
        scope=inventory.scope,
        status="found",
        card=IncidentCard(
            incident=incident,
            body=body[:MAX_INCIDENT_BODY_CHARS] if body is not None else None,
            body_truncated=body_truncated,
            source_product=source_product,
            source_product_attribute="GNRL_EXTRA_PARAMS.product_name" if source_product else None,
            application_context=application_context,
            application_context_omitted_fields=omitted_fields,
            application_context_omitted_count=omitted_count,
            host=host,
            managed_products=managed_products,
            event_context=event_context,
            unavailable_sections=unavailable,
        ),
    )
