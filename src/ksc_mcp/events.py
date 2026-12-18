from datetime import UTC
from typing import Annotated, Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, model_validator

from .inventory import Inventory, text_filter
from .wire import JsonObject, KscError

EventSeverity = Literal["information", "warning", "error", "critical"]
SEVERITY_CODES: dict[EventSeverity, int] = {
    "information": 1,
    "warning": 2,
    "error": 3,
    "critical": 4,
}
SEVERITY_NAMES = {code: name for name, code in SEVERITY_CODES.items()}
EVENT_VIEW = "EventsSrvViewName"
MAX_EVENT_EXPORT_SIZE = 10_000
EVENT_ORDER = ("rise_time", "event_db_id", "KLVSRV_ID")
EVENT_FIELDS = (
    "event_db_id",
    "hostname",
    "host_id",
    "hostdn",
    "group_id",
    "group_name",
    "product_name",
    "product_displ_version",
    "event_type",
    "event_type_id",
    "event_type_display_name",
    "GNRL_EA_SEVERITY",
    "rise_time",
    "registration_time",
    "GNRL_EA_DESCRIPTION",
    "KLVSRV_ID",
    "KLVSRV_DN",
)


class EventQuery(BaseModel):
    model_config = ConfigDict(extra="forbid")

    start_time: Annotated[AwareDatetime, Field(description="Inclusive publication time in UTC")]
    end_time: Annotated[AwareDatetime, Field(description="Exclusive publication time in UTC")]
    host_id: (
        Annotated[
            str,
            Field(min_length=1, max_length=256, strict=True, description="ID from search_hosts"),
        ]
        | None
    ) = None
    group_id: (
        Annotated[
            int, Field(ge=0, le=2_147_483_647, strict=True, description="Direct event group ID")
        ]
        | None
    ) = None
    event_type: (
        Annotated[
            str, Field(min_length=1, max_length=50, strict=True, description="Exact KSC event type")
        ]
        | None
    ) = None
    severity: EventSeverity | None = None

    @model_validator(mode="after")
    def validate_period(self) -> EventQuery:
        self.start_time = self.start_time.astimezone(UTC)
        self.end_time = self.end_time.astimezone(UTC)
        if self.start_time.microsecond or self.end_time.microsecond:
            raise ValueError("Event period must use whole seconds supported by KSC")
        if self.start_time >= self.end_time:
            raise ValueError("Event start_time must precede end_time")
        # Validate literal filters before starting a KSC session.
        self.filter_text()
        return self

    def filter_text(self) -> str:
        start = self.start_time.isoformat(sep=" ", timespec="seconds").removesuffix("+00:00")
        end = self.end_time.isoformat(sep=" ", timespec="seconds").removesuffix("+00:00")
        filters = [
            f'(|(rise_time=T"{start}")(rise_time>T"{start}"))',
            f'(rise_time<T"{end}")',
        ]
        if self.host_id is not None:
            filters.append(text_filter("hostname", self.host_id))
        if self.group_id is not None:
            filters.append(f"(group_id={self.group_id})")
        if self.event_type is not None:
            filters.append(text_filter("event_type", self.event_type))
        if self.severity is not None:
            filters.append(f"(GNRL_EA_SEVERITY={SEVERITY_CODES[self.severity]})")
        return f"(&{''.join(filters)})"


class EventRecord(BaseModel):
    event_id: str
    host_id: str | None
    host_db_id: str | None
    host_name: str | None
    group_id: int | None
    group_name: str | None
    product_name: str | None
    product_version: str | None
    event_type: str | None
    event_type_id: int | None
    event_type_name: str | None
    severity_code: int | None
    severity: EventSeverity | None
    published_at: str | None
    registered_at: str | None
    description: str | None
    virtual_server_id: int | None
    virtual_server_name: str | None

    @classmethod
    def from_ksc(cls, row: JsonObject) -> EventRecord:
        event_id = row.get("event_db_id")
        if type(event_id) is not int:
            raise KscError("Missing or invalid event_db_id in EventsSrvViewName")
        host_db_id = row.get("host_id")
        severity_code = row.get("GNRL_EA_SEVERITY")
        return cls(
            # Decimal strings preserve the full 64-bit identifier in JSON and Excel.
            event_id=str(event_id),
            host_id=row.get("hostname"),
            host_db_id=str(host_db_id) if type(host_db_id) is int else None,
            host_name=row.get("hostdn"),
            group_id=row.get("group_id"),
            group_name=row.get("group_name"),
            product_name=row.get("product_name"),
            product_version=row.get("product_displ_version"),
            event_type=row.get("event_type"),
            event_type_id=row.get("event_type_id"),
            event_type_name=row.get("event_type_display_name"),
            severity_code=severity_code if type(severity_code) is int else None,
            severity=SEVERITY_NAMES.get(severity_code) if type(severity_code) is int else None,
            published_at=row.get("rise_time"),
            registered_at=row.get("registration_time"),
            description=row.get("GNRL_EA_DESCRIPTION"),
            virtual_server_id=row.get("KLVSRV_ID"),
            virtual_server_name=row.get("KLVSRV_DN"),
        )


class EventSelection(BaseModel):
    query: EventQuery
    total: Annotated[int, Field(description="Record count reported by KSC for this query")]
    offset: int
    limit: int
    returned_count: int
    next_offset: int | None
    source: str = EVENT_VIEW
    sort: tuple[str, ...] = EVENT_ORDER
    coverage: str = "KSC retention, access rights and server-side limits determine coverage"
    snapshot: str = "Each request opens a new KSC cursor; results can change between pages"


class EventPage(EventSelection):
    items: list[EventRecord]


async def search_event_page(
    inventory: Inventory, query: EventQuery, offset: int, limit: int
) -> EventPage:
    page = await inventory.view(
        EVENT_VIEW,
        EVENT_FIELDS,
        sort=EVENT_ORDER,
        filter_text=query.filter_text(),
        offset=offset,
        limit=limit,
    )
    items = [EventRecord.from_ksc(row) for row in page.items]
    return EventPage(
        query=query,
        total=page.total,
        offset=page.offset,
        limit=limit,
        returned_count=len(items),
        next_offset=page.next_offset,
        items=items,
    )
