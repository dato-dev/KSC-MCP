from collections import Counter
from datetime import UTC, datetime
from typing import Annotated, Literal

from pydantic import BaseModel, Field, field_validator

from .inventory import Inventory, ViewLimitExceeded, next_page_offset
from .settings import KscScope
from .time_period import UtcPeriod
from .wire import JsonObject, KscError, optional_integer, optional_text, positive_integer

AUDIT_VIEW = "ExtAudObjects"
AUDIT_FIELDS = ("ObjId", "ObjType", "ObjRevision", "ObjTime", "OpCode", "UserId")
AUDIT_ORDER = ("ObjTime", "ObjRevision", "OpCode")
AUDIT_ROW_LIMIT = 10_000
AUDIT_PAGE_SIZE = 25
MAX_OBJECT_ID = 2**63 - 1
MAX_INT32 = 2**31 - 1
ObjectType = Literal["policy", "task", "group"]
OBJECT_TYPES: dict[ObjectType, int] = {"policy": 1, "task": 2, "group": 8}
Operation = Literal["added", "updated", "body_changed", "renamed", "deleted", "reverted", "unknown"]
OPERATIONS: dict[int, Operation] = {
    1: "added",
    2: "updated",
    4: "body_changed",
    8: "renamed",
    16: "deleted",
    32: "reverted",
}


class AuditQuery(UtcPeriod):
    object_type: ObjectType
    object_id: Annotated[
        str,
        Field(
            pattern=r"^[1-9][0-9]{0,18}$",
            max_length=19,
            description="Positive KSC object ID as a decimal string",
        ),
    ]
    view_in_trash: bool = Field(
        default=False, strict=True, description="Read revisions of a deleted object"
    )

    @field_validator("object_id")
    @classmethod
    def validate_object_id(cls, value: str) -> str:
        if int(value) > MAX_OBJECT_ID:
            raise ValueError("Object ID exceeds the signed 64-bit KSC range")
        return value

    def options(self) -> JsonObject:
        params: JsonObject = {
            "ObjId": {"type": "long", "value": int(self.object_id)},
            "ObjType": OBJECT_TYPES[self.object_type],
        }
        if self.view_in_trash:
            params["ViewInTrash"] = True
        return params


class RevisionRecord(BaseModel):
    revision: int | None
    occurred_at: datetime | None
    operation_code: int | None
    operation: Operation
    actor: Literal["recorded_principal", "unknown"]
    unverified_fields: list[str]

    @classmethod
    def from_ksc(cls, row: JsonObject) -> RevisionRecord:
        revision = optional_integer(row.get("ObjRevision"))
        if revision is not None and not 0 <= revision <= MAX_INT32:
            revision = None
        timestamp = operation_time(row.get("ObjTime"))
        code = optional_integer(row.get("OpCode"))
        if code is not None and not -(2**31) <= code <= MAX_INT32:
            code = None
        operation = OPERATIONS.get(code, "unknown") if code is not None else "unknown"
        missing = []
        if revision is None:
            missing.append("revision")
        if timestamp is None:
            missing.append("occurred_at")
        if operation == "unknown":
            missing.append("operation")
        return cls(
            revision=revision,
            occurred_at=timestamp,
            operation_code=code,
            operation=operation,
            actor="recorded_principal" if positive_integer(row.get("UserId")) else "unknown",
            unverified_fields=missing,
        )


def operation_time(value: object) -> datetime | None:
    text = optional_text(value)
    if not text:
        return None
    try:
        timestamp = datetime.fromisoformat(text)
        return timestamp.astimezone(UTC) if timestamp.tzinfo is not None else None
    except ValueError, OverflowError:
        return None


class RevisionSummary(BaseModel):
    by_operation: dict[Operation, int]
    distinct_revisions: int
    incomplete_rows: int
    unverified_time_rows: int
    unknown_actor_rows: int


class AuditReport(BaseModel):
    scope: KscScope
    query: AuditQuery
    collected_at: datetime
    source: str = AUDIT_VIEW
    source_row_limit: int = AUDIT_ROW_LIMIT
    status: Literal["available", "empty", "partial", "read_error", "limit_exceeded"]
    source_rows: int | None = None
    out_of_scope_rows: int | None = None
    out_of_period_rows: int | None = None
    summary: RevisionSummary | None = None
    total: int | None = None
    offset: int = 0
    next_offset: int | None = None
    items: list[RevisionRecord] = Field(default_factory=list)
    error: str | None = None
    audit_recording_status: Literal["unknown"] = "unknown"
    coverage: str = (
        "KSC retention and service account access determine visible history. "
        "ExtAudObjects does not expose whether audit recording is enabled."
    )
    snapshot: str = "Each page reads the current KSC data again."

    def page(self, offset: int, limit: int) -> AuditReport:
        items = self.items[offset : offset + limit]
        return self.model_copy(
            update={
                "items": items,
                "offset": offset,
                "next_offset": next_page_offset(offset, len(items), self.total or 0),
            }
        )


def revision_order(item: RevisionRecord) -> tuple[bool, datetime, int, int, str]:
    fallback = datetime.max.replace(tzinfo=UTC)
    return (
        item.occurred_at is None,
        item.occurred_at or fallback,
        item.revision if item.revision is not None else 2**31,
        item.operation_code if item.operation_code is not None else 2**31,
        item.actor,
    )


async def report_revisions(inventory: Inventory, query: AuditQuery) -> AuditReport:
    try:
        page = await inventory.view(
            AUDIT_VIEW,
            AUDIT_FIELDS,
            sort=AUDIT_ORDER,
            filter_text=f"(&{''.join(query.period_filters('ObjTime'))})",
            params=query.options(),
            limit=AUDIT_ROW_LIMIT,
            max_total=AUDIT_ROW_LIMIT,
        )
    except ViewLimitExceeded as exc:
        return AuditReport(
            scope=inventory.scope,
            query=query,
            collected_at=datetime.now(UTC),
            status="limit_exceeded",
            error=str(exc),
        )
    except KscError as exc:
        return AuditReport(
            scope=inventory.scope,
            query=query,
            collected_at=datetime.now(UTC),
            status="read_error",
            error=str(exc),
        )
    expected_id = int(query.object_id)
    expected_type = OBJECT_TYPES[query.object_type]
    items = []
    outside_scope = 0
    outside_period = 0
    for row in page.items:
        if (
            optional_integer(row.get("ObjId")) != expected_id
            or optional_integer(row.get("ObjType")) != expected_type
        ):
            outside_scope += 1
            continue
        item = RevisionRecord.from_ksc(row)
        if (
            item.occurred_at is not None
            and not query.start_time <= item.occurred_at < query.end_time
        ):
            outside_period += 1
            continue
        items.append(item)
    items.sort(key=revision_order)
    summary = RevisionSummary(
        by_operation=dict(Counter(item.operation for item in items)),
        distinct_revisions=len({item.revision for item in items if item.revision is not None}),
        incomplete_rows=sum(bool(item.unverified_fields) for item in items),
        unverified_time_rows=sum(item.occurred_at is None for item in items),
        unknown_actor_rows=sum(item.actor == "unknown" for item in items),
    )
    status = "empty" if page.total == 0 else "available"
    if outside_scope or outside_period or summary.incomplete_rows:
        status = "partial"
    return AuditReport(
        scope=inventory.scope,
        query=query,
        collected_at=datetime.now(UTC),
        status=status,
        source_rows=page.total,
        out_of_scope_rows=outside_scope,
        out_of_period_rows=outside_period,
        summary=summary,
        total=len(items),
        items=items,
    )
