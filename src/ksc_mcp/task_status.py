from collections import Counter
from datetime import UTC, datetime
from io import BytesIO
from typing import Annotated, Any, Literal

from pydantic import BaseModel, Field
from xlsxwriter import Workbook

from .inventory import HOST_ID, Inventory, next_page_offset, order_by
from .settings import KscScope
from .time_period import UtcPeriod
from .wire import JsonObject, KscError, KscSession, as_count, as_id, as_object, as_rows
from .workbook import workbook_formats, write_row

TaskId = Annotated[str, Field(pattern=r"^[1-9][0-9]{0,9}$")]
TaskState = Literal[
    "pending",
    "running",
    "succeeded",
    "warning",
    "failed",
    "scheduled",
    "paused",
    "unknown",
    "no_data",
]
STATE_CODES: dict[int, TaskState] = {
    1: "pending",
    2: "running",
    4: "succeeded",
    8: "warning",
    16: "failed",
    32: "scheduled",
    64: "paused",
}
STATUS_FIELDS = (
    "hostname",
    "hostdn",
    "domain_name",
    "state_code",
    "try_count",
    "state_descr",
    "start_time",
    "finish_time",
    "completed_percent",
    "src_event_id",
)
HISTORY_FIELDS = (
    "event_db_id",
    "hostname",
    "hostdn",
    "event_type",
    "task_old_state",
    "task_new_state",
    "rise_time",
    "registration_time",
    "GNRL_EA_DESCRIPTION",
    "GNRL_EA_SEVERITY",
)
MAX_STATUS_ROWS = 50_000
CHUNK = 1000


def text(value: Any) -> str | None:
    return value if isinstance(value, str) and value else None


def integer(value: Any) -> int | None:
    return value if type(value) is int else None


class TaskStatus(BaseModel):
    host_id: str | None
    host_name: str | None = None
    domain: str | None = None
    group_path: str | None = None
    state_code: int | None = None
    state: TaskState
    progress_percent: int | None = None
    attempts: int | None = None
    description: str | None = None
    started_at: str | None = None
    finished_at: str | None = None
    source_event_id: str | None = None

    @classmethod
    def from_ksc(cls, row: JsonObject) -> TaskStatus:
        code = integer(row.get("state_code"))
        progress = integer(row.get("completed_percent"))
        event_id = integer(row.get("src_event_id"))
        return cls(
            host_id=text(row.get("hostname")),
            host_name=text(row.get("hostdn")),
            domain=text(row.get("domain_name")),
            state_code=code,
            state=STATE_CODES.get(code, "unknown") if code is not None else "no_data",
            progress_percent=progress if progress is not None and 0 <= progress <= 100 else None,
            attempts=integer(row.get("try_count")),
            description=text(row.get("state_descr")),
            started_at=text(row.get("start_time")),
            finished_at=text(row.get("finish_time")),
            source_event_id=str(event_id) if event_id is not None else None,
        )


class TaskReport(BaseModel):
    scope: KscScope
    task_id: str
    task_group_id: int
    group_id: int | None
    include_subgroups: bool
    host_id: str | None
    state: TaskState | None
    collected_at: datetime
    source_rows: int
    unidentified_rows: int
    source: str = "Tasks.ResetHostIteratorForTaskStatusEx"
    summary: dict[str, int]
    total: int
    items: list[TaskStatus]
    offset: int = 0
    next_offset: int | None = None

    def page(self, offset: int, limit: int) -> TaskReport:
        items = self.items[offset : offset + limit]
        return self.model_copy(
            update={
                "items": items,
                "offset": offset,
                "next_offset": next_page_offset(offset, len(items), self.total),
            }
        )


async def task_group(session: KscSession, task_id: str) -> int:
    result = await session.result("Tasks.GetTaskGroup", strTaskId=task_id)
    if type(result) is not int:
        raise KscError("Invalid group ID returned for task")
    return result


async def task_status_rows(session: KscSession, task_id: str) -> list[JsonObject]:
    response = await session.call(
        "Tasks.ResetHostIteratorForTaskStatusEx",
        strTask=task_id,
        pFields2Return=STATUS_FIELDS,
        pFields2Order=order_by("hostname"),
        nHostStateMask=-1,
        nLifetime=60,
    )
    iterator: JsonObject = {
        "strHostIteratorId": as_id(response.get("strHostIteratorId"), "task status")
    }
    try:
        count = as_count(
            await session.result("Tasks.GetHostStatusRecordsCount", **iterator), "task status"
        )
        if count > MAX_STATUS_ROWS:
            raise KscError(f"Task status exceeds {MAX_STATUS_ROWS} rows")
        rows = []
        start = 0
        while start < count:
            end = min(start + CHUNK, count) - 1
            reply = await session.call(
                "Tasks.GetHostStatusRecordRange", **iterator, nStart=start, nEnd=end
            )
            values = as_rows(
                as_object(reply.get("pParHostStatus"), "task status").get("statuses"), "task status"
            )
            if (
                as_count(reply.get("PxgRetVal"), "task status") != len(values)
                or not 0 < len(values) <= end - start + 1
            ):
                raise KscError("Unexpected task status range length")
            rows.extend(values)
            start += len(values)
        return rows
    finally:
        await session.cleanup("Tasks.ReleaseHostStatusIterator", iterator)


async def report_task(
    inventory: Inventory,
    task_id: str,
    *,
    group_id: int | None,
    include_subgroups: bool,
    host_id: str | None,
    state: TaskState | None,
) -> TaskReport:
    owner = await task_group(inventory.session, task_id)
    rows = await task_status_rows(inventory.session, task_id)
    hosts = None
    if group_id is not None:
        hosts = {
            row[HOST_ID]: row
            for row in await inventory.group_hosts(group_id, include_subgroups)
            if isinstance(row.get(HOST_ID), str) and (host_id is None or row[HOST_ID] == host_id)
        }
    elif host_id is not None:
        hosts = {host_id: {HOST_ID: host_id}}
    statuses: dict[str, TaskStatus] = {}
    unidentified = 0
    for row in rows:
        item = TaskStatus.from_ksc(row)
        if item.host_id is None:
            unidentified += 1
            continue
        if hosts is not None and item.host_id not in hosts:
            continue
        if hosts is not None:
            host = hosts[item.host_id]
            item.group_path = text(host.get("grp_full_name"))
            item.host_name = item.host_name or text(host.get("KLHST_WKS_DN"))
        selected_id = item.host_id
        previous = statuses.get(selected_id)
        if previous is not None and previous != item:
            # Conflicting observations cannot establish one current state.
            item = TaskStatus(
                host_id=item.host_id,
                host_name=item.host_name,
                group_path=item.group_path,
                state="unknown",
                description="Conflicting task status records",
            )
        statuses[selected_id] = item
    if hosts is not None:
        for selected, host in hosts.items():
            if selected not in statuses:
                statuses[selected] = TaskStatus(
                    host_id=selected,
                    host_name=text(host.get("KLHST_WKS_DN")),
                    group_path=text(host.get("grp_full_name")),
                    state="no_data",
                )
    items = sorted(statuses.values(), key=lambda item: item.host_id or "")
    items = [item for item in items if state is None or item.state == state]
    return TaskReport(
        scope=inventory.scope,
        task_id=task_id,
        task_group_id=owner,
        group_id=group_id,
        include_subgroups=include_subgroups,
        host_id=host_id,
        state=state,
        collected_at=datetime.now(UTC),
        source_rows=len(rows),
        unidentified_rows=unidentified,
        summary=dict(Counter(i.state for i in items)),
        total=len(items),
        items=items,
    )


class TaskHistory(BaseModel):
    scope: KscScope
    task_id: str
    task_group_id: int
    host_id: str
    period: UtcPeriod
    source: str = "Tasks.GetTaskHistory"
    total: int
    offset: int
    next_offset: int | None
    items: list[JsonObject]


async def task_history(
    inventory: Inventory, task_id: str, host_id: str, period: UtcPeriod, offset: int, limit: int
) -> TaskHistory:
    session = inventory.session
    owner = await task_group(session, task_id)
    result = await session.call(
        "Tasks.GetTaskHistory",
        strTask=task_id,
        pFields2Return=HISTORY_FIELDS,
        pSortFields=order_by("rise_time", "event_db_id"),
        strHostName=host_id,
        pFilter={
            "EVP_INCL_TASK_STATES": True,
            "EVP_INCLUDE_VS": False,
            "KLEVP_RFC2254_FILTER": f"(&{''.join(period.period_filters('rise_time'))})",
        },
    )
    iterator: JsonObject = {"strIteratorId": as_id(result.get("strIteratorId"), "task history")}
    try:
        total = as_count(
            await session.result("EventProcessing.GetRecordCount", **iterator), "task history"
        )
        items = []
        size = min(limit, max(0, total - offset))
        if size:
            result = await session.call(
                "EventProcessing.GetRecordRange", **iterator, nStart=offset, nEnd=offset + size - 1
            )
            rows = as_rows(
                as_object(result.get("pParamsEvents"), "task history").get(
                    "KLEVP_EVENT_RANGE_ARRAY"
                ),
                "task history",
            )
            if len(rows) != size:
                raise KscError("Unexpected task history range length")
            for row in rows:
                if row.get("hostname") != host_id:
                    raise KscError("Unexpected host in task history")
                item = {field: row[field] for field in HISTORY_FIELDS if field in row}
                if type(item.get("event_db_id")) is int:
                    item["event_db_id"] = str(item["event_db_id"])
                items.append(item)
        return TaskHistory(
            scope=inventory.scope,
            task_id=task_id,
            task_group_id=owner,
            host_id=host_id,
            period=period,
            total=total,
            offset=offset,
            next_offset=next_page_offset(offset, len(items), total),
            items=items,
        )
    finally:
        await session.cleanup("EventProcessing.ReleaseIterator", iterator)


def build_task_workbook(report: TaskReport) -> bytes:
    stream = BytesIO()
    with Workbook(stream, {"constant_memory": True}) as workbook:
        _, header = workbook_formats(workbook)
        summary = workbook.add_worksheet("Сводка")
        summary.set_column("A:A", 36)
        summary.set_column("B:B", 50)
        rows = [
            ("Показатель", "Значение"),
            ("Сервер", report.scope.server_url),
            ("Виртуальный сервер", report.scope.virtual_server),
            ("ID задачи", report.task_id),
            ("Группа задачи", report.task_group_id),
            ("Фильтр группы", report.group_id),
            ("Подгруппы", str(report.include_subgroups)),
            ("Фильтр хоста", report.host_id),
            ("Фильтр состояния", report.state),
            ("Собрано", report.collected_at.isoformat()),
            ("Всего хостов", report.total),
            ("Строк без ID хоста", report.unidentified_rows),
            *report.summary.items(),
        ]
        for index, row in enumerate(rows):
            write_row(summary, index, row, header if index == 0 else None)
        sheet = workbook.add_worksheet("Хосты")
        columns = (
            "ID хоста",
            "Имя",
            "Домен",
            "Группа",
            "Состояние",
            "Код",
            "Прогресс",
            "Попытки",
            "Описание",
            "Начало (UTC)",
            "Завершение (UTC)",
            "ID события",
        )
        sheet.set_column(0, len(columns) - 1, 28)
        write_row(sheet, 0, columns, header)
        for index, item in enumerate(report.items, 1):
            write_row(
                sheet,
                index,
                (
                    item.host_id,
                    item.host_name,
                    item.domain,
                    item.group_path,
                    item.state,
                    item.state_code,
                    item.progress_percent,
                    item.attempts,
                    item.description,
                    item.started_at,
                    item.finished_at,
                    item.source_event_id,
                ),
            )
        sheet.freeze_panes(1, 0)
        sheet.autofilter(0, 0, len(report.items), len(columns) - 1)
    return stream.getvalue()
