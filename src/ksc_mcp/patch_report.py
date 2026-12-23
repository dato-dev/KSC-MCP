from datetime import datetime
from io import BytesIO

from pydantic import BaseModel
from xlsxwriter import Workbook

from .inventory import Inventory, next_page_offset
from .patch_status import PatchSummary, summarize_patches
from .settings import KscScope
from .vulnerability_report import Coverage, Finding, PatchFilters, group_vulnerabilities
from .workbook import workbook_formats, write_row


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
    items: list[Finding]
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
    return PatchReport(
        scope=selection.scope,
        group_id=group_id,
        group_path=selection.group_path,
        include_subgroups=include_subgroups,
        collected_at=selection.collected_at,
        coverage=selection.coverage,
        filters=filters,
        total=selection.total,
        items=selection.items,
        summary=summarize_patches([item.patches for item in selection.items]),
    )


def build_patch_workbook(report: PatchReport) -> bytes:
    stream = BytesIO()
    with Workbook(stream, {"constant_memory": True}) as workbook:
        _, header = workbook_formats(workbook)
        summary = workbook.add_worksheet("Сводка")
        summary.set_column("A:A", 38)
        summary.set_column("B:B", 55)
        rows = [
            ("Показатель", "Значение"),
            ("Сервер", report.scope.server_url),
            ("Виртуальный сервер", report.scope.virtual_server),
            ("Группа", report.group_id),
            ("Путь группы", report.group_path),
            ("Источник", report.source),
            ("Подгруппы", str(report.include_subgroups)),
            ("Фильтры", report.filters.model_dump_json()),
            ("Собрано", report.collected_at.isoformat()),
            ("Находок", report.summary.findings),
            ("Неполная выборка", str(report.coverage.partial)),
            ("Хостов в области", report.coverage.total_hosts),
            ("Хостов без строк", report.coverage.hosts_without_rows),
            ("Хостов с ошибкой", report.coverage.error_hosts),
            ("Строк источника", report.coverage.source_rows),
            ("Строк без ID хоста", report.coverage.unmatched_host_rows),
            ("Строк без ID находки", report.coverage.unidentified_rows),
            ("Не хватает данных для фильтра", report.coverage.unassessable_findings),
            *report.summary.by_installation_state.items(),
            *report.summary.by_timestamp_quality.items(),
        ]
        for i, row in enumerate(rows):
            write_row(summary, i, row, header if i == 0 else None)
        patches = workbook.add_worksheet("Исправления")
        columns = (
            "Хост",
            "Группа",
            "ID находки",
            "UID находки",
            "CVE",
            "Компонент",
            "Версия",
            "Последняя связь с агентом",
            "Состояние находки",
            "Исчезла",
            "Назначено",
            "ID исправления на хосте",
            "ID исправления",
            "Состояние",
            "Код",
            "Изменение состояния (UTC)",
            "Завершение исправления",
            "ID задачи",
            "Состояние плана",
            "Возраст состояния",
        )
        patches.set_column(0, len(columns) - 1, 25)
        write_row(patches, 0, columns, header)
        index = 1
        for item in report.items:
            for patch in item.patches:
                write_row(
                    patches,
                    index,
                    (
                        item.host_id,
                        item.group_path,
                        item.instance_id,
                        item.instance_uid,
                        ", ".join(item.cves),
                        item.component,
                        item.version,
                        item.last_agent_connection,
                        item.state,
                        item.disappeared_at,
                        str(item.fix_assigned),
                        patch.host_patch_id,
                        patch.patch_id,
                        patch.state,
                        patch.state_code,
                        patch.observed_at,
                        patch.patch_completed_at,
                        patch.task_id,
                        patch.plan_state,
                        patch.timestamp_quality,
                    ),
                )
                index += 1
        patches.freeze_panes(1, 0)
        patches.autofilter(0, 0, index - 1, len(columns) - 1)
        if report.coverage.error_host_ids:
            errors = workbook.add_worksheet("Ошибки чтения")
            write_row(errors, 0, ("ID хоста из недоступной партии",), header)
            for index, host_id in enumerate(report.coverage.error_host_ids, 1):
                write_row(errors, index, (host_id,))
    return stream.getvalue()
