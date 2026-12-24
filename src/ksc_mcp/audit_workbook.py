from io import BytesIO

from xlsxwriter import Workbook

from .audit_revisions import AuditReport
from .workbook import workbook_formats, write_row


def build_audit_workbook(report: AuditReport) -> bytes:
    stream = BytesIO()
    with Workbook(stream, {"constant_memory": True}) as workbook:
        _, header = workbook_formats(workbook)
        summary = workbook.add_worksheet("Сводка")
        summary.set_column("A:A", 44)
        summary.set_column("B:B", 70)
        rows = [
            ("Показатель", "Значение"),
            ("Сервер KSC", report.scope.server_url),
            ("Виртуальный сервер", report.scope.virtual_server),
            ("Собрано (UTC)", report.collected_at.isoformat()),
            ("Источник", report.source),
            ("Тип объекта", report.query.object_type),
            ("ID объекта", report.query.object_id),
            ("Объект в корзине", "Да" if report.query.view_in_trash else "Нет"),
            ("Начало периода (UTC)", report.query.start_time.isoformat()),
            ("Конец периода (UTC, не включительно)", report.query.end_time.isoformat()),
            ("Статус чтения", report.status),
            ("Статус записи аудита", report.audit_recording_status),
            ("ID выборки", report.selection_id),
            ("Охват", report.coverage),
            ("Лимит исходных строк", report.source_row_limit),
            ("Исходных строк", report.source_rows),
            ("Строк вне объекта", report.out_of_scope_rows),
            ("Строк без подтверждённого объекта", report.unverified_scope_rows),
            ("Строк вне периода", report.out_of_period_rows),
            ("Строк в отчёте", report.total),
            ("Ошибка чтения", report.error),
        ]
        if report.summary is not None:
            data = report.summary
            rows.extend(
                [
                    ("Уникальных номеров ревизий", data.distinct_revisions),
                    ("Строк с непроверенными полями", data.incomplete_rows),
                    ("Строк без подтверждённого времени", data.unverified_time_rows),
                    ("Строк без сведений об исполнителе", data.unknown_actor_rows),
                    *sorted(data.by_operation.items()),
                ]
            )
        for index, row in enumerate(rows):
            write_row(summary, index, row, header if index == 0 else None)
        sheet = workbook.add_worksheet("Ревизии")
        columns = (
            "Номер ревизии",
            "Время (UTC)",
            "Код операции",
            "Операция",
            "Категория исполнителя",
            "Непроверенные поля",
        )
        sheet.set_column("A:F", 28)
        write_row(sheet, 0, columns, header)
        for index, item in enumerate(report.items, 1):
            write_row(
                sheet,
                index,
                (
                    item.revision,
                    item.occurred_at.isoformat() if item.occurred_at else None,
                    item.operation_code,
                    item.operation,
                    item.actor,
                    ", ".join(item.unverified_fields),
                ),
            )
        sheet.freeze_panes(1, 0)
        sheet.autofilter(0, 0, len(report.items), len(columns) - 1)
    return stream.getvalue()
