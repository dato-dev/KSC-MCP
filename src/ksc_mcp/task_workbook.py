from io import BytesIO

from xlsxwriter import Workbook

from .task_status import TaskReport
from .workbook import workbook_formats, write_row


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
            ("Всего хостов после фильтра", report.total),
            ("Источник", report.source),
            ("Строк источника", report.source_rows),
            ("Хостов до фильтра состояния", report.coverage.selected_hosts),
            ("Хостов с известным состоянием", report.coverage.assessed_hosts),
            ("Хостов с неизвестным состоянием", report.coverage.unknown_hosts),
            ("Хостов без состояния", report.coverage.no_data_hosts),
            ("Записей в группе без ID", report.coverage.missing_group_host_ids),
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
