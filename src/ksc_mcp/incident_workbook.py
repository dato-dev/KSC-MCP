from collections import Counter
from io import BytesIO

from xlsxwriter import Workbook
from xlsxwriter.format import Format
from xlsxwriter.worksheet import Worksheet

from .incidents import IncidentHandlingStatus, IncidentPage
from .workbook import workbook_formats, write_row

HANDLING_LABELS: dict[IncidentHandlingStatus, str] = {
    "unhandled": "Необработанные",
    "handled": "Обработанные",
    "unknown": "Неизвестно",
}
SEVERITY_LABELS = {
    "information": "Информационные",
    "warning": "Предупреждения",
    "critical": "Критические",
    "unknown": "Неизвестно",
}


def write_summary(sheet: Worksheet, report: IncidentPage, title: Format, header: Format) -> None:
    query = report.query
    sheet.set_column("A:A", 43)
    sheet.set_column("B:B", 72)
    sheet.set_column("C:F", 22)
    write_row(sheet, 0, ("Очередь инцидентов KSC",), title)
    handling = (
        "Все"
        if query.handled is None
        else HANDLING_LABELS["handled" if query.handled else "unhandled"]
    )
    metadata = (
        ("Начало периода (UTC)", query.start_time.isoformat().replace("+00:00", "Z")),
        ("Конец периода (UTC, не включительно)", query.end_time.isoformat().replace("+00:00", "Z")),
        ("Сервер KSC", report.scope.server_url),
        ("Виртуальный сервер", report.scope.virtual_server or "Не задан"),
        ("Область", "Хост" if query.host_id is not None else "Доступная область KSC"),
        ("ID хоста", query.host_id),
        ("Важность", SEVERITY_LABELS[query.severity] if query.severity else "Все"),
        ("Обработка", handling),
        ("Всего инцидентов по данным KSC", report.total),
        ("Смещение", report.offset),
        ("Лимит выгрузки", report.limit),
        ("Выгружено инцидентов", report.returned_count),
        ("Следующее смещение", report.next_offset),
        ("Порядок", ", ".join(report.sort)),
        ("Источник", report.source),
        ("Охват", "Инциденты, доступные в KSC за выбранный период создания"),
    )
    for row, fields in enumerate(metadata, start=1):
        write_row(sheet, row, fields)

    counts = Counter((item.handling_status, item.severity or "unknown") for item in report.items)
    table_header = len(metadata) + 2
    write_row(
        sheet,
        table_header,
        ("Состояние обработки выгруженных", *SEVERITY_LABELS.values(), "Всего"),
        header,
    )
    for row, (state, label) in enumerate(HANDLING_LABELS.items(), start=table_header + 1):
        totals = tuple(counts[state, severity] for severity in SEVERITY_LABELS)
        write_row(sheet, row, (label, *totals, sum(totals)))
    sheet.freeze_panes(table_header + 1, 0)
    sheet.autofilter(table_header, 0, table_header + len(HANDLING_LABELS), 5)


def write_incidents(sheet: Worksheet, report: IncidentPage, header: Format) -> None:
    columns = (
        "ID инцидента",
        "Создан (UTC)",
        "Код важности",
        "Важность",
        "Состояние обработки",
        "Тип инцидента",
        "Название типа инцидента",
        "ID хоста",
        "Числовой ID хоста",
        "Имя хоста",
        "NetBIOS",
        "ID группы",
    )
    sheet.set_column("A:B", 24)
    sheet.set_column("C:E", 22)
    sheet.set_column("F:G", 42)
    sheet.set_column("H:K", 28)
    sheet.set_column("L:L", 15)
    write_row(sheet, 0, columns, header)
    for row, incident in enumerate(report.items, start=1):
        write_row(
            sheet,
            row,
            (
                incident.incident_id,
                incident.created_at,
                incident.severity_code,
                SEVERITY_LABELS[incident.severity or "unknown"],
                HANDLING_LABELS[incident.handling_status],
                incident.incident_type,
                incident.incident_type_name,
                incident.host_id,
                incident.host_db_id,
                incident.host_name,
                incident.host_netbios_name,
                incident.group_id,
            ),
        )
    sheet.freeze_panes(1, 0)
    sheet.autofilter(0, 0, len(report.items), len(columns) - 1)


def build_incident_workbook(report: IncidentPage) -> bytes:
    buffer = BytesIO()
    with Workbook(buffer, {"constant_memory": True}) as workbook:
        title, header = workbook_formats(workbook)
        write_summary(workbook.add_worksheet("Сводка"), report, title, header)
        write_incidents(workbook.add_worksheet("Инциденты"), report, header)
    return buffer.getvalue()
