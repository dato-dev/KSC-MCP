from io import BytesIO

from xlsxwriter import Workbook
from xlsxwriter.format import Format
from xlsxwriter.worksheet import Worksheet

from .events import EventPage
from .workbook import workbook_formats, write_row


def write_selection(sheet: Worksheet, report: EventPage, title: Format) -> None:
    query = report.query
    scope = []
    if query.host_id is not None:
        scope.append("Хост")
    if query.group_id is not None:
        scope.append("Прямая группа")
    sheet.set_column("A:A", 43)
    sheet.set_column("B:B", 72)
    write_row(sheet, 0, ("Хронология событий KSC",), title)
    values = (
        ("Начало периода (UTC)", query.start_time.isoformat().replace("+00:00", "Z")),
        ("Конец периода (UTC, не включительно)", query.end_time.isoformat().replace("+00:00", "Z")),
        ("Область", " и ".join(scope) or "Доступная область KSC"),
        ("Сервер KSC", report.scope.server_url),
        ("Виртуальный сервер", report.scope.virtual_server or "Не задан"),
        ("ID хоста", query.host_id),
        ("ID группы", query.group_id),
        ("Тип события", query.event_type),
        ("Важность", query.severity),
        ("Всего событий по данным KSC", report.total),
        ("Смещение", report.offset),
        ("Лимит выгрузки", report.limit),
        ("Выгружено событий", report.returned_count),
        ("Следующее смещение", report.next_offset),
        ("Порядок", ", ".join(report.sort)),
        ("Источник", report.source),
        ("Охват", "Зависит от хранения событий, прав доступа и ограничений KSC"),
    )
    for row, fields in enumerate(values, start=1):
        write_row(sheet, row, fields)


def write_events(sheet: Worksheet, report: EventPage, header: Format) -> None:
    columns = (
        "ID события",
        "Публикация (UTC)",
        "Регистрация (UTC)",
        "ID хоста",
        "Числовой ID хоста",
        "Имя хоста",
        "ID группы",
        "Группа",
        "Продукт",
        "Версия продукта",
        "Тип события",
        "ID типа события",
        "Название типа события",
        "Код важности",
        "Важность",
        "Описание",
        "ID виртуального сервера",
        "Виртуальный сервер",
    )
    sheet.set_column("A:E", 25)
    sheet.set_column("F:O", 24)
    sheet.set_column("P:P", 75)
    sheet.set_column("Q:R", 26)
    write_row(sheet, 0, columns, header)
    for row, event in enumerate(report.items, start=1):
        write_row(
            sheet,
            row,
            (
                event.event_id,
                event.published_at,
                event.registered_at,
                event.host_id,
                event.host_db_id,
                event.host_name,
                event.group_id,
                event.group_name,
                event.product_name,
                event.product_version,
                event.event_type,
                event.event_type_id,
                event.event_type_name,
                event.severity_code,
                event.severity,
                event.description,
                event.virtual_server_id,
                event.virtual_server_name,
            ),
        )
    sheet.freeze_panes(1, 0)
    sheet.autofilter(0, 0, len(report.items), len(columns) - 1)


def build_event_workbook(report: EventPage) -> bytes:
    buffer = BytesIO()
    with Workbook(buffer, {"constant_memory": True}) as workbook:
        title, header = workbook_formats(workbook)
        write_selection(workbook.add_worksheet("Параметры"), report, title)
        write_events(workbook.add_worksheet("События"), report, header)
    return buffer.getvalue()
