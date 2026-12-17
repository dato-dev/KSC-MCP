from collections.abc import Iterable
from io import BytesIO

from xlsxwriter import Workbook
from xlsxwriter.format import Format
from xlsxwriter.worksheet import Worksheet

from .software_report import INVENTORY_STATUSES, GroupSoftwareReport

PRODUCT_LABELS = {"multifactor": "Мультифактор", "rt_edr": "RT EDR"}
STATUS_LABELS = {
    "found": "Найдено",
    "not_found": "Без совпадений",
    "no_data": "Нет данных",
    "error": "Ошибка запроса",
}


def write_row(
    sheet: Worksheet,
    row: int,
    values: Iterable[str | int | None],
    style: Format | None = None,
) -> None:
    for column, value in enumerate(values):
        if isinstance(value, str):
            # Inventory text may look like an Excel formula or an automatic hyperlink.
            status = sheet.write_string(row, column, value, style)
        elif value is not None:
            status = sheet.write_number(row, column, value, style)
        else:
            continue
        if status != 0:
            raise ValueError("Report data exceeds the Excel cell or worksheet limits")


def write_summary(
    sheet: Worksheet, report: GroupSoftwareReport, title: Format, header: Format
) -> None:
    sheet.set_column("A:A", 27)
    sheet.set_column("B:B", 55)
    sheet.set_column("C:E", 20)
    write_row(sheet, 0, ("Отчёт по версиям ПО",), title)
    metadata = (
        ("Путь группы", report.group_path),
        ("ID группы", report.group_id),
        ("Вложенные группы", "Да" if report.include_subgroups else "Нет"),
        ("Всего хостов", report.total_hosts),
    )
    for row, values in enumerate(metadata, start=1):
        write_row(sheet, row, values)

    write_row(sheet, 6, ("Продукт", *(STATUS_LABELS[s] for s in INVENTORY_STATUSES)), header)
    for row, (product, counts) in enumerate(report.coverage.items(), start=7):
        write_row(sheet, row, (PRODUCT_LABELS[product], *(counts[s] for s in INVENTORY_STATUSES)))

    table_header = 8 + len(report.coverage)
    write_row(sheet, table_header, ("Продукт", "Компонент", "Версия", "Хостов"), header)
    for row, version in enumerate(report.versions, start=table_header + 1):
        write_row(
            sheet,
            row,
            (
                PRODUCT_LABELS[version.product],
                version.component,
                version.version,
                version.host_count,
            ),
        )
    sheet.freeze_panes(table_header + 1, 0)
    sheet.autofilter(table_header, 0, table_header + len(report.versions), 3)


def write_hosts(sheet: Worksheet, report: GroupSoftwareReport, header: Format) -> None:
    sheet.set_column("A:C", 26)
    sheet.set_column("D:D", 13)
    sheet.set_column("E:E", 45)
    sheet.set_column("F:H", 24)
    sheet.set_column("I:I", 42)
    sheet.set_column("J:J", 19)
    write_row(
        sheet,
        0,
        (
            "ID хоста",
            "Имя",
            "FQDN",
            "ID группы",
            "Путь группы",
            "Последняя связь (UTC)",
            "Продукт",
            "Статус",
            "Компонент",
            "Версия",
        ),
        header,
    )
    row = 1
    for host in report.hosts:
        for product, result in host.products.items():
            fields = (
                host.host_id,
                host.display_name,
                host.fqdn,
                host.group_id,
                host.group_path,
                host.last_agent_connection,
                PRODUCT_LABELS[product],
                STATUS_LABELS[result.status],
            )
            for match in result.matches or [{}]:
                write_row(
                    sheet, row, (*fields, match.get("DisplayName"), match.get("DisplayVersion"))
                )
                row += 1
    sheet.freeze_panes(1, 0)
    sheet.autofilter(0, 0, row - 1, 9)


def build_software_workbook(report: GroupSoftwareReport) -> bytes:
    buffer = BytesIO()
    with Workbook(buffer, {"constant_memory": True}) as workbook:
        title = workbook.add_format({"bold": True, "font_size": 14, "font_color": "#234556"})
        header = workbook.add_format({"bold": True, "bg_color": "#234556", "font_color": "#FFFFFF"})
        write_summary(workbook.add_worksheet("Сводка по версиям"), report, title, header)
        write_hosts(workbook.add_worksheet("Хосты"), report, header)
    return buffer.getvalue()
