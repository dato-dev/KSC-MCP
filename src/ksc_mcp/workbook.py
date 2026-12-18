from collections.abc import Iterable

from xlsxwriter import Workbook
from xlsxwriter.format import Format
from xlsxwriter.worksheet import Worksheet


def write_row(
    sheet: Worksheet,
    row: int,
    values: Iterable[str | int | float | None],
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


def workbook_formats(workbook: Workbook) -> tuple[Format, Format]:
    title = workbook.add_format({"bold": True, "font_size": 14, "font_color": "#234556"})
    header = workbook.add_format({"bold": True, "bg_color": "#234556", "font_color": "#FFFFFF"})
    return title, header
