from io import BytesIO

from xlsxwriter import Workbook
from xlsxwriter.format import Format
from xlsxwriter.worksheet import Worksheet

from .detections import DetectionReport
from .workbook import workbook_formats, write_row

OUTCOME_LABELS = {
    "cured": "Вылечен",
    "deleted": "Удалён",
    "not_cured": "Лечение не выполнено",
    "reported": "Сообщено",
    "blocked": "Заблокирован",
    "quarantined": "Помещён в карантин",
    "passed": "Пропущен",
    "password_protected_archive": "Защищённый паролем архив",
    "unresolved": "Связанный результат отсутствует (код ID 0)",
    "unknown_result": "Связанный результат неизвестен",
    "source_unavailable": "Данные источника отсутствуют",
    "conflicting_result": "Противоречивые данные результата",
    "multiple_results": "Несколько разных результатов обработки",
}


def write_summary(sheet: Worksheet, report: DetectionReport, title: Format, header: Format) -> None:
    query = report.query
    summary = report.summary
    sheet.set_column("A:A", 43)
    sheet.set_column("B:B", 40)
    sheet.set_column("C:C", 65)
    write_row(sheet, 0, ("Сводка детектов KSC",), title)
    metadata = (
        ("Начало периода (UTC)", query.start_time.isoformat().replace("+00:00", "Z")),
        ("Конец периода (UTC, не включительно)", query.end_time.isoformat().replace("+00:00", "Z")),
        ("Сервер KSC", report.scope.server_url),
        ("Виртуальный сервер", report.scope.virtual_server or "Не задан"),
        ("ID хоста", query.host_id),
        ("ID прямой группы", query.group_id),
        ("Фильтр результатов", ", ".join(query.outcomes) if query.outcomes else "Все"),
        ("Строк источника по данным KSC", report.source_total_rows),
        ("Лимит исходных строк", report.source_row_limit),
        ("Записей до фильтра результатов", report.unfiltered_records),
        ("Записей в выгрузке", report.total),
        ("Детектов с ID", summary.identified_detections),
        ("Строк без подтверждённой идентичности", summary.unidentified_rows),
        ("Исходных строк выбранных записей", summary.source_rows),
        ("Затронутых хостов с ID", summary.affected_hosts),
        ("Записей без ID хоста", summary.records_without_host_id),
        ("Записей с ID хоста без его области", summary.records_without_host_scope),
        ("Порядок", ", ".join(report.sort)),
        ("Источник", report.source),
        ("Охват", "Зависит от хранения событий, прав доступа и ограничений KSC"),
    )
    for row, values in enumerate(metadata, start=1):
        write_row(sheet, row, values)

    table_header = len(metadata) + 2
    write_row(sheet, table_header, ("Результат", "Записей", "Значение"), header)
    for row, (outcome, count) in enumerate(summary.outcomes.items(), start=table_header + 1):
        write_row(sheet, row, (outcome, count, OUTCOME_LABELS[outcome]))
    quality_header = table_header + len(summary.outcomes) + 2
    write_row(sheet, quality_header, ("Качество источника", "Записей"), header)
    for row, (quality, count) in enumerate(
        summary.source_quality.items(), start=quality_header + 1
    ):
        write_row(sheet, row, (quality, count))


def write_detections(sheet: Worksheet, report: DetectionReport, header: Format) -> None:
    columns = (
        "Строка детекта",
        "ID события обнаружения",
        "Идентичность",
        "Обнаружено (UTC)",
        "ID хоста",
        "Имя хоста",
        "DNS-имя хоста",
        "ID группы",
        "Группа",
        "ID виртуального сервера",
        "Виртуальный сервер",
        "Продукт",
        "Версия продукта",
        "Имя детекта",
        "Код типа",
        "Тип детекта",
        "Объект",
        "SHA256",
        "Результат",
        "Качество источника",
        "Исходных строк",
        "Результатов обработки",
        "Отсутствующие поля",
        "Противоречивые поля",
    )
    sheet.set_column("A:A", 16)
    sheet.set_column("B:P", 25)
    sheet.set_column("Q:R", 66)
    sheet.set_column("S:X", 30)
    write_row(sheet, 0, columns, header)
    for row, item in enumerate(report.items, start=1):
        write_row(
            sheet,
            row,
            (
                row,
                item.detection_event_id,
                item.identity_status,
                item.detected_at,
                item.host_id,
                item.host_name,
                item.host_dns_name,
                item.group_id,
                item.group_name,
                item.virtual_server_id,
                item.virtual_server_name,
                item.product_name,
                item.product_version,
                item.detection_name,
                item.detection_type_code,
                item.detection_type,
                item.object_name,
                item.object_sha256,
                item.outcome,
                item.source_quality,
                item.source_rows,
                sum(result.is_linked for result in item.processing_results),
                ", ".join(item.missing_fields),
                ", ".join(item.conflicting_fields),
            ),
        )
    sheet.freeze_panes(1, 0)
    sheet.autofilter(0, 0, len(report.items), len(columns) - 1)


def write_processing_results(sheet: Worksheet, report: DetectionReport, header: Format) -> None:
    columns = (
        "Строка детекта",
        "ID события обнаружения",
        "ID хоста",
        "ID события обработки",
        "Тип события обработки",
        "Код результата KSC",
        "Результат отчёта KSC",
        "Результат",
        "Описание действия",
        "Исходных строк",
        "Противоречивые поля",
    )
    sheet.set_column("A:H", 25)
    sheet.set_column("E:E", 45)
    sheet.set_column("I:I", 75)
    sheet.set_column("J:K", 30)
    write_row(sheet, 0, columns, header)
    row = 1
    for detection_row, item in enumerate(report.items, start=1):
        for result in item.processing_results:
            write_row(
                sheet,
                row,
                (
                    detection_row,
                    item.detection_event_id,
                    item.host_id,
                    result.result_event_id,
                    result.result_event_type,
                    result.report_result_code,
                    result.report_result,
                    result.outcome,
                    result.action,
                    result.source_rows,
                    ", ".join(result.conflicting_fields),
                ),
            )
            row += 1
    sheet.freeze_panes(1, 0)
    sheet.autofilter(0, 0, row - 1, len(columns) - 1)


def build_detection_workbook(report: DetectionReport) -> bytes:
    buffer = BytesIO()
    with Workbook(buffer, {"constant_memory": True}) as workbook:
        title, header = workbook_formats(workbook)
        write_summary(workbook.add_worksheet("Сводка"), report, title, header)
        write_detections(workbook.add_worksheet("Детекты"), report, header)
        write_processing_results(workbook.add_worksheet("Результаты обработки"), report, header)
    return buffer.getvalue()
