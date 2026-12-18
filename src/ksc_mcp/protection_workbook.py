from io import BytesIO

from xlsxwriter import Workbook
from xlsxwriter.format import Format
from xlsxwriter.worksheet import Worksheet

from .protection_report import COMPONENT_FIELDS, GroupProtectionReport
from .workbook import workbook_formats, write_row

COMPONENT_LABELS = {
    "edr": "EDR",
    "dlp": "DLP",
    "email_antivirus": "почтового антивируса",
    "anti_spam": "антиспама",
    "collaboration_server_protection": "защиты серверов совместной работы",
}


def write_summary(
    sheet: Worksheet, report: GroupProtectionReport, title: Format, header: Format
) -> None:
    sheet.set_column("A:A", 38)
    sheet.set_column("B:B", 55)
    sheet.set_column("C:D", 16)
    write_row(sheet, 0, ("Состояние защиты KSC",), title)
    metadata = (
        ("Путь группы", report.group_path),
        ("ID группы", report.group_id),
        ("Вложенные группы", "Да" if report.include_subgroups else "Нет"),
        ("Время отчёта UTC", report.reported_at.isoformat()),
        ("Порог устаревания, ч", report.stale_after_hours),
        ("Фильтры детализации", report.filters.model_dump_json(exclude_none=True)),
        ("Всего хостов", report.total_hosts),
        ("Хостов в детализации", report.matched_hosts),
    )
    for row, values in enumerate(metadata, start=1):
        write_row(sheet, row, values)

    table_header = len(metadata) + 2
    write_row(
        sheet, table_header, ("Показатель", "Состояние / причина", "Хостов", "Бит причины"), header
    )
    summary = report.summary
    sections = (
        ("Статус KSC", summary.status_counts),
        ("Качество данных хоста", summary.host_info_quality_counts),
        ("Качество связи агента", summary.agent_contact_quality_counts),
        ("Качество баз", summary.antivirus_bases_quality_counts),
        ("Состояние агента", summary.agent_state_counts),
        ("Состояние RTP", summary.rtp_state_counts),
        *(
            (f"Статус {COMPONENT_LABELS[name]}", counts)
            for name, counts in summary.component_status_counts.items()
        ),
    )
    row = table_header + 1
    for section, counts in sections:
        for state, count in counts.items():
            write_row(sheet, row, (section, state, count))
            row += 1
    for reason in summary.reason_counts:
        write_row(sheet, row, ("Причина статуса", reason.reason, reason.host_count, reason.bit))
        row += 1
    write_row(sheet, row, ("Причины недоступны", None, summary.reasons_unavailable_hosts))
    sheet.freeze_panes(table_header + 1, 0)
    sheet.autofilter(table_header, 0, row, 3)


def yes_no(value: bool | None) -> str | None:
    if value is None:
        return None
    return "Да" if value else "Нет"


def write_hosts(sheet: Worksheet, report: GroupProtectionReport, header: Format) -> None:
    sheet.set_column("A:C", 26)
    sheet.set_column("D:D", 13)
    sheet.set_column("E:E", 45)
    sheet.set_column("F:G", 18)
    sheet.set_column("H:H", 70)
    sheet.set_column("I:AO", 26)
    columns = (
        "ID хоста",
        "Имя",
        "FQDN",
        "ID группы",
        "Путь группы",
        "Статус KSC",
        "Код статуса KSC",
        "Причины (бит: причина)",
        "Маска причин",
        "Причина от продукта",
        "Обновление данных хоста UTC",
        "Качество данных хоста",
        "Давность данных, ч",
        "Последняя видимость UTC",
        "Состояние агента",
        "Агент установлен",
        "Агент активен",
        "Хост виден",
        "Последняя связь UTC",
        "Качество связи агента",
        "Давность связи, ч",
        "Версия агента",
        "Защита установлена",
        "Версия защиты",
        "Последнее обновление антивируса UTC",
        "Дата баз UTC",
        "Качество баз",
        "Возраст баз, ч",
        "Статус RTP",
        "Код RTP",
        "Ошибка RTP",
        *(
            column
            for name in COMPONENT_FIELDS
            for column in (
                f"Статус {COMPONENT_LABELS[name]}",
                f"Код {COMPONENT_LABELS[name]}",
            )
        ),
    )
    header.set_text_wrap()
    sheet.set_row(0, 32)
    write_row(sheet, 0, columns, header)
    for row, detail in enumerate(report.hosts, start=1):
        reasons = (
            "; ".join(f"{reason.bit}: {reason.reason}" for reason in detail.reasons)
            if detail.reasons is not None
            else "unknown"
        )
        values = (
            detail.host.host_id,
            detail.host.display_name,
            detail.host.fqdn,
            detail.host.group_id,
            detail.group_path,
            detail.status,
            detail.status_code,
            reasons,
            detail.status_mask,
            detail.product_status_details,
            detail.host_info.timestamp,
            detail.host_info.quality,
            detail.host_info.age_hours,
            detail.last_visible,
            detail.agent_state,
            yes_no(detail.agent_installed),
            yes_no(detail.agent_alive),
            yes_no(detail.host_visible),
            detail.agent_contact.timestamp,
            detail.agent_contact.quality,
            detail.agent_contact.age_hours,
            detail.agent_version,
            yes_no(detail.protection_installed),
            detail.protection_version,
            detail.last_antivirus_update,
            detail.antivirus_bases.timestamp,
            detail.antivirus_bases.quality,
            detail.antivirus_bases.age_hours,
            detail.rtp.state,
            detail.rtp.code,
            detail.rtp_error_code,
            *(
                value
                for name in COMPONENT_FIELDS
                for value in (
                    detail.components[name].state,
                    detail.components[name].code,
                )
            ),
        )
        write_row(sheet, row, values)
    sheet.freeze_panes(1, 3)
    sheet.autofilter(0, 0, len(report.hosts), len(columns) - 1)


def build_protection_workbook(report: GroupProtectionReport) -> bytes:
    buffer = BytesIO()
    with Workbook(buffer, {"constant_memory": True}) as workbook:
        title, header = workbook_formats(workbook)
        write_summary(workbook.add_worksheet("Сводка по защите"), report, title, header)
        write_hosts(workbook.add_worksheet("Хосты"), report, header)
    return buffer.getvalue()
