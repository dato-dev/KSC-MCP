from collections.abc import Callable
from io import BytesIO

from xlsxwriter import Workbook
from xlsxwriter.format import Format
from xlsxwriter.worksheet import Worksheet

from .protection_report import COMPONENT_FIELDS, GroupProtectionReport, HostProtection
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


def reason_text(detail: HostProtection) -> str:
    if detail.reasons is None:
        return "unknown"
    return "; ".join(f"{reason.bit}: {reason.reason}" for reason in detail.reasons)


HOST_COLUMNS: tuple[tuple[str, Callable[[HostProtection], str | int | float | None]], ...] = (
    ("ID хоста", lambda d: d.host.host_id),
    ("Имя", lambda d: d.host.display_name),
    ("FQDN", lambda d: d.host.fqdn),
    ("ID группы", lambda d: d.host.group_id),
    ("Путь группы", lambda d: d.group_path),
    ("Статус KSC", lambda d: d.status),
    ("Код статуса KSC", lambda d: d.status_code),
    ("Причины (бит: причина)", reason_text),
    ("Маска причин", lambda d: d.status_mask),
    ("Причина от продукта", lambda d: d.product_status_details),
    ("Обновление данных хоста UTC", lambda d: d.host_info.timestamp),
    ("Качество данных хоста", lambda d: d.host_info.quality),
    ("Давность данных, ч", lambda d: d.host_info.age_hours),
    ("Последняя видимость UTC", lambda d: d.last_visible),
    ("Состояние агента", lambda d: d.agent_state),
    ("Агент установлен", lambda d: yes_no(d.agent_installed)),
    ("Агент активен", lambda d: yes_no(d.agent_alive)),
    ("Хост виден", lambda d: yes_no(d.host_visible)),
    ("Последняя связь UTC", lambda d: d.agent_contact.timestamp),
    ("Качество связи агента", lambda d: d.agent_contact.quality),
    ("Давность связи, ч", lambda d: d.agent_contact.age_hours),
    ("Версия агента", lambda d: d.agent_version),
    ("Защита установлена", lambda d: yes_no(d.protection_installed)),
    ("Версия защиты", lambda d: d.protection_version),
    ("Последнее обновление антивируса UTC", lambda d: d.last_antivirus_update),
    ("Дата баз UTC", lambda d: d.antivirus_bases.timestamp),
    ("Качество баз", lambda d: d.antivirus_bases.quality),
    ("Возраст баз, ч", lambda d: d.antivirus_bases.age_hours),
    ("Статус RTP", lambda d: d.rtp.state),
    ("Код RTP", lambda d: d.rtp.code),
    ("Ошибка RTP", lambda d: d.rtp_error_code),
)


def write_hosts(sheet: Worksheet, report: GroupProtectionReport, header: Format) -> None:
    sheet.set_column("A:C", 26)
    sheet.set_column("D:D", 13)
    sheet.set_column("E:E", 45)
    sheet.set_column("F:G", 18)
    sheet.set_column("H:H", 70)
    sheet.set_column("I:AO", 26)
    columns = (
        *(label for label, _ in HOST_COLUMNS),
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
        values = (
            *(read_value(detail) for _, read_value in HOST_COLUMNS),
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


def write_components(sheet: Worksheet, report: GroupProtectionReport, header: Format) -> None:
    sheet.set_column("A:A", 27)
    sheet.set_column("B:B", 45)
    sheet.set_column("C:L", 25)
    header.set_text_wrap()
    sheet.set_row(0, 32)
    sheet.set_row(0, 32)
    write_row(
        sheet,
        0,
        (
            "ID хоста",
            "Путь группы",
            "ID продукта",
            "Ключ версии продукта",
            "Продукт",
            "Версия продукта",
            "Доступность компонентов",
            "ID компонента",
            "Тип компонента",
            "Компонент",
            "Статус компонента",
            "Версия компонента",
        ),
        header,
    )
    row = 1
    for detail in report.hosts:
        identity = (detail.host.host_id, detail.group_path)
        if not detail.managed_products:
            availability = (
                "unavailable" if detail.managed_products is None else "no_product_records"
            )
            write_row(sheet, row, (*identity, None, None, None, None, availability))
            row += 1
            continue
        for product in detail.managed_products:
            product_fields = (
                *identity,
                product.product_id,
                product.version_key,
                product.display_name,
                product.product_version,
            )
            if not product.components:
                availability = (
                    "unavailable" if product.components is None else "no_component_records"
                )
                write_row(sheet, row, (*product_fields, availability))
                row += 1
                continue
            for component in product.components:
                write_row(
                    sheet,
                    row,
                    (
                        *product_fields,
                        "available",
                        component.component_id,
                        component.family,
                        component.name,
                        component.status.state,
                        component.version,
                    ),
                )
                row += 1
    sheet.freeze_panes(1, 2)
    sheet.autofilter(0, 0, row - 1, 11)


def build_protection_workbook(report: GroupProtectionReport) -> bytes:
    buffer = BytesIO()
    with Workbook(buffer, {"constant_memory": True}) as workbook:
        title, header = workbook_formats(workbook)
        write_summary(workbook.add_worksheet("Сводка по защите"), report, title, header)
        write_hosts(workbook.add_worksheet("Хосты"), report, header)
        write_components(workbook.add_worksheet("Компоненты"), report, header)
    return buffer.getvalue()
