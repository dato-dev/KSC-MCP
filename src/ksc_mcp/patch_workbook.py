from io import BytesIO

from xlsxwriter import Workbook

from .patch_report import PatchReport
from .workbook import workbook_formats, write_row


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
            ("Строк без привязки к хосту", report.coverage.unmatched_host_rows),
            ("Записей группы без ID хоста", report.coverage.missing_host_ids),
            ("Строк без ID находки", report.coverage.unidentified_rows),
            ("Не хватает данных для фильтра", report.coverage.unassessable_findings),
            *report.summary.by_installation_state.items(),
            *(
                (f"timestamp_{quality}", count)
                for quality, count in report.summary.by_timestamp_quality.items()
            ),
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
            "Возраст контакта агента",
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
            "Противоречивые поля",
            "Строк источника",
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
                        item.agent_contact_quality,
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
                        ", ".join(patch.conflicting_fields),
                        patch.source_rows,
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
