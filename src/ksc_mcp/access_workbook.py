from io import BytesIO

from xlsxwriter import Workbook

from .access_roles import AccessRoleReport
from .workbook import workbook_formats, write_row


def build_access_workbook(report: AccessRoleReport) -> bytes:
    stream = BytesIO()
    with Workbook(stream, {"constant_memory": True}) as workbook:
        _, header = workbook_formats(workbook)
        summary = workbook.add_worksheet("Сводка")
        summary.set_column("A:A", 44)
        summary.set_column("B:B", 65)
        rows = [
            ("Показатель", "Значение"),
            ("Сервер KSC", report.scope.server_url),
            ("Виртуальный сервер", report.scope.virtual_server),
            ("Собрано (UTC)", report.collected_at.isoformat()),
            ("Источник каталога", report.source_roles),
            ("Источник определений", report.source_definitions),
            ("Источник назначений", report.source_assignments),
            ("ID прямой группы", report.group_id),
            ("Ролей", report.summary.total_roles),
            ("Неполная выборка", str(report.partial)),
            ("Лимит исходных строк каталога", report.role_source_row_limit),
            ("Лимит строк назначений", report.assignment_source_row_limit),
            ("Строк каталога", report.summary.catalog_rows),
            ("Строк каталога без ID", report.summary.unidentified_catalog_rows),
            ("Встроенных ролей", report.summary.built_in_roles),
            ("Пользовательских ролей", report.summary.custom_roles),
            ("Неизвестный тип роли", report.summary.unknown_builtin_roles),
            ("Унаследованных ролей", report.summary.inherited_roles),
            ("Неизвестное наследование", report.summary.unknown_inheritance_roles),
            ("Определений доступно", report.summary.definitions_available),
            ("Неполных определений", report.summary.definitions_partial),
            ("Недоступных определений", report.summary.definitions_unavailable),
            ("Ошибок чтения определений", report.summary.definition_errors),
            ("Статус назначений", report.assignments.status),
            ("Неполные сведения о назначениях", str(report.assignments.partial)),
            ("Строк источника назначений", report.assignments.source_rows),
            ("Строк назначений", report.assignments.visible_rows),
            ("Строк без известной роли", report.assignments.unmatched_role_rows),
            ("Строк вне группы", report.assignments.out_of_scope_rows),
            ("Интерпретация", report.interpretation),
        ]
        for index, row in enumerate(rows):
            write_row(summary, index, row, header if index == 0 else None)
        roles = workbook.add_worksheet("Роли")
        columns = (
            "ID роли",
            "Роль",
            "Встроенная",
            "Наследование от первичного сервера",
            "Определение только для чтения",
            "Доступность определения",
            "Областей с разрешениями",
            "Областей с запретами",
            "Видимых строк назначений",
            "Противоречивые метаданные",
        )
        roles.set_column(0, len(columns) - 1, 28)
        write_row(roles, 0, columns, header)
        for index, role in enumerate(report.items, 1):
            write_row(
                roles,
                index,
                (
                    role.role_id,
                    role.name,
                    str(role.built_in),
                    str(role.inherited_from_primary),
                    str(role.read_only_definition),
                    role.definition_status,
                    role.allowed_areas,
                    role.denied_areas,
                    role.assignment_rows,
                    ", ".join(role.metadata_conflicts),
                ),
            )
        roles.freeze_panes(1, 0)
        roles.autofilter(0, 0, len(report.items), len(columns) - 1)
        areas = workbook.add_worksheet("Функциональные области")
        areas.set_column("A:B", 24)
        areas.set_column("C:C", 55)
        areas.set_column("D:G", 30)
        write_row(
            areas,
            0,
            (
                "Продукт",
                "Версия",
                "Область",
                "Ролей с разрешениями",
                "Ролей с запретами",
                "Ролей с неизвестным разрешением",
                "Ролей с неизвестным запретом",
            ),
            header,
        )
        for index, area in enumerate(report.areas, 1):
            write_row(
                areas,
                index,
                (
                    area.product,
                    area.version,
                    area.area,
                    area.roles_with_allow,
                    area.roles_with_deny,
                    area.roles_with_unknown_allow,
                    area.roles_with_unknown_deny,
                ),
            )
        areas.freeze_panes(1, 0)
        areas.autofilter(0, 0, len(report.areas), 6)
    return stream.getvalue()
