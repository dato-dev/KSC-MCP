from collections import Counter, defaultdict
from datetime import UTC, datetime
from typing import Literal

from pydantic import BaseModel

from .inventory import Inventory, next_page_offset, order_by
from .settings import KscScope
from .wire import JsonObject, KscError, as_object, optional_text, positive_integer

ROLE_ID = "KLHST_ACL_ROLE_ID"
ROLE_FIELDS = (
    ROLE_ID,
    "KLHST_ACL_ROLE_DN",
    "KLHST_ACL_ROLE_BUILT_IN",
    "KLHST_ACL_ROLE_INHERITED",
)
DEFINITION_FIELDS = ("KLHST_ACL_ROLE_READ_ONLY", "role_products")
ASSIGNMENT_VIEW = "AdmGroupsAclRolesSrvViewName"
ROLE_LIMIT = 500
ASSIGNMENT_LIMIT = 50_000
PAGE_SIZE = 25
DefinitionStatus = Literal["available", "partial", "unavailable", "error"]


class RoleOverview(BaseModel):
    role_id: int
    name: str | None
    built_in: bool | None
    inherited_from_primary: bool | None
    read_only_definition: bool | None
    definition_status: DefinitionStatus
    allowed_areas: int | None
    denied_areas: int | None
    assignment_rows: int | None = None
    metadata_conflicts: list[str]


class AreaOverview(BaseModel):
    area: str
    roles_with_allow: int
    roles_with_deny: int


class RoleSummary(BaseModel):
    total_roles: int
    catalog_rows: int
    unidentified_catalog_rows: int
    built_in_roles: int
    custom_roles: int
    unknown_builtin_roles: int
    inherited_roles: int
    unknown_inheritance_roles: int
    definitions_available: int
    definitions_partial: int
    definitions_unavailable: int
    definition_errors: int


class AssignmentCoverage(BaseModel):
    status: Literal["not_requested", "available", "error"]
    visible_rows: int | None = None
    unmatched_role_rows: int | None = None
    out_of_scope_rows: int | None = None


class AccessRoleReport(BaseModel):
    scope: KscScope
    collected_at: datetime
    group_id: int | None
    source_roles: str = "HstAccessControl.FindRoles"
    source_definitions: str = "HstAccessControl.GetRole"
    source_assignments: str = ASSIGNMENT_VIEW
    summary: RoleSummary
    assignments: AssignmentCoverage
    areas: list[AreaOverview]
    items: list[RoleOverview]
    total: int
    offset: int = 0
    next_offset: int | None = None
    interpretation: str = (
        "Role-definition counts and visible assignment rows; effective user rights "
        "and unique account counts are outside this report."
    )

    def page(self, offset: int, limit: int) -> AccessRoleReport:
        items = self.items[offset : offset + limit]
        return self.model_copy(
            update={
                "items": items,
                "offset": offset,
                "next_offset": next_page_offset(offset, len(items), self.total),
            }
        )


def boolean(value: object) -> bool | None:
    return value if type(value) is bool else None


def permission_areas(
    products: object,
) -> tuple[DefinitionStatus, set[str], set[str]]:
    if not isinstance(products, dict):
        return "unavailable", set(), set()
    allowed: set[str] = set()
    denied: set[str] = set()
    partial = False
    for versions in products.values():
        if not isinstance(versions, dict):
            partial = True
            continue
        for permissions in versions.values():
            if not isinstance(permissions, dict):
                partial = True
                continue
            for key, target in (("role_perm_allowed", allowed), ("role_perm_denied", denied)):
                entries = permissions.get(key)
                if not isinstance(entries, list):
                    partial = True
                    continue
                for entry in entries:
                    data = entry.get("data") if isinstance(entry, dict) else None
                    if not isinstance(data, dict):
                        partial = True
                        continue
                    for area, definition in data.items():
                        mask = (
                            definition.get("operation_mask")
                            if isinstance(definition, dict)
                            else None
                        )
                        if (
                            not isinstance(area, str)
                            or not area
                            or len(area) > 256
                            or type(mask) is not int
                            or not -(2**31) <= mask < 2**32
                        ):
                            partial = True
                        elif mask != 0:
                            target.add(area)
    return ("partial" if partial else "available"), allowed, denied


async def role_catalog(inventory: Inventory) -> list[JsonObject]:
    async with inventory.search_accessor(
        "HstAccessControl.FindRoles",
        strFilter=f"({ROLE_ID})",
        pFieldsToReturn=ROLE_FIELDS,
        pFieldsToOrder=order_by(ROLE_ID),
        lMaxLifeTime=60,
    ) as (accessor, total):
        if total > ROLE_LIMIT:
            raise KscError(f"Role catalog exceeds {ROLE_LIMIT} visible source records")
        rows = []
        if accessor is not None:
            while len(rows) < total:
                rows.extend(
                    await inventory.search_chunk(accessor, len(rows), min(100, total - len(rows)))
                )
        return rows


async def assignment_counts(
    inventory: Inventory,
    group_id: int | None,
    roles: set[int],
) -> tuple[AssignmentCoverage, Counter[int]]:
    counts: Counter[int] = Counter()
    if group_id is None:
        return AssignmentCoverage(status="not_requested"), counts
    try:
        page = await inventory.view(
            ASSIGNMENT_VIEW,
            ("nRoleId", "nGroupId"),
            sort=("nRoleId",),
            filter_text=f"(nGroupId={group_id})",
            limit=ASSIGNMENT_LIMIT,
            max_total=ASSIGNMENT_LIMIT,
        )
    except KscError:
        return AssignmentCoverage(status="error"), counts
    unmatched = 0
    outside = 0
    for row in page.items:
        if type(row.get("nGroupId")) is not int or row["nGroupId"] != group_id:
            outside += 1
            continue
        identifier = positive_integer(row.get("nRoleId"))
        if identifier is None or identifier not in roles:
            unmatched += 1
        else:
            counts[identifier] += 1
    return AssignmentCoverage(
        status="available",
        visible_rows=page.total,
        unmatched_role_rows=unmatched,
        out_of_scope_rows=outside,
    ), counts


async def review_roles(inventory: Inventory, group_id: int | None) -> AccessRoleReport:
    rows = await role_catalog(inventory)
    by_role: dict[int, list[JsonObject]] = defaultdict(list)
    unidentified = 0
    for row in rows:
        role_id = positive_integer(row.get(ROLE_ID))
        if role_id is None:
            unidentified += 1
        else:
            by_role[role_id].append(row)
    assignments, counts = await assignment_counts(inventory, group_id, set(by_role))
    allow_counts: Counter[str] = Counter()
    deny_counts: Counter[str] = Counter()
    items = []
    for role_id, records in sorted(by_role.items()):
        metadata: JsonObject = {}
        conflicts = []
        for field in ROLE_FIELDS[1:]:
            values = [record[field] for record in records if record.get(field) is not None]
            if values and all(
                type(value) is type(values[0]) and value == values[0] for value in values
            ):
                metadata[field] = values[0]
            elif values:
                conflicts.append(field)
        definition: JsonObject = {}
        try:
            definition = as_object(
                await inventory.session.result(
                    "HstAccessControl.GetRole",
                    nId=role_id,
                    pFieldsToReturn=DEFINITION_FIELDS,
                ),
                "role definition",
            )
            status, allowed, denied = permission_areas(definition.get("role_products"))
        except KscError:
            status, allowed, denied = "error", set(), set()
        allow_counts.update(allowed)
        deny_counts.update(denied)
        available = status in ("available", "partial")
        items.append(
            RoleOverview(
                role_id=role_id,
                name=optional_text(metadata.get("KLHST_ACL_ROLE_DN")),
                built_in=boolean(metadata.get("KLHST_ACL_ROLE_BUILT_IN")),
                inherited_from_primary=boolean(metadata.get("KLHST_ACL_ROLE_INHERITED")),
                read_only_definition=boolean(definition.get("KLHST_ACL_ROLE_READ_ONLY")),
                definition_status=status,
                allowed_areas=len(allowed) if available else None,
                denied_areas=len(denied) if available else None,
                assignment_rows=counts[role_id] if assignments.status == "available" else None,
                metadata_conflicts=conflicts,
            )
        )
    definitions = Counter(item.definition_status for item in items)
    return AccessRoleReport(
        scope=inventory.scope,
        collected_at=datetime.now(UTC),
        group_id=group_id,
        summary=RoleSummary(
            total_roles=len(items),
            catalog_rows=len(rows),
            unidentified_catalog_rows=unidentified,
            built_in_roles=sum(item.built_in is True for item in items),
            custom_roles=sum(item.built_in is False for item in items),
            unknown_builtin_roles=sum(item.built_in is None for item in items),
            inherited_roles=sum(item.inherited_from_primary is True for item in items),
            unknown_inheritance_roles=sum(item.inherited_from_primary is None for item in items),
            definitions_available=definitions["available"],
            definitions_partial=definitions["partial"],
            definitions_unavailable=definitions["unavailable"],
            definition_errors=definitions["error"],
        ),
        assignments=assignments,
        areas=[
            AreaOverview(
                area=area, roles_with_allow=allow_counts[area], roles_with_deny=deny_counts[area]
            )
            for area in sorted(allow_counts.keys() | deny_counts.keys())
        ],
        items=items,
        total=len(items),
    )
