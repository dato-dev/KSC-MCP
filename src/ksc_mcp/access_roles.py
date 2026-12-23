import re
from collections import Counter, defaultdict
from dataclasses import dataclass
from dataclasses import field as dataclass_field
from datetime import UTC, datetime
from typing import Literal

from pydantic import BaseModel

from .inventory import Inventory, ViewLimitExceeded, next_page_offset, order_by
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
AreaKey = tuple[str, str, str]
AREA_IDENTIFIER = re.compile(r"[A-Za-z0-9_.-]{1,256}")


@dataclass
class PermissionSide:
    observed: set[AreaKey] = dataclass_field(default_factory=set)
    unknown: set[AreaKey] = dataclass_field(default_factory=set)
    readable: bool = False
    partial: bool = False

    def count(self) -> int | None:
        return len(self.observed) if self.readable else None


@dataclass
class PermissionEvidence:
    allow: PermissionSide = dataclass_field(default_factory=PermissionSide)
    deny: PermissionSide = dataclass_field(default_factory=PermissionSide)
    status: DefinitionStatus = "unavailable"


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
    product: str
    version: str
    area: str
    roles_with_allow: int
    roles_with_deny: int
    roles_with_unknown_allow: int
    roles_with_unknown_deny: int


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
    status: Literal["not_requested", "available", "error", "limit_exceeded"]
    source_rows: int | None = None
    visible_rows: int | None = None
    unmatched_role_rows: int | None = None
    out_of_scope_rows: int | None = None
    partial: bool = False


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
    partial: bool
    role_source_row_limit: int = ROLE_LIMIT
    assignment_source_row_limit: int = ASSIGNMENT_LIMIT
    snapshot: str = "Each page reads the current KSC data again."
    offset: int = 0
    next_offset: int | None = None
    interpretation: str = (
        "Role-definition counts and visible assignment rows; effective user rights "
        "and unique account counts are outside this report. Visibility depends on "
        "the KSC service account permissions."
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


def read_permission_side(
    entries: object, product: str, version: str, target: PermissionSide
) -> None:
    if not isinstance(entries, list):
        target.partial = True
        return
    if not entries:
        target.readable = True
    for entry in entries:
        data = entry.get("data") if isinstance(entry, dict) else None
        if not isinstance(data, dict):
            target.partial = True
            continue
        if not data:
            target.readable = True
        for area, definition in data.items():
            if not isinstance(area, str) or not AREA_IDENTIFIER.fullmatch(area):
                target.partial = True
                continue
            key = (product, version, area)
            mask = definition.get("operation_mask") if isinstance(definition, dict) else None
            if type(mask) is not int or not -(2**31) <= mask < 2**32:
                target.partial = True
                target.unknown.add(key)
            else:
                target.readable = True
                if mask != 0:
                    target.observed.add(key)


def permission_areas(products: object) -> PermissionEvidence:
    evidence = PermissionEvidence()
    if not isinstance(products, dict):
        return evidence
    if not products:
        evidence.allow.readable = evidence.deny.readable = True
    malformed = False
    for product, versions in products.items():
        if (
            not isinstance(product, str)
            or not AREA_IDENTIFIER.fullmatch(product)
            or not isinstance(versions, dict)
            or not versions
        ):
            malformed = True
            continue
        for version, permissions in versions.items():
            if (
                not isinstance(version, str)
                or not AREA_IDENTIFIER.fullmatch(version)
                or not isinstance(permissions, dict)
            ):
                malformed = True
                continue
            read_permission_side(
                permissions.get("role_perm_allowed"), product, version, evidence.allow
            )
            read_permission_side(
                permissions.get("role_perm_denied"), product, version, evidence.deny
            )
    evidence.status = (
        "partial" if malformed or evidence.allow.partial or evidence.deny.partial else "available"
    )
    return evidence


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
    except ViewLimitExceeded:
        return AssignmentCoverage(status="limit_exceeded", partial=True), counts
    except KscError:
        return AssignmentCoverage(status="error", partial=True), counts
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
        source_rows=page.total,
        visible_rows=page.total - outside,
        unmatched_role_rows=unmatched,
        out_of_scope_rows=outside,
        partial=bool(unmatched or outside),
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
    allow_counts: Counter[AreaKey] = Counter()
    deny_counts: Counter[AreaKey] = Counter()
    unknown_allow: Counter[AreaKey] = Counter()
    unknown_deny: Counter[AreaKey] = Counter()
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
            evidence = permission_areas(definition.get("role_products"))
        except KscError:
            evidence = PermissionEvidence(status="error")
        allow_counts.update(evidence.allow.observed)
        deny_counts.update(evidence.deny.observed)
        unknown_allow.update(evidence.allow.unknown)
        unknown_deny.update(evidence.deny.unknown)
        items.append(
            RoleOverview(
                role_id=role_id,
                name=optional_text(metadata.get("KLHST_ACL_ROLE_DN")),
                built_in=boolean(metadata.get("KLHST_ACL_ROLE_BUILT_IN")),
                inherited_from_primary=boolean(metadata.get("KLHST_ACL_ROLE_INHERITED")),
                read_only_definition=boolean(definition.get("KLHST_ACL_ROLE_READ_ONLY")),
                definition_status=evidence.status,
                allowed_areas=evidence.allow.count(),
                denied_areas=evidence.deny.count(),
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
                product=key[0],
                version=key[1],
                area=key[2],
                roles_with_allow=allow_counts[key],
                roles_with_deny=deny_counts[key],
                roles_with_unknown_allow=unknown_allow[key],
                roles_with_unknown_deny=unknown_deny[key],
            )
            for key in sorted(
                allow_counts.keys()
                | deny_counts.keys()
                | unknown_allow.keys()
                | unknown_deny.keys()
            )
        ],
        items=items,
        total=len(items),
        partial=bool(
            unidentified
            or assignments.partial
            or any(
                item.definition_status != "available"
                or item.metadata_conflicts
                or item.name is None
                or item.built_in is None
                or item.inherited_from_primary is None
                or item.read_only_definition is None
                for item in items
            )
        ),
    )
