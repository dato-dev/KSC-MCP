from collections import Counter
from itertools import batched
from typing import Literal

from anyio import create_task_group
from loguru import logger
from pydantic import BaseModel

from .inventory import HOST_GROUP_ID, HOST_ID, Inventory, filter_software
from .wire import JsonObject, KscError, as_id

Product = Literal["multifactor", "rt_edr"]
ProductSelection = Literal["both", "multifactor", "rt_edr"]
InventoryStatus = Literal["found", "not_found", "no_data", "error"]
INVENTORY_STATUSES: tuple[InventoryStatus, ...] = ("found", "not_found", "no_data", "error")
MAX_CONCURRENT_INVENTORY_REQUESTS = 8


class ProductInventory(BaseModel):
    status: InventoryStatus
    matches: list[JsonObject]


class HostSoftware(BaseModel):
    host_id: str
    display_name: str | None
    fqdn: str | None
    group_id: int | None
    group_path: str | None
    last_agent_connection: str | None
    products: dict[Product, ProductInventory]


class VersionCount(BaseModel):
    product: Product
    component: str
    version: str | None
    host_count: int


class GroupSoftwareReport(BaseModel):
    group_id: int
    group_path: str | None
    include_subgroups: bool
    total_hosts: int
    coverage: dict[Product, dict[InventoryStatus, int]]
    versions: list[VersionCount]
    hosts: list[HostSoftware]
    offset: int
    next_offset: int | None


async def read_host_software(
    inventory: Inventory, host_id: str, products: tuple[Product, ...]
) -> dict[Product, ProductInventory]:
    try:
        entries = await inventory.software_inventory(host_id)
    except KscError:
        return {product: ProductInventory(status="error", matches=[]) for product in products}
    if not entries:
        return {product: ProductInventory(status="no_data", matches=[]) for product in products}
    result = {}
    for product in products:
        matches = filter_software(entries, product)
        result[product] = ProductInventory(
            status="found" if matches else "not_found", matches=matches
        )
    return result


async def group_software_report(
    inventory: Inventory,
    group_id: int,
    *,
    include_subgroups: bool,
    product: ProductSelection,
    offset: int,
    limit: int,
) -> GroupSoftwareReport:
    group = await inventory.group(group_id)
    group_path = group.get("grp_full_name")
    group_paths: dict[int, str | None] = {group_id: group_path}
    rows = await inventory.group_hosts(group_id, include_subgroups)
    hosts = {as_id(row.get(HOST_ID), "HostGroup.FindHosts"): row for row in rows}

    products: tuple[Product, ...] = ("multifactor", "rt_edr") if product == "both" else (product,)
    coverage = {selected: dict.fromkeys(INVENTORY_STATUSES, 0) for selected in products}
    versions: Counter[tuple[Product, str, str | None]] = Counter()
    details: list[HostSoftware] = []

    async def read_group_path(id_: int | None) -> str | None:
        if id_ is None:
            return None
        if id_ not in group_paths:
            try:
                member_group = await inventory.group(id_)
                group_paths[id_] = member_group.get("grp_full_name")
            except KscError:
                group_paths[id_] = None
                logger.bind(event="group_path_unavailable").warning(
                    "Administration group path is unavailable"
                )
        return group_paths[id_]

    checked: dict[str, dict[Product, ProductInventory]] = {}

    async def check(host_id: str) -> None:
        checked[host_id] = await read_host_software(inventory, host_id, products)

    for batch in batched(enumerate(hosts.items()), MAX_CONCURRENT_INVENTORY_REQUESTS, strict=False):
        async with create_task_group() as tasks:
            for _, (host_id, _) in batch:
                tasks.start_soon(check, host_id)

        for index, (host_id, row) in batch:
            installed = checked.pop(host_id)
            for selected, result in installed.items():
                coverage[selected][result.status] += 1
                versions.update(
                    {
                        (selected, match["DisplayName"], match.get("DisplayVersion") or None)
                        for match in result.matches
                    }
                )
            if offset <= index < offset + limit:
                member_group_id = row.get(HOST_GROUP_ID)
                details.append(
                    HostSoftware(
                        host_id=host_id,
                        display_name=row.get("KLHST_WKS_DN"),
                        fqdn=row.get("KLHST_WKS_FQDN"),
                        group_id=member_group_id,
                        group_path=await read_group_path(member_group_id),
                        last_agent_connection=row.get("KLHST_WKS_LAST_NAGENT_CONNECTED"),
                        products=installed,
                    )
                )

    next_offset = offset + len(details)
    return GroupSoftwareReport(
        group_id=group_id,
        group_path=group_path,
        include_subgroups=include_subgroups,
        total_hosts=len(hosts),
        coverage=coverage,
        versions=[
            VersionCount(product=selected, component=component, version=version, host_count=count)
            for (selected, component, version), count in sorted(
                versions.items(), key=lambda item: (item[0][0], item[0][1], item[0][2] or "")
            )
        ],
        hosts=details,
        offset=offset,
        next_offset=next_offset if details and next_offset < len(hosts) else None,
    )
