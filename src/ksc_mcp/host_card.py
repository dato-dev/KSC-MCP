from collections.abc import Awaitable
from typing import Literal

from loguru import logger
from pydantic import BaseModel

from .inventory import HostIdentity, Inventory, Page, filter_software
from .wire import JsonObject, KscError

CARD_PAGE_SIZE = 25


class HostCard(BaseModel):
    host: HostIdentity
    group: JsonObject | None
    managed_products: list[JsonObject] | None
    software_inventory_count: int | None
    third_party_software_versions: dict[str, list[JsonObject]] | None
    effective_policies: list[JsonObject] | None
    active_policy_profiles: Page | None
    running_local_tasks: Page | None
    hardware: Page | None
    current_vulnerabilities: Page | None
    unavailable_sections: list[str]


class HostCardResult(BaseModel):
    status: Literal["found", "ambiguous", "not_found"]
    card: HostCard | None = None
    candidates: list[HostIdentity] = []
    total_matches: int
    next_candidate_offset: int | None = None


async def build_host_card(
    inventory: Inventory,
    query: str,
    *,
    include_hardware: bool,
    include_vulnerabilities: bool,
    candidate_offset: int,
) -> HostCardResult:
    query = query.strip()
    matches = await inventory.exact_hosts(query, candidate_offset, CARD_PAGE_SIZE)
    if matches.total == 1 and not matches.items:
        # A later candidate page can disappear between searches.
        matches = await inventory.exact_hosts(query, 0, CARD_PAGE_SIZE)
    if matches.total == 0:
        return HostCardResult(status="not_found", total_matches=0)
    if matches.total > 1:
        return HostCardResult(
            status="ambiguous",
            candidates=[HostIdentity.from_ksc(row) for row in matches.items],
            total_matches=matches.total,
            next_candidate_offset=matches.next_offset,
        )

    host = HostIdentity.from_ksc(matches.items[0])
    unavailable = []

    async def read[T](name: str, value: Awaitable[T]) -> T | None:
        try:
            return await value
        except KscError:
            unavailable.append(name)
            logger.bind(event="host_card_section_unavailable", section=name).warning(
                "Host card section is unavailable"
            )
            return None

    group = None
    policies = None
    if host.group_id is not None:
        group = await read("group", inventory.group(host.group_id))
        policies = await read("effective_policies", inventory.policies(host.group_id))
    else:
        unavailable.extend(("group", "effective_policies"))

    host_id = host.host_id
    os_details = await read("os_details", inventory.os_details(host_id))
    if os_details:
        host = host.model_copy(update=os_details)
    products = await read("managed_products", inventory.products(host_id))
    software = await read("third_party_software_versions", inventory.software_inventory(host_id))
    versions = (
        {
            name: filter_software(software, name, inventory.software_products)
            for name in inventory.software_products
        }
        if software
        else None
    )
    if software == []:
        unavailable.append("third_party_software_versions")

    profiles = await read(
        "active_policy_profiles", inventory.policy_profiles(host_id, 0, CARD_PAGE_SIZE)
    )
    tasks = await read(
        "running_local_tasks", inventory.host_tasks(host_id, True, 0, CARD_PAGE_SIZE)
    )
    hardware = None
    if include_hardware:
        hardware = await read("hardware", inventory.hardware(host_id, 0, CARD_PAGE_SIZE))
    vulnerabilities = None
    if include_vulnerabilities:
        vulnerabilities = await read(
            "current_vulnerabilities", inventory.vulnerabilities(host_id, False, 0, CARD_PAGE_SIZE)
        )

    return HostCardResult(
        status="found",
        total_matches=1,
        card=HostCard(
            host=host,
            group=group,
            managed_products=products,
            software_inventory_count=len(software) if software is not None else None,
            third_party_software_versions=versions,
            effective_policies=policies,
            active_policy_profiles=profiles,
            running_local_tasks=tasks,
            hardware=hardware,
            current_vulnerabilities=vulnerabilities,
            unavailable_sections=unavailable,
        ),
    )
