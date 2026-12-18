import re
from collections.abc import AsyncGenerator, Iterable
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from typing import Any, Literal

from pydantic import BaseModel

from .settings import KscScope
from .wire import JsonObject, KscError, KscSession, as_count, as_id, as_object, as_rows

HOST_ID = "KLHST_WKS_HOSTNAME"
HOST_GROUP_ID = "KLHST_WKS_GROUPID"
GROUP_PATH = "grp_full_name"
HOST_NAMES = ("KLHST_WKS_DN", "KLHST_WKS_FQDN", "KLHST_WKS_WINHOSTNAME", "KLHST_WKS_DNSNAME")
HOST_FIELDS = (
    HOST_ID,
    *HOST_NAMES,
    HOST_GROUP_ID,
    "KLHST_WKS_OS_NAME",
    "KLHST_WKS_PTYPE",
    "KLHST_WKS_OS_VER_MAJOR",
    "KLHST_WKS_OS_VER_MINOR",
    "KLHST_WKS_OS_RELEASE_ID",
    "KLHST_WKS_OS_BUILD_NUMBER",
    "KLHST_WKS_CPU_ARCH",
    "KLHST_WKS_LAST_NAGENT_CONNECTED",
    "KLHST_WKS_LAST_INFOUDATE",
)
GROUP_FIELDS = ("id", "name", "parentId", "grp_full_name", "hostsNum", "childGroupsNum")
HARDWARE_FIELDS = (
    "dev_type",
    "dev_id",
    "dev_name",
    "dev_manuf",
    "CpuSpeed",
    "CpuCores",
    "CpuThreads",
    "CpuPlatform",
    "dev_xpar2",
    "dev_xpar3",
    "RamType",
    "BiosVersion",
)
POLICY_FIELDS = (
    "KLPOL_ID",
    "KLPOL_DN",
    "KLPOL_PRODUCT",
    "KLPOL_VERSION",
    "KLPOL_GROUP_ID",
    "KLPOL_GROUP_NAME",
    "KLPOL_ACTIVE",
    "KLPOL_ROAMING",
    "KLPOL_INHERITED",
    "KLPOL_MODIFIED",
)
VULNERABILITY_FIELDS = (
    "nVulnInstId",
    "VulnerabilityId",
    "strCVE",
    "SeverityRating",
    "LocalizeProductName",
    "ProductVersion",
    "DetectionTime",
    "tmDisappear",
    "bFixAssigned",
)
TASK_FIELDS = ("strTask", "txtDisplayName", "TASK_NAME", "TASKID_PRODUCT_NAME")
SOFTWARE_FIELDS = ("ProductID", "DisplayName", "DisplayVersion", "Publisher", "InstallDate")
EXECUTABLE_FIELDS = (
    "FILE_NONEMPTY_NAME",
    "FILE_NAME",
    "PRODUCT_NAME",
    "ORGANIZATION_NAME",
    "FILE_VERSIONRAW",
    "PRODUCT_VERSIONRAW",
    "LAST_START_TIME",
    "LAUNCH_COUNT",
    "HST_FILE_ID",
)
FIND_LIFETIME = 60
HOST_CHUNK_SIZE = 100
VIEW_CHUNK_SIZE = 1000
MAX_CONCURRENT_HOST_REQUESTS = 8
MULTIFACTOR_NAMES = ("multifactor", "мультифактор")
RT_EDR_NAMES = ("rtedr", "solaredr", "ртедр", "ртedr")
AVD_PACKAGE = r"^\s*avd(?:[-_]\d\S*|:(?:amd64|arm64|i386)|\.(?:x86_64|aarch64))?\s*$"
SOFTWARE_FAMILIES = {
    ("avd",): re.compile(AVD_PACKAGE, re.IGNORECASE),
    MULTIFACTOR_NAMES: re.compile(r"(?<![^\W_])(?:multifactor|мультифактор)", re.IGNORECASE),
    RT_EDR_NAMES: re.compile(
        AVD_PACKAGE + r"|(?<![^\W_])(?:(?:rt|рт)(?:[\W_]*protect)?|solar)[\W_]*(?:edr|едр)",
        re.IGNORECASE,
    ),
}


def linux_kernel_version(row: JsonObject) -> str | None:
    platform = row.get("KLHST_WKS_PTYPE")
    if platform != 6 and not (
        platform is None and str(row.get("KLHST_WKS_OS_NAME")).casefold() == "linux"
    ):
        return None
    major = row.get("KLHST_WKS_OS_VER_MAJOR")
    minor = row.get("KLHST_WKS_OS_VER_MINOR")
    if type(major) is not int or type(minor) is not int:
        return None
    # KSC packs two version components into each integer. Ignore unknown / sentinel pairs.
    if not (256 <= major < 65535 and 0 <= minor < 65535):
        return None
    return ".".join(map(str, (*divmod(major, 256), *divmod(minor, 256))))


class HostIdentity(BaseModel):
    host_id: str
    display_name: str | None = None
    fqdn: str | None = None
    dns_name: str | None = None
    netbios_name: str | None = None
    group_id: int | None = None
    operating_system: str | None = None
    os_build: int | None = None
    os_version_major: int | None = None
    os_version_minor: int | None = None
    os_release_id: int | None = None
    linux_kernel_version: str | None = None
    os_name: str | None = None
    os_version: str | None = None
    os_manufacturer: str | None = None
    last_agent_connection: str | None = None

    @classmethod
    def from_ksc(cls, row: JsonObject) -> HostIdentity:
        return cls(
            host_id=as_id(row.get(HOST_ID), "HostGroup.FindHosts"),
            display_name=row.get("KLHST_WKS_DN"),
            fqdn=row.get("KLHST_WKS_FQDN"),
            dns_name=row.get("KLHST_WKS_DNSNAME"),
            netbios_name=row.get("KLHST_WKS_WINHOSTNAME"),
            group_id=row.get(HOST_GROUP_ID),
            operating_system=row.get("KLHST_WKS_OS_NAME"),
            os_build=row.get("KLHST_WKS_OS_BUILD_NUMBER"),
            os_version_major=row.get("KLHST_WKS_OS_VER_MAJOR"),
            os_version_minor=row.get("KLHST_WKS_OS_VER_MINOR"),
            os_release_id=row.get("KLHST_WKS_OS_RELEASE_ID"),
            linux_kernel_version=linux_kernel_version(row),
            last_agent_connection=row.get("KLHST_WKS_LAST_NAGENT_CONNECTED"),
        )


class Page(BaseModel):
    items: list[JsonObject]
    total: int
    offset: int
    next_offset: int | None


class HostInventoryPage(Page):
    scope: KscScope
    host_id: str


class ExecutablePage(HostInventoryPage):
    source: str = "ACHostExeFilesSrvViewName"
    coverage: Literal["unknown"] = "unknown"
    service_state: Literal["unavailable"] = "unavailable"


class SoftwarePage(HostInventoryPage):
    source: str = "InventoryApi.GetHostInvProducts"
    inventory_count: int
    inventory_status: Literal["found", "not_found", "no_data"]


def next_page_offset(offset: int, count: int, total: int) -> int | None:
    end = offset + count
    return end if count and end < total else None


def take_page(items: list[JsonObject], offset: int, total: int) -> Page:
    return Page(
        items=items,
        total=total,
        offset=offset,
        next_offset=next_page_offset(offset, len(items), total),
    )


def text_filter(field: str, value: str, *, contains: bool = False) -> str:
    if not value.strip() or re.search(r"[\x00-\x1f\x7f*?\[\]]", value):
        raise ValueError("Search values must be nonempty and contain no KSC wildcard characters")
    escaped = value.replace('"', '""')
    if contains:
        escaped = f"*{escaped}*"
    return f'({field}="{escaped}")'


def order_by(*fields: str) -> list[JsonObject]:
    return [{"type": "params", "value": {"Name": field, "Asc": True}} for field in fields]


def select(row: JsonObject, fields: Iterable[str]) -> JsonObject:
    return {field: row[field] for field in fields if field in row}


def page_records(response: JsonObject, key: str, expected: int) -> list[JsonObject]:
    container = as_object(response.get(key), key)
    rows = as_rows(container.get("KLCSP_ITERATOR_ARRAY"), key)
    if len(rows) != expected:
        raise KscError(f"Unexpected number of records in {key}")
    return rows


class ViewLimitExceeded(KscError):
    pass


class Inventory:
    def __init__(self, session: KscSession) -> None:
        self.session = session

    @property
    def scope(self) -> KscScope:
        return self.session.client.scope

    async def find(
        self,
        method: str,
        filter_text: str,
        fields: tuple[str, ...],
        sort: str,
        offset: int,
        limit: int,
    ) -> Page:
        async with self.search(method, filter_text, fields, sort) as (accessor, total):
            count = min(limit, total - offset)
            if accessor is None or count <= 0:
                return take_page([], offset, total)
            rows = await self.search_chunk(accessor, offset, count)
            return take_page(rows, offset, total)

    def search(
        self, method: str, filter_text: str, fields: tuple[str, ...], sort: str
    ) -> AbstractAsyncContextManager[tuple[str | None, int]]:
        return self.search_accessor(
            method,
            wstrFilter=filter_text,
            vecFieldsToReturn=fields,
            vecFieldsToOrder=order_by(sort),
            pParams={"KLGRP_FIND_FROM_CUR_VS_ONLY": True},
            lMaxLifeTime=FIND_LIFETIME,
        )

    @asynccontextmanager
    async def search_accessor(
        self, method: str, **payload: Any
    ) -> AsyncGenerator[tuple[str | None, int]]:
        result = await self.session.call(method, **payload)
        if not result.get("strAccessor") and as_count(result.get("PxgRetVal"), method) == 0:
            yield None, 0
            return
        accessor = as_id(result.get("strAccessor"), method)
        try:
            yield accessor, as_count(result.get("PxgRetVal"), method)
        finally:
            await self.session.cleanup("ChunkAccessor.Release", {"strAccessor": accessor})

    async def search_chunk(
        self, accessor: str, offset: int, count: int, *, preserve_binary: bool = False
    ) -> list[JsonObject]:
        response = await self.session.call(
            "ChunkAccessor.GetItemsChunk",
            strAccessor=accessor,
            nStart=offset,
            nCount=count,
            preserve_binary=preserve_binary,
        )
        received = as_count(response.get("PxgRetVal", count), "ChunkAccessor.GetItemsChunk")
        if not 0 < received <= count:
            raise KscError("Unexpected count in ChunkAccessor.GetItemsChunk")
        return page_records(response, "pChunk", received)

    async def view(
        self,
        name: str,
        fields: tuple[str, ...],
        *,
        sort: tuple[str, ...],
        filter_text: str = "",
        params: JsonObject | None = None,
        offset: int = 0,
        limit: int = 25,
        max_total: int | None = None,
    ) -> Page:
        response = await self.session.call(
            "SrvView.ResetIterator",
            wstrViewName=name,
            wstrFilter=filter_text,
            vecFieldsToReturn=fields,
            vecFieldsToOrder=order_by(*sort),
            pParams=params,
            lifetimeSec=FIND_LIFETIME,
        )
        iterator: JsonObject = {"wstrIteratorId": as_id(response.get("wstrIteratorId"), name)}
        try:
            count_value = await self.session.result("SrvView.GetRecordCount", **iterator)
            total = as_count(count_value, name)
            if max_total is not None and total > max_total:
                raise ViewLimitExceeded(
                    f"KSC returned {total} source rows, exceeding the {max_total} row limit. "
                    "Narrow the period or scope."
                )
            count = min(limit, total - offset)
            if count <= 0:
                return take_page([], offset, total)
            rows = []
            for start in range(offset, offset + count, VIEW_CHUNK_SIZE):
                end = min(start + VIEW_CHUNK_SIZE, offset + count) - 1
                response = await self.session.call(
                    "SrvView.GetRecordRange", **iterator, nStart=start, nEnd=end
                )
                rows.extend(page_records(response, "pRecords", end - start + 1))
            return take_page(rows, offset, total)
        finally:
            await self.session.cleanup("SrvView.ReleaseIterator", iterator)

    async def server_info(self) -> JsonObject:
        method = "HostGroup.GetStaticInfo"
        result = as_object(await self.session.result(method, pValues=None), method)
        return select(
            result,
            (
                "KLADMSRV_PRODUCT_NAME",
                "KLADMSRV_PRODUCT_FULL_VERSION",
                "KLADMSRV_PRODUCT_VERSION",
                "KLADMSRV_SERVER_HOSTNAME",
                "KLADMSRV_GRP_ROOT",
                "KLADMSRV_IS_VIRTUAL",
                "KLADMSRV_LINUX_EDITION",
                "KLADMSRV_NAGENT_RUNNING",
                "KLSRV_NETSIZE",
            ),
        )

    async def hosts(self, query: str | None, group_id: int | None, offset: int, limit: int) -> Page:
        filters = []
        if query is not None:
            matches = [text_filter(field, query, contains=True) for field in HOST_NAMES]
            filters.append(f"(|{''.join(matches)})")
        if group_id is not None:
            filters.append(f"({HOST_GROUP_ID}={group_id})")
        filter_text = f"(&{''.join(filters)})" if filters else f"({HOST_ID})"
        return await self.find(
            "HostGroup.FindHosts", filter_text, HOST_FIELDS, HOST_ID, offset, limit
        )

    async def exact_hosts(self, query: str, offset: int, limit: int) -> Page:
        filters = [text_filter(field, query) for field in (HOST_ID, *HOST_NAMES)]
        return await self.find(
            "HostGroup.FindHosts", f"(|{''.join(filters)})", HOST_FIELDS, HOST_ID, offset, limit
        )

    async def group_hosts(
        self, group_id: int, include_subgroups: bool, *, extra_fields: tuple[str, ...] = ()
    ) -> list[JsonObject]:
        filter_text = f"({HOST_GROUP_ID}={group_id})"
        if include_subgroups:
            filter_text = f"(|{filter_text}(KLHST_WKS_GROUPID_GP={group_id}))"
        fields = (
            HOST_ID,
            HOST_GROUP_ID,
            GROUP_PATH,
            "KLHST_WKS_DN",
            "KLHST_WKS_FQDN",
            "KLHST_WKS_LAST_NAGENT_CONNECTED",
            *extra_fields,
        )
        rows = []
        async with self.search("HostGroup.FindHosts", filter_text, fields, HOST_ID) as (
            accessor,
            total,
        ):
            if accessor is not None:
                while len(rows) < total:
                    start = len(rows)
                    count = min(HOST_CHUNK_SIZE, total - start)
                    rows.extend(await self.search_chunk(accessor, start, count))
        return rows

    async def groups(
        self, query: str | None, parent_id: int | None, offset: int, limit: int
    ) -> Page:
        filters = [text_filter("name", query, contains=True)] if query is not None else []
        if parent_id is not None:
            filters.append(f"(parentId={parent_id})")
        filter_text = f"(&{''.join(filters)})" if filters else "(id)"
        return await self.find(
            "HostGroup.FindGroups", filter_text, GROUP_FIELDS, "id", offset, limit
        )

    async def host(self, host_id: str) -> JsonObject:
        method = "HostGroup.GetHostInfo"
        return as_object(
            await self.session.result(method, strHostName=host_id, pFields2Return=HOST_FIELDS),
            method,
        )

    async def os_details(self, host_id: str) -> JsonObject:
        method = "HostGroup.SS_Read"
        result = await self.session.result(
            method,
            strHostName=host_id,
            strType="SS_PRODINFO",
            strProduct=".core",
            strVersion=".independent",
            strSection="KLHINF",
        )
        fields = as_object(result, method)
        return {
            key: value.strip()
            for key, name in (
                ("os_name", "OS Name"),
                ("os_version", "OS Version"),
                ("os_manufacturer", "OS Manufacturer"),
            )
            if isinstance(value := fields.get(name), str) and value.strip()
        }

    async def group(self, group_id: int) -> JsonObject:
        method = "HostGroup.GetGroupInfoEx"
        result = await self.session.result(
            method, nGroupId=group_id, pArrAttributes=("id", "name", GROUP_PATH)
        )
        return as_object(result, method)

    async def hardware(self, host_id: str, offset: int, limit: int) -> Page:
        return await self.view(
            "HWInvPCSrvViewName",
            HARDWARE_FIELDS,
            sort=("dev_type", "dev_id"),
            filter_text=text_filter(HOST_ID, host_id),
            offset=offset,
            limit=limit,
        )

    async def policies(self, group_id: int) -> list[JsonObject]:
        method = "Policy.GetEffectivePoliciesForGroup"
        rows = as_rows(await self.session.result(method, nGroupId=group_id), method)
        return [select(row, POLICY_FIELDS) for row in rows]

    async def policy_profiles(self, host_id: str, offset: int, limit: int) -> Page:
        return await self.view(
            "KLPOL_PROFILE_HST",
            ("KLPOL_ID", "KLPOL_DN", "KLSSPOL_PRF_NAME"),
            filter_text=text_filter(HOST_ID, host_id),
            sort=("KLPOL_ID", "KLSSPOL_PRF_NAME"),
            offset=offset,
            limit=limit,
        )

    async def host_tasks(self, host_id: str, running_only: bool, offset: int, limit: int) -> Page:
        return await self.view(
            "HostTasksSrvView",
            (*TASK_FIELDS, "nState"),
            sort=("strTask",),
            filter_text="(nState & 2 = 2)" if running_only else "",
            params={"strHostId": host_id},
            offset=offset,
            limit=limit,
        )

    async def group_tasks(self, group_id: int, offset: int, limit: int) -> Page:
        return await self.view(
            "GroupTasksSrvView",
            (*TASK_FIELDS, "nGroupId", "strGroupName", "nInProgressCount", "nCompletedPercent"),
            sort=("strTask",),
            params={"nGroupId": group_id},
            offset=offset,
            limit=limit,
        )

    async def vulnerabilities(
        self, host_id: str, include_history: bool, offset: int, limit: int
    ) -> Page:
        filter_text = text_filter(HOST_ID, host_id)
        if not include_history:
            filter_text = f"(&{filter_text}(!(tmDisappear)))"
        return await self.view(
            "v_vapm_vulnerability",
            VULNERABILITY_FIELDS,
            sort=("nVulnInstId",),
            filter_text=filter_text,
            offset=offset,
            limit=limit,
        )

    async def executables(
        self, host_id: str, query: str, offset: int, limit: int
    ) -> ExecutablePage:
        term = re.sub(r"\.service$", "", query.strip(), flags=re.IGNORECASE)
        match = "".join(
            text_filter(field, term, contains=True)
            for field in ("FILE_NONEMPTY_NAME", "FILE_NAME", "PRODUCT_NAME")
        )
        page = await self.view(
            "ACHostExeFilesSrvViewName",
            EXECUTABLE_FIELDS,
            filter_text=f"(&{text_filter('HOST_NAME', host_id)}(|{match}))",
            sort=("FILE_NONEMPTY_NAME", "HST_FILE_ID"),
            offset=offset,
            limit=limit,
        )
        return ExecutablePage(
            scope=self.scope,
            host_id=host_id,
            items=[select(row, EXECUTABLE_FIELDS) for row in page.items],
            total=page.total,
            offset=offset,
            next_offset=page.next_offset,
        )

    async def software(
        self, host_id: str, query: str | None, offset: int, limit: int
    ) -> SoftwarePage:
        inventory = await self.software_inventory(host_id)
        items = filter_software(inventory, query, search_publisher=True)
        page = take_page(items[offset : offset + limit], offset, len(items))
        return SoftwarePage(
            **page.model_dump(),
            scope=self.scope,
            host_id=host_id,
            inventory_count=len(inventory),
            inventory_status="found" if items else "not_found" if inventory else "no_data",
        )

    async def software_inventory(self, host_id: str) -> list[JsonObject]:
        method = "InventoryApi.GetHostInvProducts"
        result = await self.session.result(method, szwHostId=host_id, pParams=None)
        if result is None:
            return []
        container = as_object(result, method)
        if not container:
            return []
        # KSC documentation names the parameter KLEVP, some servers serialize it as GNRL.
        keys = ("GNRL_EA_PARAM_1", "KLEVP_EA_PARAM_1")
        if not any(key in container for key in keys):
            raise KscError(f"Unrecognized software inventory container in {method}")
        entries = container.get("GNRL_EA_PARAM_1")
        if entries is None or entries == [] or entries == {}:
            entries = container.get("KLEVP_EA_PARAM_1")
        if entries is None:
            return []
        if isinstance(entries, dict):
            entries = [entries] if "DisplayName" in entries else list(entries.values())
        rows = as_rows(entries, method)
        items = [
            {
                key: value
                for key, value in select(row, SOFTWARE_FIELDS).items()
                if isinstance(value, str)
            }
            for row in rows
        ]
        if items and not any(item.get("DisplayName", "").strip() for item in items):
            raise KscError(f"Missing software names in {method}")
        items.sort(
            key=lambda row: tuple(str(row.get(field, "")).casefold() for field in SOFTWARE_FIELDS)
        )
        return items

    async def products(self, host_id: str) -> list[JsonObject]:
        method = "HostGroup.GetHostProducts"
        result = as_object(await self.session.result(method, strHostName=host_id), method)
        products = []
        fields = ("DisplayName", "InstallTime", "ConnProdVersion", "ConnDisplayName")
        for product, versions in result.items():
            for version, value in as_object(versions, method).items():
                info = as_object(value, method)
                products.append(
                    {
                        "product_id": product,
                        "version_key": version,
                        **select(info, fields),
                    }
                )
        return products

    async def components(self, host_id: str, product_id: str, version: str) -> list[JsonObject]:
        details = await self.component_details(host_id, product_id, version)
        return [select(row, ("name", "status", "version")) for row in details]

    async def component_details(
        self, host_id: str, product_id: str, version: str
    ) -> list[JsonObject]:
        method = "HostGroup.GetComponentsForProductOnHost"
        result = await self.session.result(
            method, strHostName=host_id, strProductName=product_id, strProductVersion=version
        )
        components = []
        for row in as_rows(result, method):
            encoded = row.get("KLHST_PRCST_COMPONENT_VERSION")
            components.append(
                {
                    "component_id": row.get("KLHST_PRCST_COMPONENT_ID"),
                    "name": row.get("KLHST_PRCST_COMPONENT_DN"),
                    "status": row.get("KLHST_PRCST_COMPONENT_STATUS"),
                    "version": component_version(encoded),
                }
            )
        return components


def normalize(value: str) -> str:
    return "".join(char for char in value.casefold() if char.isalnum())


def filter_software(
    rows: list[JsonObject], query: str | None, *, search_publisher: bool = False
) -> list[JsonObject]:
    names = software_search_terms(query)
    if not names:
        return rows
    pattern = SOFTWARE_FAMILIES.get(names)
    fields = (
        ("DisplayName", "ProductID", "Publisher")
        if search_publisher
        else ("DisplayName", "ProductID")
    )

    def matches(value: Any) -> bool:
        if not isinstance(value, str):
            return False
        return bool(pattern.search(value)) if pattern else names[0] in normalize(value)

    return [row for row in rows if any(matches(row.get(field)) for field in fields)]


def software_search_terms(query: str | None) -> tuple[str, ...]:
    if query is None:
        return ()
    term = normalize(query.strip().casefold().removesuffix(".service"))
    if not term:
        raise ValueError("Software search must contain letters or digits")
    if term in MULTIFACTOR_NAMES:
        return MULTIFACTOR_NAMES
    if term in RT_EDR_NAMES:
        return RT_EDR_NAMES
    return (term,)


def component_version(value: Any) -> str | None:
    if type(value) is not int:
        return None
    return ".".join(str((value >> shift) & 0xFFFF) for shift in (48, 32, 16, 0))
