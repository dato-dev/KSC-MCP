import errno
import json
import re
import ssl
from base64 import b64encode
from collections.abc import AsyncGenerator, Callable
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from io import BytesIO, StringIO
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx
import pytest
from loguru import logger
from openpyxl import load_workbook

from ksc_mcp.server import create_app
from ksc_mcp.settings import Settings

TOKEN = "a" * 40
HEADERS = {
    "Authorization": f"Bearer {TOKEN}",
    "Accept": "application/json, text/event-stream",
}


def test_ksc_tls_verification_is_enabled_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("KSC_VERIFY_TLS", raising=False)
    monkeypatch.delenv("KSC_CA_FILE", raising=False)
    settings = Settings(
        ksc_url="https://ksc.example.org:13299",
        ksc_token="test-ksc-token",
        mcp_bearer_token=TOKEN,
        _env_file=None,
    )
    context = settings.tls_context()
    assert context.verify_mode == ssl.CERT_REQUIRED
    assert context.check_hostname


def test_ksc_tls_verification_can_be_disabled_in_env(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("KSC_VERIFY_TLS", "false")
    monkeypatch.setenv("KSC_CA_FILE", str(tmp_path / "unused-ca.pem"))
    settings = Settings(
        ksc_url="https://ksc.example.org:13299",
        ksc_token="test-ksc-token",
        mcp_bearer_token=TOKEN,
        _env_file=None,
    )
    context = settings.tls_context()
    assert context.verify_mode == ssl.CERT_NONE
    assert not context.check_hostname


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


@asynccontextmanager
async def mcp_client(
    backend: Callable[[httpx.Request], httpx.Response],
    *,
    base_url: str = "http://localhost:8000",
) -> AsyncGenerator[httpx.AsyncClient]:
    host = urlsplit(base_url).netloc
    settings = Settings.model_validate(
        {
            "ksc_url": "https://ksc.example.org:13299",
            "ksc_software_products": {
                "editor": ["Example Editor"],
                "viewer": ["Demo Viewer", "Example Viewer Pro", "demoagent"],
            },
            "ksc_username": "reader",
            "ksc_password": "secret-ksc-password",
            "mcp_bearer_token": TOKEN,
            "mcp_allowed_hosts": [host, "localhost:*"],
        }
    )
    app = create_app(settings, transport=httpx.MockTransport(backend))
    transport = httpx.ASGITransport(app=app)
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(transport=transport, base_url=base_url) as client,
    ):
        yield client


async def rpc(client: httpx.AsyncClient, method: str, params: dict[str, Any]) -> dict[str, Any]:
    response = await client.post(
        "/mcp",
        headers=HEADERS,
        json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params},
    )
    assert response.status_code == 200, response.text
    return response.json()["result"]


@pytest.mark.anyio
async def test_mcp_auth_initialize_and_tool_discovery() -> None:
    def reject_backend(_: httpx.Request) -> httpx.Response:
        pytest.fail("Discovery should not contact KSC")

    async with mcp_client(reject_backend) as client:
        assert (await client.get("/healthz")).json() == {"status": "ok"}
        assert (await client.post("/mcp", json={})).status_code == 401
        invalid_host = await client.post("/mcp", json={}, headers={**HEADERS, "Host": "invalid"})
        assert invalid_host.status_code == 421
        initialized = await rpc(
            client,
            "initialize",
            {
                "protocolVersion": "2025-11-25",
                "clientInfo": {"name": "tests", "version": "1"},
                "capabilities": {},
            },
        )
        assert initialized["serverInfo"]["name"] == "Kaspersky Security Center"
        tools = (await rpc(client, "tools/list", {}))["tools"]
        assert len(tools) == 37
        assert {tool["name"] for tool in tools if not tool["annotations"]["readOnlyHint"]} == {
            "export_detections",
            "export_events",
            "export_incidents",
            "export_group_software_versions",
            "export_group_protection",
            "export_group_vulnerabilities",
            "export_group_patch_status",
            "export_group_task_status",
            "export_access_roles",
            "export_object_revisions",
        }
        search = next(tool for tool in tools if tool["name"] == "search_hosts")
        assert search["inputSchema"]["properties"]["limit"]["maximum"] == 100
        invalid = await rpc(
            client,
            "tools/call",
            {
                "name": "search_hosts",
                "arguments": {"limit": 101},
            },
        )
        assert invalid["isError"]


@pytest.fixture
def protection_backend(request: pytest.FixtureRequest) -> Callable[[httpx.Request], httpx.Response]:
    recent = {
        "type": "datetime",
        "value": (datetime.now(UTC) - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    old = {
        "type": "datetime",
        "value": (datetime.now(UTC) - timedelta(days=3)).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    hosts = [
        {
            "KLHST_WKS_HOSTNAME": "host-a",
            "KLHST_WKS_DN": "srv-a",
            "KLHST_WKS_FQDN": "srv-a.example.org",
            "KLHST_WKS_GROUPID": 7,
            "grp_full_name": "Managed/Servers",
            "KLHST_WKS_STATUS_ID": 1,
            "KLHST_WKS_STATUS_MASK": (1 << 7) | (1 << 8),
            "KLHST_WKS_STATUS": 1 << 2,
            "KLHST_WKS_LAST_NAGENT_CONNECTED": old,
            "KLHST_WKS_LAST_INFOUDATE": old,
            "KLHST_WKS_RTP_AV_BASES_TIME": old,
            "KLHST_WKS_NAG_VERSION": "15.0.0.12912",
            "KLHST_WKS_RTP_AV_VERSION": "12.5",
            "KLHST_WKS_RTP_STATE": 1,
            "KLHST_WKS_EDR_STATUS": 9,
        },
        {
            "KLHST_WKS_HOSTNAME": "host-b",
            "KLHST_WKS_GROUPID": 8,
            "grp_full_name": "Managed/Servers/SQL",
            "KLHST_WKS_STATUS_ID": 2,
            "KLHST_WKS_STATUS_MASK": -(1 << 31) | (1 << 4) | (1 << 7),
            "KLHST_WKS_STATUS": (1 << 0) | (1 << 2) | (1 << 3) | (1 << 4),
            "KLHST_WKS_LAST_NAGENT_CONNECTED": recent,
            "KLHST_WKS_LAST_INFOUDATE": recent,
            "KLHST_WKS_RTP_AV_BASES_TIME": recent,
            "KLHST_WKS_RTP_STATE": 7,
            "KLHST_WKS_EDR_STATUS": 4,
        },
        {
            "KLHST_WKS_HOSTNAME": "host-c",
            "KLHST_WKS_GROUPID": 8,
            "grp_full_name": "Managed/Servers/SQL",
            "KLHST_WKS_LAST_INFOUDATE": "unavailable-time",
        },
    ]
    for i in range(3, getattr(request, "param", 3)):
        hosts.append(
            {
                "KLHST_WKS_HOSTNAME": f"host-{i:02d}",
                "KLHST_WKS_GROUPID": 8,
                "grp_full_name": "Managed/Servers/SQL",
                "KLHST_WKS_STATUS_ID": 0,
                "KLHST_WKS_STATUS_MASK": 0,
            }
        )
    selected = hosts

    def backend(request: httpx.Request) -> httpx.Response:
        nonlocal selected
        method = request.url.path.rsplit("/", 1)[-1]
        payload = json.loads(request.content)
        match method:
            case "Session.StartSession":
                body = {"PxgRetVal": "abc"}
            case "HostGroup.GetGroupInfoEx":
                assert payload["nGroupId"] == 7
                body = {"PxgRetVal": {"grp_full_name": "Managed/Servers"}}
            case "HostGroup.FindHosts":
                assert {
                    "KLHST_WKS_STATUS_ID",
                    "KLHST_WKS_STATUS_MASK",
                    "KLHST_WKS_RTP_STATE",
                    "KLHST_WKS_EDR_STATUS",
                    "KLHST_WKS_LAST_INFOUDATE",
                    "grp_full_name",
                } <= set(payload["vecFieldsToReturn"])
                filter_text = payload["wstrFilter"]
                if filter_text == "(KLHST_WKS_GROUPID=7)":
                    selected = hosts[:1]
                else:
                    assert filter_text == "(|(KLHST_WKS_GROUPID=7)(KLHST_WKS_GROUPID_GP=7))"
                    selected = hosts
                body = {"strAccessor": "host-search", "PxgRetVal": len(selected)}
            case "ChunkAccessor.GetItemsChunk":
                start = payload["nStart"]
                stop = start + payload["nCount"]
                rows = selected[start:stop]
                body = {
                    "PxgRetVal": len(rows),
                    "pChunk": {
                        "KLCSP_ITERATOR_ARRAY": [{"type": "params", "value": row} for row in rows]
                    },
                }
            case "HostGroup.GetHostProducts":
                host_id = payload["strHostName"]
                if host_id == "host-c":
                    return httpx.Response(403)
                products = {}
                if host_id in ("host-a", "host-b"):
                    products = {
                        "KES": {
                            "type": "params",
                            "value": {
                                "12.5.0.0": {
                                    "type": "params",
                                    "value": {
                                        "DisplayName": "Kaspersky Endpoint Security",
                                        "ConnProdVersion": "12.5",
                                    },
                                },
                            },
                        }
                    }
                body = {"PxgRetVal": products}
            case "HostGroup.GetComponentsForProductOnHost":
                assert payload["strProductName"] == "KES"
                assert payload["strProductVersion"] == "12.5.0.0"
                if payload["strHostName"] == "host-b":
                    return httpx.Response(403)
                assert payload["strHostName"] == "host-a"
                body = {
                    "PxgRetVal": [
                        {
                            "type": "params",
                            "value": {
                                "KLHST_PRCST_COMPONENT_ID": {
                                    "type": "binary",
                                    "value": b64encode(
                                        bytes.fromhex("7275439F21EE4C799A1A6EF02CF53920")
                                    ).decode(),
                                },
                                "KLHST_PRCST_COMPONENT_DN": "Endpoint Sensor",
                                "KLHST_PRCST_COMPONENT_STATUS": 9,
                                "KLHST_PRCST_COMPONENT_VERSION": {
                                    "type": "long",
                                    "value": 0x0002000100000005,
                                },
                            },
                        }
                    ]
                }
            case "Session.EndSession" | "ChunkAccessor.Release":
                body = {}
            case _:
                pytest.fail(f"Unexpected KSC method: {method}")
        return httpx.Response(200, json=body)

    return backend


@pytest.mark.anyio
async def test_protection_report_distinguishes_status_reasons_and_stale_observations(
    protection_backend: Callable[[httpx.Request], httpx.Response],
) -> None:
    async with mcp_client(protection_backend) as client:
        result = await rpc(
            client,
            "tools/call",
            {
                "name": "report_group_protection",
                "arguments": {
                    "group_id": 7,
                    "limit": 1,
                    "filters": {"reason_bit": 7},
                },
            },
        )
        later = await rpc(
            client,
            "tools/call",
            {
                "name": "report_group_protection",
                "arguments": {
                    "group_id": 7,
                    "offset": 1,
                    "limit": 1,
                    "filters": {"reason_bit": 7},
                },
            },
        )
        unknown = await rpc(
            client,
            "tools/call",
            {
                "name": "report_group_protection",
                "arguments": {
                    "group_id": 7,
                    "filters": {"status": "unknown"},
                },
            },
        )
        direct = await rpc(
            client,
            "tools/call",
            {
                "name": "report_group_protection",
                "arguments": {
                    "group_id": 7,
                    "include_subgroups": False,
                },
            },
        )
        relaxed = await rpc(
            client,
            "tools/call",
            {
                "name": "report_group_protection",
                "arguments": {
                    "group_id": 7,
                    "stale_after_hours": 96,
                    "filters": {"bases_quality": "fresh"},
                },
            },
        )

    report = result["structuredContent"]
    assert report["total_hosts"] == 3
    assert report["matched_hosts"] == 2
    assert report["next_offset"] == 1
    summary = report["summary"]
    assert summary["status_counts"] == {"ok": 0, "critical": 1, "warning": 1, "unknown": 1}
    assert {row["bit"]: row["host_count"] for row in summary["reason_counts"]} == {
        4: 1,
        7: 2,
        8: 1,
        31: 1,
    }
    assert summary["reasons_unavailable_hosts"] == 1
    assert summary["agent_contact_quality_counts"] == {"fresh": 1, "stale": 1, "unknown": 1}
    assert summary["component_status_counts"]["edr"] == {"running": 1, "failed": 1, "unknown": 1}
    detail = report["hosts"][0]
    assert detail["host"]["fqdn"] == "srv-a.example.org"
    assert detail["status"] == "critical"
    assert detail["agent_state"] == "inactive"
    assert detail["host_info"]["quality"] == "stale"
    assert detail["antivirus_bases"]["quality"] == "stale"
    assert detail["rtp"]["state"] == "stopped"
    assert detail["agent_version"] == "15.0.0.12912"
    assert detail["protection_version"] == "12.5"
    component = detail["managed_products"][0]["components"][0]
    assert component["family"] == "edr"
    assert component["version"] == "2.1.0.5"
    assert component["status"]["state"] == "failed"
    second = later["structuredContent"]
    assert second["summary"] == summary
    assert second["hosts"][0]["group_path"] == "Managed/Servers/SQL"
    assert second["hosts"][0]["rtp"]["state"] == "running_recommended_settings"
    assert second["hosts"][0]["managed_products"][0]["components"] is None
    assert second["hosts"][0]["reasons"][-1] == {"bit": 31, "reason": "unknown_reason"}
    assert second["next_offset"] is None
    missing = unknown["structuredContent"]["hosts"][0]
    assert missing["reasons"] is None
    assert missing["agent_contact"]["quality"] == "unknown"
    assert missing["host_info"]["quality"] == "unknown"
    assert missing["components"]["edr"]["code"] is None
    assert missing["managed_products"] is None
    direct_report = direct["structuredContent"]
    assert direct_report["total_hosts"] == 1
    assert direct_report["summary"]["status_counts"]["critical"] == 1
    renewed = relaxed["structuredContent"]
    assert renewed["matched_hosts"] == 2
    assert renewed["summary"]["antivirus_bases_quality_counts"]["fresh"] == 2
    assert renewed["summary"]["reason_counts"] == summary["reason_counts"]


@pytest.mark.anyio
@pytest.mark.parametrize("protection_backend", [28], indirect=True)
async def test_protection_export_has_all_hosts_and_summary_from_one_scan(
    protection_backend: Callable[[httpx.Request], httpx.Response],
) -> None:
    scans = []

    def backend(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/HostGroup.FindHosts"):
            scans.append(1)
        return protection_backend(request)

    async with mcp_client(backend, base_url="https://mcp.example.org") as client:
        result = await rpc(
            client,
            "tools/call",
            {
                "name": "export_group_protection",
                "arguments": {"group_id": 7},
            },
        )
        exported = result["structuredContent"]
        response = await client.get(exported["download_url"])
    assert response.status_code == 200
    assert response.headers["Content-Disposition"] == 'attachment; filename="ksc-protection-7.xlsx"'
    assert len(scans) == 1
    report = exported["report"]
    assert report["total_hosts"] == report["matched_hosts"] == 28
    assert len(report["hosts"]) == 25
    assert report["next_offset"] == 25
    workbook = load_workbook(BytesIO(response.content), read_only=True)
    try:
        assert workbook.sheetnames == ["Сводка по защите", "Хосты", "Компоненты"]
        summary = list(workbook["Сводка по защите"].values)
        assert any(row[:2] == ("Всего хостов", 28) for row in summary)
        assert any(row[:3] == ("Статус KSC", "critical", 1) for row in summary)
        assert any(
            row[:4] == ("Причина статуса", "antivirus_bases_outdated", 2, 7) for row in summary
        )
        details = iter(workbook["Хосты"].values)
        header = next(details)
        rows = [dict(zip(header, row, strict=True)) for row in details]
        assert len(rows) == 28
        assert rows[-1]["ID хоста"] == "host-27"
        assert rows[0]["Статус KSC"] == "critical"
        assert rows[0]["Версия защиты"] == "12.5"
        assert rows[0]["Качество данных хоста"] == "stale"
        assert rows[1]["Путь группы"] == "Managed/Servers/SQL"
        assert rows[2]["Статус EDR"] == "unknown"
        component_rows = list(workbook["Компоненты"].iter_rows(min_row=2))
        assert len(component_rows) == 28
        assert component_rows[0][8].value == "edr"
        assert component_rows[0][11].value == "2.1.0.5"
        assert component_rows[0][11].data_type == "s"
        assert component_rows[1][6].value == "unavailable"
    finally:
        workbook.close()


@pytest.mark.anyio
@pytest.mark.parametrize("base_url", ["http://localhost:8000", "https://mcp.example.org"])
async def test_excel_export_download_contains_the_same_report_and_all_hosts(
    monkeypatch: pytest.MonkeyPatch,
    base_url: str,
) -> None:
    now = 100.0
    monkeypatch.setattr("ksc_mcp.report_exports.monotonic", lambda: now)
    hosts = [
        {
            "KLHST_WKS_HOSTNAME": f"host-{i:02d}",
            "KLHST_WKS_GROUPID": 7 if i == 0 else 8,
            "grp_full_name": "Managed/Servers" if i == 0 else "Managed/Servers/SQL",
        }
        for i in range(27)
    ]
    inventory_calls = []

    def backend(request: httpx.Request) -> httpx.Response:
        method = request.url.path.rsplit("/", 1)[-1]
        payload = json.loads(request.content)
        match method:
            case "Session.StartSession":
                body = {"PxgRetVal": "abc"}
            case "HostGroup.GetGroupInfoEx":
                body = {"PxgRetVal": {"grp_full_name": "Managed/Servers"}}
            case "HostGroup.FindHosts":
                assert payload["wstrFilter"] == "(|(KLHST_WKS_GROUPID=7)(KLHST_WKS_GROUPID_GP=7))"
                body = {"strAccessor": "host-search", "PxgRetVal": len(hosts)}
            case "ChunkAccessor.GetItemsChunk":
                body = {
                    "pChunk": {
                        "KLCSP_ITERATOR_ARRAY": [{"type": "params", "value": row} for row in hosts]
                    }
                }
            case "InventoryApi.GetHostInvProducts":
                host_id = payload["szwHostId"]
                inventory_calls.append(host_id)
                if host_id == "host-02":
                    return httpx.Response(403)
                software = {
                    "host-00": [
                        {"DisplayName": "=Example Editor", "DisplayVersion": "001.10"},
                        {"DisplayName": "Example Editor", "DisplayVersion": "{=1+1}"},
                    ],
                    "host-01": [{"DisplayName": "Other software", "DisplayVersion": "1.2"}],
                    "host-26": [{"DisplayName": "Demo Viewer", "DisplayVersion": "2.1"}],
                }
                body = {"PxgRetVal": {"KLEVP_EA_PARAM_1": software.get(host_id, [])}}
            case "Session.EndSession" | "ChunkAccessor.Release":
                body = {}
            case _:
                pytest.fail(f"Unexpected KSC method: {method}")
        return httpx.Response(200, json=body)

    async with mcp_client(backend, base_url=base_url) as client:
        result = await rpc(
            client,
            "tools/call",
            {
                "name": "export_group_software_versions",
                "arguments": {"group_id": 7},
            },
        )
        exported = result["structuredContent"]
        assert exported["download_url"].startswith(f"{base_url}/exports/")
        response = await client.get(exported["download_url"])
        if base_url.startswith("https:"):
            downgrade = await client.get(exported["download_url"].replace("https:", "http:", 1))
            assert downgrade.status_code == 403
        invalid_url = exported["download_url"].rsplit("/", 1)[0] + "/" + "0" * 64
        assert (await client.get(invalid_url)).status_code == 404
        now += exported["expires_in_seconds"]
        expired = await client.get(exported["download_url"])
        assert expired.status_code == 404
        assert expired.headers["Cache-Control"] == "no-store"

    assert response.status_code == 200
    assert exported["expires_in_seconds"] == 600
    assert response.headers["Content-Type"] == (
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
    )
    assert response.headers["Content-Disposition"] == 'attachment; filename="ksc-software-7.xlsx"'
    assert response.headers["Cache-Control"] == "no-store"
    assert len(inventory_calls) == len(set(inventory_calls)) == 27
    report = exported["report"]
    assert len(report["hosts"]) == 25
    assert report["next_offset"] == 25

    workbook = load_workbook(BytesIO(response.content), read_only=True)
    try:
        assert workbook.sheetnames == ["Сводка по версиям", "Хосты"]
        summary = list(workbook["Сводка по версиям"].values)
        metadata = {row[0]: row[1] for row in summary if row[0] is not None}
        assert metadata["Путь группы"] == report["group_path"]
        assert metadata["Вложенные группы"] == "Да"
        assert metadata["Всего хостов"] == report["total_hosts"] == 27
        assert ("editor", 1, 2, 23, 1) in summary
        assert ("viewer", 1, 2, 23, 1) in summary
        assert all(
            (
                row["product"],
                row["component"],
                row["version"],
                row["host_count"],
                None,
            )
            in summary
            for row in report["versions"]
        )
        details = list(workbook["Хосты"].iter_rows(min_row=2))
        assert len(details) == 55
        assert any(row[0].value == "host-26" and row[8].value == "Demo Viewer" for row in details)
        assert any(
            row[0].value == "host-26" and row[4].value == "Managed/Servers/SQL" for row in details
        )
        assert {row[7].value for row in details} == {
            "Найдено",
            "Без совпадений",
            "Нет данных",
            "Ошибка запроса",
        }
        name, version = next(
            (row[8], row[9]) for row in details if row[8].value == "=Example Editor"
        )
        assert (name.value, name.data_type, version.value, version.data_type) == (
            "=Example Editor",
            "s",
            "001.10",
            "s",
        )
        formula_like = next(row[9] for row in details if row[9].value == "{=1+1}")
        assert formula_like.data_type == "s"
    finally:
        workbook.close()


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("base_url", "host"),
    [
        ("http://localhost:8000", "localhost:@untrusted.example"),
        ("http://mcp.example.org", "mcp.example.org"),
    ],
)
async def test_excel_export_rejects_an_unsafe_origin(base_url: str, host: str) -> None:
    def reject_backend(_: httpx.Request) -> httpx.Response:
        pytest.fail("An invalid export origin must not contact KSC")

    async with mcp_client(reject_backend, base_url=base_url) as client:
        response = await client.post(
            "/mcp",
            headers={**HEADERS, "Host": host},
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "export_group_software_versions", "arguments": {"group_id": 7}},
            },
        )
    assert response.status_code == 421 or response.json()["result"]["isError"]


@pytest.mark.anyio
async def test_group_software_report_counts_all_hosts_and_keeps_inventory_states() -> None:
    hosts = [
        {
            "KLHST_WKS_HOSTNAME": name,
            "KLHST_WKS_GROUPID": group_id,
            "grp_full_name": "Managed/Servers" if group_id == 7 else "Managed/Servers/SQL",
        }
        for name, group_id in [("a", 7), ("b", 8), ("c", 8), ("d", 8)]
    ]
    app = {"DisplayName": "Example Editor", "DisplayVersion": "1.5.1"}
    software = {
        "a": [
            app,
            app,
            {**app, "DisplayVersion": "1.4.0"},
            {"DisplayName": "Other App", "DisplayVersion": "5.0"},
        ],
        "b": [
            app,
            {"DisplayName": "Demo Viewer", "DisplayVersion": "2.1"},
            {"DisplayName": "Example Viewer Pro", "DisplayVersion": "3.4.5-test"},
            {
                "DisplayName": "Example Server",
                "DisplayVersion": "8.0",
                "Publisher": "Microsoft Corporation",
            },
        ],
        "c": [],
    }

    def backend(request: httpx.Request) -> httpx.Response:
        method = request.url.path.rsplit("/", 1)[-1]
        payload = json.loads(request.content)
        match method:
            case "Session.StartSession":
                body = {"PxgRetVal": "abc"}
            case "HostGroup.GetGroupInfoEx":
                assert payload["nGroupId"] == 7
                body = {"PxgRetVal": {"grp_full_name": "Managed/Servers"}}
            case "HostGroup.FindHosts":
                assert payload["wstrFilter"] == "(|(KLHST_WKS_GROUPID=7)(KLHST_WKS_GROUPID_GP=7))"
                assert "grp_full_name" in payload["vecFieldsToReturn"]
                body = {"strAccessor": "host-search", "PxgRetVal": 4}
            case "ChunkAccessor.GetItemsChunk":
                offset, count = payload["nStart"], payload["nCount"]
                rows = hosts[offset : offset + min(count, 2)]
                body = {
                    "PxgRetVal": len(rows),
                    "pChunk": {
                        "KLCSP_ITERATOR_ARRAY": [{"type": "params", "value": row} for row in rows]
                    },
                }
            case "InventoryApi.GetHostInvProducts":
                host_id = payload["szwHostId"]
                if host_id == "d":
                    return httpx.Response(200, json={"PxgError": {"code": 123, "message": "Error"}})
                body = {
                    "PxgRetVal": {
                        "GNRL_EA_PARAM_1": [
                            {"type": "params", "value": row} for row in software[host_id]
                        ]
                    }
                }
            case "Session.EndSession" | "ChunkAccessor.Release":
                body = {}
            case _:
                pytest.fail(f"Unexpected KSC method: {method}")
        return httpx.Response(200, json=body)

    async with mcp_client(backend) as client:
        result = await rpc(
            client,
            "tools/call",
            {
                "name": "report_group_software_versions",
                "arguments": {"group_id": 7, "limit": 1},
            },
        )
        later = await rpc(
            client,
            "tools/call",
            {
                "name": "report_group_software_versions",
                "arguments": {"group_id": 7, "offset": 1, "limit": 3},
            },
        )

    report = result["structuredContent"]
    assert report["group_path"] == "Managed/Servers"
    assert report["total_hosts"] == 4
    assert report["next_offset"] == 1
    assert report["coverage"] == {
        "editor": {"found": 2, "not_found": 0, "no_data": 1, "error": 1},
        "viewer": {"found": 1, "not_found": 1, "no_data": 1, "error": 1},
    }
    assert report["versions"] == [
        {
            "product": "editor",
            "component": "Example Editor",
            "version": "1.4.0",
            "host_count": 1,
        },
        {
            "product": "editor",
            "component": "Example Editor",
            "version": "1.5.1",
            "host_count": 2,
        },
        {"product": "viewer", "component": "Demo Viewer", "version": "2.1", "host_count": 1},
        {
            "product": "viewer",
            "component": "Example Viewer Pro",
            "version": "3.4.5-test",
            "host_count": 1,
        },
    ]
    assert report["hosts"][0]["products"]["viewer"]["status"] == "not_found"
    assert len(report["hosts"][0]["products"]["editor"]["matches"]) == 3
    assert len(report["hosts"]) == 1
    second_page = later["structuredContent"]
    assert second_page["coverage"] == report["coverage"]
    assert second_page["versions"] == report["versions"]
    assert second_page["next_offset"] is None
    assert [row["group_path"] for row in second_page["hosts"]] == ["Managed/Servers/SQL"] * 3
    assert [row["products"]["viewer"]["status"] for row in second_page["hosts"]] == [
        "found",
        "no_data",
        "error",
    ]


@pytest.mark.anyio
async def test_group_software_report_can_limit_scope_and_scan_past_one_ksc_chunk() -> None:
    seen_inventory = set()
    chunks = []

    def backend(request: httpx.Request) -> httpx.Response:
        method = request.url.path.rsplit("/", 1)[-1]
        payload = json.loads(request.content)
        match method:
            case "Session.StartSession":
                body = {"PxgRetVal": "abc"}
            case "HostGroup.GetGroupInfoEx":
                body = {"PxgRetVal": {"grp_full_name": "Managed/Servers"}}
            case "HostGroup.FindHosts":
                assert payload["wstrFilter"] == "(KLHST_WKS_GROUPID=7)"
                body = {"strAccessor": "host-search", "PxgRetVal": 103}
            case "ChunkAccessor.GetItemsChunk":
                offset, count = payload["nStart"], payload["nCount"]
                chunks.append((offset, count))
                body = {
                    "pChunk": {
                        "KLCSP_ITERATOR_ARRAY": [
                            {
                                "type": "params",
                                "value": {
                                    "KLHST_WKS_HOSTNAME": f"host-{i:03d}",
                                    "KLHST_WKS_GROUPID": 7,
                                },
                            }
                            for i in range(offset, offset + count)
                        ]
                    }
                }
            case "InventoryApi.GetHostInvProducts":
                host = payload["szwHostId"]
                seen_inventory.add(host)
                body = {"PxgRetVal": None}
                if host == "host-102":
                    body = {
                        "PxgRetVal": {
                            "KLEVP_EA_PARAM_1": {
                                "item-1": {
                                    "type": "params",
                                    "value": {
                                        "DisplayName": "Demo Viewer",
                                        "DisplayVersion": {"unexpected": True},
                                    },
                                },
                                "item-2": {
                                    "type": "params",
                                    "value": {"DisplayName": "Example Editor"},
                                },
                            }
                        }
                    }
            case "Session.EndSession" | "ChunkAccessor.Release":
                body = {}
            case _:
                pytest.fail(f"Unexpected KSC method: {method}")
        return httpx.Response(200, json=body)

    async with mcp_client(backend) as client:
        result = await rpc(
            client,
            "tools/call",
            {
                "name": "report_group_software_versions",
                "arguments": {
                    "group_id": 7,
                    "product": "viewer",
                    "include_subgroups": False,
                    "offset": 102,
                    "limit": 1,
                },
            },
        )

    report = result["structuredContent"]
    assert chunks == [(0, 100), (100, 3)]
    assert len(seen_inventory) == report["total_hosts"] == 103
    assert report["coverage"] == {
        "viewer": {"found": 1, "not_found": 0, "no_data": 102, "error": 0},
    }
    assert report["hosts"][0]["host_id"] == "host-102"
    assert report["next_offset"] is None
    assert report["versions"] == [
        {"product": "viewer", "component": "Demo Viewer", "version": None, "host_count": 1},
    ]


@pytest.mark.anyio
async def test_host_card_combines_inventory_policies_and_running_tasks() -> None:
    host = {
        "KLHST_WKS_HOSTNAME": "host-01",
        "KLHST_WKS_DN": "srv-01",
        "KLHST_WKS_FQDN": "srv-01.example.org",
        "KLHST_WKS_GROUPID": 23,
        "KLHST_WKS_OS_NAME": "Windows Server",
        "KLHST_WKS_PTYPE": 2,
        "KLHST_WKS_OS_VER_MAJOR": 10,
        "KLHST_WKS_OS_VER_MINOR": 0,
        "KLHST_WKS_LAST_NAGENT_CONNECTED": {"type": "datetime", "value": "2026-12-17T17:00:00Z"},
    }

    def backend(request: httpx.Request) -> httpx.Response:
        method = request.url.path.rsplit("/", 1)[-1]
        payload = json.loads(request.content)
        match method:
            case "Session.StartSession":
                body = {"PxgRetVal": "abc"}
            case "HostGroup.FindHosts":
                assert '(KLHST_WKS_FQDN="srv-01.example.org")' in payload["wstrFilter"]
                body = {"strAccessor": "host-search", "PxgRetVal": 1}
            case "ChunkAccessor.GetItemsChunk":
                body = {"pChunk": {"KLCSP_ITERATOR_ARRAY": [{"type": "params", "value": host}]}}
            case "HostGroup.GetGroupInfoEx":
                assert payload["nGroupId"] == 23
                body = {
                    "PxgRetVal": {"id": 23, "name": "Servers", "grp_full_name": "Managed/Servers"}
                }
            case "HostGroup.SS_Read":
                body = {"PxgRetVal": {"OS Version": "10.0.20348"}}
            case "HostGroup.GetHostProducts":
                body = {
                    "PxgRetVal": {
                        "1103": {
                            "type": "params",
                            "value": {
                                "1.0.0.0": {
                                    "type": "params",
                                    "value": {
                                        "DisplayName": "Network Agent",
                                        "ConnProdVersion": "15.0.0.12912",
                                    },
                                },
                            },
                        }
                    }
                }
            case "InventoryApi.GetHostInvProducts":
                body = {
                    "PxgRetVal": {
                        "KLEVP_EA_PARAM_1": [
                            {
                                "type": "params",
                                "value": {
                                    "DisplayName": "Example Editor",
                                    "DisplayVersion": "1.5.1",
                                },
                            },
                            {
                                "type": "params",
                                "value": {
                                    "DisplayName": "Example Viewer Pro",
                                    "DisplayVersion": "2.1",
                                },
                            },
                        ]
                    }
                }
            case "Policy.GetEffectivePoliciesForGroup":
                body = {
                    "PxgRetVal": [
                        {
                            "type": "params",
                            "value": {
                                "KLPOL_DN": "Server policy",
                                "KLPOL_ACTIVE": True,
                                "KLPOL_INHERITED": True,
                            },
                        }
                    ]
                }
            case "SrvView.ResetIterator":
                view = payload["wstrViewName"]
                assert view in ("KLPOL_PROFILE_HST", "HostTasksSrvView")
                if view == "HostTasksSrvView":
                    assert payload["wstrFilter"] == "(nState & 2 = 2)"
                body = {"wstrIteratorId": view}
            case "SrvView.GetRecordCount":
                body = {"PxgRetVal": 1}
            case "SrvView.GetRecordRange":
                row = (
                    {"KLSSPOL_PRF_NAME": "Server profile"}
                    if payload["wstrIteratorId"] == "KLPOL_PROFILE_HST"
                    else {"txtDisplayName": "Scan", "nState": 2}
                )
                body = {"pRecords": {"KLCSP_ITERATOR_ARRAY": [{"type": "params", "value": row}]}}
            case "Session.EndSession" | "ChunkAccessor.Release" | "SrvView.ReleaseIterator":
                body = {}
            case _:
                pytest.fail(f"Unexpected KSC method: {method}")
        return httpx.Response(200, json=body)

    async with mcp_client(backend) as client:
        result = await rpc(
            client,
            "tools/call",
            {
                "name": "get_host_card",
                "arguments": {"query": "srv-01.example.org"},
            },
        )

    report = result["structuredContent"]
    assert report["status"] == "found"
    card = report["card"]
    assert card["host"]["fqdn"] == "srv-01.example.org"
    assert card["host"]["operating_system"] == "Windows Server"
    assert card["host"]["os_version"] == "10.0.20348"
    assert card["host"]["linux_kernel_version"] is None
    assert card["host"]["last_agent_connection"] == "2026-12-17T17:00:00Z"
    assert card["group"]["grp_full_name"] == "Managed/Servers"
    assert card["managed_products"][0]["ConnProdVersion"] == "15.0.0.12912"
    assert card["third_party_software_versions"]["editor"][0]["DisplayVersion"] == "1.5.1"
    assert card["third_party_software_versions"]["viewer"][0]["DisplayName"] == "Example Viewer Pro"
    assert card["third_party_software_versions"]["viewer"][0]["DisplayVersion"] == "2.1"
    assert card["effective_policies"][0]["KLPOL_INHERITED"]
    assert card["active_policy_profiles"]["items"][0]["KLSSPOL_PRF_NAME"] == "Server profile"
    assert card["running_local_tasks"]["items"][0]["txtDisplayName"] == "Scan"
    assert card["unavailable_sections"] == []


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("record_count", "status"), [(0, "not_found"), (2, "ambiguous"), (26, "ambiguous")]
)
async def test_host_card_does_not_choose_between_multiple_hosts(
    record_count: int, status: str
) -> None:
    records = [
        {
            "KLHST_WKS_HOSTNAME": f"id-{i:02d}",
            "KLHST_WKS_FQDN": f"srv-01.group-{i}.example.org",
            "KLHST_WKS_DNSNAME": "srv-01",
        }
        for i in range(record_count)
    ]

    def backend(request: httpx.Request) -> httpx.Response:
        method = request.url.path.rsplit("/", 1)[-1]
        payload = json.loads(request.content)
        match method:
            case "Session.StartSession":
                body = {"PxgRetVal": "abc"}
            case "HostGroup.FindHosts":
                assert '(KLHST_WKS_DNSNAME="srv-01")' in payload["wstrFilter"]
                body = {"PxgRetVal": len(records)}
                if records:
                    body["strAccessor"] = "host-search"
            case "ChunkAccessor.GetItemsChunk":
                start = payload["nStart"]
                stop = start + payload["nCount"]
                body = {
                    "pChunk": {
                        "KLCSP_ITERATOR_ARRAY": [
                            {"type": "params", "value": row} for row in records[start:stop]
                        ]
                    }
                }
            case "Session.EndSession" | "ChunkAccessor.Release":
                body = {}
            case _:
                pytest.fail(f"Host details must wait for disambiguation: {method}")
        return httpx.Response(200, json=body)

    async with mcp_client(backend) as client:
        result = await rpc(
            client,
            "tools/call",
            {
                "name": "get_host_card",
                "arguments": {"query": "srv-01"},
            },
        )

        report = result["structuredContent"]
        assert report["status"] == status
        assert report["card"] is None
        assert report["total_matches"] == len(records)
        assert [row["host_id"] for row in report["candidates"]] == [
            row["KLHST_WKS_HOSTNAME"] for row in records[:25]
        ]
        if record_count == 26:
            assert report["next_candidate_offset"] == 25
            second = await rpc(
                client,
                "tools/call",
                {
                    "name": "get_host_card",
                    "arguments": {"query": "srv-01", "candidate_offset": 25},
                },
            )
            assert second["structuredContent"]["candidates"][0]["host_id"] == "id-25"
            assert second["structuredContent"]["next_candidate_offset"] is None
        else:
            assert report["next_candidate_offset"] is None


@pytest.mark.anyio
async def test_host_card_preserves_available_data_when_a_section_fails() -> None:
    def backend(request: httpx.Request) -> httpx.Response:
        method = request.url.path.rsplit("/", 1)[-1]
        payload = json.loads(request.content)
        match method:
            case "Session.StartSession":
                body = {"PxgRetVal": "abc"}
            case "HostGroup.FindHosts":
                assert '(KLHST_WKS_HOSTNAME="host-01")' in payload["wstrFilter"]
                body = {"strAccessor": "host-search", "PxgRetVal": 1}
            case "ChunkAccessor.GetItemsChunk":
                body = {
                    "pChunk": {
                        "KLCSP_ITERATOR_ARRAY": [
                            {
                                "type": "params",
                                "value": {"KLHST_WKS_HOSTNAME": "host-01", "KLHST_WKS_GROUPID": 23},
                            }
                        ]
                    }
                }
            case "HostGroup.GetGroupInfoEx":
                body = {"PxgRetVal": {"name": "Servers"}}
            case "Policy.GetEffectivePoliciesForGroup" | "HostGroup.SS_Read":
                return httpx.Response(403)
            case "HostGroup.GetHostProducts" | "InventoryApi.GetHostInvProducts":
                body = {"PxgRetVal": {}}
            case "SrvView.ResetIterator":
                body = {"wstrIteratorId": payload["wstrViewName"]}
            case "SrvView.GetRecordCount":
                body = {
                    "PxgRetVal": int(
                        payload["wstrIteratorId"]
                        in {
                            "HWInvPCSrvViewName",
                            "v_vapm_vulnerability",
                        }
                    )
                }
            case "SrvView.GetRecordRange":
                row = (
                    {"dev_name": "Processor"}
                    if payload["wstrIteratorId"] == "HWInvPCSrvViewName"
                    else {"strCVE": "CVE-2026-1234"}
                )
                body = {"pRecords": {"KLCSP_ITERATOR_ARRAY": [{"type": "params", "value": row}]}}
            case "Session.EndSession" | "ChunkAccessor.Release" | "SrvView.ReleaseIterator":
                body = {}
            case _:
                pytest.fail(f"Unexpected KSC method: {method}")
        return httpx.Response(200, json=body)

    async with mcp_client(backend) as client:
        result = await rpc(
            client,
            "tools/call",
            {
                "name": "get_host_card",
                "arguments": {
                    "query": "host-01",
                    "include_hardware": True,
                    "include_vulnerabilities": True,
                },
            },
        )

    card = result["structuredContent"]["card"]
    assert card["group"]["name"] == "Servers"
    assert card["effective_policies"] is None
    assert card["active_policy_profiles"]["items"] == []
    assert card["third_party_software_versions"] is None
    assert set(card["unavailable_sections"]) == {
        "effective_policies",
        "os_details",
        "third_party_software_versions",
    }
    assert card["hardware"]["items"] == [{"dev_name": "Processor"}]
    assert card["current_vulnerabilities"]["items"] == [{"strCVE": "CVE-2026-1234"}]


@pytest.mark.anyio
async def test_search_uses_wrapped_rows_and_releases_resources() -> None:
    methods = []
    request_ids = []

    def backend(request: httpx.Request) -> httpx.Response:
        method = request.url.path.removeprefix("/api/v1.0/")
        methods.append(method)
        request_id = request.headers["X-KSC-RequestId"]
        assert re.fullmatch(r"[0-9A-F]{16}_[0-9A-F]{16}", request_id)
        request_ids.append(request_id)
        payload = json.loads(request.content)
        if method == "Session.StartSession":
            assert request.headers["Authorization"].startswith("KSCBasic ")
            assert "X-KSC-Session" not in request.headers
            return httpx.Response(200, json={"PxgRetVal": "abc"})
        assert request.headers["X-KSC-Session"] == "abc"
        assert "Authorization" not in request.headers
        if method == "HostGroup.FindHosts":
            assert payload["pParams"] == {"KLGRP_FIND_FROM_CUR_VS_ONLY": True}
            assert '(KLHST_WKS_DN="*srv""01*")' in payload["wstrFilter"]
            return httpx.Response(200, json={"strAccessor": "handle", "PxgRetVal": 2})
        if method == "ChunkAccessor.GetItemsChunk":
            assert payload == {"strAccessor": "handle", "nStart": 0, "nCount": 1}
            return httpx.Response(
                200,
                json={
                    "pChunk": {
                        "KLCSP_ITERATOR_ARRAY": [
                            {"type": "params", "value": {"KLHST_WKS_HOSTNAME": "abc-123"}}
                        ]
                    }
                },
            )
        return httpx.Response(200, json={})

    async with mcp_client(backend) as client:
        result = await rpc(
            client,
            "tools/call",
            {
                "name": "search_hosts",
                "arguments": {"query": 'srv"01', "limit": 1},
            },
        )
    assert result["structuredContent"] == {
        "items": [{"KLHST_WKS_HOSTNAME": "abc-123"}],
        "offset": 0,
        "total": 2,
        "next_offset": 1,
    }
    assert methods == [
        "Session.StartSession",
        "HostGroup.FindHosts",
        "ChunkAccessor.GetItemsChunk",
        "ChunkAccessor.Release",
        "Session.EndSession",
    ]
    assert len(set(request_ids)) == len(methods)
    assert len({request_id.split("_")[0] for request_id in request_ids}) == 1


@pytest.mark.anyio
async def test_vulnerability_view_releases_iterator_when_ksc_returns_an_error() -> None:
    methods = []

    def backend(request: httpx.Request) -> httpx.Response:
        method = request.url.path.rsplit("/", 1)[-1]
        methods.append(method)
        payload = json.loads(request.content)
        if method == "Session.StartSession":
            return httpx.Response(200, json={"PxgRetVal": "abc"})
        if method == "SrvView.ResetIterator":
            assert payload["wstrViewName"] == "v_vapm_vulnerability"
            assert payload["wstrFilter"] == '(&(KLHST_WKS_HOSTNAME="host1")(!(tmDisappear)))'
            return httpx.Response(200, json={"wstrIteratorId": "view"})
        if method == "SrvView.GetRecordCount":
            return httpx.Response(200, json={"PxgRetVal": 5})
        if method == "SrvView.GetRecordRange":
            assert payload == {"wstrIteratorId": "view", "nStart": 2, "nEnd": 2}
            return httpx.Response(
                200, json={"PxgError": {"code": 123, "message": "internal detail"}}
            )
        return httpx.Response(200, json={})

    async with mcp_client(backend) as client:
        result = await rpc(
            client,
            "tools/call",
            {
                "name": "list_host_vulnerabilities",
                "arguments": {"host_id": "host1", "offset": 2, "limit": 1},
            },
        )
    assert result["isError"]
    assert "KSC error 123" in result["content"][0]["text"]
    assert "internal detail" not in result["content"][0]["text"]
    assert methods[-2:] == ["SrvView.ReleaseIterator", "Session.EndSession"]


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("query", "expected_names"),
    [
        ("VIEW_ER", ["Demo Viewer", "Example Viewer Pro"]),
        ("viewer", ["Demo Viewer", "Example Viewer Pro"]),
        ("Viewer Pro", ["Example Viewer Pro"]),
        ("Example Viewer Pro", ["Example Viewer Pro"]),
    ],
)
async def test_third_party_versions_use_host_inventory(
    query: str, expected_names: list[str]
) -> None:
    applications = [
        {"DisplayName": "Demo Viewer", "DisplayVersion": "2.1"},
        {"DisplayName": "Example Viewer Pro", "DisplayVersion": "3.4.5-test"},
        {"DisplayName": "Other App", "DisplayVersion": "1.0"},
        {"DisplayName": "Example Other", "DisplayVersion": "1.0"},
    ]

    def backend(request: httpx.Request) -> httpx.Response:
        method = request.url.path.rsplit("/", 1)[-1]
        if method == "Session.StartSession":
            return httpx.Response(200, json={"PxgRetVal": "abc"})
        if method == "InventoryApi.GetHostInvProducts":
            assert json.loads(request.content) == {"szwHostId": "host1", "pParams": None}
            return httpx.Response(
                200,
                json={
                    "PxgRetVal": {
                        "KLEVP_EA_PARAM_1": [
                            {
                                "type": "params",
                                "value": {**app, "UninstallString": "private path"},
                            }
                            for app in applications
                        ]
                    }
                },
            )
        return httpx.Response(200, json={})

    async with mcp_client(backend) as client:
        result = await rpc(
            client,
            "tools/call",
            {
                "name": "list_host_software",
                "arguments": {"host_id": "host1", "query": query},
            },
        )
    assert result["structuredContent"]["items"] == [
        app for app in applications if app["DisplayName"] in expected_names
    ]


@pytest.mark.anyio
async def test_json_logs_correlate_mcp_and_ksc_without_logging_payloads() -> None:
    def backend(request: httpx.Request) -> httpx.Response:
        method = request.url.path.rsplit("/", 1)[-1]
        if method == "Session.StartSession":
            return httpx.Response(200, json={"PxgRetVal": "private-ksc-session-id"})
        if method == "HostGroup.GetHostInfo":
            return httpx.Response(
                200, json={"PxgError": {"code": 123, "message": "private-ksc-error-details"}}
            )
        return httpx.Response(200, json={})

    output = StringIO()
    sink = logger.add(output, format="{message}", serialize=True, level="DEBUG")
    try:
        async with mcp_client(backend) as client:
            response = await client.post(
                "/mcp?param=private-query-value",
                headers=HEADERS,
                json={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": "get_host", "arguments": {"host_id": "private-host-id"}},
                },
            )
    finally:
        logger.remove(sink)

    assert response.status_code == 200
    assert response.json()["result"]["isError"]
    request_id = response.headers["X-Request-ID"]
    records = [json.loads(line)["record"] for line in output.getvalue().splitlines()]
    events = {record["extra"]["event"]: record for record in records}
    for event in ("http_request_completed", "mcp_tool_failed", "ksc_api_error"):
        assert events[event]["extra"]["request_id"] == request_id
        assert events[event]["extra"]["duration_ms"] >= 0
    ksc_error = events["ksc_api_error"]
    assert ksc_error["message"] == "KSC returned an API error"
    assert ksc_error["extra"]["ksc_method"] == "HostGroup.GetHostInfo"
    assert ksc_error["extra"]["ksc_error_code"] == 123
    assert ksc_error["extra"]["tool"] == "get_host"
    assert "private-" not in output.getvalue()
    assert "secret-ksc-password" not in output.getvalue()
    assert TOKEN not in output.getvalue()


@pytest.mark.anyio
async def test_connection_error_log_preserves_underlying_error_code(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("KSC_VERIFY_TLS", "true")
    monkeypatch.delenv("KSC_CA_FILE", raising=False)

    def backend(request: httpx.Request) -> httpx.Response:
        try:
            raise ConnectionRefusedError(errno.ECONNREFUSED, "private address")
        except ConnectionRefusedError as cause:
            raise httpx.ConnectError("private request details", request=request) from cause

    output = StringIO()
    sink = logger.add(output, format="{message}", serialize=True, level="DEBUG")
    try:
        async with mcp_client(backend) as client:
            result = await rpc(client, "tools/call", {"name": "list_groups", "arguments": {}})
    finally:
        logger.remove(sink)

    assert result["isError"]
    records = [json.loads(line)["record"] for line in output.getvalue().splitlines()]
    error = next(
        record["extra"] for record in records if record["extra"]["event"] == "ksc_connection_error"
    )
    assert error["error_chain"] == [
        {"type": "ConnectError"},
        {"type": "ConnectionRefusedError", "errno": errno.ECONNREFUSED},
    ]
    assert error["ksc_verify_tls"] is True
    assert "private" not in output.getvalue()


@pytest.mark.anyio
async def test_search_events_filters_and_pages_chronologically() -> None:
    query = {
        "start_time": "2026-12-17T03:00:00+03:00",
        "end_time": "2026-12-18T00:00:00Z",
        "host_id": "host-a",
        "group_id": 7,
        "event_type": "GNRL_EV_VIRUS_FOUND",
        "severity": "critical",
    }
    rows = [
        {
            "event_db_id": {"type": "long", "value": event_id},
            "hostname": "host-a",
            "host_id": {"type": "long", "value": 9007199254740999},
            "hostdn": "srv-a",
            "group_id": 7,
            "group_name": "Servers",
            "product_name": "KES",
            "product_displ_version": "12.5",
            "event_type": "GNRL_EV_VIRUS_FOUND",
            "event_type_display_name": "Threat found",
            "GNRL_EA_SEVERITY": 4,
            "rise_time": {"type": "datetime", "value": timestamp},
            "registration_time": {"type": "datetime", "value": "2026-12-17T08:03:00Z"},
            "GNRL_EA_DESCRIPTION": "A threat was found",
            "KLVSRV_ID": 0,
            "body": {"unrequested": "private event body"},
        }
        for event_id, timestamp in (
            (9007199254740993, "2026-12-17T08:00:00Z"),
            (9007199254740994, "2026-12-17T08:00:00Z"),
            (9007199254740995, "2026-12-17T08:01:00Z"),
        )
    ]
    methods = []

    def backend(request: httpx.Request) -> httpx.Response:
        method = request.url.path.rsplit("/", 1)[-1]
        methods.append(method)
        payload = json.loads(request.content)
        match method:
            case "Session.StartSession":
                return httpx.Response(200, json={"PxgRetVal": "event-session"})
            case "SrvView.ResetIterator":
                assert payload["wstrViewName"] == "EventsSrvViewName"
                assert payload["wstrFilter"] == (
                    '(&(|(rise_time=T"2026-12-17 00:00:00")'
                    '(rise_time>T"2026-12-17 00:00:00"))'
                    '(rise_time<T"2026-12-18 00:00:00")'
                    '(hostname="host-a")(group_id=7)'
                    '(event_type="GNRL_EV_VIRUS_FOUND")(GNRL_EA_SEVERITY=4))'
                )
                assert payload["vecFieldsToOrder"] == [
                    {"type": "params", "value": {"Name": field, "Asc": True}}
                    for field in ("rise_time", "event_db_id", "KLVSRV_ID")
                ]
                assert "body" not in payload["vecFieldsToReturn"]
                return httpx.Response(200, json={"wstrIteratorId": "events"})
            case "SrvView.GetRecordCount":
                return httpx.Response(200, json={"PxgRetVal": 3})
            case "SrvView.GetRecordRange":
                assert payload["wstrIteratorId"] == "events"
                selected = rows[payload["nStart"] : payload["nEnd"] + 1]
                return httpx.Response(
                    200,
                    json={
                        "pRecords": {
                            "KLCSP_ITERATOR_ARRAY": [
                                {"type": "params", "value": row} for row in selected
                            ]
                        }
                    },
                )
            case "SrvView.ReleaseIterator" | "Session.EndSession":
                return httpx.Response(200, json={})
            case _:
                pytest.fail(f"Unexpected KSC method {method}")

    async with mcp_client(backend) as client:
        first = await rpc(
            client,
            "tools/call",
            {"name": "search_events", "arguments": {"query": query, "limit": 2}},
        )
        page = first["structuredContent"]
        second = await rpc(
            client,
            "tools/call",
            {
                "name": "search_events",
                "arguments": {"query": query, "limit": 2, "offset": page["next_offset"]},
            },
        )

    assert page["total"] == 3
    assert page["offset"] == 0
    assert page["limit"] == 2
    assert page["returned_count"] == 2
    assert page["next_offset"] == 2
    assert page["query"]["start_time"] == "2026-12-17T00:00:00Z"
    assert page["scope"]["server_url"] == "https://ksc.example.org:13299"
    assert [row["event_id"] for row in page["items"]] == [
        "9007199254740993",
        "9007199254740994",
    ]
    event = page["items"][0]
    assert event["host_id"] == "host-a"
    assert event["host_db_id"] == "9007199254740999"
    assert event["host_name"] == "srv-a"
    assert event["severity"] == "critical"
    assert event["severity_code"] == 4
    assert event["published_at"] == "2026-12-17T08:00:00Z"
    assert event["registered_at"] == "2026-12-17T08:03:00Z"
    assert event["product_name"] == "KES"
    assert event["description"] == "A threat was found"
    assert "private event body" not in json.dumps(page)
    assert second["structuredContent"]["items"][0]["event_id"] == "9007199254740995"
    assert second["structuredContent"]["next_offset"] is None
    assert methods.count("SrvView.ReleaseIterator") == 2
    assert methods.count("Session.EndSession") == 2


@pytest.mark.anyio
@pytest.mark.parametrize("cursor_error", [False, True])
@pytest.mark.parametrize("tool_name", ["search_events", "export_events"])
async def test_events_cursor_is_released_on_empty_result_and_range_error(
    cursor_error: bool,
    tool_name: str,
) -> None:
    methods = []

    def backend(request: httpx.Request) -> httpx.Response:
        method = request.url.path.rsplit("/", 1)[-1]
        methods.append(method)
        payload = json.loads(request.content)
        match method:
            case "Session.StartSession":
                return httpx.Response(200, json={"PxgRetVal": "event-session"})
            case "SrvView.ResetIterator":
                assert payload["wstrFilter"] == (
                    '(&(|(rise_time=T"2026-12-17 00:00:00")'
                    '(rise_time>T"2026-12-17 00:00:00"))'
                    '(rise_time<T"2026-12-18 00:00:00")(group_id=0))'
                )
                return httpx.Response(200, json={"wstrIteratorId": "events"})
            case "SrvView.GetRecordCount":
                return httpx.Response(200, json={"PxgRetVal": 1 if cursor_error else 0})
            case "SrvView.GetRecordRange":
                assert cursor_error
                return httpx.Response(200, json={"PxgError": {"code": 123}})
            case "SrvView.ReleaseIterator":
                assert payload == {"wstrIteratorId": "events"}
                return httpx.Response(200, json={})
            case "Session.EndSession":
                return httpx.Response(200, json={})
            case _:
                pytest.fail(f"Unexpected KSC method {method}")

    async with mcp_client(backend) as client:
        result = await rpc(
            client,
            "tools/call",
            {
                "name": tool_name,
                "arguments": {
                    "query": {
                        "start_time": "2026-12-17T00:00:00Z",
                        "end_time": "2026-12-18T00:00:00Z",
                        "group_id": 0,
                    }
                },
            },
        )
        if not cursor_error and tool_name == "export_events":
            download = await client.get(result["structuredContent"]["download_url"])
            assert download.status_code == 200
            workbook = load_workbook(BytesIO(download.content), read_only=True)
            try:
                metadata = dict(row[:2] for row in workbook["Параметры"].values)
                assert metadata["Область"] == "Прямая группа"
                assert metadata["ID группы"] == 0
                assert metadata["Выгружено событий"] == 0
                assert len(list(workbook["События"].values)) == 1
            finally:
                workbook.close()
    if cursor_error:
        assert result["isError"]
        assert "KSC error 123" in result["content"][0]["text"]
    else:
        page = result["structuredContent"]
        if tool_name == "search_events":
            assert page["items"] == []
        assert page["total"] == 0
        assert page["returned_count"] == 0
        assert page["next_offset"] is None
        assert "SrvView.GetRecordRange" not in methods
    assert methods[-2:] == ["SrvView.ReleaseIterator", "Session.EndSession"]


@pytest.mark.anyio
@pytest.mark.parametrize(
    "query",
    [
        {"start_time": "2026-12-17T00:00:00", "end_time": "2026-12-18T00:00:00Z"},
        {"start_time": "2026-12-18T00:00:00Z", "end_time": "2026-12-17T00:00:00Z"},
        {"start_time": "2026-12-17T00:00:00.1Z", "end_time": "2026-12-18T00:00:00Z"},
        {
            "start_time": "2026-12-17T00:00:00Z",
            "end_time": "2026-12-18T00:00:00Z",
            "host_id": "host-*",
        },
    ],
)
async def test_invalid_event_queries_do_not_contact_ksc(query: dict[str, str]) -> None:
    def backend(_: httpx.Request) -> httpx.Response:
        pytest.fail("Invalid event queries must not contact KSC")

    async with mcp_client(backend) as client:
        result = await rpc(
            client, "tools/call", {"name": "search_events", "arguments": {"query": query}}
        )
    assert result["isError"]


@pytest.mark.anyio
@pytest.mark.parametrize("fail_second_chunk", [False, True])
async def test_events_export_uses_one_cursor_and_preserves_selection_and_ids(
    fail_second_chunk: bool,
) -> None:
    query = {
        "start_time": "2026-12-17T00:00:00Z",
        "end_time": "2026-12-18T00:00:00Z",
    }
    first_id = 9007199254740993
    rows = [
        {
            "event_db_id": {"type": "long", "value": first_id + index},
            "hostname": "host-a",
            "hostdn": "srv-a",
            "rise_time": {"type": "datetime", "value": "2026-12-17T08:00:00Z"},
            "GNRL_EA_DESCRIPTION": "=SUM(1,2)",
        }
        for index in range(1003)
    ]
    methods = []
    ranges = []

    def backend(request: httpx.Request) -> httpx.Response:
        method = request.url.path.rsplit("/", 1)[-1]
        methods.append(method)
        payload = json.loads(request.content)
        match method:
            case "Session.StartSession":
                return httpx.Response(200, json={"PxgRetVal": "event-session"})
            case "SrvView.ResetIterator":
                assert payload["wstrFilter"] == (
                    '(&(|(rise_time=T"2026-12-17 00:00:00")'
                    '(rise_time>T"2026-12-17 00:00:00"))'
                    '(rise_time<T"2026-12-18 00:00:00"))'
                )
                return httpx.Response(200, json={"wstrIteratorId": "events"})
            case "SrvView.GetRecordCount":
                return httpx.Response(200, json={"PxgRetVal": len(rows)})
            case "SrvView.GetRecordRange":
                assert payload["wstrIteratorId"] == "events"
                start, end = payload["nStart"], payload["nEnd"]
                ranges.append((start, end))
                if fail_second_chunk and start == 1001:
                    return httpx.Response(200, json={"PxgError": {"code": 123}})
                return httpx.Response(
                    200,
                    json={
                        "pRecords": {
                            "KLCSP_ITERATOR_ARRAY": [
                                {"type": "params", "value": row} for row in rows[start : end + 1]
                            ]
                        }
                    },
                )
            case "SrvView.ReleaseIterator" | "Session.EndSession":
                return httpx.Response(200, json={})
            case _:
                pytest.fail(f"Unexpected KSC method {method}")

    async with mcp_client(backend, base_url="https://mcp.example.org") as client:
        result = await rpc(
            client,
            "tools/call",
            {
                "name": "export_events",
                "arguments": {"query": query, "offset": 1, "limit": 1001},
            },
        )
        if not fail_second_chunk:
            export = result["structuredContent"]
            response = await client.get(export["download_url"])
    assert methods.count("SrvView.ResetIterator") == 1
    assert ranges == [(1, 1000), (1001, 1001)]
    assert methods[-2:] == ["SrvView.ReleaseIterator", "Session.EndSession"]
    if fail_second_chunk:
        assert result["isError"]
        assert "download_url" not in result.get("structuredContent", {})
        return

    assert response.status_code == 200
    assert response.headers["Content-Disposition"] == 'attachment; filename="ksc-events.xlsx"'
    assert export["total"] == 1003
    assert export["offset"] == 1
    assert export["returned_count"] == 1001
    assert export["next_offset"] == 1002
    assert "items" not in export

    workbook = load_workbook(BytesIO(response.content), read_only=True)
    try:
        assert workbook.sheetnames == ["Параметры", "События"]
        metadata = {row[0]: row[1] for row in workbook["Параметры"].values if len(row) > 1}
        assert metadata["Начало периода (UTC)"] == "2026-12-17T00:00:00Z"
        assert metadata["Конец периода (UTC, не включительно)"] == "2026-12-18T00:00:00Z"
        assert metadata["Область"] == "Доступная область KSC"
        assert metadata["Всего событий по данным KSC"] == 1003
        assert metadata["Выгружено событий"] == 1001
        assert metadata["Следующее смещение"] == 1002
        sheet = workbook["События"]
        header = next(sheet.values)
        events = list(sheet.iter_rows(min_row=2))
        assert len(events) == 1001
        id_index = header.index("ID события")
        description_index = header.index("Описание")
        assert events[0][id_index].value == str(first_id + 1)
        assert events[-1][id_index].value == str(first_id + 1001)
        assert events[0][id_index].data_type == "s"
        assert events[0][description_index].value == "=SUM(1,2)"
        assert events[0][description_index].data_type == "s"
    finally:
        workbook.close()


@pytest.mark.anyio
async def test_list_incidents_filters_queue_and_preserves_partial_chunks() -> None:
    query = {
        "start_time": "2026-12-17T03:00:00+03:00",
        "end_time": "2026-12-18T00:00:00Z",
        "severity": "critical",
        "handled": False,
        "host_id": "host-a",
    }
    incidents = [
        {
            "KLINCDT_ID": incident_id,
            "KLINCDT_ADDED": {"type": "datetime", "value": "2026-12-17T09:00:00Z"},
            "KLINCDT_SEVERITY": 3,
            "KLINCDT_IS_HANDLED": False,
            "KLINCDT_TYPE": "product-alert",
            "KLINCDT_TYPE_DISPLAY_NAME": "Product alert",
            "KLHST_WKS_HOSTNAME": "host-a",
            "KLHST_WKS_DN": "srv-a",
            "KLHST_WKS_LID": {"type": "long", "value": 9007199254740999},
            "KLHST_WKS_GROUPID": 7,
            "KLHSTUSER_PRINCIPAL": "private-user@example.org",
        }
        for incident_id in (9, 8, 7)
    ]
    methods = []

    def backend(request: httpx.Request) -> httpx.Response:
        method = request.url.path.rsplit("/", 1)[-1]
        methods.append(method)
        payload = json.loads(request.content)
        match method:
            case "Session.StartSession":
                return httpx.Response(200, json={"PxgRetVal": "incident-session"})
            case "HostGroup.FindIncidents":
                assert payload["strFilter"] == (
                    '(&(|(KLINCDT_ADDED=T"2026-12-17 00:00:00")'
                    '(KLINCDT_ADDED>T"2026-12-17 00:00:00"))'
                    '(KLINCDT_ADDED<T"2026-12-18 00:00:00")'
                    "(KLINCDT_SEVERITY=3)(KLINCDT_IS_HANDLED=0)"
                    '(KLHST_WKS_HOSTNAME="host-a"))'
                )
                assert payload["pFieldsToOrder"] == [
                    {"type": "params", "value": {"Name": field, "Asc": asc}}
                    for field, asc in (
                        ("KLINCDT_IS_HANDLED", True),
                        ("KLINCDT_SEVERITY", False),
                        ("KLINCDT_ADDED", False),
                        ("KLINCDT_ID", False),
                    )
                ]
                assert "KLHSTUSER_PRINCIPAL" not in payload["pFieldsToReturn"]
                assert "pParams" not in payload
                return httpx.Response(200, json={"strAccessor": "incidents", "PxgRetVal": 3})
            case "ChunkAccessor.GetItemsChunk":
                assert payload["strAccessor"] == "incidents"
                start = payload["nStart"]
                return httpx.Response(
                    200,
                    json={
                        "PxgRetVal": 1,
                        "pChunk": {
                            "KLCSP_ITERATOR_ARRAY": [{"type": "params", "value": incidents[start]}]
                        },
                    },
                )
            case "ChunkAccessor.Release" | "Session.EndSession":
                return httpx.Response(200, json={})
            case _:
                pytest.fail(f"Unexpected KSC method {method}")

    async with mcp_client(backend) as client:
        result = await rpc(
            client,
            "tools/call",
            {"name": "list_incidents", "arguments": {"query": query, "limit": 2}},
        )
        page = result["structuredContent"]
        following = await rpc(
            client,
            "tools/call",
            {
                "name": "list_incidents",
                "arguments": {"query": query, "offset": page["next_offset"], "limit": 2},
            },
        )

    assert page["total"] == 3
    assert page["returned_count"] == 2
    assert page["next_offset"] == 2
    assert page["query"]["start_time"] == "2026-12-17T00:00:00Z"
    assert [row["incident_id"] for row in page["items"]] == [9, 8]
    incident = page["items"][0]
    assert incident["severity_code"] == 3
    assert incident["severity"] == "critical"
    assert incident["handled"] is False
    assert incident["handling_status"] == "unhandled"
    assert incident["created_at"] == "2026-12-17T09:00:00Z"
    assert incident["host_id"] == "host-a"
    assert incident["host_db_id"] == "9007199254740999"
    assert incident["host_name"] == "srv-a"
    assert "private-user" not in json.dumps(page)
    assert following["structuredContent"]["items"][0]["incident_id"] == 7
    assert following["structuredContent"]["next_offset"] is None
    assert methods.count("ChunkAccessor.Release") == 2
    assert methods.count("Session.EndSession") == 2


@pytest.mark.anyio
async def test_incident_card_distinguishes_notification_identity_from_event_context(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("KSC_VIRTUAL_SERVER", "lab-vs")
    incident = {
        "KLINCDT_ID": 77,
        "KLINCDT_ADDED": {"type": "datetime", "value": "2026-12-17T09:00:00Z"},
        "KLINCDT_SEVERITY": 3,
        "KLINCDT_IS_HANDLED": True,
        "KLINCDT_TYPE": "product-alert",
        "KLINCDT_TYPE_DISPLAY_NAME": "Product alert",
        "KLINCDT_BODY": "Threat investigation context",
        "KLHST_WKS_HOSTNAME": "host-a",
        "KLHST_WKS_DN": "srv-a",
        "GNRL_EXTRA_PARAMS": {
            "type": "params",
            "value": {
                "product_name": "KES",
                "TEST_STRING": "custom context value",
                "TEST_INT": 17,
                "details": {"action": "scan"},
                "access_token": "private token value",
                "credentials": {"password": "private nested password"},
                "CUSTOM_DATA": {"type": "binary", "value": "aGVsbG8="},
                "nested_data": {"payload": {"type": "binary", "value": "aGVsbG8="}},
                "oversized": "x" * 17000,
                "k" * 17000: "oversized parameter name",
            },
        },
    }
    methods = []

    def backend(request: httpx.Request) -> httpx.Response:
        method = request.url.path.rsplit("/", 1)[-1]
        methods.append(method)
        payload = json.loads(request.content)
        match method:
            case "Session.StartSession":
                assert request.headers["X-KSC-VServer"] == b64encode(b"lab-vs").decode()
                body = {"PxgRetVal": "incident-session"}
            case "HostGroup.FindIncidents":
                assert payload["strFilter"] == "(KLINCDT_ID=77)"
                assert "KLINCDT_BODY" in payload["pFieldsToReturn"]
                assert "GNRL_EXTRA_PARAMS" in payload["pFieldsToReturn"]
                body = {"strAccessor": "incident-card", "PxgRetVal": 1}
            case "ChunkAccessor.GetItemsChunk":
                body = {
                    "PxgRetVal": 1,
                    "pChunk": {"KLCSP_ITERATOR_ARRAY": [{"type": "params", "value": incident}]},
                }
            case "HostGroup.GetHostInfo":
                assert payload["strHostName"] == "host-a"
                body = {
                    "PxgRetVal": {
                        "KLHST_WKS_HOSTNAME": "host-a",
                        "KLHST_WKS_FQDN": "srv-a.example.org",
                        "KLHST_WKS_OS_NAME": "Linux",
                    }
                }
            case "HostGroup.GetHostProducts":
                assert payload["strHostName"] == "host-a"
                body = {"PxgRetVal": {"KES": {"12": {"DisplayName": "Endpoint Security"}}}}
            case "SrvView.ResetIterator":
                assert payload["wstrViewName"] == "EventsSrvViewName"
                assert payload["wstrFilter"] == (
                    '(&(|(rise_time=T"2026-12-17 08:00:00")'
                    '(rise_time>T"2026-12-17 08:00:00"))'
                    '(rise_time<T"2026-12-17 10:00:00")(hostname="host-a"))'
                )
                body = {"wstrIteratorId": "event-context"}
            case "SrvView.GetRecordCount":
                body = {"PxgRetVal": 1}
            case "SrvView.GetRecordRange":
                body = {
                    "pRecords": {
                        "KLCSP_ITERATOR_ARRAY": [
                            {
                                "type": "params",
                                "value": {
                                    "event_db_id": {"type": "long", "value": 99},
                                    "hostname": "host-a",
                                    "rise_time": {
                                        "type": "datetime",
                                        "value": "2026-12-17T09:00:00Z",
                                    },
                                },
                            }
                        ]
                    }
                }
            case "ChunkAccessor.Release" | "Session.EndSession" | "SrvView.ReleaseIterator":
                body = {}
            case _:
                pytest.fail(f"Unexpected KSC method {method}")
        return httpx.Response(200, json=body)

    async with mcp_client(backend) as client:
        result = await rpc(
            client, "tools/call", {"name": "get_incident_card", "arguments": {"incident_id": 77}}
        )
        card_result = result["structuredContent"]
        card = card_result["card"]
        chronology = await rpc(
            client,
            "tools/call",
            {
                "name": "search_events",
                "arguments": {"query": card["event_context"]["timeline_query"]},
            },
        )

    assert card_result["status"] == "found"
    assert card_result["scope"] == {
        "server_url": "https://ksc.example.org:13299",
        "virtual_server": "lab-vs",
    }
    assert card["incident"]["incident_id"] == 77
    assert card["incident"]["handling_status"] == "handled"
    assert card["body"] == "Threat investigation context"
    assert card["source_product"] == "KES"
    assert card["source_product_attribute"] == "GNRL_EXTRA_PARAMS.product_name"
    assert card["host"]["fqdn"] == "srv-a.example.org"
    assert card["managed_products"][0]["product_id"] == "KES"
    assert card["application_context"] == {
        "product_name": "KES",
        "TEST_STRING": "custom context value",
        "TEST_INT": 17,
        "details": {"action": "scan"},
    }
    assert card["application_context_omitted_fields"] == [
        "CUSTOM_DATA",
        "access_token",
        "credentials",
        "nested_data",
        "oversized",
    ]
    assert card["application_context_omitted_count"] == 6
    assert card["unavailable_sections"] == ["application_context_partial"]
    assert "private token value" not in json.dumps(card)
    assert "private nested password" not in json.dumps(card)
    assert "aGVsbG8=" not in json.dumps(card)
    assert "k" * 17000 not in json.dumps(card)
    context = card["event_context"]
    assert context["incident_id"] == 77
    assert context["notification_event_type"] == "KLSRV_EV_INCIDENT_ADDED"
    assert context["notification_id_field"] == "KLINCDT_ID"
    assert context["explicit_event_ids"] is None
    assert context["explicit_link_status"] == "not_exposed_by_historical_view"
    assert context["timeline_relationship"] == "host_and_time_context"
    assert chronology["structuredContent"]["items"][0]["event_id"] == "99"
    assert chronology["structuredContent"]["scope"] == card_result["scope"]
    assert methods.count("ChunkAccessor.Release") == 1
    assert methods.count("SrvView.ReleaseIterator") == 1


@pytest.mark.anyio
@pytest.mark.parametrize("scenario", ["not_found", "no_host", "host_unavailable", "binary_context"])
async def test_incident_card_preserves_records_with_missing_context(scenario: str) -> None:
    row = {
        "KLINCDT_ID": 77,
        "KLINCDT_SEVERITY": 2,
        "KLINCDT_ADDED": {"type": "datetime", "value": "2026-12-17T09:00:00Z"},
        "KLINCDT_BODY": "Incident description",
    }
    if scenario == "host_unavailable":
        row["KLHST_WKS_HOSTNAME"] = "removed-host"
    elif scenario == "binary_context":
        row["GNRL_EXTRA_PARAMS"] = {"type": "binary", "value": "aGVsbG8="}
    methods = []

    def backend(request: httpx.Request) -> httpx.Response:
        method = request.url.path.rsplit("/", 1)[-1]
        methods.append(method)
        match method:
            case "Session.StartSession":
                body = {"PxgRetVal": "incident-session"}
            case "HostGroup.FindIncidents":
                body = (
                    {"PxgRetVal": 0}
                    if scenario == "not_found"
                    else {"PxgRetVal": 1, "strAccessor": "incident-card"}
                )
            case "ChunkAccessor.GetItemsChunk":
                body = {
                    "PxgRetVal": 1,
                    "pChunk": {"KLCSP_ITERATOR_ARRAY": [{"type": "params", "value": row}]},
                }
            case "HostGroup.GetHostInfo" | "HostGroup.GetHostProducts":
                assert scenario == "host_unavailable"
                return httpx.Response(403)
            case "ChunkAccessor.Release" | "Session.EndSession":
                body = {}
            case _:
                pytest.fail(f"Unexpected KSC method {method}")
        return httpx.Response(200, json=body)

    async with mcp_client(backend) as client:
        result = await rpc(
            client,
            "tools/call",
            {
                "name": "get_incident_card",
                "arguments": {
                    "incident_id": 77,
                    "period": {
                        "start_time": "2026-12-16T00:00:00Z",
                        "end_time": "2026-12-18T00:00:00Z",
                    },
                },
            },
        )
    response = result["structuredContent"]
    if scenario == "not_found":
        assert response["incident_id"] == 77
        assert response["status"] == "not_found"
        assert response["card"] is None
        assert response["scope"]["server_url"] == "https://ksc.example.org:13299"
        assert methods == ["Session.StartSession", "HostGroup.FindIncidents", "Session.EndSession"]
        return

    assert response["status"] == "found"
    card = response["card"]
    assert card["incident"]["handling_status"] == "unknown"
    assert card["incident"]["handled"] is None
    assert card["incident"]["severity"] == "warning"
    assert card["host"] is None
    assert card["managed_products"] is None
    assert card["source_product"] is None
    assert {"host", "managed_products", "source_product"} <= set(card["unavailable_sections"])
    if scenario in ("no_host", "binary_context"):
        assert card["event_context"]["timeline_query"] is None
        assert card["event_context"]["timeline_unavailable_reason"] == "host_id_unavailable"
        assert "event_context" in card["unavailable_sections"]
        assert "HostGroup.GetHostInfo" not in methods
        if scenario == "binary_context":
            assert card["application_context"] is None
            assert "application_context" in card["unavailable_sections"]
            assert "aGVsbG8=" not in json.dumps(card)
    else:
        timeline = card["event_context"]["timeline_query"]
        assert timeline["host_id"] == "removed-host"
        assert timeline["start_time"] == "2026-12-16T00:00:00Z"
        assert timeline["end_time"] == "2026-12-18T00:00:00Z"
    assert methods.count("ChunkAccessor.Release") == 1
    assert methods[-1] == "Session.EndSession"


@pytest.mark.anyio
@pytest.mark.parametrize("severity", ["error", "unknown"])
async def test_incident_query_rejects_non_incident_severity(severity: str) -> None:
    def reject(_: httpx.Request) -> httpx.Response:
        pytest.fail("Invalid incident severity must not contact KSC")

    async with mcp_client(reject) as client:
        result = await rpc(
            client,
            "tools/call",
            {
                "name": "list_incidents",
                "arguments": {
                    "query": {
                        "start_time": "2026-12-17T00:00:00Z",
                        "end_time": "2026-12-18T00:00:00Z",
                        "severity": severity,
                    }
                },
            },
        )
    assert result["isError"]


@pytest.mark.anyio
@pytest.mark.parametrize("cursor_error", [False, True])
async def test_incident_export_uses_one_accessor_and_summarizes_selected_queue(
    cursor_error: bool,
) -> None:
    rows = [
        {
            "KLINCDT_ID": 203 - index,
            "KLINCDT_SEVERITY": 3 if index < 67 else 2 if index < 134 else 1,
            "KLINCDT_ADDED": {"type": "datetime", "value": "2026-12-17T09:00:00Z"},
            "KLINCDT_IS_HANDLED": True,
            "KLINCDT_TYPE": "product-alert",
            "KLINCDT_TYPE_DISPLAY_NAME": "=1+1",
            "KLHST_WKS_HOSTNAME": "host-a",
            "KLHST_WKS_DN": "srv-a",
        }
        for index in range(203)
    ]
    methods = []
    chunks = []

    def backend(request: httpx.Request) -> httpx.Response:
        method = request.url.path.rsplit("/", 1)[-1]
        methods.append(method)
        payload = json.loads(request.content)
        match method:
            case "Session.StartSession":
                body = {"PxgRetVal": "incident-session"}
            case "HostGroup.FindIncidents":
                assert payload["strFilter"] == (
                    '(&(|(KLINCDT_ADDED=T"2026-12-17 00:00:00")'
                    '(KLINCDT_ADDED>T"2026-12-17 00:00:00"))'
                    '(KLINCDT_ADDED<T"2026-12-18 00:00:00")(KLINCDT_IS_HANDLED=1))'
                )
                body = {"strAccessor": "incident-export", "PxgRetVal": 203}
            case "ChunkAccessor.GetItemsChunk":
                start, count = payload["nStart"], payload["nCount"]
                chunks.append((start, count))
                if cursor_error and len(chunks) == 2:
                    return httpx.Response(200, json={"PxgError": {"code": 123}})
                selected = rows[start : start + count]
                body = {
                    "PxgRetVal": len(selected),
                    "pChunk": {
                        "KLCSP_ITERATOR_ARRAY": [
                            {"type": "params", "value": row} for row in selected
                        ]
                    },
                }
            case "ChunkAccessor.Release" | "Session.EndSession":
                body = {}
            case _:
                pytest.fail(f"Unexpected KSC method {method}")
        return httpx.Response(200, json=body)

    async with mcp_client(backend, base_url="https://mcp.example.org") as client:
        result = await rpc(
            client,
            "tools/call",
            {
                "name": "export_incidents",
                "arguments": {
                    "query": {
                        "start_time": "2026-12-17T00:00:00Z",
                        "end_time": "2026-12-18T00:00:00Z",
                        "handled": True,
                    },
                    "offset": 1,
                    "limit": 201,
                },
            },
        )
        if not cursor_error:
            export = result["structuredContent"]
            response = await client.get(export["download_url"])

    assert methods.count("HostGroup.FindIncidents") == 1
    assert chunks == [(1, 200), (201, 1)]
    assert methods[-2:] == ["ChunkAccessor.Release", "Session.EndSession"]
    if cursor_error:
        assert result["isError"]
        assert "download_url" not in result.get("structuredContent", {})
        return

    assert response.status_code == 200
    assert response.headers["Content-Disposition"] == 'attachment; filename="ksc-incidents.xlsx"'
    assert export["total"] == 203
    assert export["offset"] == 1
    assert export["returned_count"] == 201
    assert export["next_offset"] == 202
    workbook = load_workbook(BytesIO(response.content), read_only=True)
    try:
        assert workbook.sheetnames == ["Сводка", "Инциденты"]
        summary = list(workbook["Сводка"].values)
        assert any(row[:2] == ("Начало периода (UTC)", "2026-12-17T00:00:00Z") for row in summary)
        assert any(row[:2] == ("Обработка", "Обработанные") for row in summary)
        assert any(row[:2] == ("Сервер KSC", "https://ksc.example.org:13299") for row in summary)
        assert any(row[:2] == ("Всего инцидентов по данным KSC", 203) for row in summary)
        assert any(row[:2] == ("Выгружено инцидентов", 201) for row in summary)
        assert any(row[:6] == ("Обработанные", 68, 67, 66, 0, 201) for row in summary)
        sheet = workbook["Инциденты"]
        header = next(sheet.values)
        details = list(sheet.iter_rows(min_row=2))
        assert len(details) == 201
        assert details[0][header.index("ID инцидента")].value == 202
        assert details[-1][header.index("ID инцидента")].value == 2
        label = details[0][header.index("Название типа инцидента")]
        assert label.value == "=1+1"
        assert label.data_type == "s"
    finally:
        workbook.close()


@pytest.mark.anyio
@pytest.mark.parametrize("cursor_error", [False, True])
@pytest.mark.parametrize("tool_name", ["list_incidents", "export_incidents"])
async def test_incident_queue_empty_and_cursor_error(tool_name: str, cursor_error: bool) -> None:
    methods = []

    def backend(request: httpx.Request) -> httpx.Response:
        method = request.url.path.rsplit("/", 1)[-1]
        methods.append(method)
        match method:
            case "Session.StartSession":
                body = {"PxgRetVal": "incident-session"}
            case "HostGroup.FindIncidents":
                body = {"PxgRetVal": 1 if cursor_error else 0, "strAccessor": "incident-queue"}
            case "ChunkAccessor.GetItemsChunk":
                assert cursor_error
                return httpx.Response(200, json={"PxgError": {"code": 123}})
            case "ChunkAccessor.Release":
                assert json.loads(request.content) == {"strAccessor": "incident-queue"}
                body = {}
            case "Session.EndSession":
                body = {}
            case _:
                pytest.fail(f"Unexpected KSC method {method}")
        return httpx.Response(200, json=body)

    async with mcp_client(backend) as client:
        result = await rpc(
            client,
            "tools/call",
            {
                "name": tool_name,
                "arguments": {
                    "query": {
                        "start_time": "2026-12-17T00:00:00Z",
                        "end_time": "2026-12-18T00:00:00Z",
                    }
                },
            },
        )
        if not cursor_error and tool_name == "export_incidents":
            download = await client.get(result["structuredContent"]["download_url"])
            assert download.status_code == 200
            workbook = load_workbook(BytesIO(download.content), read_only=True)
            try:
                assert len(list(workbook["Инциденты"].values)) == 1
                assert any(
                    row[:2] == ("Выгружено инцидентов", 0) for row in workbook["Сводка"].values
                )
            finally:
                workbook.close()
    assert methods[-2:] == ["ChunkAccessor.Release", "Session.EndSession"]
    if cursor_error:
        assert result["isError"]
        assert "KSC error 123" in result["content"][0]["text"]
    else:
        assert "ChunkAccessor.GetItemsChunk" not in methods
        selection = result["structuredContent"]
        assert selection["total"] == 0
        assert selection["returned_count"] == 0
        assert selection["next_offset"] is None
        if tool_name == "list_incidents":
            assert selection["items"] == []


def detection_backend(
    rows: list[dict[str, Any]],
    methods: list[str],
    check_request: Callable[[dict[str, Any]], None] | None = None,
) -> Callable[[httpx.Request], httpx.Response]:
    def backend(request: httpx.Request) -> httpx.Response:
        method = request.url.path.rsplit("/", 1)[-1]
        methods.append(method)
        payload = json.loads(request.content)
        match method:
            case "Session.StartSession":
                body = {"PxgRetVal": "detection-session"}
            case "SrvView.ResetIterator":
                assert payload["wstrViewName"] == "RptViractSrvViewName"
                if check_request:
                    check_request(payload)
                body = {"wstrIteratorId": "detections"}
            case "SrvView.GetRecordCount":
                body = {"PxgRetVal": len(rows)}
            case "SrvView.GetRecordRange":
                assert payload["wstrIteratorId"] == "detections"
                body = {
                    "pRecords": {
                        "KLCSP_ITERATOR_ARRAY": [
                            {"type": "params", "value": row}
                            for row in rows[payload["nStart"] : payload["nEnd"] + 1]
                        ]
                    }
                }
            case "SrvView.ReleaseIterator" | "Session.EndSession":
                body = {}
            case _:
                pytest.fail(f"Unexpected KSC method {method}")
        return httpx.Response(200, json=body)

    return backend


@pytest.mark.anyio
async def test_detection_report_correlates_events_and_deduplicates_source_rows() -> None:
    query = {
        "start_time": "2026-12-17T03:00:00+03:00",
        "end_time": "2026-12-18T00:00:00Z",
        "host_id": "host-a",
        "group_id": 7,
    }
    timestamp = {"type": "datetime", "value": "2026-12-17T09:00:00Z"}

    def detection(event_id: int) -> dict[str, Any]:
        return {
            "nEventVirus": {"type": "long", "value": event_id},
            "tmVirusFoundTime": timestamp,
            "sHostId": "host-a",
            "sHostDisplName": "srv-a",
            "nGroupId": 7,
            "sGroupName": "Servers",
            "sProductName": "KES",
            "sVirusName": "Test.Threat",
            "nEDetectionType": 61,
            "sObject": "sample.exe",
            "nVServer": 0,
        }

    cured = {
        **detection(9007199254740993),
        "nEventResult": {"type": "long", "value": 9007199254740998},
        "sResultEvent": "GNRL_EV_OBJECT_CURED",
        "nEViractResult": 1,
        "sAction": "Cured",
    }
    rows = [
        cured,
        cured,
        {key: value for key, value in cured.items() if key != "nVServer"},
        {
            **detection(9007199254740994),
            "nEventResult": {"type": "long", "value": 0},
            "nEViractResult": 0,
        },
        {key: value for key, value in detection(9007199254740995).items() if key != "sVirusName"},
        {
            **detection(9007199254740996),
            "nEventResult": {"type": "long", "value": 501},
            "nEViractResult": 4,
            "sResultEvent": "GNRL_EV_OBJECT_REPORTED",
        },
        {
            **detection(9007199254740996),
            "nEventResult": {"type": "long", "value": 502},
            "nEViractResult": 5,
            "sResultEvent": "GNRL_EV_OBJECT_BLOCKED",
        },
        {**detection(9007199254740997), "nEventResult": {"type": "long", "value": 503}},
        {key: value for key, value in detection(9007199254740998).items() if key != "nEventVirus"},
    ]
    methods = []

    def check_request(payload: dict[str, Any]) -> None:
        assert payload["wstrFilter"] == (
            '(&(|(tmVirusFoundTime=T"2026-12-17 00:00:00")'
            '(tmVirusFoundTime>T"2026-12-17 00:00:00"))'
            '(tmVirusFoundTime<T"2026-12-18 00:00:00")'
            '(sHostId="host-a")(nGroupId=7))'
        )
        assert payload["pParams"]["EDetectionTypeLoc"]["type"] == "params"
        assert set(payload["pParams"]["EViractResultLoc"]["value"]) == set("012345")
        assert set(payload["pParams"]) == {
            "EDetectionTypeLoc",
            "EDetectionEngineLoc",
            "EDetectionMethodLoc",
            "EViractResultLoc",
        }
        assert "sAccount" not in payload["vecFieldsToReturn"]

    backend = detection_backend(rows, methods, check_request)
    async with mcp_client(backend) as client:
        response = await rpc(
            client,
            "tools/call",
            {"name": "report_detections", "arguments": {"query": query, "limit": 2}},
        )
        first = response["structuredContent"]
        response = await rpc(
            client,
            "tools/call",
            {
                "name": "report_detections",
                "arguments": {"query": query, "offset": first["next_offset"], "limit": 4},
            },
        )
        second = response["structuredContent"]
        response = await rpc(
            client,
            "tools/call",
            {
                "name": "report_detections",
                "arguments": {"query": {**query, "outcomes": ["unresolved", "source_unavailable"]}},
            },
        )
        filtered = response["structuredContent"]
        response = await rpc(
            client,
            "tools/call",
            {
                "name": "report_detections",
                "arguments": {"query": {**query, "outcomes": ["blocked"]}},
            },
        )
        blocked = response["structuredContent"]

    assert first["source_total_rows"] == 9
    assert first["unfiltered_records"] == 6
    assert first["total"] == 6
    assert first["next_offset"] == 2
    assert first["summary"]["identified_detections"] == 5
    assert first["summary"]["unidentified_rows"] == 1
    counts = first["summary"]["outcomes"]
    assert sum(counts.values()) == 6
    assert counts["cured"] == counts["unresolved"] == counts["multiple_results"] == 1
    assert counts["source_unavailable"] == 2
    assert counts["unknown_result"] == 1
    first_detection = first["items"][0]
    assert first_detection["detection_event_id"] == "9007199254740993"
    assert first_detection["detection_name"] == "Test.Threat"
    assert first_detection["detection_type"] == "trojan"
    assert first_detection["host_id"] == "host-a"
    assert first_detection["source_rows"] == 3
    assert len(first_detection["processing_results"]) == 1
    assert first_detection["processing_results"][0]["result_event_id"] == "9007199254740998"
    assert first["items"][1]["outcome"] == "unresolved"
    assert second["summary"] == first["summary"]
    assert second["next_offset"] is None
    assert second["items"][0]["outcome"] == "source_unavailable"
    assert second["items"][0]["detection_name"] is None
    assert second["items"][1]["outcome"] == "multiple_results"
    assert [r["outcome"] for r in second["items"][1]["processing_results"]] == [
        "reported",
        "blocked",
    ]
    assert second["items"][2]["outcome"] == "unknown_result"
    assert second["items"][3]["detection_event_id"] is None
    assert filtered["total"] == 3
    assert sum(filtered["summary"]["outcomes"].values()) == 3
    assert blocked["items"] == [second["items"][1]]
    assert blocked["summary"]["outcomes"]["multiple_results"] == 1
    assert methods.count("SrvView.ReleaseIterator") == 4


@pytest.mark.anyio
async def test_detection_export_matches_summary_and_preserves_distinct_result_events() -> None:
    base = {
        "tmVirusFoundTime": {"type": "datetime", "value": "2026-12-17T09:00:00Z"},
        "sHostId": "host-a",
        "sHostDisplName": "srv-a",
        "nVServer": 0,
        "sProductName": "KES",
        "sVirusName": "=1+1",
        "nEDetectionType": 60,
    }
    deleted = {
        **base,
        "nEventVirus": {"type": "long", "value": 9007199254740993},
        "nEventResult": {"type": "long", "value": 9007199254740998},
        "nEViractResult": 2,
        "sResultEvent": "GNRL_EV_OBJECT_DELETED",
    }
    rows = [
        deleted,
        deleted,
        {
            **base,
            "nEventVirus": {"type": "long", "value": 9007199254740994},
            "nEventResult": {"type": "long", "value": 0},
        },
        {
            **base,
            "nEventVirus": {"type": "long", "value": 9007199254740995},
            "nEventResult": {"type": "long", "value": 32},
            "nEViractResult": 1,
        },
    ]
    methods = []

    backend = detection_backend(rows, methods)
    async with mcp_client(backend, base_url="https://mcp.example.org") as client:
        result = await rpc(
            client,
            "tools/call",
            {
                "name": "export_detections",
                "arguments": {
                    "query": {
                        "start_time": "2026-12-17T00:00:00Z",
                        "end_time": "2026-12-18T00:00:00Z",
                        "outcomes": ["deleted", "unresolved"],
                    }
                },
            },
        )
        export = result["structuredContent"]
        response = await client.get(export["download_url"])

    assert response.status_code == 200
    assert response.headers["Content-Disposition"] == 'attachment; filename="ksc-detections.xlsx"'
    assert methods.count("SrvView.ResetIterator") == 1
    assert methods[-2:] == ["SrvView.ReleaseIterator", "Session.EndSession"]
    report = export["report"]
    assert report["source_total_rows"] == 4
    assert report["unfiltered_records"] == 3
    assert report["total"] == 2
    assert report["summary"]["source_rows"] == 3
    assert report["summary"]["outcomes"]["deleted"] == 1
    assert report["summary"]["outcomes"]["unresolved"] == 1
    workbook = load_workbook(BytesIO(response.content), read_only=True)
    try:
        assert workbook.sheetnames == ["Сводка", "Детекты", "Результаты обработки"]
        summary = list(workbook["Сводка"].values)
        assert any(row[:2] == ("Начало периода (UTC)", "2026-12-17T00:00:00Z") for row in summary)
        assert any(row[:2] == ("Строк источника по данным KSC", 4) for row in summary)
        assert any(row[:2] == ("Детектов с ID", 2) for row in summary)
        assert any(row[:2] == ("deleted", 1) for row in summary)
        sheet = workbook["Детекты"]
        header = next(sheet.values)
        records = list(sheet.iter_rows(min_row=2))
        assert len(records) == 2
        assert [row[header.index("Результатов обработки")].value for row in records] == [1, 0]
        id_cell = records[0][header.index("ID события обнаружения")]
        assert id_cell.value == "9007199254740993"
        assert id_cell.data_type == "s"
        detection_name = records[0][header.index("Имя детекта")]
        assert detection_name.value == "=1+1"
        assert detection_name.data_type == "s"
        evidence = list(workbook["Результаты обработки"].values)
        assert len(evidence) == 3
        assert evidence[1][evidence[0].index("ID события обработки")] == "9007199254740998"
    finally:
        workbook.close()


@pytest.mark.anyio
@pytest.mark.parametrize("scenario", ["empty", "cursor_error", "source_limit"])
async def test_detection_report_handles_empty_failed_and_oversized_source(scenario: str) -> None:
    methods = []

    def backend(request: httpx.Request) -> httpx.Response:
        method = request.url.path.rsplit("/", 1)[-1]
        methods.append(method)
        match method:
            case "Session.StartSession":
                body = {"PxgRetVal": "detection-session"}
            case "SrvView.ResetIterator":
                body = {"wstrIteratorId": "detections"}
            case "SrvView.GetRecordCount":
                total = {"empty": 0, "cursor_error": 1, "source_limit": 20001}[scenario]
                body = {"PxgRetVal": total}
            case "SrvView.GetRecordRange":
                assert scenario == "cursor_error"
                return httpx.Response(200, json={"PxgError": {"code": 123}})
            case "SrvView.ReleaseIterator" | "Session.EndSession":
                body = {}
            case _:
                pytest.fail(f"Unexpected KSC method {method}")
        return httpx.Response(200, json=body)

    async with mcp_client(backend) as client:
        result = await rpc(
            client,
            "tools/call",
            {
                "name": "report_detections",
                "arguments": {
                    "query": {
                        "start_time": "2026-12-17T00:00:00Z",
                        "end_time": "2026-12-18T00:00:00Z",
                    }
                },
            },
        )
    assert methods[-2:] == ["SrvView.ReleaseIterator", "Session.EndSession"]
    if scenario == "empty":
        report = result["structuredContent"]
        assert report["items"] == []
        assert report["total"] == 0
        assert report["source_total_rows"] == 0
        assert sum(report["summary"]["outcomes"].values()) == 0
        assert report["next_offset"] is None
    else:
        assert result["isError"]
        text = result["content"][0]["text"]
        if scenario == "cursor_error":
            assert "KSC error 123" in text
        else:
            assert "20001 source rows" in text and "20000 row limit" in text
    if scenario != "cursor_error":
        assert "SrvView.GetRecordRange" not in methods


@pytest.mark.anyio
async def test_detection_report_keeps_ambiguous_scopes_and_conflicting_results_separate() -> None:
    base = {
        "tmVirusFoundTime": {"type": "datetime", "value": "2026-12-17T09:00:00Z"},
        "sProductName": "KES",
        "sVirusName": "Test.Threat",
        "nEDetectionType": 60,
        "sHostId": "host-a",
    }

    def row(event: int, result: int, **fields: Any) -> dict[str, Any]:
        return {
            **base,
            "nEventVirus": {"type": "long", "value": event},
            "nEventResult": {"type": "long", "value": result},
            **fields,
        }

    rows = [
        row(7, 10, nVServer=0, sResultEvent="GNRL_EV_OBJECT_QUARANTINED", nEViractResult=0),
        row(7, 10, nVServer=2, nEViractResult=3),
        row(7, 10, nEViractResult=3),
        row(8, 11, nVServer=0, sResultEvent="GNRL_EV_OBJECT_CURED", nEViractResult=1),
        row(8, 11, nVServer=0, sResultEvent="GNRL_EV_OBJECT_NOTCURED", nEViractResult=3),
        row(9, 12, nVServer=0, sResultEvent="GNRL_EV_OBJECT_BLOCKED"),
        row(9, 0, nVServer=0),
        {**base, "nEventVirus": {"type": "long", "value": 9}, "nVServer": 0},
        row(10, 13, nVServer=0, sResultEvent="GNRL_EV_OBJECT_PASSED", nEViractResult=4),
        row(11, 0, nVServer=0),
        row(11, 14, sHostId="host-b", nEViractResult=1),
        row(12, 0, nVServer=0),
        row(12, 15, nVServer=0, sProductName="Other", nEViractResult=1),
    ]

    backend = detection_backend(rows, [])
    async with mcp_client(backend) as client:
        result = await rpc(
            client,
            "tools/call",
            {
                "name": "report_detections",
                "arguments": {
                    "query": {
                        "start_time": "2026-12-17T00:00:00Z",
                        "end_time": "2026-12-18T00:00:00Z",
                    }
                },
            },
        )
    report = result["structuredContent"]
    assert report["summary"]["identified_detections"] == 6
    assert report["summary"]["unidentified_rows"] == 4
    assert report["summary"]["affected_hosts"] == 2
    assert report["summary"]["records_without_host_scope"] == 2
    assert report["total"] == 10
    assert report["items"][0]["outcome"] == "quarantined"
    assert report["items"][1]["outcome"] == "not_cured"
    ambiguous = report["items"][2]
    assert ambiguous["identity_status"] == "ambiguous_virtual_server"
    assert ambiguous["outcome"] == "source_unavailable"
    conflict = report["items"][3]
    assert conflict["outcome"] == "conflicting_result"
    assert conflict["source_quality"] == "conflicting"
    assert len(conflict["processing_results"]) == 1
    assert conflict["processing_results"][0]["source_rows"] == 2
    assert report["items"][4]["outcome"] == "blocked"
    assert report["items"][4]["source_quality"] == "incomplete"
    assert len(report["items"][4]["processing_results"]) == 3
    assert report["items"][5]["outcome"] == "passed"
    assert report["items"][6]["outcome"] == "unresolved"
    assert report["items"][7]["identity_status"] == "ambiguous_virtual_server"
    assert report["items"][7]["host_id"] == "host-b"
    for item in report["items"][8:]:
        assert item["identity_status"] == "conflicting_context"
        assert item["outcome"] == "source_unavailable"
        assert item["source_quality"] == "conflicting"
        assert item["conflicting_fields"] == ["sProductName"]


@pytest.mark.anyio
async def test_linux_card_uses_kernel_pair_and_human_os_version() -> None:
    def backend(request: httpx.Request) -> httpx.Response:
        method = request.url.path.rsplit("/", 1)[-1]
        match method:
            case "Session.StartSession":
                body = {"PxgRetVal": "abc"}
            case "HostGroup.FindHosts":
                assert {
                    "KLHST_WKS_OS_VER_MAJOR",
                    "KLHST_WKS_OS_VER_MINOR",
                    "KLHST_WKS_PTYPE",
                } <= set(json.loads(request.content)["vecFieldsToReturn"])
                body = {"strAccessor": "hosts", "PxgRetVal": 1}
            case "ChunkAccessor.GetItemsChunk":
                host = {
                    "KLHST_WKS_HOSTNAME": "linux-id",
                    "KLHST_WKS_OS_NAME": "Linux",
                    "KLHST_WKS_PTYPE": 6,
                    "KLHST_WKS_OS_VER_MAJOR": 1284,
                    "KLHST_WKS_OS_VER_MINOR": 153,
                }
                body = {"pChunk": {"KLCSP_ITERATOR_ARRAY": [host]}}
            case "HostGroup.SS_Read":
                assert json.loads(request.content) == {
                    "strHostName": "linux-id",
                    "strType": "SS_PRODINFO",
                    "strProduct": ".core",
                    "strVersion": ".independent",
                    "strSection": "KLHINF",
                }
                body = {
                    "PxgRetVal": {
                        "OS Name": "Ubuntu",
                        "OS Version": "20.04 LTS",
                        "OS Directory": "private",
                    }
                }
            case "InventoryApi.GetHostInvProducts":
                body = {
                    "PxgRetVal": {
                        "GNRL_EA_PARAM_1": [
                            {"ProductID": "unnamed-product"},
                            {"DisplayName": "demoagent", "DisplayVersion": "1.3.0"},
                        ]
                    }
                }
            case "SrvView.ResetIterator":
                body = {"wstrIteratorId": "items"}
            case "SrvView.GetRecordCount":
                body = {"PxgRetVal": 0}
            case _:
                body = {"PxgRetVal": {}}
        return httpx.Response(200, json=body)

    async with mcp_client(backend) as client:
        result = await rpc(
            client, "tools/call", {"name": "get_host_card", "arguments": {"query": "linux-id"}}
        )
    host = result["structuredContent"]["card"]["host"]
    assert host.get("linux_kernel_version") == "5.4.0.153"
    card = result["structuredContent"]["card"]
    assert card["software_inventory_count"] == 2
    assert card["third_party_software_versions"]["viewer"] == [
        {"DisplayName": "demoagent", "DisplayVersion": "1.3.0"}
    ]
    assert host["os_name"] == "Ubuntu"
    assert host["os_version"] == "20.04 LTS"
    assert "private" not in str(result)


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("container", "expected"),
    [
        (
            {
                "GNRL_EA_PARAM_1": [
                    {
                        "type": "params",
                        "value": {
                            "DisplayName": "Example Viewer Pro",
                            "DisplayVersion": "3.4",
                            "UninstallString": "private",
                        },
                    }
                ]
            },
            "found",
        ),
        ({"KLEVP_EA_PARAM_1": [{"DisplayName": "Other"}]}, "not_found"),
        ({"GNRL_EA_PARAM_1": []}, "no_data"),
        ({"unexpected": [{"DisplayName": "private"}]}, "error"),
    ],
)
async def test_host_registry_coverage(container: dict[str, Any], expected: str) -> None:
    def backend(request: httpx.Request) -> httpx.Response:
        method = request.url.path.rsplit("/", 1)[-1]
        return httpx.Response(
            200, json={"PxgRetVal": "abc" if method == "Session.StartSession" else container}
        )

    async with mcp_client(backend) as client:
        result = await rpc(
            client,
            "tools/call",
            {"name": "list_host_software", "arguments": {"host_id": "host1", "query": "viewer"}},
        )
    assert "private" not in str(result)
    if expected == "error":
        assert result["isError"]
        return
    page = result["structuredContent"]
    assert page["total"] == int(expected == "found")
    assert page["inventory_status"] == expected
    assert page["source"] == "InventoryApi.GetHostInvProducts"
    assert page["host_id"] == "host1"
    assert page["scope"]["server_url"].startswith("https://ksc.example.org")
    assert page["inventory_count"] == int(expected != "no_data")
    if expected == "found":
        assert page["items"][0]["DisplayVersion"] == "3.4"


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("query", "names"),
    [
        ("Viewer", ["demoagent", "demoagent-1.3.0-linux.x86_64", "Endpoint Agent"]),
        ("demoagent.service", ["demoagent", "demoagent-1.3.0-linux.x86_64", "Endpoint Agent"]),
        ("demoagent", ["demoagent", "demoagent-1.3.0-linux.x86_64", "Endpoint Agent"]),
        ("Example Ltd", ["Some Agent"]),
        ("package-tools", ["Some Agent"]),
    ],
)
async def test_registry_linux_package_and_windows_publisher(query: str, names: list[str]) -> None:
    def backend(request: httpx.Request) -> httpx.Response:
        apps = [
            {"DisplayName": name, "DisplayVersion": "1.3.0"}
            for name in ("demoagent", "demoagent-1.3.0-linux.x86_64")
        ]
        apps.append({"DisplayName": "Endpoint Agent", "ProductID": "demoagent"})
        apps.append(
            {"DisplayName": "Some Agent", "Publisher": "Example Ltd", "ProductID": "package-tools"}
        )
        value = "abc" if request.url.path.endswith("StartSession") else {"GNRL_EA_PARAM_1": apps}
        return httpx.Response(200, json={"PxgRetVal": value})

    async with mcp_client(backend) as client:
        result = await rpc(
            client,
            "tools/call",
            {"name": "list_host_software", "arguments": {"host_id": "host1", "query": query}},
        )
    assert [row["DisplayName"] for row in result["structuredContent"]["items"]] == names


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("query", "filename"), [("demoagent.service", "demoagent"), ("WinSvc", "WinSvc.exe")]
)
async def test_service_binary_search_scopes_file_evidence_to_host(
    query: str, filename: str
) -> None:
    released = []

    def backend(request: httpx.Request) -> httpx.Response:
        method = request.url.path.rsplit("/", 1)[-1]
        payload = json.loads(request.content)
        match method:
            case "Session.StartSession":
                body = {"PxgRetVal": "abc"}
            case "SrvView.ResetIterator":
                assert payload["wstrViewName"] == "ACHostExeFilesSrvViewName"
                assert payload["wstrFilter"].startswith('(&(HOST_NAME="id-1")(|')
                assert (
                    f'(FILE_NONEMPTY_NAME="*{query.removesuffix(".service")}*")'
                    in payload["wstrFilter"]
                )
                assert "FILE_PATH" not in payload["vecFieldsToReturn"]
                body = {"wstrIteratorId": "files"}
            case "SrvView.GetRecordCount":
                body = {"PxgRetVal": 2}
            case "SrvView.GetRecordRange":
                assert payload["nStart"] == payload["nEnd"] == 0
                row = {
                    "FILE_NONEMPTY_NAME": filename,
                    "FILE_VERSIONRAW": "1.0",
                    "PRODUCT_VERSIONRAW": "2.0",
                    "LAST_START_TIME": {"type": "datetime", "value": "2026-10-10T00:00:00Z"},
                    "FILE_PATH": "private",
                }
                body = {"pRecords": {"KLCSP_ITERATOR_ARRAY": [row]}}
            case "SrvView.ReleaseIterator":
                released.append(payload["wstrIteratorId"])
                body = {}
            case "Session.EndSession":
                body = {}
            case _:
                pytest.fail(method)
        return httpx.Response(200, json=body)

    async with mcp_client(backend) as client:
        result = await rpc(
            client,
            "tools/call",
            {
                "name": "search_host_executables",
                "arguments": {"host_id": "id-1", "query": query, "limit": 1},
            },
        )
    page = result["structuredContent"]
    assert page["next_offset"] == 1
    assert page["items"] == [
        {
            "FILE_NONEMPTY_NAME": filename,
            "FILE_VERSIONRAW": "1.0",
            "PRODUCT_VERSIONRAW": "2.0",
            "LAST_START_TIME": "2026-10-10T00:00:00Z",
        }
    ]
    assert page["service_state"] == "unavailable"
    assert page["source"] == "ACHostExeFilesSrvViewName"
    assert page["host_id"] == "id-1"
    assert page["coverage"] == "unknown"
    assert page["scope"]["server_url"].startswith("https://ksc.example.org")
    assert released == ["files"]


def vulnerability_backend(
    rows: list[dict[str, Any]],
    calls: list[dict[str, Any]],
    *,
    direct: bool = False,
    fail: bool = False,
) -> Callable[[httpx.Request], httpx.Response]:
    hosts = [
        {"KLHST_WKS_HOSTNAME": "a", "KLHST_WKS_GROUPID": 7, "grp_full_name": "Lab"},
        {"KLHST_WKS_HOSTNAME": "b", "KLHST_WKS_GROUPID": 8, "grp_full_name": "Lab/Linux"},
        {"KLHST_WKS_HOSTNAME": "c", "KLHST_WKS_GROUPID": 8, "grp_full_name": "Lab/Linux"},
    ]
    if direct:
        hosts = hosts[:1]

    def backend(request: httpx.Request) -> httpx.Response:
        method = request.url.path.rsplit("/", 1)[-1]
        data = json.loads(request.content)
        match method:
            case "Session.StartSession":
                body = {"PxgRetVal": "session"}
            case "HostGroup.GetGroupInfoEx":
                assert data["nGroupId"] == 7
                body = {"PxgRetVal": {"grp_full_name": "Lab"}}
            case "HostGroup.FindHosts":
                assert data["wstrFilter"] == (
                    "(KLHST_WKS_GROUPID=7)"
                    if direct
                    else "(|(KLHST_WKS_GROUPID=7)(KLHST_WKS_GROUPID_GP=7))"
                )
                body = {"strAccessor": "hosts", "PxgRetVal": len(hosts)}
            case "ChunkAccessor.GetItemsChunk":
                body = {"pChunk": {"KLCSP_ITERATOR_ARRAY": hosts}}
            case "SrvView.ResetIterator":
                assert data["wstrViewName"] == "v_vapm_vulnerability"
                assert all(
                    f'(KLHST_WKS_HOSTNAME="{h["KLHST_WKS_HOSTNAME"]}")' in data["wstrFilter"]
                    for h in hosts
                )
                calls.append(data)
                body = {"wstrIteratorId": "findings"}
            case "SrvView.GetRecordCount":
                body = {"PxgRetVal": len(rows)}
            case "SrvView.GetRecordRange":
                if fail:
                    return httpx.Response(403)
                body = {
                    "pRecords": {
                        "KLCSP_ITERATOR_ARRAY": [
                            {
                                "type": "params",
                                "value": {
                                    k: v
                                    for k, v in row.items()
                                    if k in calls[-1]["vecFieldsToReturn"]
                                },
                            }
                            for row in rows[data["nStart"] : data["nEnd"] + 1]
                        ]
                    }
                }
            case "SrvView.ReleaseIterator":
                calls[-1]["released"] = True
                body = {}
            case "ChunkAccessor.Release" | "Session.EndSession":
                body = {}
            case _:
                pytest.fail(method)
        return httpx.Response(200, json=body)

    return backend


@pytest.fixture
def vulnerability_rows() -> list[dict[str, Any]]:
    base = {
        "KLHST_WKS_HOSTNAME": "a",
        "nVulnInstId": 11,
        "strVulnInstId": "uid11",
        "strCVE": "CVE-2025-1234",
        "SeverityRating": 4,
        "DetectionTime": {"type": "datetime", "value": "2026-10-10T00:00:00Z"},
        "LocalizeProductName": "=Component",
        "ProductVersion": "001.04",
        "bFixAssigned": True,
        "nAssignedTaskId": 72,
        "nPatchDbId": 3,
    }
    return [
        base,
        base,
        {**base, "nPatchDbId": 4},
        {
            **base,
            "KLHST_WKS_HOSTNAME": "b",
            "nVulnInstId": 12,
            "strVulnInstId": "uid12",
            "bFixAssigned": False,
            "nAssignedTaskId": None,
            "SeverityRating": 2,
        },
    ]


@pytest.mark.anyio
async def test_group_vulnerabilities_deduplicate_patch_rows_and_page_findings(
    vulnerability_rows: list[dict[str, Any]],
) -> None:
    calls = []
    async with mcp_client(vulnerability_backend(vulnerability_rows, calls)) as client:
        pages = []
        for offset in (0, 1):
            result = await rpc(
                client,
                "tools/call",
                {
                    "name": "report_group_vulnerabilities",
                    "arguments": {"group_id": 7, "limit": 1, "offset": offset},
                },
            )
            pages.append(result["structuredContent"])
    first, second = pages
    assert first["summary"] == second["summary"]
    assert first["total"] == 2 and first["next_offset"] == 1 and second["next_offset"] is None
    summary = first["summary"]
    assert (summary["unique_cves"], summary["unique_findings"], summary["affected_hosts"]) == (
        1,
        2,
        2,
    )
    assert summary["fix_assignment"] == {"assigned": 1, "unassigned": 1, "unknown": 0}
    assert first["by_cve"] == [{"cve": "CVE-2025-1234", "findings": 2, "affected_hosts": 2}]
    assert first["coverage"]["total_hosts"] == 3
    assert first["coverage"]["hosts_without_rows"] == 1
    item = first["items"][0]
    assert item["host_id"] == "a" and item["instance_id"] == 11
    assert item["component"] == "=Component" and item["version"] == "001.04"
    assert item["severity"] == "critical" and item["detected_at"] == "2026-10-10T00:00:00Z"
    assert item["patch_ids"] == [3, 4] and item["assigned_tasks"] == [
        {"task_id": 72, "partly_assigned": None}
    ]
    assert second["items"][0]["group_path"] == "Lab/Linux"
    assert all("(!(tmDisappear))" in call["wstrFilter"] and call["released"] for call in calls)


@pytest.mark.anyio
async def test_group_vulnerabilities_filter_history_by_exact_cve_and_ksc_severity(
    vulnerability_rows: list[dict[str, Any]],
) -> None:
    base = {
        **vulnerability_rows[0],
        "tmDisappear": {"type": "datetime", "value": "2026-12-01T10:00:00Z"},
    }
    rows = [
        base,
        {**base, "strCVE": "CVE-2025-7890", "nPatchDbId": 4},
        {**base, "nVulnInstId": 12, "strVulnInstId": "uid12", "strCVE": "CVE-2025-12345"},
        {**base, "nVulnInstId": 13, "strVulnInstId": "uid13", "SeverityRating": 1},
    ]
    calls = []
    args = {
        "group_id": 7,
        "include_subgroups": False,
        "filters": {"state": "historical", "cve": "cve-2025-1234", "severity": 4},
    }
    async with mcp_client(vulnerability_backend(rows, calls, direct=True)) as client:
        result = await rpc(
            client, "tools/call", {"name": "report_group_vulnerabilities", "arguments": args}
        )
        for invalid in ({"severity": 3}, {"cve": "*"}, {"state": "patched"}):
            error = await rpc(
                client,
                "tools/call",
                {"name": "report_group_vulnerabilities", "arguments": {**args, "filters": invalid}},
            )
            assert error["isError"]
    report = result["structuredContent"]
    assert report["total"] == 1 and report["summary"]["historical"] == 1
    assert report["summary"]["current"] == 0 and report["summary"]["unique_cves"] == 2
    assert report["items"][0]["cves"] == ["CVE-2025-1234", "CVE-2025-7890"]
    assert report["items"][0]["disappeared_at"] == "2026-12-01T10:00:00Z"
    assert report["items"][0]["patch_ids"] == [3, 4]
    assert len(calls) == 1 and "(tmDisappear)" in calls[0]["wstrFilter"]
    assert "(!(tmDisappear))" not in calls[0]["wstrFilter"]


@pytest.mark.anyio
async def test_group_vulnerabilities_keep_missing_fields_separate_from_failures(
    vulnerability_rows: list[dict[str, Any]],
) -> None:
    base = vulnerability_rows[0]
    rows = [
        base,
        {**base, "nVulnInstId": None, "bFixAssigned": False, "nPatchDbId": 4},
        {
            "KLHST_WKS_HOSTNAME": "b",
            "strVulnInstId": "only-uid",
            "tmDisappear": "2026-12-01T10:00:00Z",
        },
        {"KLHST_WKS_HOSTNAME": "c", "SeverityRating": 1, "strCVE": "CVE-2025-6789"},
        {"nVulnInstId": 13},
        {"KLHST_WKS_HOSTNAME": "foreign", "nVulnInstId": 16},
    ]
    calls = []
    request = {
        "name": "report_group_vulnerabilities",
        "arguments": {"group_id": 7, "filters": {"state": "all"}},
    }
    async with mcp_client(vulnerability_backend(rows, calls)) as client:
        result = await rpc(client, "tools/call", request)
    report = result["structuredContent"]
    assert report["total"] == 2
    assert report["summary"]["current"] == report["summary"]["historical"] == 1
    assert report["summary"]["without_cve"] == 1
    assert report["summary"]["fix_assignment"]["unknown"] == 2
    assert report["coverage"]["unidentified_rows"] == 1
    assert report["coverage"]["unmatched_host_rows"] == 2
    assert report["coverage"]["error_hosts"] == 0
    assert report["coverage"]["partial"]
    assert report["items"][0]["conflicting_fields"] == ["bFixAssigned"]
    assert report["items"][0]["patch_ids"] == [3, 4]
    assert report["items"][1]["severity"] == "unknown"
    assert "strCVE" in report["items"][1]["missing_fields"]
    assert "foreign" not in str(report)
    assert "tmDisappear" not in calls[0]["wstrFilter"]
    async with mcp_client(vulnerability_backend(rows, calls, fail=True)) as client:
        result = await rpc(client, "tools/call", request)
    report = result["structuredContent"]
    assert report["coverage"]["partial"] and report["coverage"]["error_hosts"] == 3
    assert report["coverage"]["hosts_without_rows"] == 0
    assert report["coverage"]["error_host_ids"] == ["a", "b", "c"]
    assert all(call["released"] for call in calls)


@pytest.mark.anyio
async def test_export_group_vulnerabilities_uses_one_scan_for_preview_and_full_workbook(
    vulnerability_rows: list[dict[str, Any]],
) -> None:
    rows = [
        {
            **vulnerability_rows[0],
            "nVulnInstId": i,
            "strVulnInstId": f"uid{i}",
            "strCVE": f"CVE-2025-{1000 + i}",
        }
        for i in range(1, 28)
    ]
    rows.extend([{**rows[0], "nPatchDbId": 5}, vulnerability_rows[-1]])
    calls = []
    async with mcp_client(vulnerability_backend(rows, calls)) as client:
        result = await rpc(
            client,
            "tools/call",
            {
                "name": "export_group_vulnerabilities",
                "arguments": {"group_id": 7, "filters": {"severity": 4}},
            },
        )
        export = result["structuredContent"]
        response = await client.get(export["download_url"])
    report = export["report"]
    assert report["summary"]["unique_cves"] == report["total"] == 27
    assert len(report["items"]) == 25 and report["next_offset"] == 25
    assert len(calls) == 1 and calls[0]["released"]
    assert response.status_code == 200
    book = load_workbook(BytesIO(response.content), read_only=True)
    try:
        summary = dict(book["Сводка"].values)
        assert summary["Уникальных находок"] == summary["Уникальных CVE"] == 27
        assert summary["Затронуто хостов"] == 1
        assert summary["Назначено исправление"] == 27
        assert len(list(book["CVE"].values)) == 28
        header, *records = book["Находки"].iter_rows()
        columns = [cell.value for cell in header]
        assert len(records) == 27
        assert records[0][columns.index("ID исправлений")].value == "3, 5"
        component = records[0][columns.index("Компонент")]
        assert component.value == "=Component" and component.data_type == "s"
        assert records[0][columns.index("Версия")].value == "001.04"
    finally:
        book.close()


@pytest.mark.anyio
async def test_group_vulnerabilities_missing_filter_fields_are_not_negative_results(
    vulnerability_rows: list[dict[str, Any]],
) -> None:
    base = vulnerability_rows[0]
    rows = [
        base,
        {"KLHST_WKS_HOSTNAME": "b", "nVulnInstId": 14},
        {**base, "nVulnInstId": 15, "strVulnInstId": "uid15", "SeverityRating": 1},
    ]
    async with mcp_client(vulnerability_backend(rows, [])) as client:
        result = await rpc(
            client,
            "tools/call",
            {
                "name": "report_group_vulnerabilities",
                "arguments": {"group_id": 7, "filters": {"severity": 4, "cve": "CVE-2025-1234"}},
            },
        )
        invalid = await rpc(
            client,
            "tools/call",
            {
                "name": "report_group_vulnerabilities",
                "arguments": {"group_id": 7, "filters": {"severity": True}},
            },
        )
    report = result["structuredContent"]
    assert report["total"] == 1
    assert report["coverage"]["unassessable_findings"] == 1
    assert report["coverage"]["partial"]
    assert invalid["isError"]


@pytest.mark.anyio
async def test_group_vulnerabilities_does_not_publish_truncated_totals() -> None:
    calls = []
    normal = vulnerability_backend([], calls)

    def oversized(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("GetRecordCount"):
            return httpx.Response(200, json={"PxgRetVal": 50001})
        assert not request.url.path.endswith("GetRecordRange")
        return normal(request)

    async with mcp_client(oversized) as client:
        result = await rpc(
            client,
            "tools/call",
            {"name": "report_group_vulnerabilities", "arguments": {"group_id": 7}},
        )
    assert result["isError"] and "50000" in result["content"][0]["text"]
    assert calls[0]["released"]


@pytest.mark.anyio
async def test_group_vulnerabilities_keeps_healthy_batches_and_exports_failed_host_ids(
    vulnerability_rows: list[dict[str, Any]],
) -> None:
    calls = []
    normal = vulnerability_backend(vulnerability_rows, calls)
    hosts = [{"KLHST_WKS_HOSTNAME": f"host-{i:02}", "KLHST_WKS_GROUPID": 7} for i in range(51)]
    hosts[-1]["KLHST_WKS_LAST_NAGENT_CONNECTED"] = "2026-12-17T17:00:00Z"

    def backend(request: httpx.Request) -> httpx.Response:
        method = request.url.path.rsplit("/", 1)[-1]
        data = json.loads(request.content)
        match method:
            case "HostGroup.FindHosts":
                body = {"strAccessor": "hosts", "PxgRetVal": 51}
            case "ChunkAccessor.GetItemsChunk":
                body = {"pChunk": {"KLCSP_ITERATOR_ARRAY": hosts}}
            case "SrvView.ResetIterator":
                calls.append(data)
                size = 50 if len(calls) == 1 else 1
                assert data["wstrFilter"].count("(KLHST_WKS_HOSTNAME=") == size
                if size == 50:
                    return httpx.Response(403)
                assert '(KLHST_WKS_HOSTNAME="host-50")' in data["wstrFilter"]
                body = {"wstrIteratorId": "findings"}
            case "SrvView.GetRecordCount":
                body = {"PxgRetVal": 1}
            case "SrvView.GetRecordRange":
                row = {**vulnerability_rows[0], "KLHST_WKS_HOSTNAME": "host-50"}
                body = {"pRecords": {"KLCSP_ITERATOR_ARRAY": [row]}}
            case _:
                return normal(request)
        return httpx.Response(200, json=body)

    async with mcp_client(backend) as client:
        result = await rpc(
            client,
            "tools/call",
            {"name": "export_group_vulnerabilities", "arguments": {"group_id": 7}},
        )
        export = result["structuredContent"]
        response = await client.get(export["download_url"])
    report = export["report"]
    assert report["coverage"]["error_hosts"] == 50
    assert len(report["coverage"]["error_host_ids"]) == 25
    assert report["coverage"]["partial"] and report["total"] == 1
    assert report["items"][0]["group_path"] == "Lab"
    assert report["items"][0]["last_agent_connection"] == "2026-12-17T17:00:00Z"
    book = load_workbook(BytesIO(response.content), read_only=True)
    try:
        assert len(list(book["Ошибки чтения"].values)) == 51
        assert dict(book["Сводка"].values)["Неполная выборка"] == "Да"
    finally:
        book.close()


@pytest.mark.anyio
async def test_group_vulnerabilities_flags_conflicting_and_malformed_disappearance_dates(
    vulnerability_rows: list[dict[str, Any]],
) -> None:
    base = vulnerability_rows[0]
    rows = [
        {**base, "tmDisappear": "2026-10-12T00:00:00Z"},
        {**base, "tmDisappear": "2026-11-02T00:00:00Z"},
        {**vulnerability_rows[-1], "tmDisappear": "unreadable"},
        {**base, "KLHST_WKS_HOSTNAME": "c"},
        {**base, "KLHST_WKS_HOSTNAME": "c", "tmDisappear": "2026-10-12T00:00:00Z"},
    ]
    async with mcp_client(vulnerability_backend(rows, [])) as client:
        for state in ("all", "historical"):
            result = await rpc(
                client,
                "tools/call",
                {
                    "name": "report_group_vulnerabilities",
                    "arguments": {"group_id": 7, "filters": {"state": state}},
                },
            )
            report = result["structuredContent"]
            assert report["items"][0]["conflicting_fields"] == ["tmDisappear"]
            assert report["items"][0]["disappeared_at"] is None
            assert report["summary"]["historical"] == 1
            if state == "all":
                assert report["items"][1]["state"] == "unknown"
                assert report["items"][2]["state"] == "unknown"
                assert report["items"][2]["conflicting_fields"] == ["tmDisappear"]
                assert report["summary"]["unknown_state"] == 2
                assert report["summary"]["incomplete_findings"] == 3
            else:
                assert report["total"] == 1
                assert report["coverage"]["unassessable_findings"] == 2


@pytest.mark.anyio
async def test_group_vulnerabilities_stable_uid_pages_and_partial_task_coverage(
    vulnerability_rows: list[dict[str, Any]],
) -> None:
    base = {**vulnerability_rows[0], "nVulnInstId": None, "bIsTaskAssignedPartly": True}
    rows = [{**base, "strVulnInstId": uid} for uid in ("X", "Y")]
    items = []
    async with mcp_client(vulnerability_backend(rows, [])) as client:
        for offset in [0, 1]:
            result = await rpc(
                client,
                "tools/call",
                {
                    "name": "report_group_vulnerabilities",
                    "arguments": {"group_id": 7, "limit": 1, "offset": offset},
                },
            )
            items.extend(result["structuredContent"]["items"])
            rows.reverse()
    assert [item["instance_uid"] for item in items] == ["X", "Y"]
    assert items[0]["assigned_tasks"] == [{"task_id": 72, "partly_assigned": True}]
    assert items[0]["fix_assigned"] is True


@pytest.mark.anyio
async def test_export_group_vulnerabilities_keeps_oversized_patch_lists(
    vulnerability_rows: list[dict[str, Any]],
) -> None:
    rows = [{**vulnerability_rows[0], "nPatchDbId": i} for i in range(1, 6001)]
    async with mcp_client(vulnerability_backend(rows, [])) as client:
        result = await rpc(
            client,
            "tools/call",
            {"name": "export_group_vulnerabilities", "arguments": {"group_id": 7}},
        )
        assert not result.get("isError")
        response = await client.get(result["structuredContent"]["download_url"])
    book = load_workbook(BytesIO(response.content), read_only=True)
    try:
        header, record = list(book["Находки"].values)
        assert record[header.index("ID исправлений")] == "См. лист «Продолжение»"
        _, *parts = book["Продолжение"].values
        assert all(row[:2] == (2, "ID исправлений") for row in parts)
        ids = "".join(row[3] for row in parts).split(", ")
        assert len(ids) == 6000 and ids[0] == "1" and ids[-1] == "6000"
    finally:
        book.close()


@pytest.mark.anyio
async def test_patch_status_report_and_export_use_documented_evidence(
    vulnerability_rows: list[dict[str, Any]],
) -> None:
    base = vulnerability_rows[0]
    rows = [
        {
            **base,
            "nVulnHstPatchId": i,
            "nPatchDbId": i,
            "nVulnHstPatchInstallState": code,
            "tmVulnHstPatchTimestamp": "2026-12-01T10:00:00Z",
        }
        for i, code in enumerate((3, 4, 5, 6, 7, 0), 1)
    ]
    rows += [
        rows[0],
        {**vulnerability_rows[-1], "nPatchDbId": 10},
        {**vulnerability_rows[-1], "nPatchDbId": 11},
    ]
    async with mcp_client(vulnerability_backend(rows, [])) as client:
        args = {"group_id": 7}
        result = await rpc(
            client, "tools/call", {"name": "report_group_patch_status", "arguments": args}
        )
        report = result["structuredContent"]
        assert report["summary"]["by_installation_state"] == {
            "assigned": 1,
            "installing": 1,
            "installed": 1,
            "failed": 1,
            "reboot_required": 1,
            "unknown": 1,
            "missing_link": 2,
        }
        assert report["summary"]["findings"] == 2
        assert [p["patch_id"] for p in report["items"][1]["patches"]] == [10, 11]
        assert report["items"][0]["agent_contact_quality"] == "unknown"
        assert report["items"][0]["fix_assigned"] is True
        assert report["items"][0]["patches"][0]["observed_at"] == "2026-12-01T10:00:00Z"
        filtered = await rpc(
            client,
            "tools/call",
            {
                "name": "export_group_patch_status",
                "arguments": {**args, "filters": {"installation_state": "failed"}},
            },
        )
        export = filtered["structuredContent"]
        assert export["report"]["summary"]["findings"] == 1
        assert export["report"]["coverage"]["partial"]
        assert export["report"]["coverage"]["unassessable_findings"] == 2
        assert export["report"]["items"][0]["patch_ids"] == [4]
        response = await client.get(export["download_url"])
    book = load_workbook(BytesIO(response.content), read_only=True)
    try:
        assert len(list(book["Исправления"].values)) == 2
        assert dict(book["Сводка"].values)["failed"] == 1
    finally:
        book.close()


@pytest.mark.anyio
async def test_group_task_status_and_export() -> None:
    released = []
    statuses = [
        {"hostname": "a", "hostdn": "alpha", "state_code": 2, "completed_percent": 41},
        {"hostname": "b", "hostdn": "beta", "state_code": 4, "finish_time": "2026-12-01T10:00:00Z"},
        {"hostname": "c", "hostdn": "gamma", "state_code": 16, "state_descr": "Example failure"},
        {"hostname": "d", "state_code": 99},
    ]
    normal = vulnerability_backend([], [])

    def backend(request: httpx.Request) -> httpx.Response:
        method = request.url.path.rsplit("/", 1)[-1]
        data = json.loads(request.content)
        match method:
            case "Tasks.GetTaskGroup":
                assert data["strTaskId"] == "42"
                body = {"PxgRetVal": 7}
            case "Tasks.ResetHostIteratorForTaskStatusEx":
                assert data["strTask"] == "42"
                assert "state_descr" in data["pFields2Return"]
                body = {"strHostIteratorId": "task-status"}
            case "Tasks.GetHostStatusRecordsCount":
                body = {"PxgRetVal": len(statuses)}
            case "Tasks.GetHostStatusRecordRange":
                rows = statuses[data["nStart"] : data["nEnd"] + 1]
                body = {"PxgRetVal": len(rows), "pParHostStatus": {"statuses": rows}}
            case "Tasks.ReleaseHostStatusIterator":
                released.append(data["strHostIteratorId"])
                body = {}
            case _:
                return normal(request)
        return httpx.Response(200, json=body)

    async with mcp_client(backend) as client:
        base = {"task_id": "42"}
        result = await rpc(
            client, "tools/call", {"name": "report_group_task_status", "arguments": base}
        )
        report = result["structuredContent"]
        assert report["task_group_id"] == 7
        assert report["summary"] == {"running": 1, "succeeded": 1, "failed": 1, "unknown": 1}
        assert report["items"][0]["progress_percent"] == 41
        result = await rpc(
            client,
            "tools/call",
            {"name": "report_group_task_status", "arguments": {**base, "host_id": "missing"}},
        )
        assert result["structuredContent"]["items"][0]["state"] == "no_data"
        # One group host no longer has a record, so a failed-only report must
        # retain its separate coverage counter.
        statuses.pop(1)
        result = await rpc(
            client,
            "tools/call",
            {
                "name": "export_group_task_status",
                "arguments": {**base, "group_id": 7, "state": "failed"},
            },
        )
        export = result["structuredContent"]
        assert export["report"]["total"] == 1
        assert export["report"]["coverage"]["no_data_hosts"] == 1
        assert export["report"]["coverage"]["selected_hosts"] == 3
        response = await client.get(export["download_url"])
    assert released == ["task-status"] * 3
    book = load_workbook(BytesIO(response.content), read_only=True)
    try:
        assert len(list(book["Хосты"].values)) == 2
        assert dict(book["Сводка"].values)["failed"] == 1
    finally:
        book.close()


@pytest.mark.anyio
@pytest.mark.parametrize("fail", [False, True])
async def test_task_history_releases_cursor_for_success_and_error(fail: bool) -> None:
    released = []

    def backend(request: httpx.Request) -> httpx.Response:
        method = request.url.path.rsplit("/", 1)[-1]
        data = json.loads(request.content)
        match method:
            case "Session.StartSession":
                body = {"PxgRetVal": "session"}
            case "Tasks.GetTaskGroup":
                body = {"PxgRetVal": 7}
            case "Tasks.GetTaskHistory":
                assert data["strTask"] == "42" and data["strHostName"] == "a"
                assert data["pFilter"]["EVP_INCL_TASK_STATES"]
                assert "2026-12-01 00:00:00" in data["pFilter"]["KLEVP_RFC2254_FILTER"]
                body = {"strIteratorId": "history"}
            case "EventProcessing.GetRecordCount":
                body = {"PxgRetVal": 2}
            case "EventProcessing.GetRecordRange":
                assert data["nStart"] == data["nEnd"] == 0
                if fail:
                    return httpx.Response(403)
                body = {
                    "pParamsEvents": {
                        "KLEVP_EVENT_RANGE_ARRAY": [
                            {
                                "hostname": "a",
                                "event_db_id": {"type": "long", "value": 9007199254740993},
                                "rise_time": "2026-12-01T10:00:00Z",
                                "task_new_state": 2,
                            },
                        ]
                    }
                }
            case "EventProcessing.ReleaseIterator":
                released.append(data["strIteratorId"])
                body = {}
            case "Session.EndSession":
                body = {}
            case _:
                pytest.fail(method)
        return httpx.Response(200, json=body)

    async with mcp_client(backend) as client:
        result = await rpc(
            client,
            "tools/call",
            {
                "name": "get_task_host_history",
                "arguments": {
                    "task_id": "42",
                    "host_id": "a",
                    "limit": 1,
                    "period": {
                        "start_time": "2026-12-01T00:00:00Z",
                        "end_time": "2026-12-02T00:00:00Z",
                    },
                },
            },
        )
    assert released == ["history"]
    if fail:
        assert result["isError"]
    else:
        page = result["structuredContent"]
        assert page["next_offset"] == 1 and page["total"] == 2
        assert page["items"][0]["event_db_id"] == "9007199254740993"


@pytest.mark.anyio
async def test_task_status_releases_cursor_after_range_error() -> None:
    released = []

    def backend(request: httpx.Request) -> httpx.Response:
        method = request.url.path.rsplit("/", 1)[-1]
        match method:
            case "Session.StartSession":
                body = {"PxgRetVal": "session"}
            case "Tasks.GetTaskGroup":
                body = {"PxgRetVal": 7}
            case "Tasks.ResetHostIteratorForTaskStatusEx":
                body = {"strHostIteratorId": "task"}
            case "Tasks.GetHostStatusRecordsCount":
                body = {"PxgRetVal": 1}
            case "Tasks.GetHostStatusRecordRange":
                return httpx.Response(403)
            case "Tasks.ReleaseHostStatusIterator":
                released.append(json.loads(request.content)["strHostIteratorId"])
                body = {}
            case "Session.EndSession":
                body = {}
            case _:
                pytest.fail(method)
        return httpx.Response(200, json=body)

    async with mcp_client(backend) as client:
        result = await rpc(
            client,
            "tools/call",
            {"name": "report_group_task_status", "arguments": {"task_id": "42"}},
        )
    assert result["isError"] and released == ["task"]


def access_roles_backend(
    methods: list[str],
    *,
    assignment_error: bool = False,
) -> Callable[[httpx.Request], httpx.Response]:
    roles = [
        {
            "KLHST_ACL_ROLE_ID": 1,
            "KLHST_ACL_ROLE_DN": "Example auditor",
            "KLHST_ACL_ROLE_BUILT_IN": True,
            "KLHST_ACL_ROLE_INHERITED": False,
        },
        {
            "KLHST_ACL_ROLE_ID": 2,
            "KLHST_ACL_ROLE_DN": "Example operator",
            "KLHST_ACL_ROLE_INHERITED": True,
        },
        {"KLHST_ACL_ROLE_ID": 3, "KLHST_ACL_ROLE_DN": "=Literal"},
    ]

    def permission(area: str, mask: int) -> dict[str, Any]:
        return {
            "type": "params",
            "value": {"data": {area: {"operation_mask": mask, "product": "test", "version": "1"}}},
        }

    def backend(request: httpx.Request) -> httpx.Response:
        method = request.url.path.rsplit("/", 1)[-1]
        methods.append(method)
        data = json.loads(request.content)
        match method:
            case "Session.StartSession":
                body = {"PxgRetVal": "session"}
            case "HstAccessControl.FindRoles":
                assert set(data["pFieldsToReturn"]) == {
                    "KLHST_ACL_ROLE_ID",
                    "KLHST_ACL_ROLE_DN",
                    "KLHST_ACL_ROLE_BUILT_IN",
                    "KLHST_ACL_ROLE_INHERITED",
                }
                body = {"PxgRetVal": 4, "strAccessor": "roles"}
            case "ChunkAccessor.GetItemsChunk":
                rows = [roles[0], roles[0], roles[1], roles[2]]
                body = {"pChunk": {"KLCSP_ITERATOR_ARRAY": rows}}
            case "HstAccessControl.GetRole":
                assert data["pFieldsToReturn"] == ["KLHST_ACL_ROLE_READ_ONLY", "role_products"]
                if data["nId"] == 3:
                    return httpx.Response(403)
                products = {
                    "test": {
                        "1": {
                            "role_perm_allowed": [
                                permission("AREA_REPORTS", 1),
                                permission("AREA_REPORTS", 1),
                            ],
                            "role_perm_denied": [permission("AREA_REPORTS", 2)]
                            if data["nId"] == 1
                            else [],
                        }
                    }
                }
                body = {
                    "PxgRetVal": {
                        "KLHST_ACL_ROLE_READ_ONLY": True,
                        "role_products": products,
                        "private": "private-value",
                    }
                }
            case "SrvView.ResetIterator":
                assert data["wstrViewName"] == "AdmGroupsAclRolesSrvViewName"
                assert data["wstrFilter"] == "(nGroupId=7)"
                assert set(data["vecFieldsToReturn"]) == {"nRoleId", "nGroupId"}
                body = {"wstrIteratorId": "acl"}
            case "SrvView.GetRecordCount":
                body = {"PxgRetVal": 4}
            case "SrvView.GetRecordRange":
                if assignment_error:
                    return httpx.Response(403)
                rows = [
                    {"nRoleId": 1, "nGroupId": 7, "wstrTrusteeDisplayName": "private-user"},
                    {"nRoleId": 1, "nGroupId": 7},
                    {"nRoleId": 2, "nGroupId": 7},
                    {"nRoleId": 99, "nGroupId": 7},
                ]
                body = {"pRecords": {"KLCSP_ITERATOR_ARRAY": rows}}
            case "ChunkAccessor.Release" | "SrvView.ReleaseIterator" | "Session.EndSession":
                body = {}
            case _:
                pytest.fail(method)
        return httpx.Response(200, json=body)

    return backend


@pytest.mark.anyio
async def test_access_review_aggregates_visible_roles_and_group_assignments() -> None:
    methods = []
    async with mcp_client(access_roles_backend(methods)) as client:
        for offset in (0, 1):
            result = await rpc(
                client,
                "tools/call",
                {
                    "name": "report_access_roles",
                    "arguments": {"group_id": 7, "offset": offset, "limit": 1},
                },
            )
            report = result["structuredContent"]
            assert report["summary"]["total_roles"] == 3
            assert report["summary"]["definition_errors"] == 1
            assert report["summary"]["inherited_roles"] == 1
            assert report["assignments"]["visible_rows"] == 4
            assert report["assignments"]["unmatched_role_rows"] == 1
            assert report["areas"] == [
                {
                    "product": "test",
                    "version": "1",
                    "area": "AREA_REPORTS",
                    "roles_with_allow": 2,
                    "roles_with_deny": 1,
                    "roles_with_unknown_allow": 0,
                    "roles_with_unknown_deny": 0,
                }
            ]
            assert report["items"][0]["assignment_rows"] == 2 - offset
            assert report["items"][0]["allowed_areas"] == 1
            assert "private" not in str(report)
        result = await rpc(
            client, "tools/call", {"name": "export_access_roles", "arguments": {"group_id": 7}}
        )
        export = result["structuredContent"]
        response = await client.get(export["download_url"])
    assert (
        methods.count("ChunkAccessor.Release") == 3
        and methods.count("SrvView.ReleaseIterator") == 3
    )
    assert response.status_code == 200
    book = load_workbook(BytesIO(response.content), read_only=True)
    try:
        assert len(list(book["Роли"].values)) == 4
        summary = dict(book["Сводка"].values)
        assert summary["Ролей"] == 3 and summary["Строк назначений"] == 4
        assert "private" not in str(list(book["Роли"].values))
    finally:
        book.close()


@pytest.mark.anyio
async def test_access_review_retains_catalog_when_assignments_fail() -> None:
    methods = []
    async with mcp_client(access_roles_backend(methods, assignment_error=True)) as client:
        result = await rpc(
            client, "tools/call", {"name": "report_access_roles", "arguments": {"group_id": 7}}
        )
        report = result["structuredContent"]
        assert report["assignments"]["status"] == "error"
        assert report["assignments"]["visible_rows"] is None
        assert report["summary"]["total_roles"] == 3
        assert all(item["assignment_rows"] is None for item in report["items"])
        assert report["items"][2]["definition_status"] == "error"
        assert report["items"][2]["allowed_areas"] is None
        assert "SrvView.ReleaseIterator" in methods
        export = await rpc(
            client, "tools/call", {"name": "export_access_roles", "arguments": {"group_id": 7}}
        )
        result_file = await client.get(export["structuredContent"]["download_url"])
        assert result_file.status_code == 200
        book = load_workbook(BytesIO(result_file.content), read_only=True)
        try:
            summary = dict(book["Сводка"].values)
            assert summary["Строк назначений"] is None
            assert summary["Статус назначений"] == "error"
            assert summary["Ошибок чтения определений"] == 1
        finally:
            book.close()
        methods.clear()
        result = await rpc(client, "tools/call", {"name": "report_access_roles", "arguments": {}})
        assert result["structuredContent"]["assignments"]["status"] == "not_requested"
        assert "SrvView.ResetIterator" not in methods


@pytest.mark.anyio
async def test_access_review_exposes_partial_definitions_and_missing_role_metadata() -> None:
    normal = access_roles_backend([])

    def backend(request: httpx.Request) -> httpx.Response:
        method = request.url.path.rsplit("/", 1)[-1]
        data = json.loads(request.content)
        if method == "HstAccessControl.GetRole" and data["nId"] == 1:
            return httpx.Response(
                200,
                json={
                    "PxgRetVal": {
                        "role_products": {
                            "test": {
                                "1": {
                                    "role_perm_allowed": [
                                        {"data": {"AREA_REPORTS": {"operation_mask": 1}}},
                                        {"data": {"AREA_OTHER": {"operation_mask": "invalid"}}},
                                    ]
                                }
                            }
                        }
                    }
                },
            )
        if method == "HstAccessControl.GetRole" and data["nId"] == 2:
            return httpx.Response(200, json={"PxgRetVal": {}})
        return normal(request)

    async with mcp_client(backend) as client:
        result = await rpc(client, "tools/call", {"name": "report_access_roles", "arguments": {}})
    report = result["structuredContent"]
    assert report["summary"]["definitions_partial"] == 1
    assert report["summary"]["definitions_unavailable"] == 1
    assert report["summary"]["definition_errors"] == 1
    assert report["areas"] == [
        {
            "product": "test",
            "version": "1",
            "area": "AREA_OTHER",
            "roles_with_allow": 0,
            "roles_with_deny": 0,
            "roles_with_unknown_allow": 1,
            "roles_with_unknown_deny": 0,
        },
        {
            "product": "test",
            "version": "1",
            "area": "AREA_REPORTS",
            "roles_with_allow": 1,
            "roles_with_deny": 0,
            "roles_with_unknown_allow": 0,
            "roles_with_unknown_deny": 0,
        },
    ]
    assert report["items"][0]["definition_status"] == "partial"
    assert report["items"][0]["denied_areas"] is None
    assert report["items"][1]["allowed_areas"] is None


@pytest.mark.anyio
async def test_access_review_distinguishes_product_areas_and_outside_group_rows() -> None:
    normal = access_roles_backend([])

    def backend(request: httpx.Request) -> httpx.Response:
        method = request.url.path.rsplit("/", 1)[-1]
        data = json.loads(request.content)
        if method == "HstAccessControl.GetRole" and data["nId"] == 1:
            return httpx.Response(
                200,
                json={
                    "PxgRetVal": {
                        "role_products": {
                            "product-a": {
                                "1": {
                                    "role_perm_allowed": [
                                        {"data": {"AREA_COMMON": {"operation_mask": 1}}}
                                    ],
                                    "role_perm_denied": [],
                                }
                            },
                            "product-b": {
                                "2": {
                                    "role_perm_allowed": [],
                                    "role_perm_denied": [
                                        {"data": {"AREA_COMMON": {"operation_mask": 2}}}
                                    ],
                                }
                            },
                        }
                    }
                },
            )
        if method == "SrvView.GetRecordRange":
            return httpx.Response(
                200,
                json={
                    "pRecords": {
                        "KLCSP_ITERATOR_ARRAY": [
                            {"nRoleId": 1, "nGroupId": 7},
                            {"nRoleId": 2, "nGroupId": 7},
                            {"nRoleId": 1, "nGroupId": 8},
                            {"nRoleId": 3},
                        ]
                    }
                },
            )
        return normal(request)

    async with mcp_client(backend) as client:
        result = await rpc(
            client, "tools/call", {"name": "export_access_roles", "arguments": {"group_id": 7}}
        )
        export = result["structuredContent"]
        response = await client.get(export["download_url"])
    report = export["report"]
    assert report["assignments"]["source_rows"] == 4
    assert report["assignments"]["visible_rows"] == 2
    assert report["assignments"]["out_of_scope_rows"] == 2
    assert report["partial"]
    assert report["items"][0]["assignment_rows"] == 1
    assert [
        (a["product"], a["roles_with_allow"], a["roles_with_deny"])
        for a in report["areas"]
        if a["area"] == "AREA_COMMON"
    ] == [("product-a", 1, 0), ("product-b", 0, 1)]
    book = load_workbook(BytesIO(response.content), read_only=True)
    try:
        assert dict(book["Сводка"].values)["Строк назначений"] == 2
        common = [row for row in book["Функциональные области"].values if row[2] == "AREA_COMMON"]
        assert [row[:5] for row in common] == [
            ("product-a", "1", "AREA_COMMON", 1, 0),
            ("product-b", "2", "AREA_COMMON", 0, 1),
        ]
    finally:
        book.close()


@pytest.mark.anyio
async def test_access_review_refuses_truncated_assignment_totals() -> None:
    methods = []
    normal = access_roles_backend(methods)

    def backend(request: httpx.Request) -> httpx.Response:
        method = request.url.path.rsplit("/", 1)[-1]
        if method == "SrvView.GetRecordCount":
            return httpx.Response(200, json={"PxgRetVal": 50001})
        assert method != "SrvView.GetRecordRange"
        return normal(request)

    async with mcp_client(backend) as client:
        result = await rpc(
            client, "tools/call", {"name": "report_access_roles", "arguments": {"group_id": 7}}
        )
    report = result["structuredContent"]
    assert report["assignments"]["status"] == "limit_exceeded"
    assert report["assignments"]["visible_rows"] is None
    assert report["assignment_source_row_limit"] == 50000
    assert report["partial"]
    assert "SrvView.ReleaseIterator" in methods


def audit_revision_backend(
    rows: list[dict[str, Any]],
    methods: list[str],
    *,
    read_error: bool = False,
    total: int | None = None,
    trash: bool = False,
    object_code: int = 1,
    object_number: int = 9007199254740993,
) -> Callable[[httpx.Request], httpx.Response]:
    def backend(request: httpx.Request) -> httpx.Response:
        method = request.url.path.rsplit("/", 1)[-1]
        methods.append(method)
        payload = json.loads(request.content)
        match method:
            case "Session.StartSession":
                body = {"PxgRetVal": "session"}
            case "SrvView.ResetIterator":
                assert payload["wstrViewName"] == "ExtAudObjects"
                options = {
                    "ObjId": {"type": "long", "value": object_number},
                    "ObjType": object_code,
                }
                if trash:
                    options["ViewInTrash"] = True
                assert payload["pParams"] == options
                assert payload["wstrFilter"] == (
                    '(&(|(ObjTime=T"2026-12-01 00:00:00")(ObjTime>T"2026-12-01 00:00:00"))'
                    '(ObjTime<T"2026-12-02 00:00:00"))'
                )
                assert set(payload["vecFieldsToReturn"]) == {
                    "ObjId",
                    "ObjType",
                    "ObjRevision",
                    "ObjTime",
                    "OpCode",
                    "UserId",
                }
                body = {"wstrIteratorId": "audit"}
            case "SrvView.GetRecordCount":
                body = {"PxgRetVal": len(rows) if total is None else total}
            case "SrvView.GetRecordRange":
                if read_error:
                    return httpx.Response(
                        200, json={"PxgError": {"code": 1195, "message": "fixture-private"}}
                    )
                body = {
                    "pRecords": {
                        "KLCSP_ITERATOR_ARRAY": [
                            {"type": "params", "value": row}
                            for row in rows[payload["nStart"] : payload["nEnd"] + 1]
                        ]
                    }
                }
            case "SrvView.ReleaseIterator" | "Session.EndSession":
                body = {}
            case _:
                pytest.fail(method)
        return httpx.Response(200, json=body)

    return backend


@pytest.mark.anyio
async def test_audit_revision_report_and_workbook_share_safe_metadata() -> None:
    object_id = {"type": "long", "value": 9007199254740993}
    stamp = {"type": "datetime", "value": "2026-12-01T10:00:00Z"}
    base = {"ObjId": object_id, "ObjType": 1, "ObjTime": stamp}
    rows = [
        {
            **base,
            "ObjRevision": 2,
            "OpCode": 4,
            "UserId": 87654321,
            "UserName": "fixture-private",
            "RevDescr": "fixture-private",
            "ObjName": "fixture-private",
        },
        {**base, "ObjRevision": 1, "OpCode": 1},
        {**base, "ObjTime": "unparseable", "ObjRevision": 3, "OpCode": 99},
        {**base, "ObjRevision": 8, "OpCode": 16, "ObjType": 8},
        {**base, "ObjRevision": 9, "OpCode": 2, "ObjTime": "2026-12-02T00:00:00Z"},
        {"ObjRevision": 4, "ObjTime": stamp, "OpCode": 4},
    ]
    query = {
        "object_type": "policy",
        "object_id": "9007199254740993",
        "start_time": "2026-12-01T03:00:00+03:00",
        "end_time": "2026-12-02T00:00:00Z",
    }
    methods = []
    async with mcp_client(audit_revision_backend(rows, methods)) as client:
        selection_id = None
        for offset, revision in ((0, 1), (1, 2), (2, 3)):
            result = await rpc(
                client,
                "tools/call",
                {
                    "name": "report_object_revisions",
                    "arguments": {
                        "query": query,
                        "offset": offset,
                        "limit": 1,
                        "selection_id": selection_id,
                    },
                },
            )
            report = result["structuredContent"]
            if selection_id is None:
                selection_id = report["selection_id"]
            assert report["selection_id"] == selection_id
            rows.reverse()
            assert report["status"] == "partial"
            assert report["source_rows"] == 6 and report["total"] == 3
            assert report["unverified_scope_rows"] == 1
            assert report["out_of_scope_rows"] == 1 and report["out_of_period_rows"] == 1
            assert report["summary"]["unverified_time_rows"] == 1
            assert report["summary"]["by_operation"] == {
                "added": 1,
                "body_changed": 1,
                "unknown": 1,
            }
            assert report["items"][0]["revision"] == revision
            assert "fixture-private" not in str(report) and "87654321" not in str(report)
            assert report["next_offset"] == (offset + 1 if offset < 2 else None)
        assert report["items"][0]["occurred_at"] is None
        export_result = await rpc(
            client, "tools/call", {"name": "export_object_revisions", "arguments": {"query": query}}
        )
        export = export_result["structuredContent"]
        assert export["report"]["summary"] == report["summary"]
        response = await client.get(export["download_url"])
    assert methods.count("SrvView.ReleaseIterator") == 4
    book = load_workbook(BytesIO(response.content), read_only=True)
    try:
        assert dict(book["Сводка"].values)["ID объекта"] == "9007199254740993"
        detail = list(book["Ревизии"].values)
        assert len(detail) == 4
        assert "recorded_principal" in detail[2]
        assert "fixture-private" not in str(detail) and "87654321" not in str(detail)
    finally:
        book.close()


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("case", "expected_status"),
    [("empty", "empty"), ("error", "read_error"), ("overflow", "limit_exceeded")],
)
async def test_audit_revision_distinguishes_empty_error_and_limit(
    case: str,
    expected_status: str,
) -> None:
    methods = []
    rows = [{}] if case == "error" else []
    backend = audit_revision_backend(
        rows,
        methods,
        read_error=case == "error",
        total=10001 if case == "overflow" else None,
        trash=True,
    )
    query = {
        "object_type": "policy",
        "object_id": "9007199254740993",
        "view_in_trash": True,
        "start_time": "2026-12-01T00:00:00Z",
        "end_time": "2026-12-02T00:00:00Z",
    }
    async with mcp_client(backend) as client:
        result = await rpc(
            client, "tools/call", {"name": "report_object_revisions", "arguments": {"query": query}}
        )
        report = result["structuredContent"]
        assert report["status"] == expected_status
        assert report["source_rows"] == (0 if case == "empty" else None)
        assert report["total"] == (0 if case == "empty" else None)
        assert (report["summary"] is None) == (case != "empty")
        assert "fixture-private" not in str(report)
        export = await rpc(
            client, "tools/call", {"name": "export_object_revisions", "arguments": {"query": query}}
        )
        response = await client.get(export["structuredContent"]["download_url"])
    assert methods.count("SrvView.ReleaseIterator") == 2
    assert methods.count("SrvView.GetRecordRange") == (2 if case == "error" else 0)
    book = load_workbook(BytesIO(response.content), read_only=True)
    try:
        assert dict(book["Сводка"].values)["Статус чтения"] == expected_status
        assert len(list(book["Ревизии"].values)) == 1
    finally:
        book.close()


@pytest.mark.anyio
@pytest.mark.parametrize(
    "change",
    [
        {"object_id": "9223372036854775808"},
        {"object_id": "7)(ObjType=8"},
        {"object_type": "user"},
        {"end_time": "2026-12-01T00:00:00Z"},
    ],
)
async def test_audit_revision_rejects_invalid_scope_before_ksc(change: dict[str, str]) -> None:
    def backend(_: httpx.Request) -> httpx.Response:
        pytest.fail("Invalid query must not contact KSC")

    async with mcp_client(backend) as client:
        result = await rpc(
            client,
            "tools/call",
            {
                "name": "report_object_revisions",
                "arguments": {
                    "query": {
                        "object_id": "7",
                        "object_type": "group",
                        "start_time": "2026-12-01T00:00:00Z",
                        "end_time": "2026-12-02T00:00:00Z",
                        **change,
                    }
                },
            },
        )
    assert result["isError"]


@pytest.mark.anyio
@pytest.mark.parametrize(("object_type", "code"), [("task", 2), ("group", 8)])
async def test_audit_revision_resolves_task_and_administration_group(
    object_type: str,
    code: int,
) -> None:
    rows = [
        {
            "ObjId": {"type": "long", "value": 9007199254740993},
            "ObjType": code,
            "ObjRevision": 1,
            "ObjTime": "2026-12-01T10:00:00Z",
            "OpCode": 8,
        }
    ]
    methods = []
    async with mcp_client(audit_revision_backend(rows, methods, object_code=code)) as client:
        response = await rpc(
            client,
            "tools/call",
            {
                "name": "report_object_revisions",
                "arguments": {
                    "query": {
                        "object_id": "9007199254740993",
                        "object_type": object_type,
                        "start_time": "2026-12-01T00:00:00Z",
                        "end_time": "2026-12-02T00:00:00Z",
                    }
                },
            },
        )
    report = response["structuredContent"]
    assert report["status"] == "available" and report["items"][0]["operation"] == "renamed"
    assert methods.count("SrvView.ReleaseIterator") == 1


@pytest.mark.anyio
async def test_audit_revision_rejects_old_selection_after_expiration() -> None:
    base = {
        "ObjId": {"type": "long", "value": 9007199254740993},
        "ObjType": 1,
        "ObjTime": "2026-12-01T10:00:00Z",
        "OpCode": 2,
    }
    rows = [{**base, "ObjRevision": i} for i in [1, 2, 3]]
    query = {
        "object_type": "policy",
        "object_id": "9007199254740993",
        "start_time": "2026-12-01T00:00:00Z",
        "end_time": "2026-12-02T00:00:00Z",
    }
    async with mcp_client(audit_revision_backend(rows, [])) as client:
        response = await rpc(
            client,
            "tools/call",
            {"name": "report_object_revisions", "arguments": {"query": query, "limit": 1}},
        )
        first = response["structuredContent"]
        assert first["items"][0]["revision"] == 1
        rows.pop(0)
        changed = await rpc(
            client,
            "tools/call",
            {
                "name": "report_object_revisions",
                "arguments": {
                    "query": query,
                    "limit": 1,
                    "offset": first["next_offset"],
                    "selection_id": first["selection_id"],
                },
            },
        )
    assert changed["isError"]
    assert "selection changed" in str(changed)


@pytest.mark.anyio
async def test_audit_revision_accepts_zero_for_managed_devices_group() -> None:
    rows = [
        {
            "ObjId": {"type": "long", "value": 0},
            "ObjType": 8,
            "ObjRevision": 1,
            "ObjTime": "2026-12-01T10:00:00Z",
            "OpCode": 4,
        }
    ]
    async with mcp_client(
        audit_revision_backend(rows, [], object_code=8, object_number=0)
    ) as client:
        response = await rpc(
            client,
            "tools/call",
            {
                "name": "report_object_revisions",
                "arguments": {
                    "query": {
                        "object_id": "0",
                        "object_type": "group",
                        "start_time": "2026-12-01T00:00:00Z",
                        "end_time": "2026-12-02T00:00:00Z",
                    }
                },
            },
        )
    report = response["structuredContent"]
    assert report["status"] == "available" and report["total"] == 1


@pytest.mark.anyio
async def test_audit_revision_handles_ksc_session_failure_in_report_and_export() -> None:
    def backend(request: httpx.Request) -> httpx.Response:
        assert request.url.path.endswith("/Session.StartSession")
        return httpx.Response(200, json={"PxgError": {"code": 1195, "message": "fixture-private"}})

    query = {
        "object_type": "policy",
        "object_id": "42",
        "start_time": "2026-12-01T00:00:00Z",
        "end_time": "2026-12-02T00:00:00Z",
    }
    async with mcp_client(backend) as client:
        result = await rpc(
            client, "tools/call", {"name": "report_object_revisions", "arguments": {"query": query}}
        )
        report = result["structuredContent"]
        assert report["status"] == "read_error" and report["total"] is None
        assert "fixture-private" not in str(report)
        export = await rpc(
            client, "tools/call", {"name": "export_object_revisions", "arguments": {"query": query}}
        )
        response = await client.get(export["structuredContent"]["download_url"])
    book = load_workbook(BytesIO(response.content), read_only=True)
    try:
        assert dict(book["Сводка"].values)["Статус чтения"] == "read_error"
    finally:
        book.close()
