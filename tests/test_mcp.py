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
        assert len(tools) == 18
        assert {tool["name"] for tool in tools if not tool["annotations"]["readOnlyHint"]} == {
            "export_group_software_versions",
            "export_group_protection",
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
                        {"DisplayName": "=MULTIFACTOR Logon", "DisplayVersion": "001.10"},
                        {"DisplayName": "MULTIFACTOR Logon", "DisplayVersion": "{=1+1}"},
                    ],
                    "host-01": [{"DisplayName": "Other software", "DisplayVersion": "1.2"}],
                    "host-26": [{"DisplayName": "Solar EDR Agent", "DisplayVersion": "2.1"}],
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
        assert ("Мультифактор", 1, 2, 23, 1) in summary
        assert ("RT EDR", 1, 2, 23, 1) in summary
        assert all(
            (
                {"multifactor": "Мультифактор", "rt_edr": "RT EDR"}[row["product"]],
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
        assert any(
            row[0].value == "host-26" and row[8].value == "Solar EDR Agent" for row in details
        )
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
            (row[8], row[9]) for row in details if row[8].value == "=MULTIFACTOR Logon"
        )
        assert (name.value, name.data_type, version.value, version.data_type) == (
            "=MULTIFACTOR Logon",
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
    app = {"DisplayName": "MULTIFACTOR Logon", "DisplayVersion": "1.5.1"}
    software = {
        "a": [
            app,
            app,
            {**app, "DisplayVersion": "1.4.0"},
            {"DisplayName": "Smart EDR", "DisplayVersion": "5.0"},
        ],
        "b": [
            app,
            {"DisplayName": "Solar EDR Agent", "DisplayVersion": "2.1"},
            {
                "DisplayName": "Multi-Factor Authentication Server",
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
                        "KLEVP_EA_PARAM_1": [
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
        "multifactor": {"found": 2, "not_found": 0, "no_data": 1, "error": 1},
        "rt_edr": {"found": 1, "not_found": 1, "no_data": 1, "error": 1},
    }
    assert report["versions"] == [
        {
            "product": "multifactor",
            "component": "MULTIFACTOR Logon",
            "version": "1.4.0",
            "host_count": 1,
        },
        {
            "product": "multifactor",
            "component": "MULTIFACTOR Logon",
            "version": "1.5.1",
            "host_count": 2,
        },
        {"product": "rt_edr", "component": "Solar EDR Agent", "version": "2.1", "host_count": 1},
    ]
    assert report["hosts"][0]["products"]["rt_edr"]["status"] == "not_found"
    assert len(report["hosts"][0]["products"]["multifactor"]["matches"]) == 3
    assert len(report["hosts"]) == 1
    second_page = later["structuredContent"]
    assert second_page["coverage"] == report["coverage"]
    assert second_page["versions"] == report["versions"]
    assert second_page["next_offset"] is None
    assert [row["group_path"] for row in second_page["hosts"]] == ["Managed/Servers/SQL"] * 3
    assert [row["products"]["rt_edr"]["status"] for row in second_page["hosts"]] == [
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
                                        "DisplayName": "Solar EDR Agent",
                                        "DisplayVersion": {"unexpected": True},
                                    },
                                },
                                "item-2": {
                                    "type": "params",
                                    "value": {"DisplayName": "MULTIFACTOR Logon"},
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
                    "product": "rt_edr",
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
        "rt_edr": {"found": 1, "not_found": 0, "no_data": 102, "error": 0},
    }
    assert report["hosts"][0]["host_id"] == "host-102"
    assert report["next_offset"] is None
    assert report["versions"] == [
        {"product": "rt_edr", "component": "Solar EDR Agent", "version": None, "host_count": 1},
    ]


@pytest.mark.anyio
async def test_host_card_combines_inventory_policies_and_running_tasks() -> None:
    host = {
        "KLHST_WKS_HOSTNAME": "host-01",
        "KLHST_WKS_DN": "srv-01",
        "KLHST_WKS_FQDN": "srv-01.example.org",
        "KLHST_WKS_GROUPID": 23,
        "KLHST_WKS_OS_NAME": "Windows Server",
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
                                    "DisplayName": "MULTIFACTOR Logon",
                                    "DisplayVersion": "1.5.1",
                                },
                            },
                            {
                                "type": "params",
                                "value": {
                                    "DisplayName": "Solar EDR Agent",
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
    assert card["host"]["last_agent_connection"] == "2026-12-17T17:00:00Z"
    assert card["group"]["grp_full_name"] == "Managed/Servers"
    assert card["managed_products"][0]["ConnProdVersion"] == "15.0.0.12912"
    assert card["third_party_software_versions"]["multifactor"][0]["DisplayVersion"] == "1.5.1"
    assert card["third_party_software_versions"]["rt_edr"][0]["DisplayVersion"] == "2.1"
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
            case "Policy.GetEffectivePoliciesForGroup":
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
async def test_third_party_versions_use_host_inventory() -> None:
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
                                "value": {
                                    "DisplayName": "Solar EDR Agent",
                                    "DisplayVersion": "2.1",
                                    "UninstallString": "private path",
                                },
                            }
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
                "arguments": {"host_id": "host1", "query": "RT EDR"},
            },
        )
    assert result["structuredContent"]["items"] == [
        {"DisplayName": "Solar EDR Agent", "DisplayVersion": "2.1"},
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
