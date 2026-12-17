import json
import re
from collections.abc import AsyncGenerator, Callable
from contextlib import asynccontextmanager
from io import StringIO
from typing import Any

import httpx
import pytest
from loguru import logger

from ksc_mcp.server import create_app
from ksc_mcp.settings import Settings

TOKEN = "a" * 40
HEADERS = {
    "Authorization": f"Bearer {TOKEN}",
    "Accept": "application/json, text/event-stream",
}


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


@asynccontextmanager
async def mcp_client(
    backend: Callable[[httpx.Request], httpx.Response],
) -> AsyncGenerator[httpx.AsyncClient]:
    settings = Settings.model_validate(
        {
            "ksc_url": "https://ksc.example.org:13299",
            "ksc_username": "reader",
            "ksc_password": "secret-ksc-password",
            "mcp_bearer_token": TOKEN,
        }
    )
    app = create_app(settings, transport=httpx.MockTransport(backend))
    transport = httpx.ASGITransport(app=app)
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(transport=transport, base_url="http://localhost:8000") as client,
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
        assert len(tools) == 14
        assert all(tool["annotations"]["readOnlyHint"] for tool in tools)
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
