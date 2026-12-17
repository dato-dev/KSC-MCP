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
        assert len(tools) == 13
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
