from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from secrets import token_hex
from ssl import SSLCertVerificationError, SSLError
from time import perf_counter
from typing import Any

import anyio
import httpx
from loguru import logger

from .logging import elapsed_ms
from .settings import KscScope, Settings

type JsonObject = dict[str, Any]

WRAPPED_TYPES = {"params", "array", "date", "datetime", "long", "double", "float", "binary"}


class KscError(RuntimeError):
    pass


def connection_error_chain(error: BaseException) -> list[JsonObject]:
    chain = []
    pending = [error]
    seen: set[int] = set()
    while pending:
        cause = pending.pop()
        if id(cause) in seen:
            continue
        seen.add(id(cause))
        details: JsonObject = {"type": type(cause).__name__}
        if isinstance(cause, OSError) and cause.errno is not None:
            details["errno"] = cause.errno
        if isinstance(cause, SSLError):
            details["ssl_reason"] = getattr(cause, "reason", None)
        if isinstance(cause, SSLCertVerificationError):
            details["verify_code"] = getattr(cause, "verify_code", None)
        chain.append(details)
        if isinstance(cause, BaseExceptionGroup):
            pending.extend(reversed(cause.exceptions))
        if cause.__cause__ is not None:
            pending.append(cause.__cause__)
        elif cause.__context__ is not None:
            pending.append(cause.__context__)
    return chain


def unwrap(value: Any, *, preserve_binary: bool = False) -> Any:
    if isinstance(value, list):
        return [unwrap(item, preserve_binary=preserve_binary) for item in value]
    if isinstance(value, dict):
        if (
            value.keys() == {"type", "value"}
            and isinstance(value["type"], str)
            and value["type"] in WRAPPED_TYPES
        ):
            if preserve_binary and value["type"] == "binary":
                return value
            return unwrap(value["value"], preserve_binary=preserve_binary)
        return {key: unwrap(item, preserve_binary=preserve_binary) for key, item in value.items()}
    return value


def as_object(value: Any, source: str) -> JsonObject:
    if not isinstance(value, dict):
        raise KscError(f"Unexpected KSC object in {source}")
    return value


def as_rows(value: Any, source: str) -> list[JsonObject]:
    if not isinstance(value, list):
        raise KscError(f"Unexpected KSC array in {source}")
    return [as_object(row, source) for row in value]


def optional_text(value: Any) -> str | None:
    return value if isinstance(value, str) and value else None


def optional_integer(value: Any) -> int | None:
    return value if type(value) is int else None


def positive_integer(value: Any) -> int | None:
    return value if type(value) is int and value > 0 else None


def as_count(value: Any, source: str) -> int:
    if type(value) is not int or value < 0:
        raise KscError(f"Unexpected KSC count in {source}")
    return value


def as_id(value: Any, source: str) -> str:
    if not isinstance(value, str) or not value:
        raise KscError(f"Missing KSC identifier in {source}")
    return value


class KscClient:
    def __init__(self, http: httpx.AsyncClient, settings: Settings) -> None:
        self.http = http
        self.software_products = settings.ksc_software_products
        self.login_headers = settings.login_headers()
        self.verify_tls = settings.ksc_verify_tls
        self.scope = KscScope(
            server_url=str(settings.ksc_url).rstrip("/"), virtual_server=settings.ksc_virtual_server
        )

    async def request(
        self,
        method: str,
        payload: JsonObject,
        headers: dict[str, str],
        trace_id: str,
        *,
        preserve_binary: bool = False,
    ) -> JsonObject:
        request_id = f"{trace_id}_{token_hex(8).upper()}"
        started = perf_counter()
        log = logger.bind(ksc_method=method, ksc_trace_id=trace_id, ksc_request_id=request_id)
        try:
            response = await self.http.post(
                f"api/v1.0/{method}",
                json=payload,
                headers={**headers, "X-KSC-RequestId": request_id},
            )
        except httpx.TimeoutException as exc:
            log.bind(event="ksc_timeout", duration_ms=elapsed_ms(started)).warning(
                "KSC request timed out"
            )
            raise KscError(f"KSC timed out in {method} (request {request_id})") from exc
        except httpx.RequestError as exc:
            log.bind(
                event="ksc_connection_error",
                error_type=type(exc).__name__,
                error_chain=connection_error_chain(exc),
                ksc_verify_tls=self.verify_tls,
                duration_ms=elapsed_ms(started),
            ).warning("KSC connection failed")
            raise KscError(f"KSC connection failed in {method} (request {request_id})") from exc
        log = log.bind(status_code=response.status_code, duration_ms=elapsed_ms(started))
        if response.status_code != 200:
            log.bind(event="ksc_http_error").warning("KSC returned an HTTP error")
            raise KscError(f"KSC HTTP {response.status_code} in {method} (request {request_id})")
        try:
            result = as_object(unwrap(response.json(), preserve_binary=preserve_binary), method)
        except (ValueError, KscError) as exc:
            log.bind(event="ksc_invalid_response").warning("KSC returned an invalid response")
            if isinstance(exc, KscError):
                raise
            raise KscError(f"Invalid KSC JSON in {method} (request {request_id})") from exc
        if "PxgError" in result:
            error = result["PxgError"]
            code = error.get("code") if isinstance(error, dict) else None
            log.bind(
                event="ksc_api_error", ksc_error_code=code if type(code) is int else None
            ).warning("KSC returned an API error")
            code_text = f" {code}" if type(code) is int else ""
            raise KscError(f"KSC error{code_text} in {method} (request {request_id})")
        log.bind(event="ksc_request_completed").debug("KSC request completed")
        return result

    @asynccontextmanager
    async def session(self) -> AsyncGenerator[KscSession]:
        trace_id = token_hex(8).upper()
        response = await self.request("Session.StartSession", {}, self.login_headers, trace_id)
        session_id = as_id(response.get("PxgRetVal"), "Session.StartSession")
        session = KscSession(self, session_id, trace_id)
        try:
            yield session
        finally:
            await session.cleanup("Session.EndSession", {})


class KscSession:
    def __init__(self, client: KscClient, session_id: str, trace_id: str) -> None:
        self.client = client
        self.headers = {"X-KSC-Session": session_id}
        self.trace_id = trace_id

    async def call(
        self, method: str, *, preserve_binary: bool = False, **payload: Any
    ) -> JsonObject:
        return await self.client.request(
            method, payload, self.headers, self.trace_id, preserve_binary=preserve_binary
        )

    async def result(self, method: str, **payload: Any) -> Any:
        response = await self.call(method, **payload)
        if "PxgRetVal" not in response:
            raise KscError(f"Missing return value in {method}")
        return response["PxgRetVal"]

    async def cleanup(self, method: str, payload: JsonObject) -> None:
        log = logger.bind(ksc_method=method, ksc_trace_id=self.trace_id)
        with anyio.move_on_after(3, shield=True) as scope:
            try:
                await self.call(method, **payload)
            except KscError:
                log.bind(event="ksc_cleanup_failed").warning("KSC cleanup failed")
        if scope.cancelled_caught:
            log.bind(event="ksc_cleanup_timeout").warning("KSC cleanup timed out")
