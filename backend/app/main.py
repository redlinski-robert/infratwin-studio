"""FastAPI application entrypoint for InfraTwin Studio."""
from contextlib import asynccontextmanager
import math
import re
import sys
import time
from typing import Any
from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy.exc import DataError, IntegrityError
from app.api.v1.router import api_router
from app.core.audit import AuditLockTimeoutError
from app.core.config import (
    APP_VERSION,
    AUTO_CREATE_SCHEMA,
    CORS_ORIGINS,
    get_app_env,
    get_auth_mode,
    get_graph_engine,
    get_max_request_body_bytes,
    validate_runtime_security_config,
)
from app.core.correlation import (
    correlation_scope,
    normalize_incoming_context,
)
from app.core.structured_logging import (
    configure_json_logging,
    emit_event_safe,
    sanitize_string,
)
from app.domain.base_schemas import StrictModel
from app.domain.manuals_db import seed_manuals
from app.domain.misconfigurations import seed_misconfigurations
from app.domain.repository import RevisionConflictError
from app.domain.validation import InvalidModel
from app.domain.views import ViewConflictError
from app.domain.vulnerabilities import seed_vulnerabilities
from app.persistence.db import Base, SessionLocal, engine
from app.registry.loader import seed
from app.registry.security_loader import seed_security_catalog


class ValidationIssue(StrictModel):
    loc: list[str | int]
    msg: str
    type: str
    input: Any = None
    ctx: dict[str, Any] | None = None
    url: str | None = None


class InputValidationError(StrictModel):
    detail: str | list[ValidationIssue]


@asynccontextmanager
async def lifespan(_app: FastAPI):
    configure_json_logging(source="api", force=True)
    validate_runtime_security_config()
    if AUTO_CREATE_SCHEMA:
        Base.metadata.create_all(engine)
    with SessionLocal() as db:
        seed(db)
        seed_vulnerabilities(db)
        seed_misconfigurations(db)
        seed_manuals(db)
        seed_security_catalog(db)
    emit_event_safe(
        module="infratwin.api",
        source="api",
        action="system.lifecycle",
        category="SYSTEM",
        level="INFO",
        outcome="success",
        details={
            "phase": "startup",
            "auth_mode": get_auth_mode(),
            "environment": get_app_env(),
            "graph_engine": get_graph_engine(),
            "app_version": APP_VERSION,
            "auto_create_schema": AUTO_CREATE_SCHEMA,
        },
    )
    yield
    neo4j_mod = sys.modules.get("app.persistence.neo4j_graph")
    if neo4j_mod is not None and hasattr(neo4j_mod, "close_shared_driver"):
        neo4j_mod.close_shared_driver()
    emit_event_safe(
        module="infratwin.api",
        source="api",
        action="system.lifecycle",
        category="SYSTEM",
        level="INFO",
        outcome="success",
        details={
            "phase": "shutdown",
            "auth_mode": get_auth_mode(),
            "environment": get_app_env(),
            "graph_engine": get_graph_engine(),
            "app_version": APP_VERSION,
            "auto_create_schema": AUTO_CREATE_SCHEMA,
        },
    )


app = FastAPI(
    title="InfraTwin Studio API",
    description=(
        "Design-first digital infrastructure modelling platform. "
        "PostgreSQL source of truth + PostgreSQL-native Python graph engine (optional legacy Neo4j profile)."
    ),
    version=APP_VERSION,
    lifespan=lifespan,
    responses={
        422: {
            "model": InputValidationError,
            "description": "Invalid input or failed domain validation",
        },
    },
)


def _json_safe_validation_value(obj: Any) -> Any:
    """Recursively sanitize non-finite floats / raw exceptions inside FastAPI 422 payloads."""
    if isinstance(obj, float) and not math.isfinite(obj):
        return str(obj)
    if isinstance(obj, bytes):
        return obj.decode("utf-8", errors="replace")
    if isinstance(obj, dict):
        return {str(k): _json_safe_validation_value(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_json_safe_validation_value(v) for v in obj]
    if isinstance(obj, (str, int, float, bool)) or obj is None:
        return obj
    return str(obj)


@app.exception_handler(RequestValidationError)
async def _handle_request_validation_error(_request: Request, exc: RequestValidationError):
    return JSONResponse(
        status_code=422,
        content={"detail": _json_safe_validation_value(exc.errors())},
    )


@app.exception_handler(InvalidModel)
async def _handle_invalid_model(_request: Request, exc: InvalidModel):
    return JSONResponse(
        status_code=422,
        content={"detail": str(exc)},
    )


@app.exception_handler(ViewConflictError)
@app.exception_handler(RevisionConflictError)
async def _handle_domain_conflict(_request: Request, exc: Exception):
    return JSONResponse(
        status_code=409,
        content={"detail": str(exc)},
    )


@app.exception_handler(IntegrityError)
async def _handle_integrity_error(_request: Request, _exc: IntegrityError):
    return JSONResponse(
        status_code=409,
        content={"detail": "Name or identifier already exists, or constraint violated"},
    )


@app.exception_handler(DataError)
async def _handle_data_error(_request: Request, _exc: DataError):
    return JSONResponse(
        status_code=400,
        content={"detail": "Invalid input value for database field"},
    )


@app.exception_handler(AuditLockTimeoutError)
async def _handle_audit_lock_timeout(_request: Request, _exc: AuditLockTimeoutError):
    return JSONResponse(
        status_code=503,
        headers={"Retry-After": "1"},
        content={"detail": "Audit trail is temporarily busy; retry shortly."},
    )


# Match a JSON NUL escape only when it follows an even number of escaped backslashes.
_JSON_NUL_ESCAPE = re.compile(rb"(?<!\\)(?:\\\\)*\\u0000")


class _PayloadTooLargeError(HTTPException):
    """Raised when an HTTP request body exceeds INFRATWIN_MAX_REQUEST_BODY_BYTES (INFRA-386 / REV-10).

    Subclasses HTTPException(status_code=413) so FastAPI's request-body error wrapper re-raises it
    as HTTP 413 instead of converting it to HTTP 400 Bad Request.
    """

    def __init__(self, max_bytes: int) -> None:
        self.max_bytes = max_bytes
        super().__init__(
            status_code=413,
            detail=f"Request payload exceeds maximum allowed size ({max_bytes} bytes).",
        )


@app.exception_handler(_PayloadTooLargeError)
async def _handle_payload_too_large(_request: Request, exc: _PayloadTooLargeError):
    return JSONResponse(
        status_code=413,
        content={"detail": str(exc.detail)},
    )


class RequestBodySizeLimitMiddleware:
    """Pure ASGI body size limiter enforcing max_request_body_bytes across ALL Content-Types and chunked streams."""

    def __init__(self, asgi_app) -> None:
        self.app = asgi_app

    async def __call__(self, scope, receive, send) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        max_bytes = get_max_request_body_bytes()
        has_transfer_encoding = False
        for raw_name, raw_val in scope.get("headers") or ():
            lname = raw_name.lower()
            if lname == b"content-length":
                try:
                    if int(raw_val.decode("latin-1").strip()) > max_bytes:
                        resp = JSONResponse(
                            status_code=413,
                            content={"detail": f"Request payload exceeds maximum allowed size ({max_bytes} bytes)."},
                        )
                        await resp(scope, receive, send)
                        return
                except ValueError:
                    pass
            elif lname == b"transfer-encoding":
                if raw_val.strip():
                    has_transfer_encoding = True

        # Enforce body size limit on chunked / Transfer-Encoding requests even for GET/DELETE or routes that never read body (NEW-08).
        if has_transfer_encoding:
            buffered_chunks: list[bytes] = []
            received_bytes = 0
            while True:
                message = await receive()
                msg_type = message.get("type")
                if msg_type == "http.disconnect":
                    # Client disconnected mid-stream: abort without dispatching a truncated body downstream.
                    buffered_chunks.clear()
                    return
                if msg_type == "http.request":
                    chunk = message.get("body", b"")
                    if chunk:
                        received_bytes += len(chunk)
                        if received_bytes > max_bytes:
                            buffered_chunks.clear()
                            resp = JSONResponse(
                                status_code=413,
                                content={
                                    "detail": f"Request payload exceeds maximum allowed size ({max_bytes} bytes)."
                                },
                            )
                            await resp(scope, receive, send)
                            return
                        buffered_chunks.append(chunk)
                    if not message.get("more_body", False):
                        break

            buffered_body = buffered_chunks[0] if len(buffered_chunks) == 1 else b"".join(buffered_chunks)
            buffered_chunks.clear()
            body_sent = False

            async def replay_receive():
                nonlocal body_sent
                if not body_sent:
                    body_sent = True
                    return {"type": "http.request", "body": buffered_body, "more_body": False}
                return await receive()

            await self.app(scope, replay_receive, send)
            return

        received_bytes = 0
        response_started = False
        suppressed_non_413 = False
        exceeded_error: _PayloadTooLargeError | None = None

        async def bounded_receive():
            nonlocal received_bytes, exceeded_error
            message = await receive()
            if message.get("type") == "http.request":
                chunk = message.get("body", b"")
                if chunk:
                    received_bytes += len(chunk)
                    if received_bytes > max_bytes:
                        exceeded_error = _PayloadTooLargeError(max_bytes)
                        raise exceeded_error
            return message

        async def tracked_send(message):
            nonlocal response_started, suppressed_non_413
            if exceeded_error is not None and not response_started:
                if message.get("type") == "http.response.start":
                    if message.get("status") == 413:
                        response_started = True
                        await send(message)
                        return
                    # Downstream parser converted the oversized body error into 400/422; suppress and emit 413 below.
                    suppressed_non_413 = True
                    return
                if suppressed_non_413:
                    return
            if suppressed_non_413:
                return
            if message.get("type") == "http.response.start":
                response_started = True
            await send(message)

        try:
            await self.app(scope, bounded_receive, tracked_send)
        except _PayloadTooLargeError as exc:
            if response_started:
                raise
            resp = JSONResponse(status_code=413, content={"detail": str(exc.detail)})
            await resp(scope, receive, send)
            return

        if exceeded_error is not None and not response_started:
            resp = JSONResponse(status_code=413, content={"detail": str(exceeded_error.detail)})
            await resp(scope, receive, send)


# Register pure ASGI limiter BEFORE security_headers_middleware so it wraps FastAPI routes inside
# security_headers_middleware (preserving 403 fuzz guard, security headers, correlation IDs, and 413 access logs).
app.add_middleware(RequestBodySizeLimitMiddleware)


def _check_content_length(request: Request, max_bytes: int) -> None:
    raw_len = request.headers.get("content-length")
    if raw_len:
        try:
            if int(raw_len.strip()) > max_bytes:
                raise _PayloadTooLargeError(max_bytes)
        except ValueError:
            pass


async def _read_bounded_body(request: Request, max_bytes: int) -> bytes:
    """Stream request body up to max_bytes without unbounded memory allocation, caching on request._body."""
    _check_content_length(request, max_bytes)
    cached = getattr(request, "_body", None)
    if isinstance(cached, bytes):
        if len(cached) > max_bytes:
            raise _PayloadTooLargeError(max_bytes)
        return cached
    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > max_bytes:
            raise _PayloadTooLargeError(max_bytes)
        chunks.append(chunk)
    body = b"".join(chunks)
    request._body = body
    return body


async def _null_byte_location(request: Request, max_bytes: int) -> str | None:
    if "\x00" in request.scope["path"] or any(
        "\x00" in part for pair in request.query_params.multi_items() for part in pair
    ):
        return "parameters"
    if request.method in ("POST", "PUT", "PATCH"):
        _check_content_length(request, max_bytes)
        content_type = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
        is_json = not content_type or content_type == "application/json" or content_type.endswith("+json")
        if is_json or content_type.startswith("text/"):
            body = await _read_bounded_body(request, max_bytes)
            if b"\x00" in body or (is_json and _JSON_NUL_ESCAPE.search(body)):
                return "body"
    return None


@app.middleware("http")
async def security_headers_middleware(request: Request, call_next):
    started = time.perf_counter()
    incoming_ctx = normalize_incoming_context(request.headers, trusted_boundary=False)
    with correlation_scope(incoming_ctx):
        if incoming_ctx.spoofed_headers:
            emit_event_safe(
                module="infratwin.security",
                source="api",
                action="context.spoofed_header_ignored",
                category="SECURITY",
                level="WARNING",
                outcome="denied",
                details={
                    "ignored_headers": list(incoming_ctx.spoofed_headers),
                    "route": sanitize_string(request.url.path, max_len=200),
                    "method": request.method,
                },
            )

        fuzz_trigger: str | None = None
        if request.url.path not in ("/health/live", "/health/ready"):
            if request.headers.get("x-infratwin-fuzz", "").strip():
                fuzz_trigger = "x-infratwin-fuzz"
            elif "schemathesis" in request.headers.get("user-agent", "").lower():
                fuzz_trigger = "user-agent:schemathesis"

        app_env = get_app_env()
        max_body_bytes = get_max_request_body_bytes()
        payload_too_large_msg: str | None = None
        invalid_location: str | None = None
        if not (fuzz_trigger and app_env != "fuzz"):
            try:
                invalid_location = await _null_byte_location(request, max_body_bytes)
            except _PayloadTooLargeError as exc:
                payload_too_large_msg = str(exc.detail)
        try:
            if fuzz_trigger and app_env != "fuzz":
                emit_event_safe(
                    module="infratwin.security",
                    source="api",
                    action="security.fuzz_blocked",
                    category="SECURITY",
                    level="WARNING",
                    outcome="denied",
                    details={
                        "environment": app_env,
                        "route": sanitize_string(request.url.path, max_len=200),
                        "method": request.method,
                        "trigger": fuzz_trigger,
                    },
                )
                response = JSONResponse(
                    status_code=403,
                    content={
                        "detail": (
                            f"Fuzzing requests are blocked in environment '{app_env}'. "
                            "Run fuzz tests only against the isolated ephemeral 'infratwin-fuzz' stack (INFRATWIN_ENV=fuzz)."
                        )
                    },
                )
            elif payload_too_large_msg:
                response = JSONResponse(
                    status_code=413,
                    content={"detail": payload_too_large_msg},
                )
            elif invalid_location:
                response = JSONResponse(
                    status_code=422,
                    content={"detail": f"Null bytes (0x00) are not permitted in request {invalid_location}."},
                )
            else:
                response = await call_next(request)
        except _PayloadTooLargeError as exc:
            response = JSONResponse(
                status_code=413,
                content={"detail": str(exc.detail)},
            )
        except Exception as exc:
            duration_ms = (time.perf_counter() - started) * 1000.0
            route_obj = request.scope.get("route")
            route_template = getattr(route_obj, "path", None) or sanitize_string(request.url.path, max_len=200)
            emit_event_safe(
                module="infratwin.api",
                source="api",
                action="http.error",
                category="ACCESS",
                level="ERROR",
                outcome="failure",
                duration_ms=duration_ms,
                project_id=request.path_params.get("project_id"),
                error=exc,
                details={
                    "method": request.method,
                    "route": route_template,
                    "status_code": 500,
                    "client_host": request.client.host if request.client else "unknown",
                    "has_query": bool(request.query_params),
                    "query_keys": sorted(set(request.query_params.keys())),
                    "spoofed_headers_count": len(incoming_ctx.spoofed_headers),
                },
            )
            raise

        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        response.headers["X-Correlation-Id"] = incoming_ctx.correlation_id
        if incoming_ctx.request_id:
            response.headers["X-Request-Id"] = incoming_ctx.request_id
        response.headers["traceparent"] = incoming_ctx.traceparent
        if request.url.path.startswith(
            ("/api/v1/ai/", "/api/v1/discovery/", "/api/v1/auth/", "/api/v1/secrets", "/api/v1/access/", "/api/v1/audit-logs")
        ) or "/security/reports" in request.url.path:
            response.headers["Cache-Control"] = "no-store"

        duration_ms = (time.perf_counter() - started) * 1000.0
        status_code = response.status_code
        route_obj = request.scope.get("route")
        route_template = getattr(route_obj, "path", None) or sanitize_string(request.url.path, max_len=200)
        level = "ERROR" if status_code >= 500 else ("WARNING" if status_code >= 400 else "INFO")
        outcome = "denied" if status_code in (401, 403) else ("failure" if status_code >= 400 else "success")
        emit_event_safe(
            module="infratwin.api",
            source="api",
            action="http.access",
            category="ACCESS",
            level=level,
            outcome=outcome,
            duration_ms=duration_ms,
            project_id=request.path_params.get("project_id"),
            details={
                "method": request.method,
                "route": route_template,
                "status_code": status_code,
                "client_host": request.client.host if request.client else "unknown",
                "has_query": bool(request.query_params),
                "query_keys": sorted(set(request.query_params.keys())),
                "spoofed_headers_count": len(incoming_ctx.spoofed_headers),
            },
        )
        return response


app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ORIGINS,
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    allow_headers=[
        "Content-Type",
        "Authorization",
        "Accept-Language",
        "X-Requested-With",
        "X-Correlation-Id",
        "X-Operation-Id",
        "traceparent",
    ],
    expose_headers=["X-Correlation-Id", "X-Request-Id", "traceparent"],
)

app.include_router(api_router)
