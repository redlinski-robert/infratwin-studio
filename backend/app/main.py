"""FastAPI application entrypoint for InfraTwin Studio."""
from contextlib import asynccontextmanager
import re
import time
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from sqlalchemy.exc import DataError, IntegrityError
from app.api.v1.router import api_router
from app.core.config import (
    APP_VERSION,
    AUTO_CREATE_SCHEMA,
    CORS_ORIGINS,
    get_auth_mode,
    validate_runtime_security_config,
)
from app.core.structured_logging import (
    configure_json_logging,
    emit_event_safe,
    sanitize_string,
)
from app.domain.manuals_db import seed_manuals
from app.domain.misconfigurations import seed_misconfigurations
from app.domain.vulnerabilities import seed_vulnerabilities
from app.persistence.db import Base, SessionLocal, engine
from app.registry.loader import seed
from app.registry.security_loader import seed_security_catalog


class ValidationIssue(BaseModel):
    loc: list[str | int]
    msg: str
    type: str


class InputValidationError(BaseModel):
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
            "app_version": APP_VERSION,
            "auto_create_schema": AUTO_CREATE_SCHEMA,
        },
    )
    yield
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
            "app_version": APP_VERSION,
            "auto_create_schema": AUTO_CREATE_SCHEMA,
        },
    )


app = FastAPI(
    title="InfraTwin Studio API",
    description=(
        "Design-first digital infrastructure modelling platform. "
        "PostgreSQL source of truth + asynchronous Neo4j graph projection."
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


# Match a JSON NUL escape only when it follows an even number of escaped backslashes.
_JSON_NUL_ESCAPE = re.compile(rb"(?<!\\)(?:\\\\)*\\u0000")


async def _null_byte_location(request: Request) -> str | None:
    if "\x00" in request.scope["path"] or any(
        "\x00" in part for pair in request.query_params.multi_items() for part in pair
    ):
        return "parameters"
    if request.method in ("POST", "PUT", "PATCH"):
        content_type = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
        is_json = not content_type or content_type == "application/json" or content_type.endswith("+json")
        if is_json or content_type.startswith("text/"):
            body = await request.body()
            if b"\x00" in body or (is_json and _JSON_NUL_ESCAPE.search(body)):
                return "body"
    return None


@app.middleware("http")
async def security_headers_middleware(request: Request, call_next):
    started = time.perf_counter()
    invalid_location = await _null_byte_location(request)
    try:
        if invalid_location:
            response = JSONResponse(
                status_code=422,
                content={"detail": f"Null bytes (0x00) are not permitted in request {invalid_location}."},
            )
        else:
            response = await call_next(request)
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
            },
        )
        raise

    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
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
        },
    )
    return response


app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ORIGINS,
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    allow_headers=["Content-Type", "Authorization", "X-Requested-With"],
)

app.include_router(api_router)
