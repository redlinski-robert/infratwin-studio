"""FastAPI application entrypoint for InfraTwin Studio."""
from contextlib import asynccontextmanager
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from app.api.v1.router import api_router
from app.core.config import APP_VERSION, AUTO_CREATE_SCHEMA, CORS_ORIGINS
from app.domain.manuals_db import seed_manuals
from app.domain.misconfigurations import seed_misconfigurations
from app.domain.vulnerabilities import seed_vulnerabilities
from app.persistence.db import Base, SessionLocal, engine
from app.registry.loader import seed
from app.registry.security_loader import seed_security_catalog


@asynccontextmanager
async def lifespan(_app: FastAPI):
    if AUTO_CREATE_SCHEMA:
        Base.metadata.create_all(engine)
    with SessionLocal() as db:
        seed(db)
        seed_vulnerabilities(db)
        seed_misconfigurations(db)
        seed_manuals(db)
        seed_security_catalog(db)
    yield


app = FastAPI(
    title="InfraTwin Studio API",
    description=(
        "Design-first digital infrastructure modelling platform. "
        "PostgreSQL source of truth + asynchronous Neo4j graph projection."
    ),
    version=APP_VERSION,
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ORIGINS,
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    allow_headers=["Content-Type", "Authorization", "X-Requested-With"],
)


@app.middleware("http")
async def security_headers_middleware(request: Request, call_next):
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    if request.url.path.startswith(
        ("/api/v1/ai/", "/api/v1/discovery/", "/api/v1/auth/", "/api/v1/secrets", "/api/v1/access/", "/api/v1/audit-logs")
    ):
        response.headers["Cache-Control"] = "no-store"
    return response


app.include_router(api_router)
