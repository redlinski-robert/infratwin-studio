"""Core configuration for InfraTwin backend."""
import logging
from pathlib import Path
import os

log = logging.getLogger("infratwin.config")

BACKEND_ROOT = Path(__file__).resolve().parents[2]
APP_VERSION = "0.2.0-dev"
MODEL_SCHEMA_VERSION = "0.1"

DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./infratwin.db")
_DEFAULT_AUTO_CREATE = "0" if DATABASE_URL.startswith("postgresql") else "1"
AUTO_CREATE_SCHEMA = os.getenv("AUTO_CREATE_SCHEMA", _DEFAULT_AUTO_CREATE) == "1"

# INFRA-386: Explicit PostgreSQL connection pool tuning (ignored on SQLite)
DB_POOL_SIZE = max(1, int(os.getenv("INFRATWIN_DB_POOL_SIZE", "5")))
DB_MAX_OVERFLOW = max(0, int(os.getenv("INFRATWIN_DB_MAX_OVERFLOW", "10")))
DB_POOL_TIMEOUT = max(1, int(os.getenv("INFRATWIN_DB_POOL_TIMEOUT", "30")))
DB_POOL_RECYCLE = max(60, int(os.getenv("INFRATWIN_DB_POOL_RECYCLE", "1800")))

NEO4J_URI = os.getenv("NEO4J_URI", "bolt://localhost:7687")
NEO4J_USER = os.getenv("NEO4J_USER", "neo4j")
NEO4J_PASSWORD = os.getenv("NEO4J_PASSWORD", "")
NEO4J_MAX_CONNECTION_POOL_SIZE = max(1, int(os.getenv("INFRATWIN_NEO4J_POOL_SIZE", "16")))
NEO4J_CONNECTION_ACQUISITION_TIMEOUT = float(
    os.getenv("INFRATWIN_NEO4J_ACQUIRE_TIMEOUT_SEC", "10")
)

# INFRA-386: Bounded request body size guard (16 MiB default -> HTTP 413 Payload Too Large)
MAX_REQUEST_BODY_BYTES = max(
    1024, int(os.getenv("INFRATWIN_MAX_REQUEST_BODY_BYTES", str(16 * 1024 * 1024)))
)

REGISTRY_DIR = Path(os.getenv("REGISTRY_DIR", str(BACKEND_ROOT / "registry")))
TEMPLATES_DIR = Path(os.getenv("TEMPLATES_DIR", str(BACKEND_ROOT / "templates")))

NVD_API_KEY = os.getenv("NVD_API_KEY", "").strip()
VULN_FETCH_TIMEOUT_SEC = float(os.getenv("VULN_FETCH_TIMEOUT_SEC", "20"))

# SEC-01: Auth mode ("single_user" = frictionless local admin default; "rbac" = multi-user project isolation)
AUTH_MODE = os.getenv("INFRATWIN_AUTH_MODE", "single_user").strip().lower()
SESSION_TTL_HOURS = int(os.getenv("INFRATWIN_SESSION_TTL_HOURS", "24"))
SECRETS_MASTER_KEY = os.getenv("INFRATWIN_SECRETS_KEY", "").strip()

VALID_ENVIRONMENTS = frozenset({"dev", "qa", "staging", "prod", "fuzz"})
APP_ENV = os.getenv("INFRATWIN_ENV", "dev").strip().lower()

CORS_ORIGINS = [
    origin.strip()
    for origin in os.getenv(
        "CORS_ORIGINS",
        "http://localhost:5173,http://127.0.0.1:5173,http://localhost:8080,http://127.0.0.1:8080",
    ).split(",")
    if origin.strip()
]


def get_app_env() -> str:
    """Return normalized runtime environment (`dev`, `qa`, `staging`, `prod`, `fuzz`)."""
    env = os.getenv("INFRATWIN_ENV", APP_ENV).strip().lower()
    return env if env in VALID_ENVIRONMENTS else "dev"


def get_auth_mode() -> str:
    """Read current auth mode dynamically (allows env overrides in tests without reloading modules)."""
    mode = os.getenv("INFRATWIN_AUTH_MODE", AUTH_MODE).strip().lower()
    return mode if mode in ("single_user", "rbac") else "single_user"


def get_max_request_body_bytes() -> int:
    """Read maximum allowed HTTP request body size dynamically (supports runtime/test env overrides)."""
    raw = os.getenv("INFRATWIN_MAX_REQUEST_BODY_BYTES")
    if raw is None or not raw.strip():
        return MAX_REQUEST_BODY_BYTES
    try:
        return max(1024, int(raw.strip()))
    except ValueError:
        return MAX_REQUEST_BODY_BYTES


def validate_runtime_security_config() -> None:
    """Enforce fail-fast Vault master key configuration in RBAC mode and warn in single_user mode."""
    mode = get_auth_mode()
    env = get_app_env()
    if env == "prod" and mode != "rbac":
        log.warning(
            "INFRATWIN_ENV=prod is running with INFRATWIN_AUTH_MODE=%s; use INFRATWIN_AUTH_MODE=rbac in production.",
            mode,
        )
    has_key = bool(os.getenv("INFRATWIN_SECRETS_KEY", "").strip())
    if not has_key:
        if mode == "rbac":
            raise RuntimeError(
                "Configuration error: INFRATWIN_SECRETS_KEY must be set when INFRATWIN_AUTH_MODE=rbac. "
                "Provide a 32-byte Fernet key or strong master passphrase in .env before starting the backend."
            )
        log.warning(
            "INFRATWIN_SECRETS_KEY is not set; using derived local development fallback key "
            "(single_user mode only). Configure INFRATWIN_SECRETS_KEY in .env for persistent/production use."
        )
