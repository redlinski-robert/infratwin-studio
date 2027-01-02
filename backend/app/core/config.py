"""Core configuration for InfraTwin backend."""
import logging
from pathlib import Path
import os

log = logging.getLogger("infratwin.config")

BACKEND_ROOT = Path(__file__).resolve().parents[2]
APP_VERSION = "0.3.0-rc.1"
MODEL_SCHEMA_VERSION = "0.1"

DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./infratwin.db")
_DEFAULT_AUTO_CREATE = "0" if DATABASE_URL.startswith("postgresql") else "1"
AUTO_CREATE_SCHEMA = os.getenv("AUTO_CREATE_SCHEMA", _DEFAULT_AUTO_CREATE) == "1"

# INFRA-386: Explicit PostgreSQL connection pool tuning (ignored on SQLite)
DB_POOL_SIZE = max(1, int(os.getenv("INFRATWIN_DB_POOL_SIZE", "5")))
DB_MAX_OVERFLOW = max(0, int(os.getenv("INFRATWIN_DB_MAX_OVERFLOW", "10")))
DB_POOL_TIMEOUT = max(1, int(os.getenv("INFRATWIN_DB_POOL_TIMEOUT", "30")))
DB_POOL_RECYCLE = max(60, int(os.getenv("INFRATWIN_DB_POOL_RECYCLE", "1800")))


def _read_env_int(name: str, default: int, minimum: int) -> int:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        return max(minimum, int(raw.strip()))
    except ValueError:
        return default


# ADR-012: PostgreSQL-native Python graph engine (legacy Neo4j engine retired in Stage 3).
VALID_GRAPH_ENGINES = frozenset({"pg_native"})
GRAPH_ENGINE = "pg_native"
GRAPH_CACHE_MAX_ENTRIES = _read_env_int("INFRATWIN_GRAPH_CACHE_MAX_ENTRIES", 64, 1)
GRAPH_CACHE_MAX_MB = _read_env_int("INFRATWIN_GRAPH_CACHE_MAX_MB", 64, 1)
# ADR-012 Stage 2 (P07): Checkpoint interval k=25 from GRAPH-BENCH-02 Pareto knee.
GRAPH_REVISION_CHECKPOINT_INTERVAL = _read_env_int("INFRATWIN_GRAPH_CHECKPOINT_INTERVAL", 25, 1)

# INFRA-386: Bounded request body size guard (16 MiB default -> HTTP 413 Payload Too Large)
MAX_REQUEST_BODY_BYTES = max(
    1024, int(os.getenv("INFRATWIN_MAX_REQUEST_BODY_BYTES", str(16 * 1024 * 1024)))
)

# INFRA-110 / REV-06 / REV-13: Server-side caps for synchronous HTTP /simulations/execute & persisted payload size
SIM_SYNC_MAX_WALL_TIME_MS = max(100, int(os.getenv("INFRATWIN_SIM_SYNC_MAX_WALL_TIME_MS", "30000")))
SIM_SYNC_MAX_MEMORY_MB = max(16, int(os.getenv("INFRATWIN_SIM_SYNC_MAX_MEMORY_MB", "512")))
SIM_SYNC_MAX_EVENTS = max(1, int(os.getenv("INFRATWIN_SIM_SYNC_MAX_EVENTS", "50000")))
SIM_SYNC_MAX_STEPS = max(1, int(os.getenv("INFRATWIN_SIM_SYNC_MAX_STEPS", "2000")))
SIM_SYNC_MAX_GRAPH_NODES = max(1, int(os.getenv("INFRATWIN_SIM_SYNC_MAX_GRAPH_NODES", "10000")))
SIM_SYNC_MAX_AST_NODES = max(1, int(os.getenv("INFRATWIN_SIM_SYNC_MAX_AST_NODES", "1024")))
SIM_SYNC_MAX_WAVES_PER_TIMESTAMP = max(
    1, int(os.getenv("INFRATWIN_SIM_SYNC_MAX_WAVES_PER_TIMESTAMP", "500"))
)
SIM_EXEC_MAX_PERSISTED_BYTES = max(
    4096, int(os.getenv("INFRATWIN_SIM_EXEC_MAX_PERSISTED_BYTES", str(2 * 1024 * 1024)))
)

REGISTRY_DIR = Path(os.getenv("REGISTRY_DIR", str(BACKEND_ROOT / "registry")))
TEMPLATES_DIR = Path(os.getenv("TEMPLATES_DIR", str(BACKEND_ROOT / "templates")))
CASE_STUDIES_DIR = Path(os.getenv("CASE_STUDIES_DIR", str(BACKEND_ROOT / "case_studies")))


def get_case_studies_dir() -> Path:
    """Read historical case-studies registry directory dynamically (supports test overrides)."""
    raw = os.getenv("CASE_STUDIES_DIR")
    if raw and raw.strip():
        return Path(raw.strip())
    return CASE_STUDIES_DIR


def get_events_registry_dir() -> Path:
    """Read versioned simulation events YAML registry directory dynamically."""
    raw = os.getenv("EVENTS_REGISTRY_DIR")
    if raw and raw.strip():
        return Path(raw.strip())
    return REGISTRY_DIR / "events"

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


def get_graph_engine() -> str:
    """Return active graph engine mode ('pg_native', ADR-012 Stage 3)."""
    configured = os.getenv("GRAPH_ENGINE", "").strip().lower()
    if configured and configured not in VALID_GRAPH_ENGINES:
        log.warning(
            "Ignoring unsupported GRAPH_ENGINE=%r; ADR-012 Stage 3 uses 'pg_native' exclusively.",
            configured,
        )
    return GRAPH_ENGINE


def get_graph_cache_max_entries() -> int:
    """Return maximum number of revision-keyed graph snapshots held in process RAM."""
    return _read_env_int("INFRATWIN_GRAPH_CACHE_MAX_ENTRIES", GRAPH_CACHE_MAX_ENTRIES, 1)


def get_graph_cache_max_bytes() -> int:
    """Return approximate memory ceiling (in bytes) for process-local graph snapshot cache."""
    return _read_env_int("INFRATWIN_GRAPH_CACHE_MAX_MB", GRAPH_CACHE_MAX_MB, 1) * 1024 * 1024


def get_graph_checkpoint_interval() -> int:
    """Return periodic full-checkpoint interval `k` for P07 graph_revisions (ADR-012 Stage 2)."""
    return _read_env_int(
        "INFRATWIN_GRAPH_CHECKPOINT_INTERVAL", GRAPH_REVISION_CHECKPOINT_INTERVAL, 1
    )


def get_max_request_body_bytes() -> int:
    """Read maximum allowed HTTP request body size dynamically (supports runtime/test env overrides)."""
    raw = os.getenv("INFRATWIN_MAX_REQUEST_BODY_BYTES")
    if raw is None or not raw.strip():
        return MAX_REQUEST_BODY_BYTES
    try:
        return max(1024, int(raw.strip()))
    except ValueError:
        return MAX_REQUEST_BODY_BYTES


def get_sim_sync_limit_caps() -> dict[str, int]:
    """Return dynamic server-side caps for synchronous HTTP simulation execution (REV-06)."""
    return {
        "max_wall_time_ms": _read_env_int("INFRATWIN_SIM_SYNC_MAX_WALL_TIME_MS", SIM_SYNC_MAX_WALL_TIME_MS, 100),
        "max_memory_mb": _read_env_int("INFRATWIN_SIM_SYNC_MAX_MEMORY_MB", SIM_SYNC_MAX_MEMORY_MB, 16),
        "max_events": _read_env_int("INFRATWIN_SIM_SYNC_MAX_EVENTS", SIM_SYNC_MAX_EVENTS, 1),
        "max_steps": _read_env_int("INFRATWIN_SIM_SYNC_MAX_STEPS", SIM_SYNC_MAX_STEPS, 1),
        "max_graph_nodes": _read_env_int("INFRATWIN_SIM_SYNC_MAX_GRAPH_NODES", SIM_SYNC_MAX_GRAPH_NODES, 1),
        "max_ast_nodes": _read_env_int("INFRATWIN_SIM_SYNC_MAX_AST_NODES", SIM_SYNC_MAX_AST_NODES, 1),
        "max_waves_per_timestamp": _read_env_int(
            "INFRATWIN_SIM_SYNC_MAX_WAVES_PER_TIMESTAMP", SIM_SYNC_MAX_WAVES_PER_TIMESTAMP, 1
        ),
    }


def get_sim_exec_max_persisted_bytes() -> int:
    """Return dynamic byte budget for persisted SimulationExecution JSON blobs (REV-13)."""
    return _read_env_int("INFRATWIN_SIM_EXEC_MAX_PERSISTED_BYTES", SIM_EXEC_MAX_PERSISTED_BYTES, 4096)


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
