"""Core configuration for InfraTwin backend."""
from pathlib import Path
import os

BACKEND_ROOT = Path(__file__).resolve().parents[2]
APP_VERSION = "0.2.0-dev"
MODEL_SCHEMA_VERSION = "0.1"

DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./infratwin.db")
AUTO_CREATE_SCHEMA = os.getenv("AUTO_CREATE_SCHEMA", "1") == "1"

NEO4J_URI = os.getenv("NEO4J_URI", "bolt://localhost:7687")
NEO4J_USER = os.getenv("NEO4J_USER", "neo4j")
NEO4J_PASSWORD = os.getenv("NEO4J_PASSWORD", "")

REGISTRY_DIR = Path(os.getenv("REGISTRY_DIR", str(BACKEND_ROOT / "registry")))
TEMPLATES_DIR = Path(os.getenv("TEMPLATES_DIR", str(BACKEND_ROOT / "templates")))

NVD_API_KEY = os.getenv("NVD_API_KEY", "").strip()
VULN_FETCH_TIMEOUT_SEC = float(os.getenv("VULN_FETCH_TIMEOUT_SEC", "20"))

CORS_ORIGINS = [
    origin.strip()
    for origin in os.getenv(
        "CORS_ORIGINS",
        "http://localhost:5173,http://127.0.0.1:5173,http://localhost:8080,http://127.0.0.1:8080",
    ).split(",")
    if origin.strip()
]
