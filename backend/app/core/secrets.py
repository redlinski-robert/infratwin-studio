"""Encrypted Secrets Vault (Fernet AES+HMAC) and recursive secret redaction for exports & logs."""
from __future__ import annotations

import base64
import copy
import hashlib
import os
import re
from typing import Any

from cryptography.fernet import Fernet, InvalidToken
from sqlalchemy.orm import Session

from app.core.config import get_auth_mode
from app.persistence.models import SecretRecord

REDACTED_PLACEHOLDER = "[REDACTED]"

_SECRET_KEY_SUBSTRINGS = (
    "password",
    "passwd",
    "secret",
    "api_key",
    "apikey",
    "bearer_token",
    "access_token",
    "refresh_token",
    "auth_token",
    "private_key",
    "client_secret",
    "pve_token",
    "proxmox_token",
)

_SECRET_VALUE_PATTERNS = (
    re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"\bPVEAPIToken=[^\s\"']+=[^\s\"']+\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{20,}"),
    re.compile(r"(https?://)([^:\s/@]+):([^@\s/]+)@"),
)

# Ephemeral local dev fallback key when INFRATWIN_SECRETS_KEY is not set in .env.
# Derived deterministically per-process/env only for local convenience; production MUST set INFRATWIN_SECRETS_KEY.
_FALLBACK_KEY_BYTES: bytes | None = None


def _derive_fernet_key(raw: str) -> bytes:
    """Accept either a valid 44-char Fernet key or derive one cleanly via SHA-256."""
    raw_bytes = raw.encode("utf-8")
    try:
        decoded = base64.urlsafe_b64decode(raw_bytes)
        if len(decoded) == 32:
            return raw_bytes
    except (ValueError, TypeError):
        # Not a raw base64 Fernet key; derive a 32-byte key deterministically below.
        return base64.urlsafe_b64encode(hashlib.sha256(raw_bytes).digest())
    digest = hashlib.sha256(raw_bytes).digest()
    return base64.urlsafe_b64encode(digest)


def is_external_master_key_configured() -> bool:
    return bool(os.getenv("INFRATWIN_SECRETS_KEY", "").strip())


def _get_fernet() -> Fernet:
    global _FALLBACK_KEY_BYTES
    env_key = os.getenv("INFRATWIN_SECRETS_KEY", "").strip()
    if env_key:
        return Fernet(_derive_fernet_key(env_key))
    if get_auth_mode() == "rbac":
        raise RuntimeError(
            "INFRATWIN_SECRETS_KEY is required when INFRATWIN_AUTH_MODE=rbac; "
            "refusing to use derived development fallback key."
        )
    # Derive stable local dev key from DB URL + static app salt so local dev restarts keep vault readable
    # while still never storing the key inside the database.
    if _FALLBACK_KEY_BYTES is None:
        seed = f"infratwin-dev-vault::{os.getenv('DATABASE_URL', 'sqlite:///./infratwin.db')}"
        _FALLBACK_KEY_BYTES = _derive_fernet_key(seed)
    return Fernet(_FALLBACK_KEY_BYTES)


def encrypt_secret(plaintext: str) -> str:
    if not plaintext:
        raise ValueError("Wartość sekretu nie może być pusta.")
    return _get_fernet().encrypt(plaintext.encode("utf-8")).decode("ascii")


def decrypt_secret(ciphertext: str) -> str:
    try:
        return _get_fernet().decrypt(ciphertext.encode("ascii")).decode("utf-8")
    except InvalidToken as exc:
        raise ValueError(
            "Nie można odszyfrować sekretu (sprawdź klucz INFRATWIN_SECRETS_KEY)."
        ) from exc


def secret_fingerprint(plaintext: str) -> str:
    """Return a non-sensitive visual hint (never reveals the full secret)."""
    cleaned = plaintext.strip()
    tail = cleaned[-4:] if len(cleaned) >= 8 else ""
    digest = hashlib.sha256(cleaned.encode("utf-8")).hexdigest()[:8]
    return f"sha256:{digest} (••••{tail})" if tail else f"sha256:{digest}"


def resolve_secret_plaintext(
    db: Session,
    secret_id: str,
    *,
    allowed_project_ids: set[str] | None = None,
) -> str:
    """Server-side only secret resolution for Discovery / AI outbound connectors."""
    row = db.get(SecretRecord, secret_id)
    if not row:
        raise ValueError("Wybrany sekret nie istnieje w magazynie.")
    if allowed_project_ids is not None and row.project_id is not None and row.project_id not in allowed_project_ids:
        raise PermissionError("Brak uprawnień do użycia sekretu z innego projektu.")
    return decrypt_secret(row.ciphertext)


def _is_secret_key_name(key: str) -> bool:
    low = key.lower().strip()
    if low in ("secret_id", "secret_ref", "password_policy", "tls_enabled", "auth_type", "token_ttl"):
        return False
    return any(tok in low for tok in _SECRET_KEY_SUBSTRINGS)


def redact_text_secrets(text: str) -> str:
    """Mask common inline credential patterns in free-form strings / exports."""
    if not text:
        return text
    out = text
    for pattern in _SECRET_VALUE_PATTERNS:
        if pattern.groups == 3:
            out = pattern.sub(r"\1[REDACTED]:[REDACTED]@", out)
        else:
            out = pattern.sub(REDACTED_PLACEHOLDER, out)
    return out


def redact_secrets(value: Any, *, key_hint: str | None = None) -> Any:
    """Recursively redact secret keys and inline token/key values from JSON-like structures."""
    if key_hint and _is_secret_key_name(key_hint):
        if value in (None, "", [], {}):
            return value
        return REDACTED_PLACEHOLDER

    if isinstance(value, str):
        return redact_text_secrets(value)
    if isinstance(value, list):
        return [redact_secrets(item) for item in value]
    if isinstance(value, dict):
        sanitized: dict[str, Any] = {}
        for k, v in value.items():
            k_str = str(k)
            sanitized[k] = redact_secrets(v, key_hint=k_str)
        return sanitized
    return copy.deepcopy(value)


def sanitize_model_dict_for_export(model_dict: dict[str, Any]) -> dict[str, Any]:
    """Return a secret-free copy of a serialized InfraTwin model dictionary."""
    return redact_secrets(model_dict)
