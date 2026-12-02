"""Application-level security validators (XSS URL safety, SSRF protection, CRLF & path guards)."""
from __future__ import annotations

import ipaddress
import re
import unicodedata
from urllib.parse import urlparse

_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_LLM_MODEL_RE = re.compile(r"^[a-zA-Z0-9._:/-]{1,120}$")
_FORBIDDEN_SINGLE_LINE_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"})
_FORBIDDEN_MULTILINE_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Co", "Cn"})
_ALLOWED_MULTILINE_CONTROLS = frozenset({"\n", "\r", "\t"})

# Cloud metadata & internal InfraTwin stack hostnames that must NEVER be probed via SSRF
_BLOCKED_HOSTNAMES = {
    "metadata",
    "metadata.google.internal",
    "metadata.goog",
    "instance-data",
    "postgres",
    "neo4j",
    "api",
    "frontend",
    "graph-worker",
    "migrate",
}

_BLOCKED_INTERNAL_PORTS = {5432, 7474, 7687, 6379}


def reject_control_chars(value: str, field_name: str = "wartość") -> str:
    """Reject CR/LF/NUL and C0/C1 control characters (prevents HTTP header / CRLF injection)."""
    if _CONTROL_RE.search(value):
        raise ValueError(f"Pole „{field_name}” zawiera niedozwolone znaki kontrolne.")
    return value


def validate_safe_single_line_text(value: str, field_name: str = "wartość") -> str:
    """Reject C0/C1 control chars, Bidi/format controls (Cf), surrogates (Cs), PUA (Co), unassigned (Cn), and line separators."""
    for ch in value:
        if unicodedata.category(ch) in _FORBIDDEN_SINGLE_LINE_CATEGORIES:
            raise ValueError(
                f"Pole „{field_name}” zawiera niedozwolone znaki kontrolne lub nieobsługiwane znaki Unicode."
            )
    return value


def validate_safe_multiline_text(value: str, field_name: str = "wartość") -> str:
    """Allow standard newlines/tabs while rejecting other control chars, Bidi/format controls, surrogates, PUA, and unassigned Unicode."""
    for ch in value:
        if ch in _ALLOWED_MULTILINE_CONTROLS:
            continue
        if unicodedata.category(ch) in _FORBIDDEN_MULTILINE_CATEGORIES:
            raise ValueError(
                f"Pole „{field_name}” zawiera niedozwolone znaki kontrolne lub nieobsługiwane znaki Unicode."
            )
    return value


def validate_safe_http_url(
    url: str,
    *,
    field_name: str = "URL",
    allow_empty: bool = False,
    max_length: int = 1000,
) -> str:
    """Ensure a user- or LLM-supplied URL uses strictly http(s):// with a valid host (prevents javascript:/data: XSS)."""
    cleaned = (url or "").strip()
    if not cleaned:
        if allow_empty:
            return ""
        raise ValueError(f"Pole „{field_name}” nie może być puste.")
    if len(cleaned) > max_length:
        raise ValueError(f"Pole „{field_name}” przekracza maksymalną długość ({max_length} znaków).")
    if _CONTROL_RE.search(cleaned) or any(ch.isspace() for ch in cleaned):
        raise ValueError(f"Pole „{field_name}” zawiera niedozwolone białe znaki lub znaki kontrolne.")

    parsed = urlparse(cleaned)
    if parsed.scheme.lower() not in ("http", "https"):
        raise ValueError(
            f"Pole „{field_name}” musi zaczynać się od https:// lub http:// (schemat „{parsed.scheme or 'brak'}” jest zabroniony)."
        )
    if not parsed.hostname:
        raise ValueError(f"Pole „{field_name}” musi zawierać poprawną nazwę hosta.")
    return cleaned


def _parse_ip(hostname: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    raw = hostname.strip().strip("[]")
    try:
        ip = ipaddress.ip_address(raw)
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
            return ip.ipv4_mapped
        return ip
    except ValueError:
        # Also catch integer-encoded IPv4 (e.g. 2852039166 -> 169.254.169.254)
        if raw.isdigit():
            try:
                num = int(raw)
                if 0 <= num <= 0xFFFFFFFF:
                    return ipaddress.IPv4Address(num)
            except ValueError:
                pass
        return None


def validate_outbound_url(
    url: str,
    *,
    field_name: str = "URL",
    allow_private: bool = True,
    block_internal_stack: bool = True,
) -> str:
    """SSRF guard for outbound backend HTTP requests (Discovery Live API, OpenAI-compatible LLM).

    - Enforces http:// or https:// without embedded credentials or control chars.
    - Always blocks cloud metadata endpoints (169.254.0.0/16, fe80::/10, fd00:ec2::254, metadata.google.internal).
    - Always blocks unspecified/multicast addresses (0.0.0.0, ::) and internal InfraTwin DB/stack services.
    - When `allow_private=False`, also blocks loopback and RFC1918 private ranges.
    """
    cleaned = validate_safe_http_url(url, field_name=field_name)
    parsed = urlparse(cleaned)

    if parsed.username or parsed.password:
        raise ValueError(
            f"Pole „{field_name}” nie może zawierać poświadczeń (user:pass@) w adresie URL."
        )

    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        raise ValueError(f"Pole „{field_name}” wymaga poprawnego hosta.")

    if block_internal_stack and host in _BLOCKED_HOSTNAMES:
        raise ValueError(
            f"Dostęp do hosta „{host}” jest zablokowany ze względów bezpieczeństwa (ochrona SSRF / metadane / usługi wewnętrzne)."
        )

    port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
    if block_internal_stack and port in _BLOCKED_INTERNAL_PORTS and host in (
        "localhost",
        "127.0.0.1",
        "::1",
        "host.docker.internal",
        *_BLOCKED_HOSTNAMES,
    ):
        raise ValueError(
            f"Połączenie na port {port} na hoście „{host}” jest zablokowane (ochrona wewnętrznych baz danych)."
        )

    ip = _parse_ip(host)
    if ip is not None:
        if ip.is_link_local or ip.is_multicast or ip.is_unspecified or ip.is_reserved:
            raise ValueError(
                f"Adres IP „{ip}” jest zablokowany (ochrona SSRF: link-local / cloud metadata / reserved)."
            )
        if str(ip) in ("fd00:ec2::254", "169.254.169.254", "169.254.170.2"):
            raise ValueError(f"Adres metadanych chmurowych „{ip}” jest zablokowany (SSRF).")
        if not allow_private and (ip.is_private or ip.is_loopback):
            raise ValueError(f"Prywatny lub lokalny adres IP „{ip}” jest niedozwolony dla tego endpointu.")

    return cleaned


def validate_llm_model_name(model_name: str) -> str:
    """Validate LLM model identifier to prevent URL path/query injection (e.g. ../ or ?key=)."""
    cleaned = (model_name or "").strip()
    if not cleaned or not _LLM_MODEL_RE.match(cleaned) or ".." in cleaned:
        raise ValueError(
            "Nieprawidłowa nazwa modelu LLM (dozwolone znaki: litery, cyfry, '.', '_', '-', ':', '/')."
        )
    return cleaned


def has_null_byte(value) -> bool:
    """Recursively check if a JSON-compatible value contains NUL bytes."""
    if isinstance(value, str):
        return "\x00" in value
    if isinstance(value, dict):
        return any(has_null_byte(k) or has_null_byte(v) for k, v in value.items())
    if isinstance(value, list):
        return any(has_null_byte(v) for v in value)
    return False
