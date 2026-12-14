"""LOG-01: Versioned JSON structured event logging, sanitization, bounded persistence, and retention.

Technical event logging is intentionally separated from Audit Trail (`audit_logs`):
- `audit_logs` retains transactional durability for security/business audit actions.
- `structured_events` stores technical/operational JSON events with bounded queueing,
  explicit drop signals on overload or storage failure, and configurable retention/pruning.
"""
from __future__ import annotations

from collections import deque
from datetime import datetime, timedelta, timezone
import json
import logging
import os
import re
import sys
import threading
import time
from typing import Any, Callable
import uuid

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator
from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from app.core.correlation import get_correlation_context
from app.core.secrets import REDACTED_PLACEHOLDER, redact_text_secrets

EVENT_SCHEMA_VERSION = "1.0"
SUPPORTED_SCHEMA_VERSIONS: frozenset[str] = frozenset({EVENT_SCHEMA_VERSION})

EVENT_LEVEL_NUMBERS: dict[str, int] = {
    "TRACE": 5,
    "DEBUG": 10,
    "INFO": 20,
    "WARNING": 30,
    "ERROR": 40,
    "CRITICAL": 50,
}

BASE_EVENT_CATEGORIES: frozenset[str] = frozenset(
    {
        "SYSTEM",
        "APPLICATION",
        "ACCESS",
        "AUTHENTICATION",
        "AUTHORIZATION",
        "SECURITY",
        "AUDIT",
        "DATABASE",
        "PROJECT",
        "COMPONENT",
        "GRAPH",
        "SIMULATION",
        "VALIDATION",
        "IAC",
        "GIT",
        "MCP",
        "AGENT",
        "INTEGRATION",
        "TASK",
        "PERFORMANCE",
        "CONFIGURATION",
        "BACKUP",
    }
)
_EVENT_CATEGORIES: set[str] = set(BASE_EVENT_CATEGORIES)

EVENT_OUTCOMES: frozenset[str] = frozenset({"success", "failure", "denied", "partial", "skipped"})

MAX_NESTING_DEPTH = 6
MAX_COLLECTION_ITEMS = 50
MAX_STRING_LEN = 512
MAX_DETAILS_BYTES = 8192

_EXTRA_SECRET_KEYS = (
    "password",
    "passwd",
    "secret",
    "api_key",
    "apikey",
    "token",
    "authorization",
    "cookie",
    "set-cookie",
    "credential",
    "private_key",
    "client_secret",
    "session_id",
    "jwt",
    "x-api-key",
    "x-goog-api-key",
    "pesel",
    "ssn",
)

_SAFE_METADATA_KEYS = frozenset(
    {
        "secret_id",
        "secret_ref",
        "password_policy",
        "tls_enabled",
        "auth_type",
        "auth_mode",
        "token_ttl",
        "has_query",
        "query_keys",
        "status_code",
        "method",
        "route",
        "client_host",
        "provider",
        "revision",
        "twin_id",
        "outbox_event_id",
        "components_count",
        "phase",
        "graph_engine",
        "app_version",
        "auto_create_schema",
        "reason",
        "dropped_total",
        "queue_size",
        "queue_max",
        "deleted_count",
        "retention_days",
        "max_rows",
    }
)

_FORBIDDEN_GENERIC_KEYS = frozenset(
    {
        "body",
        "raw_body",
        "raw_query",
        "query_string",
        "headers",
        "raw_headers",
        "content",
        "report_content",
        "ciphertext",
    }
)

_EVENT_DETAIL_ALLOWLISTS: dict[str, frozenset[str]] = {
    "http.access": frozenset(
        {"method", "route", "status_code", "client_host", "has_query", "query_keys", "spoofed_headers_count"}
    ),
    "http.error": frozenset(
        {"method", "route", "status_code", "client_host", "has_query", "query_keys", "spoofed_headers_count"}
    ),
    "context.spoofed_header_ignored": frozenset({"ignored_headers", "route", "method"}),
    "security.fuzz_blocked": frozenset({"environment", "route", "method", "trigger"}),
    "graph.projection.completed": frozenset({"twin_id", "revision", "outbox_event_id", "components_count"}),
    "graph.projection.deleted": frozenset({"twin_id", "outbox_event_id"}),
    "graph.projection.failed": frozenset({"twin_id", "outbox_event_id"}),
    "system.lifecycle": frozenset(
        {"phase", "auth_mode", "environment", "graph_engine", "app_version", "auto_create_schema"}
    ),
    "logging.dropped": frozenset({"reason", "dropped_total", "queue_size", "queue_max"}),
    "logging.retention.pruned": frozenset({"deleted_count", "retention_days", "max_rows"}),
    "model.layout.updated": frozenset({"twin_id", "revision", "component_count"}),
    "auth.denied": frozenset(
        {"required_permission", "target_project_id", "suppressed_prior_count", "audit_persist_failed"}
    ),
    "auth.denied.suppressed": frozenset(
        {"required_permission", "target_project_id", "suppressed_count", "window_seconds", "audit_persist_failed"}
    ),
    "auth.login": frozenset(
        {"reason", "username", "username_hash", "username_length", "account_exists", "audit_persist_failed"}
    ),
    "component.changed": frozenset({"twin_id", "revision", "change_kind"}),
    "component.changed.summary": frozenset(
        {
            "twin_id",
            "revision",
            "truncated",
            "emitted_count",
            "omitted_count",
            "total_changed",
            "added_count",
            "modified_count",
            "removed_count",
            "omitted_component_ids",
        }
    ),
}

_CONTROL_CHAR_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_CATEGORY_NAME_RE = re.compile(r"^[A-Z][A-Z0-9_]{1,31}$")


class EventSchemaError(ValueError):
    """Raised when an event violates the versioned LOG-01 schema contract."""


def register_event_category(category: str) -> str:
    """Register an additional uppercase event category in the extensible catalog."""
    normalized = str(category).strip().upper()
    if not _CATEGORY_NAME_RE.match(normalized):
        raise EventSchemaError(f"Invalid event category name: {category!r}")
    _EVENT_CATEGORIES.add(normalized)
    return normalized


def register_detail_allowlist(action: str, allowed_keys: set[str] | frozenset[str]) -> None:
    """Register or replace the allowed detail keys for a specific event action."""
    _EVENT_DETAIL_ALLOWLISTS[str(action).strip()] = frozenset(str(k) for k in allowed_keys)


def get_registered_categories() -> frozenset[str]:
    return frozenset(_EVENT_CATEGORIES)


def utc_timestamp_iso(dt: datetime | None = None) -> str:
    """Return UTC timestamp with microsecond precision and explicit Z suffix."""
    val = dt or datetime.now(timezone.utc)
    if val.tzinfo is None:
        val = val.replace(tzinfo=timezone.utc)
    else:
        val = val.astimezone(timezone.utc)
    return val.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def parse_utc_timestamp(ts: str | datetime) -> datetime:
    if isinstance(ts, datetime):
        return ts.replace(tzinfo=timezone.utc) if ts.tzinfo is None else ts.astimezone(timezone.utc)
    cleaned = ts.strip()
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    parsed = datetime.fromisoformat(cleaned)
    return parsed.replace(tzinfo=timezone.utc) if parsed.tzinfo is None else parsed.astimezone(timezone.utc)


def _is_sensitive_key(key: str) -> bool:
    low = key.lower().strip()
    if low in _SAFE_METADATA_KEYS:
        return False
    return any(tok in low for tok in _EXTRA_SECRET_KEYS)


def sanitize_string(text: str, *, max_len: int = MAX_STRING_LEN) -> str:
    """Redact inline secrets, neutralize control/newline log-forging characters, and enforce length caps."""
    redacted = redact_text_secrets(text)
    cleaned = _CONTROL_CHAR_RE.sub("", redacted)
    cleaned = cleaned.replace("\r\n", "\\n").replace("\r", "\\n").replace("\n", "\\n")
    if len(cleaned) > max_len:
        suffix = "...[truncated]"
        keep = max(0, max_len - len(suffix))
        cleaned = cleaned[:keep] + suffix
    return cleaned


def sanitize_error(exc: BaseException | dict[str, Any] | None) -> dict[str, str] | None:
    if exc is None:
        return None
    if isinstance(exc, BaseException):
        return {
            "type": sanitize_string(type(exc).__name__, max_len=120),
            "message": sanitize_string(str(exc) or type(exc).__name__, max_len=MAX_STRING_LEN),
        }
    if isinstance(exc, dict):
        err_type = str(exc.get("type") or "Error")
        err_msg = str(exc.get("message") or "")
        return {
            "type": sanitize_string(err_type, max_len=120),
            "message": sanitize_string(err_msg, max_len=MAX_STRING_LEN),
        }
    raise EventSchemaError(f"Unsupported error payload type: {type(exc).__name__}")


def sanitize_value(value: Any, *, key_hint: str | None = None, depth: int = 0) -> Any:
    """Recursively sanitize nested values, exceptions, and non-JSON objects safely."""
    if key_hint and _is_sensitive_key(key_hint):
        if value in (None, "", [], {}):
            return value
        return REDACTED_PLACEHOLDER

    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        return sanitize_string(value)
    if isinstance(value, BaseException):
        return sanitize_error(value)
    if isinstance(value, datetime):
        return utc_timestamp_iso(value)

    if depth >= MAX_NESTING_DEPTH:
        return "[max_depth_reached]"

    if isinstance(value, dict):
        out: dict[str, Any] = {}
        items = list(value.items())
        for idx, (k, v) in enumerate(items):
            if idx >= MAX_COLLECTION_ITEMS:
                out["_truncated_keys"] = len(items) - MAX_COLLECTION_ITEMS
                break
            k_str = sanitize_string(str(k), max_len=120)
            out[k_str] = sanitize_value(v, key_hint=k_str, depth=depth + 1)
        return out

    if isinstance(value, (list, tuple, set, frozenset)):
        seq = list(value)
        sanitized_list = [
            sanitize_value(item, depth=depth + 1) for item in seq[:MAX_COLLECTION_ITEMS]
        ]
        if len(seq) > MAX_COLLECTION_ITEMS:
            sanitized_list.append(f"...[{len(seq) - MAX_COLLECTION_ITEMS} more items]")
        return sanitized_list

    return sanitize_string(str(value))


def sanitize_details(action: str, details: dict[str, Any] | None) -> dict[str, Any]:
    """Apply per-action allowlist, recursive redaction, and total JSON byte budget."""
    if not details:
        return {}
    if not isinstance(details, dict):
        raise EventSchemaError("Event details must be a dictionary")

    allowlist = _EVENT_DETAIL_ALLOWLISTS.get(action)
    filtered: dict[str, Any] = {}
    dropped_keys = 0

    for raw_k, raw_v in details.items():
        k_str = sanitize_string(str(raw_k), max_len=120)
        if allowlist is not None:
            if k_str not in allowlist:
                dropped_keys += 1
                continue
        elif k_str.lower() in _FORBIDDEN_GENERIC_KEYS:
            dropped_keys += 1
            continue
        filtered[k_str] = sanitize_value(raw_v, key_hint=k_str, depth=0)

    if dropped_keys:
        filtered["_filtered_keys"] = dropped_keys

    encoded = json.dumps(filtered, ensure_ascii=False, separators=(",", ":"), default=str).encode("utf-8")
    if len(encoded) <= MAX_DETAILS_BYTES:
        return filtered

    # Enforce byte budget deterministically by keeping compact keys and noting truncation
    bounded: dict[str, Any] = {}
    budget = MAX_DETAILS_BYTES - 128
    used = 2
    truncated = 0
    for k, v in filtered.items():
        chunk = json.dumps({k: v}, ensure_ascii=False, separators=(",", ":"), default=str).encode("utf-8")
        if used + len(chunk) <= budget:
            bounded[k] = v
            used += len(chunk)
        else:
            truncated += 1
    bounded["_truncated_fields"] = truncated
    return bounded


class EventErrorDetail(BaseModel):
    model_config = ConfigDict(extra="forbid")

    type: str = Field(min_length=1, max_length=120)
    message: str = Field(default="", max_length=MAX_STRING_LEN)


class StructuredEventEnvelope(BaseModel):
    model_config = ConfigDict(extra="forbid")

    event_id: str = Field(default_factory=lambda: str(uuid.uuid4()), min_length=8, max_length=36)
    schema_version: str = Field(default=EVENT_SCHEMA_VERSION, min_length=1, max_length=16)
    timestamp: str = Field(default_factory=utc_timestamp_iso)
    module: str = Field(min_length=1, max_length=80)
    source: str = Field(min_length=1, max_length=40)
    action: str = Field(min_length=1, max_length=80)
    category: str = Field(min_length=2, max_length=32)
    level: str = Field(min_length=4, max_length=16)
    outcome: str = Field(default="success", min_length=1, max_length=20)
    duration_ms: float | None = Field(default=None, ge=0.0)
    correlation_id: str | None = Field(default=None, max_length=64)
    parent_event_id: str | None = Field(default=None, max_length=36)
    trace_id: str | None = Field(default=None, max_length=32)
    span_id: str | None = Field(default=None, max_length=16)
    request_id: str | None = Field(default=None, max_length=64)
    session_id: str | None = Field(default=None, max_length=36)
    operation_id: str | None = Field(default=None, max_length=64)
    actor_id: str | None = Field(default=None, max_length=80)
    actor_type: str | None = Field(default=None, max_length=24)
    project_id: str | None = Field(default=None, max_length=36)
    component_id: str | None = Field(default=None, max_length=80)
    change_id: str | None = Field(default=None, max_length=80)
    snapshot_id: str | None = Field(default=None, max_length=36)
    repository_id: str | None = Field(default=None, max_length=120)
    job_id: str | None = Field(default=None, max_length=80)
    resource_type: str | None = Field(default=None, max_length=40)
    resource_id: str | None = Field(default=None, max_length=120)
    error: EventErrorDetail | None = None
    details: dict[str, Any] = Field(default_factory=dict)

    @field_validator("schema_version")
    @classmethod
    def _validate_schema_version(cls, value: str) -> str:
        if value not in SUPPORTED_SCHEMA_VERSIONS:
            raise ValueError(
                f"Unsupported event schema_version={value!r}; supported={sorted(SUPPORTED_SCHEMA_VERSIONS)}"
            )
        return value

    @field_validator("category")
    @classmethod
    def _validate_category(cls, value: str) -> str:
        norm = value.strip().upper()
        if norm not in _EVENT_CATEGORIES:
            raise ValueError(f"Unknown event category={value!r}")
        return norm

    @field_validator("level")
    @classmethod
    def _validate_level(cls, value: str) -> str:
        norm = value.strip().upper()
        if norm not in EVENT_LEVEL_NUMBERS:
            raise ValueError(f"Unknown event level={value!r}")
        return norm

    @field_validator("outcome")
    @classmethod
    def _validate_outcome(cls, value: str) -> str:
        norm = value.strip().lower()
        if norm not in EVENT_OUTCOMES:
            raise ValueError(f"Unknown event outcome={value!r}")
        return norm

    @field_validator("timestamp")
    @classmethod
    def _validate_timestamp(cls, value: str) -> str:
        if not isinstance(value, str) or "." not in value:
            raise ValueError("Timestamp must be an ISO-8601 UTC string with sub-second precision")
        parsed = parse_utc_timestamp(value)
        return utc_timestamp_iso(parsed)

    @field_validator("duration_ms")
    @classmethod
    def _round_duration(cls, value: float | None) -> float | None:
        if value is None:
            return None
        return round(float(value), 3)

    def to_json_line(self) -> str:
        """Serialize as a guaranteed single-line valid JSON string."""
        raw = json.dumps(self.model_dump(mode="json"), ensure_ascii=False, separators=(",", ":"))
        return raw.replace("\r", "\\r").replace("\n", "\\n")


def validate_event_payload(payload: dict[str, Any]) -> StructuredEventEnvelope:
    """Validate an untrusted/external structured event dictionary against schema v1.0."""
    if not isinstance(payload, dict):
        raise EventSchemaError("Event payload must be a JSON object")
    try:
        return StructuredEventEnvelope.model_validate(payload)
    except ValidationError as exc:
        raise EventSchemaError(str(exc)) from exc


def get_global_log_level() -> str:
    raw = os.getenv("INFRATWIN_LOG_LEVEL", "INFO").strip().upper()
    return raw if raw in EVENT_LEVEL_NUMBERS else "INFO"


def get_module_log_levels() -> dict[str, str]:
    raw = os.getenv("INFRATWIN_LOG_MODULE_LEVELS", "").strip()
    overrides: dict[str, str] = {}
    if not raw:
        return overrides
    for pair in raw.split(","):
        if "=" not in pair:
            continue
        mod, lvl = pair.split("=", 1)
        mod_clean = mod.strip()
        lvl_clean = lvl.strip().upper()
        if mod_clean and lvl_clean in EVENT_LEVEL_NUMBERS:
            overrides[mod_clean] = lvl_clean
    return overrides


def effective_level_for_module(module: str) -> str:
    overrides = get_module_log_levels()
    if module in overrides:
        return overrides[module]
    best_prefix = ""
    best_level: str | None = None
    for prefix, lvl in overrides.items():
        if module.startswith(f"{prefix}.") and len(prefix) > len(best_prefix):
            best_prefix = prefix
            best_level = lvl
    return best_level or get_global_log_level()


def should_emit(module: str, level: str) -> bool:
    lvl_num = EVENT_LEVEL_NUMBERS.get(level.strip().upper())
    if lvl_num is None:
        raise EventSchemaError(f"Unknown log level: {level!r}")
    threshold_num = EVENT_LEVEL_NUMBERS[effective_level_for_module(module)]
    return lvl_num >= threshold_num


def is_db_logging_enabled() -> bool:
    return os.getenv("INFRATWIN_LOG_DB_ENABLED", "1").strip().lower() not in ("0", "false", "no", "off")


def get_log_queue_max() -> int:
    try:
        return max(1, int(os.getenv("INFRATWIN_LOG_QUEUE_MAX", "1000")))
    except ValueError:
        return 1000


def get_log_retention_days() -> int:
    try:
        return max(1, int(os.getenv("INFRATWIN_LOG_RETENTION_DAYS", "30")))
    except ValueError:
        return 30


def get_log_max_rows() -> int:
    try:
        return max(10, int(os.getenv("INFRATWIN_LOG_MAX_ROWS", "100000")))
    except ValueError:
        return 100000


class StructuredEventSink:
    """Thread-safe bounded sink writing validated JSON events to stdout and PostgreSQL."""

    def __init__(
        self,
        *,
        stdout_stream: Any | None = None,
        stderr_stream: Any | None = None,
        session_factory: Callable[[], Session] | None = None,
    ) -> None:
        self._lock = threading.Lock()
        self._queue: deque[StructuredEventEnvelope] = deque()
        self._stdout = stdout_stream
        self._stderr = stderr_stream
        self._session_factory = session_factory
        self._emitted_count = 0
        self._persisted_count = 0
        self._dropped_count = 0
        self._queue_overflow_count = 0
        self._storage_error_count = 0
        self._invalid_count = 0
        self._last_drop_signal_monotonic = 0.0

    def reset_for_tests(
        self,
        *,
        stdout_stream: Any | None = None,
        stderr_stream: Any | None = None,
        session_factory: Callable[[], Session] | None = None,
    ) -> None:
        with self._lock:
            self._queue.clear()
            self._stdout = stdout_stream
            self._stderr = stderr_stream
            self._session_factory = session_factory
            self._emitted_count = 0
            self._persisted_count = 0
            self._dropped_count = 0
            self._queue_overflow_count = 0
            self._storage_error_count = 0
            self._invalid_count = 0
            self._last_drop_signal_monotonic = 0.0

    def stats(self) -> dict[str, int]:
        with self._lock:
            return {
                "emitted_count": self._emitted_count,
                "persisted_count": self._persisted_count,
                "dropped_count": self._dropped_count,
                "queue_overflow_count": self._queue_overflow_count,
                "storage_error_count": self._storage_error_count,
                "invalid_count": self._invalid_count,
                "queued_count": len(self._queue),
            }

    def _write_stdout(self, line: str) -> None:
        stream = self._stdout if self._stdout is not None else sys.stdout
        try:
            stream.write(line + "\n")
            stream.flush()
        except OSError:
            with self._lock:
                self._dropped_count += 1

    def _emit_drop_signal(self, *, reason: str, queue_size: int, queue_max: int, force: bool = False) -> None:
        now_m = time.monotonic()
        if not force and (now_m - self._last_drop_signal_monotonic) < 5.0:
            return
        self._last_drop_signal_monotonic = now_m
        signal = StructuredEventEnvelope(
            module="infratwin.logging",
            source="system",
            action="logging.dropped",
            category="SYSTEM",
            level="WARNING",
            outcome="partial",
            details={
                "reason": sanitize_string(reason, max_len=120),
                "dropped_total": self._dropped_count,
                "queue_size": queue_size,
                "queue_max": queue_max,
            },
        )
        stream = self._stderr if self._stderr is not None else sys.stderr
        try:
            stream.write(signal.to_json_line() + "\n")
            stream.flush()
        except OSError:
            self._storage_error_count += 1

    def _get_session_factory(self) -> Callable[[], Session]:
        if self._session_factory is not None:
            return self._session_factory
        from app.persistence.db import SessionLocal

        return SessionLocal

    def _persist_batch(self, batch: list[StructuredEventEnvelope], db: Session | None = None) -> int:
        if not batch:
            return 0
        from app.persistence.models import StructuredEvent

        rows = [
            StructuredEvent(
                event_id=env.event_id,
                schema_version=env.schema_version,
                timestamp=parse_utc_timestamp(env.timestamp),
                category=env.category,
                level=env.level,
                module=env.module,
                source=env.source,
                action=env.action,
                outcome=env.outcome,
                duration_ms=env.duration_ms,
                correlation_id=env.correlation_id,
                parent_event_id=env.parent_event_id,
                trace_id=env.trace_id,
                span_id=env.span_id,
                request_id=env.request_id,
                session_id=env.session_id,
                operation_id=env.operation_id,
                actor_id=env.actor_id,
                actor_type=env.actor_type,
                project_id=env.project_id,
                component_id=env.component_id,
                change_id=env.change_id,
                snapshot_id=env.snapshot_id,
                repository_id=env.repository_id,
                job_id=env.job_id,
                resource_type=env.resource_type,
                resource_id=env.resource_id,
                error_type=env.error.type if env.error else None,
                error_message=env.error.message if env.error else None,
                details=env.details,
            )
            for env in batch
        ]
        if db is not None:
            db.add_all(rows)
            db.flush()
            return len(rows)

        factory = self._get_session_factory()
        with factory() as session:
            session.add_all(rows)
            session.commit()
        return len(rows)

    def enqueue(self, envelope: StructuredEventEnvelope, *, persist_now: bool = True, db: Session | None = None) -> None:
        self._write_stdout(envelope.to_json_line())
        with self._lock:
            self._emitted_count += 1

        if not is_db_logging_enabled():
            return

        queue_max = get_log_queue_max()
        with self._lock:
            if len(self._queue) >= queue_max:
                self._queue.popleft()
                self._dropped_count += 1
                self._queue_overflow_count += 1
                self._emit_drop_signal(
                    reason="queue_overflow",
                    queue_size=len(self._queue),
                    queue_max=queue_max,
                    force=self._queue_overflow_count == 1,
                )
            self._queue.append(envelope)

        if persist_now:
            self.flush(db=db)

    def flush(self, *, db: Session | None = None, max_batch: int = 200) -> int:
        """Drain queued technical events into PostgreSQL; never raises on storage failure."""
        with self._lock:
            if not self._queue:
                return 0
            batch: list[StructuredEventEnvelope] = []
            while self._queue and len(batch) < max_batch:
                batch.append(self._queue.popleft())

        try:
            written = self._persist_batch(batch, db=db)
            with self._lock:
                self._persisted_count += written
            return written
        except Exception as exc:
            queue_max = get_log_queue_max()
            with self._lock:
                self._storage_error_count += 1
                # Re-queue as many failed events as fit in the bounded queue; drop the rest explicitly
                for env in reversed(batch):
                    if len(self._queue) >= queue_max:
                        self._dropped_count += 1
                    else:
                        self._queue.appendleft(env)
                self._emit_drop_signal(
                    reason=f"storage_error:{type(exc).__name__}",
                    queue_size=len(self._queue),
                    queue_max=queue_max,
                    force=True,
                )
            return 0


_DEFAULT_SINK = StructuredEventSink()


def get_event_sink() -> StructuredEventSink:
    return _DEFAULT_SINK


def build_event(
    *,
    module: str,
    source: str,
    action: str,
    category: str,
    level: str = "INFO",
    outcome: str = "success",
    duration_ms: float | None = None,
    correlation_id: str | None = None,
    parent_event_id: str | None = None,
    trace_id: str | None = None,
    span_id: str | None = None,
    request_id: str | None = None,
    session_id: str | None = None,
    operation_id: str | None = None,
    actor_id: str | None = None,
    actor_type: str | None = None,
    project_id: str | None = None,
    component_id: str | None = None,
    change_id: str | None = None,
    snapshot_id: str | None = None,
    repository_id: str | None = None,
    job_id: str | None = None,
    resource_type: str | None = None,
    resource_id: str | None = None,
    error: BaseException | dict[str, Any] | None = None,
    details: dict[str, Any] | None = None,
    schema_version: str = EVENT_SCHEMA_VERSION,
    timestamp: str | datetime | None = None,
    event_id: str | None = None,
) -> StructuredEventEnvelope:
    """Build and validate a sanitized StructuredEventEnvelope, inheriting active LOG-02 context."""
    ctx = get_correlation_context()

    def _pick(explicit: str | None, ctx_attr: str, max_len: int) -> str | None:
        val = explicit if explicit is not None else (getattr(ctx, ctx_attr, None) if ctx else None)
        return sanitize_string(val, max_len=max_len) if val is not None else None

    ts_str = utc_timestamp_iso(parse_utc_timestamp(timestamp)) if timestamp is not None else utc_timestamp_iso()
    clean_action = sanitize_string(str(action), max_len=80)
    payload: dict[str, Any] = {
        "event_id": event_id or str(uuid.uuid4()),
        "schema_version": schema_version,
        "timestamp": ts_str,
        "module": sanitize_string(str(module), max_len=80),
        "source": sanitize_string(str(source), max_len=40),
        "action": clean_action,
        "category": category,
        "level": level,
        "outcome": outcome,
        "duration_ms": duration_ms,
        "correlation_id": _pick(correlation_id, "correlation_id", 64),
        "parent_event_id": _pick(parent_event_id, "parent_event_id", 36),
        "trace_id": _pick(trace_id, "trace_id", 32),
        "span_id": _pick(span_id, "span_id", 16),
        "request_id": _pick(request_id, "request_id", 64),
        "session_id": _pick(session_id, "session_id", 36),
        "operation_id": _pick(operation_id, "operation_id", 64),
        "actor_id": _pick(actor_id, "actor_id", 80),
        "actor_type": _pick(actor_type, "actor_type", 24),
        "project_id": _pick(project_id, "project_id", 36),
        "component_id": _pick(component_id, "component_id", 80),
        "change_id": _pick(change_id, "change_id", 80),
        "snapshot_id": _pick(snapshot_id, "snapshot_id", 36),
        "repository_id": _pick(repository_id, "repository_id", 120),
        "job_id": _pick(job_id, "job_id", 80),
        "resource_type": sanitize_string(resource_type, max_len=40) if resource_type is not None else None,
        "resource_id": sanitize_string(resource_id, max_len=120) if resource_id is not None else None,
        "error": sanitize_error(error),
        "details": sanitize_details(clean_action, details),
    }
    return validate_event_payload(payload)


def emit_event(
    *,
    module: str,
    source: str,
    action: str,
    category: str,
    level: str = "INFO",
    outcome: str = "success",
    duration_ms: float | None = None,
    correlation_id: str | None = None,
    parent_event_id: str | None = None,
    trace_id: str | None = None,
    span_id: str | None = None,
    request_id: str | None = None,
    session_id: str | None = None,
    operation_id: str | None = None,
    actor_id: str | None = None,
    actor_type: str | None = None,
    project_id: str | None = None,
    component_id: str | None = None,
    change_id: str | None = None,
    snapshot_id: str | None = None,
    repository_id: str | None = None,
    job_id: str | None = None,
    resource_type: str | None = None,
    resource_id: str | None = None,
    error: BaseException | dict[str, Any] | None = None,
    details: dict[str, Any] | None = None,
    persist_now: bool = True,
    db: Session | None = None,
    sink: StructuredEventSink | None = None,
) -> StructuredEventEnvelope | None:
    """Validate, sanitize, filter by level, write JSON line, and enqueue for technical DB storage."""
    if not should_emit(module, level):
        return None
    envelope = build_event(
        module=module,
        source=source,
        action=action,
        category=category,
        level=level,
        outcome=outcome,
        duration_ms=duration_ms,
        correlation_id=correlation_id,
        parent_event_id=parent_event_id,
        trace_id=trace_id,
        span_id=span_id,
        request_id=request_id,
        session_id=session_id,
        operation_id=operation_id,
        actor_id=actor_id,
        actor_type=actor_type,
        project_id=project_id,
        component_id=component_id,
        change_id=change_id,
        snapshot_id=snapshot_id,
        repository_id=repository_id,
        job_id=job_id,
        resource_type=resource_type,
        resource_id=resource_id,
        error=error,
        details=details,
    )
    target_sink = sink or _DEFAULT_SINK
    target_sink.enqueue(envelope, persist_now=persist_now, db=db)
    return envelope


def emit_event_safe(**kwargs: Any) -> StructuredEventEnvelope | None:
    """Best-effort wrapper for request/worker instrumentation: records invalid/error count instead of raising."""
    target_sink = kwargs.get("sink") or _DEFAULT_SINK
    try:
        return emit_event(**kwargs)
    except Exception as exc:
        with target_sink._lock:
            target_sink._invalid_count += 1
            target_sink._dropped_count += 1
            target_sink._emit_drop_signal(
                reason=f"emit_error:{type(exc).__name__}",
                queue_size=len(target_sink._queue),
                queue_max=get_log_queue_max(),
                force=False,
            )
        return None


def prune_structured_events(
    db: Session,
    *,
    retention_days: int | None = None,
    max_rows: int | None = None,
    now: datetime | None = None,
) -> int:
    """Apply technical log retention (age + max rows). Never modifies audit_logs."""
    from app.persistence.models import StructuredEvent

    days = retention_days if retention_days is not None else get_log_retention_days()
    cap = max_rows if max_rows is not None else get_log_max_rows()
    ref_now = parse_utc_timestamp(now) if now is not None else datetime.now(timezone.utc)
    cutoff = ref_now - timedelta(days=max(1, days))

    deleted_total = 0
    res_age = db.execute(delete(StructuredEvent).where(StructuredEvent.timestamp < cutoff))
    deleted_total += int(res_age.rowcount or 0)

    total_rows = int(db.scalar(select(func.count(StructuredEvent.id))) or 0)
    if total_rows > cap:
        excess = total_rows - cap
        oldest_ids = list(
            db.scalars(
                select(StructuredEvent.id)
                .order_by(StructuredEvent.timestamp.asc(), StructuredEvent.id.asc())
                .limit(excess)
            )
        )
        if oldest_ids:
            res_cap = db.execute(delete(StructuredEvent).where(StructuredEvent.id.in_(oldest_ids)))
            deleted_total += int(res_cap.rowcount or 0)

    db.commit()
    return deleted_total


def query_structured_events(
    db: Session,
    *,
    category: str | None = None,
    level: str | None = None,
    module: str | None = None,
    source: str | None = None,
    action: str | None = None,
    outcome: str | None = None,
    project_id: str | None = None,
    correlation_id: str | None = None,
    trace_id: str | None = None,
    request_id: str | None = None,
    operation_id: str | None = None,
    job_id: str | None = None,
    snapshot_id: str | None = None,
    component_id: str | None = None,
    start_time: datetime | str | None = None,
    end_time: datetime | str | None = None,
    limit: int = 100,
) -> list[dict[str, Any]]:
    """Query persisted structured events using indexed time, category, project, and correlation filters."""
    from app.persistence.models import StructuredEvent

    stmt = select(StructuredEvent)
    if category:
        stmt = stmt.where(StructuredEvent.category == category.strip().upper())
    if level:
        stmt = stmt.where(StructuredEvent.level == level.strip().upper())
    if module:
        stmt = stmt.where(StructuredEvent.module == module.strip())
    if source:
        stmt = stmt.where(StructuredEvent.source == source.strip())
    if action:
        stmt = stmt.where(StructuredEvent.action == action.strip())
    if outcome:
        stmt = stmt.where(StructuredEvent.outcome == outcome.strip().lower())
    if project_id:
        stmt = stmt.where(StructuredEvent.project_id == project_id)
    if correlation_id:
        stmt = stmt.where(StructuredEvent.correlation_id == correlation_id.strip())
    if trace_id:
        stmt = stmt.where(StructuredEvent.trace_id == trace_id.strip())
    if request_id:
        stmt = stmt.where(StructuredEvent.request_id == request_id.strip())
    if operation_id:
        stmt = stmt.where(StructuredEvent.operation_id == operation_id.strip())
    if job_id:
        stmt = stmt.where(StructuredEvent.job_id == job_id.strip())
    if snapshot_id:
        stmt = stmt.where(StructuredEvent.snapshot_id == snapshot_id.strip())
    if component_id:
        stmt = stmt.where(StructuredEvent.component_id == component_id.strip())
    if start_time is not None:
        stmt = stmt.where(StructuredEvent.timestamp >= parse_utc_timestamp(start_time))
    if end_time is not None:
        stmt = stmt.where(StructuredEvent.timestamp <= parse_utc_timestamp(end_time))

    stmt = stmt.order_by(StructuredEvent.timestamp.desc(), StructuredEvent.id.desc()).limit(
        max(1, min(limit, 1000))
    )
    rows = list(db.scalars(stmt))
    return [
        {
            "id": r.id,
            "event_id": r.event_id,
            "schema_version": r.schema_version,
            "timestamp": utc_timestamp_iso(r.timestamp),
            "category": r.category,
            "level": r.level,
            "module": r.module,
            "source": r.source,
            "action": r.action,
            "outcome": r.outcome,
            "duration_ms": r.duration_ms,
            "correlation_id": r.correlation_id,
            "parent_event_id": r.parent_event_id,
            "trace_id": r.trace_id,
            "span_id": r.span_id,
            "request_id": r.request_id,
            "session_id": r.session_id,
            "operation_id": r.operation_id,
            "actor_id": r.actor_id,
            "actor_type": r.actor_type,
            "project_id": r.project_id,
            "component_id": r.component_id,
            "change_id": r.change_id,
            "snapshot_id": r.snapshot_id,
            "repository_id": r.repository_id,
            "job_id": r.job_id,
            "resource_type": r.resource_type,
            "resource_id": r.resource_id,
            "error": (
                {"type": r.error_type, "message": r.error_message or ""}
                if r.error_type
                else None
            ),
            "details": r.details or {},
        }
        for r in rows
    ]


class JsonLogFormatter(logging.Formatter):
    """Formats standard Python logging records into the LOG-01 JSON envelope."""

    def __init__(self, *, source: str = "api") -> None:
        super().__init__()
        self._source = source

    def format(self, record: logging.LogRecord) -> str:
        level_name = record.levelname.upper()
        if level_name not in EVENT_LEVEL_NUMBERS:
            level_name = "INFO"
        err_payload = None
        if record.exc_info and record.exc_info[1] is not None:
            err_payload = sanitize_error(record.exc_info[1])
        envelope = build_event(
            module=record.name or "infratwin",
            source=self._source,
            action="log.record",
            category="SYSTEM" if record.name.startswith(("uvicorn", "infratwin.config")) else "APPLICATION",
            level=level_name,
            outcome="failure" if level_name in ("ERROR", "CRITICAL") else "success",
            error=err_payload,
            details={"message": sanitize_string(record.getMessage())},
        )
        return envelope.to_json_line()


def configure_json_logging(*, source: str = "api", force: bool = False) -> None:
    """Attach LOG-01 JSON formatter to root/infratwin loggers without duplicating handlers."""
    root = logging.getLogger()
    formatter = JsonLogFormatter(source=source)
    existing = next(
        (h for h in root.handlers if isinstance(getattr(h, "formatter", None), JsonLogFormatter)),
        None,
    )
    if existing is None:
        handler = logging.StreamHandler(sys.stdout)
        handler.setFormatter(formatter)
        root.handlers = [handler]
    elif force:
        existing.setFormatter(formatter)
    level_num = EVENT_LEVEL_NUMBERS.get(get_global_log_level(), logging.INFO)
    root.setLevel(max(logging.DEBUG, level_num))
