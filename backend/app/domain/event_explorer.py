"""LOG-03 (INFRA-29): Event Explorer query engine, RBAC scoping, cursor pagination, correlation timeline, and safe export.

RBAC field-visibility decision (Technical tab):
- Note on current role matrix: all 6 built-in roles in `ROLE_PERMISSIONS` (`viewer`, `architect`,
  `devops`, `security_analyst`, `auditor`, `admin`) currently include `security:read` within their
  assigned projects, which intentionally enables LOG-03 full-ID lookup (`request_id`, `trace_id`,
  `correlation_id`), actor attribution, and redacted error diagnostics inside their own project.
- Defense-in-depth safeguard for custom/future roles: any role granted `project:read` WITHOUT
  `security:read` (or `audit:read`) automatically receives a narrowed Technical projection (other
  users' `actor_id`/`actor_name` masked, `request_id`/`trace_id`/`span_id`/`session_id`/
  `operation_id`/`job_id` stripped, `error.message` masked) AND cannot probe other actors via
  `actor_id=` or `q=` filters.
"""
from __future__ import annotations

import base64
import csv
from datetime import datetime, timezone
import hashlib
import io
import json
import math
import os
import re
import threading
import time
from typing import Any, Literal
import unicodedata

from sqlalchemy import and_, func, literal, or_, select
from sqlalchemy.orm import Session

from app.core.audit import record_audit_durable
from app.core.auth import Actor, ROLE_PERMISSIONS, _deny
from app.core.secrets import redact_secrets
from app.core.security import validate_safe_single_line_text
from app.core.structured_logging import (
    EVENT_LEVEL_NUMBERS,
    EVENT_OUTCOMES,
    get_registered_categories,
    parse_utc_timestamp,
    sanitize_value,
    utc_timestamp_iso,
)
from app.persistence.models import AuditLog, ProjectMembership, StructuredEvent

EventTab = Literal["technical", "security", "audit"]
EventSortOrder = Literal["desc", "asc"]
ExportFormat = Literal["json", "csv"]

SECURITY_CATEGORIES: frozenset[str] = frozenset({"AUTHENTICATION", "AUTHORIZATION", "SECURITY"})
AUDIT_CATEGORIES: frozenset[str] = frozenset({"AUDIT"})
TECHNICAL_EXCLUDED_CATEGORIES: frozenset[str] = SECURITY_CATEGORIES | AUDIT_CATEGORIES

DEFAULT_PAGE_LIMIT = 50
MAX_PAGE_LIMIT = 200
DEFAULT_EXPORT_LIMIT = 500
MAX_EXPORT_LIMIT = 2000
DEFAULT_CORRELATION_LIMIT = 200
MAX_CORRELATION_LIMIT = 500
MAX_SEARCH_LEN = 128
COUNT_CAP = 10_000

_MAX_BIGINT = (1 << 63) - 1
_MIN_CURSOR_TS_US = 0
_MAX_CURSOR_TS_US = 4_102_444_800_000_000  # 2100-01-01T00:00:00Z

AUDIT_READ_DEDUPE_WINDOW_SECONDS = 60.0
_AUDIT_READ_DEDUPE_MAX_ENTRIES = 4096
_AUDIT_READ_DEDUPE_LOCK = threading.Lock()
_AUDIT_READ_RECENT: dict[tuple[str, str], float] = {}

_AUDIT_OUTCOMES: frozenset[str] = frozenset({"allowed", "denied", "error"})
_ALL_VALID_OUTCOMES: frozenset[str] = EVENT_OUTCOMES | _AUDIT_OUTCOMES
_CSV_FORMULA_STARTS: tuple[str, ...] = ("=", "+", "-", "@", "|", "\t", "\r", "\n")
_CSV_VISIBLE_FORMULA_STARTS: frozenset[str] = frozenset({"=", "+", "-", "@", "|"})
_CSV_EXTRA_INVISIBLE_CHARS: frozenset[str] = frozenset({"\u115f", "\u1160", "\u180e", "\u2800", "\u3164", "\uffa0"})
_STRICT_DECIMAL_RE = re.compile(r"^-?\d+(?:\.\d+)?$")

CSV_NUMERIC_COLUMNS: frozenset[str] = frozenset({"revision", "duration_ms", "chain_seq"})

CSV_COLUMNS: tuple[str, ...] = (
    "event_id",
    "timestamp",
    "tab",
    "source_store",
    "level",
    "category",
    "outcome",
    "action",
    "module",
    "source",
    "actor_id",
    "actor_name",
    "actor_role",
    "actor_type",
    "project_id",
    "component_id",
    "snapshot_id",
    "change_id",
    "resource_type",
    "resource_id",
    "revision",
    "duration_ms",
    "correlation_id",
    "parent_event_id",
    "trace_id",
    "request_id",
    "operation_id",
    "chain_seq",
    "event_hash",
    "error",
    "details",
)


class InvalidEventQueryError(ValueError):
    """Raised when Event Explorer query parameters or pagination cursors are invalid."""


def _escape_like(text: str) -> str:
    return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _clean_optional_text(value: str | None, *, field_name: str, max_len: int = MAX_SEARCH_LEN) -> str | None:
    if value is None:
        return None
    stripped = value.strip()
    if not stripped:
        return None
    if len(stripped) > max_len:
        raise InvalidEventQueryError(f"Parameter '{field_name}' exceeds maximum length ({max_len}).")
    try:
        return validate_safe_single_line_text(stripped)
    except ValueError as exc:
        raise InvalidEventQueryError(f"Invalid characters in '{field_name}': {exc}") from exc


def _parse_iso_time(value: str | None, *, field_name: str) -> datetime | None:
    if value is None or not value.strip():
        return None
    try:
        return parse_utc_timestamp(value)
    except ValueError as exc:
        raise InvalidEventQueryError(f"Invalid ISO-8601 timestamp for '{field_name}'.") from exc


def _to_utc_micros(dt: datetime) -> int:
    val = dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)
    epoch = datetime(1970, 1, 1, tzinfo=timezone.utc)
    delta = val - epoch
    return (delta.days * 86400 + delta.seconds) * 1_000_000 + delta.microseconds


def reset_audit_read_dedupe_cache() -> None:
    """Clear in-process audit.read deduplication cache (intended for tests)."""
    with _AUDIT_READ_DEDUPE_LOCK:
        _AUDIT_READ_RECENT.clear()


def _audit_read_dedupe_window_seconds() -> float:
    raw = os.getenv("INFRATWIN_AUDIT_READ_DEDUPE_SECONDS", str(AUDIT_READ_DEDUPE_WINDOW_SECONDS)).strip()
    try:
        return max(0.0, float(raw))
    except ValueError:
        return AUDIT_READ_DEDUPE_WINDOW_SECONDS


def _is_audit_read_deduped(actor_id: str, dedupe_key: str) -> bool:
    """Read-only check whether (actor_id, dedupe_key) was already recorded within the dedupe window.

    NOTE: Process-local cache; callers MUST invoke `_mark_audit_read_recorded` ONLY AFTER
    `record_audit_durable` succeeds so failed writes never silence subsequent attempts.
    """
    window_s = _audit_read_dedupe_window_seconds()
    if window_s <= 0.0:
        return False
    now = time.monotonic()
    key = (actor_id, dedupe_key)
    with _AUDIT_READ_DEDUPE_LOCK:
        last = _AUDIT_READ_RECENT.get(key)
        return last is not None and (now - last) < window_s


def _mark_audit_read_recorded(actor_id: str, dedupe_key: str) -> None:
    """Record timestamp for (actor_id, dedupe_key) after a durable audit.read write succeeds."""
    window_s = _audit_read_dedupe_window_seconds()
    if window_s <= 0.0:
        return
    now = time.monotonic()
    key = (actor_id, dedupe_key)
    with _AUDIT_READ_DEDUPE_LOCK:
        if len(_AUDIT_READ_RECENT) > _AUDIT_READ_DEDUPE_MAX_ENTRIES:
            cutoff = now - window_s
            stale = [k for k, ts in _AUDIT_READ_RECENT.items() if ts < cutoff]
            for k in stale:
                _AUDIT_READ_RECENT.pop(k, None)
        _AUDIT_READ_RECENT[key] = now


def _compute_audit_filter_hash(
    *,
    project_id: str | None,
    filters: dict[str, Any],
    order: EventSortOrder,
    limit: int,
) -> str:
    """Compute stable digest of audit query filters."""
    canonical = {
        "project_id": project_id,
        "start_dt": utc_timestamp_iso(filters["start_dt"]) if filters.get("start_dt") else None,
        "end_dt": utc_timestamp_iso(filters["end_dt"]) if filters.get("end_dt") else None,
        "level": filters.get("level"),
        "category": filters.get("category"),
        "outcome": filters.get("outcome"),
        "action": filters.get("action"),
        "actor_id": filters.get("actor_id"),
        "actor_type": filters.get("actor_type"),
        "component_id": filters.get("component_id"),
        "snapshot_id": filters.get("snapshot_id"),
        "change_id": filters.get("change_id"),
        "correlation_id": filters.get("correlation_id"),
        "q": filters.get("q"),
        "order": order,
        "limit": limit,
    }
    encoded = json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()[:16]


def _bounded_count(db: Session, base_stmt: Any, *, cap: int = COUNT_CAP) -> tuple[int, bool]:
    """Count matching rows up to `cap + 1` so queries avoid unbounded full-table COUNT(*) scans.

    Uses `maintain_column_froms=True` so statements without a WHERE clause (e.g. global admin
    listing `AuditLog` with no filters) preserve their `FROM` table rather than collapsing to `SELECT 1`.
    """
    effective_cap = max(1, int(cap))
    limited = (
        base_stmt.with_only_columns(literal(1), maintain_column_froms=True)
        .order_by(None)
        .limit(effective_cap + 1)
        .subquery()
    )
    counted = int(db.scalar(select(func.count()).select_from(limited)) or 0)
    if counted > effective_cap:
        return effective_cap, True
    return counted, False


def _from_utc_micros(ts_us: int) -> datetime:
    if not isinstance(ts_us, int) or isinstance(ts_us, bool):
        raise InvalidEventQueryError("Malformed event pagination cursor timestamp.")
    if ts_us < _MIN_CURSOR_TS_US or ts_us > _MAX_CURSOR_TS_US:
        raise InvalidEventQueryError("Pagination cursor timestamp is out of allowed range.")
    secs, micros = divmod(ts_us, 1_000_000)
    try:
        return datetime.fromtimestamp(secs, tz=timezone.utc).replace(microsecond=micros)
    except (OverflowError, OSError, ValueError) as exc:
        raise InvalidEventQueryError("Pagination cursor timestamp is invalid.") from exc


def encode_cursor(payload: dict[str, Any]) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii")


def decode_cursor(token: str, *, expected_tab: EventTab, expected_order: EventSortOrder) -> dict[str, Any]:
    cleaned = token.strip()
    if not cleaned or len(cleaned) > 256:
        raise InvalidEventQueryError("Malformed pagination cursor.")
    try:
        padded = cleaned + "=" * (-len(cleaned) % 4)
        decoded = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
    except Exception as exc:
        raise InvalidEventQueryError("Malformed pagination cursor.") from exc
    if not isinstance(decoded, dict):
        raise InvalidEventQueryError("Malformed pagination cursor.")
    if decoded.get("tab") != expected_tab or decoded.get("order") != expected_order:
        raise InvalidEventQueryError("Pagination cursor does not match active tab or sort order.")
    if expected_tab == "audit":
        seq = decoded.get("chain_seq")
        if not isinstance(seq, int) or isinstance(seq, bool) or seq < 1 or seq > _MAX_BIGINT:
            raise InvalidEventQueryError("Malformed audit pagination cursor.")
    else:
        ts_us = decoded.get("ts_us")
        row_id = decoded.get("id")
        if (
            not isinstance(ts_us, int)
            or isinstance(ts_us, bool)
            or ts_us < _MIN_CURSOR_TS_US
            or ts_us > _MAX_CURSOR_TS_US
            or not isinstance(row_id, int)
            or isinstance(row_id, bool)
            or row_id < 1
            or row_id > _MAX_BIGINT
        ):
            raise InvalidEventQueryError("Malformed event pagination cursor.")
        # Validate conversion eagerly so invalid cursor timestamps always fail with 422.
        _from_utc_micros(ts_us)
    return decoded


def _is_csv_invisible_or_space(ch: str) -> bool:
    if ch.isspace() or ch in _CSV_EXTRA_INVISIBLE_CHARS:
        return True
    return unicodedata.category(ch) in ("Cc", "Cf", "Zs", "Zl", "Zp")


def _first_visible_csv_char(text: str) -> str:
    for ch in text:
        if not _is_csv_invisible_or_space(ch):
            return ch
    return ""


def escape_csv_cell(value: Any, *, numeric_column: bool = False) -> str:
    """Neutralize OWASP CSV formula injection (=, +, -, @, |, tab, CR, LF) and flatten nested JSON safely.

    Strips all Unicode whitespace and invisible/format/control characters when inspecting the leading
    formula trigger character. Pure finite numeric values (and purely numeric columns) are preserved
    without an apostrophe prefix so negative numeric measurements are not corrupted.
    """
    if value is None:
        return ""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if math.isfinite(value):
            return str(value)
    if numeric_column and isinstance(value, str):
        candidate = value.strip()
        if _STRICT_DECIMAL_RE.match(candidate):
            return candidate
    if isinstance(value, (dict, list)):
        text = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str)
    else:
        text = str(value)
    # Keep every CSV cell single-line so log records never split across CSV rows
    text = text.replace("\r\n", "\\n").replace("\r", "\\n").replace("\n", "\\n")
    if not text:
        return text
    first_visible = _first_visible_csv_char(text)
    if text[0] in _CSV_FORMULA_STARTS or (first_visible and first_visible in _CSV_VISIBLE_FORMULA_STARTS):
        return "'" + text
    return text


def sanitize_event_for_export(event: dict[str, Any]) -> dict[str, Any]:
    """Defense-in-depth redaction applied to every exported event before JSON/CSV serialization."""
    redacted = redact_secrets(event)
    if isinstance(redacted.get("details"), dict):
        redacted["details"] = sanitize_value(redacted["details"], depth=0)
    if isinstance(redacted.get("before_ref"), dict):
        redacted["before_ref"] = sanitize_value(redacted["before_ref"], depth=0)
    if isinstance(redacted.get("after_ref"), dict):
        redacted["after_ref"] = sanitize_value(redacted["after_ref"], depth=0)
    if isinstance(redacted.get("error"), dict):
        redacted["error"] = sanitize_value(redacted["error"], depth=0)
    return redacted


def _audit_level(outcome: str) -> str:
    low = (outcome or "").lower()
    if low == "denied":
        return "WARNING"
    if low == "error":
        return "ERROR"
    return "INFO"


def serialize_structured_event_row(row: StructuredEvent) -> dict[str, Any]:
    tab: EventTab = "security" if row.category in SECURITY_CATEGORIES else "technical"
    error_obj = (
        {"type": row.error_type, "message": row.error_message or ""}
        if row.error_type
        else None
    )
    return {
        "id": row.id,
        "event_id": row.event_id,
        "schema_version": row.schema_version,
        "timestamp": utc_timestamp_iso(row.timestamp),
        "tab": tab,
        "source_store": "structured_event",
        "category": row.category,
        "level": row.level,
        "module": row.module,
        "source": row.source,
        "action": row.action,
        "outcome": row.outcome,
        "duration_ms": row.duration_ms,
        "correlation_id": row.correlation_id,
        "parent_event_id": row.parent_event_id,
        "trace_id": row.trace_id,
        "span_id": row.span_id,
        "request_id": row.request_id,
        "session_id": row.session_id,
        "operation_id": row.operation_id,
        "actor_id": row.actor_id,
        "actor_name": row.actor_id,
        "actor_role": None,
        "actor_type": row.actor_type,
        "project_id": row.project_id,
        "component_id": row.component_id or (row.resource_id if row.resource_type == "component" else None),
        "change_id": row.change_id or (row.resource_id if row.resource_type == "change" else None),
        "snapshot_id": row.snapshot_id or (row.resource_id if row.resource_type == "snapshot" else None),
        "repository_id": row.repository_id,
        "job_id": row.job_id,
        "resource_type": row.resource_type,
        "resource_id": row.resource_id,
        "revision": None,
        "chain_seq": None,
        "event_hash": None,
        "previous_event_hash": None,
        "before_ref": None,
        "after_ref": None,
        "error": error_obj,
        "details": row.details or {},
    }


def serialize_audit_log_row(row: AuditLog) -> dict[str, Any]:
    return {
        "id": row.id,
        "event_id": row.event_id,
        "schema_version": "1.0",
        "timestamp": utc_timestamp_iso(row.timestamp),
        "tab": "audit",
        "source_store": "audit_log",
        "category": "AUDIT",
        "level": _audit_level(row.outcome),
        "module": "infratwin.audit",
        "source": "audit",
        "action": row.action,
        "outcome": row.outcome,
        "duration_ms": None,
        "correlation_id": row.correlation_id,
        "parent_event_id": row.parent_event_id,
        "trace_id": None,
        "span_id": None,
        "request_id": row.request_id,
        "session_id": None,
        "operation_id": row.operation_id,
        "actor_id": row.actor_id,
        "actor_name": row.actor_name,
        "actor_role": row.actor_role,
        "actor_type": row.actor_type,
        "project_id": row.project_id,
        "component_id": row.resource_id if row.resource_type == "component" else None,
        "change_id": row.resource_id if row.resource_type == "change" else None,
        "snapshot_id": row.resource_id if row.resource_type == "snapshot" else None,
        "repository_id": row.resource_id if row.resource_type == "repository" else None,
        "job_id": row.resource_id if row.resource_type == "job" else None,
        "resource_type": row.resource_type,
        "resource_id": row.resource_id,
        "revision": row.revision,
        "chain_seq": row.chain_seq,
        "event_hash": row.event_hash,
        "previous_event_hash": row.previous_event_hash,
        "before_ref": row.before_ref,
        "after_ref": row.after_ref,
        "error": None,
        "details": row.details or {},
    }


def _actor_projects_by_permissions(db: Session, actor: Actor, required_any: tuple[str, ...]) -> set[str] | None:
    """Return None if global admin (all projects + global events), else explicit permitted project_id set."""
    if actor.is_admin:
        return None
    memberships = db.scalars(
        select(ProjectMembership).where(ProjectMembership.user_id == actor.id)
    ).all()
    allowed: set[str] = set()
    for m in memberships:
        perms = ROLE_PERMISSIONS.get(m.role, set())
        if any(p in perms for p in required_any):
            allowed.add(m.project_id)
    return allowed


def _required_permissions_for_tab(tab: EventTab) -> tuple[str, tuple[str, ...]]:
    if tab == "audit":
        return "audit:read", ("audit:read",)
    if tab == "security":
        return "security:read", ("security:read", "audit:read")
    return "project:read", ("project:read",)


def _apply_technical_field_scope(
    item: dict[str, Any],
    *,
    actor: Actor,
    sec_projects: set[str] | None,
) -> dict[str, Any]:
    """Narrow sensitive cross-user diagnostic fields when a technical-tab reader lacks `security:read`."""
    if sec_projects is None or item.get("tab") != "technical":
        return item
    pid = item.get("project_id")
    if pid is not None and pid in sec_projects:
        return item
    scoped = dict(item)
    if scoped.get("actor_id") not in (None, actor.id):
        scoped["actor_id"] = "[restricted]"
        scoped["actor_name"] = "[restricted]"
    scoped["request_id"] = None
    scoped["trace_id"] = None
    scoped["span_id"] = None
    scoped["session_id"] = None
    scoped["operation_id"] = None
    scoped["job_id"] = None
    err = scoped.get("error")
    if isinstance(err, dict):
        scoped["error"] = {"type": err.get("type", "Error"), "message": "[restricted]"}
    details = scoped.get("details")
    if isinstance(details, dict) and "actor_id" in details and details["actor_id"] != actor.id:
        scrubbed_details = dict(details)
        scrubbed_details["actor_id"] = "[restricted]"
        scoped["details"] = scrubbed_details
    return scoped


def resolve_scope_for_tab(
    db: Session,
    actor: Actor,
    tab: EventTab,
    *,
    requested_project_id: str | None = None,
    resource_type: str | None = None,
) -> set[str] | None:
    """Enforce strict RBAC project scoping for an Event Explorer tab.

    Returns:
      - None: global admin viewing all projects + global (project_id IS NULL) events.
      - set[str]: explicit allowed project IDs (always excludes project_id IS NULL for non-admins).
    Raises HTTP 403 (with durable auth.denied audit record) if actor lacks permission.
    """
    primary_perm, any_perms = _required_permissions_for_tab(tab)
    res_type = resource_type or f"events.{tab}"
    allowed = _actor_projects_by_permissions(db, actor, any_perms)

    if requested_project_id:
        pid = requested_project_id.strip()
        if allowed is None:
            # Global admin may filter any existing project (unknown ID returns empty results safely)
            return {pid}
        if pid not in allowed:
            # `_deny` tags non-member denials as global (project_id=None, target in details)
            # and throttles repeated floods per actor.
            _deny(
                db,
                actor,
                permission=primary_perm,
                resource_type=res_type,
                resource_id=pid,
                project_id=pid,
            )
        return {pid}

    if allowed is None:
        return None
    if not allowed:
        _deny(
            db,
            actor,
            permission=primary_perm,
            resource_type=res_type,
            resource_id=tab,
        )
    return allowed


def get_actor_tab_capabilities(db: Session, actor: Actor) -> dict[str, Any]:
    tech_pids = _actor_projects_by_permissions(db, actor, ("project:read",))
    sec_pids = _actor_projects_by_permissions(db, actor, ("security:read", "audit:read"))
    audit_pids = _actor_projects_by_permissions(db, actor, ("audit:read",))
    all_cats = sorted(get_registered_categories())
    return {
        "is_admin": actor.is_admin,
        "tabs": {
            "technical": tech_pids is None or len(tech_pids) > 0,
            "security": sec_pids is None or len(sec_pids) > 0,
            "audit": audit_pids is None or len(audit_pids) > 0,
        },
        "levels": list(EVENT_LEVEL_NUMBERS.keys()),
        "categories": {
            "technical": [c for c in all_cats if c not in TECHNICAL_EXCLUDED_CATEGORIES],
            "security": sorted(SECURITY_CATEGORIES),
            "audit": ["AUDIT"],
        },
        "outcomes": {
            "technical": sorted(EVENT_OUTCOMES),
            "security": sorted(EVENT_OUTCOMES),
            "audit": sorted(_AUDIT_OUTCOMES),
        },
    }


def _validate_common_filters(
    *,
    tab: EventTab,
    from_time: str | None,
    to_time: str | None,
    level: str | None,
    category: str | None,
    outcome: str | None,
    action: str | None,
    actor_id: str | None,
    actor_type: str | None,
    component_id: str | None,
    snapshot_id: str | None,
    change_id: str | None,
    correlation_id: str | None,
    q: str | None,
) -> dict[str, Any]:
    start_dt = _parse_iso_time(from_time, field_name="from_time")
    end_dt = _parse_iso_time(to_time, field_name="to_time")
    if start_dt is not None and end_dt is not None and start_dt > end_dt:
        raise InvalidEventQueryError("'from_time' must be earlier than or equal to 'to_time'.")

    norm_level: str | None = None
    if level is not None and level.strip():
        cand = level.strip().upper()
        if cand not in EVENT_LEVEL_NUMBERS:
            raise InvalidEventQueryError(f"Unknown level: {level!r}")
        norm_level = cand

    norm_category: str | None = None
    if category is not None and category.strip():
        cand_cat = category.strip().upper()
        valid_cats = get_registered_categories()
        if cand_cat not in valid_cats:
            raise InvalidEventQueryError(f"Unknown category: {category!r}")
        norm_category = cand_cat

    norm_outcome: str | None = None
    if outcome is not None and outcome.strip():
        cand_out = outcome.strip().lower()
        if cand_out not in _ALL_VALID_OUTCOMES:
            raise InvalidEventQueryError(f"Unknown outcome: {outcome!r}")
        norm_outcome = cand_out

    return {
        "start_dt": start_dt,
        "end_dt": end_dt,
        "level": norm_level,
        "category": norm_category,
        "outcome": norm_outcome,
        "action": _clean_optional_text(action, field_name="action", max_len=80),
        "actor_id": _clean_optional_text(actor_id, field_name="actor_id", max_len=120),
        "actor_type": _clean_optional_text(actor_type, field_name="actor_type", max_len=24),
        "component_id": _clean_optional_text(component_id, field_name="component_id", max_len=80),
        "snapshot_id": _clean_optional_text(snapshot_id, field_name="snapshot_id", max_len=36),
        "change_id": _clean_optional_text(change_id, field_name="change_id", max_len=80),
        "correlation_id": _clean_optional_text(correlation_id, field_name="correlation_id", max_len=64),
        "q": _clean_optional_text(q, field_name="q", max_len=MAX_SEARCH_LEN),
        "tab": tab,
    }


def _apply_structured_filters(
    stmt,
    *,
    tab: EventTab,
    allowed_projects: set[str] | None,
    f: dict[str, Any],
    allow_sensitive_filters: bool = True,
):
    if tab == "security":
        stmt = stmt.where(StructuredEvent.category.in_(SECURITY_CATEGORIES))
    else:
        stmt = stmt.where(StructuredEvent.category.notin_(TECHNICAL_EXCLUDED_CATEGORIES))

    if allowed_projects is not None:
        stmt = stmt.where(StructuredEvent.project_id.in_(allowed_projects))

    if f["start_dt"] is not None:
        stmt = stmt.where(StructuredEvent.timestamp >= f["start_dt"])
    if f["end_dt"] is not None:
        stmt = stmt.where(StructuredEvent.timestamp <= f["end_dt"])
    if f["level"] is not None:
        stmt = stmt.where(StructuredEvent.level == f["level"])
    if f["category"] is not None:
        stmt = stmt.where(StructuredEvent.category == f["category"])
    if f["outcome"] is not None:
        stmt = stmt.where(StructuredEvent.outcome == f["outcome"])
    if f["action"] is not None:
        pat = f"%{_escape_like(f['action'])}%"
        stmt = stmt.where(StructuredEvent.action.ilike(pat, escape="\\"))
    if f["actor_id"] is not None and allow_sensitive_filters:
        pat = f"%{_escape_like(f['actor_id'])}%"
        stmt = stmt.where(StructuredEvent.actor_id.ilike(pat, escape="\\"))
    if f["actor_type"] is not None:
        stmt = stmt.where(StructuredEvent.actor_type == f["actor_type"])
    if f["component_id"] is not None:
        cid = f["component_id"]
        stmt = stmt.where(
            or_(
                StructuredEvent.component_id == cid,
                and_(StructuredEvent.resource_type == "component", StructuredEvent.resource_id == cid),
            )
        )
    if f["snapshot_id"] is not None:
        sid = f["snapshot_id"]
        stmt = stmt.where(
            or_(
                StructuredEvent.snapshot_id == sid,
                and_(StructuredEvent.resource_type == "snapshot", StructuredEvent.resource_id == sid),
            )
        )
    if f["change_id"] is not None:
        chid = f["change_id"]
        stmt = stmt.where(
            or_(
                StructuredEvent.change_id == chid,
                and_(StructuredEvent.resource_type == "change", StructuredEvent.resource_id == chid),
            )
        )
    if f["correlation_id"] is not None:
        stmt = stmt.where(StructuredEvent.correlation_id == f["correlation_id"])
    if f["q"] is not None:
        q_raw = f["q"]
        pat = f"%{_escape_like(q_raw)}%"
        q_clauses = [
            StructuredEvent.event_id == q_raw,
            StructuredEvent.correlation_id == q_raw,
            StructuredEvent.snapshot_id == q_raw,
            StructuredEvent.change_id == q_raw,
            StructuredEvent.component_id == q_raw,
            StructuredEvent.resource_id == q_raw,
            StructuredEvent.action.ilike(pat, escape="\\"),
            StructuredEvent.module.ilike(pat, escape="\\"),
        ]
        if allow_sensitive_filters:
            q_clauses.extend(
                [
                    StructuredEvent.request_id == q_raw,
                    StructuredEvent.operation_id == q_raw,
                    StructuredEvent.trace_id == q_raw,
                    StructuredEvent.job_id == q_raw,
                    StructuredEvent.actor_id.ilike(pat, escape="\\"),
                ]
            )
        stmt = stmt.where(or_(*q_clauses))
    return stmt


def _apply_audit_filters(stmt, *, allowed_projects: set[str] | None, f: dict[str, Any]):
    if allowed_projects is not None:
        stmt = stmt.where(AuditLog.project_id.in_(allowed_projects))

    if f["start_dt"] is not None:
        stmt = stmt.where(AuditLog.timestamp >= f["start_dt"])
    if f["end_dt"] is not None:
        stmt = stmt.where(AuditLog.timestamp <= f["end_dt"])
    if f["category"] is not None and f["category"] != "AUDIT":
        # Non-AUDIT category cannot match AuditLog rows
        stmt = stmt.where(AuditLog.id < 0)
    if f["level"] is not None:
        if f["level"] == "WARNING":
            stmt = stmt.where(AuditLog.outcome == "denied")
        elif f["level"] in ("ERROR", "CRITICAL"):
            stmt = stmt.where(AuditLog.outcome == "error")
        elif f["level"] == "INFO":
            stmt = stmt.where(AuditLog.outcome == "allowed")
        else:
            stmt = stmt.where(AuditLog.id < 0)
    if f["outcome"] is not None:
        stmt = stmt.where(AuditLog.outcome == f["outcome"])
    if f["action"] is not None:
        pat = f"%{_escape_like(f['action'])}%"
        stmt = stmt.where(AuditLog.action.ilike(pat, escape="\\"))
    if f["actor_id"] is not None:
        pat = f"%{_escape_like(f['actor_id'])}%"
        stmt = stmt.where(
            or_(
                AuditLog.actor_id.ilike(pat, escape="\\"),
                AuditLog.actor_name.ilike(pat, escape="\\"),
            )
        )
    if f["actor_type"] is not None:
        stmt = stmt.where(AuditLog.actor_type == f["actor_type"])
    if f["component_id"] is not None:
        stmt = stmt.where(
            and_(AuditLog.resource_type == "component", AuditLog.resource_id == f["component_id"])
        )
    if f["snapshot_id"] is not None:
        stmt = stmt.where(
            and_(AuditLog.resource_type == "snapshot", AuditLog.resource_id == f["snapshot_id"])
        )
    if f["change_id"] is not None:
        stmt = stmt.where(
            and_(AuditLog.resource_type == "change", AuditLog.resource_id == f["change_id"])
        )
    if f["correlation_id"] is not None:
        stmt = stmt.where(AuditLog.correlation_id == f["correlation_id"])
    if f["q"] is not None:
        q_raw = f["q"]
        pat = f"%{_escape_like(q_raw)}%"
        stmt = stmt.where(
            or_(
                AuditLog.event_id == q_raw,
                AuditLog.correlation_id == q_raw,
                AuditLog.request_id == q_raw,
                AuditLog.operation_id == q_raw,
                AuditLog.resource_id == q_raw,
                AuditLog.event_hash == q_raw,
                AuditLog.action.ilike(pat, escape="\\"),
                AuditLog.actor_id.ilike(pat, escape="\\"),
                AuditLog.actor_name.ilike(pat, escape="\\"),
            )
        )
    return stmt


def query_event_explorer(
    db: Session,
    actor: Actor,
    *,
    tab: EventTab = "technical",
    from_time: str | None = None,
    to_time: str | None = None,
    level: str | None = None,
    category: str | None = None,
    outcome: str | None = None,
    action: str | None = None,
    actor_id: str | None = None,
    actor_type: str | None = None,
    project_id: str | None = None,
    component_id: str | None = None,
    snapshot_id: str | None = None,
    change_id: str | None = None,
    correlation_id: str | None = None,
    q: str | None = None,
    order: EventSortOrder = "desc",
    limit: int = DEFAULT_PAGE_LIMIT,
    cursor: str | None = None,
    record_audit_read: bool = True,
    max_limit: int = MAX_PAGE_LIMIT,
    count_cap: int = COUNT_CAP,
) -> dict[str, Any]:
    """Query technical, security, or audit events with strict RBAC scoping and stable keyset pagination."""
    allowed_projects = resolve_scope_for_tab(db, actor, tab, requested_project_id=project_id)
    filters = _validate_common_filters(
        tab=tab,
        from_time=from_time,
        to_time=to_time,
        level=level,
        category=category,
        outcome=outcome,
        action=action,
        actor_id=actor_id,
        actor_type=actor_type,
        component_id=component_id,
        snapshot_id=snapshot_id,
        change_id=change_id,
        correlation_id=correlation_id,
        q=q,
    )
    bounded_limit = max(1, min(int(limit), max_limit))
    decoded_cursor = (
        decode_cursor(cursor, expected_tab=tab, expected_order=order) if cursor else None
    )

    if tab == "audit":
        base_stmt = _apply_audit_filters(select(AuditLog), allowed_projects=allowed_projects, f=filters)
        total_count, total_count_capped = _bounded_count(db, base_stmt, cap=count_cap)

        page_stmt = base_stmt
        if decoded_cursor is not None:
            c_seq = decoded_cursor["chain_seq"]
            if order == "desc":
                page_stmt = page_stmt.where(AuditLog.chain_seq < c_seq)
            else:
                page_stmt = page_stmt.where(AuditLog.chain_seq > c_seq)

        order_cols = (
            (AuditLog.chain_seq.desc(), AuditLog.id.desc())
            if order == "desc"
            else (AuditLog.chain_seq.asc(), AuditLog.id.asc())
        )
        rows = list(db.scalars(page_stmt.order_by(*order_cols).limit(bounded_limit + 1)))
        has_more = len(rows) > bounded_limit
        page_rows = rows[:bounded_limit]
        items = [serialize_audit_log_row(r) for r in page_rows]
        next_cursor = (
            encode_cursor({"tab": "audit", "order": order, "chain_seq": page_rows[-1].chain_seq})
            if has_more and page_rows
            else None
        )
        if record_audit_read:
            filter_hash = _compute_audit_filter_hash(
                project_id=project_id,
                filters=filters,
                order=order,
                limit=bounded_limit,
            )
            cursor_key = f"seq:{decoded_cursor['chain_seq']}" if decoded_cursor is not None else "page1"
            dedupe_key = f"query:{filter_hash}:{cursor_key}"
            if not _is_audit_read_deduped(actor.id, dedupe_key):
                record_audit_durable(
                    bind=db.get_bind(),
                    actor_id=actor.id,
                    actor_name=actor.username,
                    actor_role=actor.global_role,
                    action="audit.read",
                    resource_type="audit_log",
                    project_id=project_id,
                    details={
                        "tab": "audit",
                        "filter_hash": filter_hash,
                        "cursor_present": decoded_cursor is not None,
                        "first_chain_seq": page_rows[0].chain_seq if page_rows else None,
                        "last_chain_seq": page_rows[-1].chain_seq if page_rows else None,
                        "action_filter": filters["action"],
                        "outcome_filter": filters["outcome"],
                        "correlation_id_filter": filters["correlation_id"],
                        "q_present": bool(filters["q"]),
                        "returned_count": len(items),
                    },
                )
                _mark_audit_read_recorded(actor.id, dedupe_key)
    else:
        sec_projects = (
            _actor_projects_by_permissions(db, actor, ("security:read", "audit:read"))
            if tab == "technical"
            else None
        )
        allow_sensitive_filters = (
            tab != "technical"
            or sec_projects is None
            or (allowed_projects is not None and allowed_projects <= sec_projects)
        )
        base_stmt = _apply_structured_filters(
            select(StructuredEvent),
            tab=tab,
            allowed_projects=allowed_projects,
            f=filters,
            allow_sensitive_filters=allow_sensitive_filters,
        )
        total_count, total_count_capped = _bounded_count(db, base_stmt, cap=count_cap)

        page_stmt = base_stmt
        if decoded_cursor is not None:
            c_ts = _from_utc_micros(decoded_cursor["ts_us"])
            c_id = decoded_cursor["id"]
            # SQLite stores naive UTC timestamps; strip tzinfo on sqlite dialect so comparison is exact.
            bind = db.get_bind()
            if bind is not None and bind.dialect.name == "sqlite":
                c_ts = c_ts.replace(tzinfo=None)
            if order == "desc":
                page_stmt = page_stmt.where(
                    or_(
                        StructuredEvent.timestamp < c_ts,
                        and_(StructuredEvent.timestamp == c_ts, StructuredEvent.id < c_id),
                    )
                )
            else:
                page_stmt = page_stmt.where(
                    or_(
                        StructuredEvent.timestamp > c_ts,
                        and_(StructuredEvent.timestamp == c_ts, StructuredEvent.id > c_id),
                    )
                )

        order_cols = (
            (StructuredEvent.timestamp.desc(), StructuredEvent.id.desc())
            if order == "desc"
            else (StructuredEvent.timestamp.asc(), StructuredEvent.id.asc())
        )
        rows = list(db.scalars(page_stmt.order_by(*order_cols).limit(bounded_limit + 1)))
        has_more = len(rows) > bounded_limit
        page_rows = rows[:bounded_limit]
        items = [
            _apply_technical_field_scope(
                serialize_structured_event_row(r),
                actor=actor,
                sec_projects=sec_projects,
            )
            for r in page_rows
        ]
        next_cursor = (
            encode_cursor(
                {
                    "tab": tab,
                    "order": order,
                    "ts_us": _to_utc_micros(page_rows[-1].timestamp),
                    "id": page_rows[-1].id,
                }
            )
            if has_more and page_rows
            else None
        )

    return {
        "tab": tab,
        "order": order,
        "limit": bounded_limit,
        "total_count": total_count,
        "total_count_capped": total_count_capped,
        "has_more": has_more,
        "next_cursor": next_cursor,
        "scope_project_ids": sorted(allowed_projects) if allowed_projects is not None else None,
        "items": items,
    }


def get_event_detail_by_id(db: Session, actor: Actor, event_id: str) -> dict[str, Any] | None:
    """Lookup a single event by full event_id across technical, security, and audit stores with strict RBAC."""
    clean_id = _clean_optional_text(event_id, field_name="event_id", max_len=64)
    if not clean_id:
        raise InvalidEventQueryError("event_id is required.")

    ev = db.scalar(select(StructuredEvent).where(StructuredEvent.event_id == clean_id))
    if ev is not None:
        tab: EventTab = "security" if ev.category in SECURITY_CATEGORIES else "technical"
        primary_perm, any_perms = _required_permissions_for_tab(tab)
        allowed = _actor_projects_by_permissions(db, actor, any_perms)
        if allowed is not None:
            if not ev.project_id:
                return None
            all_member_pids = _actor_projects_by_permissions(db, actor, ("project:read",)) or set()
            if ev.project_id not in all_member_pids:
                return None  # Do not reveal foreign project event existence
            if ev.project_id not in allowed:
                _deny(
                    db,
                    actor,
                    permission=primary_perm,
                    resource_type=f"events.{tab}",
                    resource_id=clean_id,
                    project_id=ev.project_id,
                )
        sec_projects = (
            _actor_projects_by_permissions(db, actor, ("security:read", "audit:read"))
            if tab == "technical"
            else None
        )
        serialized = _apply_technical_field_scope(
            serialize_structured_event_row(ev),
            actor=actor,
            sec_projects=sec_projects,
        )
        return sanitize_event_for_export(serialized)

    audit_row = db.scalar(select(AuditLog).where(AuditLog.event_id == clean_id))
    if audit_row is not None:
        allowed_audit = _actor_projects_by_permissions(db, actor, ("audit:read",))
        if allowed_audit is not None:
            if not audit_row.project_id:
                return None
            all_member_pids = _actor_projects_by_permissions(db, actor, ("project:read",)) or set()
            if audit_row.project_id not in all_member_pids:
                return None
            if audit_row.project_id not in allowed_audit:
                _deny(
                    db,
                    actor,
                    permission="audit:read",
                    resource_type="audit_log",
                    resource_id=clean_id,
                    project_id=audit_row.project_id,
                )
        detail_dedupe_key = f"detail:{clean_id}"
        if not _is_audit_read_deduped(actor.id, detail_dedupe_key):
            record_audit_durable(
                bind=db.get_bind(),
                actor_id=actor.id,
                actor_name=actor.username,
                actor_role=actor.global_role,
                action="audit.read",
                resource_type="audit_log",
                resource_id=clean_id,
                project_id=audit_row.project_id,
                details={"lookup_event_id": clean_id},
            )
            _mark_audit_read_recorded(actor.id, detail_dedupe_key)
        return sanitize_event_for_export(serialize_audit_log_row(audit_row))

    return None


def get_correlation_timeline(
    db: Session,
    actor: Actor,
    correlation_id: str,
    *,
    limit: int = DEFAULT_CORRELATION_LIMIT,
    count_cap: int = COUNT_CAP,
) -> dict[str, Any]:
    """Return chronological unified timeline of all RBAC-accessible events sharing a correlation_id."""
    clean_corr = _clean_optional_text(correlation_id, field_name="correlation_id", max_len=64)
    if not clean_corr:
        raise InvalidEventQueryError("correlation_id is required.")

    bounded = max(1, min(int(limit), MAX_CORRELATION_LIMIT))
    tech_pids = _actor_projects_by_permissions(db, actor, ("project:read",))
    sec_pids = _actor_projects_by_permissions(db, actor, ("security:read", "audit:read"))
    audit_pids = _actor_projects_by_permissions(db, actor, ("audit:read",))

    if (
        tech_pids is not None
        and len(tech_pids) == 0
        and (sec_pids is None or len(sec_pids) == 0)
        and (audit_pids is None or len(audit_pids) == 0)
    ):
        _deny(
            db,
            actor,
            permission="project:read",
            resource_type="events.correlation",
            resource_id=clean_corr,
        )

    # 1. Structured events (technical + security) strictly scoped & SQL-bounded to (bounded + 1)
    ev_rows: list[StructuredEvent] = []
    ev_count = 0
    ev_capped = False
    ev_base = select(StructuredEvent).where(StructuredEvent.correlation_id == clean_corr)
    if not actor.is_admin:
        clauses = []
        if tech_pids:
            clauses.append(
                and_(
                    StructuredEvent.category.notin_(TECHNICAL_EXCLUDED_CATEGORIES),
                    StructuredEvent.project_id.in_(tech_pids),
                )
            )
        if sec_pids:
            clauses.append(
                and_(
                    StructuredEvent.category.in_(SECURITY_CATEGORIES),
                    StructuredEvent.project_id.in_(sec_pids),
                )
            )
        if clauses:
            ev_scoped = ev_base.where(or_(*clauses))
            ev_count, ev_capped = _bounded_count(db, ev_scoped, cap=count_cap)
            ev_rows = list(
                db.scalars(
                    ev_scoped.order_by(
                        StructuredEvent.timestamp.asc(), StructuredEvent.id.asc()
                    ).limit(bounded + 1)
                )
            )
    else:
        ev_count, ev_capped = _bounded_count(db, ev_base, cap=count_cap)
        ev_rows = list(
            db.scalars(
                ev_base.order_by(
                    StructuredEvent.timestamp.asc(), StructuredEvent.id.asc()
                ).limit(bounded + 1)
            )
        )

    # 2. AuditLog rows strictly scoped & SQL-bounded to (bounded + 1)
    audit_rows: list[AuditLog] = []
    audit_count = 0
    audit_capped = False
    audit_base = select(AuditLog).where(AuditLog.correlation_id == clean_corr)
    if audit_pids is None:
        audit_count, audit_capped = _bounded_count(db, audit_base, cap=count_cap)
        audit_rows = list(
            db.scalars(
                audit_base.order_by(AuditLog.timestamp.asc(), AuditLog.chain_seq.asc()).limit(
                    bounded + 1
                )
            )
        )
    elif audit_pids:
        audit_scoped = audit_base.where(AuditLog.project_id.in_(audit_pids))
        audit_count, audit_capped = _bounded_count(db, audit_scoped, cap=count_cap)
        audit_rows = list(
            db.scalars(
                audit_scoped.order_by(AuditLog.timestamp.asc(), AuditLog.chain_seq.asc()).limit(
                    bounded + 1
                )
            )
        )

    # Merge lightweight keys first and serialize/sanitize ONLY the <= bounded winning rows.
    candidates: list[tuple[int, int, int, StructuredEvent | AuditLog]] = []
    for r in ev_rows:
        candidates.append((_to_utc_micros(r.timestamp), 0, r.id, r))
    for a in audit_rows:
        candidates.append((_to_utc_micros(a.timestamp), 1, a.chain_seq, a))

    candidates.sort(key=lambda item: (item[0], item[1], item[2]))
    effective_cap = max(1, int(count_cap))
    total_count_raw = ev_count + audit_count
    total_count_capped = ev_capped or audit_capped or total_count_raw > effective_cap
    total_count = min(total_count_raw, effective_cap)
    truncated = total_count_capped or total_count_raw > bounded or len(candidates) > bounded
    sliced = candidates[:bounded]
    base_ts_us = sliced[0][0] if sliced else 0

    items: list[dict[str, Any]] = []
    returned_audit_count = 0
    for ts_us, store_rank, _, raw_row in sliced:
        if store_rank == 0:
            payload = _apply_technical_field_scope(
                serialize_structured_event_row(raw_row),  # type: ignore[arg-type]
                actor=actor,
                sec_projects=sec_pids,
            )
        else:
            returned_audit_count += 1
            payload = serialize_audit_log_row(raw_row)  # type: ignore[arg-type]
        sanitized = sanitize_event_for_export(payload)
        sanitized["offset_ms"] = round((ts_us - base_ts_us) / 1000.0, 3)
        items.append(sanitized)

    corr_dedupe_key = f"corr:{clean_corr}"
    if returned_audit_count > 0 and not _is_audit_read_deduped(actor.id, corr_dedupe_key):
        record_audit_durable(
            bind=db.get_bind(),
            actor_id=actor.id,
            actor_name=actor.username,
            actor_role=actor.global_role,
            action="audit.read",
            resource_type="audit_log",
            details={
                "correlation_id_filter": clean_corr,
                "returned_audit_count": returned_audit_count,
            },
        )
        _mark_audit_read_recorded(actor.id, corr_dedupe_key)

    return {
        "correlation_id": clean_corr,
        "total_count": total_count,
        "total_count_capped": total_count_capped,
        "truncated": truncated,
        "items": items,
    }


def export_events(
    db: Session,
    actor: Actor,
    *,
    tab: EventTab = "technical",
    fmt: ExportFormat = "json",
    from_time: str | None = None,
    to_time: str | None = None,
    level: str | None = None,
    category: str | None = None,
    outcome: str | None = None,
    action: str | None = None,
    actor_id: str | None = None,
    actor_type: str | None = None,
    project_id: str | None = None,
    component_id: str | None = None,
    snapshot_id: str | None = None,
    change_id: str | None = None,
    correlation_id: str | None = None,
    q: str | None = None,
    order: EventSortOrder = "desc",
    limit: int = DEFAULT_EXPORT_LIMIT,
) -> tuple[str, str, str]:
    """Export strictly RBAC-scoped, secret-redacted events as JSON or formula-safe CSV and record AuditLog."""
    result = query_event_explorer(
        db,
        actor,
        tab=tab,
        from_time=from_time,
        to_time=to_time,
        level=level,
        category=category,
        outcome=outcome,
        action=action,
        actor_id=actor_id,
        actor_type=actor_type,
        project_id=project_id,
        component_id=component_id,
        snapshot_id=snapshot_id,
        change_id=change_id,
        correlation_id=correlation_id,
        q=q,
        order=order,
        limit=limit,
        cursor=None,
        record_audit_read=False,
        max_limit=MAX_EXPORT_LIMIT,
    )
    sanitized_items = [sanitize_event_for_export(item) for item in result["items"]]
    exported_at = utc_timestamp_iso()
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")

    record_audit_durable(
        bind=db.get_bind(),
        actor_id=actor.id,
        actor_name=actor.username,
        actor_role=actor.global_role,
        action="audit.export" if tab == "audit" else "event.export",
        resource_type="audit_log" if tab == "audit" else f"events.{tab}",
        project_id=project_id,
        details={
            "tab": tab,
            "format": fmt,
            "exported_count": len(sanitized_items),
            "total_matching": result["total_count"],
            "truncated": result["has_more"],
        },
    )

    if fmt == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf, lineterminator="\n")
        writer.writerow(CSV_COLUMNS)
        for item in sanitized_items:
            writer.writerow(
                [
                    escape_csv_cell(item.get(col), numeric_column=(col in CSV_NUMERIC_COLUMNS))
                    for col in CSV_COLUMNS
                ]
            )
        return (
            buf.getvalue(),
            "text/csv; charset=utf-8",
            f"infratwin-events-{tab}-{stamp}.csv",
        )

    payload = {
        "schema_version": "1.0",
        "exported_at": exported_at,
        "tab": tab,
        "order": order,
        "exported_count": len(sanitized_items),
        "total_count": result["total_count"],
        "total_count_capped": result["total_count_capped"],
        "truncated": result["has_more"],
        "items": sanitized_items,
    }
    return (
        json.dumps(payload, ensure_ascii=False, indent=2, default=str),
        "application/json; charset=utf-8",
        f"infratwin-events-{tab}-{stamp}.json",
    )
