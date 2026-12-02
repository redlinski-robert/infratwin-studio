"""LOG-02: Request/event identity, W3C Trace Context normalization, and ContextVar correlation propagation.

Security boundary rules:
- Client-supplied identity headers (`X-Actor-Id`, `X-Actor-Type`, `X-User-Id`, `X-User-Role`,
  `X-Session-Id`, `X-Forwarded-User`, `X-Impersonate`) are NEVER trusted and are ignored at the API boundary.
- `actor_id`, `actor_type`, and internal `session_id` may only be set server-side after authentication.
- Untrusted `traceparent` and `X-Correlation-Id` headers are strictly validated before acceptance;
  malformed or forged values are discarded and replaced with fresh server-generated identifiers.
"""
from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar, Token
from dataclasses import dataclass, replace
import re
import secrets
from typing import Any, Iterator, Mapping
import uuid

_W3C_TRACEPARENT_RE = re.compile(r"^([0-9a-f]{2})-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$")
_SAFE_CORR_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{7,63}$")
_ZERO_TRACE_ID = "0" * 32
_ZERO_SPAN_ID = "0" * 16

UNTRUSTED_IDENTITY_HEADERS: frozenset[str] = frozenset(
    {
        "x-actor-id",
        "x-actor-type",
        "x-user-id",
        "x-user-role",
        "x-username",
        "x-session-id",
        "x-forwarded-user",
        "x-impersonate",
        "x-impersonate-user",
    }
)

VALID_ACTOR_TYPES: frozenset[str] = frozenset(
    {"user", "local_admin", "service", "agent", "system", "anonymous"}
)


def new_event_id() -> str:
    return str(uuid.uuid4())


def new_trace_id() -> str:
    return secrets.token_hex(16)


def new_span_id() -> str:
    return secrets.token_hex(8)


def parse_w3c_traceparent(raw: str | None) -> tuple[str, str] | None:
    """Validate W3C traceparent header (`00-<32hex>-<16hex>-<2hex>`) and return (trace_id, parent_span_id)."""
    if not raw or not isinstance(raw, str):
        return None
    cleaned = raw.strip().lower()
    if len(cleaned) != 55 or "\n" in cleaned or "\r" in cleaned or "\x00" in cleaned:
        return None
    match = _W3C_TRACEPARENT_RE.match(cleaned)
    if not match:
        return None
    version, trace_id, parent_span_id, _flags = match.groups()
    if version == "ff" or trace_id == _ZERO_TRACE_ID or parent_span_id == _ZERO_SPAN_ID:
        return None
    return trace_id, parent_span_id


def format_w3c_traceparent(trace_id: str, span_id: str, *, sampled: bool = True) -> str:
    flags = "01" if sampled else "00"
    return f"00-{trace_id}-{span_id}-{flags}"


def _sanitize_external_id(raw: str | None) -> str | None:
    if not raw or not isinstance(raw, str):
        return None
    cleaned = raw.strip()
    if "\n" in cleaned or "\r" in cleaned or "\x00" in cleaned:
        return None
    if not _SAFE_CORR_ID_RE.match(cleaned):
        return None
    return cleaned


@dataclass(frozen=True)
class CorrelationContext:
    correlation_id: str
    trace_id: str
    span_id: str
    request_id: str | None = None
    parent_event_id: str | None = None
    parent_span_id: str | None = None
    operation_id: str | None = None
    session_id: str | None = None
    actor_id: str | None = None
    actor_type: str | None = None
    project_id: str | None = None
    component_id: str | None = None
    change_id: str | None = None
    snapshot_id: str | None = None
    repository_id: str | None = None
    job_id: str | None = None
    spoofed_headers: tuple[str, ...] = ()

    @property
    def traceparent(self) -> str:
        return format_w3c_traceparent(self.trace_id, self.span_id)

    def to_propagation_headers(self) -> dict[str, str]:
        """Return safe outbound headers for Agent -> MCP -> API -> Git/PR propagation chains."""
        headers = {
            "traceparent": self.traceparent,
            "X-Correlation-Id": self.correlation_id,
        }
        if self.request_id:
            headers["X-Request-Id"] = self.request_id
        if self.operation_id:
            headers["X-Operation-Id"] = self.operation_id
        return headers


_CORRELATION_VAR: ContextVar[list[CorrelationContext] | None] = ContextVar(
    "infratwin_correlation_context", default=None
)


def get_correlation_context() -> CorrelationContext | None:
    box = _CORRELATION_VAR.get()
    return box[0] if box else None


def set_correlation_context(
    ctx: CorrelationContext | None,
) -> Token[list[CorrelationContext] | None]:
    return _CORRELATION_VAR.set([ctx] if ctx is not None else None)


def reset_correlation_context(token: Token[list[CorrelationContext] | None]) -> None:
    _CORRELATION_VAR.reset(token)


@contextmanager
def correlation_scope(ctx: CorrelationContext) -> Iterator[CorrelationContext]:
    token = set_correlation_context(ctx)
    try:
        yield ctx
    finally:
        reset_correlation_context(token)


def update_correlation_context(**kwargs: Any) -> CorrelationContext | None:
    """Update active request-scoped CorrelationContext across Starlette middleware/task boundaries."""
    box = _CORRELATION_VAR.get()
    if not box:
        return None
    current = box[0]
    allowed = {
        "parent_event_id",
        "operation_id",
        "session_id",
        "actor_id",
        "actor_type",
        "project_id",
        "component_id",
        "change_id",
        "snapshot_id",
        "repository_id",
        "job_id",
    }
    updates = {k: v for k, v in kwargs.items() if k in allowed and v is not None}
    if "actor_type" in updates and updates["actor_type"] not in VALID_ACTOR_TYPES:
        updates.pop("actor_type")
    if not updates:
        return current
    updated = replace(current, **updates)
    box[0] = updated
    return updated


def normalize_incoming_context(
    headers: Mapping[str, str],
    *,
    trusted_boundary: bool = False,
) -> CorrelationContext:
    """Normalize incoming HTTP/MCP headers into a safe server-owned CorrelationContext.

    Client identity headers are strictly ignored and flagged in `spoofed_headers`.
    """
    lowered = {str(k).lower(): str(v) for k, v in headers.items()}
    spoofed = tuple(sorted(h for h in UNTRUSTED_IDENTITY_HEADERS if h in lowered and lowered[h].strip()))

    parsed_tp = parse_w3c_traceparent(lowered.get("traceparent"))
    if parsed_tp:
        trace_id, parent_span_id = parsed_tp
    else:
        trace_id = new_trace_id()
        parent_span_id = None

    incoming_corr = _sanitize_external_id(lowered.get("x-correlation-id"))
    correlation_id = incoming_corr or new_event_id()

    incoming_op = _sanitize_external_id(lowered.get("x-operation-id"))
    operation_id = incoming_op or new_event_id()

    if trusted_boundary:
        incoming_req = _sanitize_external_id(lowered.get("x-request-id"))
        request_id = incoming_req or new_event_id()
        parent_event_id = _sanitize_external_id(lowered.get("x-parent-event-id"))
    else:
        request_id = new_event_id()
        parent_event_id = None

    return CorrelationContext(
        correlation_id=correlation_id,
        trace_id=trace_id,
        span_id=new_span_id(),
        request_id=request_id,
        parent_event_id=parent_event_id,
        parent_span_id=parent_span_id,
        operation_id=operation_id,
        spoofed_headers=spoofed,
    )


def build_outbox_correlation_fields(
    *,
    parent_event_id: str | None = None,
    operation_id: str | None = None,
    job_id: str | None = None,
) -> dict[str, str | None]:
    """Capture current correlation metadata for persistence in PostgreSQL `outbox_events`."""
    ctx = get_correlation_context()
    if ctx is None:
        return {
            "correlation_id": new_event_id(),
            "parent_event_id": parent_event_id,
            "trace_id": new_trace_id(),
            "span_id": new_span_id(),
            "operation_id": operation_id or new_event_id(),
            "actor_id": None,
            "actor_type": "system",
            "job_id": job_id,
        }
    return {
        "correlation_id": ctx.correlation_id,
        "parent_event_id": parent_event_id or ctx.parent_event_id,
        "trace_id": ctx.trace_id,
        "span_id": ctx.span_id,
        "operation_id": operation_id or ctx.operation_id or new_event_id(),
        "actor_id": ctx.actor_id,
        "actor_type": ctx.actor_type,
        "job_id": job_id or ctx.job_id,
    }


def context_from_outbox(outbox_row: Any, *, job_id: str | None = None) -> CorrelationContext:
    """Create a fresh worker span context from an outbox event (preserving correlation & operation on retries)."""
    corr_id = getattr(outbox_row, "correlation_id", None) or new_event_id()
    trace_id = getattr(outbox_row, "trace_id", None) or new_trace_id()
    parent_span_id = getattr(outbox_row, "span_id", None)
    parent_event_id = getattr(outbox_row, "parent_event_id", None)
    operation_id = getattr(outbox_row, "operation_id", None) or new_event_id()
    actor_id = getattr(outbox_row, "actor_id", None)
    actor_type = getattr(outbox_row, "actor_type", None) or "system"
    resolved_job_id = job_id or getattr(outbox_row, "job_id", None) or f"outbox-{getattr(outbox_row, 'id', 'unknown')}"

    return CorrelationContext(
        correlation_id=corr_id,
        trace_id=trace_id,
        span_id=new_span_id(),
        parent_event_id=parent_event_id,
        parent_span_id=parent_span_id,
        operation_id=operation_id,
        actor_id=actor_id,
        actor_type=actor_type if actor_type in VALID_ACTOR_TYPES else "system",
        job_id=resolved_job_id,
    )
