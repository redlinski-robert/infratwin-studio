"""Authentication, RBAC Role Matrix, and Project Isolation guards (SEC-01).

Default mode (`INFRATWIN_AUTH_MODE=single_user`):
  - Frictionless solo local workspace: requests automatically authenticate as `local-admin` (role=`admin`),
    while Secrets Vault, secret-free exports, SSRF guards, and Audit Log remain 100% active.

Opt-in team mode (`INFRATWIN_AUTH_MODE=rbac`):
  - Requires valid Bearer session token (`POST /api/v1/auth/login`).
  - Enforces per-project RBAC memberships (`admin`, `architect`, `devops`, `security_analyst`, `auditor`, `viewer`).
  - Logs denied authorization attempts (`auth.denied`) into `audit_logs` with zero side effects.
"""
from __future__ import annotations

from collections import OrderedDict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import logging
import os
import secrets as py_secrets
import threading
import time
from typing import Any
from fastapi import Depends, Header, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.audit import record_audit_durable, record_audit_write_failure
from app.core.config import SESSION_TTL_HOURS, get_auth_mode
from app.core.correlation import update_correlation_context
from app.core.structured_logging import emit_event_safe
from app.persistence.db import get_db
from app.persistence.models import (
    Environment,
    ProjectMembership,
    Twin,
    User,
    UserSession,
    utcnow,
)

PROJECT_ROLES = ("admin", "architect", "devops", "security_analyst", "auditor", "viewer")

ROLE_PERMISSIONS: dict[str, set[str]] = {
    "admin": {
        "project:read",
        "project:write",
        "project:delete",
        "project:members",
        "model:read",
        "model:write",
        "model:export",
        "graph:read",
        "view:read",
        "view:write_personal",
        "view:write_shared",
        "overlay:write",
        "discovery:run",
        "ai:assist",
        "security:read",
        "security:simulate",
        "security:export",
        "security:write",
        "security:rules_manage",
        "secret:read_meta",
        "secret:write",
        "audit:read",
        "admin:manage",
    },
    "architect": {
        "project:read",
        "project:write",
        "model:read",
        "model:write",
        "model:export",
        "graph:read",
        "view:read",
        "view:write_personal",
        "view:write_shared",
        "overlay:write",
        "discovery:run",
        "ai:assist",
        "security:read",
        "security:simulate",
        "security:export",
        "secret:read_meta",
    },
    "devops": {
        "project:read",
        "model:read",
        "model:write",
        "model:export",
        "graph:read",
        "view:read",
        "view:write_personal",
        "view:write_shared",
        "overlay:write",
        "discovery:run",
        "ai:assist",
        "security:read",
        "security:simulate",
        "security:export",
        "secret:read_meta",
        "secret:write",
    },
    "security_analyst": {
        "project:read",
        "model:read",
        "model:export",
        "graph:read",
        "view:read",
        "view:write_personal",
        "view:write_shared",
        "overlay:write",
        "security:read",
        "security:simulate",
        "security:export",
        "security:write",
        "ai:assist",
        "audit:read",
    },
    "auditor": {
        "project:read",
        "model:read",
        "model:export",
        "graph:read",
        "view:read",
        "view:write_personal",
        "security:read",
        "security:export",
        "audit:read",
    },
    "viewer": {
        "project:read",
        "model:read",
        "graph:read",
        "view:read",
        "view:write_personal",
        "security:read",
    },
}

_PBKDF2_ITERATIONS = 200_000


@dataclass(frozen=True)
class Actor:
    id: str
    username: str
    display_name: str
    global_role: str  # "admin" | "member"
    auth_mode: str    # "single_user" | "rbac"

    @property
    def is_admin(self) -> bool:
        return self.global_role == "admin"


LOCAL_ADMIN_ACTOR = Actor(
    id="local-admin",
    username="local-admin",
    display_name="Lokalny Administrator",
    global_role="admin",
    auth_mode="single_user",
)


def hash_password(password: str) -> str:
    salt = py_secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, _PBKDF2_ITERATIONS)
    return f"pbkdf2_sha256${_PBKDF2_ITERATIONS}${salt.hex()}${dk.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        algo, iters_s, salt_hex, dk_hex = stored_hash.split("$", 3)
        if algo != "pbkdf2_sha256":
            return False
        dk = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), int(iters_s)
        )
        return hmac.compare_digest(dk.hex(), dk_hex)
    except Exception:
        return False


def hash_session_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def create_session_for_user(db: Session, user: User) -> tuple[str, UserSession]:
    raw_token = f"itw_{py_secrets.token_urlsafe(32)}"
    expires = datetime.now(timezone.utc) + timedelta(hours=SESSION_TTL_HOURS)
    sess = UserSession(
        user_id=user.id,
        token_hash=hash_session_token(raw_token),
        expires_at=expires,
    )
    db.add(sess)
    return raw_token, sess


def get_current_actor(
    authorization: str | None = Header(default=None),
    db: Session = Depends(get_db),
) -> Actor:
    mode = get_auth_mode()
    if mode == "single_user":
        # Allow explicit bearer token even in single_user mode if someone tests/uses accounts,
        # otherwise seamlessly return local-admin.
        if not authorization:
            update_correlation_context(actor_id=LOCAL_ADMIN_ACTOR.id, actor_type="local_admin")
            return LOCAL_ADMIN_ACTOR

    if not authorization or not authorization.startswith("Bearer "):
        if mode == "single_user":
            update_correlation_context(actor_id=LOCAL_ADMIN_ACTOR.id, actor_type="local_admin")
            return LOCAL_ADMIN_ACTOR
        update_correlation_context(actor_id="anonymous", actor_type="anonymous")
        raise HTTPException(
            status_code=401,
            detail="Wymagane uwierzytelnienie (nagłówek Authorization: Bearer <token>).",
        )

    token = authorization[7:].strip()
    if not token:
        update_correlation_context(actor_id="anonymous", actor_type="anonymous")
        raise HTTPException(status_code=401, detail="Pusty token sesji.")

    token_hash = hash_session_token(token)
    sess = db.scalar(select(UserSession).where(UserSession.token_hash == token_hash))
    now = utcnow()
    if not sess or sess.revoked_at is not None:
        update_correlation_context(actor_id="anonymous", actor_type="anonymous")
        raise HTTPException(status_code=401, detail="Nieprawidłowy lub unieważniony token sesji.")

    expires = sess.expires_at
    if expires.tzinfo is None:
        expires = expires.replace(tzinfo=timezone.utc)
    if expires <= now:
        update_correlation_context(actor_id="anonymous", actor_type="anonymous")
        raise HTTPException(status_code=401, detail="Sesja wygasła. Zaloguj się ponownie.")

    user = db.get(User, sess.user_id)
    if not user or not user.is_active:
        update_correlation_context(actor_id="anonymous", actor_type="anonymous")
        raise HTTPException(status_code=401, detail="Konto użytkownika jest nieaktywne.")

    update_correlation_context(
        actor_id=user.id,
        actor_type="user",
        session_id=sess.id,
    )
    return Actor(
        id=user.id,
        username=user.username,
        display_name=user.display_name,
        global_role=user.global_role,
        auth_mode=mode,
    )


def get_project_role(db: Session, actor: Actor, project_id: str) -> str | None:
    if actor.is_admin:
        return "admin"
    membership = db.get(ProjectMembership, (project_id, actor.id))
    return membership.role if membership else None


def get_accessible_project_ids(db: Session, actor: Actor) -> set[str] | None:
    """Return None if actor can access all projects (admin), else explicit set of project IDs."""
    if actor.is_admin:
        return None
    rows = db.scalars(
        select(ProjectMembership.project_id).where(ProjectMembership.user_id == actor.id)
    ).all()
    return set(rows)


_AUTH_LOGGER = logging.getLogger("infratwin.auth")

# NOTE: Process-local throttling state (multi-worker deployments apply limits per worker).
_AUTH_DENY_LOCK = threading.Lock()
_AUTH_DENY_RECENT: OrderedDict[tuple[str, str, str, str], float] = OrderedDict()
_AUTH_DENY_ACTOR_WINDOW: dict[str, deque[float]] = {}
_AUTH_DENY_CRITICAL_WINDOW: dict[str, deque[float]] = {}
_AUTH_DENY_SUPPRESSED_COUNTS: dict[str, int] = {}
_AUTH_DENY_SUPPRESSED_LAST_EMIT: dict[str, float] = {}
_AUTH_DENY_SUPPRESSED_SAMPLE: dict[str, tuple[str, str, str | None]] = {}
_AUTH_DENY_LAST_SWEEP = 0.0
_AUTH_DENY_WINDOW_SECONDS = 60.0
_AUTH_DENY_SWEEP_INTERVAL_SECONDS = 30.0
_AUTH_DENY_DEFAULT_DEDUPE_SECONDS = 15.0
_AUTH_DENY_DEFAULT_MAX_PER_WINDOW = 25
_AUTH_DENY_DEFAULT_CRITICAL_MAX_PER_WINDOW = 60
_AUTH_DENY_SUPPRESSED_EMIT_INTERVAL = 25
_AUTH_DENY_MAX_CACHE_ENTRIES = 4096

_CRITICAL_DENY_EXACT_PERMISSIONS: frozenset[str] = frozenset(
    {
        "audit:read",
        "security:read",
        "security:simulate",
        "discovery:run",
        "ai:assist",
        "admin:manage",
        "project:members",
    }
)
_CRITICAL_DENY_PREFIXES: tuple[str, ...] = ("secret:", "view:write")
_CRITICAL_DENY_SUFFIXES: tuple[str, ...] = (":write", ":delete", ":manage", ":export", ":rules_manage")


def _is_critical_deny_permission(permission: str) -> bool:
    """Critical permissions use a dedicated higher-capacity window isolated from cheap denials."""
    return (
        permission in _CRITICAL_DENY_EXACT_PERMISSIONS
        or permission.startswith(_CRITICAL_DENY_PREFIXES)
        or permission.endswith(_CRITICAL_DENY_SUFFIXES)
    )


def reset_auth_deny_throttle() -> None:
    """Clear in-process auth.denied flood-protection state (intended for tests)."""
    global _AUTH_DENY_LAST_SWEEP
    with _AUTH_DENY_LOCK:
        _AUTH_DENY_RECENT.clear()
        _AUTH_DENY_ACTOR_WINDOW.clear()
        _AUTH_DENY_CRITICAL_WINDOW.clear()
        _AUTH_DENY_SUPPRESSED_COUNTS.clear()
        _AUTH_DENY_SUPPRESSED_LAST_EMIT.clear()
        _AUTH_DENY_SUPPRESSED_SAMPLE.clear()
        _AUTH_DENY_LAST_SWEEP = 0.0


def _sweep_stale_auth_deny_state_locked(now: float, dedupe_s: float) -> list[tuple[str, int, str, str, str | None]]:
    """Periodically prune expired throttle entries (at most once per 30s) and return stale actors with pending suppressed counts."""
    global _AUTH_DENY_LAST_SWEEP
    if (now - _AUTH_DENY_LAST_SWEEP) < _AUTH_DENY_SWEEP_INTERVAL_SECONDS:
        return []
    _AUTH_DENY_LAST_SWEEP = now

    recent_cutoff = now - max(dedupe_s, _AUTH_DENY_WINDOW_SECONDS)
    while _AUTH_DENY_RECENT:
        oldest_key, oldest_ts = next(iter(_AUTH_DENY_RECENT.items()))
        if oldest_ts < recent_cutoff:
            _AUTH_DENY_RECENT.pop(oldest_key, None)
        else:
            break

    window_cutoff = now - _AUTH_DENY_WINDOW_SECONDS
    for window_map in (_AUTH_DENY_ACTOR_WINDOW, _AUTH_DENY_CRITICAL_WINDOW):
        empty_actors: list[str] = []
        for aid, dq in window_map.items():
            while dq and dq[0] < window_cutoff:
                dq.popleft()
            if not dq:
                empty_actors.append(aid)
        for aid in empty_actors:
            window_map.pop(aid, None)

    expired_flushes: list[tuple[str, int, str, str, str | None]] = []
    for aid in list(_AUTH_DENY_SUPPRESSED_COUNTS.keys()):
        if aid in _AUTH_DENY_ACTOR_WINDOW or aid in _AUTH_DENY_CRITICAL_WINDOW:
            continue
        last_emit = _AUTH_DENY_SUPPRESSED_LAST_EMIT.get(aid, 0.0)
        if (now - last_emit) >= _AUTH_DENY_WINDOW_SECONDS:
            pending = _AUTH_DENY_SUPPRESSED_COUNTS.pop(aid, 0)
            _AUTH_DENY_SUPPRESSED_LAST_EMIT.pop(aid, None)
            sample = _AUTH_DENY_SUPPRESSED_SAMPLE.pop(aid, ("unknown", "unknown", None))
            if pending > 0:
                expired_flushes.append((aid, pending, sample[0], sample[1], sample[2]))
    return expired_flushes


def _record_recent_key_locked(key: tuple[str, str, str, str], now: float) -> None:
    if key in _AUTH_DENY_RECENT:
        _AUTH_DENY_RECENT.move_to_end(key)
    _AUTH_DENY_RECENT[key] = now
    while len(_AUTH_DENY_RECENT) > _AUTH_DENY_MAX_CACHE_ENTRIES:
        _AUTH_DENY_RECENT.popitem(last=False)


def _evaluate_auth_deny_throttle(
    actor_id: str,
    permission: str,
    resource_type: str,
    resource_id: str | None,
) -> tuple[str, int, list[tuple[str, int, str, str, str | None]]]:
    """Classify an auth.denied event into:
    - ("record", prior_suppressed, expired_flushes): persist full `auth.denied` entry.
    - ("emit_suppressed_marker", count, expired_flushes): emit aggregated `auth.denied.suppressed` marker.
    - ("suppress", count, expired_flushes): increment per-actor suppressed counter.

    Critical permissions have their own higher-capacity burst window isolated from cheap denials
    so burning cheap denials can never suppress a distinct critical denial, while tight loops on
    the same critical resource still aggregate cleanly instead of bloating `audit_logs`.
    """
    try:
        dedupe_s = max(
            0.0,
            float(os.getenv("INFRATWIN_AUTH_DENY_DEDUPE_SECONDS", str(_AUTH_DENY_DEFAULT_DEDUPE_SECONDS))),
        )
    except ValueError:
        dedupe_s = _AUTH_DENY_DEFAULT_DEDUPE_SECONDS
    try:
        max_per_window = max(
            1,
            int(os.getenv("INFRATWIN_AUTH_DENY_MAX_PER_WINDOW", str(_AUTH_DENY_DEFAULT_MAX_PER_WINDOW))),
        )
    except ValueError:
        max_per_window = _AUTH_DENY_DEFAULT_MAX_PER_WINDOW
    try:
        max_critical_per_window = max(
            1,
            int(
                os.getenv(
                    "INFRATWIN_AUTH_DENY_CRITICAL_MAX_PER_WINDOW",
                    str(_AUTH_DENY_DEFAULT_CRITICAL_MAX_PER_WINDOW),
                )
            ),
        )
    except ValueError:
        max_critical_per_window = _AUTH_DENY_DEFAULT_CRITICAL_MAX_PER_WINDOW

    now = time.monotonic()
    key = (actor_id, permission, resource_type, resource_id or "")
    is_critical = _is_critical_deny_permission(permission)

    with _AUTH_DENY_LOCK:
        expired_flushes = _sweep_stale_auth_deny_state_locked(now, dedupe_s)

        last_same = _AUTH_DENY_RECENT.get(key)
        is_duplicate = dedupe_s > 0.0 and last_same is not None and (now - last_same) < dedupe_s

        window_map = _AUTH_DENY_CRITICAL_WINDOW if is_critical else _AUTH_DENY_ACTOR_WINDOW
        burst_limit = max_critical_per_window if is_critical else max_per_window
        actor_ts = window_map.setdefault(actor_id, deque())
        window_cutoff = now - _AUTH_DENY_WINDOW_SECONDS
        while actor_ts and actor_ts[0] < window_cutoff:
            actor_ts.popleft()
        is_burst_exceeded = len(actor_ts) >= burst_limit

        if is_duplicate or is_burst_exceeded:
            suppressed = _AUTH_DENY_SUPPRESSED_COUNTS.get(actor_id, 0) + 1
            _AUTH_DENY_SUPPRESSED_COUNTS[actor_id] = suppressed
            _AUTH_DENY_SUPPRESSED_SAMPLE[actor_id] = (permission, resource_type, resource_id)
            last_marker = _AUTH_DENY_SUPPRESSED_LAST_EMIT.get(actor_id)
            should_emit_marker = (
                suppressed == 1
                or suppressed % _AUTH_DENY_SUPPRESSED_EMIT_INTERVAL == 0
                or (last_marker is not None and (now - last_marker) >= _AUTH_DENY_WINDOW_SECONDS)
            )
            if should_emit_marker:
                _AUTH_DENY_SUPPRESSED_LAST_EMIT[actor_id] = now
                return "emit_suppressed_marker", suppressed, expired_flushes
            return "suppress", suppressed, expired_flushes

        prior_suppressed = _AUTH_DENY_SUPPRESSED_COUNTS.pop(actor_id, 0)
        _AUTH_DENY_SUPPRESSED_LAST_EMIT.pop(actor_id, None)
        _AUTH_DENY_SUPPRESSED_SAMPLE.pop(actor_id, None)
        _record_recent_key_locked(key, now)
        actor_ts.append(now)
        return "record", prior_suppressed, expired_flushes


def _persist_auth_deny_record(
    db: Session,
    *,
    actor_id: str,
    actor_name: str,
    actor_role: str,
    actor_type: str,
    audit_action: str,
    resource_type: str,
    resource_id: str | None,
    project_id: str | None,
    details: dict[str, Any],
) -> None:
    try:
        record_audit_durable(
            bind=db.get_bind(),
            actor_id=actor_id,
            actor_name=actor_name,
            actor_role=actor_role,
            actor_type=actor_type,
            action=audit_action,
            resource_type=resource_type,
            resource_id=resource_id,
            project_id=project_id,
            outcome="denied",
            details=details,
        )
    except Exception as exc:
        # Never turn an authorization 403 into a 500 when audit DB lock/storage fails transiently.
        failures = record_audit_write_failure()
        details["audit_persist_failed"] = True
        _AUTH_LOGGER.error(
            "Durable audit write failed for %s (actor=%s, failures=%d): %s",
            audit_action,
            actor_id,
            failures,
            exc,
        )
    emit_event_safe(
        module="infratwin.auth",
        source="api",
        action=audit_action,
        category="AUTHORIZATION",
        level="WARNING",
        outcome="denied",
        actor_id=actor_id,
        actor_type=actor_type,
        project_id=project_id,
        resource_type=resource_type,
        resource_id=resource_id,
        details=details,
    )


def _deny(
    db: Session,
    actor: Actor,
    *,
    permission: str,
    resource_type: str,
    resource_id: str | None = None,
    project_id: str | None = None,
) -> None:
    # Persist access denial durably in an isolated transaction so caller rollbacks never drop it.
    # For non-members of `project_id`, tag the denial as global (project_id=None) with target metadata
    # so unprivileged callers cannot pollute a foreign project's security/audit streams.
    actor_type = "local_admin" if actor.id == "local-admin" else "user"
    resolved_resource_id = resource_id or project_id
    audit_project_id: str | None = None
    deny_details: dict[str, Any] = {"required_permission": permission}
    if project_id is not None:
        if actor.is_admin or get_project_role(db, actor, project_id) is not None:
            audit_project_id = project_id
        else:
            audit_project_id = None
            deny_details["target_project_id"] = project_id

    decision, count_val, expired_flushes = _evaluate_auth_deny_throttle(
        actor.id, permission, resource_type, resolved_resource_id
    )
    for stale_aid, stale_count, stale_perm, stale_rtype, stale_rid in expired_flushes:
        _persist_auth_deny_record(
            db,
            actor_id=stale_aid,
            actor_name=stale_aid,
            actor_role="unknown",
            actor_type="user",
            audit_action="auth.denied.suppressed",
            resource_type=stale_rtype,
            resource_id=stale_rid,
            project_id=None,
            details={
                "required_permission": stale_perm,
                "suppressed_count": stale_count,
                "window_seconds": int(_AUTH_DENY_WINDOW_SECONDS),
            },
        )

    if decision in ("record", "emit_suppressed_marker"):
        audit_action = "auth.denied" if decision == "record" else "auth.denied.suppressed"
        if decision == "record" and count_val > 0:
            deny_details["suppressed_prior_count"] = count_val
        elif decision == "emit_suppressed_marker":
            deny_details["suppressed_count"] = count_val
            deny_details["window_seconds"] = int(_AUTH_DENY_WINDOW_SECONDS)

        _persist_auth_deny_record(
            db,
            actor_id=actor.id,
            actor_name=actor.username,
            actor_role=actor.global_role,
            actor_type=actor_type,
            audit_action=audit_action,
            resource_type=resource_type,
            resource_id=resolved_resource_id,
            project_id=audit_project_id,
            details=deny_details,
        )
    raise HTTPException(
        status_code=403,
        detail=f"Brak uprawnień ({permission}) dla tego zasobu.",
    )


def require_admin(db: Session, actor: Actor, *, resource_type: str = "admin", resource_id: str | None = None) -> None:
    if not actor.is_admin:
        _deny(
            db,
            actor,
            permission="admin:manage",
            resource_type=resource_type,
            resource_id=resource_id,
        )


def require_any_project_permission(
    db: Session,
    actor: Actor,
    permission: str,
    *,
    resource_type: str,
    resource_id: str | None = None,
) -> str:
    """Require that the actor holds `permission` in at least one project (or is global admin)."""
    if actor.is_admin:
        return "admin"
    roles = db.scalars(
        select(ProjectMembership.role).where(ProjectMembership.user_id == actor.id)
    ).all()
    for role in roles:
        if permission in ROLE_PERMISSIONS.get(role, set()):
            return role
    _deny(
        db,
        actor,
        permission=permission,
        resource_type=resource_type,
        resource_id=resource_id,
    )
    return "denied"


def require_project_permission(
    db: Session,
    actor: Actor,
    project_id: str,
    permission: str,
    *,
    resource_type: str = "project",
    resource_id: str | None = None,
) -> str:
    role = get_project_role(db, actor, project_id)
    if not role or permission not in ROLE_PERMISSIONS.get(role, set()):
        _deny(
            db,
            actor,
            permission=permission,
            resource_type=resource_type,
            resource_id=resource_id or project_id,
            project_id=project_id,
        )
    return role


def resolve_project_id_for_env(db: Session, env_id: str) -> str | None:
    env = db.get(Environment, env_id)
    return env.project_id if env else None


def resolve_project_id_for_twin(db: Session, twin_id: str) -> str | None:
    project_id = db.scalar(select(Twin.project_id).where(Twin.id == twin_id))
    if project_id:
        return project_id
    return db.scalar(
        select(Environment.project_id)
        .join(Twin, Twin.environment_id == Environment.id)
        .where(Twin.id == twin_id)
    )


def require_twin_permission(
    db: Session,
    actor: Actor,
    twin_id: str,
    permission: str,
) -> tuple[Twin, str]:
    """Load Twin and enforce project-level RBAC before exposing or mutating it."""
    twin = db.get(Twin, twin_id)
    if not twin:
        raise HTTPException(status_code=404, detail="Not found")
    project_id = twin.project_id or (
        resolve_project_id_for_env(db, twin.environment_id) if twin.environment_id else None
    )
    if not project_id:
        raise HTTPException(status_code=404, detail="Not found")
    require_project_permission(
        db,
        actor,
        project_id,
        permission,
        resource_type="twin",
        resource_id=twin_id,
    )
    return twin, project_id


def require_env_permission(
    db: Session,
    actor: Actor,
    env_id: str,
    permission: str,
) -> tuple[Environment, str]:
    env = db.get(Environment, env_id)
    if not env:
        raise HTTPException(status_code=404, detail="Not found")
    require_project_permission(
        db,
        actor,
        env.project_id,
        permission,
        resource_type="environment",
        resource_id=env_id,
    )
    return env, env.project_id
