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

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import secrets as py_secrets
from fastapi import Depends, Header, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.audit import record_audit
from app.core.config import SESSION_TTL_HOURS, get_auth_mode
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
        "security:read",
        "security:export",
        "audit:read",
    },
    "viewer": {
        "project:read",
        "model:read",
        "graph:read",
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
            return LOCAL_ADMIN_ACTOR

    if not authorization or not authorization.startswith("Bearer "):
        if mode == "single_user":
            return LOCAL_ADMIN_ACTOR
        raise HTTPException(
            status_code=401,
            detail="Wymagane uwierzytelnienie (nagłówek Authorization: Bearer <token>).",
        )

    token = authorization[7:].strip()
    if not token:
        raise HTTPException(status_code=401, detail="Pusty token sesji.")

    token_hash = hash_session_token(token)
    sess = db.scalar(select(UserSession).where(UserSession.token_hash == token_hash))
    now = utcnow()
    if not sess or sess.revoked_at is not None:
        raise HTTPException(status_code=401, detail="Nieprawidłowy lub unieważniony token sesji.")

    expires = sess.expires_at
    if expires.tzinfo is None:
        expires = expires.replace(tzinfo=timezone.utc)
    if expires <= now:
        raise HTTPException(status_code=401, detail="Sesja wygasła. Zaloguj się ponownie.")

    user = db.get(User, sess.user_id)
    if not user or not user.is_active:
        raise HTTPException(status_code=401, detail="Konto użytkownika jest nieaktywne.")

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


def _deny(
    db: Session,
    actor: Actor,
    *,
    permission: str,
    resource_type: str,
    resource_id: str | None = None,
    project_id: str | None = None,
) -> None:
    record_audit(
        db,
        actor_id=actor.id,
        actor_name=actor.username,
        actor_role=actor.global_role,
        action="auth.denied",
        resource_type=resource_type,
        resource_id=resource_id,
        project_id=project_id,
        outcome="denied",
        details={"required_permission": permission},
    )
    db.commit()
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
    project_id = resolve_project_id_for_env(db, twin.environment_id)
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
