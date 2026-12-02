"""SEC-01 API: Access Status, Auth Sessions, Users, Project RBAC Memberships, Encrypted Secrets Vault, and Audit Log."""
from __future__ import annotations

import hashlib
import hmac
import logging
import os
import secrets as py_secrets
from typing import Annotated, Literal
from fastapi import APIRouter, Depends, Header, HTTPException, Query, Response
from pydantic import AfterValidator, BaseModel, ConfigDict, Field, StringConstraints
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.v1.helpers import commit, flush, found
from app.core.audit import (
    create_audit_checkpoint,
    record_audit,
    record_audit_durable,
    record_audit_write_failure,
    verify_audit_chain,
)
from app.core.auth import (
    Actor,
    PROJECT_ROLES,
    ROLE_PERMISSIONS,
    create_session_for_user,
    get_accessible_project_ids,
    get_current_actor,
    get_project_role,
    hash_password,
    hash_session_token,
    require_admin,
    require_any_project_permission,
    require_project_permission,
    verify_password,
)
from app.core.config import get_auth_mode
from app.core.correlation import update_correlation_context
from app.core.structured_logging import emit_event_safe
from app.core.secrets import (
    encrypt_secret,
    is_external_master_key_configured,
    secret_fingerprint,
)
from app.core.security import validate_safe_multiline_text, validate_safe_single_line_text
from app.persistence.db import get_db
from app.persistence.models import (
    AuditCheckpoint,
    AuditLog,
    Project,
    ProjectMembership,
    SecretRecord,
    User,
    UserSession,
    utcnow,
)

router = APIRouter(prefix="/api/v1", tags=["access-security"])

_ACCESS_LOGGER = logging.getLogger("infratwin.access")
_EPHEMERAL_LOGIN_HMAC_KEY: bytes = py_secrets.token_bytes(32)


def _failed_login_username_hmac(username: str) -> str:
    """Compute domain-separated HMAC-SHA256 prefix for failed-login username correlation.

    Derives a dedicated subkey (`infratwin:login-username-v1`) from `INFRATWIN_AUDIT_HMAC_KEY` or
    `INFRATWIN_SECRETS_KEY` so the master encryption key is never reused directly for HMAC.
    Without a configured key, an ephemeral per-process key is used (correlation is per-process only).
    """
    configured = (
        os.getenv("INFRATWIN_AUDIT_HMAC_KEY", "").strip()
        or os.getenv("INFRATWIN_SECRETS_KEY", "").strip()
    )
    if configured:
        derived_key = hmac.new(
            configured.encode("utf-8"), b"infratwin:login-username-v1", hashlib.sha256
        ).digest()
    else:
        derived_key = _EPHEMERAL_LOGIN_HMAC_KEY
    return hmac.new(derived_key, username.encode("utf-8"), hashlib.sha256).hexdigest()[:16]

UsernameStr = Annotated[str, StringConstraints(strip_whitespace=True, pattern=r"^[a-zA-Z0-9._-]{3,80}$")]
SecretNameStr = Annotated[
    str,
    StringConstraints(strip_whitespace=True, min_length=1, max_length=120, pattern=r"^[^\x00-\x1f\x7f-\x9f]+$"),
    AfterValidator(validate_safe_single_line_text),
]
DisplayNameStr = Annotated[
    str,
    StringConstraints(strip_whitespace=True, min_length=1, max_length=120, pattern=r"^[^\x00-\x1f\x7f-\x9f]+$"),
    AfterValidator(validate_safe_single_line_text),
]
SafeDescStr = Annotated[
    str,
    Field(max_length=1000),
    AfterValidator(validate_safe_multiline_text),
]


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class LoginRequest(StrictModel):
    username: str = Field(min_length=1, max_length=80)
    password: str = Field(min_length=1, max_length=200)


class UserCreateRequest(StrictModel):
    username: UsernameStr
    display_name: DisplayNameStr
    password: str = Field(min_length=8, max_length=200)
    global_role: Literal["admin", "member"] = "member"


class MembershipUpsertRequest(StrictModel):
    user_id: str = Field(min_length=1, max_length=36)
    role: Literal["admin", "architect", "devops", "security_analyst", "auditor", "viewer"]


class SecretCreateRequest(StrictModel):
    name: SecretNameStr
    kind: Literal["proxmox_token", "rabbitmq_credentials", "ai_api_key", "generic"] = "generic"
    project_id: str | None = Field(default=None, max_length=36)
    description: SafeDescStr = ""
    value: str = Field(min_length=1, max_length=4000)


class SecretRotateRequest(StrictModel):
    value: str = Field(min_length=1, max_length=4000)
    description: SafeDescStr | None = None


def _secret_meta(row: SecretRecord) -> dict:
    """Strictly non-sensitive secret metadata - NEVER returns ciphertext or plaintext."""
    return {
        "id": row.id,
        "secret_ref": f"secret://{row.id}",
        "project_id": row.project_id,
        "name": row.name,
        "kind": row.kind,
        "description": row.description,
        "fingerprint": row.fingerprint,
        "created_by": row.created_by,
        "created_at": row.created_at,
        "updated_at": row.updated_at,
        "last_rotated_at": row.last_rotated_at,
    }


def _actor_view(actor: Actor) -> dict:
    return {
        "id": actor.id,
        "username": actor.username,
        "display_name": actor.display_name,
        "global_role": actor.global_role,
        "is_admin": actor.is_admin,
    }


# ==================== Status & Auth ====================


@router.get("/access/status")
def get_access_status(
    project_id: str | None = Query(default=None, max_length=64),
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    accessible = get_accessible_project_ids(db, actor)
    if accessible is None:
        secret_count = db.scalar(select(func.count(SecretRecord.id))) or 0
        audit_count = db.scalar(select(func.count(AuditLog.id))) or 0
    else:
        secret_count = (
            db.scalar(
                select(func.count(SecretRecord.id)).where(
                    SecretRecord.project_id.in_(accessible)
                )
            )
            or 0
        )
        audit_count = (
            db.scalar(
                select(func.count(AuditLog.id)).where(
                    AuditLog.project_id.in_(accessible)
                )
            )
            or 0
        )
    user_count = db.scalar(select(func.count(User.id))) or 0
    payload: dict[str, object] = {
        "auth_mode": get_auth_mode(),
        "actor": _actor_view(actor),
        "external_master_key_configured": is_external_master_key_configured(),
        "secret_count": int(secret_count),
        "audit_count": int(audit_count),
        "user_count": int(user_count),
        "roles": list(PROJECT_ROLES),
    }
    if project_id:
        project_role = get_project_role(db, actor, project_id)
        payload["project_role"] = project_role
        payload["project_permissions"] = (
            sorted(ROLE_PERMISSIONS.get(project_role, set())) if project_role else []
        )
    return payload


@router.post("/auth/login")
def login(body: LoginRequest, db: Session = Depends(get_db)):
    submitted_username = body.username.strip()
    user = db.scalar(select(User).where(User.username == submitted_username))
    if not user or not user.is_active or not verify_password(body.password, user.password_hash):
        username_hash = _failed_login_username_hmac(submitted_username)
        username_length = len(submitted_username)
        # Never persist raw unknown username strings on failed login: users frequently mistype
        # passwords into the username field, which would otherwise leak into audit/event logs.
        failure_details: dict[str, object] = {
            "reason": "invalid_credentials",
            "username_hash": username_hash,
            "username_length": username_length,
            "account_exists": bool(user),
        }
        if user is not None:
            failure_details["username"] = user.username

        try:
            record_audit_durable(
                bind=db.get_bind(),
                actor_id=user.id if user else "anonymous",
                actor_name=user.username if user else "anonymous",
                actor_role=user.global_role if user else "anonymous",
                actor_type="user" if user else "anonymous",
                action="auth.login",
                resource_type="session",
                outcome="denied",
                details=failure_details,
            )
        except Exception as exc:
            failures = record_audit_write_failure()
            failure_details["audit_persist_failed"] = True
            _ACCESS_LOGGER.error(
                "Durable audit write failed for failed auth.login (failures=%d): %s",
                failures,
                exc,
            )
        emit_event_safe(
            module="infratwin.auth",
            source="api",
            action="auth.login",
            category="AUTHENTICATION",
            level="WARNING",
            outcome="denied",
            actor_id=user.id if user else "anonymous",
            actor_type="user" if user else "anonymous",
            resource_type="session",
            details=failure_details,
        )
        raise HTTPException(status_code=401, detail="Nieprawidłowa nazwa użytkownika lub hasło.")

    raw_token, sess = create_session_for_user(db, user)
    flush(db)
    update_correlation_context(actor_id=user.id, actor_type="user", session_id=sess.id)
    record_audit(
        db,
        actor_id=user.id,
        actor_name=user.username,
        actor_role=user.global_role,
        actor_type="user",
        action="auth.login",
        resource_type="session",
        resource_id=sess.id,
        outcome="allowed",
    )
    commit(db)
    emit_event_safe(
        module="infratwin.auth",
        source="api",
        action="auth.login",
        category="AUTHENTICATION",
        level="INFO",
        outcome="success",
        actor_id=user.id,
        actor_type="user",
        resource_type="session",
        resource_id=sess.id,
        details={"username": user.username},
    )
    return {
        "access_token": raw_token,
        "token_type": "bearer",
        "expires_at": sess.expires_at,
        "user": {
            "id": user.id,
            "username": user.username,
            "display_name": user.display_name,
            "global_role": user.global_role,
            "is_admin": user.global_role == "admin",
        },
    }


@router.post("/auth/logout")
def logout(
    authorization: str | None = Header(default=None),
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    if authorization and authorization.startswith("Bearer "):
        token_hash = hash_session_token(authorization[7:].strip())
        sess = db.scalar(select(UserSession).where(UserSession.token_hash == token_hash))
        if sess and sess.revoked_at is None:
            sess.revoked_at = utcnow()
            record_audit(
                db,
                actor_id=actor.id,
                actor_name=actor.username,
                actor_role=actor.global_role,
                action="auth.logout",
                resource_type="session",
                resource_id=sess.id,
            )
            commit(db)
    return {"status": "logged_out"}


@router.get("/auth/me")
def get_me(
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    memberships = []
    if not actor.is_admin:
        rows = db.scalars(
            select(ProjectMembership).where(ProjectMembership.user_id == actor.id)
        ).all()
        memberships = [
            {
                "project_id": m.project_id,
                "role": m.role,
                "permissions": sorted(ROLE_PERMISSIONS.get(m.role, set())),
            }
            for m in rows
        ]
    return {
        "auth_mode": get_auth_mode(),
        "actor": _actor_view(actor),
        "memberships": memberships,
    }


# ==================== Users & Project Memberships ====================


@router.get("/auth/users")
def list_users(
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    require_admin(db, actor, resource_type="user")
    rows = db.scalars(select(User).order_by(User.username)).all()
    return [
        {
            "id": u.id,
            "username": u.username,
            "display_name": u.display_name,
            "global_role": u.global_role,
            "is_active": u.is_active,
            "created_at": u.created_at,
        }
        for u in rows
    ]


@router.post("/auth/users", status_code=201)
def create_user(
    body: UserCreateRequest,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    require_admin(db, actor, resource_type="user")
    user = User(
        username=body.username,
        display_name=body.display_name.strip(),
        global_role=body.global_role,
        password_hash=hash_password(body.password),
        is_active=True,
    )
    db.add(user)
    flush(db)
    record_audit(
        db,
        actor_id=actor.id,
        actor_name=actor.username,
        actor_role=actor.global_role,
        action="user.create",
        resource_type="user",
        resource_id=user.id,
        details={"username": user.username, "global_role": user.global_role},
    )
    commit(db)
    return {
        "id": user.id,
        "username": user.username,
        "display_name": user.display_name,
        "global_role": user.global_role,
        "is_active": user.is_active,
        "created_at": user.created_at,
    }


@router.get("/projects/{project_id}/members")
def list_project_members(
    project_id: str,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    found(db, Project, project_id)
    require_project_permission(db, actor, project_id, "project:members", resource_type="membership")
    rows = db.execute(
        select(ProjectMembership, User)
        .join(User, User.id == ProjectMembership.user_id)
        .where(ProjectMembership.project_id == project_id)
        .order_by(User.username)
    ).all()
    return [
        {
            "project_id": m.project_id,
            "user_id": u.id,
            "username": u.username,
            "display_name": u.display_name,
            "role": m.role,
            "created_at": m.created_at,
        }
        for m, u in rows
    ]


@router.put("/projects/{project_id}/members")
def upsert_project_member(
    project_id: str,
    body: MembershipUpsertRequest,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    found(db, Project, project_id)
    require_project_permission(db, actor, project_id, "project:members", resource_type="membership")
    user = found(db, User, body.user_id)
    existing = db.get(ProjectMembership, (project_id, body.user_id))
    if existing:
        existing.role = body.role
    else:
        db.add(ProjectMembership(project_id=project_id, user_id=body.user_id, role=body.role))
    record_audit(
        db,
        actor_id=actor.id,
        actor_name=actor.username,
        actor_role=actor.global_role,
        action="membership.set",
        resource_type="membership",
        resource_id=f"{project_id}:{user.id}",
        project_id=project_id,
        details={"username": user.username, "role": body.role},
    )
    commit(db)
    return {
        "project_id": project_id,
        "user_id": user.id,
        "username": user.username,
        "display_name": user.display_name,
        "role": body.role,
    }


@router.delete("/projects/{project_id}/members/{user_id}", status_code=204)
def remove_project_member(
    project_id: str,
    user_id: str,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    found(db, Project, project_id)
    require_project_permission(db, actor, project_id, "project:members", resource_type="membership")
    existing = db.get(ProjectMembership, (project_id, user_id))
    if not existing:
        raise HTTPException(status_code=404, detail="Not found")
    db.delete(existing)
    record_audit(
        db,
        actor_id=actor.id,
        actor_name=actor.username,
        actor_role=actor.global_role,
        action="membership.remove",
        resource_type="membership",
        resource_id=f"{project_id}:{user_id}",
        project_id=project_id,
    )
    commit(db)
    return Response(status_code=204)


# ==================== Encrypted Secrets Vault (metadata only over REST) ====================


@router.get("/secrets")
def list_secrets(
    project_id: str | None = Query(default=None),
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    if project_id:
        found(db, Project, project_id)
        require_project_permission(db, actor, project_id, "secret:read_meta", resource_type="secret")
        rows = db.scalars(
            select(SecretRecord)
            .where(SecretRecord.project_id == project_id)
            .order_by(SecretRecord.name)
        ).all()
        return [_secret_meta(r) for r in rows]

    accessible = get_accessible_project_ids(db, actor)
    if accessible is None:
        rows = db.scalars(select(SecretRecord).order_by(SecretRecord.name)).all()
    else:
        allowed_for_meta = [
            pid
            for pid in accessible
            if (
                (m := db.get(ProjectMembership, (pid, actor.id))) is not None
                and "secret:read_meta" in ROLE_PERMISSIONS.get(m.role, set())
            )
        ]
        if not allowed_for_meta:
            return []
        rows = db.scalars(
            select(SecretRecord)
            .where(SecretRecord.project_id.in_(allowed_for_meta))
            .order_by(SecretRecord.name)
        ).all()
    return [_secret_meta(r) for r in rows]


@router.post("/secrets", status_code=201)
def create_secret(
    body: SecretCreateRequest,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    if body.project_id:
        found(db, Project, body.project_id)
        require_project_permission(db, actor, body.project_id, "secret:write", resource_type="secret")
    else:
        require_admin(db, actor, resource_type="secret")

    row = SecretRecord(
        project_id=body.project_id,
        name=body.name,
        kind=body.kind,
        description=body.description.strip(),
        ciphertext=encrypt_secret(body.value),
        fingerprint=secret_fingerprint(body.value),
        created_by=actor.username,
    )
    db.add(row)
    flush(db)
    record_audit(
        db,
        actor_id=actor.id,
        actor_name=actor.username,
        actor_role=actor.global_role,
        action="secret.create",
        resource_type="secret",
        resource_id=row.id,
        project_id=row.project_id,
        details={"name": row.name, "kind": row.kind, "fingerprint": row.fingerprint},
    )
    commit(db)
    return _secret_meta(row)


@router.put("/secrets/{secret_id}/rotate")
def rotate_secret(
    secret_id: str,
    body: SecretRotateRequest,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    row = found(db, SecretRecord, secret_id)
    if row.project_id:
        require_project_permission(
            db, actor, row.project_id, "secret:write", resource_type="secret", resource_id=secret_id
        )
    else:
        require_admin(db, actor, resource_type="secret", resource_id=secret_id)

    row.ciphertext = encrypt_secret(body.value)
    row.fingerprint = secret_fingerprint(body.value)
    row.last_rotated_at = utcnow()
    if body.description is not None:
        row.description = body.description.strip()

    record_audit(
        db,
        actor_id=actor.id,
        actor_name=actor.username,
        actor_role=actor.global_role,
        action="secret.rotate",
        resource_type="secret",
        resource_id=row.id,
        project_id=row.project_id,
        details={"name": row.name, "fingerprint": row.fingerprint},
    )
    commit(db)
    return _secret_meta(row)


@router.delete("/secrets/{secret_id}", status_code=204)
def delete_secret(
    secret_id: str,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    row = found(db, SecretRecord, secret_id)
    if row.project_id:
        require_project_permission(
            db, actor, row.project_id, "secret:write", resource_type="secret", resource_id=secret_id
        )
    else:
        require_admin(db, actor, resource_type="secret", resource_id=secret_id)

    proj_id = row.project_id
    sec_name = row.name
    db.delete(row)
    record_audit(
        db,
        actor_id=actor.id,
        actor_name=actor.username,
        actor_role=actor.global_role,
        action="secret.delete",
        resource_type="secret",
        resource_id=secret_id,
        project_id=proj_id,
        details={"name": sec_name},
    )
    commit(db)
    return Response(status_code=204)


# ==================== Audit Log (AUD-01 Append-Only Hash-Chain) ====================


@router.get("/audit-logs")
def list_audit_logs(
    project_id: str | None = Query(default=None),
    action: str | None = Query(default=None),
    outcome: Literal["allowed", "denied", "error"] | None = Query(default=None),
    correlation_id: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    stmt = select(AuditLog)
    if project_id:
        found(db, Project, project_id)
        require_project_permission(db, actor, project_id, "audit:read", resource_type="audit_log")
        stmt = stmt.where(AuditLog.project_id == project_id)
    elif not actor.is_admin:
        # Non-admins only see audit entries for projects where they hold audit:read
        memberships = db.scalars(
            select(ProjectMembership).where(ProjectMembership.user_id == actor.id)
        ).all()
        audit_projects = [
            m.project_id
            for m in memberships
            if "audit:read" in ROLE_PERMISSIONS.get(m.role, set())
        ]
        if not audit_projects:
            require_admin(db, actor, resource_type="audit_log")
        stmt = stmt.where(AuditLog.project_id.in_(audit_projects))

    if action:
        stmt = stmt.where(AuditLog.action == action)
    if outcome:
        stmt = stmt.where(AuditLog.outcome == outcome)
    if correlation_id:
        stmt = stmt.where(AuditLog.correlation_id == correlation_id.strip())

    rows = db.scalars(stmt.order_by(AuditLog.chain_seq.desc()).limit(limit)).all()
    payload = [
        {
            "id": r.id,
            "event_id": r.event_id,
            "chain_seq": r.chain_seq,
            "previous_event_hash": r.previous_event_hash,
            "event_hash": r.event_hash,
            "timestamp": r.timestamp,
            "actor_id": r.actor_id,
            "actor_name": r.actor_name,
            "actor_role": r.actor_role,
            "actor_type": r.actor_type,
            "action": r.action,
            "resource_type": r.resource_type,
            "resource_id": r.resource_id,
            "project_id": r.project_id,
            "revision": r.revision,
            "outcome": r.outcome,
            "correlation_id": r.correlation_id,
            "request_id": r.request_id,
            "operation_id": r.operation_id,
            "parent_event_id": r.parent_event_id,
            "before_ref": r.before_ref,
            "after_ref": r.after_ref,
            "details": r.details,
        }
        for r in rows
    ]
    # Audit the read itself durably (AUD-01) without polluting the returned snapshot
    record_audit_durable(
        bind=db.get_bind(),
        actor_id=actor.id,
        actor_name=actor.username,
        actor_role=actor.global_role,
        action="audit.read",
        resource_type="audit_log",
        project_id=project_id,
        details={
            "action_filter": action,
            "outcome_filter": outcome,
            "correlation_id_filter": correlation_id,
            "returned_count": len(payload),
        },
    )
    return payload


@router.get("/audit-logs/verify")
def verify_audit_logs_integrity(
    from_seq: int | None = Query(default=None, ge=1),
    to_seq: int | None = Query(default=None, ge=1),
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    require_any_project_permission(db, actor, "audit:read", resource_type="audit_log", resource_id="verify")
    report = verify_audit_chain(db, from_seq=from_seq, to_seq=to_seq)
    record_audit_durable(
        bind=db.get_bind(),
        actor_id=actor.id,
        actor_name=actor.username,
        actor_role=actor.global_role,
        action="audit.verify",
        resource_type="audit_log",
        resource_id="verify",
        details={"valid": report["valid"], "checked_count": report["checked_count"]},
    )
    return report


@router.get("/audit-logs/checkpoints")
def list_audit_checkpoints(
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    require_any_project_permission(db, actor, "audit:read", resource_type="audit_checkpoint")
    rows = db.scalars(select(AuditCheckpoint).order_by(AuditCheckpoint.to_chain_seq.desc()).limit(100)).all()
    return [
        {
            "checkpoint_id": cp.checkpoint_id,
            "created_at": cp.created_at,
            "from_chain_seq": cp.from_chain_seq,
            "to_chain_seq": cp.to_chain_seq,
            "head_event_hash": cp.head_event_hash,
            "entry_count": cp.entry_count,
            "signature_alg": cp.signature_alg,
            "signature": cp.signature,
            "reason": cp.reason,
            "created_by": cp.created_by,
        }
        for cp in rows
    ]


@router.post("/audit-logs/checkpoints", status_code=201)
def create_audit_checkpoint_endpoint(
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    require_admin(db, actor, resource_type="audit_checkpoint")
    try:
        cp = create_audit_checkpoint(db, created_by=actor.username, reason="manual")
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    record_audit(
        db,
        actor_id=actor.id,
        actor_name=actor.username,
        actor_role=actor.global_role,
        action="audit.checkpoint.create",
        resource_type="audit_checkpoint",
        resource_id=cp.checkpoint_id,
        details={"to_chain_seq": cp.to_chain_seq, "signature_alg": cp.signature_alg},
    )
    commit(db)
    return {
        "checkpoint_id": cp.checkpoint_id,
        "created_at": cp.created_at,
        "from_chain_seq": cp.from_chain_seq,
        "to_chain_seq": cp.to_chain_seq,
        "head_event_hash": cp.head_event_hash,
        "entry_count": cp.entry_count,
        "signature_alg": cp.signature_alg,
        "signature": cp.signature,
        "reason": cp.reason,
        "created_by": cp.created_by,
    }
