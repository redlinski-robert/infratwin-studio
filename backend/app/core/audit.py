"""Append-only Audit Log service (with automatic secret redaction)."""
from __future__ import annotations

from typing import Any
from sqlalchemy.orm import Session

from app.core.secrets import redact_secrets
from app.persistence.models import AuditLog


def record_audit(
    db: Session,
    *,
    actor_id: str,
    actor_name: str,
    actor_role: str,
    action: str,
    resource_type: str,
    resource_id: str | None = None,
    project_id: str | None = None,
    revision: int | None = None,
    outcome: str = "allowed",
    details: dict[str, Any] | None = None,
) -> AuditLog:
    """Append a redacted audit entry to the current DB session (commits with caller transaction or explicit commit)."""
    entry = AuditLog(
        actor_id=actor_id,
        actor_name=actor_name,
        actor_role=actor_role,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        project_id=project_id,
        revision=revision,
        outcome=outcome,
        details=redact_secrets(details or {}),
    )
    db.add(entry)
    return entry
