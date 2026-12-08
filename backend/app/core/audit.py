"""AUD-01: Persistent append-only Audit Trail with canonical SHA-256 hash-chain, checkpoints, and integrity verifier.

Key security & integrity invariants:
- `event_id` (UUID4) is completely independent of `event_hash` (SHA-256 canonical digest).
- Concurrent writes on PostgreSQL serialize cleanly via `pg_advisory_xact_lock` (with `lock_timeout`),
  never holding a process-wide Python lock while awaiting PostgreSQL locks.
  In-process `_LOCAL_CHAIN_LOCK` is used strictly for SQLite.
- ORM `before_flush` guard + PostgreSQL `BEFORE UPDATE OR DELETE` trigger enforce append-only immutability.
- Technical/presentation UI noise (node drag layout-only saves, zoom, filters) does not pollute `audit_logs`.
- Critical domain mutations commit their audit record atomically in the same DB transaction;
  access denials (`auth.denied`) commit durably in an isolated session outside the failed request transaction.
  Never call `record_audit_durable` from inside an uncommitted transaction that has already called `record_audit`.
"""
from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
import threading
from typing import Any, Iterator
import uuid

from sqlalchemy import delete, event, select, text
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

from app.core.correlation import get_correlation_context, update_correlation_context
from app.core.secrets import redact_secrets
from app.persistence.models import AuditCheckpoint, AuditLog, utcnow

GENESIS_HASH = "0" * 64
_PG_AUDIT_XACT_LOCK_KEY = 7428019
DEFAULT_AUDIT_LOCK_TIMEOUT_MS = 5000
_LOCAL_CHAIN_LOCK = threading.RLock()
_AUDIT_FAILURE_LOCK = threading.Lock()
_AUDIT_WRITE_FAILURE_COUNT = 0


class AuditImmutabilityError(PermissionError):
    """Raised when application code attempts to mutate or delete historical AuditLog entries."""


class AuditLockTimeoutError(RuntimeError):
    """Raised when PostgreSQL pg_advisory_xact_lock exceeds lock_timeout (SQLSTATE 55P03)."""


def record_audit_write_failure() -> int:
    """Increment and return process-local counter of failed durable audit writes."""
    global _AUDIT_WRITE_FAILURE_COUNT
    with _AUDIT_FAILURE_LOCK:
        _AUDIT_WRITE_FAILURE_COUNT += 1
        return _AUDIT_WRITE_FAILURE_COUNT


def get_audit_write_failure_count() -> int:
    with _AUDIT_FAILURE_LOCK:
        return _AUDIT_WRITE_FAILURE_COUNT


def reset_audit_write_failure_count() -> None:
    global _AUDIT_WRITE_FAILURE_COUNT
    with _AUDIT_FAILURE_LOCK:
        _AUDIT_WRITE_FAILURE_COUNT = 0


def _utc_iso_micro(dt: datetime) -> str:
    val = dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)
    return val.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def compute_audit_event_hash(
    *,
    chain_seq: int,
    event_id: str,
    timestamp: datetime,
    actor_id: str,
    actor_name: str,
    actor_role: str,
    actor_type: str,
    action: str,
    resource_type: str,
    resource_id: str | None,
    project_id: str | None,
    revision: int | None,
    outcome: str,
    correlation_id: str | None,
    request_id: str | None,
    operation_id: str | None,
    parent_event_id: str | None,
    before_ref: dict[str, Any] | None,
    after_ref: dict[str, Any] | None,
    details: dict[str, Any],
    previous_event_hash: str,
) -> str:
    payload = {
        "chain_seq": int(chain_seq),
        "event_id": event_id,
        "timestamp": _utc_iso_micro(timestamp),
        "actor_id": actor_id,
        "actor_name": actor_name,
        "actor_role": actor_role,
        "actor_type": actor_type,
        "action": action,
        "resource_type": resource_type,
        "resource_id": resource_id,
        "project_id": project_id,
        "revision": revision,
        "outcome": outcome,
        "correlation_id": correlation_id,
        "request_id": request_id,
        "operation_id": operation_id,
        "parent_event_id": parent_event_id,
        "before_ref": before_ref,
        "after_ref": after_ref,
        "details": details,
        "previous_event_hash": previous_event_hash,
    }
    canonical = json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _checkpoint_signing_key() -> bytes | None:
    raw = os.getenv("INFRATWIN_AUDIT_HMAC_KEY", "").strip() or os.getenv("INFRATWIN_SECRETS_KEY", "").strip()
    return raw.encode("utf-8") if raw else None


def _compute_checkpoint_signature(
    *,
    checkpoint_id: str,
    from_chain_seq: int,
    to_chain_seq: int,
    head_event_hash: str,
    entry_count: int,
    reason: str,
    created_by: str,
) -> tuple[str, str]:
    body = json.dumps(
        {
            "checkpoint_id": checkpoint_id,
            "from_chain_seq": from_chain_seq,
            "to_chain_seq": to_chain_seq,
            "head_event_hash": head_event_hash,
            "entry_count": entry_count,
            "reason": reason,
            "created_by": created_by,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    key = _checkpoint_signing_key()
    if key:
        return "hmac-sha256", hmac.new(key, body, hashlib.sha256).hexdigest()
    return "sha256", hashlib.sha256(body).hexdigest()


@event.listens_for(Session, "before_flush")
def _guard_audit_log_append_only(session: Session, _flush_context: Any, _instances: Any) -> None:
    """Enforce append-only semantics at ORM layer across both SQLite and PostgreSQL."""
    for obj in session.dirty:
        if isinstance(obj, AuditLog) and session.is_modified(obj, include_collections=False):
            raise AuditImmutabilityError("AuditLog is append-only: updating historical entries is forbidden.")
    if not session.info.get("_audit_retention_authorized", False):
        for obj in session.deleted:
            if isinstance(obj, AuditLog):
                raise AuditImmutabilityError(
                    "AuditLog is append-only: deleting historical entries requires authorized archival retention."
                )


def _is_postgresql_bind(bind: Any | None) -> bool:
    return bind is not None and getattr(getattr(bind, "dialect", None), "name", None) == "postgresql"


def _resolve_engine_bind(bind: Any | None) -> Any | None:
    if bind is None:
        return None
    return bind.engine if hasattr(bind, "engine") else bind


def _resolve_audit_lock_timeout_ms(override_ms: int | None = None) -> int:
    if override_ms is not None:
        raw_ms = int(override_ms)
    else:
        raw_str = os.getenv("INFRATWIN_AUDIT_LOCK_TIMEOUT_MS", str(DEFAULT_AUDIT_LOCK_TIMEOUT_MS)).strip()
        try:
            raw_ms = int(raw_str)
        except ValueError:
            raw_ms = DEFAULT_AUDIT_LOCK_TIMEOUT_MS
    return max(50, min(raw_ms, 60_000))


@contextmanager
def _sqlite_chain_lock(bind: Any | None) -> Iterator[None]:
    """Acquire process-local RLock ONLY on SQLite; PostgreSQL serializes via pg_advisory_xact_lock."""
    if _is_postgresql_bind(bind):
        yield
        return
    with _LOCAL_CHAIN_LOCK:
        yield


def _is_pg_lock_timeout_error(exc: OperationalError) -> bool:
    orig = getattr(exc, "orig", None)
    code = getattr(orig, "sqlstate", None) or getattr(orig, "pgcode", None)
    if code == "55P03":
        return True
    return "lock timeout" in str(exc).lower()


def _acquire_chain_lock(db: Session, *, lock_timeout_ms: int | None = None) -> None:
    bind = db.get_bind()
    if _is_postgresql_bind(bind):
        timeout_ms = _resolve_audit_lock_timeout_ms(lock_timeout_ms)
        prev_timeout = db.scalar(text("SELECT current_setting('lock_timeout')"))
        db.execute(
            text("SELECT set_config('lock_timeout', :timeout, true)"),
            {"timeout": f"{timeout_ms}ms"},
        )
        try:
            db.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": _PG_AUDIT_XACT_LOCK_KEY})
        except OperationalError as exc:
            if _is_pg_lock_timeout_error(exc):
                raise AuditLockTimeoutError(
                    f"Timed out after {timeout_ms}ms waiting for PostgreSQL audit chain lock."
                ) from exc
            raise
        if prev_timeout is not None:
            db.execute(
                text("SELECT set_config('lock_timeout', :prev, true)"),
                {"prev": str(prev_timeout)},
            )


def _latest_chain_head(db: Session) -> tuple[int, str]:
    """Return latest (chain_seq, event_hash) considering uncommitted rows in `db.new`, DB rows, and archival checkpoints."""
    pending = [
        obj
        for obj in db.new
        if isinstance(obj, AuditLog) and obj.chain_seq is not None and obj.event_hash
    ]
    if pending:
        top = max(pending, key=lambda r: r.chain_seq)
        return int(top.chain_seq), str(top.event_hash)

    latest_row = db.scalar(select(AuditLog).order_by(AuditLog.chain_seq.desc()).limit(1))
    if latest_row is not None:
        return int(latest_row.chain_seq), str(latest_row.event_hash)

    latest_cp = db.scalar(select(AuditCheckpoint).order_by(AuditCheckpoint.to_chain_seq.desc()).limit(1))
    if latest_cp is not None:
        return int(latest_cp.to_chain_seq), str(latest_cp.head_event_hash)

    return 0, GENESIS_HASH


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
    actor_type: str | None = None,
    before_ref: dict[str, Any] | None = None,
    after_ref: dict[str, Any] | None = None,
    correlation_id: str | None = None,
    request_id: str | None = None,
    operation_id: str | None = None,
    parent_event_id: str | None = None,
    lock_timeout_ms: int | None = None,
) -> AuditLog:
    """Append a redacted, hash-chained AuditLog entry inside the caller's DB transaction."""
    ctx = get_correlation_context()
    resolved_actor_type = (
        actor_type
        or (ctx.actor_type if ctx and ctx.actor_type else None)
        or ("local_admin" if actor_id == "local-admin" else ("anonymous" if actor_id == "anonymous" else "user"))
    )
    resolved_corr = correlation_id or (ctx.correlation_id if ctx else None)
    resolved_req = request_id or (ctx.request_id if ctx else None)
    resolved_op = operation_id or (ctx.operation_id if ctx else None)
    resolved_parent = parent_event_id or (ctx.parent_event_id if ctx else None)

    sanitized_details = redact_secrets(details or {})
    sanitized_before = redact_secrets(before_ref) if before_ref is not None else None
    sanitized_after = redact_secrets(after_ref) if after_ref is not None else None
    ts = utcnow()
    event_id = str(uuid.uuid4())

    with _sqlite_chain_lock(db.get_bind()):
        _acquire_chain_lock(db, lock_timeout_ms=lock_timeout_ms)
        prev_seq, prev_hash = _latest_chain_head(db)
        next_seq = prev_seq + 1
        event_hash = compute_audit_event_hash(
            chain_seq=next_seq,
            event_id=event_id,
            timestamp=ts,
            actor_id=actor_id,
            actor_name=actor_name,
            actor_role=actor_role,
            actor_type=resolved_actor_type,
            action=action,
            resource_type=resource_type,
            resource_id=resource_id,
            project_id=project_id,
            revision=revision,
            outcome=outcome,
            correlation_id=resolved_corr,
            request_id=resolved_req,
            operation_id=resolved_op,
            parent_event_id=resolved_parent,
            before_ref=sanitized_before,
            after_ref=sanitized_after,
            details=sanitized_details,
            previous_event_hash=prev_hash,
        )
        entry = AuditLog(
            event_id=event_id,
            chain_seq=next_seq,
            previous_event_hash=prev_hash,
            event_hash=event_hash,
            timestamp=ts,
            actor_id=actor_id,
            actor_name=actor_name,
            actor_role=actor_role,
            actor_type=resolved_actor_type,
            action=action,
            resource_type=resource_type,
            resource_id=resource_id,
            project_id=project_id,
            revision=revision,
            outcome=outcome,
            correlation_id=resolved_corr,
            request_id=resolved_req,
            operation_id=resolved_op,
            parent_event_id=resolved_parent,
            before_ref=sanitized_before,
            after_ref=sanitized_after,
            details=sanitized_details,
        )
        db.add(entry)

    update_correlation_context(parent_event_id=event_id)
    return entry


def audit_action(
    db: Session,
    actor: Any,
    action: str,
    resource_type: str,
    resource_id: str | None = None,
    *,
    actor_role: str | None = None,
    project_id: str | None = None,
    revision: int | None = None,
    outcome: str = "allowed",
    details: dict[str, Any] | None = None,
    actor_type: str | None = None,
    before_ref: dict[str, Any] | None = None,
    after_ref: dict[str, Any] | None = None,
    correlation_id: str | None = None,
    request_id: str | None = None,
    operation_id: str | None = None,
    parent_event_id: str | None = None,
    lock_timeout_ms: int | None = None,
) -> AuditLog:
    """Convenience wrapper over `record_audit` unpacking `actor.id`, `actor.username`, and `actor.global_role`."""
    return record_audit(
        db,
        actor_id=actor.id,
        actor_name=actor.username,
        actor_role=actor_role or actor.global_role,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        project_id=project_id,
        revision=revision,
        outcome=outcome,
        details=details,
        actor_type=actor_type,
        before_ref=before_ref,
        after_ref=after_ref,
        correlation_id=correlation_id,
        request_id=request_id,
        operation_id=operation_id,
        parent_event_id=parent_event_id,
        lock_timeout_ms=lock_timeout_ms,
    )


def record_audit_durable(
    *,
    bind: Any | None = None,
    lock_timeout_ms: int | None = None,
    **kwargs: Any,
) -> AuditLog:
    """Persist an audit entry in an isolated transaction (used for access denials and audit reads).

    IMPORTANT: Do NOT call `record_audit_durable` from within an open uncommitted transaction
    that has already called `record_audit` (which holds `pg_advisory_xact_lock` on PostgreSQL
    until commit/rollback). Doing so blocks the isolated session until `lock_timeout` expires.
    """
    from app.persistence.db import SessionLocal, engine as default_engine

    resolved_bind = _resolve_engine_bind(bind) if bind is not None else default_engine
    with _sqlite_chain_lock(resolved_bind):
        session_cm = (
            Session(bind=resolved_bind, expire_on_commit=False)
            if bind is not None
            else SessionLocal()
        )
        with session_cm as isolated_db:
            entry = record_audit(isolated_db, lock_timeout_ms=lock_timeout_ms, **kwargs)
            isolated_db.commit()
            isolated_db.refresh(entry)
            isolated_db.expunge(entry)
            return entry


def verify_audit_chain(
    db: Session,
    *,
    from_seq: int | None = None,
    to_seq: int | None = None,
) -> dict[str, Any]:
    """Verify hash-chain continuity, canonical digests, sequence monotonicity, and checkpoint signatures."""
    issues: list[dict[str, Any]] = []
    checkpoints = list(
        db.scalars(
            select(AuditCheckpoint)
            .order_by(AuditCheckpoint.to_chain_seq.asc())
            .execution_options(populate_existing=True)
        )
    )

    for cp in checkpoints:
        expected_alg, expected_sig = _compute_checkpoint_signature(
            checkpoint_id=cp.checkpoint_id,
            from_chain_seq=cp.from_chain_seq,
            to_chain_seq=cp.to_chain_seq,
            head_event_hash=cp.head_event_hash,
            entry_count=cp.entry_count,
            reason=cp.reason,
            created_by=cp.created_by,
        )
        if cp.signature_alg == expected_alg and not hmac.compare_digest(cp.signature, expected_sig):
            issues.append(
                {
                    "checkpoint_id": cp.checkpoint_id,
                    "chain_seq": cp.to_chain_seq,
                    "issue": "checkpoint_signature_mismatch",
                }
            )

    stmt = (
        select(AuditLog)
        .order_by(AuditLog.chain_seq.asc())
        .execution_options(populate_existing=True)
    )
    if from_seq is not None:
        stmt = stmt.where(AuditLog.chain_seq >= from_seq)
    if to_seq is not None:
        stmt = stmt.where(AuditLog.chain_seq <= to_seq)
    rows = list(db.scalars(stmt))

    if not rows:
        head_cp = checkpoints[-1] if checkpoints else None
        return {
            "valid": len(issues) == 0,
            "checked_count": 0,
            "first_seq": None,
            "last_seq": head_cp.to_chain_seq if head_cp else None,
            "head_hash": head_cp.head_event_hash if head_cp else GENESIS_HASH,
            "checkpoint_count": len(checkpoints),
            "issues": issues,
        }

    # Determine expected starting anchor (genesis or preceding row/checkpoint)
    first_row = rows[0]
    if from_seq is not None and from_seq > 1:
        anchor_row = db.scalar(
            select(AuditLog)
            .where(AuditLog.chain_seq == from_seq - 1)
            .execution_options(populate_existing=True)
        )
        if anchor_row is not None:
            expected_seq = anchor_row.chain_seq + 1
            expected_prev_hash = anchor_row.event_hash
        else:
            cp_anchor = next((cp for cp in reversed(checkpoints) if cp.to_chain_seq == from_seq - 1), None)
            expected_seq = from_seq
            expected_prev_hash = cp_anchor.head_event_hash if cp_anchor else GENESIS_HASH
    else:
        archive_cp = next(
            (cp for cp in reversed(checkpoints) if cp.reason == "retention_archive" and cp.to_chain_seq < first_row.chain_seq),
            None,
        )
        if archive_cp is not None:
            expected_seq = archive_cp.to_chain_seq + 1
            expected_prev_hash = archive_cp.head_event_hash
        else:
            expected_seq = 1
            expected_prev_hash = GENESIS_HASH

    for row in rows:
        if row.chain_seq != expected_seq:
            issues.append(
                {
                    "chain_seq": row.chain_seq,
                    "expected_seq": expected_seq,
                    "event_id": row.event_id,
                    "issue": "sequence_gap",
                }
            )
        if row.previous_event_hash != expected_prev_hash:
            issues.append(
                {
                    "chain_seq": row.chain_seq,
                    "event_id": row.event_id,
                    "issue": "previous_hash_mismatch",
                }
            )
        if row.event_id == row.event_hash:
            issues.append(
                {
                    "chain_seq": row.chain_seq,
                    "event_id": row.event_id,
                    "issue": "event_id_not_independent",
                }
            )
        recomputed = compute_audit_event_hash(
            chain_seq=row.chain_seq,
            event_id=row.event_id,
            timestamp=row.timestamp,
            actor_id=row.actor_id,
            actor_name=row.actor_name,
            actor_role=row.actor_role,
            actor_type=row.actor_type,
            action=row.action,
            resource_type=row.resource_type,
            resource_id=row.resource_id,
            project_id=row.project_id,
            revision=row.revision,
            outcome=row.outcome,
            correlation_id=row.correlation_id,
            request_id=row.request_id,
            operation_id=row.operation_id,
            parent_event_id=row.parent_event_id,
            before_ref=row.before_ref,
            after_ref=row.after_ref,
            details=row.details or {},
            previous_event_hash=row.previous_event_hash,
        )
        if row.event_hash != recomputed:
            issues.append(
                {
                    "chain_seq": row.chain_seq,
                    "event_id": row.event_id,
                    "issue": "hash_mismatch",
                }
            )
        expected_seq = row.chain_seq + 1
        expected_prev_hash = row.event_hash

    return {
        "valid": len(issues) == 0,
        "checked_count": len(rows),
        "first_seq": rows[0].chain_seq,
        "last_seq": rows[-1].chain_seq,
        "head_hash": rows[-1].event_hash,
        "checkpoint_count": len(checkpoints),
        "issues": issues,
    }


def create_audit_checkpoint(
    db: Session,
    *,
    created_by: str,
    reason: str = "manual",
) -> AuditCheckpoint:
    """Create a verifiable signed checkpoint over the current Audit Trail head."""
    with _sqlite_chain_lock(db.get_bind()):
        _acquire_chain_lock(db)
        report = verify_audit_chain(db)
        if not report["valid"]:
            raise ValueError(f"Cannot create checkpoint on tampered audit chain: {report['issues']}")
        if report["checked_count"] == 0 or report["last_seq"] is None:
            raise ValueError("Cannot create checkpoint on an empty audit trail.")

        cp_id = str(uuid.uuid4())
        alg, sig = _compute_checkpoint_signature(
            checkpoint_id=cp_id,
            from_chain_seq=int(report["first_seq"]),
            to_chain_seq=int(report["last_seq"]),
            head_event_hash=str(report["head_hash"]),
            entry_count=int(report["checked_count"]),
            reason=reason,
            created_by=created_by,
        )
        cp = AuditCheckpoint(
            checkpoint_id=cp_id,
            created_at=utcnow(),
            from_chain_seq=int(report["first_seq"]),
            to_chain_seq=int(report["last_seq"]),
            head_event_hash=str(report["head_hash"]),
            entry_count=int(report["checked_count"]),
            signature_alg=alg,
            signature=sig,
            reason=reason,
            created_by=created_by,
        )
        db.add(cp)
        db.flush()
        return cp


def archive_and_prune_audit_logs(
    db: Session,
    *,
    before_timestamp: datetime,
    created_by: str,
) -> dict[str, Any]:
    """Authorized retention: verify chain, anchor signed archive checkpoint, export records, and prune contiguous prefix."""
    cutoff = (
        before_timestamp.replace(tzinfo=timezone.utc)
        if before_timestamp.tzinfo is None
        else before_timestamp.astimezone(timezone.utc)
    )
    with _sqlite_chain_lock(db.get_bind()):
        _acquire_chain_lock(db)
        report = verify_audit_chain(db)
        if not report["valid"]:
            raise ValueError(f"Refusing audit archival on tampered chain: {report['issues']}")

        all_rows = list(db.scalars(select(AuditLog).order_by(AuditLog.chain_seq.asc())))
        # Archive only a contiguous prefix so chain continuity remains unbroken
        prefix: list[AuditLog] = []
        for row in all_rows:
            ts = row.timestamp.replace(tzinfo=timezone.utc) if row.timestamp.tzinfo is None else row.timestamp.astimezone(timezone.utc)
            if ts < cutoff:
                prefix.append(row)
            else:
                break

        if not prefix:
            return {"archived_count": 0, "checkpoint": None, "entries": []}

        cp_id = str(uuid.uuid4())
        alg, sig = _compute_checkpoint_signature(
            checkpoint_id=cp_id,
            from_chain_seq=prefix[0].chain_seq,
            to_chain_seq=prefix[-1].chain_seq,
            head_event_hash=prefix[-1].event_hash,
            entry_count=len(prefix),
            reason="retention_archive",
            created_by=created_by,
        )
        cp = AuditCheckpoint(
            checkpoint_id=cp_id,
            created_at=utcnow(),
            from_chain_seq=prefix[0].chain_seq,
            to_chain_seq=prefix[-1].chain_seq,
            head_event_hash=prefix[-1].event_hash,
            entry_count=len(prefix),
            signature_alg=alg,
            signature=sig,
            reason="retention_archive",
            created_by=created_by,
        )
        db.add(cp)
        db.flush()

        exported = [
            {
                "chain_seq": r.chain_seq,
                "event_id": r.event_id,
                "timestamp": _utc_iso_micro(r.timestamp),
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
                "previous_event_hash": r.previous_event_hash,
                "event_hash": r.event_hash,
                "details": r.details,
            }
            for r in prefix
        ]

        bind = db.get_bind()
        if bind is not None and bind.dialect.name == "postgresql":
            db.execute(text("SET LOCAL infratwin.audit_retention_authorized = '1'"))

        prev_flag = db.info.get("_audit_retention_authorized", False)
        db.info["_audit_retention_authorized"] = True
        try:
            prune_ids = [r.id for r in prefix]
            db.execute(delete(AuditLog).where(AuditLog.id.in_(prune_ids)))
            db.commit()
        finally:
            db.info["_audit_retention_authorized"] = prev_flag

        return {
            "archived_count": len(exported),
            "checkpoint": {
                "checkpoint_id": cp.checkpoint_id,
                "from_chain_seq": cp.from_chain_seq,
                "to_chain_seq": cp.to_chain_seq,
                "head_event_hash": cp.head_event_hash,
                "entry_count": cp.entry_count,
                "signature_alg": cp.signature_alg,
                "signature": cp.signature,
                "reason": cp.reason,
            },
            "entries": exported,
        }
