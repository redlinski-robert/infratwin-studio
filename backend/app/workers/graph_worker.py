"""Transactional Outbox worker syncing PostgreSQL models into Neo4j."""
import hashlib
import logging
import threading
import time
from sqlalchemy import delete, func, select, text
from app.core.correlation import context_from_outbox, correlation_scope
from app.core.structured_logging import configure_json_logging, emit_event_safe
from app.domain.repository import read_model
from app.domain.threat_engine import effective_control_projection_items
from app.persistence.db import SessionLocal
from app.persistence.models import (
    ComponentType,
    Environment,
    Outbox,
    SecurityControlInstance,
    ThreatAssessment,
    ThreatFinding,
    TrustBoundary,
    Twin,
)
from app.persistence.neo4j_graph import driver, init_graph, project, project_security

log = logging.getLogger("infratwin.graph-worker")

_TYPE_META_CACHE: dict[tuple[str, int], dict] | None = None
_TYPE_META_SIGNATURE: tuple[tuple[str, int, str, str | None], ...] | None = None
_TYPE_META_LOCK = threading.Lock()

_IN_PROCESS_LOCKS_GUARD = threading.Lock()
_IN_PROCESS_TWIN_LOCKS: dict[str, threading.Lock] = {}


def _twin_advisory_lock_key(twin_id: str) -> int:
    digest = hashlib.blake2b(f"infratwin:graph_worker:{twin_id}".encode("utf-8"), digest_size=8).digest()
    return int.from_bytes(digest, byteorder="big", signed=True)


def clear_type_meta_cache() -> None:
    """Clear worker-local ComponentType metadata cache (used in tests or registry reloads)."""
    global _TYPE_META_CACHE, _TYPE_META_SIGNATURE
    with _TYPE_META_LOCK:
        _TYPE_META_CACHE = None
        _TYPE_META_SIGNATURE = None


def _get_type_meta(db) -> dict[tuple[str, int], dict]:
    """Return cached lightweight ComponentType projection metadata invalidated on any column mutation (REV-14)."""
    global _TYPE_META_CACHE, _TYPE_META_SIGNATURE
    rows = db.execute(
        select(
            ComponentType.key,
            ComponentType.version,
            ComponentType.presentation_scope,
            ComponentType.blueprint_domain,
        ).order_by(ComponentType.key, ComponentType.version)
    ).all()
    sig = tuple(
        (str(key), int(version), str(presentation_scope or "main_graph"), blueprint_domain)
        for key, version, presentation_scope, blueprint_domain in rows
    )
    with _TYPE_META_LOCK:
        if _TYPE_META_CACHE is not None and _TYPE_META_SIGNATURE == sig:
            return _TYPE_META_CACHE
        meta = {
            (key, version): {
                "presentation_scope": presentation_scope,
                "blueprint_domain": blueprint_domain,
            }
            for key, version, presentation_scope, blueprint_domain in sig
        }
        _TYPE_META_CACHE = meta
        _TYPE_META_SIGNATURE = sig
        return meta


def process_one(drv) -> bool:
    """Process the oldest unlocked pending outbox twin with decoupled consistent PG transactions (INFRA-386 / REV-04).

    - Claims a per-twin advisory lock (PG pg_try_advisory_lock on AUTOCOMMIT connection, or in-process Lock on SQLite)
      so concurrent worker instances never race on the same twin while Twin row writes remain unblocked.
    - Phase 1: Short PostgreSQL REPEATABLE READ MVCC snapshot (prevents torn reads across Twin/Components/Relationships).
    - Phase 2: Incremental Neo4j graph + security projection with revision monotonicity guard outside PG transaction.
    - Phase 3: Short PostgreSQL commit advancing graph_revision monotonically and pruning Outbox rows <= projected_rev.
    """
    started = time.perf_counter()
    event_id: int | None = None
    twin_id: str | None = None
    project_id: str | None = None
    projected_rev: int | None = None
    components_count = 0
    was_deleted = False
    worker_ctx = None
    pg_lock_conn = None
    pg_lock_key: int | None = None
    in_proc_lock: threading.Lock | None = None

    try:
        # Discover candidate pending twins ordered by oldest Outbox.id
        with SessionLocal() as peek_db:
            peek_bind = peek_db.get_bind()
            dialect_name = peek_bind.dialect.name if peek_bind is not None else ""
            candidate_twins = list(
                peek_db.scalars(
                    select(Outbox.twin_id)
                    .group_by(Outbox.twin_id)
                    .order_by(func.min(Outbox.id))
                    .limit(20)
                )
            )
        if not candidate_twins:
            return False

        # Claim the first unlocked twin without locking digital_twins rows
        claimed_twin_id: str | None = None
        if dialect_name == "postgresql" and peek_bind is not None:
            pg_lock_conn = peek_bind.connect().execution_options(isolation_level="AUTOCOMMIT")
            for cand_id in candidate_twins:
                key = _twin_advisory_lock_key(cand_id)
                got = bool(pg_lock_conn.execute(text("SELECT pg_try_advisory_lock(:k)"), {"k": key}).scalar())
                if got:
                    claimed_twin_id = cand_id
                    pg_lock_key = key
                    break
            if claimed_twin_id is None:
                return False
        else:
            for cand_id in candidate_twins:
                with _IN_PROCESS_LOCKS_GUARD:
                    tlock = _IN_PROCESS_TWIN_LOCKS.setdefault(cand_id, threading.Lock())
                if tlock.acquire(blocking=False):
                    claimed_twin_id = cand_id
                    in_proc_lock = tlock
                    break
            if claimed_twin_id is None:
                return False

        # Phase 1: Short read-only PostgreSQL REPEATABLE READ snapshot (no row locks held over Neo4j I/O)
        with SessionLocal() as db:
            if dialect_name == "postgresql":
                db.connection(execution_options={"isolation_level": "REPEATABLE READ"})
            source_event = db.scalar(
                select(Outbox)
                .where(Outbox.twin_id == claimed_twin_id)
                .order_by(Outbox.id.desc())
                .limit(1)
            )
            if not source_event:
                return False
            event_id = source_event.id
            twin_id = source_event.twin_id
            worker_ctx = context_from_outbox(source_event)
            twin = db.scalar(select(Twin).where(Twin.id == twin_id))
            type_meta = _get_type_meta(db)

            if twin is not None:
                model_obj = read_model(db, twin.id)
                components_count = len(model_obj.components)
                project_id = twin.project_id
                if not project_id and twin.environment_id:
                    env = db.get(Environment, twin.environment_id)
                    project_id = env.project_id if env else None
                projected_rev = twin.revision
                latest_assessment = db.scalar(
                    select(ThreatAssessment)
                    .where(ThreatAssessment.twin_id == twin.id)
                    .order_by(ThreatAssessment.created_at.desc())
                    .limit(1)
                )
                boundaries = list(db.scalars(select(TrustBoundary).where(TrustBoundary.twin_id == twin.id)))
                controls_raw = list(
                    db.scalars(select(SecurityControlInstance).where(SecurityControlInstance.twin_id == twin.id))
                )
                controls = effective_control_projection_items(db, twin.id, controls_raw)
                findings = (
                    list(db.scalars(select(ThreatFinding).where(ThreatFinding.assessment_id == latest_assessment.id)))
                    if latest_assessment
                    else []
                )
            else:
                was_deleted = True
                model_obj = None
                boundaries = []
                controls = []
                findings = []

        # Phase 2: Neo4j network writes executed completely outside PostgreSQL transactions
        applied = project(
            drv,
            twin_id,
            model_obj,
            type_meta=type_meta,
            project_id=project_id,
            revision=projected_rev,
        )
        if applied is not False:
            project_security(
                drv,
                twin_id,
                boundaries,
                findings,
                controls,
                revision=projected_rev,
            )

        # Phase 3: Short PostgreSQL commit advancing graph_revision monotonically and clearing processed outbox rows
        with SessionLocal.begin() as db:
            if not was_deleted and projected_rev is not None:
                twin_row = db.scalar(select(Twin).where(Twin.id == twin_id).with_for_update())
                if twin_row is not None:
                    twin_row.graph_revision = max(twin_row.graph_revision, projected_rev)
                db.execute(
                    delete(Outbox).where(
                        Outbox.twin_id == twin_id,
                        Outbox.revision <= projected_rev,
                    )
                )
            else:
                twin_now = db.scalar(select(Twin.id).where(Twin.id == twin_id))
                if twin_now is None and event_id is not None:
                    db.execute(
                        delete(Outbox).where(
                            Outbox.twin_id == twin_id,
                            Outbox.id <= event_id,
                        )
                    )
    except Exception as exc:
        duration_ms = (time.perf_counter() - started) * 1000.0
        if worker_ctx is not None:
            with correlation_scope(worker_ctx):
                emit_event_safe(
                    module="infratwin.graph-worker",
                    source="graph-worker",
                    action="graph.projection.failed",
                    category="GRAPH",
                    level="ERROR",
                    outcome="failure",
                    duration_ms=duration_ms,
                    project_id=project_id,
                    resource_type="twin",
                    resource_id=twin_id,
                    error=exc,
                    details={"twin_id": twin_id, "outbox_event_id": event_id},
                )
        else:
            emit_event_safe(
                module="infratwin.graph-worker",
                source="graph-worker",
                action="graph.projection.failed",
                category="GRAPH",
                level="ERROR",
                outcome="failure",
                duration_ms=duration_ms,
                project_id=project_id,
                resource_type="twin",
                resource_id=twin_id,
                error=exc,
                details={"twin_id": twin_id, "outbox_event_id": event_id},
            )
        raise
    finally:
        if pg_lock_conn is not None:
            try:
                if pg_lock_key is not None:
                    pg_lock_conn.execute(text("SELECT pg_advisory_unlock(:k)"), {"k": pg_lock_key})
            except Exception as unlock_exc:
                log.debug("Failed releasing PG advisory lock %s: %s", pg_lock_key, unlock_exc)
                try:
                    pg_lock_conn.invalidate()
                except Exception as inv_exc:
                    log.debug("Failed invalidating PG advisory lock connection %s: %s", pg_lock_key, inv_exc)
            finally:
                pg_lock_conn.close()
        if in_proc_lock is not None:
            in_proc_lock.release()

    duration_ms = (time.perf_counter() - started) * 1000.0
    if worker_ctx is not None:
        with correlation_scope(worker_ctx):
            if was_deleted:
                emit_event_safe(
                    module="infratwin.graph-worker",
                    source="graph-worker",
                    action="graph.projection.deleted",
                    category="GRAPH",
                    level="INFO",
                    outcome="success",
                    duration_ms=duration_ms,
                    resource_type="twin",
                    resource_id=twin_id,
                    details={"twin_id": twin_id, "outbox_event_id": event_id},
                )
            else:
                emit_event_safe(
                    module="infratwin.graph-worker",
                    source="graph-worker",
                    action="graph.projection.completed",
                    category="GRAPH",
                    level="INFO",
                    outcome="success",
                    duration_ms=duration_ms,
                    project_id=project_id,
                    resource_type="twin",
                    resource_id=twin_id,
                    details={
                        "twin_id": twin_id,
                        "revision": projected_rev,
                        "outbox_event_id": event_id,
                        "components_count": components_count,
                    },
                )
    return True


def main() -> None:
    configure_json_logging(source="graph-worker", force=True)
    emit_event_safe(
        module="infratwin.graph-worker",
        source="graph-worker",
        action="system.lifecycle",
        category="SYSTEM",
        level="INFO",
        outcome="success",
        details={"phase": "worker_startup"},
    )
    while True:
        try:
            with driver() as drv:
                init_graph(drv)
                log.info("Connected to Neo4j and verified constraints")
                while True:
                    if not process_one(drv):
                        time.sleep(1.5)
        except Exception as exc:
            emit_event_safe(
                module="infratwin.graph-worker",
                source="graph-worker",
                action="graph.projection.failed",
                category="GRAPH",
                level="ERROR",
                outcome="failure",
                error=exc,
                details={},
            )
            time.sleep(5)


if __name__ == "__main__":
    main()
