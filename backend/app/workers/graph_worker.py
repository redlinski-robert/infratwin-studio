"""Transactional Outbox worker syncing PostgreSQL models into Neo4j."""
import logging
import time
from sqlalchemy import delete, func, select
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
_TYPE_META_COUNT: int | None = None
_TYPE_META_TS: float = 0.0
_TYPE_META_TTL_SEC = 30.0


def clear_type_meta_cache() -> None:
    """Clear worker-local ComponentType metadata cache (used in tests or registry reloads)."""
    global _TYPE_META_CACHE, _TYPE_META_COUNT, _TYPE_META_TS
    _TYPE_META_CACHE = None
    _TYPE_META_COUNT = None
    _TYPE_META_TS = 0.0


def _get_type_meta(db) -> dict[tuple[str, int], dict]:
    """Return cached lightweight ComponentType projection metadata (INFRA-386)."""
    global _TYPE_META_CACHE, _TYPE_META_COUNT, _TYPE_META_TS
    now = time.monotonic()
    count = int(db.scalar(select(func.count(ComponentType.key))) or 0)
    if (
        _TYPE_META_CACHE is not None
        and _TYPE_META_COUNT == count
        and (now - _TYPE_META_TS) < _TYPE_META_TTL_SEC
    ):
        return _TYPE_META_CACHE

    rows = db.execute(
        select(
            ComponentType.key,
            ComponentType.version,
            ComponentType.presentation_scope,
            ComponentType.blueprint_domain,
        )
    ).all()
    meta = {
        (key, version): {
            "presentation_scope": presentation_scope or "main_graph",
            "blueprint_domain": blueprint_domain,
        }
        for key, version, presentation_scope, blueprint_domain in rows
    }
    _TYPE_META_CACHE = meta
    _TYPE_META_COUNT = count
    _TYPE_META_TS = now
    return meta


def process_one(drv) -> bool:
    """Process the oldest pending outbox event with decoupled short PG transactions (INFRA-386).

    Phase 1: Short PostgreSQL read snapshot (no FOR UPDATE row lock held over Neo4j I/O).
    Phase 2: Incremental Neo4j graph + security projection outside PostgreSQL transaction.
    Phase 3: Short PostgreSQL commit advancing graph_revision monotonically and pruning Outbox.
    """
    started = time.perf_counter()
    event_id: int | None = None
    twin_id: str | None = None
    project_id: str | None = None
    projected_rev: int | None = None
    components_count = 0
    was_deleted = False
    worker_ctx = None

    try:
        # Phase 1: Short read-only PostgreSQL snapshot (never holds row locks across Neo4j writes)
        with SessionLocal() as db:
            event = db.scalar(select(Outbox).order_by(Outbox.id).limit(1))
            if not event:
                return False
            latest_event = db.scalar(
                select(Outbox)
                .where(Outbox.twin_id == event.twin_id)
                .order_by(Outbox.id.desc())
                .limit(1)
            )
            source_event = latest_event or event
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
        project(
            drv,
            twin_id,
            model_obj,
            type_meta=type_meta,
            project_id=project_id,
            revision=projected_rev,
        )
        project_security(drv, twin_id, boundaries, findings, controls)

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
