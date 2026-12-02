"""Transactional Outbox worker syncing PostgreSQL models into Neo4j."""
import logging
import time
from sqlalchemy import delete, select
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


def process_one(drv) -> bool:
    """Process the oldest pending outbox event atomically (single-worker MVP) with LOG-02 correlation."""
    started = time.perf_counter()
    event_id: int | None = None
    twin_id: str | None = None
    project_id: str | None = None
    projected_rev: int | None = None
    components_count = 0
    was_deleted = False
    worker_ctx = None

    try:
        with SessionLocal.begin() as db:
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
            twin = db.scalar(
                select(Twin).where(Twin.id == event.twin_id).with_for_update()
            )
            type_meta = {
                (t.key, t.version): {
                    "presentation_scope": getattr(t, "presentation_scope", "main_graph") or "main_graph",
                    "blueprint_domain": getattr(t, "blueprint_domain", None),
                }
                for t in db.scalars(select(ComponentType))
            }
            model_obj = read_model(db, twin.id) if twin else None
            components_count = len(model_obj.components) if model_obj else 0
            project(
                drv,
                event.twin_id,
                model_obj,
                type_meta=type_meta,
                project_id=twin.project_id if twin else None,
                revision=twin.revision if twin else None,
            )
            if twin:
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
                controls_raw = list(db.scalars(select(SecurityControlInstance).where(SecurityControlInstance.twin_id == twin.id)))
                controls = effective_control_projection_items(db, twin.id, controls_raw)
                findings = (
                    list(db.scalars(select(ThreatFinding).where(ThreatFinding.assessment_id == latest_assessment.id)))
                    if latest_assessment
                    else []
                )
                project_security(drv, twin.id, boundaries, findings, controls)
                twin.graph_revision = twin.revision
                db.execute(
                    delete(Outbox).where(
                        Outbox.twin_id == twin.id, Outbox.revision <= twin.revision
                    )
                )
            else:
                was_deleted = True
                project_security(drv, event.twin_id, [], [], [])
                db.execute(delete(Outbox).where(Outbox.twin_id == event.twin_id))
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
