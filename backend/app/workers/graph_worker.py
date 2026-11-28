"""Transactional Outbox worker syncing PostgreSQL models into Neo4j."""
import logging
import time
from sqlalchemy import delete, select
from app.domain.repository import read_model
from app.persistence.db import SessionLocal
from app.persistence.models import (
    ComponentType,
    Outbox,
    SecurityControlInstance,
    ThreatAssessment,
    ThreatFinding,
    TrustBoundary,
    Twin,
)
from app.persistence.neo4j_graph import driver, init_graph, project, project_security

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
)
log = logging.getLogger("infratwin.graph-worker")


def process_one(drv) -> bool:
    """Process the oldest pending outbox event atomically (single-worker MVP)."""
    with SessionLocal.begin() as db:
        event = db.scalar(select(Outbox).order_by(Outbox.id).limit(1))
        if not event:
            return False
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
        # Events carry no snapshots. A delayed event projects the latest committed revision.
        project(drv, event.twin_id, read_model(db, twin.id) if twin else None, type_meta=type_meta)
        if twin:
            latest_assessment = db.scalar(
                select(ThreatAssessment)
                .where(ThreatAssessment.twin_id == twin.id)
                .order_by(ThreatAssessment.created_at.desc())
                .limit(1)
            )
            boundaries = list(db.scalars(select(TrustBoundary).where(TrustBoundary.twin_id == twin.id)))
            controls = list(db.scalars(select(SecurityControlInstance).where(SecurityControlInstance.twin_id == twin.id)))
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
            log.info(
                "Projected twin=%s revision=%s into Neo4j",
                twin.id,
                twin.revision,
            )
        else:
            project_security(drv, event.twin_id, [], [], [])
            db.execute(delete(Outbox).where(Outbox.twin_id == event.twin_id))
            log.info("Removed deleted twin=%s from Neo4j", event.twin_id)
        return True


def main() -> None:
    log.info("Starting InfraTwin Neo4j graph projection worker")
    while True:
        try:
            with driver() as drv:
                init_graph(drv)
                log.info("Connected to Neo4j and verified constraints")
                while True:
                    if not process_one(drv):
                        time.sleep(1.5)
        except Exception:
            log.exception("Graph projection failed. Retrying in 5 seconds.")
            time.sleep(5)


if __name__ == "__main__":
    main()
