"""Rebuild Neo4j projection for all twins from PostgreSQL source of truth.
Stop the graph-worker container before running this script.
"""
import logging
from sqlalchemy import delete, select
from app.core.correlation import build_outbox_correlation_fields, new_event_id
from app.persistence.db import SessionLocal
from app.persistence.models import Outbox, Twin
from app.persistence.neo4j_graph import driver

logging.basicConfig(level=logging.INFO)
log = logging.getLogger("infratwin.rebuild-graph")


def main() -> None:
    with driver() as drv:
        drv.execute_query(
            "MATCH (n:Component) WHERE n.twin_id IS NOT NULL DETACH DELETE n"
        )
    with SessionLocal.begin() as db:
        db.execute(delete(Outbox))
        count = 0
        rebuild_op_id = new_event_id()
        for twin in db.scalars(select(Twin)):
            twin.graph_revision = -1
            db.add(
                Outbox(
                    twin_id=twin.id,
                    revision=twin.revision,
                    **build_outbox_correlation_fields(
                        operation_id=rebuild_op_id,
                        job_id=f"rebuild-{twin.id[:8]}",
                    ),
                )
            )
            count += 1
    log.info("Queued %d twins for full Neo4j projection rebuild", count)


if __name__ == "__main__":
    main()
