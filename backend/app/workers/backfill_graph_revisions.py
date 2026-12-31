"""Idempotent CLI backfill for ADR-012 Stage 2 (`P07` graph_revisions from legacy snapshots & live twins).

Usage:
    python -m app.workers.backfill_graph_revisions
    python -m app.workers.backfill_graph_revisions --twin-id <uuid>
"""
from __future__ import annotations

import argparse
import json
import logging
import sys

from app.domain.graph_revisions import backfill_graph_revisions
from app.persistence.db import SessionLocal

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("infratwin.backfill_graph_revisions")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Idempotently backfill P07 graph_revisions from legacy snapshots and live twin models."
    )
    parser.add_argument("--twin-id", default=None, help="Restrict backfill to a single twin UUID.")
    parser.add_argument(
        "--skip-verify",
        action="store_true",
        help="Skip post-insert SHA-256 reconstruction verification (not recommended).",
    )
    args = parser.parse_args(argv)

    with SessionLocal.begin() as db:
        stats = backfill_graph_revisions(
            db,
            twin_id=args.twin_id,
            verify_hash=not args.skip_verify,
        )
    log.info("P07 graph_revisions backfill completed: %s", json.dumps(stats, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
