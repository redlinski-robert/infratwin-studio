"""Transactional repository operations for reading and writing twin models."""
from sqlalchemy import delete, select, update
from sqlalchemy.orm import Session
from app.core.correlation import build_outbox_correlation_fields
from app.domain.identity import (
    ensure_project_identities_for_write,
    ensure_project_relationship_identities_for_write,
    refresh_project_shared_flags,
)
from app.domain.schemas import Model
from app.domain.validation import validate_model
from app.persistence.models import Component, Outbox, Relationship, Twin

_DELETE_BATCH_SIZE = 500


class RevisionConflictError(Exception):
    """Raised when optimistic concurrency control detects a stale twin revision."""


def _sort_components_parents_first(components: list) -> list:
    """Topologically order components so parents are always inserted before children."""
    by_id = {c.id: c for c in components}
    depth_cache: dict[str, int] = {}

    def depth(cid: str) -> int:
        if cid in depth_cache:
            return depth_cache[cid]
        seen: set[str] = set()
        d = 0
        cur = by_id.get(cid)
        while cur and cur.parent_id and cur.parent_id in by_id and cur.parent_id not in seen:
            seen.add(cur.id)
            cur = by_id[cur.parent_id]
            d += 1
        depth_cache[cid] = d
        return d

    return sorted(components, key=lambda c: (depth(c.id), c.id))


def read_model(db: Session, twin_id: str) -> Model:
    nodes = db.scalars(
        select(Component).where(Component.twin_id == twin_id).order_by(Component.id)
    ).all()
    edges = db.scalars(
        select(Relationship).where(Relationship.twin_id == twin_id).order_by(Relationship.id)
    ).all()
    return Model(
        components=[
            {
                "id": n.id,
                "component_uid": n.component_uid,
                "name": n.name,
                "type_key": n.type_key,
                "type_version": n.type_version,
                "parent_id": n.parent_id,
                "properties": n.properties,
                "layout": n.layout,
            }
            for n in nodes
        ],
        relationships=[
            {
                "id": e.id,
                "relationship_uid": e.relationship_uid,
                "source": e.source,
                "target": e.target,
                "type_key": e.type_key,
                "properties": e.properties,
            }
            for e in edges
        ],
    )


def update_twin_layout_in_place(
    db: Session,
    twin_id: str,
    positions: dict[str, dict[str, float]],
) -> int:
    """VIEW-ARCH-04: Update presentation layout coordinates without changing domain revision or emitting Outbox."""
    if not positions:
        return 0
    from sqlalchemy import or_

    keys = list(positions.keys())
    updated = 0
    seen_ids: set[str] = set()
    # Query only referenced components in bounded batches (avoid loading the full twin and respect SQLite bind limits).
    batch_size = 200
    for start in range(0, len(keys), batch_size):
        chunk = keys[start : start + batch_size]
        rows = db.scalars(
            select(Component).where(
                Component.twin_id == twin_id,
                or_(Component.id.in_(chunk), Component.component_uid.in_(chunk)),
            )
        ).all()
        for row in rows:
            if row.id in seen_ids:
                continue
            pos = positions.get(row.id) or (positions.get(row.component_uid) if row.component_uid else None)
            if pos is not None:
                row.layout = {"x": float(pos["x"]), "y": float(pos["y"])}
                seen_ids.add(row.id)
                updated += 1
    db.flush()
    return updated


def write_model(
    db: Session,
    twin: Twin,
    model: Model,
    *,
    expected_revision: int | None = None,
) -> None:
    validate_model(db, model)
    if expected_revision is not None:
        cas = db.execute(
            update(Twin)
            .where(Twin.id == twin.id, Twin.revision == expected_revision)
            .values(revision=expected_revision + 1)
        )
        if cas.rowcount != 1:
            raise RevisionConflictError("Model changed; reload before saving")
        db.refresh(twin, attribute_names=["revision"])
    previous_rows = db.execute(
        select(Component.id, Component.parent_id, Component.component_uid).where(Component.twin_id == twin.id)
    ).all()
    previous_rel_rows = db.execute(
        select(
            Relationship.id,
            Relationship.relationship_uid,
            Relationship.source,
            Relationship.target,
            Relationship.type_key,
        ).where(Relationship.twin_id == twin.id)
    ).all()
    previous_uid_by_id = {row.id: row.component_uid for row in previous_rows}
    previous_rel_uid_by_id = {row.id: row.relationship_uid for row in previous_rel_rows}
    previous_rel_uid_by_sig = {
        (row.source, row.target, row.type_key): row.relationship_uid
        for row in previous_rel_rows
        if row.relationship_uid
    }
    resolved_uids = ensure_project_identities_for_write(
        db, twin, model, previous_uid_by_id=previous_uid_by_id
    )
    resolved_rel_uids = ensure_project_relationship_identities_for_write(
        db,
        twin,
        model,
        resolved_uids,
        previous_rel_uids=previous_rel_uid_by_id,
        previous_rel_uids_by_sig=previous_rel_uid_by_sig,
    )
    db.execute(delete(Relationship).where(Relationship.twin_id == twin.id))
    # Delete descendants first and bound the number of cascading FK triggers per statement.
    previous_ids = [node.id for node in reversed(_sort_components_parents_first(previous_rows))]
    for start in range(0, len(previous_ids), _DELETE_BATCH_SIZE):
        batch = previous_ids[start:start + _DELETE_BATCH_SIZE]
        db.execute(delete(Component).where(Component.twin_id == twin.id, Component.id.in_(batch)))
    ordered_components = _sort_components_parents_first(model.components)
    for n in ordered_components:
        payload = n.model_dump()
        payload["component_uid"] = resolved_uids.get(n.id)
        db.add(Component(twin_id=twin.id, **payload))
    db.flush()
    rel_objs = []
    for e in model.relationships:
        epayload = e.model_dump()
        epayload["relationship_uid"] = resolved_rel_uids.get(e.id)
        rel_objs.append(Relationship(twin_id=twin.id, **epayload))
    db.add_all(rel_objs)
    db.flush()
    refresh_project_shared_flags(db, twin.project_id)
    if expected_revision is None:
        twin.revision += 1
    db.add(Outbox(twin_id=twin.id, revision=twin.revision, **build_outbox_correlation_fields()))
