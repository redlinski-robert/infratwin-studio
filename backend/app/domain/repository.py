"""Transactional repository operations for reading and writing twin models."""
from sqlalchemy import delete, select
from sqlalchemy.orm import Session
from app.domain.schemas import Model
from app.domain.validation import validate_model
from app.persistence.models import Component, Outbox, Relationship, Twin

_DELETE_BATCH_SIZE = 500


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
                "source": e.source,
                "target": e.target,
                "type_key": e.type_key,
                "properties": e.properties,
            }
            for e in edges
        ],
    )


def write_model(db: Session, twin: Twin, model: Model) -> None:
    validate_model(db, model)
    db.execute(delete(Relationship).where(Relationship.twin_id == twin.id))
    previous = db.execute(select(Component.id, Component.parent_id).where(Component.twin_id == twin.id)).all()
    # Delete descendants first and bound the number of cascading FK triggers per statement.
    previous_ids = [node.id for node in reversed(_sort_components_parents_first(previous))]
    for start in range(0, len(previous_ids), _DELETE_BATCH_SIZE):
        batch = previous_ids[start:start + _DELETE_BATCH_SIZE]
        db.execute(delete(Component).where(Component.twin_id == twin.id, Component.id.in_(batch)))
    ordered_components = _sort_components_parents_first(model.components)
    for n in ordered_components:
        db.add(Component(twin_id=twin.id, **n.model_dump()))
    db.flush()
    db.add_all([Relationship(twin_id=twin.id, **e.model_dump()) for e in model.relationships])
    db.flush()
    # The caller commits the model and its projection event in the same transaction.
    twin.revision += 1
    db.add(Outbox(twin_id=twin.id, revision=twin.revision))
