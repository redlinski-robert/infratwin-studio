"""Transactional repository operations for reading and writing twin models."""
from uuid import uuid4
from sqlalchemy import delete, select, update
from sqlalchemy.orm import Session
from app.core.config import get_graph_engine
from app.core.correlation import build_outbox_correlation_fields
from app.domain.identity import (
    ensure_project_identities_for_write,
    ensure_project_relationship_identities_for_write,
    refresh_project_shared_flags,
)
from app.domain.schemas import Model
from app.domain.validation import json_values_strictly_equal, validate_model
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

    existing_comps_list = list(
        db.scalars(select(Component).where(Component.twin_id == twin.id))
    )
    existing_rels_list = list(
        db.scalars(select(Relationship).where(Relationship.twin_id == twin.id))
    )
    # Capture immutable pre-write model snapshot in RAM for zero-query P07 delta calculation (ADR-012 Stage 2).
    prev_model_dict = {
        "schema_version": model.schema_version,
        "components": [
            {
                "id": n.id,
                "component_uid": n.component_uid,
                "name": n.name,
                "type_key": n.type_key,
                "type_version": n.type_version,
                "parent_id": n.parent_id,
                "properties": dict(n.properties) if isinstance(n.properties, dict) else {},
                "layout": dict(n.layout) if isinstance(n.layout, dict) else {"x": 0.0, "y": 0.0},
            }
            for n in existing_comps_list
        ],
        "relationships": [
            {
                "id": e.id,
                "relationship_uid": e.relationship_uid,
                "source": e.source,
                "target": e.target,
                "type_key": e.type_key,
                "properties": dict(e.properties) if isinstance(e.properties, dict) else {},
            }
            for e in existing_rels_list
        ],
    }
    existing_comps = {c.id: c for c in existing_comps_list}
    existing_rels = {r.id: r for r in existing_rels_list}

    previous_uid_by_id = {row.id: row.component_uid for row in existing_comps_list}
    previous_rel_uid_by_id = {row.id: row.relationship_uid for row in existing_rels_list}
    previous_rel_uid_by_sig = {
        (row.source, row.target, row.type_key): row.relationship_uid
        for row in existing_rels_list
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

    # Incremental diff (INFRA-386): avoid blind delete+reinsert of unchanged components & relationships.
    incoming_rels = {e.id: e for e in model.relationships}
    incoming_comp_ids = {n.id for n in model.components}

    # 1. Delete removed relationships and relationships whose unique (source, target, type_key) triple changed
    rels_to_delete: list[str] = []
    recreate_rel_ids: set[str] = set()
    for rel_id, old_rel in existing_rels.items():
        new_edge = incoming_rels.get(rel_id)
        if new_edge is None:
            rels_to_delete.append(rel_id)
        elif (old_rel.source, old_rel.target, old_rel.type_key) != (
            new_edge.source,
            new_edge.target,
            new_edge.type_key,
        ):
            rels_to_delete.append(rel_id)
            recreate_rel_ids.add(rel_id)
    if rels_to_delete:
        for start in range(0, len(rels_to_delete), _DELETE_BATCH_SIZE):
            batch = rels_to_delete[start : start + _DELETE_BATCH_SIZE]
            db.execute(
                delete(Relationship).where(
                    Relationship.twin_id == twin.id,
                    Relationship.id.in_(batch),
                )
            )
        for rid in rels_to_delete:
            old_obj = existing_rels.pop(rid, None)
            if old_obj is not None:
                db.expunge(old_obj)
        db.flush()

    # 2. Compute removed components; detach surviving children whose old parent is being deleted
    # so fk_components_parent ON DELETE CASCADE never removes a reparented surviving component.
    stage_nonce = uuid4().hex[:8]
    removed_comp_ids = set(existing_comps.keys()) - incoming_comp_ids
    if removed_comp_ids:
        detached_any = False
        for comp_id, old_comp in existing_comps.items():
            if comp_id not in removed_comp_ids and old_comp.parent_id in removed_comp_ids:
                old_comp.parent_id = None
                old_comp.name = f"__tmp_{stage_nonce}_{comp_id}"[:120]
                detached_any = True
        if detached_any:
            db.flush()

        removed_objs = [existing_comps[cid] for cid in removed_comp_ids]
        removed_ordered = [node.id for node in reversed(_sort_components_parents_first(removed_objs))]
        for start in range(0, len(removed_ordered), _DELETE_BATCH_SIZE):
            batch = removed_ordered[start : start + _DELETE_BATCH_SIZE]
            db.execute(
                delete(Component).where(
                    Component.twin_id == twin.id,
                    Component.id.in_(batch),
                )
            )
        for cid in removed_comp_ids:
            old_obj = existing_comps.pop(cid, None)
            if old_obj is not None:
                db.expunge(old_obj)
        db.flush()

    # 3. Guard against scoped-name unique collisions on renames, chains, swaps, and parent-child inversions.
    # For EVERY target (parent_id, name) currently occupied in DB by a different surviving holder,
    # stage-rename the HOLDER with a unique nonce prefix so Step 4a/4b never hit uq_components_*_name
    # regardless of SQL UPDATE execution order.
    ordered_components = _sort_components_parents_first(model.components)
    occupied_scoped_names = {
        (c.parent_id, c.name): c.id for c in existing_comps.values()
    }
    staged_holder_ids: set[str] = set()
    for n in ordered_components:
        holder_id = occupied_scoped_names.get((n.parent_id, n.name))
        if holder_id is not None and holder_id != n.id and holder_id not in staged_holder_ids:
            holder = existing_comps.get(holder_id)
            if holder is not None:
                occupied_scoped_names.pop((holder.parent_id, holder.name), None)
                holder.name = f"__tmp_{stage_nonce}_{holder.id}"[:120]
                occupied_scoped_names[(holder.parent_id, holder.name)] = holder.id
                staged_holder_ids.add(holder.id)
    if staged_holder_ids:
        db.flush()

    # 4a. Insert newly added components first (parents before children) so reparented surviving nodes see them
    new_comp_objs: list[Component] = []
    for n in ordered_components:
        if n.id not in existing_comps:
            new_comp_objs.append(
                Component(
                    twin_id=twin.id,
                    id=n.id,
                    component_uid=resolved_uids.get(n.id),
                    name=n.name,
                    type_key=n.type_key,
                    type_version=n.type_version,
                    parent_id=n.parent_id,
                    properties=dict(n.properties),
                    layout=n.layout.model_dump(),
                )
            )
    if new_comp_objs:
        db.add_all(new_comp_objs)
        db.flush()

    # 4b. Update ONLY changed surviving components (untouched rows emit ZERO SQL UPDATE statements)
    updated_any_comp = False
    for n in ordered_components:
        old_comp = existing_comps.get(n.id)
        if old_comp is None:
            continue
        resolved_uid = resolved_uids.get(n.id)
        layout_dict = n.layout.model_dump()
        if old_comp.component_uid != resolved_uid:
            old_comp.component_uid = resolved_uid
            updated_any_comp = True
        if old_comp.name != n.name:
            old_comp.name = n.name
            updated_any_comp = True
        if old_comp.type_key != n.type_key:
            old_comp.type_key = n.type_key
            updated_any_comp = True
        if old_comp.type_version != n.type_version:
            old_comp.type_version = n.type_version
            updated_any_comp = True
        if old_comp.parent_id != n.parent_id:
            old_comp.parent_id = n.parent_id
            updated_any_comp = True
        if not json_values_strictly_equal(old_comp.properties, n.properties):
            old_comp.properties = dict(n.properties)
            updated_any_comp = True
        if old_comp.layout != layout_dict:
            old_comp.layout = layout_dict
            updated_any_comp = True
    if updated_any_comp:
        db.flush()

    # 5. Insert newly added / recreated relationships and update ONLY changed surviving relationships
    new_rel_objs: list[Relationship] = []
    for e in model.relationships:
        rel_uid = resolved_rel_uids.get(e.id)
        old_rel = existing_rels.get(e.id)
        if old_rel is None or e.id in recreate_rel_ids:
            new_rel_objs.append(
                Relationship(
                    twin_id=twin.id,
                    id=e.id,
                    relationship_uid=rel_uid,
                    source=e.source,
                    target=e.target,
                    type_key=e.type_key,
                    properties=dict(e.properties),
                )
            )
        else:
            if old_rel.relationship_uid != rel_uid:
                old_rel.relationship_uid = rel_uid
            if not json_values_strictly_equal(old_rel.properties, e.properties):
                old_rel.properties = dict(e.properties)

    if new_rel_objs:
        db.add_all(new_rel_objs)
    db.flush()

    refresh_project_shared_flags(db, twin.project_id)
    if expected_revision is None:
        twin.revision += 1

    # ADR-012 Stage 2 (P07): Record compressed checkpoint / incremental delta / noop history in-transaction.
    persisted_model_dict = {
        "schema_version": model.schema_version,
        "components": [
            {
                "id": n.id,
                "component_uid": resolved_uids.get(n.id),
                "name": n.name,
                "type_key": n.type_key,
                "type_version": n.type_version,
                "parent_id": n.parent_id,
                "properties": dict(n.properties),
                "layout": n.layout.model_dump(),
            }
            for n in model.components
        ],
        "relationships": [
            {
                "id": e.id,
                "relationship_uid": resolved_rel_uids.get(e.id),
                "source": e.source,
                "target": e.target,
                "type_key": e.type_key,
                "properties": dict(e.properties),
            }
            for e in model.relationships
        ],
    }
    from app.domain.graph_revisions import record_graph_revision

    record_graph_revision(
        db,
        twin.id,
        twin.revision,
        persisted_model_dict,
        prev_model=prev_model_dict,
    )

    if get_graph_engine() == "pg_native":
        twin.graph_revision = twin.revision
        from app.domain.graph_engine import schedule_graph_cache_invalidation

        schedule_graph_cache_invalidation(db, twin.id)
    else:
        db.add(Outbox(twin_id=twin.id, revision=twin.revision, **build_outbox_correlation_fields()))
