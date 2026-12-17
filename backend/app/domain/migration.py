"""DOM-05: Project migration dry-run, idempotent backfill, and PostgreSQL consistency audit."""
from __future__ import annotations

from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.domain.identity import _allocate_canonical_key, refresh_project_shared_flags
from app.persistence.models import (
    Component,
    Project,
    ProjectComponentIdentity,
    ProjectMembership,
    Relationship,
    Snapshot,
    Twin,
    utcnow,
)


def run_project_migration_dry_run(db: Session, project_id: str) -> dict[str, Any]:
    """Inspect Project-Twin component identity readiness without mutating data."""
    project = db.get(Project, project_id)
    if not project:
        raise ValueError(f"Project '{project_id}' not found")

    twins = list(
        db.scalars(select(Twin).where(Twin.project_id == project_id).order_by(Twin.name, Twin.id))
    )
    twin_ids = [t.id for t in twins]
    twin_by_id = {t.id: t for t in twins}

    components = (
        list(db.scalars(select(Component).where(Component.twin_id.in_(twin_ids))))
        if twin_ids
        else []
    )
    relationships_count = (
        db.scalar(select(func.count()).select_from(Relationship).where(Relationship.twin_id.in_(twin_ids)))
        if twin_ids
        else 0
    ) or 0
    snapshots_count = (
        db.scalar(select(func.count(Snapshot.id)).where(Snapshot.twin_id.in_(twin_ids)))
        if twin_ids
        else 0
    ) or 0
    acl_members_count = (
        db.scalar(
            select(func.count())
            .select_from(ProjectMembership)
            .where(ProjectMembership.project_id == project_id)
        )
        or 0
    )
    identities_count = (
        db.scalar(
            select(func.count(ProjectComponentIdentity.uid)).where(
                ProjectComponentIdentity.project_id == project_id
            )
        )
        or 0
    )

    unmapped_components = [
        {"twin_id": c.twin_id, "twin_name": twin_by_id[c.twin_id].name, "component_id": c.id, "type_key": c.type_key}
        for c in components
        if not c.component_uid
    ]

    # Detect legacy duplicate local component IDs across different variants that do not share component_uid
    by_local_id: dict[str, list[Component]] = {}
    for c in components:
        by_local_id.setdefault(c.id, []).append(c)

    cross_variant_collisions: list[dict[str, Any]] = []
    for cid, group in sorted(by_local_id.items()):
        distinct_twins = {c.twin_id for c in group}
        distinct_uids = {c.component_uid for c in group if c.component_uid}
        if len(distinct_twins) > 1 and len(distinct_uids) != 1:
            cross_variant_collisions.append(
                {
                    "local_component_id": cid,
                    "variants": [
                        {
                            "twin_id": c.twin_id,
                            "twin_name": twin_by_id[c.twin_id].name,
                            "type_key": c.type_key,
                            "component_uid": c.component_uid,
                        }
                        for c in group
                    ],
                }
            )

    stale_graph_twins: list[dict[str, Any]] = []

    blocking_reasons: list[str] = []
    if unmapped_components:
        blocking_reasons.append(
            f"{len(unmapped_components)} komponent(ow) nie ma przypisanego component_uid - uruchom idempotentny backfill."
        )

    return {
        "project_id": project_id,
        "project_name": project.name,
        "ready_for_cutover": len(blocking_reasons) == 0,
        "blocking_reasons": blocking_reasons,
        "summary": {
            "twins_total": len(twins),
            "direct_twins": len(twins),
            "legacy_env_twins": 0,
            "legacy_environments_count": 0,
            "components_total": len(components),
            "mapped_components": len(components) - len(unmapped_components),
            "unmapped_components": len(unmapped_components),
            "project_identities_count": int(identities_count),
            "relationships_total": int(relationships_count),
            "snapshots_preserved": int(snapshots_count),
            "acl_members_preserved": int(acl_members_count),
            "stale_graph_twins_count": len(stale_graph_twins),
        },
        "unmapped_components": unmapped_components[:50],
        "cross_variant_id_collisions": cross_variant_collisions,
        "duplicate_twin_names": [],
        "unresolved_legacy_environments": [],
        "stale_graph_twins": stale_graph_twins,
    }


def run_project_identity_backfill(db: Session, project_id: str) -> dict[str, Any]:
    """Idempotently backfill missing `component_uid` mappings without implicit merges."""
    project = db.get(Project, project_id)
    if not project:
        raise ValueError(f"Project '{project_id}' not found")

    twins = list(
        db.scalars(select(Twin).where(Twin.project_id == project_id).order_by(Twin.id))
    )
    twins_updated = 0

    used_keys = set(
        db.scalars(
            select(ProjectComponentIdentity.canonical_key).where(
                ProjectComponentIdentity.project_id == project_id
            )
        )
    )
    twin_ids = [t.id for t in twins]
    components = (
        list(
            db.scalars(
                select(Component)
                .where(Component.twin_id.in_(twin_ids))
                .order_by(Component.twin_id, Component.id)
            )
        )
        if twin_ids
        else []
    )

    identities_created = 0
    already_mapped = 0
    collisions_preserved = 0
    now = utcnow()

    for comp in components:
        if comp.component_uid:
            already_mapped += 1
            continue
        collided = comp.id in used_keys
        canonical_key = _allocate_canonical_key(comp.id, comp.twin_id, used_keys)
        if collided:
            collisions_preserved += 1
        ident = ProjectComponentIdentity(
            project_id=project_id,
            canonical_key=canonical_key,
            type_key=comp.type_key,
            name=comp.name,
            is_shared=False,
            created_at=now,
            updated_at=now,
        )
        db.add(ident)
        db.flush()
        comp.component_uid = ident.uid
        identities_created += 1

    refresh_project_shared_flags(db, project_id)
    return {
        "project_id": project_id,
        "twins_checked": len(twins),
        "twins_metadata_backfilled": twins_updated,
        "identities_created": identities_created,
        "already_mapped": already_mapped,
        "collisions_preserved": collisions_preserved,
    }
