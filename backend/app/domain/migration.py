"""DOM-05: Project migration dry-run, idempotent backfill, and PostgreSQL/Neo4j consistency audit."""
from __future__ import annotations

from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import get_graph_engine
from app.domain.identity import _allocate_canonical_key, refresh_project_shared_flags
from app.persistence.models import (
    Component,
    Environment,
    Project,
    ProjectComponentIdentity,
    ProjectMembership,
    Relationship,
    Snapshot,
    Twin,
    utcnow,
)


def run_project_migration_dry_run(db: Session, project_id: str) -> dict[str, Any]:
    """Inspect legacy Environment -> direct Project-Twin & component identity migration readiness without mutating data."""
    project = db.get(Project, project_id)
    if not project:
        raise ValueError(f"Project '{project_id}' not found")

    envs = list(
        db.scalars(select(Environment).where(Environment.project_id == project_id).order_by(Environment.name))
    )
    env_by_id = {e.id: e for e in envs}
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
                            "legacy_environment_name": twin_by_id[c.twin_id].legacy_environment_name,
                            "type_key": c.type_key,
                            "component_uid": c.component_uid,
                        }
                        for c in group
                    ],
                }
            )

    # Detect legacy Environment containers still present (unresolved metadata preserved until explicit decision)
    unresolved_legacy_environments = [
        {
            "environment_id": e.id,
            "name": e.name,
            "twin_ids": [t.id for t in twins if t.environment_id == e.id],
        }
        for e in envs
    ]

    # Detect twin name collisions across legacy environments before direct-project cutover
    twins_by_name: dict[str, list[Twin]] = {}
    for t in twins:
        twins_by_name.setdefault(t.name, []).append(t)
    duplicate_twin_names = [
        {
            "name": name,
            "twins": [
                {
                    "twin_id": t.id,
                    "environment_id": t.environment_id,
                    "legacy_environment_name": (
                        t.legacy_environment_name
                        or (env_by_id[t.environment_id].name if t.environment_id in env_by_id else None)
                    ),
                }
                for t in group
            ],
        }
        for name, group in sorted(twins_by_name.items())
        if len(group) > 1
    ]

    stale_graph_twins = (
        []
        if get_graph_engine() == "pg_native"
        else [
            {
                "twin_id": t.id,
                "name": t.name,
                "revision": t.revision,
                "graph_revision": t.graph_revision,
            }
            for t in twins
            if t.graph_revision != t.revision
        ]
    )

    blocking_reasons: list[str] = []
    if unmapped_components:
        blocking_reasons.append(
            f"{len(unmapped_components)} komponent(ow) nie ma przypisanego component_uid - uruchom idempotentny backfill."
        )
    if duplicate_twin_names:
        blocking_reasons.append(
            f"{len(duplicate_twin_names)} nazw wariantow koliduje miedzy dawnymi srodowiskami - wymaga jawnej decyzji nazewniczej przed usunieciem legacy Environment."
        )

    return {
        "project_id": project_id,
        "project_name": project.name,
        "ready_for_cutover": len(blocking_reasons) == 0,
        "blocking_reasons": blocking_reasons,
        "summary": {
            "twins_total": len(twins),
            "direct_twins": sum(1 for t in twins if t.environment_id is None),
            "legacy_env_twins": sum(1 for t in twins if t.environment_id is not None),
            "legacy_environments_count": len(envs),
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
        "duplicate_twin_names": duplicate_twin_names,
        "unresolved_legacy_environments": unresolved_legacy_environments,
        "stale_graph_twins": stale_graph_twins,
    }


def run_project_identity_backfill(db: Session, project_id: str) -> dict[str, Any]:
    """Idempotently backfill missing `legacy_environment_name` and `component_uid` mappings without implicit merges."""
    project = db.get(Project, project_id)
    if not project:
        raise ValueError(f"Project '{project_id}' not found")

    envs = {
        e.id: e.name
        for e in db.scalars(select(Environment).where(Environment.project_id == project_id))
    }
    twins = list(
        db.scalars(select(Twin).where(Twin.project_id == project_id).order_by(Twin.id))
    )

    twins_updated = 0
    for t in twins:
        if t.environment_id and not t.legacy_environment_name and t.environment_id in envs:
            t.legacy_environment_name = envs[t.environment_id]
            twins_updated += 1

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
