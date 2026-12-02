"""DOM-04: Durable project-scoped component identity, sharing, and import/re-import collision guards."""
from __future__ import annotations

from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.domain.schemas import Model
from app.domain.validation import InvalidModel
from app.persistence.models import (
    Component,
    ProjectComponentIdentity,
    ProjectRelationshipIdentity,
    Relationship,
    Twin,
    uid as new_uid,
    utcnow,
)


def _allocate_canonical_key(
    base_id: str,
    twin_id: str,
    used_keys: set[str],
) -> str:
    if base_id not in used_keys:
        used_keys.add(base_id)
        return base_id
    candidate = f"{base_id[:71]}@{twin_id[:8]}"
    idx = 1
    while candidate in used_keys:
        candidate = f"{base_id[:67]}@{twin_id[:8]}-{idx}"
        idx += 1
    used_keys.add(candidate)
    return candidate


def ensure_project_identities_for_write(
    db: Session,
    twin: Twin,
    model: Model,
    *,
    previous_uid_by_id: dict[str, str | None] | None = None,
) -> dict[str, str]:
    """Resolve and validate durable `component_uid` for every component in `model` within `twin.project_id`.

    Security & integrity invariants (DOM-04):
    - Hard `project_id` isolation: referencing a `component_uid` from another project is rejected (`InvalidModel`).
    - Duplicate `component_uid` within the same twin revision is rejected (at most one state per identity per revision).
    - Type mismatch on an explicitly linked `component_uid` is rejected without silent overwrite.
    - Existing components in the same twin retain their `component_uid` across v0.1 saves even if client omits `component_uid`.
    - New components colliding on `id` with another twin's `canonical_key` get a distinct non-merged identity unless explicitly linked.
    """
    project_id = twin.project_id
    if previous_uid_by_id is None:
        previous_uid_by_id = {
            cid: cuid
            for cid, cuid in db.execute(
                select(Component.id, Component.component_uid).where(Component.twin_id == twin.id)
            ).all()
        }

    existing_identities = list(
        db.scalars(
            select(ProjectComponentIdentity).where(ProjectComponentIdentity.project_id == project_id)
        )
    )
    by_uid: dict[str, ProjectComponentIdentity] = {row.uid: row for row in existing_identities}
    used_keys: set[str] = {row.canonical_key for row in existing_identities}

    resolved: dict[str, str] = {}
    seen_uids_in_twin: set[str] = set()
    new_idents: list[ProjectComponentIdentity] = []
    now = utcnow()

    for node in model.components:
        requested_uid = getattr(node, "component_uid", None)
        if requested_uid:
            ident = by_uid.get(requested_uid)
            if ident is None:
                # Could belong to another project or not exist -> hard project isolation error (never leak foreign project)
                raise InvalidModel(
                    f"Component '{node.id}' references component_uid '{requested_uid}' not found in project '{project_id}'."
                )
            if ident.type_key != node.type_key:
                raise InvalidModel(
                    f"Identity type conflict for component '{node.id}' (uid={requested_uid}): "
                    f"project identity has type '{ident.type_key}', incoming has '{node.type_key}'."
                )
            if requested_uid in seen_uids_in_twin:
                raise InvalidModel(
                    f"Duplicate project identity '{requested_uid}' within the same variant revision."
                )
            seen_uids_in_twin.add(requested_uid)
            if ident.name != node.name:
                ident.name = node.name
                ident.updated_at = now
            resolved[node.id] = ident.uid
            continue

        prev_uid = previous_uid_by_id.get(node.id)
        if prev_uid and prev_uid in by_uid and prev_uid not in seen_uids_in_twin:
            ident = by_uid[prev_uid]
            if ident.type_key == node.type_key:
                seen_uids_in_twin.add(prev_uid)
                if ident.name != node.name:
                    ident.name = node.name
                    ident.updated_at = now
                resolved[node.id] = ident.uid
                continue

        # Allocate a fresh durable identity scoped to this project without silently merging with another twin
        canonical_key = _allocate_canonical_key(node.id, twin.id, used_keys)
        alloc_uid = new_uid()
        new_ident = ProjectComponentIdentity(
            uid=alloc_uid,
            project_id=project_id,
            canonical_key=canonical_key,
            type_key=node.type_key,
            name=node.name,
            is_shared=False,
            created_at=now,
            updated_at=now,
        )
        new_idents.append(new_ident)
        by_uid[alloc_uid] = new_ident
        seen_uids_in_twin.add(alloc_uid)
        resolved[node.id] = alloc_uid

    if new_idents:
        db.add_all(new_idents)
        db.flush()

    return resolved


def refresh_project_shared_flags(db: Session, project_id: str) -> None:
    """Recompute `is_shared` on project identities based on how many distinct variants reference each uid."""
    counts = dict(
        db.execute(
            select(Component.component_uid, func.count(func.distinct(Component.twin_id)))
            .join(Twin, Twin.id == Component.twin_id)
            .where(Twin.project_id == project_id, Component.component_uid.is_not(None))
            .group_by(Component.component_uid)
        ).all()
    )
    for ident in db.scalars(
        select(ProjectComponentIdentity).where(ProjectComponentIdentity.project_id == project_id)
    ):
        desired = int(counts.get(ident.uid, 0)) > 1
        if bool(ident.is_shared) != desired:
            ident.is_shared = desired


def check_import_collisions(
    db: Session,
    project_id: str,
    incoming: Model,
    *,
    target_twin_id: str | None = None,
) -> dict[str, Any]:
    """Report explicit ID and identity conflicts before import/re-import without silent overwrite or implicit merge."""
    project_identities = list(
        db.scalars(
            select(ProjectComponentIdentity).where(ProjectComponentIdentity.project_id == project_id)
        )
    )
    by_uid = {row.uid: row for row in project_identities}
    by_key = {row.canonical_key: row for row in project_identities}

    target_comps: dict[str, tuple[str | None, str]] = {}
    if target_twin_id:
        target_comps = {
            cid: (cuid, tkey)
            for cid, cuid, tkey in db.execute(
                select(Component.id, Component.component_uid, Component.type_key).where(
                    Component.twin_id == target_twin_id
                )
            ).all()
        }

    # Map canonical_key -> twins using it outside target_twin_id
    other_twin_rows = db.execute(
        select(Component.id, Component.component_uid, Component.type_key, Twin.id, Twin.name)
        .join(Twin, Twin.id == Component.twin_id)
        .where(Twin.project_id == project_id)
    ).all()
    other_by_local_id: dict[str, list[dict[str, Any]]] = {}
    for cid, cuid, tkey, tid, tname in other_twin_rows:
        if target_twin_id and tid == target_twin_id:
            continue
        other_by_local_id.setdefault(cid, []).append(
            {"twin_id": tid, "twin_name": tname, "component_uid": cuid, "type_key": tkey}
        )

    conflicts: list[dict[str, Any]] = []
    confirmed_matches: list[dict[str, Any]] = []
    new_components: list[str] = []
    seen_uids: set[str] = set()

    for node in incoming.components:
        req_uid = getattr(node, "component_uid", None)
        if req_uid:
            if req_uid in seen_uids:
                conflicts.append(
                    {
                        "code": "duplicate_uid_in_payload",
                        "component_id": node.id,
                        "component_uid": req_uid,
                        "reason": "Ten sam identyfikator projektu (component_uid) występuje wielokrotnie w jednym modelu.",
                    }
                )
                continue
            seen_uids.add(req_uid)
            ident = by_uid.get(req_uid)
            if ident is None:
                conflicts.append(
                    {
                        "code": "cross_project_or_unknown_uid",
                        "component_id": node.id,
                        "component_uid": req_uid,
                        "reason": "Identyfikator component_uid nie istnieje w autoryzowanym projekcie.",
                    }
                )
            elif ident.type_key != node.type_key:
                conflicts.append(
                    {
                        "code": "type_mismatch_conflict",
                        "component_id": node.id,
                        "component_uid": req_uid,
                        "existing_type_key": ident.type_key,
                        "incoming_type_key": node.type_key,
                        "reason": "Niezgodny typ komponentu dla wskazanego component_uid.",
                    }
                )
            else:
                confirmed_matches.append(
                    {
                        "component_id": node.id,
                        "component_uid": ident.uid,
                        "canonical_key": ident.canonical_key,
                        "type_key": ident.type_key,
                    }
                )
            continue

        # No explicit component_uid -> check target twin overwrite vs cross-variant collision
        if node.id in target_comps:
            existing_uid, existing_tkey = target_comps[node.id]
            if existing_tkey != node.type_key:
                conflicts.append(
                    {
                        "code": "type_mismatch_conflict",
                        "component_id": node.id,
                        "component_uid": existing_uid,
                        "existing_type_key": existing_tkey,
                        "incoming_type_key": node.type_key,
                        "reason": "Komponent o tym samym ID w wariancie docelowym ma inny typ.",
                    }
                )
            else:
                confirmed_matches.append(
                    {
                        "component_id": node.id,
                        "component_uid": existing_uid,
                        "canonical_key": node.id,
                        "type_key": existing_tkey,
                    }
                )
            continue

        other_refs = other_by_local_id.get(node.id) or []
        key_ident = by_key.get(node.id)
        if other_refs or key_ident is not None:
            conflicts.append(
                {
                    "code": "unconfirmed_legacy_collision",
                    "component_id": node.id,
                    "incoming_type_key": node.type_key,
                    "existing_identities": (
                        [
                            {
                                "component_uid": key_ident.uid,
                                "canonical_key": key_ident.canonical_key,
                                "type_key": key_ident.type_key,
                            }
                        ]
                        if key_ident is not None
                        else []
                    ),
                    "other_variants": other_refs,
                    "reason": (
                        "Komponent o tym ID istnieje juz w innym wariancie projektu. "
                        "Podaj jawny component_uid, aby wspoldzielic ten sam zasob, lub zmien ID dla odrebnej repliki."
                    ),
                }
            )
        else:
            new_components.append(node.id)

    return {
        "project_id": project_id,
        "target_twin_id": target_twin_id,
        "safe_to_apply": len(conflicts) == 0,
        "conflict_count": len(conflicts),
        "conflicts": conflicts,
        "confirmed_matches": confirmed_matches,
        "new_components": new_components,
    }


def list_project_identities(db: Session, project_id: str) -> list[dict[str, Any]]:
    """List all durable component identities in a project along with their variant references."""
    identities = list(
        db.scalars(
            select(ProjectComponentIdentity)
            .where(ProjectComponentIdentity.project_id == project_id)
            .order_by(ProjectComponentIdentity.canonical_key)
        )
    )
    usage_rows = db.execute(
        select(
            Component.component_uid,
            Component.twin_id,
            Twin.name,
            Component.id,
            Component.name,
        )
        .join(Twin, Twin.id == Component.twin_id)
        .where(Twin.project_id == project_id, Component.component_uid.is_not(None))
        .order_by(Twin.name, Component.id)
    ).all()

    refs_by_uid: dict[str, list[dict[str, Any]]] = {}
    for cuid, tid, tname, local_id, local_name in usage_rows:
        refs_by_uid.setdefault(cuid, []).append(
            {
                "twin_id": tid,
                "twin_name": tname,
                "local_component_id": local_id,
                "local_name": local_name,
            }
        )

    return [
        {
            "uid": ident.uid,
            "project_id": ident.project_id,
            "canonical_key": ident.canonical_key,
            "type_key": ident.type_key,
            "name": ident.name,
            "is_shared": len({r["twin_id"] for r in refs_by_uid.get(ident.uid, [])}) > 1 or bool(ident.is_shared),
            "reference_count": len(refs_by_uid.get(ident.uid, [])),
            "references": refs_by_uid.get(ident.uid, []),
            "created_at": ident.created_at,
            "updated_at": ident.updated_at,
        }
        for ident in identities
    ]


def ensure_project_relationship_identities_for_write(
    db: Session,
    twin: Twin,
    model: Model,
    resolved_comp_uids: dict[str, str],
    *,
    previous_rel_uids: dict[str, str | None] | None = None,
    previous_rel_uids_by_sig: dict[tuple[str, str, str], str] | None = None,
) -> dict[str, str]:
    """VIEW-ARCH-10 (INFRA-153): Resolve and validate durable `relationship_uid` per project without implicit merge."""
    project_id = twin.project_id
    if previous_rel_uids is None or previous_rel_uids_by_sig is None:
        prev_rows = db.execute(
            select(
                Relationship.id,
                Relationship.relationship_uid,
                Relationship.source,
                Relationship.target,
                Relationship.type_key,
            ).where(Relationship.twin_id == twin.id)
        ).all()
        previous_rel_uids = {row.id: row.relationship_uid for row in prev_rows}
        previous_rel_uids_by_sig = {
            (row.source, row.target, row.type_key): row.relationship_uid
            for row in prev_rows
            if row.relationship_uid
        }

    existing_identities = list(
        db.scalars(
            select(ProjectRelationshipIdentity).where(
                ProjectRelationshipIdentity.project_id == project_id
            )
        )
    )
    by_uid = {row.uid: row for row in existing_identities}
    used_keys = {row.canonical_key for row in existing_identities}

    resolved: dict[str, str] = {}
    seen_uids: set[str] = set()
    new_rel_idents: list[ProjectRelationshipIdentity] = []
    now = utcnow()

    for edge in model.relationships:
        src_uid = resolved_comp_uids.get(edge.source)
        tgt_uid = resolved_comp_uids.get(edge.target)
        if not src_uid or not tgt_uid:
            raise InvalidModel(f"Relationship '{edge.id}' references unresolved endpoint identity.")

        req_uid = getattr(edge, "relationship_uid", None)
        if req_uid:
            ident = by_uid.get(req_uid)
            if ident is None:
                raise InvalidModel(
                    f"Relationship '{edge.id}' references relationship_uid '{req_uid}' not found in project '{project_id}'."
                )
            if ident.type_key != edge.type_key or ident.source_uid != src_uid or ident.target_uid != tgt_uid:
                raise InvalidModel(
                    f"Relationship identity conflict for '{edge.id}' (uid={req_uid}): endpoints or type_key mismatch."
                )
            if req_uid in seen_uids:
                raise InvalidModel(
                    f"Duplicate relationship_uid '{req_uid}' within the same variant revision."
                )
            seen_uids.add(req_uid)
            resolved[edge.id] = ident.uid
            continue

        prev_uid = previous_rel_uids.get(edge.id) or previous_rel_uids_by_sig.get(
            (edge.source, edge.target, edge.type_key)
        )
        if prev_uid and prev_uid in by_uid and prev_uid not in seen_uids:
            ident = by_uid[prev_uid]
            if ident.type_key == edge.type_key and ident.source_uid == src_uid and ident.target_uid == tgt_uid:
                seen_uids.add(prev_uid)
                resolved[edge.id] = ident.uid
                continue

        ckey = _allocate_canonical_key(edge.id, twin.id, used_keys)
        alloc_uid = new_uid()
        new_ident = ProjectRelationshipIdentity(
            uid=alloc_uid,
            project_id=project_id,
            canonical_key=ckey,
            source_uid=src_uid,
            target_uid=tgt_uid,
            type_key=edge.type_key,
            created_at=now,
            updated_at=now,
        )
        new_rel_idents.append(new_ident)
        by_uid[alloc_uid] = new_ident
        seen_uids.add(alloc_uid)
        resolved[edge.id] = alloc_uid

    if new_rel_idents:
        db.add_all(new_rel_idents)
        db.flush()

    return resolved
