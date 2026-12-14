"""ADR-012 Stage 2 (P07): Compressed Checkpoint + Incremental Delta graph revision history.

Implements the empirical winner from `infratwin-compute-lab` Experiment 05 (`GRAPH-BENCH-02`):
- Periodic full compressed checkpoints every `k = 25` revisions (configurable via
  `INFRATWIN_GRAPH_CHECKPOINT_INTERVAL`) bounding worst-case reconstruction to `O(k)`.
- Incremental canonical state deltas (`added` / `removed` / `updated` components & relationships)
  between checkpoints using strict JSON equality (`True != 1`, `False != 0`).
- Zero-payload `noop` rows detected via deterministic canonical SHA-256 state hash.
- Stdlib-only `json+zlib` codec (zero external dependencies) with an explicit `codec` column
  and decompressed size ceiling against corrupt payloads.
- Safe chain-preserving history pruning (promotes earliest kept revision to a self-contained
  checkpoint before deleting older rows) and idempotent backfill from legacy `snapshots`.
"""
from __future__ import annotations

import copy
from datetime import datetime
import hashlib
import json
import logging
from typing import Any
import zlib

from sqlalchemy import delete, func, select, update
from sqlalchemy.orm import Session

from app.core.config import get_graph_checkpoint_interval
from app.domain.schemas import Model
from app.domain.validation import json_values_strictly_equal
from app.persistence.models import GraphRevision, Snapshot, Twin, utcnow

log = logging.getLogger("infratwin.graph_revisions")

CODEC_JSON_ZLIB = "json+zlib"
CODEC_NONE = "none"
MAX_DECOMPRESSED_BYTES = 64 * 1024 * 1024  # 64 MiB defensive upper bound


class GraphRevisionNotFoundError(LookupError):
    """Raised when a requested `(twin_id, revision)` is not present in `graph_revisions`."""


class GraphRevisionIntegrityError(RuntimeError):
    """Raised when a checkpoint anchor is missing or reconstructed SHA-256 diverges from stored hash."""


def _norm_float(value: Any) -> float:
    f = float(value) if value is not None else 0.0
    return 0.0 if f == 0.0 else f


def _normalize_component(raw: dict[str, Any]) -> dict[str, Any]:
    layout_raw = raw.get("layout") if isinstance(raw.get("layout"), dict) else {}
    props_raw = raw.get("properties") if isinstance(raw.get("properties"), dict) else {}
    return {
        "id": str(raw["id"]),
        "component_uid": str(raw["component_uid"]) if raw.get("component_uid") is not None else None,
        "name": str(raw["name"]),
        "type_key": str(raw["type_key"]),
        "type_version": int(raw.get("type_version", 1)),
        "parent_id": str(raw["parent_id"]) if raw.get("parent_id") is not None else None,
        "properties": copy.deepcopy(props_raw),
        "layout": {
            "x": _norm_float(layout_raw.get("x", 0.0)),
            "y": _norm_float(layout_raw.get("y", 0.0)),
        },
    }


def _normalize_relationship(raw: dict[str, Any]) -> dict[str, Any]:
    props_raw = raw.get("properties") if isinstance(raw.get("properties"), dict) else {}
    return {
        "id": str(raw["id"]),
        "relationship_uid": (
            str(raw["relationship_uid"]) if raw.get("relationship_uid") is not None else None
        ),
        "source": str(raw["source"]),
        "target": str(raw["target"]),
        "type_key": str(raw["type_key"]),
        "properties": copy.deepcopy(props_raw),
    }


def canonical_model_dict(model: Model | dict[str, Any]) -> dict[str, Any]:
    """Return a deterministic, ID-sorted canonical dictionary representation of a `Model`."""
    raw = model.model_dump() if isinstance(model, Model) else dict(model)
    comps = [_normalize_component(c) for c in (raw.get("components") or ())]
    rels = [_normalize_relationship(r) for r in (raw.get("relationships") or ())]
    comps.sort(key=lambda c: c["id"])
    rels.sort(key=lambda r: r["id"])
    return {
        "schema_version": str(raw.get("schema_version") or "0.1"),
        "components": comps,
        "relationships": rels,
    }


def canonical_json_bytes(obj: Any) -> bytes:
    """Serialize `obj` to compact deterministic UTF-8 JSON bytes."""
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def compute_model_state_hash(model: Model | dict[str, Any]) -> str:
    """Compute canonical SHA-256 hex digest of a `Model` (order-independent over components/relationships)."""
    canon = canonical_model_dict(model)
    return hashlib.sha256(canonical_json_bytes(canon)).hexdigest()


def encode_p07_payload(obj: dict[str, Any], *, level: int = 6) -> tuple[bytes, int, str]:
    """Compress canonical JSON payload with zlib; returns `(compressed_bytes, raw_bytes, codec)`."""
    raw = canonical_json_bytes(obj)
    compressed = zlib.compress(raw, level=level)
    return compressed, len(raw), CODEC_JSON_ZLIB


def decode_p07_payload(blob: bytes, *, codec: str = CODEC_JSON_ZLIB) -> dict[str, Any]:
    """Decompress and parse a P07 binary payload with a bounded decompression size guard."""
    if codec != CODEC_JSON_ZLIB:
        raise GraphRevisionIntegrityError(f"Unsupported graph_revisions codec: {codec!r}")
    try:
        decompressor = zlib.decompressobj()
        raw = decompressor.decompress(blob, MAX_DECOMPRESSED_BYTES + 1)
        if len(raw) > MAX_DECOMPRESSED_BYTES or decompressor.unconsumed_tail:
            raise GraphRevisionIntegrityError("Decompressed graph_revisions payload exceeds safety cap")
        raw += decompressor.flush()
        if len(raw) > MAX_DECOMPRESSED_BYTES:
            raise GraphRevisionIntegrityError("Decompressed graph_revisions payload exceeds safety cap")
        decoded = json.loads(raw.decode("utf-8"))
    except GraphRevisionIntegrityError:
        raise
    except Exception as exc:
        raise GraphRevisionIntegrityError(f"Failed to decode graph_revisions payload: {exc}") from exc
    if not isinstance(decoded, dict):
        raise GraphRevisionIntegrityError("Decoded graph_revisions payload is not a JSON object")
    return decoded


def compute_model_delta(
    prev_canon: dict[str, Any],
    next_canon: dict[str, Any],
    *,
    base_revision: int,
    target_revision: int,
) -> dict[str, Any]:
    """Compute minimal deterministic state delta between two canonical model dicts."""
    prev_comps = {c["id"]: c for c in prev_canon.get("components") or ()}
    next_comps = {c["id"]: c for c in next_canon.get("components") or ()}

    prev_cids = set(prev_comps.keys())
    next_cids = set(next_comps.keys())
    removed_component_ids = sorted(prev_cids - next_cids)
    added_components = [copy.deepcopy(next_comps[cid]) for cid in sorted(next_cids - prev_cids)]
    updated_components: list[dict[str, Any]] = []

    for cid in sorted(prev_cids & next_cids):
        pc = prev_comps[cid]
        nc = next_comps[cid]
        if json_values_strictly_equal(pc, nc):
            continue
        rec: dict[str, Any] = {"id": cid}
        for field in ("component_uid", "name", "type_key", "type_version", "parent_id", "layout"):
            if not json_values_strictly_equal(pc[field], nc[field]):
                rec[field] = copy.deepcopy(nc[field])
        p_props = pc["properties"]
        n_props = nc["properties"]
        if not json_values_strictly_equal(p_props, n_props):
            set_props = {
                k: copy.deepcopy(n_props[k])
                for k in sorted(n_props.keys())
                if k not in p_props or not json_values_strictly_equal(p_props[k], n_props[k])
            }
            unset_props = sorted(k for k in p_props if k not in n_props)
            if set_props:
                rec["properties_set"] = set_props
            if unset_props:
                rec["properties_unset"] = unset_props
        updated_components.append(rec)

    prev_rels = {r["id"]: r for r in prev_canon.get("relationships") or ()}
    next_rels = {r["id"]: r for r in next_canon.get("relationships") or ()}

    prev_rids = set(prev_rels.keys())
    next_rids = set(next_rels.keys())
    removed_relationship_ids = sorted(prev_rids - next_rids)
    added_relationships = [copy.deepcopy(next_rels[rid]) for rid in sorted(next_rids - prev_rids)]
    updated_relationships: list[dict[str, Any]] = []

    for rid in sorted(prev_rids & next_rids):
        pr = prev_rels[rid]
        nr = next_rels[rid]
        if json_values_strictly_equal(pr, nr):
            continue
        rec = {"id": rid}
        for field in ("relationship_uid", "source", "target", "type_key"):
            if not json_values_strictly_equal(pr[field], nr[field]):
                rec[field] = copy.deepcopy(nr[field])
        p_props = pr["properties"]
        n_props = nr["properties"]
        if not json_values_strictly_equal(p_props, n_props):
            set_props = {
                k: copy.deepcopy(n_props[k])
                for k in sorted(n_props.keys())
                if k not in p_props or not json_values_strictly_equal(p_props[k], n_props[k])
            }
            unset_props = sorted(k for k in p_props if k not in n_props)
            if set_props:
                rec["properties_set"] = set_props
            if unset_props:
                rec["properties_unset"] = unset_props
        updated_relationships.append(rec)

    is_noop = not (
        added_components
        or removed_component_ids
        or updated_components
        or added_relationships
        or removed_relationship_ids
        or updated_relationships
    )
    return {
        "base_revision": int(base_revision),
        "target_revision": int(target_revision),
        "is_noop": is_noop,
        "added_components": added_components,
        "removed_component_ids": removed_component_ids,
        "updated_components": updated_components,
        "added_relationships": added_relationships,
        "removed_relationship_ids": removed_relationship_ids,
        "updated_relationships": updated_relationships,
    }


def apply_model_delta(
    comps: dict[str, dict[str, Any]],
    rels: dict[str, dict[str, Any]],
    delta: dict[str, Any],
) -> None:
    """Apply a canonical state delta in-place onto `(comps, rels)` dictionaries."""
    if delta.get("is_noop"):
        return

    # 1. Remove explicitly deleted relationships
    for rid in delta.get("removed_relationship_ids") or ():
        rels.pop(rid, None)

    # 2. Add new components
    for raw_c in delta.get("added_components") or ():
        c = _normalize_component(raw_c)
        comps[c["id"]] = c

    # 3. Update surviving components
    for upd in delta.get("updated_components") or ():
        cid = upd["id"]
        cur = comps.get(cid)
        if cur is None:
            continue
        for field in ("component_uid", "name", "type_key", "type_version", "parent_id"):
            if field in upd:
                cur[field] = upd[field]
        if "layout" in upd and isinstance(upd["layout"], dict):
            cur["layout"] = {
                "x": _norm_float(upd["layout"].get("x", 0.0)),
                "y": _norm_float(upd["layout"].get("y", 0.0)),
            }
        if "properties_set" in upd:
            cur["properties"].update(copy.deepcopy(upd["properties_set"]))
        if "properties_unset" in upd:
            for k in upd["properties_unset"]:
                cur["properties"].pop(k, None)

    # 4. Update surviving relationships BEFORE component removal cascade (preserves rewired edges)
    for rupd in delta.get("updated_relationships") or ():
        rid = rupd["id"]
        cur_r = rels.get(rid)
        if cur_r is None:
            continue
        for field in ("relationship_uid", "source", "target", "type_key"):
            if field in rupd:
                cur_r[field] = rupd[field]
        if "properties_set" in rupd:
            cur_r["properties"].update(copy.deepcopy(rupd["properties_set"]))
        if "properties_unset" in rupd:
            for k in rupd["properties_unset"]:
                cur_r["properties"].pop(k, None)

    # 5. Remove deleted components and any remaining incident relationships
    rem_cids = set(delta.get("removed_component_ids") or ())
    if rem_cids:
        for cid in rem_cids:
            comps.pop(cid, None)
        for rid in [
            rid for rid, r in rels.items() if r["source"] in rem_cids or r["target"] in rem_cids
        ]:
            rels.pop(rid, None)

    # 6. Add new relationships
    for raw_r in delta.get("added_relationships") or ():
        r = _normalize_relationship(raw_r)
        if r["source"] in comps and r["target"] in comps:
            rels[r["id"]] = r


def record_graph_revision(
    db: Session,
    twin_id: str,
    revision: int,
    model: Model | dict[str, Any],
    *,
    prev_model: Model | dict[str, Any] | None = None,
    force_checkpoint: bool = False,
    overwrite_existing: bool = False,
    checkpoint_interval: int | None = None,
    created_at: datetime | None = None,
) -> GraphRevision:
    """Persist `(twin_id, revision)` using P07 compressed Checkpoint + Delta + SHA-256 no-op suppression.

    Executes inside the caller's active SQLAlchemy transaction (no implicit commit).
    Existing `(twin_id, revision)` rows are treated as immutable unless `overwrite_existing=True`.
    """
    rev = int(revision)
    if rev < 0:
        raise ValueError(f"Graph revision must be >= 0, got {rev}")

    next_canon = canonical_model_dict(model)
    next_hash = hashlib.sha256(canonical_json_bytes(next_canon)).hexdigest()
    comp_count = len(next_canon["components"])
    rel_count = len(next_canon["relationships"])
    ts = created_at or utcnow()

    # Single indexed lookup fetches both exact-revision idempotency row (if any) and latest prior revision
    recent_rows = list(
        db.scalars(
            select(GraphRevision)
            .where(GraphRevision.twin_id == twin_id, GraphRevision.revision <= rev)
            .order_by(GraphRevision.revision.desc())
            .limit(2)
        )
    )
    existing = recent_rows[0] if (recent_rows and int(recent_rows[0].revision) == rev) else None
    if existing is not None:
        if existing.state_hash == next_hash or not overwrite_existing:
            if existing.state_hash != next_hash:
                log.debug(
                    "Preserving immutable graph_revisions row for twin=%s rev=%d (existing=%s, incoming=%s)",
                    twin_id,
                    rev,
                    existing.state_hash[:12],
                    next_hash[:12],
                )
            return existing
        # Explicit overwrite requested: write a fresh self-contained checkpoint
        comp_blob, raw_b, codec = encode_p07_payload(next_canon)
        existing.kind = "checkpoint"
        existing.checkpoint_revision = rev
        existing.codec = codec
        existing.state_hash = next_hash
        existing.raw_bytes = raw_b
        existing.stored_bytes = len(comp_blob)
        existing.component_count = comp_count
        existing.relationship_count = rel_count
        existing.payload = comp_blob
        existing.created_at = ts
        db.flush()
        return existing

    prev_row = recent_rows[0] if recent_rows else None

    interval = max(1, int(checkpoint_interval or get_graph_checkpoint_interval()))

    if prev_row is None or force_checkpoint:
        comp_blob, raw_b, codec = encode_p07_payload(next_canon)
        row = GraphRevision(
            twin_id=twin_id,
            revision=rev,
            kind="checkpoint",
            checkpoint_revision=rev,
            codec=codec,
            state_hash=next_hash,
            raw_bytes=raw_b,
            stored_bytes=len(comp_blob),
            component_count=comp_count,
            relationship_count=rel_count,
            payload=comp_blob,
            created_at=ts,
        )
        db.add(row)
        return row

    # Zero-payload no-op detection via canonical SHA-256
    if prev_row.state_hash == next_hash:
        row = GraphRevision(
            twin_id=twin_id,
            revision=rev,
            kind="noop",
            checkpoint_revision=prev_row.checkpoint_revision,
            codec=CODEC_NONE,
            state_hash=next_hash,
            raw_bytes=0,
            stored_bytes=0,
            component_count=comp_count,
            relationship_count=rel_count,
            payload=None,
            created_at=ts,
        )
        db.add(row)
        return row

    # Periodic checkpoint: bound reconstruction chain length to <= `interval`
    chain_distance = rev - int(prev_row.checkpoint_revision)
    need_checkpoint = chain_distance >= interval or interval == 1
    if need_checkpoint:
        comp_blob, raw_b, codec = encode_p07_payload(next_canon)
        row = GraphRevision(
            twin_id=twin_id,
            revision=rev,
            kind="checkpoint",
            checkpoint_revision=rev,
            codec=codec,
            state_hash=next_hash,
            raw_bytes=raw_b,
            stored_bytes=len(comp_blob),
            component_count=comp_count,
            relationship_count=rel_count,
            payload=comp_blob,
            created_at=ts,
        )
        db.add(row)
        return row

    # Incremental delta: prefer caller-supplied `prev_model` when its canonical hash matches `prev_row.state_hash`
    prev_canon: dict[str, Any] | None = None
    if prev_model is not None:
        candidate = canonical_model_dict(prev_model)
        candidate_hash = hashlib.sha256(canonical_json_bytes(candidate)).hexdigest()
        if candidate_hash == prev_row.state_hash:
            prev_canon = candidate

    if prev_canon is None:
        prev_canon, _ = reconstruct_canonical_at_revision(
            db, twin_id, prev_row.revision, verify_hash=False
        )

    delta = compute_model_delta(
        prev_canon,
        next_canon,
        base_revision=prev_row.revision,
        target_revision=rev,
    )
    if delta["is_noop"]:
        row = GraphRevision(
            twin_id=twin_id,
            revision=rev,
            kind="noop",
            checkpoint_revision=prev_row.checkpoint_revision,
            codec=CODEC_NONE,
            state_hash=next_hash,
            raw_bytes=0,
            stored_bytes=0,
            component_count=comp_count,
            relationship_count=rel_count,
            payload=None,
            created_at=ts,
        )
        db.add(row)
        return row

    comp_blob, raw_b, codec = encode_p07_payload(delta)
    row = GraphRevision(
        twin_id=twin_id,
        revision=rev,
        kind="delta",
        checkpoint_revision=prev_row.checkpoint_revision,
        codec=codec,
        state_hash=next_hash,
        raw_bytes=raw_b,
        stored_bytes=len(comp_blob),
        component_count=comp_count,
        relationship_count=rel_count,
        payload=comp_blob,
        created_at=ts,
    )
    db.add(row)
    return row


def reconstruct_canonical_at_revision(
    db: Session,
    twin_id: str,
    revision: int,
    *,
    verify_hash: bool = True,
) -> tuple[dict[str, Any], GraphRevision]:
    """Reconstruct the canonical model dict at `(twin_id, revision)` from its checkpoint + delta chain."""
    rev = int(revision)
    target = db.get(GraphRevision, (twin_id, rev))
    if target is None:
        raise GraphRevisionNotFoundError(f"Graph revision not found: {twin_id}@{rev}")

    rows = list(
        db.scalars(
            select(GraphRevision)
            .where(
                GraphRevision.twin_id == twin_id,
                GraphRevision.revision >= target.checkpoint_revision,
                GraphRevision.revision <= rev,
            )
            .order_by(GraphRevision.revision.asc())
        )
    )
    if not rows or rows[0].revision != target.checkpoint_revision or rows[0].kind != "checkpoint" or rows[0].payload is None:
        raise GraphRevisionIntegrityError(
            f"Missing checkpoint anchor {target.checkpoint_revision} for {twin_id}@{rev}"
        )

    base_obj = decode_p07_payload(bytes(rows[0].payload), codec=rows[0].codec)
    schema_version = str(base_obj.get("schema_version") or "0.1")
    comps_map = {
        c["id"]: _normalize_component(c) for c in (base_obj.get("components") or ())
    }
    rels_map = {
        r["id"]: _normalize_relationship(r) for r in (base_obj.get("relationships") or ())
    }

    for step in rows[1:]:
        if step.kind == "noop" or step.payload is None:
            continue
        if step.kind == "checkpoint":
            # Defensive reset if an intermediate checkpoint appears within the range
            ckpt_obj = decode_p07_payload(bytes(step.payload), codec=step.codec)
            schema_version = str(ckpt_obj.get("schema_version") or schema_version)
            comps_map = {
                c["id"]: _normalize_component(c) for c in (ckpt_obj.get("components") or ())
            }
            rels_map = {
                r["id"]: _normalize_relationship(r) for r in (ckpt_obj.get("relationships") or ())
            }
            continue
        delta_obj = decode_p07_payload(bytes(step.payload), codec=step.codec)
        apply_model_delta(comps_map, rels_map, delta_obj)

    reconstructed_canon = {
        "schema_version": schema_version,
        "components": sorted(comps_map.values(), key=lambda c: c["id"]),
        "relationships": sorted(rels_map.values(), key=lambda r: r["id"]),
    }

    if verify_hash:
        actual_hash = hashlib.sha256(canonical_json_bytes(reconstructed_canon)).hexdigest()
        if actual_hash != target.state_hash:
            raise GraphRevisionIntegrityError(
                f"SHA-256 mismatch reconstructing {twin_id}@{rev}: "
                f"expected {target.state_hash}, got {actual_hash}"
            )

    return reconstructed_canon, target


def reconstruct_model_at_revision(
    db: Session,
    twin_id: str,
    revision: int,
    *,
    verify_hash: bool = True,
) -> tuple[Model, GraphRevision]:
    """Reconstruct and validate the Pydantic `Model` at `(twin_id, revision)` from its checkpoint + delta chain."""
    reconstructed_canon, target = reconstruct_canonical_at_revision(
        db, twin_id, revision, verify_hash=verify_hash
    )
    return Model.model_validate(reconstructed_canon), target


def revision_row_view(row: GraphRevision) -> dict[str, Any]:
    """Serialize a `GraphRevision` row to API-safe metadata (without binary payload)."""
    return {
        "twin_id": row.twin_id,
        "revision": int(row.revision),
        "kind": row.kind,
        "checkpoint_revision": int(row.checkpoint_revision),
        "codec": row.codec,
        "state_hash": row.state_hash,
        "raw_bytes": int(row.raw_bytes),
        "stored_bytes": int(row.stored_bytes),
        "component_count": int(row.component_count),
        "relationship_count": int(row.relationship_count),
        "created_at": row.created_at.isoformat() if row.created_at else None,
    }


def list_graph_revisions(
    db: Session,
    twin_id: str,
    *,
    limit: int = 100,
    offset: int = 0,
) -> dict[str, Any]:
    """List P07 revision history entries (newest first) and aggregate storage statistics for `twin_id`."""
    bounded_limit = max(1, min(int(limit), 500))
    bounded_offset = max(0, int(offset))

    rows = list(
        db.scalars(
            select(GraphRevision)
            .where(GraphRevision.twin_id == twin_id)
            .order_by(GraphRevision.revision.desc())
            .offset(bounded_offset)
            .limit(bounded_limit)
        )
    )
    agg = db.execute(
        select(
            func.count(GraphRevision.revision),
            func.coalesce(func.sum(GraphRevision.raw_bytes), 0),
            func.coalesce(func.sum(GraphRevision.stored_bytes), 0),
        ).where(GraphRevision.twin_id == twin_id)
    ).one()
    kind_rows = db.execute(
        select(GraphRevision.kind, func.count(GraphRevision.revision))
        .where(GraphRevision.twin_id == twin_id)
        .group_by(GraphRevision.kind)
    ).all()
    kind_counts = {str(k): int(cnt) for k, cnt in kind_rows}

    total_revs = int(agg[0] or 0)
    total_raw = int(agg[1] or 0)
    total_stored = int(agg[2] or 0)
    ratio = round(total_raw / total_stored, 2) if total_stored > 0 else 1.0

    return {
        "twin_id": twin_id,
        "total_revisions": total_revs,
        "checkpoint_count": kind_counts.get("checkpoint", 0),
        "delta_count": kind_counts.get("delta", 0),
        "noop_count": kind_counts.get("noop", 0),
        "total_raw_bytes": total_raw,
        "total_stored_bytes": total_stored,
        "compression_ratio": ratio,
        "items": [revision_row_view(r) for r in rows],
    }


def get_deltas_since(
    db: Session,
    twin_id: str,
    since_revision: int,
) -> dict[str, Any]:
    """Return incremental deltas after `since_revision` (detects gaps/checkpoint boundaries for resync)."""
    since = int(since_revision)
    minmax = db.execute(
        select(func.min(GraphRevision.revision), func.max(GraphRevision.revision)).where(
            GraphRevision.twin_id == twin_id
        )
    ).one()
    min_rev, max_rev = minmax[0], minmax[1]
    if min_rev is None or max_rev is None:
        return {
            "twin_id": twin_id,
            "since_revision": since,
            "current_revision": None,
            "min_available_revision": None,
            "contiguous": False,
            "reason": "no_history",
            "deltas": [],
        }

    min_rev_i, max_rev_i = int(min_rev), int(max_rev)
    if since < min_rev_i:
        return {
            "twin_id": twin_id,
            "since_revision": since,
            "current_revision": max_rev_i,
            "min_available_revision": min_rev_i,
            "contiguous": False,
            "reason": "history_gap",
            "deltas": [],
        }
    if since > max_rev_i:
        return {
            "twin_id": twin_id,
            "since_revision": since,
            "current_revision": max_rev_i,
            "min_available_revision": min_rev_i,
            "contiguous": False,
            "reason": "ahead_of_server",
            "deltas": [],
        }
    if since == max_rev_i:
        return {
            "twin_id": twin_id,
            "since_revision": since,
            "current_revision": max_rev_i,
            "min_available_revision": min_rev_i,
            "contiguous": True,
            "reason": None,
            "deltas": [],
        }

    # Ensure the anchor revision itself exists so there is no gap between `since` and `since + 1`
    if db.get(GraphRevision, (twin_id, since)) is None:
        return {
            "twin_id": twin_id,
            "since_revision": since,
            "current_revision": max_rev_i,
            "min_available_revision": min_rev_i,
            "contiguous": False,
            "reason": "history_gap",
            "deltas": [],
        }

    rows = list(
        db.scalars(
            select(GraphRevision)
            .where(GraphRevision.twin_id == twin_id, GraphRevision.revision > since)
            .order_by(GraphRevision.revision.asc())
        )
    )
    expected = since + 1
    out_deltas: list[dict[str, Any]] = []
    for row in rows:
        if int(row.revision) != expected:
            return {
                "twin_id": twin_id,
                "since_revision": since,
                "current_revision": max_rev_i,
                "min_available_revision": min_rev_i,
                "contiguous": False,
                "reason": "history_gap",
                "deltas": [],
            }
        expected += 1
        if row.kind == "noop" or row.payload is None:
            continue
        if row.kind == "checkpoint":
            return {
                "twin_id": twin_id,
                "since_revision": since,
                "current_revision": max_rev_i,
                "min_available_revision": min_rev_i,
                "contiguous": False,
                "reason": "checkpoint_boundary",
                "deltas": [],
            }
        delta_obj = decode_p07_payload(bytes(row.payload), codec=row.codec)
        out_deltas.append(
            {
                "revision": int(row.revision),
                "state_hash": row.state_hash,
                "delta": delta_obj,
            }
        )

    return {
        "twin_id": twin_id,
        "since_revision": since,
        "current_revision": max_rev_i,
        "min_available_revision": min_rev_i,
        "contiguous": True,
        "reason": None,
        "deltas": out_deltas,
    }


def prune_graph_revisions_before(
    db: Session,
    twin_id: str,
    keep_from_revision: int,
    *,
    allow_empty: bool = False,
) -> int:
    """Safely promote the earliest retained revision (`>= keep_from_revision`) to a checkpoint, then prune older rows.

    Refuses to wipe all revisions (including the latest revision) unless `allow_empty=True`.
    """
    keep_from = int(keep_from_revision)
    anchor = db.scalar(
        select(GraphRevision)
        .where(GraphRevision.twin_id == twin_id, GraphRevision.revision >= keep_from)
        .order_by(GraphRevision.revision.asc())
        .limit(1)
    )
    if anchor is None:
        latest = db.scalar(
            select(GraphRevision.revision)
            .where(GraphRevision.twin_id == twin_id)
            .order_by(GraphRevision.revision.desc())
            .limit(1)
        )
        if latest is None:
            return 0
        if not allow_empty:
            raise ValueError(
                f"Cannot prune all revisions for twin '{twin_id}': "
                f"keep_from_revision={keep_from} exceeds latest revision {latest}."
            )
    elif anchor.kind != "checkpoint":
        old_ckpt = int(anchor.checkpoint_revision)
        anchor_canon, _ = reconstruct_canonical_at_revision(
            db, twin_id, anchor.revision, verify_hash=True
        )
        comp_blob, raw_b, codec = encode_p07_payload(anchor_canon)
        anchor.kind = "checkpoint"
        anchor.checkpoint_revision = anchor.revision
        anchor.codec = codec
        anchor.raw_bytes = raw_b
        anchor.stored_bytes = len(comp_blob)
        anchor.payload = comp_blob
        db.flush()

        # Re-anchor any subsequent revisions that previously pointed to `old_ckpt`
        db.execute(
            update(GraphRevision)
            .where(
                GraphRevision.twin_id == twin_id,
                GraphRevision.revision > anchor.revision,
                GraphRevision.checkpoint_revision == old_ckpt,
            )
            .values(checkpoint_revision=anchor.revision)
        )
        db.flush()

    res = db.execute(
        delete(GraphRevision).where(
            GraphRevision.twin_id == twin_id,
            GraphRevision.revision < keep_from,
        )
    )
    return int(res.rowcount or 0)


def backfill_graph_revisions(
    db: Session,
    *,
    twin_id: str | None = None,
    verify_hash: bool = True,
    checkpoint_interval: int | None = None,
) -> dict[str, int]:
    """Idempotently backfill `graph_revisions` from legacy `snapshots` and live twin models with SHA-256 verification."""
    from app.domain.repository import read_model

    stats = {
        "twins_scanned": 0,
        "revisions_created": 0,
        "snapshots_backfilled": 0,
        "live_revisions_backfilled": 0,
        "verified_count": 0,
        "skipped_existing": 0,
        "skipped_invalid": 0,
    }

    q = select(Twin).order_by(Twin.id.asc())
    if twin_id is not None:
        q = q.where(Twin.id == twin_id)
    twins = list(db.scalars(q))

    for twin in twins:
        stats["twins_scanned"] += 1
        existing_revs = set(
            db.scalars(select(GraphRevision.revision).where(GraphRevision.twin_id == twin.id))
        )

        # 1. Backfill historical rows from legacy `snapshots` table (one canonical entry per distinct revision).
        # Never insert rows inside an already-recorded [min_existing, max_existing] chain range so existing delta
        # chains stay mathematically immutable.
        min_existing = min(existing_revs) if existing_revs else None
        snaps = list(
            db.scalars(
                select(Snapshot)
                .where(Snapshot.twin_id == twin.id)
                .order_by(Snapshot.revision.asc(), Snapshot.created_at.desc())
            )
        )
        snaps_by_rev: dict[int, Snapshot] = {}
        for snap in snaps:
            rev_i = int(snap.revision)
            if rev_i < 0 or not isinstance(snap.model, dict):
                stats["skipped_invalid"] += 1
                continue
            if rev_i >= int(twin.revision) or rev_i in snaps_by_rev:
                continue
            if min_existing is not None and rev_i >= min_existing:
                if rev_i in existing_revs:
                    stats["skipped_existing"] += 1
                continue
            snaps_by_rev[rev_i] = snap

        prev_model_dict: dict[str, Any] | None = None
        for rev_i in sorted(snaps_by_rev.keys()):
            if rev_i in existing_revs:
                stats["skipped_existing"] += 1
                prev_model_dict = None
                continue
            snap = snaps_by_rev[rev_i]
            try:
                snap_canon = canonical_model_dict(snap.model)
            except (KeyError, TypeError, ValueError) as exc:
                log.warning(
                    "Skipping malformed legacy snapshot id=%s twin=%s rev=%d during P07 backfill: %s",
                    snap.id,
                    twin.id,
                    rev_i,
                    exc,
                )
                stats["skipped_invalid"] += 1
                continue
            expected_hash = hashlib.sha256(canonical_json_bytes(snap_canon)).hexdigest()
            record_graph_revision(
                db,
                twin.id,
                rev_i,
                snap_canon,
                prev_model=prev_model_dict,
                checkpoint_interval=checkpoint_interval,
                created_at=snap.created_at,
            )
            db.flush()
            existing_revs.add(rev_i)
            prev_model_dict = snap_canon
            stats["revisions_created"] += 1
            stats["snapshots_backfilled"] += 1
            if verify_hash:
                rebuilt_canon, row = reconstruct_canonical_at_revision(
                    db, twin.id, rev_i, verify_hash=True
                )
                rebuilt_hash = hashlib.sha256(canonical_json_bytes(rebuilt_canon)).hexdigest()
                if rebuilt_hash != expected_hash or row.state_hash != expected_hash:
                    raise GraphRevisionIntegrityError(
                        f"Backfill verification failed for snapshot {snap.id} ({twin.id}@{rev_i})"
                    )
                stats["verified_count"] += 1

        # 2. Ensure the twin's live current revision exists in `graph_revisions`
        live_rev = int(twin.revision)
        if live_rev in existing_revs:
            stats["skipped_existing"] += 1
        else:
            live_model = read_model(db, twin.id)
            live_canon = canonical_model_dict(live_model)
            expected_live_hash = hashlib.sha256(canonical_json_bytes(live_canon)).hexdigest()
            record_graph_revision(
                db,
                twin.id,
                live_rev,
                live_canon,
                prev_model=prev_model_dict,
                checkpoint_interval=checkpoint_interval,
            )
            db.flush()
            stats["revisions_created"] += 1
            stats["live_revisions_backfilled"] += 1
            if verify_hash:
                rebuilt_live_canon, live_row = reconstruct_canonical_at_revision(
                    db, twin.id, live_rev, verify_hash=True
                )
                rebuilt_live_hash = hashlib.sha256(
                    canonical_json_bytes(rebuilt_live_canon)
                ).hexdigest()
                if rebuilt_live_hash != expected_live_hash or live_row.state_hash != expected_live_hash:
                    raise GraphRevisionIntegrityError(
                        f"Backfill verification failed for live twin {twin.id}@{live_rev}"
                    )
                stats["verified_count"] += 1

    return stats
