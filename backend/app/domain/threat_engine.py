"""Deterministic STRIDE Threat Modeling Engine, Stable Code Registry, Diagram Builder, Diff & What-If Simulator.

Key architectural invariants:
- PostgreSQL is the sole source of truth; operates directly on existing InfraTwin `Model` (components, blueprints, relationships, revisions).
- 100% deterministic without LLM.
- Strict honesty / missing-information rule: missing security property NEVER means confirmed absence of a control -> yields `needs_verification` with explicit `missing_inputs`.
- Zero fabrication: never fabricates vulnerabilities, evidences, or verification test results.
- Preserves distinction between main-graph components (`C001`) and internal blueprint resources (`C001.1`).
"""
from __future__ import annotations

import hashlib
import json
from collections import defaultdict
from types import SimpleNamespace
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.domain.hierarchy import is_internal_node
from app.domain.repository import read_model
from app.domain.schemas import Model
from app.domain.validation import validate_model
from app.domain.vulnerabilities import match_model_vulnerabilities
from app.persistence.models import (
    ComponentDimensionMembership,
    ComponentType,
    ControlDefinition,
    SecurityControlInstance,
    SecurityDiagramCode,
    SecurityEvidence,
    SecurityRecommendation,
    SecurityVerificationTest,
    SecurityZone,
    Snapshot,
    ThreatAssessment,
    ThreatDefinition,
    ThreatFinding,
    ThreatRule,
    TrustBoundary,
    Twin,
    utcnow,
)
from app.registry.security_loader import get_active_catalog_meta

ENGINE_VERSION = "1.0.0"

STRIDE_LABELS: dict[str, str] = {
    "S": "Spoofing (Podszywanie się)",
    "T": "Tampering (Manipulacja)",
    "R": "Repudiation (Wyparcie się)",
    "I": "Information Disclosure (Ujawnienie informacji)",
    "D": "Denial of Service (Odmowa usługi)",
    "E": "Elevation of Privilege (Eskalacja uprawnień)",
}

STATUS_LABELS: dict[str, str] = {
    "confirmed": "Potwierdzone ustalenie",
    "needs_verification": "Wymaga weryfikacji",
    "potential": "Zagrożenie potencjalne",
    "mitigated": "Ograniczone zabezpieczeniami",
    "accepted_risk": "Zaakceptowane ryzyko",
}

BOUNDARY_META: dict[str, tuple[str, str]] = {
    "internet_dmz": ("Strefa Publiczna / DMZ", "public_dmz"),
    "app_internal": ("Strefa Aplikacyjna Wewnętrzna", "app_internal"),
    "data_restricted": ("Strefa Danych Wrażliwych", "data_restricted"),
    "management": ("Strefa Zarządzania i Bezpieczeństwa", "management"),
}

SENSITIVE_DATA_CLASSES = {
    "pii_rodo",
    "financial_pci",
    "health_phi",
    "secrets_keys",
    "confidential",
    "classified",
    "restricted",
}

SENSITIVE_REGULATORY_REGIMES = {
    "rodo_gdpr",
    "rodo_nis2",
    "nis2",
    "pci_dss",
    "dora",
    "ksc_pl",
}

SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
STATUS_ORDER = {"confirmed": 0, "needs_verification": 1, "potential": 2, "accepted_risk": 3, "mitigated": 4}


def risk_to_severity(score: float) -> str:
    if score >= 16.0:
        return "CRITICAL"
    if score >= 10.0:
        return "HIGH"
    if score >= 5.0:
        return "MEDIUM"
    return "LOW"


def _extract_enabled_function_keys(rprops: dict[str, Any] | None) -> set[str]:
    """Extract active relationship function keys supporting both dict objects and legacy string items."""
    return _extract_active_function_keys(rprops, blocking_waf_only=False)


def _evaluate_relation_prop_in(rprops: dict[str, Any], spec: dict[str, Any]) -> tuple[str | None, str]:
    """Evaluate a relation property membership signal (`relation_prop_in` / item of `relation_props_in`)."""
    field = str(spec.get("field") or "").strip()
    if not field:
        return None, ""
    raw = rprops.get(field)
    if raw is None or (isinstance(raw, str) and not raw.strip()):
        return None, ""
    val = str(raw).strip().lower()
    impl_vals = {str(v).strip().lower() for v in (spec.get("implemented_values") or [])}
    miss_vals = {str(v).strip().lower() for v in (spec.get("missing_values") or [])}
    if val in impl_vals:
        return "implemented", f"Właściwość relacji {field}={val}."
    if val in miss_vals:
        return "missing", f"Właściwość relacji {field}={val}."
    return None, ""


def _load_assessment_model(db: Session, twin: Twin, assessment: ThreatAssessment) -> Model:
    """Load the model pinned to an assessment's snapshot when present, otherwise the current twin model."""
    if assessment.snapshot_id:
        snap = db.get(Snapshot, assessment.snapshot_id)
        if snap and snap.twin_id == twin.id:
            return Model.model_validate(snap.model)
    return read_model(db, twin.id)


def _is_exposed_public(comp) -> bool:
    p = comp.properties or {}
    return bool(p.get("exposed_public") is True or str(p.get("network_zone") or "") in ("public_dmz", "dmz", "internet"))


def _is_sensitive_component(comp, ctype: ComponentType | None) -> bool:
    p = comp.properties or {}
    dc = str(p.get("data_classification") or "").strip().lower()
    if dc in SENSITIVE_DATA_CLASSES:
        return True
    if str(p.get("regulatory_regime") or "").strip().lower() in SENSITIVE_REGULATORY_REGIMES:
        return True
    if ctype and ctype.category in ("Database", "Identity & IAM"):
        return True
    if comp.type_key in ("pg_database", "pg_table", "pg_schema", "hashicorp_vault"):
        return True
    return False


# ================= Stable Diagram Codes (C001 / C001.1 / T001 / TB01 / K001 / R001) =================


def ensure_diagram_code(
    db: Session,
    twin_id: str,
    entity_kind: str,
    stable_key: str,
    prefix: str,
    width: int = 3,
    parent_code: str | None = None,
) -> str:
    """Return existing stable code or deterministically allocate the next monotonic code without shifting prior ones."""
    existing = db.get(SecurityDiagramCode, (twin_id, entity_kind, stable_key))
    if existing:
        return existing.code

    if entity_kind == "internal_resource" and parent_code:
        # Allocate `<parent_code>.<n>` monotonically per parent
        like_pat = f"{parent_code}.%"
        max_seq = (
            db.scalar(
                select(func.max(SecurityDiagramCode.seq_num)).where(
                    SecurityDiagramCode.twin_id == twin_id,
                    SecurityDiagramCode.entity_kind == entity_kind,
                    SecurityDiagramCode.code.like(like_pat),
                )
            )
            or 0
        )
        next_seq = int(max_seq) + 1
        code = f"{parent_code}.{next_seq}"
    else:
        max_seq = (
            db.scalar(
                select(func.max(SecurityDiagramCode.seq_num)).where(
                    SecurityDiagramCode.twin_id == twin_id,
                    SecurityDiagramCode.entity_kind == entity_kind,
                )
            )
            or 0
        )
        next_seq = int(max_seq) + 1
        code = f"{prefix}{next_seq:0{width}d}"

    db.add(
        SecurityDiagramCode(
            twin_id=twin_id,
            entity_kind=entity_kind,
            stable_key=stable_key,
            code=code,
            seq_num=next_seq,
        )
    )
    db.flush()
    return code


def assign_component_codes(
    db: Session,
    twin_id: str,
    model: Model,
    types: dict[tuple[str, int], ComponentType],
    *,
    persist: bool = True,
) -> dict[str, str]:
    """Ensure every main component has C001.. and every internal blueprint resource has C001.1..

    When `persist=False` (read-only GET or snapshot evaluation), existing codes are reused and any
    unregistered component receives a deterministic in-memory code without mutating the database.
    """
    codes: dict[str, str] = {}
    main_comps = sorted(
        [c for c in model.components if not is_internal_node(c, types)],
        key=lambda c: (c.name.lower(), c.id),
    )
    internal_comps = sorted(
        [c for c in model.components if is_internal_node(c, types)],
        key=lambda c: (c.parent_id or "", c.name.lower(), c.id),
    )

    # Single upfront batch SELECT eliminates 3N query + N flush N+1 loop for both persist=False and persist=True (INFRA-386)
    existing_rows = list(
        db.scalars(
            select(SecurityDiagramCode).where(
                SecurityDiagramCode.twin_id == twin_id,
                SecurityDiagramCode.entity_kind.in_(["component", "internal_resource"]),
            )
        )
    )
    existing_map = {(r.entity_kind, r.stable_key): r.code for r in existing_rows}
    next_comp_seq = max((int(r.seq_num) for r in existing_rows if r.entity_kind == "component"), default=0)
    next_internal_seq = max((int(r.seq_num) for r in existing_rows if r.entity_kind == "internal_resource"), default=0)
    per_parent_seq: dict[str, int] = defaultdict(int)
    for r in existing_rows:
        if r.entity_kind == "internal_resource" and "." in r.code:
            parent_part = r.code.rsplit(".", 1)[0]
            per_parent_seq[parent_part] = max(per_parent_seq[parent_part], int(r.seq_num))

    new_rows: list[SecurityDiagramCode] = []

    for c in main_comps:
        existing_code = existing_map.get(("component", c.id))
        if existing_code:
            codes[c.id] = existing_code
        else:
            next_comp_seq += 1
            code = f"C{next_comp_seq:03d}"
            codes[c.id] = code
            if persist:
                new_rows.append(
                    SecurityDiagramCode(
                        twin_id=twin_id,
                        entity_kind="component",
                        stable_key=c.id,
                        code=code,
                        seq_num=next_comp_seq,
                    )
                )

    by_id = {x.id: x for x in model.components}
    for c in internal_comps:
        existing_code = existing_map.get(("internal_resource", c.id))
        if existing_code:
            codes[c.id] = existing_code
            continue
        pcode = codes.get(c.parent_id or "")
        if not pcode and c.parent_id:
            # Resolve root ancestor code if multi-level blueprint hierarchy
            cur = by_id.get(c.parent_id)
            seen = set()
            while cur and cur.id not in seen:
                seen.add(cur.id)
                if cur.id in codes:
                    pcode = codes[cur.id]
                    break
                cur = by_id.get(cur.parent_id) if cur.parent_id else None
        if pcode:
            per_parent_seq[pcode] += 1
            seq_val = per_parent_seq[pcode]
            code = f"{pcode}.{seq_val}"
            # Keep global internal_resource seq monotonic if non-parented internal resources also exist
            next_internal_seq = max(next_internal_seq, seq_val)
        else:
            next_internal_seq += 1
            seq_val = next_internal_seq
            code = f"B{seq_val:03d}"
        codes[c.id] = code
        if persist:
            new_rows.append(
                SecurityDiagramCode(
                    twin_id=twin_id,
                    entity_kind="internal_resource",
                    stable_key=c.id,
                    code=code,
                    seq_num=seq_val,
                )
            )

    if persist and new_rows:
        db.add_all(new_rows)
        db.flush()

    return codes


# ================= Trust Boundaries Derivation =================


def _classify_component_boundary_type(comp, ctype: ComponentType | None, root_by_id: dict[str, Any]) -> str:
    # Internal blueprint resources inherit their parent's trust boundary unless explicitly configured
    target = comp
    if comp.parent_id and comp.parent_id in root_by_id:
        p_zone = (comp.properties or {}).get("network_zone")
        if not p_zone and comp.properties.get("exposed_public") is not True:
            target = root_by_id[comp.parent_id]

    p = target.properties or {}
    zone = str(p.get("network_zone") or "").strip().lower()
    if p.get("exposed_public") is True or zone in ("public_dmz", "dmz", "internet", "public"):
        return "internet_dmz"
    if zone in ("data_restricted", "data", "restricted", "db_private"):
        return "data_restricted"
    if zone in ("management", "mgmt", "ops", "admin"):
        return "management"
    if zone in ("app_internal", "internal", "private", "app"):
        return "app_internal"

    cat = ctype.category if ctype else ""
    if cat in ("Database", "Storage", "Cache", "Identity & IAM"):
        return "data_restricted"
    if cat in ("Observability", "Security", "DevOps & CI/CD"):
        return "management"
    return "app_internal"


def sync_auto_trust_boundaries(
    db: Session,
    twin_id: str,
    model: Model,
    types: dict[tuple[str, int], ComponentType],
    *,
    persist: bool = True,
) -> list[TrustBoundary]:
    """Derive deterministic trust boundaries from network zones/categories while preserving user-defined ones.

    When `persist=False` (snapshot evaluation or read-only inspection), returns detached in-memory
    `TrustBoundary` instances without modifying live twin rows in PostgreSQL.
    """
    existing = list(db.scalars(select(TrustBoundary).where(TrustBoundary.twin_id == twin_id).order_by(TrustBoundary.code)))
    manual_boundaries = [b for b in existing if not b.auto_derived]
    auto_by_type = {b.boundary_type: b for b in existing if b.auto_derived}

    manual_assigned: set[str] = set()
    for b in manual_boundaries:
        for cid in b.member_component_ids or []:
            manual_assigned.add(cid)

    by_id = {c.id: c for c in model.components}
    root_by_id: dict[str, Any] = {}
    for c in model.components:
        cur = c
        seen = set()
        while cur.parent_id and cur.parent_id in by_id and cur.parent_id not in seen:
            seen.add(cur.id)
            cur = by_id[cur.parent_id]
        root_by_id[c.id] = cur

    # Optional explicit SecurityZone declarations mapped by durable component_uid (DOM-03, INFRA-194).
    # Unverified or disputed zones MUST NOT enforce isolation boundaries; equal-rank conflicts stay ambiguous (unknown).
    _isolation_rank = {"verified_by_evidence": 2, "declared": 1}
    _assertion_rank = {"verified": 3, "observed": 2, "declared": 1}
    declared_zone_btype_by_uid: dict[str, str] = {}
    twin_row = db.get(Twin, twin_id)
    if twin_row is not None:
        zone_rows = db.execute(
            select(
                ComponentDimensionMembership.component_uid,
                ComponentDimensionMembership.assertion_status,
                SecurityZone.trust_boundary_type,
                SecurityZone.isolation_status,
            )
            .join(SecurityZone, SecurityZone.id == ComponentDimensionMembership.dimension_id)
            .where(
                ComponentDimensionMembership.project_id == twin_row.project_id,
                ComponentDimensionMembership.dimension_kind == "security_zone",
                SecurityZone.project_id == twin_row.project_id,
            )
        ).all()
        candidates_by_uid: dict[str, list[tuple[tuple[int, int], str]]] = defaultdict(list)
        for cuid, assertion_status, tb_type, isolation_status in zone_rows:
            iso_rank = _isolation_rank.get(isolation_status, 0)
            if iso_rank == 0 or tb_type not in BOUNDARY_META:
                continue
            ass_rank = _assertion_rank.get(assertion_status, 0)
            candidates_by_uid[cuid].append(((iso_rank, ass_rank), tb_type))
        for cuid, candidates in candidates_by_uid.items():
            best_rank = max(rank for rank, _ in candidates)
            top_types = {tb_type for rank, tb_type in candidates if rank == best_rank}
            if len(top_types) == 1:
                declared_zone_btype_by_uid[cuid] = next(iter(top_types))

    grouped: dict[str, list[str]] = defaultdict(list)
    for c in sorted(model.components, key=lambda x: x.id):
        if c.id in manual_assigned:
            continue
        ct = types.get((c.type_key, c.type_version))
        if ct and ct.category == "Business":
            continue
        p = c.properties or {}
        has_explicit_zone = bool(str(p.get("network_zone") or "").strip()) or p.get("exposed_public") is True
        if not has_explicit_zone and c.component_uid and c.component_uid in declared_zone_btype_by_uid:
            btype = declared_zone_btype_by_uid[c.component_uid]
        else:
            btype = _classify_component_boundary_type(c, ct, root_by_id)
        grouped[btype].append(c.id)

    now = utcnow()
    active_auto: list[TrustBoundary] = []
    if not persist:
        existing_tb_codes = {
            r.stable_key: r.code
            for r in db.scalars(
                select(SecurityDiagramCode).where(
                    SecurityDiagramCode.twin_id == twin_id,
                    SecurityDiagramCode.entity_kind == "trust_boundary",
                )
            )
        }
        next_tb_seq = len(existing_tb_codes)
        for btype in ("internet_dmz", "app_internal", "data_restricted", "management"):
            members = grouped.get(btype, [])
            if not members:
                continue
            existing_row = auto_by_type.get(btype)
            name, zone_key = BOUNDARY_META[btype]
            if existing_row:
                code = existing_row.code
                bid = existing_row.id
            else:
                code = existing_tb_codes.get(f"auto::{btype}")
                if not code:
                    next_tb_seq += 1
                    code = f"TB{next_tb_seq:02d}"
                bid = f"snap-tb-{btype}"[:36]
            active_auto.append(
                TrustBoundary(
                    id=bid,
                    twin_id=twin_id,
                    code=code,
                    name=name,
                    boundary_type=btype,
                    zone_key=zone_key,
                    member_component_ids=members,
                    description=f"Automatycznie wyznaczona granica zaufania ({zone_key}) na podstawie stref sieciowych i ról komponentów.",
                    auto_derived=True,
                    updated_at=now,
                )
            )
        return sorted([*manual_boundaries, *active_auto], key=lambda b: b.code)

    # Batch-load trust_boundary codes once instead of per-boundary ensure_diagram_code queries (INFRA-386)
    missing_auto_btypes = [
        btype
        for btype in ("internet_dmz", "app_internal", "data_restricted", "management")
        if grouped.get(btype) and not auto_by_type.get(btype)
    ]
    existing_tb_map: dict[str, str] = {}
    next_tb_seq = 0
    if missing_auto_btypes:
        tb_code_rows = list(
            db.scalars(
                select(SecurityDiagramCode).where(
                    SecurityDiagramCode.twin_id == twin_id,
                    SecurityDiagramCode.entity_kind == "trust_boundary",
                )
            )
        )
        existing_tb_map = {r.stable_key: r.code for r in tb_code_rows}
        next_tb_seq = max((int(r.seq_num) for r in tb_code_rows), default=0)

    new_tb_code_rows: list[SecurityDiagramCode] = []
    for btype in ("internet_dmz", "app_internal", "data_restricted", "management"):
        members = grouped.get(btype, [])
        row = auto_by_type.get(btype)
        if not members:
            if row:
                db.delete(row)
            continue
        name, zone_key = BOUNDARY_META[btype]
        if not row:
            stable_key = f"auto::{btype}"
            code = existing_tb_map.get(stable_key)
            if not code:
                next_tb_seq += 1
                code = f"TB{next_tb_seq:02d}"
                existing_tb_map[stable_key] = code
                new_tb_code_rows.append(
                    SecurityDiagramCode(
                        twin_id=twin_id,
                        entity_kind="trust_boundary",
                        stable_key=stable_key,
                        code=code,
                        seq_num=next_tb_seq,
                    )
                )
            row = TrustBoundary(
                twin_id=twin_id,
                code=code,
                name=name,
                boundary_type=btype,
                zone_key=zone_key,
                member_component_ids=members,
                description=f"Automatycznie wyznaczona granica zaufania ({zone_key}) na podstawie stref sieciowych i ról komponentów.",
                auto_derived=True,
                updated_at=now,
            )
            db.add(row)
        else:
            if row.member_component_ids != members:
                row.member_component_ids = members
                row.updated_at = now
        active_auto.append(row)

    if new_tb_code_rows:
        db.add_all(new_tb_code_rows)
    db.flush()
    all_boundaries = sorted([*manual_boundaries, *active_auto], key=lambda b: b.code)
    return all_boundaries


# ================= Effective Security Controls (Model + Relationships + Manual) =================


_BLOCKING_INSPECTION_MODES = frozenset({"block_prevention", "block", "prevent", "enforce"})
_NON_PREVENTIVE_CONTROL_TYPES = frozenset({"detective", "recovery", "deterrent"})
_NON_SECURITY_PROVIDER_EDGES = frozenset({"HOSTED_ON", "LOCATED_IN", "DEPENDS_ON_POWER", "DEPLOYED_IN", "CONTAINS"})
_WAF_PROVIDER_TYPES = frozenset({"waf", "waf_basic", "cloudflare_waf"})
_HTTP_WAF_TARGET_TYPES = frozenset(
    {
        "nginx",
        "caddy",
        "haproxy",
        "load_balancer",
        "apache_httpd",
        "traefik",
        "kong_gateway",
        "proxy_basic",
        "fastapi",
        "backend",
        "app_basic",
        "spring_boot",
        "django_app",
        "dotnet_api",
        "frontend",
        "react",
        "nextjs",
        "api_gateway",
        "microservice",
        "wordpress",
        "magento_shop",
        "jira_confluence",
        "metabase_bi",
        "grafana",
        "gitlab",
        "jenkins",
        "k8s_ingress",
        "k8s_service",
        "waf",
        "waf_basic",
        "cloudflare_waf",
    }
)


def _extract_active_function_keys(
    rprops: dict[str, Any] | None,
    *,
    blocking_waf_only: bool = False,
) -> set[str]:
    """Safely extract active function keys from list[dict] or list[str] relationship `functions`."""
    raw = (rprops or {}).get("functions")
    if not isinstance(raw, list):
        return set()
    keys: set[str] = set()
    for item in raw:
        if isinstance(item, str):
            val = item.strip()
            if val:
                keys.add(val)
        elif isinstance(item, dict):
            if item.get("enabled") is False:
                continue
            raw_key = item.get("key") if "key" in item else item.get("name")
            fkey = str(raw_key or "").strip()
            if not fkey:
                continue
            if blocking_waf_only and fkey == "owasp_waf_filter":
                fparams = item.get("params") if isinstance(item.get("params"), dict) else {}
                mode = str(fparams.get("mode", "block")).strip().lower()
                if mode not in _BLOCKING_INSPECTION_MODES:
                    continue
            keys.add(fkey)
    return keys


def build_control_verification_maps(
    db: Session,
    twin_id: str,
) -> tuple[dict[str, int], dict[str, int], dict[str, int], list[SecurityEvidence], list[SecurityVerificationTest]]:
    """Load SecurityEvidence and SecurityVerificationTest for a twin and aggregate per control_instance_id."""
    evidences = list(
        db.scalars(
            select(SecurityEvidence)
            .where(SecurityEvidence.twin_id == twin_id)
            .order_by(SecurityEvidence.collected_at.desc())
        )
    )
    tests = list(
        db.scalars(
            select(SecurityVerificationTest)
            .where(SecurityVerificationTest.twin_id == twin_id)
            .order_by(SecurityVerificationTest.created_at.desc())
        )
    )
    ev_by_ctrl: dict[str, int] = defaultdict(int)
    for ev in evidences:
        if ev.control_instance_id:
            ev_by_ctrl[ev.control_instance_id] += 1
    passed_by_ctrl: dict[str, int] = defaultdict(int)
    failed_by_ctrl: dict[str, int] = defaultdict(int)
    for t in tests:
        if t.control_instance_id:
            if t.status == "passed":
                passed_by_ctrl[t.control_instance_id] += 1
            elif t.status == "failed":
                failed_by_ctrl[t.control_instance_id] += 1
    return ev_by_ctrl, passed_by_ctrl, failed_by_ctrl, evidences, tests


def compute_effective_control_state(
    base_status: str,
    base_effectiveness: float,
    inst_id: str | None,
    ev_by_ctrl: dict[str, int],
    passed_by_ctrl: dict[str, int],
    failed_by_ctrl: dict[str, int],
) -> dict[str, Any]:
    """Compute effective runtime control status/effectiveness and verification metadata without mutating DB."""
    ev_cnt = ev_by_ctrl.get(inst_id, 0) if inst_id else 0
    passed_cnt = passed_by_ctrl.get(inst_id, 0) if inst_id else 0
    failed_cnt = failed_by_ctrl.get(inst_id, 0) if inst_id else 0
    if failed_cnt > 0:
        ver_status = "failed"
        eff_status = "missing"
        eff_val = 0.0
    elif passed_cnt > 0 or ev_cnt > 0:
        ver_status = "verified"
        eff_status = base_status
        eff_val = float(base_effectiveness)
    else:
        ver_status = "unverified"
        eff_status = base_status
        eff_val = float(base_effectiveness)
    return {
        "status": eff_status,
        "effectiveness": eff_val,
        "verification_status": ver_status,
        "evidence_count": ev_cnt,
        "passed_test_count": passed_cnt,
        "failed_test_count": failed_cnt,
    }


def effective_control_projection_items(
    db: Session,
    twin_id: str,
    rows: list[SecurityControlInstance],
) -> list[SimpleNamespace]:
    """Build non-mutating control projection objects with verification-adjusted status/effectiveness."""
    ev_by_ctrl, passed_by_ctrl, failed_by_ctrl, _, _ = build_control_verification_maps(db, twin_id)
    out: list[SimpleNamespace] = []
    for ci in rows:
        eff = compute_effective_control_state(
            ci.status,
            float(ci.effectiveness),
            ci.id,
            ev_by_ctrl,
            passed_by_ctrl,
            failed_by_ctrl,
        )
        out.append(
            SimpleNamespace(
                id=ci.id,
                code=ci.code,
                control_id=ci.control_id,
                scope_kind=ci.scope_kind,
                target_id=ci.target_id,
                status=eff["status"],
                effectiveness=eff["effectiveness"],
            )
        )
    return out


def _build_control_map(
    db: Session,
    twin_id: str,
    model: Model,
    types: dict[tuple[str, int], ComponentType],
    controls_by_id: dict[str, ControlDefinition],
    vuln_scan: dict[str, Any],
    persist_auto: bool = True,
    control_overrides: list[dict[str, Any]] | None = None,
) -> tuple[list[dict[str, Any]], dict[tuple[str, str], list[dict[str, Any]]]]:
    """Compute effective security control instances across components, relationships, boundaries, and twin.

    Strict rule: missing property -> `unknown`, NEVER `missing`.
    Manual/discovery DB records take precedence over auto-inferred controls.
    """
    existing_rows = list(
        db.scalars(
            select(SecurityControlInstance)
            .where(SecurityControlInstance.twin_id == twin_id)
            .order_by(SecurityControlInstance.code)
        )
    )
    manual_rows = [r for r in existing_rows if r.source in ("manual", "discovery")]
    auto_rows = {
        (r.control_id, r.scope_kind, r.target_id or ""): r
        for r in existing_rows
        if r.source not in ("manual", "discovery")
    }

    manual_keys = {(r.control_id, r.scope_kind, r.target_id or "") for r in manual_rows}

    nodes_by_id = {c.id: c for c in model.components}
    misconfig_by_comp: dict[str, list[dict]] = defaultdict(list)
    for m in vuln_scan.get("misconfigurations") or []:
        misconfig_by_comp[m["component_id"]].append(m)

    # Neighbor adjacency by relationship type
    neighbors_out: dict[str, list[tuple[str, str, dict]]] = defaultdict(list)
    neighbors_in: dict[str, list[tuple[str, str, dict]]] = defaultdict(list)
    for rel in model.relationships:
        neighbors_out[rel.source].append((rel.type_key, rel.target, rel.properties or {}))
        neighbors_in[rel.target].append((rel.type_key, rel.source, rel.properties or {}))

    arch_categories = {
        types[(c.type_key, c.type_version)].category
        for c in model.components
        if (c.type_key, c.type_version) in types
    }
    arch_type_keys = {c.type_key for c in model.components}

    # Load SecurityEvidence & SecurityVerificationTest via shared helper (never mutates persisted DB rows!)
    ev_by_ctrl, passed_by_ctrl, failed_by_ctrl, _, _ = build_control_verification_maps(db, twin_id)

    def _apply_verification_metadata(item_dict: dict[str, Any], inst_id: str | None) -> dict[str, Any]:
        eff = compute_effective_control_state(
            str(item_dict["status"]),
            float(item_dict["effectiveness"]),
            inst_id,
            ev_by_ctrl,
            passed_by_ctrl,
            failed_by_ctrl,
        )
        item_dict.update(eff)
        return item_dict

    def _connected_neighbors_of(
        provider_ids: set[str],
        ctrl_id: str,
        cdef: ControlDefinition,
    ) -> set[str]:
        connected: set[str] = set()
        gateway_only_rels = {"ROUTES_TO", "PROTECTED_BY", "CALLS_API", "PROXY_TO"}
        for pid in provider_ids:
            for rk, nbr_id, rp in neighbors_out.get(pid, ()):
                if nbr_id not in nodes_by_id or nbr_id in provider_ids:
                    continue
                if rk in _NON_SECURITY_PROVIDER_EDGES:
                    continue
                if ctrl_id == "CTL-EDGE-GATEWAY" and rk not in gateway_only_rels:
                    continue
                if (
                    rk == "PROTECTED_BY"
                    and cdef.control_type == "preventive"
                    and str((rp or {}).get("inspection_mode") or "").strip().lower()
                    not in _BLOCKING_INSPECTION_MODES
                ):
                    continue
                connected.add(nbr_id)
            for rk, nbr_id, rp in neighbors_in.get(pid, ()):
                if nbr_id not in nodes_by_id or nbr_id in provider_ids:
                    continue
                if rk in _NON_SECURITY_PROVIDER_EDGES:
                    continue
                if ctrl_id == "CTL-EDGE-GATEWAY" and rk not in gateway_only_rels:
                    continue
                if (
                    rk == "PROTECTED_BY"
                    and cdef.control_type == "preventive"
                    and str((rp or {}).get("inspection_mode") or "").strip().lower()
                    not in _BLOCKING_INSPECTION_MODES
                ):
                    continue
                connected.add(nbr_id)
        return connected

    inferred_specs: list[dict[str, Any]] = []

    def add_inferred(
        ctrl_id: str,
        scope_kind: str,
        target_id: str | None,
        status: str,
        source: str,
        detail: str,
        effectiveness: float = 0.85,
    ) -> None:
        key = (ctrl_id, scope_kind, target_id or "")
        if key in manual_keys:
            return
        inferred_specs.append(
            {
                "control_id": ctrl_id,
                "scope_kind": scope_kind,
                "target_id": target_id,
                "status": status,
                "source": source,
                "source_detail": detail,
                "effectiveness": effectiveness,
            }
        )

    for ctrl_id, cdef in sorted(controls_by_id.items()):
        sig = cdef.property_signals or {}

        # Scoped architecture provider controls (INFRA-101):
        # Unconnected IAM/Vault/Gateway components NEVER create a blanket __TWIN__ control
        # that silently mitigates confirmed findings on unrelated components!
        if sig.get("architecture_has_category"):
            req_cats = set(sig["architecture_has_category"])
            if arch_categories & req_cats:
                provider_ids = {
                    c.id
                    for c in model.components
                    if (c.type_key, c.type_version) in types
                    and types[(c.type_key, c.type_version)].category in req_cats
                }
                for target_cid in sorted(_connected_neighbors_of(provider_ids, ctrl_id, cdef)):
                    add_inferred(
                        ctrl_id,
                        "component",
                        target_cid,
                        "implemented",
                        "model_property",
                        f"Polaczenie z komponentem kategorii {', '.join(sorted(arch_categories & req_cats))}.",
                        0.85,
                    )
        if sig.get("architecture_has_type_keys"):
            req_tks = set(sig["architecture_has_type_keys"])
            if arch_type_keys & req_tks:
                provider_ids = {c.id for c in model.components if c.type_key in req_tks}
                for target_cid in sorted(_connected_neighbors_of(provider_ids, ctrl_id, cdef)):
                    add_inferred(
                        ctrl_id,
                        "component",
                        target_cid,
                        "implemented",
                        "model_property",
                        f"Polaczenie z komponentem typu {', '.join(sorted(arch_type_keys & req_tks))}.",
                        0.85,
                    )

        # Component-level signals
        for comp in model.components:
            props = comp.properties or {}
            detected_status: str | None = None
            detected_source = "model_property"
            detected_detail = ""

            # 1) Direct boolean property signal (True -> implemented, False -> missing, None -> unknown/skip)
            bprop = sig.get("component_bool_prop")
            if bprop and bprop in props and props[bprop] is not None:
                if props[bprop] is True:
                    detected_status = "implemented"
                    detected_detail = f"Właściwość komponentu {bprop}=true."
                elif props[bprop] is False:
                    detected_status = "missing"
                    detected_detail = f"Właściwość komponentu {bprop}=false."

            # 2) Inverted boolean property (e.g. privileged=false or superuser=false -> implemented)
            bfprop = sig.get("component_bool_false_prop")
            if bfprop and bfprop in props and props[bfprop] is not None:
                if props[bfprop] is False:
                    detected_status = "implemented"
                    detected_detail = f"Właściwość komponentu {bfprop}=false."
                elif props[bfprop] is True:
                    detected_status = "missing"
                    detected_detail = f"Właściwość komponentu {bfprop}=true (stan niebezpieczny)."

            # 3) Minimum numeric property (e.g. replica_count >= 2)
            mprop = sig.get("component_min_prop")
            if isinstance(mprop, dict):
                f = mprop.get("field")
                mv = mprop.get("min_value", 2)
                if f and props.get(f) is not None:
                    try:
                        val = float(props[f])
                        if val >= float(mv):
                            detected_status = "implemented"
                            detected_detail = f"{f}={props[f]} (>= {mv})."
                        else:
                            detected_status = "missing"
                            detected_detail = f"{f}={props[f]} (< {mv})."
                    except (TypeError, ValueError):
                        pass

            # 4) Equality property (e.g. patch_level == up_to_date)
            eqprop = sig.get("component_eq_prop")
            if isinstance(eqprop, dict):
                f = eqprop.get("field")
                v = eqprop.get("value")
                if f and props.get(f) is not None:
                    if str(props[f]) == str(v):
                        detected_status = "implemented"
                        detected_detail = f"{f}={props[f]}."
                    else:
                        detected_status = "missing"
                        detected_detail = f"{f}={props[f]} (oczekiwano {v})."

            # 5) Neighbor relationship signals (PROTECTED_BY WAF/FW, MONITORED_BY SIEM, BACKED_UP_BY Backup)
            n_rels = set(sig.get("neighbor_rel_types") or [])
            n_tks = set(sig.get("neighbor_type_keys") or [])
            if n_rels:
                matched_neighbors: list[str] = []
                for rtype, nbr_id, rprops in neighbors_out.get(comp.id, []):
                    if rtype in n_rels:
                        insp_mode = str((rprops or {}).get("inspection_mode") or "").strip().lower()
                        if (
                            rtype == "PROTECTED_BY"
                            and cdef.control_type == "preventive"
                            and insp_mode not in _BLOCKING_INSPECTION_MODES
                        ):
                            continue
                        nbr = nodes_by_id.get(nbr_id)
                        if not nbr or (n_tks and nbr.type_key not in n_tks):
                            continue
                        if (
                            (ctrl_id == "CTL-WAF-EDGE" or nbr.type_key in _WAF_PROVIDER_TYPES)
                            and comp.type_key not in _HTTP_WAF_TARGET_TYPES
                        ):
                            continue
                        matched_neighbors.append(f"{nbr.name} ({rtype})")
                if matched_neighbors:
                    detected_status = "implemented"
                    detected_source = "relationship_function"
                    detected_detail = f"Powiązane zabezpieczenie: {', '.join(matched_neighbors)}."

            # 6) Incoming/outgoing relationship function signals (e.g. owasp_waf_filter, mtls_enforcer)
            rel_funcs = set(sig.get("relation_functions") or [])
            if rel_funcs and detected_status != "implemented":
                for _, _, rprops in [*neighbors_in.get(comp.id, []), *neighbors_out.get(comp.id, [])]:
                    funcs = _extract_active_function_keys(
                        rprops, blocking_waf_only=(cdef.control_type == "preventive")
                    )
                    hit = funcs & rel_funcs
                    if hit:
                        if "owasp_waf_filter" in hit and comp.type_key not in _HTTP_WAF_TARGET_TYPES:
                            hit = hit - {"owasp_waf_filter"}
                        if hit:
                            detected_status = "implemented"
                            detected_source = "relationship_function"
                            detected_detail = f"Aktywna funkcja relacji: {', '.join(sorted(hit))}."
                            break

            # 7) No active misconfigs
            if sig.get("no_active_misconfigs") and comp.id in misconfig_by_comp:
                detected_status = "missing"
                detected_detail = f"Wykryto {len(misconfig_by_comp[comp.id])} błędów konfiguracyjnych."

            if detected_status:
                add_inferred(ctrl_id, "component", comp.id, detected_status, detected_source, detected_detail)

        # Relationship-level signals
        rel_bprop = sig.get("relation_bool_prop")
        rel_prop_specs: list[dict[str, Any]] = []
        if isinstance(sig.get("relation_prop_in"), dict):
            rel_prop_specs.append(sig["relation_prop_in"])
        if isinstance(sig.get("relation_props_in"), list):
            rel_prop_specs.extend(s for s in sig["relation_props_in"] if isinstance(s, dict))
        rel_funcs = set(sig.get("relation_functions") or [])
        if rel_bprop or rel_prop_specs or rel_funcs:
            for rel in model.relationships:
                rprops = rel.properties or {}
                rstatus: str | None = None
                rdetail = ""
                rsrc = "relationship_function"
                funcs = _extract_active_function_keys(
                    rprops, blocking_waf_only=(cdef.control_type == "preventive")
                )
                if rel_funcs and (funcs & rel_funcs):
                    rstatus = "implemented"
                    rdetail = f"Funkcje relacji: {', '.join(sorted(funcs & rel_funcs))}."
                elif rel_prop_specs:
                    for spec in rel_prop_specs:
                        st_in, det_in = _evaluate_relation_prop_in(rprops, spec)
                        if st_in == "implemented":
                            rstatus = "implemented"
                            rsrc = "model_property"
                            rdetail = det_in
                            break
                        if st_in == "missing" and rstatus is None:
                            rstatus = "missing"
                            rsrc = "model_property"
                            rdetail = det_in
                if rstatus is None and rel_bprop and rprops.get(rel_bprop) is True:
                    rstatus = "implemented"
                    rsrc = "model_property"
                    rdetail = f"Właściwość relacji {rel_bprop}=true."
                elif rstatus is None and rel_bprop and rprops.get(rel_bprop) is False:
                    rstatus = "missing"
                    rsrc = "model_property"
                    rdetail = f"Właściwość relacji {rel_bprop}=false."
                if rstatus:
                    add_inferred(ctrl_id, "relationship", rel.id, rstatus, rsrc, rdetail)

    effective_list: list[dict[str, Any]] = []
    now = utcnow()
    seen_auto_keys: set[tuple[str, str, str]] = set()

    # Include manual/discovery rows first
    for row in manual_rows:
        cdef = controls_by_id.get(row.control_id)
        effective_list.append(
            _apply_verification_metadata(
                {
                    "id": row.id,
                    "code": row.code,
                    "control_id": row.control_id,
                    "control_title": cdef.title if cdef else row.control_id,
                    "control_type": cdef.control_type if cdef else "preventive",
                    "layer": cdef.layer if cdef else "application",
                    "risk_reduction_weight": float(cdef.risk_reduction_weight) if cdef else 0.35,
                    "scope_kind": row.scope_kind,
                    "target_id": row.target_id,
                    "status": row.status,
                    "source": row.source,
                    "source_detail": row.source_detail,
                    "effectiveness": float(row.effectiveness),
                    "notes": row.notes,
                    "updated_at": row.updated_at.isoformat() if row.updated_at else None,
                },
                row.id,
            )
        )

    # Persist or emit inferred auto rows
    for spec in inferred_specs:
        key = (spec["control_id"], spec["scope_kind"], spec["target_id"] or "")
        if key in seen_auto_keys:
            continue
        seen_auto_keys.add(key)
        cdef = controls_by_id.get(spec["control_id"])
        row = auto_rows.get(key)
        if persist_auto:
            if not row:
                stable_k = f"{spec['control_id']}::{spec['scope_kind']}::{spec['target_id'] or 'twin'}"
                code = ensure_diagram_code(db, twin_id, "control_instance", stable_k, "K", width=3)
                row = SecurityControlInstance(
                    twin_id=twin_id,
                    code=code,
                    control_id=spec["control_id"],
                    scope_kind=spec["scope_kind"],
                    target_id=spec["target_id"],
                    status=spec["status"],
                    source=spec["source"],
                    source_detail=spec["source_detail"],
                    effectiveness=spec["effectiveness"],
                    notes="",
                    updated_at=now,
                )
                db.add(row)
                db.flush()
            else:
                row.status = spec["status"]
                row.source = spec["source"]
                row.source_detail = spec["source_detail"]
                row.effectiveness = spec["effectiveness"]
                row.updated_at = now
            item_id = row.id
            item_code = row.code
        else:
            item_id = row.id if row else f"sim-{spec['control_id']}-{spec['target_id'] or 'twin'}"
            item_code = row.code if row else "K-SIM"

        auto_item = _apply_verification_metadata(
            {
                "id": item_id,
                "code": item_code,
                "control_id": spec["control_id"],
                "control_title": cdef.title if cdef else spec["control_id"],
                "control_type": cdef.control_type if cdef else "preventive",
                "layer": cdef.layer if cdef else "application",
                "risk_reduction_weight": float(cdef.risk_reduction_weight) if cdef else 0.35,
                "scope_kind": spec["scope_kind"],
                "target_id": spec["target_id"],
                "status": spec["status"],
                "source": spec["source"],
                "source_detail": spec["source_detail"],
                "effectiveness": float(spec["effectiveness"]),
                "notes": row.notes if row else "",
                "updated_at": now.isoformat(),
            },
            row.id if row else None,
        )
        effective_list.append(auto_item)

    # Remove stale auto rows no longer matching model
    if persist_auto:
        for key, old_row in auto_rows.items():
            if key not in seen_auto_keys:
                db.delete(old_row)
        db.flush()

    # Apply hypothetical what-if overrides in memory (never persisted)
    if control_overrides:
        override_index: dict[tuple[str, str, str], dict[str, Any]] = {}
        for ov in control_overrides:
            okey = (ov["control_id"], ov.get("scope_kind", "twin"), ov.get("target_id") or "")
            override_index[okey] = ov
        # Replace matching entries or add new simulated entries
        filtered = [
            c
            for c in effective_list
            if (c["control_id"], c["scope_kind"], c["target_id"] or "") not in override_index
        ]
        for okey, ov in override_index.items():
            cdef = controls_by_id.get(ov["control_id"])
            filtered.append(
                {
                    "id": f"whatif-{okey[0]}-{okey[2] or 'twin'}",
                    "code": "K-SIM",
                    "control_id": ov["control_id"],
                    "control_title": cdef.title if cdef else ov["control_id"],
                    "control_type": cdef.control_type if cdef else "preventive",
                    "layer": cdef.layer if cdef else "application",
                    "risk_reduction_weight": float(cdef.risk_reduction_weight) if cdef else 0.40,
                    "scope_kind": ov.get("scope_kind", "twin"),
                    "target_id": ov.get("target_id"),
                    "status": ov.get("status", "implemented"),
                    "source": "what_if_simulation",
                    "source_detail": "Symulacja wdrożenia zabezpieczenia (what-if)",
                    "effectiveness": float(ov.get("effectiveness", 0.9)),
                    "notes": "",
                    "updated_at": now.isoformat(),
                }
            )
        effective_list = filtered

    # Index controls by (control_id, target_key) for O(1) rule lookup
    index: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for item in effective_list:
        tkey = item["target_id"] or "__TWIN__"
        index[(item["control_id"], tkey)].append(item)
        if item["scope_kind"] == "twin":
            index[(item["control_id"], "__TWIN__")].append(item)

    return effective_list, index


def _find_matching_controls(
    control_index: dict[tuple[str, str], list[dict[str, Any]]],
    control_ids: list[str],
    target_ids: list[str],
    boundary_id: str | None = None,
    *,
    scope_kind: str = "component",
) -> list[dict[str, Any]]:
    matched: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()
    lookup_targets = [*target_ids]
    if boundary_id:
        lookup_targets.append(boundary_id)
    lookup_targets.append("__TWIN__")

    for cid in control_ids:
        for t in lookup_targets:
            for item in control_index.get((cid, t), []):
                # Strictly forbid silent auto-inferred __TWIN__ controls from matching component findings (INFRA-101)
                if (
                    t == "__TWIN__"
                    and scope_kind != "architecture_fragment"
                    and item.get("source") not in ("what_if_simulation", "manual")
                ):
                    continue
                k = (item["control_id"], item["scope_kind"], item["target_id"] or "")
                if k in seen:
                    continue
                seen.add(k)
                matched.append(
                    {
                        "control_id": item["control_id"],
                        "code": item["code"],
                        "title": item["control_title"],
                        "control_type": item.get("control_type", "preventive"),
                        "status": item["status"],
                        "source": item["source"],
                        "effectiveness": item["effectiveness"],
                        "risk_reduction_weight": item["risk_reduction_weight"],
                        "scope_kind": item["scope_kind"],
                        "target_id": item["target_id"],
                        "verification_status": item.get("verification_status", "unverified"),
                        "evidence_count": item.get("evidence_count", 0),
                        "passed_test_count": item.get("passed_test_count", 0),
                        "failed_test_count": item.get("failed_test_count", 0),
                    }
                )
    return matched


def _has_effective_mitigating_control(
    matched_controls: list[dict[str, Any]],
    *,
    allow_non_preventive: bool = False,
) -> bool:
    for ctrl in matched_controls:
        if ctrl.get("status") != "implemented":
            continue
        raw_eff = ctrl.get("effectiveness")
        eff = float(raw_eff) if raw_eff is not None else 0.8
        if eff <= 0.0:
            continue
        if not allow_non_preventive and ctrl.get("control_type", "preventive") in _NON_PREVENTIVE_CONTROL_TYPES:
            continue
        return True
    return False


def _compute_residual_risk(
    inherent: float,
    matched_controls: list[dict[str, Any]],
    *,
    allow_non_preventive: bool = False,
) -> tuple[float, bool, bool]:
    """Return (residual_score, has_implemented_mitigation, has_partial_mitigation)."""
    reduction = 0.0
    has_impl = False
    has_part = False
    for ctrl in matched_controls:
        st = ctrl.get("status")
        raw_w = ctrl.get("risk_reduction_weight")
        w = float(raw_w) if raw_w is not None else 0.35
        raw_eff = ctrl.get("effectiveness")
        eff = float(raw_eff) if raw_eff is not None else 0.8
        if eff <= 0.0 or w <= 0.0:
            continue
        if not allow_non_preventive and ctrl.get("control_type", "preventive") in _NON_PREVENTIVE_CONTROL_TYPES:
            continue
        if st == "implemented":
            has_impl = True
            reduction = 1.0 - (1.0 - reduction) * (1.0 - min(0.85, w * eff))
        elif st == "partial":
            has_part = True
            reduction = 1.0 - (1.0 - reduction) * (1.0 - min(0.50, w * eff * 0.5))
    residual = max(1.0, round(inherent * (1.0 - min(0.85, reduction)), 2))
    return residual, has_impl, has_part


def _compute_input_hash(
    model: Model,
    catalog_version: str,
    catalog_checksum: str,
    manual_controls: list[dict[str, Any]],
    manual_boundaries: list[TrustBoundary],
    scope: dict[str, Any],
    evidences: list[SecurityEvidence] | None = None,
    verification_tests: list[SecurityVerificationTest] | None = None,
) -> str:
    payload = {
        "engine_version": ENGINE_VERSION,
        "catalog_version": catalog_version,
        "catalog_checksum": catalog_checksum,
        "scope": scope,
        "components": [
            {
                "id": c.id,
                "name": c.name,
                "type_key": c.type_key,
                "type_version": c.type_version,
                "parent_id": c.parent_id,
                "properties": c.properties,
            }
            for c in sorted(model.components, key=lambda x: x.id)
        ],
        "relationships": [
            {
                "id": r.id,
                "source": r.source,
                "target": r.target,
                "type_key": r.type_key,
                "properties": r.properties,
            }
            for r in sorted(model.relationships, key=lambda x: x.id)
        ],
        "manual_controls": sorted(
            [
                (
                    c["control_id"],
                    c["scope_kind"],
                    c["target_id"] or "",
                    c["status"],
                    c["effectiveness"],
                    c.get("verification_status", "unverified"),
                )
                for c in manual_controls
                if c.get("source") in ("manual", "discovery", "what_if_simulation")
            ]
        ),
        "evidences": sorted(
            [
                (ev.id, ev.control_instance_id or "", ev.finding_id or "", ev.evidence_type or "")
                for ev in (evidences or [])
            ]
        ),
        "verification_tests": sorted(
            [
                (t.id, t.control_instance_id or "", t.finding_id or "", t.status or "")
                for t in (verification_tests or [])
            ]
        ),
        "manual_boundaries": sorted(
            [
                (b.id, b.boundary_type, tuple(sorted(b.member_component_ids or [])))
                for b in manual_boundaries
                if not b.auto_derived
            ]
        ),
    }
    raw = json.dumps(payload, sort_keys=True, ensure_ascii=False, default=str).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


# ================= Core Pure Deterministic Evaluator =================


def evaluate_model_threats(
    db: Session,
    twin_id: str,
    model: Model,
    types: dict[tuple[str, int], ComponentType],
    boundaries: list[TrustBoundary],
    effective_controls: list[dict[str, Any]],
    control_index: dict[tuple[str, str], list[dict[str, Any]]],
    vuln_scan: dict[str, Any],
    threats_by_id: dict[str, ThreatDefinition],
    controls_by_id: dict[str, ControlDefinition],
    rules: list[ThreatRule],
    catalog_meta: dict[str, Any],
    scope: dict[str, Any],
    prev_overrides: dict[str, dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Pure deterministic evaluation of all enabled ThreatRules across all 5 scopes."""
    include_internal = bool(scope.get("include_internal_resources", True))
    allowed_comp_ids: set[str] | None = set(scope["component_ids"]) if scope.get("component_ids") else None
    boundary_filter_id: str | None = scope.get("boundary_id")

    boundary_by_id = {b.id: b for b in boundaries}
    comp_to_boundary: dict[str, TrustBoundary] = {}
    for b in boundaries:
        for cid in b.member_component_ids or []:
            comp_to_boundary[cid] = b

    if boundary_filter_id and boundary_filter_id in boundary_by_id:
        b_members = set(boundary_by_id[boundary_filter_id].member_component_ids or [])
        allowed_comp_ids = b_members if allowed_comp_ids is None else (allowed_comp_ids & b_members)

    nodes_by_id = {c.id: c for c in model.components}
    root_of: dict[str, str] = {}
    for c in model.components:
        cur = c
        seen = set()
        while cur.parent_id and cur.parent_id in nodes_by_id and cur.parent_id not in seen:
            seen.add(cur.id)
            cur = nodes_by_id[cur.parent_id]
        root_of[c.id] = cur.id

    vuln_by_comp = {c["component_id"]: c for c in (vuln_scan.get("components") or [])}
    misconfig_by_comp: dict[str, list[dict]] = defaultdict(list)
    for m in vuln_scan.get("misconfigurations") or []:
        misconfig_by_comp[m["component_id"]].append(m)

    rels_out_by_comp: dict[str, list[Any]] = defaultdict(list)
    rels_in_by_comp: dict[str, list[Any]] = defaultdict(list)
    for r in model.relationships:
        rels_out_by_comp[r.source].append(r)
        rels_in_by_comp[r.target].append(r)

    scoped_components = [
        c
        for c in model.components
        if (include_internal or not is_internal_node(c, types))
        and (allowed_comp_ids is None or c.id in allowed_comp_ids)
    ]
    scoped_comp_ids = {c.id for c in scoped_components}
    scoped_relationships = [
        r for r in model.relationships if r.source in scoped_comp_ids or r.target in scoped_comp_ids
    ]

    cat_ver = catalog_meta.get("version") or "1.0.0"
    findings: list[dict[str, Any]] = []
    prev_overrides = prev_overrides or {}

    def emit_finding(
        rule: ThreatRule,
        threat: ThreatDefinition,
        scope_kind: str,
        target_ref: str,
        status: str,
        likelihood: int,
        impact: int,
        title: str,
        rationale: str,
        evaluated_inputs: dict[str, Any],
        missing_inputs: list[dict[str, Any]],
        matched_controls: list[dict[str, Any]],
        data_sources: list[str],
        target_component_id: str | None = None,
        target_relationship_id: str | None = None,
        target_boundary_id: str | None = None,
        affected_component_ids: list[str] | None = None,
        is_internal_resource: bool = False,
        parent_component_id: str | None = None,
    ) -> None:
        fp = f"{rule.id}::{scope_kind}::{target_ref}"
        like = max(1, min(5, int(likelihood)))
        imp = max(1, min(5, int(impact)))
        inherent = float(like * imp)
        rule_mit_ids = list(rule.mitigating_control_ids or [])
        rule_allows_non_preventive = bool(rule_mit_ids) and all(
            (controls_by_id[mid].control_type in _NON_PREVENTIVE_CONTROL_TYPES)
            for mid in rule_mit_ids
            if mid in controls_by_id
        )
        residual, has_impl, _has_part = _compute_residual_risk(
            inherent, matched_controls, allow_non_preventive=rule_allows_non_preventive
        )

        final_status = status
        has_valid_mitigating_impl = any(
            c.get("status") == "implemented"
            and (float(c["effectiveness"]) if c.get("effectiveness") is not None else 0.8) > 0.0
            and (
                rule_allows_non_preventive
                or c.get("control_type", "preventive") not in _NON_PREVENTIVE_CONTROL_TYPES
            )
            and (
                c.get("scope_kind") != "twin"
                or c.get("source") in ("what_if_simulation", "manual")
                or scope_kind == "architecture_fragment"
            )
            for c in matched_controls
        )
        if has_impl and has_valid_mitigating_impl and final_status in ("confirmed", "potential", "needs_verification"):
            # Only explicit what-if or manual controls with positive effectiveness and compatible class
            # may override an already-confirmed finding; indirect auto-inferred controls NEVER turn
            # confirmed unsafe properties/plaintext flows into mitigated (INFRA-101).
            has_explicit_override = any(
                c.get("status") == "implemented"
                and (float(c["effectiveness"]) if c.get("effectiveness") is not None else 0.8) > 0.0
                and c.get("source") in ("what_if_simulation", "manual")
                and (
                    rule_allows_non_preventive
                    or c.get("control_type", "preventive") not in _NON_PREVENTIVE_CONTROL_TYPES
                )
                for c in matched_controls
            )
            is_confirmed_without_explicit = final_status == "confirmed" and not has_explicit_override
            if (
                rule.trigger_conditions.get("kind")
                not in ("cve_present", "misconfig_present", "always_when_selected", "boundary_dmz_to_data_direct")
                and not is_confirmed_without_explicit
            ):
                final_status = "mitigated"

        triage_note = ""
        triage_by = None
        triage_at = None
        manual_override = False
        if fp in prev_overrides:
            ov = prev_overrides[fp]
            if ov.get("status") in ("accepted_risk", "confirmed", "mitigated", "needs_verification", "potential"):
                final_status = ov["status"]
                triage_note = ov.get("triage_note") or ""
                triage_by = ov.get("triage_updated_by")
                triage_at = ov.get("triage_updated_at")
                manual_override = True

        score_for_sev = residual if final_status == "mitigated" else inherent
        severity = risk_to_severity(score_for_sev)

        findings.append(
            {
                "stable_fingerprint": fp,
                "threat_id": threat.id,
                "rule_id": rule.id,
                "rule_version": rule.version,
                "catalog_version": cat_ver,
                "stride_category": threat.stride_category,
                "scope_kind": scope_kind,
                "target_component_id": target_component_id,
                "target_relationship_id": target_relationship_id,
                "target_boundary_id": target_boundary_id,
                "affected_component_ids": list(dict.fromkeys(affected_component_ids or ([] if not target_component_id else [target_component_id]))),
                "is_internal_resource": is_internal_resource,
                "parent_component_id": parent_component_id,
                "status": final_status,
                "likelihood": like,
                "impact": imp,
                "inherent_risk_score": inherent,
                "residual_risk_score": residual,
                "severity": severity,
                "title": title[:300],
                "rationale": rationale,
                "evaluated_inputs": evaluated_inputs,
                "missing_inputs": missing_inputs,
                "matched_controls": matched_controls,
                "data_sources": list(dict.fromkeys(data_sources)),
                "triage_note": triage_note,
                "triage_updated_by": triage_by,
                "triage_updated_at": triage_at,
                "manual_override": manual_override,
                "recommendation_template": dict(rule.recommendation_template or {}),
                "mitigating_control_ids": list(rule.mitigating_control_ids or []),
            }
        )

    # Sort rules deterministically
    for rule in sorted((r for r in rules if r.enabled), key=lambda x: x.id):
        threat = threats_by_id.get(rule.threat_id)
        if not threat:
            continue
        sel = rule.target_selector or {}
        cond = rule.trigger_conditions or {}
        ckind = str(cond.get("kind") or "")
        mit_ids = list(rule.mitigating_control_ids or [])

        # -------------------- 1. COMPONENT SCOPE --------------------
        if rule.scope_kind == "component":
            for comp in sorted(scoped_components, key=lambda x: x.id):
                ct = types.get((comp.type_key, comp.type_version))
                cat = ct.category if ct else ""
                internal = is_internal_node(comp, types)

                if internal and not sel.get("include_internal", True):
                    continue
                if sel.get("only_internal") and not internal:
                    continue
                if sel.get("exclude_categories") and cat in sel["exclude_categories"]:
                    continue
                if sel.get("exclude_type_keys") and comp.type_key in sel["exclude_type_keys"]:
                    continue

                # Selector matching
                matched_sel = False
                if sel.get("type_keys"):
                    matched_sel = comp.type_key in sel["type_keys"]
                elif internal and sel.get("type_keys_if_internal"):
                    matched_sel = comp.type_key in sel["type_keys_if_internal"]
                elif sel.get("categories") or sel.get("type_keys_extra"):
                    if cat in (sel.get("categories") or []):
                        matched_sel = True
                    if comp.type_key in (sel.get("type_keys_extra") or []):
                        matched_sel = True
                    if sel.get("or_sensitive_data") and _is_sensitive_component(comp, ct):
                        matched_sel = True
                else:
                    matched_sel = True

                if not matched_sel:
                    continue

                ctx_req = sel.get("context_requires") or {}
                if ctx_req.get("exposed_public") is True and not _is_exposed_public(comp):
                    continue

                props = comp.properties or {}
                b = comp_to_boundary.get(comp.id)
                matched_ctrls = _find_matching_controls(
                    control_index, mit_ids, [comp.id, *( [comp.parent_id] if comp.parent_id else [] )], b.id if b else None
                )
                allow_non_prev_rule = bool(mit_ids) and all(
                    (controls_by_id[mid].control_type in _NON_PREVENTIVE_CONTROL_TYPES)
                    for mid in mit_ids
                    if mid in controls_by_id
                )
                has_impl_ctrl = _has_effective_mitigating_control(
                    matched_ctrls, allow_non_preventive=allow_non_prev_rule
                )

                like = rule.likelihood_base
                imp = rule.impact_base
                if _is_exposed_public(comp):
                    like = min(5, like + 1)
                if _is_sensitive_component(comp, ct):
                    imp = min(5, imp + 1)

                sources = ["model_component"]
                if internal:
                    sources.append("blueprint_internal_resource")

                if ckind == "property_check":
                    field = str(cond["field"])
                    unsafe_val = cond["unsafe_equals"]
                    val = props.get(field)
                    eval_in = {
                        "component_id": comp.id,
                        "component_name": comp.name,
                        "type_key": comp.type_key,
                        "is_internal": internal,
                        field: val,
                        "exposed_public": _is_exposed_public(comp),
                    }
                    if val is None:
                        if has_impl_ctrl:
                            emit_finding(
                                rule, threat, "component", comp.id, "mitigated", like, imp,
                                f"{rule.title}: {comp.name}",
                                f"Zagrożenie ograniczone aktywnym zabezpieczeniem powiązanym z komponentem {comp.name} (pole `{field}` nie było jawnie ustawione w modelu).",
                                eval_in, [], matched_ctrls, [*sources, "security_controls"],
                                target_component_id=comp.id, is_internal_resource=internal, parent_component_id=comp.parent_id,
                            )
                        else:
                            missing = [
                                {
                                    "field": field,
                                    "label": next((ri.get("label", field) for ri in (rule.required_inputs or []) if ri.get("field") == field), field),
                                    "component_id": comp.id,
                                    "reason": f"Brak zadeklarowanej wartości `{field}` w konfiguracji komponentu - nie zakłada się automatycznie braku zabezpieczenia.",
                                }
                            ]
                            emit_finding(
                                rule, threat, "component", comp.id, cond.get("missing_status", "needs_verification"), like, imp,
                                f"[Weryfikacja] {rule.title}: {comp.name}",
                                f"W modelu komponentu {comp.name} brakuje informacji o polu `{field}`. Wymagana weryfikacja konfiguracji lub dodanie dowodu audytowego.",
                                eval_in, missing, matched_ctrls, sources,
                                target_component_id=comp.id, is_internal_resource=internal, parent_component_id=comp.parent_id,
                            )
                    elif val == unsafe_val:
                        emit_finding(
                            rule, threat, "component", comp.id, "confirmed", like, imp,
                            f"{rule.title}: {comp.name}",
                            f"Konfiguracja komponentu {comp.name} jawnie ustawia `{field}={val}`, co spełnia warunek wystąpienia zagrożenia ({rule.id}).",
                            eval_in, [], matched_ctrls, sources,
                            target_component_id=comp.id, is_internal_resource=internal, parent_component_id=comp.parent_id,
                        )
                    else:
                        emit_finding(
                            rule, threat, "component", comp.id, cond.get("safe_status", "mitigated"), like, imp,
                            f"[Ograniczone] {rule.title}: {comp.name}",
                            f"Komponent {comp.name} posiada zabezpieczającą konfigurację `{field}={val}`, ograniczającą ryzyko rezydualne.",
                            eval_in, [], matched_ctrls, sources,
                            target_component_id=comp.id, is_internal_resource=internal, parent_component_id=comp.parent_id,
                        )

                elif ckind == "property_nonempty":
                    field = str(cond["field"])
                    val = props.get(field)
                    eval_in = {"component_id": comp.id, "component_name": comp.name, field: val}
                    if val is None or (isinstance(val, str) and not val.strip()):
                        missing = [
                            {
                                "field": field,
                                "label": next((ri.get("label", field) for ri in (rule.required_inputs or []) if ri.get("field") == field), field),
                                "component_id": comp.id,
                                "reason": f"Nie zadeklarowano wartości `{field}` - wymaga potwierdzenia w konfiguracji.",
                            }
                        ]
                        emit_finding(
                            rule, threat, "component", comp.id, cond.get("missing_status", "needs_verification"), like, imp,
                            f"[Weryfikacja] {rule.title}: {comp.name}",
                            f"Dla zasobu {comp.name} nie podano wartości `{field}`. Zweryfikuj konfigurację lub dodaj dowód.",
                            eval_in, missing, matched_ctrls, sources,
                            target_component_id=comp.id, is_internal_resource=internal, parent_component_id=comp.parent_id,
                        )
                    else:
                        emit_finding(
                            rule, threat, "component", comp.id, cond.get("safe_status", "mitigated"), like, imp,
                            f"[Ograniczone] {rule.title}: {comp.name}",
                            f"Zasób {comp.name} posiada skonfigurowane `{field}={val}`.",
                            eval_in, [], matched_ctrls, sources,
                            target_component_id=comp.id, is_internal_resource=internal, parent_component_id=comp.parent_id,
                        )

                elif ckind == "property_in":
                    field = str(cond["field"])
                    val = props.get(field)
                    unsafe_vals = set(cond.get("unsafe_values") or [])
                    safe_vals = set(cond.get("safe_values") or [])
                    eval_in = {"component_id": comp.id, "component_name": comp.name, field: val, "version": props.get("version")}
                    if val is None or str(val).strip() == "":
                        missing = [
                            {
                                "field": field,
                                "label": next((ri.get("label", field) for ri in (rule.required_inputs or []) if ri.get("field") == field), field),
                                "component_id": comp.id,
                                "reason": f"Brak informacji o `{field}` - nie zakłada się automatycznie przestarzałej wersji.",
                            }
                        ]
                        emit_finding(
                            rule, threat, "component", comp.id, cond.get("missing_status", "needs_verification"), like, imp,
                            f"[Weryfikacja] {rule.title}: {comp.name}",
                            f"Komponent {comp.name} nie ma określonego statusu aktualizacji (`{field}`). Wymagana inwentaryzacja wersji.",
                            eval_in, missing, matched_ctrls, sources,
                            target_component_id=comp.id, is_internal_resource=internal, parent_component_id=comp.parent_id,
                        )
                    elif str(val) in unsafe_vals:
                        emit_finding(
                            rule, threat, "component", comp.id, "confirmed", like, imp,
                            f"{rule.title}: {comp.name} ({val})",
                            f"Komponent {comp.name} oznaczony jako `{field}={val}` (wersja: {props.get('version') or 'nieznana'}).",
                            eval_in, [], matched_ctrls, sources,
                            target_component_id=comp.id, is_internal_resource=internal, parent_component_id=comp.parent_id,
                        )
                    elif str(val) in safe_vals:
                        emit_finding(
                            rule, threat, "component", comp.id, "mitigated", like, imp,
                            f"[Ograniczone] {rule.title}: {comp.name}",
                            f"Komponent {comp.name} ma potwierdzony aktualny poziom łatek (`{field}={val}`).",
                            eval_in, [], matched_ctrls, sources,
                            target_component_id=comp.id, is_internal_resource=internal, parent_component_id=comp.parent_id,
                        )

                elif ckind == "numeric_lt":
                    field = str(cond["field"])
                    thresh = float(cond.get("threshold", 2))
                    val = props.get(field)
                    eval_in = {"component_id": comp.id, "component_name": comp.name, field: val, "threshold": thresh}
                    if val is None:
                        missing = [
                            {
                                "field": field,
                                "label": next((ri.get("label", field) for ri in (rule.required_inputs or []) if ri.get("field") == field), field),
                                "component_id": comp.id,
                                "reason": f"Brak informacji o liczbie instancji `{field}`.",
                            }
                        ]
                        emit_finding(
                            rule, threat, "component", comp.id, cond.get("missing_status", "needs_verification"), like, imp,
                            f"[Weryfikacja] {rule.title}: {comp.name}",
                            f"Brak zadeklarowanej wartości `{field}` dla {comp.name} - zweryfikuj architekturę wysokiej dostępności.",
                            eval_in, missing, matched_ctrls, sources,
                            target_component_id=comp.id, is_internal_resource=internal, parent_component_id=comp.parent_id,
                        )
                    else:
                        try:
                            fval = float(val)
                        except (TypeError, ValueError):
                            continue
                        if fval < thresh:
                            emit_finding(
                                rule, threat, "component", comp.id, "confirmed", like, imp,
                                f"{rule.title}: {comp.name} ({field}={val})",
                                f"Komponent {comp.name} ma `{field}={val}` (< {int(thresh)}), co stanowi pojedynczy punkt awarii (SPOF).",
                                eval_in, [], matched_ctrls, sources,
                                target_component_id=comp.id, is_internal_resource=internal, parent_component_id=comp.parent_id,
                            )
                        else:
                            emit_finding(
                                rule, threat, "component", comp.id, cond.get("safe_status", "mitigated"), like, imp,
                                f"[Ograniczone] {rule.title}: {comp.name}",
                                f"Komponent {comp.name} działa redundantnie (`{field}={val}`).",
                                eval_in, [], matched_ctrls, sources,
                                target_component_id=comp.id, is_internal_resource=internal, parent_component_id=comp.parent_id,
                            )

                elif ckind == "always_when_selected":
                    emit_finding(
                        rule, threat, "component", comp.id, cond.get("status", "confirmed"), like, imp,
                        f"{rule.title}: {comp.name}",
                        f"Komponent krytyczny {comp.name} ({cat}) jest wystawiony publicznie (exposed_public={props.get('exposed_public')}, zone={props.get('network_zone')}).",
                        {"component_id": comp.id, "category": cat, "exposed_public": _is_exposed_public(comp), "network_zone": props.get("network_zone")},
                        [], matched_ctrls, sources,
                        target_component_id=comp.id, is_internal_resource=internal, parent_component_id=comp.parent_id,
                    )

                elif ckind == "cve_present":
                    v_info = vuln_by_comp.get(comp.id)
                    min_cvss = float(cond.get("min_cvss", 7.0))
                    confirmed_vulns = (v_info or {}).get("vulnerabilities") or []
                    indet_vulns = (v_info or {}).get("indeterminate_vulnerabilities") or []
                    severe = []
                    for v in confirmed_vulns:
                        raw_cvss = v.get("cvss_score")
                        sev_str = str(v.get("severity") or "UNKNOWN").upper()
                        if v.get("cisa_kev"):
                            severe.append(v)
                        elif raw_cvss is not None and float(raw_cvss) >= min_cvss:
                            severe.append(v)
                        elif raw_cvss is None and (
                            sev_str in ("CRITICAL", "HIGH") or (min_cvss <= 4.0 and sev_str == "MEDIUM")
                        ):
                            severe.append(v)
                    if severe:
                        kev_hit = any(v.get("cisa_kev") for v in severe)
                        top_cves = [v["cve_id"] for v in severe[:5]]
                        known_cvss = [float(v["cvss_score"]) for v in severe if v.get("cvss_score") is not None]
                        max_cvss = max(known_cvss) if known_cvss else None
                        has_crit_sev = any(str(v.get("severity") or "").upper() == "CRITICAL" for v in severe)
                        cve_like = 5 if kev_hit else min(5, like + (1 if (max_cvss is not None and max_cvss >= 9.0) or has_crit_sev else 0))
                        cve_imp = 5 if (max_cvss is not None and max_cvss >= 9.0) or has_crit_sev or kev_hit else imp
                        cvss_label = f"max CVSS {max_cvss:.1f}" if max_cvss is not None else "CVSS unknown"
                        emit_finding(
                            rule, threat, "component", comp.id, "confirmed", cve_like, cve_imp,
                            f"{rule.title}: {comp.name} ({len(severe)} CVE, {cvss_label})",
                            f"Dopasowano {len(severe)} poważnych podatności CVE ({', '.join(top_cves)}) dla {comp.name} (wersja: {v_info.get('version') or 'nieokreślona'})."
                            + (" Zawiera aktywnie wykorzystywane CISA KEV!" if kev_hit else ""),
                            {
                                "component_id": comp.id,
                                "version": v_info.get("version"),
                                "matched_cves": top_cves,
                                "total_severe_cves": len(severe),
                                "max_cvss": max_cvss,
                                "cisa_kev": kev_hit,
                            },
                            [], matched_ctrls, [*sources, "vulnerability_database"],
                            target_component_id=comp.id, is_internal_resource=internal, parent_component_id=comp.parent_id,
                        )
                    elif indet_vulns:
                        top_ind = [v["cve_id"] for v in indet_vulns[:5]]
                        missing = [
                            {
                                "field": "version",
                                "label": "Wersja oprogramowania komponentu",
                                "component_id": comp.id,
                                "reason": f"Brak wersji uniemozliwia potwierdzenie {len(indet_vulns)} potencjalnych CVE ({', '.join(top_ind)}).",
                            }
                        ]
                        emit_finding(
                            rule, threat, "component", comp.id, "needs_verification", like, imp,
                            f"[Weryfikacja] {rule.title}: {comp.name} ({len(indet_vulns)} niezweryfikowanych CVE)",
                            f"Komponent {comp.name} nie ma podanej wersji oprogramowania; {len(indet_vulns)} CVE wymaga weryfikacji ({', '.join(top_ind)}).",
                            {
                                "component_id": comp.id,
                                "version": v_info.get("version") if v_info else None,
                                "indeterminate_cves": top_ind,
                                "total_indeterminate_cves": len(indet_vulns),
                            },
                            missing, matched_ctrls, [*sources, "vulnerability_database"],
                            target_component_id=comp.id, is_internal_resource=internal, parent_component_id=comp.parent_id,
                        )

                elif ckind == "misconfig_present":
                    m_list = misconfig_by_comp.get(comp.id, [])
                    if m_list:
                        codes = [m["code"] for m in m_list[:6]]
                        has_crit = any(m.get("severity") == "CRITICAL" for m in m_list)
                        emit_finding(
                            rule, threat, "component", comp.id, "confirmed",
                            5 if has_crit else like, 5 if has_crit else imp,
                            f"{rule.title}: {comp.name} ({len(m_list)} błędów)",
                            f"Skaner konfiguracji wykrył aktywne błędy na komponencie {comp.name}: {', '.join(codes)}.",
                            {"component_id": comp.id, "misconfig_codes": codes, "count": len(m_list)},
                            [], matched_ctrls, [*sources, "misconfiguration_scanner"],
                            target_component_id=comp.id, is_internal_resource=internal, parent_component_id=comp.parent_id,
                        )

                elif ckind == "potential_unless_mitigated":
                    st = "mitigated" if has_impl_ctrl else cond.get("default_status", "potential")
                    emit_finding(
                        rule, threat, "component", comp.id, st, like, imp,
                        f"{rule.title}: {comp.name}",
                        f"Komponent {comp.name} jest dostępny z Internetu - narażony strukturalnie na przeciążenie ruchem i DoS/DDoS."
                        + (" Ograniczone aktywnymi zabezpieczeniami krawędzi." if has_impl_ctrl else ""),
                        {"component_id": comp.id, "exposed_public": True},
                        [], matched_ctrls, sources,
                        target_component_id=comp.id, is_internal_resource=internal, parent_component_id=comp.parent_id,
                    )

                elif ckind == "missing_neighbor_rel":
                    req_rels = set(cond.get("rel_types") or [])
                    linked = [r.target for r in rels_out_by_comp.get(comp.id, []) if r.type_key in req_rels]
                    eval_in = {"component_id": comp.id, "required_rel_types": sorted(req_rels), "linked_targets": linked}
                    if linked or has_impl_ctrl:
                        emit_finding(
                            rule, threat, "component", comp.id, "mitigated", like, imp,
                            f"[Ograniczone] {rule.title}: {comp.name}",
                            f"Komponent {comp.name} jest objęty monitorowaniem / logowaniem ({len(linked)} relacji MONITORED_BY).",
                            eval_in, [], matched_ctrls, [*sources, "model_relationships"],
                            target_component_id=comp.id, is_internal_resource=internal, parent_component_id=comp.parent_id,
                        )
                    else:
                        missing = [
                            {
                                "field": "MONITORED_BY",
                                "label": "Relacja MONITORED_BY do systemu SIEM/Observability",
                                "component_id": comp.id,
                                "reason": "Brak relacji MONITORED_BY w modelu - zweryfikuj, czy logi są zbierane poza modelem.",
                            }
                        ]
                        emit_finding(
                            rule, threat, "component", comp.id, cond.get("missing_status", "needs_verification"), like, imp,
                            f"[Weryfikacja] {rule.title}: {comp.name}",
                            f"Komponent {comp.name} nie ma zamodelowanej relacji MONITORED_BY do SIEM/Observability. Zweryfikuj przekazywanie logów.",
                            eval_in, missing, matched_ctrls, [*sources, "model_relationships"],
                            target_component_id=comp.id, is_internal_resource=internal, parent_component_id=comp.parent_id,
                        )

        # -------------------- 2. RELATIONSHIP SCOPE --------------------
        elif rule.scope_kind == "relationship":
            allowed_rtypes = set(sel.get("rel_types") or [])
            for rel in sorted(scoped_relationships, key=lambda x: x.id):
                if allowed_rtypes and rel.type_key not in allowed_rtypes:
                    continue
                src = nodes_by_id.get(rel.source)
                tgt = nodes_by_id.get(rel.target)
                if not src or not tgt:
                    continue
                if sel.get("requires_public_source") and not _is_exposed_public(src):
                    continue

                rprops = rel.properties or {}
                funcs = _extract_active_function_keys(rprops, blocking_waf_only=True)
                # Bind relationship TLS/auth checks to relationship + target only (never source-node TLS!)
                matched_ctrls = _find_matching_controls(control_index, mit_ids, [rel.id, tgt.id])
                has_impl_ctrl = _has_effective_mitigating_control(matched_ctrls)

                like = rule.likelihood_base
                imp = rule.impact_base
                tgt_ct = types.get((tgt.type_key, tgt.type_version))
                if _is_sensitive_component(tgt, tgt_ct):
                    imp = min(5, imp + 1)

                if ckind == "rel_encryption_check":
                    enc_in_transit = str(rprops.get("encryption_in_transit") or "").strip().lower()
                    rel_tls = (
                        True
                        if enc_in_transit in ("tls_1_2", "tls_1_3", "mtls", "ipsec_vpn")
                        else (False if enc_in_transit == "none" else rprops.get("tls_enabled"))
                    )
                    tgt_tls = (tgt.properties or {}).get("tls_enabled")
                    enc_func = bool(funcs & {"tls_termination", "mtls_enforcer"})
                    eval_in = {
                        "relationship_id": rel.id,
                        "source": src.name,
                        "target": tgt.name,
                        "rel_type": rel.type_key,
                        "encryption_in_transit": enc_in_transit or None,
                        "rel_tls_enabled": rel_tls,
                        "target_tls_enabled": tgt_tls,
                        "functions": sorted(funcs),
                    }
                    if rel_tls is False or (rel_tls is None and tgt_tls is False and not enc_func):
                        emit_finding(
                            rule, threat, "relationship", rel.id, "confirmed", like, imp,
                            f"{rule.title}: {src.name} → {tgt.name}",
                            f"Połączenie {src.name} -[{rel.type_key}]-> {tgt.name} ma jawnie wyłączone szyfrowanie TLS.",
                            eval_in, [], matched_ctrls, ["model_relationships", "model_component"],
                            target_component_id=tgt.id, target_relationship_id=rel.id, affected_component_ids=[src.id, tgt.id],
                            is_internal_resource=is_internal_node(tgt, types), parent_component_id=tgt.parent_id,
                        )
                    elif enc_func or rel_tls is True or tgt_tls is True or has_impl_ctrl:
                        emit_finding(
                            rule, threat, "relationship", rel.id, "mitigated", like, imp,
                            f"[Ograniczone] {rule.title}: {src.name} → {tgt.name}",
                            f"Połączenie {src.name} -[{rel.type_key}]-> {tgt.name} posiada potwierdzone szyfrowanie transportowe.",
                            eval_in, [], matched_ctrls, ["model_relationships", "model_component"],
                            target_component_id=tgt.id, target_relationship_id=rel.id, affected_component_ids=[src.id, tgt.id],
                            is_internal_resource=is_internal_node(tgt, types), parent_component_id=tgt.parent_id,
                        )
                    else:
                        missing = [
                            {
                                "field": "encryption_in_transit",
                                "label": "Szyfrowanie połączenia (encryption_in_transit / target.tls_enabled)",
                                "relationship_id": rel.id,
                                "reason": "Brak jawnej informacji o szyfrowaniu na relacji ani celu - wymaga weryfikacji.",
                            }
                        ]
                        emit_finding(
                            rule, threat, "relationship", rel.id, "needs_verification", like, imp,
                            f"[Weryfikacja] {rule.title}: {src.name} → {tgt.name}",
                            f"Brak potwierdzenia szyfrowania TLS/mTLS dla połączenia {src.name} -[{rel.type_key}]-> {tgt.name}.",
                            eval_in, missing, matched_ctrls, ["model_relationships"],
                            target_component_id=tgt.id, target_relationship_id=rel.id, affected_component_ids=[src.id, tgt.id],
                            is_internal_resource=is_internal_node(tgt, types), parent_component_id=tgt.parent_id,
                        )

                elif ckind == "rel_auth_check":
                    auth_mech = str(rprops.get("auth_mechanism") or "").strip().lower()
                    auth_func = bool(funcs & {"mtls_enforcer", "jwt_validator", "oauth_introspection"}) or auth_mech in (
                        "api_key", "basic", "jwt_oauth2", "mtls_cert", "scram_sha256", "kerberos", "iam_role"
                    )
                    tgt_auth = (tgt.properties or {}).get("auth_required")
                    eval_in = {
                        "relationship_id": rel.id,
                        "source": src.name,
                        "target": tgt.name,
                        "auth_mechanism": auth_mech or None,
                        "functions": sorted(funcs),
                        "target_auth_required": tgt_auth,
                    }
                    if auth_func or tgt_auth is True or has_impl_ctrl:
                        emit_finding(
                            rule, threat, "relationship", rel.id, "mitigated", like, imp,
                            f"[Ograniczone] {rule.title}: {src.name} → {tgt.name}",
                            f"Połączenie {src.name} → {tgt.name} jest chronione mechanizmem uwierzytelniania.",
                            eval_in, [], matched_ctrls, ["model_relationships", "model_component"],
                            target_component_id=tgt.id, target_relationship_id=rel.id, affected_component_ids=[src.id, tgt.id],
                            is_internal_resource=is_internal_node(tgt, types), parent_component_id=tgt.parent_id,
                        )
                    elif auth_mech == "none" or tgt_auth is False:
                        emit_finding(
                            rule, threat, "relationship", rel.id, "confirmed", like, imp,
                            f"{rule.title}: {src.name} → {tgt.name}",
                            f"Połączenie {src.name} → {tgt.name} ma wyłączone uwierzytelnianie (`auth_mechanism={auth_mech or 'brak'}`, `target.auth_required={tgt_auth}`).",
                            eval_in, [], matched_ctrls, ["model_relationships", "model_component"],
                            target_component_id=tgt.id, target_relationship_id=rel.id, affected_component_ids=[src.id, tgt.id],
                            is_internal_resource=is_internal_node(tgt, types), parent_component_id=tgt.parent_id,
                        )
                    else:
                        missing = [
                            {
                                "field": "auth_mechanism",
                                "label": "Mechanizm uwierzytelniania na połączeniu (auth_mechanism / mtls_enforcer / jwt_validator / target.auth_required)",
                                "relationship_id": rel.id,
                                "reason": "Nie określono mechanizmu uwierzytelniania usługi na tym połączeniu.",
                            }
                        ]
                        emit_finding(
                            rule, threat, "relationship", rel.id, "needs_verification", like, imp,
                            f"[Weryfikacja] {rule.title}: {src.name} → {tgt.name}",
                            f"Połączenie {src.name} → {tgt.name} nie ma zadeklarowanego uwierzytelniania service-to-service.",
                            eval_in, missing, matched_ctrls, ["model_relationships"],
                            target_component_id=tgt.id, target_relationship_id=rel.id, affected_component_ids=[src.id, tgt.id],
                            is_internal_resource=is_internal_node(tgt, types), parent_component_id=tgt.parent_id,
                        )

                elif ckind == "rel_edge_protection_check":
                    edge_func = bool(funcs & {"owasp_waf_filter", "rate_limiter"})
                    tgt_waf = (tgt.properties or {}).get("waf_protected")
                    eval_in = {"relationship_id": rel.id, "source": src.name, "target": tgt.name, "functions": sorted(funcs), "target_waf_protected": tgt_waf}
                    if edge_func or tgt_waf is True or has_impl_ctrl:
                        emit_finding(
                            rule, threat, "relationship", rel.id, "mitigated", like, imp,
                            f"[Ograniczone] {rule.title}: {src.name} → {tgt.name}",
                            f"Trasa z komponentu publicznego {src.name} do {tgt.name} posiada aktywną ochronę brzegową.",
                            eval_in, [], matched_ctrls, ["model_relationships"],
                            target_component_id=tgt.id, target_relationship_id=rel.id, affected_component_ids=[src.id, tgt.id],
                        )
                    elif tgt_waf is False:
                        emit_finding(
                            rule, threat, "relationship", rel.id, "confirmed", like, imp,
                            f"{rule.title}: {src.name} → {tgt.name}",
                            f"Ruch z publicznego {src.name} trafia do {tgt.name} bez inspekcji WAF (`waf_protected=false`).",
                            eval_in, [], matched_ctrls, ["model_relationships", "model_component"],
                            target_component_id=tgt.id, target_relationship_id=rel.id, affected_component_ids=[src.id, tgt.id],
                        )
                    else:
                        missing = [
                            {
                                "field": "functions",
                                "label": "Funkcja owasp_waf_filter / rate_limiter lub waf_protected",
                                "relationship_id": rel.id,
                                "reason": "Brak informacji o inspekcji WAF/Rate Limiting na relacji ze strefy publicznej.",
                            }
                        ]
                        emit_finding(
                            rule, threat, "relationship", rel.id, "needs_verification", like, imp,
                            f"[Weryfikacja] {rule.title}: {src.name} → {tgt.name}",
                            f"Trasa z publicznego {src.name} do {tgt.name} wymaga potwierdzenia aktywnej filtracji WAF/Rate Limit.",
                            eval_in, missing, matched_ctrls, ["model_relationships"],
                            target_component_id=tgt.id, target_relationship_id=rel.id, affected_component_ids=[src.id, tgt.id],
                        )

        # -------------------- 3. DATA FLOW SCOPE --------------------
        elif rule.scope_kind == "data_flow":
            if ckind not in ("data_flow_boundary_check", "cross_blueprint_flow_check", ""):
                continue
            allowed_rtypes = set(sel.get("rel_types") or [])
            for rel in sorted(scoped_relationships, key=lambda x: x.id):
                if allowed_rtypes and rel.type_key not in allowed_rtypes:
                    continue
                src = nodes_by_id.get(rel.source)
                tgt = nodes_by_id.get(rel.target)
                if not src or not tgt:
                    continue

                b_src = comp_to_boundary.get(src.id)
                b_tgt = comp_to_boundary.get(tgt.id)
                crosses = bool(b_src and b_tgt and b_src.id != b_tgt.id)
                cross_bp = bool(
                    (is_internal_node(src, types) or is_internal_node(tgt, types))
                    and root_of.get(src.id) != root_of.get(tgt.id)
                )

                if sel.get("crosses_trust_boundary") and not crosses:
                    continue
                if sel.get("cross_blueprint") and not cross_bp:
                    continue

                rprops = rel.properties or {}
                funcs = _extract_active_function_keys(rprops, blocking_waf_only=True)
                # Bind data-flow controls to relationship + target + target boundary (never source-node TLS!)
                matched_ctrls = _find_matching_controls(
                    control_index, mit_ids, [rel.id, tgt.id], b_tgt.id if b_tgt else None
                )
                has_impl_ctrl = _has_effective_mitigating_control(matched_ctrls)

                tgt_ct = types.get((tgt.type_key, tgt.type_version))
                src_ct = types.get((src.type_key, src.type_version))
                data_class = (
                    rprops.get("data_classification")
                    or (tgt.properties or {}).get("data_classification")
                    or (src.properties or {}).get("data_classification")
                )
                sensitive = bool(
                    str(data_class or "").lower() in SENSITIVE_DATA_CLASSES
                    or _is_sensitive_component(tgt, tgt_ct)
                    or _is_sensitive_component(src, src_ct)
                )
                like = rule.likelihood_base
                imp = min(5, rule.impact_base + (1 if sensitive else 0))

                enc_in_transit = str(rprops.get("encryption_in_transit") or "").strip().lower()
                auth_mech = str(rprops.get("auth_mechanism") or "").strip().lower()
                rel_tls = (
                    True
                    if enc_in_transit in ("tls_1_2", "tls_1_3", "mtls", "ipsec_vpn")
                    else (False if enc_in_transit == "none" else rprops.get("tls_enabled"))
                )
                tgt_tls = (tgt.properties or {}).get("tls_enabled")
                tgt_auth = (tgt.properties or {}).get("auth_required")
                enc_ok = bool((funcs & {"tls_termination", "mtls_enforcer"}) or rel_tls is True or tgt_tls is True)
                enc_bad = bool(rel_tls is False or tgt_tls is False or auth_mech == "none")
                auth_ok = bool(
                    (funcs & {"mtls_enforcer", "jwt_validator", "oauth_introspection"})
                    or auth_mech in ("api_key", "basic", "jwt_oauth2", "mtls_cert", "scram_sha256", "kerberos", "iam_role")
                    or tgt_auth is True
                )

                eval_in = {
                    "relationship_id": rel.id,
                    "source": src.name,
                    "target": tgt.name,
                    "source_boundary": b_src.code if b_src else None,
                    "target_boundary": b_tgt.code if b_tgt else None,
                    "cross_blueprint": cross_bp,
                    "data_classification": data_class,
                    "encryption_in_transit": enc_in_transit or None,
                    "auth_mechanism": auth_mech or None,
                    "rel_tls_enabled": rel_tls,
                    "target_tls_enabled": tgt_tls,
                    "target_auth_required": tgt_auth,
                    "functions": sorted(funcs),
                }
                tgt_internal = is_internal_node(tgt, types)
                flow_protected = (enc_ok and auth_ok) if ckind == "cross_blueprint_flow_check" else enc_ok
                if enc_bad or tgt_auth is False:
                    emit_finding(
                        rule, threat, "data_flow", rel.id, "confirmed", like, imp,
                        f"{rule.title}: {src.name} -> {tgt.name}",
                        f"Przepływ danych {src.name} -> {tgt.name}"
                        + (f" ({b_src.code} -> {b_tgt.code})" if crosses and b_src and b_tgt else "")
                        + " odbywa się z jawnie wyłączonym szyfrowaniem lub uwierzytelnianiem.",
                        eval_in, [], matched_ctrls, ["model_data_flow", "trust_boundaries"],
                        target_component_id=tgt.id, target_relationship_id=rel.id,
                        target_boundary_id=b_tgt.id if b_tgt else None,
                        affected_component_ids=[src.id, tgt.id],
                        is_internal_resource=tgt_internal, parent_component_id=tgt.parent_id,
                    )
                elif flow_protected or has_impl_ctrl:
                    emit_finding(
                        rule, threat, "data_flow", rel.id, "mitigated", like, imp,
                        f"[Ograniczone] {rule.title}: {src.name} -> {tgt.name}",
                        f"Przepływ danych {src.name} -> {tgt.name} jest zabezpieczony szyfrowaniem/kontrolą dostępu.",
                        eval_in, [], matched_ctrls, ["model_data_flow", "trust_boundaries"],
                        target_component_id=tgt.id, target_relationship_id=rel.id,
                        target_boundary_id=b_tgt.id if b_tgt else None,
                        affected_component_ids=[src.id, tgt.id],
                        is_internal_resource=tgt_internal, parent_component_id=tgt.parent_id,
                    )
                else:
                    missing = []
                    if not enc_ok:
                        missing.append(
                            {
                                "field": "encryption_in_transit",
                                "label": "Szyfrowanie przepływu danych (encryption_in_transit)",
                                "relationship_id": rel.id,
                                "reason": "Brak potwierdzenia szyfrowania przepływu przekraczającego granicę zaufania / blueprint.",
                            }
                        )
                    if ckind == "cross_blueprint_flow_check" and not auth_ok:
                        missing.append(
                            {
                                "field": "auth_mechanism",
                                "label": "Uwierzytelnianie przepływu cross-blueprint (auth_mechanism / target.auth_required)",
                                "relationship_id": rel.id,
                                "reason": "Brak potwierdzenia uwierzytelniania dostępu między zasobami różnych blueprintów.",
                            }
                        )
                    if ckind != "cross_blueprint_flow_check" and not data_class:
                        missing.append(
                            {
                                "field": "data_classification",
                                "label": "Klasyfikacja danych w przepływie",
                                "relationship_id": rel.id,
                                "reason": "Nie określono klasyfikacji danych (np. pii_rodo, financial_pci, internal).",
                            }
                        )
                    emit_finding(
                        rule, threat, "data_flow", rel.id, "needs_verification", like, imp,
                        f"[Weryfikacja] {rule.title}: {src.name} -> {tgt.name}",
                        f"Przepływ danych {src.name} -> {tgt.name} przekracza granicę zaufania/blueprint bez jawnie potwierdzonego zabezpieczenia lub klasyfikacji danych.",
                        eval_in, missing, matched_ctrls, ["model_data_flow", "trust_boundaries"],
                        target_component_id=tgt.id, target_relationship_id=rel.id,
                        target_boundary_id=b_tgt.id if b_tgt else None,
                        affected_component_ids=[src.id, tgt.id],
                        is_internal_resource=tgt_internal, parent_component_id=tgt.parent_id,
                    )

        # -------------------- 4. TRUST BOUNDARY SCOPE --------------------
        elif rule.scope_kind == "trust_boundary":
            allowed_btypes = set(sel.get("boundary_types") or [])
            for b in boundaries:
                if boundary_filter_id and b.id != boundary_filter_id:
                    continue
                if allowed_btypes and b.boundary_type not in allowed_btypes:
                    continue
                members = [cid for cid in (b.member_component_ids or []) if cid in scoped_comp_ids]
                if not members:
                    continue
                matched_ctrls = _find_matching_controls(control_index, mit_ids, members, b.id)
                has_impl_ctrl = _has_effective_mitigating_control(matched_ctrls)

                if ckind == "boundary_dmz_to_data_direct":
                    if b.boundary_type != "internet_dmz":
                        continue
                    direct_edges: list[dict[str, str]] = []
                    for rel in scoped_relationships:
                        bs = comp_to_boundary.get(rel.source)
                        bt = comp_to_boundary.get(rel.target)
                        if bs and bt and bs.id == b.id and bt.boundary_type == "data_restricted":
                            direct_edges.append({"rel_id": rel.id, "source": rel.source, "target": rel.target})
                    if direct_edges:
                        aff = list({e["source"] for e in direct_edges} | {e["target"] for e in direct_edges})
                        emit_finding(
                            rule, threat, "trust_boundary", b.id, "confirmed",
                            rule.likelihood_base, rule.impact_base,
                            f"{rule.title} ({b.code} → data_restricted)",
                            f"Wykryto {len(direct_edges)} bezpośrednich połączeń ze strefy {b.name} ({b.code}) do strefy danych wrażliwych bez pośredniej warstwy aplikacyjnej.",
                            {"boundary_code": b.code, "direct_edges": direct_edges},
                            [], matched_ctrls, ["trust_boundaries", "model_relationships"],
                            target_boundary_id=b.id, affected_component_ids=aff,
                        )

                elif ckind == "boundary_missing_firewall":
                    if has_impl_ctrl:
                        emit_finding(
                            rule, threat, "trust_boundary", b.id, "mitigated",
                            rule.likelihood_base, rule.impact_base,
                            f"[Ograniczone] {rule.title}: {b.name} ({b.code})",
                            f"Granica zaufania {b.name} ({b.code}) posiada potwierdzoną segmentację sieciową / ochronę zaporą.",
                            {"boundary_code": b.code, "member_count": len(members)},
                            [], matched_ctrls, ["trust_boundaries", "security_controls"],
                            target_boundary_id=b.id, affected_component_ids=members,
                        )
                    else:
                        # Check if a firewall/WAF actually protects a boundary member via blocking edge (INFRA-101)
                        fw_types = {
                            "firewall",
                            "firewall_basic",
                            "fortigate",
                            "paloalto_panos",
                            "pfsense",
                            "cisco_asa",
                            "waf",
                            "waf_basic",
                            "cloudflare_waf",
                        }
                        member_set = set(members)
                        has_fw_node = False
                        for rel in scoped_relationships:
                            rprops = rel.properties or {}
                            insp = str(rprops.get("inspection_mode") or "").strip().lower()
                            if (
                                rel.type_key == "PROTECTED_BY"
                                and rel.source in member_set
                                and rel.target in nodes_by_id
                                and nodes_by_id[rel.target].type_key in fw_types
                                and insp in _BLOCKING_INSPECTION_MODES
                            ):
                                has_fw_node = True
                                break
                            if (
                                rel.type_key in ("ROUTES_TO", "PROXY_TO")
                                and rel.source in nodes_by_id
                                and nodes_by_id[rel.source].type_key in fw_types
                                and rel.target in member_set
                            ):
                                has_fw_node = True
                                break
                        if has_fw_node:
                            emit_finding(
                                rule, threat, "trust_boundary", b.id, "mitigated",
                                rule.likelihood_base, rule.impact_base,
                                f"[Ograniczone] {rule.title}: {b.name} ({b.code})",
                                f"W granicy {b.name} ({b.code}) znajduje się dedykowany komponent zapory/WAF.",
                                {"boundary_code": b.code, "member_count": len(members), "has_firewall_in_zone": True},
                                [], matched_ctrls, ["trust_boundaries", "model_component"],
                                target_boundary_id=b.id, affected_component_ids=members,
                            )
                        else:
                            missing = [
                                {
                                    "field": "CTL-NET-SEGMENTATION",
                                    "label": "Kontrola segmentacji sieciowej / Firewall / NetworkPolicy",
                                    "boundary_id": b.id,
                                    "reason": f"Brak zamodelowanej zapory lub kontroli segmentacji dla granicy {b.name}.",
                                }
                            ]
                            emit_finding(
                                rule, threat, "trust_boundary", b.id, "needs_verification",
                                rule.likelihood_base, rule.impact_base,
                                f"[Weryfikacja] {rule.title}: {b.name} ({b.code})",
                                f"Granica zaufania {b.name} ({b.code}) obejmuje {len(members)} komponentów, lecz nie ma potwierdzonej kontroli segmentacji / zapory sieciowej.",
                                {"boundary_code": b.code, "member_count": len(members)},
                                missing, matched_ctrls, ["trust_boundaries"],
                                target_boundary_id=b.id, affected_component_ids=members,
                            )

        # -------------------- 5. ARCHITECTURE FRAGMENT SCOPE --------------------
        elif rule.scope_kind == "architecture_fragment":
            non_business = [
                c for c in scoped_components
                if not is_internal_node(c, types)
                and (types.get((c.type_key, c.type_version)) is None or types[(c.type_key, c.type_version)].category != "Business")
            ]
            min_c = int(sel.get("min_components", 2))
            if len(non_business) < min_c:
                continue
            req_any_cat = set(sel.get("requires_any_category") or [])
            if req_any_cat:
                present_cats = {
                    types[(c.type_key, c.type_version)].category
                    for c in non_business
                    if (c.type_key, c.type_version) in types
                }
                if not (present_cats & req_any_cat):
                    continue

            matched_ctrls = _find_matching_controls(
                control_index,
                mit_ids,
                [c.id for c in non_business],
                scope_kind="architecture_fragment",
            )
            allow_non_prev_arch = bool(mit_ids) and all(
                (controls_by_id[mid].control_type in _NON_PREVENTIVE_CONTROL_TYPES)
                for mid in mit_ids
                if mid in controls_by_id
            )
            has_impl_ctrl = _has_effective_mitigating_control(
                matched_ctrls, allow_non_preventive=allow_non_prev_arch
            )

            if ckind == "arch_missing_category":
                req_cats = set(cond.get("required_categories") or [])
                req_tks = set(cond.get("required_type_keys") or [])
                connected_node_ids = {r.source for r in scoped_relationships} | {r.target for r in scoped_relationships}
                found_nodes = [
                    c for c in non_business
                    if c.id in connected_node_ids
                    and (
                        c.type_key in req_tks
                        or ((c.type_key, c.type_version) in types and types[(c.type_key, c.type_version)].category in req_cats)
                    )
                ]
                eval_in = {
                    "component_count": len(non_business),
                    "required_categories": sorted(req_cats),
                    "found_components": [c.name for c in found_nodes],
                }
                if found_nodes or has_impl_ctrl:
                    emit_finding(
                        rule, threat, "architecture_fragment", "twin_architecture", "mitigated",
                        rule.likelihood_base, rule.impact_base,
                        f"[Ograniczone] {rule.title}",
                        f"Architektura posiada komponenty spełniające wymóg ({', '.join(c.name for c in found_nodes) or 'kontrola ręczna'}).",
                        eval_in, [], matched_ctrls, ["architecture_topology"],
                        affected_component_ids=[c.id for c in (found_nodes or non_business[:5])],
                    )
                else:
                    missing = [
                        {
                            "field": ",".join(sorted(req_cats)) or "architecture_component",
                            "label": f"Komponent kategorii {', '.join(sorted(req_cats))}",
                            "reason": "Brak komponentu w modelu architektury - zweryfikuj, czy usługa działa zewnętrznie poza modelem.",
                        }
                    ]
                    emit_finding(
                        rule, threat, "architecture_fragment", "twin_architecture", "needs_verification",
                        rule.likelihood_base, rule.impact_base,
                        f"[Weryfikacja] {rule.title}",
                        f"W modelu ({len(non_business)} komponentów głównych) nie znaleziono komponentu z kategorii {', '.join(sorted(req_cats))}. Zweryfikuj, czy jest zapewniony poza zakresem tego modelu.",
                        eval_in, missing, matched_ctrls, ["architecture_topology"],
                        affected_component_ids=[c.id for c in non_business],
                    )

            elif ckind == "arch_missing_backup":
                data_nodes = [
                    c for c in non_business
                    if (c.type_key, c.type_version) in types
                    and types[(c.type_key, c.type_version)].category in ("Database", "Storage")
                ]
                backup_nodes = [
                    c for c in non_business
                    if c.type_key in ("veeam_backup", "backup_storage")
                ]
                data_ids = {c.id for c in data_nodes}
                backed_up_rel = any(
                    r.type_key == "BACKED_UP_BY" and r.source in data_ids for r in scoped_relationships
                )
                all_have_flag = bool(data_nodes) and all((c.properties or {}).get("backup_enabled") is True for c in data_nodes)
                eval_in = {
                    "data_components": [c.name for c in data_nodes],
                    "backup_components": [c.name for c in backup_nodes],
                    "has_backed_up_by_rel": backed_up_rel,
                    "all_data_backup_enabled": all_have_flag,
                }
                # Unconnected backup node NEVER mitigates missing backup if no BACKED_UP_BY edge or backup_enabled=true
                if backed_up_rel or all_have_flag or has_impl_ctrl:
                    emit_finding(
                        rule, threat, "architecture_fragment", "twin_backup_tier", "mitigated",
                        rule.likelihood_base, rule.impact_base,
                        f"[Ograniczone] {rule.title}",
                        "Architektura posiada warstwę kopii zapasowych lub potwierdzony backup komponentów danych.",
                        eval_in, [], matched_ctrls, ["architecture_topology"],
                        affected_component_ids=[c.id for c in data_nodes],
                    )
                else:
                    any_explicit_false = any((c.properties or {}).get("backup_enabled") is False for c in data_nodes)
                    st = "confirmed" if any_explicit_false else "needs_verification"
                    missing = (
                        []
                        if any_explicit_false
                        else [
                            {
                                "field": "BACKED_UP_BY",
                                "label": "Komponent kopii zapasowych lub flaga backup_enabled",
                                "reason": "Brak zamodelowanego systemu backupu - potwierdź istnienie kopii zapasowych.",
                            }
                        ]
                    )
                    emit_finding(
                        rule, threat, "architecture_fragment", "twin_backup_tier", st,
                        rule.likelihood_base, rule.impact_base,
                        f"{'' if st == 'confirmed' else '[Weryfikacja] '}{rule.title}",
                        f"Komponenty warstwy danych ({', '.join(c.name for c in data_nodes)}) nie mają zamodelowanego systemu kopii zapasowych.",
                        eval_in, missing, matched_ctrls, ["architecture_topology"],
                        affected_component_ids=[c.id for c in data_nodes],
                    )

    findings.sort(
        key=lambda f: (
            STATUS_ORDER.get(f["status"], 9),
            SEV_ORDER.get(f["severity"], 9),
            -f["residual_risk_score"],
            f["stable_fingerprint"],
        )
    )
    return findings


def _summarize_findings(
    findings: list[dict[str, Any]],
    effective_controls: list[dict[str, Any]],
    boundaries: list[TrustBoundary],
) -> dict[str, Any]:
    by_status: dict[str, int] = {k: 0 for k in STATUS_LABELS}
    by_stride: dict[str, int] = {k: 0 for k in STRIDE_LABELS}
    by_severity: dict[str, int] = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    by_scope: dict[str, int] = {}

    inherent_sum = 0.0
    residual_sum = 0.0
    active_count = 0
    internal_findings = 0

    for f in findings:
        st = f["status"]
        by_status[st] = by_status.get(st, 0) + 1
        by_stride[f["stride_category"]] = by_stride.get(f["stride_category"], 0) + 1
        by_severity[f["severity"]] = by_severity.get(f["severity"], 0) + 1
        by_scope[f["scope_kind"]] = by_scope.get(f["scope_kind"], 0) + 1
        inherent_sum += float(f["inherent_risk_score"])
        residual_sum += float(f["residual_risk_score"])
        if st in ("confirmed", "needs_verification", "potential"):
            active_count += 1
        if f.get("is_internal_resource"):
            internal_findings += 1

    ctrl_by_status: dict[str, int] = defaultdict(int)
    for c in effective_controls:
        ctrl_by_status[c["status"]] += 1

    total = len(findings)
    avg_inherent = round(inherent_sum / total, 2) if total else 0.0
    avg_residual = round(residual_sum / total, 2) if total else 0.0
    risk_reduction_pct = round(((inherent_sum - residual_sum) / inherent_sum) * 100.0, 1) if inherent_sum > 0 else 0.0
    implemented_ctrls = ctrl_by_status.get("implemented", 0)
    evaluated_ctrls = implemented_ctrls + ctrl_by_status.get("partial", 0) + ctrl_by_status.get("missing", 0) + ctrl_by_status.get("planned", 0)
    control_coverage_pct = round((implemented_ctrls / evaluated_ctrls) * 100.0, 1) if evaluated_ctrls > 0 else 0.0

    return {
        "total_findings": total,
        "active_findings": active_count,
        "internal_resource_findings": internal_findings,
        "by_status": by_status,
        "by_stride": by_stride,
        "by_severity": by_severity,
        "by_scope": by_scope,
        "total_inherent_risk": round(inherent_sum, 2),
        "total_residual_risk": round(residual_sum, 2),
        "avg_inherent_risk": avg_inherent,
        "avg_residual_risk": avg_residual,
        "risk_reduction_pct": risk_reduction_pct,
        "trust_boundary_count": len(boundaries),
        "control_stats": dict(ctrl_by_status),
        "control_coverage_pct": control_coverage_pct,
    }


def _generate_recommendations(
    db: Session,
    twin_id: str,
    assessment_id: str,
    finding_rows: list[ThreatFinding],
    finding_meta_by_fp: dict[str, dict[str, Any]],
    controls_by_id: dict[str, ControlDefinition],
) -> list[SecurityRecommendation]:
    """Group actionable findings into prioritized, verifiable SecurityRecommendation entities (R001..)."""
    groups: dict[str, list[ThreatFinding]] = defaultdict(list)
    for f in finding_rows:
        if f.status not in ("confirmed", "needs_verification", "potential"):
            continue
        meta = finding_meta_by_fp.get(f.stable_fingerprint, {})
        tmpl = meta.get("recommendation_template") or {}
        rec_ctrl = tmpl.get("recommended_control_id") or (
            meta.get("mitigating_control_ids")[0] if meta.get("mitigating_control_ids") else None
        )
        gkey = rec_ctrl or f.rule_id or f.threat_id
        groups[gkey].append(f)

    created: list[SecurityRecommendation] = []
    for gkey, flist in sorted(groups.items(), key=lambda kv: (-sum(x.residual_risk_score for x in kv[1]), kv[0])):
        first = flist[0]
        meta = finding_meta_by_fp.get(first.stable_fingerprint, {})
        tmpl = meta.get("recommendation_template") or {}
        rec_ctrl_id = tmpl.get("recommended_control_id") or (gkey if gkey in controls_by_id else None)
        cdef = controls_by_id.get(rec_ctrl_id) if rec_ctrl_id else None

        max_sev_rank = min(SEV_ORDER.get(f.severity, 3) for f in flist)
        priority = {0: "CRITICAL", 1: "HIGH", 2: "MEDIUM", 3: "LOW"}.get(max_sev_rank, "MEDIUM")

        target_comps: list[str] = []
        for f in flist:
            for cid in f.affected_component_ids or []:
                if cid not in target_comps:
                    target_comps.append(cid)

        stable_key = f"rec::{gkey}"
        code = ensure_diagram_code(db, twin_id, "recommendation", stable_key, "R", width=3)

        title = tmpl.get("title") or (f"Wdróż zabezpieczenie: {cdef.title}" if cdef else f"Ogranicz zagrożenie: {first.title}")
        rationale = tmpl.get("rationale") or (cdef.description if cdef else first.rationale)
        steps = list(tmpl.get("remediation_steps") or [])
        if not steps and cdef:
            steps = [f"Wdróż kontrolę {cdef.id} ({cdef.title}) dla dotkniętych zasobów.", "Zaktualizuj konfigurację w modelu i dodaj dowód audytowy."]
        ver_criteria = list(cdef.verification_criteria or []) if cdef else [
            "Potwierdź zmianę konfiguracji i uruchom ponownie analizę Threat Modeling."
        ]
        reduction_pct = round(float(cdef.risk_reduction_weight) * 100.0, 1) if cdef else 30.0
        expected_effect = tmpl.get("expected_effect") or (
            f"Oczekiwana redukcja ryzyka rezydualnego o ok. {reduction_pct:.0f}% dla {len(flist)} powiązanych ustaleń."
        )

        rec = SecurityRecommendation(
            assessment_id=assessment_id,
            twin_id=twin_id,
            code=code,
            stable_key=stable_key,
            title=str(title)[:300],
            rationale=str(rationale),
            remediation_steps=steps,
            related_finding_ids=[f.id for f in flist],
            related_finding_codes=[f.code for f in flist],
            related_threat_ids=list(dict.fromkeys(f.threat_id for f in flist)),
            recommended_control_id=cdef.id if cdef else None,
            target_component_ids=target_comps,
            priority=priority,
            expected_effect=str(expected_effect),
            risk_reduction_pct=reduction_pct,
            effort_level=cdef.effort_level if cdef else "medium",
            estimated_cost_pln=float(cdef.estimated_cost_pln) if cdef else 0.0,
            verification_criteria=ver_criteria,
            status="open",
        )
        db.add(rec)
        created.append(rec)

    db.flush()
    return created


# ================= Public Orchestration Entrypoints =================


def run_threat_assessment(
    db: Session,
    twin: Twin,
    *,
    snapshot_id: str | None = None,
    include_internal_resources: bool = True,
    component_ids: list[str] | None = None,
    boundary_id: str | None = None,
    created_by: str = "analyst",
) -> dict[str, Any]:
    """Run a full deterministic Threat Modeling assessment on a twin (or snapshot) and persist all audit entities."""
    if snapshot_id:
        snap = db.get(Snapshot, snapshot_id)
        if not snap or snap.twin_id != twin.id:
            raise ValueError("Snapshot not found for this twin")
        model = Model.model_validate(snap.model)
        model_revision = snap.revision
    else:
        model = read_model(db, twin.id)
        model_revision = twin.revision

    types = validate_model(db, model)
    catalog_meta = get_active_catalog_meta(db)
    threats_by_id = {t.id: t for t in db.scalars(select(ThreatDefinition))}
    controls_by_id = {c.id: c for c in db.scalars(select(ControlDefinition))}
    rules = list(db.scalars(select(ThreatRule).order_by(ThreatRule.id)))

    # When evaluating a historical snapshot, NEVER mutate live twin's diagram codes, trust boundaries, or control instances.
    persist_live_state = snapshot_id is None

    # 1. Stable codes for components & internal resources
    assign_component_codes(db, twin.id, model, types, persist=persist_live_state)

    # 2. Trust boundaries
    boundaries = sync_auto_trust_boundaries(db, twin.id, model, types, persist=persist_live_state)

    # 3. Reuse existing CVE & misconfiguration engine (no duplicated logic, zero fake CVEs)
    vuln_scan = match_model_vulnerabilities(db, model)

    # 4. Compute effective controls (preserving manual/discovery records)
    effective_controls, control_index = _build_control_map(
        db, twin.id, model, types, controls_by_id, vuln_scan, persist_auto=persist_live_state
    )

    # 5. Carry over prior triage decisions & manual findings from the latest previous assessment
    prev_assessment = db.scalar(
        select(ThreatAssessment)
        .where(ThreatAssessment.twin_id == twin.id)
        .order_by(ThreatAssessment.created_at.desc())
        .limit(1)
    )
    prev_overrides: dict[str, dict[str, Any]] = {}
    prev_manual_findings: list[ThreatFinding] = []
    if prev_assessment:
        for pf in db.scalars(select(ThreatFinding).where(ThreatFinding.assessment_id == prev_assessment.id)):
            if pf.manual_override and pf.rule_id is not None:
                prev_overrides[pf.stable_fingerprint] = {
                    "status": pf.status,
                    "triage_note": pf.triage_note,
                    "triage_updated_by": pf.triage_updated_by,
                    "triage_updated_at": pf.triage_updated_at,
                }
            elif pf.rule_id is None and pf.manual_override:
                prev_manual_findings.append(pf)

    scope = {
        "include_internal_resources": include_internal_resources,
        "component_ids": sorted(component_ids) if component_ids else None,
        "boundary_id": boundary_id,
    }
    _, _, _, twin_evidences, twin_tests = build_control_verification_maps(db, twin.id)
    input_hash = _compute_input_hash(
        model,
        catalog_meta.get("version") or "1.0.0",
        catalog_meta.get("checksum_sha256") or "",
        effective_controls,
        boundaries,
        scope,
        evidences=twin_evidences,
        verification_tests=twin_tests,
    )

    # 6. Run deterministic rule evaluation
    evaluated = evaluate_model_threats(
        db,
        twin.id,
        model,
        types,
        boundaries,
        effective_controls,
        control_index,
        vuln_scan,
        threats_by_id,
        controls_by_id,
        rules,
        catalog_meta,
        scope,
        prev_overrides=prev_overrides,
    )

    # Re-attach user-created manual findings whose targets still exist
    valid_comp_ids = {c.id for c in model.components}
    valid_rel_ids = {r.id for r in model.relationships}
    valid_boundary_ids = {b.id for b in boundaries}
    for pmf in prev_manual_findings:
        if pmf.target_component_id and pmf.target_component_id not in valid_comp_ids:
            continue
        if pmf.target_relationship_id and pmf.target_relationship_id not in valid_rel_ids:
            continue
        if pmf.target_boundary_id and pmf.target_boundary_id not in valid_boundary_ids:
            continue
        evaluated.append(
            {
                "stable_fingerprint": pmf.stable_fingerprint,
                "threat_id": pmf.threat_id,
                "rule_id": None,
                "rule_version": 0,
                "catalog_version": pmf.catalog_version,
                "stride_category": pmf.stride_category,
                "scope_kind": pmf.scope_kind,
                "target_component_id": pmf.target_component_id,
                "target_relationship_id": pmf.target_relationship_id,
                "target_boundary_id": pmf.target_boundary_id,
                "affected_component_ids": list(pmf.affected_component_ids or []),
                "is_internal_resource": pmf.is_internal_resource,
                "parent_component_id": pmf.parent_component_id,
                "status": pmf.status,
                "likelihood": pmf.likelihood,
                "impact": pmf.impact,
                "inherent_risk_score": pmf.inherent_risk_score,
                "residual_risk_score": pmf.residual_risk_score,
                "severity": pmf.severity,
                "title": pmf.title,
                "rationale": pmf.rationale,
                "evaluated_inputs": dict(pmf.evaluated_inputs or {}),
                "missing_inputs": list(pmf.missing_inputs or []),
                "matched_controls": list(pmf.matched_controls or []),
                "data_sources": list(pmf.data_sources or ["manual_assignment"]),
                "triage_note": pmf.triage_note,
                "triage_updated_by": pmf.triage_updated_by,
                "triage_updated_at": pmf.triage_updated_at,
                "manual_override": True,
                "recommendation_template": {},
                "mitigating_control_ids": [],
            }
        )

    summary = _summarize_findings(evaluated, effective_controls, boundaries)

    assessment = ThreatAssessment(
        twin_id=twin.id,
        model_revision=model_revision,
        snapshot_id=snapshot_id,
        catalog_version=catalog_meta.get("version") or "1.0.0",
        catalog_checksum=catalog_meta.get("checksum_sha256") or "",
        engine_version=ENGINE_VERSION,
        input_hash_sha256=input_hash,
        scope_json=scope,
        summary_json=summary,
        created_by=created_by,
    )
    db.add(assessment)
    db.flush()

    finding_rows: list[ThreatFinding] = []
    meta_by_fp: dict[str, dict[str, Any]] = {}
    for item in evaluated:
        code = ensure_diagram_code(db, twin.id, "threat_finding", item["stable_fingerprint"], "T", width=3)
        meta_by_fp[item["stable_fingerprint"]] = item
        frow = ThreatFinding(
            assessment_id=assessment.id,
            twin_id=twin.id,
            model_revision=model_revision,
            code=code,
            stable_fingerprint=item["stable_fingerprint"],
            threat_id=item["threat_id"],
            rule_id=item["rule_id"],
            stride_category=item["stride_category"],
            scope_kind=item["scope_kind"],
            target_component_id=item["target_component_id"],
            target_relationship_id=item["target_relationship_id"],
            target_boundary_id=item["target_boundary_id"],
            affected_component_ids=item["affected_component_ids"],
            is_internal_resource=item["is_internal_resource"],
            parent_component_id=item["parent_component_id"],
            status=item["status"],
            likelihood=item["likelihood"],
            impact=item["impact"],
            inherent_risk_score=item["inherent_risk_score"],
            residual_risk_score=item["residual_risk_score"],
            severity=item["severity"],
            title=item["title"],
            rationale=item["rationale"],
            catalog_version=item["catalog_version"],
            rule_version=item["rule_version"],
            evaluated_inputs=item["evaluated_inputs"],
            missing_inputs=item["missing_inputs"],
            matched_controls=item["matched_controls"],
            data_sources=item["data_sources"],
            triage_note=item["triage_note"],
            triage_updated_by=item["triage_updated_by"],
            triage_updated_at=item["triage_updated_at"],
            manual_override=item["manual_override"],
        )
        db.add(frow)
        finding_rows.append(frow)

    db.flush()
    _generate_recommendations(db, twin.id, assessment.id, finding_rows, meta_by_fp, controls_by_id)
    db.commit()
    return get_assessment_detail(db, twin, assessment.id)


def recompute_assessment_summary(db: Session, assessment: ThreatAssessment) -> dict[str, Any]:
    """Recompute and persist summary_json after triage or manual finding edits."""
    findings = list(db.scalars(select(ThreatFinding).where(ThreatFinding.assessment_id == assessment.id)))
    controls = list(db.scalars(select(SecurityControlInstance).where(SecurityControlInstance.twin_id == assessment.twin_id)))
    boundaries = list(db.scalars(select(TrustBoundary).where(TrustBoundary.twin_id == assessment.twin_id)))
    f_dicts = [
        {
            "status": f.status,
            "stride_category": f.stride_category,
            "severity": f.severity,
            "scope_kind": f.scope_kind,
            "inherent_risk_score": f.inherent_risk_score,
            "residual_risk_score": f.residual_risk_score,
            "is_internal_resource": f.is_internal_resource,
        }
        for f in findings
    ]
    ev_by_ctrl, passed_by_ctrl, failed_by_ctrl, _, _ = build_control_verification_maps(db, assessment.twin_id)
    c_dicts = [
        {
            "status": compute_effective_control_state(
                c.status,
                float(c.effectiveness),
                c.id,
                ev_by_ctrl,
                passed_by_ctrl,
                failed_by_ctrl,
            )["status"]
        }
        for c in controls
    ]
    assessment.summary_json = _summarize_findings(f_dicts, c_dicts, boundaries)
    db.flush()
    return assessment.summary_json


def get_assessment_detail(db: Session, twin: Twin, assessment_id: str) -> dict[str, Any]:
    """Assemble full structured payload for an assessment including findings, recommendations, controls, boundaries, evidences & tests.

    Strictly read-only: never inserts, updates, or flushes database rows during GET reads,
    and resolves the pinned snapshot model when `assessment.snapshot_id` is set.
    """
    assessment = db.get(ThreatAssessment, assessment_id)
    if not assessment or assessment.twin_id != twin.id:
        raise ValueError("Assessment not found")

    model = _load_assessment_model(db, twin, assessment)
    types = validate_model(db, model)
    comp_codes = assign_component_codes(db, twin.id, model, types, persist=False)
    nodes_by_id = {c.id: c for c in model.components}

    threats_by_id = {t.id: t for t in db.scalars(select(ThreatDefinition))}
    controls_by_id = {c.id: c for c in db.scalars(select(ControlDefinition))}
    if assessment.snapshot_id:
        boundaries = sync_auto_trust_boundaries(db, twin.id, model, types, persist=False)
    else:
        boundaries = list(
            db.scalars(select(TrustBoundary).where(TrustBoundary.twin_id == twin.id).order_by(TrustBoundary.code))
        )
    boundary_by_id = {b.id: b for b in boundaries}

    findings = list(
        db.scalars(
            select(ThreatFinding)
            .where(ThreatFinding.assessment_id == assessment.id)
            .order_by(ThreatFinding.code)
        )
    )
    recommendations = list(
        db.scalars(
            select(SecurityRecommendation)
            .where(SecurityRecommendation.assessment_id == assessment.id)
            .order_by(SecurityRecommendation.code)
        )
    )
    if assessment.snapshot_id:
        vuln_scan = match_model_vulnerabilities(db, model)
        snapshot_controls, _ = _build_control_map(
            db, twin.id, model, types, controls_by_id, vuln_scan, persist_auto=False
        )
        control_instances = None
    else:
        snapshot_controls = None
        control_instances = list(
            db.scalars(
                select(SecurityControlInstance)
                .where(SecurityControlInstance.twin_id == twin.id)
                .order_by(SecurityControlInstance.code)
            )
        )
    evidences = list(
        db.scalars(
            select(SecurityEvidence)
            .where(SecurityEvidence.twin_id == twin.id)
            .order_by(SecurityEvidence.collected_at.desc())
        )
    )
    tests = list(
        db.scalars(
            select(SecurityVerificationTest)
            .where(SecurityVerificationTest.twin_id == twin.id)
            .order_by(SecurityVerificationTest.created_at.desc())
        )
    )

    ev_by_finding: dict[str, int] = defaultdict(int)
    ev_by_ctrl: dict[str, int] = defaultdict(int)
    for ev in evidences:
        if ev.finding_id:
            ev_by_finding[ev.finding_id] += 1
        if ev.control_instance_id:
            ev_by_ctrl[ev.control_instance_id] += 1
    tst_by_finding: dict[str, int] = defaultdict(int)
    passed_by_ctrl: dict[str, int] = defaultdict(int)
    failed_by_ctrl: dict[str, int] = defaultdict(int)
    for t in tests:
        if t.finding_id:
            tst_by_finding[t.finding_id] += 1
        if t.control_instance_id:
            if t.status == "passed":
                passed_by_ctrl[t.control_instance_id] += 1
            elif t.status == "failed":
                failed_by_ctrl[t.control_instance_id] += 1

    finding_views = []
    for f in findings:
        tdef = threats_by_id.get(f.threat_id)
        comp = nodes_by_id.get(f.target_component_id) if f.target_component_id else None
        par = nodes_by_id.get(f.parent_component_id) if f.parent_component_id else None
        bnd = boundary_by_id.get(f.target_boundary_id) if f.target_boundary_id else None
        finding_views.append(
            {
                "id": f.id,
                "assessment_id": f.assessment_id,
                "code": f.code,
                "stable_fingerprint": f.stable_fingerprint,
                "threat_id": f.threat_id,
                "threat_title": tdef.title if tdef else f.threat_id,
                "mappings": tdef.mappings if tdef else {},
                "rule_id": f.rule_id,
                "rule_version": f.rule_version,
                "catalog_version": f.catalog_version,
                "stride_category": f.stride_category,
                "stride_label": STRIDE_LABELS.get(f.stride_category, f.stride_category),
                "scope_kind": f.scope_kind,
                "target_component_id": f.target_component_id,
                "target_component_code": comp_codes.get(f.target_component_id or ""),
                "target_component_name": comp.name if comp else None,
                "target_relationship_id": f.target_relationship_id,
                "target_boundary_id": f.target_boundary_id,
                "target_boundary_code": bnd.code if bnd else None,
                "target_boundary_name": bnd.name if bnd else None,
                "affected_component_ids": list(f.affected_component_ids or []),
                "affected_component_codes": [comp_codes[cid] for cid in (f.affected_component_ids or []) if cid in comp_codes],
                "is_internal_resource": bool(f.is_internal_resource),
                "parent_component_id": f.parent_component_id,
                "parent_component_code": comp_codes.get(f.parent_component_id or ""),
                "parent_component_name": par.name if par else None,
                "status": f.status,
                "status_label": STATUS_LABELS.get(f.status, f.status),
                "likelihood": f.likelihood,
                "impact": f.impact,
                "inherent_risk_score": float(f.inherent_risk_score),
                "residual_risk_score": float(f.residual_risk_score),
                "severity": f.severity,
                "title": f.title,
                "rationale": f.rationale,
                "evaluated_inputs": f.evaluated_inputs or {},
                "missing_inputs": list(f.missing_inputs or []),
                "matched_controls": list(f.matched_controls or []),
                "data_sources": list(f.data_sources or []),
                "triage_note": f.triage_note,
                "triage_updated_by": f.triage_updated_by,
                "triage_updated_at": f.triage_updated_at.isoformat() if f.triage_updated_at else None,
                "manual_override": bool(f.manual_override),
                "ai_interpretation": f.ai_interpretation,
                "evidence_count": ev_by_finding.get(f.id, 0),
                "verification_test_count": tst_by_finding.get(f.id, 0),
            }
        )

    finding_views.sort(
        key=lambda f: (
            STATUS_ORDER.get(f["status"], 9),
            SEV_ORDER.get(f["severity"], 9),
            -f["residual_risk_score"],
            f["code"],
        )
    )

    rec_views = [
        {
            "id": r.id,
            "assessment_id": r.assessment_id,
            "code": r.code,
            "title": r.title,
            "rationale": r.rationale,
            "remediation_steps": list(r.remediation_steps or []),
            "related_finding_ids": list(r.related_finding_ids or []),
            "related_finding_codes": list(r.related_finding_codes or []),
            "related_threat_ids": list(r.related_threat_ids or []),
            "recommended_control_id": r.recommended_control_id,
            "recommended_control_title": controls_by_id[r.recommended_control_id].title if r.recommended_control_id in controls_by_id else None,
            "target_component_ids": list(r.target_component_ids or []),
            "target_component_codes": [comp_codes[cid] for cid in (r.target_component_ids or []) if cid in comp_codes],
            "priority": r.priority,
            "expected_effect": r.expected_effect,
            "risk_reduction_pct": float(r.risk_reduction_pct),
            "effort_level": r.effort_level,
            "estimated_cost_pln": float(r.estimated_cost_pln),
            "verification_criteria": list(r.verification_criteria or []),
            "status": r.status,
            "updated_at": r.updated_at.isoformat() if r.updated_at else None,
        }
        for r in recommendations
    ]
    rec_views.sort(key=lambda r: (SEV_ORDER.get(r["priority"], 9), -r["risk_reduction_pct"], r["code"]))

    if snapshot_controls is not None:
        ctrl_views = [
            {
                "id": ci["id"],
                "code": ci["code"],
                "control_id": ci["control_id"],
                "control_title": ci["control_title"],
                "control_type": ci["control_type"],
                "layer": ci["layer"],
                "effort_level": controls_by_id[ci["control_id"]].effort_level if ci["control_id"] in controls_by_id else "medium",
                "estimated_cost_pln": float(controls_by_id[ci["control_id"]].estimated_cost_pln) if ci["control_id"] in controls_by_id else 0.0,
                "risk_reduction_weight": float(ci["risk_reduction_weight"]),
                "scope_kind": ci["scope_kind"],
                "target_id": ci["target_id"],
                "target_code": comp_codes.get(ci["target_id"] or "") or (boundary_by_id[ci["target_id"]].code if ci["target_id"] in boundary_by_id else None),
                "target_name": (
                    nodes_by_id[ci["target_id"]].name
                    if ci["target_id"] in nodes_by_id
                    else (boundary_by_id[ci["target_id"]].name if ci["target_id"] in boundary_by_id else None)
                ),
                "status": ci["status"],
                "source": ci["source"],
                "source_detail": ci["source_detail"],
                "effectiveness": float(ci["effectiveness"]),
                "verification_status": ci.get("verification_status", "unverified"),
                "evidence_count": int(ci.get("evidence_count", 0)),
                "passed_test_count": int(ci.get("passed_test_count", 0)),
                "failed_test_count": int(ci.get("failed_test_count", 0)),
                "notes": ci["notes"],
                "updated_at": ci["updated_at"],
            }
            for ci in snapshot_controls
        ]
    else:
        ctrl_views = []
        for ci in (control_instances or []):
            eff = compute_effective_control_state(
                ci.status,
                float(ci.effectiveness),
                ci.id,
                ev_by_ctrl,
                passed_by_ctrl,
                failed_by_ctrl,
            )
            ctrl_views.append(
                {
                    "id": ci.id,
                    "code": ci.code,
                    "control_id": ci.control_id,
                    "control_title": controls_by_id[ci.control_id].title if ci.control_id in controls_by_id else ci.control_id,
                    "control_type": controls_by_id[ci.control_id].control_type if ci.control_id in controls_by_id else "preventive",
                    "layer": controls_by_id[ci.control_id].layer if ci.control_id in controls_by_id else "application",
                    "effort_level": controls_by_id[ci.control_id].effort_level if ci.control_id in controls_by_id else "medium",
                    "estimated_cost_pln": float(controls_by_id[ci.control_id].estimated_cost_pln) if ci.control_id in controls_by_id else 0.0,
                    "risk_reduction_weight": float(controls_by_id[ci.control_id].risk_reduction_weight) if ci.control_id in controls_by_id else 0.35,
                    "scope_kind": ci.scope_kind,
                    "target_id": ci.target_id,
                    "target_code": comp_codes.get(ci.target_id or "") or (boundary_by_id[ci.target_id].code if ci.target_id in boundary_by_id else None),
                    "target_name": (
                        nodes_by_id[ci.target_id].name
                        if ci.target_id in nodes_by_id
                        else (boundary_by_id[ci.target_id].name if ci.target_id in boundary_by_id else None)
                    ),
                    "status": eff["status"],
                    "source": ci.source,
                    "source_detail": ci.source_detail,
                    "effectiveness": eff["effectiveness"],
                    "verification_status": eff["verification_status"],
                    "evidence_count": eff["evidence_count"],
                    "passed_test_count": eff["passed_test_count"],
                    "failed_test_count": eff["failed_test_count"],
                    "notes": ci.notes,
                    "updated_at": ci.updated_at.isoformat() if ci.updated_at else None,
                }
            )

    boundary_views = [
        {
            "id": b.id,
            "code": b.code,
            "name": b.name,
            "boundary_type": b.boundary_type,
            "zone_key": b.zone_key,
            "member_component_ids": list(b.member_component_ids or []),
            "member_component_codes": [comp_codes[cid] for cid in (b.member_component_ids or []) if cid in comp_codes],
            "description": b.description,
            "auto_derived": bool(b.auto_derived),
            "updated_at": b.updated_at.isoformat() if b.updated_at else None,
        }
        for b in boundaries
    ]

    evidence_views = [
        {
            "id": ev.id,
            "finding_id": ev.finding_id,
            "control_instance_id": ev.control_instance_id,
            "component_id": ev.component_id,
            "component_code": comp_codes.get(ev.component_id or ""),
            "evidence_type": ev.evidence_type,
            "title": ev.title,
            "source": ev.source,
            "reference_url": ev.reference_url,
            "content_excerpt": ev.content_excerpt,
            "collected_by": ev.collected_by,
            "collected_at": ev.collected_at.isoformat() if ev.collected_at else None,
        }
        for ev in evidences
    ]

    test_views = [
        {
            "id": t.id,
            "recommendation_id": t.recommendation_id,
            "finding_id": t.finding_id,
            "control_instance_id": t.control_instance_id,
            "title": t.title,
            "test_method": t.test_method,
            "expected_result": t.expected_result,
            "status": t.status,
            "result_notes": t.result_notes,
            "executed_by": t.executed_by,
            "executed_at": t.executed_at.isoformat() if t.executed_at else None,
            "created_at": t.created_at.isoformat() if t.created_at else None,
        }
        for t in tests
    ]

    return {
        "assessment": {
            "id": assessment.id,
            "twin_id": assessment.twin_id,
            "model_revision": assessment.model_revision,
            "snapshot_id": assessment.snapshot_id,
            "catalog_version": assessment.catalog_version,
            "catalog_checksum": assessment.catalog_checksum,
            "engine_version": assessment.engine_version,
            "input_hash_sha256": assessment.input_hash_sha256,
            "scope": assessment.scope_json or {},
            "summary": assessment.summary_json or {},
            "created_at": assessment.created_at.isoformat() if assessment.created_at else None,
            "created_by": assessment.created_by,
        },
        "component_codes": comp_codes,
        "boundaries": boundary_views,
        "findings": finding_views,
        "recommendations": rec_views,
        "controls": ctrl_views,
        "evidences": evidence_views,
        "verification_tests": test_views,
    }


# ================= Numbered Threat Modeling Diagram Payload (5 Views + Mermaid) =================


class AssessmentNotFoundError(LookupError):
    """Raised when a requested ThreatAssessment does not exist or does not belong to the twin."""


DEFAULT_THREAT_MODELING_CRITERIA: tuple[str, ...] = (
    "residual_risk",
    "inherent_risk",
    "shortest_path",
    "control_coverage_gap",
    "blast_radius",
    "worst_case_financial_loss",
)


def _compute_attack_paths_analysis(
    model: Model,
    types: dict[tuple[str, int], ComponentType],
    comp_codes: dict[str, str],
    findings_by_comp: dict[str, list[dict[str, Any]]],
    *,
    findings_by_rel: dict[str, list[dict[str, Any]]] | None = None,
    controls_by_target: dict[str, list[dict[str, Any]]] | None = None,
    boundary_by_comp: dict[str, str] | None = None,
    evidence_refs_by_comp: dict[str, list[str]] | None = None,
    vuln_scan: dict[str, Any] | None = None,
    assessment_id: str | None = None,
    snapshot_id: str | None = None,
    criteria: list[str] | None = None,
    top_k: int = 5,
    custom_weights: Any | None = None,
    search_options: Any | None = None,
    entry_component_ids: list[str] | None = None,
    target_component_ids: list[str] | None = None,
    attack_profile: str = "apt_data_exfiltration",
    attacker_skill: str = "high",
    cost_model: str = "ponemon_ibm",
    simulation_mode: str = "deterministic",
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Run Multi-Criteria Attack Path Analysis over Threat Modeling context and produce legacy + full payloads."""
    from app.domain.sim_engine.attack_paths import (
        CandidateSearchOptions,
        ScenarioContext,
        analyze_attack_paths,
    )

    eff_criteria = list(criteria) if criteria else list(DEFAULT_THREAT_MODELING_CRITERIA)
    eff_opts = search_options or CandidateSearchOptions(
        max_depth=6,
        max_expansions=2000,
        max_candidates=200,
        max_slack_hops=2,
        include_blocked=False,
        include_conditional=True,
    )
    scen = ScenarioContext(
        attack_profile=attack_profile,
        attacker_skill=attacker_skill,
        simulation_mode=simulation_mode,  # type: ignore[arg-type]
        cost_model=cost_model,
        assessment_id=assessment_id,
    )
    analysis = analyze_attack_paths(
        model=model,
        types=types,
        criteria=eff_criteria,
        top_k=top_k,
        search_options=eff_opts,
        scenario=scen,
        custom_weights=custom_weights,
        entry_component_ids=entry_component_ids,
        target_component_ids=target_component_ids,
        snapshot_id=snapshot_id,
        vuln_scan=vuln_scan,
        has_threat_assessment=True,
        findings_by_comp=findings_by_comp,
        findings_by_rel=findings_by_rel or {},
        controls_by_target=controls_by_target or {},
        comp_codes=comp_codes,
        boundary_by_comp=boundary_by_comp or {},
        evidence_refs_by_comp=evidence_refs_by_comp or {},
    )

    nodes_by_id = {c.id: c for c in model.components}
    primary_ranking = analysis.rankings.get("residual_risk") or next(iter(analysis.rankings.values()), None)
    ordered_ids = [item.path_id for item in primary_ranking.items] if primary_ranking else list(analysis.paths.keys())

    legacy_paths: list[dict[str, Any]] = []
    for pid in ordered_ids:
        ap = analysis.paths.get(pid)
        if ap is None:
            continue
        res_mv = ap.metrics.get("residual_risk")
        score_val = float(res_mv.value) if (res_mv is not None and res_mv.value is not None) else 0.0
        tgt_node = nodes_by_id.get(ap.target_component_id)
        legacy_paths.append(
            {
                "id": ap.id,
                "entry_component_id": ap.entry_component_id,
                "entry_code": comp_codes.get(ap.entry_component_id, ap.entry_component_id),
                "target_component_id": ap.target_component_id,
                "target_code": comp_codes.get(ap.target_component_id, ap.target_component_id),
                "target_name": tgt_node.name if tgt_node else ap.target_component_id,
                "node_ids": list(ap.node_ids),
                "node_codes": list(ap.node_codes),
                "edge_ids": list(ap.edge_ids),
                "hop_count": ap.hop_count,
                "finding_codes": list(ap.finding_references)[:10],
                "path_risk_score": round(score_val, 2),
                "validation_status": ap.validation_status.value,
            }
        )

    return legacy_paths, analysis.model_dump(mode="json")


def _compute_attack_paths(
    model: Model,
    types: dict[tuple[str, int], ComponentType],
    comp_codes: dict[str, str],
    findings_by_comp: dict[str, list[dict[str, Any]]],
) -> list[dict[str, Any]]:
    """Backward-compatible helper delegating to Multi-Criteria Attack Path Analysis."""
    legacy_paths, _analysis = _compute_attack_paths_analysis(
        model,
        types,
        comp_codes,
        findings_by_comp,
        top_k=10,
    )
    return legacy_paths


def analyze_threat_assessment_attack_paths(
    db: Session,
    twin: Twin,
    assessment_id: str,
    *,
    include_internal_resources: bool = True,
    criteria: list[str] | None = None,
    top_k: int = 5,
    custom_weights: Any | None = None,
    search_options: Any | None = None,
    entry_component_ids: list[str] | None = None,
    target_component_ids: list[str] | None = None,
    attack_profile: str = "apt_data_exfiltration",
    attacker_skill: str = "high",
    cost_model: str = "ponemon_ibm",
    simulation_mode: str = "deterministic",
) -> dict[str, Any]:
    """Run parameterized Multi-Criteria Attack Path Analysis against a persisted ThreatAssessment."""
    from app.domain.sim_engine.ranking.normalization import validate_and_normalize_weights
    from app.domain.sim_engine.ranking.registry import DEFAULT_CRITERION_REGISTRY

    # Validate criteria & custom weights upfront BEFORE DB/CVE work (M7)
    eff_criteria = list(criteria) if criteria else list(DEFAULT_THREAT_MODELING_CRITERIA)
    if custom_weights is not None and "custom_weighted_score" not in eff_criteria:
        eff_criteria.append("custom_weighted_score")
    validated_criteria = list(DEFAULT_CRITERION_REGISTRY.validate_ids(eff_criteria, domain="attack_path"))
    if custom_weights is not None:
        validate_and_normalize_weights(custom_weights.weights, DEFAULT_CRITERION_REGISTRY, domain="attack_path")

    assessment = db.get(ThreatAssessment, assessment_id)
    if not assessment or assessment.twin_id != twin.id:
        raise AssessmentNotFoundError("Assessment not found")
    detail = get_assessment_detail(db, twin, assessment_id)
    model = _load_assessment_model(db, twin, assessment)
    types = validate_model(db, model)

    if not include_internal_resources:
        visible_comps = [c for c in model.components if not is_internal_node(c, types)]
        vis_ids = {c.id for c in visible_comps}
        model = Model(
            schema_version=model.schema_version,
            components=visible_comps,
            relationships=[r for r in model.relationships if r.source in vis_ids and r.target in vis_ids],
        )

    findings_by_comp: dict[str, list[dict[str, Any]]] = defaultdict(list)
    findings_by_rel: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for f in detail["findings"]:
        if f["target_component_id"]:
            findings_by_comp[f["target_component_id"]].append(f)
        if f["target_relationship_id"]:
            findings_by_rel[f["target_relationship_id"]].append(f)

    controls_by_target: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for c in detail["controls"]:
        controls_by_target[c["target_id"] or "__TWIN__"].append(c)

    boundary_by_comp: dict[str, str] = {}
    for b in detail["boundaries"]:
        for cid in b["member_component_ids"]:
            boundary_by_comp[cid] = b["id"]

    evidence_refs_by_comp: dict[str, list[str]] = defaultdict(list)
    for ev in detail.get("evidences") or []:
        if ev.get("component_id"):
            evidence_refs_by_comp[ev["component_id"]].append(str(ev["id"]))

    # Lazy CVE scan only when requested criteria need vulnerabilities / attack_step / integrity
    cw_keys = tuple(custom_weights.weights.keys()) if custom_weights is not None else ()
    req_stages = DEFAULT_CRITERION_REGISTRY.required_eval_stages(validated_criteria, custom_weight_keys=cw_keys)
    vuln_scan = (
        match_model_vulnerabilities(db, model)
        if (req_stages & {"vulnerabilities", "attack_step", "integrity"})
        else None
    )

    _legacy, analysis_payload = _compute_attack_paths_analysis(
        model,
        types,
        detail["component_codes"],
        findings_by_comp,
        findings_by_rel=findings_by_rel,
        controls_by_target=controls_by_target,
        boundary_by_comp=boundary_by_comp,
        evidence_refs_by_comp=evidence_refs_by_comp,
        vuln_scan=vuln_scan,
        assessment_id=assessment_id,
        snapshot_id=assessment.snapshot_id,
        criteria=validated_criteria,
        top_k=top_k,
        custom_weights=custom_weights,
        search_options=search_options,
        entry_component_ids=entry_component_ids,
        target_component_ids=target_component_ids,
        attack_profile=attack_profile,
        attacker_skill=attacker_skill,
        cost_model=cost_model,
        simulation_mode=simulation_mode,
    )
    return analysis_payload


def build_threat_diagram_payload(
    db: Session,
    twin: Twin,
    assessment_id: str,
    include_internal_resources: bool = True,
) -> dict[str, Any]:
    """Build complete numbered diagram dataset for all 5 views + Mermaid export without mutating base model."""
    assessment = db.get(ThreatAssessment, assessment_id)
    if not assessment or assessment.twin_id != twin.id:
        raise ValueError("Assessment not found")
    detail = get_assessment_detail(db, twin, assessment_id)
    model = _load_assessment_model(db, twin, assessment)
    types = validate_model(db, model)
    comp_codes = detail["component_codes"]
    boundaries = detail["boundaries"]
    findings = detail["findings"]
    controls = detail["controls"]

    comp_to_boundary: dict[str, dict[str, Any]] = {}
    for b in boundaries:
        for cid in b["member_component_ids"]:
            comp_to_boundary[cid] = b

    findings_by_comp: dict[str, list[dict[str, Any]]] = defaultdict(list)
    findings_by_rel: dict[str, list[dict[str, Any]]] = defaultdict(list)
    findings_by_boundary: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for f in findings:
        if f["target_component_id"]:
            findings_by_comp[f["target_component_id"]].append(f)
        if f["target_relationship_id"]:
            findings_by_rel[f["target_relationship_id"]].append(f)
        if f["target_boundary_id"]:
            findings_by_boundary[f["target_boundary_id"]].append(f)

    controls_by_target: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for c in controls:
        t = c["target_id"] or "__TWIN__"
        controls_by_target[t].append(c)

    nodes_by_id = {c.id: c for c in model.components}
    diagram_nodes: list[dict[str, Any]] = []
    for c in model.components:
        internal = is_internal_node(c, types)
        if internal and not include_internal_resources:
            continue
        ct = types.get((c.type_key, c.type_version))
        c_findings = findings_by_comp.get(c.id, [])
        # Also compute child rollup for main components
        child_findings = [
            f for f in findings if f["is_internal_resource"] and f["parent_component_id"] == c.id
        ]
        all_rel_f = [*c_findings, *child_findings]
        active_f = [f for f in all_rel_f if f["status"] in ("confirmed", "needs_verification", "potential")]
        inherent_max = max((float(f["inherent_risk_score"]) for f in all_rel_f), default=0.0)
        residual_max = max((float(f["residual_risk_score"]) for f in active_f), default=0.0)
        inherent_sum = round(sum(float(f["inherent_risk_score"]) for f in all_rel_f), 2)
        residual_sum = round(sum(float(f["residual_risk_score"]) for f in active_f), 2)

        c_ctrls = controls_by_target.get(c.id, [])
        bnd = comp_to_boundary.get(c.id)
        diagram_nodes.append(
            {
                "id": c.id,
                "code": comp_codes.get(c.id, c.id),
                "name": c.name,
                "type_key": c.type_key,
                "type_label": ct.label if ct else c.type_key,
                "category": ct.category if ct else "Component",
                "is_internal": internal,
                "parent_id": c.parent_id,
                "parent_code": comp_codes.get(c.parent_id or ""),
                "boundary_id": bnd["id"] if bnd else None,
                "boundary_code": bnd["code"] if bnd else None,
                "boundary_type": bnd["boundary_type"] if bnd else None,
                "exposed_public": _is_exposed_public(c),
                "data_classification": (c.properties or {}).get("data_classification"),
                "layout": c.layout.model_dump() if hasattr(c.layout, "model_dump") else (dict(c.layout) if isinstance(c.layout, dict) else {}),
                "finding_codes": [f["code"] for f in c_findings],
                "child_finding_codes": [f["code"] for f in child_findings],
                "active_finding_count": len(active_f),
                "confirmed_count": sum(1 for f in all_rel_f if f["status"] == "confirmed"),
                "needs_verification_count": sum(1 for f in all_rel_f if f["status"] == "needs_verification"),
                "mitigated_count": sum(1 for f in all_rel_f if f["status"] == "mitigated"),
                "stride_categories": sorted({f["stride_category"] for f in active_f}),
                "inherent_risk_max": inherent_max,
                "residual_risk_max": residual_max,
                "inherent_risk_sum": inherent_sum,
                "residual_risk_sum": residual_sum,
                "risk_severity": risk_to_severity(residual_max) if active_f else "LOW",
                "controls": c_ctrls,
                "implemented_controls_count": sum(1 for k in c_ctrls if k["status"] == "implemented"),
                "missing_controls_count": sum(1 for k in c_ctrls if k["status"] == "missing"),
            }
        )

    visible_ids = {n["id"] for n in diagram_nodes}
    diagram_edges: list[dict[str, Any]] = []
    for r in model.relationships:
        if r.source not in visible_ids or r.target not in visible_ids:
            continue
        rprops = r.properties or {}
        src_b = comp_to_boundary.get(r.source)
        tgt_b = comp_to_boundary.get(r.target)
        crosses = bool(src_b and tgt_b and src_b["id"] != tgt_b["id"])
        src_n = nodes_by_id[r.source]
        tgt_n = nodes_by_id[r.target]
        funcs = sorted(_extract_active_function_keys(rprops))
        enc_tr = str(rprops.get("encryption_in_transit") or "").strip().lower()
        auth_m = str(rprops.get("auth_mechanism") or "").strip().lower()
        tls_state = (
            "encrypted"
            if (enc_tr in ("tls_1_2", "tls_1_3", "mtls", "ipsec_vpn") or rprops.get("tls_enabled") is True or "tls_termination" in funcs or "mtls_enforcer" in funcs or (tgt_n.properties or {}).get("tls_enabled") is True)
            else ("plaintext" if (enc_tr == "none" or rprops.get("tls_enabled") is False or (tgt_n.properties or {}).get("tls_enabled") is False) else "unknown")
        )
        auth_state = (
            "authenticated"
            if (auth_m in ("api_key", "basic", "jwt_oauth2", "mtls_cert", "scram_sha256", "kerberos", "iam_role") or "mtls_enforcer" in funcs or "jwt_validator" in funcs or "oauth_introspection" in funcs or (tgt_n.properties or {}).get("auth_required") is True)
            else ("unauthenticated" if (auth_m == "none" or (tgt_n.properties or {}).get("auth_required") is False) else "unknown")
        )
        r_findings = findings_by_rel.get(r.id, [])
        r_ctrls = controls_by_target.get(r.id, [])
        diagram_edges.append(
            {
                "id": r.id,
                "source": r.source,
                "target": r.target,
                "source_code": comp_codes.get(r.source, r.source),
                "target_code": comp_codes.get(r.target, r.target),
                "type_key": r.type_key,
                "crosses_boundary": crosses,
                "source_boundary_code": src_b["code"] if src_b else None,
                "target_boundary_code": tgt_b["code"] if tgt_b else None,
                "cross_blueprint": bool((is_internal_node(src_n, types) or is_internal_node(tgt_n, types)) and src_n.parent_id != tgt_n.parent_id),
                "tls_state": tls_state,
                "auth_state": auth_state,
                "data_classification": rprops.get("data_classification") or (tgt_n.properties or {}).get("data_classification") or "unclassified",
                "functions": funcs,
                "finding_codes": [f["code"] for f in r_findings],
                "active_finding_count": sum(1 for f in r_findings if f["status"] in ("confirmed", "needs_verification", "potential")),
                "controls": r_ctrls,
            }
        )

    boundary_by_comp = {cid: b["id"] for cid, b in comp_to_boundary.items()}
    evidence_refs_by_comp: dict[str, list[str]] = defaultdict(list)
    for ev in detail.get("evidences") or []:
        if ev.get("component_id"):
            evidence_refs_by_comp[ev["component_id"]].append(str(ev["id"]))

    attack_paths, attack_path_analysis = _compute_attack_paths_analysis(
        model,
        types,
        comp_codes,
        findings_by_comp,
        findings_by_rel=findings_by_rel,
        controls_by_target=controls_by_target,
        boundary_by_comp=boundary_by_comp,
        evidence_refs_by_comp=evidence_refs_by_comp,
        assessment_id=assessment_id,
        snapshot_id=assessment.snapshot_id,
        top_k=5,
    )
    mermaid_code = _render_numbered_mermaid(diagram_nodes, diagram_edges, boundaries, findings_by_comp)

    return {
        "assessment_id": assessment_id,
        "model_revision": detail["assessment"]["model_revision"],
        "catalog_version": detail["assessment"]["catalog_version"],
        "nodes": diagram_nodes,
        "edges": diagram_edges,
        "boundaries": [
            {
                **b,
                "finding_codes": [f["code"] for f in findings_by_boundary.get(b["id"], [])],
                "controls": controls_by_target.get(b["id"], []),
            }
            for b in boundaries
        ],
        "attack_paths": attack_paths,
        "attack_path_analysis": attack_path_analysis,
        "mermaid": mermaid_code,
    }


def _render_numbered_mermaid(
    nodes: list[dict[str, Any]],
    edges: list[dict[str, Any]],
    boundaries: list[dict[str, Any]],
    findings_by_comp: dict[str, list[dict[str, Any]]],
) -> str:
    """Generate clean Mermaid flowchart with stable C001 / T001 / TB01 identifiers."""
    lines = ["flowchart LR"]
    node_by_id = {n["id"]: n for n in nodes}
    placed: set[str] = set()

    def safe(s: str) -> str:
        return str(s).replace('"', "'").replace("[", "(").replace("]", ")")

    for b in boundaries:
        members = [cid for cid in b["member_component_ids"] if cid in node_by_id]
        if not members:
            continue
        lines.append(f'  subgraph {b["code"]}["{b["code"]}: {safe(b["name"])}"]')
        for cid in members:
            n = node_by_id[cid]
            placed.add(cid)
            tcodes = [f["code"] for f in findings_by_comp.get(cid, []) if f["status"] != "mitigated"][:4]
            t_suffix = f" | {', '.join(tcodes)}" if tcodes else ""
            mid = n["code"].replace(".", "_")
            lines.append(f'    {mid}["{n["code"]}: {safe(n["name"])}{t_suffix}"]')
        lines.append("  end")

    for n in nodes:
        if n["id"] in placed:
            continue
        tcodes = [f["code"] for f in findings_by_comp.get(n["id"], []) if f["status"] != "mitigated"][:4]
        t_suffix = f" | {', '.join(tcodes)}" if tcodes else ""
        mid = n["code"].replace(".", "_")
        lines.append(f'  {mid}["{n["code"]}: {safe(n["name"])}{t_suffix}"]')

    for e in edges:
        sid = e["source_code"].replace(".", "_")
        tid = e["target_code"].replace(".", "_")
        lbl_parts = [e["type_key"]]
        if e["tls_state"] == "encrypted":
            lbl_parts.append("TLS")
        elif e["tls_state"] == "plaintext":
            lbl_parts.append("NO-TLS!")
        if e["finding_codes"]:
            lbl_parts.append(",".join(e["finding_codes"][:2]))
        lbl = safe(" | ".join(lbl_parts))
        lines.append(f'  {sid} -->|"{lbl}"| {tid}')

    return "\n".join(lines)


# ================= Cross-Revision Security Diff =================


def diff_threat_assessments(
    db: Session,
    twin: Twin,
    base_assessment_id: str,
    target_assessment_id: str,
) -> dict[str, Any]:
    """Compare two Threat Modeling assessments (e.g. across model revisions or catalog versions)."""
    base = db.get(ThreatAssessment, base_assessment_id)
    target = db.get(ThreatAssessment, target_assessment_id)
    if not base or base.twin_id != twin.id or not target or target.twin_id != twin.id:
        raise ValueError("One or both assessments were not found for this twin")

    base_findings = {
        f.stable_fingerprint: f
        for f in db.scalars(select(ThreatFinding).where(ThreatFinding.assessment_id == base.id))
    }
    target_findings = {
        f.stable_fingerprint: f
        for f in db.scalars(select(ThreatFinding).where(ThreatFinding.assessment_id == target.id))
    }

    added = []
    removed = []
    changed = []
    unchanged_count = 0

    for fp, tf in sorted(target_findings.items()):
        if fp not in base_findings:
            added.append(
                {
                    "code": tf.code,
                    "title": tf.title,
                    "stride_category": tf.stride_category,
                    "status": tf.status,
                    "severity": tf.severity,
                    "residual_risk_score": float(tf.residual_risk_score),
                    "scope_kind": tf.scope_kind,
                }
            )
        else:
            bf = base_findings[fp]
            if (
                bf.status != tf.status
                or bf.severity != tf.severity
                or abs(float(bf.residual_risk_score) - float(tf.residual_risk_score)) >= 0.01
            ):
                changed.append(
                    {
                        "code": tf.code,
                        "title": tf.title,
                        "stride_category": tf.stride_category,
                        "before_status": bf.status,
                        "after_status": tf.status,
                        "before_severity": bf.severity,
                        "after_severity": tf.severity,
                        "before_residual_risk": float(bf.residual_risk_score),
                        "after_residual_risk": float(tf.residual_risk_score),
                        "risk_delta": round(float(tf.residual_risk_score) - float(bf.residual_risk_score), 2),
                    }
                )
            else:
                unchanged_count += 1

    for fp, bf in sorted(base_findings.items()):
        if fp not in target_findings:
            removed.append(
                {
                    "code": bf.code,
                    "title": bf.title,
                    "stride_category": bf.stride_category,
                    "previous_status": bf.status,
                    "previous_severity": bf.severity,
                    "previous_residual_risk": float(bf.residual_risk_score),
                    "scope_kind": bf.scope_kind,
                }
            )

    bsum = base.summary_json or {}
    tsum = target.summary_json or {}
    return {
        "base": {
            "id": base.id,
            "model_revision": base.model_revision,
            "catalog_version": base.catalog_version,
            "created_at": base.created_at.isoformat() if base.created_at else None,
            "summary": bsum,
        },
        "target": {
            "id": target.id,
            "model_revision": target.model_revision,
            "catalog_version": target.catalog_version,
            "created_at": target.created_at.isoformat() if target.created_at else None,
            "summary": tsum,
        },
        "deltas": {
            "total_findings_delta": int(tsum.get("total_findings", 0)) - int(bsum.get("total_findings", 0)),
            "active_findings_delta": int(tsum.get("active_findings", 0)) - int(bsum.get("active_findings", 0)),
            "residual_risk_delta": round(float(tsum.get("total_residual_risk", 0)) - float(bsum.get("total_residual_risk", 0)), 2),
            "control_coverage_delta": round(float(tsum.get("control_coverage_pct", 0)) - float(bsum.get("control_coverage_pct", 0)), 1),
        },
        "added_findings": added,
        "removed_findings": removed,
        "changed_findings": changed,
        "unchanged_count": unchanged_count,
    }


# ================= What-If Control Implementation Simulator (Optimization Hook) =================


def evaluate_with_control_overrides(
    db: Session,
    twin: Twin,
    assessment_id: str,
    overrides: list[dict[str, Any]],
) -> dict[str, Any]:
    """Non-destructive what-if evaluation of hypothetical security controls.

    Prepares the architecture for future multi-criteria cyber-resilience optimization (cost vs effort vs risk reduction).
    """
    assessment = db.get(ThreatAssessment, assessment_id)
    if not assessment or assessment.twin_id != twin.id:
        raise ValueError("Assessment not found")

    model = _load_assessment_model(db, twin, assessment)
    types = validate_model(db, model)
    catalog_meta = get_active_catalog_meta(db)
    threats_by_id = {t.id: t for t in db.scalars(select(ThreatDefinition))}
    controls_by_id = {c.id: c for c in db.scalars(select(ControlDefinition))}
    rules = list(db.scalars(select(ThreatRule).order_by(ThreatRule.id)))
    if assessment.snapshot_id:
        boundaries = sync_auto_trust_boundaries(db, twin.id, model, types, persist=False)
    else:
        boundaries = list(db.scalars(select(TrustBoundary).where(TrustBoundary.twin_id == twin.id)))
    vuln_scan = match_model_vulnerabilities(db, model)

    sim_controls, sim_index = _build_control_map(
        db,
        twin.id,
        model,
        types,
        controls_by_id,
        vuln_scan,
        persist_auto=False,
        control_overrides=overrides,
    )

    sim_findings = evaluate_model_threats(
        db,
        twin.id,
        model,
        types,
        boundaries,
        sim_controls,
        sim_index,
        vuln_scan,
        threats_by_id,
        controls_by_id,
        rules,
        catalog_meta,
        assessment.scope_json or {"include_internal_resources": True},
    )
    sim_summary = _summarize_findings(sim_findings, sim_controls, boundaries)

    base_rows = {
        f.stable_fingerprint: f
        for f in db.scalars(select(ThreatFinding).where(ThreatFinding.assessment_id == assessment.id))
    }
    impacted: list[dict[str, Any]] = []
    for sf in sim_findings:
        bf = base_rows.get(sf["stable_fingerprint"])
        if not bf:
            continue
        if bf.status != sf["status"] or abs(float(bf.residual_risk_score) - float(sf["residual_risk_score"])) >= 0.05:
            impacted.append(
                {
                    "code": bf.code,
                    "title": bf.title,
                    "before_status": bf.status,
                    "after_status": sf["status"],
                    "before_residual_risk": float(bf.residual_risk_score),
                    "after_residual_risk": float(sf["residual_risk_score"]),
                    "risk_saved": round(float(bf.residual_risk_score) - float(sf["residual_risk_score"]), 2),
                }
            )

    total_cost = 0.0
    effort_counts: dict[str, int] = {"low": 0, "medium": 0, "high": 0}
    for ov in overrides:
        cdef = controls_by_id.get(ov["control_id"])
        if cdef:
            total_cost += float(cdef.estimated_cost_pln or 0.0)
            effort_counts[cdef.effort_level] = effort_counts.get(cdef.effort_level, 0) + 1

    base_res = float((assessment.summary_json or {}).get("total_residual_risk", 0.0))
    sim_res = float(sim_summary.get("total_residual_risk", 0.0))
    risk_saved_total = round(max(0.0, base_res - sim_res), 2)
    risk_saved_pct = round((risk_saved_total / base_res) * 100.0, 1) if base_res > 0 else 0.0
    roi = round(risk_saved_total / (total_cost / 1000.0), 3) if total_cost > 0 else risk_saved_total

    return {
        "assessment_id": assessment.id,
        "overrides_applied": overrides,
        "before_summary": assessment.summary_json or {},
        "after_summary": sim_summary,
        "risk_saved_total": risk_saved_total,
        "risk_saved_pct": risk_saved_pct,
        "estimated_cost_pln": round(total_cost, 2),
        "effort_breakdown": effort_counts,
        "risk_reduction_per_1000_pln": roi,
        "impacted_findings": sorted(impacted, key=lambda x: -x["risk_saved"]),
    }
