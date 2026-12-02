"""Persistent Misconfiguration Database (CIS, OWASP, Vendor Docs + Custom Rules)."""
from __future__ import annotations

import re
from typing import Any

from fastapi import HTTPException
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.core.security import validate_safe_http_url
from app.domain.schemas import MisconfigurationCreate, MisconfigurationUpdate
from app.domain.semantics.catalog_contract import SimulationSupportStatus
from app.domain.sim_engine.misconfigurations import get_misconfiguration_definition
from app.persistence.models import Misconfiguration
from app.registry.manuals import get_misconfig_manual_url
from app.registry.misconfigs import (
    PRODUCT_ALIASES,
    PRODUCT_MISCONFIGS,
    UNIVERSAL_MISCONFIGS,
    get_misconfig_by_code,
    get_misconfigs_for_component,
)

_SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}

_CATEGORY_TO_PRODUCT = {
    "Database": "postgresql",
    "Cache": "redis",
    "Messaging": "rabbitmq",
    "Network": "nginx",
    "Security": "fortigate",
    "Identity & IAM": "keycloak",
    "Storage": "minio",
    "Observability": "grafana",
    "DevOps & CI/CD": "gitlab",
    "AI & Analytics": "vllm_inference",
    "Platform": "kubernetes",
    "Compute": "proxmox",
    "Operating system": "ubuntu",
    "Application": "fastapi",
    "Enterprise Apps": "sap_erp",
    "Endpoints & OT": "workstation_fleet",
    "Blueprint Resource": "kubernetes",
}

_BUILTIN_MAP: dict[str, tuple[str, dict[str, Any]]] = {}
for _pkey, _items in PRODUCT_MISCONFIGS.items():
    for _item in _items:
        _BUILTIN_MAP[_item["code"]] = (_pkey, _item)
for _item in UNIVERSAL_MISCONFIGS:
    _BUILTIN_MAP[_item["code"]] = ("*", _item)


def get_builtin_misconfig(code: str) -> tuple[str, dict[str, Any]] | None:
    return _BUILTIN_MAP.get(code) or _BUILTIN_MAP.get(code.strip().upper())


def _default_doc_url(code: str, product_key: str, source_ref: str = "") -> str:
    pkey = product_key if product_key != "*" else "universal"
    return get_misconfig_manual_url(code, pkey, None, source_ref or None)


def seed_misconfigurations(db: Session) -> int:
    """Seed built-in documented misconfigurations if not yet present in DB.

    Existing rows are preserved so user edits (e.g. fixed manual URLs or custom tuning)
    persist across restarts.
    """
    existing = set(db.scalars(select(Misconfiguration.code)))
    inserted = 0
    for code, (pkey, item) in _BUILTIN_MAP.items():
        if code in existing:
            continue
        doc_url = item.get("doc_url") or _default_doc_url(code, pkey, item.get("source_ref", ""))
        db.add(
            Misconfiguration(
                code=code,
                product_key=pkey,
                title=item["title"],
                severity=item["severity"],
                area=item["area"],
                source_ref=item["source_ref"],
                detail=item["detail"],
                remediation=item["remediation"],
                exploit_bonus=float(item["exploit_bonus"]),
                impact_types=list(item.get("impact_types") or []),
                auto_hint=item.get("auto_hint"),
                doc_url=doc_url,
                is_custom=False,
            )
        )
        inserted += 1
    if inserted:
        db.commit()
    return inserted


def misconfig_view(row: Misconfiguration) -> dict[str, Any]:
    builtin = get_builtin_misconfig(row.code)
    formal = get_misconfiguration_definition(row.code)
    default_url = (
        _default_doc_url(row.code, builtin[0], builtin[1].get("source_ref", ""))
        if builtin
        else _default_doc_url(row.code, row.product_key, row.source_ref)
    )
    return {
        "code": row.code,
        "product_key": row.product_key,
        "title": row.title,
        "severity": row.severity,
        "area": row.area,
        "source_ref": row.source_ref,
        "detail": row.detail,
        "remediation": row.remediation,
        "exploit_bonus": float(row.exploit_bonus),
        "impact_types": list(row.impact_types or []),
        "auto_hint": row.auto_hint,
        "formal_rule_id": formal.id if formal else None,
        "detection_ast": formal.detection_ast.model_dump(mode="json") if formal else None,
        "impact_classes": [cls.value for cls in formal.impact_classes()] if formal else [],
        "direct_compromise": False,
        "simulation_support": (
            formal.simulation_support.value if formal else SimulationSupportStatus.DETECTION_ONLY.value
        ),
        "doc_url": (row.doc_url or "").strip() or default_url,
        "default_doc_url": default_url,
        "is_custom": bool(row.is_custom),
        "is_builtin": builtin is not None,
        "updated_at": row.updated_at.isoformat() if row.updated_at else None,
    }


def get_misconfig_by_code_db(db: Session | None, code: str) -> dict[str, Any] | None:
    if db is not None:
        row = db.get(Misconfiguration, code) or db.get(Misconfiguration, code.strip().upper())
        if row is not None:
            return misconfig_view(row)
    return get_misconfig_by_code(code)


def get_misconfigs_by_codes_db(
    db: Session | None, codes: set[str] | list[str] | tuple[str, ...]
) -> dict[str, dict[str, Any]]:
    """Batch-load misconfiguration specs for a set of codes in 1 DB query (eliminates N+1, INFRA-386)."""
    if not codes:
        return {}
    raw_codes = [c for c in dict.fromkeys(codes) if isinstance(c, str) and c]
    if not raw_codes:
        return {}

    result: dict[str, dict[str, Any]] = {}
    if db is not None:
        lookup_keys: list[str] = []
        seen_lookup: set[str] = set()
        for c in raw_codes:
            for variant in (c, c.strip().upper()):
                if variant and variant not in seen_lookup:
                    seen_lookup.add(variant)
                    lookup_keys.append(variant)

        db_by_code: dict[str, dict[str, Any]] = {}
        # Chunk at 500 to stay comfortably below SQLite bind-parameter limits
        for start in range(0, len(lookup_keys), 500):
            chunk = lookup_keys[start : start + 500]
            rows = db.scalars(select(Misconfiguration).where(Misconfiguration.code.in_(chunk))).all()
            for row in rows:
                db_by_code[row.code] = misconfig_view(row)

        for c in raw_codes:
            spec = db_by_code.get(c) or db_by_code.get(c.strip().upper())
            if spec is not None:
                result[c] = spec

    for c in raw_codes:
        if c not in result:
            builtin_spec = get_misconfig_by_code(c)
            if builtin_spec is not None:
                result[c] = builtin_spec
    return result


def get_misconfigs_for_component_db(
    db: Session, type_key: str, category: str | None = None
) -> list[dict[str, Any]]:
    """Return all DB misconfigurations applicable to a component type_key / category."""
    total_rows = db.scalar(select(func.count(Misconfiguration.code))) or 0
    if total_rows == 0:
        return get_misconfigs_for_component(type_key, category)

    resolved = PRODUCT_ALIASES.get(type_key, type_key)
    if resolved == type_key:
        if type_key.startswith("rabbitmq_"):
            resolved = "rabbitmq"
        elif type_key.startswith("pg_"):
            resolved = "postgresql"
        elif type_key.startswith("k8s_"):
            resolved = "kubernetes"
        elif type_key.startswith("artifactory"):
            resolved = "harbor"
    keys_to_query = [type_key]
    if resolved != type_key:
        keys_to_query.append(resolved)

    specific_rows = list(
        db.scalars(
            select(Misconfiguration).where(Misconfiguration.product_key.in_(keys_to_query))
        )
    )

    if not specific_rows and category:
        mapped = _CATEGORY_TO_PRODUCT.get(category)
        if mapped:
            specific_rows = list(
                db.scalars(
                    select(Misconfiguration).where(Misconfiguration.product_key == mapped)
                )
            )

    universal_rows = list(
        db.scalars(select(Misconfiguration).where(Misconfiguration.product_key == "*"))
    )

    # Order: exact type_key first, then alias, then universal; within group by severity desc
    def _rank(r: Misconfiguration) -> tuple[int, int, str]:
        group = 0 if r.product_key == type_key else 1 if r.product_key != "*" else 2
        return (group, _SEV_ORDER.get(r.severity, 9), r.code)

    merged: list[Misconfiguration] = []
    seen: set[str] = set()
    for row in sorted(specific_rows + universal_rows, key=_rank):
        if row.code not in seen:
            merged.append(row)
            seen.add(row.code)

    return [misconfig_view(r) for r in merged]


def list_misconfigurations_db(
    db: Session,
    product_key: str | None = None,
    severity: str | None = None,
    area: str | None = None,
    only_custom: bool | None = None,
    q: str | None = None,
    limit: int = 500,
) -> dict[str, Any]:
    stmt = select(Misconfiguration)
    if product_key:
        pk = product_key.strip().lower()
        resolved = PRODUCT_ALIASES.get(pk, pk)
        if resolved != pk:
            stmt = stmt.where(Misconfiguration.product_key.in_([pk, resolved]))
        else:
            stmt = stmt.where(Misconfiguration.product_key == pk)
    if severity:
        stmt = stmt.where(Misconfiguration.severity == severity.strip().upper())
    if area:
        stmt = stmt.where(Misconfiguration.area == area.strip())
    if only_custom is True:
        stmt = stmt.where(Misconfiguration.is_custom.is_(True))
    if q:
        pat = f"%{q.strip()}%"
        stmt = stmt.where(
            or_(
                Misconfiguration.code.ilike(pat),
                Misconfiguration.title.ilike(pat),
                Misconfiguration.detail.ilike(pat),
                Misconfiguration.remediation.ilike(pat),
                Misconfiguration.product_key.ilike(pat),
                Misconfiguration.area.ilike(pat),
                Misconfiguration.source_ref.ilike(pat),
            )
        )

    rows = list(db.scalars(stmt))
    rows.sort(
        key=lambda r: (
            _SEV_ORDER.get(r.severity, 9),
            0 if r.is_custom else 1,
            r.product_key,
            r.code,
        )
    )
    items = [misconfig_view(r) for r in rows[:limit]]

    total = db.scalar(select(func.count(Misconfiguration.code))) or 0
    critical = (
        db.scalar(
            select(func.count(Misconfiguration.code)).where(Misconfiguration.severity == "CRITICAL")
        )
        or 0
    )
    high = (
        db.scalar(
            select(func.count(Misconfiguration.code)).where(Misconfiguration.severity == "HIGH")
        )
        or 0
    )
    medium = (
        db.scalar(
            select(func.count(Misconfiguration.code)).where(Misconfiguration.severity == "MEDIUM")
        )
        or 0
    )
    low = (
        db.scalar(
            select(func.count(Misconfiguration.code)).where(Misconfiguration.severity == "LOW")
        )
        or 0
    )
    custom_count = (
        db.scalar(
            select(func.count(Misconfiguration.code)).where(Misconfiguration.is_custom.is_(True))
        )
        or 0
    )
    products = sorted(
        set(db.scalars(select(Misconfiguration.product_key).distinct()))
    )
    areas = sorted(
        set(db.scalars(select(Misconfiguration.area).distinct()))
    )

    return {
        "stats": {
            "total": total,
            "critical": critical,
            "high": high,
            "medium": medium,
            "low": low,
            "custom_count": custom_count,
            "products": products,
            "areas": areas,
        },
        "items": items,
    }


def create_misconfiguration(db: Session, body: MisconfigurationCreate) -> dict[str, Any]:
    clean_code = re.sub(r"[^A-Z0-9_]+", "_", body.code.strip().upper()).strip("_")
    if len(clean_code) < 3:
        raise HTTPException(
            status_code=422,
            detail="Kod błędu musi zawierać co najmniej 3 znaki alfanumeryczne (np. CUSTOM_PG_TRUST).",
        )
    if db.get(Misconfiguration, clean_code) is not None:
        raise HTTPException(
            status_code=409,
            detail=f"Błąd konfiguracyjny o kodzie '{clean_code}' już istnieje w bazie.",
        )

    product_key = body.product_key.strip().lower()
    raw_doc_url = body.doc_url.strip()
    if raw_doc_url:
        try:
            doc_url = validate_safe_http_url(raw_doc_url, field_name="doc_url", max_length=1000)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
    else:
        doc_url = _default_doc_url(clean_code, product_key, body.source_ref)

    row = Misconfiguration(
        code=clean_code,
        product_key=product_key,
        title=body.title.strip(),
        severity=body.severity,
        area=body.area.strip(),
        source_ref=body.source_ref.strip(),
        detail=body.detail.strip(),
        remediation=body.remediation.strip(),
        exploit_bonus=float(body.exploit_bonus),
        impact_types=[str(x).strip() for x in body.impact_types if str(x).strip()],
        auto_hint=body.auto_hint.strip() if body.auto_hint else None,
        doc_url=doc_url,
        is_custom=True,
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return misconfig_view(row)


def update_misconfiguration(
    db: Session, code: str, body: MisconfigurationUpdate
) -> dict[str, Any]:
    row = db.get(Misconfiguration, code) or db.get(Misconfiguration, code.strip().upper())
    if row is None:
        raise HTTPException(status_code=404, detail="Misconfiguration not found")

    if body.product_key is not None:
        row.product_key = body.product_key.strip().lower()
    if body.title is not None:
        row.title = body.title.strip()
    if body.severity is not None:
        row.severity = body.severity
    if body.area is not None:
        row.area = body.area.strip()
    if body.source_ref is not None:
        row.source_ref = body.source_ref.strip()
    if body.detail is not None:
        row.detail = body.detail.strip()
    if body.remediation is not None:
        row.remediation = body.remediation.strip()
    if body.exploit_bonus is not None:
        row.exploit_bonus = float(body.exploit_bonus)
    if body.impact_types is not None:
        row.impact_types = [str(x).strip() for x in body.impact_types if str(x).strip()]
    if body.auto_hint is not None:
        row.auto_hint = body.auto_hint.strip() or None
    if body.doc_url is not None:
        raw_doc_url = body.doc_url.strip()
        if raw_doc_url:
            try:
                row.doc_url = validate_safe_http_url(raw_doc_url, field_name="doc_url", max_length=1000)
            except ValueError as exc:
                raise HTTPException(status_code=422, detail=str(exc)) from exc
        else:
            row.doc_url = ""

    db.commit()
    db.refresh(row)
    return misconfig_view(row)


def reset_misconfiguration(db: Session, code: str) -> dict[str, Any]:
    builtin = get_builtin_misconfig(code)
    if builtin is None:
        raise HTTPException(
            status_code=404,
            detail="Tylko wbudowane błędy konfiguracyjne można przywrócić do wartości domyślnych.",
        )
    pkey, item = builtin
    row = db.get(Misconfiguration, item["code"])
    doc_url = item.get("doc_url") or _default_doc_url(item["code"], pkey, item.get("source_ref", ""))
    if row is None:
        row = Misconfiguration(
            code=item["code"],
            product_key=pkey,
            title=item["title"],
            severity=item["severity"],
            area=item["area"],
            source_ref=item["source_ref"],
            detail=item["detail"],
            remediation=item["remediation"],
            exploit_bonus=float(item["exploit_bonus"]),
            impact_types=list(item.get("impact_types") or []),
            auto_hint=item.get("auto_hint"),
            doc_url=doc_url,
            is_custom=False,
        )
        db.add(row)
    else:
        row.product_key = pkey
        row.title = item["title"]
        row.severity = item["severity"]
        row.area = item["area"]
        row.source_ref = item["source_ref"]
        row.detail = item["detail"]
        row.remediation = item["remediation"]
        row.exploit_bonus = float(item["exploit_bonus"])
        row.impact_types = list(item.get("impact_types") or [])
        row.auto_hint = item.get("auto_hint")
        row.doc_url = doc_url
        row.is_custom = False
    db.commit()
    db.refresh(row)
    return misconfig_view(row)


def delete_misconfiguration(db: Session, code: str) -> None:
    row = db.get(Misconfiguration, code) or db.get(Misconfiguration, code.strip().upper())
    if row is None:
        raise HTTPException(status_code=404, detail="Misconfiguration not found")
    db.delete(row)
    db.commit()
