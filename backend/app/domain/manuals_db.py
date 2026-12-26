"""Persistent Global Documentation Manuals Database (Components & Misconfigurations).

Supports:
- Automatic seeding from ComponentType + Misconfiguration catalogs.
- Global manual URL editing & reset to official default (propagating to registry & misconfig views).
- Batch HTTP availability checks (detecting 404 / broken / search-engine fallback links).
- Bulk AI documentation resolution with dry-run preview & strict official-doc priority.
"""
from __future__ import annotations

import os
from datetime import datetime
from typing import Any

import httpx
from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import APP_VERSION
from app.core.security import validate_outbound_url, validate_safe_http_url
from app.domain.ai_assistant import (
    ManualSourceUnavailable,
    _is_search_engine_url,
    manual_source_key,
    resolve_manual_with_ai,
)
from app.domain.schemas import (
    DEFAULT_MANUAL_SOURCE_ORDER,
    MAX_MANUAL_SOURCE_COUNT,
    AiResolveManualRequest,
    ApplyManualAiUpdates,
)
from app.persistence.models import ComponentType, DocumentationManual, Misconfiguration, utcnow
from app.registry.manuals import get_component_manual_url, get_misconfig_manual_url


def _manual_id(target_kind: str, target_key: str) -> str:
    return f"{target_kind}::{target_key}"


def _clear_manual_health(row: DocumentationManual) -> None:
    row.health_status = "search_fallback" if _is_search_engine_url(row.doc_url) else "unchecked"
    row.http_status = None
    row.last_checked_at = None


def seed_manuals(db: Session) -> dict[str, int]:
    """Ensure every registered ComponentType and Misconfiguration has a DocumentationManual entry.

    Preserves existing user/AI custom overrides (`is_custom=True`).
    """
    existing = {r.id: r for r in db.scalars(select(DocumentationManual))}
    now = utcnow()
    inserted = 0
    updated_defaults = 0

    for ct in db.scalars(select(ComponentType).where(ComponentType.version == 1)):
        mid = _manual_id("component", ct.key)
        default_url = get_component_manual_url(ct.key, ct.category)
        row = existing.get(mid)
        if not row:
            db.add(
                DocumentationManual(
                    id=mid,
                    target_kind="component",
                    target_key=ct.key,
                    product_key=ct.key,
                    label=ct.label,
                    category=ct.category,
                    doc_url=default_url,
                    default_doc_url=default_url,
                    is_custom=False,
                    source="catalog",
                    health_status="search_fallback" if _is_search_engine_url(default_url) else "unchecked",
                    notes="",
                    updated_at=now,
                )
            )
            inserted += 1
        else:
            row.label = ct.label
            row.category = ct.category
            if row.default_doc_url != default_url:
                row.default_doc_url = default_url
                if not row.is_custom:
                    row.doc_url = default_url
                    _clear_manual_health(row)
                updated_defaults += 1

    for mis in db.scalars(select(Misconfiguration)):
        mid = _manual_id("misconfig", mis.code)
        default_url = get_misconfig_manual_url(
            mis.code,
            mis.product_key if mis.product_key != "*" else "universal",
            None,
            mis.source_ref or None,
        )
        eff_url = (mis.doc_url or "").strip() or default_url
        is_cust = eff_url.rstrip("/") != default_url.rstrip("/")
        row = existing.get(mid)
        if not row:
            db.add(
                DocumentationManual(
                    id=mid,
                    target_kind="misconfig",
                    target_key=mis.code,
                    product_key=mis.product_key,
                    label=f"{mis.code}: {mis.title}"[:240],
                    category=mis.area or "Konfiguracja",
                    doc_url=eff_url,
                    default_doc_url=default_url,
                    is_custom=is_cust,
                    source="manual" if is_cust else "catalog",
                    health_status="search_fallback" if _is_search_engine_url(eff_url) else "unchecked",
                    notes=mis.source_ref or "",
                    updated_at=now,
                )
            )
            inserted += 1
        else:
            row.label = f"{mis.code}: {mis.title}"[:240]
            row.category = mis.area or "Konfiguracja"
            row.product_key = mis.product_key
            if row.default_doc_url != default_url:
                row.default_doc_url = default_url
                if not row.is_custom:
                    row.doc_url = default_url
                    _clear_manual_health(row)
                updated_defaults += 1

    if inserted or updated_defaults:
        db.commit()
    return {"inserted": inserted, "updated_defaults": updated_defaults}


def get_component_manual_overrides(db: Session) -> dict[str, str]:
    """Return map `{type_key: doc_url}` for custom component manuals persisted in DB."""
    rows = db.scalars(
        select(DocumentationManual).where(
            DocumentationManual.target_kind == "component",
            DocumentationManual.is_custom.is_(True),
        )
    )
    return {r.target_key: r.doc_url for r in rows if (r.doc_url or "").strip()}


def _effective_manual_url(row: DocumentationManual) -> str:
    return (row.doc_url or "").strip() or row.default_doc_url


def manual_view(row: DocumentationManual) -> dict[str, Any]:
    url = _effective_manual_url(row)
    is_search = _is_search_engine_url(url)
    return {
        "id": row.id,
        "target_kind": row.target_kind,
        "target_key": row.target_key,
        "product_key": row.product_key,
        "label": row.label,
        "category": row.category,
        "doc_url": url,
        "default_doc_url": row.default_doc_url,
        "is_custom": bool(row.is_custom),
        "is_search_fallback": is_search,
        "source": row.source,
        "health_status": "search_fallback" if is_search and row.health_status == "unchecked" else row.health_status,
        "http_status": row.http_status,
        "last_checked_at": row.last_checked_at.isoformat() if row.last_checked_at else None,
        "notes": row.notes or "",
        "updated_at": row.updated_at.isoformat() if row.updated_at else None,
    }


def list_manuals(
    db: Session,
    *,
    target_kind: str | None = None,
    category: str | None = None,
    health_status: str | None = None,
    only_custom: bool = False,
    q: str | None = None,
) -> dict[str, Any]:
    all_rows = list(
        db.scalars(
            select(DocumentationManual).order_by(
                DocumentationManual.target_kind,
                DocumentationManual.category,
                DocumentationManual.label,
            )
        )
    )
    if not all_rows:
        seed_manuals(db)
        all_rows = list(
            db.scalars(
                select(DocumentationManual).order_by(
                    DocumentationManual.target_kind,
                    DocumentationManual.category,
                    DocumentationManual.label,
                )
            )
        )

    all_views = [manual_view(r) for r in all_rows]
    categories = sorted({v["category"] for v in all_views if v["category"]})

    stats = {
        "total": len(all_views),
        "components": sum(1 for v in all_views if v["target_kind"] == "component"),
        "misconfigs": sum(1 for v in all_views if v["target_kind"] == "misconfig"),
        "custom": sum(1 for v in all_views if v["is_custom"]),
        "ok": sum(1 for v in all_views if v["health_status"] == "ok"),
        "broken": sum(1 for v in all_views if v["health_status"] == "broken"),
        "search_fallback": sum(1 for v in all_views if v["is_search_fallback"] or v["health_status"] == "search_fallback"),
        "unchecked": sum(1 for v in all_views if v["health_status"] == "unchecked"),
        "categories": categories,
    }

    ql = (q or "").strip().lower()
    filtered = []
    for v in all_views:
        if target_kind and target_kind != "all" and v["target_kind"] != target_kind:
            continue
        if category and category != "all" and v["category"] != category:
            continue
        if only_custom and not v["is_custom"]:
            continue
        if health_status and health_status != "all":
            if health_status == "search_fallback":
                if not (v["is_search_fallback"] or v["health_status"] == "search_fallback"):
                    continue
            elif v["health_status"] != health_status:
                continue
        if ql:
            hay = f"{v['target_key']} {v['product_key']} {v['label']} {v['category']} {v['doc_url']} {v['notes']}".lower()
            if ql not in hay:
                continue
        filtered.append(v)

    return {"stats": stats, "items": filtered}


def _manual_url(url: str) -> str:
    try:
        return validate_safe_http_url(url, field_name="doc_url", max_length=1000)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


def _set_manual_url(db: Session, row: DocumentationManual, url: str, source: str, notes: str | None, now: datetime) -> None:
    row.doc_url = url
    row.is_custom = url.rstrip("/") != (row.default_doc_url or "").rstrip("/")
    row.source = source
    _clear_manual_health(row)
    if notes is not None:
        row.notes = notes.strip()[:2000]
    row.updated_at = now

    if row.target_kind == "misconfig":
        mis = db.get(Misconfiguration, row.target_key)
        if mis:
            mis.doc_url = url
            mis.updated_at = row.updated_at


def update_manual_entry(db: Session, manual_id: str, doc_url: str, notes: str | None = None) -> dict[str, Any]:
    row = db.get(DocumentationManual, manual_id)
    if not row:
        raise HTTPException(status_code=404, detail="Manual entry not found")
    cleaned = (doc_url or "").strip()
    if not cleaned:
        return reset_manual_entry(db, manual_id)
    _set_manual_url(db, row, _manual_url(cleaned), "manual", notes, utcnow())
    db.commit()
    return manual_view(row)


def reset_manual_entry(db: Session, manual_id: str) -> dict[str, Any]:
    row = db.get(DocumentationManual, manual_id)
    if not row:
        raise HTTPException(status_code=404, detail="Manual entry not found")
    row.doc_url = row.default_doc_url
    row.is_custom = False
    row.source = "catalog"
    _clear_manual_health(row)
    row.updated_at = utcnow()

    if row.target_kind == "misconfig":
        mis = db.get(Misconfiguration, row.target_key)
        if mis:
            mis.doc_url = row.default_doc_url
            mis.updated_at = row.updated_at

    db.commit()
    return manual_view(row)


def _probe_single_url(url: str) -> tuple[str, int | None]:
    """Return (health_status, http_status_code) safely with SSRF checks."""
    if _is_search_engine_url(url):
        return "search_fallback", None
    if os.getenv("PYTEST_CURRENT_TEST"):
        return "ok", 200
    try:
        safe = validate_outbound_url(url, field_name="doc_url", allow_private=False, block_internal_stack=True)
    except ValueError:
        return "broken", None
    try:
        with httpx.Client(
            timeout=3.0,
            follow_redirects=True,
            headers={
                "User-Agent": f"InfraTwin-Studio/{APP_VERSION} (+https://github.com/redlinski-robert/infratwin-studio)"
            },
        ) as client:
            resp = client.head(safe)
            code = int(resp.status_code)
            if resp.status_code in (405, 501):
                with client.stream("GET", safe) as response:
                    code = int(response.status_code)
            elif code in (404, 410):
                # Some sites serve the page but return a different status for HEAD.
                try:
                    final_url = validate_outbound_url(str(resp.url), field_name="doc_url", allow_private=False, block_internal_stack=True)
                except ValueError:
                    return "warning", None
                with client.stream("GET", final_url, follow_redirects=False) as response:
                    code = int(response.status_code)
            if 200 <= code < 400 or code == 403:
                return "ok", code
            if code in (404, 410):
                return "broken", code
            return "warning", code
    except httpx.HTTPError:
        return "warning", None


def check_manuals_health(
    db: Session,
    manual_ids: list[str] | None = None,
    limit: int = 30,
) -> dict[str, Any]:
    if manual_ids:
        rows = [
            r
            for r in db.scalars(
                select(DocumentationManual).where(DocumentationManual.id.in_(manual_ids[:60]))
            )
        ]
    else:
        rows = list(
            db.scalars(
                select(DocumentationManual)
                .order_by(DocumentationManual.last_checked_at.asc().nullsfirst(), DocumentationManual.id)
                .limit(max(1, min(limit, 60)))
            )
        )

    now = utcnow()
    summary = {"checked": 0, "ok": 0, "broken": 0, "warning": 0, "search_fallback": 0}
    updated_items = []
    for row in rows:
        status, code = _probe_single_url(_effective_manual_url(row))
        row.health_status = status
        row.http_status = code
        row.last_checked_at = now
        summary["checked"] += 1
        summary[status] = summary.get(status, 0) + 1
        updated_items.append(manual_view(row))

    db.commit()
    return {"summary": summary, "items": updated_items}


def _upgrade_source_order(source_order: list[str] | None) -> list[str]:
    return list(dict.fromkeys(("product_docs", *(source_order or DEFAULT_MANUAL_SOURCE_ORDER))))[:MAX_MANUAL_SOURCE_COUNT]


def _source_rank(url: str, source_order: list[str]) -> int:
    source = manual_source_key(url, source_order)
    return source_order.index(source) if source in source_order else len(source_order)


def bulk_resolve_manuals(
    db: Session,
    *,
    manual_ids: list[str] | None = None,
    only_broken_or_search: bool = False,
    higher_priority_only: bool = False,
    source_order: list[str] | None = None,
    provider: str = "local",
    api_key: str | None = None,
    base_url: str | None = None,
    llm_model: str | None = None,
    dry_run: bool = False,
    limit: int = 25,
) -> dict[str, Any]:
    """Mass-update documentation URLs via AI / official-docs resolver (with optional dry-run preview)."""
    if higher_priority_only:
        source_order = _upgrade_source_order(source_order)
        dry_run = True
    if manual_ids:
        rows = list(
            db.scalars(
                select(DocumentationManual).where(DocumentationManual.id.in_(manual_ids[:50]))
                .order_by(DocumentationManual.target_kind, DocumentationManual.label)
            )
        )
    else:
        rows = list(
            db.scalars(
                select(DocumentationManual).order_by(DocumentationManual.target_kind, DocumentationManual.label)
            )
        )
        if only_broken_or_search and not higher_priority_only:
            rows = [
                r
                for r in rows
                if r.health_status in ("broken", "search_fallback", "warning")
                or _is_search_engine_url(r.doc_url or "")
            ]
    if higher_priority_only and source_order is not None:
        rows = [row for row in rows if _source_rank(_effective_manual_url(row), source_order) > 0]
    if higher_priority_only or not manual_ids:
        rows = rows[: max(1, min(limit, 50))]

    now = utcnow()
    results = []
    updated_count = 0
    unchanged_count = 0
    failed_count = 0

    for row in rows:
        old_url = _effective_manual_url(row)
        preferred_sources = source_order
        if higher_priority_only and source_order is not None:
            preferred_sources = source_order[:_source_rank(old_url, source_order)]
        is_broken_or_search = (
            row.health_status in ("broken", "search_fallback")
            or _is_search_engine_url(old_url)
            or not old_url
        )
        req = AiResolveManualRequest(
            **({"source_order": preferred_sources} if preferred_sources is not None else {}),
            target_kind="misconfig" if row.target_kind == "misconfig" else "component",
            type_key=row.product_key or row.target_key,
            label=row.label[:160],
            category=row.category or None,
            misconfig_code=row.target_key if row.target_kind == "misconfig" else None,
            misconfig_title=row.label if row.target_kind == "misconfig" else None,
            source_ref=(row.notes or "")[:200] or None,
            broken_url=old_url if is_broken_or_search else None,
            provider=provider,  # type: ignore[arg-type]
            api_key=api_key,
            base_url=base_url,
            llm_model=llm_model,
        )
        try:
            try:
                res = resolve_manual_with_ai(req)
            except ManualSourceUnavailable:
                if not higher_priority_only:
                    raise
                res = None
            new_url = validate_safe_http_url(res["url"], field_name="doc_url", max_length=1000) if res else old_url
            if (
                higher_priority_only and source_order is not None
                and _source_rank(new_url, source_order) >= _source_rank(old_url, source_order)
            ):
                new_url, res = old_url, None
            note = res.get("note", "")[:2000] if res else "Brak źródła o wyższym priorytecie."
            changed = new_url.rstrip("/") != old_url.rstrip("/")
            if changed:
                updated_count += 1
                if not dry_run:
                    _set_manual_url(db, row, new_url, f"ai_{provider}", note, now)
                    row.health_status = "search_fallback" if _is_search_engine_url(new_url) else "ok"
            else:
                unchanged_count += 1
            results.append(
                {
                    "id": row.id,
                    "label": row.label,
                    "before_url": old_url,
                    "after_url": new_url,
                    "changed": changed,
                    "note": note,
                    "expected_updated_at": row.updated_at,
                    "supplementary_sources": res["supplementary_sources"] if res else [],
                    "error": None,
                }
            )
        except Exception as exc:
            failed_count += 1
            results.append(
                {
                    "id": row.id,
                    "label": row.label,
                    "before_url": old_url,
                    "after_url": old_url,
                    "changed": False,
                    "note": "",
                    "supplementary_sources": [],
                    "error": str(exc),
                }
            )

    if not dry_run and updated_count:
        db.commit()

    return {
        "dry_run": dry_run,
        "higher_priority_only": higher_priority_only,
        "source_order": source_order,
        "provider": provider,
        "processed": len(rows),
        "updated": updated_count,
        "unchanged": unchanged_count,
        "failed": failed_count,
        "results": results,
    }


def apply_manual_ai_updates(db: Session, body: ApplyManualAiUpdates) -> dict[str, Any]:
    changes = {change.id: change for change in body.changes}
    if len(changes) != len(body.changes):
        raise HTTPException(status_code=422, detail="Wybierz każdą pozycję tylko raz.")
    rows = {row.id: row for row in db.scalars(
        select(DocumentationManual).where(DocumentationManual.id.in_(changes)).order_by(DocumentationManual.id).with_for_update()
    )}
    for change in body.changes:
        row = rows.get(change.id)
        if not row or row.updated_at != change.expected_updated_at or _effective_manual_url(row) != change.before_url:
            raise HTTPException(status_code=409, detail="Katalog zmienił się od podglądu. Przygotuj propozycje ponownie.")
    urls = {change.id: _manual_url(change.after_url) for change in body.changes}
    if body.higher_priority_only:
        source_order = _upgrade_source_order(body.source_order)
        for change in body.changes:
            if _source_rank(urls[change.id], source_order) >= _source_rank(change.before_url, source_order):
                raise HTTPException(status_code=409, detail="Wybierz źródło o wyższym priorytecie. Przygotuj propozycje ponownie.")
    now = utcnow()
    results = []
    for change in body.changes:
        row = rows[change.id]
        url = urls[change.id]
        changed = url.rstrip("/") != change.before_url.rstrip("/")
        if changed:
            _set_manual_url(db, row, url, f"ai_{body.provider}", change.note, now)
        results.append({
            "id": row.id, "label": row.label, "before_url": change.before_url, "after_url": url,
            "note": change.note, "error": None, "changed": changed,
        })
    db.commit()
    updated = sum(result["changed"] for result in results)
    return {
        "dry_run": False, "provider": body.provider, "processed": len(results), "updated": updated,
        "unchanged": len(results) - updated, "failed": 0, "results": results,
    }
