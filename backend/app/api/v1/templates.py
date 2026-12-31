"""Built-in architecture templates endpoints (Reference Templates + Historical Case Studies)."""
from __future__ import annotations

import copy
import json
import logging

from fastapi import APIRouter, Depends, HTTPException
import yaml

from app.core.auth import Actor, get_current_actor
from app.core.config import TEMPLATES_DIR
from app.domain.empirical.runner import extract_failure_sim_preset
from app.registry.case_studies import list_case_studies

log = logging.getLogger("infratwin.templates")

router = APIRouter(prefix="/api/v1/templates", tags=["templates"])

HISTORICAL_CASE_STUDIES_CATEGORY = "Historical Case Studies"


def _load_reference_templates(*, include_model: bool = True) -> list[dict]:
    items: list[dict] = []
    if not TEMPLATES_DIR.is_dir():
        return items
    for path in sorted(TEMPLATES_DIR.iterdir()):
        if path.suffix not in (".json", ".yaml", ".yml"):
            continue
        raw = path.read_text(encoding="utf-8")
        data = json.loads(raw) if path.suffix == ".json" else yaml.safe_load(raw)
        if not isinstance(data, dict) or "model" not in data:
            continue
        entry = {
            "key": data.get("key", path.stem),
            "name": data.get("name", path.stem),
            "description": data.get("description", ""),
            "category": data.get("category", "Reference"),
            "component_count": len(data["model"].get("components", [])),
            "relationship_count": len(data["model"].get("relationships", [])),
        }
        if include_model:
            entry["model"] = copy.deepcopy(data["model"])
        items.append(entry)
    return items


def _load_case_study_templates(*, include_model: bool = True) -> list[dict]:
    items: list[dict] = []
    try:
        bundles = list_case_studies()
    except Exception as exc:
        log.warning("Failed to load historical case studies into template catalog: %s", exc)
        return items

    for bundle in bundles:
        meta = bundle.metadata
        variants_count = len(meta.architecture_variants)
        for variant in meta.architecture_variants:
            model = bundle.get_architecture(variant.variant_id)
            display_name = (
                meta.title if variants_count == 1 else f"{meta.title} — {variant.label}"
            )
            entry = {
                "key": f"case-study:{meta.id}:{variant.variant_id}",
                "name": display_name,
                "description": variant.description or meta.summary,
                "category": HISTORICAL_CASE_STUDIES_CATEGORY,
                "component_count": len(model.components),
                "relationship_count": len(model.relationships),
                "case_study_meta": {
                    "case_id": meta.id,
                    "case_version": meta.version,
                    "variant_id": variant.variant_id,
                    "variant_label": variant.label,
                    "organization": meta.organization,
                    "incident_date": variant.incident_date.isoformat(),
                    "infrastructure_category": meta.infrastructure_category.value,
                    "failure_classification": list(meta.failure_classification),
                    "reconstruction_scope": meta.reconstruction_scope.value,
                    "completeness_status": meta.completeness_status.value,
                    "engine_support_status": meta.engine_support_status.value,
                    "comparability_scope": variant.comparability_scope,
                    "variants_count": variants_count,
                    "sources_count": len(bundle.sources.sources),
                    "assumptions_count": len(bundle.assumptions.property_provenance)
                    + len(bundle.assumptions.topology_simplifications),
                    "failure_sim_preset": extract_failure_sim_preset(bundle, variant.variant_id),
                },
            }
            if include_model:
                entry["model"] = copy.deepcopy(model.model_dump(mode="json"))
            items.append(entry)
    return items


def _load_templates(*, include_model: bool = True) -> list[dict]:
    return [
        *_load_reference_templates(include_model=include_model),
        *_load_case_study_templates(include_model=include_model),
    ]


@router.get("")
def list_templates(_actor: Actor = Depends(get_current_actor)):
    return _load_templates(include_model=False)


@router.get("/{template_key}")
def get_template(template_key: str, _actor: Actor = Depends(get_current_actor)):
    for item in _load_templates(include_model=True):
        if item["key"] == template_key:
            # Always return an independent copy so registry artifacts can never be mutated
            return copy.deepcopy(item)
    raise HTTPException(status_code=404, detail="Template not found")
