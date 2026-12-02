"""Versioned YAML loader & PostgreSQL seeder for Security & Threat Modeling catalog."""
from __future__ import annotations

import hashlib
import logging
from pathlib import Path
from typing import Any

import yaml
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import REGISTRY_DIR
from app.persistence.models import (
    ControlDefinition,
    SecurityCatalogVersion,
    ThreatDefinition,
    ThreatRule,
    utcnow,
)

log = logging.getLogger("infratwin.security_catalog")

SECURITY_REGISTRY_DIR = REGISTRY_DIR / "security"
VALID_STRIDE = {"S", "T", "R", "I", "D", "E"}
VALID_SCOPES = {"component", "relationship", "data_flow", "trust_boundary", "architecture_fragment"}


def _load_yaml_files(directory: Path) -> tuple[str, str, list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]], str]:
    """Load all threats/controls/rules YAML files from `directory` and compute a deterministic SHA-256 checksum."""
    threats: list[dict[str, Any]] = []
    controls: list[dict[str, Any]] = []
    rules: list[dict[str, Any]] = []
    versions: list[str] = []
    notes_parts: list[str] = []
    hasher = hashlib.sha256()

    if not directory.exists():
        return "1.0.0", hasher.hexdigest(), threats, controls, rules, ""

    files = sorted(
        [*directory.glob("*.yaml"), *directory.glob("*.yml")],
        key=lambda p: p.name.lower(),
    )
    for path in files:
        raw_bytes = path.read_bytes()
        hasher.update(path.name.encode("utf-8"))
        hasher.update(b"\x00")
        hasher.update(raw_bytes)
        hasher.update(b"\x00")
        doc = yaml.safe_load(raw_bytes) or {}
        if not isinstance(doc, dict):
            continue
        ver = str(doc.get("catalog_version") or "").strip()
        if ver:
            versions.append(ver)
        note = str(doc.get("notes") or "").strip()
        if note:
            notes_parts.append(note)
        for t in doc.get("threats") or []:
            if isinstance(t, dict) and t.get("id"):
                threats.append(t)
        for c in doc.get("controls") or []:
            if isinstance(c, dict) and c.get("id"):
                controls.append(c)
        for r in doc.get("rules") or []:
            if isinstance(r, dict) and r.get("id"):
                rules.append(r)

    catalog_version = sorted(set(versions))[-1] if versions else "1.0.0"
    return catalog_version, hasher.hexdigest(), threats, controls, rules, " | ".join(notes_parts)


def seed_security_catalog(db: Session, directory: Path | None = None) -> dict[str, Any]:
    """Idempotently load and seed the versioned YAML threat/control/rule catalog into PostgreSQL.

    Custom rows (`is_custom=True`) created by users via API are preserved untouched.
    Built-in rows are inserted or updated when the YAML version/checksum changes.
    """
    src_dir = directory or SECURITY_REGISTRY_DIR
    catalog_version, checksum, threats, controls, rules, notes = _load_yaml_files(src_dir)

    cat_row = db.get(SecurityCatalogVersion, catalog_version)
    now = utcnow()
    if not cat_row:
        cat_row = SecurityCatalogVersion(
            version=catalog_version,
            checksum_sha256=checksum,
            loaded_at=now,
            threat_count=len(threats),
            control_count=len(controls),
            rule_count=len(rules),
            notes=notes,
        )
        db.add(cat_row)
    else:
        cat_row.checksum_sha256 = checksum
        cat_row.loaded_at = now
        cat_row.threat_count = len(threats)
        cat_row.control_count = len(controls)
        cat_row.rule_count = len(rules)
        if notes:
            cat_row.notes = notes
    db.flush()

    upserted_threats = 0
    for item in threats:
        tid = str(item["id"]).strip()
        stride = str(item.get("stride_category", "S")).strip().upper()
        if stride not in VALID_STRIDE:
            stride = "S"
        scopes = [s for s in (item.get("scope_kinds") or ["component"]) if s in VALID_SCOPES] or ["component"]
        row = db.get(ThreatDefinition, tid)
        if row and row.is_custom:
            continue
        if not row:
            row = ThreatDefinition(id=tid, is_custom=False)
            db.add(row)
        row.version = int(item.get("version") or 1)
        row.catalog_version = catalog_version
        row.stride_category = stride
        row.title = str(item.get("title") or tid)[:300]
        row.description = str(item.get("description") or "")
        row.scope_kinds = scopes
        row.default_likelihood = max(1, min(5, int(item.get("default_likelihood") or 3)))
        row.default_impact = max(1, min(5, int(item.get("default_impact") or 3)))
        row.mappings = dict(item.get("mappings") or {})
        row.updated_at = now
        upserted_threats += 1

    upserted_controls = 0
    for item in controls:
        cid = str(item["id"]).strip()
        row = db.get(ControlDefinition, cid)
        if row and row.is_custom:
            continue
        if not row:
            row = ControlDefinition(id=cid, is_custom=False)
            db.add(row)
        row.version = int(item.get("version") or 1)
        row.catalog_version = catalog_version
        row.title = str(item.get("title") or cid)[:300]
        row.description = str(item.get("description") or "")
        row.control_type = str(item.get("control_type") or "preventive")
        row.layer = str(item.get("layer") or "application")
        row.mitigates_threats = list(item.get("mitigates_threats") or [])
        row.mappings = dict(item.get("mappings") or {})
        row.property_signals = dict(item.get("property_signals") or {})
        row.verification_criteria = list(item.get("verification_criteria") or [])
        row.effort_level = str(item.get("effort_level") or "medium")
        row.estimated_cost_pln = float(item.get("estimated_cost_pln") or 0.0)
        row.risk_reduction_weight = max(0.0, min(1.0, float(item.get("risk_reduction_weight") or 0.35)))
        row.updated_at = now
        upserted_controls += 1

    db.flush()

    known_threats = set(db.scalars(select(ThreatDefinition.id)))
    upserted_rules = 0
    for item in rules:
        rid = str(item["id"]).strip()
        tid = str(item.get("threat_id") or "").strip()
        if tid not in known_threats:
            log.warning("Skipping threat rule %s referencing unknown threat_id=%s", rid, tid)
            continue
        scope = str(item.get("scope_kind") or "component").strip()
        if scope not in VALID_SCOPES:
            scope = "component"
        row = db.get(ThreatRule, rid)
        if row and row.is_custom:
            continue
        if not row:
            row = ThreatRule(id=rid, is_custom=False)
            db.add(row)
        row.version = int(item.get("version") or 1)
        row.catalog_version = catalog_version
        row.threat_id = tid
        row.scope_kind = scope
        row.title = str(item.get("title") or rid)[:300]
        row.description = str(item.get("description") or "")
        row.enabled = bool(item.get("enabled", True))
        row.target_selector = dict(item.get("target_selector") or {})
        row.required_inputs = list(item.get("required_inputs") or [])
        row.trigger_conditions = dict(item.get("trigger_conditions") or {})
        row.mitigating_control_ids = list(item.get("mitigating_control_ids") or [])
        row.recommendation_template = dict(item.get("recommendation_template") or {})
        row.likelihood_base = max(1, min(5, int(item.get("likelihood_base") or 3)))
        row.impact_base = max(1, min(5, int(item.get("impact_base") or 3)))
        row.updated_at = now
        upserted_rules += 1

    db.commit()
    return {
        "catalog_version": catalog_version,
        "checksum_sha256": checksum,
        "threats": upserted_threats,
        "controls": upserted_controls,
        "rules": upserted_rules,
    }


def get_active_catalog_meta(db: Session) -> dict[str, Any]:
    """Return latest loaded catalog version metadata."""
    row = db.scalar(
        select(SecurityCatalogVersion).order_by(SecurityCatalogVersion.loaded_at.desc()).limit(1)
    )
    if not row:
        return {
            "version": "1.0.0",
            "checksum_sha256": "",
            "loaded_at": None,
            "threat_count": 0,
            "control_count": 0,
            "rule_count": 0,
            "notes": "",
        }
    return {
        "version": row.version,
        "checksum_sha256": row.checksum_sha256,
        "loaded_at": row.loaded_at.isoformat() if row.loaded_at else None,
        "threat_count": row.threat_count,
        "control_count": row.control_count,
        "rule_count": row.rule_count,
        "notes": row.notes,
    }


def validate_security_catalog_yaml(directory: Path | None = None) -> list[str]:
    """Validate all YAML controls and rules against strict semantic catalog schemas (INFRA-97)."""
    from pydantic import ValidationError

    from app.domain.semantics.catalog_contract import (
        ControlPropertySignalsSchema,
        ThreatRuleRequiredInputSchema,
        ThreatRuleTargetSelectorSchema,
        ThreatRuleTriggerConditionsSchema,
    )

    src_dir = directory or SECURITY_REGISTRY_DIR
    _, _, _, controls, rules, _ = _load_yaml_files(src_dir)
    errors: list[str] = []

    for ctrl in controls:
        cid = str(ctrl.get("id") or "<missing>")
        signals = ctrl.get("property_signals") or {}
        if signals:
            try:
                ControlPropertySignalsSchema.model_validate(signals)
            except ValidationError as exc:
                errors.append(f"control {cid} property_signals: {exc.errors()[0]['msg']}")

    for rule in rules:
        rid = str(rule.get("id") or "<missing>")
        selector = rule.get("target_selector") or {}
        if selector:
            try:
                ThreatRuleTargetSelectorSchema.model_validate(selector)
            except ValidationError as exc:
                errors.append(f"rule {rid} target_selector: {exc.errors()[0]['msg']}")
        for idx, req_in in enumerate(rule.get("required_inputs") or []):
            try:
                ThreatRuleRequiredInputSchema.model_validate(req_in)
            except ValidationError as exc:
                errors.append(f"rule {rid} required_inputs[{idx}]: {exc.errors()[0]['msg']}")
        cond = rule.get("trigger_conditions") or {}
        if cond:
            try:
                ThreatRuleTriggerConditionsSchema.model_validate(cond)
            except ValidationError as exc:
                errors.append(f"rule {rid} trigger_conditions: {exc.errors()[0]['msg']}")

    return errors
