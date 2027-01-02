"""Offline loader and cross-file methodological validator for historical case studies (ADR-015)."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import threading
from typing import Any

from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool
import yaml

from app.core.config import get_case_studies_dir
from app.domain.empirical.provenance import EmpiricalProvenance, EmpiricalProvenanceClass
from app.domain.empirical.schemas import (
    BacklogCatalogDocument,
    CaseAssumptionsDocument,
    CaseMetadata,
    CaseScenarioDocument,
    CaseSourcesDocument,
    CaseStudyBundle,
    CompletenessStatus,
    ObservedResultsDocument,
    ValidationContractDocument,
)
from app.domain.schemas import Model
from app.domain.validation import validate_model
from app.persistence.db import Base
from app.registry.loader import seed as seed_registry


class CaseStudyValidationError(ValueError):
    """Raised when a historical case study violates schema or methodological invariants."""


_REGISTRY_SESSION_LOCK = threading.Lock()
_CACHED_REGISTRY_SESSION_FACTORY: sessionmaker | None = None
_CACHED_REGISTRY_ENGINE = None


def _get_canonical_registry_session_factory() -> sessionmaker:
    """Create a cached in-memory SQLite registry seeded with built-in types for offline validate_model()."""
    global _CACHED_REGISTRY_SESSION_FACTORY, _CACHED_REGISTRY_ENGINE
    with _REGISTRY_SESSION_LOCK:
        if _CACHED_REGISTRY_SESSION_FACTORY is None:
            engine = create_engine(
                "sqlite:///:memory:",
                connect_args={"check_same_thread": False},
                poolclass=StaticPool,
            )
            Base.metadata.create_all(engine)
            factory = sessionmaker(bind=engine, autoflush=False, autocommit=False)
            with factory() as db:
                seed_registry(db)
                db.commit()
            _CACHED_REGISTRY_ENGINE = engine
            _CACHED_REGISTRY_SESSION_FACTORY = factory
        return _CACHED_REGISTRY_SESSION_FACTORY


def reset_canonical_registry_cache() -> None:
    """Reset the cached offline registry session (used in tests after registry changes)."""
    global _CACHED_REGISTRY_SESSION_FACTORY, _CACHED_REGISTRY_ENGINE
    with _REGISTRY_SESSION_LOCK:
        if _CACHED_REGISTRY_ENGINE is not None:
            _CACHED_REGISTRY_ENGINE.dispose()
        _CACHED_REGISTRY_ENGINE = None
        _CACHED_REGISTRY_SESSION_FACTORY = None


def validate_model_against_canonical_registry(model: Model, *, db: Session | None = None) -> None:
    """Validate a Model using the production `validate_model()` without mutating it."""
    if db is not None:
        validate_model(db, model)
        return
    factory = _get_canonical_registry_session_factory()
    with factory() as mem_db:
        validate_model(mem_db, model)


def _read_yaml(path: Path) -> dict[str, Any]:
    if not path.is_file():
        raise CaseStudyValidationError(f"Missing required case-study file: {path.name} in {path.parent}")
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise CaseStudyValidationError(f"YAML file {path} must decode to a mapping.")
    return raw


def _read_json(path: Path) -> dict[str, Any]:
    if not path.is_file():
        raise CaseStudyValidationError(f"Missing required case-study file: {path.name} in {path.parent}")
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise CaseStudyValidationError(f"JSON file {path} must decode to an object.")
    return raw


def _compute_bundle_digest(case_dir: Path, relative_files: list[str]) -> str:
    hasher = hashlib.sha256()
    for rel in sorted(relative_files):
        fpath = case_dir / rel
        if fpath.is_file():
            hasher.update(rel.encode("utf-8"))
            hasher.update(b"\x00")
            # Normalize CRLF -> LF for OS-independent reproducibility across Windows/Linux CI
            content = fpath.read_bytes().replace(b"\r\n", b"\n")
            hasher.update(content)
            hasher.update(b"\x00")
    return hasher.hexdigest()


def _check_source_refs(
    provenance: EmpiricalProvenance,
    known_sources: set[str],
    context: str,
) -> None:
    for sid in provenance.source_ids:
        if sid not in known_sources:
            raise CaseStudyValidationError(
                f"{context}: references unknown source_id '{sid}' not present in sources.yaml."
            )


def load_case_study_from_dir(case_dir: Path, *, db: Session | None = None) -> CaseStudyBundle:
    """Load, schema-validate, and cross-validate a single historical case study directory."""
    if not case_dir.is_dir():
        raise CaseStudyValidationError(f"Case study directory not found: {case_dir}")

    metadata = CaseMetadata.model_validate(_read_yaml(case_dir / "metadata.yaml"))
    sources = CaseSourcesDocument.model_validate(_read_yaml(case_dir / "sources.yaml"))
    assumptions = CaseAssumptionsDocument.model_validate(_read_yaml(case_dir / "assumptions.yaml"))
    scenario = CaseScenarioDocument.model_validate(_read_yaml(case_dir / "scenario.yaml"))
    observed = ObservedResultsDocument.model_validate(_read_json(case_dir / "observed_results.json"))
    contract = ValidationContractDocument.model_validate(_read_yaml(case_dir / "validation_contract.yaml"))

    cid = metadata.id
    for doc_name, doc_cid in (
        ("sources.yaml", sources.case_id),
        ("assumptions.yaml", assumptions.case_id),
        ("scenario.yaml", scenario.case_id),
        ("observed_results.json", observed.case_id),
        ("validation_contract.yaml", contract.case_id),
    ):
        if doc_cid != cid:
            raise CaseStudyValidationError(
                f"{case_dir.name}/{doc_name}: case_id '{doc_cid}' does not match metadata.id '{cid}'."
            )

    known_sources = {s.id for s in sources.sources}
    variant_ids = {v.variant_id for v in metadata.architecture_variants}

    # Load and validate every architecture*.json through production validate_model()
    architectures: dict[str, Model] = {}
    arch_component_ids: dict[str, set[str]] = {}
    arch_relationship_ids: dict[str, set[str]] = {}
    digest_files = [
        "metadata.yaml",
        "sources.yaml",
        "assumptions.yaml",
        "scenario.yaml",
        "observed_results.json",
        "validation_contract.yaml",
    ]
    for variant in metadata.architecture_variants:
        arch_path = case_dir / variant.file
        digest_files.append(variant.file)
        arch_raw = _read_json(arch_path)
        model = Model.model_validate(arch_raw)
        if model.schema_version != metadata.model_schema_version:
            raise CaseStudyValidationError(
                f"{cid}/{variant.file}: model schema_version '{model.schema_version}' "
                f"does not match metadata.model_schema_version '{metadata.model_schema_version}'."
            )
        try:
            validate_model_against_canonical_registry(model, db=db)
        except Exception as exc:
            raise CaseStudyValidationError(
                f"{cid}/{variant.file}: failed validate_model(): {exc}"
            ) from exc
        architectures[variant.variant_id] = model
        arch_component_ids[variant.variant_id] = {c.id for c in model.components}
        arch_relationship_ids[variant.variant_id] = {r.id for r in model.relationships}

    # Cross-validate assumptions.yaml
    has_assumed_or_unknown = False
    for simp in assumptions.topology_simplifications:
        if simp.variant_id is not None and simp.variant_id not in variant_ids:
            raise CaseStudyValidationError(
                f"{cid}/assumptions.yaml: simplification '{simp.id}' references unknown variant '{simp.variant_id}'."
            )
        _check_source_refs(simp.provenance, known_sources, f"{cid}/assumptions:simplification:{simp.id}")
        if simp.provenance.provenance_class in (EmpiricalProvenanceClass.ASSUMED, EmpiricalProvenanceClass.UNKNOWN):
            has_assumed_or_unknown = True

    for prop_rec in assumptions.property_provenance:
        if prop_rec.variant_id not in variant_ids:
            raise CaseStudyValidationError(
                f"{cid}/assumptions.yaml: property_provenance references unknown variant '{prop_rec.variant_id}'."
            )
        _check_source_refs(
            prop_rec.provenance,
            known_sources,
            f"{cid}/assumptions:{prop_rec.target_kind}:{prop_rec.target_id}.{prop_rec.property_key}",
        )
        if prop_rec.target_kind == "component" and prop_rec.target_id not in arch_component_ids[prop_rec.variant_id]:
            raise CaseStudyValidationError(
                f"{cid}/assumptions.yaml: unknown component '{prop_rec.target_id}' in variant '{prop_rec.variant_id}'."
            )
        if prop_rec.target_kind == "relationship" and prop_rec.target_id not in arch_relationship_ids[prop_rec.variant_id]:
            raise CaseStudyValidationError(
                f"{cid}/assumptions.yaml: unknown relationship '{prop_rec.target_id}' in variant '{prop_rec.variant_id}'."
            )
        if prop_rec.provenance.provenance_class in (EmpiricalProvenanceClass.ASSUMED, EmpiricalProvenanceClass.UNKNOWN):
            has_assumed_or_unknown = True

    for udep in assumptions.unknown_dependencies:
        if udep.variant_id not in variant_ids:
            raise CaseStudyValidationError(
                f"{cid}/assumptions.yaml: unknown_dependency '{udep.id}' references unknown variant '{udep.variant_id}'."
            )
        _check_source_refs(udep.provenance, known_sources, f"{cid}/assumptions:unknown_dep:{udep.id}")
        for comp_id in udep.affected_components:
            if comp_id not in arch_component_ids[udep.variant_id]:
                raise CaseStudyValidationError(
                    f"{cid}/assumptions.yaml: unknown_dependency '{udep.id}' references unknown component '{comp_id}'."
                )
        has_assumed_or_unknown = True

    # Cross-validate scenario.yaml
    run_map = {r.run_id: r for r in scenario.engine_runs}
    for param in scenario.scenario_inputs:
        if param.variant_id not in variant_ids:
            raise CaseStudyValidationError(
                f"{cid}/scenario.yaml: scenario_input '{param.parameter_key}' references unknown variant '{param.variant_id}'."
            )
        _check_source_refs(param.provenance, known_sources, f"{cid}/scenario:input:{param.parameter_key}")

    for cparam in scenario.calibration_parameters:
        _check_source_refs(cparam.provenance, known_sources, f"{cid}/scenario:calibration:{cparam.parameter_key}")

    for imp in scenario.imposed_end_states:
        if imp.variant_id not in variant_ids:
            raise CaseStudyValidationError(
                f"{cid}/scenario.yaml: imposed_end_state references unknown variant '{imp.variant_id}'."
            )

    for run in scenario.engine_runs:
        if run.variant_id not in variant_ids:
            raise CaseStudyValidationError(
                f"{cid}/scenario.yaml: run '{run.run_id}' references unknown variant '{run.variant_id}'."
            )
        cids = arch_component_ids[run.variant_id]
        if run.failure_sim_params is not None:
            for fc in run.failure_sim_params.failed_components:
                if fc not in cids:
                    raise CaseStudyValidationError(
                        f"{cid}/scenario.yaml: run '{run.run_id}' failed_component '{fc}' not in variant '{run.variant_id}'."
                    )
        if run.runtime_params is not None:
            for sc in run.runtime_params.seed_component_ids:
                if sc not in cids:
                    raise CaseStudyValidationError(
                        f"{cid}/scenario.yaml: run '{run.run_id}' seed_component '{sc}' not in variant '{run.variant_id}'."
                    )
            # Hard anti-scripting guard (ADR-015 / Section 9):
            # scenario.yaml transition_rules MUST NEVER hardcode state/capability outcomes on downstream
            # non-trigger components; downstream effects must emerge natively from InfraTwin engines.
            if run.runtime_params.transition_rules:
                allowed_trigger_targets: set[str] = set(run.runtime_params.seed_component_ids)
                for imp in scenario.imposed_end_states:
                    if imp.variant_id == run.variant_id and imp.target_key in cids:
                        allowed_trigger_targets.add(imp.target_key)
                for ev in run.runtime_params.initial_events:
                    t_uid = ev.get("target_component_uid")
                    if isinstance(t_uid, str) and t_uid in cids:
                        allowed_trigger_targets.add(t_uid)
                for dom in run.runtime_params.failure_domains:
                    if dom.get("domain_id") in run.runtime_params.failed_domain_ids:
                        for m_uid in dom.get("member_component_uids") or ():
                            allowed_trigger_targets.add(str(m_uid))

                for rule in run.runtime_params.transition_rules:
                    rule_id = rule.get("rule_id", "<unnamed>")
                    effects_to_check = list(rule.get("direct_effects") or [])
                    for cond_eff in rule.get("conditional_effects") or []:
                        if isinstance(cond_eff, dict):
                            effects_to_check.extend(cond_eff.get("effects") or [])
                    for eff in effects_to_check:
                        if not isinstance(eff, dict):
                            continue
                        tgt = eff.get("target_component_uid")
                        if isinstance(tgt, str) and tgt not in allowed_trigger_targets:
                            raise CaseStudyValidationError(
                                f"{cid}/scenario.yaml: Anti-scripting guard rejected rule '{rule_id}' in run "
                                f"'{run.run_id}': direct effect targets downstream non-trigger component '{tgt}'. "
                                "Downstream outcomes must emerge from InfraTwin propagation engines, not scripted rules."
                            )
                    for sev in rule.get("secondary_events") or []:
                        if not isinstance(sev, dict):
                            continue
                        tgt = sev.get("target_component_uid")
                        if isinstance(tgt, str) and tgt not in allowed_trigger_targets:
                            raise CaseStudyValidationError(
                                f"{cid}/scenario.yaml: Anti-scripting guard rejected rule '{rule_id}' in run "
                                f"'{run.run_id}': secondary_event targets downstream non-trigger component '{tgt}'. "
                                "Downstream causal chains must emerge from InfraTwin engines, not scripted rules."
                            )

    for sens in assumptions.sensitivity_scenarios:
        if sens.variant_id not in variant_ids:
            raise CaseStudyValidationError(
                f"{cid}/assumptions.yaml: sensitivity '{sens.id}' references unknown variant '{sens.variant_id}'."
            )
        if sens.run_id not in run_map:
            raise CaseStudyValidationError(
                f"{cid}/assumptions.yaml: sensitivity '{sens.id}' references unknown run_id '{sens.run_id}'."
            )
        if run_map[sens.run_id].variant_id != sens.variant_id:
            raise CaseStudyValidationError(
                f"{cid}/assumptions.yaml: sensitivity '{sens.id}' variant mismatch with run '{sens.run_id}'."
            )

    # Cross-validate observed_results.json
    obs_by_variant = {v.variant_id: v for v in observed.variant_observations}
    for variant_id in variant_ids:
        if variant_id not in obs_by_variant:
            raise CaseStudyValidationError(
                f"{cid}/observed_results.json: missing observed results for variant '{variant_id}'."
            )
    for vobs in observed.variant_observations:
        if vobs.variant_id not in variant_ids:
            raise CaseStudyValidationError(
                f"{cid}/observed_results.json: unknown variant '{vobs.variant_id}'."
            )
        cids = arch_component_ids[vobs.variant_id]
        for cobs in vobs.component_observations:
            if cobs.component_id not in cids:
                raise CaseStudyValidationError(
                    f"{cid}/observed_results.json: unknown component '{cobs.component_id}' in variant '{vobs.variant_id}'."
                )
            _check_source_refs(cobs.provenance, known_sources, f"{cid}/observed:component:{cobs.component_id}")
            if cobs.provenance.provenance_class in (
                EmpiricalProvenanceClass.ASSUMED,
                EmpiricalProvenanceClass.UNKNOWN,
            ):
                has_assumed_or_unknown = True
        for mobs in vobs.observed_metrics:
            _check_source_refs(mobs.provenance, known_sources, f"{cid}/observed:metric:{mobs.metric_id}")
            if mobs.provenance.provenance_class in (
                EmpiricalProvenanceClass.ASSUMED,
                EmpiricalProvenanceClass.UNKNOWN,
            ):
                has_assumed_or_unknown = True
        for ev in vobs.observed_event_sequence:
            if ev.component_id is not None and ev.component_id not in cids:
                raise CaseStudyValidationError(
                    f"{cid}/observed_results.json: event '{ev.step_id}' references unknown component '{ev.component_id}'."
                )
            _check_source_refs(ev.provenance, known_sources, f"{cid}/observed:event:{ev.step_id}")

    # Hard honesty gate: cannot declare complete when ASSUMED/UNKNOWN entries exist
    if metadata.completeness_status == CompletenessStatus.COMPLETE and has_assumed_or_unknown:
        raise CaseStudyValidationError(
            f"{cid}: completeness_status='complete' is forbidden while ASSUMED or UNKNOWN entries exist."
        )

    # Cross-validate validation_contract.yaml
    for chk in contract.checks:
        if chk.variant_id not in variant_ids:
            raise CaseStudyValidationError(
                f"{cid}/validation_contract.yaml: check '{chk.check_id}' references unknown variant '{chk.variant_id}'."
            )
        if chk.run_id not in run_map:
            raise CaseStudyValidationError(
                f"{cid}/validation_contract.yaml: check '{chk.check_id}' references unknown run '{chk.run_id}'."
            )
        if run_map[chk.run_id].variant_id != chk.variant_id:
            raise CaseStudyValidationError(
                f"{cid}/validation_contract.yaml: check '{chk.check_id}' variant '{chk.variant_id}' "
                f"does not match run '{chk.run_id}' variant '{run_map[chk.run_id].variant_id}'."
            )
        for tcid in chk.target_component_ids:
            if tcid not in arch_component_ids[chk.variant_id]:
                raise CaseStudyValidationError(
                    f"{cid}/validation_contract.yaml: check '{chk.check_id}' unknown component '{tcid}'."
                )
        if chk.observed_metric_id is not None:
            known_metrics = {m.metric_id for m in obs_by_variant[chk.variant_id].observed_metrics}
            if chk.observed_metric_id not in known_metrics:
                raise CaseStudyValidationError(
                    f"{cid}/validation_contract.yaml: check '{chk.check_id}' unknown observed_metric_id '{chk.observed_metric_id}'."
                )
        if chk.compare_with_variant_id is not None:
            if chk.compare_with_variant_id not in variant_ids:
                raise CaseStudyValidationError(
                    f"{cid}/validation_contract.yaml: check '{chk.check_id}' unknown compare_with_variant_id '{chk.compare_with_variant_id}'."
                )
        if chk.compare_with_run_id is not None and chk.compare_with_run_id not in run_map:
            raise CaseStudyValidationError(
                f"{cid}/validation_contract.yaml: check '{chk.check_id}' unknown compare_with_run_id '{chk.compare_with_run_id}'."
            )

    readme_path = case_dir / "README.md"
    readme_md = readme_path.read_text(encoding="utf-8") if readme_path.is_file() else ""
    if readme_path.is_file():
        digest_files.append("README.md")

    bundle_digest = _compute_bundle_digest(case_dir, digest_files)
    return CaseStudyBundle(
        metadata=metadata,
        sources=sources,
        assumptions=assumptions,
        scenario=scenario,
        observed_results=observed,
        validation_contract=contract,
        architectures=architectures,
        readme_markdown=readme_md,
        bundle_digest=bundle_digest,
    )


def discover_case_study_dirs(base_dir: Path | None = None) -> list[Path]:
    root = base_dir if base_dir is not None else get_case_studies_dir()
    if not root.is_dir():
        return []
    return sorted(
        p for p in root.iterdir()
        if p.is_dir() and not p.name.startswith(".") and (p / "metadata.yaml").is_file()
    )


def load_all_case_studies(base_dir: Path | None = None, *, db: Session | None = None) -> list[CaseStudyBundle]:
    bundles = [load_case_study_from_dir(d, db=db) for d in discover_case_study_dirs(base_dir)]
    seen: set[str] = set()
    for b in bundles:
        if b.metadata.id in seen:
            raise CaseStudyValidationError(f"Duplicate case_study id detected: '{b.metadata.id}'.")
        seen.add(b.metadata.id)
    return bundles


def load_backlog_catalog(base_dir: Path | None = None) -> BacklogCatalogDocument:
    root = base_dir if base_dir is not None else get_case_studies_dir()
    path = root / "backlog.yaml"
    return BacklogCatalogDocument.model_validate(_read_yaml(path))
