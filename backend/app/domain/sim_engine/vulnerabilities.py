"""Formal VulnerabilityDefinition contract, 3-state detection, and 14-class effects (INFRA-98, INFRA-99).

Hard invariants (SIM-VULN-01..08):
- Detection (presence of a vulnerability or unknown version) is strictly separated from
  hypothetical exploitation (preconditions, reachability, service running, controls, trigger event).
- Missing or unparseable software version / patch_level returns INDETERMINATE / needs_verification
  rather than a confirmed vulnerability match.
- Definitions marked simulation_support=DETECTION_ONLY appear in detection scans/reports,
  NEVER execute state transitions in simulation, and explicitly report their limitation.
- Pure availability / DoS vulnerabilities (e.g., CVE-2023-44487) modify availability/performance/resource
  dimensions and NEVER set security=compromised or trigger data exfiltration / account takeover.
- Standards separation: CVSS is severity metadata ONLY (never converted to probability; None when unknown),
  CWE classifies weaknesses, CVE identifies vulnerabilities, ATT&CK classifies techniques, and EPSS is
  strictly optional auxiliary statistical metadata (never host compromise probability).
- Compromising a component NEVER automatically implies exposing all stored DataAssets or taking over
  all AccountStates; scope is bounded explicitly by DataAssetImpactScope and AccountImpactScope.
"""
from __future__ import annotations

import re
from decimal import Decimal
from enum import Enum
from typing import Any, Iterable, Literal

from pydantic import Field, model_validator

from app.domain.base_schemas import FrozenStrictModel
from app.domain.semantics.catalog_contract import (
    CatalogApplicability,
    CatalogDefinitionEnvelope,
    DefinitionScope,
    DefinitionSource,
    DefinitionValidationStatus,
    LifecycleStatus,
    SchemaComplianceStatus,
    SemVerStr,
    SimulationSupportStatus,
    VulnerabilityCatalogSpec,
    validate_catalog_definition,
)
from app.domain.semantics.component_contracts import resolve_component_contract
from app.domain.semantics.component_state import (
    DIMENSION_ALLOWED_VALUES,
    CapabilityStatus,
    StateDimension,
)
from app.domain.semantics.domain_model import (
    DefinitionCategory,
    SafeNotes,
    SafeShortStr,
    SemanticId,
)
from app.domain.semantics.relationship_contracts import get_relationship_contract
from app.domain.semantics.units import to_finite_decimal
from app.domain.semantics.unknown_logic import (
    RuleEvaluationStatus,
    TriState,
    UnknownDataPolicy,
)
from app.domain.sim_engine.ast_dsl import (
    MAX_COLLECTION_SIZE,
    AllCondition,
    AstValidationError,
    CompareCondition,
    ConditionExpr,
    FieldRefExpr,
    LiteralScalarExpr,
    MembershipCondition,
    evaluate_condition,
    validate_condition_ast,
)
from app.domain.sim_engine.conflicts import ConflictPolicy
from app.domain.sim_engine.effects import (
    SetCapabilityEffect,
    SetDimensionEffect,
    SimulationWorldState,
    StateEffect,
)
from app.domain.sim_engine.rules import (
    ConditionalEffect,
    ControlConditionSpec,
    RuleApplicability,
    RuleEvaluationReport,
    RuleType,
    SecondaryEventTemplate,
    SingleRuleExecutionResult,
    TransitionRule,
    evaluate_transition_rule,
    execute_single_rule,
)
from app.domain.sim_engine.ast_dsl import RelationshipCondition

ASSUMED_SUCCESSFUL_EXPLOITATION_EVENT = "assumed_successful_exploitation"
_CWE_RE = re.compile(r"^CWE-\d{1,6}$")
_ATTCK_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")
_CAP_KEY_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,63}$")
_PROP_KEY_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{0,63}$")
_ISO_DATE_RE = re.compile(r"^\s*\d{4}-\d{2}-\d{2}(?:[T\s].*)?\s*$")
_ANCHORED_VER_RE = re.compile(r"^\s*[vV]?(\d+(?:\.\d+){0,3})(?:[-+_~.]([0-9A-Za-z._-]+))?\s*$")
_PRERELEASE_TAG_RE = re.compile(r"^(?:alpha|beta|rc|pre|dev|preview|snapshot|a\d|b\d)", re.IGNORECASE)


class VulnerabilityEffectClass(str, Enum):
    """Fourteen formal vulnerability effect classes (SIM-VULN-04)."""

    CONFIDENTIALITY_BREACH = "confidentiality_breach"
    INTEGRITY_VIOLATION = "integrity_violation"
    AVAILABILITY_LOSS = "availability_loss"
    PERFORMANCE_DEGRADATION = "performance_degradation"
    ACCESS_LEVEL_GAIN = "access_level_gain"
    OPERATION_EXPANSION = "operation_expansion"
    ISOLATION_LOSS = "isolation_loss"
    TRUST_CHANGE = "trust_change"
    CONTROL_EFFECTIVENESS_LOSS = "control_effectiveness_loss"
    CONFIGURATION_VIOLATION = "configuration_violation"
    DATA_COMPROMISE = "data_compromise"
    RECOVERABILITY_LOSS = "recoverability_loss"
    RESOURCE_CONSUMPTION_INCREASE = "resource_consumption_increase"
    REACHABILITY_CHANGE = "reachability_change"


ALL_VULNERABILITY_EFFECT_CLASSES: tuple[VulnerabilityEffectClass, ...] = tuple(VulnerabilityEffectClass)

AVAILABILITY_ONLY_EFFECT_CLASSES: frozenset[VulnerabilityEffectClass] = frozenset(
    {
        VulnerabilityEffectClass.AVAILABILITY_LOSS,
        VulnerabilityEffectClass.PERFORMANCE_DEGRADATION,
        VulnerabilityEffectClass.RESOURCE_CONSUMPTION_INCREASE,
    }
)

SECURITY_COMPROMISE_EFFECT_CLASSES: frozenset[VulnerabilityEffectClass] = frozenset(
    {
        VulnerabilityEffectClass.ACCESS_LEVEL_GAIN,
        VulnerabilityEffectClass.OPERATION_EXPANSION,
        VulnerabilityEffectClass.ISOLATION_LOSS,
        VulnerabilityEffectClass.TRUST_CHANGE,
        VulnerabilityEffectClass.CONTROL_EFFECTIVENESS_LOSS,
        VulnerabilityEffectClass.CONFIGURATION_VIOLATION,
    }
)

DATA_EXPOSURE_EFFECT_CLASSES: frozenset[VulnerabilityEffectClass] = frozenset(
    {
        VulnerabilityEffectClass.CONFIDENTIALITY_BREACH,
        VulnerabilityEffectClass.DATA_COMPROMISE,
    }
)

_LEGACY_IMPACT_TO_EFFECT_CLASSES: dict[str, tuple[VulnerabilityEffectClass, ...]] = {
    "dos": (
        VulnerabilityEffectClass.AVAILABILITY_LOSS,
        VulnerabilityEffectClass.PERFORMANCE_DEGRADATION,
        VulnerabilityEffectClass.RESOURCE_CONSUMPTION_INCREASE,
    ),
    "availability": (VulnerabilityEffectClass.AVAILABILITY_LOSS,),
    "performance_degradation": (VulnerabilityEffectClass.PERFORMANCE_DEGRADATION,),
    "resource_exhaustion": (VulnerabilityEffectClass.RESOURCE_CONSUMPTION_INCREASE,),
    "rce": (
        VulnerabilityEffectClass.ACCESS_LEVEL_GAIN,
        VulnerabilityEffectClass.OPERATION_EXPANSION,
        VulnerabilityEffectClass.INTEGRITY_VIOLATION,
    ),
    "privilege_escalation": (
        VulnerabilityEffectClass.ACCESS_LEVEL_GAIN,
        VulnerabilityEffectClass.ISOLATION_LOSS,
        VulnerabilityEffectClass.TRUST_CHANGE,
    ),
    "auth_bypass": (
        VulnerabilityEffectClass.ACCESS_LEVEL_GAIN,
        VulnerabilityEffectClass.CONTROL_EFFECTIVENESS_LOSS,
    ),
    "sqli": (
        VulnerabilityEffectClass.DATA_COMPROMISE,
        VulnerabilityEffectClass.CONFIDENTIALITY_BREACH,
        VulnerabilityEffectClass.INTEGRITY_VIOLATION,
    ),
    "data_exfiltration": (
        VulnerabilityEffectClass.CONFIDENTIALITY_BREACH,
        VulnerabilityEffectClass.DATA_COMPROMISE,
    ),
    "info_disclosure": (VulnerabilityEffectClass.CONFIDENTIALITY_BREACH,),
    "ssrf": (
        VulnerabilityEffectClass.REACHABILITY_CHANGE,
        VulnerabilityEffectClass.TRUST_CHANGE,
    ),
    "config_tampering": (VulnerabilityEffectClass.CONFIGURATION_VIOLATION,),
    "backup_destruction": (VulnerabilityEffectClass.RECOVERABILITY_LOSS,),
}


def classify_legacy_impact_types(impact_types: Iterable[str]) -> tuple[VulnerabilityEffectClass, ...]:
    """Map legacy string impact tags to canonical VulnerabilityEffectClass values."""
    classes: list[VulnerabilityEffectClass] = []
    for raw in impact_types:
        key = str(raw).strip().lower()
        if not key:
            continue
        if key in _LEGACY_IMPACT_TO_EFFECT_CLASSES:
            classes.extend(_LEGACY_IMPACT_TO_EFFECT_CLASSES[key])
            continue
        try:
            classes.append(VulnerabilityEffectClass(key))
        except ValueError:
            continue
    return tuple(dict.fromkeys(classes))


def is_availability_only_impact(impact_types: Iterable[str]) -> bool:
    """Return True when declared impact tags only affect availability/performance/resources (never compromise)."""
    classes = classify_legacy_impact_types(impact_types)
    if not classes:
        return False
    return all(cls in AVAILABILITY_ONLY_EFFECT_CLASSES for cls in classes)


class DataConfidentialityStage(str, Enum):
    """Seven formal data confidentiality exposure stages (POP-IMPACT-01 / DATA-ASSET-01)."""

    NONE = "none"
    METADATA_EXPOSED = "metadata_exposed"
    SCHEMA_OR_INDEX_EXPOSED = "schema_or_index_exposed"
    ENCRYPTED_BLOB_ACCESSED = "encrypted_blob_accessed"
    PLAINTEXT_SUBSET_ACCESSED = "plaintext_subset_accessed"
    PLAINTEXT_BULK_EXPOSED = "plaintext_bulk_exposed"
    FULL_EXFILTRATION = "full_exfiltration"


class DataAssetImpactScope(FrozenStrictModel):
    """Explicit bounded impact scope on DataAsset (component compromise never implies all stored data)."""

    confidentiality_stage: DataConfidentialityStage = DataConfidentialityStage.NONE
    integrity_impact: Literal["none", "partial_tampering", "full_corruption"] = "none"
    availability_impact: Literal["none", "degraded", "unavailable", "destroyed"] = "none"
    target_dataset_classes: tuple[SafeShortStr, ...] = Field(default=(), max_length=MAX_COLLECTION_SIZE)
    requires_key_access: bool = False
    all_stored_data_implied: Literal[False] = False

    @model_validator(mode="after")
    def canonicalize(self) -> "DataAssetImpactScope":
        object.__setattr__(
            self,
            "target_dataset_classes",
            tuple(sorted(set(str(x).strip() for x in self.target_dataset_classes if str(x).strip()))),
        )
        return self


class AccountImpactScope(FrozenStrictModel):
    """Explicit bounded impact scope on AccountState (component compromise never implies all accounts)."""

    compromise_level: Literal[
        "none",
        "single_service_account",
        "application_user_subset",
        "privileged_admin",
        "identity_provider_wide",
    ] = "none"
    credential_harvesting: bool = False
    session_hijacking: bool = False
    token_forgery: bool = False
    all_accounts_implied: Literal[False] = False


class ProbabilityAssessmentRef(FrozenStrictModel):
    """Optional link to DEC MODULE F ProbabilityAssessment (PROB-04); never required for deterministic runs."""

    assessment_id: SemanticId
    model_version: str = Field(default="1.0.0", min_length=1, max_length=40)
    scope_note: SafeShortStr = "Optional analytical probability layer reference"
    deterministic_required: Literal[False] = False


class ProbabilityOverrideRef(FrozenStrictModel):
    """Optional link to ProbabilityOverride (PROB-05); decoupled from formal deterministic transitions."""

    override_id: SemanticId
    rationale: SafeShortStr
    author: SafeShortStr = "analyst"
    deterministic_required: Literal[False] = False


class VulnerabilityStandardMetadata(FrozenStrictModel):
    """Strict separation of security standards metadata from deterministic transition rules (SIM-VULN-07)."""

    cve_id: SemanticId
    cwe_ids: tuple[str, ...] = Field(default=(), max_length=20)
    attack_techniques: tuple[str, ...] = Field(default=(), max_length=30)
    cvss_score: Decimal | None = None
    cvss_vector: str | None = Field(default=None, max_length=160)
    cvss_version: Literal["3.0", "3.1", "4.0"] | None = None
    severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"] = "UNKNOWN"
    epss_score: Decimal | None = None
    epss_percentile: Decimal | None = None
    epss_is_auxiliary_only: Literal[True] = True
    cisa_kev: bool = False
    ransomware_use: bool = False

    @model_validator(mode="before")
    @classmethod
    def coerce_decimals(cls, data: Any) -> Any:
        if not isinstance(data, dict):
            return data
        out = dict(data)
        for key in ("cvss_score", "epss_score", "epss_percentile"):
            if out.get(key) is not None:
                out[key] = to_finite_decimal(out[key])
        return out

    @model_validator(mode="after")
    def validate_metadata(self) -> "VulnerabilityStandardMetadata":
        if self.cvss_vector is not None and any(ord(ch) < 32 or ord(ch) == 127 for ch in self.cvss_vector):
            raise AstValidationError("cvss_vector must not contain ASCII control characters.")
        if self.cvss_score is not None and (self.cvss_score < Decimal("0") or self.cvss_score > Decimal("10")):
            raise AstValidationError(f"cvss_score must be in [0, 10], got {self.cvss_score}.")
        if self.epss_score is not None and (self.epss_score < Decimal("0") or self.epss_score > Decimal("1")):
            raise AstValidationError(f"epss_score must be in [0, 1], got {self.epss_score}.")
        if self.epss_percentile is not None and (
            self.epss_percentile < Decimal("0") or self.epss_percentile > Decimal("1")
        ):
            raise AstValidationError(f"epss_percentile must be in [0, 1], got {self.epss_percentile}.")
        norm_cwe: list[str] = []
        for cwe in self.cwe_ids:
            val = str(cwe).strip().upper()
            if not _CWE_RE.match(val):
                raise AstValidationError(f"Invalid CWE identifier: {cwe!r}")
            norm_cwe.append(val)
        norm_attck: list[str] = []
        for tech in self.attack_techniques:
            val = str(tech).strip().upper()
            if not _ATTCK_RE.match(val):
                raise AstValidationError(f"Invalid MITRE ATT&CK technique identifier: {tech!r}")
            norm_attck.append(val)
        object.__setattr__(self, "cwe_ids", tuple(sorted(set(norm_cwe))))
        object.__setattr__(self, "attack_techniques", tuple(sorted(set(norm_attck))))
        return self


class VulnerabilityEffectSpec(FrozenStrictModel):
    """Formal state-effect bundle tagged with one of the 14 VulnerabilityEffectClass categories."""

    effect_class: VulnerabilityEffectClass
    state_effects: tuple[StateEffect, ...] = Field(min_length=1, max_length=MAX_COLLECTION_SIZE)
    data_asset_scope: DataAssetImpactScope = Field(default_factory=DataAssetImpactScope)
    account_scope: AccountImpactScope = Field(default_factory=AccountImpactScope)
    description: SafeShortStr | None = None

    @model_validator(mode="after")
    def enforce_availability_only_invariants(self) -> "VulnerabilityEffectSpec":
        if self.effect_class in AVAILABILITY_ONLY_EFFECT_CLASSES:
            for eff in self.state_effects:
                if isinstance(eff, SetDimensionEffect):
                    if eff.dimension == StateDimension.SECURITY and eff.value in (
                        "compromised",
                        "potentially_compromised",
                    ):
                        raise AstValidationError(
                            f"Availability-only effect class '{self.effect_class.value}' cannot set "
                            f"security={eff.value}."
                        )
                    if eff.dimension == StateDimension.CONFIDENTIALITY and eff.value in ("at_risk", "breached"):
                        raise AstValidationError(
                            f"Availability-only effect class '{self.effect_class.value}' cannot set "
                            f"confidentiality={eff.value}."
                        )
                    if eff.dimension == StateDimension.INTEGRITY and eff.value in ("tampered", "corrupted"):
                        raise AstValidationError(
                            f"Availability-only effect class '{self.effect_class.value}' cannot set "
                            f"integrity={eff.value}."
                        )
            if self.data_asset_scope.confidentiality_stage != DataConfidentialityStage.NONE:
                raise AstValidationError(
                    f"Availability-only effect class '{self.effect_class.value}' cannot declare "
                    "data confidentiality exposure."
                )
            if self.data_asset_scope.integrity_impact != "none":
                raise AstValidationError(
                    f"Availability-only effect class '{self.effect_class.value}' cannot declare "
                    "data integrity violation."
                )
            if (
                self.account_scope.compromise_level != "none"
                or self.account_scope.credential_harvesting
                or self.account_scope.session_hijacking
                or self.account_scope.token_forgery
            ):
                raise AstValidationError(
                    f"Availability-only effect class '{self.effect_class.value}' cannot declare "
                    "account compromise or credential/session/token abuse."
                )
        return self


class ConditionalVulnerabilityEffect(FrozenStrictModel):
    """Conditional vulnerability effect applied only when its typed AST condition evaluates TRUE."""

    condition: ConditionExpr
    effects: tuple[VulnerabilityEffectSpec, ...] = Field(min_length=1, max_length=MAX_COLLECTION_SIZE)
    description: SafeShortStr | None = None

    @model_validator(mode="after")
    def validate_ast(self) -> "ConditionalVulnerabilityEffect":
        validate_condition_ast(self.condition)
        return self

    def to_rule_conditional_effect(self) -> ConditionalEffect:
        flattened: list[StateEffect] = []
        for spec in self.effects:
            flattened.extend(spec.state_effects)
        return ConditionalEffect(
            condition=self.condition,
            effects=tuple(flattened),
            description=self.description,
        )


class VersionMatchStatus(str, Enum):
    """Three-state vulnerability detection status separating confirmed presence from unknown version."""

    CONFIRMED = "CONFIRMED"
    NOT_AFFECTED = "NOT_AFFECTED"
    INDETERMINATE = "INDETERMINATE"


class VersionMatchResult(FrozenStrictModel):
    """Structured result of deterministic version/lifecycle matching."""

    status: VersionMatchStatus
    verification_status: Literal["confirmed", "not_affected", "needs_verification"]
    reason: str
    missing_inputs: tuple[str, ...] = ()
    patch_level_conflict: str | None = None

    @property
    def is_confirmed(self) -> bool:
        return self.status == VersionMatchStatus.CONFIRMED

    @property
    def is_indeterminate(self) -> bool:
        return self.status == VersionMatchStatus.INDETERMINATE


def _parse_version_parts(ver_str: str | None) -> tuple[tuple[int, ...], bool] | None:
    """Parse anchored software version into (numeric_tuple, is_prerelease) or None.

    Rejects ISO dates (e.g. '2023-12-31'), arbitrary words with digits ('unknown-v2'),
    and non-version strings so unknown/unparseable versions fail closed as INDETERMINATE.
    """
    raw = (ver_str or "").strip()
    if not raw or _ISO_DATE_RE.match(raw):
        return None
    m = _ANCHORED_VER_RE.match(raw)
    if not m:
        return None
    nums = tuple(int(p) for p in m.group(1).split("."))
    suffix = m.group(2)
    is_prerelease = bool(suffix and _PRERELEASE_TAG_RE.match(suffix))
    return nums, is_prerelease


def parse_version_tuple(ver_str: str | None) -> tuple[int, ...] | None:
    parsed = _parse_version_parts(ver_str)
    return parsed[0] if parsed is not None else None


def _cmp_ver(a: tuple[int, ...], b: tuple[int, ...]) -> int:
    max_len = max(len(a), len(b))
    ap = a + (0,) * (max_len - len(a))
    bp = b + (0,) * (max_len - len(b))
    return -1 if ap < bp else (1 if ap > bp else 0)


def _cmp_ver_with_pre(
    a: tuple[int, ...],
    a_pre: bool,
    b: tuple[int, ...],
    b_pre: bool,
) -> int:
    base = _cmp_ver(a, b)
    if base != 0:
        return base
    if a_pre == b_pre:
        return 0
    return -1 if a_pre else 1


def _check_version_clause(
    comp_ver: tuple[int, ...],
    clause: str,
    *,
    comp_is_prerelease: bool = False,
) -> bool | None:
    c = clause.strip()
    m = re.match(r"^(<=|<|>=|>|==|=)\s*[vV]?(\d+(?:\.\d+){0,3})$", c)
    if m:
        op, ver_s = m.groups()
        bound = tuple(int(p) for p in ver_s.split("."))
        cmp_val = _cmp_ver_with_pre(comp_ver, comp_is_prerelease, bound, False)
        if op == "<":
            return cmp_val < 0
        if op == "<=":
            return cmp_val <= 0
        if op == ">":
            return cmp_val > 0
        if op == ">=":
            return cmp_val >= 0
        return cmp_val == 0
    exact_m = re.match(r"^[vV]?(\d+(?:\.\d+){0,3})$", c)
    if exact_m:
        bound = tuple(int(p) for p in exact_m.group(1).split("."))
        return _cmp_ver_with_pre(comp_ver, comp_is_prerelease, bound, False) == 0
    hm = re.match(r"^[vV]?(\d+(?:\.\d+){0,3})\s*-\s*[vV]?(\d+(?:\.\d+){0,3})$", c)
    if hm:
        lo = tuple(int(p) for p in hm.group(1).split("."))
        hi = tuple(int(p) for p in hm.group(2).split("."))
        return (
            _cmp_ver_with_pre(comp_ver, comp_is_prerelease, lo, False) >= 0
            and _cmp_ver_with_pre(comp_ver, comp_is_prerelease, hi, False) <= 0
        )
    return None


def _normalize_patch_level(raw: str | None) -> str | None:
    """Normalize patch_level so None, empty string, and explicit 'unknown' mean UNKNOWN (None)."""
    if not isinstance(raw, str):
        return None
    val = raw.strip().lower()
    if not val or val == "unknown":
        return None
    return val


def _detect_patch_level_conflict(
    declared_patch: str | None,
    spec_patch: str | None,
    lifecycle: str | None,
) -> str | None:
    """Detect semantic contradictions between declared patch_level and catalog version_spec."""
    if declared_patch is None:
        return None
    if spec_patch is not None and declared_patch != spec_patch:
        return f"declared_patch_level={declared_patch} contradicts version_spec.patch_level={spec_patch}"
    if spec_patch is None and lifecycle is not None:
        if declared_patch == "up_to_date" and lifecycle in ("outdated", "eol"):
            return f"declared_patch_level={declared_patch} contradicts version_spec.lifecycle={lifecycle}"
        if declared_patch in ("outdated", "eol") and lifecycle == "latest":
            return f"declared_patch_level={declared_patch} contradicts version_spec.lifecycle={lifecycle}"
    return None


def evaluate_version_match(
    component_version: str | None,
    affected_versions: str,
    patch_level: str | None,
    *,
    version_spec: dict[str, Any] | None = None,
    published_at: str | None = None,
    allow_category_inheritance: bool = False,
) -> VersionMatchResult:
    """Evaluate CVE applicability (NOT exploitability) returning CONFIRMED, NOT_AFFECTED, or INDETERMINATE.

    Hard invariants (ADR-006 / SIM-VULN-02):
    - `patch_level=None`, `""`, and explicit `"unknown"` all represent an UNKNOWN update state.
    - Category CVE inheritance (`allow_category_inheritance=True` without a concrete version/spec)
      yields potential candidates (`INDETERMINATE` / `category_inherited_candidate`), never `CONFIRMED`.
    - When a concrete version and `version_spec` are known, applicability follows exact version clauses
      and `version_spec`; contradictions with declared `patch_level` are recorded in `patch_level_conflict`
      rather than silently overriding catalog evidence.
    - Missing or unparseable component version without `version_spec` proof returns `INDETERMINATE`.
    - Compound version ranges fail closed: any unparseable clause prevents `CONFIRMED`.
    """
    aff = (affected_versions or "*").strip()
    declared_patch = _normalize_patch_level(patch_level)
    spec_patch = _normalize_patch_level(version_spec.get("patch_level") if version_spec else None)
    lifecycle = (
        str(version_spec.get("lifecycle")).strip().lower()
        if (version_spec and version_spec.get("lifecycle"))
        else None
    )
    release_year = version_spec.get("release_year") if version_spec else None
    parsed_comp = _parse_version_parts(component_version)
    comp_ver = parsed_comp[0] if parsed_comp is not None else None
    comp_is_pre = parsed_comp[1] if parsed_comp is not None else False
    conflict = _detect_patch_level_conflict(declared_patch, spec_patch, lifecycle)

    if allow_category_inheritance and comp_ver is None and version_spec is None:
        return VersionMatchResult(
            status=VersionMatchStatus.INDETERMINATE,
            verification_status="needs_verification",
            reason="category_inherited_candidate",
            missing_inputs=("component.properties.cve_product", "component.properties.version"),
        )

    if aff == "*":
        if version_spec is not None:
            if lifecycle == "eol" or spec_patch in ("outdated", "eol"):
                return VersionMatchResult(
                    status=VersionMatchStatus.CONFIRMED,
                    verification_status="confirmed",
                    reason="version_lifecycle_high_risk",
                    patch_level_conflict=conflict,
                )
            if lifecycle == "latest" or spec_patch == "up_to_date":
                return VersionMatchResult(
                    status=VersionMatchStatus.NOT_AFFECTED,
                    verification_status="not_affected",
                    reason="up_to_date",
                    patch_level_conflict=conflict,
                )
            if comp_ver is None:
                return VersionMatchResult(
                    status=VersionMatchStatus.INDETERMINATE,
                    verification_status="needs_verification",
                    reason="version_unknown",
                    missing_inputs=("component.properties.version", "component.properties.patch_level"),
                    patch_level_conflict=conflict,
                )
            if release_year and published_at:
                try:
                    pub_year = int(str(published_at)[:4])
                    if pub_year < release_year:
                        return VersionMatchResult(
                            status=VersionMatchStatus.NOT_AFFECTED,
                            verification_status="not_affected",
                            reason="predates_release",
                            patch_level_conflict=conflict,
                        )
                except ValueError:
                    pass
            if spec_patch is None and declared_patch == "up_to_date":
                return VersionMatchResult(
                    status=VersionMatchStatus.NOT_AFFECTED,
                    verification_status="not_affected",
                    reason="up_to_date",
                    patch_level_conflict=conflict,
                )
            return VersionMatchResult(
                status=VersionMatchStatus.CONFIRMED,
                verification_status="confirmed",
                reason="product_match",
                patch_level_conflict=conflict,
            )

        if comp_ver is None:
            return VersionMatchResult(
                status=VersionMatchStatus.INDETERMINATE,
                verification_status="needs_verification",
                reason="version_unknown",
                missing_inputs=("component.properties.version", "component.properties.patch_level"),
            )
        if declared_patch == "up_to_date":
            return VersionMatchResult(
                status=VersionMatchStatus.NOT_AFFECTED,
                verification_status="not_affected",
                reason="up_to_date",
            )
        if declared_patch in ("outdated", "eol"):
            return VersionMatchResult(
                status=VersionMatchStatus.CONFIRMED,
                verification_status="confirmed",
                reason="version_lifecycle_high_risk",
            )
        return VersionMatchResult(
            status=VersionMatchStatus.CONFIRMED,
            verification_status="confirmed",
            reason="product_match",
        )

    if comp_ver is None:
        if lifecycle == "latest" or spec_patch == "up_to_date":
            return VersionMatchResult(
                status=VersionMatchStatus.NOT_AFFECTED,
                verification_status="not_affected",
                reason="up_to_date",
                patch_level_conflict=conflict,
            )
        return VersionMatchResult(
            status=VersionMatchStatus.INDETERMINATE,
            verification_status="needs_verification",
            reason="version_unknown",
            missing_inputs=("component.properties.version",),
            patch_level_conflict=conflict,
        )

    clauses = [part.strip() for part in aff.split(",") if part.strip()]
    evaluated: list[bool] = []
    has_unparseable = False
    for cl in clauses:
        res = _check_version_clause(comp_ver, cl, comp_is_prerelease=comp_is_pre)
        if res is None:
            has_unparseable = True
        else:
            evaluated.append(res)

    if evaluated and not all(evaluated):
        return VersionMatchResult(
            status=VersionMatchStatus.NOT_AFFECTED,
            verification_status="not_affected",
            reason="version_not_affected",
            patch_level_conflict=conflict,
        )
    if evaluated and not has_unparseable and all(evaluated):
        return VersionMatchResult(
            status=VersionMatchStatus.CONFIRMED,
            verification_status="confirmed",
            reason="exact_version_match",
            patch_level_conflict=conflict,
        )

    if lifecycle == "latest" or spec_patch == "up_to_date":
        return VersionMatchResult(
            status=VersionMatchStatus.NOT_AFFECTED,
            verification_status="not_affected",
            reason="up_to_date",
            patch_level_conflict=conflict,
        )
    if version_spec is None and declared_patch == "up_to_date":
        return VersionMatchResult(
            status=VersionMatchStatus.NOT_AFFECTED,
            verification_status="not_affected",
            reason="up_to_date",
        )
    return VersionMatchResult(
        status=VersionMatchStatus.INDETERMINATE,
        verification_status="needs_verification",
        reason="unparseable_affected_versions",
        missing_inputs=("vulnerability.affected_versions",),
        patch_level_conflict=conflict,
    )


class VulnerabilityDetectionRule(FrozenStrictModel):
    """Detection-only criteria separating vulnerability matching from exploitation simulation."""

    product_keys: tuple[str, ...] = Field(min_length=1, max_length=MAX_COLLECTION_SIZE)
    affected_versions: str = Field(default="*", min_length=1, max_length=255)
    required_component_properties: ConditionExpr | None = None
    unknown_version_policy: UnknownDataPolicy = UnknownDataPolicy.CONSERVATIVE_INDETERMINATE

    @model_validator(mode="after")
    def validate_detection(self) -> "VulnerabilityDetectionRule":
        norm_products = tuple(sorted(set(str(p).strip().lower() for p in self.product_keys if str(p).strip())))
        if not norm_products:
            raise AstValidationError("VulnerabilityDetectionRule requires at least one product_key.")
        for prod in norm_products:
            if not _PROP_KEY_RE.match(prod):
                raise AstValidationError(f"Invalid product_key identifier: {prod!r}")
        object.__setattr__(self, "product_keys", norm_products)
        if self.required_component_properties is not None:
            validate_condition_ast(self.required_component_properties)
        return self


class VulnerabilityDetectionOutcome(FrozenStrictModel):
    """Pure detection result (never mutates component state or executes exploitation)."""

    cve_id: str
    definition_id: str
    component_uid: str
    detection_status: VersionMatchStatus
    verification_status: Literal["confirmed", "not_affected", "needs_verification"]
    reason: str
    missing_inputs: tuple[str, ...] = ()
    patch_level_conflict: str | None = None
    simulation_support: SimulationSupportStatus
    simulation_limitation: str | None = None
    mutates_state: Literal[False] = False


class VulnerabilityDefinition(FrozenStrictModel):
    """Formal deterministic VulnerabilityDefinition contract (SIM-VULN-01..08)."""

    id: SemanticId
    cve_id: SemanticId
    version: SemVerStr = "1.0.0"
    name: SafeShortStr
    description: SafeNotes = ""
    simulation_support: SimulationSupportStatus = SimulationSupportStatus.DETECTION_ONLY

    standards: VulnerabilityStandardMetadata
    attack_vector: Literal["NETWORK", "ADJACENT", "LOCAL", "PHYSICAL"] = "NETWORK"
    applicability: RuleApplicability = Field(default_factory=RuleApplicability)
    required_relationship_kinds: tuple[str, ...] = Field(default=(), max_length=MAX_COLLECTION_SIZE)
    detection: VulnerabilityDetectionRule

    trigger_event_types: tuple[SemanticId, ...] = Field(
        default=(ASSUMED_SUCCESSFUL_EXPLOITATION_EVENT,),
        min_length=1,
        max_length=MAX_COLLECTION_SIZE,
    )
    required_initial_state: dict[StateDimension, tuple[str, ...]] = Field(default_factory=dict)
    require_service_running: bool = True
    require_network_reachable: bool | None = None
    required_properties: tuple[str, ...] = Field(default=(), max_length=MAX_COLLECTION_SIZE)
    required_component_capabilities: tuple[str, ...] = Field(default=(), max_length=MAX_COLLECTION_SIZE)
    required_actor_capabilities: tuple[str, ...] = Field(default=(), max_length=MAX_COLLECTION_SIZE)

    preconditions: ConditionExpr | None = None
    blocked_by: tuple[ControlConditionSpec, ...] = Field(default=(), max_length=MAX_COLLECTION_SIZE)
    relationship_conditions: tuple[RelationshipCondition, ...] = Field(
        default=(), max_length=MAX_COLLECTION_SIZE
    )

    direct_effects: tuple[VulnerabilityEffectSpec, ...] = Field(default=(), max_length=MAX_COLLECTION_SIZE)
    conditional_effects: tuple[ConditionalVulnerabilityEffect, ...] = Field(
        default=(), max_length=MAX_COLLECTION_SIZE
    )
    secondary_events: tuple[SecondaryEventTemplate, ...] = Field(
        default=(), max_length=MAX_COLLECTION_SIZE
    )

    unknown_data_policy: UnknownDataPolicy = UnknownDataPolicy.CONSERVATIVE_INDETERMINATE
    probability_assessment: ProbabilityAssessmentRef | None = None
    probability_override: ProbabilityOverrideRef | None = None
    limitations: tuple[SafeShortStr, ...] = Field(default=(), max_length=MAX_COLLECTION_SIZE)
    reference_cases: tuple[SemanticId, ...] = Field(default=(), max_length=MAX_COLLECTION_SIZE)

    @model_validator(mode="after")
    def validate_contract(self) -> "VulnerabilityDefinition":
        if self.standards.cve_id != self.cve_id:
            raise AstValidationError(
                f"VulnerabilityDefinition cve_id '{self.cve_id}' does not match standards.cve_id '{self.standards.cve_id}'."
            )
        canonical_rels: list[str] = []
        for rel in self.required_relationship_kinds:
            try:
                canonical_rels.append(get_relationship_contract(rel).key)
            except Exception as exc:
                raise AstValidationError(str(exc)) from exc
        object.__setattr__(self, "required_relationship_kinds", tuple(sorted(set(canonical_rels))))

        norm_init_state: dict[StateDimension, tuple[str, ...]] = {}
        for dim, allowed_vals in self.required_initial_state.items():
            if not allowed_vals:
                raise AstValidationError(
                    f"required_initial_state for dimension '{dim.value}' must contain at least one value."
                )
            if len(allowed_vals) > MAX_COLLECTION_SIZE:
                raise AstValidationError(
                    f"required_initial_state for dimension '{dim.value}' exceeds max length {MAX_COLLECTION_SIZE}."
                )
            valid_set = DIMENSION_ALLOWED_VALUES[dim]
            cleaned: list[str] = []
            for v in allowed_vals:
                sv = str(v)
                if sv not in valid_set:
                    raise AstValidationError(
                        f"Invalid value {sv!r} for required_initial_state dimension '{dim.value}'."
                    )
                cleaned.append(sv)
            norm_init_state[dim] = tuple(dict.fromkeys(cleaned))
        object.__setattr__(self, "required_initial_state", norm_init_state)

        for prop in self.required_properties:
            if not _PROP_KEY_RE.match(prop):
                raise AstValidationError(f"Invalid required_property identifier: {prop!r}")
        for cap in (*self.required_component_capabilities, *self.required_actor_capabilities):
            if not _CAP_KEY_RE.match(cap):
                raise AstValidationError(f"Invalid capability identifier: {cap!r}")

        if self.preconditions is not None:
            validate_condition_ast(self.preconditions)
        for rel_cond in self.relationship_conditions:
            validate_condition_ast(rel_cond)

        if (
            self.simulation_support == SimulationSupportStatus.SIMULATION_SUPPORTED
            and not (self.direct_effects or self.conditional_effects)
        ):
            raise AstValidationError(
                f"VulnerabilityDefinition '{self.id}' marked SIMULATION_SUPPORTED requires "
                "at least one direct_effect or conditional_effect."
            )

        if self.simulation_support in (
            SimulationSupportStatus.DETECTION_ONLY,
            SimulationSupportStatus.NOT_SUPPORTED,
        ) and not self.limitations:
            object.__setattr__(
                self,
                "limitations",
                (
                    f"{self.cve_id} is {self.simulation_support.value}; visible in detection reports only.",
                ),
            )
        return self

    @property
    def is_network_reachability_required(self) -> bool:
        if self.require_network_reachable is not None:
            return self.require_network_reachable
        return self.attack_vector in ("NETWORK", "ADJACENT")

    def effect_classes(self) -> tuple[VulnerabilityEffectClass, ...]:
        classes: list[VulnerabilityEffectClass] = [spec.effect_class for spec in self.direct_effects]
        for cond in self.conditional_effects:
            classes.extend(spec.effect_class for spec in cond.effects)
        return tuple(dict.fromkeys(classes))

    def is_availability_only(self) -> bool:
        classes = self.effect_classes()
        return bool(classes) and all(cls in AVAILABILITY_ONLY_EFFECT_CLASSES for cls in classes)

    def _composed_preconditions(self) -> ConditionExpr | None:
        clauses: list[ConditionExpr] = []
        if self.require_service_running:
            clauses.append(
                CompareCondition(
                    left=FieldRefExpr(path="component.state.execution"),
                    op="eq",
                    right=LiteralScalarExpr(value="running"),
                )
            )
            clauses.append(
                CompareCondition(
                    left=FieldRefExpr(path="component.state.availability"),
                    op="ne",
                    right=LiteralScalarExpr(value="unavailable"),
                )
            )
        if self.is_network_reachability_required:
            clauses.append(
                CompareCondition(
                    left=FieldRefExpr(path="component.state.connectivity"),
                    op="eq",
                    right=LiteralScalarExpr(value="reachable"),
                )
            )
        for dim, allowed_vals in self.required_initial_state.items():
            clauses.append(
                MembershipCondition(
                    target=FieldRefExpr(path=f"component.state.{dim.value}"),
                    values=tuple(LiteralScalarExpr(value=v) for v in allowed_vals),
                    op="in",
                )
            )
        if self.preconditions is not None:
            clauses.append(self.preconditions)
        if not clauses:
            return None
        if len(clauses) == 1:
            return clauses[0]
        return AllCondition(children=tuple(clauses))

    def _composed_relationship_conditions(self) -> tuple[RelationshipCondition, ...]:
        rels = list(self.relationship_conditions)
        for rel_kind in self.required_relationship_kinds:
            rels.append(
                RelationshipCondition(
                    direction="any",
                    relationship_types=(rel_kind,),
                    min_matches=1,
                )
            )
        return tuple(rels)

    def to_transition_rule(self, *, priority: int = 250) -> TransitionRule:
        """Compile this VulnerabilityDefinition into a TransitionRule for SimulationEngine."""
        flat_direct: list[StateEffect] = []
        for spec in self.direct_effects:
            flat_direct.extend(spec.state_effects)

        return TransitionRule(
            rule_id=self.id,
            version=self.version,
            name=self.name,
            description=self.description,
            rule_type=RuleType.SECURITY,
            enabled=True,
            simulation_supported=(self.simulation_support == SimulationSupportStatus.SIMULATION_SUPPORTED),
            trigger_event_types=self.trigger_event_types,
            applicability=self.applicability,
            required_properties=self.required_properties,
            required_capabilities=self.required_component_capabilities,
            required_actor_capabilities=self.required_actor_capabilities,
            preconditions=self._composed_preconditions(),
            relationship_conditions=self._composed_relationship_conditions(),
            control_conditions=self.blocked_by,
            direct_effects=tuple(flat_direct),
            conditional_effects=tuple(c.to_rule_conditional_effect() for c in self.conditional_effects),
            secondary_events=self.secondary_events,
            priority=priority,
            conflict_policy=ConflictPolicy.MOST_SEVERE_WINS,
            unknown_data_policy=self.unknown_data_policy,
        )

    def to_catalog_envelope(self) -> CatalogDefinitionEnvelope:
        """Export into a schema-validated SIM-SEM-CATALOG CatalogDefinitionEnvelope."""
        rule = self.to_transition_rule()
        cvss_float = float(self.standards.cvss_score) if self.standards.cvss_score is not None else None
        sev = self.standards.severity
        payload: dict[str, Any] = {
            "id": self.id,
            "name": self.name,
            "description": self.description,
            "category": DefinitionCategory.VULNERABILITY,
            "subcategory": self.attack_vector.lower(),
            "schema_version": "1.0.0",
            "definition_version": self.version,
            "lifecycle_status": LifecycleStatus.ACTIVE,
            "scope": DefinitionScope.GLOBAL,
            "schema_status": SchemaComplianceStatus.VALID,
            "simulation_support": self.simulation_support,
            "validation_status": DefinitionValidationStatus.UNVALIDATED,
            "source": DefinitionSource.BUILT_IN,
            "applicability": CatalogApplicability(
                categories=list(self.applicability.categories),
                type_keys=list(self.applicability.type_keys),
                product_keys=list(self.detection.product_keys),
                exclude_type_keys=list(self.applicability.excluded_type_keys),
            ).model_dump(),
            "required_properties": list(self.required_properties),
            "related_standards": {
                "cve": [self.cve_id],
                "cwe": list(self.standards.cwe_ids),
                "attack": list(self.standards.attack_techniques),
            },
            "detection_rules": [
                {
                    "product_keys": list(self.detection.product_keys),
                    "affected_versions": self.detection.affected_versions,
                }
            ],
            "transition_rules": (
                [rule.to_descriptor().model_dump()]
                if self.simulation_support == SimulationSupportStatus.SIMULATION_SUPPORTED
                else []
            ),
            "effects": [cls.value for cls in self.effect_classes()],
            "related_controls": [c.control_id for c in self.blocked_by],
            "limitations": list(self.limitations),
            "reference_cases": list(self.reference_cases),
            "supported_model_types": (
                ["deterministic_security"]
                if self.simulation_support == SimulationSupportStatus.SIMULATION_SUPPORTED
                else ["vulnerability_detection"]
            ),
            "spec": VulnerabilityCatalogSpec(
                cve_id=self.cve_id,
                product_key=self.detection.product_keys[0],
                affected_versions=self.detection.affected_versions,
                cvss_score=cvss_float,
                severity=sev,
                attack_vector=self.attack_vector,
                exploit_maturity="kev_active" if self.standards.cisa_kev else "poc_public",
                cisa_kev=self.standards.cisa_kev,
                impact_types=[cls.value for cls in self.effect_classes()],
            ).model_dump(),
        }
        return validate_catalog_definition(payload)


def validate_vulnerability_component_contract(
    defn: VulnerabilityDefinition,
    component_type_key: str,
    *,
    category: str = "Application",
) -> tuple[bool, tuple[str, ...]]:
    """Verify a VulnerabilityDefinition's target dimensions/capabilities align with ComponentContract."""
    contract = resolve_component_contract(component_type_key, category)
    issues: list[str] = []
    applicable_dims = set(StateDimension) - set(contract.not_applicable_dimensions())
    for dim in defn.required_initial_state:
        if dim not in applicable_dims:
            issues.append(
                f"Dimension '{dim.value}' required by {defn.id} is not applicable to component contract '{contract.type_key}'."
            )
    for spec in defn.direct_effects:
        for eff in spec.state_effects:
            if isinstance(eff, SetDimensionEffect) and eff.dimension not in applicable_dims:
                issues.append(
                    f"Effect dimension '{eff.dimension.value}' in {defn.id} is not applicable to '{contract.type_key}'."
                )
    for cond in defn.conditional_effects:
        for spec in cond.effects:
            for eff in spec.state_effects:
                if isinstance(eff, SetDimensionEffect) and eff.dimension not in applicable_dims:
                    issues.append(
                        f"Conditional effect dimension '{eff.dimension.value}' in {defn.id} "
                        f"is not applicable to '{contract.type_key}'."
                    )
    return (len(issues) == 0, tuple(issues))


def evaluate_vulnerability_detection(
    defn: VulnerabilityDefinition,
    world: SimulationWorldState,
    component_uid: str,
    *,
    product_keys: Iterable[str] | None = None,
    version_spec: dict[str, Any] | None = None,
    published_at: str | None = None,
) -> VulnerabilityDetectionOutcome:
    """Pure detection evaluation separating version/config detection from exploitation simulation."""
    comp = world.get_component(component_uid)
    limitation = (
        defn.limitations[0]
        if defn.simulation_support
        in (SimulationSupportStatus.DETECTION_ONLY, SimulationSupportStatus.NOT_SUPPORTED)
        and defn.limitations
        else None
    )

    candidate_products = {str(p).strip().lower() for p in (product_keys or ())}
    candidate_products.add(comp.type_key.lower())
    cve_prod = str(comp.properties.get("cve_product") or "").strip().lower()
    if cve_prod:
        candidate_products.add(cve_prod)

    if not (candidate_products & set(defn.detection.product_keys)):
        return VulnerabilityDetectionOutcome(
            cve_id=defn.cve_id,
            definition_id=defn.id,
            component_uid=component_uid,
            detection_status=VersionMatchStatus.NOT_AFFECTED,
            verification_status="not_affected",
            reason="product_mismatch",
            simulation_support=defn.simulation_support,
            simulation_limitation=limitation,
        )

    ver_res = evaluate_version_match(
        str(comp.properties.get("version") or "").strip() or None,
        defn.detection.affected_versions,
        str(comp.properties.get("patch_level") or "").strip() or None,
        version_spec=version_spec,
        published_at=published_at,
    )
    if ver_res.status != VersionMatchStatus.CONFIRMED:
        return VulnerabilityDetectionOutcome(
            cve_id=defn.cve_id,
            definition_id=defn.id,
            component_uid=component_uid,
            detection_status=ver_res.status,
            verification_status=ver_res.verification_status,
            reason=ver_res.reason,
            missing_inputs=ver_res.missing_inputs,
            patch_level_conflict=ver_res.patch_level_conflict,
            simulation_support=defn.simulation_support,
            simulation_limitation=limitation,
        )

    if defn.detection.required_component_properties is not None:
        eval_ctx = world.build_eval_context(component_uid)
        cond_res = evaluate_condition(defn.detection.required_component_properties, eval_ctx)
        if cond_res.truth == TriState.FALSE:
            return VulnerabilityDetectionOutcome(
                cve_id=defn.cve_id,
                definition_id=defn.id,
                component_uid=component_uid,
                detection_status=VersionMatchStatus.NOT_AFFECTED,
                verification_status="not_affected",
                reason="detection_property_condition_false",
                patch_level_conflict=ver_res.patch_level_conflict,
                simulation_support=defn.simulation_support,
                simulation_limitation=limitation,
            )
        if cond_res.truth == TriState.UNKNOWN:
            return VulnerabilityDetectionOutcome(
                cve_id=defn.cve_id,
                definition_id=defn.id,
                component_uid=component_uid,
                detection_status=VersionMatchStatus.INDETERMINATE,
                verification_status="needs_verification",
                reason="detection_property_unknown",
                missing_inputs=cond_res.missing_inputs,
                patch_level_conflict=ver_res.patch_level_conflict,
                simulation_support=defn.simulation_support,
                simulation_limitation=limitation,
            )

    return VulnerabilityDetectionOutcome(
        cve_id=defn.cve_id,
        definition_id=defn.id,
        component_uid=component_uid,
        detection_status=VersionMatchStatus.CONFIRMED,
        verification_status="confirmed",
        reason=ver_res.reason,
        patch_level_conflict=ver_res.patch_level_conflict,
        simulation_support=defn.simulation_support,
        simulation_limitation=limitation,
    )


class VulnerabilityEvaluationReport(FrozenStrictModel):
    """Complete deterministic evaluation report separating detection, preconditions, controls, and scope."""

    cve_id: str
    definition_id: str
    component_uid: str
    detection: VulnerabilityDetectionOutcome
    simulation_support: SimulationSupportStatus
    rule_evaluation: RuleEvaluationReport | None = None
    final_status: RuleEvaluationStatus
    can_execute: bool
    assumption_applied: bool = False
    limitation_reason: str | None = None
    missing_inputs: tuple[str, ...] = ()
    unsatisfied_preconditions: tuple[str, ...] = ()
    blocking_controls: tuple[str, ...] = ()
    applicable_effect_classes: tuple[VulnerabilityEffectClass, ...] = ()
    data_asset_impacts: tuple[DataAssetImpactScope, ...] = ()
    account_impacts: tuple[AccountImpactScope, ...] = ()
    probability_assessment_ref: ProbabilityAssessmentRef | None = None
    probability_override_ref: ProbabilityOverrideRef | None = None


def evaluate_vulnerability_exploitation(
    defn: VulnerabilityDefinition,
    world: SimulationWorldState,
    component_uid: str,
    *,
    trigger_event_type: str = ASSUMED_SUCCESSFUL_EXPLOITATION_EVENT,
    event_present: bool = True,
    policy_override: UnknownDataPolicy | None = None,
    active_relationship: Any = None,
    product_keys: Iterable[str] | None = None,
    version_spec: dict[str, Any] | None = None,
    published_at: str | None = None,
) -> VulnerabilityEvaluationReport:
    """Evaluate hypothetical exploitation preconditions without mutating world state."""
    policy = policy_override or defn.unknown_data_policy
    detection = evaluate_vulnerability_detection(
        defn,
        world,
        component_uid,
        product_keys=product_keys,
        version_spec=version_spec,
        published_at=published_at,
    )

    if defn.simulation_support in (
        SimulationSupportStatus.DETECTION_ONLY,
        SimulationSupportStatus.NOT_SUPPORTED,
    ):
        lim_reason = (
            defn.limitations[0]
            if defn.limitations
            else f"{defn.cve_id} is {defn.simulation_support.value}; simulation transitions are disabled."
        )
        return VulnerabilityEvaluationReport(
            cve_id=defn.cve_id,
            definition_id=defn.id,
            component_uid=component_uid,
            detection=detection,
            simulation_support=defn.simulation_support,
            final_status=RuleEvaluationStatus.NOT_APPLICABLE,
            can_execute=False,
            limitation_reason=lim_reason,
            missing_inputs=detection.missing_inputs,
            probability_assessment_ref=defn.probability_assessment,
            probability_override_ref=defn.probability_override,
        )

    if detection.detection_status == VersionMatchStatus.NOT_AFFECTED:
        return VulnerabilityEvaluationReport(
            cve_id=defn.cve_id,
            definition_id=defn.id,
            component_uid=component_uid,
            detection=detection,
            simulation_support=defn.simulation_support,
            final_status=RuleEvaluationStatus.NOT_APPLICABLE,
            can_execute=False,
            probability_assessment_ref=defn.probability_assessment,
            probability_override_ref=defn.probability_override,
        )

    detection_assumption = False
    if detection.detection_status == VersionMatchStatus.INDETERMINATE:
        if policy == UnknownDataPolicy.CONSERVATIVE_INDETERMINATE:
            return VulnerabilityEvaluationReport(
                cve_id=defn.cve_id,
                definition_id=defn.id,
                component_uid=component_uid,
                detection=detection,
                simulation_support=defn.simulation_support,
                final_status=RuleEvaluationStatus.INDETERMINATE,
                can_execute=False,
                missing_inputs=detection.missing_inputs,
                probability_assessment_ref=defn.probability_assessment,
                probability_override_ref=defn.probability_override,
            )
        if policy == UnknownDataPolicy.OPTIMISTIC_ASSUME_SAFE:
            return VulnerabilityEvaluationReport(
                cve_id=defn.cve_id,
                definition_id=defn.id,
                component_uid=component_uid,
                detection=detection,
                simulation_support=defn.simulation_support,
                final_status=RuleEvaluationStatus.BLOCKED,
                can_execute=False,
                assumption_applied=True,
                missing_inputs=detection.missing_inputs,
                unsatisfied_preconditions=("vulnerability_present (assumed absent under optimistic policy)",),
                probability_assessment_ref=defn.probability_assessment,
                probability_override_ref=defn.probability_override,
            )
        detection_assumption = True

    rule = defn.to_transition_rule()
    rule_report = evaluate_transition_rule(
        rule,
        world,
        component_uid,
        event_type=trigger_event_type if event_present else None,
        policy_override=policy,
        active_relationship=active_relationship,
    )

    eval_ctx = world.build_eval_context(
        component_uid,
        event_type=trigger_event_type if event_present else None,
        active_relationship=active_relationship,
    )
    comp = world.get_component(component_uid)
    unsatisfied: list[str] = []
    if any(
        world.actor.capabilities.get(cap) not in (CapabilityStatus.AVAILABLE, CapabilityStatus.UNKNOWN)
        for cap in defn.required_actor_capabilities
    ):
        unsatisfied.append("required_actor_capabilities")
    if any(
        comp.state.capabilities.get(cap) not in (CapabilityStatus.AVAILABLE, CapabilityStatus.UNKNOWN)
        for cap in defn.required_component_capabilities
    ):
        unsatisfied.append("required_component_capabilities")
    pre_ast_false = (
        defn.preconditions is not None
        and evaluate_condition(defn.preconditions, eval_ctx).truth == TriState.FALSE
    )
    if pre_ast_false or (rule_report.evaluation.precondition_truth == TriState.FALSE and not unsatisfied):
        unsatisfied.append("preconditions")

    blocking_ctrls = tuple(
        c.control_id
        for c in defn.blocked_by
        if c.role == "blocked_by_active" and evaluate_condition(c.to_ast(), eval_ctx).truth == TriState.TRUE
    )

    missing_merged = tuple(
        dict.fromkeys(
            (
                *detection.missing_inputs,
                *rule_report.evaluation.missing_inputs,
                *rule_report.conditional_missing_inputs,
            )
        )
    )
    can_exec = bool(rule_report.decision.should_execute)

    # Resolve applicable direct + conditional effects and bounded DataAsset / AccountState scopes
    active_specs: list[VulnerabilityEffectSpec] = []
    if rule_report.evaluation.status == RuleEvaluationStatus.REACHABLE:
        active_specs.extend(defn.direct_effects)
        for cond in defn.conditional_effects:
            cond_eval = evaluate_condition(cond.condition, eval_ctx)
            if cond_eval.truth == TriState.TRUE or (
                cond_eval.truth == TriState.UNKNOWN
                and policy == UnknownDataPolicy.PESSIMISTIC_ASSUME_EXPOSED
            ):
                active_specs.extend(cond.effects)

    effect_classes = tuple(dict.fromkeys(s.effect_class for s in active_specs))
    data_impacts = tuple(
        s.data_asset_scope
        for s in active_specs
        if s.data_asset_scope.confidentiality_stage != DataConfidentialityStage.NONE
        or s.data_asset_scope.integrity_impact != "none"
        or s.data_asset_scope.availability_impact != "none"
    )
    account_impacts = tuple(
        s.account_scope
        for s in active_specs
        if s.account_scope.compromise_level != "none"
        or s.account_scope.credential_harvesting
        or s.account_scope.session_hijacking
        or s.account_scope.token_forgery
    )

    return VulnerabilityEvaluationReport(
        cve_id=defn.cve_id,
        definition_id=defn.id,
        component_uid=component_uid,
        detection=detection,
        simulation_support=defn.simulation_support,
        rule_evaluation=rule_report,
        final_status=rule_report.evaluation.status,
        can_execute=can_exec,
        assumption_applied=detection_assumption or rule_report.evaluation.assumption_applied,
        missing_inputs=missing_merged,
        unsatisfied_preconditions=tuple(unsatisfied),
        blocking_controls=blocking_ctrls,
        applicable_effect_classes=effect_classes,
        data_asset_impacts=data_impacts,
        account_impacts=account_impacts,
        probability_assessment_ref=defn.probability_assessment,
        probability_override_ref=defn.probability_override,
    )


def execute_vulnerability_exploitation(
    defn: VulnerabilityDefinition,
    world: SimulationWorldState,
    component_uid: str,
    *,
    trigger_event_type: str = ASSUMED_SUCCESSFUL_EXPLOITATION_EVENT,
    event_present: bool = True,
    policy_override: UnknownDataPolicy | None = None,
    active_relationship: Any = None,
    product_keys: Iterable[str] | None = None,
    version_spec: dict[str, Any] | None = None,
    published_at: str | None = None,
) -> tuple[SimulationWorldState, VulnerabilityEvaluationReport, SingleRuleExecutionResult | None]:
    """Deterministically execute a VulnerabilityDefinition on an isolated SimulationWorldState.

    NEVER mutates baseline world when detection fails, version is unknown under conservative policy,
    service is stopped, component is unreachable, control blocks transition, event_present=False,
    or simulation_support is DETECTION_ONLY.
    """
    report = evaluate_vulnerability_exploitation(
        defn,
        world,
        component_uid,
        trigger_event_type=trigger_event_type,
        event_present=event_present,
        policy_override=policy_override,
        active_relationship=active_relationship,
        product_keys=product_keys,
        version_spec=version_spec,
        published_at=published_at,
    )
    if not report.can_execute:
        return world, report, None

    rule = defn.to_transition_rule()
    next_world, exec_result = execute_single_rule(
        rule,
        world,
        component_uid,
        event_type=trigger_event_type,
        conflict_policy=ConflictPolicy.MOST_SEVERE_WINS,
        policy_override=policy_override or defn.unknown_data_policy,
        active_relationship=active_relationship,
    )
    return next_world, report, exec_result


# ==================== Built-in Formal Vulnerability Definitions ====================


BUILTIN_VULNERABILITY_DEFINITIONS: tuple[VulnerabilityDefinition, ...] = (
    VulnerabilityDefinition(
        id="VULN-CVE-2023-44487",
        cve_id="CVE-2023-44487",
        name="HTTP/2 Rapid Reset DoS",
        description=(
            "HTTP/2 rapid stream reset causes CPU and request-processing exhaustion. "
            "Affects availability and performance ONLY; never compromises security or exfiltrates data."
        ),
        simulation_support=SimulationSupportStatus.SIMULATION_SUPPORTED,
        standards=VulnerabilityStandardMetadata(
            cve_id="CVE-2023-44487",
            cwe_ids=("CWE-400",),
            attack_techniques=("T1499",),
            cvss_score=Decimal("7.5"),
            cvss_version="3.1",
            severity="HIGH",
            cisa_kev=True,
        ),
        attack_vector="NETWORK",
        applicability=RuleApplicability(
            type_keys=("nginx",),
        ),
        detection=VulnerabilityDetectionRule(
            product_keys=("nginx",),
            affected_versions="<1.25.3",
        ),
        required_actor_capabilities=("network_access",),
        blocked_by=(
            ControlConditionSpec(control_id="waf_http2_rate_limit", required_mode="block", role="blocked_by_active"),
        ),
        direct_effects=(
            VulnerabilityEffectSpec(
                effect_class=VulnerabilityEffectClass.AVAILABILITY_LOSS,
                state_effects=(
                    SetDimensionEffect(dimension=StateDimension.AVAILABILITY, value="degraded"),
                    SetCapabilityEffect(capability="accept_traffic", status=CapabilityStatus.DEGRADED),
                ),
                data_asset_scope=DataAssetImpactScope(availability_impact="degraded"),
                description="HTTP/2 worker pool saturation degrades service availability.",
            ),
            VulnerabilityEffectSpec(
                effect_class=VulnerabilityEffectClass.PERFORMANCE_DEGRADATION,
                state_effects=(
                    SetDimensionEffect(dimension=StateDimension.EXECUTION, value="throttled"),
                ),
                description="Execution loop throttled under RST_STREAM flood.",
            ),
        ),
        conditional_effects=(
            ConditionalVulnerabilityEffect(
                condition=CompareCondition(
                    left=FieldRefExpr(path="component.properties.rate_limiting_enabled"),
                    op="eq",
                    right=LiteralScalarExpr(value=False),
                ),
                effects=(
                    VulnerabilityEffectSpec(
                        effect_class=VulnerabilityEffectClass.AVAILABILITY_LOSS,
                        state_effects=(
                            SetDimensionEffect(dimension=StateDimension.AVAILABILITY, value="unavailable"),
                            SetCapabilityEffect(capability="accept_traffic", status=CapabilityStatus.UNAVAILABLE),
                        ),
                        data_asset_scope=DataAssetImpactScope(availability_impact="unavailable"),
                        description="Without rate limiting, Rapid Reset causes complete service unavailability.",
                    ),
                ),
                description="Complete outage when rate_limiting_enabled is explicitly false.",
            ),
        ),
        limitations=("Models deterministic availability degradation without packet-level TCP simulation.",),
        reference_cases=("ORACLE-VULN-DOS-NO-COMPROMISE",),
    ),
    VulnerabilityDefinition(
        id="VULN-CVE-2024-47874",
        cve_id="CVE-2024-47874",
        name="FastAPI/Starlette Multipart Form DoS",
        description=(
            "Unbounded multipart/form-data parsing exhausts worker RAM. "
            "Strictly availability/resource impact; never compromises security or exposes data."
        ),
        simulation_support=SimulationSupportStatus.SIMULATION_SUPPORTED,
        standards=VulnerabilityStandardMetadata(
            cve_id="CVE-2024-47874",
            cwe_ids=("CWE-770",),
            attack_techniques=("T1499",),
            cvss_score=Decimal("7.5"),
            cvss_version="3.1",
            severity="HIGH",
        ),
        attack_vector="NETWORK",
        applicability=RuleApplicability(type_keys=("fastapi", "backend", "microservice")),
        detection=VulnerabilityDetectionRule(
            product_keys=("fastapi", "backend"),
            affected_versions="<0.115.3",
        ),
        required_actor_capabilities=("network_access",),
        blocked_by=(
            ControlConditionSpec(control_id="request_body_size_limit", required_mode="block", role="blocked_by_active"),
        ),
        direct_effects=(
            VulnerabilityEffectSpec(
                effect_class=VulnerabilityEffectClass.RESOURCE_CONSUMPTION_INCREASE,
                state_effects=(
                    SetDimensionEffect(dimension=StateDimension.EXECUTION, value="degraded"),
                    SetDimensionEffect(dimension=StateDimension.AVAILABILITY, value="degraded"),
                ),
                data_asset_scope=DataAssetImpactScope(availability_impact="degraded"),
                description="Worker memory exhaustion degrades API execution and availability.",
            ),
        ),
        limitations=("Deterministic availability/resource effect only; no OS OOM killer jitter modeled.",),
        reference_cases=("ORACLE-VULN-DOS-NO-COMPROMISE",),
    ),
    VulnerabilityDefinition(
        id="VULN-CVE-2025-1094",
        cve_id="CVE-2025-1094",
        name="PostgreSQL libpq Quoting SQL Injection",
        description=(
            "Invalid UTF-8 quoting neutralization allows SQL injection and conditional command execution "
            "whose impact depends on database role privileges and encryption-at-rest key separation."
        ),
        simulation_support=SimulationSupportStatus.SIMULATION_SUPPORTED,
        standards=VulnerabilityStandardMetadata(
            cve_id="CVE-2025-1094",
            cwe_ids=("CWE-149", "CWE-89"),
            attack_techniques=("T1190",),
            cvss_score=Decimal("8.1"),
            cvss_version="3.1",
            severity="HIGH",
            cisa_kev=True,
        ),
        attack_vector="NETWORK",
        applicability=RuleApplicability(type_keys=("postgresql",)),
        detection=VulnerabilityDetectionRule(
            product_keys=("postgresql",),
            affected_versions="<17.3",
        ),
        required_actor_capabilities=("network_access",),
        blocked_by=(
            ControlConditionSpec(control_id="db_sql_firewall", required_mode="block", role="blocked_by_active"),
        ),
        direct_effects=(
            VulnerabilityEffectSpec(
                effect_class=VulnerabilityEffectClass.ACCESS_LEVEL_GAIN,
                state_effects=(
                    SetDimensionEffect(dimension=StateDimension.SECURITY, value="potentially_compromised"),
                    SetDimensionEffect(dimension=StateDimension.INTEGRITY, value="tampered"),
                    SetDimensionEffect(dimension=StateDimension.CONFIDENTIALITY, value="at_risk"),
                ),
                data_asset_scope=DataAssetImpactScope(
                    confidentiality_stage=DataConfidentialityStage.PLAINTEXT_SUBSET_ACCESSED,
                    integrity_impact="partial_tampering",
                    target_dataset_classes=("application_schema",),
                ),
                account_scope=AccountImpactScope(
                    compromise_level="single_service_account",
                ),
                description="Default unprivileged SQLi grants application-role database access.",
            ),
        ),
        conditional_effects=(
            ConditionalVulnerabilityEffect(
                condition=CompareCondition(
                    left=FieldRefExpr(path="component.properties.superuser_db_role"),
                    op="eq",
                    right=LiteralScalarExpr(value=True),
                ),
                effects=(
                    VulnerabilityEffectSpec(
                        effect_class=VulnerabilityEffectClass.ISOLATION_LOSS,
                        state_effects=(
                            SetDimensionEffect(dimension=StateDimension.SECURITY, value="compromised"),
                            SetDimensionEffect(dimension=StateDimension.CONFIDENTIALITY, value="breached"),
                        ),
                        data_asset_scope=DataAssetImpactScope(
                            confidentiality_stage=DataConfidentialityStage.PLAINTEXT_BULK_EXPOSED,
                            integrity_impact="full_corruption",
                            target_dataset_classes=("application_schema", "pii_rodo"),
                        ),
                        account_scope=AccountImpactScope(
                            compromise_level="privileged_admin",
                            credential_harvesting=True,
                        ),
                        description="Superuser DB role escalates SQLi into full DB compromise and bulk data exposure.",
                    ),
                ),
                description="Escalated impact when database client runs with superuser_db_role=true.",
            ),
            ConditionalVulnerabilityEffect(
                condition=AllCondition(
                    children=(
                        CompareCondition(
                            left=FieldRefExpr(path="component.properties.encryption_at_rest"),
                            op="eq",
                            right=LiteralScalarExpr(value=True),
                        ),
                        CompareCondition(
                            left=FieldRefExpr(path="component.properties.kms_key_accessible"),
                            op="eq",
                            right=LiteralScalarExpr(value=False),
                        ),
                    )
                ),
                effects=(
                    VulnerabilityEffectSpec(
                        effect_class=VulnerabilityEffectClass.CONFIDENTIALITY_BREACH,
                        state_effects=(
                            SetDimensionEffect(dimension=StateDimension.CONFIDENTIALITY, value="at_risk"),
                        ),
                        data_asset_scope=DataAssetImpactScope(
                            confidentiality_stage=DataConfidentialityStage.ENCRYPTED_BLOB_ACCESSED,
                            requires_key_access=True,
                            target_dataset_classes=("encrypted_tables",),
                        ),
                        description="Without KMS key access, confidentiality exposure is limited to encrypted blobs.",
                    ),
                ),
                description="KMS key separation caps data exposure to encrypted blobs.",
            ),
        ),
        limitations=("Requires explicit superuser_db_role property to model privileged escalation.",),
        reference_cases=("ORACLE-VULN-CONDITIONAL-PRIV",),
    ),
    VulnerabilityDefinition(
        id="VULN-CVE-2024-10979",
        cve_id="CVE-2024-10979",
        name="PostgreSQL PL/Perl Environment Manipulation (RCE)",
        description="Authenticated DB actor with PL/Perl privileges manipulates server environment leading to RCE.",
        simulation_support=SimulationSupportStatus.SIMULATION_SUPPORTED,
        standards=VulnerabilityStandardMetadata(
            cve_id="CVE-2024-10979",
            cwe_ids=("CWE-15",),
            attack_techniques=("T1059", "T1068"),
            cvss_score=Decimal("8.8"),
            cvss_version="3.1",
            severity="HIGH",
        ),
        attack_vector="NETWORK",
        applicability=RuleApplicability(type_keys=("postgresql",)),
        detection=VulnerabilityDetectionRule(
            product_keys=("postgresql",),
            affected_versions="<17.1",
        ),
        required_actor_capabilities=("network_access", "valid_db_credentials"),
        direct_effects=(
            VulnerabilityEffectSpec(
                effect_class=VulnerabilityEffectClass.ACCESS_LEVEL_GAIN,
                state_effects=(
                    SetDimensionEffect(dimension=StateDimension.SECURITY, value="compromised"),
                    SetDimensionEffect(dimension=StateDimension.INTEGRITY, value="tampered"),
                ),
                account_scope=AccountImpactScope(compromise_level="single_service_account"),
                description="Code execution in PostgreSQL server service-account context.",
            ),
        ),
        limitations=("Requires authenticated actor capability valid_db_credentials.",),
        reference_cases=("ORACLE-VULN-ACTOR-CAPABILITY",),
    ),
    VulnerabilityDefinition(
        id="VULN-CVE-2024-7347",
        cve_id="CVE-2024-7347",
        name="NGINX ngx_http_mp4_module Buffer Over-Read",
        description="Malformed MP4 triggers worker buffer over-read when mp4 module is enabled.",
        simulation_support=SimulationSupportStatus.SIMULATION_SUPPORTED,
        standards=VulnerabilityStandardMetadata(
            cve_id="CVE-2024-7347",
            cwe_ids=("CWE-125",),
            attack_techniques=("T1499", "T1005"),
            cvss_score=Decimal("6.5"),
            cvss_version="3.1",
            severity="MEDIUM",
        ),
        attack_vector="NETWORK",
        applicability=RuleApplicability(type_keys=("nginx",)),
        detection=VulnerabilityDetectionRule(
            product_keys=("nginx",),
            affected_versions="<1.27.1",
        ),
        required_actor_capabilities=("network_access",),
        direct_effects=(
            VulnerabilityEffectSpec(
                effect_class=VulnerabilityEffectClass.AVAILABILITY_LOSS,
                state_effects=(
                    SetDimensionEffect(dimension=StateDimension.AVAILABILITY, value="degraded"),
                ),
                description="Worker crash degrades proxy availability.",
            ),
            VulnerabilityEffectSpec(
                effect_class=VulnerabilityEffectClass.CONFIDENTIALITY_BREACH,
                state_effects=(
                    SetDimensionEffect(dimension=StateDimension.CONFIDENTIALITY, value="at_risk"),
                ),
                data_asset_scope=DataAssetImpactScope(
                    confidentiality_stage=DataConfidentialityStage.PLAINTEXT_SUBSET_ACCESSED,
                    target_dataset_classes=("worker_memory_buffer",),
                ),
                description="Bounded worker memory over-read without full component takeover.",
            ),
        ),
        limitations=("Does not grant shell access or compromise downstream databases directly.",),
        reference_cases=("ORACLE-VULN-INFO-DISCLOSURE",),
    ),
    VulnerabilityDefinition(
        id="VULN-CVE-2024-21494",
        cve_id="CVE-2024-21494",
        name="Caddy Reverse Proxy Header Normalization Advisory",
        description=(
            "Header/path normalization advisory tracked for detection and remediation reporting; "
            "requires site-specific matcher rules not represented in generic simulation transitions."
        ),
        simulation_support=SimulationSupportStatus.DETECTION_ONLY,
        standards=VulnerabilityStandardMetadata(
            cve_id="CVE-2024-21494",
            cwe_ids=("CWE-287",),
            attack_techniques=("T1190",),
            cvss_score=Decimal("7.5"),
            cvss_version="3.1",
            severity="HIGH",
        ),
        attack_vector="NETWORK",
        applicability=RuleApplicability(type_keys=("caddy",)),
        detection=VulnerabilityDetectionRule(
            product_keys=("caddy",),
            affected_versions="<2.9.1",
        ),
        limitations=(
            "DETECTION_ONLY: Caddy matcher bypass requires route AST; visible in vulnerability reports only.",
        ),
        reference_cases=("ORACLE-VULN-DETECTION-ONLY",),
    ),
)

BUILTIN_VULNERABILITY_DEFINITIONS_BY_ID: dict[str, VulnerabilityDefinition] = {
    d.id: d for d in BUILTIN_VULNERABILITY_DEFINITIONS
}
BUILTIN_VULNERABILITY_DEFINITIONS_BY_CVE: dict[str, VulnerabilityDefinition] = {
    d.cve_id: d for d in BUILTIN_VULNERABILITY_DEFINITIONS
}


def get_vulnerability_definition(identifier: str) -> VulnerabilityDefinition | None:
    """Resolve a built-in VulnerabilityDefinition by definition id or CVE id."""
    norm = identifier.strip().upper()
    return (
        BUILTIN_VULNERABILITY_DEFINITIONS_BY_ID.get(norm)
        or BUILTIN_VULNERABILITY_DEFINITIONS_BY_CVE.get(norm)
    )


def list_vulnerability_definitions() -> tuple[VulnerabilityDefinition, ...]:
    return BUILTIN_VULNERABILITY_DEFINITIONS
