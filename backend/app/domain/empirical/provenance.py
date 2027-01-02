"""Empirical provenance and uncertainty contracts for historical case studies (ADR-015).

Explicitly separated from:
- `DataPresenceState` (runtime calculation presence state in `compute_contracts.py`)
- `ValueProvenance` (operational twin property source in `quantities.py`, ADR-INFRA-395)
"""
from __future__ import annotations

from datetime import datetime
from enum import Enum
import re
from typing import Any

from pydantic import Field, field_validator, model_validator

from app.domain.base_schemas import FrozenStrictModel
from app.domain.semantics.domain_model import UncertaintyLevel
from app.domain.semantics.units import is_known_unit

_ARBITRARY_CONFIDENCE_PCT_RE = re.compile(r"\b\d{1,3}(?:\.\d+)?\s*%\s*(?:certain|confident|pewno|sure)", re.IGNORECASE)


class EmpiricalProvenanceClass(str, Enum):
    """Data provenance class for historical incident facts and reconstruction parameters."""

    OBSERVED = "OBSERVED"
    DERIVED = "DERIVED"
    ASSUMED = "ASSUMED"
    UNKNOWN = "UNKNOWN"


class ObservationTimeWindow(FrozenStrictModel):
    """Explicit temporal scope of an empirical observation."""

    start_utc: datetime | None = None
    end_utc: datetime | None = None
    duration_label: str | None = Field(default=None, max_length=200)
    notes: str = Field(default="", max_length=600)

    @model_validator(mode="after")
    def validate_window_order(self) -> "ObservationTimeWindow":
        if self.start_utc is not None and self.end_utc is not None and self.end_utc < self.start_utc:
            raise ValueError("ObservationTimeWindow end_utc must be >= start_utc.")
        return self


class UncertaintyRange(FrozenStrictModel):
    """Explicit numerical uncertainty interval with verified unit."""

    low: float | None = None
    high: float | None = None
    unit: str | None = Field(default=None, max_length=32)
    notes: str = Field(default="", max_length=400)

    @field_validator("unit")
    @classmethod
    def validate_unit(cls, value: str | None) -> str | None:
        if value is not None and not is_known_unit(value):
            raise ValueError(f"Unknown uncertainty range unit: '{value}'.")
        return value

    @model_validator(mode="after")
    def validate_bounds(self) -> "UncertaintyRange":
        if self.low is not None and self.high is not None and self.low > self.high:
            raise ValueError("UncertaintyRange low bound cannot exceed high bound.")
        return self


class EmpiricalProvenance(FrozenStrictModel):
    """Provenance, uncertainty, and methodology rationale attached to historical data."""

    provenance_class: EmpiricalProvenanceClass
    source_ids: tuple[str, ...] = ()
    source_locator: str | None = Field(default=None, max_length=300)
    justification: str = Field(default="", max_length=1000)
    uncertainty_range: UncertaintyRange | None = None
    unit: str | None = Field(default=None, max_length=32)
    confidence_level: UncertaintyLevel = UncertaintyLevel.UNKNOWN
    confidence_rationale: str = Field(min_length=5, max_length=600)
    observation_window: ObservationTimeWindow | None = None

    @field_validator("unit")
    @classmethod
    def validate_unit(cls, value: str | None) -> str | None:
        if value is not None and not is_known_unit(value):
            raise ValueError(f"Unknown provenance unit: '{value}'.")
        return value

    @field_validator("confidence_rationale")
    @classmethod
    def reject_arbitrary_confidence_percentage(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("confidence_rationale must not be empty.")
        if _ARBITRARY_CONFIDENCE_PCT_RE.search(stripped):
            raise ValueError(
                "Arbitrary percentage confidence claims without statistical methodology are prohibited; "
                "use qualitative UncertaintyLevel with explicit documentary rationale."
            )
        return stripped

    @model_validator(mode="after")
    def validate_provenance_invariants(self) -> "EmpiricalProvenance":
        pclass = self.provenance_class
        if pclass == EmpiricalProvenanceClass.OBSERVED:
            if not self.source_ids:
                raise ValueError("OBSERVED provenance requires at least one source_id.")
            if not (self.source_locator and self.source_locator.strip()):
                raise ValueError("OBSERVED provenance requires a non-empty source_locator.")
            if self.confidence_level == UncertaintyLevel.UNKNOWN:
                raise ValueError("OBSERVED provenance must declare a non-UNKNOWN confidence_level.")
        elif pclass == EmpiricalProvenanceClass.DERIVED:
            if not self.source_ids:
                raise ValueError("DERIVED provenance requires at least one supporting source_id.")
            if not self.justification.strip():
                raise ValueError("DERIVED provenance requires explicit derivation justification.")
        elif pclass == EmpiricalProvenanceClass.ASSUMED:
            if not self.justification.strip():
                raise ValueError("ASSUMED provenance requires explicit reconstruction justification.")
            if self.confidence_level == UncertaintyLevel.CERTAIN:
                raise ValueError("ASSUMED provenance cannot declare confidence_level=certain.")
        elif pclass == EmpiricalProvenanceClass.UNKNOWN:
            if self.confidence_level != UncertaintyLevel.UNKNOWN:
                raise ValueError("UNKNOWN provenance must have confidence_level=unknown.")
        return self


def validate_provenance_value_invariant(
    value: Any,
    provenance: EmpiricalProvenance,
    *,
    context: str,
    is_financial_cost: bool = False,
) -> None:
    """Enforce Section 6 hard invariants on value vs provenance class."""
    if provenance.provenance_class == EmpiricalProvenanceClass.UNKNOWN:
        if value is not None:
            raise ValueError(
                f"{context}: UNKNOWN provenance forbids concrete values (got {value!r}); "
                "missing data must never be substituted with 0 or fabricated values."
            )
    if is_financial_cost and value is not None:
        if provenance.provenance_class != EmpiricalProvenanceClass.OBSERVED:
            raise ValueError(
                f"{context}: Financial outage cost values require OBSERVED provenance with verified primary source "
                f"(got {provenance.provenance_class.value})."
            )
