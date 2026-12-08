"""Shared strict Pydantic v2 base models for InfraTwin Studio schemas and domain contracts."""
from __future__ import annotations

from pydantic import BaseModel, ConfigDict


class StrictModel(BaseModel):
    """Default strict schema: forbids unknown fields and rejects NaN/Inf floats."""

    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)


class FrozenStrictModel(StrictModel):
    """Immutable strict domain/simulation contract (forbids extras, NaN/Inf, and mutation)."""

    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True)


class FrozenStrictArbitraryModel(FrozenStrictModel):
    """Immutable strict contract allowing arbitrary non-Pydantic runtime types."""

    model_config = ConfigDict(
        extra="forbid",
        allow_inf_nan=False,
        frozen=True,
        arbitrary_types_allowed=True,
    )
