"""Regression tests for unified Pydantic strict bases, consolidated DTOs, and API helpers."""
from __future__ import annotations

import pytest
from pydantic import ValidationError

from app.core.audit import audit_action
from app.core.auth import LOCAL_ADMIN_ACTOR
from app.domain.base_schemas import (
    FrozenStrictArbitraryModel,
    FrozenStrictModel,
    StrictModel,
)
from app.domain.domain_model_schemas import (
    ApplicationCreate,
    ApplicationUpdate,
    ApplicationUpsert,
    DeploymentCreate,
    DeploymentStageCreate,
    DeploymentStageUpdate,
    DeploymentUpdate,
    LocationCreate,
    LocationUpdate,
    ResourceGroupCreate,
    ResourceGroupUpdate,
    ResourceGroupUpsert,
    SecurityZoneCreate,
    SecurityZoneUpdate,
    SystemCreate,
    SystemUpdate,
    SystemUpsert,
)
from app.domain.repository import RevisionConflictError
from app.domain.schemas import Strict
from app.domain.semantics.domain_model import SemanticStrictModel
from app.domain.sim_engine.effects import AppliedEffectDelta, SetDimensionEffect
from app.domain.simulation_contract import (
    SimulationComponentState,
    SimulationDimensions,
    SimulationRelationshipTrace,
    SimulationTraceStep,
    SimulationVisualizationOutput,
)
from app.domain.validation import InvalidModel
from app.domain.view_schemas import (
    BuiltinLayerCloneRequest,
    BuiltinOverlayCloneRequest,
    BuiltinPresetCloneRequest,
    LayerCreate,
    LayerUpdate,
    OverlayCreate,
    OverlayUpdate,
    ScopedCloneRequest,
    ViewCreate,
    ViewDuplicateRequest,
    ViewLayoutCamera,
    ViewLayoutPatchEntry,
    ViewUpdate,
)
from app.domain.views import ViewConflictError
from app.main import InputValidationError, ValidationIssue, app


@pytest.mark.contract
def test_unified_strict_base_model_hierarchy():
    assert Strict is StrictModel
    assert SemanticStrictModel is StrictModel
    for contract_cls in (
        SimulationDimensions,
        SimulationComponentState,
        SimulationRelationshipTrace,
        SimulationTraceStep,
        SimulationVisualizationOutput,
        ValidationIssue,
        InputValidationError,
    ):
        assert issubclass(contract_cls, StrictModel)

    assert issubclass(FrozenStrictModel, StrictModel)
    assert issubclass(FrozenStrictArbitraryModel, FrozenStrictModel)
    assert issubclass(SetDimensionEffect, FrozenStrictModel)
    assert issubclass(SetDimensionEffect, SemanticStrictModel)
    assert issubclass(AppliedEffectDelta, FrozenStrictArbitraryModel)

    assert StrictModel.model_config.get("extra") == "forbid"
    assert StrictModel.model_config.get("allow_inf_nan") is False
    assert FrozenStrictModel.model_config.get("frozen") is True
    assert FrozenStrictArbitraryModel.model_config.get("arbitrary_types_allowed") is True

    # ViewLayoutCamera & ViewLayoutPatchEntry reuse BoundedCoord limits
    assert ViewLayoutCamera(x=10.5, y=-20.0, zoom=1.0).x == 10.5
    with pytest.raises(ValidationError):
        ViewLayoutCamera(x=2_000_000, y=0.0, zoom=1.0)
    with pytest.raises(ValidationError):
        ViewLayoutPatchEntry(component_uid="00000000-0000-4000-8000-000000000001", x=float("inf"))


@pytest.mark.contract
def test_consolidated_domain_and_view_dto_contracts():
    assert SystemCreate is SystemUpsert
    assert SystemUpdate is SystemUpsert
    assert ApplicationCreate is ApplicationUpsert
    assert ApplicationUpdate is ApplicationUpsert
    assert ResourceGroupCreate is ResourceGroupUpsert
    assert ResourceGroupUpdate is ResourceGroupUpsert

    assert BuiltinLayerCloneRequest is ScopedCloneRequest
    assert BuiltinOverlayCloneRequest is ScopedCloneRequest
    assert ViewDuplicateRequest is ScopedCloneRequest
    assert issubclass(BuiltinPresetCloneRequest, ScopedCloneRequest)

    # Create requires immutable `key`, Update forbids `key`
    assert DeploymentStageCreate(key="prod", name="Production").key == "prod"
    with pytest.raises(ValidationError):
        DeploymentStageUpdate(key="prod", name="Production")

    assert LocationCreate(key="eu-west", name="EU West").key == "eu-west"
    with pytest.raises(ValidationError):
        LocationUpdate(key="eu-west", name="EU West")

    assert SecurityZoneCreate(key="dmz", name="DMZ").key == "dmz"
    with pytest.raises(ValidationError):
        SecurityZoneUpdate(key="dmz", name="DMZ")

    dep_create = DeploymentCreate(application_id="app-1", stage_id="stg-1", name="Prod")
    assert dep_create.application_id == "app-1"
    dep_update = DeploymentUpdate(name="Prod Updated")
    assert dep_update.stage_id is None
    with pytest.raises(ValidationError):
        DeploymentUpdate(application_id="app-1", name="Prod Updated")

    # View/Layer/Overlay Create vs Update semantics preserved
    assert LayerCreate(key="net", name="Network").scope == "private"
    assert LayerUpdate(name="Network").scope is None
    assert OverlayCreate(key="ov1", name="Overlay").scope == "private"
    assert OverlayUpdate(name="Overlay").validation_status == "valid"
    assert ViewCreate(key="v1", name="Main View").scope == "private"
    assert ViewUpdate(expected_view_version=1, name="Main View").scope is None


@pytest.mark.contract
def test_global_domain_exception_handlers_registered():
    assert InvalidModel in app.exception_handlers
    assert ViewConflictError in app.exception_handlers
    assert RevisionConflictError in app.exception_handlers


@pytest.mark.integration
def test_audit_action_and_global_invalid_model_handler(client):
    from app.persistence.db import SessionLocal
    from app.persistence.models import AuditLog

    with SessionLocal() as db:
        entry = audit_action(
            db,
            LOCAL_ADMIN_ACTOR,
            "test.consolidation",
            "system",
            "res-1",
            details={"ok": True},
        )
        db.commit()
        saved = db.get(AuditLog, entry.id)
        assert saved is not None
        assert saved.actor_id == LOCAL_ADMIN_ACTOR.id
        assert saved.actor_name == LOCAL_ADMIN_ACTOR.username
        assert saved.actor_role == LOCAL_ADMIN_ACTOR.global_role
        assert saved.action == "test.consolidation"

    # Trigger InvalidModel via /api/v1/analysis (unknown component type_key) -> handled globally as 422
    resp = client.post(
        "/api/v1/analysis",
        json={
            "schema_version": "0.1",
            "components": [
                {"id": "c1", "name": "bad", "type_key": "nonexistent_type_xyz", "properties": {}}
            ],
            "relationships": [],
        },
    )
    assert resp.status_code == 422
