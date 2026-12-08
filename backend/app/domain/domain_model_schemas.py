"""Strict Pydantic v2 schemas for DOM-02 (Logical Organization) and DOM-03 (Dimensions & SecurityContext)."""
from __future__ import annotations

from typing import Annotated, Any, Literal
from pydantic import AfterValidator, Field, StringConstraints

from app.core.secrets import _SECRET_KEY_SUBSTRINGS, _SECRET_VALUE_PATTERNS
from app.core.security import validate_safe_single_line_text
from app.domain.schemas import Name, SafeOptionalLine120, SafeOptionalLine255, SafeText2000, SafeText4000, Strict

StageKey = Annotated[str, StringConstraints(strip_whitespace=True, pattern=r"^[a-z0-9][a-z0-9_-]{0,59}$")]
DimensionKey = Annotated[str, StringConstraints(strip_whitespace=True, pattern=r"^[a-z0-9][a-z0-9_.:-]{0,79}$")]
UuidRef = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=36)]
SafeProvider = Annotated[
    str,
    StringConstraints(strip_whitespace=True, max_length=80),
    AfterValidator(validate_safe_single_line_text),
]


def _validate_no_secrets_recursive(obj: Any, path: str = "metadata") -> Any:
    """Reject secret-like keys or raw credential patterns in domain organization and security metadata."""
    if isinstance(obj, dict):
        if len(obj) > 64:
            raise ValueError(f"Pole {path} przekracza limit 64 kluczy.")
        for k, v in obj.items():
            key_str = str(k)
            lower_key = key_str.lower()
            if any(sub in lower_key for sub in _SECRET_KEY_SUBSTRINGS):
                raise ValueError(
                    f"Klucz '{key_str}' w polu {path} przypomina sekret - dane poufne musza byc w Secrets Vault."
                )
            _validate_no_secrets_recursive(v, f"{path}.{key_str}")
        return obj
    if isinstance(obj, list):
        if len(obj) > 100:
            raise ValueError(f"Pole {path} przekracza limit 100 elementow.")
        for idx, item in enumerate(obj):
            _validate_no_secrets_recursive(item, f"{path}[{idx}]")
        return obj
    if isinstance(obj, str):
        for pat in _SECRET_VALUE_PATTERNS:
            if pat.search(obj):
                raise ValueError(
                    f"Wartosc w polu {path} zawiera wzorzec sekretu lub tokenu - uzyj Secrets Vault."
                )
    return obj


SafeMetadataDict = Annotated[dict[str, Any], AfterValidator(_validate_no_secrets_recursive)]


CriticalityLevel = Literal["", "low", "medium", "high", "critical"]
LocationKind = Literal[
    "region",
    "availability_zone",
    "data_center",
    "site",
    "cloud_region",
    "edge",
    "custom",
]
ResourceGroupKind = Literal["organizational", "team", "cost_center", "compliance", "custom"]
SecurityZoneKind = Literal["dmz", "internal", "restricted", "management", "custom"]
TrustBoundaryType = Literal["internet_dmz", "app_internal", "data_restricted", "management", "custom"]
IsolationStatus = Literal["declared", "verified_by_evidence", "unverified", "disputed"]


# ================= DOM-02: Deployment Stages, Systems, Applications, Deployments =================


class DeploymentStageUpdate(Strict):
    name: Name
    description: SafeText2000 = ""
    sort_order: int = Field(default=100, ge=0, le=10000)


class DeploymentStageCreate(DeploymentStageUpdate):
    key: StageKey


class SystemUpsert(Strict):
    name: Name
    description: SafeText4000 = ""
    owner: SafeOptionalLine120 = ""
    criticality: CriticalityLevel = ""
    metadata: SafeMetadataDict = Field(default_factory=dict)


SystemCreate = SystemUpsert
SystemUpdate = SystemUpsert


class ApplicationUpsert(Strict):
    name: Name
    system_id: UuidRef | None = None
    description: SafeText4000 = ""
    owner: SafeOptionalLine120 = ""
    criticality: CriticalityLevel = ""
    metadata: SafeMetadataDict = Field(default_factory=dict)


ApplicationCreate = ApplicationUpsert
ApplicationUpdate = ApplicationUpsert


class DeploymentBase(Strict):
    name: Name
    location_id: UuidRef | None = None
    security_zone_id: UuidRef | None = None
    description: SafeText4000 = ""
    parameters: SafeMetadataDict = Field(default_factory=dict)


class DeploymentCreate(DeploymentBase):
    application_id: UuidRef
    stage_id: UuidRef


class DeploymentUpdate(DeploymentBase):
    stage_id: UuidRef | None = None


class DeploymentComponentAssignRequest(Strict):
    component_uid: UuidRef
    role: Literal[
        "runtime_platform",
        "workload",
        "dependency",
        "k8s_workload",
        "shared_service",
        "storage",
        "network",
    ] = "runtime_platform"
    notes: SafeText2000 = ""


# ================= DOM-03: Locations, Resource Groups, Security Zones, Memberships =================


class LocationUpdate(Strict):
    name: Name
    location_kind: LocationKind = "region"
    parent_id: UuidRef | None = None
    provider: SafeProvider = ""
    description: SafeText2000 = ""
    metadata: SafeMetadataDict = Field(default_factory=dict)


class LocationCreate(LocationUpdate):
    key: DimensionKey


class ResourceGroupUpsert(Strict):
    name: Name
    group_kind: ResourceGroupKind = "organizational"
    owner: SafeOptionalLine120 = ""
    description: SafeText2000 = ""
    metadata: SafeMetadataDict = Field(default_factory=dict)


ResourceGroupCreate = ResourceGroupUpsert
ResourceGroupUpdate = ResourceGroupUpsert


class SecurityZoneUpdate(Strict):
    name: Name
    zone_kind: SecurityZoneKind = "internal"
    trust_boundary_type: TrustBoundaryType = "app_internal"
    isolation_status: IsolationStatus = "declared"
    isolation_evidence_ref: SafeOptionalLine255 = ""
    description: SafeText2000 = ""
    metadata: SafeMetadataDict = Field(default_factory=dict)


class SecurityZoneCreate(SecurityZoneUpdate):
    key: DimensionKey


class DimensionMembershipCreate(Strict):
    component_uid: UuidRef
    dimension_kind: Literal["location", "resource_group", "security_zone"]
    dimension_id: UuidRef
    assertion_status: Literal["declared", "observed", "verified"] = "declared"
    source: Literal["manual", "discovery", "migration", "evidence"] = "manual"
