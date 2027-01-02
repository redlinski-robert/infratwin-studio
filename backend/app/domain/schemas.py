"""Pydantic v2 request/response contracts for InfraTwin."""
from datetime import datetime
from typing import Annotated, Literal
from pydantic import AfterValidator, AliasChoices, Field, StringConstraints, model_validator
from app.core.security import validate_safe_multiline_text, validate_safe_single_line_text
from app.domain.base_schemas import StrictModel
from app.domain.failure_propagation_schemas import (
    CompatibilityMode,
    DependencyGroupRuleInput,
    FailurePropagationParamsInput,
    PropagationModelId,
)

_SAFE_LINE_PATTERN = r"^[^\x00-\x1f\x7f-\x9f]+$"

ALLOWED_STACK_ROLES: tuple[str, ...] = (
    "runtime",
    "metadata_db",
    "crypto",
    "plugin",
    "extension",
    "library",
    "operating_system",
    "kernel",
    "hypervisor",
    "container_runtime",
    "filesystem",
    "system_service",
    "driver",
    "cluster_manager",
    "management_service",
    "shell",
    "protocol",
)
ALLOWED_STACK_REPRESENTATIONS: tuple[str, ...] = ("embedded", "reference")
ALLOWED_STACK_RELATION_KINDS: tuple[str, ...] = (
    "bundled",
    "installed",
    "requires",
    "runs_on",
    "based_on",
    "uses",
)
ALLOWED_STACK_ORIGINS: tuple[str, ...] = ("template", "manual", "discovered", "imported")
ALLOWED_STACK_PATCH_LEVELS: tuple[str, ...] = (
    "up_to_date",
    "minor_lag",
    "outdated",
    "eol",
    "unknown",
)

StackRoleLiteral = Literal[
    "runtime",
    "metadata_db",
    "crypto",
    "plugin",
    "extension",
    "library",
    "operating_system",
    "kernel",
    "hypervisor",
    "container_runtime",
    "filesystem",
    "system_service",
    "driver",
    "cluster_manager",
    "management_service",
    "shell",
    "protocol",
]
StackRepresentationLiteral = Literal["embedded", "reference"]
StackRelationKindLiteral = Literal["bundled", "installed", "requires", "runs_on", "based_on", "uses"]
StackOriginLiteral = Literal["template", "manual", "discovered", "imported"]
StackPatchLevelLiteral = Literal["up_to_date", "minor_lag", "outdated", "eol", "unknown"]

Name = Annotated[
    str,
    StringConstraints(strip_whitespace=True, min_length=1, max_length=120, pattern=_SAFE_LINE_PATTERN),
    AfterValidator(validate_safe_single_line_text),
]
Key = Annotated[str, StringConstraints(pattern=r"^[a-zA-Z0-9_.:-]{1,80}$")]
TypeKey = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_.-]{0,99}$")]
RelKey = Annotated[str, StringConstraints(pattern=r"^[A-Z_]{1,60}$")]
CatalogCode = Annotated[str, StringConstraints(strip_whitespace=True, pattern=r"^[A-Za-z0-9][A-Za-z0-9_.:-]{2,79}$")]
AdvisoryId = Annotated[str, StringConstraints(strip_whitespace=True, pattern=r"^[A-Za-z0-9][A-Za-z0-9._:-]{2,63}$")]
ProductKeyOrWildcard = Annotated[
    str,
    StringConstraints(strip_whitespace=True, pattern=r"^(\*|[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,99})$"),
]
SafeTitle300 = Annotated[
    str,
    StringConstraints(strip_whitespace=True, min_length=3, max_length=300, pattern=_SAFE_LINE_PATTERN),
    AfterValidator(validate_safe_single_line_text),
]
SafeShortLabel = Annotated[
    str,
    StringConstraints(strip_whitespace=True, min_length=1, max_length=120, pattern=_SAFE_LINE_PATTERN),
    AfterValidator(validate_safe_single_line_text),
]
SafeOptionalLine120 = Annotated[
    str,
    StringConstraints(strip_whitespace=True, max_length=120),
    AfterValidator(validate_safe_single_line_text),
]
SafeOptionalLine200 = Annotated[
    str,
    StringConstraints(strip_whitespace=True, max_length=200),
    AfterValidator(validate_safe_single_line_text),
]
SafeOptionalLine255 = Annotated[
    str,
    StringConstraints(strip_whitespace=True, max_length=255),
    AfterValidator(validate_safe_single_line_text),
]
SafeArea80 = Annotated[
    str,
    StringConstraints(strip_whitespace=True, min_length=2, max_length=80, pattern=_SAFE_LINE_PATTERN),
    AfterValidator(validate_safe_single_line_text),
]
SafeText2000 = Annotated[str, Field(max_length=2000), AfterValidator(validate_safe_multiline_text)]
SafeText4000 = Annotated[str, Field(max_length=4000), AfterValidator(validate_safe_multiline_text)]
SafeText8000 = Annotated[str, Field(max_length=8000), AfterValidator(validate_safe_multiline_text)]


# Backwards-compatible alias for the shared strict Pydantic base model.
Strict = StrictModel


class Named(Strict):
    name: Name


class ProjectInput(Named):
    description: SafeText4000 = ""


class TypeInput(Strict):
    key: TypeKey
    version: int = Field(ge=1)
    label: Name
    category: Annotated[
        str,
        StringConstraints(strip_whitespace=True, min_length=1, max_length=60, pattern=_SAFE_LINE_PATTERN),
        AfterValidator(validate_safe_single_line_text),
    ]
    resource_role: Literal["provider", "consumer", "logical"] = "consumer"
    presentation_scope: Literal["main_graph", "blueprint_only", "both"] = "main_graph"
    blueprint_domain: Annotated[
        str,
        StringConstraints(strip_whitespace=True, min_length=1, max_length=60, pattern=_SAFE_LINE_PATTERN),
        AfterValidator(validate_safe_single_line_text),
    ] | None = None
    hierarchy_rules: dict = Field(default_factory=dict)
    schema_: dict = Field(alias="schema")


class ResolveTechnologyStackRequest(Strict):
    type_key: TypeKey
    product_version: SafeOptionalLine120 | None = None
    enabled_roles: list[Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_.-]{0,63}$")]] = Field(
        default_factory=list, max_length=30
    )
    include_optional: bool = True


class Position(Strict):
    x: float = 0
    y: float = 0


class DiscoverySource(Strict):
    connector: Literal["ansible_facts", "proxmox_api", "rabbitmq_api"]
    scope_id: Key
    external_id: Annotated[
        str,
        StringConstraints(min_length=1, max_length=512, pattern=_SAFE_LINE_PATTERN),
        AfterValidator(validate_safe_single_line_text),
    ]


class Node(Strict):
    id: Key
    component_uid: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=36)] | None = None
    name: Name
    type_key: TypeKey
    type_version: int = Field(default=1, ge=1)
    parent_id: Key | None = None
    properties: dict = Field(default_factory=dict)
    layout: Position = Field(default_factory=Position)


class Edge(Strict):
    id: Key
    relationship_uid: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=36)] | None = None
    source: Key
    target: Key
    type_key: RelKey
    properties: dict = Field(default_factory=dict)


class Model(Strict):
    schema_version: Literal["0.1"] = "0.1"
    components: list[Node] = Field(default_factory=list, max_length=2000)
    relationships: list[Edge] = Field(default_factory=list, max_length=10000)


class SaveModel(Model):
    expected_revision: int = Field(ge=0)


class YamlTextPayload(Strict):
    yaml: str = Field(min_length=1, max_length=5_000_000)


class DiffModelsRequest(Strict):
    base: Model
    target: Model


class IdentityCollisionCheckRequest(Strict):
    target_twin_id: str | None = Field(default=None, max_length=36)
    model: Model


class VulnerabilityCreate(Strict):
    cve_id: AdvisoryId
    title: SafeTitle300
    description: SafeText8000 = ""
    product_key: TypeKey
    vendor: SafeOptionalLine120 = ""
    product_name: SafeOptionalLine120 = ""
    affected_versions: SafeOptionalLine255 = "*"
    cvss_score: float | None = Field(default=None, ge=0.0, le=10.0)
    severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"] = "UNKNOWN"
    attack_vector: Literal["NETWORK", "ADJACENT", "LOCAL", "PHYSICAL"] = "NETWORK"
    exploit_maturity: Literal["kev_active", "poc_public", "theoretical"] = "poc_public"
    cisa_kev: bool = False
    ransomware_use: bool = False
    cwe_id: Annotated[str, StringConstraints(strip_whitespace=True, pattern=r"^[A-Za-z0-9._:-]{1,40}$")] | None = None
    impact_types: list[str] = Field(default_factory=lambda: ["rce"])
    remediation: SafeText4000 = ""
    references: list[str] = Field(default_factory=list, max_length=20)
    published_at: Annotated[str, StringConstraints(strip_whitespace=True, max_length=40), AfterValidator(validate_safe_single_line_text)] | None = None


class VulnerabilitySyncRequest(Strict):
    sources: list[Literal["CISA_KEV", "NVD", "OSV"]] = Field(
        default_factory=lambda: ["CISA_KEV", "NVD", "OSV"]
    )
    product_keys: list[str] = Field(default_factory=list, max_length=40)
    max_per_product: int = Field(default=8, ge=1, le=30)


class AttackPathSearchOptionsInput(Strict):
    max_depth: int = Field(default=6, ge=1, le=15)
    max_expansions: int = Field(default=2000, ge=10, le=50_000)
    max_candidates: int = Field(default=200, ge=1, le=2_000)
    max_slack_hops: int = Field(default=2, ge=0, le=6)
    max_visits_per_node: int = Field(default=8, ge=1, le=64)
    max_wall_time_ms: int | None = Field(default=5000, ge=50, le=60_000)
    max_memory_mb: int | None = Field(default=256, ge=16, le=2048)
    include_blocked: bool = False
    include_conditional: bool = True
    diversity_enabled: bool = False
    diversity_max_similarity: float = Field(default=0.70, ge=0.0, le=1.0)


class CustomWeightsInput(Strict):
    name: SafeShortLabel = "Custom Weighted Score"
    weights: dict[str, float] = Field(min_length=1, max_length=30)
    missing_data_policy: Literal["renormalize_available", "exclude_incomplete", "penalize_missing"] = "renormalize_available"
    min_weight_coverage: float = Field(default=0.5, ge=0.0, le=1.0)


class AttackPathAnalysisRequest(Strict):
    model: Model
    twin_id: str | None = Field(default=None, max_length=36)
    assessment_id: str | None = Field(default=None, max_length=36)
    snapshot_id: str | None = Field(default=None, max_length=36)
    entry_component_ids: list[str] = Field(default_factory=list, max_length=100)
    target_component_ids: list[str] = Field(default_factory=list, max_length=200)
    selected_cve_ids: list[str] = Field(default_factory=list, max_length=200)
    include_misconfigurations: bool = True
    attack_profile: Literal[
        "opportunistic", "ransomware", "apt_data_exfiltration", "supply_chain_insider"
    ] = "apt_data_exfiltration"
    attacker_skill: Literal["low", "medium", "high", "nation_state"] = "high"
    detection_hours: float | None = Field(default=None, ge=0.01, le=8760)
    outage_hours: float | None = Field(default=None, ge=0.0, le=8760)
    cost_model: Literal["ponemon_ibm", "fair_ale", "conservative_direct", "worst_case_stress"] = "ponemon_ibm"
    simulation_mode: Literal["deterministic", "legacy_heuristic"] = "deterministic"
    criteria: list[str] | None = Field(default=None, max_length=30)
    top_k: int = Field(default=5, ge=1, le=20)
    custom_weights: CustomWeightsInput | None = None
    search_options: AttackPathSearchOptionsInput = Field(default_factory=AttackPathSearchOptionsInput)


class SingleAttackPathEvaluateRequest(Strict):
    """Evaluate additional metrics/consequences for ONE Individual Attack Scenario without re-running path search."""

    model: Model
    node_ids: list[str] = Field(min_length=1, max_length=20)
    edge_ids: list[str] = Field(default_factory=list, max_length=19)
    edge_types: list[str] | None = Field(default=None, max_length=19)
    expected_path_id: str | None = Field(default=None, max_length=80)
    twin_id: str | None = Field(default=None, max_length=36)
    assessment_id: str | None = Field(default=None, max_length=36)
    snapshot_id: str | None = Field(default=None, max_length=36)
    selected_cve_ids: list[str] = Field(default_factory=list, max_length=200)
    include_misconfigurations: bool = True
    attack_profile: Literal[
        "opportunistic", "ransomware", "apt_data_exfiltration", "supply_chain_insider"
    ] = "apt_data_exfiltration"
    attacker_skill: Literal["low", "medium", "high", "nation_state"] = "high"
    detection_hours: float | None = Field(default=None, ge=0.01, le=8760)
    outage_hours: float | None = Field(default=None, ge=0.0, le=8760)
    cost_model: Literal["ponemon_ibm", "fair_ale", "conservative_direct", "worst_case_stress"] = "ponemon_ibm"
    simulation_mode: Literal["deterministic", "legacy_heuristic"] = "deterministic"
    criteria: list[str] | None = Field(default=None, max_length=30)


class ThreatAssessmentAttackPathsRequest(Strict):
    include_internal_resources: bool = True
    entry_component_ids: list[str] = Field(default_factory=list, max_length=100)
    target_component_ids: list[str] = Field(default_factory=list, max_length=200)
    attack_profile: Literal[
        "opportunistic", "ransomware", "apt_data_exfiltration", "supply_chain_insider"
    ] = "apt_data_exfiltration"
    attacker_skill: Literal["low", "medium", "high", "nation_state"] = "high"
    cost_model: Literal["ponemon_ibm", "fair_ale", "conservative_direct", "worst_case_stress"] = "ponemon_ibm"
    simulation_mode: Literal["deterministic", "legacy_heuristic"] = "deterministic"
    criteria: list[str] | None = Field(default=None, max_length=30)
    top_k: int = Field(default=5, ge=1, le=20)
    custom_weights: CustomWeightsInput | None = None
    search_options: AttackPathSearchOptionsInput = Field(default_factory=AttackPathSearchOptionsInput)


class AttackSimulationRequest(Strict):
    model: Model
    entry_component_ids: list[str] = Field(default_factory=list, max_length=100)
    selected_cve_ids: list[str] = Field(default_factory=list, max_length=200)
    include_misconfigurations: bool = True
    attack_profile: Literal[
        "opportunistic", "ransomware", "apt_data_exfiltration", "supply_chain_insider"
    ] = "apt_data_exfiltration"
    attacker_skill: Literal["low", "medium", "high", "nation_state"] = "high"
    detection_hours: float | None = Field(default=None, ge=0.01, le=8760)
    outage_hours: float | None = Field(default=None, ge=0.0, le=8760)
    max_hops: int = Field(default=6, ge=1, le=15)
    cost_model: Literal["ponemon_ibm", "fair_ale", "conservative_direct", "worst_case_stress"] = "ponemon_ibm"
    simulation_mode: Literal["deterministic", "legacy_heuristic"] = "deterministic"
    # Optional backward-compatible multi-criteria attack path analysis extensions
    include_path_analysis: bool = False
    twin_id: str | None = Field(default=None, max_length=36)
    assessment_id: str | None = Field(default=None, max_length=36)
    snapshot_id: str | None = Field(default=None, max_length=36)
    target_component_ids: list[str] = Field(default_factory=list, max_length=200)
    criteria: list[str] | None = Field(default=None, max_length=30)
    top_k: int = Field(default=5, ge=1, le=20)
    custom_weights: CustomWeightsInput | None = None
    search_options: AttackPathSearchOptionsInput | None = None
    # ADR-016 Phase 4: Optional global Actor library bridge & AI Shared Memory Poisoning vector
    project_id: str | None = Field(default=None, max_length=36)
    adversarial_actor_id: str | None = Field(default=None, max_length=80)
    include_memory_poisoning: bool = False
    memory_poisoning_ratio: float = Field(default=0.25, ge=0.0, le=1.0, allow_inf_nan=False)
    memory_target_component_ids: list[str] = Field(default_factory=list, max_length=64)


class FailureSimulationRequest(Strict):
    model: Model
    failed_component_ids: list[str] = Field(default_factory=list, max_length=200)
    failed_domain_ids: list[str] = Field(default_factory=list, max_length=100)
    failure_mode: Literal[
        "crash_outage",
        "hardware_destruction",
        "degradation_50pct",
        "network_partition",
        "data_corruption",
        "disk_exhaustion",
        "dns_failure",
        "iam_outage",
        "certificate_expiration",
        "power_outage",
    ] = "crash_outage"
    duration_hours: float | None = Field(default=None, ge=0.01, le=8760, allow_inf_nan=False)
    ha_works: bool | None = None
    failover_works: bool = True
    replication_works: bool | None = None
    degraded_impact_pct: int = Field(default=35, ge=5, le=95)
    cost_model: Literal["ponemon_ibm", "fair_ale", "conservative_direct", "worst_case_stress"] = "ponemon_ibm"
    # Extensible failure propagation model selection & parameters (backward-compatible defaults)
    propagation_model: PropagationModelId = "deterministic_bfs"
    propagation_params: FailurePropagationParamsInput | None = None
    dependency_groups: list[DependencyGroupRuleInput] = Field(default_factory=list, max_length=200)
    source_degradation: float | None = Field(default=None, gt=0.0, le=1.0, allow_inf_nan=False)
    compatibility_mode: CompatibilityMode = "standard"
    # ADR-016 Phase 4: Optional global Signal library bridge (link/component disturbance overlay)
    project_id: str | None = Field(default=None, max_length=36)
    disturbance_signal_id: str | None = Field(default=None, max_length=80)
    disturbance_signal_seed: int = Field(default=42, ge=0, le=2**62)
    disturbance_duration_steps: int = Field(default=60, ge=2, le=500)
    # Modular Simulation Events Library integration (optional, backwards-compatible)
    event_definition_id: str | None = Field(default=None, max_length=80)
    event_seed: int = Field(default=42, ge=0, le=2**62)
    event_monte_carlo_runs: int = Field(default=1, ge=1, le=50)
    event_use_stochastic_duration: bool = False

    @model_validator(mode="after")
    def require_failed_source(self) -> "FailureSimulationRequest":
        if not self.failed_component_ids and not self.failed_domain_ids and not self.event_definition_id:
            raise ValueError("Provide at least one failed_component_id, failed_domain_id, or event_definition_id.")
        return self


class FailureModelCompareSpec(Strict):
    model_id: PropagationModelId
    label: SafeShortLabel | None = None
    params: FailurePropagationParamsInput | None = None
    compatibility_mode: CompatibilityMode = "standard"


class FailureSimulationCompareRequest(Strict):
    model: Model
    failed_component_ids: list[str] = Field(default_factory=list, max_length=200)
    failed_domain_ids: list[str] = Field(default_factory=list, max_length=100)
    failure_mode: Literal[
        "crash_outage",
        "hardware_destruction",
        "degradation_50pct",
        "network_partition",
        "data_corruption",
        "disk_exhaustion",
        "dns_failure",
        "iam_outage",
        "certificate_expiration",
        "power_outage",
    ] = "crash_outage"
    duration_hours: float | None = Field(default=None, ge=0.01, le=8760, allow_inf_nan=False)
    ha_works: bool | None = None
    failover_works: bool = True
    replication_works: bool | None = None
    degraded_impact_pct: int = Field(default=35, ge=5, le=95)
    cost_model: Literal["ponemon_ibm", "fair_ale", "conservative_direct", "worst_case_stress"] = "ponemon_ibm"
    dependency_groups: list[DependencyGroupRuleInput] = Field(default_factory=list, max_length=200)
    source_degradation: float | None = Field(default=None, gt=0.0, le=1.0, allow_inf_nan=False)
    models: list[FailureModelCompareSpec] = Field(min_length=2, max_length=6)
    # ADR-016 Phase 4: Optional global Signal disturbance overlay applied uniformly across compared models
    project_id: str | None = Field(default=None, max_length=36)
    disturbance_signal_id: str | None = Field(default=None, max_length=80)
    disturbance_signal_seed: int = Field(default=42, ge=0, le=2**62)
    disturbance_duration_steps: int = Field(default=60, ge=2, le=500)
    # Modular Simulation Events Library integration (optional, backwards-compatible)
    event_definition_id: str | None = Field(default=None, max_length=80)
    event_seed: int = Field(default=42, ge=0, le=2**62)
    event_monte_carlo_runs: int = Field(default=1, ge=1, le=50)
    event_use_stochastic_duration: bool = False

    @model_validator(mode="after")
    def require_failed_source(self) -> "FailureSimulationCompareRequest":
        if not self.failed_component_ids and not self.failed_domain_ids and not self.event_definition_id:
            raise ValueError("Provide at least one failed_component_id, failed_domain_id, or event_definition_id.")
        return self


class IacImportRequest(Strict):
    format: Literal["auto", "docker_compose", "kubernetes", "terraform", "rabbitmq_definitions"] = "auto"
    content: str = Field(min_length=1, max_length=5_000_000)
    include_networks: bool = True
    project_id: str | None = Field(default=None, max_length=36)


IacExportScopeType = Literal[
    "project",
    "component",
    "group",
    "application",
    "environment",
    "host",
    "vm",
    "compose_project",
]


class IacEvaluateRequest(Strict):
    model: Model
    format: Literal["docker_compose", "kubernetes", "terraform", "component_config"] = "docker_compose"
    scope_type: IacExportScopeType = "project"
    scope_id: str | None = Field(default=None, max_length=120)
    component_id: str | None = None
    component_ids: list[str] | None = Field(default=None, max_length=2000)
    project_id: str | None = Field(default=None, max_length=36)


class IacExportRequest(IacEvaluateRequest):
    mode: Literal["compatible_only", "strict"] = "compatible_only"


class DiscoveryInput(Strict):
    mode: Literal["live_api", "payload"] = "payload"
    endpoint_url: str | None = Field(default=None, max_length=1000)
    auth_type: Literal["none", "basic", "bearer", "api_key"] = "none"
    username: str | None = Field(default=None, max_length=200)
    password: str | None = Field(default=None, max_length=500)
    bearer_token: str | None = Field(default=None, max_length=2000)
    secret_id: str | None = Field(default=None, max_length=36)
    verify_tls: bool = True
    payload: str | None = Field(default=None, max_length=5_000_000)


class DiscoveryProbeRequest(DiscoveryInput):
    component_id: str | None = None
    component_layout: Position = Field(default_factory=Position)
    component_type_key: TypeKey
    component_type_version: int = Field(default=1, ge=1)
    connector: Literal[
        "ansible_facts",
        "rabbitmq_api",
        "proxmox_api",
        "kubernetes_api",
        "postgresql_metadata",
        "artifactory_api",
        "docker_api",
        "rest_json",
    ] = "ansible_facts"
    current_properties: dict = Field(default_factory=dict)
    current_runtime_stack: list[dict] = Field(default_factory=list)
    current_logical_blueprint: dict | None = None
    current_children: list[dict] = Field(default_factory=list)
    current_child_relationships: list[dict] = Field(default_factory=list)
    current_components: list[Node] | None = Field(default=None, max_length=2000)


class DiscoveryInventoryChange(Strict):
    before: Node | None
    after: Node


class DiscoveryInventoryRelationshipChange(Strict):
    before: Edge | None
    after: Edge


class ProxmoxInventoryLink(Strict):
    before: Node
    external_id: Annotated[str, StringConstraints(pattern=r"^(qemu|lxc)/[1-9][0-9]{0,8}$")]


class DiscoveryInventoryApplyRequest(Strict):
    component_id: Key
    model: Model
    changes: list[DiscoveryInventoryChange] = Field(default_factory=list, max_length=1999)
    relationship_changes: list[DiscoveryInventoryRelationshipChange] = Field(default_factory=list, max_length=10000)
    proxmox_links: list[ProxmoxInventoryLink] = Field(default_factory=list, max_length=1999)


class AiAssistRequest(Strict):
    model: Model
    prompt: str = Field(min_length=2, max_length=4000)
    selected_component_id: str | None = None
    active_context: str | None = Field(default=None, max_length=64)
    active_group: str | None = Field(default=None, max_length=120)
    provider: Literal["local", "gemini", "openai_compatible"] = "local"
    api_key: str | None = Field(default=None, max_length=500)
    secret_id: str | None = Field(default=None, max_length=36)
    project_id: str | None = Field(default=None, max_length=36)
    base_url: str | None = Field(default=None, max_length=500)
    llm_model: str | None = Field(default=None, max_length=120)


ManualSourceKey = Annotated[str, Field(
    max_length=258,
    pattern=r"^(product_docs|google|duckduckgo|bing|owasp|nist|cis|wikipedia|site:(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62})$",
)]
MAX_MANUAL_SOURCE_COUNT = 21
ManualSourceOrder = Annotated[list[ManualSourceKey], Field(min_length=1, max_length=MAX_MANUAL_SOURCE_COUNT)]
DEFAULT_MANUAL_SOURCE_ORDER = ("product_docs", "duckduckgo", "google")


class AiResolveManualRequest(Strict):
    source_order: ManualSourceOrder = Field(default_factory=lambda: list(DEFAULT_MANUAL_SOURCE_ORDER))
    target_kind: Literal["component", "misconfig"] = "component"
    type_key: str = Field(min_length=1, max_length=100)
    label: str = Field(min_length=1, max_length=160)
    category: str | None = Field(default=None, max_length=80)
    version: str | None = Field(default=None, max_length=60)
    misconfig_code: str | None = Field(default=None, max_length=100)
    misconfig_title: str | None = Field(default=None, max_length=300)
    source_ref: str | None = Field(default=None, max_length=200)
    broken_url: str | None = Field(default=None, max_length=1000)
    provider: Literal["local", "gemini", "openai_compatible"] = "local"
    api_key: str | None = Field(default=None, max_length=500)
    secret_id: str | None = Field(default=None, max_length=36)
    project_id: str | None = Field(default=None, max_length=36)
    base_url: str | None = Field(default=None, max_length=500)
    llm_model: str | None = Field(default=None, max_length=120)


class ManualAiUpdate(Strict):
    id: str = Field(min_length=1, max_length=140)
    expected_updated_at: datetime
    before_url: str = Field(max_length=1000)
    after_url: str = Field(min_length=1, max_length=1000)
    note: SafeText2000 = ""


class ApplyManualAiUpdates(Strict):
    provider: Literal["local", "gemini", "openai_compatible"]
    higher_priority_only: bool = Field(False, validation_alias=AliasChoices("higher_priority_only", "confirmed_broken_only"))
    source_order: ManualSourceOrder | None = None
    changes: list[ManualAiUpdate] = Field(min_length=1, max_length=50)


MisconfigSeverity = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"]
MisconfigAutoHint = Annotated[
    str,
    StringConstraints(strip_whitespace=True, max_length=80),
    AfterValidator(validate_safe_single_line_text),
]


class MisconfigurationCreate(Strict):
    code: CatalogCode
    product_key: ProductKeyOrWildcard
    title: SafeTitle300
    severity: MisconfigSeverity = "HIGH"
    area: SafeArea80 = "Konfiguracja"
    source_ref: SafeOptionalLine200 = "Własny standard bezpieczeństwa"
    detail: SafeText4000 = ""
    remediation: SafeText4000 = ""
    exploit_bonus: float = Field(default=0.25, ge=0.01, le=0.65)
    impact_types: list[str] = Field(default_factory=lambda: ["auth_bypass"])
    auto_hint: MisconfigAutoHint | None = None
    doc_url: str = Field(default="", max_length=1000)


class MisconfigurationUpdate(Strict):
    product_key: ProductKeyOrWildcard | None = None
    title: SafeTitle300 | None = None
    severity: MisconfigSeverity | None = None
    area: SafeArea80 | None = None
    source_ref: SafeOptionalLine200 | None = None
    detail: SafeText4000 | None = None
    remediation: SafeText4000 | None = None
    exploit_bonus: float | None = Field(default=None, ge=0.01, le=0.65)
    impact_types: list[str] | None = None
    auto_hint: MisconfigAutoHint | None = None
    doc_url: str | None = Field(default=None, max_length=1000)
