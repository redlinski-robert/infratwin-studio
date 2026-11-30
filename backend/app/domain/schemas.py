"""Pydantic v2 request/response contracts for InfraTwin."""
from datetime import datetime
from typing import Annotated, Literal
from pydantic import AliasChoices, BaseModel, ConfigDict, Field, StringConstraints

Name = Annotated[
    str,
    StringConstraints(strip_whitespace=True, min_length=1, max_length=120, pattern=r"^[^\x00-\x1f\x7f]+$"),
]
Key = Annotated[str, StringConstraints(pattern=r"^[a-zA-Z0-9_.:-]{1,80}$")]
TypeKey = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_.-]{0,99}$")]
RelKey = Annotated[str, StringConstraints(pattern=r"^[A-Z_]{1,60}$")]


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)


class Named(Strict):
    name: Name


class ProjectInput(Named):
    description: str = Field(default="", max_length=4000)


class TypeInput(Strict):
    key: TypeKey
    version: int = Field(ge=1)
    label: Name
    category: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=60)]
    resource_role: Literal["provider", "consumer", "logical"] = "consumer"
    presentation_scope: Literal["main_graph", "blueprint_only", "both"] = "main_graph"
    blueprint_domain: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=60)] | None = None
    hierarchy_rules: dict = Field(default_factory=dict)
    schema_: dict = Field(alias="schema")


class Position(Strict):
    x: float = 0
    y: float = 0


class DiscoverySource(Strict):
    connector: Literal["ansible_facts", "proxmox_api", "rabbitmq_api"]
    scope_id: Key
    external_id: Annotated[str, StringConstraints(min_length=1, max_length=512, pattern=r"^[^\x00-\x1f\x7f]+$")]


class Node(Strict):
    id: Key
    name: Name
    type_key: TypeKey
    type_version: int = Field(default=1, ge=1)
    parent_id: Key | None = None
    properties: dict = Field(default_factory=dict)
    layout: Position = Field(default_factory=Position)


class Edge(Strict):
    id: Key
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


class VulnerabilityCreate(Strict):
    cve_id: Annotated[str, StringConstraints(strip_whitespace=True, min_length=3, max_length=64)]
    title: Annotated[str, StringConstraints(strip_whitespace=True, min_length=3, max_length=300)]
    description: str = Field(default="", max_length=8000)
    product_key: TypeKey
    vendor: str = Field(default="", max_length=120)
    product_name: str = Field(default="", max_length=120)
    affected_versions: str = Field(default="*", max_length=255)
    cvss_score: float = Field(default=7.5, ge=0.0, le=10.0)
    severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"] = "HIGH"
    attack_vector: Literal["NETWORK", "ADJACENT", "LOCAL", "PHYSICAL"] = "NETWORK"
    exploit_maturity: Literal["kev_active", "poc_public", "theoretical"] = "poc_public"
    cisa_kev: bool = False
    ransomware_use: bool = False
    cwe_id: str | None = Field(default=None, max_length=40)
    impact_types: list[str] = Field(default_factory=lambda: ["rce"])
    remediation: str = Field(default="", max_length=4000)
    references: list[str] = Field(default_factory=list, max_length=20)
    published_at: str | None = Field(default=None, max_length=40)


class VulnerabilitySyncRequest(Strict):
    sources: list[Literal["CISA_KEV", "NVD", "OSV"]] = Field(
        default_factory=lambda: ["CISA_KEV", "NVD", "OSV"]
    )
    product_keys: list[str] = Field(default_factory=list, max_length=40)
    max_per_product: int = Field(default=8, ge=1, le=30)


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


class FailureSimulationRequest(Strict):
    model: Model
    failed_component_ids: list[str] = Field(min_length=1, max_length=200)
    failure_mode: Literal[
        "crash_outage",
        "hardware_destruction",
        "degradation_50pct",
        "network_partition",
        "data_corruption",
    ] = "crash_outage"
    duration_hours: float | None = Field(default=None, ge=0.01, le=8760)
    ha_works: bool | None = None
    failover_works: bool = True
    replication_works: bool | None = None
    degraded_impact_pct: int = Field(default=35, ge=5, le=95)
    cost_model: Literal["ponemon_ibm", "fair_ale", "conservative_direct", "worst_case_stress"] = "ponemon_ibm"


class IacImportRequest(Strict):
    format: Literal["auto", "docker_compose", "kubernetes", "terraform", "rabbitmq_definitions"] = "auto"
    content: str = Field(min_length=1, max_length=5_000_000)
    include_networks: bool = True


class IacExportRequest(Strict):
    model: Model
    format: Literal["docker_compose", "kubernetes", "terraform", "component_config"] = "docker_compose"
    component_id: str | None = None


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
    note: str = Field(default="", max_length=2000)


class ApplyManualAiUpdates(Strict):
    provider: Literal["local", "gemini", "openai_compatible"]
    higher_priority_only: bool = Field(False, validation_alias=AliasChoices("higher_priority_only", "confirmed_broken_only"))
    source_order: ManualSourceOrder | None = None
    changes: list[ManualAiUpdate] = Field(min_length=1, max_length=50)


class MisconfigurationCreate(Strict):
    code: str = Field(min_length=3, max_length=80)
    product_key: str = Field(min_length=1, max_length=100)
    title: str = Field(min_length=3, max_length=300)
    severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"] = "HIGH"
    area: str = Field(default="Konfiguracja", min_length=2, max_length=80)
    source_ref: str = Field(default="Własny standard bezpieczeństwa", max_length=200)
    detail: str = Field(default="", max_length=4000)
    remediation: str = Field(default="", max_length=4000)
    exploit_bonus: float = Field(default=0.25, ge=0.01, le=0.65)
    impact_types: list[str] = Field(default_factory=lambda: ["auth_bypass"])
    auto_hint: str | None = Field(default=None, max_length=80)
    doc_url: str = Field(default="", max_length=1000)


class MisconfigurationUpdate(Strict):
    product_key: str | None = Field(default=None, min_length=1, max_length=100)
    title: str | None = Field(default=None, min_length=3, max_length=300)
    severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"] | None = None
    area: str | None = Field(default=None, min_length=2, max_length=80)
    source_ref: str | None = Field(default=None, max_length=200)
    detail: str | None = Field(default=None, max_length=4000)
    remediation: str | None = Field(default=None, max_length=4000)
    exploit_bonus: float | None = Field(default=None, ge=0.01, le=0.65)
    impact_types: list[str] | None = None
    auto_hint: str | None = Field(default=None, max_length=80)
    doc_url: str | None = Field(default=None, max_length=1000)
