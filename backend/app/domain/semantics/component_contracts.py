"""Formal ComponentContract definitions, category-based inheritance for all component types, and state validation (INFRA-95 / SIM-SEM-10,12)."""
from __future__ import annotations

from typing import Any, Literal

from pydantic import Field

from app.domain.base_schemas import FrozenStrictModel
from app.domain.semantics.component_state import (
    ALL_STATE_DIMENSIONS,
    AvailabilityState,
    CapabilitySet,
    CapabilityStatus,
    ComponentState,
    ComponentStateValidationError,
    ConfidentialityState,
    ConnectivityState,
    DataState,
    ExecutionState,
    IntegrityState,
    RecoveryState,
    ReplicationState,
    SecurityState,
    StateDimension,
)


class ComponentContract(FrozenStrictModel):
    """Formal contract attached to a ComponentType via category inheritance and optional overrides."""

    type_key: str = Field(min_length=1, max_length=100)
    category: str = Field(min_length=1, max_length=60)
    profile_name: str = Field(min_length=1, max_length=60)
    resource_role: Literal["provider", "consumer", "logical"] = "consumer"

    required_inputs: tuple[str, ...] = ()
    available_outputs: tuple[str, ...] = ()
    offered_capabilities: tuple[str, ...] = ()
    required_capabilities: tuple[str, ...] = ()

    supported_dimensions: frozenset[StateDimension]
    operational_conditions: tuple[str, ...] = ()
    degradation_conditions: tuple[str, ...] = ()
    unavailability_conditions: tuple[str, ...] = ()

    resource_limits: tuple[str, ...] = ()
    security_requirements: tuple[str, ...] = ()
    data_requirements: tuple[str, ...] = ()
    supported_events: tuple[str, ...] = ()

    def supports_dimension(self, dimension: StateDimension) -> bool:
        return dimension in self.supported_dimensions

    def not_applicable_dimensions(self) -> frozenset[StateDimension]:
        return frozenset(ALL_STATE_DIMENSIONS) - self.supported_dimensions


_DEFAULT_ACTIVE_VALUE: dict[StateDimension, str] = {
    StateDimension.AVAILABILITY: AvailabilityState.OPERATIONAL.value,
    StateDimension.CONFIDENTIALITY: ConfidentialityState.INTACT.value,
    StateDimension.INTEGRITY: IntegrityState.INTACT.value,
    StateDimension.EXECUTION: ExecutionState.RUNNING.value,
    StateDimension.SECURITY: SecurityState.TRUSTED.value,
    StateDimension.CONNECTIVITY: ConnectivityState.REACHABLE.value,
    StateDimension.DATA: DataState.CONSISTENT.value,
    StateDimension.REPLICATION: ReplicationState.IN_SYNC.value,
    StateDimension.RECOVERY: RecoveryState.READY.value,
}


_PROFILE_DEFINITIONS: dict[str, dict[str, Any]] = {
    "database": {
        "required_inputs": ("compute_host", "storage_volume", "network_access"),
        "available_outputs": ("sql_or_db_endpoint", "backup_stream", "replication_stream"),
        "offered_capabilities": (
            "read",
            "write",
            "transaction",
            "replication",
            "backup",
            "restore",
            "authentication",
            "query_execution",
        ),
        "required_capabilities": ("compute", "storage", "network"),
        "supported_dimensions": frozenset(ALL_STATE_DIMENSIONS),
        "operational_conditions": (
            "execution == running",
            "connectivity == reachable",
            "data in {consistent, stale}",
        ),
        "degradation_conditions": (
            "data == read_only",
            "replication in {lagging, broken}",
            "execution == throttled",
        ),
        "unavailability_conditions": (
            "execution in {crashed, stopped}",
            "connectivity == unreachable",
            "data == lost",
        ),
        "resource_limits": ("cpu_cores", "memory_gb", "storage_gb", "data_size_gb"),
        "security_requirements": ("tls_enabled", "auth_required", "encryption_at_rest"),
        "data_requirements": ("data_classification", "backup_enabled", "rpo_minutes", "rto_minutes"),
        "supported_events": (
            "component.crash",
            "storage.exhausted",
            "data.corruption",
            "replication.break",
            "vulnerability.exploit_attempt",
            "backup.restore",
        ),
    },
    "storage": {
        "required_inputs": ("compute_host", "network_access"),
        "available_outputs": ("storage_endpoint", "snapshot_stream"),
        "offered_capabilities": ("read", "write", "replication", "backup", "restore", "encryption"),
        "required_capabilities": ("network",),
        "supported_dimensions": frozenset(
            {
                StateDimension.AVAILABILITY,
                StateDimension.CONFIDENTIALITY,
                StateDimension.INTEGRITY,
                StateDimension.EXECUTION,
                StateDimension.SECURITY,
                StateDimension.CONNECTIVITY,
                StateDimension.DATA,
                StateDimension.REPLICATION,
                StateDimension.RECOVERY,
            }
        ),
        "operational_conditions": ("execution == running", "data in {consistent, stale}"),
        "degradation_conditions": ("data == read_only", "replication == lagging"),
        "unavailability_conditions": ("execution in {crashed, stopped}", "data == lost"),
        "resource_limits": ("storage_gb", "data_size_gb", "bandwidth_mbps"),
        "security_requirements": ("tls_enabled", "auth_required", "encryption_at_rest"),
        "data_requirements": ("data_classification", "rpo_minutes", "rto_minutes"),
        "supported_events": (
            "storage.exhausted",
            "data.corruption",
            "vulnerability.exploit_attempt",
            "backup.restore",
        ),
    },
    "cache": {
        "required_inputs": ("compute_host", "network_access"),
        "available_outputs": ("cache_endpoint",),
        "offered_capabilities": ("read", "write", "eviction", "replication", "authentication"),
        "required_capabilities": ("compute", "network"),
        "supported_dimensions": frozenset(
            {
                StateDimension.AVAILABILITY,
                StateDimension.CONFIDENTIALITY,
                StateDimension.INTEGRITY,
                StateDimension.EXECUTION,
                StateDimension.SECURITY,
                StateDimension.CONNECTIVITY,
                StateDimension.DATA,
                StateDimension.REPLICATION,
            }
        ),
        "operational_conditions": ("execution == running", "connectivity == reachable"),
        "degradation_conditions": ("execution == throttled", "replication == lagging"),
        "unavailability_conditions": ("execution in {crashed, stopped}", "connectivity == unreachable"),
        "resource_limits": ("cpu_cores", "memory_gb"),
        "security_requirements": ("tls_enabled", "auth_required"),
        "data_requirements": ("data_classification",),
        "supported_events": ("component.crash", "memory.oom", "vulnerability.exploit_attempt"),
    },
    "messaging": {
        "required_inputs": ("compute_host", "network_access"),
        "available_outputs": ("message_broker_endpoint", "queue_stream"),
        "offered_capabilities": ("publish", "consume", "routing", "persistence", "replication", "authentication"),
        "required_capabilities": ("compute", "network"),
        "supported_dimensions": frozenset(
            {
                StateDimension.AVAILABILITY,
                StateDimension.CONFIDENTIALITY,
                StateDimension.INTEGRITY,
                StateDimension.EXECUTION,
                StateDimension.SECURITY,
                StateDimension.CONNECTIVITY,
                StateDimension.DATA,
                StateDimension.REPLICATION,
                StateDimension.RECOVERY,
            }
        ),
        "operational_conditions": ("execution == running", "connectivity == reachable"),
        "degradation_conditions": ("execution == throttled", "replication == lagging"),
        "unavailability_conditions": ("execution in {crashed, stopped}", "connectivity == unreachable"),
        "resource_limits": ("cpu_cores", "memory_gb", "storage_gb"),
        "security_requirements": ("tls_enabled", "auth_required"),
        "data_requirements": ("data_classification",),
        "supported_events": ("component.crash", "queue.overflow", "network.partition", "vulnerability.exploit_attempt"),
    },
    "application": {
        "required_inputs": ("compute_host", "network_access"),
        "available_outputs": ("http_or_rpc_endpoint", "telemetry"),
        "offered_capabilities": ("request_handling", "business_logic", "authentication", "api_endpoint"),
        "required_capabilities": ("compute", "network"),
        "supported_dimensions": frozenset(
            {
                StateDimension.AVAILABILITY,
                StateDimension.CONFIDENTIALITY,
                StateDimension.INTEGRITY,
                StateDimension.EXECUTION,
                StateDimension.SECURITY,
                StateDimension.CONNECTIVITY,
                StateDimension.RECOVERY,
            }
        ),
        "operational_conditions": ("execution == running", "connectivity == reachable"),
        "degradation_conditions": ("execution in {throttled, degraded}", "connectivity == degraded"),
        "unavailability_conditions": ("execution in {crashed, stopped}", "connectivity == unreachable"),
        "resource_limits": ("cpu_cores", "memory_gb", "replica_count"),
        "security_requirements": ("tls_enabled", "auth_required", "waf_protected", "patch_level"),
        "data_requirements": ("data_classification",),
        "supported_events": ("component.crash", "cpu.saturation", "vulnerability.exploit_attempt", "misconfig.triggered"),
    },
    "network": {
        "required_inputs": ("power_or_host", "network_uplink"),
        "available_outputs": ("routed_traffic", "tls_termination"),
        "offered_capabilities": ("routing", "forwarding", "load_balancing", "tls_termination", "dns_resolution"),
        "required_capabilities": ("network",),
        "supported_dimensions": frozenset(
            {
                StateDimension.AVAILABILITY,
                StateDimension.CONFIDENTIALITY,
                StateDimension.INTEGRITY,
                StateDimension.EXECUTION,
                StateDimension.SECURITY,
                StateDimension.CONNECTIVITY,
                StateDimension.RECOVERY,
            }
        ),
        "operational_conditions": ("execution == running", "connectivity == reachable"),
        "degradation_conditions": ("execution == throttled", "connectivity == degraded"),
        "unavailability_conditions": ("execution in {crashed, stopped}", "connectivity in {partitioned, unreachable}"),
        "resource_limits": ("bandwidth_mbps", "latency_ms", "cpu_cores"),
        "security_requirements": ("tls_enabled", "patch_level"),
        "data_requirements": (),
        "supported_events": ("network.partition", "link.saturation", "component.crash", "vulnerability.exploit_attempt"),
    },
    "security": {
        "required_inputs": ("compute_host", "network_access", "policy_rules"),
        "available_outputs": ("filtered_traffic", "security_alerts", "policy_enforcement"),
        "offered_capabilities": (
            "traffic_inspection",
            "blocking",
            "detection",
            "secrets_management",
            "policy_enforcement",
        ),
        "required_capabilities": ("network",),
        "supported_dimensions": frozenset(
            {
                StateDimension.AVAILABILITY,
                StateDimension.CONFIDENTIALITY,
                StateDimension.INTEGRITY,
                StateDimension.EXECUTION,
                StateDimension.SECURITY,
                StateDimension.CONNECTIVITY,
                StateDimension.RECOVERY,
            }
        ),
        "operational_conditions": ("execution == running", "connectivity == reachable"),
        "degradation_conditions": ("execution in {throttled, degraded}",),
        "unavailability_conditions": ("execution in {crashed, stopped}", "connectivity == unreachable"),
        "resource_limits": ("cpu_cores", "memory_gb", "bandwidth_mbps"),
        "security_requirements": ("mfa_enabled", "patch_level"),
        "data_requirements": (),
        "supported_events": ("control.bypass", "component.crash", "vulnerability.exploit_attempt"),
    },
    "identity": {
        "required_inputs": ("compute_host", "network_access"),
        "available_outputs": ("identity_tokens", "auth_decisions"),
        "offered_capabilities": ("authentication", "authorization", "mfa", "token_issuance", "directory_lookup"),
        "required_capabilities": ("compute", "network"),
        "supported_dimensions": frozenset(
            {
                StateDimension.AVAILABILITY,
                StateDimension.CONFIDENTIALITY,
                StateDimension.INTEGRITY,
                StateDimension.EXECUTION,
                StateDimension.SECURITY,
                StateDimension.CONNECTIVITY,
                StateDimension.DATA,
                StateDimension.REPLICATION,
                StateDimension.RECOVERY,
            }
        ),
        "operational_conditions": ("execution == running", "connectivity == reachable", "data == consistent"),
        "degradation_conditions": ("replication == lagging", "execution == throttled"),
        "unavailability_conditions": ("execution in {crashed, stopped}", "connectivity == unreachable"),
        "resource_limits": ("cpu_cores", "memory_gb"),
        "security_requirements": ("tls_enabled", "mfa_enabled", "encryption_at_rest", "patch_level"),
        "data_requirements": ("data_classification",),
        "supported_events": ("credential.compromise", "component.crash", "vulnerability.exploit_attempt"),
    },
    "compute": {
        "required_inputs": ("power", "cooling", "network_uplink"),
        "available_outputs": ("compute_capacity", "memory_capacity", "local_storage"),
        "offered_capabilities": ("compute", "memory", "storage", "virtualization", "network"),
        "required_capabilities": (),
        "supported_dimensions": frozenset(
            {
                StateDimension.AVAILABILITY,
                StateDimension.CONFIDENTIALITY,
                StateDimension.INTEGRITY,
                StateDimension.EXECUTION,
                StateDimension.SECURITY,
                StateDimension.CONNECTIVITY,
                StateDimension.RECOVERY,
            }
        ),
        "operational_conditions": ("execution == running", "connectivity == reachable"),
        "degradation_conditions": ("execution in {throttled, degraded}",),
        "unavailability_conditions": ("execution in {crashed, stopped}", "connectivity == unreachable"),
        "resource_limits": ("cpu_cores", "memory_gb", "storage_gb"),
        "security_requirements": ("patch_level", "mfa_enabled"),
        "data_requirements": (),
        "supported_events": ("host.power_loss", "hardware.failure", "component.crash", "vulnerability.exploit_attempt"),
    },
    "platform": {
        "required_inputs": ("compute_nodes", "network_access"),
        "available_outputs": ("workload_scheduling", "container_runtime", "service_discovery"),
        "offered_capabilities": ("compute", "scheduling", "orchestration", "network", "storage"),
        "required_capabilities": ("compute", "network"),
        "supported_dimensions": frozenset(
            {
                StateDimension.AVAILABILITY,
                StateDimension.CONFIDENTIALITY,
                StateDimension.INTEGRITY,
                StateDimension.EXECUTION,
                StateDimension.SECURITY,
                StateDimension.CONNECTIVITY,
                StateDimension.RECOVERY,
            }
        ),
        "operational_conditions": ("execution == running", "connectivity == reachable"),
        "degradation_conditions": ("execution == degraded", "connectivity == degraded"),
        "unavailability_conditions": ("execution in {crashed, stopped}", "connectivity == unreachable"),
        "resource_limits": ("cpu_cores", "memory_gb", "storage_gb"),
        "security_requirements": ("tls_enabled", "auth_required", "patch_level"),
        "data_requirements": (),
        "supported_events": ("control_plane.outage", "node.eviction", "vulnerability.exploit_attempt"),
    },
    "observability": {
        "required_inputs": ("compute_host", "telemetry_ingest"),
        "available_outputs": ("metrics", "logs", "alerts"),
        "offered_capabilities": ("monitoring", "logging", "alerting", "tracing"),
        "required_capabilities": ("compute", "network"),
        "supported_dimensions": frozenset(
            {
                StateDimension.AVAILABILITY,
                StateDimension.CONFIDENTIALITY,
                StateDimension.INTEGRITY,
                StateDimension.EXECUTION,
                StateDimension.SECURITY,
                StateDimension.CONNECTIVITY,
                StateDimension.DATA,
            }
        ),
        "operational_conditions": ("execution == running", "connectivity == reachable"),
        "degradation_conditions": ("execution == throttled", "data == stale"),
        "unavailability_conditions": ("execution in {crashed, stopped}", "connectivity == unreachable"),
        "resource_limits": ("cpu_cores", "memory_gb", "storage_gb"),
        "security_requirements": ("tls_enabled", "auth_required"),
        "data_requirements": ("data_classification",),
        "supported_events": ("component.crash", "storage.exhausted", "vulnerability.exploit_attempt"),
    },
    "business": {
        "required_inputs": ("supporting_it_services",),
        "available_outputs": ("business_outcome",),
        "offered_capabilities": ("business_process", "service_delivery"),
        "required_capabilities": ("request_handling",),
        "supported_dimensions": frozenset(
            {
                StateDimension.AVAILABILITY,
                StateDimension.CONFIDENTIALITY,
                StateDimension.INTEGRITY,
            }
        ),
        "operational_conditions": ("all critical supporting services operational",),
        "degradation_conditions": ("supporting service degraded",),
        "unavailability_conditions": ("critical supporting service unavailable",),
        "resource_limits": (),
        "security_requirements": (),
        "data_requirements": ("data_classification", "regulatory_regime"),
        "supported_events": ("service.disruption", "data.breach"),
    },
    "blueprint_data": {
        "required_inputs": ("parent_database_or_storage",),
        "available_outputs": ("data_access",),
        "offered_capabilities": ("read", "write", "query_execution", "backup", "restore"),
        "required_capabilities": ("read", "write"),
        "supported_dimensions": frozenset(
            {
                StateDimension.AVAILABILITY,
                StateDimension.CONFIDENTIALITY,
                StateDimension.INTEGRITY,
                StateDimension.DATA,
                StateDimension.RECOVERY,
            }
        ),
        "operational_conditions": ("parent database operational", "data in {consistent, stale}"),
        "degradation_conditions": ("data == read_only",),
        "unavailability_conditions": ("parent database unavailable", "data == lost"),
        "resource_limits": ("data_size_gb",),
        "security_requirements": ("encryption_at_rest",),
        "data_requirements": ("data_classification",),
        "supported_events": ("data.corruption", "data.exfiltration", "backup.restore"),
    },
    "blueprint_identity": {
        "required_inputs": ("parent_database_or_iam",),
        "available_outputs": ("principal_permissions",),
        "offered_capabilities": ("authentication", "authorization"),
        "required_capabilities": ("authentication",),
        "supported_dimensions": frozenset(
            {
                StateDimension.AVAILABILITY,
                StateDimension.CONFIDENTIALITY,
                StateDimension.INTEGRITY,
                StateDimension.SECURITY,
            }
        ),
        "operational_conditions": ("parent service operational",),
        "degradation_conditions": (),
        "unavailability_conditions": ("parent service unavailable",),
        "resource_limits": (),
        "security_requirements": ("auth_required",),
        "data_requirements": (),
        "supported_events": ("credential.compromise", "privilege.escalation"),
    },
    "blueprint_logical": {
        "required_inputs": ("parent_platform_or_broker",),
        "available_outputs": ("logical_resource_scope",),
        "offered_capabilities": ("isolation", "routing", "configuration"),
        "required_capabilities": ("orchestration",),
        "supported_dimensions": frozenset(
            {
                StateDimension.AVAILABILITY,
                StateDimension.CONFIDENTIALITY,
                StateDimension.INTEGRITY,
                StateDimension.SECURITY,
                StateDimension.CONNECTIVITY,
            }
        ),
        "operational_conditions": ("parent runtime operational",),
        "degradation_conditions": ("connectivity == degraded",),
        "unavailability_conditions": ("parent runtime unavailable",),
        "resource_limits": (),
        "security_requirements": ("auth_required",),
        "data_requirements": (),
        "supported_events": ("policy.misconfiguration", "network.partition"),
    },
}

_CATEGORY_TO_PROFILE: dict[str, str] = {
    "AI & Analytics": "application",
    "Application": "application",
    "Business": "business",
    "Cache": "cache",
    "Compute": "compute",
    "Database": "database",
    "DevOps & CI/CD": "application",
    "Endpoints & OT": "compute",
    "Enterprise Apps": "application",
    "Identity & IAM": "identity",
    "Messaging": "messaging",
    "Network": "network",
    "Observability": "observability",
    "Operating system": "compute",
    "Platform": "platform",
    "Security": "security",
    "Storage": "storage",
}

_BASIC_KEY_TO_PROFILE: dict[str, str] = {
    "firewall_basic": "security",
    "waf_basic": "security",
    "siem_basic": "observability",
    "vpn_basic": "network",
    "proxy_basic": "network",
    "switch_basic": "network",
    "database_basic": "database",
    "server_basic": "compute",
    "app_basic": "application",
    "cache_basic": "cache",
    "queue_basic": "messaging",
    "storage_basic": "storage",
    "iam_basic": "identity",
}

_BLUEPRINT_KEY_TO_PROFILE: dict[str, str] = {
    "pg_database": "blueprint_data",
    "pg_schema": "blueprint_data",
    "pg_table": "blueprint_data",
    "pg_role": "blueprint_identity",
    "k8s_node": "compute",
    "k8s_deployment": "application",
    "k8s_pod": "application",
    "k8s_service": "network",
    "k8s_namespace": "blueprint_logical",
    "k8s_persistent_volume": "storage",
    "rabbitmq_vhost": "blueprint_logical",
    "rabbitmq_exchange": "messaging",
    "rabbitmq_queue": "messaging",
    "rabbitmq_stream": "messaging",
    "rabbitmq_binding": "messaging",
    "rabbitmq_policy": "blueprint_logical",
    "rabbitmq_permission": "blueprint_identity",
    "artifactory_repo_local": "storage",
    "artifactory_repo_remote": "storage",
    "artifactory_repo_virtual": "storage",
    "os_service": "application",
    "os_user_group": "blueprint_identity",
    "os_network_interface": "network",
    "os_volume_mount": "storage",
    "os_scheduled_task": "blueprint_logical",
    "windows_server_role": "blueprint_logical",
    "ad_domain": "blueprint_identity",
    "ad_ou": "blueprint_identity",
    "ad_gpo": "blueprint_logical",
    "ad_user_group": "blueprint_identity",
    "proxmox_backup": "storage",
    "proxmox_snapshot": "blueprint_data",
    "proxmox_resource_pool": "blueprint_logical",
    "esxi_datastore": "storage",
    "esxi_vswitch": "network",
    "esxi_port_group": "network",
    "esxi_resource_pool": "blueprint_logical",
    "hyperv_vswitch": "network",
    "hyperv_vhd": "storage",
    "hyperv_checkpoint": "blueprint_data",
    "docker_container": "application",
    "docker_network": "network",
    "docker_volume": "storage",
    "docker_image": "blueprint_data",
    "docker_compose_app": "blueprint_logical",
}


def resolve_profile_name(
    type_key: str,
    category: str,
    resource_role: str = "consumer",
    presentation_scope: str = "main_graph",
) -> str:
    """Determine the inherited semantic contract profile for any built-in or custom component type."""
    if type_key in _BASIC_KEY_TO_PROFILE:
        return _BASIC_KEY_TO_PROFILE[type_key]
    if type_key in _BLUEPRINT_KEY_TO_PROFILE:
        return _BLUEPRINT_KEY_TO_PROFILE[type_key]
    if category in _CATEGORY_TO_PROFILE:
        return _CATEGORY_TO_PROFILE[category]
    if presentation_scope == "blueprint_only" or category == "Blueprint Resource":
        return "blueprint_logical"
    if resource_role == "provider":
        return "compute"
    if resource_role == "logical":
        return "blueprint_logical"
    return "application"


def resolve_component_contract(
    type_key: str,
    category: str,
    *,
    resource_role: Literal["provider", "consumer", "logical"] = "consumer",
    presentation_scope: str = "main_graph",
    schema: dict[str, Any] | None = None,
    explicit_overrides: dict[str, Any] | None = None,
) -> ComponentContract:
    """Build a formal ComponentContract using category/key inheritance plus optional overrides."""
    profile_name = resolve_profile_name(type_key, category, resource_role, presentation_scope)
    base = dict(_PROFILE_DEFINITIONS[profile_name])

    # Derive schema-aligned resource limits when schema metadata is available
    schema_props = set((schema or {}).get("properties", {}).keys())
    if schema_props:
        limit_candidates = [k for k in base["resource_limits"] if k in schema_props]
        if limit_candidates:
            base["resource_limits"] = tuple(limit_candidates)

    if explicit_overrides:
        for field_name, value in explicit_overrides.items():
            if field_name == "supported_dimensions":
                base[field_name] = frozenset(
                    v if isinstance(v, StateDimension) else StateDimension(str(v)) for v in value
                )
            elif field_name in base and isinstance(base[field_name], tuple):
                base[field_name] = tuple(value)
            else:
                base[field_name] = value

    return ComponentContract(
        type_key=type_key,
        category=category,
        profile_name=profile_name,
        resource_role=resource_role,
        **base,
    )


def build_initial_component_state(
    component_uid: str,
    contract: ComponentContract,
    *,
    overrides: dict[StateDimension | str, Any] | None = None,
    capability_overrides: dict[str, CapabilityStatus | str] | None = None,
) -> ComponentState:
    """Create a valid baseline ComponentState with explicit `not_applicable` for unsupported dimensions."""
    dim_values: dict[str, str] = {}
    for dim in ALL_STATE_DIMENSIONS:
        if contract.supports_dimension(dim):
            dim_values[dim.value] = _DEFAULT_ACTIVE_VALUE[dim]
        else:
            dim_values[dim.value] = "not_applicable"

    if overrides:
        for key, raw_val in overrides.items():
            dim = key if isinstance(key, StateDimension) else StateDimension(str(key))
            dim_values[dim.value] = raw_val.value if hasattr(raw_val, "value") else str(raw_val)

    cap_statuses: dict[str, CapabilityStatus] = {
        cap: CapabilityStatus.AVAILABLE for cap in contract.offered_capabilities
    }
    if capability_overrides:
        for cap_name, raw_status in capability_overrides.items():
            cap_statuses[cap_name] = (
                raw_status
                if isinstance(raw_status, CapabilityStatus)
                else CapabilityStatus(str(raw_status))
            )

    state = ComponentState(
        component_uid=component_uid,
        type_key=contract.type_key,
        capabilities=CapabilitySet(statuses=cap_statuses),
        **dim_values,
    )
    assert_valid_component_state(state, contract)
    return state


def validate_component_state(state: ComponentState, contract: ComponentContract) -> list[str]:
    """Return validation error messages if `state` violates `contract` (empty list means valid)."""
    errors: list[str] = []
    if state.type_key != contract.type_key:
        errors.append(
            f"State type_key '{state.type_key}' does not match contract type_key '{contract.type_key}'."
        )

    for dim in ALL_STATE_DIMENSIONS:
        val = state.dimension_value(dim)
        if not contract.supports_dimension(dim) and val != "not_applicable":
            errors.append(
                f"Dimension '{dim.value}' is not supported by ComponentType '{contract.type_key}' "
                f"(profile='{contract.profile_name}'); expected 'not_applicable', got '{val}'."
            )

    allowed_caps = set(contract.offered_capabilities)
    for cap_name, cap_status in state.capabilities.statuses.items():
        if cap_name not in allowed_caps and cap_status != CapabilityStatus.NOT_APPLICABLE:
            errors.append(
                f"Capability '{cap_name}' is not declared in ComponentContract for '{contract.type_key}'."
            )

    return errors


def assert_valid_component_state(state: ComponentState, contract: ComponentContract) -> None:
    """Validate `state` against `contract`, raising ComponentStateValidationError on any violation."""
    errors = validate_component_state(state, contract)
    if errors:
        raise ComponentStateValidationError("; ".join(errors))
