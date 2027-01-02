"""Formal typed relationship taxonomy, legacy 0.1 normalization, and per-dimension propagation contracts (INFRA-61 / REL-01 / SIM-SEM-11)."""
from __future__ import annotations

from enum import Enum
from typing import Any, Literal

from pydantic import Field

from app.domain.base_schemas import FrozenStrictModel
from app.domain.semantics.component_state import StateDimension


class RelationshipCategory(str, Enum):
    """Nine consolidated relationship categories required by REL-01."""

    STRUCTURAL = "structural"
    MEMBERSHIP = "membership"
    RUNTIME = "runtime"
    FUNCTIONAL = "functional"
    COMMUNICATION = "communication"
    RESOURCE_SHARING = "resource_sharing"
    REDUNDANCY = "redundancy"
    SECURITY = "security"
    MANAGEMENT = "management"


class EventClass(str, Enum):
    AVAILABILITY_LOSS = "availability_loss"
    DEGRADATION = "degradation"
    CONFIDENTIALITY_BREACH = "confidentiality_breach"
    INTEGRITY_TAMPERING = "integrity_tampering"
    LATERAL_MOVEMENT = "lateral_movement"
    RANSOMWARE_PROPAGATION = "ransomware_propagation"
    STARTUP_DELAY = "startup_delay"


class PropagationOutcome(str, Enum):
    PROPAGATES = "PROPAGATES"
    DEGRADES_ONLY = "DEGRADES_ONLY"
    BLOCKED = "BLOCKED"
    DOES_NOT_PROPAGATE = "DOES_NOT_PROPAGATE"
    INDETERMINATE = "INDETERMINATE"


class RelationshipContractError(ValueError):
    """Raised when a relationship violates endpoint, cardinality, direction, or contract rules."""


class EdgePropagationDecision(FrozenStrictModel):
    type_key: str
    event_class: EventClass
    outcome: PropagationOutcome
    affected_dimension: StateDimension | None = None
    rationale: str = Field(default="", max_length=500)
    missing_inputs: tuple[str, ...] = ()


class RelationshipContract(FrozenStrictModel):
    """Single source of truth for relationship semantics, validation, graph projection, and simulation (REL-01 / SIM-SEM-11)."""

    key: str = Field(pattern=r"^[A-Z][A-Z0-9_]{0,59}$")
    category: RelationshipCategory
    label: str
    direction_description: str
    semantic_summary: str

    is_containment: bool = False
    allow_functional_cycles: bool = True
    directed_asymmetric: bool = True

    allowed_source_roles: frozenset[Literal["provider", "consumer", "logical"]] = frozenset(
        {"provider", "consumer", "logical"}
    )
    allowed_target_roles: frozenset[Literal["provider", "consumer", "logical"]] = frozenset(
        {"provider", "consumer", "logical"}
    )
    allowed_target_profiles: frozenset[str] = frozenset()

    max_outgoing_per_source: int | None = None
    max_incoming_per_target: int | None = None

    required_target_capabilities: tuple[str, ...] = ()
    dependency_dimensions: frozenset[StateDimension] = frozenset()
    transfers_data: bool = False
    protocol_aware: bool = False
    crosses_trust_boundary_capable: bool = False
    supports_redundancy_path: bool = False

    propagates_availability_failure: bool = False
    impacts_cost_allocation: bool = False
    impacts_resource_utilization: bool = False
    presentation_style: Literal["solid", "dashed", "dotted", "hierarchy", "security", "redundancy"] = "solid"

    default_event_matrix: dict[EventClass, PropagationOutcome] = Field(default_factory=dict)


class LegacyAliasSpec(FrozenStrictModel):
    canonical_key: str
    reverse_direction: bool = False
    note: str = ""


class NormalizedRelationship(FrozenStrictModel):
    source: str
    target: str
    type_key: str
    was_legacy_alias: bool = False
    original_type_key: str
    direction_reversed: bool = False
    properties: dict[str, Any] = Field(default_factory=dict)


def _matrix(
    *,
    avail: PropagationOutcome = PropagationOutcome.DOES_NOT_PROPAGATE,
    degrad: PropagationOutcome = PropagationOutcome.DOES_NOT_PROPAGATE,
    conf: PropagationOutcome = PropagationOutcome.DOES_NOT_PROPAGATE,
    integ: PropagationOutcome = PropagationOutcome.DOES_NOT_PROPAGATE,
    lateral: PropagationOutcome = PropagationOutcome.DOES_NOT_PROPAGATE,
    ransom: PropagationOutcome = PropagationOutcome.DOES_NOT_PROPAGATE,
    startup: PropagationOutcome = PropagationOutcome.DOES_NOT_PROPAGATE,
) -> dict[EventClass, PropagationOutcome]:
    return {
        EventClass.AVAILABILITY_LOSS: avail,
        EventClass.DEGRADATION: degrad,
        EventClass.CONFIDENTIALITY_BREACH: conf,
        EventClass.INTEGRITY_TAMPERING: integ,
        EventClass.LATERAL_MOVEMENT: lateral,
        EventClass.RANSOMWARE_PROPAGATION: ransom,
        EventClass.STARTUP_DELAY: startup,
    }


RELATIONSHIP_CONTRACTS: dict[str, RelationshipContract] = {
    # 1. STRUCTURAL (hard containment cycle ban)
    "CONTAINS": RelationshipContract(
        key="CONTAINS",
        category=RelationshipCategory.STRUCTURAL,
        label="Contains",
        direction_description="parent container -> contained child",
        semantic_summary="Structural ownership/containment. Parent collapse cascades to contained children.",
        is_containment=True,
        allow_functional_cycles=False,
        required_target_capabilities=(),
        dependency_dimensions=frozenset({StateDimension.AVAILABILITY, StateDimension.EXECUTION}),
        propagates_availability_failure=True,
        impacts_resource_utilization=True,
        presentation_style="hierarchy",
        default_event_matrix=_matrix(
            avail=PropagationOutcome.PROPAGATES,
            degrad=PropagationOutcome.DEGRADES_ONLY,
            lateral=PropagationOutcome.PROPAGATES,
            ransom=PropagationOutcome.PROPAGATES,
            startup=PropagationOutcome.PROPAGATES,
        ),
    ),
    "PART_OF": RelationshipContract(
        key="PART_OF",
        category=RelationshipCategory.STRUCTURAL,
        label="Part Of",
        direction_description="child component -> parent structural assembly",
        semantic_summary="Structural membership in a parent assembly; cycles are prohibited.",
        is_containment=True,
        allow_functional_cycles=False,
        dependency_dimensions=frozenset({StateDimension.AVAILABILITY}),
        propagates_availability_failure=True,
        presentation_style="hierarchy",
        default_event_matrix=_matrix(
            avail=PropagationOutcome.PROPAGATES,
            degrad=PropagationOutcome.DEGRADES_ONLY,
            startup=PropagationOutcome.PROPAGATES,
        ),
    ),
    # 2. MEMBERSHIP (organizational / placement / zone - never implies automatic cascading failure)
    "LOCATED_IN": RelationshipContract(
        key="LOCATED_IN",
        category=RelationshipCategory.MEMBERSHIP,
        label="Located In",
        direction_description="component -> physical location, datacenter, rack, or cloud region",
        semantic_summary="Physical or regional placement metadata. Does not create a functional call path.",
        is_containment=False,
        allow_functional_cycles=False,
        dependency_dimensions=frozenset(),
        propagates_availability_failure=False,
        presentation_style="dotted",
        default_event_matrix=_matrix(),
    ),
    "BELONGS_TO_ZONE": RelationshipContract(
        key="BELONGS_TO_ZONE",
        category=RelationshipCategory.MEMBERSHIP,
        label="Belongs To Zone",
        direction_description="component -> security zone or network segment",
        semantic_summary="Organizational security zone assignment. Zone membership alone does not cascade outages or data leaks.",
        is_containment=False,
        allow_functional_cycles=False,
        dependency_dimensions=frozenset(),
        propagates_availability_failure=False,
        presentation_style="dotted",
        default_event_matrix=_matrix(),
    ),
    "INSTANCE_OF": RelationshipContract(
        key="INSTANCE_OF",
        category=RelationshipCategory.MEMBERSHIP,
        label="Instance Of",
        direction_description="concrete component or deployment -> archetype, application, or template",
        semantic_summary="Classification link to a logical archetype. Does not propagate runtime failure.",
        is_containment=False,
        allow_functional_cycles=False,
        dependency_dimensions=frozenset(),
        propagates_availability_failure=False,
        presentation_style="dotted",
        default_event_matrix=_matrix(),
    ),
    # 3. RUNTIME / HOSTING (execution, multi-platform deployment, power, cooling)
    "HOSTED_ON": RelationshipContract(
        key="HOSTED_ON",
        category=RelationshipCategory.RUNTIME,
        label="Hosted On",
        direction_description="component -> direct resource provider host/VM/platform",
        semantic_summary="Direct single-host execution dependency on a resource provider (cardinality max 1 direct host).",
        is_containment=True,
        allow_functional_cycles=False,
        allowed_target_roles=frozenset({"provider"}),
        max_outgoing_per_source=1,
        required_target_capabilities=("compute",),
        dependency_dimensions=frozenset(
            {StateDimension.AVAILABILITY, StateDimension.EXECUTION, StateDimension.CONNECTIVITY}
        ),
        propagates_availability_failure=True,
        impacts_cost_allocation=True,
        impacts_resource_utilization=True,
        presentation_style="hierarchy",
        default_event_matrix=_matrix(
            avail=PropagationOutcome.PROPAGATES,
            degrad=PropagationOutcome.DEGRADES_ONLY,
            integ=PropagationOutcome.PROPAGATES,
            lateral=PropagationOutcome.PROPAGATES,
            ransom=PropagationOutcome.PROPAGATES,
            startup=PropagationOutcome.PROPAGATES,
        ),
    ),
    "DEPLOYED_ON": RelationshipContract(
        key="DEPLOYED_ON",
        category=RelationshipCategory.RUNTIME,
        label="Deployed On",
        direction_description="application or deployment -> execution platform/cluster (supports multi-platform 1..N)",
        semantic_summary="Multi-platform deployment assignment allowing an application to span multiple platforms or clusters.",
        is_containment=False,
        allow_functional_cycles=False,
        allowed_target_roles=frozenset({"provider", "consumer"}),
        max_outgoing_per_source=None,
        required_target_capabilities=("compute",),
        dependency_dimensions=frozenset({StateDimension.AVAILABILITY, StateDimension.EXECUTION}),
        supports_redundancy_path=True,
        propagates_availability_failure=True,
        impacts_cost_allocation=True,
        impacts_resource_utilization=True,
        presentation_style="solid",
        default_event_matrix=_matrix(
            avail=PropagationOutcome.PROPAGATES,
            degrad=PropagationOutcome.DEGRADES_ONLY,
            lateral=PropagationOutcome.PROPAGATES,
            startup=PropagationOutcome.PROPAGATES,
        ),
    ),
    "POWERED_BY": RelationshipContract(
        key="POWERED_BY",
        category=RelationshipCategory.RUNTIME,
        label="Powered By",
        direction_description="hardware or host -> power supply, PDU, or UPS",
        semantic_summary="Physical electrical power dependency. Power loss propagates availability loss unless redundant.",
        is_containment=False,
        allow_functional_cycles=False,
        supports_redundancy_path=True,
        dependency_dimensions=frozenset({StateDimension.AVAILABILITY, StateDimension.EXECUTION}),
        propagates_availability_failure=True,
        impacts_cost_allocation=True,
        presentation_style="solid",
        default_event_matrix=_matrix(
            avail=PropagationOutcome.PROPAGATES,
            degrad=PropagationOutcome.DEGRADES_ONLY,
            startup=PropagationOutcome.PROPAGATES,
        ),
    ),
    "COOLED_BY": RelationshipContract(
        key="COOLED_BY",
        category=RelationshipCategory.RUNTIME,
        label="Cooled By",
        direction_description="hardware or datacenter host -> cooling / HVAC unit",
        semantic_summary="Thermal cooling dependency. Loss of cooling degrades or halts hardware without data leakage.",
        is_containment=False,
        allow_functional_cycles=False,
        supports_redundancy_path=True,
        dependency_dimensions=frozenset({StateDimension.AVAILABILITY, StateDimension.EXECUTION}),
        propagates_availability_failure=True,
        impacts_cost_allocation=True,
        presentation_style="solid",
        default_event_matrix=_matrix(
            avail=PropagationOutcome.PROPAGATES,
            degrad=PropagationOutcome.DEGRADES_ONLY,
        ),
    ),
    # 4. FUNCTIONAL (hard/soft/startup dependencies; functional cycles allowed and guarded)
    "REQUIRES": RelationshipContract(
        key="REQUIRES",
        category=RelationshipCategory.FUNCTIONAL,
        label="Requires",
        direction_description="dependent component -> mandatory functional dependency",
        semantic_summary="Hard runtime dependency. Target unavailability propagates to source unless satisfied by redundancy.",
        is_containment=False,
        allow_functional_cycles=True,
        dependency_dimensions=frozenset({StateDimension.AVAILABILITY, StateDimension.INTEGRITY}),
        protocol_aware=True,
        crosses_trust_boundary_capable=True,
        supports_redundancy_path=True,
        propagates_availability_failure=True,
        presentation_style="solid",
        default_event_matrix=_matrix(
            avail=PropagationOutcome.PROPAGATES,
            degrad=PropagationOutcome.DEGRADES_ONLY,
            integ=PropagationOutcome.DEGRADES_ONLY,
            lateral=PropagationOutcome.PROPAGATES,
            startup=PropagationOutcome.PROPAGATES,
        ),
    ),
    "OPTIONAL": RelationshipContract(
        key="OPTIONAL",
        category=RelationshipCategory.FUNCTIONAL,
        label="Optional",
        direction_description="component -> non-critical optional dependency",
        semantic_summary="Soft dependency. Target failure causes at most non-fatal degradation and never stops source.",
        is_containment=False,
        allow_functional_cycles=True,
        dependency_dimensions=frozenset({StateDimension.AVAILABILITY}),
        protocol_aware=True,
        crosses_trust_boundary_capable=True,
        propagates_availability_failure=False,
        presentation_style="dashed",
        default_event_matrix=_matrix(
            avail=PropagationOutcome.DEGRADES_ONLY,
            degrad=PropagationOutcome.DEGRADES_ONLY,
            lateral=PropagationOutcome.PROPAGATES,
        ),
    ),
    "STARTS_AFTER": RelationshipContract(
        key="STARTS_AFTER",
        category=RelationshipCategory.FUNCTIONAL,
        label="Starts After",
        direction_description="service -> boot/recovery order prerequisite",
        semantic_summary="Startup and recovery ordering constraint. Steady-state outage of prerequisite does not crash running source unless paired with REQUIRES.",
        is_containment=False,
        allow_functional_cycles=False,
        dependency_dimensions=frozenset({StateDimension.RECOVERY}),
        propagates_availability_failure=False,
        presentation_style="dashed",
        default_event_matrix=_matrix(
            avail=PropagationOutcome.DOES_NOT_PROPAGATE,
            startup=PropagationOutcome.PROPAGATES,
        ),
    ),
    "BASED_ON": RelationshipContract(
        key="BASED_ON",
        category=RelationshipCategory.FUNCTIONAL,
        label="Based On",
        direction_description="derived technology, platform, or image -> underlying base technology or OS distribution",
        semantic_summary="Technology derivation or foundation link (e.g. Proxmox VE based on Debian). Does not automatically cascade steady-state outages unless paired with runtime hosting.",
        is_containment=False,
        allow_functional_cycles=False,
        dependency_dimensions=frozenset({StateDimension.SECURITY, StateDimension.INTEGRITY}),
        propagates_availability_failure=False,
        presentation_style="dashed",
        default_event_matrix=_matrix(
            avail=PropagationOutcome.DOES_NOT_PROPAGATE,
            degrad=PropagationOutcome.DOES_NOT_PROPAGATE,
            integ=PropagationOutcome.DEGRADES_ONLY,
        ),
    ),
    "USES": RelationshipContract(
        key="USES",
        category=RelationshipCategory.FUNCTIONAL,
        label="Uses",
        direction_description="consumer component -> utilized capability, runtime, library, or shared service",
        semantic_summary="Non-containment technology or service consumption link. Target failure degrades or impacts according to dependency_mode without implying hosting.",
        is_containment=False,
        allow_functional_cycles=True,
        dependency_dimensions=frozenset({StateDimension.AVAILABILITY, StateDimension.INTEGRITY}),
        protocol_aware=True,
        crosses_trust_boundary_capable=True,
        supports_redundancy_path=True,
        propagates_availability_failure=False,
        presentation_style="dashed",
        default_event_matrix=_matrix(
            avail=PropagationOutcome.DEGRADES_ONLY,
            degrad=PropagationOutcome.DEGRADES_ONLY,
            lateral=PropagationOutcome.PROPAGATES,
        ),
    ),
    "PROVIDES": RelationshipContract(
        key="PROVIDES",
        category=RelationshipCategory.FUNCTIONAL,
        label="Provides",
        direction_description="provider component or role -> exposed capability, protocol, or logical service",
        semantic_summary="Declares a capability or service offered by a component. Does not imply containment or automatic failure cascade back to the provider.",
        is_containment=False,
        allow_functional_cycles=True,
        dependency_dimensions=frozenset(),
        propagates_availability_failure=False,
        presentation_style="dotted",
        default_event_matrix=_matrix(),
    ),
    # 5. COMMUNICATION (network, API, routing, data flows; functional cycles allowed)
    "PUBLISHES_TO": RelationshipContract(
        key="PUBLISHES_TO",
        category=RelationshipCategory.COMMUNICATION,
        label="Publishes To",
        direction_description="producer service -> message broker, exchange, topic, or stream",
        semantic_summary="Asynchronous event/message publishing path carrying payloads to a broker or messaging resource.",
        is_containment=False,
        allow_functional_cycles=True,
        dependency_dimensions=frozenset(
            {
                StateDimension.AVAILABILITY,
                StateDimension.CONFIDENTIALITY,
                StateDimension.INTEGRITY,
                StateDimension.CONNECTIVITY,
            }
        ),
        transfers_data=True,
        protocol_aware=True,
        crosses_trust_boundary_capable=True,
        supports_redundancy_path=True,
        propagates_availability_failure=True,
        presentation_style="solid",
        default_event_matrix=_matrix(
            avail=PropagationOutcome.PROPAGATES,
            degrad=PropagationOutcome.DEGRADES_ONLY,
            conf=PropagationOutcome.PROPAGATES,
            integ=PropagationOutcome.PROPAGATES,
            lateral=PropagationOutcome.PROPAGATES,
        ),
    ),
    "CONSUMES_FROM": RelationshipContract(
        key="CONSUMES_FROM",
        category=RelationshipCategory.COMMUNICATION,
        label="Consumes From",
        direction_description="consumer worker/service -> message broker, queue, topic, or stream",
        semantic_summary="Asynchronous event/message consumption path reading messages from a broker or queue.",
        is_containment=False,
        allow_functional_cycles=True,
        dependency_dimensions=frozenset(
            {
                StateDimension.AVAILABILITY,
                StateDimension.CONFIDENTIALITY,
                StateDimension.INTEGRITY,
                StateDimension.CONNECTIVITY,
            }
        ),
        transfers_data=True,
        protocol_aware=True,
        crosses_trust_boundary_capable=True,
        supports_redundancy_path=True,
        propagates_availability_failure=True,
        presentation_style="solid",
        default_event_matrix=_matrix(
            avail=PropagationOutcome.PROPAGATES,
            degrad=PropagationOutcome.DEGRADES_ONLY,
            conf=PropagationOutcome.PROPAGATES,
            integ=PropagationOutcome.PROPAGATES,
            lateral=PropagationOutcome.PROPAGATES,
        ),
    ),
    "CALLS_API": RelationshipContract(
        key="CALLS_API",
        category=RelationshipCategory.COMMUNICATION,
        label="Calls API",
        direction_description="caller service -> target API service",
        semantic_summary="Synchronous or RPC API invocation carrying application payloads across trust boundaries.",
        is_containment=False,
        allow_functional_cycles=True,
        required_target_capabilities=("request_handling",),
        dependency_dimensions=frozenset(
            {
                StateDimension.AVAILABILITY,
                StateDimension.CONFIDENTIALITY,
                StateDimension.INTEGRITY,
                StateDimension.CONNECTIVITY,
            }
        ),
        transfers_data=True,
        protocol_aware=True,
        crosses_trust_boundary_capable=True,
        supports_redundancy_path=True,
        propagates_availability_failure=True,
        presentation_style="solid",
        default_event_matrix=_matrix(
            avail=PropagationOutcome.PROPAGATES,
            degrad=PropagationOutcome.DEGRADES_ONLY,
            conf=PropagationOutcome.PROPAGATES,
            integ=PropagationOutcome.PROPAGATES,
            lateral=PropagationOutcome.PROPAGATES,
            ransom=PropagationOutcome.DEGRADES_ONLY,
        ),
    ),
    "CONNECTS_TO": RelationshipContract(
        key="CONNECTS_TO",
        category=RelationshipCategory.COMMUNICATION,
        label="Connects To",
        direction_description="client/peer -> network endpoint",
        semantic_summary="General network connectivity path supporting reachability and lateral movement analysis.",
        is_containment=False,
        allow_functional_cycles=True,
        dependency_dimensions=frozenset({StateDimension.AVAILABILITY, StateDimension.CONNECTIVITY}),
        transfers_data=True,
        protocol_aware=True,
        crosses_trust_boundary_capable=True,
        supports_redundancy_path=True,
        propagates_availability_failure=True,
        presentation_style="solid",
        default_event_matrix=_matrix(
            avail=PropagationOutcome.PROPAGATES,
            degrad=PropagationOutcome.DEGRADES_ONLY,
            conf=PropagationOutcome.DEGRADES_ONLY,
            lateral=PropagationOutcome.PROPAGATES,
            ransom=PropagationOutcome.PROPAGATES,
        ),
    ),
    "ROUTES_TO": RelationshipContract(
        key="ROUTES_TO",
        category=RelationshipCategory.COMMUNICATION,
        label="Routes To",
        direction_description="router, proxy, load balancer, or broker exchange -> backend target or queue",
        semantic_summary="Traffic forwarding or load balancing to one or more targets (canonical contract replacing LOAD_BALANCES).",
        is_containment=False,
        allow_functional_cycles=True,
        dependency_dimensions=frozenset({StateDimension.AVAILABILITY, StateDimension.CONNECTIVITY}),
        transfers_data=True,
        protocol_aware=True,
        crosses_trust_boundary_capable=True,
        supports_redundancy_path=True,
        propagates_availability_failure=True,
        presentation_style="solid",
        default_event_matrix=_matrix(
            avail=PropagationOutcome.PROPAGATES,
            degrad=PropagationOutcome.DEGRADES_ONLY,
            conf=PropagationOutcome.PROPAGATES,
            integ=PropagationOutcome.DEGRADES_ONLY,
            lateral=PropagationOutcome.PROPAGATES,
        ),
    ),
    "READS_FROM": RelationshipContract(
        key="READS_FROM",
        category=RelationshipCategory.COMMUNICATION,
        label="Reads From",
        direction_description="consumer -> data source",
        semantic_summary="Read-only data consumption requiring target `read` capability; allows read-only survival when target write fails.",
        is_containment=False,
        allow_functional_cycles=True,
        required_target_capabilities=("read",),
        dependency_dimensions=frozenset(
            {
                StateDimension.AVAILABILITY,
                StateDimension.CONFIDENTIALITY,
                StateDimension.INTEGRITY,
                StateDimension.DATA,
            }
        ),
        transfers_data=True,
        protocol_aware=True,
        crosses_trust_boundary_capable=True,
        supports_redundancy_path=True,
        propagates_availability_failure=True,
        presentation_style="solid",
        default_event_matrix=_matrix(
            avail=PropagationOutcome.PROPAGATES,
            degrad=PropagationOutcome.DEGRADES_ONLY,
            conf=PropagationOutcome.PROPAGATES,
            integ=PropagationOutcome.PROPAGATES,
            lateral=PropagationOutcome.PROPAGATES,
        ),
    ),
    "WRITES_TO": RelationshipContract(
        key="WRITES_TO",
        category=RelationshipCategory.COMMUNICATION,
        label="Writes To",
        direction_description="producer -> data target",
        semantic_summary="Write data flow requiring target `write` capability; transmits integrity tampering and ransomware encryption.",
        is_containment=False,
        allow_functional_cycles=True,
        required_target_capabilities=("write",),
        dependency_dimensions=frozenset(
            {StateDimension.AVAILABILITY, StateDimension.INTEGRITY, StateDimension.DATA}
        ),
        transfers_data=True,
        protocol_aware=True,
        crosses_trust_boundary_capable=True,
        propagates_availability_failure=True,
        presentation_style="solid",
        default_event_matrix=_matrix(
            avail=PropagationOutcome.PROPAGATES,
            degrad=PropagationOutcome.DEGRADES_ONLY,
            conf=PropagationOutcome.PROPAGATES,
            integ=PropagationOutcome.PROPAGATES,
            lateral=PropagationOutcome.PROPAGATES,
            ransom=PropagationOutcome.PROPAGATES,
        ),
    ),
    "READS_WRITES": RelationshipContract(
        key="READS_WRITES",
        category=RelationshipCategory.COMMUNICATION,
        label="Reads & Writes",
        direction_description="service -> bidirectional data store",
        semantic_summary="Bidirectional data dependency requiring both `read` and `write` capabilities on target.",
        is_containment=False,
        allow_functional_cycles=True,
        required_target_capabilities=("read", "write"),
        dependency_dimensions=frozenset(
            {
                StateDimension.AVAILABILITY,
                StateDimension.CONFIDENTIALITY,
                StateDimension.INTEGRITY,
                StateDimension.DATA,
            }
        ),
        transfers_data=True,
        protocol_aware=True,
        crosses_trust_boundary_capable=True,
        propagates_availability_failure=True,
        presentation_style="solid",
        default_event_matrix=_matrix(
            avail=PropagationOutcome.PROPAGATES,
            degrad=PropagationOutcome.DEGRADES_ONLY,
            conf=PropagationOutcome.PROPAGATES,
            integ=PropagationOutcome.PROPAGATES,
            lateral=PropagationOutcome.PROPAGATES,
            ransom=PropagationOutcome.PROPAGATES,
        ),
    ),
    # 6. RESOURCE SHARING (shared capacity/cost allocation without implicit containment collapse)
    "SHARES_RESOURCE_WITH": RelationshipContract(
        key="SHARES_RESOURCE_WITH",
        category=RelationshipCategory.RESOURCE_SHARING,
        label="Shares Resource With",
        direction_description="consumer -> shared infrastructure pool or peer sharing capacity",
        semantic_summary="Explicit shared-capacity and cost allocation link (Scenarios F, N, O). Contention degrades performance without automatic crash.",
        is_containment=False,
        allow_functional_cycles=True,
        directed_asymmetric=False,
        dependency_dimensions=frozenset({StateDimension.EXECUTION}),
        propagates_availability_failure=False,
        impacts_cost_allocation=True,
        impacts_resource_utilization=True,
        presentation_style="dashed",
        default_event_matrix=_matrix(
            avail=PropagationOutcome.DOES_NOT_PROPAGATE,
            degrad=PropagationOutcome.DEGRADES_ONLY,
        ),
    ),
    # 7. REDUNDANCY (directed! Target failure degrades replication/recovery, never halts primary source)
    "REPLICATES_TO": RelationshipContract(
        key="REPLICATES_TO",
        category=RelationshipCategory.REDUNDANCY,
        label="Replicates To",
        direction_description="primary data node -> replica target (directed)",
        semantic_summary="Directed data replication. Replica failure degrades `replication` without collapsing primary availability (unless sync quorum blocks writes).",
        is_containment=False,
        allow_functional_cycles=True,
        required_target_capabilities=("replication",),
        dependency_dimensions=frozenset(
            {StateDimension.REPLICATION, StateDimension.DATA, StateDimension.CONFIDENTIALITY}
        ),
        transfers_data=True,
        protocol_aware=True,
        crosses_trust_boundary_capable=True,
        supports_redundancy_path=True,
        propagates_availability_failure=False,
        presentation_style="redundancy",
        default_event_matrix=_matrix(
            avail=PropagationOutcome.DEGRADES_ONLY,
            degrad=PropagationOutcome.DEGRADES_ONLY,
            conf=PropagationOutcome.PROPAGATES,
            integ=PropagationOutcome.PROPAGATES,
            lateral=PropagationOutcome.PROPAGATES,
            ransom=PropagationOutcome.PROPAGATES,
        ),
    ),
    "FAILOVER_TO": RelationshipContract(
        key="FAILOVER_TO",
        category=RelationshipCategory.REDUNDANCY,
        label="Failover To",
        direction_description="primary component -> standby failover peer (directed)",
        semantic_summary="Directed failover path. Standby outage removes redundancy (`recovery` degraded) and does not stop primary.",
        is_containment=False,
        allow_functional_cycles=True,
        dependency_dimensions=frozenset({StateDimension.RECOVERY}),
        protocol_aware=True,
        supports_redundancy_path=True,
        propagates_availability_failure=False,
        presentation_style="redundancy",
        default_event_matrix=_matrix(
            avail=PropagationOutcome.DEGRADES_ONLY,
            degrad=PropagationOutcome.DEGRADES_ONLY,
            lateral=PropagationOutcome.PROPAGATES,
        ),
    ),
    "BACKED_UP_BY": RelationshipContract(
        key="BACKED_UP_BY",
        category=RelationshipCategory.REDUNDANCY,
        label="Backed Up By",
        direction_description="protected data service -> backup storage or backup server (directed)",
        semantic_summary="Backup dependency. Backup target outage degrades `recovery` only and never stops the backed-up service. Air-gapped or WORM backups block attack propagation.",
        is_containment=False,
        allow_functional_cycles=False,
        required_target_capabilities=("backup",),
        dependency_dimensions=frozenset({StateDimension.RECOVERY, StateDimension.CONFIDENTIALITY}),
        transfers_data=True,
        protocol_aware=True,
        crosses_trust_boundary_capable=True,
        propagates_availability_failure=False,
        impacts_cost_allocation=True,
        presentation_style="redundancy",
        default_event_matrix=_matrix(
            avail=PropagationOutcome.DOES_NOT_PROPAGATE,
            degrad=PropagationOutcome.DOES_NOT_PROPAGATE,
            conf=PropagationOutcome.PROPAGATES,
            lateral=PropagationOutcome.INDETERMINATE,
            ransom=PropagationOutcome.INDETERMINATE,
        ),
    ),
    # 8. SECURITY (protection & authentication controls)
    "PROTECTED_BY": RelationshipContract(
        key="PROTECTED_BY",
        category=RelationshipCategory.SECURITY,
        label="Protected By",
        direction_description="protected asset -> security control (WAF, firewall, IPS)",
        semantic_summary="Security enforcement relationship honoring `inspection_mode` (`block_prevention` blocks attacks; `detect_only` does not block).",
        is_containment=False,
        allow_functional_cycles=False,
        allowed_target_profiles=frozenset({"security", "network"}),
        required_target_capabilities=("traffic_inspection",),
        dependency_dimensions=frozenset({StateDimension.SECURITY}),
        protocol_aware=True,
        propagates_availability_failure=False,
        presentation_style="security",
        default_event_matrix=_matrix(
            avail=PropagationOutcome.DOES_NOT_PROPAGATE,
            lateral=PropagationOutcome.INDETERMINATE,
            ransom=PropagationOutcome.INDETERMINATE,
        ),
    ),
    "AUTHENTICATES_VIA": RelationshipContract(
        key="AUTHENTICATES_VIA",
        category=RelationshipCategory.SECURITY,
        label="Authenticates Via",
        direction_description="relying service -> identity provider (IAM/IdP)",
        semantic_summary="Authentication dependency honoring `fail_closed`: fail-closed propagates outage; fail-open degrades only.",
        is_containment=False,
        allow_functional_cycles=False,
        required_target_capabilities=("authentication",),
        dependency_dimensions=frozenset({StateDimension.AVAILABILITY, StateDimension.SECURITY}),
        protocol_aware=True,
        crosses_trust_boundary_capable=True,
        propagates_availability_failure=True,
        presentation_style="security",
        default_event_matrix=_matrix(
            avail=PropagationOutcome.INDETERMINATE,
            degrad=PropagationOutcome.DEGRADES_ONLY,
            integ=PropagationOutcome.PROPAGATES,
            lateral=PropagationOutcome.PROPAGATES,
        ),
    ),
    # 9. MANAGEMENT (observability & control plane - never stops data-plane service on failure)
    "MONITORED_BY": RelationshipContract(
        key="MONITORED_BY",
        category=RelationshipCategory.MANAGEMENT,
        label="Monitored By",
        direction_description="monitored asset -> observability/SIEM platform",
        semantic_summary="Telemetry export relationship. Monitoring failure never stops the monitored service and does not propagate availability loss.",
        is_containment=False,
        allow_functional_cycles=False,
        allowed_target_profiles=frozenset({"observability", "security"}),
        required_target_capabilities=("monitoring",),
        dependency_dimensions=frozenset(),
        protocol_aware=True,
        propagates_availability_failure=False,
        presentation_style="dotted",
        default_event_matrix=_matrix(
            avail=PropagationOutcome.DOES_NOT_PROPAGATE,
            degrad=PropagationOutcome.DOES_NOT_PROPAGATE,
        ),
    ),
    "MANAGED_BY": RelationshipContract(
        key="MANAGED_BY",
        category=RelationshipCategory.MANAGEMENT,
        label="Managed By",
        direction_description="managed asset -> management plane, orchestrator, or configuration tool",
        semantic_summary="Operational management link. Management plane outage does not immediately halt steady-state execution, though compromise enables lateral control.",
        is_containment=False,
        allow_functional_cycles=False,
        dependency_dimensions=frozenset({StateDimension.SECURITY}),
        protocol_aware=True,
        crosses_trust_boundary_capable=True,
        propagates_availability_failure=False,
        presentation_style="dotted",
        default_event_matrix=_matrix(
            avail=PropagationOutcome.DOES_NOT_PROPAGATE,
            integ=PropagationOutcome.PROPAGATES,
            lateral=PropagationOutcome.PROPAGATES,
            ransom=PropagationOutcome.PROPAGATES,
        ),
    ),
}


LEGACY_RELATIONSHIP_ALIASES: dict[str, LegacyAliasSpec] = {
    "DEPENDS_ON": LegacyAliasSpec(canonical_key="REQUIRES", note="Consolidated into canonical REQUIRES."),
    "RUNS_ON": LegacyAliasSpec(canonical_key="HOSTED_ON", note="Consolidated into canonical HOSTED_ON."),
    "BACKUP_TO": LegacyAliasSpec(canonical_key="BACKED_UP_BY", note="Consolidated into canonical BACKED_UP_BY."),
    "LOAD_BALANCES": LegacyAliasSpec(canonical_key="ROUTES_TO", note="Consolidated into canonical ROUTES_TO."),
    "AUTHENTICATES_WITH": LegacyAliasSpec(
        canonical_key="AUTHENTICATES_VIA", note="Legacy YAML typo mapped to canonical AUTHENTICATES_VIA."
    ),
    # Derived inverse names never stored as separate relationship types
    "HOSTS": LegacyAliasSpec(canonical_key="HOSTED_ON", reverse_direction=True, note="Inverse of HOSTED_ON."),
    "CONTAINED_BY": LegacyAliasSpec(canonical_key="CONTAINS", reverse_direction=True, note="Inverse of CONTAINS."),
    "MONITORS": LegacyAliasSpec(canonical_key="MONITORED_BY", reverse_direction=True, note="Inverse of MONITORED_BY."),
    "PROTECTS": LegacyAliasSpec(canonical_key="PROTECTED_BY", reverse_direction=True, note="Inverse of PROTECTED_BY."),
    "MANAGES": LegacyAliasSpec(canonical_key="MANAGED_BY", reverse_direction=True, note="Inverse of MANAGED_BY."),
    "BACKS_UP": LegacyAliasSpec(canonical_key="BACKED_UP_BY", reverse_direction=True, note="Inverse of BACKED_UP_BY."),
}

CONTAINMENT_REL_KINDS: frozenset[str] = frozenset(
    k for k, c in RELATIONSHIP_CONTRACTS.items() if c.is_containment
)

AVAILABILITY_BLAST_RADIUS_REL_KINDS: frozenset[str] = frozenset(
    k for k, c in RELATIONSHIP_CONTRACTS.items() if c.propagates_availability_failure
)


def get_relationship_contract(type_key: str) -> RelationshipContract:
    """Resolve a canonical RelationshipContract by canonical key or legacy alias."""
    key = type_key.strip().upper()
    if key in RELATIONSHIP_CONTRACTS:
        return RELATIONSHIP_CONTRACTS[key]
    alias = LEGACY_RELATIONSHIP_ALIASES.get(key)
    if alias is not None:
        return RELATIONSHIP_CONTRACTS[alias.canonical_key]
    raise RelationshipContractError(f"Unknown relationship type contract: {type_key!r}")


def normalize_legacy_relationship(
    source: str,
    target: str,
    type_key: str,
    properties: dict[str, Any] | None = None,
) -> NormalizedRelationship:
    """Losslessly map legacy 0.1 or inverse synonym relationship keys to canonical contracts."""
    raw_key = type_key.strip().upper()
    props = dict(properties or {})
    if raw_key in RELATIONSHIP_CONTRACTS:
        return NormalizedRelationship(
            source=source,
            target=target,
            type_key=raw_key,
            was_legacy_alias=False,
            original_type_key=type_key,
            direction_reversed=False,
            properties=props,
        )
    alias = LEGACY_RELATIONSHIP_ALIASES.get(raw_key)
    if alias is None:
        raise RelationshipContractError(f"Unsupported legacy relationship key: {type_key!r}")
    if alias.reverse_direction:
        return NormalizedRelationship(
            source=target,
            target=source,
            type_key=alias.canonical_key,
            was_legacy_alias=True,
            original_type_key=type_key,
            direction_reversed=True,
            properties=props,
        )
    return NormalizedRelationship(
        source=source,
        target=target,
        type_key=alias.canonical_key,
        was_legacy_alias=True,
        original_type_key=type_key,
        direction_reversed=False,
        properties=props,
    )


def propagates_availability_failure_for_edge(
    type_key: str,
    edge_properties: dict[str, Any] | None = None,
) -> bool:
    """Determine whether target outage propagates availability failure to source across this edge.

    Eliminates unconditional blast-radius traversal across OPTIONAL, MONITORED_BY, BACKED_UP_BY,
    FAILOVER_TO, REPLICATES_TO, STARTS_AFTER, MANAGED_BY, and organizational membership edges.
    Honors AUTHENTICATES_VIA.fail_closed explicitly.
    """
    props = edge_properties or {}
    try:
        contract = get_relationship_contract(type_key)
    except RelationshipContractError:
        return False

    if contract.key == "AUTHENTICATES_VIA":
        fail_closed = props.get("fail_closed")
        if fail_closed is False:
            return False
        # fail_closed=True or unknown defaults to conservative blast radius inclusion
        return True

    if contract.key == "MANAGED_BY":
        # Default (None or True) preserves fail-safe data-plane continuity; explicit False couples availability.
        return props.get("fail_safe_data_plane") is False

    return contract.propagates_availability_failure


def evaluate_edge_propagation(
    type_key: str,
    event_class: EventClass,
    edge_properties: dict[str, Any] | None = None,
) -> EdgePropagationDecision:
    """Evaluate per-event-class propagation or blocking semantics using edge properties and 3VL."""
    contract = get_relationship_contract(type_key)
    props = edge_properties or {}

    if contract.key == "AUTHENTICATES_VIA" and event_class == EventClass.AVAILABILITY_LOSS:
        fail_closed = props.get("fail_closed")
        if fail_closed is True:
            return EdgePropagationDecision(
                type_key=contract.key,
                event_class=event_class,
                outcome=PropagationOutcome.PROPAGATES,
                affected_dimension=StateDimension.AVAILABILITY,
                rationale="AUTHENTICATES_VIA has fail_closed=true; IdP outage blocks relying service.",
            )
        if fail_closed is False:
            return EdgePropagationDecision(
                type_key=contract.key,
                event_class=event_class,
                outcome=PropagationOutcome.DEGRADES_ONLY,
                affected_dimension=StateDimension.AVAILABILITY,
                rationale="AUTHENTICATES_VIA has fail_closed=false; relying service degrades without total halt.",
            )
        return EdgePropagationDecision(
            type_key=contract.key,
            event_class=event_class,
            outcome=PropagationOutcome.INDETERMINATE,
            affected_dimension=StateDimension.AVAILABILITY,
            rationale="AUTHENTICATES_VIA fail_closed is unknown; outage impact is indeterminate.",
            missing_inputs=("fail_closed",),
        )

    if contract.key == "MANAGED_BY" and event_class == EventClass.AVAILABILITY_LOSS:
        fail_safe = props.get("fail_safe_data_plane")
        if fail_safe is False:
            return EdgePropagationDecision(
                type_key=contract.key,
                event_class=event_class,
                outcome=PropagationOutcome.PROPAGATES,
                affected_dimension=StateDimension.AVAILABILITY,
                rationale="MANAGED_BY has fail_safe_data_plane=false; management plane outage impacts managed asset availability.",
            )
        if fail_safe is True:
            return EdgePropagationDecision(
                type_key=contract.key,
                event_class=event_class,
                outcome=PropagationOutcome.DOES_NOT_PROPAGATE,
                affected_dimension=None,
                rationale="MANAGED_BY has fail_safe_data_plane=true; data plane remains operational when control plane fails.",
            )

    if contract.key == "BACKED_UP_BY" and event_class in (
        EventClass.RANSOMWARE_PROPAGATION,
        EventClass.LATERAL_MOVEMENT,
    ):
        air_gapped = props.get("air_gapped")
        immutable = props.get("immutable_worm")
        if air_gapped is True or immutable is True:
            return EdgePropagationDecision(
                type_key=contract.key,
                event_class=event_class,
                outcome=PropagationOutcome.BLOCKED,
                affected_dimension=StateDimension.RECOVERY,
                rationale="Backup target is air-gapped or WORM-immutable and blocks attack propagation.",
            )
        if air_gapped is False and immutable is False:
            return EdgePropagationDecision(
                type_key=contract.key,
                event_class=event_class,
                outcome=PropagationOutcome.PROPAGATES,
                affected_dimension=StateDimension.RECOVERY,
                rationale="Online mutable backup allows attack/ransomware propagation.",
            )
        missing = tuple(k for k in ("air_gapped", "immutable_worm") if props.get(k) is None)
        return EdgePropagationDecision(
            type_key=contract.key,
            event_class=event_class,
            outcome=PropagationOutcome.INDETERMINATE,
            affected_dimension=StateDimension.RECOVERY,
            rationale="Backup isolation attributes (air_gapped/immutable_worm) are unknown.",
            missing_inputs=missing,
        )

    if contract.key == "PROTECTED_BY" and event_class in (
        EventClass.LATERAL_MOVEMENT,
        EventClass.RANSOMWARE_PROPAGATION,
    ):
        mode = props.get("inspection_mode")
        if mode == "block_prevention":
            return EdgePropagationDecision(
                type_key=contract.key,
                event_class=event_class,
                outcome=PropagationOutcome.BLOCKED,
                affected_dimension=StateDimension.SECURITY,
                rationale="PROTECTED_BY inspection_mode=block_prevention blocks attack propagation.",
            )
        if mode in ("detect_only", "rate_limit_only"):
            return EdgePropagationDecision(
                type_key=contract.key,
                event_class=event_class,
                outcome=PropagationOutcome.PROPAGATES,
                affected_dimension=StateDimension.SECURITY,
                rationale=f"PROTECTED_BY inspection_mode={mode} does not block attack execution.",
            )
        return EdgePropagationDecision(
            type_key=contract.key,
            event_class=event_class,
            outcome=PropagationOutcome.INDETERMINATE,
            affected_dimension=StateDimension.SECURITY,
            rationale="PROTECTED_BY inspection_mode is unknown.",
            missing_inputs=("inspection_mode",),
        )

    if contract.key == "STARTS_AFTER" and event_class == EventClass.STARTUP_DELAY:
        hc = props.get("healthcheck_required")
        if hc is False:
            return EdgePropagationDecision(
                type_key=contract.key,
                event_class=event_class,
                outcome=PropagationOutcome.DEGRADES_ONLY,
                affected_dimension=StateDimension.RECOVERY,
                rationale="STARTS_AFTER without healthcheck_required causes degraded startup ordering.",
            )
        return EdgePropagationDecision(
            type_key=contract.key,
            event_class=event_class,
            outcome=PropagationOutcome.PROPAGATES,
            affected_dimension=StateDimension.RECOVERY,
            rationale="STARTS_AFTER blocks startup completion until prerequisite is healthy.",
        )

    if event_class == EventClass.CONFIDENTIALITY_BREACH and not contract.transfers_data:
        return EdgePropagationDecision(
            type_key=contract.key,
            event_class=event_class,
            outcome=PropagationOutcome.DOES_NOT_PROPAGATE,
            affected_dimension=StateDimension.CONFIDENTIALITY,
            rationale=f"Relationship '{contract.key}' has no data-flow contract; confidentiality breach does not auto-propagate.",
        )

    default_outcome = contract.default_event_matrix.get(event_class, PropagationOutcome.DOES_NOT_PROPAGATE)
    dim_by_event = {
        EventClass.AVAILABILITY_LOSS: StateDimension.AVAILABILITY,
        EventClass.DEGRADATION: StateDimension.AVAILABILITY,
        EventClass.CONFIDENTIALITY_BREACH: StateDimension.CONFIDENTIALITY,
        EventClass.INTEGRITY_TAMPERING: StateDimension.INTEGRITY,
        EventClass.LATERAL_MOVEMENT: StateDimension.SECURITY,
        EventClass.RANSOMWARE_PROPAGATION: StateDimension.DATA,
        EventClass.STARTUP_DELAY: StateDimension.RECOVERY,
    }
    return EdgePropagationDecision(
        type_key=contract.key,
        event_class=event_class,
        outcome=default_outcome,
        affected_dimension=dim_by_event.get(event_class),
        rationale=f"Evaluated from canonical relationship contract '{contract.key}'.",
    )


def validate_relationship_endpoints_and_cardinality(
    *,
    type_key: str,
    source_role: str,
    target_role: str,
    target_profile: str | None = None,
    outgoing_count_for_type: int = 1,
    incoming_count_for_type: int = 1,
) -> list[str]:
    """Validate endpoint roles, optional target profile, and cardinality against RelationshipContract."""
    contract = get_relationship_contract(type_key)
    errors: list[str] = []

    if source_role not in contract.allowed_source_roles:
        errors.append(
            f"Relationship '{contract.key}' does not allow source resource_role='{source_role}'."
        )
    if target_role not in contract.allowed_target_roles:
        errors.append(
            f"Relationship '{contract.key}' does not allow target resource_role='{target_role}' "
            f"(allowed: {sorted(contract.allowed_target_roles)})."
        )
    if (
        contract.allowed_target_profiles
        and target_profile is not None
        and target_profile not in contract.allowed_target_profiles
    ):
        errors.append(
            f"Relationship '{contract.key}' requires target profile in {sorted(contract.allowed_target_profiles)}, "
            f"got '{target_profile}'."
        )
    if contract.max_outgoing_per_source is not None and outgoing_count_for_type > contract.max_outgoing_per_source:
        errors.append(
            f"Relationship '{contract.key}' allows at most {contract.max_outgoing_per_source} outgoing edge(s) per source."
        )
    if contract.max_incoming_per_target is not None and incoming_count_for_type > contract.max_incoming_per_target:
        errors.append(
            f"Relationship '{contract.key}' allows at most {contract.max_incoming_per_target} incoming edge(s) per target."
        )

    return errors
