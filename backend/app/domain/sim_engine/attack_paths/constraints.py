"""RelationshipContract and security control hop validation for attack path search."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Literal

from app.domain.semantics.relationship_contracts import (
    EventClass,
    PropagationOutcome,
    RelationshipContractError,
    evaluate_edge_propagation,
)

# Shared protocol scoping constants aligned with attack_sim.py and threat_engine.py (INFRA-101)
BLOCKING_INSPECTION_MODES: frozenset[str] = frozenset({"block_prevention", "block", "prevent", "enforce"})
DETECT_ONLY_INSPECTION_MODES: frozenset[str] = frozenset({"detect_only", "detection_only", "monitor", "log_only", "audit"})
WAF_PROVIDER_TYPES: frozenset[str] = frozenset({"waf", "waf_basic", "cloudflare_waf"})
HTTP_WAF_TARGET_TYPES: frozenset[str] = frozenset(
    {
        "nginx",
        "caddy",
        "haproxy",
        "load_balancer",
        "apache_httpd",
        "traefik",
        "kong_gateway",
        "proxy_basic",
        "fastapi",
        "backend",
        "app_basic",
        "spring_boot",
        "django_app",
        "dotnet_api",
        "frontend",
        "react",
        "nextjs",
        "api_gateway",
        "microservice",
        "wordpress",
        "magento_shop",
        "jira_confluence",
        "metabase_bi",
        "grafana",
        "gitlab",
        "jenkins",
        "k8s_ingress",
        "k8s_service",
        "waf",
        "waf_basic",
        "cloudflare_waf",
    }
)

# Synthetic structural / domain hop kinds emitted alongside RelationshipContract edge types.
SYNTHETIC_ALLOWED_HOP_TYPES: frozenset[str] = frozenset(
    {
        "ESCALATES_TO_PARENT",
        "HOST_TAKEOVER",
        "HOST_ESCAPE",
        "INTERNAL_CONTAINMENT",
        "INTERNAL_ESCALATION",
    }
)


@dataclass(frozen=True)
class HopConstraintDecision:
    traversable: bool
    status: Literal["allowed", "conditional", "blocked", "non_propagating"]
    outcome: PropagationOutcome
    missing_inputs: tuple[str, ...] = ()
    blocking_controls: tuple[str, ...] = ()
    rationale: str = ""


def evaluate_protection_controls_for_target(
    target_id: str,
    target_type_key: str,
    protected_by_edges: list[tuple[str, str, str, dict[str, Any]]],
    *,
    event_class: EventClass = EventClass.LATERAL_MOVEMENT,
    attack_profile: str = "apt_data_exfiltration",
) -> tuple[Literal["clear", "blocked", "indeterminate"], tuple[str, ...], tuple[str, ...]]:
    """Inspect outgoing PROTECTED_BY edges on target_id honoring protocol scoping & detect_only separation.

    `protected_by_edges` items are `(protector_id, protector_type_key, edge_id, edge_properties)`.
    """
    if attack_profile == "supply_chain_insider" or not protected_by_edges:
        return "clear", (), ()

    blocking: list[str] = []
    missing: list[str] = []
    for prot_id, prot_type, edge_id, eprops in protected_by_edges:
        # HTTP WAF never blocks non-HTTP services (INFRA-101)
        if prot_type in WAF_PROVIDER_TYPES and target_type_key not in HTTP_WAF_TARGET_TYPES:
            continue
        dec = evaluate_edge_propagation("PROTECTED_BY", event_class, eprops)
        if dec.outcome == PropagationOutcome.BLOCKED:
            blocking.append(prot_id)
        elif dec.outcome == PropagationOutcome.INDETERMINATE:
            for inp in dec.missing_inputs:
                missing.append(f"relationship.{edge_id}.{inp}")

    if blocking:
        return "blocked", tuple(sorted(set(blocking))), ()
    if missing:
        return "indeterminate", (), tuple(dict.fromkeys(missing))
    return "clear", (), ()


def evaluate_hop_contract(
    *,
    edge_id: str,
    edge_type: str,
    edge_properties: dict[str, Any] | None,
    event_class: EventClass = EventClass.LATERAL_MOVEMENT,
    target_id: str | None = None,
    target_type_key: str | None = None,
    target_protected_by: list[tuple[str, str, str, dict[str, Any]]] | None = None,
    attack_profile: str = "apt_data_exfiltration",
) -> HopConstraintDecision:
    """Evaluate whether a single hop is allowed, conditional, blocked, or non-propagating under RelationshipContracts."""
    props = edge_properties or {}

    if edge_type in SYNTHETIC_ALLOWED_HOP_TYPES or edge_type.startswith("SUPPLY_CHAIN_"):
        base_outcome = PropagationOutcome.PROPAGATES
        base_missing: tuple[str, ...] = ()
        base_rationale = f"Syntetyczne przejście domenowe ({edge_type})."
    else:
        try:
            dec = evaluate_edge_propagation(edge_type, event_class, props)
        except RelationshipContractError as exc:
            return HopConstraintDecision(
                traversable=False,
                status="non_propagating",
                outcome=PropagationOutcome.DOES_NOT_PROPAGATE,
                rationale=str(exc),
            )
        base_outcome = dec.outcome
        base_missing = tuple(f"relationship.{edge_id}.{m}" for m in dec.missing_inputs)
        base_rationale = dec.rationale

    if base_outcome == PropagationOutcome.DOES_NOT_PROPAGATE:
        return HopConstraintDecision(
            traversable=False,
            status="non_propagating",
            outcome=PropagationOutcome.DOES_NOT_PROPAGATE,
            rationale=base_rationale,
        )

    if base_outcome == PropagationOutcome.BLOCKED:
        return HopConstraintDecision(
            traversable=False,
            status="blocked",
            outcome=PropagationOutcome.BLOCKED,
            blocking_controls=(f"edge:{edge_id}",),
            rationale=base_rationale or f"Relacja {edge_type} ({edge_id}) blokuje propagację.",
        )

    # Check target-side PROTECTED_BY controls when available
    if target_id and target_type_key is not None and target_protected_by:
        ctrl_st, blockers, ctrl_missing = evaluate_protection_controls_for_target(
            target_id,
            target_type_key,
            target_protected_by,
            event_class=event_class,
            attack_profile=attack_profile,
        )
        if ctrl_st == "blocked":
            return HopConstraintDecision(
                traversable=False,
                status="blocked",
                outcome=PropagationOutcome.BLOCKED,
                blocking_controls=blockers,
                rationale=f"Przejście do {target_id} zablokowane przez PROTECTED_BY ({', '.join(blockers)}).",
            )
        if ctrl_st == "indeterminate":
            all_missing = tuple(dict.fromkeys((*base_missing, *ctrl_missing)))
            return HopConstraintDecision(
                traversable=True,
                status="conditional",
                outcome=PropagationOutcome.INDETERMINATE,
                missing_inputs=all_missing,
                rationale=f"Nieokreślony tryb ochrony PROTECTED_BY dla {target_id} (brak: {', '.join(all_missing)}).",
            )

    if base_outcome in (PropagationOutcome.INDETERMINATE, PropagationOutcome.DEGRADES_ONLY):
        return HopConstraintDecision(
            traversable=True,
            status="conditional",
            outcome=base_outcome,
            missing_inputs=base_missing,
            rationale=base_rationale or f"Przejście warunkowe ({base_outcome.value}) po relacji {edge_type}.",
        )

    return HopConstraintDecision(
        traversable=True,
        status="allowed",
        outcome=PropagationOutcome.PROPAGATES,
        rationale=base_rationale,
    )
