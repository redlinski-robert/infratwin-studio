"""Hypothetical cyber-attack simulation engine (CVEs + misconfigurations + defense/blocking + lateral movement + financial/legal impact)."""
from __future__ import annotations

import heapq
from collections import defaultdict, deque
from typing import Any
from sqlalchemy.orm import Session

from app.domain.cost_models import cost_model_summary, get_cost_model
from app.domain.hierarchy import (
    compute_parent_rollups,
    get_blueprint_domain,
    is_internal_node,
)
from app.domain.risk_calc import (
    estimate_component_data_exposure,
    estimate_legal_penalties,
    get_num,
)
from app.domain.schemas import AttackSimulationRequest
from app.domain.semantics.catalog_contract import SimulationSupportStatus
from app.domain.semantics.relationship_contracts import (
    EventClass,
    PropagationOutcome,
    evaluate_edge_propagation,
    propagates_availability_failure_for_edge,
)
from app.domain.sim_engine.attack_paths.constraints import (
    BLOCKING_INSPECTION_MODES as _BLOCKING_INSPECTION_MODES,
    DETECT_ONLY_INSPECTION_MODES as _DETECT_ONLY_MODES,
    HTTP_WAF_TARGET_TYPES as _HTTP_WAF_TARGET_TYPES,
    WAF_PROVIDER_TYPES as _WAF_PROVIDER_TYPES,
)
from app.domain.sim_engine.propagation import (
    AVAILABILITY_PROPAGATION_REL_KINDS,
    LATERAL_PROPAGATION_REL_KINDS,
)
from app.domain.sim_engine.vulnerabilities import (
    classify_legacy_impact_types,
    get_vulnerability_definition,
    is_availability_only_impact,
)
from app.domain.validation import validate_model
from app.domain.vulnerabilities import match_model_vulnerabilities

SKILL_MULTIPLIER = {
    "low": 0.65,
    "medium": 0.85,
    "high": 1.0,
    "nation_state": 1.18,
}

ENTRY_BREACH_THRESHOLD = {
    "low": 0.42,
    "medium": 0.35,
    "high": 0.28,
    "nation_state": 0.22,
}

LATERAL_BREACH_THRESHOLD = {
    "low": 0.36,
    "medium": 0.30,
    "high": 0.22,
    "nation_state": 0.18,
}

PROFILE_META = {
    "opportunistic": {
        "label": "Opportunistic / Automated Scan",
        "exfil_ratio": 0.35,
        "outage_mult": 0.5,
        "ransom_mult": 0.0,
        "desc": "Automatyczne skanowanie znanych podatności i słabych konfiguracji na styku z Internetem.",
    },
    "ransomware": {
        "label": "Ransomware + Double Extortion",
        "exfil_ratio": 0.85,
        "outage_mult": 2.2,
        "ransom_mult": 1.0,
        "desc": "Szyfrowanie serwerów i baz danych połączone z kradzieżą danych i żądaniem okupu.",
    },
    "apt_data_exfiltration": {
        "label": "APT / Celowana eksfiltracja danych",
        "exfil_ratio": 1.0,
        "outage_mult": 0.65,
        "ransom_mult": 0.0,
        "desc": "Zaawansowany atak ukierunkowany na ruch boczny i ciche wykradzenie wrażliwych baz danych.",
    },
    "supply_chain_insider": {
        "label": "Supply Chain / Zagrożenie wewnętrzne",
        "exfil_ratio": 0.9,
        "outage_mult": 0.8,
        "ransom_mult": 0.0,
        "desc": "Kompromitacja od wewnątrz (biblioteka, konto pracownika) z pominięciem zewnętrznego WAF.",
    },
}

# Contract-derived edge sets from RelationshipContract registry (INFRA-109 / INFRA-61)
LATERAL_EDGE_TYPES = LATERAL_PROPAGATION_REL_KINDS
OUTAGE_PROPAGATION_EDGES = AVAILABILITY_PROPAGATION_REL_KINDS

NON_COMPROMISE_MISCONFIG_CODES: frozenset[str] = frozenset(
    {
        "NO_BACKUP",
        "NO_MONITORING",
        "NO_ENCRYPTION_AT_REST",
        "PG_NO_AUDIT_LOGGING",
        "NGINX_SERVER_TOKENS_AND_STATUS",
        "BP_CLASSIC_QUEUE_NO_DLX",
        "RMQ_CLASSIC_NO_QUORUM_DLX",
    }
)
NON_COMPROMISE_MISCONFIG_CLASSES: frozenset[str] = frozenset(
    {"detectability", "resilience", "recovery_data", "availability_performance"}
)


def is_detection_only_cve(v: dict) -> tuple[bool, str | None, str]:
    """Check whether a matched vulnerability is DETECTION_ONLY or NOT_SUPPORTED for simulation transitions."""
    formal_def = get_vulnerability_definition(str(v.get("cve_id") or ""))
    if formal_def is not None and formal_def.simulation_support in (
        SimulationSupportStatus.DETECTION_ONLY,
        SimulationSupportStatus.NOT_SUPPORTED,
    ):
        reason = formal_def.limitations[0] if formal_def.limitations else formal_def.simulation_support.value
        return True, reason, formal_def.simulation_support.value
    raw_support = str(v.get("simulation_support") or "")
    if raw_support in (
        SimulationSupportStatus.DETECTION_ONLY.value,
        SimulationSupportStatus.NOT_SUPPORTED.value,
    ):
        return True, v.get("simulation_limitation") or raw_support, raw_support
    return False, None, SimulationSupportStatus.SIMULATION_SUPPORTED.value


def evaluate_component_attack_defense(
    *,
    node: Any,
    nodes: dict[str, Any],
    cves: list[dict],
    misconfigs: list[dict],
    protected_by_edges: list[tuple[str, Any]],
    is_entry: bool,
    attack_profile: str,
    attacker_skill: str,
    is_legacy_heuristic: bool,
) -> tuple[float, list[dict], list[dict], list[str], bool, list[dict], bool, list[Any], list[dict]]:
    """Pure, side-effect-free component defense/exploitability evaluator shared by aggregate & per-path engines.

    Returns:
      (final_score, used_cves, used_misconfigs, active_defenses, has_exploit_vector,
       dos_candidates, dos_blocked, detect_only_prot_nodes, detection_only_cves_skipped)
    """
    cid = node.id
    p = node.properties
    skill_mult = SKILL_MULTIPLIER[attacker_skill]

    best_unauth_rce_score = 0.0
    best_other_cve_score = 0.0
    best_cve_score = 0.0
    used_cves: list[dict] = []
    dos_candidates: list[dict] = []
    det_only_skipped: list[dict] = []

    for v in cves:
        if is_entry and v["attack_vector"] == "LOCAL" and attack_profile != "supply_chain_insider":
            continue

        if not is_legacy_heuristic:
            is_det_only, lim_reason, support_val = is_detection_only_cve(v)
            if is_det_only:
                det_only_skipped.append(
                    {
                        "component_id": cid,
                        "component_name": node.name,
                        "cve_id": v["cve_id"],
                        "simulation_support": support_val,
                        "reason": lim_reason,
                    }
                )
                continue

            formal_def = get_vulnerability_definition(str(v.get("cve_id") or ""))
            is_dos = (
                bool(v.get("is_dos_only"))
                or (formal_def is not None and formal_def.is_availability_only())
                or is_availability_only_impact(v.get("impact_types") or [])
            )
            if is_dos:
                dos_candidates.append(
                    {
                        "component_id": cid,
                        "component_name": node.name,
                        "cve_id": v["cve_id"],
                        "title": v.get("title") or v["cve_id"],
                        "effect_classes": [
                            c.value for c in classify_legacy_impact_types(v.get("impact_types") or [])
                        ],
                        "affected_dimensions": ["availability", "execution"],
                        "security_compromised": False,
                        "data_exfiltration_triggered": False,
                    }
                )
                continue

            imp_set = {str(imp).lower() for imp in (v.get("impact_types") or [])}
            if imp_set & {"rce", "privilege_escalation", "auth_bypass", "sqli"}:
                vec_score = 0.85
            else:
                vec_score = 0.78
            if attack_profile == "ransomware" and v.get("ransomware_use"):
                vec_score = min(0.92, vec_score + 0.05)
            used_cves.append(v)
            best_cve_score = max(best_cve_score, vec_score)
            if "rce" in imp_set and "auth_bypass" not in imp_set:
                best_unauth_rce_score = max(best_unauth_rce_score, vec_score)
            else:
                best_other_cve_score = max(best_other_cve_score, vec_score)
        else:
            raw_cvss = v.get("cvss_score")
            cvss_val = float(raw_cvss) if raw_cvss is not None else 5.0
            base = (cvss_val / 10.0) * 0.72
            if v["cisa_kev"]:
                base += 0.22
            if v["attack_vector"] == "NETWORK":
                base += 0.06
            if attack_profile == "ransomware" and v.get("ransomware_use"):
                base += 0.10
            used_cves.append(v)
            best_cve_score = max(best_cve_score, min(0.95, base))

    mis_score = 0.0
    used_mis: list[dict] = []
    severity_exposure = {"CRITICAL": 0.78, "HIGH": 0.66, "MEDIUM": 0.56, "LOW": 0.36}
    for m in misconfigs:
        if m["code"] in NON_COMPROMISE_MISCONFIG_CODES:
            continue
        if not is_legacy_heuristic:
            m_impacts = m.get("impact_types") or []
            m_classes = set(m.get("impact_classes") or [])
            if (m_impacts and is_availability_only_impact(m_impacts)) or (
                m_classes and m_classes.issubset(NON_COMPROMISE_MISCONFIG_CLASSES)
            ):
                continue
        used_mis.append(m)
        if not is_legacy_heuristic:
            sev_base = severity_exposure.get(str(m.get("severity") or "MEDIUM").upper(), 0.50)
            mis_score = max(mis_score, sev_base) if mis_score == 0.0 else min(0.90, max(mis_score, sev_base) + 0.06)
        else:
            mis_score += m["exploit_bonus"] * 0.65

    has_exploit_vector = bool(used_cves or used_mis)
    defenses: list[str] = []

    prot_entries = [(nodes[tid], rel) for tid, rel in protected_by_edges if tid in nodes]
    blocking_prot_nodes: list[Any] = []
    detect_only_prot_nodes: list[Any] = []
    for pnode, prel in prot_entries:
        if pnode.type_key in _WAF_PROVIDER_TYPES and node.type_key not in _HTTP_WAF_TARGET_TYPES:
            continue
        pmode = str((prel.properties or {}).get("inspection_mode") or "").strip().lower()
        if pmode in _BLOCKING_INSPECTION_MODES:
            blocking_prot_nodes.append(pnode)
        elif pmode in _DETECT_ONLY_MODES:
            detect_only_prot_nodes.append(pnode)

    inline_waf_blocking = (
        p.get("waf_protected") is True
        and (is_legacy_heuristic or node.type_key in _HTTP_WAF_TARGET_TYPES)
    )
    prot_targets = [pn.name for pn in blocking_prot_nodes]
    has_waf_or_fw = inline_waf_blocking or bool(prot_targets)
    is_isolated_internal = (
        is_entry
        and attack_profile != "supply_chain_insider"
        and p.get("exposed_public") is False
        and p.get("network_zone") in ("app_internal", "data_restricted", "management")
    )
    dos_blocked = is_isolated_internal or (
        bool(prot_targets) and attack_profile != "supply_chain_insider"
    )

    if not used_cves:
        defenses.append("Brak dopasowanych podatności CVE dla tego komponentu")
    if not used_mis:
        defenses.append("Brak krytycznych luk konfiguracyjnych")
    if is_isolated_internal:
        defenses.append(f"Brak ekspozycji publicznej (strefa wewnętrzna: {p.get('network_zone')})")
    if has_waf_or_fw and attack_profile != "supply_chain_insider":
        if prot_targets:
            defenses.append(f"Aktywna ochrona WAF / Firewall (PROTECTED_BY: {', '.join(prot_targets)})")
        else:
            defenses.append("Aktywna ochrona WAF / IPS (waf_protected=true)")
    elif detect_only_prot_nodes:
        defenses.append("WAF w trybie detect_only (tylko detekcja, bez blokowania ruchu)")

    has_critical_mis = any(m.get("severity") == "CRITICAL" for m in used_mis)
    has_auth_bypass_mis = any("auth_bypass" in (m.get("impact_types") or []) for m in used_mis)
    mfa_applies = p.get("mfa_enabled") is True and (
        is_legacy_heuristic
        or best_unauth_rce_score == 0.0
        or attack_profile == "supply_chain_insider"
    )
    if mfa_applies:
        defenses.append("Włączone uwierzytelnianie MFA")
    if p.get("auth_required") is True:
        defenses.append("Wymagane uwierzytelnianie (auth_required=true)")
    if p.get("tls_enabled") is True:
        defenses.append("Szyfrowanie transmisji TLS")
    if p.get("patch_level") == "up_to_date":
        defenses.append("Aktualne łatki bezpieczeństwa (patch_level=up_to_date)")

    if not is_legacy_heuristic:
        eff_other_cve = best_other_cve_score
        eff_mis = mis_score
        if p.get("mfa_enabled") is True and attack_profile != "supply_chain_insider":
            eff_other_cve *= 0.72
            eff_mis *= 0.72
        eff_cve = max(best_unauth_rce_score, eff_other_cve)
        if used_cves and used_mis:
            raw_prob = min(0.94, max(eff_cve, eff_mis) + 0.05)
        else:
            raw_prob = max(eff_cve, eff_mis)
    else:
        raw_prob = min(0.96, best_cve_score + mis_score)

    if not has_exploit_vector:
        if is_entry and attack_profile == "supply_chain_insider":
            raw_prob = 0.72
            has_exploit_vector = True
        elif not is_legacy_heuristic:
            raw_prob = 0.0
        elif is_entry:
            raw_prob = 0.10 if attacker_skill in ("high", "nation_state") else 0.05
        else:
            raw_prob = 0.24 if attacker_skill in ("high", "nation_state") else 0.14

    if is_isolated_internal:
        raw_prob *= 0.35
    if has_waf_or_fw and attack_profile != "supply_chain_insider":
        raw_prob *= 0.52 if is_entry else 0.65
    if p.get("mfa_enabled") is True and (
        is_legacy_heuristic or attack_profile == "supply_chain_insider"
    ):
        raw_prob *= 0.72
    if p.get("auth_required") is True and not used_cves and not has_auth_bypass_mis:
        raw_prob *= 0.75
    if p.get("tls_enabled") is True and not used_cves and not has_critical_mis:
        raw_prob *= 0.85
    if p.get("patch_level") == "up_to_date" and not used_cves and not has_critical_mis:
        raw_prob *= 0.55

    if not is_legacy_heuristic and not has_exploit_vector:
        return 0.0, used_cves, used_mis, defenses, False, dos_candidates, dos_blocked, detect_only_prot_nodes, det_only_skipped

    final_prob = round(min(0.97, max(0.02, raw_prob * skill_mult)), 3)
    return (
        final_prob,
        used_cves,
        used_mis,
        defenses,
        has_exploit_vector,
        dos_candidates,
        dos_blocked,
        detect_only_prot_nodes,
        det_only_skipped,
    )


def evaluate_lateral_edge_trust(
    *,
    edge: Any,
    target_node: Any,
    attack_profile: str,
    is_legacy_heuristic: bool,
) -> tuple[float, list[str]]:
    """Pure lateral-movement edge trust factor & active edge defense evaluator shared across attack engines."""
    trust_factor = (
        0.86
        if edge.type_key in ("WRITES_TO", "READS_FROM", "READS_WRITES", "REQUIRES", "ROUTES_TO", "CALLS_API")
        else 0.72
    )
    if target_node.properties.get("auth_required") is False:
        trust_factor = 0.96
    elif target_node.properties.get("tls_enabled") is False:
        trust_factor = min(0.94, trust_factor + 0.08)

    edge_defenses: list[str] = []
    enc = edge.properties.get("encryption_in_transit")
    auth_m = edge.properties.get("auth_mechanism")
    if enc == "mtls" or auth_m == "mtls_cert":
        trust_factor *= 0.62
        edge_defenses.append("mTLS na połączeniu")
    elif enc == "none":
        trust_factor = min(0.97, trust_factor + 0.08)
    if auth_m == "none":
        trust_factor = min(0.97, trust_factor + 0.08)
    elif auth_m in ("jwt_oauth2", "kerberos", "iam_role"):
        trust_factor *= 0.84
        edge_defenses.append(f"Uwierzytelnianie {auth_m} na połączeniu")
    if edge.properties.get("access_scope") == "read_only" and attack_profile == "ransomware":
        trust_factor *= 0.68
        edge_defenses.append("Dostęp read-only ogranicza szyfrowanie danych")

    raw_fns = edge.properties.get("functions")
    if isinstance(raw_fns, list):
        for fn in raw_fns:
            if not isinstance(fn, dict) or fn.get("enabled") is False:
                continue
            fkey = str(fn.get("key") or "")
            fparams = fn.get("params") if isinstance(fn.get("params"), dict) else {}
            if fkey == "mtls_enforcer":
                trust_factor *= 0.60
                edge_defenses.append("Funkcja połączenia: Wymuszenie mTLS")
            elif fkey == "jwt_validator":
                trust_factor *= 0.78
                edge_defenses.append("Funkcja połączenia: Weryfikacja JWT / OAuth2")
            elif fkey == "network_policy_egress":
                trust_factor *= 0.68 if fparams.get("default_deny", True) else 0.85
                edge_defenses.append("Funkcja połączenia: NetworkPolicy Zero-Trust")
            elif fkey == "owasp_waf_filter":
                waf_mode = str(fparams.get("mode", "block")).strip().lower()
                if waf_mode in _BLOCKING_INSPECTION_MODES and (
                    is_legacy_heuristic or target_node.type_key in _HTTP_WAF_TARGET_TYPES
                ):
                    trust_factor *= 0.58
                    edge_defenses.append("Funkcja połączenia: Filtr OWASP CRS (blokowanie)")
            elif fkey == "mfa_step_up":
                trust_factor *= 0.66
                edge_defenses.append("Funkcja połączenia: Wymuszenie MFA")
            elif fkey == "rate_limiter":
                trust_factor *= 0.90
                edge_defenses.append("Funkcja połączenia: Rate Limiting")
            elif fkey == "schema_validator":
                trust_factor *= 0.88
                edge_defenses.append("Funkcja połączenia: Walidacja schematu / filtr payloadu")

    return round(max(0.12, min(0.97, trust_factor)), 3), edge_defenses


def _build_behavioral_actor_attack_context(actor_def: dict[str, Any]) -> dict[str, Any]:
    """Build deterministic, read-only adversarial context from a BAS ActorDefinition (ADR-016 Phase 4)."""
    archetype = str(actor_def.get("archetype") or "human")
    spec = actor_def.get("archetype_spec") if isinstance(actor_def.get("archetype_spec"), dict) else {}
    if not spec and isinstance(actor_def.get("spec"), dict):
        spec = actor_def["spec"]
    default_instances = int(actor_def.get("default_instance_count") or 1)
    if archetype == "bot":
        max_retries = int(spec.get("max_retries") or 0)
        cb = spec.get("circuit_breaker") if isinstance(spec.get("circuit_breaker"), dict) else {}
        cb_enabled = bool(spec.get("circuit_breaker_enabled", cb.get("enabled", False)))
        persistence_factor = round(1.0 + min(0.55, max_retries * 0.08 + (0.0 if cb_enabled else 0.15)), 2)
        behavior_note = (
            f"Zautomatyzowany bot ({default_instances} inst., max_retries={max_retries}, "
            f"circuit_breaker={'ON' if cb_enabled else 'OFF'}) — deterministyczny profil próbkowania i ponowień."
        )
    elif archetype == "ai_agent":
        max_turns = int(spec.get("max_turns_per_task") or spec.get("max_tool_calls_per_task") or 6)
        token_budget = int(spec.get("max_total_tokens_per_task") or spec.get("token_budget_per_task") or 64000)
        persistence_factor = round(1.0 + min(0.65, max_turns * 0.04), 2)
        behavior_note = (
            f"Autonomiczny agent AI ({default_instances} inst., limit {max_turns} tur/zadanie, "
            f"budżet {token_budget} tokenów/zadanie) — ryzyko zautomatyzowanego łańcuchowania narzędzi i rekonesansu."
        )
    else:
        dims = spec.get("dimensions") if isinstance(spec.get("dimensions"), dict) else {}
        traits = spec.get("traits") if isinstance(spec.get("traits"), dict) else {}
        savviness = float(dims.get("technical_skill", traits.get("tech_savviness", 0.5)))
        persistence_factor = round(0.9 + min(0.5, savviness * 0.4), 2)
        behavior_note = (
            f"Aktor ludzki ({default_instances} inst., technical_skill={savviness:.2f}) — "
            "adaptacyjne działania operatora / przeciwnika bez eskalacji uprawnień ActorCapabilities."
        )
    return {
        "actor_id": str(actor_def["id"]),
        "actor_key": str(actor_def["key"]),
        "name": str(actor_def["name"]),
        "name_pl": str(actor_def.get("name_pl") or actor_def["name"]),
        "archetype": archetype,
        "role_tag": str(actor_def.get("role_tag") or ""),
        "scope": str(actor_def.get("scope") or "builtin"),
        "default_instance_count": default_instances,
        "persistence_factor": persistence_factor,
        "capabilities_respected": True,
        "behavior_note": behavior_note,
    }


def _evaluate_memory_poisoning_vector(
    *,
    nodes: dict[str, Any],
    types: dict[tuple[str, int], Any],
    compromised_ids: list[str],
    poisoned_ratio: float,
    explicit_target_ids: list[str],
) -> dict[str, Any]:
    """Evaluate AI Shared Memory Poisoning vector using BAS Phase 3 SharedMemoryRuntime (deterministic, zero mutation)."""
    from app.domain.sim_engine.behavioral.mas import (
        MemoryPoisoningWindow,
        SharedMemoryRuntime,
        SharedMemorySpec,
    )
    from app.domain.sim_engine.playground.prng import DeterministicPRNG

    memory_type_markers = (
        "redis",
        "postgres",
        "mongo",
        "elastic",
        "qdrant",
        "milvus",
        "weaviate",
        "chroma",
        "vector",
        "cache",
        "memory",
        "llm",
        "ai",
        "mysql",
        "mariadb",
    )
    targeted = [cid for cid in explicit_target_ids if cid in nodes]
    selection_mode = "explicit"
    if not targeted:
        selection_mode = "auto_memory_and_storage"
        for cid, node in nodes.items():
            ctype = types.get((node.type_key, node.type_version))
            cat = (ctype.category if ctype else "").lower()
            tk = node.type_key.lower()
            if cat in ("database", "cache", "storage", "ai") or any(m in tk for m in memory_type_markers):
                targeted.append(cid)
    if not targeted and compromised_ids:
        selection_mode = "compromised_fallback"
        targeted = list(compromised_ids[:4])

    targeted = sorted(dict.fromkeys(targeted))
    target_names = [nodes[cid].name for cid in targeted if cid in nodes]

    ratio = max(0.0, min(1.0, float(poisoned_ratio)))
    if not targeted or ratio <= 0.0:
        return {
            "enabled": True,
            "vector": "memory_poisoning",
            "selection_mode": selection_mode,
            "poisoned_ratio": round(ratio, 4),
            "targeted_component_ids": targeted,
            "targeted_component_names": target_names,
            "total_evaluated_reads": 0,
            "poisoned_reads": 0,
            "estimated_bad_decision_rate_pct": 0.0,
            "estimated_replan_amplification": 1.0,
            "severity": "LOW",
            "mitigation_recommendations": [
                "Brak aktywnego zatrucia pamięci (poisoned_ratio=0 lub brak wskazanych komponentów pamięci/magazynu)."
            ],
        }

    sm_spec = SharedMemorySpec(
        id="attack_sim_memory_poisoning",
        backing_component_uid=targeted[0],
        memory_kind="vector_rag",
        ttl_sec=60.0,
        poisoning_windows=(MemoryPoisoningWindow(start_sec=0.0, end_sec=30.0, poisoned_ratio=ratio),),
    )
    runtime = SharedMemoryRuntime(sm_spec)
    rng = DeterministicPRNG(seed=42)
    reads_per_tick = max(10, min(50, len(targeted) * 12))
    for tick in range(30):
        runtime.update_poisoning(float(tick), 1.0)
        runtime.access_batch(reads_per_tick, backing_latency_ms=25.0, rng=rng)

    sm_summary = runtime.summary()
    bad_rate_pct = round(sm_summary.poisoned_reads / max(1, sm_summary.total_reads) * 100.0, 2)
    replan_amp = round(1.0 + (bad_rate_pct / 100.0) * 2.5, 2)
    severity = "CRITICAL" if ratio >= 0.30 else ("HIGH" if ratio >= 0.15 else "MEDIUM")
    return {
        "enabled": True,
        "vector": "memory_poisoning",
        "selection_mode": selection_mode,
        "poisoned_ratio": round(ratio, 4),
        "targeted_component_ids": targeted,
        "targeted_component_names": target_names,
        "total_evaluated_reads": sm_summary.total_reads,
        "poisoned_reads": sm_summary.poisoned_reads,
        "estimated_bad_decision_rate_pct": bad_rate_pct,
        "estimated_replan_amplification": replan_amp,
        "severity": severity,
        "mitigation_recommendations": [
            "Ogranicz TTL wpisów wspólnej pamięci AI (Vector RAG / KV) i włącz weryfikację pochodzenia (provenance signing).",
            "Rozdziel uprawnienia zapisu (write-scope isolation) pomiędzy agentami AI a niezweryfikowanymi wejściami zewnętrznymi.",
            "Wdróż bramki walidacji i Circuit Breaker dla pętli replanningu agentów po anomaliach odczytu z pamięci.",
        ],
    }


def simulate_attack(
    db: Session,
    req: AttackSimulationRequest,
    *,
    adversarial_actor: dict[str, Any] | None = None,
) -> dict:
    types = validate_model(db, req.model)
    nodes = {n.id: n for n in req.model.components}
    sim_mode = getattr(req, "simulation_mode", "deterministic")
    is_legacy_heuristic = sim_mode == "legacy_heuristic"
    semantics_meta = {
        "mode": sim_mode,
        "classification": "HEURISTIC / UNVALIDATED" if is_legacy_heuristic else "DETERMINISTIC_FORMAL",
        "cvss_used_as_probability": is_legacy_heuristic,
        "compromise_floor_eliminated": not is_legacy_heuristic,
        "dos_separated_from_compromise": not is_legacy_heuristic,
        "heuristic_warning": (
            "HEURISTIC / UNVALIDATED legacy CVSS-based scoring mode enabled explicitly."
            if is_legacy_heuristic
            else None
        ),
    }
    resolved_adv_actor = adversarial_actor
    if resolved_adv_actor is None and req.adversarial_actor_id:
        from app.domain.behavioral_libraries import get_builtin_actor

        resolved_adv_actor = get_builtin_actor(req.adversarial_actor_id)
    behavioral_actor_ctx = (
        _build_behavioral_actor_attack_context(resolved_adv_actor) if resolved_adv_actor is not None else None
    )

    if not nodes:
        empty_res: dict[str, Any] = {
            "outcome": "blocked",
            "outcome_label": "Brak celów w modelu",
            "attack_profile": req.attack_profile,
            "attack_profile_label": PROFILE_META[req.attack_profile]["label"],
            "attacker_skill": req.attacker_skill,
            "simulation_semantics": semantics_meta,
            "methodology": {
                "scope": "global_propagation",
                "algorithm_name": "Multi-Source Priority-Queue Propagation (Dijkstra-style)",
                "simulation_mode": sim_mode,
                "classification": semantics_meta["classification"],
                "methodology_version": "2.0.0",
                "max_hops": req.max_hops,
                "entry_selection_mode": "empty_model",
                "entry_threshold": ENTRY_BREACH_THRESHOLD[req.attacker_skill],
                "lateral_threshold": LATERAL_BREACH_THRESHOLD[req.attacker_skill],
                "cost_model_key": req.cost_model,
                "score_semantics": "heuristic_score" if is_legacy_heuristic else "modelled_score",
                "is_calibrated_probability": False,
                "kill_chain_order_note": (
                    "Reconstructed from final propagation results (blocked entries, then compromised nodes ordered by hop depth and modelled score, then blocked lateral attempts); not a real-time chronological timeline."
                ),
            },
            "availability_impacts": [],
            "detection_only_skipped": [],
            "summary": {
                "entry_count": 0,
                "breached_entry_count": 0,
                "blocked_entry_count": 0,
                "blocked_attempts_count": 0,
                "compromised_count": 0,
                "disrupted_business_count": 0,
                "total_exposed_records": 0,
                "overall_success_probability": 0.0,
                "effective_detection_hours": 0.0,
                "effective_outage_hours": 0.0,
            },
            "entry_points": [],
            "blocked_attempts": [],
            "financial_impact": {
                "downtime_loss_pln": 0.0,
                "sla_penalty_pln": 0.0,
                "data_breach_cost_pln": 0.0,
                "legal_penalty_expected_pln": 0.0,
                "legal_penalty_max_pln": 0.0,
                "incident_response_cost_pln": 0.0,
                "replacement_cost_pln": 0.0,
                "reputational_loss_pln": 0.0,
                "ransom_risk_pln": 0.0,
                "total_expected_loss_pln": 0.0,
                "total_min_loss_pln": 0.0,
                "total_worst_case_loss_pln": 0.0,
            },
            "kill_chain": [],
            "compromised_components": [],
            "data_breaches": [],
            "legal_penalties": {"total_expected_pln": 0.0, "total_max_pln": 0.0, "regimes": [], "obligations": []},
            "cost_ledger": [],
            "recommendations": [],
            "graph_overlay": {
                "entry_ids": [],
                "breached_entry_ids": [],
                "blocked_entry_ids": [],
                "compromised_ids": [],
                "defended_ids": [],
                "data_breach_ids": [],
                "disrupted_ids": [],
                "attack_edge_ids": [],
                "blocked_edge_ids": [],
            },
        }
        if behavioral_actor_ctx is not None:
            empty_res["behavioral_actor_context"] = behavioral_actor_ctx
        if req.include_memory_poisoning:
            empty_res["memory_poisoning_impact"] = _evaluate_memory_poisoning_vector(
                nodes=nodes,
                types=types,
                compromised_ids=[],
                poisoned_ratio=req.memory_poisoning_ratio,
                explicit_target_ids=req.memory_target_component_ids,
            )
        return empty_res

    scan = match_model_vulnerabilities(db, req.model)
    selected_cve_set = {c.strip().upper() for c in req.selected_cve_ids} if req.selected_cve_ids else None

    cves_by_node: dict[str, list[dict]] = {}
    for cm in scan["components"]:
        matched = cm["vulnerabilities"]
        if selected_cve_set is not None:
            matched = [v for v in matched if v["cve_id"] in selected_cve_set]
        cves_by_node[cm["component_id"]] = matched

    misconfigs_by_node: dict[str, list[dict]] = defaultdict(list)
    if req.include_misconfigurations:
        for m in scan["misconfigurations"]:
            misconfigs_by_node[m["component_id"]].append(m)

    # Relationships lookup
    protected_by: dict[str, list[tuple[str, Any]]] = defaultdict(list)
    monitored_ids: set[str] = set()
    backed_up_by: dict[str, list[str]] = defaultdict(list)
    host_of: dict[str, str] = {}
    hosted_children: dict[str, list[str]] = defaultdict(list)
    parent_children: dict[str, list[str]] = defaultdict(list)
    outgoing_edges: dict[str, list] = defaultdict(list)
    incoming_edges: dict[str, list] = defaultdict(list)
    edges_by_id: dict[str, Any] = {}

    for n in req.model.components:
        if n.parent_id and n.parent_id in nodes:
            parent_children[n.parent_id].append(n.id)
        if n.properties.get("monitoring_enabled") is True:
            monitored_ids.add(n.id)

    for e in req.model.relationships:
        edges_by_id[e.id] = e
        outgoing_edges[e.source].append(e)
        incoming_edges[e.target].append(e)
        if e.type_key == "PROTECTED_BY":
            protected_by[e.source].append((e.target, e))
        elif e.type_key == "MONITORED_BY":
            monitored_ids.add(e.source)
        elif e.type_key == "BACKED_UP_BY":
            backed_up_by[e.source].append(e.target)
        elif e.type_key == "HOSTED_ON":
            host_of[e.source] = e.target
            hosted_children[e.target].append(e.source)

    entry_threshold = ENTRY_BREACH_THRESHOLD[req.attacker_skill]
    lateral_threshold = LATERAL_BREACH_THRESHOLD[req.attacker_skill]
    profile_info = PROFILE_META[req.attack_profile]

    # Determine starting / entry points
    entry_selection_mode = "manual"
    if req.entry_component_ids:
        entry_ids = [cid for cid in req.entry_component_ids if cid in nodes]
    else:
        entry_selection_mode = "auto_exposed"
        edge_types = {"caddy", "nginx", "haproxy", "load_balancer", "waf", "firewall", "vpn", "frontend", "react"}
        entry_ids = [
            n.id
            for n in nodes.values()
            if n.properties.get("exposed_public") is True
            or n.properties.get("network_zone") == "public_dmz"
        ]
        if not entry_ids:
            entry_selection_mode = "auto_edge"
            entry_ids = [n.id for n in nodes.values() if n.type_key in edge_types]
        if not entry_ids:
            entry_selection_mode = "auto_highest_risk"
            ranked = sorted(
                nodes.keys(),
                key=lambda cid: (
                    len(cves_by_node.get(cid, ())) * 2.0
                    + len(misconfigs_by_node.get(cid, ())) * 1.5
                ),
                reverse=True,
            )
            entry_ids = ranked[:1]

    availability_impacts_by_node: dict[str, list[dict]] = defaultdict(list)
    detection_only_skipped: list[dict] = []
    seen_detection_only: set[tuple[str, str]] = set()
    seen_dos_impacts: set[tuple[str, str]] = set()

    def _commit_dos_impacts(cid: str, candidates_dos: list[dict]) -> None:
        for item in candidates_dos:
            dos_key = (cid, str(item["cve_id"]))
            if dos_key not in seen_dos_impacts:
                seen_dos_impacts.add(dos_key)
                availability_impacts_by_node[cid].append(item)

    def _has_blocking_prot_edge(cid: str) -> bool:
        node = nodes[cid]
        for tid, prel in protected_by.get(cid, ()):
            pnode = nodes.get(tid)
            if pnode is None:
                continue
            if pnode.type_key in _WAF_PROVIDER_TYPES and node.type_key not in _HTTP_WAF_TARGET_TYPES:
                continue
            pmode = str((prel.properties or {}).get("inspection_mode") or "").strip().lower()
            if pmode in _BLOCKING_INSPECTION_MODES:
                return True
        return False

    def evaluate_node_defense(
        cid: str, is_entry: bool
    ) -> tuple[float, list[dict], list[dict], list[str], bool, list[dict], bool]:
        (
            final_prob,
            used_cves,
            used_mis,
            defenses,
            has_vector,
            dos_cands,
            dos_blocked,
            detect_only_prot_nodes,
            det_only_skipped,
        ) = evaluate_component_attack_defense(
            node=nodes[cid],
            nodes=nodes,
            cves=cves_by_node.get(cid, []),
            misconfigs=misconfigs_by_node.get(cid, []),
            protected_by_edges=protected_by.get(cid, []),
            is_entry=is_entry,
            attack_profile=req.attack_profile,
            attacker_skill=req.attacker_skill,
            is_legacy_heuristic=is_legacy_heuristic,
        )
        if detect_only_prot_nodes:
            monitored_ids.add(cid)
        for skipped in det_only_skipped:
            det_key = (cid, str(skipped["cve_id"]))
            if det_key not in seen_detection_only:
                seen_detection_only.add(det_key)
                detection_only_skipped.append(skipped)
        return final_prob, used_cves, used_mis, defenses, has_vector, dos_cands, dos_blocked

    # Evaluate entry points first: distinguish BREACHED vs BLOCKED
    best_prob: dict[str, float] = {}
    hop_depth: dict[str, int] = {}
    compromise_info: dict[str, dict] = {}
    compromise_used_cves: dict[str, list[dict]] = {}
    entry_points_report: list[dict] = []
    blocked_attempts: list[dict] = []
    blocked_edge_ids: set[str] = set()
    defended_ids: set[str] = set()
    breached_entry_ids: list[str] = []
    blocked_entry_ids: list[str] = []
    pq: list[tuple[float, int, str]] = []

    for eid in entry_ids:
        prob, used_cves, used_mis, defenses, has_vector, dos_cands, dos_blocked = evaluate_node_defense(
            eid, is_entry=True
        )
        if dos_cands and not dos_blocked:
            _commit_dos_impacts(eid, dos_cands)
        breached = prob >= entry_threshold and (has_vector or req.attack_profile == "supply_chain_insider")

        via_cves = [v["cve_id"] for v in used_cves]
        via_mis = [m["code"] for m in used_mis]
        via_parts = via_cves[:2] + via_mis[:2]

        if breached:
            breached_entry_ids.append(eid)
            best_prob[eid] = prob
            hop_depth[eid] = 0
            compromise_used_cves[eid] = list(used_cves)
            technique = (
                "Dostęp wewnętrzny / Supply Chain"
                if req.attack_profile == "supply_chain_insider"
                else ("Eksploatacja podatności CVE" if used_cves else "Wykorzystanie niezabezpieczonego fragmentu")
            )
            expl = (
                f"Punkt startowy {nodes[eid].name} został przełamany"
                + (f" poprzez {', '.join(via_parts)}" if via_parts else " (dostęp wewnętrzny)")
                + f" (skuteczność {int(round(prob * 100))}% ≥ próg {int(round(entry_threshold * 100))}%)."
            )
            compromise_info[eid] = {
                "stage": "Initial Access",
                "source_id": None,
                "edge_id": None,
                "edge_type": "INTERNET_ENTRY",
                "technique": technique,
                "via_cves": via_cves,
                "via_misconfigs": via_mis,
                "defenses": defenses,
                "explanation": expl,
            }
            entry_points_report.append(
                {
                    "component_id": eid,
                    "component_name": nodes[eid].name,
                    "type_key": nodes[eid].type_key,
                    "selection_mode": entry_selection_mode,
                    "status": "breached",
                    "probability": prob,
                    "threshold": entry_threshold,
                    "via_cves": via_cves,
                    "via_misconfigs": via_mis,
                    "blocked_by": [],
                    "explanation": expl,
                }
            )
            heapq.heappush(pq, (-prob, 0, eid))
        else:
            blocked_entry_ids.append(eid)
            defended_ids.add(eid)
            block_reasons = defenses[:4] if defenses else [
                f"Prawdopodobieństwo przełamania ({int(round(prob * 100))}%) poniżej progu skuteczności ({int(round(entry_threshold * 100))}%)"
            ]
            expl = (
                f"Próba wejścia na punkt startowy {nodes[eid].name} została ZABLOKOWANA "
                f"(szansa {int(round(prob * 100))}% < próg {int(round(entry_threshold * 100))}%). "
                f"Zadziałały zabezpieczenia: {'; '.join(block_reasons)}."
            )
            entry_points_report.append(
                {
                    "component_id": eid,
                    "component_name": nodes[eid].name,
                    "type_key": nodes[eid].type_key,
                    "selection_mode": entry_selection_mode,
                    "status": "blocked",
                    "probability": prob,
                    "threshold": entry_threshold,
                    "via_cves": via_cves,
                    "via_misconfigs": via_mis,
                    "blocked_by": block_reasons,
                    "explanation": expl,
                }
            )
            blocked_attempts.append(
                {
                    "stage": "Initial Access (Zablokowano)",
                    "source_id": None,
                    "source_name": "Internet / Atakujący",
                    "target_id": eid,
                    "target_name": nodes[eid].name,
                    "edge_id": None,
                    "edge_type": "INTERNET_ENTRY",
                    "probability": prob,
                    "threshold": entry_threshold,
                    "blocked_by": block_reasons,
                    "explanation": expl,
                }
            )

    attack_edge_ids: set[str] = set()
    recorded_blocked_pairs: set[tuple[str, str]] = set()

    # Dijkstra-style propagation from breached entry points
    while pq:
        neg_p, depth, cur_id = heapq.heappop(pq)
        cur_p = -neg_p
        if cur_p < best_prob.get(cur_id, 0.0) - 1e-9:
            continue
        if depth >= req.max_hops:
            continue

        cur_cves = (
            compromise_used_cves.get(cur_id, [])
            if not is_legacy_heuristic
            else cves_by_node.get(cur_id, [])
        )
        cur_has_rce = any(
            any(imp in ("rce", "privilege_escalation") for imp in v.get("impact_types", []))
            for v in cur_cves
        ) or nodes[cur_id].properties.get("patch_level") == "eol"

        candidates: list[tuple[str, str | None, str, float, str, str, list[str]]] = []
        lateral_event_class = (
            EventClass.RANSOMWARE_PROPAGATION
            if req.attack_profile == "ransomware"
            else EventClass.LATERAL_MOVEMENT
        )
        for e in outgoing_edges.get(cur_id, ()):
            if e.type_key in LATERAL_EDGE_TYPES:
                edge_dec = evaluate_edge_propagation(e.type_key, lateral_event_class, e.properties)
                if edge_dec.outcome in (PropagationOutcome.BLOCKED, PropagationOutcome.DOES_NOT_PROPAGATE):
                    continue
                tgt = nodes[e.target]
                trust_factor, edge_defenses = evaluate_lateral_edge_trust(
                    edge=e,
                    target_node=tgt,
                    attack_profile=req.attack_profile,
                    is_legacy_heuristic=is_legacy_heuristic,
                )
                candidates.append(
                    (
                        e.target,
                        e.id,
                        e.type_key,
                        trust_factor,
                        "Lateral Movement",
                        f"Ruch boczny z {nodes[cur_id].name} do {tgt.name} po relacji {e.type_key}",
                        edge_defenses,
                    )
                )

        for child_id in hosted_children.get(cur_id, ()):
            rel = next((e for e in incoming_edges.get(cur_id, ()) if e.source == child_id and e.type_key == "HOSTED_ON"), None)
            candidates.append(
                (
                    child_id,
                    rel.id if rel else None,
                    "HOST_TAKEOVER",
                    0.96,
                    "Execution / Host Takeover",
                    f"Przejęcie hosta {nodes[cur_id].name} daje kontrolę nad usługą {nodes[child_id].name}",
                    [],
                )
            )

        # Downward hierarchical takeover: compromising parent gives access to its internal blueprint resources
        for child_id in parent_children.get(cur_id, ()):
            candidates.append(
                (
                    child_id,
                    None,
                    "INTERNAL_CONTAINMENT",
                    0.94,
                    "Collection / Internal Resource Access",
                    f"Przejęcie komponentu nadrzędnego {nodes[cur_id].name} daje dostęp do zasobu wewnętrznego {nodes[child_id].name}",
                    [],
                )
            )

        # Upward breakout / privilege escalation from internal resource to parent component
        cur_parent = nodes[cur_id].parent_id
        if cur_parent and cur_parent in nodes:
            cp = nodes[cur_id].properties
            has_breakout_vec = (
                cp.get("privileged") is True
                or cp.get("host_network") is True
                or cp.get("superuser") is True
                or cur_has_rce
                or req.attacker_skill in ("high", "nation_state")
            )
            if has_breakout_vec:
                up_factor = 0.88 if (cp.get("privileged") is True or cp.get("superuser") is True) else (0.72 if cur_has_rce else 0.45)
                up_defenses: list[str] = []
                if cp.get("run_as_non_root") is True:
                    up_factor *= 0.72
                    up_defenses.append("Izolacja non-root w zasobie wewnętrznym")
                if cp.get("read_only_root_fs") is True:
                    up_factor *= 0.85
                    up_defenses.append("Read-only root filesystem")
                if cp.get("strict_isolation") is True or cp.get("network_policy_enabled") is True:
                    up_factor *= 0.75
                    up_defenses.append("Ścisła izolacja przestrzeni / NetworkPolicy")
                candidates.append(
                    (
                        cur_parent,
                        None,
                        "INTERNAL_ESCALATION",
                        round(max(0.15, min(0.95, up_factor)), 3),
                        "Privilege Escalation (Internal → Parent)",
                        f"Eskalacja z zasobu wewnętrznego {nodes[cur_id].name} na komponent nadrzędny {nodes[cur_parent].name}",
                        up_defenses,
                    )
                )

        # Supply-chain / reverse poisoning from compromised artifact repos or queues to consumers pulling from them
        cur_domain = get_blueprint_domain(types.get((nodes[cur_id].type_key, nodes[cur_id].type_version)))
        if cur_domain in ("artifactory", "rabbitmq") or req.attack_profile == "supply_chain_insider":
            for e in incoming_edges.get(cur_id, ()):
                if e.type_key in ("REQUIRES", "READS_FROM", "READS_WRITES", "ROUTES_TO"):
                    consumer = nodes[e.source]
                    sc_factor = 0.82 if cur_domain == "artifactory" else 0.68
                    sc_defenses: list[str] = []
                    if nodes[cur_id].properties.get("xray_scan_enabled") is True:
                        sc_factor *= 0.65
                        sc_defenses.append("Skanowanie Xray/SCA ogranicza zatrucie artefaktów")
                    if nodes[cur_id].properties.get("immutable_releases") is True:
                        sc_factor *= 0.70
                        sc_defenses.append("Niezmienność wydań (Immutable releases)")
                    candidates.append(
                        (
                            e.source,
                            e.id,
                            f"SUPPLY_CHAIN_{e.type_key}",
                            round(max(0.15, min(0.92, sc_factor)), 3),
                            "Supply Chain / Poisoning",
                            f"Zatrucie zasobu {nodes[cur_id].name} propaguje się do konsumenta {consumer.name} (relacja {e.type_key})",
                            sc_defenses,
                        )
                    )

        parent_host = host_of.get(cur_id)
        if parent_host and (cur_has_rce or req.attacker_skill in ("high", "nation_state")):
            rel = next((e for e in outgoing_edges.get(cur_id, ()) if e.target == parent_host and e.type_key == "HOSTED_ON"), None)
            escape_factor = 0.78 if cur_has_rce else 0.42
            host_defenses: list[str] = []
            if rel:
                if rel.properties.get("non_root_runtime") is True:
                    escape_factor *= 0.65
                    host_defenses.append("Uruchamianie bez uprawnień roota na relacji HOSTED_ON")
                if rel.properties.get("isolation_level") in ("vm_hypervisor", "dedicated_baremetal"):
                    escape_factor *= 0.62
                    host_defenses.append(f"Izolacja {rel.properties.get('isolation_level')} na relacji HOSTED_ON")
                for fn in (rel.properties.get("functions") or []) if isinstance(rel.properties.get("functions"), list) else []:
                    if isinstance(fn, dict) and fn.get("enabled") is not False and fn.get("key") == "container_isolation":
                        escape_factor *= 0.65
                        host_defenses.append("Funkcja połączenia: Izolacja zasobów / cgroups")
            candidates.append(
                (
                    parent_host,
                    rel.id if rel else None,
                    "HOST_ESCAPE",
                    round(max(0.10, escape_factor), 3),
                    "Privilege Escalation / Breakout",
                    f"Eskalacja uprawnień / ucieczka z {nodes[cur_id].name} na host {nodes[parent_host].name}",
                    host_defenses,
                )
            )

        for nxt_id, edge_id, edge_type, link_factor, stage, base_expl, edge_defenses in candidates:
            if nxt_id not in nodes:
                continue
            nxt_type = types[(nodes[nxt_id].type_key, nodes[nxt_id].type_version)]
            if nxt_type.category == "Business":
                continue

            is_direct_takeover = edge_type in ("HOST_TAKEOVER", "INTERNAL_CONTAINMENT") or (
                edge_type == "INTERNAL_ESCALATION"
                and (
                    nodes[cur_id].properties.get("privileged") is True
                    or nodes[cur_id].properties.get("superuser") is True
                )
            )
            if is_direct_takeover:
                nxt_prob = round(cur_p * link_factor, 3)
                used_cves, used_mis, defenses = [], [], [*edge_defenses]
                dos_cands_nxt: list[dict] = []
                dos_blocked_nxt = False
            else:
                local_p, used_cves, used_mis, defenses, has_local_vector, dos_cands_nxt, dos_blocked_nxt = (
                    evaluate_node_defense(nxt_id, is_entry=False)
                )
                has_authorized_data_path = False
                edge_obj = edges_by_id.get(edge_id) if edge_id else None
                tgt_defense_mult = 1.0
                if _has_blocking_prot_edge(nxt_id) and req.attack_profile != "supply_chain_insider":
                    tgt_defense_mult *= 0.65
                # Passive internal data resources (tables, schemas, queues, repos) accessed over an already
                # authorized data-flow edge inherit the caller's access unless defended by RLS / column encryption
                if (
                    getattr(nxt_type, "presentation_scope", "main_graph") == "blueprint_only"
                    and nxt_type.resource_role == "logical"
                    and edge_type in ("READS_WRITES", "READS_FROM", "WRITES_TO", "ROUTES_TO", "REQUIRES")
                ):
                    np = nodes[nxt_id].properties
                    data_access_p = 0.96
                    if np.get("row_level_security") is True:
                        data_access_p *= 0.62
                        defenses = [*defenses, "Row-Level Security (RLS) ogranicza zakres odczytu danych"]
                    if np.get("encrypted_columns") is True:
                        data_access_p *= 0.72
                        defenses = [*defenses, "Szyfrowanie kolumn wrażliwych"]
                    local_p = max(local_p, data_access_p)
                    has_authorized_data_path = True
                elif (
                    edge_obj is not None
                    and edge_obj.properties.get("auth_mechanism") == "none"
                    and edge_type in ("READS_WRITES", "READS_FROM", "WRITES_TO", "ROUTES_TO", "REQUIRES", "CALLS_API")
                ):
                    unauth_base = 0.78 * tgt_defense_mult
                    if nodes[nxt_id].properties.get("auth_required") is True:
                        unauth_base *= 0.75
                    local_p = max(local_p, round(unauth_base, 3))
                    has_authorized_data_path = True
                elif edge_type.startswith("SUPPLY_CHAIN_"):
                    sc_base = 0.80 * tgt_defense_mult
                    local_p = max(local_p, round(sc_base, 3))
                    has_authorized_data_path = True
                defenses = [*edge_defenses, *defenses]
                if not is_legacy_heuristic:
                    if not has_local_vector and not has_authorized_data_path:
                        # Hardened target without exploit vector or unauthenticated access path is blocked (no 0.40 floor).
                        nxt_prob = 0.0
                    else:
                        step_factor = min(0.95, link_factor * local_p)
                        nxt_prob = round(cur_p * step_factor, 3)
                else:
                    step_factor = min(0.95, link_factor * (0.40 + 0.60 * local_p))
                    nxt_prob = round(cur_p * step_factor, 3)

            if nxt_prob >= lateral_threshold and nxt_prob > best_prob.get(nxt_id, 0.0) + 0.01:
                if dos_cands_nxt and not dos_blocked_nxt:
                    _commit_dos_impacts(nxt_id, dos_cands_nxt)
                best_prob[nxt_id] = nxt_prob
                hop_depth[nxt_id] = depth + 1
                compromise_used_cves[nxt_id] = list(used_cves)
                defended_ids.discard(nxt_id)
                if edge_id:
                    attack_edge_ids.add(edge_id)
                    blocked_edge_ids.discard(edge_id)
                via_parts = [v["cve_id"] for v in used_cves[:2]] + [m["code"] for m in used_mis[:2]]
                compromise_info[nxt_id] = {
                    "stage": stage,
                    "source_id": cur_id,
                    "edge_id": edge_id,
                    "edge_type": edge_type,
                    "technique": edge_type.replace("_", " ").title(),
                    "via_cves": [v["cve_id"] for v in used_cves],
                    "via_misconfigs": [m["code"] for m in used_mis],
                    "defenses": defenses,
                    "explanation": base_expl + (f" (wykorzystano: {', '.join(via_parts)})" if via_parts else ""),
                }
                heapq.heappush(pq, (-nxt_prob, depth + 1, nxt_id))
            elif nxt_id not in best_prob and (cur_id, nxt_id) not in recorded_blocked_pairs:
                recorded_blocked_pairs.add((cur_id, nxt_id))
                defended_ids.add(nxt_id)
                if edge_id:
                    blocked_edge_ids.add(edge_id)
                block_reasons = defenses[:3] if defenses else ["Niska podatność celu na ruch boczny"]
                blocked_attempts.append(
                    {
                        "stage": f"{stage} (Zablokowano)",
                        "source_id": cur_id,
                        "source_name": nodes[cur_id].name,
                        "target_id": nxt_id,
                        "target_name": nodes[nxt_id].name,
                        "edge_id": edge_id,
                        "edge_type": edge_type,
                        "probability": nxt_prob,
                        "threshold": lateral_threshold,
                        "blocked_by": block_reasons,
                        "explanation": (
                            f"Próba przejścia z {nodes[cur_id].name} do {nodes[nxt_id].name} ({edge_type}) "
                            f"została ZABLOKOWANA ({int(round(nxt_prob * 100))}% < {int(round(lateral_threshold * 100))}%). "
                            f"Obrona: {'; '.join(block_reasons)}."
                        ),
                    }
                )

    compromised_ids = sorted(best_prob.keys(), key=lambda cid: (hop_depth[cid], -best_prob[cid], nodes[cid].name))

    # Build ordered Kill Chain (including both breached steps and blocked attempts!)
    kill_chain: list[dict] = []
    step_no = 1
    # First list blocked entry points so user sees every starting point immediately
    for ba in blocked_attempts:
        if ba["source_id"] is None:
            kill_chain.append(
                {
                    "step": step_no,
                    "outcome": "blocked",
                    "stage": ba["stage"],
                    "source_id": None,
                    "source_name": ba["source_name"],
                    "target_id": ba["target_id"],
                    "target_name": ba["target_name"],
                    "edge_id": None,
                    "edge_type": ba["edge_type"],
                    "technique": "Zablokowana próba wejścia",
                    "via_cves": [],
                    "via_misconfigs": [],
                    "blocked_by": ba["blocked_by"],
                    "success_probability": ba["probability"],
                    "explanation": ba["explanation"],
                }
            )
            step_no += 1

    for cid in compromised_ids:
        info = compromise_info[cid]
        src_id = info["source_id"]
        kill_chain.append(
            {
                "step": step_no,
                "outcome": "breached",
                "stage": info["stage"],
                "source_id": src_id,
                "source_name": nodes[src_id].name if src_id else "Internet / Atakujący",
                "target_id": cid,
                "target_name": nodes[cid].name,
                "edge_id": info["edge_id"],
                "edge_type": info["edge_type"],
                "technique": info["technique"],
                "via_cves": info["via_cves"],
                "via_misconfigs": info["via_misconfigs"],
                "blocked_by": [],
                "success_probability": best_prob[cid],
                "explanation": info["explanation"],
            }
        )
        step_no += 1

    for ba in blocked_attempts:
        if ba["source_id"] is not None:
            kill_chain.append(
                {
                    "step": step_no,
                    "outcome": "blocked",
                    "stage": ba["stage"],
                    "source_id": ba["source_id"],
                    "source_name": ba["source_name"],
                    "target_id": ba["target_id"],
                    "target_name": ba["target_name"],
                    "edge_id": ba["edge_id"],
                    "edge_type": ba["edge_type"],
                    "technique": "Powstrzymany ruch boczny",
                    "via_cves": [],
                    "via_misconfigs": [],
                    "blocked_by": ba["blocked_by"],
                    "success_probability": ba["probability"],
                    "explanation": ba["explanation"],
                }
            )
            step_no += 1

    # Determine disrupted business services / upstream services affected by compromised or DoS-impacted components
    availability_impacts = [
        item
        for cid_key in sorted(availability_impacts_by_node.keys())
        for item in availability_impacts_by_node[cid_key]
    ]
    dos_affected_ids = set(availability_impacts_by_node.keys())
    disrupted_ids: set[str] = set(compromised_ids) | dos_affected_ids
    if disrupted_ids:
        # O(V + E) reverse outage adjacency BFS replacing O(V * E) while-changed scan (INFRA-362)
        outage_dependents: dict[str, list[str]] = defaultdict(list)
        for e in req.model.relationships:
            if (
                e.type_key in OUTAGE_PROPAGATION_EDGES
                and e.properties.get("failure_impact") != "none"
                and propagates_availability_failure_for_edge(e.type_key, e.properties)
            ):
                outage_dependents[e.target].append(e.source)
        queue = deque(sorted(disrupted_ids))
        while queue:
            cur_id = queue.popleft()
            for dep_src in outage_dependents.get(cur_id, ()):
                if dep_src not in disrupted_ids:
                    disrupted_ids.add(dep_src)
                    queue.append(dep_src)

    disrupted_business = [
        nodes[cid]
        for cid in disrupted_ids
        if types[(nodes[cid].type_key, nodes[cid].type_version)].category == "Business"
    ]

    # Dwell / detection time & outage duration
    if not compromised_ids and not dos_affected_ids:
        detection_hours = 0.0
        outage_hours = 0.0
    elif not compromised_ids and dos_affected_ids:
        detection_hours = float(req.detection_hours) if req.detection_hours is not None else 0.0
        if req.outage_hours is not None:
            outage_hours = float(req.outage_hours)
        else:
            dos_mttrs = [
                get_num(nodes[cid].properties, "mttr_hours", 0.0)
                or (get_num(nodes[cid].properties, "rto_minutes", 0.0) / 60.0)
                for cid in dos_affected_ids
            ]
            max_dos_mttr = max((m for m in dos_mttrs if m > 0), default=2.0)
            outage_hours = round(max_dos_mttr, 1)
    else:
        monitored_compromised = sum(1 for cid in compromised_ids if cid in monitored_ids)
        if req.detection_hours is not None:
            detection_hours = float(req.detection_hours)
        else:
            # Dwell time depends strictly on per-node monitoring (MONITORED_BY / monitoring_enabled / detect_only WAF),
            # never on an unconnected SIEM node sitting in the twin (INFRA-101).
            base_dwell = 18.0 if monitored_compromised == len(compromised_ids) else 72.0
            if 0 < monitored_compromised < len(compromised_ids):
                base_dwell *= 0.65
            if req.attack_profile == "ransomware":
                base_dwell = min(base_dwell, 12.0)
            elif req.attack_profile == "apt_data_exfiltration":
                base_dwell *= 1.5
            detection_hours = round(base_dwell, 1)

        if req.outage_hours is not None:
            outage_hours = float(req.outage_hours)
        else:
            affected_for_mttr = set(compromised_ids) | dos_affected_ids
            mttrs = [
                get_num(nodes[cid].properties, "mttr_hours", 0.0)
                or (get_num(nodes[cid].properties, "rto_minutes", 0.0) / 60.0)
                for cid in affected_for_mttr
            ]
            max_mttr = max((m for m in mttrs if m > 0), default=6.0)
            outage_hours = round(max_mttr * profile_info["outage_mult"], 1)

    # Financial, Data Breach & Legal Impact calculation + itemized bank-statement ledger
    data_breaches: list[dict] = []
    compromised_details: list[dict] = []
    ledger_raw: list[dict] = []
    total_exposed_records = 0
    total_data_breach_cost = 0.0
    total_downtime_loss = 0.0
    total_sla_penalty = 0.0
    total_ir_cost = 0.0
    total_replacement_cost = 0.0
    total_reputational_loss = 0.0
    total_ransom_risk = 0.0
    unencrypted_breach = False
    data_breach_ids: list[str] = []

    def add_ledger(
        category: str,
        category_label: str,
        component_id: str | None,
        component_name: str,
        title: str,
        formula: str,
        source: str,
        amount_pln: float,
        max_amount_pln: float | None = None,
    ):
        amt = round(float(amount_pln), 2)
        if amt <= 0:
            return
        ledger_raw.append(
            {
                "category": category,
                "category_label": category_label,
                "component_id": component_id,
                "component_name": component_name,
                "title": title,
                "formula": formula,
                "source": source,
                "amount_pln": amt,
                "max_amount_pln": round(float(max_amount_pln), 2) if max_amount_pln is not None else None,
            }
        )

    # Dwell time (time until detection) scales exfiltration completeness & forensic complexity:
    # - Fast detection (<4h): partial containment reduces exfiltration (55%..100%)
    # - Standard detection (4h..72h): baseline 1.0x
    # - Extended undetected dwell (>72h, days/weeks/months): higher exfiltration & DFIR cost
    if detection_hours <= 0:
        dwell_exfil_mult = 1.0
        dwell_dfir_mult = 1.0
    elif detection_hours < 4.0:
        dwell_exfil_mult = round(0.55 + 0.45 * (detection_hours / 4.0), 3)
        dwell_dfir_mult = 0.90
    elif detection_hours <= 72.0:
        dwell_exfil_mult = 1.0
        dwell_dfir_mult = 1.0
    else:
        long_frac = min(1.0, (detection_hours - 72.0) / 648.0)
        dwell_exfil_mult = round(1.0 + 0.25 * long_frac, 3)
        dwell_dfir_mult = round(1.0 + 0.40 * long_frac, 3)

    cm = get_cost_model(req.cost_model)
    cm_tag = f" [model: {cm['short_name']}]" if cm["key"] != "ponemon_ibm" else ""

    for cid in compromised_ids:
        node = nodes[cid]
        ctype = types[(node.type_key, node.type_version)]
        p = node.properties
        prob = best_prob[cid]
        prob_w = prob if cm["weight_by_probability"] else 1.0
        prob_note = f" × {prob:.2f} (P FAIR)" if cm["weight_by_probability"] else ""

        exfil_eff_ratio = min(1.0, profile_info["exfil_ratio"] * (0.7 + 0.3 * prob) * dwell_exfil_mult)
        exposure = estimate_component_data_exposure(
            node,
            ctype.category,
            exposure_ratio=exfil_eff_ratio,
            encryption_mitigates=False,
        )
        comp_breach_cost = round(exposure["breach_cost_pln"] * cm["data_mult"] * prob_w, 2)
        if exposure["exposed_records"] > 0:
            exposure_entry = {**exposure, "breach_cost_pln": comp_breach_cost}
            data_breaches.append(exposure_entry)
            data_breach_ids.append(cid)
            total_exposed_records += exposure["exposed_records"]
            total_data_breach_cost += comp_breach_cost
            if not exposure["encryption_at_rest"] and exposure["sensitivity"] >= 0.6:
                unencrypted_breach = True
            rec_src_label = "zadeklarowane" if exposure["records_source"] == "declared" else "oszacowane z GB"
            cost_src_label = "zadeklarowana stawka" if exposure["cost_source"] == "declared" else "stawka wg klasyfikacji"
            dwell_note = f", dwell ×{dwell_exfil_mult:.2f}" if abs(dwell_exfil_mult - 1.0) > 1e-3 else ""
            data_mult_note = f" × {cm['data_mult']:.2f}" if abs(cm["data_mult"] - 1.0) > 1e-3 else ""
            add_ledger(
                "data_breach",
                "Wyciek danych",
                cid,
                node.name,
                f"Wyciek {exposure['exposed_records']:,} rek. ({exposure['data_classification_label']})".replace(",", " "),
                (
                    f"{exposure['total_records']:,} rek. ({rec_src_label}) × {int(round(min(1.0, exfil_eff_ratio) * 100))}% "
                    f"(profil {req.attack_profile} / szansa {int(round(prob * 100))}%{dwell_note}) = {exposure['exposed_records']:,} rek. "
                    f"× {exposure['cost_per_record_pln']:,.2f} PLN/rek. ({cost_src_label}){data_mult_note}{prob_note}{cm_tag}"
                ).replace(",", " "),
                "declared" if (exposure["records_source"] == "declared" and exposure["cost_source"] == "declared") else "estimated",
                comp_breach_cost,
            )

        dt_rate = get_num(p, "downtime_cost_per_hour_pln", 0.0)
        sla_rate = get_num(p, "sla_penalty_per_hour_pln", 0.0)
        comp_downtime = round(dt_rate * outage_hours * cm["downtime_mult"] * prob_w, 2)
        comp_sla = round(sla_rate * outage_hours * cm["sla_mult"] * prob_w, 2)
        total_downtime_loss += comp_downtime
        total_sla_penalty += comp_sla
        if comp_downtime > 0:
            dt_m_note = f" × {cm['downtime_mult']:.2f}" if abs(cm["downtime_mult"] - 1.0) > 1e-3 else ""
            add_ledger(
                "downtime",
                "Przestój operacyjny",
                cid,
                node.name,
                f"Niedostępność komponentu {node.name} ({outage_hours}h)",
                f"{dt_rate:,.0f} PLN/h (downtime_cost_per_hour_pln) × {outage_hours} h{dt_m_note}{prob_note}{cm_tag}".replace(",", " "),
                "declared",
                comp_downtime,
            )
        if comp_sla > 0:
            sla_m_note = f" × {cm['sla_mult']:.2f}" if abs(cm["sla_mult"] - 1.0) > 1e-3 else ""
            add_ledger(
                "sla",
                "Kary umowne SLA",
                cid,
                node.name,
                f"Kary umowne SLA na {node.name} ({outage_hours}h)",
                f"{sla_rate:,.0f} PLN/h (sla_penalty_per_hour_pln) × {outage_hours} h{sla_m_note}{prob_note}{cm_tag}".replace(",", " "),
                "declared",
                comp_sla,
            )

        ir_declared = get_num(p, "incident_response_cost_pln", 0.0)
        comp_ir_base = ir_declared if ir_declared > 0 else (12_000.0 if ctype.category in ("Database", "Compute") else 5_000.0)
        comp_ir = round(comp_ir_base * dwell_dfir_mult * cm["ir_mult"] * prob_w, 2)
        total_ir_cost += comp_ir
        dfir_dwell_note = f" × {dwell_dfir_mult:.2f} (dwell {detection_hours}h)" if abs(dwell_dfir_mult - 1.0) > 1e-3 else ""
        ir_m_note = f" × {cm['ir_mult']:.2f}" if abs(cm["ir_mult"] - 1.0) > 1e-3 else ""
        add_ledger(
            "incident_response",
            "Reakcja na incydent (DFIR)",
            cid,
            node.name,
            f"Analiza powłamaniowa, izolacja i odtworzenie {node.name}",
            (
                f"{comp_ir_base:,.0f} PLN (zadeklarowane incident_response_cost_pln){dfir_dwell_note}{ir_m_note}{prob_note}{cm_tag}"
                if ir_declared > 0
                else f"{comp_ir_base:,.0f} PLN (stawka domyślna DFIR dla warstwy {ctype.category}){dfir_dwell_note}{ir_m_note}{prob_note}{cm_tag}"
            ).replace(",", " "),
            "declared" if ir_declared > 0 else "estimated",
            comp_ir,
        )

        has_safe_backup = (
            p.get("backup_enabled") is True
            and not any(b in best_prob for b in backed_up_by.get(cid, ()))
        ) or any(b not in best_prob for b in backed_up_by.get(cid, ()))
        comp_replace = 0.0
        if req.attack_profile == "ransomware":
            rep_base = get_num(p, "replacement_cost_pln", 0.0) or get_num(p, "setup_cost_pln", 0.0)
            rep_pct = 0.25 if has_safe_backup else 0.85
            comp_replace = round(rep_base * rep_pct * cm["replacement_mult"] * prob_w, 2)
            total_replacement_cost += comp_replace
            if comp_replace > 0:
                add_ledger(
                    "replacement",
                    "Odtworzenie / Odbudowa",
                    cid,
                    node.name,
                    f"Odbudowa środowiska po szyfrowaniu ransomware ({node.name})",
                    (
                        f"{rep_base:,.0f} PLN (replacement/CAPEX) × {int(rep_pct * 100)}% "
                        f"({'bezpieczny backup dostępny' if has_safe_backup else 'brak izolowanego backupu'}){prob_note}{cm_tag}"
                    ).replace(",", " "),
                    "declared" if get_num(p, "replacement_cost_pln", 0.0) > 0 else "calculated",
                    comp_replace,
                )
            if not has_safe_backup and (ctype.category == "Database" or exposure["exposed_records"] > 0) and cm["ransom_mult"] > 0:
                comp_ransom = round(max(40_000.0, exposure["breach_cost_pln"] * 0.25) * cm["ransom_mult"] * prob_w, 2)
                total_ransom_risk += comp_ransom
                add_ledger(
                    "ransom",
                    "Ryzyko okupu (Ransomware)",
                    cid,
                    node.name,
                    f"Potencjalne żądanie okupu / wymuszenie za {node.name}",
                    f"max(40 000 PLN, 25% wartości wyciekłych danych {exposure['breach_cost_pln']:,.0f} PLN) × {cm['ransom_mult']:.2f}{prob_note}{cm_tag}".replace(",", " "),
                    "estimated",
                    comp_ransom,
                )

        rep_loss_raw = get_num(p, "reputational_loss_pln", 0.0)
        rep_loss = round(rep_loss_raw * cm["reputation_mult"] * prob_w, 2)
        if rep_loss > 0:
            total_reputational_loss += rep_loss
            rep_m_note = f" × {cm['reputation_mult']:.2f}" if abs(cm["reputation_mult"] - 1.0) > 1e-3 else ""
            add_ledger(
                "reputation",
                "Straty wizerunkowe",
                cid,
                node.name,
                f"Utrata zaufania i odpływ klientów powiązany z {node.name}",
                f"{rep_loss_raw:,.0f} PLN (zadeklarowane reputational_loss_pln){rep_m_note}{prob_note}{cm_tag}".replace(",", " "),
                "declared",
                rep_loss,
            )

        par_node = nodes.get(node.parent_id) if node.parent_id else None
        compromised_details.append(
            {
                "component_id": cid,
                "component_name": node.name,
                "type_key": node.type_key,
                "category": ctype.category,
                "parent_id": node.parent_id,
                "parent_name": par_node.name if par_node else None,
                "is_internal": is_internal_node(node, types),
                "is_entry": cid in entry_ids,
                "hop": hop_depth[cid],
                "compromise_probability": prob,
                "matched_cves": [v["cve_id"] for v in cves_by_node.get(cid, ())],
                "misconfigurations": [m["code"] for m in misconfigs_by_node.get(cid, ())],
                "exposed_records": exposure["exposed_records"],
                "data_classification": exposure["data_classification"],
                "direct_loss_pln": round(
                    comp_breach_cost + comp_downtime + comp_sla + comp_ir + comp_replace + rep_loss,
                    2,
                ),
            }
        )

    for bnode in disrupted_business:
        bp = bnode.properties
        dt_decl = get_num(bp, "downtime_cost_per_hour_pln", 0.0)
        rev_rate = get_num(bp, "revenue_per_hour_pln", 0.0)
        dt_rate = dt_decl if dt_decl > 0 else rev_rate
        sla_rate = get_num(bp, "sla_penalty_per_hour_pln", 0.0)
        team_sz = int(get_num(bp, "team_size_dependent", 0.0))
        emp_rate = get_num(bp, "avg_employee_hourly_cost_pln", 120.0 if team_sz > 0 else 0.0)
        team_idle_rate = team_sz * emp_rate

        b_prob_w = max((best_prob[cid] for cid in compromised_ids), default=1.0) if cm["weight_by_probability"] else 1.0
        b_dt = round(dt_rate * outage_hours * cm["downtime_mult"] * b_prob_w, 2)
        b_team = round(team_idle_rate * outage_hours * cm["downtime_mult"] * b_prob_w, 2)
        b_sla = round(sla_rate * outage_hours * cm["sla_mult"] * b_prob_w, 2)
        total_downtime_loss += b_dt + b_team
        total_sla_penalty += b_sla
        if b_dt > 0:
            rate_lbl = "downtime_cost_per_hour_pln" if dt_decl > 0 else "revenue_per_hour_pln (utracony przychód)"
            add_ledger(
                "downtime",
                "Przestój operacyjny",
                bnode.id,
                bnode.name,
                f"Zatrzymanie procesu biznesowego {bnode.name} ({outage_hours}h)",
                f"{dt_rate:,.0f} PLN/h ({rate_lbl}) × {outage_hours} h{cm_tag}".replace(",", " "),
                "declared",
                b_dt,
            )
        if b_team > 0:
            add_ledger(
                "downtime",
                "Przestój zespołu (proces biznesowy)",
                bnode.id,
                bnode.name,
                f"Bezczynność zespołu procesu {bnode.name} ({team_sz} os. × {outage_hours}h)",
                f"{team_sz} os. × {emp_rate:,.0f} PLN/h × {outage_hours} h{cm_tag}".replace(",", " "),
                "calculated",
                b_team,
            )
        if b_sla > 0:
            add_ledger(
                "sla",
                "Kary umowne SLA",
                bnode.id,
                bnode.name,
                f"Kary umowne SLA procesu {bnode.name} ({outage_hours}h)",
                f"{sla_rate:,.0f} PLN/h (sla_penalty_per_hour_pln) × {outage_hours} h{cm_tag}".replace(",", " "),
                "declared",
                b_sla,
            )
        b_rep_raw = get_num(bp, "reputational_loss_pln", 0.0)
        mtd_h = get_num(bp, "max_tolerable_downtime_hours", 0.0)
        if b_rep_raw > 0 and cm["reputation_mult"] > 0:
            mtd_exceeded = mtd_h > 0 and outage_hours > mtd_h
            b_rep_factor = 1.0 if mtd_exceeded else min(1.0, outage_hours / max(mtd_h, 24.0))
            b_rep = round(b_rep_raw * b_rep_factor * cm["reputation_mult"] * b_prob_w, 2)
            if b_rep > 0:
                total_reputational_loss += b_rep
                mtd_note = f"przekroczono MTD ({mtd_h}h)" if mtd_exceeded else f"udział {int(round(b_rep_factor * 100))}%"
                add_ledger(
                    "reputation",
                    "Straty wizerunkowe",
                    bnode.id,
                    bnode.name,
                    f"Utrata reputacji procesu {bnode.name} ({mtd_note})",
                    f"{b_rep_raw:,.0f} PLN × {mtd_note}{cm_tag}".replace(",", " "),
                    "declared",
                    b_rep,
                )

    if compromised_ids:
        regulated_nodes = [
            (nodes[cid], types[(nodes[cid].type_key, nodes[cid].type_version)].category)
            for cid in (set(compromised_ids) | {b.id for b in disrupted_business})
        ]
        incident_kind = "ransomware_double_extortion" if req.attack_profile == "ransomware" else "data_breach"
        legal = estimate_legal_penalties(
            affected_nodes=regulated_nodes,
            incident_kind=incident_kind,
            total_exposed_records=total_exposed_records,
            outage_hours=outage_hours,
            unencrypted_breach=unencrypted_breach,
        )
        avg_prob_w = (
            sum(best_prob[cid] for cid in compromised_ids) / len(compromised_ids)
            if cm["weight_by_probability"]
            else 1.0
        )
        adj_legal_expected = 0.0
        for reg in legal["regimes"]:
            if cm["use_max_legal"]:
                reg_amt = round(reg["max_penalty_pln"], 2)
                reg["formula"] = f"{reg['formula']} → Użyto górnego limitu ustawowego{cm_tag}"
            else:
                reg_amt = round(reg["expected_penalty_pln"] * cm["legal_mult"] * avg_prob_w, 2)
                if cm["key"] != "ponemon_ibm":
                    reg["formula"] = f"{reg['formula']} × {cm['legal_mult']:.2f}" + (f" × {avg_prob_w:.2f} (P FAIR)" if cm["weight_by_probability"] else "") + cm_tag
            reg["expected_penalty_pln"] = reg_amt
            adj_legal_expected = round(adj_legal_expected + reg_amt, 2)
            add_ledger(
                "legal",
                "Kara prawna / regulacyjna",
                None,
                ", ".join(reg["affected_components"]),
                f"Kara regulacyjna: {reg['name']}",
                reg["formula"],
                reg["source"],
                reg_amt,
                max_amount_pln=reg["max_penalty_pln"],
            )
        legal["total_expected_pln"] = adj_legal_expected
    else:
        legal = {"total_expected_pln": 0.0, "total_max_pln": 0.0, "regimes": [], "obligations": []}

    # Build numbered bank-statement ledger with running balance
    cost_ledger: list[dict] = []
    running = 0.0
    for idx, entry in enumerate(ledger_raw, start=1):
        running = round(running + entry["amount_pln"], 2)
        cost_ledger.append(
            {
                "id": f"ATK-{idx:03d}",
                "order": idx,
                **entry,
                "running_total_pln": running,
            }
        )

    total_expected = round(
        total_downtime_loss
        + total_sla_penalty
        + total_data_breach_cost
        + legal["total_expected_pln"]
        + total_ir_cost
        + total_replacement_cost
        + total_reputational_loss
        + total_ransom_risk,
        2,
    )
    total_worst_case = round(
        total_expected - legal["total_expected_pln"] + legal["total_max_pln"] + total_reputational_loss * 0.5,
        2,
    )
    total_min = round(total_expected * 0.45, 2)

    # Prioritized remediation recommendations
    recommendations: list[dict] = []
    seen_rec: set[str] = set()
    for cid in compromised_ids:
        for v in cves_by_node.get(cid, ())[:2]:
            key = f"cve:{v['cve_id']}:{cid}"
            if key not in seen_rec:
                seen_rec.add(key)
                cvss_val = v.get("cvss_score")
                cvss_label = f"CVSS {cvss_val}" if cvss_val is not None else "CVSS unknown"
                is_crit = bool(v["cisa_kev"] or (cvss_val is not None and cvss_val >= 9.0))
                recommendations.append(
                    {
                        "priority": "CRITICAL" if is_crit else "HIGH",
                        "component_id": cid,
                        "component_name": nodes[cid].name,
                        "title": f"Załataj {v['cve_id']} ({cvss_label}{' · CISA KEV' if v['cisa_kev'] else ''})",
                        "detail": v["remediation"] or v["title"],
                        "estimated_risk_reduction_pln": round(total_expected * (0.32 if cid in entry_ids else 0.18), 2),
                    }
                )
        for m in misconfigs_by_node.get(cid, ())[:2]:
            key = f"mis:{m['code']}:{cid}"
            if key not in seen_rec:
                seen_rec.add(key)
                recommendations.append(
                    {
                        "priority": m["severity"],
                        "component_id": cid,
                        "component_name": nodes[cid].name,
                        "title": f"Usuń lukę: {m['title']}",
                        "detail": m["detail"],
                        "estimated_risk_reduction_pln": round(total_expected * (0.25 if m["severity"] == "CRITICAL" else 0.14), 2),
                    }
                )
    memory_poisoning_impact: dict[str, Any] | None = None
    if req.include_memory_poisoning:
        memory_poisoning_impact = _evaluate_memory_poisoning_vector(
            nodes=nodes,
            types=types,
            compromised_ids=compromised_ids,
            poisoned_ratio=req.memory_poisoning_ratio,
            explicit_target_ids=req.memory_target_component_ids,
        )
        if memory_poisoning_impact["targeted_component_ids"]:
            first_mem_id = memory_poisoning_impact["targeted_component_ids"][0]
            recommendations.append(
                {
                    "priority": memory_poisoning_impact["severity"],
                    "component_id": first_mem_id,
                    "component_name": nodes[first_mem_id].name,
                    "title": (
                        f"Zabezpiecz wspólną pamięć AI przed zatruciem (Memory Poisoning: "
                        f"{memory_poisoning_impact['estimated_bad_decision_rate_pct']}% błędnych decyzji)"
                    ),
                    "detail": " ".join(memory_poisoning_impact["mitigation_recommendations"][:2]),
                    "estimated_risk_reduction_pln": round(max(15_000.0, total_expected * 0.18), 2),
                }
            )

    prio_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    recommendations.sort(key=lambda r: (prio_rank.get(r["priority"], 9), -r["estimated_risk_reduction_pln"]))

    # Determine overall outcome verdict
    if not compromised_ids:
        outcome = "blocked"
        outcome_label = "Atak zablokowany - zabezpieczenia odparły próbę włamania"
    elif blocked_attempts:
        outcome = "partial"
        outcome_label = "Atak częściowo powstrzymany - przełamano punkt wejścia, lecz część ścieżek zablokowano"
    else:
        outcome = "compromised"
        outcome_label = "Atak udany - przełamanie zabezpieczeń i propagacja w infrastrukturze"

    overall_prob = max(best_prob.values(), default=max((ep["probability"] for ep in entry_points_report), default=0.0))

    parent_compromised_children: dict[str, list[str]] = defaultdict(list)
    for cid in compromised_ids:
        cur_p = nodes[cid].parent_id
        while cur_p and cur_p in nodes:
            parent_compromised_children[cur_p].append(nodes[cid].name)
            cur_p = nodes[cur_p].parent_id

    attack_failure_states = {cid: "failed_direct" for cid in compromised_ids}
    parent_rollups = compute_parent_rollups(req.model, types, vuln_scan=scan, failure_states=attack_failure_states)

    result: dict[str, Any] = {
        "outcome": outcome,
        "outcome_label": outcome_label,
        "attack_profile": req.attack_profile,
        "attack_profile_label": profile_info["label"],
        "attacker_skill": req.attacker_skill,
        "simulation_semantics": semantics_meta,
        "methodology": {
            "scope": "global_propagation",
            "algorithm_name": "Multi-Source Priority-Queue Propagation (Dijkstra-style)",
            "simulation_mode": sim_mode,
            "classification": semantics_meta["classification"],
            "methodology_version": "2.0.0",
            "max_hops": req.max_hops,
            "entry_selection_mode": entry_selection_mode,
            "entry_threshold": entry_threshold,
            "lateral_threshold": lateral_threshold,
            "cost_model_key": cm["key"],
            "score_semantics": "heuristic_score" if is_legacy_heuristic else "modelled_score",
            "is_calibrated_probability": False,
            "kill_chain_order_note": (
                "Reconstructed from final propagation results (blocked entries, then compromised nodes ordered by hop depth and modelled score, then blocked lateral attempts); not a real-time chronological timeline."
            ),
        },
        "availability_impacts": availability_impacts,
        "detection_only_skipped": detection_only_skipped,
        "cost_model": cost_model_summary(cm),
        "summary": {
            "entry_count": len(entry_ids),
            "breached_entry_count": len(breached_entry_ids),
            "blocked_entry_count": len(blocked_entry_ids),
            "blocked_attempts_count": len(blocked_attempts),
            "compromised_count": len(compromised_ids),
            "disrupted_business_count": len(disrupted_business),
            "total_exposed_records": total_exposed_records,
            "overall_success_probability": round(overall_prob, 3),
            "effective_detection_hours": detection_hours,
            "effective_outage_hours": outage_hours,
        },
        "entry_points": entry_points_report,
        "blocked_attempts": blocked_attempts,
        "financial_impact": {
            "downtime_loss_pln": round(total_downtime_loss, 2),
            "sla_penalty_pln": round(total_sla_penalty, 2),
            "data_breach_cost_pln": round(total_data_breach_cost, 2),
            "legal_penalty_expected_pln": legal["total_expected_pln"],
            "legal_penalty_max_pln": legal["total_max_pln"],
            "incident_response_cost_pln": round(total_ir_cost, 2),
            "replacement_cost_pln": round(total_replacement_cost, 2),
            "reputational_loss_pln": round(total_reputational_loss, 2),
            "ransom_risk_pln": round(total_ransom_risk, 2),
            "total_expected_loss_pln": total_expected,
            "total_min_loss_pln": total_min,
            "total_worst_case_loss_pln": total_worst_case,
        },
        "kill_chain": kill_chain,
        "compromised_components": compromised_details,
        "data_breaches": data_breaches,
        "legal_penalties": legal,
        "cost_ledger": cost_ledger,
        "recommendations": recommendations[:12],
        "parent_rollups": parent_rollups,
        "graph_overlay": {
            "entry_ids": entry_ids,
            "breached_entry_ids": breached_entry_ids,
            "blocked_entry_ids": blocked_entry_ids,
            "compromised_ids": compromised_ids,
            "defended_ids": sorted(defended_ids),
            "data_breach_ids": data_breach_ids,
            "disrupted_ids": sorted(disrupted_ids - set(compromised_ids)),
            "attack_edge_ids": sorted(attack_edge_ids),
            "blocked_edge_ids": sorted(blocked_edge_ids),
            "parent_compromised_children": dict(parent_compromised_children),
        },
    }

    if behavioral_actor_ctx is not None:
        result["behavioral_actor_context"] = behavioral_actor_ctx
    if memory_poisoning_impact is not None:
        result["memory_poisoning_impact"] = memory_poisoning_impact

    wants_path_analysis = bool(
        getattr(req, "include_path_analysis", False)
        or getattr(req, "criteria", None) is not None
        or getattr(req, "custom_weights", None) is not None
    )
    if wants_path_analysis:
        result["attack_path_analysis"] = run_multi_criteria_attack_paths(
            db,
            req,
            prevalidated_types=types,
            precomputed_vuln_scan=scan,
        )

    return result


def _load_optional_threat_context(
    db: Session,
    twin_id: str | None,
    assessment_id: str | None,
) -> tuple[
    bool,
    str | None,
    dict[str, list[dict[str, Any]]],
    dict[str, list[dict[str, Any]]],
    dict[str, list[dict[str, Any]]],
    dict[str, str],
    dict[str, str],
    dict[str, list[str]],
]:
    """Optionally load Threat Modeling assessment findings/controls/boundaries for a twin without mutating DB."""
    if not twin_id and not assessment_id:
        return False, None, {}, {}, {}, {}, {}, {}

    from sqlalchemy import select

    from app.domain.threat_engine import get_assessment_detail
    from app.persistence.models import ThreatAssessment, Twin

    assessment: ThreatAssessment | None = None
    twin: Twin | None = None
    if assessment_id:
        assessment = db.get(ThreatAssessment, assessment_id)
        if assessment is None:
            return False, None, {}, {}, {}, {}, {}, {}
        if twin_id and assessment.twin_id != twin_id:
            return False, None, {}, {}, {}, {}, {}, {}
        twin = db.get(Twin, assessment.twin_id)
    elif twin_id:
        twin = db.get(Twin, twin_id)
        if twin is not None:
            assessment = db.scalar(
                select(ThreatAssessment)
                .where(ThreatAssessment.twin_id == twin.id)
                .order_by(ThreatAssessment.created_at.desc())
                .limit(1)
            )

    if assessment is None or twin is None:
        return False, None, {}, {}, {}, {}, {}, {}

    detail = get_assessment_detail(db, twin, assessment.id)
    findings_by_comp: dict[str, list[dict[str, Any]]] = defaultdict(list)
    findings_by_rel: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for f in detail["findings"]:
        if f.get("target_component_id"):
            findings_by_comp[f["target_component_id"]].append(f)
        if f.get("target_relationship_id"):
            findings_by_rel[f["target_relationship_id"]].append(f)

    controls_by_target: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for c in detail["controls"]:
        controls_by_target[c.get("target_id") or "__TWIN__"].append(c)

    boundary_by_comp: dict[str, str] = {}
    for b in detail["boundaries"]:
        for cid in b.get("member_component_ids") or []:
            boundary_by_comp[cid] = b["id"]

    evidence_refs_by_comp: dict[str, list[str]] = defaultdict(list)
    for ev in detail.get("evidences") or []:
        if ev.get("component_id"):
            evidence_refs_by_comp[ev["component_id"]].append(str(ev["id"]))

    return (
        True,
        assessment.id,
        findings_by_comp,
        findings_by_rel,
        controls_by_target,
        detail.get("component_codes") or {},
        boundary_by_comp,
        evidence_refs_by_comp,
    )


def run_multi_criteria_attack_paths(
    db: Session,
    req: Any,
    *,
    prevalidated_types: dict[tuple[str, int], Any] | None = None,
    precomputed_vuln_scan: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Execute Multi-Criteria Attack Path Analysis with lazy module evaluation and optional Threat Modeling linkage."""
    from app.domain.sim_engine.attack_paths import (
        CandidateSearchOptions,
        ScenarioContext,
        analyze_attack_paths,
    )
    from app.domain.sim_engine.ranking import (
        DEFAULT_ATTACK_PATH_CRITERIA,
        DEFAULT_CRITERION_REGISTRY,
        CustomWeightConfig,
        MissingDataPolicy,
    )

    types = prevalidated_types if prevalidated_types is not None else validate_model(db, req.model)

    raw_opts = getattr(req, "search_options", None)
    if raw_opts is not None:
        search_opts = CandidateSearchOptions(
            max_depth=raw_opts.max_depth,
            max_expansions=raw_opts.max_expansions,
            max_candidates=raw_opts.max_candidates,
            max_slack_hops=raw_opts.max_slack_hops,
            max_visits_per_node=raw_opts.max_visits_per_node,
            max_wall_time_ms=raw_opts.max_wall_time_ms,
            max_memory_mb=raw_opts.max_memory_mb,
            include_blocked=raw_opts.include_blocked,
            include_conditional=raw_opts.include_conditional,
            diversity_enabled=raw_opts.diversity_enabled,
            diversity_max_similarity=raw_opts.diversity_max_similarity,
        )
    else:
        search_opts = CandidateSearchOptions(
            max_depth=getattr(req, "max_hops", 6),
        )

    raw_cw = getattr(req, "custom_weights", None)
    custom_weights: CustomWeightConfig | None = None
    if raw_cw is not None:
        custom_weights = CustomWeightConfig(
            name=raw_cw.name,
            weights=dict(raw_cw.weights),
            missing_data_policy=MissingDataPolicy(raw_cw.missing_data_policy),
            min_weight_coverage=raw_cw.min_weight_coverage,
        )

    req_criteria = getattr(req, "criteria", None)
    eff_criteria = list(req_criteria) if req_criteria is not None else list(DEFAULT_ATTACK_PATH_CRITERIA)
    if custom_weights is not None and "custom_weighted_score" not in eff_criteria:
        eff_criteria.append("custom_weighted_score")

    # Validate criteria & custom weights upfront BEFORE any DB/CVE scans (M7)
    from app.domain.sim_engine.ranking.normalization import validate_and_normalize_weights

    validated_criteria = DEFAULT_CRITERION_REGISTRY.validate_ids(eff_criteria, domain="attack_path")
    if custom_weights is not None:
        validate_and_normalize_weights(custom_weights.weights, DEFAULT_CRITERION_REGISTRY, domain="attack_path")
    cw_keys = tuple(custom_weights.weights.keys()) if custom_weights is not None else ()
    required_stages = DEFAULT_CRITERION_REGISTRY.required_eval_stages(validated_criteria, custom_weight_keys=cw_keys)

    # Lazy CVE/misconfig scan for security, consequence, and economic stages so BLOCKED/DoS separation stays consistent (H1)
    vuln_scan = precomputed_vuln_scan
    if vuln_scan is None and (
        required_stages & {"vulnerabilities", "attack_step", "integrity", "confidentiality_data", "blast_radius", "economic"}
    ):
        vuln_scan = match_model_vulnerabilities(db, req.model)

    # Optional Threat Modeling context ONLY when twin_id/assessment_id supplied and threat/control stages requested
    twin_id = getattr(req, "twin_id", None)
    assessment_id = getattr(req, "assessment_id", None)
    has_tm = False
    resolved_aid: str | None = assessment_id
    findings_by_comp: dict[str, list[dict[str, Any]]] = {}
    findings_by_rel: dict[str, list[dict[str, Any]]] = {}
    controls_by_target: dict[str, list[dict[str, Any]]] = {}
    comp_codes: dict[str, str] = {}
    boundary_by_comp: dict[str, str] = {}
    evidence_refs_by_comp: dict[str, list[str]] = {}
    if twin_id or assessment_id:
        (
            has_tm,
            resolved_aid,
            findings_by_comp,
            findings_by_rel,
            controls_by_target,
            comp_codes,
            boundary_by_comp,
            evidence_refs_by_comp,
        ) = _load_optional_threat_context(db, twin_id, assessment_id)

    scen = ScenarioContext(
        attack_profile=req.attack_profile,
        attacker_skill=req.attacker_skill,
        simulation_mode=getattr(req, "simulation_mode", "deterministic"),
        include_misconfigurations=getattr(req, "include_misconfigurations", True),
        selected_cve_ids=tuple(getattr(req, "selected_cve_ids", []) or ()),
        cost_model=getattr(req, "cost_model", "ponemon_ibm"),
        detection_hours=getattr(req, "detection_hours", None),
        outage_hours=getattr(req, "outage_hours", None),
        assessment_id=resolved_aid,
    )

    analysis = analyze_attack_paths(
        model=req.model,
        types=types,
        criteria=validated_criteria,
        top_k=getattr(req, "top_k", 5),
        search_options=search_opts,
        scenario=scen,
        custom_weights=custom_weights,
        entry_component_ids=getattr(req, "entry_component_ids", None) or None,
        target_component_ids=getattr(req, "target_component_ids", None) or None,
        snapshot_id=getattr(req, "snapshot_id", None),
        vuln_scan=vuln_scan,
        has_threat_assessment=has_tm,
        findings_by_comp=findings_by_comp,
        findings_by_rel=findings_by_rel,
        controls_by_target=controls_by_target,
        comp_codes=comp_codes,
        boundary_by_comp=boundary_by_comp,
        evidence_refs_by_comp=evidence_refs_by_comp,
    )
    return analysis.model_dump(mode="json")


def run_single_attack_path_evaluation(
    db: Session,
    req: Any,
) -> dict[str, Any]:
    """Evaluate additional metrics/consequences for ONE Individual Attack Scenario without re-running candidate search."""
    from app.domain.sim_engine.attack_paths import (
        ScenarioContext,
        compute_attack_path_id,
        evaluate_single_attack_path,
        resolve_single_path_default_criteria,
        validate_and_build_single_candidate,
    )
    from app.domain.sim_engine.ranking import DEFAULT_CRITERION_REGISTRY

    types = validate_model(db, req.model)

    req_criteria = getattr(req, "criteria", None)
    if req_criteria is not None:
        validated_criteria: list[str] | None = DEFAULT_CRITERION_REGISTRY.validate_ids(
            list(req_criteria), domain="attack_path"
        )
    else:
        validated_criteria = None

    twin_id = getattr(req, "twin_id", None)
    assessment_id = getattr(req, "assessment_id", None)
    expected_path_id = getattr(req, "expected_path_id", None)

    # Validate path topology, RelationshipContracts, and non-Business constraints upfront
    # BEFORE running expensive vulnerability scanning or Threat Modeling DB queries.
    # Defer expected_path_id check until resolved_aid is known when twin_id is given without assessment_id.
    base_scen = ScenarioContext(
        attack_profile=req.attack_profile,
        attacker_skill=req.attacker_skill,
        simulation_mode=getattr(req, "simulation_mode", "deterministic"),
        include_misconfigurations=getattr(req, "include_misconfigurations", True),
        selected_cve_ids=tuple(getattr(req, "selected_cve_ids", []) or ()),
        cost_model=getattr(req, "cost_model", "ponemon_ibm"),
        detection_hours=getattr(req, "detection_hours", None),
        outage_hours=getattr(req, "outage_hours", None),
        assessment_id=assessment_id,
    )
    may_resolve_assessment = bool(twin_id and not assessment_id)
    prevalidated_candidate = validate_and_build_single_candidate(
        model=req.model,
        types=types,
        node_ids=req.node_ids,
        edge_ids=req.edge_ids,
        edge_types=getattr(req, "edge_types", None),
        expected_path_id=None if may_resolve_assessment else expected_path_id,
        scenario=base_scen,
    )

    has_tm = False
    resolved_aid: str | None = assessment_id
    findings_by_comp: dict[str, list[dict[str, Any]]] = {}
    findings_by_rel: dict[str, list[dict[str, Any]]] = {}
    controls_by_target: dict[str, list[dict[str, Any]]] = {}
    comp_codes: dict[str, str] = {}
    boundary_by_comp: dict[str, str] = {}
    evidence_refs_by_comp: dict[str, list[str]] = {}
    if twin_id or assessment_id:
        (
            has_tm,
            resolved_aid,
            findings_by_comp,
            findings_by_rel,
            controls_by_target,
            comp_codes,
            boundary_by_comp,
            evidence_refs_by_comp,
        ) = _load_optional_threat_context(db, twin_id, assessment_id)

    scen = base_scen.model_copy(update={"assessment_id": resolved_aid})
    final_path_id = compute_attack_path_id(
        prevalidated_candidate.node_ids,
        prevalidated_candidate.edge_ids,
        prevalidated_candidate.edge_types,
        scenario_identity=scen.identity_payload(),
    )
    if expected_path_id and expected_path_id != final_path_id:
        raise ValueError(
            f"Path identity mismatch for current model/scenario: expected '{expected_path_id}', computed '{final_path_id}'."
        )
    if prevalidated_candidate.id != final_path_id:
        prevalidated_candidate = prevalidated_candidate.model_copy(update={"id": final_path_id})

    effective_criteria = (
        validated_criteria
        if validated_criteria is not None
        else resolve_single_path_default_criteria(
            has_threat_assessment=has_tm,
            registry=DEFAULT_CRITERION_REGISTRY,
        )
    )
    required_stages = DEFAULT_CRITERION_REGISTRY.required_eval_stages(effective_criteria)

    vuln_scan: dict[str, Any] | None = None
    if required_stages & {"vulnerabilities", "attack_step", "integrity", "confidentiality_data", "blast_radius", "economic"}:
        vuln_scan = match_model_vulnerabilities(db, req.model)

    eval_res = evaluate_single_attack_path(
        model=req.model,
        types=types,
        node_ids=req.node_ids,
        edge_ids=req.edge_ids,
        edge_types=getattr(req, "edge_types", None),
        expected_path_id=expected_path_id,
        criteria=effective_criteria,
        scenario=scen,
        snapshot_id=getattr(req, "snapshot_id", None),
        vuln_scan=vuln_scan,
        has_threat_assessment=has_tm,
        findings_by_comp=findings_by_comp,
        findings_by_rel=findings_by_rel,
        controls_by_target=controls_by_target,
        comp_codes=comp_codes,
        boundary_by_comp=boundary_by_comp,
        evidence_refs_by_comp=evidence_refs_by_comp,
        prevalidated_candidate=prevalidated_candidate,
    )
    return eval_res.model_dump(mode="json")
