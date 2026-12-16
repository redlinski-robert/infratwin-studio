"""Cross-module, lazy, isolated AttackPath metrics & consequence evaluator.

Hard invariants:
- Reuses existing domain modules (Threat Modeling, Attack Module, Risk Module, Failure/Resilience,
  Cost Module, RelationshipContracts) instead of duplicating business logic.
- Never mutates the base `Model` or leaks state between candidate path evaluations.
- Strictly lazy: expensive consequence/economic evaluations run ONLY when required by selected criteria.
- Strictly honest: missing data produces `MetricPresence.UNAVAILABLE` (value=None), NEVER 0.
- `expected_financial_loss` is `UNAVAILABLE` without a calibrated probabilistic occurrence/breach model.
"""
from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Any, Mapping

from app.domain.attack_sim import (
    ENTRY_BREACH_THRESHOLD,
    LATERAL_BREACH_THRESHOLD,
    NON_COMPROMISE_MISCONFIG_CLASSES,
    NON_COMPROMISE_MISCONFIG_CODES,
    OUTAGE_PROPAGATION_EDGES,
    PROFILE_META,
    evaluate_component_attack_defense,
    evaluate_lateral_edge_trust,
)
from app.domain.cost_models import get_cost_model
from app.domain.hierarchy import get_blueprint_domain
from app.domain.risk_calc import (
    DATA_CLASS_META,
    estimate_component_data_exposure,
    estimate_legal_penalties,
    evaluate_deterministic_data_exposure,
    get_num,
)
from app.domain.schemas import Model
from app.domain.semantics.relationship_contracts import (
    EventClass,
    PropagationOutcome,
    evaluate_edge_propagation,
    propagates_availability_failure_for_edge,
)
from app.domain.sim_engine.attack_paths.constraints import (
    BLOCKING_INSPECTION_MODES,
    DETECT_ONLY_INSPECTION_MODES,
    HTTP_WAF_TARGET_TYPES,
    WAF_PROVIDER_TYPES,
)
from app.domain.sim_engine.attack_paths.identity import compute_evaluation_digest
from app.domain.sim_engine.attack_paths.models import (
    EVALUATION_VERSION,
    AttackPath,
    CandidatePath,
    PathConsequenceSummary,
    PathEvaluationStatus,
    PathStepDetail,
    PathValidationStatus,
    ScenarioContext,
)
from app.domain.sim_engine.ranking.models import MetricPresence, MetricValue
from app.domain.sim_engine.vulnerabilities import is_availability_only_impact

EXPECTED_FINANCIAL_LOSS_UNAVAILABLE_REASON = (
    "Brak skalibrowanego probabilistycznego modelu częstości/prawdopodobieństwa wystąpienia incydentu "
    "(TEF/ARO i zweryfikowanego rozkładu prawdopodobieństwa kompromitacji). Silnik deterministyczny nie "
    "utożsamia wyników heurystycznych ani CVSS z prawdopodobieństwem; użyj worst_case_financial_loss "
    "(strata scenariuszowa), downtime_cost lub recovery_cost."
)

NO_THREAT_ASSESSMENT_REASON = (
    "Brak aktywnej oceny Threat Modeling (ThreatAssessment) dla tego modelu; "
    "uruchom ocenę w Security Center, aby wyliczyć ryzyko rezydualne i inherentne."
)

_DATA_BEARING_CATEGORIES = frozenset({"Database", "Storage", "Cache", "Identity & IAM"})
_DATA_BEARING_TYPE_KEYS = frozenset({"pg_database", "pg_table", "pg_schema", "hashicorp_vault"})
_WRITE_EDGE_TYPES = frozenset({"WRITES_TO", "READS_WRITES"})
_ESCALATION_EDGE_TYPES = frozenset({"HOST_TAKEOVER", "HOST_ESCAPE", "INTERNAL_ESCALATION", "ESCALATES_TO_PARENT"})
_MISCONFIG_SEVERITY_SCORE = {"CRITICAL": 92.0, "HIGH": 72.0, "MEDIUM": 48.0, "LOW": 22.0}


@dataclass
class PathEvaluationContext:
    """Read-only pre-indexed domain context shared across candidate evaluations without mutation."""

    model: Model
    types: Mapping[tuple[str, int], Any]
    scenario: ScenarioContext
    snapshot_id: str | None = None
    vuln_scan: dict[str, Any] | None = None
    has_threat_assessment: bool = False
    findings_by_comp: Mapping[str, list[dict[str, Any]]] = field(default_factory=dict)
    findings_by_rel: Mapping[str, list[dict[str, Any]]] = field(default_factory=dict)
    controls_by_target: Mapping[str, list[dict[str, Any]]] = field(default_factory=dict)
    comp_codes: Mapping[str, str] = field(default_factory=dict)
    boundary_by_comp: Mapping[str, str] = field(default_factory=dict)
    evidence_refs_by_comp: Mapping[str, list[str]] = field(default_factory=dict)

    # Derived read-only lookup maps populated in __post_init__
    nodes_by_id: dict[str, Any] = field(init=False, default_factory=dict)
    edges_by_id: dict[str, Any] = field(init=False, default_factory=dict)
    protected_by: dict[str, list[tuple[str, Any]]] = field(init=False, default_factory=lambda: defaultdict(list))
    backed_up_by: dict[str, list[tuple[str, dict[str, Any]]]] = field(init=False, default_factory=lambda: defaultdict(list))
    failover_edges: dict[str, list[Any]] = field(init=False, default_factory=lambda: defaultdict(list))
    host_of: dict[str, str] = field(init=False, default_factory=dict)
    hosted_children: dict[str, list[str]] = field(init=False, default_factory=lambda: defaultdict(list))
    parent_children: dict[str, list[str]] = field(init=False, default_factory=lambda: defaultdict(list))
    outage_dependents: dict[str, list[str]] = field(init=False, default_factory=lambda: defaultdict(list))
    cves_by_node: dict[str, list[dict[str, Any]]] = field(init=False, default_factory=dict)
    misconfigs_by_node: dict[str, list[dict[str, Any]]] = field(init=False, default_factory=lambda: defaultdict(list))
    _defense_cache: dict[tuple[str, bool], tuple[Any, ...]] = field(init=False, default_factory=dict)

    def __post_init__(self) -> None:
        self.nodes_by_id = {c.id: c for c in self.model.components}
        for c in self.model.components:
            if c.parent_id and c.parent_id in self.nodes_by_id:
                self.parent_children[c.parent_id].append(c.id)

        for e in self.model.relationships:
            self.edges_by_id[e.id] = e
            if e.type_key == "PROTECTED_BY":
                self.protected_by[e.source].append((e.target, e))
            elif e.type_key == "BACKED_UP_BY":
                self.backed_up_by[e.source].append((e.target, dict(e.properties or {})))
            elif e.type_key == "FAILOVER_TO":
                self.failover_edges[e.source].append(e)
            elif e.type_key == "HOSTED_ON":
                self.host_of[e.source] = e.target
                self.hosted_children[e.target].append(e.source)

            if (
                e.type_key in OUTAGE_PROPAGATION_EDGES
                and (e.properties or {}).get("failure_impact") != "none"
                and propagates_availability_failure_for_edge(e.type_key, e.properties)
            ):
                self.outage_dependents[e.target].append(e.source)

        for k in self.outage_dependents:
            self.outage_dependents[k].sort()

        selected_cves = (
            {c.strip().upper() for c in self.scenario.selected_cve_ids if c.strip()}
            if self.scenario.selected_cve_ids
            else None
        )
        if self.vuln_scan:
            for cm in self.vuln_scan.get("components") or []:
                matched = cm.get("vulnerabilities") or []
                if selected_cves is not None:
                    matched = [v for v in matched if v.get("cve_id") in selected_cves]
                self.cves_by_node[cm["component_id"]] = list(matched)
            if self.scenario.include_misconfigurations:
                for m in self.vuln_scan.get("misconfigurations") or []:
                    self.misconfigs_by_node[m["component_id"]].append(m)

    def node_category(self, cid: str) -> str:
        node = self.nodes_by_id.get(cid)
        if node is None:
            return "Unknown"
        ct = self.types.get((node.type_key, node.type_version))
        return str(getattr(ct, "category", "Application")) if ct is not None else "Application"

    def node_type(self, cid: str) -> Any | None:
        node = self.nodes_by_id.get(cid)
        if node is None:
            return None
        return self.types.get((node.type_key, node.type_version))

    def has_blocking_prot(self, cid: str) -> bool:
        node = self.nodes_by_id.get(cid)
        if node is None:
            return False
        for tid, prel in self.protected_by.get(cid, ()):
            pnode = self.nodes_by_id.get(tid)
            if pnode is None:
                continue
            if pnode.type_key in WAF_PROVIDER_TYPES and node.type_key not in HTTP_WAF_TARGET_TYPES:
                continue
            pmode = str((prel.properties or {}).get("inspection_mode") or "").strip().lower()
            if pmode in BLOCKING_INSPECTION_MODES:
                return True
        return False

    def cached_node_defense(self, cid: str, is_entry: bool) -> tuple[Any, ...]:
        key = (cid, is_entry)
        cached = self._defense_cache.get(key)
        if cached is not None:
            return cached
        res = evaluate_component_attack_defense(
            node=self.nodes_by_id[cid],
            nodes=self.nodes_by_id,
            cves=self.cves_by_node.get(cid, []),
            misconfigs=self.misconfigs_by_node.get(cid, []),
            protected_by_edges=self.protected_by.get(cid, []),
            is_entry=is_entry,
            attack_profile=self.scenario.attack_profile,
            attacker_skill=self.scenario.attacker_skill,
            is_legacy_heuristic=(self.scenario.simulation_mode == "legacy_heuristic"),
        )
        self._defense_cache[key] = res
        return res


def _is_backup_at_risk(
    ctx: PathEvaluationContext,
    cid: str,
    active_compromised: set[str],
) -> bool:
    """Return True if any BACKED_UP_BY target is compromised or propagates ransomware under RelationshipContract."""
    for b_id, eprops in ctx.backed_up_by.get(cid, ()):
        if b_id in active_compromised:
            return True
        if ctx.scenario.attack_profile == "ransomware":
            dec = evaluate_edge_propagation("BACKED_UP_BY", EventClass.RANSOMWARE_PROPAGATION, eprops)
            if dec.outcome == PropagationOutcome.PROPAGATES:
                return True
    return False


def _has_verified_safe_backup(
    ctx: PathEvaluationContext,
    cid: str,
    node_props: Mapping[str, Any],
    active_compromised: set[str],
) -> bool:
    """Check whether component has an isolated backup respecting BACKED_UP_BY RelationshipContract (air_gapped/WORM)."""
    edges = ctx.backed_up_by.get(cid, ())
    is_ransomware = ctx.scenario.attack_profile == "ransomware"
    if edges:
        for b_id, eprops in edges:
            if b_id in active_compromised:
                continue
            dec = evaluate_edge_propagation("BACKED_UP_BY", EventClass.RANSOMWARE_PROPAGATION, eprops)
            if dec.outcome == PropagationOutcome.BLOCKED:
                return True
            if not is_ransomware and dec.outcome != PropagationOutcome.PROPAGATES:
                return True
        return False
    if is_ransomware:
        return node_props.get("backup_enabled") is True and (
            node_props.get("backup_immutable") is True or node_props.get("air_gapped") is True
        )
    return node_props.get("backup_enabled") is True


def _is_edge_failover_blocked(edge_obj: Any) -> bool:
    eprops = edge_obj.properties or {}
    if eprops.get("failover_mode") == "manual":
        return True
    if eprops.get("fencing_enabled") is False:
        return True
    lag_ms = eprops.get("replication_lag_ms")
    max_rpo_ms = eprops.get("max_rpo_ms")
    if (
        isinstance(lag_ms, (int, float))
        and isinstance(max_rpo_ms, (int, float))
        and float(lag_ms) > float(max_rpo_ms)
    ):
        return True
    return False


def _node_has_unknown_security_state(node: Any) -> list[str]:
    """Detect missing security fields that prevent declaring a component confirmed-hardened."""
    p = node.properties or {}
    missing: list[str] = []
    if p.get("auth_required") is None:
        missing.append(f"{node.id}.auth_required")
    if p.get("tls_enabled") is None:
        missing.append(f"{node.id}.tls_enabled")
    if p.get("patch_level") in (None, "", "unknown"):
        missing.append(f"{node.id}.patch_level")
    return missing


def _evaluate_threat_risk_metrics(
    ctx: PathEvaluationContext,
    cand: CandidatePath,
) -> tuple[dict[str, MetricValue], list[str], bool]:
    """Stage: Threat Modeling findings -> length-calibrated residual/inherent/avg/max risk."""
    if not ctx.has_threat_assessment:
        metrics = {
            cid: MetricValue.unavailable(
                cid,
                unit="score_0_25",
                provider_module="threat_modeling",
                reason=NO_THREAT_ASSESSMENT_REASON,
            )
            for cid in ("residual_risk", "inherent_risk", "average_path_risk", "maximum_path_risk")
        }
        return metrics, [], False

    finding_refs: list[str] = []
    has_needs_verif = False
    node_res_peaks: list[float] = []
    node_inh_peaks: list[float] = []
    edge_res_peaks: list[float] = []
    edge_inh_peaks: list[float] = []
    raw_res_sum = 0.0

    for nid in cand.node_ids:
        active = [
            f
            for f in ctx.findings_by_comp.get(nid, ())
            if f.get("status") in ("confirmed", "needs_verification", "potential")
        ]
        if any(f.get("status") == "needs_verification" for f in active):
            has_needs_verif = True
        for f in active:
            if f.get("code"):
                finding_refs.append(str(f["code"]))
            raw_res_sum += float(f.get("residual_risk_score") or 0.0)
        node_res_peaks.append(max((float(f.get("residual_risk_score") or 0.0) for f in active), default=0.0))
        node_inh_peaks.append(max((float(f.get("inherent_risk_score") or 0.0) for f in active), default=0.0))

    for eid in cand.edge_ids:
        active_e = [
            f
            for f in ctx.findings_by_rel.get(eid, ())
            if f.get("status") in ("confirmed", "needs_verification", "potential")
        ]
        if any(f.get("status") == "needs_verification" for f in active_e):
            has_needs_verif = True
        for f in active_e:
            if f.get("code"):
                finding_refs.append(str(f["code"]))
            raw_res_sum += float(f.get("residual_risk_score") or 0.0)
        if active_e:
            edge_res_peaks.append(max(float(f.get("residual_risk_score") or 0.0) for f in active_e))
            edge_inh_peaks.append(max(float(f.get("inherent_risk_score") or 0.0) for f in active_e))

    all_res = [*node_res_peaks, *edge_res_peaks]
    all_inh = [*node_inh_peaks, *edge_inh_peaks]
    max_res = max(all_res, default=0.0)
    mean_res = (sum(node_res_peaks) / len(node_res_peaks)) if node_res_peaks else 0.0
    max_inh = max(all_inh, default=0.0)
    mean_inh = (sum(node_inh_peaks) / len(node_inh_peaks)) if node_inh_peaks else 0.0

    # Length-calibrated aggregation in [0, 25]: never inflates artificially by appending low-risk hops!
    calibrated_res = round(0.60 * max_res + 0.40 * mean_res, 2)
    calibrated_inh = round(0.60 * max_inh + 0.40 * mean_inh, 2)

    refs_tuple = tuple(dict.fromkeys(finding_refs))
    prov = (
        f"findings={','.join(refs_tuple[:8]) or 'none'}",
        f"calibrated_formula=0.60*max+0.40*mean(raw_sum_legacy={round(raw_res_sum, 2)})",
    )
    warns = (
        ("Ścieżka zawiera ustalenia ze statusem needs_verification.",)
        if has_needs_verif
        else ()
    )

    metrics = {
        "residual_risk": MetricValue(
            criterion_id="residual_risk",
            value=calibrated_res,
            unit="score_0_25",
            evaluation_method="modelled_score",
            provider_module="threat_modeling",
            provenance=prov,
            warnings=warns,
        ),
        "inherent_risk": MetricValue(
            criterion_id="inherent_risk",
            value=calibrated_inh,
            unit="score_0_25",
            evaluation_method="modelled_score",
            provider_module="threat_modeling",
            provenance=prov,
            warnings=warns,
        ),
        "average_path_risk": MetricValue(
            criterion_id="average_path_risk",
            value=round(mean_res, 2),
            unit="score_0_25",
            evaluation_method="modelled_score",
            provider_module="threat_modeling",
            provenance=(f"mean_over_{len(node_res_peaks)}_nodes", f"findings={','.join(refs_tuple[:8]) or 'none'}"),
            warnings=warns,
        ),
        "maximum_path_risk": MetricValue(
            criterion_id="maximum_path_risk",
            value=round(max_res, 2),
            unit="score_0_25",
            evaluation_method="modelled_score",
            provider_module="threat_modeling",
            provenance=(f"peak_across_{len(all_res)}_elements", f"findings={','.join(refs_tuple[:8]) or 'none'}"),
            warnings=warns,
        ),
    }
    return metrics, list(refs_tuple), has_needs_verif


def _evaluate_controls_and_complexity(
    ctx: PathEvaluationContext,
    cand: CandidatePath,
) -> tuple[dict[str, MetricValue], list[str], int, int]:
    """Stage: Security controls coverage gap + structural path complexity."""
    control_refs: list[str] = []
    evaluated_checks = 0
    missing_or_failed = 0
    unknown_checks = 0
    active_barriers = 0
    boundary_crossings = 0

    for idx, nid in enumerate(cand.node_ids):
        node = ctx.nodes_by_id[nid]
        p = node.properties or {}

        # Threat Modeling control instances if available
        tm_ctrls = ctx.controls_by_target.get(nid, ())
        for c in tm_ctrls:
            if c.get("code"):
                control_refs.append(str(c["code"]))
            st = str(c.get("status") or "unknown").lower()
            ver = str(c.get("verification_status") or "").lower()
            if ver == "failed" or st == "missing":
                evaluated_checks += 1
                missing_or_failed += 1
            elif st == "implemented":
                evaluated_checks += 1
                active_barriers += 1
            else:
                unknown_checks += 1

        # Explicit component security properties
        for prop_key in ("tls_enabled", "auth_required", "mfa_enabled"):
            val = p.get(prop_key)
            if val is True:
                evaluated_checks += 1
                active_barriers += 1
                control_refs.append(f"{nid}:{prop_key}")
            elif val is False:
                evaluated_checks += 1
                missing_or_failed += 1
            else:
                unknown_checks += 1

        # Exposed entry WAF check (only HTTP targets)
        if idx == 0 and (p.get("exposed_public") is True or p.get("network_zone") == "public_dmz"):
            if node.type_key in HTTP_WAF_TARGET_TYPES:
                has_blk = ctx.has_blocking_prot(nid) or p.get("waf_protected") is True
                has_detect_only = any(
                    str((rel.properties or {}).get("inspection_mode") or "").strip().lower() in DETECT_ONLY_INSPECTION_MODES
                    for _tid, rel in ctx.protected_by.get(nid, ())
                )
                if has_blk:
                    evaluated_checks += 1
                    active_barriers += 1
                    control_refs.append(f"{nid}:waf_blocking")
                elif p.get("waf_protected") is False or has_detect_only:
                    evaluated_checks += 1
                    missing_or_failed += 1
                else:
                    unknown_checks += 1

        if idx > 0:
            prev_b = ctx.boundary_by_comp.get(cand.node_ids[idx - 1])
            cur_b = ctx.boundary_by_comp.get(nid)
            if prev_b and cur_b and prev_b != cur_b:
                boundary_crossings += 1

    escalation_steps = 0
    conditional_hops = sum(1 for st in cand.edge_statuses if st == "conditional")
    for eid, etype in zip(cand.edge_ids, cand.edge_types, strict=False):
        if etype in _ESCALATION_EDGE_TYPES:
            escalation_steps += 1
        edge = ctx.edges_by_id.get(eid)
        if edge is None:
            continue
        ep = edge.properties or {}
        enc = str(ep.get("encryption_in_transit") or "").strip().lower()
        auth_m = str(ep.get("auth_mechanism") or "").strip().lower()
        if enc in ("mtls", "tls_1_2", "tls_1_3", "ipsec_vpn"):
            evaluated_checks += 1
            active_barriers += 1
            control_refs.append(f"{eid}:enc={enc}")
        elif enc == "none":
            evaluated_checks += 1
            missing_or_failed += 1
        else:
            unknown_checks += 1

        if auth_m in ("mtls_cert", "jwt_oauth2", "kerberos", "iam_role", "api_key", "scram_sha256"):
            evaluated_checks += 1
            active_barriers += 1
            control_refs.append(f"{eid}:auth={auth_m}")
        elif auth_m == "none":
            evaluated_checks += 1
            missing_or_failed += 1
        else:
            unknown_checks += 1

        raw_fns = ep.get("functions")
        if isinstance(raw_fns, list):
            for fn in raw_fns:
                if isinstance(fn, dict) and fn.get("enabled") is not False:
                    fkey = str(fn.get("key") or "")
                    if fkey in ("mtls_enforcer", "jwt_validator", "network_policy_egress", "owasp_waf_filter", "mfa_step_up"):
                        active_barriers += 1
                        control_refs.append(f"{eid}:fn={fkey}")

    if evaluated_checks == 0:
        gap_metric = MetricValue.unavailable(
            "control_coverage_gap",
            unit="percent",
            provider_module="threat_modeling",
            presence=MetricPresence.UNKNOWN,
            reason="Brak zadeklarowanych właściwości zabezpieczeń ani ocenionych kontroli na elementach ścieżki (same wartości unknown).",
            warnings=(f"Liczba nieokreślonych punktów kontrolnych (unknown): {unknown_checks}.",) if unknown_checks else (),
        )
    else:
        gap_pct = round((missing_or_failed / evaluated_checks) * 100.0, 2)
        gap_warns = (
            (f"{unknown_checks} punktów kontrolnych ma status unknown i nie zostało zaliczonych jako wdrożone.",)
            if unknown_checks > 0
            else ()
        )
        gap_metric = MetricValue(
            criterion_id="control_coverage_gap",
            value=gap_pct,
            unit="percent",
            evaluation_method="deterministic_contract",
            provider_module="threat_modeling",
            provenance=(
                f"missing_or_failed={missing_or_failed}/{evaluated_checks}",
                f"unknown_unverified={unknown_checks}",
            ),
            warnings=gap_warns,
        )

    complexity_val = round(
        float(cand.hop_count)
        + 1.0 * boundary_crossings
        + 0.75 * active_barriers
        + 1.5 * escalation_steps
        + 0.5 * conditional_hops,
        2,
    )
    complexity_metric = MetricValue(
        criterion_id="path_complexity",
        value=complexity_val,
        unit="score",
        evaluation_method="modelled_score",
        provider_module="attack_module",
        provenance=(
            f"hops={cand.hop_count}",
            f"boundary_crossings={boundary_crossings}",
            f"active_barriers={active_barriers}",
            f"escalations={escalation_steps}",
            f"conditional_hops={conditional_hops}",
        ),
    )

    return (
        {"control_coverage_gap": gap_metric, "path_complexity": complexity_metric},
        list(dict.fromkeys(control_refs)),
        boundary_crossings,
        unknown_checks,
    )


def _evaluate_vuln_and_misconfig_metrics(
    ctx: PathEvaluationContext,
    cand: CandidatePath,
) -> dict[str, MetricValue]:
    """Stage: CVE severity metadata (never probability!) + misconfiguration exposure."""
    known_cvss: list[float] = []
    cve_ids: list[str] = []
    kev_count = 0
    unknown_cvss_count = 0
    for nid in cand.node_ids:
        for v in ctx.cves_by_node.get(nid, ()):
            cve_ids.append(str(v.get("cve_id") or ""))
            if v.get("cisa_kev"):
                kev_count += 1
            raw_cvss = v.get("cvss_score")
            if isinstance(raw_cvss, (int, float)) and not isinstance(raw_cvss, bool):
                known_cvss.append(float(raw_cvss))
            else:
                unknown_cvss_count += 1

    if known_cvss:
        vuln_metric = MetricValue(
            criterion_id="vulnerability_severity",
            value=round(max(known_cvss), 2),
            unit="cvss_0_10",
            evaluation_method="exact",
            provider_module="attack_module",
            provenance=(
                f"matched_cves={','.join(dict.fromkeys(cve_ids))[:120]}",
                f"cisa_kev_count={kev_count}",
                "note=CVSS_is_severity_metadata_only_not_probability",
            ),
            warnings=(
                (f"{unknown_cvss_count} dopasowanych podatności nie posiada oceny CVSS (nie zastąpiono zerem).",)
                if unknown_cvss_count > 0
                else ()
            ),
        )
    else:
        vuln_metric = MetricValue.unavailable(
            "vulnerability_severity",
            unit="cvss_0_10",
            provider_module="attack_module",
            presence=MetricPresence.NOT_APPLICABLE if not cve_ids else MetricPresence.UNKNOWN,
            reason=(
                "Dopasowane CVE nie posiadają oceny CVSS (nie podstawiono 0)."
                if cve_ids
                else "Brak dopasowanych podatności CVE z oceną CVSS na komponentach tej ścieżki."
            ),
        )

    if not ctx.scenario.include_misconfigurations:
        mis_metric = MetricValue.unavailable(
            "misconfiguration_exposure",
            unit="score_0_100",
            provider_module="attack_module",
            reason="Analiza błędów konfiguracji została wyłączona (include_misconfigurations=false).",
        )
    else:
        node_scores: list[float] = []
        mis_codes: list[str] = []
        any_config_evaluated = False
        for nid in cand.node_ids:
            node = ctx.nodes_by_id[nid]
            p = node.properties or {}
            if any(
                p.get(k) is not None
                for k in ("tls_enabled", "auth_required", "mfa_enabled", "waf_protected", "patch_level", "exposed_public")
            ):
                any_config_evaluated = True
            active_mis = []
            for m in ctx.misconfigs_by_node.get(nid, ()):
                if m.get("code") in NON_COMPROMISE_MISCONFIG_CODES:
                    continue
                m_impacts = m.get("impact_types") or []
                m_classes = set(m.get("impact_classes") or [])
                if (m_impacts and is_availability_only_impact(m_impacts)) or (
                    m_classes and m_classes.issubset(NON_COMPROMISE_MISCONFIG_CLASSES)
                ):
                    continue
                active_mis.append(m)
                mis_codes.append(str(m.get("code") or ""))
                any_config_evaluated = True
            if active_mis:
                peak = max(_MISCONFIG_SEVERITY_SCORE.get(str(m.get("severity") or "MEDIUM").upper(), 48.0) for m in active_mis)
                bonus = min(8.0, max(0, len(active_mis) - 1) * 3.0)
                node_scores.append(min(100.0, peak + bonus))
            else:
                node_scores.append(0.0)

        if not any_config_evaluated:
            mis_metric = MetricValue.unavailable(
                "misconfiguration_exposure",
                unit="score_0_100",
                provider_module="attack_module",
                presence=MetricPresence.UNKNOWN,
                reason="Brak zadeklarowanych parametrów bezpieczeństwa ani wykrytych błędów konfiguracji na ścieżce.",
            )
        else:
            max_m = max(node_scores, default=0.0)
            mean_m = (sum(node_scores) / len(node_scores)) if node_scores else 0.0
            cal_mis = round(0.65 * max_m + 0.35 * mean_m, 2)
            mis_metric = MetricValue(
                criterion_id="misconfiguration_exposure",
                value=cal_mis,
                unit="score_0_100",
                evaluation_method="modelled_score",
                provider_module="attack_module",
                provenance=(
                    f"misconfigs={','.join(dict.fromkeys(mis_codes)) or 'none'}",
                    "calibrated_formula=0.65*max+0.35*mean",
                ),
            )

    return {
        "vulnerability_severity": vuln_metric,
        "misconfiguration_exposure": mis_metric,
    }


@dataclass
class _AttackStepEvalResult:
    score_metric: MetricValue
    steps: tuple[PathStepDetail, ...]
    validation_status: PathValidationStatus
    compromised_node_ids: tuple[str, ...]
    conditional_node_ids: tuple[str, ...]
    blocked_node_ids: tuple[str, ...]
    dos_only_node_ids: tuple[str, ...]
    assumptions: tuple[str, ...]
    warnings: tuple[str, ...]


def _evaluate_attack_steps(
    ctx: PathEvaluationContext,
    cand: CandidatePath,
    *,
    has_needs_verif_findings: bool,
) -> _AttackStepEvalResult:
    """Stage: Step-by-step Attack Module transition evaluation honoring deterministic vs legacy & DoS separation."""
    is_legacy = ctx.scenario.simulation_mode == "legacy_heuristic"
    entry_threshold = ENTRY_BREACH_THRESHOLD[ctx.scenario.attacker_skill]
    lateral_threshold = LATERAL_BREACH_THRESHOLD[ctx.scenario.attacker_skill]

    steps: list[PathStepDetail] = []
    compromised: list[str] = []
    conditional_nodes: list[str] = []
    blocked_nodes: list[str] = []
    dos_only_nodes: list[str] = []
    assumptions: list[str] = []
    warnings: list[str] = []
    any_conditional = has_needs_verif_findings
    blocked = False

    # Step 0: Entry point evaluation
    entry_id = cand.node_ids[0]
    (
        entry_prob,
        entry_cves,
        entry_mis,
        entry_defs,
        entry_has_vec,
        entry_dos,
        entry_dos_blocked,
        _det_only_prot,
        det_only_skipped,
    ) = ctx.cached_node_defense(entry_id, True)

    if det_only_skipped:
        warnings.append(
            f"Pominięto podatności DETECTION_ONLY na {entry_id}: "
            f"{', '.join(sorted({d['cve_id'] for d in det_only_skipped}))}."
        )
    if entry_dos and not entry_dos_blocked and not entry_has_vec:
        dos_only_nodes.append(entry_id)

    entry_missing = _node_has_unknown_security_state(ctx.nodes_by_id[entry_id])
    entry_breached = entry_prob >= entry_threshold and (
        entry_has_vec or ctx.scenario.attack_profile == "supply_chain_insider"
    )

    if entry_breached:
        entry_status: str = "allowed"
        compromised.append(entry_id)
        cur_score = entry_prob
    elif not entry_has_vec and entry_missing and not ctx.has_blocking_prot(entry_id) and not is_legacy:
        # Unknown security configuration -> conditional rather than falsely declaring confirmed-blocked or confirmed-breached
        entry_status = "conditional"
        conditional_nodes.append(entry_id)
        any_conditional = True
        cur_score = entry_prob
        assumptions.append(f"Niepełne dane bezpieczeństwa punktu wejścia {entry_id}: {', '.join(entry_missing)}.")
    else:
        entry_status = "blocked"
        blocked = True
        blocked_nodes.append(entry_id)
        cur_score = entry_prob

    steps.append(
        PathStepDetail(
            step_index=0,
            source_id=None,
            target_id=entry_id,
            edge_id=None,
            edge_type="INTERNET_ENTRY",
            stage="Initial Access",
            step_status=entry_status,  # type: ignore[arg-type]
            step_score=round(cur_score, 3),
            via_cves=tuple(v["cve_id"] for v in entry_cves),
            via_misconfigs=tuple(m["code"] for m in entry_mis),
            applied_controls=tuple(entry_defs[:4]),
            blocking_reasons=tuple(entry_defs[:4]) if entry_status == "blocked" else (),
            missing_inputs=tuple(entry_missing) if entry_status == "conditional" else (),
            rationale=(
                f"Punkt wejścia {ctx.nodes_by_id[entry_id].name}: wynik modelowy {cur_score:.3f} (próg {entry_threshold:.2f})."
            ),
        )
    )

    cur_used_cves = entry_cves

    # Subsequent hops along exact candidate edge sequence
    for hop_idx in range(len(cand.edge_ids)):
        src_id = cand.node_ids[hop_idx]
        tgt_id = cand.node_ids[hop_idx + 1]
        eid = cand.edge_ids[hop_idx]
        etype = cand.edge_types[hop_idx]
        contract_status = cand.edge_statuses[hop_idx] if hop_idx < len(cand.edge_statuses) else "allowed"
        contract_missing = cand.edge_missing_inputs[hop_idx] if hop_idx < len(cand.edge_missing_inputs) else ()
        contract_blockers = cand.edge_blocking_controls[hop_idx] if hop_idx < len(cand.edge_blocking_controls) else ()
        edge_obj = ctx.edges_by_id.get(eid)

        prev_b = ctx.boundary_by_comp.get(src_id)
        cur_b = ctx.boundary_by_comp.get(tgt_id)
        crosses_b = bool(prev_b and cur_b and prev_b != cur_b)

        if contract_status == "blocked":
            blocked = True
            blocked_nodes.append(tgt_id)
            steps.append(
                PathStepDetail(
                    step_index=hop_idx + 1,
                    source_id=src_id,
                    target_id=tgt_id,
                    edge_id=eid,
                    edge_type=etype,
                    stage="Lateral Movement (Blocked)",
                    step_status="blocked",
                    step_score=0.0,
                    applied_controls=contract_blockers,
                    blocking_reasons=contract_blockers or (f"Kontrakt relacji {etype} zablokował propagację.",),
                    crosses_boundary=crosses_b,
                    rationale=cand.edge_rationales[hop_idx] if hop_idx < len(cand.edge_rationales) else "Zablokowane przez kontrakt.",
                )
            )
            cur_score = 0.0
            continue

        if contract_status == "conditional":
            any_conditional = True

        src_node = ctx.nodes_by_id[src_id]
        tgt_node = ctx.nodes_by_id[tgt_id]
        tgt_type = ctx.node_type(tgt_id)
        src_has_rce = any(
            any(imp in ("rce", "privilege_escalation") for imp in v.get("impact_types", []))
            for v in cur_used_cves
        ) or (src_node.properties or {}).get("patch_level") == "eol"

        edge_defenses: list[str] = []
        stage = "Lateral Movement"
        if etype == "HOST_TAKEOVER":
            link_factor = 0.96
            stage = "Execution / Host Takeover"
        elif etype in ("CONTAINS", "INTERNAL_CONTAINMENT"):
            link_factor = 0.94
            stage = "Collection / Internal Resource Access"
        elif etype in ("INTERNAL_ESCALATION", "ESCALATES_TO_PARENT"):
            sp = src_node.properties or {}
            up_factor = 0.88 if (sp.get("privileged") is True or sp.get("superuser") is True) else (0.72 if src_has_rce else 0.45)
            if sp.get("run_as_non_root") is True:
                up_factor *= 0.72
                edge_defenses.append("Izolacja non-root")
            if sp.get("read_only_root_fs") is True:
                up_factor *= 0.85
                edge_defenses.append("Read-only root filesystem")
            if sp.get("strict_isolation") is True or sp.get("network_policy_enabled") is True:
                up_factor *= 0.75
                edge_defenses.append("Ścisła izolacja / NetworkPolicy")
            link_factor = round(max(0.15, min(0.95, up_factor)), 3)
            stage = "Privilege Escalation (Internal -> Parent)"
        elif etype in ("HOST_ESCAPE", "HOSTED_ON"):
            escape_factor = 0.78 if src_has_rce else 0.42
            if edge_obj is not None:
                ep = edge_obj.properties or {}
                if ep.get("non_root_runtime") is True:
                    escape_factor *= 0.65
                    edge_defenses.append("Non-root runtime na HOSTED_ON")
                if ep.get("isolation_level") in ("vm_hypervisor", "dedicated_baremetal"):
                    escape_factor *= 0.62
                    edge_defenses.append(f"Izolacja {ep.get('isolation_level')}")
                raw_fns = ep.get("functions")
                if isinstance(raw_fns, list):
                    for fn in raw_fns:
                        if isinstance(fn, dict) and fn.get("enabled") is not False and fn.get("key") == "container_isolation":
                            escape_factor *= 0.65
                            edge_defenses.append("Funkcja połączenia: Izolacja zasobów / cgroups")
            link_factor = round(max(0.10, escape_factor), 3)
            stage = "Privilege Escalation / Breakout"
        elif etype.startswith("SUPPLY_CHAIN_"):
            src_dom = get_blueprint_domain(ctx.node_type(src_id))
            sc_factor = 0.82 if src_dom == "artifactory" else 0.68
            if (src_node.properties or {}).get("xray_scan_enabled") is True:
                sc_factor *= 0.65
                edge_defenses.append("Skanowanie Xray/SCA")
            if (src_node.properties or {}).get("immutable_releases") is True:
                sc_factor *= 0.70
                edge_defenses.append("Immutable releases")
            link_factor = round(max(0.15, min(0.92, sc_factor)), 3)
            stage = "Supply Chain / Poisoning"
        elif edge_obj is not None:
            link_factor, edge_defenses = evaluate_lateral_edge_trust(
                edge=edge_obj,
                target_node=tgt_node,
                attack_profile=ctx.scenario.attack_profile,
                is_legacy_heuristic=is_legacy,
            )
        else:
            link_factor = 0.80

        is_direct_takeover = etype in ("HOST_TAKEOVER", "INTERNAL_CONTAINMENT", "CONTAINS") or (
            etype in ("INTERNAL_ESCALATION", "ESCALATES_TO_PARENT")
            and ((src_node.properties or {}).get("privileged") is True or (src_node.properties or {}).get("superuser") is True)
        )

        if is_direct_takeover:
            nxt_prob = round(cur_score * link_factor, 3)
            used_cves, used_mis, defenses = [], [], list(edge_defenses)
            has_local_vec = True
            has_auth_data_path = True
            tgt_dos: list[dict] = []
            tgt_dos_blocked = False
            tgt_det_skipped: list[dict] = []
        else:
            (
                local_p,
                used_cves,
                used_mis,
                node_defs,
                has_local_vec,
                tgt_dos,
                tgt_dos_blocked,
                _det_p,
                tgt_det_skipped,
            ) = ctx.cached_node_defense(tgt_id, False)
            has_auth_data_path = False
            tgt_def_mult = 0.65 if (ctx.has_blocking_prot(tgt_id) and ctx.scenario.attack_profile != "supply_chain_insider") else 1.0

            if (
                tgt_type is not None
                and getattr(tgt_type, "presentation_scope", "main_graph") == "blueprint_only"
                and getattr(tgt_type, "resource_role", "") == "logical"
                and etype in ("READS_WRITES", "READS_FROM", "WRITES_TO", "ROUTES_TO", "REQUIRES")
            ):
                np = tgt_node.properties or {}
                data_p = 0.96
                if np.get("row_level_security") is True:
                    data_p *= 0.62
                    node_defs = [*node_defs, "Row-Level Security (RLS)"]
                if np.get("encrypted_columns") is True:
                    data_p *= 0.72
                    node_defs = [*node_defs, "Szyfrowanie kolumn"]
                local_p = max(local_p, data_p)
                has_auth_data_path = True
            elif (
                edge_obj is not None
                and (edge_obj.properties or {}).get("auth_mechanism") == "none"
                and etype in ("READS_WRITES", "READS_FROM", "WRITES_TO", "ROUTES_TO", "REQUIRES", "CALLS_API")
            ):
                unauth_base = 0.78 * tgt_def_mult
                if (tgt_node.properties or {}).get("auth_required") is True:
                    unauth_base *= 0.75
                local_p = max(local_p, round(unauth_base, 3))
                has_auth_data_path = True
            elif etype.startswith("SUPPLY_CHAIN_"):
                local_p = max(local_p, round(0.80 * tgt_def_mult, 3))
                has_auth_data_path = True

            defenses = [*edge_defenses, *node_defs]
            if not is_legacy:
                if not has_local_vec and not has_auth_data_path:
                    nxt_prob = 0.0
                else:
                    nxt_prob = round(cur_score * min(0.95, link_factor * local_p), 3)
            else:
                nxt_prob = round(cur_score * min(0.95, link_factor * (0.40 + 0.60 * local_p)), 3)

        if tgt_det_skipped:
            warnings.append(
                f"Pominięto podatności DETECTION_ONLY na {tgt_id}: "
                f"{', '.join(sorted({d['cve_id'] for d in tgt_det_skipped}))}."
            )
        if tgt_dos and not tgt_dos_blocked and not has_local_vec:
            dos_only_nodes.append(tgt_id)

        tgt_missing = list(contract_missing)
        if edge_obj is not None and (edge_obj.properties or {}).get("auth_mechanism") is None:
            tgt_missing.append(f"relationship.{eid}.auth_mechanism")
        if not has_local_vec and not has_auth_data_path:
            tgt_missing.extend(_node_has_unknown_security_state(tgt_node))

        if blocked:
            step_st: str = "blocked"
            blocked_nodes.append(tgt_id)
            cur_score = 0.0
        elif nxt_prob >= lateral_threshold:
            step_st = "conditional" if contract_status == "conditional" else "allowed"
            if step_st == "conditional":
                conditional_nodes.append(tgt_id)
            else:
                compromised.append(tgt_id)
            cur_score = nxt_prob
        elif not is_legacy and not has_local_vec and not has_auth_data_path and tgt_missing and not ctx.has_blocking_prot(tgt_id):
            step_st = "conditional"
            conditional_nodes.append(tgt_id)
            any_conditional = True
            cur_score = nxt_prob
            assumptions.append(f"Krok {src_id}->{tgt_id} warunkowy z powodu nieznanych parametrów ({', '.join(tgt_missing[:3])}).")
        else:
            step_st = "blocked"
            blocked = True
            blocked_nodes.append(tgt_id)
            cur_score = nxt_prob

        steps.append(
            PathStepDetail(
                step_index=hop_idx + 1,
                source_id=src_id,
                target_id=tgt_id,
                edge_id=eid,
                edge_type=etype,
                stage=stage,
                step_status=step_st,  # type: ignore[arg-type]
                step_score=round(cur_score, 3),
                via_cves=tuple(v["cve_id"] for v in used_cves),
                via_misconfigs=tuple(m["code"] for m in used_mis),
                applied_controls=tuple(defenses[:4]),
                blocking_reasons=tuple(defenses[:4]) if step_st == "blocked" else (),
                missing_inputs=tuple(dict.fromkeys(tgt_missing)) if step_st == "conditional" else (),
                crosses_boundary=crosses_b,
                rationale=f"{src_node.name} -> {tgt_node.name} ({etype}): wynik modelowy {cur_score:.3f} (próg {lateral_threshold:.2f}).",
            )
        )
        cur_used_cves = used_cves

    if blocked:
        val_status = PathValidationStatus.BLOCKED
    elif any_conditional:
        val_status = PathValidationStatus.CONDITIONAL
    else:
        val_status = PathValidationStatus.MODEL_ALLOWED

    method = "heuristic_score" if is_legacy else "modelled_score"
    score_metric = MetricValue(
        criterion_id="modelled_success_score",
        value=round(cur_score, 3),
        unit="score_0_1",
        evaluation_method=method,
        provider_module="attack_module",
        provenance=(
            f"simulation_mode={ctx.scenario.simulation_mode}",
            f"profile={ctx.scenario.attack_profile}",
            f"skill={ctx.scenario.attacker_skill}",
            f"validation_status={val_status.value}",
        ),
        assumptions=tuple(dict.fromkeys(assumptions)),
        warnings=tuple(
            dict.fromkeys(
                (
                    *warnings,
                    *(
                        ("Tryb legacy_heuristic (HEURISTIC / UNVALIDATED): nie utożsamiać z prawdopodobieństwem statystycznym.",)
                        if is_legacy
                        else ()
                    ),
                )
            )
        ),
    )

    return _AttackStepEvalResult(
        score_metric=score_metric,
        steps=tuple(steps),
        validation_status=val_status,
        compromised_node_ids=tuple(dict.fromkeys(compromised)),
        conditional_node_ids=tuple(dict.fromkeys(conditional_nodes)),
        blocked_node_ids=tuple(dict.fromkeys(blocked_nodes)),
        dos_only_node_ids=tuple(dict.fromkeys(dos_only_nodes)),
        assumptions=tuple(dict.fromkeys(assumptions)),
        warnings=tuple(dict.fromkeys(warnings)),
    )


def _evaluate_isolated_consequences_and_economics(
    ctx: PathEvaluationContext,
    cand: CandidatePath,
    *,
    required_stages: frozenset[str],
    selected_criteria: frozenset[str],
    attack_eval: _AttackStepEvalResult | None,
) -> tuple[dict[str, MetricValue], PathConsequenceSummary | None]:
    """Stage 4 & 5: Isolated per-path consequence, failure, recovery, data, business & economic evaluation."""
    needs_any = bool(
        required_stages
        & {"blast_radius", "failure_availability", "confidentiality_data", "integrity", "business", "recovery", "economic"}
    )
    if not needs_any:
        return {}, None

    metrics: dict[str, MetricValue] = {}
    path_node_set = set(cand.node_ids)

    # Determine effective compromised set vs DoS-only set for this isolated path
    if attack_eval is not None:
        if attack_eval.validation_status == PathValidationStatus.BLOCKED:
            active_compromised = list(attack_eval.compromised_node_ids)
        elif attack_eval.compromised_node_ids:
            # For conditional paths that evaluate hypothetical scenario consequences, use all path nodes if allowed/conditional
            active_compromised = list(cand.node_ids) if attack_eval.validation_status == PathValidationStatus.CONDITIONAL else list(attack_eval.compromised_node_ids)
        else:
            active_compromised = list(cand.node_ids) if attack_eval.validation_status == PathValidationStatus.CONDITIONAL else []
        dos_only_set = set(attack_eval.dos_only_node_ids)
    else:
        active_compromised = list(cand.node_ids)
        dos_only_set = set()

    pure_dos_path = bool(dos_only_set) and not active_compromised
    disruption_seeds = set(active_compromised) | dos_only_set

    # 1) Isolated Blast Radius & Availability Propagation (honoring RelationshipContracts + HA/failover)
    consequence_nodes: set[str] = set()
    protected_resilience: set[str] = set()
    disrupted_business: list[Any] = []

    if required_stages & {"blast_radius", "failure_availability", "business", "recovery", "economic"}:
        failed_set: set[str] = set(disruption_seeds)
        q: deque[str] = deque(sorted(failed_set))

        # First expand hosted & contained children from failed nodes
        while q:
            cur = q.popleft()
            for child in (*ctx.hosted_children.get(cur, ()), *ctx.parent_children.get(cur, ())):
                if child not in failed_set:
                    failed_set.add(child)
                    q.append(child)

        # Next propagate upstream along AVAILABILITY_PROPAGATION_REL_KINDS honoring HA/failover
        def _is_resilience_protected(cid: str) -> bool:
            if cid in disruption_seeds:
                return False
            node = ctx.nodes_by_id[cid]
            replicas = (node.properties or {}).get("replica_count", 1)
            parent = ctx.host_of.get(cid) or node.parent_id
            host_failed = parent is not None and parent in failed_set
            if isinstance(replicas, (int, float)) and not isinstance(replicas, bool) and replicas >= 2 and not host_failed:
                return True
            for fe in ctx.failover_edges.get(cid, ()):
                if fe.target not in failed_set and not _is_edge_failover_blocked(fe):
                    return True
            return False

        # Check whether each failed node's outage is absorbed by HA/failover before cascading to dependents
        q2: deque[str] = deque(sorted(failed_set))
        visited_cascade: set[str] = set(failed_set)
        while q2:
            cur = q2.popleft()
            # Check if cur has an active directed failover peer that absorbs outage for upstream dependents
            cur_has_healthy_failover = any(
                fe.target not in failed_set and not _is_edge_failover_blocked(fe)
                for fe in ctx.failover_edges.get(cur, ())
            )
            for dep in ctx.outage_dependents.get(cur, ()):
                if dep in visited_cascade:
                    continue
                if cur_has_healthy_failover or _is_resilience_protected(dep):
                    protected_resilience.add(dep)
                    continue
                visited_cascade.add(dep)
                failed_set.add(dep)
                q2.append(dep)

        consequence_nodes = failed_set - path_node_set
        disrupted_business = [
            ctx.nodes_by_id[cid]
            for cid in sorted(failed_set)
            if ctx.node_category(cid) == "Business"
        ]

        total_impacted = len(failed_set)
        metrics["blast_radius"] = MetricValue(
            criterion_id="blast_radius",
            value=float(total_impacted),
            unit="components",
            evaluation_method="deterministic_contract",
            provider_module="failure_module",
            provenance=(
                f"path_nodes={len(disruption_seeds)}",
                f"downstream_consequences={len(consequence_nodes)}",
                f"resilience_protected={len(protected_resilience)}",
            ),
        )

        if "failure_availability" in required_stages:
            total_comps = max(1, len(ctx.nodes_by_id))
            infra_ratio = total_impacted / total_comps
            biz_total = sum(1 for cid in ctx.nodes_by_id if ctx.node_category(cid) == "Business")
            biz_ratio = (len(disrupted_business) / biz_total) if biz_total > 0 else 0.0
            profile_mult = min(1.3, 0.7 + 0.25 * PROFILE_META[ctx.scenario.attack_profile]["outage_mult"])
            avail_score = round(min(100.0, (infra_ratio * 65.0 + biz_ratio * 35.0) * profile_mult), 2)
            metrics["availability_impact"] = MetricValue(
                criterion_id="availability_impact",
                value=avail_score,
                unit="score_0_100",
                evaluation_method="modelled_score",
                provider_module="failure_module",
                provenance=(
                    f"impacted={total_impacted}/{total_comps}",
                    f"disrupted_business={len(disrupted_business)}/{biz_total}",
                    f"resilience_protected={len(protected_resilience)}",
                ),
            )

    # 2) Confidentiality & Data Exposure (via risk_calc.py; strictly 0 for pure DoS!)
    exposed_records_total: int | None = None
    data_breach_nodes: list[str] = []
    data_breaches_detail: list[dict[str, Any]] = []
    data_breach_cost_total = 0.0
    unencrypted_sensitive_breach = False
    has_any_data_volume_declared = False

    if required_stages & {"confidentiality_data", "economic"}:
        cm_for_data = get_cost_model(ctx.scenario.cost_model)
        # Isolated per-path confidentiality scope: compromised path nodes plus their structurally
        # hosted/contained data children (NEVER traverse unrelated lateral branches of other paths!).
        conf_reached: set[str] = set(active_compromised)
        cq = deque(sorted(conf_reached))
        while cq:
            u = cq.popleft()
            for child in (*ctx.hosted_children.get(u, ()), *ctx.parent_children.get(u, ())):
                if child not in conf_reached:
                    conf_reached.add(child)
                    cq.append(child)

        has_conf_metadata = False
        peak_sensitivity = 0.0
        eff_conf_scores: list[float] = []
        rec_sum = 0

        if pure_dos_path:
            has_conf_metadata = True
            eff_conf_scores.append(0.0)
        else:
            exfil_ratio = PROFILE_META[ctx.scenario.attack_profile]["exfil_ratio"]
            for cid in sorted(conf_reached):
                node = ctx.nodes_by_id[cid]
                cat = ctx.node_category(cid)
                p = node.properties or {}
                raw_cls = str(p.get("data_classification") or "").strip().lower()
                is_data_role = cat in _DATA_BEARING_CATEGORIES or node.type_key in _DATA_BEARING_TYPE_KEYS
                if raw_cls or is_data_role or p.get("records_count") or p.get("data_size_gb"):
                    has_conf_metadata = True

                det_exp = evaluate_deterministic_data_exposure(node, cat)
                # Use scenario profile ratio alongside deterministic control stage
                est_exp = estimate_component_data_exposure(
                    node,
                    cat,
                    exposure_ratio=exfil_ratio,
                    encryption_mitigates=False,
                )
                meta_cls = DATA_CLASS_META.get(det_exp["data_classification"], DATA_CLASS_META["internal"])
                sens = float(meta_cls["sensitivity"])
                peak_sensitivity = max(peak_sensitivity, sens)

                # Confidentiality impact score per node respects encryption/RLS stage
                stage_factor = {
                    "none": 0.0,
                    "metadata_exposed": 0.20,
                    "schema_or_index_exposed": 0.35,
                    "encrypted_blob_accessed": 0.40,
                    "plaintext_subset_accessed": 0.65,
                    "plaintext_bulk_exposed": 0.90,
                    "full_exfiltration": 1.0,
                }.get(det_exp["confidentiality_stage"], 0.80)
                if sens > 0:
                    eff_conf_scores.append(round(sens * stage_factor * 100.0, 2))
                elif raw_cls == "public":
                    eff_conf_scores.append(5.0)

                if est_exp["records_source"] in ("declared", "estimated_from_gb"):
                    has_any_data_volume_declared = True
                    rec_cnt = int(est_exp["exposed_records"])
                    rec_sum += rec_cnt
                    if rec_cnt > 0:
                        data_breach_nodes.append(cid)
                        data_breach_cost_total += float(est_exp["breach_cost_pln"])
                        data_breaches_detail.append(
                            {
                                "component_id": cid,
                                "component_name": node.name,
                                "data_classification": est_exp["data_classification"],
                                "data_classification_label": est_exp["data_classification_label"],
                                "total_records": int(est_exp["total_records"]),
                                "exposed_records": rec_cnt,
                                "records_source": est_exp["records_source"],
                                "cost_per_record_pln": float(est_exp["cost_per_record_pln"]),
                                "cost_source": est_exp["cost_source"],
                                "encryption_at_rest": bool(est_exp["encryption_at_rest"]),
                                "breach_cost_pln": round(float(est_exp["breach_cost_pln"]) * cm_for_data["data_mult"], 2),
                            }
                        )
                        if not est_exp["encryption_at_rest"] and sens >= 0.6:
                            unencrypted_sensitive_breach = True

        if "confidentiality_data" in required_stages:
            if not has_conf_metadata:
                metrics["confidentiality_impact"] = MetricValue.unavailable(
                    "confidentiality_impact",
                    unit="score_0_100",
                    provider_module="risk_module",
                    reason="Brak zadeklarowanej klasyfikacji danych (data_classification) ani komponentów danych na ścieżce.",
                )
            else:
                conf_val = round(max(eff_conf_scores, default=0.0), 2)
                metrics["confidentiality_impact"] = MetricValue(
                    criterion_id="confidentiality_impact",
                    value=conf_val,
                    unit="score_0_100",
                    evaluation_method="modelled_score",
                    provider_module="risk_module",
                    provenance=(
                        f"conf_reached_nodes={len(conf_reached)}",
                        f"peak_sensitivity={peak_sensitivity:.2f}",
                        f"pure_dos={pure_dos_path}",
                    ),
                )

            if pure_dos_path:
                exposed_records_total = 0
                metrics["data_exposure"] = MetricValue(
                    criterion_id="data_exposure",
                    value=0.0,
                    unit="records",
                    evaluation_method="deterministic_contract",
                    provider_module="risk_module",
                    provenance=("pure_dos_no_exfiltration=true",),
                )
            elif not has_any_data_volume_declared:
                metrics["data_exposure"] = MetricValue.unavailable(
                    "data_exposure",
                    unit="records",
                    provider_module="risk_module",
                    reason="Brak zadeklarowanych danych wolumenowych (records_count / data_size_gb) na komponentach ścieżki.",
                )
            else:
                exposed_records_total = rec_sum
                metrics["data_exposure"] = MetricValue(
                    criterion_id="data_exposure",
                    value=float(rec_sum),
                    unit="records",
                    evaluation_method="conditional_scenario_estimate",
                    provider_module="risk_module",
                    provenance=(
                        f"breached_nodes={','.join(data_breach_nodes) or 'none'}",
                        f"profile_exfil_ratio={PROFILE_META[ctx.scenario.attack_profile]['exfil_ratio']}",
                    ),
                )

    # 3) Integrity Impact
    if "integrity" in required_stages:
        if pure_dos_path or not active_compromised:
            integ_score = 0.0
            integ_prov = ("pure_dos_or_no_compromise=true",)
        else:
            write_edges = 0
            readonly_edges = 0
            escalations = 0
            for eid, etype in zip(cand.edge_ids, cand.edge_types, strict=False):
                edge = ctx.edges_by_id.get(eid)
                ep = (edge.properties or {}) if edge is not None else {}
                if etype in _ESCALATION_EDGE_TYPES:
                    escalations += 1
                if ep.get("access_scope") == "read_only":
                    readonly_edges += 1
                elif etype in _WRITE_EDGE_TYPES:
                    write_edges += 1

            has_integ_vec = False
            for nid in active_compromised:
                for v in ctx.cves_by_node.get(nid, ()):
                    imps = {str(x).lower() for x in (v.get("impact_types") or [])}
                    if imps & {"rce", "sqli", "privilege_escalation", "integrity_violation", "tampering"}:
                        has_integ_vec = True
                for m in ctx.misconfigs_by_node.get(nid, ()):
                    imps = {str(x).lower() for x in (m.get("impact_types") or [])}
                    if imps & {"rce", "sqli", "privilege_escalation", "tampering", "auth_bypass"}:
                        has_integ_vec = True

            data_targets = sum(
                1 for nid in active_compromised if ctx.node_category(nid) in _DATA_BEARING_CATEGORIES
            )
            base_i = 25.0
            if write_edges > 0:
                base_i += min(30.0, write_edges * 18.0)
            if escalations > 0:
                base_i += min(25.0, escalations * 15.0)
            if has_integ_vec:
                base_i += 15.0
            if data_targets > 0:
                base_i += 12.0
            if ctx.scenario.attack_profile == "ransomware":
                base_i *= 1.25
            if readonly_edges > 0 and write_edges == 0 and escalations == 0:
                base_i *= 0.40
            integ_score = round(min(100.0, base_i), 2)
            integ_prov = (
                f"write_edges={write_edges}",
                f"readonly_edges={readonly_edges}",
                f"escalations={escalations}",
                f"data_targets={data_targets}",
            )

        metrics["integrity_impact"] = MetricValue(
            criterion_id="integrity_impact",
            value=integ_score,
            unit="score_0_100",
            evaluation_method="modelled_score",
            provider_module="attack_module",
            provenance=integ_prov,
        )

    # 4) Recovery Time (ONLY from declared MTTR/RTO or explicit scenario outage_hours!)
    est_recovery_hours: float | None = None
    if required_stages & {"recovery", "economic", "business"}:
        affected_all = set(active_compromised) | dos_only_set | consequence_nodes
        declared_mttrs: list[float] = []
        for cid in sorted(affected_all):
            p = ctx.nodes_by_id[cid].properties or {}
            mttr = get_num(p, "mttr_hours", 0.0)
            if mttr <= 0.0:
                rto_m = get_num(p, "rto_minutes", 0.0) or get_num(p, "rto_target_minutes", 0.0)
                if rto_m > 0.0:
                    mttr = rto_m / 60.0
            if mttr > 0.0:
                declared_mttrs.append(mttr)

        active_comp_set = set(active_compromised)
        backup_compromised = any(_is_backup_at_risk(ctx, cid, active_comp_set) for cid in active_compromised)

        if ctx.scenario.outage_hours is not None:
            est_recovery_hours = round(float(ctx.scenario.outage_hours), 2)
            rec_source = "explicit_scenario_outage_hours"
        elif declared_mttrs:
            base_h = max(declared_mttrs)
            mult = 1.0 if pure_dos_path else PROFILE_META[ctx.scenario.attack_profile]["outage_mult"]
            if backup_compromised and ctx.scenario.attack_profile == "ransomware":
                mult *= 1.5
            est_recovery_hours = round(base_h * mult, 2)
            rec_source = f"max_declared_mttr_rto={base_h:.2f}h*mult={mult:.2f}"
        else:
            est_recovery_hours = None
            rec_source = "missing"

        if "recovery" in required_stages:
            if est_recovery_hours is None:
                metrics["recovery_time"] = MetricValue.unavailable(
                    "recovery_time",
                    unit="hours",
                    provider_module="recovery_module",
                    reason="Brak zadeklarowanych parametrów czasu odtworzenia (mttr_hours / rto_minutes / rto_target_minutes) ani jawnego outage_hours.",
                )
            else:
                metrics["recovery_time"] = MetricValue(
                    criterion_id="recovery_time",
                    value=est_recovery_hours,
                    unit="hours",
                    evaluation_method="conditional_scenario_estimate",
                    provider_module="recovery_module",
                    provenance=(rec_source, f"backup_compromised={backup_compromised}"),
                    assumptions=(
                        ("Powiązany backup (BACKED_UP_BY) znajduje się w zasięgu kompromitacji — wydłużono czas odtworzenia.",)
                        if backup_compromised
                        else ()
                    ),
                )

    # 5) Business Impact
    affected_regimes: list[str] = []
    if required_stages & {"business", "economic"}:
        affected_all = set(active_compromised) | dos_only_set | consequence_nodes
        has_business_meta = bool(disrupted_business)
        biz_hourly_sum = 0.0
        reputation_sum = 0.0
        mtd_exceeded_count = 0
        for cid in sorted(affected_all):
            node = ctx.nodes_by_id[cid]
            p = node.properties or {}
            reg = str(p.get("regulatory_regime") or "").strip().lower()
            if reg and reg != "none":
                affected_regimes.append(reg)
                has_business_meta = True
            dc = str(p.get("data_classification") or "").strip().lower()
            if dc in ("pii_rodo", "financial_pci"):
                affected_regimes.append("rodo_gdpr" if dc == "pii_rodo" else "pci_dss")
                has_business_meta = True
            dt = get_num(p, "downtime_cost_per_hour_pln", 0.0)
            rev = get_num(p, "revenue_per_hour_pln", 0.0)
            sla = get_num(p, "sla_penalty_per_hour_pln", 0.0)
            rep = get_num(p, "reputational_loss_pln", 0.0)
            if dt > 0 or rev > 0 or sla > 0 or rep > 0:
                has_business_meta = True
                biz_hourly_sum += max(dt, rev) + sla
                reputation_sum += rep
            mtd_h = get_num(p, "max_tolerable_downtime_hours", 0.0)
            if mtd_h > 0 and est_recovery_hours is not None and est_recovery_hours > mtd_h:
                mtd_exceeded_count += 1

        affected_regimes = sorted(set(affected_regimes))

        if "business" in required_stages:
            if not has_business_meta:
                metrics["business_impact"] = MetricValue.unavailable(
                    "business_impact",
                    unit="score_0_100",
                    provider_module="risk_module",
                    reason="Brak komponentów biznesowych (Business) ani zadeklarowanych parametrów wpływu biznesowego/regulacyjnego na dotkniętych komponentach.",
                )
            else:
                b_score = 0.0
                b_score += min(35.0, len(disrupted_business) * 22.0)
                b_score += min(25.0, len(affected_regimes) * 14.0)
                if biz_hourly_sum > 0:
                    b_score += min(25.0, (biz_hourly_sum / 25_000.0) * 25.0)
                if reputation_sum > 0:
                    b_score += min(15.0, (reputation_sum / 200_000.0) * 15.0)
                if mtd_exceeded_count > 0:
                    b_score += 15.0
                metrics["business_impact"] = MetricValue(
                    criterion_id="business_impact",
                    value=round(min(100.0, b_score), 2),
                    unit="score_0_100",
                    evaluation_method="modelled_score",
                    provider_module="risk_module",
                    provenance=(
                        f"disrupted_business={len(disrupted_business)}",
                        f"regimes={','.join(affected_regimes) or 'none'}",
                        f"mtd_exceeded={mtd_exceeded_count}",
                    ),
                )

    # 6) Economic criteria (Cost Module + Risk Module + strict methodological separation)
    scenario_loss_pln: float | None = None
    estimated_scenario_loss_pln: float | None = None
    downtime_cost_pln: float | None = None
    recovery_cost_pln: float | None = None
    data_breach_cost_pln: float | None = None
    reputational_loss_pln: float | None = None
    potential_regulatory_penalty_pln: float | None = None
    potential_regulatory_penalty_max_pln: float | None = None
    cost_model_key_used: str | None = None
    regulatory_regimes_detail: list[dict[str, Any]] = []

    if "economic" in required_stages:
        # 6a. expected_financial_loss is ALWAYS unavailable without a calibrated probability model (Section 13).
        # Emit into path.metrics ONLY when explicitly requested so unrelated economic queries are not marked PARTIAL.
        if not selected_criteria or "expected_financial_loss" in selected_criteria:
            metrics["expected_financial_loss"] = MetricValue.unavailable(
                "expected_financial_loss",
                unit="PLN",
                provider_module="cost_module",
                reason=EXPECTED_FINANCIAL_LOSS_UNAVAILABLE_REASON,
            )

        cm = get_cost_model(ctx.scenario.cost_model)
        cost_model_key_used = str(cm["key"])
        worst_cm = get_cost_model("worst_case_stress")
        affected_all = set(active_compromised) | dos_only_set | consequence_nodes
        active_comp_set = set(active_compromised)

        # 6b. Technical recovery_cost (strictly declared replacement/setup + DFIR, separated from downtime!)
        has_recovery_inputs = False
        rec_cost_acc = 0.0
        rec_cost_worst_acc = 0.0
        for cid in sorted(active_compromised):
            node = ctx.nodes_by_id[cid]
            p = node.properties or {}
            ir_decl = get_num(p, "incident_response_cost_pln", 0.0)
            rep_base = get_num(p, "replacement_cost_pln", 0.0) or get_num(p, "setup_cost_pln", 0.0)
            if ir_decl > 0:
                has_recovery_inputs = True
                rec_cost_acc += ir_decl * cm["ir_mult"]
                rec_cost_worst_acc += ir_decl * worst_cm["ir_mult"]
            if rep_base > 0:
                has_recovery_inputs = True
                has_safe_backup = _has_verified_safe_backup(ctx, cid, p, active_comp_set)
                if ctx.scenario.attack_profile == "ransomware":
                    rep_pct = 0.25 if has_safe_backup else 0.85
                else:
                    rep_pct = 0.15 if has_safe_backup else 0.35
                rec_cost_acc += rep_base * rep_pct * cm["replacement_mult"]
                rec_cost_worst_acc += rep_base * rep_pct * worst_cm["replacement_mult"]

        if has_recovery_inputs:
            recovery_cost_pln = round(rec_cost_acc, 2)
            metrics["recovery_cost"] = MetricValue(
                criterion_id="recovery_cost",
                value=recovery_cost_pln,
                unit="PLN",
                evaluation_method="conditional_scenario_estimate",
                provider_module="recovery_module",
                provenance=(f"cost_model={cm['key']}", "source=declared_replacement_setup_ir_only"),
            )
        else:
            metrics["recovery_cost"] = MetricValue.unavailable(
                "recovery_cost",
                unit="PLN",
                provider_module="recovery_module",
                reason="Brak zadeklarowanych kosztów technicznego odtworzenia (replacement_cost_pln / setup_cost_pln / incident_response_cost_pln).",
            )

        # 6c. Operational downtime_cost (strictly separated from recovery_cost!)
        has_downtime_rates = False
        dt_acc = 0.0
        dt_worst_acc = 0.0
        if est_recovery_hours is not None and est_recovery_hours > 0.0:
            for cid in sorted(affected_all):
                node = ctx.nodes_by_id[cid]
                p = node.properties or {}
                cat = ctx.node_category(cid)
                dt_decl = get_num(p, "downtime_cost_per_hour_pln", 0.0)
                rev_rate = get_num(p, "revenue_per_hour_pln", 0.0) if cat == "Business" else 0.0
                dt_rate = dt_decl if dt_decl > 0 else rev_rate
                sla_rate = get_num(p, "sla_penalty_per_hour_pln", 0.0)
                team_sz = int(get_num(p, "team_size_dependent", 0.0)) if cat == "Business" else 0
                emp_rate = get_num(p, "avg_employee_hourly_cost_pln", 120.0 if team_sz > 0 else 0.0)
                team_rate = team_sz * emp_rate
                if dt_rate > 0 or sla_rate > 0 or team_rate > 0:
                    has_downtime_rates = True
                    dt_acc += (dt_rate + team_rate) * est_recovery_hours * cm["downtime_mult"]
                    dt_acc += sla_rate * est_recovery_hours * cm["sla_mult"]
                    dt_worst_acc += (dt_rate + team_rate) * est_recovery_hours * worst_cm["downtime_mult"]
                    dt_worst_acc += sla_rate * est_recovery_hours * worst_cm["sla_mult"]

        if has_downtime_rates and est_recovery_hours is not None:
            downtime_cost_pln = round(dt_acc, 2)
            metrics["downtime_cost"] = MetricValue(
                criterion_id="downtime_cost",
                value=downtime_cost_pln,
                unit="PLN",
                evaluation_method="conditional_scenario_estimate",
                provider_module="cost_module",
                provenance=(
                    f"cost_model={cm['key']}",
                    f"outage_hours={est_recovery_hours}",
                    "source=declared_downtime_revenue_sla_team_rates",
                ),
            )
        else:
            metrics["downtime_cost"] = MetricValue.unavailable(
                "downtime_cost",
                unit="PLN",
                provider_module="cost_module",
                reason=(
                    "Brak zadeklarowanego czasu przestoju (mttr_hours / rto_minutes / outage_hours)."
                    if est_recovery_hours is None
                    else "Brak zadeklarowanych stawek kosztu przestoju, przychodu lub kar SLA na dotkniętych komponentach."
                ),
            )

        # 6d. worst_case_financial_loss (consistently applies worst_case_stress across ALL loss components!)
        rep_loss_acc = 0.0
        rep_loss_base_acc = 0.0
        has_rep_declared = False
        for cid in sorted(affected_all):
            rep_val = get_num(ctx.nodes_by_id[cid].properties or {}, "reputational_loss_pln", 0.0)
            if rep_val > 0:
                has_rep_declared = True
                rep_loss_acc += rep_val * worst_cm["reputation_mult"]
                rep_loss_base_acc += rep_val * cm["reputation_mult"]

        legal_max_pln = 0.0
        legal_base_pln = 0.0
        has_legal = False
        if active_compromised:
            reg_nodes = [(ctx.nodes_by_id[cid], ctx.node_category(cid)) for cid in sorted(affected_all)]
            inc_kind = "ransomware_double_extortion" if ctx.scenario.attack_profile == "ransomware" else "data_breach"
            legal = estimate_legal_penalties(
                affected_nodes=reg_nodes,
                incident_kind=inc_kind,
                total_exposed_records=exposed_records_total or 0,
                outage_hours=est_recovery_hours or 0.0,
                unencrypted_breach=unencrypted_sensitive_breach,
            )
            if legal["regimes"]:
                has_legal = True
                legal_max_pln = float(legal["total_max_pln"])
                for reg in legal["regimes"]:
                    reg_potential = (
                        round(float(reg["max_penalty_pln"]), 2)
                        if cm["use_max_legal"]
                        else round(float(reg["expected_penalty_pln"]) * cm["legal_mult"], 2)
                    )
                    legal_base_pln = round(legal_base_pln + reg_potential, 2)
                    regulatory_regimes_detail.append(
                        {
                            "regime": reg["regime"],
                            "name": reg["name"],
                            "affected_components": list(reg.get("affected_components") or []),
                            "potential_penalty_pln": reg_potential,
                            "max_penalty_pln": round(float(reg["max_penalty_pln"]), 2),
                            "basis": reg.get("basis") or "",
                            "rationale": reg.get("rationale") or "",
                            "formula": reg.get("formula") or "",
                        }
                    )

        if has_any_data_volume_declared:
            data_breach_cost_pln = round(data_breach_cost_total * cm["data_mult"], 2)
        if has_rep_declared:
            reputational_loss_pln = round(rep_loss_base_acc, 2)
        if has_legal:
            potential_regulatory_penalty_pln = round(legal_base_pln, 2)
            potential_regulatory_penalty_max_pln = round(legal_max_pln, 2)

        has_any_financial_signal = (
            has_recovery_inputs
            or has_downtime_rates
            or has_any_data_volume_declared
            or has_rep_declared
            or has_legal
        )
        if has_any_financial_signal:
            downtime_worst = round(dt_worst_acc, 2) if has_downtime_rates else 0.0
            recovery_worst = round(rec_cost_worst_acc, 2) if has_recovery_inputs else 0.0
            breach_worst = round(data_breach_cost_total * worst_cm["data_mult"], 2)
            rep_worst = round(rep_loss_acc, 2)
            scenario_loss_pln = round(
                downtime_worst
                + recovery_worst
                + breach_worst
                + legal_max_pln
                + rep_worst,
                2,
            )
            estimated_scenario_loss_pln = round(
                (downtime_cost_pln or 0.0)
                + (recovery_cost_pln or 0.0)
                + (data_breach_cost_pln or 0.0)
                + (reputational_loss_pln or 0.0)
                + (potential_regulatory_penalty_pln or 0.0),
                2,
            )
            econ_warnings: tuple[str, ...] = ()
            if cm.get("weight_by_probability"):
                econ_warnings = (
                    (
                        "Wybrany model kosztów (fair_ale) definiuje ważenie prawdopodobieństwem P, lecz w analizie "
                        "indywidualnego scenariusza zastosowano wyłącznie mnożniki wtórne (SLF) bez ważenia "
                        "nieskalibrowanym wynikiem modelowym."
                    ),
                )
            metrics["worst_case_financial_loss"] = MetricValue(
                criterion_id="worst_case_financial_loss",
                value=scenario_loss_pln,
                unit="PLN",
                evaluation_method="conditional_scenario_estimate",
                provider_module="cost_module",
                provenance=(
                    "scenario_conditional_loss_not_expected_value",
                    "cost_model=worst_case_stress",
                    f"downtime_worst={downtime_worst}",
                    f"recovery_worst={recovery_worst}",
                    f"data_breach_worst={breach_worst}",
                    f"legal_max={legal_max_pln}",
                ),
                warnings=econ_warnings,
            )
        else:
            metrics["worst_case_financial_loss"] = MetricValue.unavailable(
                "worst_case_financial_loss",
                unit="PLN",
                provider_module="cost_module",
                reason="Brak zadeklarowanych danych ekonomicznych, wolumenów danych ani reżimów regulacyjnych do wyceny straty scenariuszowej.",
            )

    summary = PathConsequenceSummary(
        path_node_ids=cand.node_ids,
        compromised_node_ids=attack_eval.compromised_node_ids if attack_eval is not None else (),
        conditional_node_ids=attack_eval.conditional_node_ids if attack_eval is not None else (),
        blocked_node_ids=attack_eval.blocked_node_ids if attack_eval is not None else (),
        consequence_node_ids=tuple(sorted(consequence_nodes)),
        disrupted_business_ids=tuple(b.id for b in disrupted_business),
        data_breach_node_ids=tuple(sorted(set(data_breach_nodes))),
        dos_only_node_ids=tuple(sorted(dos_only_set)),
        protected_by_resilience_ids=tuple(sorted(protected_resilience)),
        exposed_records=exposed_records_total,
        estimated_recovery_hours=est_recovery_hours,
        scenario_loss_pln=scenario_loss_pln,
        estimated_scenario_loss_pln=estimated_scenario_loss_pln,
        downtime_cost_pln=downtime_cost_pln,
        recovery_cost_pln=recovery_cost_pln,
        data_breach_cost_pln=data_breach_cost_pln,
        reputational_loss_pln=reputational_loss_pln,
        potential_regulatory_penalty_pln=potential_regulatory_penalty_pln,
        potential_regulatory_penalty_max_pln=potential_regulatory_penalty_max_pln,
        cost_model_key=cost_model_key_used,
        affected_regimes=tuple(affected_regimes),
        regulatory_regimes_detail=tuple(regulatory_regimes_detail),
        data_breaches_detail=tuple(data_breaches_detail),
    )
    return metrics, summary


def evaluate_candidate_path(
    ctx: PathEvaluationContext,
    cand: CandidatePath,
    *,
    required_stages: frozenset[str],
    selected_criteria: frozenset[str] = frozenset(),
) -> AttackPath:
    """Evaluate one isolated CandidatePath across only the required metric stages."""
    metrics: dict[str, MetricValue] = {}
    finding_refs: list[str] = []
    control_refs: list[str] = []
    assumptions: list[str] = []
    warnings: list[str] = []
    has_needs_verif = False

    # 1. Exact topological hop count (always O(1))
    metrics["shortest_path"] = MetricValue(
        criterion_id="shortest_path",
        value=float(cand.hop_count),
        unit="hops",
        evaluation_method="exact",
        provider_module="topology",
        provenance=(f"edge_count={cand.hop_count}",),
    )

    # 2. Threat Modeling risk metrics (when stage requested)
    if "threat_findings" in required_stages:
        tm_metrics, tm_refs, has_needs_verif = _evaluate_threat_risk_metrics(ctx, cand)
        metrics.update(tm_metrics)
        finding_refs.extend(tm_refs)

    # 3. Controls & Complexity
    if "controls" in required_stages:
        ctrl_metrics, c_refs, _crossings, _unk_cnt = _evaluate_controls_and_complexity(ctx, cand)
        metrics.update(ctrl_metrics)
        control_refs.extend(c_refs)

    # 4. Vulnerabilities & Misconfigurations
    if "vulnerabilities" in required_stages:
        metrics.update(_evaluate_vuln_and_misconfig_metrics(ctx, cand))

    # 5. Step-by-step Attack Module evaluation & path validation classification.
    # Run attack-step validation whenever vuln_scan is available OR attack_step/integrity was requested so
    # BLOCKED / CONDITIONAL / DoS-only separation stays consistent across ALL criteria (H1).
    # When no vuln_scan was provided and only topological/TM criteria run, label paths TOPOLOGICAL_ONLY
    # (never conflating topological reachability with confirmed compromise!) and still emit Step 0 (M2).
    attack_eval: _AttackStepEvalResult | None = None
    if ctx.vuln_scan is not None or "attack_step" in required_stages or "integrity" in required_stages:
        attack_eval = _evaluate_attack_steps(ctx, cand, has_needs_verif_findings=has_needs_verif)
        if not selected_criteria or "modelled_success_score" in selected_criteria or "attack_step" in required_stages:
            metrics["modelled_success_score"] = attack_eval.score_metric
        assumptions.extend(attack_eval.assumptions)
        warnings.extend(attack_eval.warnings)
        validation_status = attack_eval.validation_status
        steps = attack_eval.steps
    else:
        if "blocked" in cand.edge_statuses:
            validation_status = PathValidationStatus.BLOCKED
        elif "conditional" in cand.edge_statuses or has_needs_verif:
            validation_status = PathValidationStatus.CONDITIONAL
        else:
            validation_status = PathValidationStatus.TOPOLOGICAL_ONLY
        entry_id = cand.node_ids[0]
        entry_step = PathStepDetail(
            step_index=0,
            source_id=None,
            target_id=entry_id,
            edge_id=None,
            edge_type="INTERNET_ENTRY",
            stage="Entry Component (Topological)",
            step_status="allowed",
            rationale=f"Punkt wejścia {ctx.nodes_by_id[entry_id].name} (walidacja topologiczno-kontraktowa bez skanu CVE).",
        )
        hop_steps = tuple(
            PathStepDetail(
                step_index=idx + 1,
                source_id=cand.node_ids[idx],
                target_id=cand.node_ids[idx + 1],
                edge_id=cand.edge_ids[idx],
                edge_type=cand.edge_types[idx],
                stage="Contract Traversal",
                step_status=cand.edge_statuses[idx] if idx < len(cand.edge_statuses) else "allowed",
                blocking_reasons=cand.edge_blocking_controls[idx] if idx < len(cand.edge_blocking_controls) else (),
                missing_inputs=cand.edge_missing_inputs[idx] if idx < len(cand.edge_missing_inputs) else (),
                rationale=cand.edge_rationales[idx] if idx < len(cand.edge_rationales) else "",
            )
            for idx in range(len(cand.edge_ids))
        )
        steps = (entry_step, *hop_steps)

    # 6. Isolated Consequence & Economic Evaluation (lazy!)
    cons_metrics, consequences = _evaluate_isolated_consequences_and_economics(
        ctx,
        cand,
        required_stages=required_stages,
        selected_criteria=selected_criteria,
        attack_eval=attack_eval,
    )
    metrics.update(cons_metrics)

    # Collect evidence references along path nodes
    ev_refs: list[str] = []
    for nid in cand.node_ids:
        ev_refs.extend(ctx.evidence_refs_by_comp.get(nid, ()))

    # Aggregate metric-level warnings
    for mv in metrics.values():
        warnings.extend(mv.warnings)
        assumptions.extend(mv.assumptions)

    # Compute evaluation_status strictly over selected criteria (avoiding false PARTIAL from unrequested side-metrics)
    relevant_metrics = (
        [mv for cid, mv in metrics.items() if cid in selected_criteria]
        if selected_criteria
        else list(metrics.values())
    )
    if validation_status == PathValidationStatus.BLOCKED:
        eval_status = PathEvaluationStatus.BLOCKED
    elif any(mv.presence in (MetricPresence.UNAVAILABLE, MetricPresence.UNKNOWN) for mv in relevant_metrics):
        eval_status = PathEvaluationStatus.PARTIAL
    else:
        eval_status = PathEvaluationStatus.COMPLETE

    eval_method = (
        "heuristic_score"
        if ctx.scenario.simulation_mode == "legacy_heuristic"
        else "deterministic_contract"
    )
    eval_digest = compute_evaluation_digest(
        cand.id,
        EVALUATION_VERSION,
        metrics,
        validation_status.value,
    )

    return AttackPath(
        id=cand.id,
        snapshot_id=ctx.snapshot_id,
        entry_component_id=cand.entry_component_id,
        target_component_id=cand.target_component_id,
        node_ids=cand.node_ids,
        node_names=tuple(ctx.nodes_by_id[nid].name for nid in cand.node_ids),
        node_codes=tuple(ctx.comp_codes.get(nid, nid) for nid in cand.node_ids),
        edge_ids=cand.edge_ids,
        edge_types=cand.edge_types,
        hop_count=cand.hop_count,
        scenario_context=ctx.scenario,
        validation_status=validation_status,
        finding_references=tuple(dict.fromkeys(finding_refs)),
        control_references=tuple(dict.fromkeys(control_refs)),
        metrics=metrics,
        evaluation_status=eval_status,
        evaluation_method=eval_method,
        evaluation_version=EVALUATION_VERSION,
        evaluation_digest=eval_digest,
        evidence_references=tuple(dict.fromkeys(ev_refs)),
        assumptions=tuple(dict.fromkeys(assumptions)),
        warnings=tuple(dict.fromkeys(warnings)),
        steps=steps,
        consequences=consequences,
    )
