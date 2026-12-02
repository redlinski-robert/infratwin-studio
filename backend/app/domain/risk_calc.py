"""Shared financial loss, data breach, and legal/regulatory penalty estimation engine."""
from __future__ import annotations

from typing import Any

from app.domain.sim_engine.controls import evaluate_data_protection_stage
from app.domain.sim_engine.vulnerabilities import DataConfidentialityStage

# Default estimated direct cost per leaked record (PLN) when user doesn't set cost_per_leaked_record_pln
DATA_CLASS_META: dict[str, dict[str, Any]] = {
    "public": {"label": "Publiczne", "pln_per_record": 0.0, "sensitivity": 0.0},
    "internal": {"label": "Wewnętrzne", "pln_per_record": 2.5, "sensitivity": 0.25},
    "confidential": {"label": "Poufne (tajemnica przedsiębiorstwa)", "pln_per_record": 14.0, "sensitivity": 0.65},
    "pii_rodo": {"label": "Dane osobowe (RODO / GDPR)", "pln_per_record": 24.0, "sensitivity": 0.85},
    "financial_pci": {"label": "Dane finansowe / płatnicze (PCI-DSS)", "pln_per_record": 36.0, "sensitivity": 1.0},
    "classified": {"label": "Dane wrażliwe / klasyfikowane", "pln_per_record": 65.0, "sensitivity": 1.0},
}

REGULATORY_CATALOG: dict[str, dict[str, Any]] = {
    "rodo_gdpr": {
        "name": "RODO / GDPR (Art. 83)",
        "turnover_pct": 0.04,
        "statutory_cap_pln": 86_000_000.0,  # ~20 mln EUR
        "base_min_fine_pln": 45_000.0,
        "obligations": [
            "Zgłoszenie naruszenia do Prezesa UODO w ciągu 72 godzin (Art. 33 RODO)",
            "Zawiadomienie osób, których dane dotyczą, o wysokim ryzyku naruszenia (Art. 34 RODO)",
        ],
    },
    "nis2": {
        "name": "Dyrektywa NIS2",
        "turnover_pct": 0.02,
        "statutory_cap_pln": 43_000_000.0,  # ~10 mln EUR
        "base_min_fine_pln": 60_000.0,
        "obligations": [
            "Wczesne ostrzeżenie do właściwego CSIRT w ciągu 24 godzin od wykrycia incydentu",
            "Pełne zgłoszenie incydentu poważnego w ciągu 72 godzin oraz raport końcowy do 30 dni",
        ],
    },
    "dora": {
        "name": "Rozporządzenie DORA (sektor finansowy)",
        "turnover_pct": 0.02,
        "statutory_cap_pln": 43_000_000.0,
        "base_min_fine_pln": 120_000.0,
        "obligations": [
            "Klasyfikacja i zgłoszenie poważnego incydentu ICT do KNF (wstępne, pośrednie, końcowe)",
            "Analiza przyczyn źródłowych (post-incident review) i audyt odporności operacyjnej",
        ],
    },
    "pci_dss": {
        "name": "Standard PCI-DSS (organizacje płatnicze)",
        "turnover_pct": 0.01,
        "statutory_cap_pln": 4_500_000.0,
        "base_min_fine_pln": 85_000.0,
        "obligations": [
            "Obowiązkowy audyt kryminalistyczny PFI (PCI Forensic Investigator)",
            "Powiadomienie agenta rozliczeniowego i organizacji kartowych (Visa/Mastercard)",
        ],
    },
    "ksc_pl": {
        "name": "Ustawa o KSC (Krajowy System Cyberbezpieczeństwa)",
        "turnover_pct": 0.01,
        "statutory_cap_pln": 1_000_000.0,
        "base_min_fine_pln": 25_000.0,
        "obligations": [
            "Zgłoszenie incydentu poważnego do CSIRT NASK / GOV / MON nie później niż w 24h",
        ],
    },
    "rodo_nis2": {
        "name": "RODO (Art. 83) + Dyrektywa NIS2 (kumulacja)",
        "turnover_pct": 0.06,
        "statutory_cap_pln": 129_000_000.0,
        "base_min_fine_pln": 110_000.0,
        "obligations": [
            "Zgłoszenie naruszenia danych osobowych do Prezesa UODO w ciągu 72h (RODO Art. 33)",
            "Wczesne ostrzeżenie do CSIRT w 24h oraz zgłoszenie incydentu w 72h (NIS2)",
            "Zawiadomienie poszkodowanych osób i wdrożenie środków naprawczych",
        ],
    },
}


def get_num(props: dict, key: str, default: float = 0.0) -> float:
    val = props.get(key)
    if isinstance(val, (int, float)):
        return float(val)
    return default


def estimate_component_data_exposure(
    node,
    category: str,
    exposure_ratio: float = 1.0,
    encryption_mitigates: bool = False,
) -> dict:
    """Estimate leaked/exposed records and direct data breach cost (PLN) for a single component."""
    p = node.properties
    data_cls = str(p.get("data_classification") or "")
    if not data_cls:
        data_cls = "internal" if category in ("Database", "Storage", "Cache") else "public"
    meta = DATA_CLASS_META.get(data_cls, DATA_CLASS_META["internal"])

    declared_records = p.get("records_count")
    if isinstance(declared_records, (int, float)) and declared_records > 0:
        total_records = int(declared_records)
        records_source = "declared"
    elif meta["sensitivity"] > 0 and get_num(p, "data_size_gb") > 0:
        # Conservative heuristic: ~250 records per GB when size known but records_count unset
        total_records = int(get_num(p, "data_size_gb") * 250)
        records_source = "estimated_from_gb"
    else:
        total_records = 0
        records_source = "none"

    encrypted = p.get("encryption_at_rest") is True
    effective_ratio = exposure_ratio
    if encrypted and encryption_mitigates:
        effective_ratio *= 0.25

    exposed_records = int(round(total_records * min(1.0, max(0.0, effective_ratio))))

    declared_per_rec = p.get("cost_per_leaked_record_pln")
    if isinstance(declared_per_rec, (int, float)) and declared_per_rec >= 0:
        cost_per_rec = float(declared_per_rec)
        cost_source = "declared"
    else:
        cost_per_rec = float(meta["pln_per_record"])
        cost_source = "heuristic"

    breach_cost_pln = round(exposed_records * cost_per_rec, 2)
    return {
        "component_id": node.id,
        "component_name": node.name,
        "data_classification": data_cls,
        "data_classification_label": meta["label"],
        "sensitivity": meta["sensitivity"],
        "total_records": total_records,
        "exposed_records": exposed_records,
        "records_source": records_source,
        "cost_per_record_pln": cost_per_rec,
        "cost_source": cost_source,
        "encryption_at_rest": encrypted,
        "breach_cost_pln": breach_cost_pln,
    }


def evaluate_deterministic_data_exposure(
    node,
    category: str,
    *,
    base_stage: DataConfidentialityStage = DataConfidentialityStage.PLAINTEXT_BULK_EXPOSED,
    kms_key_isolated: bool | None = None,
) -> dict[str, Any]:
    """Deterministic control-aware data exposure assessment replacing legacy 0.25 multiplier (INFRA-101)."""
    p = node.properties
    enc = p.get("encryption_at_rest") if "encryption_at_rest" in p else None
    rls = p.get("row_level_security") if "row_level_security" in p else None
    stage, rationale = evaluate_data_protection_stage(
        base_stage=base_stage,
        encryption_at_rest=enc,
        kms_key_isolated=kms_key_isolated,
        rls_or_partitioning=rls,
    )
    stage_ratio_map = {
        DataConfidentialityStage.NONE: 0.0,
        DataConfidentialityStage.METADATA_EXPOSED: 0.0,
        DataConfidentialityStage.SCHEMA_OR_INDEX_EXPOSED: 0.0,
        DataConfidentialityStage.ENCRYPTED_BLOB_ACCESSED: 0.0,
        DataConfidentialityStage.PLAINTEXT_SUBSET_ACCESSED: 0.25,
        DataConfidentialityStage.PLAINTEXT_BULK_EXPOSED: 0.85,
        DataConfidentialityStage.FULL_EXFILTRATION: 1.0,
    }
    exposure = estimate_component_data_exposure(
        node,
        category,
        exposure_ratio=stage_ratio_map[stage],
        encryption_mitigates=False,
    )
    return {
        **exposure,
        "confidentiality_stage": stage.value,
        "protection_rationale": rationale,
        "plaintext_records_exposed": exposure["exposed_records"],
    }


def estimate_legal_penalties(
    affected_nodes: list[tuple[Any, str]],
    incident_kind: str,
    total_exposed_records: int,
    outage_hours: float,
    unencrypted_breach: bool,
    permanent_data_loss: bool = False,
) -> dict:
    """Estimate realistic & statutory maximum legal/regulatory penalties across impacted components."""
    regimes_seen: dict[str, dict[str, Any]] = {}

    for node, _cat in affected_nodes:
        p = node.properties
        regime = str(p.get("regulatory_regime") or "none")
        data_cls = str(p.get("data_classification") or "")
        # Infer regime if user marked data as pii_rodo or financial_pci even if regulatory_regime unset
        if regime == "none":
            if data_cls == "pii_rodo":
                regime = "rodo_gdpr"
            elif data_cls == "financial_pci":
                regime = "pci_dss"
            else:
                continue

        spec = REGULATORY_CATALOG.get(regime)
        if not spec:
            continue

        entry = regimes_seen.setdefault(
            regime,
            {
                "regime": regime,
                "name": spec["name"],
                "components": [],
                "max_revenue_pln": 0.0,
                "explicit_cap_pln": 0.0,
                "obligations": list(spec["obligations"]),
                "spec": spec,
            },
        )
        entry["components"].append(node.name)
        rev = get_num(p, "annual_revenue_pln", 0.0)
        if rev > entry["max_revenue_pln"]:
            entry["max_revenue_pln"] = rev
        cap = get_num(p, "legal_penalty_max_pln", 0.0)
        if cap > entry["explicit_cap_pln"]:
            entry["explicit_cap_pln"] = cap

    items: list[dict] = []
    total_expected = 0.0
    total_max = 0.0
    all_obligations: list[str] = []

    for regime, info in regimes_seen.items():
        spec = info["spec"]
        # Determine statutory ceiling
        if info["explicit_cap_pln"] > 0:
            max_fine = info["explicit_cap_pln"]
            basis = "zadeklarowany pułap w komponencie"
        elif info["max_revenue_pln"] > 0:
            rev_cap = info["max_revenue_pln"] * spec["turnover_pct"]
            max_fine = max(rev_cap, spec["base_min_fine_pln"])
            # For RODO/NIS2 legal cap is max(statutory_cap, % of turnover) for large orgs,
            # but for SMEs realistic statutory enforcement tracks % of annual turnover.
            max_fine = min(max_fine, spec["statutory_cap_pln"]) if rev_cap < spec["statutory_cap_pln"] else rev_cap
            basis = f"{int(spec['turnover_pct'] * 100)}% z rocznego obrotu ({info['max_revenue_pln']:,.0f} PLN)"
        else:
            # Conservative SME default ceiling when neither turnover nor explicit cap is entered
            max_fine = min(spec["statutory_cap_pln"], spec["base_min_fine_pln"] * 12)
            basis = "szacunek bazowy (brak zadeklarowanego obrotu)"

        # Compute realistic expected fine fraction based on incident severity
        severity_factor = 0.0
        reason_parts: list[str] = []

        if incident_kind in ("data_breach", "ransomware_double_extortion"):
            if total_exposed_records >= 100_000:
                severity_factor = 0.35
                reason_parts.append("masowy wyciek (>100 tys. rekordów)")
            elif total_exposed_records >= 10_000:
                severity_factor = 0.22
                reason_parts.append("duży wyciek (>10 tys. rekordów)")
            elif total_exposed_records > 0:
                severity_factor = 0.12
                reason_parts.append("wyciek danych wrażliwych")
            else:
                severity_factor = 0.08
                reason_parts.append("naruszenie bezpieczeństwa systemu regulowanego")

            if unencrypted_breach:
                severity_factor *= 1.35
                reason_parts.append("brak szyfrowania w spoczynku (okoliczność obciążająca)")
            if incident_kind == "ransomware_double_extortion":
                severity_factor *= 1.15
                reason_parts.append("podwójne wymuszenie (ransomware + ekfiltracja)")

        elif incident_kind == "availability_outage":
            if permanent_data_loss:
                severity_factor = 0.28
                reason_parts.append("trwała utrata danych (naruszenie Art. 32 RODO / ciągłości)")
            elif outage_hours >= 24:
                severity_factor = 0.16 if regime in ("nis2", "dora", "ksc_pl", "rodo_nis2") else 0.07
                reason_parts.append(f"długotrwała niedostępność ({outage_hours:.1f}h)")
            elif outage_hours >= 4:
                severity_factor = 0.08 if regime in ("nis2", "dora", "ksc_pl", "rodo_nis2") else 0.03
                reason_parts.append(f"przerwa w świadczeniu usług ({outage_hours:.1f}h)")
            else:
                severity_factor = 0.02
                reason_parts.append("krótkotrwały incydent dostępności")

        severity_factor = min(0.85, severity_factor)
        raw_expected = max_fine * severity_factor
        floor_fine = spec["base_min_fine_pln"] * 0.4
        expected_fine = round(min(max_fine, max(floor_fine, raw_expected)), 2)
        if incident_kind == "availability_outage" and outage_hours < 2 and not permanent_data_loss:
            expected_fine = round(min(expected_fine, spec["base_min_fine_pln"] * 0.25), 2)

        formula_str = (
            f"Pułap: {max_fine:,.0f} PLN ({basis}) × współczynnik dotkliwości {int(round(severity_factor * 100))}% "
            f"[{'; '.join(reason_parts) or 'incydent'}] → {expected_fine:,.0f} PLN"
        ).replace(",", " ")

        total_expected += expected_fine
        total_max += max_fine
        all_obligations.extend(info["obligations"])

        items.append(
            {
                "regime": regime,
                "name": info["name"],
                "affected_components": sorted(set(info["components"])),
                "expected_penalty_pln": expected_fine,
                "max_penalty_pln": round(max_fine, 2),
                "basis": basis,
                "rationale": "; ".join(reason_parts) or "incydent bezpieczeństwa / dostępności",
                "formula": formula_str,
                "severity_factor": round(severity_factor, 3),
                "source": "declared" if info["explicit_cap_pln"] > 0 else ("calculated" if info["max_revenue_pln"] > 0 else "estimated"),
            }
        )

    return {
        "total_expected_pln": round(total_expected, 2),
        "total_max_pln": round(total_max, 2),
        "regimes": sorted(items, key=lambda x: -x["expected_penalty_pln"]),
        "obligations": list(dict.fromkeys(all_obligations)),
    }
