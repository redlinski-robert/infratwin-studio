"""Selectable financial loss & cyber risk quantification models for simulations."""
from __future__ import annotations

from typing import Literal

CostModelKey = Literal["ponemon_ibm", "fair_ale", "conservative_direct", "worst_case_stress"]

COST_MODELS: dict[str, dict] = {
    "ponemon_ibm": {
        "key": "ponemon_ibm",
        "name": "Benchmark Ponemon / IBM (SLE — pełny koszt incydentu)",
        "short_name": "Ponemon / IBM (SLE)",
        "description": (
            "Standardowy model branżowy wyceny pojedynczego incydentu (Single Loss Expectancy): "
            "łączy straty operacyjne (przestój, SLA), rynkowy koszt za wycieknięty rekord danych (RODO/PCI), "
            "koszty DFIR, odtworzenie sprzętu, straty wizerunkowe oraz statystycznie oczekiwane kary regulacyjne."
        ),
        "formula_summary": "SLE = Przestój + SLA + Wyciek danych (100%) + DFIR + Odtworzenie + Reputacja + Oczekiwane kary prawne",
        "downtime_mult": 1.0,
        "sla_mult": 1.0,
        "ir_mult": 1.0,
        "replacement_mult": 1.0,
        "data_mult": 1.0,
        "reputation_mult": 1.0,
        "ransom_mult": 1.0,
        "legal_mult": 1.0,
        "use_max_legal": False,
        "weight_by_probability": False,
    },
    "fair_ale": {
        "key": "fair_ale",
        "name": "FAIR — Wartość oczekiwana ryzyka (Primary + Secondary × P)",
        "short_name": "FAIR (Expected Loss)",
        "description": (
            "Metodyka Open FAIR (Factor Analysis of Information Risk): rozdziela straty pierwotne "
            "(przestój, DFIR, odtworzenie) od wtórnych (kary regulacyjne, reputacja) oraz waży straty "
            "komponentów prawdopodobieństwem przełamania (P) i częstością materializacji strat wtórnych."
        ),
        "formula_summary": "FAIR = Σ(Primary_i × P_i) + Σ(Secondary_i × P_i × SLF [0.55–0.85])",
        "downtime_mult": 1.0,
        "sla_mult": 1.0,
        "ir_mult": 1.0,
        "replacement_mult": 1.0,
        "data_mult": 0.85,
        "reputation_mult": 0.55,
        "ransom_mult": 0.65,
        "legal_mult": 0.65,
        "use_max_legal": False,
        "weight_by_probability": True,
    },
    "conservative_direct": {
        "key": "conservative_direct",
        "name": "Konserwatywny / Księgowy (wyłącznie straty bezpośrednie)",
        "short_name": "Księgowy (Direct Only)",
        "description": (
            "Rygorystyczny model finansowy dla CFO i rezerw księgowych: zlicza wyłącznie twarde, "
            "bezpośrednie koszty (przestój, kary SLA, wymiana sprzętu, reakcja DR/DFIR) i minimalny "
            "koszt obsługi prawnej wycieku. Pomija miękkie straty wizerunkowe oraz hipotetyczny okup."
        ),
        "formula_summary": "Direct = Przestój + SLA + Odtworzenie + 90% DFIR + 40% Obsługa wycieku + 35% Kary (0% Reputacja/Okup)",
        "downtime_mult": 1.0,
        "sla_mult": 1.0,
        "ir_mult": 0.90,
        "replacement_mult": 1.0,
        "data_mult": 0.40,
        "reputation_mult": 0.0,
        "ransom_mult": 0.0,
        "legal_mult": 0.35,
        "use_max_legal": False,
        "weight_by_probability": False,
    },
    "worst_case_stress": {
        "key": "worst_case_stress",
        "name": "Stress-Test / Worst-Case (DORA · KNF · Zarząd)",
        "short_name": "Stress-Test (Worst-Case)",
        "description": (
            "Scenariusz skrajny do testów wytrzymałości finansowej (DORA / KNF / dobór polisy cyber): "
            "przyjmuje maksymalne ustawowe kary regulacyjne (np. do 4% obrotu RODO), szczytowy koszt przestoju "
            "(+25%), pilną akcję DFIR 24/7 (+35%) oraz pełny szok wizerunkowy (+50%)."
        ),
        "formula_summary": "Stress = 1.25×Przestój + 1.15×SLA + 1.30×Wyciek + 1.35×DFIR + 1.50×Reputacja + Maks. kary ustawowe",
        "downtime_mult": 1.25,
        "sla_mult": 1.15,
        "ir_mult": 1.35,
        "replacement_mult": 1.20,
        "data_mult": 1.30,
        "reputation_mult": 1.50,
        "ransom_mult": 1.25,
        "legal_mult": 1.0,
        "use_max_legal": True,
        "weight_by_probability": False,
    },
}


def get_cost_model(key: str | None) -> dict:
    return COST_MODELS.get(key or "ponemon_ibm", COST_MODELS["ponemon_ibm"])


def cost_model_summary(cm: dict) -> dict:
    return {
        "key": cm["key"],
        "name": cm["name"],
        "short_name": cm["short_name"],
        "description": cm["description"],
        "formula_summary": cm["formula_summary"],
    }
