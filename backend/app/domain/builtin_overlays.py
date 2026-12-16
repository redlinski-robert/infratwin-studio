"""VIEW-MS-C1 (INFRA-163, INFRA-164, INFRA-165, INFRA-166): Built-in 21 Analytical Overlays Registry & Evaluator.

Single source of truth loaded from `backend/registry/views/builtin_overlays.yaml` with @lru_cache O(1) lookups.
Guarantees:
- Protected built-in overlay keys cannot be overwritten via POST /overlays or /views/import
- Built-in overlays can be safely cloned as customizable user/project templates
- Server-side read-only overlay evaluation NEVER mutates domain model, twin.revision, or graph history
- Missing data is explicitly represented as `unknown` (NEVER coerced to 0 PLN or green OK)
- Planned overlays requiring future models (INFRA-113, INFRA-115) return `planned_unavailable` with zero fake metrics
- FinOps Cost Overlay deduplicates components by durable `component_uid` (zero double counting)
"""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

from app.domain.schemas import Model

_REGISTRY_PATH = Path(__file__).resolve().parents[2] / "registry" / "views" / "builtin_overlays.yaml"

_SENSITIVE_CATEGORIES = {"Database", "Storage", "Cache", "Security", "Identity & IAM", "Business"}
_NETWORK_OR_APP_CATEGORIES = {"Network", "Application", "Platform", "Messaging", "Security"}


@lru_cache(maxsize=1)
def _load_raw_builtin_overlays() -> dict[str, Any]:
    raw = yaml.safe_load(_REGISTRY_PATH.read_text(encoding="utf-8"))
    if not isinstance(raw, dict) or not isinstance(raw.get("overlays"), list):
        raise RuntimeError(f"Invalid built-in overlays registry at {_REGISTRY_PATH}")
    return raw


@lru_cache(maxsize=1)
def _get_builtin_overlays_index() -> dict[str, Any]:
    raw = _load_raw_builtin_overlays()
    overlays: list[dict[str, Any]] = []
    by_key: dict[str, dict[str, Any]] = {}
    for entry in sorted(raw["overlays"], key=lambda item: int(item.get("order", 999))):
        key = str(entry["key"])
        norm = {
            "key": key,
            "name": str(entry["name"]),
            "name_pl": str(entry.get("name_pl") or entry["name"]),
            "description": str(entry.get("description") or ""),
            "category": str(entry["category"]),
            "source_kind": str(entry.get("source_kind") or "domain_property"),
            "icon": str(entry.get("icon") or "layers"),
            "color": str(entry.get("color") or "#64748b"),
            "order": int(entry.get("order", 999)),
            "version": int(entry.get("version", 1)),
            "is_builtin": True,
            "readonly": True,
            "availability_status": str(entry.get("availability_status") or "ready"),
            "required_data_sources": list(entry.get("required_data_sources") or []),
            "planned_requirement": entry.get("planned_requirement"),
            "compatible_models": list(entry.get("compatible_models") or []),
            "channels": list(entry.get("channels") or []),
            "unit": entry.get("unit"),
            "unknown_handling": dict(entry.get("unknown_handling") or {}),
            "legend": [dict(item) for item in (entry.get("legend") or [])],
        }
        overlays.append(norm)
        by_key[key] = norm

    return {
        "version": int(raw.get("version", 1)),
        "schema_version": str(raw.get("schema_version", "1.0")),
        "overlays": overlays,
        "by_key": by_key,
    }


def get_builtin_overlays_metadata() -> dict[str, Any]:
    idx = _get_builtin_overlays_index()
    return {
        "version": idx["version"],
        "schema_version": idx["schema_version"],
        "overlays": idx["overlays"],
    }


def get_builtin_overlay(key: str) -> dict[str, Any] | None:
    return _get_builtin_overlays_index()["by_key"].get(key)


def is_builtin_overlay_key(key: str) -> bool:
    return key in _get_builtin_overlays_index()["by_key"]


def build_clone_payload_for_builtin_overlay(builtin: dict[str, Any]) -> dict[str, Any]:
    """Build valid OverlayCreate data_binding, visual_mapping, channels, and legend from a built-in overlay."""
    return {
        "source_kind": builtin["source_kind"],
        "data_binding": {
            "cloned_from_builtin_key": builtin["key"],
            "cloned_from_version": builtin["version"],
            "required_data_sources": list(builtin["required_data_sources"]),
            "compatible_models": list(builtin["compatible_models"]),
            "unit": builtin["unit"],
        },
        "visual_mapping": {
            "category": builtin["category"],
            "color": builtin["color"],
            "unknown_handling": dict(builtin["unknown_handling"]),
        },
        "channels": [{"channel": ch, "enabled": True} for ch in builtin["channels"]],
        "legend": {
            "unit": builtin["unit"],
            "items": [dict(item) for item in builtin["legend"]],
        },
    }


def _missing_fields_for_component(props: dict[str, Any], category: str | None) -> list[str]:
    """Identify key missing security, cost, and DR properties without mutating component state."""
    missing: list[str] = []
    if props.get("monthly_cost_pln") is None:
        missing.append("monthly_cost_pln")
    if not props.get("network_zone") and category in (_SENSITIVE_CATEGORIES | _NETWORK_OR_APP_CATEGORIES):
        missing.append("network_zone")
    if props.get("version") in (None, "") and category not in ("Business", "Basic", None):
        missing.append("version")
    if category in ("Database", "Storage") and props.get("backup_enabled") is None:
        missing.append("backup_enabled")
    if category in ("Database", "Storage") and props.get("encryption_at_rest") is None:
        missing.append("encryption_at_rest")
    if category in ("Network", "Application", "Database") and props.get("tls_enabled") is None:
        missing.append("tls_enabled")
    return missing


def evaluate_builtin_overlay_server(
    *,
    overlay_key: str,
    model: Model,
    category_by_type: dict[tuple[str, int], str],
    analysis_report: dict[str, Any] | None = None,
    vuln_match: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Read-only deterministic evaluation for server-supported analytical overlays.

    Never fabricates metrics for planned models or missing properties.
    """
    builtin = get_builtin_overlay(overlay_key)
    if not builtin:
        raise KeyError(f"Unknown built-in overlay '{overlay_key}'")

    if builtin["availability_status"] == "planned_model":
        return {
            "overlay_key": overlay_key,
            "availability_status": "planned_unavailable",
            "status_message": builtin["planned_requirement"] or "Model planowany (niedostepny).",
            "summary": {"total_components": len(model.components), "unknown_count": len(model.components)},
            "components": {},
        }

    comp_results: dict[str, dict[str, Any]] = {}
    unknown_count = 0

    if overlay_key == "finops_cost":
        # Single-counting deduplication by durable component_uid across shared/multi-layer views
        seen_uids: set[str] = set()
        total_monthly_pln = 0.0
        zero_explicit_count = 0
        known_cost_count = 0
        for comp in model.components:
            dedup_key = comp.component_uid or comp.id
            raw_cost = comp.properties.get("monthly_cost_pln")
            is_known = isinstance(raw_cost, (int, float)) and not isinstance(raw_cost, bool)
            if not is_known:
                unknown_count += 1
                comp_results[comp.id] = {
                    "component_uid": comp.component_uid,
                    "severity": "unknown",
                    "value": None,
                    "unit": "PLN/mies.",
                    "badge": "UNK",
                    "data_origin": "unknown",
                    "is_unknown": True,
                }
                continue
            cost_val = float(raw_cost)
            if dedup_key not in seen_uids:
                seen_uids.add(dedup_key)
                total_monthly_pln += cost_val
                known_cost_count += 1
                if cost_val == 0:
                    zero_explicit_count += 1
            sev = (
                "info"
                if cost_val == 0
                else "crit"
                if cost_val >= 5000
                else "warn"
                if cost_val >= 1000
                else "ok"
            )
            comp_results[comp.id] = {
                "component_uid": comp.component_uid,
                "severity": sev,
                "value": round(cost_val, 2),
                "unit": "PLN/mies.",
                "badge": "0 PLN" if cost_val == 0 else f"{round(cost_val)} PLN",
                "data_origin": "declared",
                "is_unknown": False,
            }
        return {
            "overlay_key": overlay_key,
            "availability_status": "active",
            "status_message": "Koszty miesieczne z pojedynczym zliczaniem po component_uid.",
            "summary": {
                "total_components": len(model.components),
                "deduplicated_known_count": known_cost_count,
                "explicit_zero_count": zero_explicit_count,
                "unknown_count": unknown_count,
                "total_monthly_pln": round(total_monthly_pln, 2),
            },
            "components": comp_results,
        }

    if overlay_key == "dq_missing_unknown_drift":
        missing_total_components = 0
        drift_count = 0
        for comp in model.components:
            cat = category_by_type.get((comp.type_key, comp.type_version))
            missing = _missing_fields_for_component(comp.properties, cat)
            has_drift = bool(comp.properties.get("config_drift_detected") or comp.properties.get("observation_stale"))
            if has_drift:
                drift_count += 1
            if missing or has_drift:
                missing_total_components += 1
            sev = "crit" if (has_drift or len(missing) >= 3) else "warn" if len(missing) > 0 else "ok"
            if len(missing) > 0:
                unknown_count += 1
            comp_results[comp.id] = {
                "component_uid": comp.component_uid,
                "severity": sev,
                "missing_fields": missing,
                "has_drift": has_drift,
                "badge": "DRIFT" if has_drift else (f"Brak: {len(missing)}" if missing else "FULL"),
                "data_origin": "declared",
                "is_unknown": len(missing) > 0,
            }
        return {
            "overlay_key": overlay_key,
            "availability_status": "active",
            "status_message": "Audyt brakujacych wlasciwosci i sygnalow dryfu konfiguracji.",
            "summary": {
                "total_components": len(model.components),
                "components_with_gaps": missing_total_components,
                "drift_count": drift_count,
                "unknown_count": unknown_count,
            },
            "components": comp_results,
        }

    if overlay_key == "avail_redundancy_spof":
        spof_ids = {str(item.get("id")) for item in ((analysis_report or {}).get("spof_candidates") or []) if item.get("id")}
        for comp in model.components:
            replicas = comp.properties.get("replicas")
            ha_enabled = comp.properties.get("ha_enabled") is True
            is_spof = comp.id in spof_ids
            if is_spof:
                sev, badge, origin, is_unk = "crit", "SPOF", "calculated", False
            elif ha_enabled or (isinstance(replicas, (int, float)) and not isinstance(replicas, bool) and replicas >= 2):
                sev, badge, origin, is_unk = "ok", f"HA ({int(replicas)}x)" if isinstance(replicas, (int, float)) else "HA", "declared", False
            elif isinstance(replicas, (int, float)) and not isinstance(replicas, bool) and replicas == 1:
                sev, badge, origin, is_unk = "warn", "1x", "declared", False
            else:
                sev, badge, origin, is_unk = "unknown", "UNK", "unknown", True
                unknown_count += 1
            comp_results[comp.id] = {
                "component_uid": comp.component_uid,
                "severity": sev,
                "is_spof": is_spof,
                "replicas": replicas if isinstance(replicas, (int, float)) and not isinstance(replicas, bool) else None,
                "badge": badge,
                "data_origin": origin,
                "is_unknown": is_unk,
            }
        return {
            "overlay_key": overlay_key,
            "availability_status": "active",
            "status_message": "Redundancja i kandydaci SPOF z analizy modelu.",
            "summary": {
                "total_components": len(model.components),
                "spof_count": len(spof_ids),
                "unknown_count": unknown_count,
            },
            "components": comp_results,
        }

    if overlay_key == "perf_utilization":
        prov_by_id = {
            str(p["id"]): p for p in ((analysis_report or {}).get("providers") or []) if p.get("id")
        }
        overloaded = 0
        for comp in model.components:
            prov = prov_by_id.get(comp.id)
            if not prov:
                unknown_count += 1
                comp_results[comp.id] = {
                    "component_uid": comp.component_uid,
                    "severity": "unknown",
                    "max_utilization_pct": None,
                    "unit": "%",
                    "badge": "UNK",
                    "data_origin": "unknown",
                    "is_unknown": True,
                }
                continue
            util = prov.get("utilization_pct") or {}
            vals = [float(v) for v in util.values() if isinstance(v, (int, float)) and not isinstance(v, bool)]
            if not vals:
                unknown_count += 1
                comp_results[comp.id] = {
                    "component_uid": comp.component_uid,
                    "severity": "unknown",
                    "max_utilization_pct": None,
                    "unit": "%",
                    "badge": "UNK",
                    "data_origin": "unknown",
                    "is_unknown": True,
                }
                continue
            peak = round(max(vals), 1)
            sev = "crit" if peak >= 100 else "warn" if peak >= 80 else "ok"
            if peak >= 100:
                overloaded += 1
            comp_results[comp.id] = {
                "component_uid": comp.component_uid,
                "severity": sev,
                "max_utilization_pct": peak,
                "unit": "%",
                "badge": f"{peak}%",
                "data_origin": "calculated",
                "is_unknown": False,
            }
        return {
            "overlay_key": overlay_key,
            "availability_status": "active",
            "status_message": "Utylizacja CPU/RAM/Storage providerow z analizy modelu.",
            "summary": {
                "total_components": len(model.components),
                "overloaded_count": overloaded,
                "unknown_count": unknown_count,
            },
            "components": comp_results,
        }

    if overlay_key in ("sec_vulnerabilities", "sec_misconfigurations"):
        vm_by_id = {
            str(c["component_id"]): c
            for c in ((vuln_match or {}).get("components") or [])
            if c.get("component_id")
        }
        mis_by_id: dict[str, list[dict[str, Any]]] = {}
        for m in (vuln_match or {}).get("misconfigurations") or []:
            cid = m.get("component_id")
            if cid:
                mis_by_id.setdefault(str(cid), []).append(m)
        flagged = 0
        for comp in model.components:
            entry = vm_by_id.get(comp.id)
            if overlay_key == "sec_vulnerabilities":
                if entry is None:
                    unknown_count += 1
                    comp_results[comp.id] = {
                        "component_uid": comp.component_uid,
                        "severity": "unknown",
                        "count": None,
                        "badge": "UNK",
                        "data_origin": "unknown",
                        "is_unknown": True,
                    }
                    continue
                vulns = entry.get("vulnerabilities") or []
                cnt = int(entry.get("vulnerability_count") or len(vulns))
                sevs = {str(v.get("severity") or "").upper() for v in vulns}
                has_kev = any(bool(v.get("cisa_kev")) for v in vulns)
                sev = (
                    "crit"
                    if "CRITICAL" in sevs or has_kev
                    else "high"
                    if "HIGH" in sevs
                    else "warn"
                    if cnt > 0
                    else "ok"
                )
                badge = f"{cnt} CVE" if cnt > 0 else "0 CVE"
            else:
                if vuln_match is None:
                    unknown_count += 1
                    comp_results[comp.id] = {
                        "component_uid": comp.component_uid,
                        "severity": "unknown",
                        "count": None,
                        "badge": "UNK",
                        "data_origin": "unknown",
                        "is_unknown": True,
                    }
                    continue
                mis = mis_by_id.get(comp.id, [])
                cnt = len(mis)
                sevs = {str(m.get("severity") or "").upper() for m in mis}
                sev = (
                    "crit"
                    if "CRITICAL" in sevs
                    else "high"
                    if ("HIGH" in sevs or cnt >= 2)
                    else "warn"
                    if cnt > 0
                    else "ok"
                )
                badge = f"{cnt} misconf" if cnt > 0 else "OK"
            if cnt > 0:
                flagged += 1
            comp_results[comp.id] = {
                "component_uid": comp.component_uid,
                "severity": sev,
                "count": cnt,
                "badge": badge,
                "data_origin": "calculated",
                "is_unknown": False,
            }
        return {
            "overlay_key": overlay_key,
            "availability_status": "active",
            "status_message": "Wyniki dopasowania CVE / bledow konfiguracji z backendu.",
            "summary": {
                "total_components": len(model.components),
                "flagged_count": flagged,
                "unknown_count": unknown_count,
            },
            "components": comp_results,
        }

    if overlay_key == "model_validation":
        if analysis_report is None:
            for comp in model.components:
                unknown_count += 1
                comp_results[comp.id] = {
                    "component_uid": comp.component_uid,
                    "severity": "unknown",
                    "validation_status": "unvalidated",
                    "badge": "UNVAL",
                    "data_origin": "unknown",
                    "is_unknown": True,
                }
            return {
                "overlay_key": overlay_key,
                "availability_status": "missing_data",
                "status_message": "Uruchom analize modelu, aby ocenic walidacje i pokrycie semantyki.",
                "summary": {"total_components": len(model.components), "unknown_count": unknown_count},
                "components": comp_results,
            }
        issues_by_cid: dict[str, list[dict[str, Any]]] = {}
        for issue in analysis_report.get("compatibility_issues") or []:
            cid = issue.get("component_id")
            if cid:
                issues_by_cid.setdefault(str(cid), []).append(issue)
        error_cnt = 0
        det_cnt = 0
        for comp in model.components:
            c_issues = issues_by_cid.get(comp.id, [])
            has_err = any(i.get("severity") == "error" for i in c_issues)
            has_warn = any(i.get("severity") == "warning" for i in c_issues)
            active_mis = comp.properties.get("active_misconfigs")
            det_only = bool(comp.properties.get("semantic_mode") == "DETECTION_ONLY") or (
                isinstance(active_mis, list)
                and any(isinstance(code, str) and "DETECTION_ONLY" in code.upper() for code in active_mis)
            )
            if has_err:
                sev, vstat, badge = "crit", "error", "ERR"
                error_cnt += 1
            elif det_only:
                sev, vstat, badge = "warn", "DETECTION_ONLY", "DET"
                det_cnt += 1
            elif has_warn:
                sev, vstat, badge = "warn", "warning", "WARN"
            else:
                sev, vstat, badge = "ok", "valid", "VALID"
            comp_results[comp.id] = {
                "component_uid": comp.component_uid,
                "severity": sev,
                "validation_status": vstat,
                "issue_count": len(c_issues),
                "badge": badge,
                "data_origin": "calculated",
                "is_unknown": False,
            }
        return {
            "overlay_key": overlay_key,
            "availability_status": "active",
            "status_message": "Status walidacji kompatybilnosci i pokrycia semantyki modelu.",
            "summary": {
                "total_components": len(model.components),
                "error_count": error_cnt,
                "detection_only_count": det_cnt,
                "unknown_count": 0,
            },
            "components": comp_results,
        }

    # Other built-in overlays evaluated primarily from client simulation/threat cache or declared properties
    return {
        "overlay_key": overlay_key,
        "availability_status": "client_evaluated",
        "status_message": f"Nakladka '{builtin['name_pl']}' jest obliczana po stronie klienta z danych widoku/symulacji.",
        "summary": {"total_components": len(model.components), "unknown_count": 0},
        "components": {},
    }
