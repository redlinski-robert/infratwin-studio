"""INFRA-390 (SETTINGS-ARCH-01): Central 7-Scope Settings Registry, Resolver, Security Guards & Snapshot Pinning.

7 Scopes (ascending precedence):
  system -> installation -> user -> workspace -> project -> simulation -> snapshot

Hard Invariants:
- System / security-locked settings can NEVER be overridden by users, workspaces, projects, or simulations (HTTP 403).
- Historical Snapshot settings are immutable once pinned and NEVER affected by later global/user/project edits.
- Project/Simulation overrides are strictly isolated per scope_id.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.auth import Actor
from app.core.config import get_auth_mode
from app.persistence.models import AppSettingEntry, utcnow

SETTING_SCOPES: tuple[str, ...] = (
    "system",
    "installation",
    "user",
    "workspace",
    "project",
    "simulation",
    "snapshot",
)


class SettingForbiddenError(Exception):
    """Raised when attempting to mutate a system-locked or immutable snapshot setting (HTTP 403)."""


class SettingValidationError(Exception):
    """Raised when a setting key, scope, or value fails validation (HTTP 422)."""


@dataclass(frozen=True)
class SettingDefinition:
    key: str
    section: str
    label: str
    label_pl: str
    description: str
    description_pl: str
    value_type: str  # "enum" | "bool" | "int" | "string"
    default_value: Any
    editable_scopes: tuple[str, ...]
    allowed_values: tuple[str, ...] = ()
    min_value: int | None = None
    max_value: int | None = None
    locked_system: bool = False
    requires_restart: bool = False
    requires_internet: bool = False
    advanced_only: bool = False


def _build_registry() -> dict[str, SettingDefinition]:
    defs = [
        # General & i18n
        SettingDefinition(
            key="general.language",
            section="general",
            label="Interface Language",
            label_pl="Język interfejsu",
            description="UI display language (EN/PL). Never alters canonical technical keys or simulation results.",
            description_pl="Język wyświetlania interfejsu (EN/PL). Nigdy nie zmienia kluczy technicznych ani wyników symulacji.",
            value_type="enum",
            default_value="pl",
            allowed_values=("pl", "en"),
            editable_scopes=("installation", "user", "workspace", "project"),
        ),
        SettingDefinition(
            key="general.ui_mode",
            section="general",
            label="Interface Complexity Mode",
            label_pl="Tryb złożoności interfejsu",
            description="Basic Mode shows everyday essentials; Advanced Mode exposes custom rules, opacity sliders, and diagnostics.",
            description_pl="Tryb podstawowy (Basic) pokazuje najważniejsze opcje; tryb zaawansowany (Advanced) odsłania suwaki, reguły i diagnostykę.",
            value_type="enum",
            default_value="basic",
            allowed_values=("basic", "advanced"),
            editable_scopes=("user", "workspace", "project"),
        ),
        SettingDefinition(
            key="general.offline_mode",
            section="general",
            label="Local-First Offline Mode",
            label_pl="Tryb lokalny (Offline-First)",
            description="Keep all operations strictly local without external network requests unless explicitly approved.",
            description_pl="Utrzymuje wszystkie operacje lokalnie bez zapytań sieciowych poza jawnie zatwierdzonymi.",
            value_type="bool",
            default_value=True,
            editable_scopes=("installation", "user", "project"),
        ),
        # Appearance & Accessibility
        SettingDefinition(
            key="appearance.theme",
            section="appearance",
            label="Color Theme",
            label_pl="Motyw kolorystyczny",
            description="Choose Dark, Light, or High-Contrast WCAG AA theme.",
            description_pl="Wybierz motyw ciemny (Dark), jasny (Light) lub wysokiego kontrastu (WCAG AAA).",
            value_type="enum",
            default_value="dark",
            allowed_values=("dark", "light", "high_contrast"),
            editable_scopes=("user", "workspace"),
        ),
        SettingDefinition(
            key="appearance.colorblind_palette",
            section="appearance",
            label="Overlay Color Palette",
            label_pl="Paleta kolorów nakładek",
            description="Select Default, Okabe-Ito colorblind-safe, or High-Contrast overlay palettes.",
            description_pl="Wybierz domyślną paletę, bezpieczną dla daltonistów (Okabe-Ito) lub wysoki kontrast.",
            value_type="enum",
            default_value="default",
            allowed_values=("default", "okabe_ito", "high_contrast"),
            editable_scopes=("user", "workspace"),
        ),
        SettingDefinition(
            key="appearance.reduced_motion",
            section="appearance",
            label="Reduce Motion & Animations",
            label_pl="Ogranicz ruch i animacje",
            description="Disable CSS/SVG edge animations and simulation autoplay for accessibility.",
            description_pl="Wyłącza animacje CSS/SVG krawędzi oraz autoodtwarzanie symulacji dla dostępności.",
            value_type="bool",
            default_value=False,
            editable_scopes=("user", "workspace"),
        ),
        SettingDefinition(
            key="appearance.density",
            section="appearance",
            label="UI Density",
            label_pl="Gęstość interfejsu",
            description="Controls spacing of sidebars, rows, and inspector panels.",
            description_pl="Reguluje odstępy w panelach bocznych, tabelach i inspektorze.",
            value_type="enum",
            default_value="comfortable",
            allowed_values=("comfortable", "compact"),
            editable_scopes=("user", "workspace"),
        ),
        # Workspaces
        SettingDefinition(
            key="workspaces.restore_last",
            section="workspaces",
            label="Restore Last Active Workspace",
            label_pl="Przywracaj ostatnią przestrzeń roboczą",
            description="Automatically reopen the last workspace used during the previous session.",
            description_pl="Automatycznie otwiera ostatnio używaną przestrzeń roboczą przy kolejnym uruchomieniu.",
            value_type="bool",
            default_value=True,
            editable_scopes=("user",),
        ),
        SettingDefinition(
            key="workspaces.default_workspace",
            section="workspaces",
            label="Default Workspace",
            label_pl="Domyślna przestrzeń robocza",
            description="Fallback Role-Based Workspace when no project-specific override is active.",
            description_pl="Domyślna przestrzeń robocza (Role-Based Workspace), gdy brak wyboru dla projektu.",
            value_type="enum",
            default_value="general",
            allowed_values=(
                "general",
                "infrastructure",
                "engineering",
                "security",
                "reliability",
                "performance",
                "architecture",
                "economics",
                "model_studio",
                "overview",
            ),
            editable_scopes=("installation", "user", "project"),
        ),
        # Compute & Performance (RESOURCE-01 / PROFILER-01)
        SettingDefinition(
            key="compute.resource_profile",
            section="compute_performance",
            label="Local Resource Profile",
            label_pl="Lokalny profil zasobowy",
            description="Select local compute envelope: Eco, Balanced, Performance, or Custom.",
            description_pl="Wybierz profil wykorzystania zasobów lokalnych: Eco, Balanced, Performance lub Custom.",
            value_type="enum",
            default_value="balanced",
            allowed_values=("eco", "balanced", "performance", "custom"),
            editable_scopes=("installation", "user", "project", "simulation"),
        ),
        SettingDefinition(
            key="compute.max_concurrent_jobs",
            section="compute_performance",
            label="Max Concurrent Simulation Jobs",
            label_pl="Maks. liczba równoległych zadań symulacji",
            description="Upper bound on concurrent local simulation jobs (1-8).",
            description_pl="Maksymalna liczba jednoczesnych zadań symulacyjnych w trybie lokalnym (1-8).",
            value_type="int",
            default_value=2,
            min_value=1,
            max_value=8,
            editable_scopes=("installation", "project", "simulation"),
            advanced_only=True,
        ),
        SettingDefinition(
            key="compute.performance_profiler_enabled",
            section="compute_performance",
            label="Performance Profiler (Advanced)",
            label_pl="Performance Profiler (Zaawansowane)",
            description="Display simulation timing stages and render telemetry in Advanced Mode.",
            description_pl="Wyświetla czasy etapów symulacji i telemetrię renderowania w trybie zaawansowanym.",
            value_type="bool",
            default_value=False,
            editable_scopes=("user", "project", "simulation"),
            advanced_only=True,
        ),
        # Visualization
        SettingDefinition(
            key="visualization.show_minimap",
            section="visualization",
            label="Show Canvas MiniMap",
            label_pl="Pokaż minimapę grafu",
            description="Display the interactive minimap overlay on the graph canvas.",
            description_pl="Wyświetla interaktywną minimapę w narożniku edytora grafu.",
            value_type="bool",
            default_value=False,
            editable_scopes=("user", "workspace", "project"),
        ),
        SettingDefinition(
            key="visualization.edge_animation",
            section="visualization",
            label="Animate Analytical Flow Edges",
            label_pl="Animuj krawędzie przepływów analitycznych",
            description="Enable animated dashed edges for active simulation paths (automatically disabled when Reduced Motion is active).",
            description_pl="Włącza animowane krawędzie dla aktywnych ścieżek symulacji (wyłączane przy ograniczeniu ruchu).",
            value_type="bool",
            default_value=True,
            editable_scopes=("user", "workspace", "project"),
        ),
        SettingDefinition(
            key="visualization.experimental_3d_layer_view",
            section="visualization",
            label="Experimental 3D Layer View (WebGL)",
            label_pl="Eksperymentalny widok warstw 3D (WebGL)",
            description="Enable the 2D | 3D switcher in the graph editor. Disabling returns immediately to 2D view.",
            description_pl="Włącza przełącznik 2D | 3D w edytorze grafu. Wyłączenie natychmiast przywraca widok 2D.",
            value_type="bool",
            default_value=True,
            editable_scopes=("installation", "user", "workspace", "project"),
        ),
        SettingDefinition(
            key="visualization.experimental_simulation_playground",
            section="visualization",
            label="Experimental Simulation Playground (Do Not Merge)",
            label_pl="Eksperymentalny Simulation Playground (Do Not Merge)",
            description="Enable the procedural Simulation Playground workspace (3D particles, heatmaps & highlighting, Blueprints, custom functions/curves, shared noise, multi-dimensional actors, multi-track timeline).",
            description_pl="Włącza eksperymentalne środowisko proceduralnej symulacji (cząsteczki 3D, heatmapy i podświetlanie, Blueprinty, własne funkcje i krzywe, współdzielony szum, wielowymiarowi aktorzy, wielościeżkowa oś czasu).",
            value_type="bool",
            default_value=True,
            editable_scopes=("installation", "user", "workspace", "project"),
        ),
        # Economics & Currency
        SettingDefinition(
            key="economics.base_currency",
            section="economics_currency",
            label="Base Calculation Currency",
            label_pl="Waluta bazowa obliczeń",
            description="Authoritative base currency stored with project cost models and pinned to snapshots.",
            description_pl="Bazowa waluta obliczeń kosztowych przypinana do modelu projektu i snapshotów.",
            value_type="enum",
            default_value="PLN",
            allowed_values=("PLN", "EUR", "USD", "GBP"),
            editable_scopes=("installation", "project", "simulation", "snapshot"),
        ),
        SettingDefinition(
            key="economics.display_currency",
            section="economics_currency",
            label="Display Currency",
            label_pl="Waluta prezentacji",
            description="Presentation currency for UI cost displays without re-running simulations.",
            description_pl="Waluta prezentacji kosztów w UI bez konieczności ponownej symulacji.",
            value_type="enum",
            default_value="PLN",
            allowed_values=("PLN", "EUR", "USD", "GBP"),
            editable_scopes=("user", "workspace", "project"),
        ),
        # Integrations (Internet-aware flags)
        SettingDefinition(
            key="integrations.shared_workspace_sync_enabled",
            section="integrations",
            label="Shared Workspace Sync",
            label_pl="Synchronizacja Shared Workspace",
            description="Optional team workspace synchronization (disabled by default in Local-First mode).",
            description_pl="Opcjonalna synchronizacja przestrzeni zespołowej (domyślnie wyłączona w trybie Local-First).",
            value_type="bool",
            default_value=False,
            editable_scopes=("installation", "project"),
            requires_internet=True,
            advanced_only=True,
        ),
        SettingDefinition(
            key="integrations.external_vuln_fetch_enabled",
            section="integrations",
            label="On-Demand External Vulnerability Fetch",
            label_pl="Pobieranie podatności na żądanie (zewnętrzne)",
            description="Allow explicit on-demand CVE lookups from external sources (requires Internet & user consent).",
            description_pl="Zezwala na jawne pobieranie CVE ze źródeł zewnętrznych (wymaga Internetu i zgody).",
            value_type="bool",
            default_value=False,
            editable_scopes=("installation", "project"),
            requires_internet=True,
            advanced_only=True,
        ),
        # Storage & Cache
        SettingDefinition(
            key="storage.simulation_cache_enabled",
            section="storage_cache",
            label="Simulation Result Cache",
            label_pl="Cache wyników symulacji",
            description="Reuse deterministic simulation outputs when input digest and model revision are unchanged.",
            description_pl="Ponownie wykorzystuje deterministyczne wyniki symulacji przy niezmienionym stanie modelu.",
            value_type="bool",
            default_value=True,
            editable_scopes=("installation", "project"),
            advanced_only=True,
        ),
        # System / Security Locked Settings (Read-only, HTTP 403 on override attempt!)
        SettingDefinition(
            key="security.auth_mode",
            section="security_privacy",
            label="Authentication & RBAC Mode",
            label_pl="Tryb uwierzytelniania i RBAC",
            description="Configured strictly by server environment (INFRATWIN_AUTH_MODE). Cannot be overridden via API.",
            description_pl="Konfigurowane wyłącznie przez środowisko serwera (INFRATWIN_AUTH_MODE). Zablokowane przed zmianą w API.",
            value_type="string",
            default_value=get_auth_mode(),
            editable_scopes=(),
            locked_system=True,
            requires_restart=True,
        ),
        SettingDefinition(
            key="security.allow_arbitrary_code_execution",
            section="security_privacy",
            label="Arbitrary Code Execution",
            label_pl="Wykonywanie dowolnego kodu",
            description="Permanently disabled by security policy (hard system invariant).",
            description_pl="Trwale zablokowane przez politykę bezpieczeństwa (twardy niezmiennik systemowy).",
            value_type="bool",
            default_value=False,
            editable_scopes=(),
            locked_system=True,
        ),
        SettingDefinition(
            key="security.max_components_per_twin",
            section="security_privacy",
            label="Max Components Per Twin (DoS Guard)",
            label_pl="Maks. komponentów w modelu (ochrona DoS)",
            description="System safety bound enforced by backend validation.",
            description_pl="Systemowy limit bezpieczeństwa egzekwowany przez walidację backendu.",
            value_type="int",
            default_value=2000,
            editable_scopes=(),
            locked_system=True,
            requires_restart=True,
            advanced_only=True,
        ),
    ]
    return {d.key: d for d in defs}


SETTINGS_REGISTRY: dict[str, SettingDefinition] = _build_registry()


class SettingUpsertRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scope: str = Field(..., min_length=1, max_length=24)
    scope_id: str = Field(default="global", min_length=1, max_length=120)
    key: str = Field(..., min_length=1, max_length=120)
    value: Any


def _validate_value(defn: SettingDefinition, value: Any) -> Any:
    if defn.value_type == "bool":
        if not isinstance(value, bool):
            raise SettingValidationError(f"Setting '{defn.key}' requires a boolean value.")
        return value
    if defn.value_type == "int":
        if isinstance(value, bool) or not isinstance(value, int):
            raise SettingValidationError(f"Setting '{defn.key}' requires an integer value.")
        if defn.min_value is not None and value < defn.min_value:
            raise SettingValidationError(f"Setting '{defn.key}' must be >= {defn.min_value}.")
        if defn.max_value is not None and value > defn.max_value:
            raise SettingValidationError(f"Setting '{defn.key}' must be <= {defn.max_value}.")
        return value
    if defn.value_type == "enum":
        if not isinstance(value, str) or value not in defn.allowed_values:
            raise SettingValidationError(
                f"Setting '{defn.key}' must be one of: {', '.join(defn.allowed_values)}."
            )
        return value
    if defn.value_type == "string":
        if not isinstance(value, str):
            raise SettingValidationError(f"Setting '{defn.key}' requires a string value.")
        return value
    raise SettingValidationError(f"Unsupported value type for '{defn.key}'.")


def _system_effective_value(defn: SettingDefinition) -> Any:
    if defn.key == "security.auth_mode":
        return get_auth_mode()
    return defn.default_value


def resolve_effective_settings(
    db: Session,
    *,
    actor: Actor,
    workspace_key: str | None = None,
    project_id: str | None = None,
    simulation_id: str | None = None,
    snapshot_id: str | None = None,
) -> dict[str, Any]:
    """Resolve all registered settings across the 7-scope precedence hierarchy."""
    scope_targets: list[tuple[str, str]] = [
        ("installation", "global"),
        ("user", actor.id),
    ]
    if workspace_key:
        scope_targets.append(("workspace", f"{actor.id}:{workspace_key}"))
    if project_id:
        scope_targets.append(("project", project_id))
    if simulation_id:
        scope_targets.append(("simulation", simulation_id))
    if snapshot_id:
        scope_targets.append(("snapshot", snapshot_id))

    # Single query fetching all candidate rows for active scopes
    scopes_needed = {s for s, _ in scope_targets}
    scope_ids_needed = {sid for _, sid in scope_targets}
    rows = list(
        db.scalars(
            select(AppSettingEntry).where(
                AppSettingEntry.scope.in_(scopes_needed),
                AppSettingEntry.scope_id.in_(scope_ids_needed),
            )
        )
    )
    by_key_scope: dict[tuple[str, str, str], Any] = {}
    for row in rows:
        val = row.value_json.get("value") if isinstance(row.value_json, dict) else row.value_json
        by_key_scope[(row.setting_key, row.scope, row.scope_id)] = val

    items: list[dict[str, Any]] = []
    for key, defn in SETTINGS_REGISTRY.items():
        if defn.locked_system:
            eff_val = _system_effective_value(defn)
            items.append({
                "key": defn.key,
                "section": defn.section,
                "label": defn.label,
                "label_pl": defn.label_pl,
                "description": defn.description,
                "description_pl": defn.description_pl,
                "value_type": defn.value_type,
                "allowed_values": list(defn.allowed_values),
                "min_value": defn.min_value,
                "max_value": defn.max_value,
                "default_value": eff_val,
                "effective_value": eff_val,
                "effective_scope": "system",
                "effective_scope_id": "system",
                "editable_scopes": [],
                "locked_system": True,
                "requires_restart": defn.requires_restart,
                "requires_internet": defn.requires_internet,
                "advanced_only": defn.advanced_only,
                "overrides": {},
            })
            continue

        eff_val = defn.default_value
        eff_scope = "default"
        eff_scope_id = "default"
        overrides: dict[str, Any] = {}

        for sc, sid in scope_targets:
            if (key, sc, sid) in by_key_scope:
                val = by_key_scope[(key, sc, sid)]
                overrides[sc] = val
                if sc in defn.editable_scopes or sc == "snapshot":
                    eff_val = val
                    eff_scope = sc
                    eff_scope_id = sid

        items.append({
            "key": defn.key,
            "section": defn.section,
            "label": defn.label,
            "label_pl": defn.label_pl,
            "description": defn.description,
            "description_pl": defn.description_pl,
            "value_type": defn.value_type,
            "allowed_values": list(defn.allowed_values),
            "min_value": defn.min_value,
            "max_value": defn.max_value,
            "default_value": defn.default_value,
            "effective_value": eff_val,
            "effective_scope": eff_scope,
            "effective_scope_id": eff_scope_id,
            "editable_scopes": [s for s in defn.editable_scopes if s != "snapshot"],
            "locked_system": False,
            "requires_restart": defn.requires_restart,
            "requires_internet": defn.requires_internet,
            "advanced_only": defn.advanced_only,
            "overrides": overrides,
        })

    return {
        "scopes": list(SETTING_SCOPES),
        "context": {
            "user_id": actor.id,
            "workspace_key": workspace_key,
            "project_id": project_id,
            "simulation_id": simulation_id,
            "snapshot_id": snapshot_id,
        },
        "items": items,
    }


def upsert_setting_entry(
    db: Session,
    *,
    actor: Actor,
    scope: str,
    scope_id: str,
    key: str,
    value: Any,
) -> AppSettingEntry:
    if scope not in SETTING_SCOPES:
        raise SettingValidationError(f"Unknown settings scope '{scope}'.")
    defn = SETTINGS_REGISTRY.get(key)
    if defn is None:
        raise SettingValidationError(f"Unknown setting key '{key}'.")
    if defn.locked_system or scope == "system":
        raise SettingForbiddenError(
            f"Setting '{key}' is protected at system/security scope and cannot be overridden."
        )
    if scope == "snapshot":
        raise SettingForbiddenError("Snapshot settings are immutable and cannot be modified directly.")
    if scope not in defn.editable_scopes:
        raise SettingValidationError(
            f"Setting '{key}' cannot be edited at scope '{scope}'. Allowed: {', '.join(defn.editable_scopes)}."
        )
    clean_val = _validate_value(defn, value)

    existing = db.scalar(
        select(AppSettingEntry).where(
            AppSettingEntry.scope == scope,
            AppSettingEntry.scope_id == scope_id,
            AppSettingEntry.setting_key == key,
        )
    )
    now = utcnow()
    if existing:
        existing.value_json = {"value": clean_val}
        existing.updated_by = actor.id
        existing.updated_at = now
        db.flush()
        return existing
    row = AppSettingEntry(
        scope=scope,
        scope_id=scope_id,
        setting_key=key,
        value_json={"value": clean_val},
        updated_by=actor.id,
        updated_at=now,
    )
    db.add(row)
    db.flush()
    return row


def delete_setting_entry(
    db: Session,
    *,
    scope: str,
    scope_id: str,
    key: str,
) -> bool:
    if scope not in SETTING_SCOPES:
        raise SettingValidationError(f"Unknown settings scope '{scope}'.")
    defn = SETTINGS_REGISTRY.get(key)
    if defn is None:
        raise SettingValidationError(f"Unknown setting key '{key}'.")
    if defn.locked_system or scope == "system" or scope == "snapshot":
        raise SettingForbiddenError(f"Cannot delete setting '{key}' at protected scope '{scope}'.")
    existing = db.scalar(
        select(AppSettingEntry).where(
            AppSettingEntry.scope == scope,
            AppSettingEntry.scope_id == scope_id,
            AppSettingEntry.setting_key == key,
        )
    )
    if not existing:
        return False
    db.delete(existing)
    db.flush()
    return True


def pin_snapshot_settings(
    db: Session,
    *,
    actor: Actor,
    snapshot_id: str,
    project_id: str | None = None,
) -> int:
    """Idempotently pin effective non-system settings into an immutable snapshot scope."""
    existing = list(
        db.scalars(
            select(AppSettingEntry).where(
                AppSettingEntry.scope == "snapshot",
                AppSettingEntry.scope_id == snapshot_id,
            )
        )
    )
    if existing:
        return len(existing)
    resolved = resolve_effective_settings(db, actor=actor, project_id=project_id)
    now = utcnow()
    pinned = 0
    for item in resolved["items"]:
        if item["locked_system"]:
            continue
        db.add(
            AppSettingEntry(
                scope="snapshot",
                scope_id=snapshot_id,
                setting_key=item["key"],
                value_json={"value": item["effective_value"]},
                updated_by=actor.id,
                updated_at=now,
            )
        )
        pinned += 1
    db.flush()
    return pinned
