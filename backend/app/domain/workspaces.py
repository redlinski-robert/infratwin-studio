"""INFRA-329 (WS-01..05): Role-Based Workspaces registry, 6-step default resolution, and RBAC separation.

Invariants:
- Professional Role & Workspace are purely ergonomic UI layers — NEVER authorization (RBAC in access.py remains authoritative).
- Switching workspaces NEVER mutates InfrastructureModel, Twin.revision, or Simulation Cache.
- Changing preferred_professional_role NEVER overwrites explicitly chosen project/global workspace preferences.
"""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.auth import Actor
from app.persistence.models import AppSettingEntry, UserWorkspacePreference, utcnow

_WORKSPACES_YAML = Path(__file__).resolve().parents[2] / "registry" / "workspaces" / "builtin_workspaces.yaml"

PROFESSIONAL_ROLE_TO_WORKSPACE: dict[str, str] = {
    "general_user": "general",
    "system_administrator": "infrastructure",
    "devops_engineer": "engineering",
    "security_engineer": "security",
    "site_reliability_engineer": "reliability",
    "performance_engineer": "performance",
    "infrastructure_architect": "architecture",
    "finops_specialist": "economics",
    "simulation_analyst": "model_studio",
    "it_manager": "overview",
}

RBAC_SEPARATION_NOTE = (
    "Przestrzen robocza (Workspace) i rola zawodowa (Professional Role) sa wylacznie warstwa ergonomii UI. "
    "Rzeczywiste uprawnienia dostepu i zapisu sa zawsze egzekwowane przez backendowy system RBAC (Access Role)."
)


@lru_cache(maxsize=1)
def load_builtin_workspaces_registry() -> dict[str, Any]:
    raw = yaml.safe_load(_WORKSPACES_YAML.read_text(encoding="utf-8"))
    workspaces = sorted(raw.get("workspaces", []), key=lambda w: (int(w.get("order", 99)), str(w.get("key", ""))))
    return {
        "version": int(raw.get("version", 1)),
        "schema_version": str(raw.get("schema_version", "1.0")),
        "concepts": list(raw.get("concepts", [])),
        "workspaces": workspaces,
        "rbac_separation_note": RBAC_SEPARATION_NOTE,
    }


def list_builtin_workspaces() -> list[dict[str, Any]]:
    return list(load_builtin_workspaces_registry()["workspaces"])


def get_builtin_workspace_keys() -> set[str]:
    return {str(w["key"]) for w in list_builtin_workspaces()}


def get_builtin_workspace(key: str) -> dict[str, Any] | None:
    for ws in list_builtin_workspaces():
        if ws["key"] == key:
            return ws
    return None


def resolve_workspace_for_professional_role(role: str | None) -> str | None:
    if not role:
        return None
    normalized = role.strip().lower().replace(" ", "_").replace("-", "_")
    if normalized in PROFESSIONAL_ROLE_TO_WORKSPACE:
        return PROFESSIONAL_ROLE_TO_WORKSPACE[normalized]
    # Also accept workspace key or display role name match
    valid_keys = get_builtin_workspace_keys()
    if normalized in valid_keys:
        return normalized
    for ws in list_builtin_workspaces():
        if ws["professional_role"].strip().lower() == role.strip().lower():
            return str(ws["key"])
    return None


class WorkspacePreferenceUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    preferred_professional_role: str | None = Field(default=None, max_length=64)
    global_workspace_key: str | None = Field(default=None, max_length=64)
    restore_last_workspace: bool | None = None
    last_used_workspace_key: str | None = Field(default=None, max_length=64)
    project_id: str | None = Field(default=None, max_length=64)
    project_workspace_key: str | None = Field(default=None, max_length=64)
    clear_project_workspace: bool = False
    clear_global_workspace: bool = False
    org_default_workspace_key: str | None = Field(default=None, max_length=64)

    @field_validator("global_workspace_key", "last_used_workspace_key", "project_workspace_key", "org_default_workspace_key")
    @classmethod
    def _validate_workspace_key(cls, value: str | None) -> str | None:
        if value is None or value == "":
            return None
        valid = get_builtin_workspace_keys()
        if value not in valid:
            raise ValueError(f"Unknown workspace key '{value}'. Valid keys: {', '.join(sorted(valid))}")
        return value

    @field_validator("preferred_professional_role")
    @classmethod
    def _validate_prof_role(cls, value: str | None) -> str | None:
        if value is None or value == "":
            return None
        if resolve_workspace_for_professional_role(value) is None:
            raise ValueError(
                f"Unknown professional role '{value}'. Valid roles: {', '.join(sorted(PROFESSIONAL_ROLE_TO_WORKSPACE))}"
            )
        return value.strip().lower().replace(" ", "_").replace("-", "_")


def resolve_default_workspace(
    *,
    project_id: str | None,
    project_overrides: dict[str, str],
    restore_last_workspace: bool,
    last_used_workspace_key: str | None,
    global_workspace_key: str | None,
    preferred_professional_role: str | None,
    org_default_workspace_key: str | None,
) -> dict[str, Any]:
    """WS-04: Deterministic 6-step default workspace resolution.

    Priority order:
      1. Explicit workspace selected for the current project
      2. Last used workspace (when restore_last_workspace is enabled)
      3. Global user workspace choice
      4. Preferred professional role mapping
      5. Organization default workspace
      6. Fallback: 'general' (General Workspace)
    """
    valid = get_builtin_workspace_keys()

    # Step 1: Explicit choice for current project
    if project_id:
        proj_key = project_overrides.get(project_id)
        if proj_key and proj_key in valid:
            return {
                "workspace_key": proj_key,
                "resolved_by_step": 1,
                "resolved_by_reason": "project_explicit",
                "workspace": get_builtin_workspace(proj_key),
                "rbac_separation_note": RBAC_SEPARATION_NOTE,
            }

    # Step 2: Last used workspace (if restore enabled)
    if restore_last_workspace and last_used_workspace_key and last_used_workspace_key in valid:
        return {
            "workspace_key": last_used_workspace_key,
            "resolved_by_step": 2,
            "resolved_by_reason": "last_used",
            "workspace": get_builtin_workspace(last_used_workspace_key),
            "rbac_separation_note": RBAC_SEPARATION_NOTE,
        }

    # Step 3: Global user preference
    if global_workspace_key and global_workspace_key in valid:
        return {
            "workspace_key": global_workspace_key,
            "resolved_by_step": 3,
            "resolved_by_reason": "user_global",
            "workspace": get_builtin_workspace(global_workspace_key),
            "rbac_separation_note": RBAC_SEPARATION_NOTE,
        }

    # Step 4: Preferred professional role mapping
    role_key = resolve_workspace_for_professional_role(preferred_professional_role)
    if role_key and role_key in valid:
        return {
            "workspace_key": role_key,
            "resolved_by_step": 4,
            "resolved_by_reason": "professional_role",
            "workspace": get_builtin_workspace(role_key),
            "rbac_separation_note": RBAC_SEPARATION_NOTE,
        }

    # Step 5: Organization default workspace
    if org_default_workspace_key and org_default_workspace_key in valid:
        return {
            "workspace_key": org_default_workspace_key,
            "resolved_by_step": 5,
            "resolved_by_reason": "org_default",
            "workspace": get_builtin_workspace(org_default_workspace_key),
            "rbac_separation_note": RBAC_SEPARATION_NOTE,
        }

    # Step 6: General Workspace fallback
    return {
        "workspace_key": "general",
        "resolved_by_step": 6,
        "resolved_by_reason": "general_fallback",
        "workspace": get_builtin_workspace("general"),
        "rbac_separation_note": RBAC_SEPARATION_NOTE,
    }


def get_org_default_workspace_key(db: Session) -> str | None:
    """Single source of truth (INFRA-390): read org default from AppSettingEntry(installation/global)."""
    setting_row = db.scalar(
        select(AppSettingEntry).where(
            AppSettingEntry.scope == "installation",
            AppSettingEntry.scope_id == "global",
            AppSettingEntry.setting_key == "workspaces.default_workspace",
        )
    )
    if setting_row:
        val = setting_row.value_json.get("value") if isinstance(setting_row.value_json, dict) else setting_row.value_json
        if isinstance(val, str) and val in get_builtin_workspace_keys():
            return val
    # Backward-compatible read fallback for any legacy __org__ row
    row = db.scalar(select(UserWorkspacePreference).where(UserWorkspacePreference.user_id == "__org__"))
    if row and row.global_workspace_key and row.global_workspace_key in get_builtin_workspace_keys():
        return row.global_workspace_key
    return None


def get_or_default_user_workspace_pref(db: Session, user_id: str) -> UserWorkspacePreference | None:
    return db.scalar(select(UserWorkspacePreference).where(UserWorkspacePreference.user_id == user_id))


def serialize_workspace_preferences(
    db: Session,
    actor: Actor,
    project_id: str | None = None,
) -> dict[str, Any]:
    pref = get_or_default_user_workspace_pref(db, actor.id)
    org_default = get_org_default_workspace_key(db)
    project_overrides = dict(pref.project_overrides_json or {}) if pref else {}
    restore_last = bool(pref.restore_last_workspace) if pref else True
    last_used = pref.last_used_workspace_key if pref else None
    global_key = pref.global_workspace_key if pref else None
    prof_role = pref.preferred_professional_role if pref else None

    resolved = resolve_default_workspace(
        project_id=project_id,
        project_overrides=project_overrides,
        restore_last_workspace=restore_last,
        last_used_workspace_key=last_used,
        global_workspace_key=global_key,
        preferred_professional_role=prof_role,
        org_default_workspace_key=org_default,
    )
    return {
        "user_id": actor.id,
        "access_role": actor.global_role,
        "preferred_professional_role": prof_role,
        "global_workspace_key": global_key,
        "restore_last_workspace": restore_last,
        "last_used_workspace_key": last_used,
        "project_overrides": project_overrides,
        "org_default_workspace_key": org_default,
        "resolved": resolved,
        "rbac_separation_note": RBAC_SEPARATION_NOTE,
    }


def upsert_user_workspace_preferences(
    db: Session,
    actor: Actor,
    body: WorkspacePreferenceUpdate,
) -> dict[str, Any]:
    now = utcnow()
    pref = get_or_default_user_workspace_pref(db, actor.id)
    if pref is None:
        pref = UserWorkspacePreference(
            user_id=actor.id,
            preferred_professional_role=None,
            global_workspace_key=None,
            restore_last_workspace=True,
            last_used_workspace_key=None,
            project_overrides_json={},
            updated_at=now,
        )
        db.add(pref)

    # WS-04: Changing preferred_professional_role NEVER overwrites explicit project/global choices
    if "preferred_professional_role" in body.model_fields_set:
        pref.preferred_professional_role = body.preferred_professional_role

    if body.clear_global_workspace:
        pref.global_workspace_key = None
    elif "global_workspace_key" in body.model_fields_set and body.global_workspace_key is not None:
        pref.global_workspace_key = body.global_workspace_key

    if body.restore_last_workspace is not None:
        pref.restore_last_workspace = body.restore_last_workspace

    if "last_used_workspace_key" in body.model_fields_set and body.last_used_workspace_key is not None:
        pref.last_used_workspace_key = body.last_used_workspace_key

    if body.project_id:
        overrides = dict(pref.project_overrides_json or {})
        if body.clear_project_workspace:
            overrides.pop(body.project_id, None)
        elif body.project_workspace_key is not None:
            overrides[body.project_id] = body.project_workspace_key
        pref.project_overrides_json = overrides

    pref.updated_at = now

    if "org_default_workspace_key" in body.model_fields_set:
        existing_setting = db.scalar(
            select(AppSettingEntry).where(
                AppSettingEntry.scope == "installation",
                AppSettingEntry.scope_id == "global",
                AppSettingEntry.setting_key == "workspaces.default_workspace",
            )
        )
        if body.org_default_workspace_key is None:
            if existing_setting is not None:
                db.delete(existing_setting)
        elif existing_setting is not None:
            existing_setting.value_json = {"value": body.org_default_workspace_key}
            existing_setting.updated_by = actor.id
            existing_setting.updated_at = now
        else:
            db.add(
                AppSettingEntry(
                    scope="installation",
                    scope_id="global",
                    setting_key="workspaces.default_workspace",
                    value_json={"value": body.org_default_workspace_key},
                    updated_by=actor.id,
                    updated_at=now,
                )
            )
        # Clean up any legacy __org__ row so AppSettingEntry remains the single source of truth
        legacy_org_row = db.scalar(
            select(UserWorkspacePreference).where(UserWorkspacePreference.user_id == "__org__")
        )
        if legacy_org_row is not None:
            db.delete(legacy_org_row)

    db.flush()
    return serialize_workspace_preferences(db, actor, project_id=body.project_id)
