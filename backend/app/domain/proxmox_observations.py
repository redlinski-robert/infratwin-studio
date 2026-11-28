"""Persist Proxmox reads and compare them with the saved model of the same scope."""

import json
from collections import defaultdict
from dataclasses import asdict
from datetime import timezone
from urllib.parse import urlsplit

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session, defer

from app.core.security import has_null_byte
from app.domain.discovery import read_proxmox_discovery
from app.domain.schemas import DiscoveryInput
from app.domain.validation import InvalidModel
from app.persistence.models import Component, ProxmoxObservation, Twin, utcnow

COMPARED_FIELDS = ("cpu_cores", "memory_gb", "storage_gb", "version")
HISTORY_SIZE = 20


def _read_error(exc: InvalidModel, mode: str) -> str:
    cause = exc.__cause__
    if isinstance(cause, httpx.HTTPStatusError):
        status = cause.response.status_code
        hint = "Sprawdź uprawnienia tokena." if status in (401, 403) else "Sprawdź adres i dostępność API."
        return f"API zwróciło HTTP {status}. {hint}"
    if isinstance(cause, httpx.RequestError):
        return "Brak połączenia z API. Sprawdź adres, sieć i certyfikat TLS."
    if mode == "payload":
        return "Plik nie zawiera obsługiwanych danych Proxmox VE. Sprawdź format eksportu."
    return "Nie udało się odczytać danych Proxmox VE. Sprawdź adres, token i limit 5 MB."


def read_observation(req: DiscoveryInput) -> ProxmoxObservation:
    observation = ProxmoxObservation(mode=req.mode, status="failed", resource_count=0, payload={}, warnings=[])
    try:
        result = read_proxmox_discovery(req)
    except InvalidModel as exc:
        observation.warnings.append(_read_error(exc, req.mode))
        return observation

    if len(result.resources) > 1999 or len({r.external_id for r in result.resources}) != len(result.resources):
        observation.warnings.append("Odczyt przekracza limit 1999 zasobów lub zawiera powtórzone identyfikatory.")
        return observation

    payload = {"properties": result.properties, "resources": [asdict(resource) for resource in result.resources]}
    try:
        json.dumps(payload, ensure_ascii=False).encode("utf-8")
        valid_text = not has_null_byte(payload)
    except UnicodeEncodeError:
        valid_text = False
    if not valid_text:
        observation.warnings.append("Dane Proxmox VE zawierają nieprawidłowe znaki.")
        return observation

    if req.mode == "live_api" and req.endpoint_url:
        endpoint = urlsplit(req.endpoint_url.strip())
        host = endpoint.hostname or ""
        if ":" in host:
            host = f"[{host}]"
        observation.source_host = f"{host}:{endpoint.port}" if endpoint.port else host
    observation.status = "partial" if result.warnings else "ok"
    observation.warnings = result.warnings
    observation.resource_count = len(result.resources)
    observation.payload = payload
    return observation


def _linked_components(db: Session, twin_id: str, scope_id: str) -> dict[str, list[Component]]:
    linked = defaultdict(list)
    for component in db.scalars(select(Component).where(Component.twin_id == twin_id, Component.id != scope_id)):
        source = component.properties.get("discovery_source")
        if not isinstance(source, dict) or source.get("connector") != "proxmox_api" or source.get("scope_id") != scope_id:
            continue
        external_id = source.get("external_id")
        if isinstance(external_id, str):
            linked[external_id].append(component)
    return linked


def save_observation(db: Session, twin: Twin, scope: Component, observation: ProxmoxObservation) -> None:
    if observation.status != "failed":
        seen = {resource["external_id"] for resource in observation.payload["resources"]}
        missing = _linked_components(db, twin.id, scope.id).keys() - seen
        if missing:
            observation.status = "partial"
            observation.warnings.append(f"Powiązane zasoby bez danych w tym odczycie · {len(missing)}.")

    observation.twin_id = twin.id
    observation.scope_id = scope.id
    observation.captured_at = utcnow()
    observation.model_revision = twin.revision
    db.add(observation)


def observation_summary(observation: ProxmoxObservation) -> dict:
    timestamp = observation.captured_at
    return {
        "id": observation.id,
        "captured_at": timestamp if timestamp.tzinfo else timestamp.replace(tzinfo=timezone.utc),
        "model_revision": observation.model_revision,
        "mode": observation.mode,
        "source_host": observation.source_host,
        "status": observation.status,
        "resource_count": observation.resource_count,
        "warnings": observation.warnings,
    }


def _compare_fields(rows: list[dict], component: Component, external_id: str | None, observed: dict) -> None:
    for field in COMPARED_FIELDS:
        desired_value = component.properties.get(field)
        observed_value = observed.get(field)
        if field in ("memory_gb", "storage_gb") and isinstance(desired_value, (int, float)):
            desired_value = round(desired_value, 2)  # Match the precision of the adapter's GiB measurements.
        if desired_value is None and observed_value is None:
            continue
        if observed_value is None:
            status = "missing"
        elif desired_value is None:
            status = "unplanned"
        else:
            status = "same" if desired_value == observed_value else "changed"
        rows.append({
            "resource": component.name, "component_id": component.id, "external_id": external_id, "field": field,
            "desired": desired_value, "observed": observed_value, "status": status,
        })


def _compare(db: Session, scope: Component, observation: ProxmoxObservation) -> list[dict]:
    linked = _linked_components(db, scope.twin_id, scope.id)
    rows: list[dict] = []
    if observation.payload["properties"]:
        _compare_fields(rows, scope, None, observation.payload["properties"])

    for resource in observation.payload["resources"]:
        external_id = resource["external_id"]
        matches = linked.pop(external_id, [])
        if len(matches) == 1 and matches[0].type_key == resource["type_key"]:
            _compare_fields(rows, matches[0], external_id, resource["properties"])
            continue
        rows.append({
            "resource": resource["name"], "component_id": None, "external_id": external_id, "field": "resource",
            "desired": None, "observed": resource["name"], "status": "conflict" if matches else "unplanned",
        })

    for external_id, matches in sorted(linked.items()):
        for component in matches:
            rows.append({
                "resource": component.name, "component_id": component.id, "external_id": external_id, "field": "resource",
                "desired": component.name, "observed": None, "status": "missing",
            })
    return sorted(rows, key=lambda row: (row["status"] == "same", row["resource"].casefold(), row["external_id"] or ""))


def view_observations(db: Session, twin: Twin, scope: Component, observation_id: str | None) -> dict | None:
    scoped = select(ProxmoxObservation).where(
        ProxmoxObservation.twin_id == twin.id, ProxmoxObservation.scope_id == scope.id,
    )
    timeline = scoped.options(defer(ProxmoxObservation.payload)).order_by(
        ProxmoxObservation.captured_at.desc(), ProxmoxObservation.id.desc(),
    )
    history = list(db.scalars(timeline.limit(HISTORY_SIZE)))
    selected = history[0] if history else None
    if observation_id is not None:
        selected = next((item for item in history if item.id == observation_id), None)
        if selected is None:
            selected = db.scalar(scoped.where(ProxmoxObservation.id == observation_id))
            if selected is None:
                return None
            history.append(selected)

    if selected and not any(item.status == "ok" or item.resource_count > 0 for item in history):
        previous = db.scalar(timeline.where(
            (ProxmoxObservation.status == "ok") | (ProxmoxObservation.resource_count > 0),
        ).limit(1))
        if previous:
            history.append(previous)

    return {
        "desired_revision": twin.revision,
        "selected_id": selected.id if selected else None,
        "history": [observation_summary(item) for item in history],
        "rows": _compare(db, scope, selected) if selected and selected.status != "failed" else [],
    }
