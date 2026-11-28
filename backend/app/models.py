"""Compatibility re-exports for persistence.models (used by Alembic and tests)."""
from app.persistence.models import (
    Component,
    ComponentType,
    Environment,
    Outbox,
    Project,
    Relationship,
    RelationshipType,
    Snapshot,
    Twin,
    Vulnerability,
    VulnerabilitySyncRun,
)

__all__ = [
    "Component",
    "ComponentType",
    "Environment",
    "Outbox",
    "Project",
    "Relationship",
    "RelationshipType",
    "Snapshot",
    "Twin",
    "Vulnerability",
    "VulnerabilitySyncRun",
]
