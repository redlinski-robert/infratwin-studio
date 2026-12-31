"""Cached offline registry facade for Historical Case Studies (ADR-015)."""
from __future__ import annotations

from pathlib import Path
import threading

from sqlalchemy.orm import Session

from app.core.config import get_case_studies_dir
from app.domain.empirical.loader import (
    load_all_case_studies,
    load_backlog_catalog,
)
from app.domain.empirical.schemas import BacklogCatalogDocument, CaseStudyBundle

_CACHE_LOCK = threading.Lock()
_CACHED_BUNDLES_DIR: Path | None = None
_CACHED_BUNDLES: dict[str, CaseStudyBundle] | None = None
_CACHED_BACKLOG_DIR: Path | None = None
_CACHED_BACKLOG: BacklogCatalogDocument | None = None


def clear_case_study_cache() -> None:
    global _CACHED_BUNDLES_DIR, _CACHED_BUNDLES, _CACHED_BACKLOG_DIR, _CACHED_BACKLOG
    with _CACHE_LOCK:
        _CACHED_BUNDLES_DIR = None
        _CACHED_BUNDLES = None
        _CACHED_BACKLOG_DIR = None
        _CACHED_BACKLOG = None


def _ensure_loaded(*, base_dir: Path | None = None, db: Session | None = None) -> dict[str, CaseStudyBundle]:
    global _CACHED_BUNDLES_DIR, _CACHED_BUNDLES
    resolved = (base_dir if base_dir is not None else get_case_studies_dir()).resolve()
    with _CACHE_LOCK:
        if _CACHED_BUNDLES is not None and _CACHED_BUNDLES_DIR == resolved:
            return _CACHED_BUNDLES
        bundles = load_all_case_studies(resolved, db=db)
        mapping = {b.metadata.id: b for b in bundles}
        _CACHED_BUNDLES_DIR = resolved
        _CACHED_BUNDLES = mapping
        return mapping


def list_case_studies(*, base_dir: Path | None = None, db: Session | None = None) -> list[CaseStudyBundle]:
    mapping = _ensure_loaded(base_dir=base_dir, db=db)
    return list(mapping.values())


def get_case_study(case_id: str, *, base_dir: Path | None = None, db: Session | None = None) -> CaseStudyBundle | None:
    mapping = _ensure_loaded(base_dir=base_dir, db=db)
    return mapping.get(case_id)


def get_backlog_catalog(*, base_dir: Path | None = None) -> BacklogCatalogDocument:
    global _CACHED_BACKLOG, _CACHED_BACKLOG_DIR
    resolved = (base_dir if base_dir is not None else get_case_studies_dir()).resolve()
    with _CACHE_LOCK:
        if _CACHED_BACKLOG is not None and _CACHED_BACKLOG_DIR == resolved:
            return _CACHED_BACKLOG
        doc = load_backlog_catalog(resolved)
        _CACHED_BACKLOG_DIR = resolved
        _CACHED_BACKLOG = doc
        return doc
