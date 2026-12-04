/**
 * INFRA-17 (UI-01): Top Workspace Context Bar — Scope, Navigation History Breadcrumbs,
 * Contextual Dependencies Counter, Quick Graph Search (Ctrl+K), and Fit View.
 */
import { type RefObject, useMemo, useRef, useState } from 'react';
import {
  ArrowLeft,
  ChevronRight,
  Compass,
  Maximize2,
  RotateCcw,
  Search,
} from 'lucide-react';
import type { InfraModel } from '../types/infratwin';
import { useWorkspaceStore, workspaceStore } from '../state/workspaceStore';
import { useI18n } from '../i18n';

export interface WorkspaceContextBarProps {
  model: InfraModel;
  searchInputRef?: RefObject<HTMLInputElement>;
  onSelectSearchResult: (nodeId: string) => void;
  onFitView: () => void;
  onNavigateBack: () => void;
  onResetScope: () => void;
}

export function WorkspaceContextBar({
  model,
  searchInputRef,
  onSelectSearchResult,
  onFitView,
  onNavigateBack,
  onResetScope,
}: WorkspaceContextBarProps) {
  const { t } = useI18n();
  const focusScope = useWorkspaceStore((s) => s.view.focusScope);
  const navHistory = useWorkspaceStore((s) => s.view.navHistory);
  const activePresetKey = useWorkspaceStore((s) => s.view.activePresetKey);
  const activeOverlayKey = useWorkspaceStore((s) => s.view.activeOverlayKey);
  const [query, setQuery] = useState('');
  const [resultsOpen, setResultsOpen] = useState(false);
  const localInputRef = useRef<HTMLInputElement>(null);
  const inputRef = searchInputRef ?? localInputRef;

  const matches = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return [];
    return model.components
      .filter(
        (c) =>
          c.name.toLowerCase().includes(q) ||
          c.id.toLowerCase().includes(q) ||
          c.type_key.toLowerCase().includes(q)
      )
      .slice(0, 8);
  }, [model.components, query]);

  const contextualCount = focusScope?.contextualIds?.length ?? 0;

  return (
    <div className="workspace-context-bar" role="region" aria-label={t('context.scope')} data-testid="workspace-context-bar">
      <div className="wcb-left">
        <span className="wcb-scope-label">
          <Compass size={13} aria-hidden="true" />
          {t('context.scope')}:
        </span>

        <nav className="wcb-breadcrumbs" aria-label="Scope breadcrumbs">
          <button
            type="button"
            className={`wcb-crumb${!focusScope ? ' is-current' : ''}`}
            onClick={onResetScope}
            data-testid="wcb-full-project"
          >
            {t('context.fullProject')} ({model.components.length})
          </button>

          {navHistory.slice(-2).map((entry, idx) => (
            <span key={`${entry.kind}-${entry.componentId ?? idx}`} className="wcb-crumb-wrap">
              <ChevronRight size={12} aria-hidden="true" />
              <span className="wcb-crumb is-ancestor">{entry.label}</span>
            </span>
          ))}

          {focusScope && (
            <span className="wcb-crumb-wrap">
              <ChevronRight size={12} aria-hidden="true" />
              <span className="wcb-crumb is-current" data-testid="wcb-active-scope">
                {focusScope.label}
              </span>
            </span>
          )}
        </nav>

        {(focusScope || navHistory.length > 0) && (
          <div className="wcb-nav-btns">
            <button
              type="button"
              className="btn-xs"
              onClick={onNavigateBack}
              data-testid="wcb-back-btn"
              title={t('context.back')}
            >
              <ArrowLeft size={12} /> {t('context.back')}
            </button>
            <button
              type="button"
              className="btn-xs"
              onClick={onResetScope}
              data-testid="wcb-reset-scope-btn"
              title={t('context.fullProject')}
            >
              <RotateCcw size={12} /> {t('context.fullProject')}
            </button>
          </div>
        )}

        {contextualCount > 0 && (
          <span className="wcb-contextual-pill" data-testid="wcb-contextual-count">
            {t('context.contextualDeps')}: {contextualCount}
          </span>
        )}
      </div>

      <div className="wcb-right">
        {activePresetKey && (
          <span className="wcb-meta-chip">View: {activePresetKey}</span>
        )}
        {activeOverlayKey && (
          <span className="wcb-meta-chip is-overlay">Overlay: {activeOverlayKey}</span>
        )}

        <div className="wcb-search-wrap">
          <Search size={13} aria-hidden="true" />
          <input
            ref={inputRef}
            type="search"
            value={query}
            placeholder={t('context.searchPlaceholder')}
            aria-label={t('context.searchPlaceholder')}
            data-testid="wcb-search-input"
            onFocus={() => setResultsOpen(true)}
            onBlur={() => setTimeout(() => setResultsOpen(false), 160)}
            onChange={(e) => {
              setQuery(e.target.value);
              setResultsOpen(true);
            }}
            onKeyDown={(e) => {
              if (e.key === 'Enter' && matches[0]) {
                onSelectSearchResult(matches[0].id);
                setQuery('');
                setResultsOpen(false);
              } else if (e.key === 'Escape') {
                setQuery('');
                setResultsOpen(false);
              }
            }}
          />
          {resultsOpen && matches.length > 0 && (
            <div className="wcb-search-results" role="listbox" data-testid="wcb-search-results">
              {matches.map((c) => (
                <button
                  key={c.id}
                  type="button"
                  role="option"
                  onMouseDown={(e) => {
                    e.preventDefault();
                    onSelectSearchResult(c.id);
                    setQuery('');
                    setResultsOpen(false);
                  }}
                >
                  <span>{c.name}</span>
                  <small>{c.type_key}</small>
                </button>
              ))}
            </div>
          )}
        </div>

        <button
          type="button"
          className="btn-xs"
          onClick={onFitView}
          title={t('context.fitView')}
          data-testid="wcb-fit-view"
        >
          <Maximize2 size={12} /> {t('context.fitView')}
        </button>

        <button
          type="button"
          className="btn-xs"
          onClick={() => workspaceStore.setAnalysisDrawerOpen(!workspaceStore.getState().view.analysisDrawerOpen)}
          data-testid="wcb-toggle-drawer"
        >
          {t('drawer.toggleLabel')}
        </button>
      </div>
    </div>
  );
}
