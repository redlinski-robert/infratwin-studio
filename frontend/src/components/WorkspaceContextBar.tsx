/**
 * INFRA-17 (UI-01): Top Workspace Context Bar - Scope, Navigation History Breadcrumbs,
 * Contextual Dependencies Counter, Quick Graph Search (Ctrl+K), and Fit View.
 */
import { type ReactNode, type RefObject, useEffect, useMemo, useRef, useState } from 'react';
import {
  ArrowLeft,
  ChevronRight,
  Compass,
  Maximize2,
  RotateCcw,
  Search,
} from 'lucide-react';
import type { InfraModel } from '../types/infratwin';
import { useWorkspaceStore } from '../state/workspaceStore';
import { BUILTIN_PRESETS_FALLBACK } from '../utils/builtinPresets';
import { getEffectiveBuiltinOverlays } from '../utils/builtinOverlays';
import { DATA_GROWTH_OVERLAY_KEY } from '../features/layer3d/types3d';
import { useI18n } from '../i18n';

export interface WorkspaceContextBarProps {
  model: InfraModel;
  searchInputRef?: RefObject<HTMLInputElement>;
  onSelectSearchResult: (nodeId: string) => void;
  onFitView: () => void;
  onNavigateBack: () => void;
  onResetScope: () => void;
  trailing?: ReactNode;
}

export function WorkspaceContextBar({
  model,
  searchInputRef,
  onSelectSearchResult,
  onFitView,
  onNavigateBack,
  onResetScope,
  trailing,
}: WorkspaceContextBarProps) {
  const { locale, t } = useI18n();
  const focusScope = useWorkspaceStore((s) => s.view.focusScope);
  const navHistory = useWorkspaceStore((s) => s.view.navHistory);
  const activePresetKey = useWorkspaceStore((s) => s.view.activePresetKey);
  const activeOverlayKey = useWorkspaceStore((s) => s.view.activeOverlayKey);
  const builtinPresetsRegistry = useWorkspaceStore((s) => s.view.builtinPresetsRegistry);
  const builtinOverlaysRegistry = useWorkspaceStore((s) => s.view.builtinOverlaysRegistry);
  const [query, setQuery] = useState('');
  const [resultsOpen, setResultsOpen] = useState(false);
  const [activeIndex, setActiveIndex] = useState(0);
  const localInputRef = useRef<HTMLInputElement>(null);
  const blurTimerRef = useRef<number | null>(null);
  const inputRef = searchInputRef ?? localInputRef;

  useEffect(() => {
    return () => {
      if (blurTimerRef.current !== null) {
        window.clearTimeout(blurTimerRef.current);
      }
    };
  }, []);

  const activePresetLabel = useMemo(() => {
    if (!activePresetKey) return null;
    const list = builtinPresetsRegistry?.presets ?? BUILTIN_PRESETS_FALLBACK;
    const found = list.find((p) => p.key === activePresetKey);
    if (!found) return activePresetKey;
    return locale === 'pl' ? found.name_pl : found.name;
  }, [activePresetKey, builtinPresetsRegistry, locale]);

  const activeOverlayLabel = useMemo(() => {
    if (!activeOverlayKey) return null;
    if (activeOverlayKey === DATA_GROWTH_OVERLAY_KEY) {
      return t('layer3d.overlayDataGrowthLabel');
    }
    const list = getEffectiveBuiltinOverlays(builtinOverlaysRegistry);
    const found = list.find((ov) => ov.key === activeOverlayKey);
    if (!found) return activeOverlayKey;
    return locale === 'pl' ? found.name_pl : found.name;
  }, [activeOverlayKey, builtinOverlaysRegistry, locale, t]);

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

  useEffect(() => {
    setActiveIndex(0);
  }, [matches.length, query]);

  const selectMatch = (nodeId: string) => {
    onSelectSearchResult(nodeId);
    setQuery('');
    setResultsOpen(false);
    setActiveIndex(0);
  };

  const contextualCount = focusScope?.contextualIds?.length ?? 0;

  return (
    <div className="workspace-context-bar" role="region" aria-label={t('context.scope')} data-testid="workspace-context-bar">
      <div className="wcb-left">
        <span className="wcb-scope-label">
          <Compass size={13} aria-hidden="true" />
          {t('context.scope')}:
        </span>

        <nav className="wcb-breadcrumbs" aria-label={t('a11y.breadcrumbsAria')}>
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
        {activePresetLabel && (
          <span className="wcb-meta-chip" data-testid="wcb-active-preset">
            {t('context.viewLabel')}: {activePresetLabel}
          </span>
        )}
        {activeOverlayLabel && (
          <span className="wcb-meta-chip is-overlay" data-testid="wcb-active-overlay">
            {t('context.overlayLabel')}: {activeOverlayLabel}
          </span>
        )}

        <div className="wcb-search-wrap">
          <Search size={13} aria-hidden="true" />
          <input
            ref={inputRef}
            type="search"
            role="combobox"
            aria-expanded={resultsOpen && matches.length > 0}
            aria-controls="wcb-search-listbox"
            aria-activedescendant={
              resultsOpen && matches[activeIndex]
                ? `wcb-opt-${matches[activeIndex].id}`
                : undefined
            }
            value={query}
            placeholder={t('context.searchPlaceholder')}
            aria-label={t('context.searchPlaceholder')}
            data-testid="wcb-search-input"
            onFocus={() => setResultsOpen(true)}
            onBlur={() => {
              if (blurTimerRef.current !== null) window.clearTimeout(blurTimerRef.current);
              blurTimerRef.current = window.setTimeout(() => setResultsOpen(false), 160);
            }}
            onChange={(e) => {
              setQuery(e.target.value);
              setResultsOpen(true);
            }}
            onKeyDown={(e) => {
              if (e.key === 'ArrowDown' && matches.length > 0) {
                e.preventDefault();
                setResultsOpen(true);
                setActiveIndex((prev) => (prev + 1) % matches.length);
              } else if (e.key === 'ArrowUp' && matches.length > 0) {
                e.preventDefault();
                setResultsOpen(true);
                setActiveIndex((prev) => (prev - 1 + matches.length) % matches.length);
              } else if (e.key === 'Enter' && matches[activeIndex]) {
                e.preventDefault();
                selectMatch(matches[activeIndex].id);
              } else if (e.key === 'Escape') {
                setQuery('');
                setResultsOpen(false);
              }
            }}
          />
          {resultsOpen && matches.length > 0 && (
            <div
              id="wcb-search-listbox"
              className="wcb-search-results"
              role="listbox"
              data-testid="wcb-search-results"
            >
              {matches.map((c, idx) => (
                <button
                  key={c.id}
                  id={`wcb-opt-${c.id}`}
                  type="button"
                  role="option"
                  aria-selected={idx === activeIndex}
                  className={idx === activeIndex ? 'is-active' : ''}
                  onMouseEnter={() => setActiveIndex(idx)}
                  onMouseDown={(e) => {
                    e.preventDefault();
                    selectMatch(c.id);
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
        {trailing}
      </div>
    </div>
  );
}
