/**
 * Simplified Analytical Overlays Panel (10 curated built-in overlays).
 * Strictly presentation-only: switching overlays never mutates InfraModel or re-runs simulations.
 */
import { useMemo, useState } from 'react';
import {
  Play,
  Sparkles,
  X,
} from 'lucide-react';
import type {
  BuiltinOverlayCategory,
  BuiltinOverlayDef,
  OverlayEvaluationResult,
} from '../types/infratwin';
import { useWorkspaceStore, workspaceStore } from '../state/workspaceStore';
import {
  getEffectiveBuiltinOverlays,
  OVERLAY_CATEGORY_LABELS,
  OVERLAY_CATEGORY_LABELS_EN,
  OVERLAY_CATEGORY_ORDER,
} from '../utils/builtinOverlays';
import { type I18nKey, useI18n } from '../i18n';

interface OverlayPanelProps {
  activeOverlayEval: OverlayEvaluationResult | null;
  onTriggerQuickAction?: (action: 'analysis' | 'attack' | 'failure' | 'security_center') => void;
  onClose: () => void;
}

const AVAILABILITY_PILL: Record<
  BuiltinOverlayDef['availability_status'],
  { labelKey: I18nKey; cls: string }
> = {
  ready: { labelKey: 'overlays.ready', cls: 'ov-pill-ready' },
  requires_analysis: { labelKey: 'overlays.requiresAnalysis', cls: 'ov-pill-req' },
  requires_simulation: { labelKey: 'overlays.requiresSimulation', cls: 'ov-pill-sim' },
  requires_security_assessment: { labelKey: 'overlays.requiresSecurity', cls: 'ov-pill-req' },
  planned_model: { labelKey: 'overlays.planned', cls: 'ov-pill-plan' },
};

export function OverlayPanel({
  activeOverlayEval,
  onTriggerQuickAction,
  onClose,
}: OverlayPanelProps) {
  const { locale, t } = useI18n();
  const viewState = useWorkspaceStore((s) => s.view);
  const [categoryFilter, setCategoryFilter] = useState<BuiltinOverlayCategory | 'all'>('all');
  const [search, setSearch] = useState('');

  const allOverlays = useMemo(
    () => getEffectiveBuiltinOverlays(viewState.builtinOverlaysRegistry),
    [viewState.builtinOverlaysRegistry]
  );

  const grouped = useMemo(() => {
    const q = search.trim().toLowerCase();
    const filtered = allOverlays.filter((ov) => {
      if (categoryFilter !== 'all' && ov.category !== categoryFilter) return false;
      if (q) {
        return (
          ov.name_pl.toLowerCase().includes(q) ||
          ov.name.toLowerCase().includes(q) ||
          ov.description.toLowerCase().includes(q) ||
          ov.key.toLowerCase().includes(q)
        );
      }
      return true;
    });
    const groups: { category: BuiltinOverlayCategory; items: BuiltinOverlayDef[] }[] = [];
    for (const cat of OVERLAY_CATEGORY_ORDER) {
      const items = filtered.filter((ov) => ov.category === cat);
      if (items.length > 0) groups.push({ category: cat, items });
    }
    return groups;
  }, [allOverlays, categoryFilter, search]);

  const activeKey = viewState.activeOverlayKey;

  const quickActionForOverlay = (
    ov: BuiltinOverlayDef
  ): { label: string; target: 'analysis' | 'attack' | 'failure' | 'security_center' } | null => {
    if (ov.required_data_sources.includes('security_assessment')) {
      return { label: t('overlays.openSecurityCenter'), target: 'security_center' };
    }
    if (ov.key === 'sim_attack_paths') {
      return { label: t('overlays.openAttackSim'), target: 'attack' };
    }
    if (ov.key === 'sim_failure_propagation') {
      return { label: t('overlays.openFailureSim'), target: 'failure' };
    }
    if (ov.key === 'model_validation' || ov.key === 'avail_redundancy_spof' || ov.key === 'perf_utilization') {
      return { label: t('overlays.runAnalysis'), target: 'analysis' };
    }
    return null;
  };

  return (
    <aside className="overlay-panel" data-testid="overlay-panel" aria-label={t('overlays.title')}>
      <div className="overlay-panel-head">
        <div className="overlay-panel-title">
          <Sparkles size={15} />
          <strong>{t('overlays.title')}</strong>
        </div>
        <div className="overlay-panel-head-actions">
          {activeKey && (
            <button
              type="button"
              className="btn-xs"
              data-testid="overlay-clear-btn"
              onClick={() => workspaceStore.setActiveOverlayKey(null)}
            >
              {t('overlays.disable')}
            </button>
          )}
          <button
            type="button"
            className="icon-btn"
            onClick={onClose}
            title={t('overlays.closeTooltip')}
            aria-label={t('overlays.closeTooltip')}
          >
            <X size={14} />
          </button>
        </div>
      </div>

      <div className="overlay-panel-subbar">
        <input
          type="search"
          className="overlay-search-input"
          placeholder={t('overlays.searchPlaceholder')}
          value={search}
          onChange={(e) => setSearch(e.target.value)}
        />
        <select
          aria-label={t('docks.overlayCategory')}
          value={categoryFilter}
          onChange={(event) => setCategoryFilter(event.target.value as BuiltinOverlayCategory | 'all')}
        >
          <option value="all">{t('overlays.all')}</option>
          {OVERLAY_CATEGORY_ORDER.map((category) => (
            <option key={category} value={category}>
              {locale === 'pl' ? OVERLAY_CATEGORY_LABELS[category] : OVERLAY_CATEGORY_LABELS_EN[category]}
            </option>
          ))}
        </select>
      </div>

      {activeOverlayEval && (
        <div className="overlay-active-card" data-testid="overlay-active-legend">
          <div className="overlay-active-head">
            <span className="overlay-dot" style={{ background: activeOverlayEval.overlay.color }} />
            <strong>{locale === 'pl' ? activeOverlayEval.overlay.name_pl : activeOverlayEval.overlay.name}</strong>
            {activeOverlayEval.overlay.unit && (
              <span className="overlay-unit-tag">{activeOverlayEval.overlay.unit}</span>
            )}
          </div>
          <p
            className={`overlay-status-msg status-${activeOverlayEval.status}`}
            data-testid="overlay-status-message"
            role="status"
            aria-live="polite"
          >
            {activeOverlayEval.statusMessage}
          </p>

          <details className="overlay-legend-disclosure">
            <summary>{t('docks.legend')}</summary>
            {activeOverlayEval.summaryMetrics.length > 0 && (
              <div className="overlay-metrics-row">
                {activeOverlayEval.summaryMetrics.map((m) => (
                  <span key={m.label} className={`overlay-metric-chip tone-${m.tone ?? 'muted'}`}>
                    <span>{m.label}:</span> <strong>{m.value}</strong>
                  </span>
                ))}
              </div>
            )}
            <div className="overlay-legend-list">
              {activeOverlayEval.overlay.legend.map((item) => (
                <div key={item.key} className="overlay-legend-item">
                  <span className="overlay-legend-tag" style={{ borderColor: item.color, color: item.color }}>
                    {item.icon_tag}
                  </span>
                  <span>{item.label}</span>
                </div>
              ))}
            </div>
          </details>

          {activeOverlayEval.status === 'missing_data' && onTriggerQuickAction && (() => {
            const qa = quickActionForOverlay(activeOverlayEval.overlay);
            if (!qa) return null;
            return (
              <button
                type="button"
                className="btn-xs overlay-quick-action-btn"
                onClick={() => onTriggerQuickAction(qa.target)}
              >
                <Play size={11} /> {qa.label}
              </button>
            );
          })()}
        </div>
      )}

      <div
        className="overlay-list-scroll"
        onKeyDown={(e) => {
          if (!['ArrowDown', 'ArrowUp', 'Home', 'End'].includes(e.key)) return;
          const items = Array.from(
            e.currentTarget.querySelectorAll<HTMLButtonElement>('.overlay-row-main')
          );
          if (items.length === 0) return;
          const idx = items.indexOf(document.activeElement as HTMLButtonElement);
          if (idx === -1) return;
          e.preventDefault();
          if (e.key === 'Home') items[0]?.focus();
          else if (e.key === 'End') items[items.length - 1]?.focus();
          else if (e.key === 'ArrowDown') items[(idx + 1) % items.length]?.focus();
          else if (e.key === 'ArrowUp') items[(idx - 1 + items.length) % items.length]?.focus();
        }}
      >
        {grouped.map(({ category, items }) => (
          <div key={category} className="overlay-group">
            <div className="overlay-group-title">
              {locale === 'pl' ? OVERLAY_CATEGORY_LABELS[category] : OVERLAY_CATEGORY_LABELS_EN[category]}
            </div>
            {items.map((ov) => {
              const isActive = activeKey === ov.key;
              const pill = AVAILABILITY_PILL[ov.availability_status];
              return (
                <div
                  key={ov.key}
                  className={`overlay-row${isActive ? ' is-active' : ''}`}
                  data-testid={`overlay-row-${ov.key}`}
                >
                  <button
                    type="button"
                    className="overlay-row-main"
                    data-testid={`overlay-item-${ov.key}`}
                    aria-pressed={isActive}
                    onClick={() => workspaceStore.setActiveOverlayKey(isActive ? null : ov.key)}
                    title={ov.description}
                  >
                    <span className="overlay-dot" style={{ background: ov.color }} />
                    <div className="overlay-row-text">
                      <span className="overlay-row-name">{locale === 'pl' ? ov.name_pl : ov.name}</span>
                    </div>
                    <span className={`overlay-avail-pill ${pill.cls}`}>{t(pill.labelKey)}</span>
                  </button>
                </div>
              );
            })}
          </div>
        ))}
      </div>
    </aside>
  );
}
