/**
 * VIEW-MS-C1 (INFRA-163..166): Built-in Analytical Overlays Panel & Dynamic WCAG Legend.
 *
 * Visually and functionally separated from LayerPanel:
 * - Layers control structural visibility/opacity/locks (View Model)
 * - Overlays project analytical & simulation dimensions onto nodes/edges (Visualization Model)
 * - Switching overlays NEVER mutates InfraModel and NEVER triggers re-running simulations
 */
import { useMemo, useState } from 'react';
import {
  Activity,
  Copy,
  GitCompare,
  Play,
  Shield,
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
  projectId: string;
  activeOverlayEval: OverlayEvaluationResult | null;
  hasAttackResult: boolean;
  hasFailureResult: boolean;
  hasBaselineAttack: boolean;
  hasBaselineFailure: boolean;
  onPinAttackBaseline?: () => void;
  onPinFailureBaseline?: () => void;
  onCloneBuiltinOverlay?: (overlay: BuiltinOverlayDef) => void;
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
  projectId,
  activeOverlayEval,
  hasAttackResult,
  hasFailureResult,
  hasBaselineAttack,
  hasBaselineFailure,
  onPinAttackBaseline,
  onPinFailureBaseline,
  onCloneBuiltinOverlay,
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

  const quickActionForOverlay = (ov: BuiltinOverlayDef): { label: string; target: 'analysis' | 'attack' | 'failure' | 'security_center' } | null => {
    if (ov.availability_status === 'planned_model') return null;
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
    if (ov.key === 'sim_blast_radius' || ov.key === 'sim_scenario_comparison') {
      return { label: t('overlays.goToSimulation'), target: 'attack' };
    }
    return null;
  };

  return (
    <aside className="overlay-panel" data-testid="overlay-panel" aria-label={t('overlays.title')}>
      <div className="overlay-panel-head">
        <div className="overlay-panel-title">
          <Sparkles size={15} />
          <strong>{t('overlays.title')}</strong>
          <span className="overlay-panel-count">{allOverlays.length}</span>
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
          <button type="button" className="icon-btn" onClick={onClose} title={t('overlays.closeTooltip')}>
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
        <div className="overlay-cat-pills">
          <button
            type="button"
            className={`btn-xs${categoryFilter === 'all' ? ' active' : ''}`}
            onClick={() => setCategoryFilter('all')}
          >
            {t('overlays.all')}
          </button>
          <button
            type="button"
            className={`btn-xs${categoryFilter === 'security' ? ' active' : ''}`}
            onClick={() => setCategoryFilter('security')}
          >
            <Shield size={11} /> {t('overlays.security')}
          </button>
          <button
            type="button"
            className={`btn-xs${categoryFilter === 'availability_resilience' ? ' active' : ''}`}
            onClick={() => setCategoryFilter('availability_resilience')}
          >
            <Activity size={11} /> {t('overlays.availability')}
          </button>
          <button
            type="button"
            className={`btn-xs${categoryFilter === 'simulation' ? ' active' : ''}`}
            onClick={() => setCategoryFilter('simulation')}
          >
            <Play size={11} /> {t('overlays.simulation')}
          </button>
          <button
            type="button"
            className={`btn-xs${categoryFilter === 'performance' ? ' active' : ''}`}
            onClick={() => setCategoryFilter('performance')}
          >
            {t('overlays.performance')}
          </button>
          <button
            type="button"
            className={`btn-xs${categoryFilter === 'architecture_finops_dq' ? ' active' : ''}`}
            onClick={() => setCategoryFilter('architecture_finops_dq')}
          >
            {t('overlays.finopsDq')}
          </button>
        </div>
      </div>

      <div className="overlay-motion-row">
        <label className="overlay-motion-label">
          <input
            type="checkbox"
            data-testid="overlay-reduced-motion-toggle"
            checked={viewState.overlayReducedMotion}
            onChange={(e) => workspaceStore.setOverlayReducedMotion(e.target.checked)}
          />
          <span>{t('overlays.reducedMotion')}</span>
        </label>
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

          {activeOverlayEval.summaryMetrics.length > 0 && (
            <div className="overlay-metrics-row">
              {activeOverlayEval.summaryMetrics.map((m) => (
                <span key={m.label} className={`overlay-metric-chip tone-${m.tone ?? 'muted'}`}>
                  <span>{m.label}:</span> <strong>{m.value}</strong>
                </span>
              ))}
            </div>
          )}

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

          {(activeOverlayEval.overlay.key === 'sim_scenario_comparison' ||
            activeOverlayEval.overlay.key === 'sim_attack_paths' ||
            activeOverlayEval.overlay.key === 'sim_failure_propagation') && (
            <div className="overlay-baseline-actions">
              {hasAttackResult && onPinAttackBaseline && (
                <button
                  type="button"
                  className="btn-xs"
                  data-testid="pin-attack-baseline-btn"
                  onClick={onPinAttackBaseline}
                >
                  <GitCompare size={11} /> {hasBaselineAttack ? t('overlays.updateAttack') : t('overlays.pinAttack')}
                </button>
              )}
              {hasFailureResult && onPinFailureBaseline && (
                <button
                  type="button"
                  className="btn-xs"
                  data-testid="pin-failure-baseline-btn"
                  onClick={onPinFailureBaseline}
                >
                  <GitCompare size={11} /> {hasBaselineFailure ? t('overlays.updateFailure') : t('overlays.pinFailure')}
                </button>
              )}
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
                  className={`overlay-row${isActive ? ' is-active' : ''}${ov.availability_status === 'planned_model' ? ' is-planned' : ''}`}
                  data-testid={`overlay-row-${ov.key}`}
                >
                  <button
                    type="button"
                    className="overlay-row-main"
                    data-testid={`overlay-item-${ov.key}`}
                    onClick={() => workspaceStore.setActiveOverlayKey(isActive ? null : ov.key)}
                    title={ov.planned_requirement ?? ov.description}
                  >
                    <span className="overlay-dot" style={{ background: ov.color }} />
                    <div className="overlay-row-text">
                      <span className="overlay-row-name">{locale === 'pl' ? ov.name_pl : ov.name}</span>
                      <small className="overlay-row-desc">
                        {ov.planned_requirement ?? ov.description}
                      </small>
                    </div>
                    <span className={`overlay-avail-pill ${pill.cls}`}>{t(pill.labelKey)}</span>
                  </button>
                  {viewState.uiMode === 'advanced' &&
                    projectId &&
                    onCloneBuiltinOverlay &&
                    ov.availability_status !== 'planned_model' && (
                    <button
                      type="button"
                      className="icon-btn overlay-clone-btn"
                      title={t('overlays.cloneTooltip')}
                      aria-label={`${t('overlays.cloneTooltip')}: ${ov.key}`}
                      onClick={() => onCloneBuiltinOverlay(ov)}
                    >
                      <Copy size={12} />
                    </button>
                  )}
                </div>
              );
            })}
          </div>
        ))}
      </div>
    </aside>
  );
}
