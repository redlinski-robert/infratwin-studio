/**
 * INFRA-17 (UI-01): Collapsible Bottom Analysis & Problems Drawer.
 * Consolidates Validation Problems, Live Analysis KPIs, Simulation Summary, and Quick Event Link
 * with direct 1-click navigation to component IDs on the graph canvas.
 */
import { useState } from 'react';
import {
  Activity,
  AlertTriangle,
  ChevronDown,
  ChevronUp,
  ExternalLink,
  ShieldAlert,
  Terminal,
} from 'lucide-react';
import type { AnalysisReport, ModelVulnerabilityMatchResponse } from '../types/infratwin';
import { useWorkspaceStore, workspaceStore } from '../state/workspaceStore';
import { formatCurrencyLocale, useI18n } from '../i18n';
import { WorkspaceResizeHandle } from './WorkspaceResizeHandle';

export interface AnalysisDrawerProps {
  analysisReport: AnalysisReport | null;
  vulnMatch: ModelVulnerabilityMatchResponse | null;
  twinId: string;
  busy?: boolean;
  forcedCollapsed?: boolean;
  onFocusComponent: (componentId: string) => void;
  onRunAnalysis: () => void;
  onOpenEvents: () => void;
}

type DrawerTab = 'problems' | 'analysis' | 'simulation' | 'events';

export function AnalysisDrawer({
  analysisReport,
  vulnMatch,
  twinId,
  busy = false,
  forcedCollapsed = false,
  onFocusComponent,
  onRunAnalysis,
  onOpenEvents,
}: AnalysisDrawerProps) {
  const { locale, t } = useI18n();
  const drawerOpen = useWorkspaceStore((s) => s.view.analysisDrawerOpen);
  const height = useWorkspaceStore((s) => s.view.dockSizes.bottom);
  const isOpen = drawerOpen && !forcedCollapsed;
  const displayCurrency = useWorkspaceStore((s) => s.view.displayCurrency);
  const latestSim = useWorkspaceStore((s) => (twinId ? s.latestSimByTwin[twinId] ?? null : null));
  const [tab, setTab] = useState<DrawerTab>('problems');

  const issues = analysisReport?.compatibility_issues ?? [];
  const spofs = analysisReport?.spof_candidates ?? [];
  const misconfigs = vulnMatch?.misconfigurations ?? [];
  const cveTotal = vulnMatch?.summary.total_matched_cves ?? 0;
  const misconfigTotal = vulnMatch?.summary.misconfiguration_count ?? misconfigs.length;
  const criticalCount = (vulnMatch?.summary.critical_cves ?? 0) +
    [...issues, ...misconfigs].filter((issue) => /^(critical|error)$/i.test(issue.severity)).length;
  const problemCount = issues.length + spofs.length + misconfigTotal + cveTotal;
  const hasDisplayCurrencyMismatch = displayCurrency !== 'PLN';

  return (
    <section
      className={`analysis-drawer${isOpen ? ' is-open' : ''}`}
      aria-label={t('drawer.toggleLabel')}
      data-testid="analysis-drawer"
    >
      {isOpen && (
        <WorkspaceResizeHandle dock="bottom" label={t('docks.resizeBottom')} controls="workspace-diagnostics-body" size={height} onResize={(size, save) => workspaceStore.setDockSize('bottom', size, save)} />
      )}
      <div className="analysis-drawer-bar">
        <button
          type="button"
          className="drawer-collapse-btn"
          aria-expanded={isOpen}
          disabled={forcedCollapsed}
          onClick={() => workspaceStore.setAnalysisDrawerOpen(!isOpen)}
          data-testid="analysis-drawer-toggle"
        >
          {isOpen ? <ChevronDown size={14} /> : <ChevronUp size={14} />}
          <span>{t('drawer.toggleLabel')}</span>
        </button>

        {(!forcedCollapsed || problemCount > 0) && <div className="drawer-tabs" role="tablist" aria-label={t('drawer.toggleLabel')}>
          <button
            type="button"
            role="tab"
            aria-selected={tab === 'problems'}
            disabled={forcedCollapsed}
            className={tab === 'problems' ? 'is-active' : ''}
            onClick={() => {
              setTab('problems');
              if (!isOpen) workspaceStore.setAnalysisDrawerOpen(true);
            }}
          >
            <AlertTriangle size={12} /> {t('drawer.problems')}
            {problemCount > 0 && <span className={`drawer-badge${criticalCount > 0 ? ' is-crit' : ''}`}>{problemCount}</span>}
            {criticalCount > 0 && <span className="text-crit">{t('docks.critical')} {criticalCount}</span>}
          </button>
          {isOpen && <button
            type="button"
            role="tab"
            aria-selected={tab === 'analysis'}
            className={tab === 'analysis' ? 'is-active' : ''}
            onClick={() => {
              setTab('analysis');
              if (!isOpen) workspaceStore.setAnalysisDrawerOpen(true);
            }}
          >
            <Activity size={12} /> {t('drawer.analysis')}
          </button>}
          <button
            type="button"
            role="tab"
            aria-selected={tab === 'simulation'}
            hidden={!isOpen}
            className={tab === 'simulation' ? 'is-active' : ''}
            onClick={() => {
              setTab('simulation');
              if (!isOpen) workspaceStore.setAnalysisDrawerOpen(true);
            }}
          >
            <ShieldAlert size={12} /> {t('drawer.simulation')}
            {cveTotal > 0 && <span className="drawer-badge is-crit">{cveTotal} CVE</span>}
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={tab === 'events'}
            hidden={forcedCollapsed}
            className={tab === 'events' ? 'is-active' : ''}
            onClick={() => {
              setTab('events');
              if (!isOpen) workspaceStore.setAnalysisDrawerOpen(true);
            }}
          >
            <Terminal size={12} /> {t('drawer.events')}
          </button>
        </div>}
        {busy && <span className="workspace-diagnostics-busy" role="status">{t('docks.working')}</span>}
      </div>

      {isOpen && (
        <div id="workspace-diagnostics-body" className="analysis-drawer-body" role="tabpanel">
          {tab === 'problems' && (
            <div className="drawer-list" data-testid="drawer-problems-list">
              {issues.length === 0 && spofs.length === 0 && misconfigs.length === 0 ? (
                <div className="drawer-empty">{t('drawer.noProblems')}</div>
              ) : (
                <>
                  {issues.slice(0, 30).map((iss, idx) => (
                    <div key={`iss-${idx}`} className={`drawer-item sev-${iss.severity}`}>
                      <span className="drawer-sev-tag">{iss.severity.toUpperCase()}</span>
                      <span className="drawer-item-msg">{iss.message}</span>
                      {iss.component_id && (
                        <button
                          type="button"
                          className="link-btn"
                          onClick={() => onFocusComponent(iss.component_id!)}
                        >
                          {iss.component_id}
                        </button>
                      )}
                    </div>
                  ))}
                  {spofs.slice(0, 15).map((spof) => (
                    <div key={`spof-${spof.id}`} className="drawer-item sev-warning">
                      <span className="drawer-sev-tag">SPOF</span>
                      <span className="drawer-item-msg">{spof.name}</span>
                      <button
                        type="button"
                        className="link-btn"
                        onClick={() => onFocusComponent(spof.id)}
                      >
                        {spof.id}
                      </button>
                    </div>
                  ))}
                  {misconfigs.slice(0, 20).map((mc) => {
                    const sevUpper = String(mc.severity).toUpperCase();
                    const sevClass =
                      sevUpper === 'CRITICAL' || sevUpper === 'HIGH' ? 'sev-error' : 'sev-warning';
                    const focusTarget = mc.parent_id || mc.component_id;
                    return (
                      <div
                        key={`mc-${mc.id}`}
                        className={`drawer-item ${sevClass}`}
                        data-testid={`drawer-misconfig-${mc.id}`}
                      >
                        <span className="drawer-sev-tag">{sevUpper}</span>
                        <span className="drawer-item-msg">
                          [{mc.code}] {mc.title} ({mc.component_name})
                        </span>
                        <button
                          type="button"
                          className="link-btn"
                          onClick={() => onFocusComponent(focusTarget)}
                        >
                          {focusTarget}
                        </button>
                      </div>
                    );
                  })}
                </>
              )}
            </div>
          )}

          {tab === 'analysis' && (
            <div className="drawer-kpi-grid">
              {analysisReport ? (
                <>
                  <div
                    className="drawer-kpi"
                    title={hasDisplayCurrencyMismatch ? t('drawer.baseCurrencyNote') : undefined}
                  >
                    <small>
                      {t('drawer.monthlyOpex')}
                      {hasDisplayCurrencyMismatch ? ' (PLN)' : ''}
                    </small>
                    <strong data-testid="drawer-kpi-opex">
                      {formatCurrencyLocale(analysisReport.monthly_cost_pln.known_sum, 'PLN', locale)}
                    </strong>
                  </div>
                  <div
                    className="drawer-kpi"
                    title={hasDisplayCurrencyMismatch ? t('drawer.baseCurrencyNote') : undefined}
                  >
                    <small>
                      {t('drawer.annualTco')}
                      {hasDisplayCurrencyMismatch ? ' (PLN)' : ''}
                    </small>
                    <strong data-testid="drawer-kpi-tco">
                      {formatCurrencyLocale(analysisReport.annual_tco_pln, 'PLN', locale)}
                    </strong>
                  </div>
                  <div className="drawer-kpi">
                    <small>{t('drawer.spof')}</small>
                    <strong>{analysisReport.spof_candidates.length}</strong>
                  </div>
                  <div className="drawer-kpi">
                    <small>{t('drawer.warnings')}</small>
                    <strong>{analysisReport.compatibility_issues.length}</strong>
                  </div>
                </>
              ) : (
                <div className="drawer-empty">
                  <span>{t('drawer.runAnalysisHint')}</span>
                  <button type="button" className="btn-xs" onClick={onRunAnalysis}>
                    {t('tabs.analysis')}
                  </button>
                </div>
              )}
            </div>
          )}

          {tab === 'simulation' && (
            <div className="drawer-kpi-grid">
              <div className="drawer-kpi">
                <small>CVE</small>
                <strong>{cveTotal}</strong>
              </div>
              <div className="drawer-kpi">
                <small>{t('drawer.misconfigs')}</small>
                <strong>{misconfigTotal}</strong>
              </div>
              <div className="drawer-kpi">
                <small>{t('drawer.attackSim')}</small>
                <strong>
                  {latestSim?.attack
                    ? `${latestSim.attack.affected_ids.length} ${t('drawer.affected')}`
                    : '-'}
                </strong>
              </div>
              <div className="drawer-kpi">
                <small>{t('drawer.failureSim')}</small>
                <strong>
                  {latestSim?.failure
                    ? `${latestSim.failure.affected_ids.length} ${t('drawer.affected')}`
                    : '-'}
                </strong>
              </div>
            </div>
          )}

          {tab === 'events' && (
            <div className="drawer-empty">
              <button type="button" className="btn-xs" onClick={onOpenEvents}>
                <ExternalLink size={12} /> {t('drawer.openFullEvents')}
              </button>
            </div>
          )}
        </div>
      )}
    </section>
  );
}
