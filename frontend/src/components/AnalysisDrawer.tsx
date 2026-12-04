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

export interface AnalysisDrawerProps {
  analysisReport: AnalysisReport | null;
  vulnMatch: ModelVulnerabilityMatchResponse | null;
  twinId: string;
  onFocusComponent: (componentId: string) => void;
  onRunAnalysis: () => void;
  onOpenEvents: () => void;
}

type DrawerTab = 'problems' | 'analysis' | 'simulation' | 'events';

export function AnalysisDrawer({
  analysisReport,
  vulnMatch,
  twinId,
  onFocusComponent,
  onRunAnalysis,
  onOpenEvents,
}: AnalysisDrawerProps) {
  const { locale, t } = useI18n();
  const isOpen = useWorkspaceStore((s) => s.view.analysisDrawerOpen);
  const displayCurrency = useWorkspaceStore((s) => s.view.displayCurrency);
  const latestSim = useWorkspaceStore((s) => (twinId ? s.latestSimByTwin[twinId] ?? null : null));
  const [tab, setTab] = useState<DrawerTab>('problems');

  const issues = analysisReport?.compatibility_issues ?? [];
  const spofs = analysisReport?.spof_candidates ?? [];
  const cveTotal = vulnMatch?.summary.total_matched_cves ?? 0;
  const misconfigTotal = vulnMatch?.summary.misconfiguration_count ?? 0;
  const problemCount = issues.length + spofs.length + misconfigTotal;

  return (
    <section
      className={`analysis-drawer${isOpen ? ' is-open' : ''}`}
      aria-label={t('drawer.toggleLabel')}
      data-testid="analysis-drawer"
    >
      <div className="analysis-drawer-bar">
        <button
          type="button"
          className="drawer-collapse-btn"
          aria-expanded={isOpen}
          onClick={() => workspaceStore.setAnalysisDrawerOpen(!isOpen)}
          data-testid="analysis-drawer-toggle"
        >
          {isOpen ? <ChevronDown size={14} /> : <ChevronUp size={14} />}
          <span>{t('drawer.toggleLabel')}</span>
        </button>

        <div className="drawer-tabs" role="tablist">
          <button
            type="button"
            role="tab"
            aria-selected={tab === 'problems'}
            className={tab === 'problems' ? 'is-active' : ''}
            onClick={() => {
              setTab('problems');
              if (!isOpen) workspaceStore.setAnalysisDrawerOpen(true);
            }}
          >
            <AlertTriangle size={12} /> {t('drawer.problems')}
            {problemCount > 0 && <span className="drawer-badge">{problemCount}</span>}
          </button>
          <button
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
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={tab === 'simulation'}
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
            className={tab === 'events' ? 'is-active' : ''}
            onClick={() => {
              setTab('events');
              if (!isOpen) workspaceStore.setAnalysisDrawerOpen(true);
            }}
          >
            <Terminal size={12} /> {t('drawer.events')}
          </button>
        </div>
      </div>

      {isOpen && (
        <div className="analysis-drawer-body" role="tabpanel">
          {tab === 'problems' && (
            <div className="drawer-list">
              {issues.length === 0 && spofs.length === 0 && misconfigTotal === 0 ? (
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
                </>
              )}
            </div>
          )}

          {tab === 'analysis' && (
            <div className="drawer-kpi-grid">
              {analysisReport ? (
                <>
                  <div className="drawer-kpi">
                    <small>Monthly OPEX</small>
                    <strong>
                      {formatCurrencyLocale(analysisReport.monthly_cost_pln.known_sum, displayCurrency, locale)}
                    </strong>
                  </div>
                  <div className="drawer-kpi">
                    <small>Annual TCO</small>
                    <strong>
                      {formatCurrencyLocale(analysisReport.annual_tco_pln, displayCurrency, locale)}
                    </strong>
                  </div>
                  <div className="drawer-kpi">
                    <small>SPOF</small>
                    <strong>{analysisReport.spof_candidates.length}</strong>
                  </div>
                  <div className="drawer-kpi">
                    <small>Warnings</small>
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
                <small>Misconfigs</small>
                <strong>{misconfigTotal}</strong>
              </div>
              <div className="drawer-kpi">
                <small>Attack Sim</small>
                <strong>
                  {latestSim?.attack ? `${latestSim.attack.affected_ids.length} affected` : '-'}
                </strong>
              </div>
              <div className="drawer-kpi">
                <small>Failure Sim</small>
                <strong>
                  {latestSim?.failure ? `${latestSim.failure.affected_ids.length} affected` : '-'}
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
