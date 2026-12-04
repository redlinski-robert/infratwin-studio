import { useMemo } from 'react';
import {
  Activity,
  BookOpen,
  Layers,
  List,
  Network,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  Swords,
  Terminal,
  Zap,
} from 'lucide-react';
import { useI18n } from '../i18n';
import type {
  BuiltinWorkspaceDef,
  ModelVulnerabilityMatchResponse,
  WorkspaceTab,
} from '../types/infratwin';

export interface WorkspaceTabBarProps {
  activeTab: WorkspaceTab;
  activeWorkspaceDef: BuiltinWorkspaceDef;
  workspaceTabsOnly: boolean;
  hasTwin: boolean;
  busy: boolean;
  modelVulnMatch: ModelVulnerabilityMatchResponse | null;
  onSelectTab: (tab: WorkspaceTab) => void;
  onToggleWorkspaceTabsOnly: () => void;
  onRunAnalysis: () => void;
  onOpenGraphExplorer: () => void;
}

/**
 * INFRA-7 / INFRA-329: Primary module navigation bar extracted from App.tsx.
 * Highlights active workspace primary tabs and supports 1-click workspace filtering.
 */
export function WorkspaceTabBar({
  activeTab,
  activeWorkspaceDef,
  workspaceTabsOnly,
  hasTwin,
  busy,
  modelVulnMatch,
  onSelectTab,
  onToggleWorkspaceTabsOnly,
  onRunAnalysis,
  onOpenGraphExplorer,
}: WorkspaceTabBarProps) {
  const { t } = useI18n();
  const primaryTabsSet = useMemo(
    () => new Set<WorkspaceTab>(activeWorkspaceDef.primary_tabs),
    [activeWorkspaceDef.primary_tabs]
  );
  const showTab = (tabKey: WorkspaceTab) =>
    !workspaceTabsOnly || primaryTabsSet.has(tabKey) || activeTab === tabKey;

  return (
    <nav className="workspace-tabs" aria-label={t('a11y.modulesNavAria')}>
      <div className="workspace-tab-group" aria-label={t('tabs.groupModelAnalysis')}>
        <span className="workspace-group-label">{t('tabs.groupModelAnalysis')}</span>
        {showTab('editor') && (
          <button
            className={`workspace-tab${activeTab === 'editor' ? ' active' : ''}${primaryTabsSet.has('editor') ? ' is-ws-primary' : ''}`}
            onClick={() => onSelectTab('editor')}
          >
            <Layers size={14} /> {t('tabs.editor')}
          </button>
        )}
        {showTab('inventory') && (
          <button
            className={`workspace-tab${activeTab === 'inventory' ? ' active' : ''}${primaryTabsSet.has('inventory') ? ' is-ws-primary' : ''}`}
            onClick={() => onSelectTab('inventory')}
          >
            <List size={14} /> {t('tabs.inventory')}
          </button>
        )}
        <button
          type="button"
          className="workspace-tab"
          disabled={!hasTwin || busy}
          aria-haspopup="dialog"
          onClick={onRunAnalysis}
        >
          <Activity size={14} /> {t('tabs.analysis')}
        </button>
        <button
          type="button"
          className="workspace-tab"
          disabled={!hasTwin || busy}
          aria-haspopup="dialog"
          onClick={onOpenGraphExplorer}
        >
          <Network size={14} /> {t('tabs.dependencies')}
        </button>
        {showTab('security_center') && (
          <button
            className={`workspace-tab${activeTab === 'security_center' ? ' active' : ''}${primaryTabsSet.has('security_center') ? ' is-ws-primary' : ''}`}
            onClick={() => onSelectTab('security_center')}
          >
            <ShieldCheck size={14} /> {t('tabs.securityCenter')}
          </button>
        )}
        {showTab('attack') && (
          <button
            className={`workspace-tab${activeTab === 'attack' ? ' active' : ''}${primaryTabsSet.has('attack') ? ' is-ws-primary' : ''}`}
            onClick={() => onSelectTab('attack')}
          >
            <Swords size={14} /> {t('tabs.attack')}
          </button>
        )}
        {showTab('failure') && (
          <button
            className={`workspace-tab${activeTab === 'failure' ? ' active' : ''}${primaryTabsSet.has('failure') ? ' is-ws-primary' : ''}`}
            onClick={() => onSelectTab('failure')}
          >
            <Zap size={14} /> {t('tabs.failure')}
          </button>
        )}
        {showTab('events') && (
          <button
            className={`workspace-tab${activeTab === 'events' ? ' active' : ''}${primaryTabsSet.has('events') ? ' is-ws-primary' : ''}`}
            onClick={() => onSelectTab('events')}
          >
            <Terminal size={14} /> {t('tabs.events')}
          </button>
        )}
      </div>

      <span className="workspace-tabs-sep" aria-hidden="true" />

      <div className="workspace-tab-group" aria-label={t('tabs.groupKnowledge')}>
        <span className="workspace-group-label">{t('tabs.groupKnowledge')}</span>
        {showTab('vulnerabilities') && (
          <button
            className={`workspace-tab${activeTab === 'vulnerabilities' ? ' active' : ''}${primaryTabsSet.has('vulnerabilities') ? ' is-ws-primary' : ''}`}
            onClick={() => onSelectTab('vulnerabilities')}
          >
            <ShieldAlert size={14} /> {t('tabs.vulnerabilities')}
            {modelVulnMatch && modelVulnMatch.summary.total_matched_cves > 0 && (
              <span className="tab-badge tab-badge-crit">
                {modelVulnMatch.summary.total_matched_cves}
              </span>
            )}
          </button>
        )}
        {showTab('misconfigurations') && (
          <button
            className={`workspace-tab${activeTab === 'misconfigurations' ? ' active' : ''}${primaryTabsSet.has('misconfigurations') ? ' is-ws-primary' : ''}`}
            onClick={() => onSelectTab('misconfigurations')}
          >
            <SlidersHorizontal size={14} /> {t('tabs.misconfigurations')}
            {modelVulnMatch && modelVulnMatch.summary.misconfiguration_count > 0 && (
              <span className="tab-badge tab-badge-warn">
                {modelVulnMatch.summary.misconfiguration_count}
              </span>
            )}
          </button>
        )}
        {showTab('manuals') && (
          <button
            className={`workspace-tab${activeTab === 'manuals' ? ' active' : ''}${primaryTabsSet.has('manuals') ? ' is-ws-primary' : ''}`}
            onClick={() => onSelectTab('manuals')}
          >
            <BookOpen size={14} /> {t('tabs.manuals')}
          </button>
        )}
      </div>

      <div className="workspace-tabs-filter-wrap">
        <button
          type="button"
          className={`btn-xs workspace-tabs-filter-btn${workspaceTabsOnly ? ' btn-active' : ''}`}
          onClick={onToggleWorkspaceTabsOnly}
          data-testid="workspace-tabs-scope-toggle"
        >
          {workspaceTabsOnly ? t('tabs.showAll') : t('tabs.showWorkspaceOnly')}
        </button>
      </div>
    </nav>
  );
}
