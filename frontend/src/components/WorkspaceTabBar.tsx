import { useEffect, useId, useRef, useState, type ReactNode } from 'react';
import {
  Activity,
  BookOpen,
  ChevronDown,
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
import { useI18n, type I18nKey } from '../i18n';
import type {
  BuiltinWorkspaceDef,
  ModelVulnerabilityMatchResponse,
  WorkspaceTab,
} from '../types/infratwin';

import '../styles/workspace-chrome.css';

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

const MODULES = {
  editor: { label: 'tabs.editor', Icon: Layers },
  inventory: { label: 'tabs.inventory', Icon: List },
  security_center: { label: 'tabs.securityCenter', Icon: ShieldCheck },
  attack: { label: 'tabs.attack', Icon: Swords },
  failure: { label: 'tabs.failure', Icon: Zap },
  events: { label: 'tabs.events', Icon: Terminal },
  vulnerabilities: { label: 'tabs.vulnerabilities', Icon: ShieldAlert },
  misconfigurations: { label: 'tabs.misconfigurations', Icon: SlidersHorizontal },
  manuals: { label: 'tabs.manuals', Icon: BookOpen },
} satisfies Record<WorkspaceTab, { label: I18nKey; Icon: typeof Layers }>;

const SIMULATION_TABS = ['attack', 'failure'] as const;
const KNOWLEDGE_TABS = ['vulnerabilities', 'misconfigurations', 'manuals'] as const;

type NavGroup = 'analysis' | 'simulation' | 'knowledge';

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
  const id = useId();
  const navigationRef = useRef<HTMLElement>(null);
  const [openGroup, setOpenGroup] = useState<NavGroup | null>(null);
  const isPrimary = (tab: WorkspaceTab) => activeWorkspaceDef.primary_tabs.includes(tab);
  const showTab = (tab: WorkspaceTab) =>
    !workspaceTabsOnly || isPrimary(tab) || activeTab === tab;

  useEffect(() => {
    if (!openGroup) return;
    const closeOnOutsideClick = (event: PointerEvent) => {
      if (!navigationRef.current?.contains(event.target as Node)) setOpenGroup(null);
    };
    document.addEventListener('pointerdown', closeOnOutsideClick);
    return () => document.removeEventListener('pointerdown', closeOnOutsideClick);
  }, [openGroup]);

  const selectTab = (tab: WorkspaceTab) => {
    if (openGroup) document.getElementById(`${id}-${openGroup}-trigger`)?.focus();
    setOpenGroup(null);
    onSelectTab(tab);
  };

  const renderTab = (tab: WorkspaceTab, inGroup = false) => {
    if (!showTab(tab)) return null;
    const { label, Icon } = MODULES[tab];
    const current = activeTab === tab;
    const primary = isPrimary(tab);
    const vulnerabilityCount = modelVulnMatch?.summary.total_matched_cves ?? 0;
    const misconfigurationCount = modelVulnMatch?.summary.misconfiguration_count ?? 0;
    return (
      <button
        key={tab}
        type="button"
        className={inGroup
          ? `workspace-menu-option${current ? ' active' : ''}`
          : `workspace-tab${current ? ' active' : ''}${primary ? ' is-ws-primary' : ''}`}
        aria-current={current ? 'page' : undefined}
        onClick={() => selectTab(tab)}
      >
        <Icon size={14} aria-hidden="true" />
        {t(label)}
        {tab === 'vulnerabilities' && vulnerabilityCount > 0 && (
          <span className="tab-badge tab-badge-crit">{vulnerabilityCount}</span>
        )}
        {tab === 'misconfigurations' && misconfigurationCount > 0 && (
          <span className="tab-badge tab-badge-warn">{misconfigurationCount}</span>
        )}
      </button>
    );
  };

  const renderGroup = (
    group: NavGroup,
    label: I18nKey,
    Icon: typeof Layers,
    children: ReactNode,
    tabs: readonly WorkspaceTab[] = [],
  ) => {
    const expanded = openGroup === group;
    const active = tabs.some((tab) => tab === activeTab);
    const primary = tabs.some(isPrimary);
    const menuId = `${id}-${group}`;
    return (
      <div
        className="workspace-module-group"
        onBlur={(event) => {
          if (expanded && !event.currentTarget.contains(event.relatedTarget as Node | null)) {
            setOpenGroup(null);
          }
        }}
        onKeyDown={(event) => {
          if (event.key !== 'Escape' || !expanded) return;
          event.preventDefault();
          event.stopPropagation();
          setOpenGroup(null);
          event.currentTarget.querySelector('button')?.focus();
        }}
      >
        <button
          type="button"
          className={`workspace-tab${active ? ' active' : ''}${primary ? ' is-ws-primary' : ''}`}
          id={`${menuId}-trigger`}
          aria-expanded={expanded}
          aria-controls={menuId}
          onClick={() => setOpenGroup(expanded ? null : group)}
        >
          <Icon size={14} aria-hidden="true" />
          {t(label)}
          <ChevronDown size={12} aria-hidden="true" />
        </button>
        <div
          id={menuId}
          role="group"
          aria-label={t(label)}
          className="header-dropdown-menu workspace-module-menu"
          hidden={!expanded}
        >
          {expanded && children}
        </div>
      </div>
    );
  };

  return (
    <nav ref={navigationRef} className="workspace-tabs workspace-tabs-compact" aria-label={t('a11y.modulesNavAria')}>
      {renderTab('editor')}
      {renderTab('inventory')}
      {renderGroup('analysis', 'tabs.analysisGroup', Activity, <>
        <button
          type="button"
          disabled={!hasTwin || busy}
          aria-haspopup="dialog"
          onClick={() => {
            setOpenGroup(null);
            onRunAnalysis();
          }}
        >
          <Activity size={14} aria-hidden="true" /> {t('tabs.analysis')}
        </button>
        <button
          type="button"
          disabled={!hasTwin || busy}
          aria-haspopup="dialog"
          onClick={() => {
            setOpenGroup(null);
            onOpenGraphExplorer();
          }}
        >
          <Network size={14} aria-hidden="true" /> {t('tabs.dependencies')}
        </button>
      </>)}
      {renderTab('security_center')}
      {SIMULATION_TABS.some(showTab) && renderGroup(
        'simulation',
        'tabs.simulationGroup',
        Swords,
        SIMULATION_TABS.map((tab) => renderTab(tab, true)),
        SIMULATION_TABS,
      )}
      {renderTab('events')}
      {KNOWLEDGE_TABS.some(showTab) && renderGroup(
        'knowledge',
        'tabs.groupKnowledge',
        BookOpen,
        KNOWLEDGE_TABS.map((tab) => renderTab(tab, true)),
        KNOWLEDGE_TABS,
      )}
      <div className="workspace-tabs-filter-wrap">
        <button
          type="button"
          className={`btn-xs workspace-tabs-filter-btn${workspaceTabsOnly ? ' btn-active' : ''}`}
          onClick={() => {
            setOpenGroup(null);
            onToggleWorkspaceTabsOnly();
          }}
          data-testid="workspace-tabs-scope-toggle"
        >
          {workspaceTabsOnly ? t('tabs.showAll') : t('tabs.showWorkspaceOnly')}
        </button>
      </div>
    </nav>
  );
}
