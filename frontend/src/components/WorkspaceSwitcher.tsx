/**
 * INFRA-329 (WS-02..05): Role-Based Workspace Switcher (10 professional role templates).
 * Purely ergonomic UI layout selector strictly decoupled from RBAC and Infrastructure Model.
 */
import { useEffect, useRef, useState } from 'react';
import {
  Activity,
  Briefcase,
  Check,
  ChevronDown,
  Coins,
  Container,
  Cpu,
  Gauge,
  LayoutGrid,
  Network,
  Server,
  ShieldAlert,
} from 'lucide-react';
import type { BuiltinWorkspaceDef } from '../types/infratwin';
import { useWorkspaceStore } from '../state/workspaceStore';
import { getEffectiveBuiltinWorkspaces } from '../utils/builtinWorkspaces';
import { useI18n } from '../i18n';

export function WorkspaceIcon({ name, size = 14 }: { name: string; size?: number }) {
  switch (name) {
    case 'server':
      return <Server size={size} />;
    case 'container':
      return <Container size={size} />;
    case 'shield-alert':
      return <ShieldAlert size={size} />;
    case 'activity':
      return <Activity size={size} />;
    case 'gauge':
      return <Gauge size={size} />;
    case 'network':
      return <Network size={size} />;
    case 'coins':
      return <Coins size={size} />;
    case 'cpu':
      return <Cpu size={size} />;
    case 'briefcase':
      return <Briefcase size={size} />;
    default:
      return <LayoutGrid size={size} />;
  }
}

export interface WorkspaceSwitcherProps {
  onSelectWorkspace: (ws: BuiltinWorkspaceDef, applyLinkedPreset: boolean) => void;
  disabled?: boolean;
}

export function WorkspaceSwitcher({ onSelectWorkspace, disabled = false }: WorkspaceSwitcherProps) {
  const { locale, t } = useI18n();
  const activeKey = useWorkspaceStore((s) => s.view.activeWorkspaceKey);
  const registry = useWorkspaceStore((s) => s.view.builtinWorkspacesRegistry);
  const [open, setOpen] = useState(false);
  const [applyPreset, setApplyPreset] = useState(true);
  const wrapRef = useRef<HTMLDivElement>(null);
  const triggerRef = useRef<HTMLButtonElement>(null);
  const menuRef = useRef<HTMLDivElement>(null);

  const workspaces = getEffectiveBuiltinWorkspaces(registry);
  const activeWs = workspaces.find((w) => w.key === activeKey) ?? workspaces[0];

  useEffect(() => {
    if (!open) return;
    const focusTimer = window.setTimeout(() => {
      const activeEl =
        menuRef.current?.querySelector<HTMLButtonElement>('[role="menuitemradio"][aria-checked="true"]') ??
        menuRef.current?.querySelector<HTMLButtonElement>('[role="menuitemradio"]');
      activeEl?.focus();
    }, 0);
    const onDocClick = (e: MouseEvent) => {
      if (wrapRef.current && !wrapRef.current.contains(e.target as Node)) {
        setOpen(false);
      }
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        setOpen(false);
        triggerRef.current?.focus();
      }
    };
    document.addEventListener('mousedown', onDocClick);
    document.addEventListener('keydown', onKey);
    return () => {
      window.clearTimeout(focusTimer);
      document.removeEventListener('mousedown', onDocClick);
      document.removeEventListener('keydown', onKey);
    };
  }, [open]);

  const handleMenuKeyDown = (e: React.KeyboardEvent<HTMLDivElement>) => {
    if (!['ArrowDown', 'ArrowUp', 'Home', 'End'].includes(e.key)) return;
    const items = Array.from(
      menuRef.current?.querySelectorAll<HTMLButtonElement>('[role="menuitemradio"]') ?? []
    );
    if (items.length === 0) return;
    e.preventDefault();
    const cur = items.indexOf(document.activeElement as HTMLButtonElement);
    if (e.key === 'Home') {
      items[0]?.focus();
    } else if (e.key === 'End') {
      items[items.length - 1]?.focus();
    } else if (e.key === 'ArrowDown') {
      items[(cur + 1 + items.length) % items.length]?.focus();
    } else if (e.key === 'ArrowUp') {
      items[(cur - 1 + items.length) % items.length]?.focus();
    }
  };

  return (
    <div className="workspace-switcher" ref={wrapRef} data-testid="workspace-switcher">
      <button
        ref={triggerRef}
        type="button"
        className={`workspace-switcher-btn${open ? ' btn-active' : ''}`}
        disabled={disabled}
        aria-haspopup="menu"
        aria-expanded={open}
        onClick={() => setOpen((v) => !v)}
        title={t('workspace.switcherTitle')}
        data-testid="workspace-switcher-trigger"
      >
        <span className="ws-dot" style={{ backgroundColor: activeWs.color }} aria-hidden="true" />
        <WorkspaceIcon name={activeWs.icon} size={13} />
        <span className="ws-trigger-name">
          {locale === 'pl' ? activeWs.name_pl : activeWs.name}
        </span>
        <ChevronDown size={12} />
      </button>

      {open && (
        <div
          ref={menuRef}
          className="workspace-switcher-menu"
          role="menu"
          aria-label={t('workspace.switcherLabel')}
          data-testid="workspace-switcher-menu"
          onKeyDown={handleMenuKeyDown}
        >
          <div className="ws-menu-header">
            <strong>{t('workspace.switcherTitle')}</strong>
            <small>{t('workspace.rbacNotice')}</small>
            <label className="ws-apply-preset-toggle">
              <input
                type="checkbox"
                checked={applyPreset}
                onChange={(e) => setApplyPreset(e.target.checked)}
              />
              <span>{t('workspace.applyPreset')}</span>
            </label>
          </div>
          <div className="ws-menu-grid">
            {workspaces.map((ws) => {
              const isActive = ws.key === activeWs.key;
              return (
                <button
                  key={ws.key}
                  type="button"
                  role="menuitemradio"
                  aria-checked={isActive}
                  className={`ws-menu-item${isActive ? ' is-active' : ''}`}
                  data-testid={`workspace-option-${ws.key}`}
                  onClick={() => {
                    onSelectWorkspace(ws, applyPreset);
                    setOpen(false);
                  }}
                >
                  <div className="ws-item-top">
                    <span className="ws-item-icon" style={{ color: ws.color }}>
                      <WorkspaceIcon name={ws.icon} size={14} />
                    </span>
                    <span className="ws-item-title">
                      {locale === 'pl' ? ws.name_pl : ws.name}
                    </span>
                    {isActive && <Check size={13} className="ws-item-check" />}
                  </div>
                  <div className="ws-item-role">
                    {locale === 'pl' ? ws.professional_role_pl : ws.professional_role}
                    {ws.population_impact_section && (
                      <span className="ws-pop-pill">{t('workspace.populationImpactBadge')}</span>
                    )}
                  </div>
                  <div className="ws-item-desc">
                    {locale === 'pl' ? ws.description_pl : ws.description}
                  </div>
                </button>
              );
            })}
          </div>
        </div>
      )}
    </div>
  );
}
