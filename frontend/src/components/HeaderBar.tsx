import { useEffect, useRef, useState, type ReactNode } from 'react';
import {
  Bot,
  ChevronDown,
  Code2,
  Download,
  FileCode2,
  FolderOpen,
  GitCompare,
  KeyRound,
  Save,
  Settings,
  Sliders,
  Sparkles,
  Upload,
} from 'lucide-react';
import type { BuiltinWorkspaceDef } from '../types/infratwin';
import { useWorkspaceStore, workspaceStore } from '../state/workspaceStore';
import { useI18n } from '../i18n';
import { WorkspaceSwitcher } from './WorkspaceSwitcher';
import '../styles/workspace-chrome.css';

interface HeaderBarProps {
  hasTwin: boolean;
  canDiff: boolean;
  busy: boolean;
  dirty: boolean;
  revision: number;
  showRevision?: boolean;
  aiOpen: boolean;
  projectNavigation?: ReactNode;
  onSave: () => void;
  onToggleAi: () => void;
  onOpenTemplates: () => void;
  onOpenIac: () => void;
  onTriggerImport: () => void;
  onExportJson: () => void;
  onExportYaml: () => void;
  onOpenDiff: () => void;
  onOpenAccessModal: () => void;
  onOpenSettings?: () => void;
  onSelectWorkspace?: (ws: BuiltinWorkspaceDef, applyLinkedPreset: boolean) => void;
}

export function HeaderBar({
  hasTwin,
  canDiff,
  busy,
  dirty,
  revision,
  showRevision = true,
  aiOpen,
  projectNavigation,
  onSave,
  onToggleAi,
  onOpenTemplates,
  onOpenIac,
  onTriggerImport,
  onExportJson,
  onExportYaml,
  onOpenDiff,
  onOpenAccessModal,
  onOpenSettings,
  onSelectWorkspace,
}: HeaderBarProps) {
  const { t } = useI18n();
  const uiMode = useWorkspaceStore((s) => s.view.uiMode);
  const [fileMenuOpen, setFileMenuOpen] = useState(false);
  const menuRef = useRef<HTMLDivElement>(null);
  const fileBtnRef = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    if (!fileMenuOpen) return;
    const focusTimer = window.setTimeout(() => {
      menuRef.current?.querySelector<HTMLButtonElement>('[role="menuitem"]')?.focus();
    }, 0);
    const onDocClick = (e: MouseEvent) => {
      if (menuRef.current && !menuRef.current.contains(e.target as Node)) {
        setFileMenuOpen(false);
      }
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        setFileMenuOpen(false);
        fileBtnRef.current?.focus();
      }
    };
    document.addEventListener('mousedown', onDocClick);
    document.addEventListener('keydown', onKey);
    return () => {
      window.clearTimeout(focusTimer);
      document.removeEventListener('mousedown', onDocClick);
      document.removeEventListener('keydown', onKey);
    };
  }, [fileMenuOpen]);

  const pickMenu = (fn: () => void) => {
    setFileMenuOpen(false);
    fn();
  };

  return (
    <header className="studio-header workspace-header-compact">
      <div className="brand-group">
        <div className="brand">
          Infra<span>Twin</span>
        </div>

        {onSelectWorkspace && (
          <WorkspaceSwitcher
            disabled={busy}
            onSelectWorkspace={onSelectWorkspace}
          />
        )}

        {hasTwin && showRevision && (
          <span className={`rev-pill${dirty ? ' is-dirty' : ''}`}>
            {dirty ? t('header.unsaved') : `${t('header.revision')} ${revision}`}
          </span>
        )}
      </div>

      {projectNavigation && <div className="header-project-navigation">{projectNavigation}</div>}

      <div className="toolbar">
        <button
          type="button"
          className={`mode-toggle-pill${uiMode === 'advanced' ? ' is-advanced' : ''}`}
          onClick={() => workspaceStore.setUiMode(uiMode === 'basic' ? 'advanced' : 'basic')}
          title={t('header.modeToggleTooltip')}
          aria-pressed={uiMode === 'advanced'}
          data-testid="ui-mode-toggle"
        >
          <Sliders size={13} aria-hidden="true" />
          <span>{uiMode === 'basic' ? t('header.modeBasic') : t('header.modeAdvanced')}</span>
        </button>

        <button
          className="btn-primary"
          disabled={!hasTwin || busy || !dirty}
          onClick={onSave}
          title={t('header.saveTooltip')}
        >
          <Save size={14} /> {t('header.save')}
        </button>

        <button
          className={`btn-ai-accent${aiOpen ? ' btn-active' : ''}`}
          disabled={!hasTwin || busy}
          onClick={onToggleAi}
          title={t('header.aiAssistantTooltip')}
        >
          <Bot size={14} /> {t('header.aiAssistant')}
        </button>

        <div className="header-dropdown" ref={menuRef}>
          <button
            ref={fileBtnRef}
            type="button"
            className={fileMenuOpen ? 'btn-active' : ''}
            disabled={!hasTwin || busy}
            aria-haspopup="menu"
            aria-expanded={fileMenuOpen}
            onClick={() => setFileMenuOpen((v) => !v)}
            title={t('header.fileTooltip')}
          >
            <FolderOpen size={14} /> {t('header.file')} <ChevronDown size={12} />
          </button>
          {fileMenuOpen && (
            <div
              className="header-dropdown-menu"
              role="menu"
              aria-label={t('header.file')}
              onKeyDown={(e) => {
                if (!['ArrowDown', 'ArrowUp', 'Home', 'End'].includes(e.key)) return;
                const items = Array.from(
                  e.currentTarget.querySelectorAll<HTMLButtonElement>('[role="menuitem"]')
                );
                if (items.length === 0) return;
                e.preventDefault();
                const idx = items.indexOf(document.activeElement as HTMLButtonElement);
                if (e.key === 'Home') items[0]?.focus();
                else if (e.key === 'End') items[items.length - 1]?.focus();
                else if (e.key === 'ArrowDown') items[(idx + 1 + items.length) % items.length]?.focus();
                else if (e.key === 'ArrowUp') items[(idx - 1 + items.length) % items.length]?.focus();
              }}
            >
              <button type="button" role="menuitem" onClick={() => pickMenu(onOpenTemplates)}>
                <Sparkles size={13} /> {t('header.templates')}
              </button>
              <button type="button" role="menuitem" onClick={() => pickMenu(onOpenIac)}>
                <Code2 size={13} /> {t('header.iac')}
              </button>
              <div className="header-dropdown-sep" role="separator" />
              <button type="button" role="menuitem" onClick={() => pickMenu(onTriggerImport)}>
                <Upload size={13} /> {t('header.importFile')}
              </button>
              <button type="button" role="menuitem" onClick={() => pickMenu(onExportJson)}>
                <Download size={13} /> {t('header.exportJson')}
              </button>
              <button type="button" role="menuitem" onClick={() => pickMenu(onExportYaml)}>
                <FileCode2 size={13} /> {t('header.exportYaml')}
              </button>
            </div>
          )}
        </div>

        <button disabled={!canDiff || busy} onClick={onOpenDiff} title={t('header.compareTooltip')}>
          <GitCompare size={14} /> {t('header.compare')}
        </button>

        <button disabled={busy} onClick={onOpenAccessModal} title={t('header.secretsAuditTooltip')}>
          <KeyRound size={14} /> {t('header.secretsAudit')}
        </button>

        {onOpenSettings && (
          <button
            type="button"
            disabled={busy}
            onClick={onOpenSettings}
            title={t('header.settingsTooltip')}
            data-testid="open-settings-btn"
          >
            <Settings size={14} /> {t('header.settings')}
          </button>
        )}
      </div>
    </header>
  );
}
