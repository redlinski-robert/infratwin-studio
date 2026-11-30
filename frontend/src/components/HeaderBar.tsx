import { useEffect, useRef, useState } from 'react';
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
  Sparkles,
  Upload,
} from 'lucide-react';

interface HeaderBarProps {
  hasTwin: boolean;
  canDiff: boolean;
  busy: boolean;
  dirty: boolean;
  revision: number;
  aiOpen: boolean;
  onSave: () => void;
  onToggleAi: () => void;
  onOpenTemplates: () => void;
  onOpenIac: () => void;
  onTriggerImport: () => void;
  onExportJson: () => void;
  onExportYaml: () => void;
  onOpenDiff: () => void;
  onOpenAccessModal: () => void;
}

export function HeaderBar({
  hasTwin,
  canDiff,
  busy,
  dirty,
  revision,
  aiOpen,
  onSave,
  onToggleAi,
  onOpenTemplates,
  onOpenIac,
  onTriggerImport,
  onExportJson,
  onExportYaml,
  onOpenDiff,
  onOpenAccessModal,
}: HeaderBarProps) {
  const [fileMenuOpen, setFileMenuOpen] = useState(false);
  const menuRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!fileMenuOpen) return;
    const onDocClick = (e: MouseEvent) => {
      if (menuRef.current && !menuRef.current.contains(e.target as Node)) {
        setFileMenuOpen(false);
      }
    };
    document.addEventListener('mousedown', onDocClick);
    return () => document.removeEventListener('mousedown', onDocClick);
  }, [fileMenuOpen]);

  const pickMenu = (fn: () => void) => {
    setFileMenuOpen(false);
    fn();
  };

  return (
    <header className="studio-header">
      <div className="brand-group">
        <div className="brand">
          Infra<span>Twin</span>
          <small>STUDIO · 0.2</small>
        </div>
        {hasTwin && (
          <span className={`rev-pill${dirty ? ' is-dirty' : ''}`}>
            {dirty ? '● Niezapisane' : `✓ Rewizja ${revision}`}
          </span>
        )}
      </div>

      <div className="toolbar">
        <button
          className="btn-primary"
          disabled={!hasTwin || busy || !dirty}
          onClick={onSave}
          title="Zapisz model i odśwież graf zależności (Ctrl+S)"
        >
          <Save size={14} /> Zapisz
        </button>

        <button
          className={`btn-ai-accent${aiOpen ? ' btn-active' : ''}`}
          disabled={!hasTwin || busy}
          onClick={onToggleAi}
          title="Otwórz Asystenta AI do dodawania i edycji komponentów językiem naturalnym"
        >
          <Bot size={14} /> Asystent AI
        </button>

        <span className="tool-sep" />

        <div className="header-dropdown" ref={menuRef}>
          <button
            type="button"
            className={fileMenuOpen ? 'btn-active' : ''}
            disabled={!hasTwin || busy}
            onClick={() => setFileMenuOpen((v) => !v)}
            title="Szablony architektur, Import/Eksport IaC, JSON i YAML"
          >
            <FolderOpen size={14} /> Plik <ChevronDown size={12} />
          </button>
          {fileMenuOpen && (
            <div className="header-dropdown-menu" role="menu">
              <button type="button" onClick={() => pickMenu(onOpenTemplates)}>
                <Sparkles size={13} /> Szablony architektur
              </button>
              <button type="button" onClick={() => pickMenu(onOpenIac)}>
                <Code2 size={13} /> Import / Eksport IaC (Compose, K8s, Terraform)
              </button>
              <div className="header-dropdown-sep" />
              <button type="button" onClick={() => pickMenu(onTriggerImport)}>
                <Upload size={13} /> Importuj z pliku (JSON / YAML)
              </button>
              <button type="button" onClick={() => pickMenu(onExportJson)}>
                <Download size={13} /> Eksportuj model (JSON)
              </button>
              <button type="button" onClick={() => pickMenu(onExportYaml)}>
                <FileCode2 size={13} /> Eksportuj model (YAML)
              </button>
            </div>
          )}
        </div>

        <span className="tool-sep" />

        <button disabled={!canDiff || busy} onClick={onOpenDiff} title="Porównaj warianty, snapshoty lub całe środowiska (np. DEV vs PROD)">
          <GitCompare size={14} /> Porównaj
        </button>

        <button disabled={busy} onClick={onOpenAccessModal} title="Magazyn sekretów, Dziennik audytu i tryb dostępu RBAC (SEC-01)">
          <KeyRound size={14} /> Sekrety i audyt
        </button>
      </div>
    </header>
  );
}
