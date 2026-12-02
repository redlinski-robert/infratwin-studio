/**
 * VIEW-PRESET-13..16,22 (INFRA-176): Saved Views Manager Menu.
 *
 * Allows users to:
 * - Save current presentation config as a private or shared (project) view
 * - Switch between saved views without touching domain model
 * - Update active saved view (with optimistic view_version locking)
 * - Rename, duplicate, share/unshare, set personal default view
 * - Export to JSON and import from JSON bundle
 * - Delete a saved view without ever deleting infrastructure components or relationships
 */
import { useEffect, useRef, useState } from 'react';
import {
  Bookmark,
  Check,
  ChevronDown,
  Copy,
  Download,
  Edit3,
  Globe,
  Lock,
  Plus,
  RefreshCw,
  Share2,
  Star,
  Trash2,
  Upload,
} from 'lucide-react';
import type { ViewDefinitionItem } from '../types/infratwin';
import { canEditSavedView } from '../utils/viewConfig';

export interface SavedViewCreateInput {
  name: string;
  description: string;
  perspective:
    | 'architecture'
    | 'environment'
    | 'location'
    | 'security'
    | 'cloud'
    | 'business'
    | 'ownership'
    | 'custom';
  scope: 'private' | 'project';
}

interface SavedViewsMenuProps {
  views: ViewDefinitionItem[];
  activeViewId: string | null;
  defaultViewId: string | null;
  currentUserId: string | null;
  canWriteShared: boolean;
  isProjectAdmin?: boolean;
  busy?: boolean;
  onSelectView: (view: ViewDefinitionItem) => void;
  onCreateView: (input: SavedViewCreateInput) => Promise<void> | void;
  onUpdateActiveView: (view: ViewDefinitionItem) => Promise<void> | void;
  onRenameView: (view: ViewDefinitionItem, newName: string) => Promise<void> | void;
  onDuplicateView: (view: ViewDefinitionItem) => Promise<void> | void;
  onShareView: (view: ViewDefinitionItem, targetScope: 'private' | 'project') => Promise<void> | void;
  onSetDefaultView: (view: ViewDefinitionItem) => Promise<void> | void;
  onExportView: (view: ViewDefinitionItem) => Promise<void> | void;
  onImportViewJson: (rawJson: string) => Promise<void> | void;
  onDeleteView: (view: ViewDefinitionItem) => Promise<void> | void;
}

const PERSPECTIVE_OPTIONS: { value: SavedViewCreateInput['perspective']; label: string }[] = [
  { value: 'architecture', label: 'Architektura' },
  { value: 'security', label: 'Bezpieczenstwo' },
  { value: 'environment', label: 'Srodowisko / DevOps' },
  { value: 'location', label: 'Lokalizacja / DR' },
  { value: 'cloud', label: 'Chmura' },
  { value: 'business', label: 'Biznes / FinOps' },
  { value: 'ownership', label: 'Wlasnosc' },
  { value: 'custom', label: 'Wlasna' },
];

export function SavedViewsMenu({
  views,
  activeViewId,
  defaultViewId,
  currentUserId,
  canWriteShared,
  isProjectAdmin = false,
  busy = false,
  onSelectView,
  onCreateView,
  onUpdateActiveView,
  onRenameView,
  onDuplicateView,
  onShareView,
  onSetDefaultView,
  onExportView,
  onImportViewJson,
  onDeleteView,
}: SavedViewsMenuProps) {
  const [open, setOpen] = useState(false);
  const [mode, setMode] = useState<'list' | 'create' | 'import'>('list');
  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  const [perspective, setPerspective] = useState<SavedViewCreateInput['perspective']>('architecture');
  const [scope, setScope] = useState<'private' | 'project'>('private');
  const [createError, setCreateError] = useState<string | null>(null);
  const [importText, setImportText] = useState('');
  const [importError, setImportError] = useState<string | null>(null);
  const [renamingId, setRenamingId] = useState<string | null>(null);
  const [renameValue, setRenameValue] = useState('');
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);
  const wrapRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (!open) return;
    const onDocClick = (ev: MouseEvent) => {
      if (wrapRef.current && !wrapRef.current.contains(ev.target as Node)) {
        setOpen(false);
      }
    };
    document.addEventListener('mousedown', onDocClick);
    return () => document.removeEventListener('mousedown', onDocClick);
  }, [open]);

  const activeView = views.find((v) => v.id === activeViewId) ?? null;
  const privateViews = views.filter((v) => v.scope === 'private');
  const sharedViews = views.filter((v) => v.scope !== 'private');

  const canModifyView = (v: ViewDefinitionItem) =>
    canEditSavedView(v, {
      canWriteSharedViews: canWriteShared,
      isProjectAdminViews: isProjectAdmin,
      currentUserId,
    });

  const canChangeScopeOfView = (v: ViewDefinitionItem) => {
    const isOwner = !currentUserId || v.owner_user_id === currentUserId;
    if (v.scope === 'private') {
      return isOwner && canWriteShared;
    }
    return canWriteShared && (isOwner || isProjectAdmin);
  };

  const handleCreateSubmit = async (ev: React.FormEvent) => {
    ev.preventDefault();
    setCreateError(null);
    const trimmed = name.trim();
    if (!trimmed) return;
    try {
      await onCreateView({
        name: trimmed,
        description: description.trim(),
        perspective,
        scope: canWriteShared ? scope : 'private',
      });
      setName('');
      setDescription('');
      setScope('private');
      setMode('list');
    } catch (err) {
      setCreateError(err instanceof Error ? err.message : 'Nie udalo sie zapisac widoku.');
    }
  };

  const handleImportSubmit = async (ev: React.FormEvent) => {
    ev.preventDefault();
    setImportError(null);
    const trimmed = importText.trim();
    if (!trimmed) {
      setImportError('Wklej lub wybierz plik JSON z konfiguracja widoku.');
      return;
    }
    try {
      await onImportViewJson(trimmed);
      setImportText('');
      setMode('list');
    } catch (err) {
      setImportError(err instanceof Error ? err.message : 'Nie udalo sie zaimportowac widoku.');
    }
  };

  const handleImportFile = (ev: React.ChangeEvent<HTMLInputElement>) => {
    const file = ev.target.files?.[0];
    if (!file) return;
    const MAX_IMPORT_BYTES = 512 * 1024;
    if (file.size > MAX_IMPORT_BYTES) {
      setImportError('Plik JSON przekracza maksymalny dozwolony rozmiar (512 KB).');
      return;
    }
    const reader = new FileReader();
    reader.onerror = () => {
      setImportError('Nie udalo sie odczytac wybranego pliku JSON.');
    };
    reader.onload = () => {
      setImportText(typeof reader.result === 'string' ? reader.result : '');
      setImportError(null);
    };
    reader.readAsText(file);
  };

  const renderViewRow = (v: ViewDefinitionItem) => {
    const isActive = v.id === activeViewId;
    const isDefault = v.id === defaultViewId;
    const editable = canModifyView(v);
    const isRenaming = renamingId === v.id;
    const isConfirmDelete = confirmDeleteId === v.id;

    return (
      <div
        key={v.id}
        className={`saved-view-row${isActive ? ' saved-view-row-active' : ''}`}
        data-testid={`saved-view-row-${v.key}`}
      >
        {isRenaming ? (
          <div className="saved-view-inline-form">
            <input
              type="text"
              value={renameValue}
              data-testid={`saved-view-rename-input-${v.key}`}
              onChange={(e) => setRenameValue(e.target.value)}
              placeholder="Nowa nazwa widoku"
            />
            <button
              type="button"
              className="btn-xs btn-active"
              data-testid={`saved-view-rename-save-${v.key}`}
              disabled={busy || !renameValue.trim()}
              onClick={async () => {
                await onRenameView(v, renameValue.trim());
                setRenamingId(null);
              }}
            >
              Zapisz
            </button>
            <button type="button" className="btn-xs" onClick={() => setRenamingId(null)}>
              Anuluj
            </button>
          </div>
        ) : isConfirmDelete ? (
          <div className="saved-view-confirm-del">
            <span>Usunac widok &quot;{v.name}&quot;? Infrastruktura nie zostanie usunieta.</span>
            <div className="saved-view-confirm-actions">
              <button
                type="button"
                className="btn-xs btn-danger"
                data-testid={`saved-view-confirm-delete-${v.key}`}
                disabled={busy}
                onClick={async () => {
                  await onDeleteView(v);
                  setConfirmDeleteId(null);
                }}
              >
                Usun widok
              </button>
              <button type="button" className="btn-xs" onClick={() => setConfirmDeleteId(null)}>
                Anuluj
              </button>
            </div>
          </div>
        ) : (
          <>
            <button
              type="button"
              className="saved-view-select-btn"
              data-testid={`saved-view-select-${v.key}`}
              onClick={() => {
                onSelectView(v);
                setOpen(false);
              }}
            >
              <span className="saved-view-title">
                {v.scope === 'private' ? <Lock size={11} /> : <Globe size={11} />}
                <span>{v.name}</span>
                {isDefault && (
                  <span className="saved-view-badge-default" title="Twoj domyslny widok projektu">
                    <Star size={10} /> Domyslny
                  </span>
                )}
                {isActive && <Check size={12} />}
              </span>
              <span className="saved-view-meta">
                {v.perspective} - v{v.view_version}
                {v.description ? ` - ${v.description}` : ''}
              </span>
            </button>

            <div className="saved-view-actions">
              <button
                type="button"
                className={`icon-btn${isDefault ? ' btn-active' : ''}`}
                data-testid={`saved-view-default-${v.key}`}
                title="Ustaw jako moj domyslny widok dla projektu"
                disabled={busy}
                onClick={() => onSetDefaultView(v)}
              >
                <Star size={12} />
              </button>
              <button
                type="button"
                className="icon-btn"
                data-testid={`saved-view-duplicate-${v.key}`}
                title="Duplikuj widok jako wlasna kopie"
                disabled={busy}
                onClick={() => onDuplicateView(v)}
              >
                <Copy size={12} />
              </button>
              {editable && (
                <button
                  type="button"
                  className="icon-btn"
                  data-testid={`saved-view-share-${v.key}`}
                  title={
                    v.scope === 'private'
                      ? canWriteShared
                        ? 'Udostepnij widok calemu projektowi'
                        : 'Wymaga uprawnienia view:write_shared'
                      : canChangeScopeOfView(v)
                        ? 'Zmien na widok prywatny'
                        : 'Tylko wlasciciel widoku lub administrator projektu moze zmienic zakres'
                  }
                  disabled={busy || !canChangeScopeOfView(v)}
                  onClick={() => onShareView(v, v.scope === 'private' ? 'project' : 'private')}
                >
                  <Share2 size={12} />
                </button>
              )}
              {editable && (
                <button
                  type="button"
                  className="icon-btn"
                  data-testid={`saved-view-rename-${v.key}`}
                  title="Zmien nazwe widoku"
                  disabled={busy}
                  onClick={() => {
                    setRenamingId(v.id);
                    setRenameValue(v.name);
                  }}
                >
                  <Edit3 size={12} />
                </button>
              )}
              <button
                type="button"
                className="icon-btn"
                data-testid={`saved-view-export-${v.key}`}
                title="Eksportuj widok do JSON"
                disabled={busy}
                onClick={() => onExportView(v)}
              >
                <Download size={12} />
              </button>
              {editable && (
                <button
                  type="button"
                  className="icon-btn"
                  data-testid={`saved-view-delete-${v.key}`}
                  title="Usun widok (nie usuwa infrastruktury)"
                  disabled={busy}
                  onClick={() => setConfirmDeleteId(v.id)}
                >
                  <Trash2 size={12} />
                </button>
              )}
            </div>
          </>
        )}
      </div>
    );
  };

  return (
    <div className="saved-views-wrap" ref={wrapRef}>
      <button
        type="button"
        className={`btn-xs${activeView ? ' btn-active' : ''}`}
        data-testid="saved-views-btn"
        title="Zapisane widoki (prywatne, wspoldzielone, import/eksport JSON)"
        onClick={() => {
          setOpen((v) => !v);
          setMode('list');
        }}
      >
        <Bookmark size={12} />
        <span>{activeView ? activeView.name : 'Zapisane widoki'}</span>
        {views.length > 0 && <span className="saved-views-count">{views.length}</span>}
        <ChevronDown size={12} />
      </button>

      {open && (
        <div className="saved-views-menu" data-testid="saved-views-menu" role="dialog" aria-label="Zapisane widoki">
          <div className="saved-views-header">
            <strong>Zapisane widoki</strong>
            <div className="saved-views-header-actions">
              <button
                type="button"
                className={`btn-xs${mode === 'create' ? ' btn-active' : ''}`}
                data-testid="saved-views-new-btn"
                onClick={() => {
                  setCreateError(null);
                  setMode(mode === 'create' ? 'list' : 'create');
                }}
              >
                <Plus size={11} /> Zapisz widok
              </button>
              {activeView && canModifyView(activeView) && (
                <button
                  type="button"
                  className="btn-xs"
                  data-testid="saved-views-update-active-btn"
                  title="Nadpisz konfiguracje aktywnego widoku biezacym stanem plotna"
                  disabled={busy}
                  onClick={() => onUpdateActiveView(activeView)}
                >
                  <RefreshCw size={11} /> Aktualizuj
                </button>
              )}
              <button
                type="button"
                className={`btn-xs${mode === 'import' ? ' btn-active' : ''}`}
                data-testid="saved-views-import-btn"
                onClick={() => {
                  setImportError(null);
                  setMode(mode === 'import' ? 'list' : 'import');
                }}
              >
                <Upload size={11} /> Import JSON
              </button>
            </div>
          </div>

          {mode === 'create' && (
            <form className="saved-views-form" data-testid="saved-views-create-form" onSubmit={handleCreateSubmit}>
              <label>
                Nazwa widoku
                <input
                  type="text"
                  required
                  value={name}
                  data-testid="saved-view-name-input"
                  placeholder="np. Audyt DMZ Q4"
                  onChange={(e) => setName(e.target.value)}
                />
              </label>
              <label>
                Opis (opcjonalny)
                <input
                  type="text"
                  value={description}
                  data-testid="saved-view-desc-input"
                  placeholder="Warstwy, nakladka i filtry do przegladu"
                  onChange={(e) => setDescription(e.target.value)}
                />
              </label>
              <div className="saved-views-form-row">
                <label>
                  Perspektywa
                  <select
                    value={perspective}
                    data-testid="saved-view-perspective-select"
                    onChange={(e) => setPerspective(e.target.value as SavedViewCreateInput['perspective'])}
                  >
                    {PERSPECTIVE_OPTIONS.map((opt) => (
                      <option key={opt.value} value={opt.value}>
                        {opt.label}
                      </option>
                    ))}
                  </select>
                </label>
                <label>
                  Zakres
                  <select
                    value={canWriteShared ? scope : 'private'}
                    data-testid="saved-view-scope-select"
                    disabled={!canWriteShared}
                    onChange={(e) => setScope(e.target.value as 'private' | 'project')}
                  >
                    <option value="private">Prywatny</option>
                    {canWriteShared && <option value="project">Projekt (wspoldzielony)</option>}
                  </select>
                </label>
              </div>
              {createError && (
                <div className="saved-views-error" data-testid="saved-view-create-error">
                  {createError}
                </div>
              )}
              <div className="saved-views-form-footer">
                <button
                  type="submit"
                  className="btn-xs btn-active"
                  data-testid="saved-view-submit-btn"
                  disabled={busy || !name.trim()}
                >
                  Zapisz biezaca konfiguracje
                </button>
                <button type="button" className="btn-xs" onClick={() => setMode('list')}>
                  Anuluj
                </button>
              </div>
            </form>
          )}

          {mode === 'import' && (
            <form className="saved-views-form" data-testid="saved-views-import-form" onSubmit={handleImportSubmit}>
              <label>
                Wybierz plik JSON
                <input type="file" accept="application/json,.json" onChange={handleImportFile} />
              </label>
              <label>
                Lub wklej JSON widoku
                <textarea
                  rows={5}
                  value={importText}
                  data-testid="saved-view-import-textarea"
                  placeholder='{"schema_version":"1.0","views":[...]}'
                  onChange={(e) => setImportText(e.target.value)}
                />
              </label>
              {importError && <div className="saved-views-error">{importError}</div>}
              <div className="saved-views-form-footer">
                <button
                  type="submit"
                  className="btn-xs btn-active"
                  data-testid="saved-view-import-submit-btn"
                  disabled={busy || !importText.trim()}
                >
                  Importuj widok
                </button>
                <button type="button" className="btn-xs" onClick={() => setMode('list')}>
                  Anuluj
                </button>
              </div>
            </form>
          )}

          {mode === 'list' && (
            <div className="saved-views-list">
              {views.length === 0 ? (
                <div className="saved-views-empty">
                  Brak zapisanych widokow w tym projekcie. Kliknij &quot;Zapisz widok&quot;, aby zachowac biezace warstwy, nakladke i filtry.
                </div>
              ) : (
                <>
                  {privateViews.length > 0 && (
                    <div className="saved-views-section">
                      <div className="saved-views-section-title">Moje widoki (prywatne)</div>
                      {privateViews.map(renderViewRow)}
                    </div>
                  )}
                  {sharedViews.length > 0 && (
                    <div className="saved-views-section">
                      <div className="saved-views-section-title">Widoki projektu (wspoldzielone)</div>
                      {sharedViews.map(renderViewRow)}
                    </div>
                  )}
                </>
              )}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
