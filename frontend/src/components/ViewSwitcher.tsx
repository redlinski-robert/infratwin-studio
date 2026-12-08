/**
 * Unified View Switcher: combines the 6 curated built-in views with lightweight Saved Views Lite
 * bookmarks (layers, solo, overlay, edge mode, host grouping — never mutating domain model or positions).
 */
import { useEffect, useMemo, useRef, useState } from 'react';
import {
  Bookmark,
  Check,
  ChevronDown,
  LayoutGrid,
  Plus,
  RefreshCw,
  Trash2,
} from 'lucide-react';
import type { BuiltinPresetDef, ViewDefinitionItem } from '../types/infratwin';
import { useWorkspaceStore, workspaceStore } from '../state/workspaceStore';
import { getBuiltinPresetByKey, getEffectiveBuiltinPresets } from '../utils/builtinPresets';
import { canEditSavedView } from '../utils/viewConfig';
import { type I18nKey, useI18n } from '../i18n';

const PRESET_I18N_KEYS: Record<string, { name: I18nKey; desc: I18nKey }> = {
  infrastructure_overview: {
    name: 'views.preset.infrastructure_overview.name',
    desc: 'views.preset.infrastructure_overview.desc',
  },
  network_architecture: {
    name: 'views.preset.network_architecture.name',
    desc: 'views.preset.network_architecture.desc',
  },
  devops_engineering: {
    name: 'views.preset.devops_engineering.name',
    desc: 'views.preset.devops_engineering.desc',
  },
  security_engineering: {
    name: 'views.preset.security_engineering.name',
    desc: 'views.preset.security_engineering.desc',
  },
  failure_analysis: {
    name: 'views.preset.failure_analysis.name',
    desc: 'views.preset.failure_analysis.desc',
  },
  finops: {
    name: 'views.preset.finops.name',
    desc: 'views.preset.finops.desc',
  },
};

export interface ViewSwitcherProps {
  projectId: string;
  disabled?: boolean;
  savedViews?: ViewDefinitionItem[];
  currentUserId?: string | null;
  canWritePersonal?: boolean;
  canWriteShared?: boolean;
  isProjectAdmin?: boolean;
  busy?: boolean;
  onApplyPreset?: (preset: BuiltinPresetDef) => void;
  onSelectSavedView?: (view: ViewDefinitionItem) => void;
  onCreateSavedView?: (name: string) => Promise<void> | void;
  onUpdateActiveSavedView?: (view: ViewDefinitionItem) => Promise<void> | void;
  onDeleteSavedView?: (view: ViewDefinitionItem) => Promise<void> | void;
}

export function ViewSwitcher({
  projectId,
  disabled = false,
  savedViews = [],
  currentUserId = null,
  canWritePersonal = true,
  canWriteShared = false,
  isProjectAdmin = false,
  busy = false,
  onApplyPreset,
  onSelectSavedView,
  onCreateSavedView,
  onUpdateActiveSavedView,
  onDeleteSavedView,
}: ViewSwitcherProps) {
  const { locale, t } = useI18n();
  const activePresetKey = useWorkspaceStore((s) => s.view.activePresetKey);
  const activeViewId = useWorkspaceStore((s) => s.view.activeViewId);
  const builtinPresetsRegistry = useWorkspaceStore((s) => s.view.builtinPresetsRegistry);

  const [open, setOpen] = useState(false);
  const [creating, setCreating] = useState(false);
  const [newName, setNewName] = useState('');
  const [createError, setCreateError] = useState<string | null>(null);
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);
  const rootRef = useRef<HTMLDivElement | null>(null);
  const triggerRef = useRef<HTMLButtonElement | null>(null);

  const presets = useMemo(
    () => getEffectiveBuiltinPresets(builtinPresetsRegistry),
    [builtinPresetsRegistry]
  );

  const activePreset = useMemo(
    () => getBuiltinPresetByKey(activePresetKey, builtinPresetsRegistry),
    [activePresetKey, builtinPresetsRegistry]
  );

  const activeSavedView = useMemo(
    () => savedViews.find((v) => v.id === activeViewId) ?? null,
    [savedViews, activeViewId]
  );

  useEffect(() => {
    if (!open) return;
    const onDocClick = (ev: MouseEvent) => {
      if (rootRef.current && !rootRef.current.contains(ev.target as Node)) {
        setOpen(false);
      }
    };
    const onKeyDown = (ev: KeyboardEvent) => {
      if (ev.key === 'Escape') {
        ev.preventDefault();
        setOpen(false);
        triggerRef.current?.focus();
      }
    };
    document.addEventListener('mousedown', onDocClick);
    document.addEventListener('keydown', onKeyDown);
    return () => {
      document.removeEventListener('mousedown', onDocClick);
      document.removeEventListener('keydown', onKeyDown);
    };
  }, [open]);

  const canModifyView = (v: ViewDefinitionItem) =>
    canEditSavedView(v, {
      canWriteSharedViews: canWriteShared,
      isProjectAdminViews: isProjectAdmin,
      currentUserId,
    });

  const handleSelectPreset = (preset: BuiltinPresetDef) => {
    workspaceStore.applyBuiltinPreset(preset);
    onApplyPreset?.(preset);
    setOpen(false);
  };

  const handleCreateSubmit = async (ev: React.FormEvent) => {
    ev.preventDefault();
    setCreateError(null);
    const trimmed = newName.trim();
    if (!trimmed || !onCreateSavedView) return;
    try {
      await onCreateSavedView(trimmed);
      setNewName('');
      setCreating(false);
    } catch (err) {
      setCreateError(err instanceof Error ? err.message : t('views.saveError'));
    }
  };

  const getPresetName = (preset: BuiltinPresetDef) => {
    const keys = PRESET_I18N_KEYS[preset.key];
    if (keys) return t(keys.name);
    return locale === 'pl' ? preset.name_pl : preset.name;
  };

  const getPresetDesc = (preset: BuiltinPresetDef) => {
    const keys = PRESET_I18N_KEYS[preset.key];
    if (keys) return t(keys.desc);
    return preset.description;
  };

  const activeLabel = activeSavedView
    ? activeSavedView.name
    : activePreset
      ? getPresetName(activePreset)
      : t('views.defaultLabel');

  const showSavedSection = Boolean(projectId && onSelectSavedView);

  return (
    <div className="toolbar-popover-wrap view-switcher-root" ref={rootRef}>
      <button
        ref={triggerRef}
        type="button"
        className={`btn-xs${activeSavedView || activePreset ? ' btn-active' : ''}`}
        disabled={disabled}
        aria-haspopup="dialog"
        aria-expanded={open}
        data-testid="view-switcher-btn"
        onClick={() => {
          setOpen((v) => !v);
          setCreating(false);
          setConfirmDeleteId(null);
        }}
        title={t('views.switcherTooltip')}
      >
        {activeSavedView ? <Bookmark size={12} /> : <LayoutGrid size={12} />}
        <span>{t('views.label')}: {activeLabel}</span>
        <ChevronDown size={11} />
      </button>

      {open && (
        <div
          className="toolbar-popover-menu view-switcher-menu"
          data-testid="view-switcher-menu"
          role="dialog"
          aria-label={t('views.switcherTitle')}
        >
          <div className="toolbar-popover-head">
            <strong>{t('views.builtinHeading')} ({presets.length})</strong>
            <small>{t('views.builtinSubnote')}</small>
          </div>

          <div className="toolbar-popover-list">
            {presets.map((preset) => {
              const isActive = !activeSavedView && activePresetKey === preset.key;
              return (
                <div
                  key={preset.key}
                  className={`preset-row${isActive ? ' is-active' : ''}`}
                  data-testid={`preset-row-${preset.key}`}
                >
                  <button
                    type="button"
                    className={`toolbar-popover-item${isActive ? ' is-active' : ''}`}
                    data-testid={`preset-item-${preset.key}`}
                    onClick={() => handleSelectPreset(preset)}
                  >
                    <span className="preset-dot" style={{ background: preset.color }} />
                    <div className="toolbar-popover-item-body">
                      <div className="preset-row-top">
                        <span className="toolbar-popover-item-title">
                          {getPresetName(preset)}
                        </span>
                        <span className="preset-role-pill">{preset.role}</span>
                      </div>
                      <small className="toolbar-popover-item-desc">{getPresetDesc(preset)}</small>
                    </div>
                    {isActive && <Check size={13} className="toolbar-popover-check" />}
                  </button>
                </div>
              );
            })}
          </div>

          {showSavedSection && (
            <div className="view-switcher-saved-section">
              <div className="saved-views-header">
                <strong>
                  <Bookmark size={12} /> {t('views.savedHeading')} ({savedViews.length})
                </strong>
                <div className="saved-views-header-actions">
                  {onCreateSavedView && canWritePersonal && (
                    <button
                      type="button"
                      className={`btn-xs${creating ? ' btn-active' : ''}`}
                      data-testid="saved-views-new-btn"
                      onClick={() => {
                        setCreateError(null);
                        setCreating((v) => !v);
                      }}
                    >
                      <Plus size={11} /> {t('views.saveCurrent')}
                    </button>
                  )}
                  {activeSavedView && onUpdateActiveSavedView && canModifyView(activeSavedView) && (
                    <button
                      type="button"
                      className="btn-xs"
                      data-testid="saved-views-update-active-btn"
                      title={t('views.updateTooltip')}
                      disabled={busy}
                      onClick={() => void onUpdateActiveSavedView(activeSavedView)}
                    >
                      <RefreshCw size={11} /> {t('views.update')}
                    </button>
                  )}
                </div>
              </div>

              {creating && (
                <form
                  className="saved-views-form"
                  data-testid="saved-views-create-form"
                  onSubmit={handleCreateSubmit}
                >
                  <label>
                    {t('views.nameLabel')}
                    <input
                      type="text"
                      required
                      autoFocus
                      value={newName}
                      data-testid="saved-view-name-input"
                      placeholder={t('views.namePlaceholder')}
                      onChange={(e) => setNewName(e.target.value)}
                    />
                  </label>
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
                      disabled={busy || !newName.trim()}
                    >
                      {t('header.save')}
                    </button>
                    <button type="button" className="btn-xs" onClick={() => setCreating(false)}>
                      {t('catalog.cancel')}
                    </button>
                  </div>
                </form>
              )}

              {savedViews.length === 0 ? (
                <div className="saved-views-empty">{t('views.emptySaved')}</div>
              ) : (
                <div className="saved-views-list">
                  {savedViews.map((v) => {
                    const isActive = v.id === activeViewId;
                    const editable = canModifyView(v);
                    const isConfirmDelete = confirmDeleteId === v.id;
                    return (
                      <div
                        key={v.id}
                        className={`saved-view-row${isActive ? ' saved-view-row-active' : ''}`}
                        data-testid={`saved-view-row-${v.key}`}
                      >
                        {isConfirmDelete ? (
                          <div className="saved-view-confirm-del">
                            <span>{t('views.deleteConfirm').replace('{name}', v.name)}</span>
                            <div className="saved-view-confirm-actions">
                              <button
                                type="button"
                                className="btn-xs btn-danger"
                                data-testid={`saved-view-confirm-delete-${v.key}`}
                                disabled={busy}
                                onClick={async () => {
                                  await onDeleteSavedView?.(v);
                                  setConfirmDeleteId(null);
                                }}
                              >
                                {t('hierarchy.delete')}
                              </button>
                              <button
                                type="button"
                                className="btn-xs"
                                onClick={() => setConfirmDeleteId(null)}
                              >
                                {t('catalog.cancel')}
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
                                onSelectSavedView?.(v);
                                setOpen(false);
                              }}
                            >
                              <span className="saved-view-title">
                                <Bookmark size={11} />
                                <span>{v.name}</span>
                                {isActive && <Check size={12} />}
                              </span>
                            </button>
                            {editable && onDeleteSavedView && (
                              <div className="saved-view-actions">
                                <button
                                  type="button"
                                  className="icon-btn"
                                  data-testid={`saved-view-delete-${v.key}`}
                                  title={t('views.deleteTooltip')}
                                  disabled={busy}
                                  onClick={() => setConfirmDeleteId(v.id)}
                                >
                                  <Trash2 size={12} />
                                </button>
                              </div>
                            )}
                          </>
                        )}
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
