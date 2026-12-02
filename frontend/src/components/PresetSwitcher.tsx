/**
 * VIEW-PRESET-01..12 (INFRA-175): 1-click Built-in View Presets Switcher (Basic & Advanced Mode).
 *
 * Applies any of the 11 built-in presets (layers, visibility, overlay, edge mode, master filter)
 * without mutating InfraModel, twin.revision, or triggering saves.
 */
import { useEffect, useMemo, useRef, useState } from 'react';
import { Check, ChevronDown, Copy, LayoutGrid } from 'lucide-react';
import type { BuiltinPresetDef } from '../types/infratwin';
import { useWorkspaceStore, workspaceStore } from '../state/workspaceStore';
import { getBuiltinPresetByKey, getEffectiveBuiltinPresets } from '../utils/builtinPresets';

interface PresetSwitcherProps {
  projectId: string;
  disabled?: boolean;
  onApplyPreset?: (preset: BuiltinPresetDef) => void;
  onCloneBuiltinPreset?: (preset: BuiltinPresetDef) => void;
}

export function PresetSwitcher({
  projectId,
  disabled = false,
  onApplyPreset,
  onCloneBuiltinPreset,
}: PresetSwitcherProps) {
  const viewState = useWorkspaceStore((s) => s.view);
  const [open, setOpen] = useState(false);
  const rootRef = useRef<HTMLDivElement | null>(null);

  const presets = useMemo(
    () => getEffectiveBuiltinPresets(viewState.builtinPresetsRegistry),
    [viewState.builtinPresetsRegistry]
  );

  const activePreset = useMemo(
    () => getBuiltinPresetByKey(viewState.activePresetKey, viewState.builtinPresetsRegistry),
    [viewState.activePresetKey, viewState.builtinPresetsRegistry]
  );

  useEffect(() => {
    if (!open) return;
    const onDocClick = (ev: MouseEvent) => {
      if (rootRef.current && !rootRef.current.contains(ev.target as Node)) {
        setOpen(false);
      }
    };
    document.addEventListener('mousedown', onDocClick);
    return () => document.removeEventListener('mousedown', onDocClick);
  }, [open]);

  const handleSelect = (preset: BuiltinPresetDef) => {
    workspaceStore.applyBuiltinPreset(preset);
    onApplyPreset?.(preset);
    setOpen(false);
  };

  return (
    <div className="preset-switcher-root" ref={rootRef}>
      <button
        type="button"
        className={`btn-xs${activePreset ? ' btn-active' : ''}`}
        disabled={disabled}
        aria-expanded={open}
        data-testid="preset-switcher-btn"
        onClick={() => setOpen((v) => !v)}
        title="Przelacz gotowy preset widoku jednym kliknieciem (bez zmian w modelu)"
      >
        <LayoutGrid size={12} />
        <span>{activePreset ? `Preset: ${activePreset.name_pl}` : `Presety (${presets.length})`}</span>
        <ChevronDown size={11} />
      </button>

      {open && (
        <div className="preset-switcher-menu" data-testid="preset-switcher-menu" role="menu">
          <div className="preset-switcher-head">
            <strong>Wbudowane presety widokow ({presets.length})</strong>
            <small>1 klikniecie zmienia warstwy, nakladke i filtr bez modyfikacji modelu</small>
          </div>
          <div className="preset-switcher-list">
            {presets.map((preset) => {
              const isActive = viewState.activePresetKey === preset.key;
              return (
                <div
                  key={preset.key}
                  className={`preset-row${isActive ? ' is-active' : ''}`}
                  data-testid={`preset-row-${preset.key}`}
                >
                  <button
                    type="button"
                    className="preset-row-main"
                    data-testid={`preset-item-${preset.key}`}
                    onClick={() => handleSelect(preset)}
                  >
                    <span className="preset-dot" style={{ background: preset.color }} />
                    <div className="preset-row-body">
                      <div className="preset-row-top">
                        <span className="preset-row-name">{preset.name_pl}</span>
                        <span className="preset-role-pill">{preset.role}</span>
                      </div>
                      <small className="preset-row-desc">{preset.description}</small>
                    </div>
                    {isActive && <Check size={13} className="preset-check" />}
                  </button>
                  {projectId && onCloneBuiltinPreset && (
                    <button
                      type="button"
                      className="icon-btn preset-clone-btn"
                      data-testid={`preset-clone-${preset.key}`}
                      title="Skopiuj preset jako baze wlasnego widoku"
                      aria-label={`Kopiuj preset ${preset.key}`}
                      onClick={(e) => {
                        e.stopPropagation();
                        onCloneBuiltinPreset(preset);
                      }}
                    >
                      <Copy size={12} />
                    </button>
                  )}
                </div>
              );
            })}
          </div>
        </div>
      )}
    </div>
  );
}
