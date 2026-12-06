import { useEffect } from 'react';

export interface KeyboardShortcutsConfig {
  canSave: boolean;
  canDelete: boolean;
  onSave: () => void;
  onDelete: () => void;
  onEscape?: () => void;
  onOpenSettings?: () => void;
  onFocusSearch?: () => void;
  onToggleBasicAdvanced?: () => void;
  onToggleGraphFocus?: () => void;
}

/**
 * INFRA-7 / INFRA-182: Central keyboard shortcut dispatcher extracted from App.tsx.
 * Guards against text inputs/textareas/selects so typing never triggers canvas commands.
 */
export function useKeyboardShortcuts({
  canSave,
  canDelete,
  onSave,
  onDelete,
  onEscape,
  onOpenSettings,
  onFocusSearch,
  onToggleBasicAdvanced,
  onToggleGraphFocus,
}: KeyboardShortcutsConfig): void {
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      const target = e.target as HTMLElement | null;
      const inEditable = Boolean(
        target &&
          (target.tagName === 'INPUT' ||
            target.tagName === 'TEXTAREA' ||
            target.tagName === 'SELECT' ||
            target.isContentEditable)
      );

      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 's') {
        e.preventDefault();
        if (canSave) onSave();
        return;
      }

      if ((e.ctrlKey || e.metaKey) && e.key === ',') {
        if (onOpenSettings) {
          e.preventDefault();
          onOpenSettings();
        }
        return;
      }

      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        if (onFocusSearch) {
          e.preventDefault();
          onFocusSearch();
        }
        return;
      }

      if ((e.ctrlKey || e.metaKey) && e.shiftKey && e.key.toLowerCase() === 'm') {
        if (onToggleBasicAdvanced) {
          e.preventDefault();
          onToggleBasicAdvanced();
        }
        return;
      }

      if (e.altKey && e.shiftKey && !e.ctrlKey && !e.metaKey && e.code === 'KeyF' && !inEditable && onToggleGraphFocus) {
        e.preventDefault();
        if (!e.repeat) onToggleGraphFocus();
        return;
      }

      if (e.key === 'Escape' && !e.defaultPrevented && onEscape) {
        onEscape();
        return;
      }

      if ((e.key === 'Delete' || e.key === 'Backspace') && canDelete && !inEditable) {
        onDelete();
      }
    };

    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [
    canSave,
    canDelete,
    onSave,
    onDelete,
    onEscape,
    onOpenSettings,
    onFocusSearch,
    onToggleBasicAdvanced,
    onToggleGraphFocus,
  ]);
}
