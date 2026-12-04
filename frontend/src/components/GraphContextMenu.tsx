/**
 * INFRA-181 (VIEW-UX-04): Right-Click Graph Context Menu for Nodes, Edges, Multi-Selection, and Pane.
 * Strictly non-mutating: executes view, focus, isolate, layer, visibility, and navigation actions
 * without ever mutating the InfrastructureModel or Twin.revision.
 */
import { useEffect, useLayoutEffect, useRef, useState } from 'react';
import {
  ArrowDownLeft,
  ArrowUpRight,
  BookmarkPlus,
  Crosshair,
  EyeOff,
  Filter,
  Focus,
  FolderTree,
  HelpCircle,
  Maximize2,
  Pin,
  PinOff,
  RotateCcw,
  Undo2,
} from 'lucide-react';
import { useI18n } from '../i18n';
import { useWorkspaceStore } from '../state/workspaceStore';
import { BUILTIN_LAYERS_FALLBACK } from '../utils/builtinLayers';
import { LayerIcon } from './LayerIcon';

export type ContextMenuTarget =
  | { kind: 'node'; nodeId: string; nodeName: string; primaryLayerKey: string | null; pinned: boolean; canBlueprint: boolean }
  | { kind: 'edge'; edgeId: string; edgeLabel: string }
  | { kind: 'selection'; nodeIds: string[] }
  | { kind: 'pane' };

export interface GraphContextMenuState {
  x: number;
  y: number;
  target: ContextMenuTarget;
}

export interface GraphContextMenuProps {
  menu: GraphContextMenuState | null;
  canUndoView: boolean;
  onClose: () => void;
  onFocusNode: (nodeId: string) => void;
  onIsolateNode: (nodeId: string) => void;
  onShowDependencies: (nodeId: string) => void;
  onShowDependents: (nodeId: string) => void;
  onOpenBlueprint?: (nodeId: string) => void;
  onRevealInExplorer: (nodeId: string) => void;
  onHideNodesTemporarily: (nodeIds: string[]) => void;
  onTogglePinNode: (nodeId: string) => void;
  onExplainVisibility: (nodeId: string) => void;
  onSoloLayer: (layerKey: string) => void;
  onResetView: () => void;
  onUndoView?: () => void;
  onFitView: () => void;
  onOpenSavedViews: () => void;
}

export function GraphContextMenu({
  menu,
  canUndoView,
  onClose,
  onFocusNode,
  onIsolateNode,
  onShowDependencies,
  onShowDependents,
  onOpenBlueprint,
  onRevealInExplorer,
  onHideNodesTemporarily,
  onTogglePinNode,
  onExplainVisibility,
  onSoloLayer,
  onResetView,
  onUndoView,
  onFitView,
  onOpenSavedViews,
}: GraphContextMenuProps) {
  const { locale, t } = useI18n();
  const layersRegistry = useWorkspaceStore((s) => s.view.builtinLayersRegistry);
  const menuRef = useRef<HTMLDivElement>(null);
  const [coords, setCoords] = useState<{ left: number; top: number }>({ left: 8, top: 8 });

  useLayoutEffect(() => {
    if (!menu) return;
    const vw = typeof window !== 'undefined' ? window.innerWidth : 1200;
    const vh = typeof window !== 'undefined' ? window.innerHeight : 800;
    const rect = menuRef.current?.getBoundingClientRect();
    const w = rect && rect.width > 0 ? rect.width : 270;
    const h = rect && rect.height > 0 ? rect.height : 380;
    setCoords({
      left: Math.max(8, Math.min(menu.x, vw - w - 8)),
      top: Math.max(8, Math.min(menu.y, vh - h - 8)),
    });
  }, [menu]);

  useEffect(() => {
    if (!menu) return;
    const focusTimer = window.setTimeout(() => {
      menuRef.current?.querySelector<HTMLButtonElement>('[role="menuitem"]')?.focus();
    }, 0);
    const onDocDown = (e: MouseEvent) => {
      if (menuRef.current && !menuRef.current.contains(e.target as Node)) {
        onClose();
      }
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        onClose();
        return;
      }
      if (['ArrowDown', 'ArrowUp', 'Home', 'End'].includes(e.key)) {
        const items = Array.from(
          menuRef.current?.querySelectorAll<HTMLButtonElement>('[role="menuitem"]') ?? []
        );
        if (items.length === 0) return;
        e.preventDefault();
        const idx = items.indexOf(document.activeElement as HTMLButtonElement);
        if (e.key === 'Home') items[0]?.focus();
        else if (e.key === 'End') items[items.length - 1]?.focus();
        else if (e.key === 'ArrowDown') items[(idx + 1 + items.length) % items.length]?.focus();
        else if (e.key === 'ArrowUp') items[(idx - 1 + items.length) % items.length]?.focus();
      }
    };
    document.addEventListener('mousedown', onDocDown);
    document.addEventListener('keydown', onKeyDown);
    return () => {
      window.clearTimeout(focusTimer);
      document.removeEventListener('mousedown', onDocDown);
      document.removeEventListener('keydown', onKeyDown);
    };
  }, [menu, onClose]);

  if (!menu) return null;

  const runAction = (fn: () => void) => {
    fn();
    onClose();
  };

  const resolveLayerDef = (layerKey: string) => {
    const layers = layersRegistry?.layers ?? BUILTIN_LAYERS_FALLBACK;
    return layers.find((l) => l.key === layerKey);
  };

  const resolveLayerDisplayName = (layerKey: string): string => {
    const found = resolveLayerDef(layerKey);
    if (!found) return layerKey;
    return locale === 'pl' ? found.name_pl : found.name;
  };

  return (
    <div
      ref={menuRef}
      className="graph-context-menu"
      role="menu"
      aria-label={t('a11y.contextMenuAria')}
      data-testid="graph-context-menu"
      style={{ left: coords.left, top: coords.top }}
      onContextMenu={(e) => e.preventDefault()}
    >
      {menu.target.kind === 'node' && (
        <>
          <div className="gcm-header">
            <strong>{menu.target.nodeName}</strong>
          </div>
          <button
            type="button"
            role="menuitem"
            data-testid="gcm-focus"
            onClick={() => runAction(() => onFocusNode(menu.target.kind === 'node' ? menu.target.nodeId : ''))}
          >
            <Crosshair size={13} /> {t('ctx.focus')}
          </button>
          <button
            type="button"
            role="menuitem"
            data-testid="gcm-isolate"
            onClick={() => runAction(() => onIsolateNode(menu.target.kind === 'node' ? menu.target.nodeId : ''))}
          >
            <Filter size={13} /> {t('ctx.isolate')}
          </button>
          <button
            type="button"
            role="menuitem"
            data-testid="gcm-deps"
            onClick={() => runAction(() => onShowDependencies(menu.target.kind === 'node' ? menu.target.nodeId : ''))}
          >
            <ArrowUpRight size={13} /> {t('ctx.showDependencies')}
          </button>
          <button
            type="button"
            role="menuitem"
            data-testid="gcm-dependents"
            onClick={() => runAction(() => onShowDependents(menu.target.kind === 'node' ? menu.target.nodeId : ''))}
          >
            <ArrowDownLeft size={13} /> {t('ctx.showDependents')}
          </button>
          {menu.target.canBlueprint && onOpenBlueprint && (
            <button
              type="button"
              role="menuitem"
              data-testid="gcm-blueprint"
              onClick={() => runAction(() => onOpenBlueprint(menu.target.kind === 'node' ? menu.target.nodeId : ''))}
            >
              <Focus size={13} /> {t('ctx.openBlueprint')}
            </button>
          )}
          <div className="gcm-sep" />
          <button
            type="button"
            role="menuitem"
            data-testid="gcm-reveal-explorer"
            onClick={() => runAction(() => onRevealInExplorer(menu.target.kind === 'node' ? menu.target.nodeId : ''))}
          >
            <FolderTree size={13} /> {t('ctx.revealInExplorer')}
          </button>
          <button
            type="button"
            role="menuitem"
            data-testid="gcm-hide-temp"
            onClick={() =>
              runAction(() => onHideNodesTemporarily(menu.target.kind === 'node' ? [menu.target.nodeId] : []))
            }
          >
            <EyeOff size={13} /> {t('ctx.hideTemporarily')}
          </button>
          <button
            type="button"
            role="menuitem"
            data-testid="gcm-toggle-pin"
            onClick={() => runAction(() => onTogglePinNode(menu.target.kind === 'node' ? menu.target.nodeId : ''))}
          >
            {menu.target.pinned ? <PinOff size={13} /> : <Pin size={13} />} {t('ctx.togglePin')}
          </button>
          <button
            type="button"
            role="menuitem"
            data-testid="gcm-explain"
            onClick={() => runAction(() => onExplainVisibility(menu.target.kind === 'node' ? menu.target.nodeId : ''))}
          >
            <HelpCircle size={13} /> {t('ctx.explainVisibility')}
          </button>
          {menu.target.primaryLayerKey && (() => {
            const primaryLayerDef = resolveLayerDef(menu.target.primaryLayerKey);
            return (
              <button
                type="button"
                role="menuitem"
                data-testid="gcm-solo-layer"
                onClick={() =>
                  runAction(() =>
                    onSoloLayer(menu.target.kind === 'node' && menu.target.primaryLayerKey ? menu.target.primaryLayerKey : '')
                  )
                }
              >
                <span className="gcm-layer-icon" style={primaryLayerDef?.color ? { color: primaryLayerDef.color } : undefined}>
                  <LayerIcon name={primaryLayerDef?.icon ?? 'layers'} size={13} />
                </span>{' '}
                {t('ctx.soloPrimaryLayer')} ({resolveLayerDisplayName(menu.target.primaryLayerKey)})
              </button>
            );
          })()}
        </>
      )}

      {menu.target.kind === 'selection' && (
        <>
          <div className="gcm-header">
            <strong>
              {menu.target.nodeIds.length} {t('ctx.selectedCount')}
            </strong>
          </div>
          <button
            type="button"
            role="menuitem"
            data-testid="gcm-hide-selection"
            onClick={() =>
              runAction(() =>
                onHideNodesTemporarily(menu.target.kind === 'selection' ? menu.target.nodeIds : [])
              )
            }
          >
            <EyeOff size={13} /> {t('ctx.hideTemporarily')}
          </button>
          <button
            type="button"
            role="menuitem"
            data-testid="gcm-focus-first"
            onClick={() =>
              runAction(() => {
                if (menu.target.kind === 'selection' && menu.target.nodeIds[0]) {
                  onFocusNode(menu.target.nodeIds[0]);
                }
              })
            }
          >
            <Crosshair size={13} /> {t('ctx.focus')}
          </button>
        </>
      )}

      {menu.target.kind === 'edge' && (
        <div className="gcm-header">
          <strong>{menu.target.edgeLabel}</strong>
        </div>
      )}

      <div className="gcm-sep" />
      <button type="button" role="menuitem" data-testid="gcm-fit" onClick={() => runAction(onFitView)}>
        <Maximize2 size={13} /> {t('ctx.fitView')}
      </button>
      {canUndoView && onUndoView && (
        <button type="button" role="menuitem" data-testid="gcm-undo-view" onClick={() => runAction(onUndoView)}>
          <Undo2 size={13} /> {t('ctx.previousView')}
        </button>
      )}
      <button type="button" role="menuitem" data-testid="gcm-reset-view" onClick={() => runAction(onResetView)}>
        <RotateCcw size={13} /> {t('ctx.resetView')}
      </button>
      <button type="button" role="menuitem" data-testid="gcm-save-view" onClick={() => runAction(onOpenSavedViews)}>
        <BookmarkPlus size={13} /> {t('ctx.openSavedViews')}
      </button>
      <div className="gcm-footer">{t('ctx.nonMutatingNote')}</div>
    </div>
  );
}
