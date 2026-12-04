import { useCallback, useEffect, useMemo, useState } from 'react';
import { useReactFlow } from '@xyflow/react';
import { api } from '../api/client';
import { useI18n } from '../i18n';
import { useWorkspaceStore, workspaceStore } from '../state/workspaceStore';
import type {
  AppLocale,
  BuiltinWorkspaceDef,
  ColorblindPalette,
  InfraModel,
  Selection,
  ThemeMode,
  UiDensity,
  WorkspaceTab,
} from '../types/infratwin';
import { BUILTIN_PRESETS_FALLBACK } from '../utils/builtinPresets';
import { findWorkspaceByKey } from '../utils/builtinWorkspaces';
import { applyThemeAttributesToDocument } from '../utils/themeTokens';

export interface UseWorkspaceNavigationParams {
  pid: string;
  model: InfraModel;
  setSelection: (sel: Selection) => void;
  setActiveTab: (tab: WorkspaceTab) => void;
  setNotice: (msg: string) => void;
  setExplorerHighlightedNodeId: (id: string | null) => void;
}

/**
 * INFRA-7 / INFRA-329 / INFRA-17 / INFRA-182 / INFRA-390 / INFRA-391:
 * Coordinates presentation-only Role-Based Workspace switching, central settings hydration,
 * WCAG theme/locale DOM synchronization, and Focus/Isolate/Dependencies/Dependents scope navigation.
 */
export function useWorkspaceNavigation({
  pid,
  model,
  setSelection,
  setActiveTab,
  setNotice,
  setExplorerHighlightedNodeId,
}: UseWorkspaceNavigationParams) {
  const flow = useReactFlow();
  const { locale, t } = useI18n();
  const [prefsHydratedPid, setPrefsHydratedPid] = useState<string | null>(null);
  const activeWorkspaceKey = useWorkspaceStore((s) => s.view.activeWorkspaceKey);
  const builtinWorkspacesRegistry = useWorkspaceStore((s) => s.view.builtinWorkspacesRegistry);
  const leftSidebarMode = useWorkspaceStore((s) => s.view.leftSidebarMode);
  const themeMode = useWorkspaceStore((s) => s.view.theme);
  const colorblindPalette = useWorkspaceStore((s) => s.view.colorblindPalette);
  const overlayReducedMotion = useWorkspaceStore((s) => s.view.overlayReducedMotion);
  const uiDensity = useWorkspaceStore((s) => s.view.density);

  const activeWorkspaceDef = useMemo(
    () => findWorkspaceByKey(activeWorkspaceKey, builtinWorkspacesRegistry),
    [activeWorkspaceKey, builtinWorkspacesRegistry]
  );

  // INFRA-182 & INFRA-391: Synchronize document theme, palette, reduced-motion, density, and lang attributes
  useEffect(() => {
    applyThemeAttributesToDocument({
      theme: themeMode,
      palette: colorblindPalette,
      reducedMotion: overlayReducedMotion,
      density: uiDensity,
      locale,
    });
  }, [themeMode, colorblindPalette, overlayReducedMotion, uiDensity, locale]);

  // INFRA-329: Step 1 — Hydrate active ergonomic workspace preference for the selected project first
  useEffect(() => {
    let cancelled = false;
    void api
      .getWorkspacePreferences(pid || undefined)
      .then((prefs) => {
        if (cancelled) return;
        const key = prefs?.resolved?.workspace_key;
        if (typeof key === 'string' && key) {
          workspaceStore.setActiveWorkspaceKey(key);
        }
      })
      .catch(() => undefined)
      .finally(() => {
        if (!cancelled) setPrefsHydratedPid(pid || '__global__');
      });
    return () => {
      cancelled = true;
    };
  }, [pid]);

  // INFRA-390: Step 2 — Hydrate central effective settings whenever project OR workspace changes
  // Applies all effective values (including `default`) so project/workspace overrides never leak across switches.
  useEffect(() => {
    if (prefsHydratedPid !== (pid || '__global__')) return;
    let cancelled = false;
    void api
      .getEffectiveSettings({
        project_id: pid || undefined,
        workspace_key: activeWorkspaceKey || undefined,
      })
      .then((resp) => {
        if (cancelled || !resp || !Array.isArray(resp.items) || resp.items.length === 0) return;
        for (const item of resp.items) {
          if (item.key === 'general.language' && (item.effective_value === 'pl' || item.effective_value === 'en')) {
            workspaceStore.setLocale(item.effective_value as AppLocale);
          } else if (item.key === 'general.ui_mode' && (item.effective_value === 'basic' || item.effective_value === 'advanced')) {
            workspaceStore.setUiMode(item.effective_value);
          } else if (item.key === 'appearance.theme' && (item.effective_value === 'dark' || item.effective_value === 'light' || item.effective_value === 'high_contrast')) {
            workspaceStore.setTheme(item.effective_value as ThemeMode);
          } else if (item.key === 'appearance.colorblind_palette' && (item.effective_value === 'default' || item.effective_value === 'okabe_ito' || item.effective_value === 'high_contrast')) {
            workspaceStore.setColorblindPalette(item.effective_value as ColorblindPalette);
          } else if (item.key === 'appearance.reduced_motion' && typeof item.effective_value === 'boolean') {
            workspaceStore.setOverlayReducedMotion(item.effective_value);
          } else if (item.key === 'appearance.density' && (item.effective_value === 'comfortable' || item.effective_value === 'compact')) {
            workspaceStore.setDensity(item.effective_value as UiDensity);
          } else if (item.key === 'visualization.show_minimap' && typeof item.effective_value === 'boolean') {
            workspaceStore.setShowMiniMap(item.effective_value);
          } else if (item.key === 'compute.resource_profile' && (item.effective_value === 'eco' || item.effective_value === 'balanced' || item.effective_value === 'performance' || item.effective_value === 'custom')) {
            workspaceStore.setResourceProfile(item.effective_value);
          } else if (item.key === 'compute.performance_profiler_enabled' && typeof item.effective_value === 'boolean') {
            workspaceStore.setPerformanceProfilerEnabled(item.effective_value);
          } else if (item.key === 'economics.display_currency' && (item.effective_value === 'PLN' || item.effective_value === 'EUR' || item.effective_value === 'USD' || item.effective_value === 'GBP')) {
            workspaceStore.setDisplayCurrency(item.effective_value);
          }
        }
      })
      .catch(() => undefined);
    return () => {
      cancelled = true;
    };
  }, [pid, activeWorkspaceKey, prefsHydratedPid]);

  // INFRA-329: Role-Based Workspace switch handler (strictly presentation-only; NEVER mutates model/revision/cache)
  const handleSelectWorkspace = useCallback(
    (ws: BuiltinWorkspaceDef, applyLinkedPreset: boolean) => {
      workspaceStore.setActiveWorkspaceKey(ws.key);
      workspaceStore.setLeftSidebarMode(
        ws.default_panels.explorer && !ws.default_panels.catalog ? 'explorer' : 'catalog'
      );
      workspaceStore.setLayerPanelOpen(ws.default_panels.layers);
      workspaceStore.setOverlayPanelOpen(ws.default_panels.overlays);
      workspaceStore.setAnalysisDrawerOpen(ws.default_panels.analysis_drawer);

      if (applyLinkedPreset && ws.default_preset_key) {
        const presets =
          workspaceStore.getState().view.builtinPresetsRegistry?.presets ??
          BUILTIN_PRESETS_FALLBACK;
        const matched = presets.find((p) => p.key === ws.default_preset_key);
        if (matched) {
          workspaceStore.applyBuiltinPreset(matched);
        }
      }
      void api
        .updateWorkspacePreferences({
          last_used_workspace_key: ws.key,
          project_id: pid || undefined,
          project_workspace_key: pid ? ws.key : undefined,
        })
        .catch(() => undefined);
      setNotice(
        locale === 'pl'
          ? `Przełączono przestrzeń roboczą na „${ws.name_pl}” (${ws.professional_role_pl}) — bez zmian w modelu i RBAC.`
          : `Switched workspace to "${ws.name}" (${ws.professional_role}) — model and RBAC unchanged.`
      );
    },
    [pid, locale, setNotice]
  );

  // INFRA-17: Focus / Isolate / Dependencies / Dependents / Reveal in Explorer (presentation-only)
  const handleFocusNodeScope = useCallback(
    (nodeId: string, mode: 'component' | 'isolate' | 'dependencies' | 'dependents') => {
      const node = model.components.find((c) => c.id === nodeId);
      if (!node) return;
      const outNeighbors = new Set<string>();
      const inNeighbors = new Set<string>();
      for (const rel of model.relationships) {
        if (rel.source === nodeId) outNeighbors.add(rel.target);
        if (rel.target === nodeId) inNeighbors.add(rel.source);
      }
      const contextual =
        mode === 'dependencies'
          ? [...outNeighbors]
          : mode === 'dependents'
            ? [...inNeighbors]
            : [...new Set([...outNeighbors, ...inNeighbors])];

      const labelPrefix =
        mode === 'isolate'
          ? t('context.modeIsolate')
          : mode === 'dependencies'
            ? t('context.modeDependencies')
            : mode === 'dependents'
              ? t('context.modeDependents')
              : t('context.modeFocus');

      workspaceStore.clearNeighborhoodHighlight();
      workspaceStore.pushFocusScope({
        kind: mode,
        componentId: nodeId,
        label: `${labelPrefix}: ${node.name}`,
        includedIds: [nodeId],
        contextualIds: contextual,
      });
      setSelection({ kind: 'node', id: nodeId });
      setActiveTab('editor');
      setTimeout(() => {
        try {
          void flow.fitView({ nodes: [{ id: nodeId }], padding: 0.45, maxZoom: 1.35 });
        } catch {
          // ignore mock reactflow fitView signature differences
        }
      }, 40);
    },
    [model.components, model.relationships, flow, setSelection, setActiveTab, t]
  );

  const handleRevealInExplorer = useCallback(
    (nodeId: string) => {
      workspaceStore.setLeftSidebarMode('explorer');
      setExplorerHighlightedNodeId(nodeId);
      setSelection({ kind: 'node', id: nodeId });
    },
    [setExplorerHighlightedNodeId, setSelection]
  );

  const handleNavigateScopeBack = useCallback(() => {
    const prev = workspaceStore.popFocusScope();
    workspaceStore.clearNeighborhoodHighlight();
    if (prev?.componentId) {
      setSelection({ kind: 'node', id: prev.componentId });
    }
  }, [setSelection]);

  const handleResetScope = useCallback(() => {
    workspaceStore.clearFocusScope();
    workspaceStore.clearNeighborhoodHighlight();
    setTimeout(() => {
      try {
        void flow.fitView({ padding: 0.16 });
      } catch {
        // ignore
      }
    }, 40);
  }, [flow]);

  return {
    leftSidebarMode,
    activeWorkspaceDef,
    handleSelectWorkspace,
    handleFocusNodeScope,
    handleRevealInExplorer,
    handleNavigateScopeBack,
    handleResetScope,
  };
}
