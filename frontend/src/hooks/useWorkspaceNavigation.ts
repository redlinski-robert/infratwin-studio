import { useCallback, useEffect, useLayoutEffect, useRef, useState } from 'react';
import { useReactFlow } from '@xyflow/react';
import { api } from '../api/client';
import { useI18n } from '../i18n';
import { useWorkspaceStore, workspaceStore } from '../state/workspaceStore';
import type {
  AppLocale,
  ColorblindPalette,
  InfraModel,
  Selection,
  ThemeMode,
  UiDensity,
  WorkspaceTab,
} from '../types/infratwin';
import { findWorkspaceByKey } from '../utils/builtinWorkspaces';
import { GRAPH_FIT_MAX_ZOOM } from '../utils/semanticZoom';
import { applyThemeAttributesToDocument } from '../utils/themeTokens';

export interface UseWorkspaceNavigationParams {
  pid: string;
  model: InfraModel;
  setSelection: (sel: Selection) => void;
  setActiveTab: (tab: WorkspaceTab) => void;
  setExplorerHighlightedNodeId: (id: string | null) => void;
}

/**
 * Coordinates central settings hydration, WCAG theme/locale DOM synchronization,
 * dock preference restoration, and Focus/Isolate/Dependencies/Dependents scope navigation.
 */
export function useWorkspaceNavigation({
  pid,
  model,
  setSelection,
  setActiveTab,
  setExplorerHighlightedNodeId,
}: UseWorkspaceNavigationParams) {
  const flow = useReactFlow();
  const { locale, t } = useI18n();
  const [authGeneration, setAuthGeneration] = useState(0);
  const authGenerationRef = useRef(0);
  const [prefsHydrated, setPrefsHydrated] = useState<{ pid: string; authGeneration: number } | null>(null);
  const layoutOwner = useRef<string | null>(null);
  const preferencesReady = prefsHydrated?.pid === pid && prefsHydrated.authGeneration === authGeneration;
  const themeMode = useWorkspaceStore((s) => s.view.theme);
  const colorblindPalette = useWorkspaceStore((s) => s.view.colorblindPalette);
  const overlayReducedMotion = useWorkspaceStore((s) => s.view.overlayReducedMotion);
  const uiDensity = useWorkspaceStore((s) => s.view.density);

  useEffect(() => {
    applyThemeAttributesToDocument({
      theme: themeMode,
      palette: colorblindPalette,
      reducedMotion: overlayReducedMotion,
      density: uiDensity,
      locale,
    });
  }, [themeMode, colorblindPalette, overlayReducedMotion, uiDensity, locale]);

  useLayoutEffect(() => {
    workspaceStore.invalidateWorkspacePreferences();
  }, [pid]);

  const resetAuthScopedWorkspace = useCallback(() => {
    const generation = ++authGenerationRef.current;
    layoutOwner.current = null;
    workspaceStore.invalidateWorkspacePreferences(true);
    setAuthGeneration(generation);
  }, []);

  // Hydrate owning actor and saved dock/presentation preferences (fixed 'general' workspace)
  useEffect(() => {
    let cancelled = false;
    const hydrate = async () => {
      try {
        const prefs = await api.getWorkspacePreferences(pid || undefined);
        if (cancelled || authGenerationRef.current !== authGeneration) return;
        layoutOwner.current = prefs?.user_id || null;
        workspaceStore.restoreWorkspaceDocks(
          findWorkspaceByKey('general'),
          layoutOwner.current,
          pid,
        );
        workspaceStore.restoreProjectPresentation();
      } catch {
        if (cancelled || authGenerationRef.current !== authGeneration) return;
        layoutOwner.current = null;
      } finally {
        if (!cancelled && authGenerationRef.current === authGeneration) {
          setPrefsHydrated({ pid, authGeneration });
        }
      }
    };
    void hydrate();
    return () => {
      cancelled = true;
    };
  }, [pid, authGeneration]);

  // Hydrate central effective settings whenever project changes
  useEffect(() => {
    if (!preferencesReady) return;
    let cancelled = false;
    void api
      .getEffectiveSettings({
        project_id: pid || undefined,
        workspace_key: 'general',
      })
      .then((resp) => {
        if (cancelled || authGenerationRef.current !== authGeneration || !resp || !Array.isArray(resp.items)) return;
        if (layoutOwner.current && resp.context?.user_id && resp.context.user_id !== layoutOwner.current) return;
        for (const item of resp.items) {
          if (item.key === 'general.language' && (item.effective_value === 'pl' || item.effective_value === 'en')) {
            workspaceStore.setLocale(item.effective_value as AppLocale);
          } else if (item.key === 'appearance.theme' && (item.effective_value === 'dark' || item.effective_value === 'light' || item.effective_value === 'high_contrast')) {
            workspaceStore.setTheme(item.effective_value as ThemeMode);
          } else if (item.key === 'appearance.colorblind_palette' && (item.effective_value === 'default' || item.effective_value === 'okabe_ito' || item.effective_value === 'high_contrast')) {
            workspaceStore.setColorblindPalette(item.effective_value as ColorblindPalette);
          } else if (item.key === 'appearance.reduced_motion' && typeof item.effective_value === 'boolean') {
            workspaceStore.setOverlayReducedMotion(item.effective_value);
          } else if (item.key === 'appearance.density' && (item.effective_value === 'comfortable' || item.effective_value === 'compact')) {
            workspaceStore.setDensity(item.effective_value as UiDensity);
          } else if (item.key === 'visualization.show_minimap' && typeof item.effective_value === 'boolean') {
            workspaceStore.hydrateShowMiniMap(item.effective_value, item.effective_scope !== 'default');
          } else if (item.key === 'visualization.experimental_3d_layer_view' && typeof item.effective_value === 'boolean') {
            workspaceStore.setLayer3DEnabled(item.effective_value);
          } else if (item.key === 'visualization.experimental_simulation_playground' && typeof item.effective_value === 'boolean') {
            workspaceStore.setExperimentalPlaygroundEnabled(item.effective_value);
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
  }, [pid, authGeneration, preferencesReady]);

  // Presentation-only Focus / Isolate / Dependencies / Dependents navigation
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
        void flow.fitView({ padding: 0.16, maxZoom: GRAPH_FIT_MAX_ZOOM });
      } catch {
        // ignore
      }
    }, 40);
  }, [flow]);

  return {
    preferencesReady,
    resetAuthScopedWorkspace,
    handleFocusNodeScope,
    handleRevealInExplorer,
    handleNavigateScopeBack,
    handleResetScope,
  };
}
