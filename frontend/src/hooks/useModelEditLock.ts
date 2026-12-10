import { useCallback, useMemo, type MutableRefObject } from 'react';
import { useWorkspaceStore, workspaceStore } from '../state/workspaceStore';
import type {
  AnalysisReport,
  ComponentTypeDef,
  InfraModel,
  ModelVulnerabilityMatchResponse,
  RuntimeStackItem,
  Selection,
} from '../types/infratwin';
import { getDescendants } from '../utils/hierarchy';
import { resolveComponentVisibility } from '../utils/visibilityEngine';

export interface EditLockStatus {
  locked: boolean;
  layers: string[];
  reason: string;
}

/**
 * INFRA-239: Pure deletion lock guard shared by App.tsx `deleteSelected` and regression tests.
 * Blocks deleting a node/subtree when the node, any descendant, OR any neighbor connected by an
 * attached relationship is protected by Lock Edit or Solo Ghost Read-Only.
 */
export function getDeleteSelectionLockError(
  selection: Selection,
  model: InfraModel,
  getComponentEditLock: (componentId: string) => EditLockStatus
): string | null {
  if (!selection) return null;
  if (selection.kind === 'node') {
    const descendants = getDescendants(selection.id, model.components);
    const candidateNodes = [
      ...model.components.filter((c) => c.id === selection.id),
      ...descendants,
    ];
    const candidateIds = [selection.id, ...descendants.map((node) => node.id)];
    const candidateSet = new Set(candidateIds);
    const candidateRefs = new Set<string>(candidateIds);
    for (const c of candidateNodes) {
      if (c.component_uid) candidateRefs.add(c.component_uid);
    }
    for (const cid of candidateIds) {
      const lock = getComponentEditLock(cid);
      if (lock.locked) return lock.reason;
    }
    for (const edge of model.relationships) {
      const srcIn = candidateSet.has(edge.source);
      const tgtIn = candidateSet.has(edge.target);
      if (srcIn === tgtIn) continue;
      const neighborId = srcIn ? edge.target : edge.source;
      const neighborLock = getComponentEditLock(neighborId);
      if (neighborLock.locked) {
        return (
          neighborLock.reason ||
          'Nie mozna usunac komponentu polaczonego relacja z zablokowanym sasiadem (Lock Edit / Solo Read-Only).'
        );
      }
    }
    for (const comp of model.components) {
      if (candidateSet.has(comp.id)) continue;
      const rawStack = comp.properties.runtime_stack;
      if (!Array.isArray(rawStack)) continue;
      const referencesCandidate = (rawStack as RuntimeStackItem[]).some(
        (item) =>
          item &&
          typeof item === 'object' &&
          item.representation === 'reference' &&
          typeof item.component_ref === 'string' &&
          candidateRefs.has(item.component_ref)
      );
      if (!referencesCandidate) continue;
      const refLock = getComponentEditLock(comp.id);
      if (refLock.locked) {
        return (
          refLock.reason ||
          'Nie mozna usunac komponentu referencjonowanego w stosie technologicznym zablokowanego komponentu (Lock Edit / Solo Read-Only).'
        );
      }
    }
    return null;
  }
  const edge = model.relationships.find((e) => e.id === selection.id);
  if (!edge) return null;
  const srcLock = getComponentEditLock(edge.source);
  if (srcLock.locked) return srcLock.reason;
  const dstLock = getComponentEditLock(edge.target);
  if (dstLock.locked) return dstLock.reason;
  return null;
}

export interface UseModelEditLockParams {
  latestModelRef: MutableRefObject<InfraModel>;
  types: ComponentTypeDef[];
  selection: Selection;
  domainSignature: string;
  analysisResult: {
    report: AnalysisReport;
    model: InfraModel;
    domainSignature: string;
    scopeLabel: string;
  } | null;
  modelVulnMatch: ModelVulnerabilityMatchResponse | null;
}

/**
 * INFRA-7 / VIEW-MS-B: Evaluates view-layer edit locks (Lock Edit & Solo Ghost Read-Only)
 * for any component or currently selected node/edge without bloating App.tsx.
 */
export function useModelEditLock({
  latestModelRef,
  types,
  selection,
  domainSignature,
  analysisResult,
  modelVulnMatch,
}: UseModelEditLockParams): {
  getComponentEditLock: (componentId: string) => EditLockStatus;
  selectedNodeEditLock: EditLockStatus;
} {
  const layerLocks = useWorkspaceStore((s) => s.view.layerLocks);
  const soloLayerKeys = useWorkspaceStore((s) => s.view.soloLayerKeys);
  const soloOthersMode = useWorkspaceStore((s) => s.view.soloOthersMode);
  const multiLayerLockPolicy = useWorkspaceStore((s) => s.view.multiLayerLockPolicy);
  const customMembershipsByUid = useWorkspaceStore((s) => s.view.customMembershipsByUid);
  const builtinLayersRegistry = useWorkspaceStore((s) => s.view.builtinLayersRegistry);

  const getComponentEditLock = useCallback(
    (componentId: string): EditLockStatus => {
      const comp = latestModelRef.current.components.find((c) => c.id === componentId);
      if (!comp) return { locked: false, layers: [], reason: '' };
      const compType = types.find((t) => t.key === comp.type_key && t.version === comp.type_version);
      const v = workspaceStore.getState().view;
      const warningNodeIds = new Set<string>();
      const liveReport = analysisResult?.domainSignature === domainSignature ? analysisResult.report : null;
      if (liveReport) {
        for (const issue of liveReport.compatibility_issues) {
          if (issue.component_id && (issue.severity === 'error' || issue.severity === 'warning')) {
            warningNodeIds.add(issue.component_id);
          }
        }
        for (const prov of liveReport.providers) {
          if ((prov.utilization_pct.cpu_cores ?? 0) > 100 || (prov.utilization_pct.memory_gb ?? 0) > 100) {
            warningNodeIds.add(prov.id);
          }
        }
      }
      const cveNodeIds = new Set<string>();
      if (modelVulnMatch) {
        for (const c of modelVulnMatch.components) {
          if (c.vulnerability_count > 0) cveNodeIds.add(c.component_id);
        }
      }
      const resolved = resolveComponentVisibility(comp, compType, {
        layerVisibility: v.layerVisibility,
        layerOpacity: v.layerOpacity,
        strictExcludeLayers: v.strictExcludeLayers,
        layerLocks: v.layerLocks,
        soloLayerKeys: v.soloLayerKeys,
        soloOthersMode: v.soloOthersMode,
        multiLayerPolicy: v.multiLayerPolicy,
        multiLayerLockPolicy: v.multiLayerLockPolicy,
        globalGhostOpacity: v.globalGhostOpacity,
        elementOpacity: v.elementOpacity,
        dimUnselected: v.dimUnselected,
        selectedComponentIds: new Set<string>(),
        overrideHiddenComponentIds: new Set(v.overrideHiddenComponentIds),
        tempRevealedComponentIds: new Set(v.tempRevealedComponentIds),
        tempRevealedLayerKeys: new Set(v.tempRevealedLayerKeys),
        masterFilter: v.masterFilter,
        warningNodeIds,
        cveNodeIds,
        registry: v.builtinLayersRegistry,
        customMembershipsByUid: v.customMembershipsByUid,
      });
      if (!resolved.locks.edit_locked && !resolved.solo_readonly) {
        return { locked: false, layers: [], reason: '' };
      }
      const lockedSet = new Set<string>();
      for (const ml of resolved.member_layers) {
        if (ml.layer_id && v.layerLocks[ml.layer_id]?.edit) {
          lockedSet.add(ml.layer_id);
        }
        if (v.layerLocks[ml.layer_key]?.edit) {
          lockedSet.add(ml.layer_key);
        }
      }
      const lockedLayers = Array.from(lockedSet);
      const reason = resolved.solo_readonly
        ? `Komponent "${comp.name}" jest tylko do odczytu w trybie Solo (Ghost Read-Only). Zmien tryb Solo lub wylacz Solo, aby go edytowac.`
        : `Edycja komponentu "${comp.name}" jest zablokowana w widoku (Lock Edit: ${lockedLayers.join(', ')}). Odblokuj warstwe w panelu Warstwy lub inspektorze.`;
      return { locked: true, layers: lockedLayers, reason };
    },
    [latestModelRef, types, analysisResult, domainSignature, modelVulnMatch]
  );

  const selectedNodeEditLock = useMemo(() => {
    if (!selection) return { locked: false, layers: [] as string[], reason: '' };
    if (selection.kind === 'node') {
      return getComponentEditLock(selection.id);
    }
    const edge = latestModelRef.current.relationships.find((e) => e.id === selection.id);
    if (!edge) return { locked: false, layers: [] as string[], reason: '' };
    const srcLock = getComponentEditLock(edge.source);
    const dstLock = getComponentEditLock(edge.target);
    if (!srcLock.locked && !dstLock.locked) {
      return { locked: false, layers: [] as string[], reason: '' };
    }
    const layers = Array.from(new Set([...srcLock.layers, ...dstLock.layers]));
    return { locked: true, layers, reason: srcLock.locked ? srcLock.reason : dstLock.reason };
  }, [
    selection,
    domainSignature,
    latestModelRef,
    getComponentEditLock,
    layerLocks,
    soloLayerKeys,
    soloOthersMode,
    multiLayerLockPolicy,
    customMembershipsByUid,
    builtinLayersRegistry,
  ]);

  return { getComponentEditLock, selectedNodeEditLock };
}
