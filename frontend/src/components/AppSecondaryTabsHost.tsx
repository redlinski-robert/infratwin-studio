import { lazy, Suspense, type MutableRefObject } from 'react';
import { api } from '../api/client';
import { useI18n } from '../i18n';
import { LazyErrorBoundary } from './LazyErrorBoundary';
import {
  buildSimulationCacheKey,
  computeDomainSignature,
  workspaceStore,
} from '../state/workspaceStore';
import type {
  BlueprintEditorTab,
  ComponentNode,
  ComponentTypeDef,
  EventExplorerPreset,
  FailureSimPreset,
  InfraModel,
  ModelVulnerabilityMatchResponse,
  NamedEntity,
  RelationshipTypeDef,
  Selection,
  SnapshotSummary,
  TwinEntity,
  WorkspaceTab,
} from '../types/infratwin';
import type { InventoryImportSource } from '../utils/inventoryImport';
import {
  adaptAttackResultToContract,
  adaptFailureResultToContract,
} from '../utils/simulationContract';

const InventoryTab = lazy(() =>
  import('./InventoryTab').then((m) => ({ default: m.InventoryTab }))
);
const SecurityCenterTab = lazy(() =>
  import('./SecurityCenterTab').then((m) => ({ default: m.SecurityCenterTab }))
);
const VulnerabilitiesTab = lazy(() =>
  import('./VulnerabilitiesTab').then((m) => ({ default: m.VulnerabilitiesTab }))
);
const MisconfigurationsTab = lazy(() =>
  import('./MisconfigurationsTab').then((m) => ({ default: m.MisconfigurationsTab }))
);
const AttackSimulatorTab = lazy(() =>
  import('./AttackSimulatorTab').then((m) => ({ default: m.AttackSimulatorTab }))
);
const FailureSimulatorTab = lazy(() =>
  import('./FailureSimulatorTab').then((m) => ({ default: m.FailureSimulatorTab }))
);
const SimulationPlaygroundWorkspace = lazy(() =>
  import('../features/playground/SimulationPlaygroundWorkspace').then((m) => ({
    default: m.SimulationPlaygroundWorkspace,
  }))
);
const EventExplorerTab = lazy(() =>
  import('./EventExplorerTab').then((m) => ({ default: m.EventExplorerTab }))
);
const ManualsTab = lazy(() =>
  import('./ManualsTab').then((m) => ({ default: m.ManualsTab }))
);

export interface PendingEventTarget {
  kind: 'component' | 'snapshot';
  projectId: string;
  componentId?: string;
  snapshotId?: string;
}

export interface BlueprintModalRequest {
  componentId: string;
  tab: BlueprintEditorTab;
  importOnly?: boolean;
  importSource?: InventoryImportSource;
  readObservation?: boolean;
  focusChildId?: string;
  focusChildField?: string;
}

export interface AppSecondaryTabsHostProps {
  activeTab: WorkspaceTab;
  pid: string;
  tid: string;
  revision: number;
  dirty: boolean;
  busy: boolean;
  observationVersion: number;
  projects: NamedEntity[];
  twins: TwinEntity[];
  snapshots: SnapshotSummary[];
  model: InfraModel;
  types: ComponentTypeDef[];
  rtypes?: RelationshipTypeDef[];
  modelVulnMatch: ModelVulnerabilityMatchResponse | null;
  attackPreset: { cveId?: string; entryId?: string } | null;
  failurePreset?: FailureSimPreset | null;
  eventExplorerPreset: EventExplorerPreset | null;
  latestTidRef: MutableRefObject<string>;
  latestModelRef: MutableRefObject<InfraModel>;
  simCacheKeyRef: MutableRefObject<string>;
  onSetActiveTab: (tab: WorkspaceTab) => void;
  onSetSelection: (sel: Selection) => void;
  onSetAiOpen: (open: boolean) => void;
  onSetBlueprintModal: (req: BlueprintModalRequest | null) => void;
  onSetAttackPreset: (preset: { cveId?: string; entryId?: string } | null) => void;
  onSetNotice: (msg: string) => void;
  onSetTypes: (types: ComponentTypeDef[]) => void;
  onFail: (err: unknown) => void;
  onMutateModel: (fn: (m: InfraModel) => InfraModel) => void;
  onSaveModel: () => Promise<void>;
  onRefreshModelVulnMatch: () => Promise<void>;
  onFocusComponentInEditor: (componentId: string, fieldKey?: string, profile?: string) => void;
  onInspectModelResource: (componentId: string, fieldKey?: string, profile?: string) => void;
  onSelectProject: (
    id: string,
    nextPendingTarget?:
      | { kind: 'component'; projectId: string; componentId: string }
      | { kind: 'snapshot'; projectId: string; snapshotId: string }
      | null,
    options?: { openEditor?: boolean }
  ) => void;
  onGuardUnsaved: (action: () => void) => void;
  onLoadSnapshotIntoEditor: (twinId: string, snapshotId: string) => void;
}

/**
 * INFRA-7: Lazy-loaded secondary workspace tabs container extracted from App.tsx.
 * Each tab mounts strictly on demand inside its own Suspense boundary.
 */
export function AppSecondaryTabsHost({
  activeTab,
  pid,
  tid,
  revision,
  dirty,
  busy,
  observationVersion,
  projects,
  twins,
  snapshots,
  model,
  types,
  rtypes = [],
  modelVulnMatch,
  attackPreset,
  failurePreset,
  eventExplorerPreset,
  latestTidRef,
  latestModelRef,
  simCacheKeyRef,
  onSetActiveTab,
  onSetSelection,
  onSetAiOpen,
  onSetBlueprintModal,
  onSetAttackPreset,
  onSetNotice,
  onSetTypes,
  onFail,
  onMutateModel,
  onSaveModel,
  onRefreshModelVulnMatch,
  onFocusComponentInEditor,
  onInspectModelResource,
  onSelectProject,
  onGuardUnsaved,
  onLoadSnapshotIntoEditor,
}: AppSecondaryTabsHostProps) {
  const { t } = useI18n();
  const loadingFallback = <div className="tab-loading-fallback">{t('common.loading')}</div>;

  return (
    <LazyErrorBoundary resetKey={activeTab}>
      {activeTab === 'inventory' && (
        <Suspense fallback={loadingFallback}>
          <InventoryTab
            key={`inventory-${tid}`}
            twinId={tid}
            revision={revision}
            captureVersion={observationVersion}
            model={model}
            types={types}
            busy={busy}
            onOpenArchitecture={() => onSetActiveTab('editor')}
            onInspect={onInspectModelResource}
            onImport={({ component, source }: { component: ComponentNode; source: InventoryImportSource }) => {
              onSetAiOpen(false);
              onSetBlueprintModal({
                componentId: component.id,
                tab: 'sync',
                importOnly: true,
                importSource: source,
              });
            }}
            onCapture={(componentId) => {
              onSetAiOpen(false);
              onSetBlueprintModal({
                componentId,
                tab: 'sync',
                importOnly: true,
                readObservation: true,
              });
            }}
          />
        </Suspense>
      )}

      {activeTab === 'security_center' && (
        <Suspense fallback={loadingFallback}>
          <SecurityCenterTab
            hasTwin={!!tid}
            twinId={tid}
            twinName={twins.find((t) => t.id === tid)?.name ?? ''}
            revision={revision}
            dirty={dirty}
            model={model}
            snapshots={snapshots}
            onSaveModel={onSaveModel}
            onFocusComponent={onFocusComponentInEditor}
            onAssessmentLoaded={(det) => {
              if (simCacheKeyRef.current) {
                workspaceStore.putSimulationCache(simCacheKeyRef.current, { securityAssessment: det });
              }
            }}
          />
        </Suspense>
      )}

      {activeTab === 'vulnerabilities' && (
        <Suspense fallback={loadingFallback}>
          <VulnerabilitiesTab
            hasTwin={!!tid}
            model={model}
            modelMatch={modelVulnMatch}
            onRefreshModelMatch={onRefreshModelVulnMatch}
            onFocusComponent={onFocusComponentInEditor}
            onLaunchAttackWithCve={(cveId, componentId) => {
              onSetAttackPreset({ cveId, entryId: componentId });
              onSetActiveTab('attack');
            }}
          />
        </Suspense>
      )}

      {activeTab === 'misconfigurations' && (
        <Suspense fallback={loadingFallback}>
          <MisconfigurationsTab
            hasTwin={!!tid}
            model={model}
            types={types}
            modelMatch={modelVulnMatch}
            onRefreshModelMatch={onRefreshModelVulnMatch}
            onFocusComponent={onFocusComponentInEditor}
            onOpenComponentMisconfigs={(componentId) => {
              onSetActiveTab('editor');
              onSetSelection({ kind: 'node', id: componentId });
              onSetBlueprintModal({ componentId, tab: 'misconfigs' });
            }}
            onToggleMisconfigOnComponents={(componentIds, code, enable) => {
              const idSet = new Set(componentIds);
              onMutateModel((m) => ({
                ...m,
                components: m.components.map((c) => {
                  if (!idSet.has(c.id)) return c;
                  const cur = Array.isArray(c.properties.active_misconfigs)
                    ? (c.properties.active_misconfigs as string[])
                    : [];
                  const next = enable
                    ? cur.includes(code)
                      ? cur
                      : [...cur, code]
                    : cur.filter((x) => x !== code);
                  return {
                    ...c,
                    properties: {
                      ...c.properties,
                      active_misconfigs: next,
                    },
                  };
                }),
              }));
              onSetNotice(
                enable
                  ? `Włączono błąd ${code} na ${componentIds.length} komponencie(ach) w modelu.`
                  : `Wyłączono błąd ${code} na ${componentIds.length} komponencie(ach) w modelu.`
              );
            }}
            onLaunchAttackOnComponent={(componentId) => {
              onSetAttackPreset({ entryId: componentId });
              onSetActiveTab('attack');
            }}
          />
        </Suspense>
      )}

      {activeTab === 'attack' && (
        <Suspense fallback={loadingFallback}>
          <AttackSimulatorTab
            hasTwin={!!tid}
            projectId={pid}
            twinId={tid}
            revision={revision}
            model={model}
            types={types}
            modelMatch={modelVulnMatch}
            preselectedCve={attackPreset?.cveId}
            preselectedEntry={attackPreset?.entryId}
            onFocusComponent={(componentId) => {
              onSetActiveTab('editor');
              onInspectModelResource(componentId);
            }}
            onSelectAttackPath={(pathId) => {
              if (simCacheKeyRef.current) {
                workspaceStore.putSimulationCache(simCacheKeyRef.current, { selectedAttackPathId: pathId });
              }
            }}
            onResultReady={(res, meta) => {
              if (!meta.twinId || meta.twinId !== latestTidRef.current) return;
              const evaluatedSig = computeDomainSignature(meta.model);
              const currentSig = computeDomainSignature(latestModelRef.current);
              const startCacheKey = buildSimulationCacheKey(meta.twinId, meta.revision, evaluatedSig);
              if (evaluatedSig === currentSig && startCacheKey === simCacheKeyRef.current) {
                workspaceStore.putSimulationCache(startCacheKey, { attackResult: res });
              }
              workspaceStore.recordSimulationVisualization(
                meta.twinId,
                adaptAttackResultToContract(meta.model, meta.twinId, meta.revision, evaluatedSig, res)
              );
            }}
          />
        </Suspense>
      )}

      {activeTab === 'failure' && (
        <Suspense fallback={loadingFallback}>
          <FailureSimulatorTab
            hasTwin={!!tid}
            projectId={pid}
            twinId={tid}
            revision={revision}
            model={model}
            types={types}
            preset={failurePreset}
            onFocusComponent={onFocusComponentInEditor}
            onResultReady={(res, meta) => {
              if (!meta.twinId || meta.twinId !== latestTidRef.current) return;
              const evaluatedSig = computeDomainSignature(meta.model);
              const currentSig = computeDomainSignature(latestModelRef.current);
              const startCacheKey = buildSimulationCacheKey(meta.twinId, meta.revision, evaluatedSig);
              if (evaluatedSig === currentSig && startCacheKey === simCacheKeyRef.current) {
                workspaceStore.putSimulationCache(startCacheKey, { failureResult: res });
              }
              workspaceStore.recordSimulationVisualization(
                meta.twinId,
                adaptFailureResultToContract(meta.model, meta.twinId, meta.revision, evaluatedSig, res)
              );
            }}
          />
        </Suspense>
      )}

      {activeTab === 'playground' && (
        <Suspense fallback={loadingFallback}>
          <SimulationPlaygroundWorkspace
            activeModel={model}
            types={types}
            rtypes={rtypes}
            projectId={pid}
            twinId={tid}
            onSwitchToMainEditor={() => onSetActiveTab('editor')}
          />
        </Suspense>
      )}

      {activeTab === 'events' && (
        <Suspense fallback={loadingFallback}>
          <EventExplorerTab
            projects={projects}
            activeProjectId={pid}
            components={model.components}
            snapshots={snapshots}
            preset={eventExplorerPreset}
            onSelectProject={(targetPid) => {
              if (targetPid && targetPid !== pid) {
                onSelectProject(targetPid, null, { openEditor: true });
                return;
              }
              onSetActiveTab('editor');
            }}
            onFocusComponent={(componentId, targetPid) => {
              if (targetPid && targetPid !== pid) {
                onSelectProject(
                  targetPid,
                  {
                    kind: 'component',
                    projectId: targetPid,
                    componentId,
                  },
                  { openEditor: true }
                );
                return;
              }
              onSetActiveTab('editor');
              if (!tid) {
                onSetNotice(`Brak zaladowanego modelu - wybierz wariant, aby zlokalizowac komponent ${componentId}.`);
                return;
              }
              if (!model.components.some((c) => c.id === componentId)) {
                onSetNotice(`Komponent ${componentId} nie istnieje w biezacym wariancie modelu.`);
                return;
              }
              onInspectModelResource(componentId);
            }}
            onLoadSnapshot={(snapshotId, targetPid) => {
              if (targetPid && targetPid !== pid) {
                onSelectProject(
                  targetPid,
                  {
                    kind: 'snapshot',
                    projectId: targetPid,
                    snapshotId,
                  },
                  { openEditor: true }
                );
                return;
              }
              if (!tid) {
                onSetActiveTab('editor');
                onSetNotice(`Brak zaladowanego modelu - wybierz wariant, aby wczytac snapshot ${snapshotId.slice(0, 8)}.`);
                return;
              }
              onGuardUnsaved(() => {
                onLoadSnapshotIntoEditor(tid, snapshotId);
              });
            }}
          />
        </Suspense>
      )}

      {activeTab === 'manuals' && (
        <Suspense fallback={loadingFallback}>
          <ManualsTab
            onManualsChanged={() => {
              void api.listComponentTypes().then(onSetTypes).catch(onFail);
            }}
          />
        </Suspense>
      )}
    </LazyErrorBoundary>
  );
}
