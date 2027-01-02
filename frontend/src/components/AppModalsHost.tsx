import { lazy, Suspense, type MutableRefObject } from 'react';
import { useReactFlow } from '@xyflow/react';
import { DialogModal, type DialogConfig } from './DialogModal';
import { LazyErrorBoundary } from './LazyErrorBoundary';
import type { BlueprintModalRequest } from './AppSecondaryTabsHost';
import type { EditLockStatus } from '../hooks/useModelEditLock';
import { generateUuid } from '../utils/uuid';
import type {
  AiUiContextKey,
  AnalysisReport,
  BlueprintEditorTab,
  ComponentTypeDef,
  EventExplorerPreset,
  ImpactResult,
  InfraModel,
  LogicalBlueprint,
  ModelVulnerabilityMatchResponse,
  NamedEntity,
  RelationshipTypeDef,
  RuntimeStackItem,
  Selection,
  SnapshotSummary,
  TemplateSummary,
  TwinEntity,
  WorkspaceTab,
} from '../types/infratwin';

const SettingsModal = lazy(() =>
  import('./SettingsModal').then((m) => ({ default: m.SettingsModal }))
);
const AiAssistantPanel = lazy(() =>
  import('./AiAssistantPanel').then((m) => ({ default: m.AiAssistantPanel }))
);
const AnalysisModal = lazy(() =>
  import('./AnalysisModal').then((m) => ({ default: m.AnalysisModal }))
);
const ComponentBlueprintModal = lazy(() =>
  import('./ComponentBlueprintModal').then((m) => ({ default: m.ComponentBlueprintModal }))
);
const DiffModal = lazy(() =>
  import('./DiffModal').then((m) => ({ default: m.DiffModal }))
);
const GraphExplorerModal = lazy(() =>
  import('./GraphExplorerModal').then((m) => ({ default: m.GraphExplorerModal }))
);
const IacModal = lazy(() =>
  import('./IacModal').then((m) => ({ default: m.IacModal }))
);
const PlatformSecurityModal = lazy(() =>
  import('./PlatformSecurityModal').then((m) => ({ default: m.PlatformSecurityModal }))
);
const TemplatesModal = lazy(() =>
  import('./TemplatesModal').then((m) => ({ default: m.TemplatesModal }))
);

function mergeImportedInfraModel(cur: InfraModel, imported: InfraModel): InfraModel {
  const usedIds = new Set(cur.components.map((c) => c.id));
  const usedUids = new Set(
    cur.components.map((c) => c.component_uid).filter((u): u is string => typeof u === 'string' && u.length > 0)
  );
  const usedRootNames = new Set(cur.components.filter((c) => !c.parent_id).map((c) => c.name));
  const idMap = new Map<string, string>();
  const uidMap = new Map<string, string>();
  const maxX = cur.components.filter((c) => !c.parent_id).reduce((acc, c) => Math.max(acc, c.layout.x), 0);
  const offsetX = cur.components.length > 0 ? maxX + 320 : 0;

  for (const c of imported.components) {
    let nid = c.id;
    while (usedIds.has(nid)) nid = `${c.id}-${generateUuid().slice(0, 6)}`;
    usedIds.add(nid);
    idMap.set(c.id, nid);
    if (c.component_uid) {
      let nuid = c.component_uid;
      while (usedUids.has(nuid)) nuid = generateUuid();
      usedUids.add(nuid);
      uidMap.set(c.component_uid, nuid);
    }
  }

  const addedNodes = imported.components.map((c) => {
    const nid = idMap.get(c.id)!;
    const nuid = c.component_uid ? uidMap.get(c.component_uid) ?? c.component_uid : undefined;
    const mappedParent = c.parent_id ? idMap.get(c.parent_id) ?? c.parent_id : null;
    const source = c.properties.discovery_source;
    const mappedScope =
      source &&
      typeof source === 'object' &&
      'scope_id' in source &&
      typeof source.scope_id === 'string'
        ? idMap.get(source.scope_id)
        : undefined;
    let nm = c.name;
    if (!mappedParent) {
      let idx = 2;
      while (usedRootNames.has(nm)) {
        nm = `${c.name}-${idx++}`;
      }
      usedRootNames.add(nm);
    }
    const rawStack = c.properties.runtime_stack;
    const remappedStack = Array.isArray(rawStack)
      ? (rawStack as RuntimeStackItem[]).map((item) => {
          if (
            item &&
            typeof item === 'object' &&
            item.representation === 'reference' &&
            typeof item.component_ref === 'string'
          ) {
            const mappedRef = idMap.get(item.component_ref) ?? uidMap.get(item.component_ref);
            const mappedRefUid =
              typeof item.component_ref_uid === 'string'
                ? uidMap.get(item.component_ref_uid) ?? item.component_ref_uid
                : item.component_ref_uid;
            if (
              (mappedRef && mappedRef !== item.component_ref) ||
              mappedRefUid !== item.component_ref_uid
            ) {
              return {
                ...item,
                component_ref: mappedRef ?? item.component_ref,
                component_ref_uid: mappedRefUid ?? null,
              };
            }
          }
          return item;
        })
      : undefined;
    const nextProps = {
      ...c.properties,
      ...(mappedScope && typeof source === 'object'
        ? { discovery_source: { ...source, scope_id: mappedScope } }
        : {}),
      ...(remappedStack ? { runtime_stack: remappedStack } : {}),
    };
    return {
      ...c,
      id: nid,
      ...(nuid !== undefined ? { component_uid: nuid } : {}),
      name: nm,
      parent_id: mappedParent,
      properties: nextProps,
      layout: mappedParent ? c.layout : { x: c.layout.x + offsetX, y: c.layout.y },
    };
  });

  const addedEdges = imported.relationships.map((e) => ({
    ...e,
    id: `${e.id}-${generateUuid().slice(0, 6)}`,
    source: idMap.get(e.source) ?? e.source,
    target: idMap.get(e.target) ?? e.target,
  }));

  return {
    ...cur,
    components: [...cur.components, ...addedNodes],
    relationships: [...cur.relationships, ...addedEdges],
  };
}

export interface AppModalsHostProps {
  pid: string;
  tid: string;
  revision: number;
  dirty: boolean;
  busy: boolean;
  activeTab: WorkspaceTab;
  groupByHost: boolean;
  lastMenuHighlight: 'group_by_host' | null;
  currentModelScope: string;
  isGlobalAdmin: boolean;
  projects: NamedEntity[];
  twins: TwinEntity[];
  snapshots: SnapshotSummary[];
  templates: TemplateSummary[];
  model: InfraModel;
  types: ComponentTypeDef[];
  rtypes: RelationshipTypeDef[];
  selection: Selection;
  modelVulnMatch: ModelVulnerabilityMatchResponse | null;
  analysisResult: {
    report: AnalysisReport;
    model: InfraModel;
    domainSignature: string;
    scopeLabel: string;
  } | null;
  analysisOpen: boolean;
  diffOpen: boolean;
  templatesOpen: boolean;
  templatesInitialTab?: 'all' | 'reference' | 'case_studies';
  templatesInitialCaseId?: string | null;
  graphExplorerOpen: boolean;
  iacOpen: boolean;
  aiOpen: boolean;
  accessModalOpen: boolean;
  settingsOpen: boolean;
  blueprintModal: BlueprintModalRequest | null;
  activeBpTab: BlueprintEditorTab;
  activeBpGroup: string;
  aiSyncVersion: number;
  dialog: DialogConfig | null;
  liveBpDraftRef: MutableRefObject<{ componentId: string; bp: LogicalBlueprint } | null>;
  getComponentEditLock: (componentId: string) => EditLockStatus;
  onCloseAnalysis: () => void;
  onCloseDiff: () => void;
  onCloseTemplates: () => void;
  onCloseGraphExplorer: () => void;
  onCloseIac: () => void;
  onCloseAi: () => void;
  onOpenAi: () => void;
  onCloseAccessModal: () => void;
  onOpenAccessModal: () => void;
  onCloseSettings: () => void;
  onCloseDialog: () => void;
  onSetBlueprintModal: (
    next:
      | BlueprintModalRequest
      | null
      | ((cur: BlueprintModalRequest | null) => BlueprintModalRequest | null)
  ) => void;
  onSetActiveBpTab: (tab: BlueprintEditorTab) => void;
  onSetActiveBpGroup: (grp: string) => void;
  onIncrementObservationVersion: () => void;
  onIncrementAiSyncVersion: () => void;
  onSetSelection: (sel: Selection) => void;
  onSetActiveImpact: (imp: ImpactResult | null) => void;
  onSetNotice: (msg: string) => void;
  onSetError: (msg: string) => void;
  onMutateModel: (fn: (m: InfraModel) => InfraModel) => void;
  onInspectModelResource: (componentId: string, fieldKey?: string, profile?: string) => void;
  onFocusComponentInEditor: (componentId: string, fieldKey?: string, profile?: string) => void;
  onLoadTemplate: (key: string) => void;
  onLoadTemplateAndSimulate?: (key: string) => void;
  onOpenEventExplorer: (preset: EventExplorerPreset) => void;
  onAuthChanged: () => void;
}

/**
 * INFRA-7: Lazy-loaded modal dialogs & AI assistant host extracted from App.tsx.
 * Each modal mounts only while open, keeping initial mount & bundle footprint minimal.
 */
export function AppModalsHost({
  pid,
  tid,
  revision,
  dirty,
  busy,
  activeTab,
  groupByHost,
  lastMenuHighlight,
  currentModelScope,
  isGlobalAdmin,
  projects,
  twins,
  snapshots,
  templates,
  model,
  types,
  rtypes,
  selection,
  modelVulnMatch,
  analysisResult,
  analysisOpen,
  diffOpen,
  templatesOpen,
  templatesInitialTab = 'all',
  templatesInitialCaseId = null,
  graphExplorerOpen,
  iacOpen,
  aiOpen,
  accessModalOpen,
  settingsOpen,
  blueprintModal,
  activeBpTab,
  activeBpGroup,
  aiSyncVersion,
  dialog,
  liveBpDraftRef,
  getComponentEditLock,
  onCloseAnalysis,
  onCloseDiff,
  onCloseTemplates,
  onCloseGraphExplorer,
  onCloseIac,
  onCloseAi,
  onOpenAi,
  onCloseAccessModal,
  onOpenAccessModal,
  onCloseSettings,
  onCloseDialog,
  onSetBlueprintModal,
  onSetActiveBpTab,
  onSetActiveBpGroup,
  onIncrementObservationVersion,
  onIncrementAiSyncVersion,
  onSetSelection,
  onSetActiveImpact,
  onSetNotice,
  onSetError,
  onMutateModel,
  onInspectModelResource,
  onFocusComponentInEditor,
  onLoadTemplate,
  onLoadTemplateAndSimulate,
  onOpenEventExplorer,
  onAuthChanged,
}: AppModalsHostProps) {
  const flow = useReactFlow();
  const modalResetKey = `${Number(analysisOpen)}-${Number(diffOpen)}-${Number(templatesOpen)}-${Number(graphExplorerOpen)}-${Number(iacOpen)}-${Number(aiOpen)}-${Number(accessModalOpen)}-${Number(settingsOpen)}-${blueprintModal?.componentId ?? ''}`;

  return (
    <LazyErrorBoundary resetKey={modalResetKey}>
      {analysisOpen && (
        <Suspense fallback={null}>
          <AnalysisModal
            report={analysisResult?.report ?? null}
            model={analysisResult?.model ?? model}
            scopeLabel={analysisResult?.scopeLabel ?? ''}
            types={types}
            onClose={onCloseAnalysis}
            onFocusComponent={onInspectModelResource}
          />
        </Suspense>
      )}

      {diffOpen && (
        <Suspense fallback={null}>
          <DiffModal
            open={diffOpen}
            currentProjectId={pid}
            currentTwinId={tid}
            currentModel={model}
            twins={twins}
            snapshots={snapshots}
            onClose={onCloseDiff}
          />
        </Suspense>
      )}

      {templatesOpen && (
        <Suspense fallback={null}>
          <TemplatesModal
            open={templatesOpen}
            templates={templates}
            busy={busy}
            initialTab={templatesInitialTab}
            initialCaseId={templatesInitialCaseId}
            onClose={onCloseTemplates}
            onSelectTemplate={onLoadTemplate}
            onLoadAndOpenFailureSim={onLoadTemplateAndSimulate}
          />
        </Suspense>
      )}

      {graphExplorerOpen && (
        <Suspense fallback={null}>
          <GraphExplorerModal
            key={tid}
            open={graphExplorerOpen}
            twinId={tid}
            scopeLabel={currentModelScope}
            savedRevision={revision}
            dirty={dirty}
            onClose={onCloseGraphExplorer}
            onApplyImpactToCanvas={(imp) => {
              onSetActiveImpact(imp);
              onFocusComponentInEditor(imp.component_id);
            }}
          />
        </Suspense>
      )}

      {!!blueprintModal && (
        <Suspense fallback={null}>
          <ComponentBlueprintModal
            open={!!blueprintModal}
            projectId={pid || undefined}
            initialTab={blueprintModal.tab ?? 'stack'}
            importOnly={blueprintModal.importOnly}
            importSource={blueprintModal.importSource}
            observationTwinId={blueprintModal.readObservation ? tid : undefined}
            focusChildId={blueprintModal.focusChildId}
            focusChildField={blueprintModal.focusChildField}
            node={model.components.find((c) => c.id === blueprintModal.componentId) ?? null}
            nodeType={(() => {
              const n = model.components.find((c) => c.id === blueprintModal.componentId);
              return n
                ? types.find((t) => t.key === n.type_key && t.version === n.type_version)
                : undefined;
            })()}
            model={model}
            allTypes={types}
            relationshipTypes={rtypes}
            vulnMatch={modelVulnMatch}
            externalSyncVersion={aiSyncVersion}
            onTabChange={onSetActiveBpTab}
            onGroupChange={onSetActiveBpGroup}
            onBlueprintSnapshot={(cid, draftBp) => {
              liveBpDraftRef.current = { componentId: cid, bp: draftBp };
            }}
            onOpenAi={onOpenAi}
            onSwitchBlueprint={(targetCid) => onSetBlueprintModal({ componentId: targetCid, tab: 'logical' })}
            onApplyInventory={(nextModel, count) => {
              onMutateModel(() => nextModel);
              onSetNotice(`Zastosowano zmiany (${count}). Kliknij „Zapisz”, aby zapisać model.`);
            }}
            onObservationSaved={(scopeId) => {
              onSetBlueprintModal((current) =>
                current?.readObservation && current.componentId === scopeId ? null : current
              );
              onIncrementObservationVersion();
            }}
            onClose={() => {
              liveBpDraftRef.current = null;
              onSetBlueprintModal(null);
            }}
            onSave={(
              componentId,
              nextStack: RuntimeStackItem[],
              nextBlueprint: LogicalBlueprint,
              extraProps,
              nextHierarchicalModel
            ) => {
              const lock = getComponentEditLock(componentId);
              if (lock.locked) {
                onSetError(lock.reason);
                return;
              }
              onMutateModel((m) => {
                const base = nextHierarchicalModel ?? m;
                return {
                  ...base,
                  components: base.components.map((c) =>
                    c.id === componentId
                      ? {
                          ...c,
                          properties: {
                            ...c.properties,
                            ...(extraProps ?? {}),
                            runtime_stack: nextStack,
                            logical_blueprint: nextBlueprint,
                          },
                        }
                      : c
                  ),
                };
              });
              onSetNotice('Zapisano Blueprint, zasoby wewnętrzne, Stos technologiczny oraz ustawienia IaC.');
            }}
          />
        </Suspense>
      )}

      {iacOpen && (
        <Suspense fallback={null}>
          <IacModal
            open={iacOpen}
            hasTwin={!!tid}
            projectId={pid || undefined}
            model={model}
            onClose={onCloseIac}
            onApplyImportedModel={(imported, mode, summaryText) => {
              if (mode === 'replace') {
                onMutateModel(() => imported);
              } else {
                onMutateModel((cur) => mergeImportedInfraModel(cur, imported));
              }
              onSetSelection(null);
              onSetNotice(`${summaryText} Kliknij „Zapisz”, aby utrwalić zmiany.`);
            }}
          />
        </Suspense>
      )}

      {aiOpen && (() => {
        const aiUiContext: AiUiContextKey = blueprintModal
          ? (`bp_${activeBpTab}` as AiUiContextKey)
          : iacOpen
            ? 'iac'
            : templatesOpen
              ? 'templates'
              : analysisOpen
                ? 'analysis'
                : diffOpen
                  ? 'diff'
                  : graphExplorerOpen
                    ? 'graph_explorer'
                    : activeTab !== 'editor' && activeTab !== 'playground'
                      ? activeTab
                      : lastMenuHighlight === 'group_by_host' && groupByHost
                        ? 'group_by_host'
                        : 'editor';

        const aiTargetNode = blueprintModal
          ? model.components.find((c) => c.id === blueprintModal.componentId) ?? null
          : selection?.kind === 'node'
            ? model.components.find((c) => c.id === selection.id) ?? null
            : null;
        const aiTargetCategory = aiTargetNode
          ? types.find((t) => t.key === aiTargetNode.type_key && t.version === aiTargetNode.type_version)
              ?.category
          : undefined;

        const modelForAi: InfraModel =
          blueprintModal && liveBpDraftRef.current?.componentId === blueprintModal.componentId
            ? {
                ...model,
                components: model.components.map((c) =>
                  c.id === blueprintModal.componentId
                    ? {
                        ...c,
                        properties: {
                          ...c.properties,
                          logical_blueprint: liveBpDraftRef.current!.bp,
                        },
                      }
                    : c
                ),
              }
            : model;

        return (
          <Suspense fallback={null}>
            <AiAssistantPanel
              key={`assistant-${tid}`}
              open={aiOpen}
              hasTwin={!!tid}
              model={modelForAi}
              uiContext={aiUiContext}
              selectedComponent={aiTargetNode}
              selectedComponentCategory={aiTargetCategory}
              activeBlueprintGroup={blueprintModal ? activeBpGroup : undefined}
              onClose={onCloseAi}
              onApplyModel={(nextModel, summary) => {
                onMutateModel(() => nextModel);
                onIncrementAiSyncVersion();
                onSetNotice(summary);
                if (!blueprintModal) {
                  setTimeout(() => flow.fitView({ padding: 0.18 }), 120);
                }
              }}
            />
          </Suspense>
        );
      })()}

      {accessModalOpen && (
        <Suspense fallback={null}>
          <PlatformSecurityModal
            open={accessModalOpen}
            projects={projects}
            activeProjectId={pid}
            onClose={onCloseAccessModal}
            onOpenEventExplorer={onOpenEventExplorer}
            onAuthChanged={onAuthChanged}
          />
        </Suspense>
      )}

      {settingsOpen && (
        <Suspense fallback={null}>
          <SettingsModal
            open={settingsOpen}
            projectId={pid}
            isAdmin={isGlobalAdmin}
            onClose={onCloseSettings}
            onOpenSecurityModal={onOpenAccessModal}
          />
        </Suspense>
      )}

      <DialogModal dialog={dialog} onClose={onCloseDialog} />
    </LazyErrorBoundary>
  );
}
