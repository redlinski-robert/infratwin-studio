import { Fragment, useEffect, useMemo, useRef, useState, type CSSProperties, type ReactNode } from 'react';
import {
  AlertTriangle,
  ArrowDown,
  ArrowUp,
  Camera,
  ChevronDown,
  ChevronRight,
  Code2,
  Copy,
  Cpu,
  Crosshair,
  GitBranch,
  Lock,
  PanelRightClose,
  Pin,
  PinOff,
  Plus,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  Sparkles,
  Trash2,
  Wand2,
  Workflow,
  X,
} from 'lucide-react';
import type {
  BlueprintEditorTab,
  ComponentDependencyGroupProp,
  ComponentNode,
  ComponentPropValue,
  ComponentTypeDef,
  ComponentVersionSpec,
  CustomPortConfig,
  DependencyGroupHighlightScope,
  EdgePropValue,
  EventExplorerPreset,
  ImpactResult,
  InfraModel,
  JsonSchema,
  LogicalBlueprint,
  ModelVulnerabilityMatchResponse,
  PropValue,
  RelationshipEdge,
  RelationshipFunctionItem,
  RelationshipTypeDef,
  RuntimeStackItem,
  Selection,
  SnapshotSummary,
} from '../types/infratwin';
import {
  EDGE_STYLES,
  ENUM_LABELS,
  PROFILE_META,
  ROLE_LABELS,
  formatCvss,
  formatPln,
} from '../utils/format';
import { useWorkspaceStore } from '../state/workspaceStore';
import { resolvePrimaryBuiltinLayer } from '../utils/builtinLayers';
import {
  extractCustomPorts,
  getComponentPorts,
  getPortCapability,
  type PortPreset,
} from '../utils/ports';
import { getComponentIacProfile } from '../utils/componentIacProfile';
import { ComponentBehavioralBindingsPanel } from './ComponentBehavioralBindingsPanel';
import { ComponentEventsPanel } from './ComponentEventsPanel';
import { DependencyGroupBuilder } from './DependencyGroupBuilder';
import { ManualLinkControl } from './ManualLinkControl';
import { PropagationProfileEditor } from './PropagationProfileEditor';
import { RelationshipPropagationEditor } from './RelationshipPropagationEditor';
import { useI18n, type I18nKey } from '../i18n';
import '../styles/workspace-chrome.css';
import {
  NON_PROPAGATING_REL_TYPES,
  collectComponentDependencyGroups,
} from '../utils/dependencyGroups';
import {
  REL_FUNC_CATEGORY_META,
  RELATIONSHIP_FUNCTION_CATALOG,
  getCompatibleFunctions,
  instantiateRelFunction,
  suggestEdgeDefaults,
} from '../utils/relationshipFunctions';

const PROFILE_LABELS: Record<string, I18nKey> = {
  identity: 'inspector.profile.identity',
  resource: 'inspector.profile.resource',
  configuration: 'inspector.profile.configuration',
  workload: 'inspector.profile.workload',
  network: 'inspector.profile.network',
  availability: 'inspector.profile.availability',
  security: 'inspector.profile.security',
  risk: 'inspector.profile.risk',
  economic: 'inspector.profile.economic',
  lifecycle: 'inspector.profile.lifecycle',
  business: 'inspector.profile.business',
  other: 'inspector.profile.other',
};

const COMPONENT_PROPAGATION_DEDICATED_KEYS = new Set<string>([
  'degradation_threshold',
  'failure_threshold',
  'failure_domain',
  'quorum_size',
  'min_healthy_targets',
]);

const EDGE_PROPAGATION_DEDICATED_KEYS = new Set<string>([
  'dependency_weight',
  'dependency_group',
  'dependency_operator',
  'minimum_required',
  'replication_lag_ms',
  'max_rpo_ms',
  'replication_state',
]);

function DynamicFields<T extends Record<string, ComponentPropValue | EdgePropValue>>({
  schema,
  values,
  onChange,
  focusField,
  excludeKeys,
}: {
  schema: JsonSchema;
  values: T;
  onChange: (next: T) => void;
  focusField?: { fieldKey?: string; profile?: string; nonce: number } | null;
  excludeKeys?: ReadonlySet<string>;
}) {
  const { t } = useI18n();
  const [collapsedProfiles, setCollapsedProfiles] = useState<Record<string, boolean>>({});
  const [highlightedKey, setHighlightedKey] = useState<string | null>(null);
  const rootRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!focusField) return;
    const fKey = focusField.fieldKey;
    const profFromSchema = fKey ? schema.properties[fKey]?.['x-profile'] || 'other' : undefined;
    const targetProfile = focusField.profile || profFromSchema;
    if (targetProfile) {
      setCollapsedProfiles((prev) => ({ ...prev, [targetProfile]: false }));
    }
    if (fKey) {
      setHighlightedKey(fKey);
      const scrollTimer = setTimeout(() => {
        const el = rootRef.current?.querySelector<HTMLElement>(`[data-field-key="${fKey}"]`);
        if (el) {
          el.scrollIntoView?.({ behavior: 'smooth', block: 'center' });
          const input = el.querySelector<HTMLElement>('input, select');
          input?.focus();
        }
      }, 60);
      const clearTimer = setTimeout(() => setHighlightedKey(null), 2600);
      return () => {
        clearTimeout(scrollTimer);
        clearTimeout(clearTimer);
      };
    }
  }, [focusField?.nonce, focusField?.fieldKey, focusField?.profile, schema]);

  const update = (key: string, value: PropValue | undefined) => {
    const next = { ...values } as Record<string, ComponentPropValue | EdgePropValue>;
    if (value === undefined) delete next[key];
    else next[key] = value;
    onChange(next as T);
  };

  // Group fields by x-profile
  const entries = Object.entries(schema.properties).filter(
    ([k, field]) => field.type !== 'array' && !excludeKeys?.has(k)
  );
  const grouped = new Map<string, typeof entries>();
  for (const entry of entries) {
    const profile = entry[1]['x-profile'] || 'other';
    const list = grouped.get(profile) ?? [];
    list.push(entry);
    grouped.set(profile, list);
  }

  const orderedProfiles = PROFILE_META.filter((p) => grouped.has(p.key));
  for (const key of grouped.keys()) {
    if (!orderedProfiles.some((p) => p.key === key)) {
      orderedProfiles.push({ key, label: key });
    }
  }

  const renderField = ([k, f]: [string, JsonSchema['properties'][string]]) => {
    const isReq = schema.required?.includes(k);
    const val = values[k];
    const isHighlighted = highlightedKey === k;
    return (
      <label
        className={`prop-field${isHighlighted ? ' prop-field-highlight' : ''}`}
        data-field-key={k}
        key={k}
      >
        <div className="prop-field-label">
          <span>
            {f.title || k}
            {isReq ? ' *' : ''}
          </span>
          {f['x-unit'] && <span className="unit-tag">{f['x-unit']}</span>}
        </div>
        {f.enum ? (
          <select
            value={val === undefined ? '' : JSON.stringify(val)}
            onChange={(e) =>
              update(k, e.target.value ? JSON.parse(e.target.value) : undefined)
            }
          >
            <option value="">Nieznane</option>
            {f.enum.map((opt) => (
              <option key={String(opt)} value={JSON.stringify(opt)}>
                {ENUM_LABELS[String(opt)] ?? String(opt)}
              </option>
            ))}
          </select>
        ) : f.type === 'boolean' ? (
          <select
            value={val === undefined ? '' : String(val)}
            onChange={(e) =>
              update(k, e.target.value === '' ? undefined : e.target.value === 'true')
            }
          >
            <option value="">Nieznane</option>
            <option value="true">Tak</option>
            <option value="false">Nie</option>
          </select>
        ) : (
          <input
            type={['integer', 'number'].includes(f.type) ? 'number' : 'text'}
            min={f.minimum}
            max={f.maximum}
            step={f.type === 'integer' ? 1 : 'any'}
            value={val === undefined ? '' : String(val)}
            placeholder="Nieznane"
            onChange={(e) => {
              const raw = e.target.value;
              if (raw === '') {
                update(k, undefined);
              } else if (['integer', 'number'].includes(f.type)) {
                const parsed = Number(raw);
                if (!Number.isNaN(parsed)) update(k, parsed);
              } else {
                update(k, raw);
              }
            }}
          />
        )}
        {f.description && <small className="field-hint">{f.description}</small>}
      </label>
    );
  };

  return (
    <div className="profile-sections" ref={rootRef}>
      {orderedProfiles.map((prof) => {
        const fields = grouped.get(prof.key) ?? [];
        const isCollapsed = collapsedProfiles[prof.key] ?? prof.key !== 'identity';
        const labelKey = PROFILE_LABELS[prof.key];
        return (
          <div className="profile-section" key={prof.key}>
            <button
              type="button"
              className="profile-section-head"
              aria-expanded={!isCollapsed}
              onClick={() =>
                setCollapsedProfiles((prev) => ({ ...prev, [prof.key]: !isCollapsed }))
              }
            >
              {isCollapsed ? <ChevronRight size={13} /> : <ChevronDown size={13} />}
              <span>{labelKey ? t(labelKey) : prof.label}</span>
            </button>
            {!isCollapsed && <div className="prop-fields">{fields.map(renderField)}</div>}
          </div>
        );
      })}
    </div>
  );
}

function InspectorSection({
  title,
  children,
  count,
  defaultOpen = false,
  forceOpenNonce,
}: {
  title: string;
  children: ReactNode;
  count?: number;
  defaultOpen?: boolean;
  forceOpenNonce?: number;
}) {
  const [open, setOpen] = useState(defaultOpen);
  const [hasOpened, setHasOpened] = useState(defaultOpen);

  useEffect(() => {
    if (forceOpenNonce !== undefined && forceOpenNonce > 0) {
      setOpen(true);
      setHasOpened(true);
    }
  }, [forceOpenNonce]);

  return (
    <details className="inspector-disclosure" open={open}>
      <summary
        onClick={(event) => {
          event.preventDefault();
          setOpen((prev) => {
            const next = !prev;
            if (next) setHasOpened(true);
            return next;
          });
        }}
      >
        <ChevronRight className="inspector-disclosure-chevron" size={13} aria-hidden="true" />
        {title}
        {count !== undefined && <span className="count-pill">{count}</span>}
      </summary>
      {hasOpened && <div className="inspector-disclosure-body">{children}</div>}
    </details>
  );
}

function ModelRelationshipList({
  relationships,
  componentsById,
  selectedId,
  onSelect,
}: {
  relationships: RelationshipEdge[];
  componentsById: ReadonlyMap<string, ComponentNode>;
  selectedId?: string;
  onSelect: (selection: Selection) => void;
}) {
  const { t } = useI18n();
  return (
    <div className="relationship-list">
      {relationships.length === 0 ? (
        <p className="muted-text">{t('inspector.noRelationships')}</p>
      ) : (
        relationships.map((edge) => (
          <button
            key={edge.id}
            type="button"
            className={selectedId === edge.id ? 'rel-row active' : 'rel-row'}
            onClick={() => onSelect({ kind: 'edge', id: edge.id })}
          >
            <span className="rel-dot" style={{ background: EDGE_STYLES[edge.type_key]?.color ?? 'var(--accent)' }} />
            <span className="rel-row-text">
              <strong>
                {componentsById.get(edge.source)?.name ?? edge.source}
                {' → '}
                {componentsById.get(edge.target)?.name ?? edge.target}
              </strong>
              <small>
                {edge.type_key}
                {edge.properties.port ? ` :${edge.properties.port}` : ''}
              </small>
            </span>
          </button>
        ))
      )}
    </div>
  );
}

interface PropertiesPanelProps {
  model: InfraModel;
  types: ComponentTypeDef[];
  rtypes: RelationshipTypeDef[];
  selection: Selection;
  snapshots: SnapshotSummary[];
  hasTwin: boolean;
  busy: boolean;
  dirty: boolean;
  activeImpact: ImpactResult | null;
  vulnMatch?: ModelVulnerabilityMatchResponse | null;
  focusField?: { componentId: string; fieldKey?: string; profile?: string; nonce: number } | null;
  onSelect: (sel: Selection) => void;
  onPatchNode: (patch: Partial<ComponentNode>) => void;
  onPatchEdge: (patch: Partial<RelationshipEdge>) => void;
  onPatchEdgesBatch?: (updates: Array<{ id: string; patch: Partial<RelationshipEdge> }>) => void;
  onPatchNodeAndEdges?: (
    nodeId: string,
    nodePatch: Partial<ComponentNode>,
    edgeUpdates: Array<{ id: string; patch: Partial<RelationshipEdge> }>
  ) => void;
  onHoverDependencyGroup?: (scope: DependencyGroupHighlightScope | null) => void;
  onDeleteSelected: () => void;
  onHighlightImpact: (componentId: string) => void;
  onClearImpact: () => void;
  onCloneTwin: () => void;
  onCreateSnapshot: () => void;
  onLoadSnapshot: (snapshotId: string) => void;
  onOpenBlueprint: (componentId: string, tab: BlueprintEditorTab) => void;
  projectId?: string;
  onOpenEventExplorer?: (preset: EventExplorerPreset) => void;
  viewEditLocked?: boolean;
  viewEditLockedByLayers?: string[];
  onUnlockViewEdit?: () => void;
  pinned?: boolean;
  onTogglePinned?: () => void;
  onClose?: () => void;
  showOverview?: boolean;
  groupByHost?: boolean;
  context?: { title: string; content: ReactNode };
}

export function PropertiesPanel({
  model,
  types,
  rtypes,
  selection,
  snapshots,
  hasTwin,
  busy,
  dirty,
  activeImpact,
  vulnMatch,
  focusField,
  onSelect,
  onPatchNode,
  onPatchEdge,
  onPatchEdgesBatch,
  onPatchNodeAndEdges,
  onHoverDependencyGroup,
  onDeleteSelected,
  onHighlightImpact,
  onClearImpact,
  onCloneTwin,
  onCreateSnapshot,
  onLoadSnapshot,
  onOpenBlueprint,
  projectId,
  onOpenEventExplorer,
  viewEditLocked = false,
  viewEditLockedByLayers = [],
  onUnlockViewEdit,
  pinned = false,
  onTogglePinned,
  onClose,
  showOverview = true,
  groupByHost = false,
  context,
}: PropertiesPanelProps) {
  const { locale, t } = useI18n();
  const layersRegistry = useWorkspaceStore((s) => s.view.builtinLayersRegistry);
  const [autoApplyVersionReqs, setAutoApplyVersionReqs] = useState(true);
  const componentsById = useMemo(
    () => new Map(model.components.map((component) => [component.id, component])),
    [model.components],
  );
  const safePatchNode = (patch: Partial<ComponentNode>) => {
    if (viewEditLocked) return;
    onPatchNode(patch);
  };
  const safePatchEdge = (patch: Partial<RelationshipEdge>) => {
    if (viewEditLocked) return;
    onPatchEdge(patch);
  };
  const safePatchEdgesBatch = (updates: Array<{ id: string; patch: Partial<RelationshipEdge> }>) => {
    if (viewEditLocked) return;
    if (onPatchEdgesBatch) {
      onPatchEdgesBatch(updates);
      return;
    }
    const selfUpdate = selection?.kind === 'edge' ? updates.find((u) => u.id === selection.id) : undefined;
    if (selfUpdate) onPatchEdge(selfUpdate.patch);
  };
  const safePatchNodeAndEdges = (
    nodeId: string,
    nodePatch: Partial<ComponentNode>,
    edgeUpdates: Array<{ id: string; patch: Partial<RelationshipEdge> }>
  ) => {
    if (viewEditLocked) return;
    if (onPatchNodeAndEdges) {
      onPatchNodeAndEdges(nodeId, nodePatch, edgeUpdates);
      return;
    }
    onPatchNode(nodePatch);
    if (edgeUpdates.length > 0 && onPatchEdgesBatch) {
      onPatchEdgesBatch(edgeUpdates);
    }
  };
  const safeDeleteSelected = () => {
    if ((selection?.kind === 'node' || selection?.kind === 'edge') && viewEditLocked) return;
    onDeleteSelected();
  };

  const selectedNode =
    !context && selection?.kind === 'node'
      ? componentsById.get(selection.id)
      : undefined;
  const selectedEdge =
    !context && selection?.kind === 'edge'
      ? model.relationships.find((e) => e.id === selection.id)
      : undefined;
  const selectedType = selectedNode
    ? types.find(
        (t) => t.key === selectedNode.type_key && t.version === selectedNode.type_version
      )
    : undefined;
  const selectedPrimaryLayer = selectedNode
    ? resolvePrimaryBuiltinLayer(selectedNode.type_key, selectedType?.category, layersRegistry)
    : undefined;
  const selectedRtype = selectedEdge
    ? rtypes.find((r) => r.key === selectedEdge.type_key)
    : undefined;

  const availableVersions = selectedType?.versions ?? [];
  const currentVersionStr =
    typeof selectedNode?.properties.version === 'string' ? selectedNode.properties.version : '';
  const matchedVersionSpec: ComponentVersionSpec | undefined = availableVersions.find(
    (v) => v.version.toLowerCase() === currentVersionStr.trim().toLowerCase()
  );
  const selectedNodeVuln = selectedNode
    ? vulnMatch?.components.find((c) => c.component_id === selectedNode.id)
    : undefined;
  const selectedNodeRelationships = selectedNode
    ? model.relationships.filter(({ source, target }) => source === selectedNode.id || target === selectedNode.id)
    : [];
  const selectedNodeDepGroupsCount = useMemo(
    () => (selectedNode ? collectComponentDependencyGroups(selectedNode, model).length : 0),
    [selectedNode, model]
  );
  const propagationFocusNonce =
    selectedNode &&
    focusField &&
    focusField.componentId === selectedNode.id &&
    (focusField.profile === 'propagation' ||
      (focusField.fieldKey !== undefined &&
        COMPONENT_PROPAGATION_DEDICATED_KEYS.has(focusField.fieldKey)))
      ? focusField.nonce
      : undefined;
  const depGroupsFocusNonce =
    selectedNode &&
    focusField &&
    focusField.componentId === selectedNode.id &&
    (focusField.fieldKey === 'dependency_groups' || focusField.profile === 'propagation')
      ? focusField.nonce
      : undefined;
  const memberIds = new Set(
    groupByHost && selectedNode
      ? selectedNodeRelationships
          .filter((edge) => edge.type_key === 'HOSTED_ON' && edge.target === selectedNode.id)
          .map((edge) => edge.source)
      : [],
  );
  const groupMembers = Array.from(memberIds).flatMap((id) => {
    const member = componentsById.get(id);
    return member ? [member] : [];
  });
  const isOverview = !context && !selectedNode && !selectedEdge && showOverview;
  const title = context?.title
    ?? (groupMembers.length ? t('inspector.group')
      : selectedNode ? t('inspector.component')
      : selectedEdge ? t('inspector.relationship')
      : isOverview ? t('inspector.overview') : t('inspector.title'));

  const applyVersionSpec = (spec: ComponentVersionSpec, overwriteResources: boolean) => {
    if (!selectedNode || !selectedType) return;
    const allowedKeys = new Set(Object.keys(selectedType.schema.properties));
    const nextProps: Record<string, ComponentPropValue> = {
      ...selectedNode.properties,
      version: spec.version,
    };
    if (allowedKeys.has('patch_level')) {
      nextProps.patch_level = spec.patch_level;
    }
    if (spec.eol_date && allowedKeys.has('eol_date')) {
      nextProps.eol_date = spec.eol_date;
    }
    if (overwriteResources) {
      for (const [k, v] of Object.entries(spec.requirements)) {
        if (allowedKeys.has(k)) {
          nextProps[k] = v;
        }
      }
    }
    safePatchNode({ properties: nextProps });
  };

  const totalMonthlyCost = isOverview
    ? model.components.reduce(
        (total, node) => total + (typeof node.properties.monthly_cost_pln === 'number' ? node.properties.monthly_cost_pln : 0),
        0,
      )
    : 0;

  return (
    <aside className="dock-right workspace-inspector" aria-label={title}>
      <div className="dock-title-row">
        <h2>{title}</h2>
        <div className="inspector-header-actions">
          {selection && !context && (
            <button
              type="button"
              className="icon-btn"
              onClick={() => onSelect(null)}
              aria-label={t('inspector.clearSelection')}
              title={t('inspector.clearSelection')}
            >
              <X size={14} />
            </button>
          )}
          {onTogglePinned && (
            <button
              type="button"
              className={pinned ? 'icon-btn btn-active' : 'icon-btn'}
              aria-label={t('inspector.pin')}
              aria-pressed={pinned}
              title={t(pinned ? 'inspector.unpin' : 'inspector.pin')}
              onClick={onTogglePinned}
            >
              {pinned ? <PinOff size={14} /> : <Pin size={14} />}
            </button>
          )}
          {onClose && (
            <button
              type="button"
              className="icon-btn"
              onClick={onClose}
              aria-label={t('inspector.close')}
              title={t('inspector.close')}
            >
              <PanelRightClose size={14} />
            </button>
          )}
        </div>
      </div>

      {(selectedNode || selectedEdge) && viewEditLocked && (
        <div
          className="layer-lock-rbac-note"
          data-testid="view-edit-lock-banner"
        >
          <span>
            <Lock size={12} />{' '}
            <strong>
              Edycja zablokowana w widoku
              {viewEditLockedByLayers.length > 0 ? ` (${viewEditLockedByLayers.join(', ')})` : ' (Solo Read-Only)'}
            </strong>
          </span>
          <span>
            Chroni przed przypadkowa modyfikacja elementu w biezacym widoku; nie zastepuje RBAC backendu.
          </span>
          {onUnlockViewEdit && (
            <button type="button" className="btn-xs" onClick={onUnlockViewEdit}>
              Odblokuj edycje w widoku
            </button>
          )}
        </div>
      )}

      <fieldset
        className="inspector-fieldset"
        disabled={busy || Boolean((selectedNode || selectedEdge) && viewEditLocked)}
      >
        {context ? context.content : selectedNode ? (
          <Fragment key={`node:${selectedNode.id}`}>
            <div
              className="selected-banner"
              style={{ '--layer-accent': selectedPrimaryLayer?.color || 'var(--accent)' } as CSSProperties}
            >
              <strong>{selectedType?.label ?? selectedNode.type_key}</strong>
              <small>
                {(() => {
                  const parts: string[] = [];
                  if (selectedPrimaryLayer) {
                    parts.push(locale === 'pl' ? selectedPrimaryLayer.name_pl : selectedPrimaryLayer.name);
                  }
                  if (selectedType) {
                    const catLower = (selectedType.category ?? '').toLowerCase();
                    const isRedundantCategory =
                      selectedPrimaryLayer !== undefined &&
                      (catLower === selectedPrimaryLayer.name.toLowerCase() ||
                        catLower === selectedPrimaryLayer.name_pl.toLowerCase());
                    if (selectedType.category && !isRedundantCategory) {
                      parts.push(selectedType.category);
                    }
                    parts.push(ROLE_LABELS[selectedType.resource_role ?? 'consumer']);
                  }
                  parts.push(`v${selectedNode.type_version}`);
                  return parts.join(' · ');
                })()}
              </small>
            </div>

            <label className="prop-field">
              <div className="prop-field-label">
                <span>{t('inspector.instanceName')} *</span>
                <span className="unit-tag">ID: {selectedNode.id.slice(0, 10)}</span>
              </div>
              <input
                value={selectedNode.name}
                onChange={(e) => safePatchNode({ name: e.target.value })}
              />
            </label>

            {selectedNodeVuln && selectedNodeVuln.vulnerability_count > 0 && (
              <div className="version-cve-strip has-cves">
                <ShieldAlert size={13} aria-hidden="true" />
                <span>
                  <strong>{selectedNodeVuln.vulnerability_count} CVE</strong>
                  {' · CVSS '}{formatCvss(selectedNodeVuln.max_cvss)}
                </span>
              </div>
            )}

            {groupMembers.length > 0 && (
              <InspectorSection title={t('inspector.members')} count={groupMembers.length}>
                <div className="relationship-list">
                  {groupMembers.map((member) => (
                    <button
                      key={member.id}
                      type="button"
                      className="rel-row"
                      onClick={() => onSelect({ kind: 'node', id: member.id })}
                    >
                      <span className="rel-row-text"><strong>{member.name}</strong></span>
                    </button>
                  ))}
                </div>
              </InspectorSection>
            )}

            {selectedType && (
              <DynamicFields
                key={selectedNode.id}
                schema={selectedType.schema}
                values={selectedNode.properties}
                excludeKeys={COMPONENT_PROPAGATION_DEDICATED_KEYS}
                onChange={(properties) => safePatchNode({ properties })}
                focusField={
                  focusField && focusField.componentId === selectedNode.id ? focusField : null
                }
              />
            )}

            <InspectorSection
              title={t('inspector.propagation.sectionTitle')}
              forceOpenNonce={propagationFocusNonce}
            >
              <PropagationProfileEditor
                component={selectedNode}
                model={model}
                schema={selectedType?.schema}
                disabled={busy || viewEditLocked}
                onPatchProperties={(properties) => safePatchNode({ properties })}
              />
            </InspectorSection>

            <InspectorSection
              title={t('inspector.depGroups.sectionTitle')}
              count={selectedNodeDepGroupsCount}
              forceOpenNonce={depGroupsFocusNonce}
            >
              <DependencyGroupBuilder
                component={selectedNode}
                model={model}
                disabled={busy || viewEditLocked}
                onUpdateGroups={(nextGroups: ComponentDependencyGroupProp[]) => {
                  const nextProps = { ...selectedNode.properties };
                  if (nextGroups.length > 0) nextProps.dependency_groups = nextGroups;
                  else delete nextProps.dependency_groups;
                  safePatchNode({ properties: nextProps });
                }}
                onConvertEdgeGroup={(edgeGroup, nextComponentGroups) => {
                  const nextProps = {
                    ...selectedNode.properties,
                    dependency_groups: nextComponentGroups,
                  };
                  const edgeUpdates = edgeGroup.edge_ids
                    .map((eid) => model.relationships.find((r) => r.id === eid))
                    .filter((rel): rel is RelationshipEdge => Boolean(rel))
                    .map((rel) => {
                      const cleanedEdgeProps: Record<string, EdgePropValue> = { ...rel.properties };
                      delete cleanedEdgeProps.dependency_group;
                      delete cleanedEdgeProps.dependency_operator;
                      delete cleanedEdgeProps.minimum_required;
                      return { id: rel.id, patch: { properties: cleanedEdgeProps } };
                    });
                  safePatchNodeAndEdges(selectedNode.id, { properties: nextProps }, edgeUpdates);
                }}
                onHoverGroup={onHoverDependencyGroup}
                onSelectComponent={(cid) => onSelect({ kind: 'node', id: cid })}
              />
            </InspectorSection>

            {availableVersions.length > 0 && (
              <InspectorSection title={t('inspector.versionRequirements')}>
                <div className="version-picker-card">
                  {matchedVersionSpec && (
                    <div className="prop-field-label">
                      <span className={`sev-pill lifecycle-${matchedVersionSpec.lifecycle}`}>
                        {matchedVersionSpec.lifecycle === 'latest'
                          ? 'NAJNOWSZA'
                          : matchedVersionSpec.lifecycle === 'supported'
                          ? 'WSPIERANA'
                          : matchedVersionSpec.lifecycle === 'outdated'
                          ? 'NIEAKTUALNA'
                          : 'EOL'}
                      </span>
                    </div>
                  )}

                  <select
                    value={matchedVersionSpec ? matchedVersionSpec.version : '__custom__'}
                    onChange={(e) => {
                      const val = e.target.value;
                      if (val === '__custom__') return;
                      const spec = availableVersions.find((v) => v.version === val);
                      if (spec) applyVersionSpec(spec, autoApplyVersionReqs);
                    }}
                  >
                    <option value="__custom__">
                      {currentVersionStr ? `Własna: ${currentVersionStr}` : 'Wybierz wersję z katalogu...'}
                    </option>
                    {availableVersions.map((v) => (
                      <option key={v.version} value={v.version}>
                        {v.label}
                      </option>
                    ))}
                  </select>

                  <label className="check-box-row" style={{ fontSize: 11 }}>
                    <input
                      type="checkbox"
                      checked={autoApplyVersionReqs}
                      onChange={(e) => setAutoApplyVersionReqs(e.target.checked)}
                    />
                    <span>Automatycznie ustaw wymagania zasobów dla wersji</span>
                  </label>

                  {matchedVersionSpec && (
                    <div className="version-spec-details">
                      {Object.keys(matchedVersionSpec.requirements).length > 0 && (
                        <div className="chip-row-mini">
                          {matchedVersionSpec.requirements.cpu_cores !== undefined && (
                            <span className="chip">
                              Zalec.: {String(matchedVersionSpec.requirements.cpu_cores)} vCPU
                            </span>
                          )}
                          {matchedVersionSpec.requirements.memory_gb !== undefined && (
                            <span className="chip">
                              {String(matchedVersionSpec.requirements.memory_gb)} GB RAM
                            </span>
                          )}
                          {matchedVersionSpec.requirements.storage_gb !== undefined && (
                            <span className="chip">
                              {String(matchedVersionSpec.requirements.storage_gb)} GB dysk
                            </span>
                          )}
                          {matchedVersionSpec.eol_date && (
                            <span className="chip">EOL: {matchedVersionSpec.eol_date}</span>
                          )}
                        </div>
                      )}
                      {matchedVersionSpec.notes && (
                        <small className="field-hint">{matchedVersionSpec.notes}</small>
                      )}
                      {Object.keys(matchedVersionSpec.requirements).length > 0 && (
                        <button
                          type="button"
                          className="btn-xs"
                          style={{ alignSelf: 'flex-start' }}
                          onClick={() => applyVersionSpec(matchedVersionSpec, true)}
                        >
                          <Sparkles size={11} /> Zastosuj wymagania wersji
                        </button>
                      )}
                    </div>
                  )}

                  {selectedNodeVuln?.vulnerability_count === 0 && (
                    <div className="version-cve-strip no-cves">
                      <ShieldCheck size={13} aria-hidden="true" />
                      <span>{t('inspector.noCves')}</span>
                    </div>
                  )}
                </div>
              </InspectorSection>
            )}

            <InspectorSection title={t('inspector.documentation')}>
              <ManualLinkControl
                targetKind="component"
                typeKey={selectedNode.type_key}
                label={selectedType?.label ?? selectedNode.name}
                category={selectedType?.category}
                version={currentVersionStr || undefined}
                defaultUrl={selectedType?.doc_url}
                customUrl={
                  typeof selectedNode.properties.manual_url === 'string'
                    ? selectedNode.properties.manual_url
                    : undefined
                }
                onChangeUrl={(nextUrl) => {
                  const nextProps = { ...selectedNode.properties };
                  if (nextUrl) nextProps.manual_url = nextUrl;
                  else delete nextProps.manual_url;
                  safePatchNode({ properties: nextProps });
                }}
              />
            </InspectorSection>

            {selectedType?.category === 'Business' ? (
              <InspectorSection title={t('behavioral.flowEditor.businessFlowTab')}>
                <div className="inspector-bp-btns">
                  <button
                    type="button"
                    className="bp-launch-btn bp-launch-logical"
                    data-testid="inspector-edit-business-flow-btn"
                    onClick={() => onOpenBlueprint(selectedNode.id, 'business_flow')}
                  >
                    <span className="bp-launch-icon bp-icon-logical">
                      <Workflow size={14} />
                    </span>
                    <div className="bp-launch-text">
                      <strong>{t('behavioral.flowEditor.openBusinessFlowBtn')}</strong>
                      <small>{t('behavioral.flowEditor.openBusinessFlowHint')}</small>
                    </div>
                    <ChevronRight size={13} className="bp-launch-arrow" />
                  </button>
                </div>
              </InspectorSection>
            ) : (
              <InspectorSection title={t('inspector.advanced')}>
                <div className="inspector-bp-btns">
                  <button
                    type="button"
                    className="bp-launch-btn bp-launch-stack"
                    onClick={() => onOpenBlueprint(selectedNode.id, 'stack')}
                  >
                    <span className="bp-launch-icon bp-icon-stack">
                      <Cpu size={14} />
                    </span>
                    <div className="bp-launch-text">
                      <strong>Stos technologiczny</strong>
                      <small>
                        {Array.isArray(selectedNode.properties.runtime_stack)
                          ? `${(selectedNode.properties.runtime_stack as RuntimeStackItem[]).filter((s) => s.enabled !== false).length} aktywnych technologii / referencji`
                          : 'Technologie osadzone, referencje, role i CVE'}
                      </small>
                    </div>
                    <ChevronRight size={13} className="bp-launch-arrow" />
                  </button>
                  <button
                    type="button"
                    className="bp-launch-btn bp-launch-logical"
                    onClick={() => onOpenBlueprint(selectedNode.id, 'logical')}
                  >
                    <span className="bp-launch-icon bp-icon-logical">
                      <GitBranch size={14} />
                    </span>
                    <div className="bp-launch-text">
                      <strong>Obiekty logiczne</strong>
                      <small>
                        {selectedNode.properties.logical_blueprint &&
                        typeof selectedNode.properties.logical_blueprint === 'object' &&
                        !Array.isArray(selectedNode.properties.logical_blueprint)
                          ? `${(selectedNode.properties.logical_blueprint as LogicalBlueprint).nodes.length} obiektów · ${(selectedNode.properties.logical_blueprint as LogicalBlueprint).groups.length} grup`
                          : 'Topologia wewnętrzna, zasoby i polityki'}
                      </small>
                    </div>
                    <ChevronRight size={13} className="bp-launch-arrow" />
                  </button>
                  <button
                    type="button"
                    className="bp-launch-btn bp-launch-misconfigs"
                    onClick={() => onOpenBlueprint(selectedNode.id, 'misconfigs')}
                  >
                    <span className="bp-launch-icon bp-icon-misconfigs">
                      <AlertTriangle size={14} />
                    </span>
                    <div className="bp-launch-text">
                      <strong>Błędy konfiguracyjne</strong>
                      <small>
                        {Array.isArray(selectedNode.properties.active_misconfigs) &&
                        selectedNode.properties.active_misconfigs.length > 0
                          ? `Aktywnych błędów: ${selectedNode.properties.active_misconfigs.length} (wpływ na ataki)`
                          : 'Katalog hardeningu CIS / OWASP'}
                      </small>
                    </div>
                    <ChevronRight size={13} className="bp-launch-arrow" />
                  </button>
                  {(() => {
                    const iacProf = getComponentIacProfile(
                      selectedNode.type_key,
                      selectedType?.category,
                      selectedType?.iac_profile
                    );
                    if (!iacProf.tabVisible) return null;
                    return (
                      <button
                        type="button"
                        className="bp-launch-btn bp-launch-iac"
                        onClick={() => onOpenBlueprint(selectedNode.id, 'iac')}
                      >
                        <span className="bp-launch-icon bp-icon-iac">
                          <Code2 size={14} />
                        </span>
                        <div className="bp-launch-text">
                          <strong>Kod IaC i konfiguracja</strong>
                          <small>
                            {iacProf.importFormats.length > 0
                              ? iacProf.importFormats.map((f) => f.label).join(', ')
                              : iacProf.exportFormats.map((f) => f.label).join(', ')}
                          </small>
                        </div>
                        <ChevronRight size={13} className="bp-launch-arrow" />
                      </button>
                    );
                  })()}
                  <button
                    type="button"
                    className="bp-launch-btn bp-launch-sync"
                    onClick={() => onOpenBlueprint(selectedNode.id, 'sync')}
                  >
                    <span className="bp-launch-icon bp-icon-sync">
                      <RefreshCw size={14} />
                    </span>
                    <div className="bp-launch-text">
                      <strong>Synchronizacja / Discovery</strong>
                      <small>Ansible, API systemów + checklista</small>
                    </div>
                    <ChevronRight size={13} className="bp-launch-arrow" />
                  </button>
                </div>
              </InspectorSection>
            )}

            <InspectorSection title={t('inspector.dependencies')} count={selectedNodeRelationships.length}>
              <div className="impact-actions">
                <button
                  type="button"
                  className={
                    activeImpact?.component_id === selectedNode.id ? 'btn-active' : 'btn-outline-full'
                  }
                  disabled={dirty || busy}
                  title={
                    dirty
                      ? 'Zapisz model, aby uruchomić analizę Blast Radius'
                      : 'Podświetl wszystkie zależne komponenty (Blast Radius)'
                  }
                  onClick={() =>
                    activeImpact?.component_id === selectedNode.id
                      ? onClearImpact()
                      : onHighlightImpact(selectedNode.id)
                  }
                >
                  <Crosshair size={13} />
                  {activeImpact?.component_id === selectedNode.id
                    ? 'Ukryj Blast Radius'
                    : 'Podświetl Blast Radius'}
                </button>
              </div>

              {activeImpact?.component_id === selectedNode.id && (
                <div className="impact-mini-card">
                  <div className="impact-mini-head">
                    <span>Źródło: {activeImpact.source.toUpperCase()}</span>
                    <button type="button" className="icon-btn" onClick={onClearImpact}>
                      <X size={12} />
                    </button>
                  </div>
                  <p>
                    <strong className="text-crit">
                      Wpływ awarii ({activeImpact.affected_components.length}):
                    </strong>{' '}
                    {activeImpact.affected_components.length
                      ? activeImpact.affected_components.map((x) => x.name).join(', ')
                      : 'brak zależnych usług'}
                  </p>
                  <p>
                    <strong className="text-info">
                      Zależy od ({activeImpact.dependencies.length}):
                    </strong>{' '}
                    {activeImpact.dependencies.length
                      ? activeImpact.dependencies.map((x) => x.name).join(', ')
                      : 'brak'}
                  </p>
                </div>
              )}
              {selectedNodeRelationships.length > 0 && (
                <ModelRelationshipList
                  relationships={selectedNodeRelationships}
                  componentsById={componentsById}
                  onSelect={onSelect}
                />
              )}
            </InspectorSection>

            {selectedType && (() => {
              const role = selectedType.resource_role ?? 'consumer';
              const customPorts = extractCustomPorts(selectedNode.properties);
              const allPorts = getComponentPorts(role, selectedType.category, selectedNode.type_key, customPorts);
              const portCap = getPortCapability(role, selectedType.category, selectedNode.type_key);

              const updateCustomPorts = (nextPorts: CustomPortConfig[]) => {
                const nextProps = { ...selectedNode.properties };
                if (nextPorts.length > 0) nextProps.custom_ports = nextPorts;
                else delete nextProps.custom_ports;
                safePatchNode({ properties: nextProps });
              };

              const addPortFromPreset = (preset: PortPreset) => {
                if (customPorts.length >= portCap.maxExtraPorts) return;
                const num = customPorts.length + 1;
                const next: CustomPortConfig = {
                  id: `custom-${preset.type}-${Date.now().toString(36)}-${num}`,
                  type: preset.type,
                  position: preset.position,
                  label: `${preset.label} #${num}`,
                  color: preset.color,
                  preferredRelTypes: preset.preferredRelTypes,
                };
                updateCustomPorts([...customPorts, next]);
              };

              const posLabel: Record<string, string> = {
                top: 'Góra',
                bottom: 'Dół',
                left: 'Lewo',
                right: 'Prawo',
              };

              return (
                <details className="ports-editor-card">
                  <summary className="ports-editor-summary">
                    <span>
                      <strong>Gniazda / Porty</strong> ({allPorts.length}
                      {customPorts.length > 0 ? ` · +${customPorts.length} własnych` : ''})
                    </span>
                    <small className="muted-text">WE / WY</small>
                  </summary>
                  <div className="ports-editor-body">
                    <div className="ports-list-compact">
                      {allPorts.map((p) => {
                        const cp = customPorts.find((x) => x.id === p.id);
                        return (
                          <div key={p.id} className="port-item-row">
                            <span
                              className="port-dot"
                              style={{ background: p.color }}
                              title={p.hint}
                            />
                            <span
                              className={`port-dir-badge ${
                                p.type === 'target' ? 'port-dir-in' : 'port-dir-out'
                              }`}
                            >
                              {p.type === 'target' ? 'WE' : 'WY'}
                            </span>
                            {cp ? (
                              <>
                                <input
                                  className="port-label-input"
                                  value={cp.label}
                                  onChange={(e) =>
                                    updateCustomPorts(
                                      customPorts.map((x) =>
                                        x.id === cp.id ? { ...x, label: e.target.value } : x
                                      )
                                    )
                                  }
                                />
                                <select
                                  className="port-pos-select"
                                  value={cp.position}
                                  title="Krawędź komponentu"
                                  onChange={(e) =>
                                    updateCustomPorts(
                                      customPorts.map((x) =>
                                        x.id === cp.id
                                          ? {
                                              ...x,
                                              position: e.target.value as CustomPortConfig['position'],
                                            }
                                          : x
                                      )
                                    )
                                  }
                                >
                                  <option value="top">Góra</option>
                                  <option value="bottom">Dół</option>
                                  <option value="left">Lewo</option>
                                  <option value="right">Prawo</option>
                                </select>
                                <button
                                  type="button"
                                  className="btn-xs icon-btn-danger"
                                  title="Usuń dodatkowe gniazdo"
                                  onClick={() =>
                                    updateCustomPorts(customPorts.filter((x) => x.id !== cp.id))
                                  }
                                >
                                  <Trash2 size={11} />
                                </button>
                              </>
                            ) : (
                              <>
                                <span className="port-item-label" title={p.hint}>
                                  {p.label}
                                </span>
                                <span className="port-pos-tag">
                                  {posLabel[String(p.position).toLowerCase()] ?? String(p.position)}
                                </span>
                              </>
                            )}
                          </div>
                        );
                      })}
                    </div>

                    {portCap.configurable ? (
                      <div className="ports-add-bar">
                        <small className="muted-text">
                          Dodaj dodatkowe gniazdo ({customPorts.length}/{portCap.maxExtraPorts}):
                        </small>
                        <div className="ports-preset-btns">
                          {portCap.presets.map((preset) => (
                            <button
                              key={preset.label}
                              type="button"
                              className="btn-xs"
                              disabled={customPorts.length >= portCap.maxExtraPorts}
                              onClick={() => addPortFromPreset(preset)}
                            >
                              <Plus size={11} /> {preset.label}
                            </button>
                          ))}
                          {customPorts.length > 0 && (
                            <button
                              type="button"
                              className="btn-xs"
                              onClick={() => updateCustomPorts([])}
                              title="Usuń wszystkie dodatkowe gniazda"
                            >
                              Przywróć domyślne
                            </button>
                          )}
                        </div>
                      </div>
                    ) : (
                      <small className="muted-text">{portCap.reasonIfFixed}</small>
                    )}
                  </div>
                </details>
              );
            })()}

            {projectId && (
              <ComponentBehavioralBindingsPanel
                projectId={projectId}
                componentId={selectedNode.id}
                componentUid={selectedNode.component_uid}
              />
            )}

            {projectId && onOpenEventExplorer && (
              <ComponentEventsPanel
                projectId={projectId}
                componentId={selectedNode.id}
                onOpenEventExplorer={onOpenEventExplorer}
              />
            )}

            <button
              type="button"
              className="btn-danger-full"
              onClick={safeDeleteSelected}
            >
              <Trash2 size={13} /> Usuń komponent
            </button>
          </Fragment>
        ) : selectedEdge ? (
          <Fragment key={`edge:${selectedEdge.id}`}>
            <div
              className="selected-banner"
              style={{
                borderLeftColor: EDGE_STYLES[selectedEdge.type_key]?.color ?? 'var(--accent)',
              }}
            >
              <div>
                <strong>
                  {componentsById.get(selectedEdge.source)?.name ?? selectedEdge.source}
                  {' → '}
                  {componentsById.get(selectedEdge.target)?.name ?? selectedEdge.target}
                </strong>
                <small>
                  {selectedEdge.type_key}
                  {EDGE_STYLES[selectedEdge.type_key]?.category && ` · ${EDGE_STYLES[selectedEdge.type_key].category}`}
                </small>
              </div>
            </div>

            <label className="prop-field">
              <div className="prop-field-label">
                <span>Źródło (Source)</span>
              </div>
              <select
                value={selectedEdge.source}
                onChange={(e) => safePatchEdge({ source: e.target.value })}
              >
                {model.components.map((n) => (
                  <option key={n.id} value={n.id}>
                    {n.name}
                  </option>
                ))}
              </select>
            </label>

            <label className="prop-field">
              <div className="prop-field-label">
                <span>Cel (Target)</span>
              </div>
              <select
                value={selectedEdge.target}
                onChange={(e) => safePatchEdge({ target: e.target.value })}
              >
                {model.components.map((n) => (
                  <option key={n.id} value={n.id}>
                    {n.name}
                  </option>
                ))}
              </select>
            </label>

            <label className="prop-field">
              <div className="prop-field-label">
                <span>Typ zależności</span>
              </div>
              <select
                value={selectedEdge.type_key}
                onChange={(e) => {
                  const nextTypeKey = e.target.value;
                  const nextRtype = rtypes.find((r) => r.key === nextTypeKey);
                  const allowed = new Set(Object.keys(nextRtype?.schema.properties ?? {}));
                  const preserved: Record<string, EdgePropValue> = {};
                  for (const [k, v] of Object.entries(selectedEdge.properties)) {
                    if (
                      NON_PROPAGATING_REL_TYPES.has(nextTypeKey) &&
                      (k === 'dependency_weight' ||
                        k === 'dependency_group' ||
                        k === 'dependency_operator' ||
                        k === 'minimum_required')
                    ) {
                      continue;
                    }
                    if (allowed.has(k) || k === 'functions' || k === 'source_handle' || k === 'target_handle') {
                      preserved[k] = v;
                    }
                  }
                  safePatchEdge({ type_key: nextTypeKey, properties: preserved });
                }}
              >
                {rtypes.map((r) => (
                  <option key={r.key} value={r.key}>
                    {r.key}
                  </option>
                ))}
              </select>
            </label>

            <InspectorSection title={t('inspector.relPropagation.sectionTitle')} defaultOpen>
              <RelationshipPropagationEditor
                edge={selectedEdge}
                model={model}
                schema={selectedRtype?.schema}
                disabled={busy || viewEditLocked}
                onPatchEdge={safePatchEdge}
                onPatchEdgesBatch={safePatchEdgesBatch}
              />
            </InspectorSection>

            {selectedRtype && (
              <DynamicFields
                key={`${selectedEdge.id}:${selectedEdge.type_key}`}
                schema={selectedRtype.schema}
                values={selectedEdge.properties}
                excludeKeys={EDGE_PROPAGATION_DEDICATED_KEYS}
                onChange={(properties) => safePatchEdge({ properties })}
              />
            )}

            <InspectorSection title={t('inspector.relationshipFunctions')}>
              {(() => {
                const srcNode = model.components.find((c) => c.id === selectedEdge.source);
                const tgtNode = model.components.find((c) => c.id === selectedEdge.target);
                const srcType = srcNode
                  ? types.find((t) => t.key === srcNode.type_key && t.version === srcNode.type_version)
                  : undefined;
                const tgtType = tgtNode
                  ? types.find((t) => t.key === tgtNode.type_key && t.version === tgtNode.type_version)
                  : undefined;
                const compatibleFns = getCompatibleFunctions(selectedEdge.type_key, srcType, tgtType);
                const activeFns: RelationshipFunctionItem[] = Array.isArray(selectedEdge.properties.functions)
                  ? (selectedEdge.properties.functions as RelationshipFunctionItem[])
                  : [];

                const setEdgeFns = (nextFns: RelationshipFunctionItem[]) => {
                  const nextProps: Record<string, EdgePropValue> = { ...selectedEdge.properties };
                  if (nextFns.length === 0) delete nextProps.functions;
                  else nextProps.functions = nextFns;
                  safePatchEdge({ properties: nextProps });
                };

                const handleApplySuggestedDefaults = () => {
                  const suggested = suggestEdgeDefaults(
                    selectedEdge.type_key,
                    srcNode,
                    tgtNode,
                    tgtType
                  );
                  const allowed = new Set(Object.keys(selectedRtype?.schema.properties ?? {}));
                  const filtered: Record<string, EdgePropValue> = { ...selectedEdge.properties };
                  for (const [k, v] of Object.entries(suggested)) {
                    if (allowed.has(k)) filtered[k] = v;
                  }
                  safePatchEdge({ properties: filtered });
                };

                return (
                  <>
                    <button
                      type="button"
                      className="btn-xs rel-defaults-btn"
                      onClick={handleApplySuggestedDefaults}
                      title="Uzupełnij sensowny protokół, port, szyfrowanie i parametry dopasowane do tej pary komponentów"
                    >
                      <Wand2 size={12} /> Uzupełnij sensowne domyślne ({srcNode?.name ?? '?'} →{' '}
                      {tgtNode?.name ?? '?'})
                    </button>

                    <div className="rel-fn-section">
                      <div className="rel-fn-header">
                        <span>
                          <SlidersHorizontal size={12} /> Funkcje i reguły na połączeniu
                        </span>
                        <span className="unit-tag">
                          {activeFns.filter((f) => f.enabled).length}/{activeFns.length} akt.
                        </span>
                      </div>
                      <small className="field-hint">
                        Dodaj operatory działające na tej relacji (np. mTLS, Circuit Breaker, Retry, Rate Limit, WORM). Mają realny wpływ na symulacje ataków i awarii.
                      </small>

                      {activeFns.length > 0 && (
                        <div className="rel-fn-pipeline">
                          {activeFns.map((fn, idx) => {
                            const tpl = RELATIONSHIP_FUNCTION_CATALOG.find((t) => t.key === fn.key);
                            const catMeta = REL_FUNC_CATEGORY_META[fn.category] ?? {
                              label: fn.category,
                              color: 'var(--accent)',
                            };
                            return (
                              <div
                                key={fn.id}
                                className={`rel-fn-card${fn.enabled ? '' : ' is-disabled'}`}
                                style={{ borderLeftColor: catMeta.color }}
                              >
                                <div className="rel-fn-card-head">
                                  <label className="rel-fn-toggle">
                                    <input
                                      type="checkbox"
                                      checked={fn.enabled}
                                      onChange={(e) =>
                                        setEdgeFns(
                                          activeFns.map((item) =>
                                            item.id === fn.id
                                              ? { ...item, enabled: e.target.checked }
                                              : item
                                          )
                                        )
                                      }
                                    />
                                    <strong>{fn.name}</strong>
                                  </label>
                                  <div className="rel-fn-card-actions">
                                    <button
                                      type="button"
                                      className="icon-btn"
                                      disabled={idx === 0}
                                      title="Przesuń wyżej"
                                      onClick={() => {
                                        const copy = [...activeFns];
                                        [copy[idx - 1], copy[idx]] = [copy[idx], copy[idx - 1]];
                                        setEdgeFns(copy);
                                      }}
                                    >
                                      <ArrowUp size={11} />
                                    </button>
                                    <button
                                      type="button"
                                      className="icon-btn"
                                      disabled={idx === activeFns.length - 1}
                                      title="Przesuń niżej"
                                      onClick={() => {
                                        const copy = [...activeFns];
                                        [copy[idx + 1], copy[idx]] = [copy[idx], copy[idx + 1]];
                                        setEdgeFns(copy);
                                      }}
                                    >
                                      <ArrowDown size={11} />
                                    </button>
                                    <button
                                      type="button"
                                      className="icon-btn"
                                      title="Usuń funkcję"
                                      onClick={() =>
                                        setEdgeFns(activeFns.filter((item) => item.id !== fn.id))
                                      }
                                    >
                                      <Trash2 size={11} />
                                    </button>
                                  </div>
                                </div>

                                <div className="rel-fn-meta-row">
                                  <span
                                    className="rel-fn-cat-pill"
                                    style={{ color: catMeta.color, borderColor: `${catMeta.color}55` }}
                                  >
                                    {catMeta.label}
                                  </span>
                                  {tpl?.impactTag && (
                                    <span className="rel-fn-impact-pill">{tpl.impactTag}</span>
                                  )}
                                </div>

                                {tpl && tpl.paramDefs.length > 0 && fn.enabled && (
                                  <div className="rel-fn-params">
                                    {tpl.paramDefs.map((pdef) => {
                                      const curVal = fn.params[pdef.key];
                                      const updateParam = (val: PropValue) =>
                                        setEdgeFns(
                                          activeFns.map((item) =>
                                            item.id === fn.id
                                              ? { ...item, params: { ...item.params, [pdef.key]: val } }
                                              : item
                                          )
                                        );
                                      return (
                                        <label key={pdef.key} className="rel-fn-param-row">
                                          <span>
                                            {pdef.label}
                                            {pdef.unit ? ` (${pdef.unit})` : ''}
                                          </span>
                                          {pdef.type === 'boolean' ? (
                                            <input
                                              type="checkbox"
                                              checked={Boolean(curVal)}
                                              onChange={(e) => updateParam(e.target.checked)}
                                            />
                                          ) : pdef.type === 'select' ? (
                                            <select
                                              value={String(curVal ?? '')}
                                              onChange={(e) => updateParam(e.target.value)}
                                            >
                                              {(pdef.options ?? []).map((opt) => (
                                                <option key={opt.value} value={opt.value}>
                                                  {opt.label}
                                                </option>
                                              ))}
                                            </select>
                                          ) : pdef.type === 'number' ? (
                                            <input
                                              type="number"
                                              min={pdef.min}
                                              max={pdef.max}
                                              value={curVal === undefined ? '' : Number(curVal)}
                                              onChange={(e) => {
                                                const n = Number(e.target.value);
                                                if (!Number.isNaN(n)) updateParam(n);
                                              }}
                                            />
                                          ) : (
                                            <input
                                              type="text"
                                              value={String(curVal ?? '')}
                                              onChange={(e) => updateParam(e.target.value)}
                                            />
                                          )}
                                        </label>
                                      );
                                    })}
                                  </div>
                                )}
                              </div>
                            );
                          })}
                        </div>
                      )}

                      <div className="rel-fn-add-row">
                        <Plus size={12} />
                        <select
                          value=""
                          onChange={(e) => {
                            const tpl = compatibleFns.find((f) => f.key === e.target.value);
                            if (tpl) setEdgeFns([...activeFns, instantiateRelFunction(tpl)]);
                          }}
                        >
                          <option value="">
                            Dodaj funkcję dopasowaną do {selectedEdge.type_key} ({compatibleFns.length})...
                          </option>
                          {compatibleFns.map((f) => (
                            <option key={f.key} value={f.key}>
                              [{REL_FUNC_CATEGORY_META[f.category].label}] {f.name} - {f.impactTag}
                            </option>
                          ))}
                        </select>
                      </div>
                    </div>
                  </>
                );
              })()}
            </InspectorSection>

            <button
              type="button"
              className="btn-danger-full"
              onClick={safeDeleteSelected}
            >
              <Trash2 size={13} /> Usuń zależność
            </button>
          </Fragment>
        ) : isOverview ? (
          <div className="overview-box">
            <div className="mini-kpis">
              <div className="mini-kpi">
                <span>{t('inspector.components')}</span>
                <strong>{model.components.length}</strong>
              </div>
              <div className="mini-kpi">
                <span>{t('inspector.relations')}</span>
                <strong>{model.relationships.length}</strong>
              </div>
              <div className="mini-kpi mini-kpi-wide">
                <span>{t('inspector.declaredCost')}</span>
                <strong>{formatPln(totalMonthlyCost)}</strong>
              </div>
            </div>
          </div>
        ) : (
          <p className="muted-text">{t('inspector.empty')}</p>
        )}
      </fieldset>

      {isOverview && (
        <>
          <InspectorSection title={t('inspector.relationships')} count={model.relationships.length}>
            <ModelRelationshipList
              relationships={model.relationships}
              componentsById={componentsById}
              onSelect={onSelect}
            />
          </InspectorSection>

          <InspectorSection title={t('inspector.variantsSnapshots')} count={snapshots.length}>
            <div className="btn-row">
              <button
                disabled={!hasTwin || busy || dirty}
                onClick={onCloneTwin}
                title="Utwórz wariant do eksperymentów what-if"
              >
                <Copy size={13} /> Klonuj
              </button>
              <button
                disabled={!hasTwin || busy || dirty}
                onClick={onCreateSnapshot}
                title="Zapisz niezmienny snapshot bieżącej rewizji"
              >
                <Camera size={13} /> Snapshot
              </button>
            </div>
            {snapshots.length > 0 && (
              <div className="snapshot-list">
                {snapshots.map((s) => (
                  <button
                    key={s.id}
                    className="snapshot-row"
                    disabled={busy}
                    onClick={() => onLoadSnapshot(s.id)}
                    title="Wczytaj ten snapshot do edytora"
                  >
                    <strong>{s.name}</strong>
                    <small>rew. {s.revision}</small>
                  </button>
                ))}
              </div>
            )}
          </InspectorSection>
        </>
      )}
    </aside>
  );
}
