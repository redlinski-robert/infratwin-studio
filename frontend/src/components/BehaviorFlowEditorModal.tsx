import { useMemo, useState } from 'react';
import { ArrowRight, Briefcase, Copy, Plus, Trash2, Workflow, X } from 'lucide-react';
import { api } from '../api/client';
import { useI18n } from '../i18n';
import type {
  BehaviorFlowBlockMeta,
  BehaviorFlowItem,
  ComponentNode,
} from '../types/infratwin';

interface BlockNode {
  id: string;
  block_type: string;
  label: string;
  label_pl?: string;
  component_uid?: string | null;
  actor_role_tag?: string | null;
  params?: Record<string, unknown>;
  x?: number;
  y?: number;
}

interface BlockEdge {
  id: string;
  source: string;
  target: string;
  condition?: string;
  label?: string;
}

interface Props {
  projectId: string;
  flow: BehaviorFlowItem;
  blockCatalog: BehaviorFlowBlockMeta[];
  components: ComponentNode[];
  onClose: () => void;
  onSaved: (updated: BehaviorFlowItem) => void;
  onCloneAndEdit: (flow: BehaviorFlowItem) => Promise<void>;
}

const DEFAULT_FALLBACK_BLOCKS: BehaviorFlowBlockMeta[] = [
  { block_type: 'trigger', flow_kinds: ['bot_workflow'], label: 'Trigger', label_pl: 'Wyzwalacz', default_params: { interval_sec: 5 } },
  { block_type: 'circuit_breaker_gate', flow_kinds: ['bot_workflow'], label: 'Circuit Breaker Gate', label_pl: 'Bramka Circuit Breaker', default_params: { failure_threshold_pct: 50, open_sec: 15 } },
  { block_type: 'http_call', flow_kinds: ['bot_workflow'], label: 'HTTP Call', label_pl: 'Wywołanie HTTP', default_params: { timeout_sec: 2 } },
  { block_type: 'status_branch', flow_kinds: ['bot_workflow'], label: 'Status Branch', label_pl: 'Rozgałęzienie statusu', default_params: {} },
  { block_type: 'backoff_delay', flow_kinds: ['bot_workflow'], label: 'Backoff Delay', label_pl: 'Opóźnienie Backoff', default_params: { base_sec: 1, max_retries: 3 } },
  { block_type: 'dead_letter', flow_kinds: ['bot_workflow'], label: 'Dead Letter', label_pl: 'Kolejka błędów', default_params: {} },
  { block_type: 'business_trigger', flow_kinds: ['business_process'], label: 'Process Start', label_pl: 'Start procesu', default_params: {} },
  { block_type: 'business_step', flow_kinds: ['business_process'], label: 'Business Step', label_pl: 'Krok biznesowy', default_params: { expected_latency_ms: 120 } },
  { block_type: 'component_call', flow_kinds: ['business_process'], label: 'Component Call', label_pl: 'Wywołanie komponentu', default_params: { expected_latency_ms: 180 } },
  { block_type: 'decision_gate', flow_kinds: ['business_process', 'decision_modifier'], label: 'Decision Gate', label_pl: 'Bramka decyzyjna', default_params: {} },
  { block_type: 'sla_timer', flow_kinds: ['business_process'], label: 'SLA Timer', label_pl: 'Timer SLA', default_params: { sla_limit_ms: 2500 } },
  { block_type: 'business_complete', flow_kinds: ['business_process'], label: 'Complete', label_pl: 'Zakończenie', default_params: {} },
  { block_type: 'business_compensate', flow_kinds: ['business_process'], label: 'Compensate', label_pl: 'Kompensacja', default_params: {} },
  { block_type: 'mas_observe', flow_kinds: ['ai_agent_policy'], label: 'Observe State', label_pl: 'Obserwacja', default_params: {} },
  { block_type: 'shared_memory_read', flow_kinds: ['ai_agent_policy'], label: 'Memory Read', label_pl: 'Odczyt pamięci', default_params: {} },
  { block_type: 'llm_plan', flow_kinds: ['ai_agent_policy'], label: 'LLM Turn', label_pl: 'Tura LLM', default_params: {} },
  { block_type: 'a2a_or_blackboard', flow_kinds: ['ai_agent_policy'], label: 'Delegate / Blackboard', label_pl: 'Delegacja / Tablica', default_params: {} },
  { block_type: 'pheromone_deposit', flow_kinds: ['ai_agent_policy'], label: 'Deposit Pheromone', label_pl: 'Depozyt feromonu', default_params: {} },
];

export function BehaviorFlowEditorModal({
  projectId,
  flow,
  blockCatalog,
  components,
  onClose,
  onSaved,
  onCloneAndEdit,
}: Props) {
  const { locale, t } = useI18n();
  const readOnly = flow.is_builtin;
  const rawGraph = (flow.graph || {}) as {
    nodes?: BlockNode[];
    edges?: BlockEdge[];
    sla_target_ms?: number | null;
    entry_node_id?: string | null;
  };

  const [name, setName] = useState(locale === 'pl' ? flow.name_pl || flow.name : flow.name);
  const [description, setDescription] = useState(flow.description || '');
  const [slaTargetMs, setSlaTargetMs] = useState<string>(
    rawGraph.sla_target_ms != null ? String(rawGraph.sla_target_ms) : ''
  );
  const [nodes, setNodes] = useState<BlockNode[]>(() =>
    Array.isArray(rawGraph.nodes) ? rawGraph.nodes.map((n) => ({ ...n })) : []
  );
  const [edges, setEdges] = useState<BlockEdge[]>(() =>
    Array.isArray(rawGraph.edges) ? rawGraph.edges.map((e) => ({ ...e })) : []
  );
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(() =>
    Array.isArray(rawGraph.nodes) && rawGraph.nodes[0] ? rawGraph.nodes[0].id : null
  );
  const [newEdgeTarget, setNewEdgeTarget] = useState<string>('');
  const [newEdgeCondition, setNewEdgeCondition] = useState<string>('always');
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState('');

  const palette = useMemo(() => {
    const source = blockCatalog.length > 0 ? blockCatalog : DEFAULT_FALLBACK_BLOCKS;
    const filtered = source.filter((b) => b.flow_kinds.includes(flow.flow_kind));
    return filtered.length > 0 ? filtered : source;
  }, [blockCatalog, flow.flow_kind]);

  const selectedNode = useMemo(
    () => nodes.find((n) => n.id === selectedNodeId) ?? null,
    [nodes, selectedNodeId]
  );

  const outgoingEdges = useMemo(
    () => edges.filter((e) => e.source === selectedNodeId),
    [edges, selectedNodeId]
  );

  const handleAddBlock = (meta: BehaviorFlowBlockMeta) => {
    if (readOnly) return;
    const idx = nodes.length + 1;
    const id = `${meta.block_type}_${idx}`;
    const newNode: BlockNode = {
      id,
      block_type: meta.block_type,
      label: meta.label,
      label_pl: meta.label_pl,
      params: { ...meta.default_params },
      x: nodes.length * 210,
      y: 80,
    };
    setNodes((prev) => [...prev, newNode]);
    if (selectedNodeId) {
      const edgeId = `e_${Date.now().toString(36).slice(-4)}_${edges.length + 1}`;
      setEdges((prev) => [
        ...prev,
        { id: edgeId, source: selectedNodeId, target: id, condition: 'always' },
      ]);
    }
    setSelectedNodeId(id);
  };

  const handleDeleteNode = (nodeId: string) => {
    if (readOnly) return;
    setNodes((prev) => prev.filter((n) => n.id !== nodeId));
    setEdges((prev) => prev.filter((e) => e.source !== nodeId && e.target !== nodeId));
    if (selectedNodeId === nodeId) {
      setSelectedNodeId(null);
    }
  };

  const patchSelectedNode = (patch: Partial<BlockNode>) => {
    if (readOnly || !selectedNodeId) return;
    setNodes((prev) => prev.map((n) => (n.id === selectedNodeId ? { ...n, ...patch } : n)));
  };

  const handleAddEdge = () => {
    if (readOnly || !selectedNodeId || !newEdgeTarget || selectedNodeId === newEdgeTarget) return;
    const id = `e_${edges.length + 1}_${Date.now().toString(36).slice(-3)}`;
    setEdges((prev) => [
      ...prev,
      { id, source: selectedNodeId, target: newEdgeTarget, condition: newEdgeCondition.trim() || 'always' },
    ]);
    setNewEdgeTarget('');
  };

  const handleDeleteEdge = (edgeId: string) => {
    if (readOnly) return;
    setEdges((prev) => prev.filter((e) => e.id !== edgeId));
  };

  const handleSave = async () => {
    if (readOnly || saving) return;
    setSaving(true);
    setError('');
    try {
      const parsedSla = slaTargetMs.trim() ? Number(slaTargetMs) : null;
      const boundCompUids = Array.from(
        new Set(nodes.map((n) => n.component_uid).filter((v): v is string => Boolean(v)))
      );
      const roleTags = Array.from(
        new Set(nodes.map((n) => n.actor_role_tag).filter((v): v is string => Boolean(v)))
      );
      const updated = await api.updateBehaviorFlow(projectId, flow.id, {
        name: name.trim() || flow.name,
        name_pl: name.trim() || flow.name_pl,
        description: description.trim(),
        graph: {
          schema_version: 'block_flow_v1',
          entry_node_id: nodes[0]?.id ?? null,
          nodes,
          edges,
          target_component_uids: boundCompUids,
          actor_role_tags: roleTags,
          sla_target_ms: parsedSla && Number.isFinite(parsedSla) && parsedSla > 0 ? parsedSla : null,
        },
      });
      onSaved(updated);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setSaving(false);
    }
  };

  const FlowIcon = flow.flow_kind === 'business_process' ? Briefcase : Workflow;

  return (
    <div
      className="modal-backdrop"
      role="dialog"
      aria-modal="true"
      aria-label={t('behavioral.flowEditor.title')}
      data-testid={`behavior-flow-editor-${flow.flow_kind}`}
    >
      <div className="modal-card behavioral-editor-modal behavioral-flow-modal">
        <header className="behavioral-editor-header">
          <div className="behavioral-editor-title">
            <FlowIcon size={16} />
            <strong>{name}</strong>
            <span className="behavioral-dock-type-pill">
              {t(`behavioral.flowKind.${flow.flow_kind}`)}
            </span>
            <span className={`behavioral-dock-badge scope-${flow.scope}`}>{flow.scope}</span>
          </div>
          <button type="button" className="btn-xs" aria-label={t('common.close')} onClick={onClose}>
            <X size={14} />
          </button>
        </header>

        {readOnly && (
          <div className="behavioral-editor-readonly-banner" data-testid="flow-editor-readonly">
            <span>{t('behavioral.readOnlyBuiltin')}</span>
            <button
              type="button"
              className="btn-xs primary"
              data-testid="flow-editor-clone-btn"
              onClick={() => void onCloneAndEdit(flow)}
            >
              <Copy size={12} />
              {t('behavioral.cloneAndEdit')}
            </button>
          </div>
        )}

        {error && (
          <div className="behavioral-dock-error" role="alert">
            {error}
          </div>
        )}

        <div className="behavioral-editor-body">
          <section className="behavioral-editor-section">
            <div className="behavioral-editor-grid-3">
              <label>
                <span>{t('behavioral.fieldName')}</span>
                <input
                  type="text"
                  disabled={readOnly}
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  data-testid="flow-editor-name"
                />
              </label>
              <label>
                <span>{t('behavioral.flowEditor.slaTargetMs')}</span>
                <input
                  type="number"
                  min={1}
                  max={86400000}
                  disabled={readOnly}
                  value={slaTargetMs}
                  placeholder="2500"
                  onChange={(e) => setSlaTargetMs(e.target.value)}
                  data-testid="flow-editor-sla"
                />
              </label>
              <label>
                <span>{t('behavioral.fieldDescription')}</span>
                <input
                  type="text"
                  disabled={readOnly}
                  value={description}
                  onChange={(e) => setDescription(e.target.value)}
                />
              </label>
            </div>
          </section>

          <div className="behavioral-flow-workspace">
            <aside className="behavioral-flow-palette" data-testid="flow-editor-palette">
              <h4 className="behavioral-editor-heading">{t('behavioral.flowEditor.palette')}</h4>
              <div className="behavioral-flow-palette-list">
                {palette.map((meta) => (
                  <button
                    key={meta.block_type}
                    type="button"
                    className="behavioral-flow-palette-btn"
                    disabled={readOnly}
                    data-testid={`flow-palette-${meta.block_type}`}
                    onClick={() => handleAddBlock(meta)}
                  >
                    <Plus size={12} />
                    <span>{locale === 'pl' ? meta.label_pl : meta.label}</span>
                  </button>
                ))}
              </div>
            </aside>

            <section className="behavioral-flow-canvas" data-testid="flow-editor-canvas">
              <h4 className="behavioral-editor-heading">
                {t('behavioral.flowEditor.canvas')} ({nodes.length})
              </h4>
              <div className="behavioral-flow-blocks-grid">
                {nodes.map((node, index) => {
                  const isSelected = node.id === selectedNodeId;
                  const outEdges = edges.filter((e) => e.source === node.id);
                  const boundComp = components.find(
                    (c) => c.id === node.component_uid || c.component_uid === node.component_uid
                  );
                  return (
                    <div
                      key={node.id}
                      role="button"
                      tabIndex={0}
                      className={`behavioral-flow-block${isSelected ? ' is-selected' : ''}`}
                      data-testid={`flow-block-${node.id}`}
                      onClick={() => setSelectedNodeId(node.id)}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter' || e.key === ' ') setSelectedNodeId(node.id);
                      }}
                    >
                      <div className="behavioral-flow-block-head">
                        <span className="behavioral-flow-step-num">{index + 1}</span>
                        <code>{node.block_type}</code>
                        {!readOnly && (
                          <button
                            type="button"
                            className="btn-xs danger"
                            title={t('behavioral.flowEditor.deleteBlock')}
                            data-testid={`flow-delete-block-${node.id}`}
                            onClick={(e) => {
                              e.stopPropagation();
                              handleDeleteNode(node.id);
                            }}
                          >
                            <Trash2 size={11} />
                          </button>
                        )}
                      </div>
                      <strong className="behavioral-flow-block-label">
                        {locale === 'pl' ? node.label_pl || node.label : node.label}
                      </strong>
                      {(boundComp || node.component_uid) && (
                        <span className="behavioral-flow-comp-pill">
                          {boundComp ? boundComp.name : node.component_uid}
                        </span>
                      )}
                      {outEdges.length > 0 && (
                        <div className="behavioral-flow-block-edges">
                          {outEdges.map((edge) => {
                            const tgt = nodes.find((n) => n.id === edge.target);
                            return (
                              <span key={edge.id} className="behavioral-flow-edge-chip">
                                <ArrowRight size={10} />
                                {tgt ? (locale === 'pl' ? tgt.label_pl || tgt.label : tgt.label) : edge.target}
                                {edge.condition && edge.condition !== 'always' ? ` [${edge.condition}]` : ''}
                              </span>
                            );
                          })}
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            </section>

            <aside className="behavioral-flow-inspector" data-testid="flow-editor-inspector">
              <h4 className="behavioral-editor-heading">{t('behavioral.flowEditor.inspector')}</h4>
              {!selectedNode ? (
                <p className="behavioral-dock-empty">{t('behavioral.flowEditor.noSelection')}</p>
              ) : (
                <div className="behavioral-flow-inspector-form">
                  <label>
                    <span>{t('behavioral.flowEditor.blockLabel')}</span>
                    <input
                      type="text"
                      disabled={readOnly}
                      value={locale === 'pl' ? selectedNode.label_pl || selectedNode.label : selectedNode.label}
                      onChange={(e) =>
                        patchSelectedNode({ label: e.target.value, label_pl: e.target.value })
                      }
                      data-testid="flow-inspector-label"
                    />
                  </label>
                  <label>
                    <span>{t('behavioral.flowEditor.boundComponent')}</span>
                    <select
                      disabled={readOnly}
                      value={selectedNode.component_uid || ''}
                      onChange={(e) => patchSelectedNode({ component_uid: e.target.value || null })}
                      data-testid="flow-inspector-component"
                    >
                      <option value="">{t('behavioral.editor.noComponent')}</option>
                      {components.map((c) => (
                        <option key={c.id} value={c.component_uid || c.id}>
                          {c.name}
                        </option>
                      ))}
                    </select>
                  </label>
                  <label>
                    <span>{t('behavioral.flowEditor.actorRoleTag')}</span>
                    <input
                      type="text"
                      disabled={readOnly}
                      value={selectedNode.actor_role_tag || ''}
                      onChange={(e) => patchSelectedNode({ actor_role_tag: e.target.value || null })}
                      placeholder="end_user / api_client / coordinator"
                    />
                  </label>

                  <div className="behavioral-flow-edges-panel">
                    <strong>{t('behavioral.flowEditor.edgesTitle')}</strong>
                    {outgoingEdges.map((e) => (
                      <div key={e.id} className="behavioral-flow-edge-row">
                        <span>
                          → <code>{e.target}</code> ({e.condition || 'always'})
                        </span>
                        {!readOnly && (
                          <button
                            type="button"
                            className="btn-xs danger"
                            onClick={() => handleDeleteEdge(e.id)}
                          >
                            <Trash2 size={10} />
                          </button>
                        )}
                      </div>
                    ))}
                    {!readOnly && (
                      <div className="behavioral-flow-add-edge">
                        <select
                          value={newEdgeTarget}
                          onChange={(e) => setNewEdgeTarget(e.target.value)}
                          data-testid="flow-edge-target-select"
                        >
                          <option value="">→ target…</option>
                          {nodes
                            .filter((n) => n.id !== selectedNode.id)
                            .map((n) => (
                              <option key={n.id} value={n.id}>
                                {n.label}
                              </option>
                            ))}
                        </select>
                        <input
                          type="text"
                          value={newEdgeCondition}
                          onChange={(e) => setNewEdgeCondition(e.target.value)}
                          placeholder={t('behavioral.flowEditor.edgeCondition')}
                        />
                        <button
                          type="button"
                          className="btn-xs"
                          disabled={!newEdgeTarget}
                          onClick={handleAddEdge}
                        >
                          <Plus size={11} />
                          {t('behavioral.flowEditor.addEdge')}
                        </button>
                      </div>
                    )}
                  </div>
                </div>
              )}
            </aside>
          </div>
        </div>

        <footer className="behavioral-editor-footer">
          <button type="button" className="btn-xs" onClick={onClose}>
            {t('behavioral.cancel')}
          </button>
          {!readOnly && (
            <button
              type="button"
              className="btn-xs primary"
              disabled={saving}
              data-testid="flow-editor-save-btn"
              onClick={() => void handleSave()}
            >
              {t('behavioral.saveChanges')}
            </button>
          )}
        </footer>
      </div>
    </div>
  );
}
