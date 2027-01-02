import { useState } from 'react';
import { Briefcase, Copy, Workflow, X } from 'lucide-react';
import { api } from '../api/client';
import { useI18n } from '../i18n';
import type {
  BehaviorFlowBlockMeta,
  BehaviorFlowItem,
  ComponentNode,
  SignalDefinitionItem,
} from '../types/infratwin';
import {
  UnrealFlowGraphEditor,
  normalizeFlowNodesForApi,
  resolveEntryNodeId,
  type FlowGraphEdgeSpec,
  type FlowGraphNodeSpec,
} from './UnrealFlowGraphEditor';

interface Props {
  projectId: string;
  flow: BehaviorFlowItem;
  blockCatalog: BehaviorFlowBlockMeta[];
  components: ComponentNode[];
  signals?: SignalDefinitionItem[];
  onClose: () => void;
  onSaved: (updated: BehaviorFlowItem) => void;
  onCloneAndEdit: (flow: BehaviorFlowItem) => Promise<void>;
}

export function BehaviorFlowEditorModal({
  projectId,
  flow,
  blockCatalog,
  components,
  signals = [],
  onClose,
  onSaved,
  onCloneAndEdit,
}: Props) {
  const { locale, t } = useI18n();
  const readOnly = flow.is_builtin;
  const rawGraph = (flow.graph || {}) as {
    nodes?: FlowGraphNodeSpec[];
    edges?: FlowGraphEdgeSpec[];
    sla_target_ms?: number | null;
    entry_node_id?: string | null;
    owner_component_uid?: string | null;
  };

  const [name, setName] = useState(locale === 'pl' ? flow.name_pl || flow.name : flow.name);
  const [description, setDescription] = useState(flow.description || '');
  const [slaTargetMs, setSlaTargetMs] = useState<string>(
    rawGraph.sla_target_ms != null ? String(rawGraph.sla_target_ms) : ''
  );
  const [nodes, setNodes] = useState<FlowGraphNodeSpec[]>(() =>
    Array.isArray(rawGraph.nodes) ? rawGraph.nodes.map((n) => ({ ...n, params: { ...(n.params ?? {}) } })) : []
  );
  const [edges, setEdges] = useState<FlowGraphEdgeSpec[]>(() =>
    Array.isArray(rawGraph.edges) ? rawGraph.edges.map((e) => ({ ...e })) : []
  );
  const [saving, setSaving] = useState(false);
  const [cloning, setCloning] = useState(false);
  const [error, setError] = useState('');

  const handleClone = async () => {
    if (cloning) return;
    setCloning(true);
    setError('');
    try {
      await onCloneAndEdit(flow);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setCloning(false);
    }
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
      const trimmedName = name.trim();
      const namePatch =
        locale === 'pl'
          ? { name_pl: trimmedName || flow.name_pl || flow.name }
          : { name: trimmedName || flow.name };
      const normalizedNodes = normalizeFlowNodesForApi(nodes);
      const updated = await api.updateBehaviorFlow(projectId, flow.id, {
        ...namePatch,
        description: description.trim(),
        graph: {
          schema_version: 'block_flow_v1',
          entry_node_id: resolveEntryNodeId(normalizedNodes),
          owner_component_uid: rawGraph.owner_component_uid ?? null,
          nodes: normalizedNodes,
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
              disabled={cloning}
              data-testid="flow-editor-clone-btn"
              onClick={() => void handleClone()}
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

          <UnrealFlowGraphEditor
            projectId={projectId}
            flowKind={flow.flow_kind}
            nodes={nodes}
            edges={edges}
            blockCatalog={blockCatalog}
            components={components}
            signals={signals}
            readOnly={readOnly}
            onChangeNodes={setNodes}
            onChangeEdges={setEdges}
          />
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
