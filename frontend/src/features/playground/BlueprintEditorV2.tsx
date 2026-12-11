/**
 * Visual Blueprint Editor V2 powered by InfraTwin's existing `@xyflow/react` library (Section 9).
 *
 * Features:
 * - Full-canvas pan, zoom, grid, drag-and-drop node placement, multi-select
 * - Color-coded typed input/output port sockets (16 port types, control/event distinct from value)
 * - Live type & physical unit validation on wire connection (forbids s + % without Convert Unit)
 * - Live evaluated values rendered directly on output ports + error/cycle badges
 * - Searchable Operator Palette (Arithmetic, Math, Logic, Temporal, Signal, Domain, Custom Tiles)
 * - Reusable Custom Function & Subgraph Tile creation from selected nodes (Section 9.3)
 * - Comment boxes, duplicate, delete, undo/redo, JSON export/import
 */
import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Background,
  Controls,
  Handle,
  MiniMap,
  Position,
  ReactFlow,
  type Connection,
  type Edge,
  type Node,
  type NodeChange,
  type NodeProps,
  type EdgeChange,
  applyNodeChanges,
  applyEdgeChanges,
} from '@xyflow/react';
import '@xyflow/react/dist/style.css';
import {
  AlertTriangle,
  Box,
  CheckCircle2,
  Copy,
  Download,
  FolderPlus,
  MessageSquarePlus,
  Plus,
  Search,
  Trash2,
  Upload,
} from 'lucide-react';
import {
  BLUEPRINT_OP_BY_TYPE,
  BLUEPRINT_OPERATORS_LOCAL,
  PORT_TYPE_META,
  evaluateBlueprintPreviewLocal,
  validateBlueprintLocal,
} from './playgroundV2Local';
import type {
  BlueprintEdgeSpec,
  BlueprintGraphSpec,
  BlueprintNodeSpec,
  CurveSpec,
  CustomExpressionSpec,
  NamedNoiseSource,
  SimulationTickFrameV2,
} from './typesV2';

interface BlueprintTileData extends Record<string, unknown> {
  spec: BlueprintNodeSpec;
  portValues: Record<string, number | boolean | string>;
  hasError: boolean;
  errorText?: string;
  isOutputNode: boolean;
  customFunctions: CustomExpressionSpec[];
  curves: CurveSpec[];
  noiseLibrary: NamedNoiseSource[];
  modelComponents: { id: string; name: string }[];
  onParamChange: (nodeId: string, key: string, value: unknown) => void;
  onSetOutput: (nodeId: string) => void;
  onDelete: (nodeId: string) => void;
}

function BlueprintTileNode({ id, data, selected }: NodeProps<Node<BlueprintTileData>>) {
  const { spec, portValues, hasError, errorText, isOutputNode, customFunctions, curves, noiseLibrary, modelComponents, onParamChange, onSetOutput, onDelete } = data;
  const op = BLUEPRINT_OP_BY_TYPE.get(spec.op_type);
  const inputs = op?.inputs ?? [];
  const outputs = op?.outputs ?? [];
  const purity = op?.purity ?? 'pure';

  return (
    <div
      className={`pg2-bp-node ${selected ? 'selected' : ''} ${hasError ? 'error' : ''} ${isOutputNode ? 'output' : ''}`}
      data-testid={`bp-node-${id}`}
    >
      <div className={`pg2-bp-node-head cat-${op?.category ?? 'arithmetic'}`}>
        <span className="pg2-bp-node-title" title={op?.description ?? spec.op_type}>
          {spec.label || op?.label || spec.op_type}
        </span>
        <span className="pg2-bp-node-badges">
          {op?.breaks_cycle && <span className="pg2-micro-badge">Z⁻¹</span>}
          {purity === 'event_emitter' && <span className="pg2-micro-badge">EVT</span>}
          <button
            type="button"
            className={`pg2-icon-tiny ${isOutputNode ? 'active' : ''}`}
            title="Set as Blueprint Output"
            onClick={(e) => { e.stopPropagation(); onSetOutput(id); }}
          >
            OUT
          </button>
          <button
            type="button"
            className="pg2-icon-tiny"
            title="Delete node"
            onClick={(e) => { e.stopPropagation(); onDelete(id); }}
          >
            ×
          </button>
        </span>
      </div>

      <div className="pg2-bp-node-body">
        <div className="pg2-bp-ports-col">
          {inputs.map((inp) => {
            const meta = PORT_TYPE_META[inp.port_type];
            return (
              <div key={inp.name} className="pg2-bp-port pg2-bp-port-in">
                <Handle
                  type="target"
                  position={Position.Left}
                  id={inp.name}
                  style={{ background: meta.color, width: 10, height: 10, border: '1px solid var(--bg-panel)' }}
                />
                <span className="pg2-bp-port-name">{inp.name}</span>
                <span className="pg2-bp-port-type" style={{ color: meta.color }}>
                  {inp.unit ?? meta.label}
                </span>
              </div>
            );
          })}
        </div>

        <div className="pg2-bp-ports-col pg2-bp-ports-right">
          {outputs.map((outp) => {
            const meta = PORT_TYPE_META[outp.port_type];
            const liveVal = portValues?.[outp.name];
            return (
              <div key={outp.name} className="pg2-bp-port pg2-bp-port-out">
                {liveVal !== undefined && (
                  <span className="pg2-bp-live-val" title="Live evaluated port value">
                    {String(liveVal)}
                  </span>
                )}
                <span className="pg2-bp-port-name">{outp.name}</span>
                <span className="pg2-bp-port-type" style={{ color: meta.color }}>
                  {outp.unit ?? meta.label}
                </span>
                <Handle
                  type="source"
                  position={Position.Right}
                  id={outp.name}
                  style={{ background: meta.color, width: 10, height: 10, border: '1px solid var(--bg-panel)' }}
                />
              </div>
            );
          })}
        </div>
      </div>

      {/* Inline quick parameter editor for common tiles */}
      <div className="pg2-bp-node-params nodrag">
        {spec.op_type === 'constant' && (
          <label className="pg2-bp-param-row">
            <span>Val</span>
            <input
              type="number"
              step="0.05"
              value={Number(spec.params.value ?? 0)}
              onChange={(e) => onParamChange(id, 'value', Number(e.target.value))}
            />
          </label>
        )}
        {spec.op_type === 'custom_function' && (
          <label className="pg2-bp-param-row">
            <span>Fn</span>
            <select
              value={String(spec.params.function_id ?? '')}
              onChange={(e) => onParamChange(id, 'function_id', e.target.value)}
            >
              {customFunctions.map((f) => (
                <option key={f.id} value={f.id}>{f.name} (v{f.version})</option>
              ))}
            </select>
          </label>
        )}
        {spec.op_type === 'curve_sample' && (
          <label className="pg2-bp-param-row">
            <span>Curve</span>
            <select
              value={String(spec.params.curve_id ?? '')}
              onChange={(e) => onParamChange(id, 'curve_id', e.target.value)}
            >
              {curves.map((c) => (
                <option key={c.id} value={c.id}>{c.name}</option>
              ))}
            </select>
          </label>
        )}
        {spec.op_type === 'noise_source' && (
          <label className="pg2-bp-param-row">
            <span>Noise</span>
            <select
              value={String(spec.params.noise_id ?? '')}
              onChange={(e) => onParamChange(id, 'noise_id', e.target.value)}
            >
              {noiseLibrary.map((n) => (
                <option key={n.id} value={n.id}>{n.name}</option>
              ))}
            </select>
          </label>
        )}
        {(spec.op_type === 'get_error_rate' || spec.op_type === 'get_latency' || spec.op_type === 'get_resource_utilization' || spec.op_type === 'get_queue_length' || spec.op_type === 'get_availability') && (() => {
          const curCompId = String(spec.params.component_id ?? modelComponents[0]?.id ?? 'lb_1');
          const compOptions =
            modelComponents.length > 0
              ? modelComponents.some((c) => c.id === curCompId)
                ? modelComponents
                : [{ id: curCompId, name: curCompId }, ...modelComponents]
              : [
                  { id: 'lb_1', name: 'lb_1' },
                  { id: 'app_1', name: 'app_1' },
                  { id: 'app_2', name: 'app_2' },
                  { id: 'db_1', name: 'db_1' },
                ];
          return (
            <label className="pg2-bp-param-row">
              <span>Comp</span>
              <select
                value={curCompId}
                onChange={(e) => onParamChange(id, 'component_id', e.target.value)}
              >
                {compOptions.map((c) => (
                  <option key={c.id} value={c.id}>{c.name !== c.id ? `${c.name} (${c.id})` : c.id}</option>
                ))}
              </select>
            </label>
          );
        })()}
        {spec.op_type === 'change_actor_state' && (
          <label className="pg2-bp-param-row">
            <span>State</span>
            <select
              value={String(spec.params.next_state ?? 'switching_target')}
              onChange={(e) => onParamChange(id, 'next_state', e.target.value)}
            >
              <option value="switching_target">switching_target</option>
              <option value="backoff">backoff</option>
              <option value="frustrated">frustrated</option>
              <option value="abandoned">abandoned</option>
            </select>
          </label>
        )}
      </div>

      {hasError && errorText && (
        <div className="pg2-bp-node-err" title={errorText}>
          <AlertTriangle size={11} /> {errorText}
        </div>
      )}
    </div>
  );
}

const NODE_TYPES = { bpTile: BlueprintTileNode };

export interface BlueprintEditorV2Props {
  blueprints: BlueprintGraphSpec[];
  activeBlueprintId: string;
  customFunctions: CustomExpressionSpec[];
  curves: CurveSpec[];
  noiseLibrary: NamedNoiseSource[];
  modelComponents?: { id: string; name: string }[];
  currentFrame: SimulationTickFrameV2 | null;
  onSelectBlueprint: (id: string) => void;
  onChangeBlueprint: (next: BlueprintGraphSpec, label: string) => void;
  onAddBlueprint: (bp: BlueprintGraphSpec) => void;
}

export function BlueprintEditorV2({
  blueprints,
  activeBlueprintId,
  customFunctions,
  curves,
  noiseLibrary,
  modelComponents = [],
  currentFrame,
  onSelectBlueprint,
  onChangeBlueprint,
  onAddBlueprint,
}: BlueprintEditorV2Props) {
  const activeBp = useMemo(
    () => blueprints.find((b) => b.id === activeBlueprintId) ?? blueprints[0],
    [blueprints, activeBlueprintId]
  );

  const [paletteQuery, setPaletteQuery] = useState('');
  const [paletteCat, setPaletteCat] = useState<string>('all');
  const [selectedNodeIds, setSelectedNodeIds] = useState<string[]>([]);
  const [connectError, setConnectError] = useState<string | null>(null);

  const evalResult = useMemo(
    () =>
      activeBp
        ? evaluateBlueprintPreviewLocal(activeBp, currentFrame, customFunctions, curves, noiseLibrary)
        : null,
    [activeBp, currentFrame, customFunctions, curves, noiseLibrary]
  );

  const handleParamChange = useCallback(
    (nodeId: string, key: string, value: unknown) => {
      if (!activeBp) return;
      onChangeBlueprint(
        {
          ...activeBp,
          nodes: activeBp.nodes.map((n) => (n.id === nodeId ? { ...n, params: { ...n.params, [key]: value } } : n)),
        },
        `Updated ${nodeId}.${key}`
      );
    },
    [activeBp, onChangeBlueprint]
  );

  const handleSetOutput = useCallback(
    (nodeId: string) => {
      if (!activeBp) return;
      const node = activeBp.nodes.find((n) => n.id === nodeId);
      const op = node ? BLUEPRINT_OP_BY_TYPE.get(node.op_type) : undefined;
      onChangeBlueprint(
        { ...activeBp, output_node_id: nodeId, output_port_name: op?.outputs[0]?.name ?? 'out' },
        `Set output node ${nodeId}`
      );
    },
    [activeBp, onChangeBlueprint]
  );

  const handleDeleteNode = useCallback(
    (nodeId: string) => {
      if (!activeBp) return;
      onChangeBlueprint(
        {
          ...activeBp,
          nodes: activeBp.nodes.filter((n) => n.id !== nodeId),
          edges: activeBp.edges.filter((e) => e.source_node !== nodeId && e.target_node !== nodeId),
          output_node_id: activeBp.output_node_id === nodeId ? null : activeBp.output_node_id,
        },
        `Deleted Blueprint node ${nodeId}`
      );
    },
    [activeBp, onChangeBlueprint]
  );

  const rfNodes = useMemo<Node<BlueprintTileData>[]>(() => {
    if (!activeBp) return [];
    const issueByNode = new Map<string, string>();
    for (const iss of evalResult?.validation.issues ?? []) {
      if (iss.node_id && iss.severity === 'error') issueByNode.set(iss.node_id, iss.message);
    }
    return activeBp.nodes.map((n) => ({
      id: n.id,
      type: 'bpTile',
      position: { x: n.x, y: n.y },
      selected: selectedNodeIds.includes(n.id),
      data: {
        spec: n,
        portValues: evalResult?.portValues[n.id] ?? {},
        hasError: issueByNode.has(n.id),
        errorText: issueByNode.get(n.id),
        isOutputNode: activeBp.output_node_id === n.id,
        customFunctions,
        curves,
        noiseLibrary,
        modelComponents,
        onParamChange: handleParamChange,
        onSetOutput: handleSetOutput,
        onDelete: handleDeleteNode,
      },
    }));
  }, [activeBp, evalResult, selectedNodeIds, customFunctions, curves, noiseLibrary, modelComponents, handleParamChange, handleSetOutput, handleDeleteNode]);

  const rfEdges = useMemo<Edge[]>(() => {
    if (!activeBp) return [];
    const fbSet = new Set(evalResult?.validation.feedback_edges ?? []);
    const errEdges = new Set((evalResult?.validation.issues ?? []).filter((i) => i.edge_id).map((i) => i.edge_id!));
    return activeBp.edges.map((e) => ({
      id: e.id,
      source: e.source_node,
      sourceHandle: e.source_port,
      target: e.target_node,
      targetHandle: e.target_port,
      animated: fbSet.has(e.id),
      label: fbSet.has(e.id) ? 'Z⁻¹' : undefined,
      style: {
        stroke: errEdges.has(e.id) ? '#f43f5e' : fbSet.has(e.id) ? '#f59e0b' : '#38bdf8',
        strokeWidth: 2,
      },
    }));
  }, [activeBp, evalResult]);

  const [localNodes, setLocalNodes] = useState<Node<BlueprintTileData>[]>(rfNodes);
  const [localEdges, setLocalEdges] = useState<Edge[]>(rfEdges);

  useEffect(() => { setLocalNodes(rfNodes); }, [rfNodes]);
  useEffect(() => { setLocalEdges(rfEdges); }, [rfEdges]);

  const onNodesChange = useCallback(
    (changes: NodeChange<Node<BlueprintTileData>>[]) => {
      setLocalNodes((nds) => applyNodeChanges(changes, nds));
      const selIds: string[] = [];
      let dragged = false;
      const posUpdates = new Map<string, { x: number; y: number }>();
      for (const ch of changes) {
        if (ch.type === 'position' && ch.position && ch.dragging === false) {
          posUpdates.set(ch.id, ch.position);
          dragged = true;
        }
        if (ch.type === 'select' && ch.selected) selIds.push(ch.id);
      }
      if (changes.some((c) => c.type === 'select')) {
        setSelectedNodeIds((prev) => {
          const next = new Set(prev);
          for (const ch of changes) {
            if (ch.type === 'select') {
              if (ch.selected) next.add(ch.id);
              else next.delete(ch.id);
            }
          }
          return [...next];
        });
      }
      if (dragged && activeBp) {
        onChangeBlueprint(
          {
            ...activeBp,
            nodes: activeBp.nodes.map((n) => {
              const p = posUpdates.get(n.id);
              return p ? { ...n, x: Math.round(p.x), y: Math.round(p.y) } : n;
            }),
          },
          'Moved Blueprint node(s)'
        );
      }
    },
    [activeBp, onChangeBlueprint]
  );

  const onEdgesChange = useCallback(
    (changes: EdgeChange[]) => {
      setLocalEdges((eds) => applyEdgeChanges(changes, eds));
      const removed = new Set(changes.filter((c) => c.type === 'remove').map((c) => c.id));
      if (removed.size > 0 && activeBp) {
        onChangeBlueprint(
          { ...activeBp, edges: activeBp.edges.filter((e) => !removed.has(e.id)) },
          'Removed Blueprint connection'
        );
      }
    },
    [activeBp, onChangeBlueprint]
  );

  const onConnect = useCallback(
    (conn: Connection) => {
      if (!activeBp || !conn.source || !conn.target) return;
      const newEdge: BlueprintEdgeSpec = {
        id: `bpe_${Date.now().toString(36).slice(-5)}`,
        source_node: conn.source,
        source_port: conn.sourceHandle || 'out',
        target_node: conn.target,
        target_port: conn.targetHandle || 'a',
      };
      const candidate: BlueprintGraphSpec = {
        ...activeBp,
        edges: [
          ...activeBp.edges.filter((e) => !(e.target_node === newEdge.target_node && e.target_port === newEdge.target_port)),
          newEdge,
        ],
      };
      const val = validateBlueprintLocal(candidate);
      const edgeErr = val.issues.find((i) => i.severity === 'error');
      if (edgeErr) {
        setConnectError(`Connection rejected: ${edgeErr.message}`);
        return;
      }
      setConnectError(null);
      onChangeBlueprint(candidate, `Connected ${conn.source}.${newEdge.source_port} -> ${conn.target}.${newEdge.target_port}`);
    },
    [activeBp, onChangeBlueprint]
  );

  const addOperatorTile = (opType: string, extraParams?: Record<string, unknown>, customLabel?: string) => {
    if (!activeBp) return;
    const op = BLUEPRINT_OP_BY_TYPE.get(opType);
    if (!op || !op.implemented) return;
    const nid = `n_${opType}_${Date.now().toString(36).slice(-4)}`;
    const node: BlueprintNodeSpec = {
      id: nid,
      op_type: op.op_type,
      label: customLabel || op.label,
      params: { ...op.default_params, ...(extraParams ?? {}) },
      x: 100 + (activeBp.nodes.length % 4) * 230,
      y: 70 + Math.floor(activeBp.nodes.length / 4) * 145,
    };
    onChangeBlueprint({ ...activeBp, nodes: [...activeBp.nodes, node] }, `Added Blueprint tile '${node.label}'`);
  };

  const duplicateSelected = () => {
    if (!activeBp || selectedNodeIds.length === 0) return;
    const sel = activeBp.nodes.filter((n) => selectedNodeIds.includes(n.id));
    const clones = sel.map((n, idx) => ({
      ...n,
      id: `${n.id}_copy_${idx}_${Date.now().toString(36).slice(-3)}`,
      x: n.x + 36,
      y: n.y + 36,
    }));
    onChangeBlueprint({ ...activeBp, nodes: [...activeBp.nodes, ...clones] }, `Duplicated ${clones.length} tile(s)`);
  };

  const createSubgraphFromSelection = () => {
    if (!activeBp || selectedNodeIds.length < 2) return;
    const selSet = new Set(selectedNodeIds);
    const subNodes = activeBp.nodes.filter((n) => selSet.has(n.id));
    const subEdges = activeBp.edges.filter((e) => selSet.has(e.source_node) && selSet.has(e.target_node));
    const incomingExternal = activeBp.edges.filter((e) => !selSet.has(e.source_node) && selSet.has(e.target_node));
    const seenPorts = new Set<string>();
    const derivedInputs: BlueprintGraphSpec['exposed_inputs'] = [];
    for (const extEdge of incomingExternal) {
      const dstNode = subNodes.find((n) => n.id === extEdge.target_node);
      const dstOp = dstNode ? BLUEPRINT_OP_BY_TYPE.get(dstNode.op_type) : undefined;
      const dstPort = dstOp?.inputs.find((p) => p.name === extEdge.target_port);
      const name = `${extEdge.target_node}_${extEdge.target_port}`;
      if (seenPorts.has(name)) continue;
      seenPorts.add(name);
      derivedInputs.push({
        name,
        port_type: dstPort?.port_type ?? 'float',
        unit: dstPort?.unit ?? null,
        default: typeof dstPort?.default === 'number' ? dstPort.default : 0,
      });
    }
    const subId = `sub_${Date.now().toString(36).slice(-4)}`;
    const subBp: BlueprintGraphSpec = {
      id: subId,
      name: `Custom Tile (${subNodes.length} ops)`,
      description: `Extracted from ${activeBp.name} v${activeBp.version}.`,
      version: 1,
      kind: 'subgraph_tile',
      nodes: subNodes,
      edges: subEdges,
      comments: [],
      output_node_id: subNodes[subNodes.length - 1]?.id ?? null,
      output_port_name: 'out',
      exposed_inputs: derivedInputs.length > 0 ? derivedInputs : [{ name: 'in_a', port_type: 'float', default: 0 }],
    };
    onAddBlueprint(subBp);
  };

  const addCommentBox = () => {
    if (!activeBp) return;
    const c = {
      id: `cmt_${Date.now().toString(36).slice(-4)}`,
      title: 'Note',
      text: 'Document procedural decision logic here.',
      x: 40,
      y: 20,
      width: 260,
      height: 110,
    };
    onChangeBlueprint({ ...activeBp, comments: [...activeBp.comments, c] }, 'Added Blueprint comment');
  };

  const exportBlueprintJson = () => {
    if (!activeBp) return;
    const blob = new Blob([JSON.stringify(activeBp, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${activeBp.id}_v${activeBp.version}.blueprint.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const importBlueprintJson = (file: File) => {
    const reader = new FileReader();
    reader.onload = () => {
      try {
        const parsed = JSON.parse(String(reader.result)) as BlueprintGraphSpec;
        if (parsed && Array.isArray(parsed.nodes) && Array.isArray(parsed.edges)) {
          onAddBlueprint({ ...parsed, id: parsed.id || `bp_imp_${Date.now().toString(36).slice(-4)}` });
        }
      } catch {
        setConnectError('Invalid Blueprint JSON file.');
      }
    };
    reader.readAsText(file);
  };

  const filteredOps = useMemo(() => {
    const q = paletteQuery.trim().toLowerCase();
    return BLUEPRINT_OPERATORS_LOCAL.filter((o) => {
      if (paletteCat !== 'all' && o.category !== paletteCat) return false;
      if (!q) return true;
      return o.label.toLowerCase().includes(q) || o.label_pl.toLowerCase().includes(q) || o.op_type.includes(q);
    });
  }, [paletteQuery, paletteCat]);

  if (!activeBp) return <div className="pg2-empty">No Blueprint selected.</div>;

  return (
    <div className="pg2-blueprint-shell" data-testid="pg2-blueprint-editor">
      {/* Left searchable Operator Palette */}
      <aside className="pg2-bp-palette">
        <div className="pg2-section-head">
          <strong>Operator Palette</strong>
          <span className="pg2-muted">{BLUEPRINT_OPERATORS_LOCAL.length}</span>
        </div>
        <div className="pg2-search-box">
          <Search size={13} />
          <input
            type="text"
            placeholder="Search operators..."
            value={paletteQuery}
            onChange={(e) => setPaletteQuery(e.target.value)}
          />
        </div>
        <div className="pg2-chip-row">
          {['all', 'arithmetic', 'mathematical', 'logical', 'temporal', 'signal', 'domain', 'custom'].map((c) => (
            <button
              key={c}
              type="button"
              className={`pg2-chip ${paletteCat === c ? 'active' : ''}`}
              onClick={() => setPaletteCat(c)}
            >
              {c}
            </button>
          ))}
        </div>

        <div className="pg2-bp-op-list">
          {filteredOps.map((op) => (
            <button
              key={op.op_type}
              type="button"
              disabled={!op.implemented}
              className={`pg2-bp-op-btn ${!op.implemented ? 'disabled' : ''}`}
              title={op.description}
              onClick={() => addOperatorTile(op.op_type)}
            >
              <span className="pg2-bp-op-name">{op.label}</span>
              <span className="pg2-bp-op-cat">
                {op.implemented ? op.category : 'P4 N/A'}
              </span>
            </button>
          ))}
        </div>

        <div className="pg2-section-head" style={{ marginTop: 8 }}>
          <strong>Custom Function Tiles</strong>
        </div>
        <div className="pg2-bp-custom-list">
          {customFunctions.map((fn) => (
            <button
              key={fn.id}
              type="button"
              className="pg2-bp-op-btn"
              onClick={() => addOperatorTile('custom_function', { function_id: fn.id, version: fn.version }, `${fn.name}()`)}
            >
              <span><Box size={11} /> {fn.name}</span>
              <span className="pg2-bp-op-cat">v{fn.version}</span>
            </button>
          ))}
        </div>
      </aside>

      {/* Main Blueprint Canvas */}
      <div className="pg2-bp-canvas-wrap">
        <div className="pg2-bp-toolbar">
          <select value={activeBp.id} onChange={(e) => onSelectBlueprint(e.target.value)} aria-label="Select Blueprint">
            {blueprints.map((b) => (
              <option key={b.id} value={b.id}>
                {b.name} (v{b.version} · {b.kind})
              </option>
            ))}
          </select>

          <button
            type="button"
            className="pg2-btn"
            onClick={() =>
              onAddBlueprint({
                id: `bp_${Date.now().toString(36).slice(-4)}`,
                name: `Blueprint #${blueprints.length + 1}`,
                description: 'Custom procedural graph.',
                version: 1,
                kind: 'pure_function',
                nodes: [
                  { id: 'n_t', op_type: 'simulation_time', label: 'Sim Time', params: {}, x: 60, y: 120 },
                  { id: 'n_sin', op_type: 'sine', label: 'Wave', params: { amplitude: 0.3, frequency: 0.05, bias: 0.5 }, x: 300, y: 120 },
                ],
                edges: [{ id: 'e_init', source_node: 'n_t', source_port: 't', target_node: 'n_sin', target_port: 'x' }],
                comments: [],
                output_node_id: 'n_sin',
                output_port_name: 'out',
                exposed_inputs: [],
              })
            }
          >
            <Plus size={13} /> New
          </button>

          <button type="button" className="pg2-btn" disabled={selectedNodeIds.length === 0} onClick={duplicateSelected}>
            <Copy size={13} /> Duplicate
          </button>
          <button
            type="button"
            className="pg2-btn"
            disabled={selectedNodeIds.length < 2}
            title="Select 2+ tiles to extract a reusable versioned Subgraph Tile"
            onClick={createSubgraphFromSelection}
          >
            <FolderPlus size={13} /> Save Selection as Tile
          </button>
          <button type="button" className="pg2-btn" onClick={addCommentBox}>
            <MessageSquarePlus size={13} /> Comment
          </button>
          <button type="button" className="pg2-btn" onClick={exportBlueprintJson}>
            <Download size={13} /> Export
          </button>
          <label className="pg2-btn">
            <Upload size={13} /> Import
            <input
              type="file"
              accept=".json"
              style={{ display: 'none' }}
              onChange={(e) => {
                const f = e.target.files?.[0];
                if (f) importBlueprintJson(f);
              }}
            />
          </label>
          <button
            type="button"
            className="pg2-btn"
            disabled={selectedNodeIds.length === 0}
            onClick={() => {
              const del = new Set(selectedNodeIds);
              onChangeBlueprint(
                {
                  ...activeBp,
                  nodes: activeBp.nodes.filter((n) => !del.has(n.id)),
                  edges: activeBp.edges.filter((e) => !del.has(e.source_node) && !del.has(e.target_node)),
                },
                `Deleted ${del.size} node(s)`
              );
              setSelectedNodeIds([]);
            }}
          >
            <Trash2 size={13} /> Delete
          </button>

          <div className="pg2-bp-status">
            {evalResult?.validation.valid ? (
              <span className="pg2-pill ok">
                <CheckCircle2 size={12} /> Valid · Out: <strong>{String(evalResult.outputValue)}</strong> · {evalResult.validation.purity}
              </span>
            ) : (
              <span className="pg2-pill crit">
                <AlertTriangle size={12} /> {evalResult?.validation.issues[0]?.message ?? 'Invalid graph'}
              </span>
            )}
          </div>
        </div>

        {connectError && (
          <div className="pg2-inline-alert" role="alert" data-testid="pg2-bp-connect-error">
            <AlertTriangle size={13} /> {connectError}
          </div>
        )}

        <div className="pg2-rf-container">
          <ReactFlow
            nodes={localNodes}
            edges={localEdges}
            nodeTypes={NODE_TYPES}
            onNodesChange={onNodesChange}
            onEdgesChange={onEdgesChange}
            onConnect={onConnect}
            fitView
            deleteKeyCode={['Delete', 'Backspace']}
          >
            <Background gap={18} size={1} />
            <Controls />
            <MiniMap pannable zoomable />
          </ReactFlow>
        </div>

        {/* Comments strip */}
        {activeBp.comments.length > 0 && (
          <div className="pg2-bp-comments-bar">
            {activeBp.comments.map((c) => (
              <span key={c.id} className="pg2-comment-chip">
                <strong>{c.title}:</strong> {c.text}
              </span>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
