/**
 * Modular Experimental Simulation Playground UI Panels:
 * - OperatorEditorPanel (visual connected tiles + typed ports + live validation)
 * - NoiseConfigPanel (10 generators + 5 modes + 9 params + live SVG sparkline)
 * - ActorProfilePanel (9 roles + cohort/aggregate/agent + 4 interaction mechanisms)
 * - SculptToolbar (P0 active tools, P1 extended tools, P2 unavailable badges + 6 selection modes + preview)
 * - ModifierStackPanel (immutable base snapshot + ordered stack + undo/redo + stack vs chronological view)
 * - HeatmapControlPanel (12 metrics + legend + units + No Data vs 0 swatch + fixed/dynamic normalization)
 * - SimulationChartsPanel (pure SVG time-series + Retry Storm A vs B vs C comparison)
 */
import { useMemo, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  ArrowDown,
  ArrowUp,
  CheckCircle2,
  Eye,
  EyeOff,
  Flame,
  Layers,
  Lock,
  Plus,
  Redo2,
  RotateCcw,
  Trash2,
  Undo2,
} from 'lucide-react';
import type { InfraModel } from '../../types/infratwin';
import { HEATMAP_METRICS_META, type ResolvedHeatmapOutput } from './heatmapAdapter';
import {
  NOISE_KINDS_META,
  OPERATOR_CATALOG_LOCAL,
  SCULPT_TOOLS_META,
  evaluateOperatorGraphLocal,
  sampleNoiseSeriesLocal,
} from './playgroundEngine';
import type {
  ActorProfile,
  ActorRoleKind,
  BrushFalloffKind,
  ComponentTickSnapshot,
  HeatmapConfig,
  HeatmapMetricKey,
  InteractionMechanism,
  ModifierStackItem,
  NoiseGeneratorSpec,
  NoiseKind,
  NoiseMode,
  OperatorGraph,
  ParticleVisualConfig,
  PlaygroundSimulationResult,
  RetryStormComparisonResult,
  RetryStrategyKind,
  SculptBrushParams,
  SculptPreviewResult,
  SculptSelectionMode,
  SculptToolKind,
  SimulationGranularity,
} from './types';

// ---------------------------------------------------------------------------
// 1. Visual Operator Editor Panel
// ---------------------------------------------------------------------------

export interface OperatorEditorPanelProps {
  graph: OperatorGraph;
  simTimeSec: number;
  seed: number;
  componentMetrics: Record<string, ComponentTickSnapshot>;
  onChange: (next: OperatorGraph) => void;
}

export function OperatorEditorPanel({
  graph,
  simTimeSec,
  seed,
  componentMetrics,
  onChange,
}: OperatorEditorPanelProps) {
  const [newOpType, setNewOpType] = useState('multiply');
  const [connectSrc, setConnectSrc] = useState(graph.nodes[0]?.id ?? '');
  const [connectTgt, setConnectTgt] = useState(graph.nodes[graph.nodes.length - 1]?.id ?? '');
  const [connectTgtPort, setConnectTgtPort] = useState('b');

  const evalRes = useMemo(
    () => evaluateOperatorGraphLocal(graph, simTimeSec, seed, componentMetrics),
    [graph, simTimeSec, seed, componentMetrics]
  );

  const defByType = useMemo(
    () => new Map(OPERATOR_CATALOG_LOCAL.map((d) => [d.op_type, d])),
    []
  );

  const addNode = () => {
    const def = defByType.get(newOpType);
    if (!def) return;
    const id = `op_${Date.now().toString(36).slice(-4)}_${graph.nodes.length}`;
    onChange({
      ...graph,
      nodes: [
        ...graph.nodes,
        {
          id,
          op_type: def.op_type,
          label: def.label_pl,
          params: { ...def.default_params },
          x: 40 + (graph.nodes.length % 3) * 160,
          y: 30 + Math.floor(graph.nodes.length / 3) * 85,
        },
      ],
    });
  };

  const addEdge = () => {
    if (!connectSrc || !connectTgt) return;
    const srcNode = graph.nodes.find((n) => n.id === connectSrc);
    const srcDef = srcNode ? defByType.get(srcNode.op_type) : undefined;
    const srcPort = srcDef?.outputs[0]?.name ?? 'out';
    const id = `oe_${Date.now().toString(36).slice(-4)}`;
    onChange({
      ...graph,
      edges: [
        ...graph.edges,
        {
          id,
          source_node: connectSrc,
          source_port: srcPort,
          target_node: connectTgt,
          target_port: connectTgtPort || 'a',
        },
      ],
    });
  };

  const removeNode = (id: string) => {
    onChange({
      ...graph,
      nodes: graph.nodes.filter((n) => n.id !== id),
      edges: graph.edges.filter((e) => e.source_node !== id && e.target_node !== id),
      output_node_id: graph.output_node_id === id ? null : graph.output_node_id,
    });
  };

  const updateConstant = (id: string, key: string, value: number) => {
    onChange({
      ...graph,
      nodes: graph.nodes.map((n) =>
        n.id === id ? { ...n, params: { ...n.params, [key]: value } } : n
      ),
    });
  };

  return (
    <div className="pg-panel" data-testid="pg-operator-panel">
      <div className="pg-panel-header">
        <strong>Visual Operator Editor</strong>
        <span className={`pg-pill ${evalRes.validation.valid ? 'pg-pill-ok' : 'pg-pill-crit'}`}>
          {evalRes.validation.valid ? (
            <>
              <CheckCircle2 size={11} /> Valid ({String(typeof evalRes.outputValue === 'number' ? Math.round(evalRes.outputValue * 100) / 100 : evalRes.outputValue)})
            </>
          ) : (
            <>
              <AlertTriangle size={11} /> {evalRes.validation.issues.length} błędów
            </>
          )}
        </span>
      </div>

      {evalRes.validation.rule_ir_compatible && (
        <div className="pg-hint">Kompatybilny z istniejącym Rule IR / AST DSL (zero eval/exec).</div>
      )}

      {/* Visual connected tile graph */}
      <div className="pg-op-canvas" aria-label="Graf operatorów">
        <svg className="pg-op-wires" viewBox="0 0 560 220" preserveAspectRatio="none">
          {graph.edges.map((e) => {
            const sn = graph.nodes.find((n) => n.id === e.source_node);
            const tn = graph.nodes.find((n) => n.id === e.target_node);
            if (!sn || !tn) return null;
            const x1 = sn.x + 115;
            const y1 = sn.y + 24;
            const x2 = tn.x;
            const y2 = tn.y + 24;
            const mx = (x1 + x2) * 0.5;
            return (
              <path
                key={e.id}
                d={`M ${x1} ${y1} C ${mx} ${y1}, ${mx} ${y2}, ${x2} ${y2}`}
                className="pg-op-wire-path"
              />
            );
          })}
        </svg>
        <div className="pg-op-nodes-list">
          {graph.nodes.map((node) => {
            const def = defByType.get(node.op_type);
            const isOutput = graph.output_node_id === node.id;
            return (
              <div key={node.id} className={`pg-op-tile${isOutput ? ' is-output' : ''}`}>
                <div className="pg-op-tile-head">
                  <span className="pg-op-cat">{def?.category ?? 'op'}</span>
                  <strong>{node.label || node.op_type}</strong>
                  <button
                    type="button"
                    className="pg-icon-btn"
                    title="Usuń operator"
                    onClick={() => removeNode(node.id)}
                  >
                    <Trash2 size={11} />
                  </button>
                </div>
                <div className="pg-op-ports">
                  <span>In: {(def?.inputs ?? []).map((p) => `${p.name}:${p.port_type}`).join(', ') || '—'}</span>
                  <span>Out: {(def?.outputs ?? []).map((p) => `${p.name}:${p.port_type}`).join(', ')}</span>
                </div>
                {node.op_type === 'constant' && (
                  <label className="pg-inline-field">
                    <span>Wartość</span>
                    <input
                      type="number"
                      value={Number(node.params.value ?? 0)}
                      onChange={(e) => updateConstant(node.id, 'value', Number(e.target.value))}
                    />
                  </label>
                )}
                {node.op_type === 'clamp' && (
                  <div className="pg-row-2">
                    <label className="pg-inline-field">
                      <span>Min</span>
                      <input
                        type="number"
                        value={Number(node.params.min ?? 0)}
                        onChange={(e) => updateConstant(node.id, 'min', Number(e.target.value))}
                      />
                    </label>
                    <label className="pg-inline-field">
                      <span>Max</span>
                      <input
                        type="number"
                        value={Number(node.params.max ?? 100)}
                        onChange={(e) => updateConstant(node.id, 'max', Number(e.target.value))}
                      />
                    </label>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      </div>

      {/* Add operator & wire controls */}
      <div className="pg-form-row">
        <select value={newOpType} onChange={(e) => setNewOpType(e.target.value)} aria-label="Typ operatora">
          {OPERATOR_CATALOG_LOCAL.map((op) => (
            <option key={op.op_type} value={op.op_type}>
              [{op.category}] {op.label_pl}
            </option>
          ))}
        </select>
        <button type="button" className="btn-xs btn-primary" onClick={addNode}>
          <Plus size={12} /> Dodaj
        </button>
      </div>

      <details className="pg-collapsible">
        <summary>Połączenia portów (Zaawansowane)</summary>
        <div className="pg-form-grid">
          <label>
            <span>Źródło</span>
            <select value={connectSrc} onChange={(e) => setConnectSrc(e.target.value)}>
              {graph.nodes.map((n) => (
                <option key={n.id} value={n.id}>{n.id} ({n.op_type})</option>
              ))}
            </select>
          </label>
          <label>
            <span>Cel</span>
            <select value={connectTgt} onChange={(e) => setConnectTgt(e.target.value)}>
              {graph.nodes.map((n) => (
                <option key={n.id} value={n.id}>{n.id} ({n.op_type})</option>
              ))}
            </select>
          </label>
          <label>
            <span>Port wej.</span>
            <input type="text" value={connectTgtPort} onChange={(e) => setConnectTgtPort(e.target.value)} />
          </label>
          <button type="button" className="btn-xs" onClick={addEdge}>Połącz</button>
        </div>
      </details>

      {evalRes.validation.issues.length > 0 && (
        <ul className="pg-issue-list" data-testid="pg-operator-issues">
          {evalRes.validation.issues.map((iss, i) => (
            <li key={i} className="pg-issue-err">
              [{iss.code}] {iss.message}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

// ---------------------------------------------------------------------------
// 2. Procedural Noise Generator Panel
// ---------------------------------------------------------------------------

export interface NoiseConfigPanelProps {
  spec: NoiseGeneratorSpec;
  onChange: (next: NoiseGeneratorSpec) => void;
  onAddModifier: (spec: NoiseGeneratorSpec) => void;
}

export function NoiseConfigPanel({ spec, onChange, onAddModifier }: NoiseConfigPanelProps) {
  const samples = useMemo(() => sampleNoiseSeriesLocal(spec, 60, 'preview'), [spec]);
  const minV = Math.min(...samples, -1);
  const maxV = Math.max(...samples, 1);
  const span = Math.max(1e-6, maxV - minV);
  const points = samples
    .map((v, i) => `${(i / Math.max(1, samples.length - 1)) * 240},${58 - ((v - minV) / span) * 52}`)
    .join(' ');

  return (
    <div className="pg-panel" data-testid="pg-noise-panel">
      <div className="pg-panel-header">
        <strong>Noise Generator</strong>
        <span className="pg-pill">Seed: {spec.seed}</span>
      </div>

      <svg className="pg-sparkline" viewBox="0 0 240 64" aria-label="Podgląd przebiegu szumu">
        <polyline points={points} className="pg-sparkline-path" />
      </svg>

      <div className="pg-form-grid">
        <label>
          <span>Generator</span>
          <select
            value={spec.kind}
            onChange={(e) => onChange({ ...spec, kind: e.target.value as NoiseKind })}
          >
            {NOISE_KINDS_META.map((nk) => (
              <option key={nk.kind} value={nk.kind}>
                {nk.label} ({nk.priority})
              </option>
            ))}
          </select>
        </label>
        <label>
          <span>Tryb szumu</span>
          <select
            value={spec.mode}
            onChange={(e) => onChange({ ...spec, mode: e.target.value as NoiseMode })}
          >
            <option value="temporal">Czasowy (Temporal)</option>
            <option value="spatial">Przestrzenny (Spatial)</option>
            <option value="correlated">Skorelowany (Correlated)</option>
            <option value="independent">Niezależny (Independent)</option>
            <option value="visual">Wizualny (Visual)</option>
          </select>
        </label>
        <label>
          <span>Amplituda: {spec.amplitude}</span>
          <input
            type="range"
            min={0}
            max={60}
            step={1}
            value={spec.amplitude}
            onChange={(e) => onChange({ ...spec, amplitude: Number(e.target.value) })}
          />
        </label>
        <label>
          <span>Częstotliwość: {spec.frequency}</span>
          <input
            type="range"
            min={0.02}
            max={1}
            step={0.02}
            value={spec.frequency}
            onChange={(e) => onChange({ ...spec, frequency: Number(e.target.value) })}
          />
        </label>
      </div>

      <details className="pg-collapsible">
        <summary>Parametry zaawansowane (Bias, Scale, Persistence, Correlation)</summary>
        <div className="pg-form-grid">
          <label>
            <span>Seed</span>
            <input
              type="number"
              min={0}
              value={spec.seed}
              onChange={(e) => onChange({ ...spec, seed: Math.max(0, Number(e.target.value) || 0) })}
            />
          </label>
          <label>
            <span>Bias</span>
            <input
              type="number"
              step={1}
              value={spec.bias}
              onChange={(e) => onChange({ ...spec, bias: Number(e.target.value) || 0 })}
            />
          </label>
          <label>
            <span>Scale</span>
            <input
              type="number"
              min={0.1}
              step={0.1}
              value={spec.scale}
              onChange={(e) => onChange({ ...spec, scale: Math.max(0.1, Number(e.target.value) || 1) })}
            />
          </label>
          <label>
            <span>Persistence</span>
            <input
              type="number"
              min={0}
              max={1}
              step={0.05}
              value={spec.persistence}
              onChange={(e) => onChange({ ...spec, persistence: Math.max(0, Math.min(1, Number(e.target.value))) })}
            />
          </label>
          <label>
            <span>Correlation</span>
            <input
              type="number"
              min={0}
              max={0.99}
              step={0.05}
              value={spec.correlation}
              onChange={(e) => onChange({ ...spec, correlation: Math.max(0, Math.min(0.99, Number(e.target.value))) })}
            />
          </label>
        </div>
      </details>

      <button type="button" className="btn-xs btn-primary pg-full-btn" onClick={() => onAddModifier(spec)}>
        <Plus size={12} /> Dodaj jako modyfikator do stosu
      </button>
    </div>
  );
}

// ---------------------------------------------------------------------------
// 3. Actor Profile System Panel
// ---------------------------------------------------------------------------

export interface ActorProfilePanelProps {
  actor: ActorProfile;
  onChange: (next: ActorProfile) => void;
}

const ACTOR_ROLES: Array<{ role: ActorRoleKind; label: string }> = [
  { role: 'end_user', label: 'End User' },
  { role: 'power_user', label: 'Power User' },
  { role: 'administrator', label: 'Administrator' },
  { role: 'api_client', label: 'API Client' },
  { role: 'automated_process', label: 'Automated Process' },
  { role: 'monitoring_agent', label: 'Monitoring Agent (ICMP)' },
  { role: 'bot', label: 'Bot / Crawler' },
  { role: 'attacker', label: 'Attacker' },
  { role: 'custom_actor', label: 'Custom Actor' },
];

export function ActorProfilePanel({ actor, onChange }: ActorProfilePanelProps) {
  return (
    <div className="pg-panel" data-testid="pg-actor-panel">
      <div className="pg-panel-header">
        <strong>Actor Population</strong>
        <span className="pg-pill">{actor.granularity.toUpperCase()}</span>
      </div>

      <div className="pg-form-grid">
        <label>
          <span>Profil aktora</span>
          <select
            value={actor.role}
            onChange={(e) => onChange({ ...actor, role: e.target.value as ActorRoleKind })}
          >
            {ACTOR_ROLES.map((r) => (
              <option key={r.role} value={r.role}>{r.label}</option>
            ))}
          </select>
        </label>
        <label>
          <span>Szczegółowość (Domyślnie: Kohortowa)</span>
          <select
            value={actor.granularity}
            onChange={(e) => onChange({ ...actor, granularity: e.target.value as SimulationGranularity })}
          >
            <option value="cohort">Cohort-Based (zalecana)</option>
            <option value="aggregate">Aggregate Simulation</option>
            <option value="agent_based">Agent-Based (limit 2 000)</option>
          </select>
        </label>
        <label>
          <span>Populacja (1..100 000)</span>
          <input
            type="number"
            min={1}
            max={actor.granularity === 'agent_based' ? 2000 : 100000}
            value={actor.population_size}
            onChange={(e) =>
              onChange({
                ...actor,
                population_size: Math.max(1, Math.min(100000, Number(e.target.value) || 100)),
              })
            }
          />
        </label>
        <label>
          <span>Ruch bazowy (RPS)</span>
          <input
            type="number"
            min={1}
            max={50000}
            value={actor.base_request_rate_rps}
            onChange={(e) => onChange({ ...actor, base_request_rate_rps: Math.max(1, Number(e.target.value) || 10) })}
          />
        </label>
        <label>
          <span>Mechanizm komunikacji</span>
          <select
            value={actor.interaction_mechanism}
            onChange={(e) =>
              onChange({ ...actor, interaction_mechanism: e.target.value as InteractionMechanism })
            }
          >
            <option value="http_retry">HTTP Retry (SDK/Klient)</option>
            <option value="manual_refresh">Ręczne odświeżanie strony</option>
            <option value="polling">Polling cykliczny</option>
            <option value="icmp_monitoring">Monitoring ICMP (bez retry)</option>
          </select>
        </label>
        <label>
          <span>Strategia Retry</span>
          <select
            value={actor.retry_policy.strategy}
            onChange={(e) =>
              onChange({
                ...actor,
                retry_policy: { ...actor.retry_policy, strategy: e.target.value as RetryStrategyKind },
              })
            }
          >
            <option value="fixed_interval">Fixed Interval</option>
            <option value="exponential_backoff">Exponential Backoff + Jitter</option>
            <option value="linear_backoff">Linear Backoff</option>
            <option value="none">Brak Retry</option>
          </select>
        </label>
      </div>

      <details className="pg-collapsible">
        <summary>Podział reakcji i parametry Retry (Zaawansowane)</summary>
        <div className="pg-form-grid">
          <label>
            <span>Ponawia (%): {Math.round(actor.retry_probability * 100)}%</span>
            <input
              type="range"
              min={0}
              max={100}
              value={Math.round(actor.retry_probability * 100)}
              onChange={(e) => {
                const r = Number(e.target.value) / 100;
                const rem = Math.max(0, 1 - r);
                const w = Math.min(actor.wait_probability, rem);
                onChange({ ...actor, retry_probability: r, wait_probability: w, abandon_probability: Math.max(0, rem - w) });
              }}
            />
          </label>
          <label>
            <span>Oczekuje (%): {Math.round(actor.wait_probability * 100)}%</span>
            <input
              type="range"
              min={0}
              max={100}
              value={Math.round(actor.wait_probability * 100)}
              onChange={(e) => {
                const w = Math.min(1 - actor.retry_probability, Number(e.target.value) / 100);
                onChange({ ...actor, wait_probability: w, abandon_probability: Math.max(0, 1 - actor.retry_probability - w) });
              }}
            />
          </label>
          <label>
            <span>Jitter (0..1): {actor.retry_policy.jitter_ratio}</span>
            <input
              type="range"
              min={0}
              max={1}
              step={0.05}
              value={actor.retry_policy.jitter_ratio}
              onChange={(e) =>
                onChange({ ...actor, retry_policy: { ...actor.retry_policy, jitter_ratio: Number(e.target.value) } })
              }
            />
          </label>
          <label>
            <span>Max Retries: {actor.retry_policy.max_retries}</span>
            <input
              type="number"
              min={0}
              max={30}
              value={actor.retry_policy.max_retries}
              onChange={(e) =>
                onChange({
                  ...actor,
                  retry_policy: { ...actor.retry_policy, max_retries: Math.max(0, Number(e.target.value) || 0) },
                })
              }
            />
          </label>
        </div>
      </details>
    </div>
  );
}

// ---------------------------------------------------------------------------
// 4. Infrastructure Sculpt Mode Panel
// ---------------------------------------------------------------------------

export interface SculptToolbarProps {
  activeTool: SculptToolKind;
  brush: SculptBrushParams;
  sculptActive: boolean;
  preview: SculptPreviewResult | null;
  selectedComponentId: string | null;
  model: InfraModel;
  onToggleActive: (active: boolean) => void;
  onSelectTool: (tool: SculptToolKind) => void;
  onChangeBrush: (next: SculptBrushParams) => void;
  onTriggerPreview: (anchorId: string | null) => void;
  onCommitPreview: () => void;
  onCancelPreview: () => void;
}

export function SculptToolbar({
  activeTool,
  brush,
  sculptActive,
  preview,
  selectedComponentId,
  model,
  onToggleActive,
  onSelectTool,
  onChangeBrush,
  onTriggerPreview,
  onCommitPreview,
  onCancelPreview,
}: SculptToolbarProps) {
  return (
    <div className="pg-panel" data-testid="pg-sculpt-panel">
      <div className="pg-panel-header">
        <strong>Infrastructure Sculpt Mode</strong>
        <button
          type="button"
          className={`btn-xs${sculptActive ? ' btn-primary' : ''}`}
          data-testid="pg-sculpt-toggle"
          onClick={() => onToggleActive(!sculptActive)}
        >
          {sculptActive ? 'Aktywny (Kliknij węzeł)' : 'Włącz pędzel'}
        </button>
      </div>

      <div className="pg-tool-grid">
        {SCULPT_TOOLS_META.map((item) => (
          <button
            key={item.tool}
            type="button"
            disabled={!item.implemented}
            title={item.descriptionPl}
            data-testid={`sculpt-tool-${item.tool}`}
            className={`pg-tool-btn${activeTool === item.tool ? ' is-active' : ''}${!item.implemented ? ' is-disabled' : ''}`}
            onClick={() => item.implemented && onSelectTool(item.tool)}
          >
            <span>{item.label}</span>
            <small>{item.implemented ? item.priority : 'N/A'}</small>
          </button>
        ))}
      </div>

      <div className="pg-form-grid">
        <label>
          <span>Tryb selekcji (rozdzielony od geometrii!)</span>
          <select
            value={brush.selection_mode}
            data-testid="sculpt-selection-mode"
            onChange={(e) => onChangeBrush({ ...brush, selection_mode: e.target.value as SculptSelectionMode })}
          >
            <option value="graph_distance">Odległość w grafie zależności (BFS)</option>
            <option value="spatial_distance">Odległość przestrzenna (Layout)</option>
            <option value="component_hierarchy">Hierarchia komponentów</option>
            <option value="failure_domain">Domena awarii (Failure Domain)</option>
            <option value="group_or_layer">Grupa lub warstwa</option>
            <option value="explicit_selection">Jawna selekcja</option>
          </select>
        </label>
        <label>
          <span>Siła (Strength): {Math.round(brush.strength * 100)}%</span>
          <input
            type="range"
            min={0.1}
            max={1}
            step={0.05}
            value={brush.strength}
            onChange={(e) => onChangeBrush({ ...brush, strength: Number(e.target.value) })}
          />
        </label>
        {brush.selection_mode === 'spatial_distance' ? (
          <label>
            <span>Promień przestrzenny: {brush.radius}</span>
            <input
              type="range"
              min={30}
              max={600}
              step={10}
              value={brush.radius}
              onChange={(e) => onChangeBrush({ ...brush, radius: Number(e.target.value) })}
            />
          </label>
        ) : (
          <label>
            <span>Zasięg skoków (Max Hops): {brush.max_hops}</span>
            <input
              type="range"
              min={0}
              max={4}
              step={1}
              value={brush.max_hops}
              onChange={(e) => onChangeBrush({ ...brush, max_hops: Number(e.target.value) })}
            />
          </label>
        )}
      </div>

      <details className="pg-collapsible">
        <summary>Falloff, Okno czasowe i Prawdopodobieństwo</summary>
        <div className="pg-form-grid">
          <label>
            <span>Falloff</span>
            <select
              value={brush.falloff}
              onChange={(e) => onChangeBrush({ ...brush, falloff: e.target.value as BrushFalloffKind })}
            >
              <option value="smooth">Smooth</option>
              <option value="linear">Linear</option>
              <option value="gaussian">Gaussian</option>
              <option value="constant">Constant</option>
            </select>
          </label>
          <label>
            <span>Start T (s)</span>
            <input
              type="number"
              min={0}
              max={3600}
              value={brush.start_sec}
              onChange={(e) => onChangeBrush({ ...brush, start_sec: Math.max(0, Number(e.target.value) || 0) })}
            />
          </label>
          <label>
            <span>Czas trwania (s, opcj.)</span>
            <input
              type="number"
              min={0}
              max={3600}
              value={brush.duration_sec ?? ''}
              placeholder="stały"
              onChange={(e) => {
                const raw = e.target.value;
                onChangeBrush({ ...brush, duration_sec: raw === '' ? null : Math.max(1, Number(raw)) });
              }}
            />
          </label>
        </div>
      </details>

      <div className="pg-form-row">
        <button
          type="button"
          className="btn-xs"
          data-testid="pg-sculpt-preview-btn"
          onClick={() => onTriggerPreview(selectedComponentId ?? model.components[1]?.id ?? model.components[0]?.id ?? null)}
        >
          Podgląd zasięgu ({selectedComponentId ?? 'auto'})
        </button>
      </div>

      {preview && (
        <div className="pg-sculpt-preview-box" data-testid="pg-sculpt-preview-box">
          <div className="pg-sculpt-preview-head">
            <strong>Podgląd: {preview.tool}</strong>
            <span>
              {preview.affected_components.length} węzłów · {preview.affected_relationship_ids.length} relacji
            </span>
          </div>
          {preview.excluded_masked_ids.length > 0 && (
            <div className="pg-hint">Chronione maską: {preview.excluded_masked_ids.join(', ')}</div>
          )}
          <div className="pg-sculpt-targets">
            {preview.affected_components.map((t) => (
              <span key={t.component_id} className="pg-pill">
                {t.name} ({Math.round(t.effective_strength * 100)}%)
              </span>
            ))}
          </div>
          <div className="pg-form-row">
            <button
              type="button"
              className="btn-xs btn-primary"
              data-testid="pg-sculpt-commit-btn"
              onClick={onCommitPreview}
            >
              Zatwierdź do stosu modyfikatorów
            </button>
            <button type="button" className="btn-xs" onClick={onCancelPreview}>
              Anuluj
            </button>
          </div>
        </div>
      )}
    </div>
  );
}

// ---------------------------------------------------------------------------
// 5. Non-Destructive Modifier Stack Panel
// ---------------------------------------------------------------------------

export interface ModifierStackPanelProps {
  modifiers: ModifierStackItem[];
  canUndo: boolean;
  canRedo: boolean;
  baseSignature: string;
  chronologicalEvents: string[];
  onToggleEnable: (id: string) => void;
  onMove: (id: string, dir: -1 | 1) => void;
  onDelete: (id: string) => void;
  onUndo: () => void;
  onRedo: () => void;
  onReset: () => void;
}

export function ModifierStackPanel({
  modifiers,
  canUndo,
  canRedo,
  baseSignature,
  chronologicalEvents,
  onToggleEnable,
  onMove,
  onDelete,
  onUndo,
  onRedo,
  onReset,
}: ModifierStackPanelProps) {
  const [viewChrono, setViewChrono] = useState(false);

  return (
    <div className="pg-panel" data-testid="pg-modifier-panel">
      <div className="pg-panel-header">
        <strong>Modifier Stack</strong>
        <div className="pg-btn-group">
          <button type="button" className="pg-icon-btn" disabled={!canUndo} title="Cofnij (Undo)" data-testid="pg-mod-undo" onClick={onUndo}>
            <Undo2 size={13} />
          </button>
          <button type="button" className="pg-icon-btn" disabled={!canRedo} title="Ponów (Redo)" data-testid="pg-mod-redo" onClick={onRedo}>
            <Redo2 size={13} />
          </button>
          <button type="button" className="pg-icon-btn" title="Resetuj stos" onClick={onReset}>
            <RotateCcw size={13} />
          </button>
        </div>
      </div>

      {/* Immutable Base Snapshot Header */}
      <div className="pg-mod-base" data-testid="pg-base-snapshot-row">
        <Lock size={12} />
        <div>
          <strong>Base Infrastructure Snapshot (Niezmienny)</strong>
          <small>Sygnatura: {baseSignature.slice(0, 12)}…</small>
        </div>
      </div>

      <div className="pg-seg-row">
        <button type="button" className={`btn-xs${!viewChrono ? ' btn-primary' : ''}`} onClick={() => setViewChrono(false)}>
          Kolejność stosu ({modifiers.length})
        </button>
        <button type="button" className={`btn-xs${viewChrono ? ' btn-primary' : ''}`} onClick={() => setViewChrono(true)}>
          Oś zdarzeń ({chronologicalEvents.length})
        </button>
      </div>

      {!viewChrono ? (
        <div className="pg-mod-list">
          {modifiers.length === 0 && <div className="pg-hint">Brak modyfikatorów — model pracuje w stanie bazowym.</div>}
          {modifiers.map((mod, idx) => (
            <div key={mod.id} className={`pg-mod-item${mod.enabled ? '' : ' is-disabled'}`} data-testid={`pg-mod-${mod.id}`}>
              <button
                type="button"
                className="pg-icon-btn"
                title={mod.enabled ? 'Wyłącz modyfikator' : 'Włącz modyfikator'}
                onClick={() => onToggleEnable(mod.id)}
              >
                {mod.enabled ? <Eye size={12} /> : <EyeOff size={12} />}
              </button>
              <div className="pg-mod-meta">
                <strong>{mod.name}</strong>
                <small>
                  {mod.modifier_type}
                  {mod.time_window
                    ? ` · T=${mod.time_window.start_sec}s${mod.time_window.end_sec != null ? `..${mod.time_window.end_sec}s` : '+'}`
                    : ' · stały'}
                </small>
              </div>
              <div className="pg-btn-group">
                <button type="button" className="pg-icon-btn" disabled={idx === 0} onClick={() => onMove(mod.id, -1)} title="W górę">
                  <ArrowUp size={11} />
                </button>
                <button type="button" className="pg-icon-btn" disabled={idx === modifiers.length - 1} onClick={() => onMove(mod.id, 1)} title="W dół">
                  <ArrowDown size={11} />
                </button>
                <button type="button" className="pg-icon-btn" onClick={() => onDelete(mod.id)} title="Usuń">
                  <Trash2 size={11} />
                </button>
              </div>
            </div>
          ))}
        </div>
      ) : (
        <ul className="pg-chrono-list">
          {chronologicalEvents.length === 0 && <li className="pg-hint">Brak zaplanowanych zdarzeń czasowych.</li>}
          {chronologicalEvents.map((ev, idx) => (
            <li key={idx}>{ev}</li>
          ))}
        </ul>
      )}
    </div>
  );
}

// ---------------------------------------------------------------------------
// 6. Heatmap & Particle Visualization Control Panel
// ---------------------------------------------------------------------------

export interface HeatmapControlPanelProps {
  config: HeatmapConfig;
  output: ResolvedHeatmapOutput;
  particleConfig: ParticleVisualConfig;
  onChangeHeatmap: (next: HeatmapConfig) => void;
  onChangeParticles: (next: ParticleVisualConfig) => void;
}

export function HeatmapControlPanel({
  config,
  output,
  particleConfig,
  onChangeHeatmap,
  onChangeParticles,
}: HeatmapControlPanelProps) {
  const meta = HEATMAP_METRICS_META[config.metric];

  return (
    <div className="pg-panel" data-testid="pg-heatmap-panel">
      <div className="pg-panel-header">
        <strong><Flame size={13} /> Heatmapy i Cząsteczki</strong>
        <label className="pg-check">
          <input
            type="checkbox"
            checked={config.enabled}
            onChange={(e) => onChangeHeatmap({ ...config, enabled: e.target.checked })}
          />
          <span>Aktywna</span>
        </label>
      </div>

      <label className="pg-field">
        <span>Metryka ({meta.unit})</span>
        <select
          value={config.metric}
          data-testid="pg-heatmap-metric-select"
          onChange={(e) => {
            const key = e.target.value as HeatmapMetricKey;
            const m = HEATMAP_METRICS_META[key];
            onChangeHeatmap({
              ...config,
              metric: key,
              minOverride: m.defaultMin,
              maxOverride: m.defaultMax,
              warnThreshold: m.defaultWarn,
              critThreshold: m.defaultCrit,
            });
          }}
        >
          {(Object.keys(HEATMAP_METRICS_META) as HeatmapMetricKey[]).map((k) => (
            <option key={k} value={k}>
              {HEATMAP_METRICS_META[k].labelPl} ({HEATMAP_METRICS_META[k].unit})
            </option>
          ))}
        </select>
      </label>

      {/* Legend with explicit No Data vs Zero distinction */}
      <div className="pg-heatmap-legend" data-testid="pg-heatmap-legend">
        <div className="pg-legend-bar" />
        <div className="pg-legend-ticks">
          <span>{Math.round(output.resolvedMin)} {output.unit} (0 = OK)</span>
          <span>Warn: {config.warnThreshold}</span>
          <span>Crit: {config.critThreshold}+</span>
        </div>
        <div className="pg-legend-nodata">
          <span className="pg-swatch-nodata" />
          <span>Brak danych (NO DATA ≠ 0): {output.noDataCount} węzłów</span>
        </div>
      </div>

      <details className="pg-collapsible">
        <summary>Ustawienia normalizacji i warstw heatmapy</summary>
        <div className="pg-form-grid">
          <label>
            <span>Normalizacja</span>
            <select
              value={config.normalization}
              onChange={(e) => onChangeHeatmap({ ...config, normalization: e.target.value as 'fixed' | 'dynamic' })}
            >
              <option value="fixed">Stała (Fixed)</option>
              <option value="dynamic">Dynamiczna (Dynamic)</option>
            </select>
          </label>
          <label>
            <span>Przezroczystość: {Math.round(config.opacity * 100)}%</span>
            <input
              type="range"
              min={0.1}
              max={1}
              step={0.05}
              value={config.opacity}
              onChange={(e) => onChangeHeatmap({ ...config, opacity: Number(e.target.value) })}
            />
          </label>
          <label className="pg-check">
            <input
              type="checkbox"
              checked={config.showSpatialGradient}
              onChange={(e) => onChangeHeatmap({ ...config, showSpatialGradient: e.target.checked })}
            />
            <span>Gradient przestrzenny (pomoc wizualna)</span>
          </label>
          <label className="pg-check">
            <input
              type="checkbox"
              checked={config.showEdges}
              onChange={(e) => onChangeHeatmap({ ...config, showEdges: e.target.checked })}
            />
            <span>Kolorowanie relacji</span>
          </label>
        </div>
      </details>

      {/* Particle Visualization Controls */}
      <div className="pg-sub-section">
        <div className="pg-panel-header">
          <strong><Layers size={13} /> Cząsteczki przepływu (3D GPU)</strong>
          <label className="pg-check">
            <input
              type="checkbox"
              checked={particleConfig.enabled}
              onChange={(e) => onChangeParticles({ ...particleConfig, enabled: e.target.checked })}
            />
            <span>Włącz</span>
          </label>
        </div>
        <div className="pg-particle-legend">
          <span className="pg-dot-ok">Żądania</span>
          <span className="pg-dot-retry">Retry</span>
          <span className="pg-dot-err">Błędy</span>
          <span className="pg-dot-sec">Sec</span>
          <span className="pg-dot-rec">Recovery</span>
          <span className="pg-dot-abn">Porzucone</span>
        </div>
        <details className="pg-collapsible">
          <summary>Agregacja i limit cząsteczek (nie wpływa na wynik)</summary>
          <div className="pg-form-grid">
            <label>
              <span>Agregacja (1 cząst. = {particleConfig.aggregationFactor} żądań)</span>
              <input
                type="range"
                min={1}
                max={40}
                value={particleConfig.aggregationFactor}
                onChange={(e) => onChangeParticles({ ...particleConfig, aggregationFactor: Number(e.target.value) })}
              />
            </label>
            <label>
              <span>Limit GPU: {particleConfig.maxParticles}</span>
              <input
                type="range"
                min={50}
                max={5000}
                step={50}
                value={particleConfig.maxParticles}
                onChange={(e) => onChangeParticles({ ...particleConfig, maxParticles: Number(e.target.value) })}
              />
            </label>
            <label>
              <span>Prędkość: {particleConfig.speed}x</span>
              <input
                type="range"
                min={0.25}
                max={3}
                step={0.25}
                value={particleConfig.speed}
                onChange={(e) => onChangeParticles({ ...particleConfig, speed: Number(e.target.value) })}
              />
            </label>
          </div>
        </details>
      </div>
    </div>
  );
}

// ---------------------------------------------------------------------------
// 7. Time-Series & Scenario Comparison Charts Panel (Pure SVG)
// ---------------------------------------------------------------------------

export interface SimulationChartsPanelProps {
  activeResult: PlaygroundSimulationResult | null;
  comparison: RetryStormComparisonResult | null;
  currentTick: number;
}

export function SimulationChartsPanel({
  activeResult,
  comparison,
  currentTick,
}: SimulationChartsPanelProps) {
  const [chartTab, setChartTab] = useState<'requests' | 'latency' | 'compare'>('compare');

  if (!activeResult) return null;
  const frames = activeResult.frames;
  const maxT = Math.max(1, frames.length - 1);
  const scrubX = (currentTick / maxT) * 420;

  const buildPolyline = (
    list: PlaygroundSimulationResult['frames'],
    getter: (f: PlaygroundSimulationResult['frames'][number]) => number,
    maxY: number
  ) =>
    list
      .map((f, idx) => {
        const x = (idx / Math.max(1, list.length - 1)) * 420;
        const y = 96 - (Math.min(maxY, Math.max(0, getter(f))) / Math.max(1e-6, maxY)) * 88;
        return `${x.toFixed(1)},${y.toFixed(1)}`;
      })
      .join(' ');

  const maxReqY = Math.max(
    150,
    ...frames.map((f) => Math.max(f.original_requests + f.retry_requests, f.completed_requests, f.failed_requests))
  );
  const maxLatY = Math.max(500, ...frames.map((f) => f.p95_latency_ms));

  return (
    <div className="pg-charts-panel" data-testid="pg-charts-panel">
      <div className="pg-charts-header">
        <div className="pg-seg-row">
          <button type="button" className={`btn-xs${chartTab === 'compare' ? ' btn-primary' : ''}`} onClick={() => setChartTab('compare')}>
            <Activity size={12} /> Porównanie A / B / C
          </button>
          <button type="button" className={`btn-xs${chartTab === 'requests' ? ' btn-primary' : ''}`} onClick={() => setChartTab('requests')}>
            Żądania i Retry
          </button>
          <button type="button" className={`btn-xs${chartTab === 'latency' ? ' btn-primary' : ''}`} onClick={() => setChartTab('latency')}>
            Latency / Kolejka / Błędy
          </button>
        </div>
        <div className="pg-conservation-badge">
          Bilans żądań: {activeResult.summary.request_conservation_ok ? 'OK' : 'ERR'} · Próby: {activeResult.summary.total_attempts} ({activeResult.summary.total_original_requests} pierw. + {activeResult.summary.total_retry_requests} retry)
        </div>
      </div>

      {chartTab === 'requests' && (
        <svg className="pg-svg-chart" viewBox="0 0 420 104" aria-label="Wykres żądań w czasie">
          <line x1={scrubX} y1={4} x2={scrubX} y2={100} className="pg-chart-cursor" />
          <polyline points={buildPolyline(frames, (f) => f.original_requests, maxReqY)} className="pg-line-orig" />
          <polyline points={buildPolyline(frames, (f) => f.retry_requests, maxReqY)} className="pg-line-retry" />
          <polyline points={buildPolyline(frames, (f) => f.completed_requests, maxReqY)} className="pg-line-ok" />
          <polyline points={buildPolyline(frames, (f) => f.failed_requests, maxReqY)} className="pg-line-err" />
        </svg>
      )}

      {chartTab === 'latency' && (
        <svg className="pg-svg-chart" viewBox="0 0 420 104" aria-label="Wykres opóźnień i kolejki">
          <line x1={scrubX} y1={4} x2={scrubX} y2={100} className="pg-chart-cursor" />
          <polyline points={buildPolyline(frames, (f) => f.p95_latency_ms, maxLatY)} className="pg-line-err" />
          <polyline points={buildPolyline(frames, (f) => f.latency_ms, maxLatY)} className="pg-line-retry" />
          <polyline points={buildPolyline(frames, (f) => f.queue_length * 10, maxLatY)} className="pg-line-orig" />
        </svg>
      )}

      {chartTab === 'compare' && comparison && (
        <div className="pg-compare-grid">
          <svg className="pg-svg-chart" viewBox="0 0 420 104" aria-label="Porównanie Retry RPS scenariuszy A, B, C">
            <line x1={scrubX} y1={4} x2={scrubX} y2={100} className="pg-chart-cursor" />
            {(() => {
              const peakComp = Math.max(
                100,
                ...comparison.scenario_b_fixed_retry.frames.map((f) => f.failed_requests + f.retry_requests),
                ...comparison.scenario_c_exp_backoff_jitter.frames.map((f) => f.failed_requests + f.retry_requests)
              );
              return (
                <>
                  <polyline points={buildPolyline(comparison.scenario_a_normal.frames, (f) => f.error_rate_pct, 100)} className="pg-line-ok" />
                  <polyline points={buildPolyline(comparison.scenario_b_fixed_retry.frames, (f) => f.retry_requests, peakComp)} className="pg-line-err" />
                  <polyline points={buildPolyline(comparison.scenario_c_exp_backoff_jitter.frames, (f) => f.retry_requests, peakComp)} className="pg-line-retry" />
                </>
              );
            })()}
          </svg>
          <table className="pg-compare-table" data-testid="pg-compare-table">
            <thead>
              <tr>
                <th>Scenariusz</th>
                <th>Pierw.</th>
                <th>Retry</th>
                <th>Ukończ.</th>
                <th>Błędy</th>
                <th>Porzuc.</th>
                <th>p95 ms</th>
                <th>Recov. s</th>
              </tr>
            </thead>
            <tbody>
              {[
                { key: 'A. Normal', s: comparison.scenario_a_normal.summary },
                { key: 'B. Fixed Retry', s: comparison.scenario_b_fixed_retry.summary },
                { key: 'C. Exp Backoff+Jitter', s: comparison.scenario_c_exp_backoff_jitter.summary },
              ].map((row) => (
                <tr key={row.key}>
                  <td>{row.key}</td>
                  <td>{row.s.total_original_requests}</td>
                  <td>{row.s.total_retry_requests}</td>
                  <td>{row.s.total_completed_requests}</td>
                  <td>{row.s.total_failed_attempts}</td>
                  <td>{row.s.total_abandoned_requests}</td>
                  <td>{row.s.p95_latency_ms}</td>
                  <td>{row.s.recovery_time_sec ?? '—'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
