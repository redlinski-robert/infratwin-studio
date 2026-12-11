/**
 * Multi-Dimensional Actor Behavior Editor & Interactive Radar Chart (Sections 4, 5, 6, 7, 8).
 *
 * Features:
 * - Multiple simultaneous heterogeneous actor populations (Add / Enable / Granularity with explicit cap)
 * - Interactive SVG Radar Chart inscribed in a circle:
 *     * Drag vertices directly to reshape behavioral dimensions
 *     * Displays P10-P90 cohort variability band, Base profile (dashed), Current runtime behavior (solid)
 *     * Overlay comparison with any other population(s)
 *     * Toggle active axes, group filter, exact physical units & values (never arbitrary %)
 *     * Reset to defaults
 * - Dynamic Parameter Value Source editor (11 sources + sampling cadence: init_actor / cohort / time_varying / on_event / env_reactive)
 * - Weighted Preferences editor (Target / Action / Protocol) separate from scalar Radar axes
 * - Capabilities & Policy section clearly separated from behavior (behavior NEVER escalates permissions!)
 * - Live Actor State Machine diagram with per-tick population state counts & Blueprint hook
 */
import { useMemo, useRef, useState } from 'react';
import { AlertTriangle, Plus, RotateCcw, Shield, Sliders, Users } from 'lucide-react';
import {
  computeRadarSpectrumLocal,
  denormalizeDimLocal,
} from './playgroundV2Local';
import type { ActorRoleKind, SimulationGranularity } from './types';
import type {
  ActorPopulationV2,
  BehaviorDimensionSpec,
  BehaviorGroup,
  BlueprintGraphSpec,
  CurveSpec,
  CustomExpressionSpec,
  NamedNoiseSource,
  ParameterSourceKind,
  SamplingCadence,
  SimulationTickFrameV2,
} from './typesV2';

export interface ActorBehaviorEditorV2Props {
  populations: ActorPopulationV2[];
  blueprints: BlueprintGraphSpec[];
  customFunctions: CustomExpressionSpec[];
  curves: CurveSpec[];
  noiseLibrary: NamedNoiseSource[];
  currentFrame: SimulationTickFrameV2 | null;
  onChangePopulations: (next: ActorPopulationV2[], label: string) => void;
}

const SOURCE_OPTIONS: { kind: ParameterSourceKind; label: string }[] = [
  { kind: 'constant', label: 'Constant' },
  { kind: 'time_function', label: 'Time Function (Expression)' },
  { kind: 'custom_expression', label: 'Custom Function' },
  { kind: 'curve', label: 'Curve' },
  { kind: 'probability_distribution', label: 'Probability Distribution' },
  { kind: 'noise_source', label: 'Noise Source' },
  { kind: 'blueprint_output', label: 'Blueprint Output' },
  { kind: 'timeline_signal', label: 'Timeline Signal' },
  { kind: 'environment_state', label: 'Environment State' },
  { kind: 'actor_state', label: 'Actor State' },
  { kind: 'external_metric', label: 'External Simulation Metric' },
];

const CADENCE_OPTIONS: { cadence: SamplingCadence; label: string }[] = [
  { cadence: 'init_actor', label: 'Init Once (Actor)' },
  { cadence: 'cohort_distribution', label: 'Cohort Distribution' },
  { cadence: 'time_varying', label: 'Time-Varying (Tick)' },
  { cadence: 'on_event', label: 'On Event' },
  { cadence: 'env_reactive', label: 'Env-Reactive (State)' },
];

const STATE_MACHINE_NODES: { id: string; label: string; x: number; y: number }[] = [
  { id: 'idle', label: 'Idle', x: 55, y: 45 },
  { id: 'active', label: 'Active', x: 165, y: 45 },
  { id: 'executing', label: 'Executing', x: 285, y: 45 },
  { id: 'waiting', label: 'Waiting', x: 405, y: 45 },
  { id: 'completed', label: 'Completed', x: 525, y: 45 },
  { id: 'evaluating', label: 'Evaluating', x: 350, y: 125 },
  { id: 'retrying', label: 'Retrying', x: 175, y: 125 },
  { id: 'backoff', label: 'Backoff', x: 175, y: 195 },
  { id: 'switching_target', label: 'Switch Target', x: 330, y: 195 },
  { id: 'frustrated', label: 'Frustrated', x: 475, y: 125 },
  { id: 'abandoned', label: 'Abandoned', x: 495, y: 195 },
];

const STATE_EDGES: [string, string][] = [
  ['idle', 'active'],
  ['active', 'executing'],
  ['executing', 'waiting'],
  ['waiting', 'completed'],
  ['waiting', 'evaluating'],
  ['evaluating', 'retrying'],
  ['evaluating', 'backoff'],
  ['evaluating', 'switching_target'],
  ['evaluating', 'frustrated'],
  ['retrying', 'executing'],
  ['backoff', 'executing'],
  ['switching_target', 'executing'],
  ['frustrated', 'abandoned'],
  ['evaluating', 'abandoned'],
];

export function ActorBehaviorEditorV2({
  populations,
  blueprints,
  customFunctions,
  curves,
  noiseLibrary,
  currentFrame,
  onChangePopulations,
}: ActorBehaviorEditorV2Props) {
  const [selectedPopId, setSelectedPopId] = useState(populations[0]?.id ?? '');
  const [selectedDimId, setSelectedDimId] = useState('persistence');
  const [compareIds, setCompareIds] = useState<string[]>([]);
  const [groupFilter, setGroupFilter] = useState<BehaviorGroup | 'all'>('all');
  const [showP10P90, setShowP10P90] = useState(true);
  const [dragPreview, setDragPreview] = useState<{
    axisId: string;
    origPhysical: number;
    curPhysical: number;
  } | null>(null);
  const radarRef = useRef<SVGSVGElement | null>(null);

  const activePop = useMemo(
    () => populations.find((p) => p.id === selectedPopId) ?? populations[0],
    [populations, selectedPopId]
  );

  const patchPop = (patch: Partial<ActorPopulationV2>, label: string) => {
    if (!activePop) return;
    onChangePopulations(
      populations.map((p) => (p.id === activePop.id ? { ...p, ...patch } : p)),
      label
    );
  };

  const patchDim = (dimId: string, updater: (d: BehaviorDimensionSpec) => BehaviorDimensionSpec, label: string) => {
    if (!activePop) return;
    patchPop(
      { dimensions: activePop.dimensions.map((d) => (d.id === dimId ? updater(d) : d)) },
      label
    );
  };

  const popTickSnap = activePop ? currentFrame?.populations[activePop.id] : undefined;

  const displayPop = useMemo(() => {
    if (!activePop || !dragPreview) return activePop;
    return {
      ...activePop,
      dimensions: activePop.dimensions.map((d) =>
        d.id === dragPreview.axisId
          ? { ...d, value_source: { ...d.value_source, constant_value: dragPreview.curPhysical } }
          : d
      ),
    };
  }, [activePop, dragPreview]);

  const spectrum = useMemo(() => {
    if (!displayPop) return null;
    const effective =
      dragPreview && popTickSnap?.effective_dimensions
        ? { ...popTickSnap.effective_dimensions, [dragPreview.axisId]: dragPreview.curPhysical }
        : popTickSnap?.effective_dimensions;
    return computeRadarSpectrumLocal(displayPop, effective);
  }, [displayPop, popTickSnap, dragPreview]);

  const compareSpectra = useMemo(
    () =>
      populations
        .filter((p) => compareIds.includes(p.id) && p.id !== activePop?.id)
        .map((p) => ({ pop: p, spec: computeRadarSpectrumLocal(p, currentFrame?.populations[p.id]?.effective_dimensions) })),
    [populations, compareIds, activePop, currentFrame]
  );

  const radarAxes = useMemo(() => {
    if (!spectrum) return [];
    const filtered = spectrum.axes.filter(
      (a) => a.active_on_radar && (groupFilter === 'all' || a.group === groupFilter)
    );
    return filtered.length >= 3 ? filtered : spectrum.axes.slice(0, 6);
  }, [spectrum, groupFilter]);

  const cx = 195;
  const cy = 185;
  const R = 126;

  const polarPoint = (idx: number, total: number, norm01: number): [number, number] => {
    const angle = -Math.PI / 2 + (2 * Math.PI * idx) / Math.max(3, total);
    const r = Math.max(0.04, Math.min(1, norm01)) * R;
    return [cx + Math.cos(angle) * r, cy + Math.sin(angle) * r];
  };

  const polygonPoints = (vals: number[]) =>
    vals.map((v, i) => polarPoint(i, vals.length, v).map((n) => n.toFixed(1)).join(',')).join(' ');

  const handleRadarPointerMove = (e: React.PointerEvent<SVGSVGElement>) => {
    if (!dragPreview || !activePop || !radarRef.current || !Number.isFinite(e.clientX) || !Number.isFinite(e.clientY)) return;
    const idx = radarAxes.findIndex((a) => a.id === dragPreview.axisId);
    if (idx < 0) return;
    const dim = activePop.dimensions.find((d) => d.id === dragPreview.axisId);
    if (!dim) return;
    const rect = radarRef.current.getBoundingClientRect();
    const sx = ((e.clientX - rect.left) / Math.max(1, rect.width)) * 390;
    const sy = ((e.clientY - rect.top) / Math.max(1, rect.height)) * 370;
    const angle = -Math.PI / 2 + (2 * Math.PI * idx) / radarAxes.length;
    const dx = sx - cx;
    const dy = sy - cy;
    const proj = (dx * Math.cos(angle) + dy * Math.sin(angle)) / R;
    const norm = Math.max(0, Math.min(1, proj));
    const physical = denormalizeDimLocal(dim, norm);
    if (Math.abs(physical - dragPreview.curPhysical) > 1e-6) {
      setDragPreview((prev) => (prev ? { ...prev, curPhysical: physical } : null));
    }
  };

  const commitRadarDrag = () => {
    if (!dragPreview || !activePop) {
      setDragPreview(null);
      return;
    }
    const finished = dragPreview;
    setDragPreview(null);
    if (Math.abs(finished.curPhysical - finished.origPhysical) <= 1e-6) return;
    const dim = activePop.dimensions.find((d) => d.id === finished.axisId);
    if (!dim) return;
    patchDim(
      dim.id,
      (d) => ({ ...d, value_source: { ...d.value_source, constant_value: finished.curPhysical } }),
      `Adjusted ${activePop.name}.${dim.name} -> ${finished.curPhysical} ${dim.unit}`
    );
  };

  const addCustomPopulation = () => {
    if (!activePop) return;
    const id = `pop_custom_${Date.now().toString(36).slice(-4)}`;
    const next: ActorPopulationV2 = {
      ...activePop,
      id,
      name: `Custom Population #${populations.length + 1}`,
      role: 'custom_actor',
      color: '#f59e0b',
      population_size: 150,
      base_request_rate_rps: 25,
    };
    onChangePopulations([...populations, next], `Created actor population '${next.name}'`);
    setSelectedPopId(id);
  };

  const addCustomDimension = () => {
    if (!activePop) return;
    const id = `custom_dim_${activePop.dimensions.length}`;
    const dim: BehaviorDimensionSpec = {
      id,
      name: `Custom Trait #${activePop.dimensions.length}`,
      name_pl: `Własny wymiar #${activePop.dimensions.length}`,
      description: 'User-defined behavioral dimension available in expressions & Blueprints.',
      group: 'custom',
      value_type: 'ratio',
      unit: 'ratio',
      min_value: 0,
      max_value: 1,
      default_value: 0.5,
      radar_invert: false,
      value_source: {
        source_kind: 'constant',
        cadence: 'time_varying',
        constant_value: 0.5,
        dist_kind: 'normal',
        dist_param_a: 0.5,
        dist_param_b: 0.1,
        scale: 1,
        offset: 0,
        seed_offset: 0,
      },
      runtime_usage: 'Exposed to expressions & Blueprints via actor_vars.',
      implemented: true,
      active_on_radar: true,
    };
    patchPop({ dimensions: [...activePop.dimensions, dim] }, `Added custom dimension '${dim.name}'`);
    setSelectedDimId(id);
  };

  if (!activePop || !spectrum) return <div className="pg2-empty">No actor populations configured.</div>;

  const selectedDim = activePop.dimensions.find((d) => d.id === selectedDimId) ?? activePop.dimensions[0];
  const agentCapExceeded = activePop.granularity === 'agent_based' && activePop.population_size > 2000;

  return (
    <div className="pg2-actors-layout" data-testid="pg2-actor-behavior-editor">
      {/* Left: Multi-Population List & Compare Overlays */}
      <aside className="pg2-list-sidebar">
        <div className="pg2-section-head">
          <strong><Users size={13} /> Populations ({populations.length})</strong>
          <button type="button" className="pg2-btn-sm" onClick={addCustomPopulation} data-testid="pg2-add-population-btn">
            <Plus size={12} /> Add
          </button>
        </div>

        {populations.map((pop) => {
          const isSel = pop.id === activePop.id;
          const isCmp = compareIds.includes(pop.id);
          return (
            <div key={pop.id} className={`pg2-pop-card ${isSel ? 'active' : ''}`} onClick={() => setSelectedPopId(pop.id)}>
              <div className="pg2-pop-card-head">
                <span className="pg2-swatch" style={{ background: pop.color }} />
                <strong>{pop.name}</strong>
                <span className="pg2-muted">{pop.population_size}</span>
              </div>
              <div className="pg2-pop-card-meta">
                <span>{pop.role} · {pop.granularity} · {pop.base_request_rate_rps} rps</span>
                {!isSel && (
                  <label className="pg2-mini-check" onClick={(e) => e.stopPropagation()}>
                    <input
                      type="checkbox"
                      checked={isCmp}
                      onChange={(e) =>
                        setCompareIds((prev) => (e.target.checked ? [...prev, pop.id] : prev.filter((x) => x !== pop.id)))
                      }
                    />
                    Compare
                  </label>
                )}
              </div>
            </div>
          );
        })}

        <div className="pg2-card" style={{ marginTop: 8 }}>
          <strong>Population Settings</strong>
          <label className="pg2-field">
            <span>Name</span>
            <input
              type="text"
              value={activePop.name}
              onChange={(e) => patchPop({ name: e.target.value }, `Renamed population '${e.target.value}'`)}
            />
          </label>
          <label className="pg2-field">
            <span>Role</span>
            <select
              value={activePop.role}
              onChange={(e) => patchPop({ role: e.target.value as ActorRoleKind }, 'Changed actor role')}
            >
              <option value="end_user">End User</option>
              <option value="power_user">Power User</option>
              <option value="administrator">Administrator</option>
              <option value="api_client">API Client</option>
              <option value="automated_process">Automated Process</option>
              <option value="monitoring_agent">Monitoring Agent</option>
              <option value="bot">Bot</option>
              <option value="attacker">Attacker</option>
              <option value="custom_actor">Custom Actor</option>
            </select>
          </label>
          <div className="pg2-two-col">
            <label className="pg2-field">
              <span>Size</span>
              <input
                type="number"
                min={1}
                max={100000}
                value={activePop.population_size}
                onChange={(e) => patchPop({ population_size: Math.max(1, Number(e.target.value)) }, 'Changed population size')}
              />
            </label>
            <label className="pg2-field">
              <span>Base RPS</span>
              <input
                type="number"
                min={0}
                value={activePop.base_request_rate_rps}
                onChange={(e) => patchPop({ base_request_rate_rps: Math.max(0, Number(e.target.value)) }, 'Changed base RPS')}
              />
            </label>
          </div>
          <label className="pg2-field">
            <span>Granularity (never silently downgraded)</span>
            <select
              value={activePop.granularity}
              onChange={(e) => patchPop({ granularity: e.target.value as SimulationGranularity }, 'Changed granularity')}
            >
              <option value="cohort">Cohort-Based (Default · up to 100k)</option>
              <option value="aggregate">Aggregate (O(1))</option>
              <option value="agent_based">Agent-Based (Capped ≤ 2 000)</option>
            </select>
          </label>
          {agentCapExceeded && (
            <div className="pg2-inline-alert">
              <AlertTriangle size={12} /> Agent-Based mode is capped at 2 000 actors. Reduce population size or switch to Cohort-Based.
            </div>
          )}
        </div>

        {/* Capabilities strictly separated from Behavior */}
        <div className="pg2-card">
          <strong><Shield size={12} /> Capabilities & Permissions</strong>
          <p className="pg2-hint">Behavioral sliders NEVER grant new permissions.</p>
          <label className="pg2-check">
            <input
              type="checkbox"
              checked={activePop.capabilities.can_switch_target}
              onChange={(e) =>
                patchPop(
                  { capabilities: { ...activePop.capabilities, can_switch_target: e.target.checked } },
                  'Toggled capability can_switch_target'
                )
              }
            />
            <span>Can Switch Target (Failover)</span>
          </label>
          <label className="pg2-check">
            <input
              type="checkbox"
              checked={activePop.capabilities.can_use_backoff}
              onChange={(e) =>
                patchPop(
                  { capabilities: { ...activePop.capabilities, can_use_backoff: e.target.checked } },
                  'Toggled capability can_use_backoff'
                )
              }
            />
            <span>Can Use Adaptive Backoff</span>
          </label>
          <label className="pg2-field">
            <span>Retry Delay Custom Function</span>
            <select
              value={activePop.retry_delay_function_id ?? ''}
              onChange={(e) => patchPop({ retry_delay_function_id: e.target.value || null }, 'Bound retry_delay function')}
            >
              <option value="">Built-in Policy ({activePop.policy.retry_policy.strategy})</option>
              {customFunctions.map((f) => (
                <option key={f.id} value={f.id}>{f.name} ({f.expression})</option>
              ))}
            </select>
          </label>
        </div>
      </aside>

      {/* Center: Interactive Radar Chart + State Machine */}
      <div className="pg2-actors-center">
        <div className="pg2-card">
          <div className="pg2-section-head">
            <strong>Behavior Spectrum Radar Chart — {activePop.name}</strong>
            <div className="pg2-btn-row">
              <select
                value={groupFilter}
                onChange={(e) => setGroupFilter(e.target.value as BehaviorGroup | 'all')}
                aria-label="Filter radar group"
              >
                <option value="all">All Active Axes ({radarAxes.length})</option>
                <option value="activity">Activity</option>
                <option value="predictability">Predictability</option>
                <option value="problem_reaction">Problem Reaction</option>
                <option value="competence">Competence</option>
              </select>
              <label className="pg2-mini-check">
                <input type="checkbox" checked={showP10P90} onChange={(e) => setShowP10P90(e.target.checked)} />
                P10–P90 Band
              </label>
              <button
                type="button"
                className="pg2-btn-sm"
                onClick={() =>
                  patchPop(
                    {
                      dimensions: activePop.dimensions.map((d) => ({
                        ...d,
                        value_source: { ...d.value_source, constant_value: d.default_value },
                      })),
                    },
                    `Reset ${activePop.name} radar to defaults`
                  )
                }
              >
                <RotateCcw size={12} /> Reset
              </button>
            </div>
          </div>

          <div className="pg2-radar-wrap">
            <svg
              ref={radarRef}
              viewBox="0 0 390 370"
              className="pg2-radar-svg"
              data-testid="pg2-radar-svg"
              onPointerMove={handleRadarPointerMove}
              onPointerUp={commitRadarDrag}
              onPointerLeave={commitRadarDrag}
            >
              {/* Concentric radar rings */}
              {[0.25, 0.5, 0.75, 1.0].map((r) => (
                <circle key={r} cx={cx} cy={cy} r={R * r} fill="none" stroke="var(--border)" strokeDasharray={r < 1 ? '3 3' : undefined} />
              ))}
              {/* Spokes */}
              {radarAxes.map((axis, i) => {
                const [ex, ey] = polarPoint(i, radarAxes.length, 1);
                const [lx, ly] = polarPoint(i, radarAxes.length, 1.19);
                return (
                  <g key={axis.id}>
                    <line x1={cx} y1={cy} x2={ex} y2={ey} stroke="var(--border)" />
                    <text
                      x={lx}
                      y={ly}
                      textAnchor="middle"
                      fontSize="10"
                      fontWeight={selectedDim?.id === axis.id ? 700 : 500}
                      fill={selectedDim?.id === axis.id ? '#38bdf8' : 'var(--text-strong)'}
                      style={{ cursor: 'pointer' }}
                      onClick={() => setSelectedDimId(axis.id)}
                    >
                      {axis.radar_label}
                    </text>
                    <text x={lx} y={ly + 11} textAnchor="middle" fontSize="9" fill="var(--text-muted)">
                      {axis.current_physical.toFixed(axis.unit === 's' ? 1 : 2)} {axis.unit}
                    </text>
                  </g>
                );
              })}

              {/* P10-P90 Population Variability Band */}
              {showP10P90 && (
                <>
                  <polygon
                    points={polygonPoints(radarAxes.map((a) => a.p90_norm))}
                    fill={activePop.color}
                    fillOpacity={0.14}
                    stroke={activePop.color}
                    strokeOpacity={0.35}
                    strokeDasharray="2 3"
                  />
                  <polygon
                    points={polygonPoints(radarAxes.map((a) => a.p10_norm))}
                    fill="var(--bg-canvas)"
                    fillOpacity={0.45}
                    stroke={activePop.color}
                    strokeOpacity={0.28}
                    strokeDasharray="2 3"
                  />
                </>
              )}

              {/* Compared Overlay Polygons */}
              {compareSpectra.map(({ pop, spec }) => {
                const vals = radarAxes.map((a) => spec.axes.find((x) => x.id === a.id)?.current_norm ?? 0.5);
                return (
                  <polygon
                    key={pop.id}
                    points={polygonPoints(vals)}
                    fill={pop.color}
                    fillOpacity={0.12}
                    stroke={pop.color}
                    strokeWidth="1.8"
                    strokeDasharray="5 3"
                  />
                );
              })}

              {/* Base Profile Polygon (dashed) */}
              <polygon
                points={polygonPoints(radarAxes.map((a) => a.base_norm))}
                fill="none"
                stroke="#94a3b8"
                strokeWidth="1.4"
                strokeDasharray="4 4"
              />

              {/* Current Behavior Polygon (solid) */}
              <polygon
                points={polygonPoints(radarAxes.map((a) => a.current_norm))}
                fill={activePop.color}
                fillOpacity={0.26}
                stroke={activePop.color}
                strokeWidth="2.4"
              />

              {/* Draggable Vertices */}
              {radarAxes.map((axis, i) => {
                const [vx, vy] = polarPoint(i, radarAxes.length, axis.base_norm);
                return (
                  <circle
                    key={axis.id}
                    cx={vx}
                    cy={vy}
                    r={dragPreview?.axisId === axis.id || selectedDim?.id === axis.id ? 6.5 : 5}
                    fill={axis.source_kind === 'constant' ? activePop.color : '#f59e0b'}
                    stroke="#0b1017"
                    strokeWidth="1.8"
                    style={{ cursor: 'grab' }}
                    data-testid={`radar-vertex-${axis.id}`}
                    onPointerDown={() => {
                      setSelectedDimId(axis.id);
                      setDragPreview({
                        axisId: axis.id,
                        origPhysical: axis.base_physical,
                        curPhysical: axis.base_physical,
                      });
                    }}
                  >
                    <title>
                      {axis.name}: {axis.current_physical} {axis.unit} (P10–P90: {axis.p10_physical}..{axis.p90_physical} {axis.unit}) · Source: {axis.source_kind}
                    </title>
                  </circle>
                );
              })}
            </svg>

            <div className="pg2-radar-legend">
              <span><i style={{ background: activePop.color }} /> Current Behavior</span>
              <span><i style={{ border: '1px dashed #94a3b8' }} /> Base Profile</span>
              <span><i style={{ background: activePop.color, opacity: 0.25 }} /> P10–P90 Cohort Spread</span>
              <span><i style={{ background: '#f59e0b' }} /> Dynamic Function/Blueprint Bound</span>
            </div>
          </div>

          {/* Toggle Radar Axes Strip */}
          <div className="pg2-chip-row" style={{ marginTop: 6 }}>
            {activePop.dimensions.map((d) => (
              <button
                key={d.id}
                type="button"
                className={`pg2-chip ${d.active_on_radar ? 'active' : ''} ${!d.implemented ? 'disabled' : ''}`}
                title={d.runtime_usage}
                onClick={() => {
                  setSelectedDimId(d.id);
                  patchDim(d.id, (x) => ({ ...x, active_on_radar: !x.active_on_radar }), `Toggled radar axis ${d.name}`);
                }}
              >
                {d.name} {!d.implemented ? '(P4)' : ''}
              </button>
            ))}
            <button type="button" className="pg2-chip" onClick={addCustomDimension}>
              + Custom Axis
            </button>
          </div>
        </div>

        {/* Actor State Machine Visualizer (Section 7) */}
        <div className="pg2-card">
          <div className="pg2-section-head">
            <strong>Actor State Machine (Live Tick Distribution)</strong>
            <select
              value={activePop.state_machine.behavior_blueprint_id ?? ''}
              onChange={(e) =>
                patchPop(
                  { state_machine: { ...activePop.state_machine, behavior_blueprint_id: e.target.value || null } },
                  'Bound Behavior Blueprint to State Machine'
                )
              }
            >
              <option value="">Built-in Weighted State Transitions</option>
              {blueprints.map((b) => (
                <option key={b.id} value={b.id}>Blueprint: {b.name}</option>
              ))}
            </select>
          </div>
          <svg viewBox="0 0 580 230" className="pg2-svg-plot">
            {STATE_EDGES.map(([a, b], idx) => {
              const na = STATE_MACHINE_NODES.find((n) => n.id === a)!;
              const nb = STATE_MACHINE_NODES.find((n) => n.id === b)!;
              return <line key={idx} x1={na.x} y1={na.y} x2={nb.x} y2={nb.y} stroke="var(--border)" strokeWidth="1.4" />;
            })}
            {STATE_MACHINE_NODES.map((n) => {
              const count = popTickSnap?.state_counts[n.id] ?? 0;
              const hot = count > 0;
              return (
                <g key={n.id} transform={`translate(${n.x - 42}, ${n.y - 17})`}>
                  <rect
                    width="84"
                    height="34"
                    rx="7"
                    fill={hot ? 'rgba(56, 189, 248, 0.16)' : 'var(--bg-elevated)'}
                    stroke={hot ? activePop.color : 'var(--border)'}
                    strokeWidth={hot ? 1.8 : 1}
                  />
                  <text x="42" y="14" textAnchor="middle" fontSize="9.5" fontWeight="600" fill="var(--text-strong)">
                    {n.label}
                  </text>
                  <text x="42" y="27" textAnchor="middle" fontSize="9" fill="var(--text-muted)">
                    {count} actors
                  </text>
                </g>
              );
            })}
          </svg>
        </div>
      </div>

      {/* Right: Dynamic Parameter Source & Weighted Preferences */}
      <aside className="pg2-actors-right">
        {selectedDim && (
          <div className="pg2-card" data-testid="pg2-dim-source-panel">
            <div className="pg2-section-head">
              <strong><Sliders size={12} /> {selectedDim.name}</strong>
              <span className={`pg2-pill ${selectedDim.implemented ? 'ok' : 'warn'}`}>
                {selectedDim.implemented ? `Unit: ${selectedDim.unit}` : 'P4 Not Active'}
              </span>
            </div>
            {!selectedDim.implemented && (
              <div className="pg2-inline-alert" data-testid="pg2-dim-unimplemented-notice">
                <AlertTriangle size={12} /> Planned P4 dimension — stored for schema compatibility, not yet active in tick runtime.
              </div>
            )}
            <p className="pg2-hint">{selectedDim.runtime_usage}</p>

            <label className="pg2-field">
              <span>
                Base Physical Value ({selectedDim.min_value}..{selectedDim.max_value} {selectedDim.unit})
              </span>
              <input
                type="range"
                min={selectedDim.min_value}
                max={selectedDim.max_value}
                step={(selectedDim.max_value - selectedDim.min_value) / 100}
                value={selectedDim.value_source.constant_value}
                data-testid={`pg2-dim-slider-${selectedDim.id}`}
                onChange={(e) =>
                  patchDim(
                    selectedDim.id,
                    (d) => ({ ...d, value_source: { ...d.value_source, constant_value: Number(e.target.value) } }),
                    `Set ${activePop.name}.${selectedDim.name} = ${Number(e.target.value).toFixed(2)} ${selectedDim.unit}`
                  )
                }
              />
              <input
                type="number"
                step="0.05"
                value={selectedDim.value_source.constant_value}
                onChange={(e) =>
                  patchDim(
                    selectedDim.id,
                    (d) => ({ ...d, value_source: { ...d.value_source, constant_value: Number(e.target.value) } }),
                    `Set ${activePop.name}.${selectedDim.name}`
                  )
                }
              />
            </label>

            <label className="pg2-field">
              <span>Dynamic Value Source (Section 6)</span>
              <select
                value={selectedDim.value_source.source_kind}
                data-testid="pg2-dim-source-kind"
                onChange={(e) =>
                  patchDim(
                    selectedDim.id,
                    (d) => ({ ...d, value_source: { ...d.value_source, source_kind: e.target.value as ParameterSourceKind } }),
                    `Bound ${selectedDim.name} to ${e.target.value}`
                  )
                }
              >
                {SOURCE_OPTIONS.map((o) => (
                  <option key={o.kind} value={o.kind}>{o.label}</option>
                ))}
              </select>
            </label>

            <label className="pg2-field">
              <span>Sampling Cadence (never resampled on render!)</span>
              <select
                value={selectedDim.value_source.cadence}
                onChange={(e) =>
                  patchDim(
                    selectedDim.id,
                    (d) => ({ ...d, value_source: { ...d.value_source, cadence: e.target.value as SamplingCadence } }),
                    `Updated cadence for ${selectedDim.name}`
                  )
                }
              >
                {CADENCE_OPTIONS.map((c) => (
                  <option key={c.cadence} value={c.cadence}>{c.label}</option>
                ))}
              </select>
            </label>

            {(selectedDim.value_source.source_kind === 'time_function' || selectedDim.value_source.source_kind === 'custom_expression') && (
              <>
                <label className="pg2-field">
                  <span>Custom Function Reference</span>
                  <select
                    value={selectedDim.value_source.function_id ?? ''}
                    onChange={(e) =>
                      patchDim(
                        selectedDim.id,
                        (d) => ({ ...d, value_source: { ...d.value_source, function_id: e.target.value || null } }),
                        `Linked function to ${selectedDim.name}`
                      )
                    }
                  >
                    <option value="">Inline Expression Below</option>
                    {customFunctions.map((f) => (
                      <option key={f.id} value={f.id}>{f.name} ({f.expression})</option>
                    ))}
                  </select>
                </label>
                <label className="pg2-field">
                  <span>Inline Expression</span>
                  <input
                    type="text"
                    className="pg2-expr-input"
                    value={selectedDim.value_source.expression ?? 'clamp(0.5 + 0.3 * sin(t / 20), 0, 1)'}
                    onChange={(e) =>
                      patchDim(
                        selectedDim.id,
                        (d) => ({ ...d, value_source: { ...d.value_source, expression: e.target.value } }),
                        `Edited expression for ${selectedDim.name}`
                      )
                    }
                  />
                </label>
              </>
            )}

            {selectedDim.value_source.source_kind === 'curve' && (
              <label className="pg2-field">
                <span>Curve Source</span>
                <select
                  value={selectedDim.value_source.curve_id ?? ''}
                  onChange={(e) =>
                    patchDim(
                      selectedDim.id,
                      (d) => ({ ...d, value_source: { ...d.value_source, curve_id: e.target.value || null } }),
                      `Bound curve to ${selectedDim.name}`
                    )
                  }
                >
                  <option value="">Select Curve...</option>
                  {curves.map((c) => (
                    <option key={c.id} value={c.id}>{c.name}</option>
                  ))}
                </select>
              </label>
            )}

            {selectedDim.value_source.source_kind === 'noise_source' && (
              <label className="pg2-field">
                <span>Noise Signal Source</span>
                <select
                  value={selectedDim.value_source.noise_id ?? ''}
                  onChange={(e) =>
                    patchDim(
                      selectedDim.id,
                      (d) => ({ ...d, value_source: { ...d.value_source, noise_id: e.target.value || null } }),
                      `Bound noise source to ${selectedDim.name}`
                    )
                  }
                >
                  <option value="">Select Noise...</option>
                  {noiseLibrary.map((n) => (
                    <option key={n.id} value={n.id}>{n.name} ({n.sharing_mode})</option>
                  ))}
                </select>
              </label>
            )}

            {selectedDim.value_source.source_kind === 'blueprint_output' && (
              <label className="pg2-field">
                <span>Blueprint Output Binding</span>
                <select
                  value={selectedDim.value_source.blueprint_id ?? ''}
                  onChange={(e) =>
                    patchDim(
                      selectedDim.id,
                      (d) => ({ ...d, value_source: { ...d.value_source, blueprint_id: e.target.value || null } }),
                      `Bound Blueprint to ${selectedDim.name}`
                    )
                  }
                >
                  <option value="">Select Blueprint...</option>
                  {blueprints.map((b) => (
                    <option key={b.id} value={b.id}>{b.name} (v{b.version})</option>
                  ))}
                </select>
              </label>
            )}
          </div>
        )}

        {/* Weighted Target & Action Preferences (separate from scalar Radar!) */}
        <div className="pg2-card">
          <strong>Weighted Preferences (Target & Action)</strong>
          {Object.entries(activePop.preferences.target_weights).map(([targetId, weight]) => (
            <div key={targetId} className="pg2-weight-row">
              <span>Target: <code>{targetId}</code></span>
              <input
                type="range"
                min={0}
                max={1}
                step={0.05}
                value={weight}
                onChange={(e) =>
                  patchPop(
                    {
                      preferences: {
                        ...activePop.preferences,
                        target_weights: { ...activePop.preferences.target_weights, [targetId]: Number(e.target.value) },
                      },
                    },
                    `Updated target preference ${targetId}`
                  )
                }
              />
              <span>{Math.round(weight * 100)}%</span>
            </div>
          ))}
        </div>
      </aside>
    </div>
  );
}
