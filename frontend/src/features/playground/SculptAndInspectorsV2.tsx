/**
 * Contextual V2 Panels:
 * - SculptDockV2 (Left Dock: 5 brush categories, target property/unit/op/magnitude, progressive disclosure, stroke commit/cancel)
 * - ContextInspectorV2 (Right Dock: Live Sculpt Before/After/Delta + Selected Component + Heatmap V2 + Particle V2)
 * - HistoryPanelV2 (Dedicated Chronological User Edit History strictly separated from Timeline)
 * - ResultsMetricsV2 (Multi-population comparative SVG charts, performance breakdown, conservation audit, Retry Storm A/B/C)
 */
import { useState } from 'react';
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Eye,
  Flame,
  Hammer,
  History,
  Redo2,
  RotateCcw,
  Sparkles,
  Undo2,
} from 'lucide-react';
import type { InfraModel } from '../../types/infratwin';
import { HEATMAP_V2_METRICS_META, type ResolvedHeatmapV2Output } from './heatmapV2Adapter';
import { SCULPT_V2_TOOLS_LOCAL } from './playgroundV2Local';
import type { BrushFalloffKind, RetryStormComparisonResult, SculptSelectionMode } from './types';
import type {
  CustomExpressionSpec,
  HeatmapPaletteId,
  HeatmapV2Config,
  HeatmapV2MetricKey,
  NamedNoiseSource,
  ParticleV2Config,
  PlaygroundV2Result,
  ScenarioHistoryStack,
  SculptCategory,
  SculptOperationMode,
  SculptV2BrushConfig,
  SculptV2PreviewResult,
  SimulationTickFrameV2,
} from './typesV2';

// ---------------------------------------------------------------------------
// 1. Left Sculpt & Selection Dock (Section 14)
// ---------------------------------------------------------------------------

export interface SculptDockV2Props {
  brush: SculptV2BrushConfig;
  sculptActive: boolean;
  strokeComponentIds: string[];
  maskedIds: string[];
  noiseLibrary: NamedNoiseSource[];
  customFunctions: CustomExpressionSpec[];
  onToggleSculptActive: () => void;
  onChangeBrush: (next: SculptV2BrushConfig) => void;
  onCommitStroke: () => void;
  onCancelStroke: () => void;
  onClearMasks: () => void;
}

const CATEGORIES: { key: SculptCategory; label: string }[] = [
  { key: 'state', label: 'State' },
  { key: 'resource', label: 'Resource' },
  { key: 'topology', label: 'Topology' },
  { key: 'signal', label: 'Signal' },
  { key: 'selection', label: 'Selection' },
];

const TARGET_PROPERTIES: { key: string; label: string; unit: string }[] = [
  { key: 'capacity_rps', label: 'Capacity', unit: 'rps' },
  { key: 'latency_ms', label: 'Network Latency', unit: 'ms' },
  { key: 'availability', label: 'Availability State', unit: 'state' },
  { key: 'cpu_limit', label: 'CPU Limit', unit: 'vCPU' },
  { key: 'memory_gb', label: 'Memory RAM', unit: 'GB' },
  { key: 'bandwidth_mbps', label: 'Bandwidth', unit: 'Mbps' },
  { key: 'storage_gb', label: 'Storage', unit: 'GB' },
  { key: 'noise_amplitude', label: 'Noise Amplitude', unit: 'rps' },
];

export function SculptDockV2({
  brush,
  sculptActive,
  strokeComponentIds,
  maskedIds,
  noiseLibrary,
  customFunctions,
  onToggleSculptActive,
  onChangeBrush,
  onCommitStroke,
  onCancelStroke,
  onClearMasks,
}: SculptDockV2Props) {
  const [cat, setCat] = useState<SculptCategory>('state');
  const toolsInCat = SCULPT_V2_TOOLS_LOCAL.filter((t) => t.category === cat);

  return (
    <div className="pg2-dock-scroll" data-testid="pg2-sculpt-dock">
      <div className="pg2-section-head">
        <strong><Hammer size={13} /> Sculpt & Selection</strong>
        <button
          type="button"
          className={`pg2-btn-sm ${sculptActive ? 'primary' : ''}`}
          data-testid="pg2-sculpt-toggle"
          onClick={onToggleSculptActive}
        >
          {sculptActive ? 'Brush ON' : 'Select'}
        </button>
      </div>

      {/* Category tabs */}
      <div className="pg2-chip-row">
        {CATEGORIES.map((c) => (
          <button
            key={c.key}
            type="button"
            className={`pg2-chip ${cat === c.key ? 'active' : ''}`}
            onClick={() => setCat(c.key)}
          >
            {c.label}
          </button>
        ))}
      </div>

      {/* Brush tools in active category */}
      <div className="pg2-tool-grid">
        {toolsInCat.map((t) => (
          <button
            key={t.tool}
            type="button"
            disabled={!t.implemented}
            className={`pg2-tool-btn ${brush.tool === t.tool ? 'active' : ''} ${!t.implemented ? 'disabled' : ''}`}
            data-testid={`pg2-sculpt-tool-${t.tool}`}
            onClick={() => {
              const pMeta = TARGET_PROPERTIES.find((p) => p.key === t.default_property);
              onChangeBrush({
                ...brush,
                tool: t.tool,
                target_property: t.default_property,
                target_unit: pMeta?.unit ?? brush.target_unit,
                operation_mode: t.default_op,
                magnitude: t.default_magnitude,
              });
            }}
          >
            <span>{t.label}</span>
          </button>
        ))}
      </div>

      {/* Essential Brush Semantics (Section 14.2) */}
      <div className="pg2-card-compact">
        <label className="pg2-field">
          <span>Target Property</span>
          <select
            value={brush.target_property}
            onChange={(e) => {
              const meta = TARGET_PROPERTIES.find((p) => p.key === e.target.value);
              onChangeBrush({ ...brush, target_property: e.target.value, target_unit: meta?.unit ?? '' });
            }}
          >
            {TARGET_PROPERTIES.map((p) => (
              <option key={p.key} value={p.key}>{p.label} ({p.unit})</option>
            ))}
          </select>
        </label>

        <div className="pg2-two-col">
          <label className="pg2-field">
            <span>Operation</span>
            <select
              value={brush.operation_mode}
              onChange={(e) => onChangeBrush({ ...brush, operation_mode: e.target.value as SculptOperationMode })}
            >
              <option value="set">Set</option>
              <option value="add">Add (+)</option>
              <option value="subtract">Subtract (−)</option>
              <option value="multiply">Multiply (×)</option>
              <option value="divide">Divide (÷)</option>
              <option value="randomize">Randomize</option>
              <option value="clamp">Clamp</option>
              <option value="restore">Restore</option>
            </select>
          </label>
          <label className="pg2-field">
            <span>Magnitude ({brush.target_unit})</span>
            <input
              type="number"
              step="0.1"
              value={brush.magnitude}
              onChange={(e) => onChangeBrush({ ...brush, magnitude: Number(e.target.value) })}
            />
          </label>
        </div>

        <label className="pg2-field">
          <span>Strength ({Math.round(brush.strength * 100)}%)</span>
          <input
            type="range"
            min={0.05}
            max={1}
            step={0.05}
            value={brush.strength}
            onChange={(e) => onChangeBrush({ ...brush, strength: Number(e.target.value) })}
          />
        </label>

        <label className="pg2-field">
          <span>Selection Scope (Graph ≠ Spatial)</span>
          <select
            value={brush.selection_mode}
            onChange={(e) => onChangeBrush({ ...brush, selection_mode: e.target.value as SculptSelectionMode })}
          >
            <option value="graph_distance">Graph Hops (Topology)</option>
            <option value="spatial_distance">Spatial Radius (3D/2D)</option>
            <option value="explicit_selection">Explicit Click</option>
            <option value="failure_domain">Failure Domain</option>
            <option value="group_or_layer">Layer / Group</option>
            <option value="component_hierarchy">Component Type</option>
          </select>
        </label>

        {brush.selection_mode === 'graph_distance' ? (
          <label className="pg2-field">
            <span>Logical Hops ({brush.max_hops})</span>
            <input
              type="range"
              min={0}
              max={4}
              step={1}
              value={brush.max_hops}
              onChange={(e) => onChangeBrush({ ...brush, max_hops: Number(e.target.value) })}
            />
          </label>
        ) : (
          <label className="pg2-field">
            <span>Spatial Radius ({brush.radius} px)</span>
            <input
              type="range"
              min={40}
              max={600}
              step={20}
              value={brush.radius}
              onChange={(e) => onChangeBrush({ ...brush, radius: Number(e.target.value) })}
            />
          </label>
        )}

        <label className="pg2-field">
          <span>Commit Stroke As</span>
          <select
            value={brush.save_as}
            onChange={(e) => onChangeBrush({ ...brush, save_as: e.target.value as SculptV2BrushConfig['save_as'] })}
          >
            <option value="timeline_clip">Timeline Clip (Windowed)</option>
            <option value="point_event">Timeline Point Marker</option>
            <option value="scenario_change">Persistent Scenario Change</option>
            <option value="procedural_modifier">Local Property Modifier</option>
          </select>
        </label>

        {/* Progressive disclosure for advanced brush parameters */}
        <details className="pg2-details">
          <summary>Advanced Brush Options</summary>
          <div className="pg2-two-col">
            <label className="pg2-field">
              <span>Start (s)</span>
              <input type="number" min={0} value={brush.start_sec} onChange={(e) => onChangeBrush({ ...brush, start_sec: Number(e.target.value) })} />
            </label>
            <label className="pg2-field">
              <span>Duration (s)</span>
              <input type="number" min={1} value={brush.duration_sec ?? 30} onChange={(e) => onChangeBrush({ ...brush, duration_sec: Number(e.target.value) })} />
            </label>
          </div>
          <label className="pg2-field">
            <span>Falloff</span>
            <select value={brush.falloff} onChange={(e) => onChangeBrush({ ...brush, falloff: e.target.value as BrushFalloffKind })}>
              <option value="smooth">Smooth</option>
              <option value="linear">Linear</option>
              <option value="constant">Constant</option>
              <option value="gaussian">Gaussian</option>
            </select>
          </label>
          <label className="pg2-field">
            <span>Bind Noise Signal</span>
            <select value={brush.noise_id ?? ''} onChange={(e) => onChangeBrush({ ...brush, noise_id: e.target.value || null })}>
              <option value="">None</option>
              {noiseLibrary.map((n) => <option key={n.id} value={n.id}>{n.name}</option>)}
            </select>
          </label>
          <label className="pg2-field">
            <span>Bind Custom Function</span>
            <select value={brush.function_id ?? ''} onChange={(e) => onChangeBrush({ ...brush, function_id: e.target.value || null })}>
              <option value="">None</option>
              {customFunctions.map((f) => <option key={f.id} value={f.id}>{f.name}</option>)}
            </select>
          </label>
        </details>
      </div>

      {/* Stroke Aggregation Bar (Section 14.4) */}
      {strokeComponentIds.length > 0 && (
        <div className="pg2-stroke-box" data-testid="pg2-stroke-box">
          <strong>Pending Stroke ({strokeComponentIds.length} target)</strong>
          <div className="pg2-muted">{strokeComponentIds.join(', ')}</div>
          <div className="pg2-btn-row" style={{ marginTop: 6 }}>
            <button type="button" className="pg2-btn-sm primary" onClick={onCommitStroke} data-testid="pg2-commit-stroke-btn">
              Commit as 1 Op
            </button>
            <button type="button" className="pg2-btn-sm" onClick={onCancelStroke}>Cancel</button>
          </div>
        </div>
      )}

      {maskedIds.length > 0 && (
        <div className="pg2-card-compact">
          <div className="pg2-section-head">
            <span>Protected Mask ({maskedIds.length})</span>
            <button type="button" className="pg2-btn-sm" onClick={onClearMasks}>Clear</button>
          </div>
          <div className="pg2-muted">{maskedIds.join(', ')}</div>
        </div>
      )}
    </div>
  );
}

// ---------------------------------------------------------------------------
// 2. Right Contextual Inspector (Live Sculpt Preview + Component + Heatmap V2 + Particles V2)
// ---------------------------------------------------------------------------

export interface ContextInspectorV2Props {
  model: InfraModel;
  selectedComponentId: string | null;
  currentFrame: SimulationTickFrameV2 | null;
  sculptPreview: SculptV2PreviewResult | null;
  heatmapConfig: HeatmapV2Config;
  heatmapOutput: ResolvedHeatmapV2Output;
  particleConfig: ParticleV2Config;
  renderedParticles: number;
  onChangeHeatmap: (next: HeatmapV2Config) => void;
  onChangeParticles: (next: ParticleV2Config) => void;
  onCommitStroke: () => void;
}

export function ContextInspectorV2({
  model,
  selectedComponentId,
  currentFrame,
  sculptPreview,
  heatmapConfig,
  heatmapOutput,
  particleConfig,
  renderedParticles,
  onChangeHeatmap,
  onChangeParticles,
  onCommitStroke,
}: ContextInspectorV2Props) {
  const [subTab, setSubTab] = useState<'inspect' | 'heatmap' | 'particles'>('inspect');
  const selectedComp = model.components.find((c) => c.id === selectedComponentId) ?? null;
  const selectedSnap = selectedComponentId ? currentFrame?.components[selectedComponentId] ?? null : null;

  return (
    <div className="pg2-dock-scroll" data-testid="pg2-context-inspector">
      <div className="pg2-subtabs">
        <button type="button" className={subTab === 'inspect' ? 'active' : ''} onClick={() => setSubTab('inspect')}>
          <Eye size={12} /> Inspect
        </button>
        <button type="button" className={subTab === 'heatmap' ? 'active' : ''} onClick={() => setSubTab('heatmap')}>
          <Flame size={12} /> Highlight
        </button>
        <button type="button" className={subTab === 'particles' ? 'active' : ''} onClick={() => setSubTab('particles')}>
          <Sparkles size={12} /> Particles
        </button>
      </div>

      {subTab === 'inspect' && (
        <>
          {/* Live Sculpt Parameter Delta Preview (Section 14.3) */}
          {sculptPreview && sculptPreview.affected_components.length > 0 && (
            <div className="pg2-card-compact pg2-sculpt-preview-card" data-testid="pg2-sculpt-preview-card">
              <div className="pg2-section-head">
                <strong>Live Brush Preview ({sculptPreview.tool})</strong>
                <span className="pg2-pill warn">{sculptPreview.affected_count} comp</span>
              </div>
              <p className="pg2-hint">{sculptPreview.analytical_estimate_note}</p>
              <div className="pg2-delta-list">
                {sculptPreview.affected_components.map((item) => (
                  <div key={item.component_id} className="pg2-delta-row">
                    <span><strong>{item.component_name}</strong> · {item.property_name}</span>
                    <span>
                      {item.current_value} → <strong>{item.predicted_value} {item.unit}</strong>{' '}
                      <em className={item.delta < 0 ? 'neg' : item.delta > 0 ? 'pos' : ''}>
                        ({item.delta >= 0 ? '+' : ''}{item.delta})
                      </em>
                    </span>
                  </div>
                ))}
              </div>
              <div className="pg2-muted" style={{ marginTop: 4 }}>{sculptPreview.topology_impact}</div>
              {sculptPreview.requires_simulation_recompute && (
                <button type="button" className="pg2-btn-sm primary" style={{ marginTop: 6, width: '100%' }} onClick={onCommitStroke}>
                  Apply Brush Preview to Scenario
                </button>
              )}
            </div>
          )}

          {/* Selected Component Telemetry */}
          {selectedComp ? (
            <div className="pg2-card-compact">
              <div className="pg2-section-head">
                <strong>{selectedComp.name}</strong>
                <span className={`pg2-pill ${selectedSnap?.availability === 'unavailable' ? 'crit' : selectedSnap?.availability === 'degraded' ? 'warn' : 'ok'}`}>
                  {selectedSnap?.availability ?? 'operational'}
                </span>
              </div>
              <div className="pg2-muted">ID: <code>{selectedComp.id}</code> · Type: {selectedComp.type_key}</div>
              {selectedSnap ? (
                <div className="pg2-kv-grid">
                  <div><span>Capacity</span><strong>{selectedSnap.capacity_rps} rps</strong></div>
                  <div><span>Throughput</span><strong>{selectedSnap.completed_rps} rps</strong></div>
                  <div><span>Queue</span><strong>{selectedSnap.queue_length} ({selectedSnap.queue_saturation_pct}%)</strong></div>
                  <div><span>Latency</span><strong>{selectedSnap.latency_ms} ms</strong></div>
                  <div><span>Error Rate</span><strong>{selectedSnap.error_rate_pct}%</strong></div>
                  <div><span>CPU</span><strong>{selectedSnap.metrics.cpu_utilization?.presence === 'not_applicable' ? 'NO DATA' : `${selectedSnap.cpu_utilization_pct}%`}</strong></div>
                  <div><span>SPOF (Structural)</span><strong>{selectedSnap.metrics.spof?.value ?? 0}</strong></div>
                  <div><span>Blast Radius</span><strong>{selectedSnap.metrics.blast_radius?.value ?? 0}%</strong></div>
                </div>
              ) : (
                <p className="pg2-hint">Run simulation to inspect live telemetry.</p>
              )}
            </div>
          ) : (
            <div className="pg2-card-compact">
              <p className="pg2-hint">Click any component in the 3D or 2D viewport to inspect its telemetry, or hover with Sculpt Brush ON for live parameter preview.</p>
            </div>
          )}

          {/* Active Populations Live Summary */}
          {currentFrame && (
            <div className="pg2-card-compact">
              <strong>Populations @ T={currentFrame.time_sec}s</strong>
              {Object.values(currentFrame.populations).map((p) => (
                <div key={p.population_id} className="pg2-pop-mini-row">
                  <span><strong>{p.name}</strong></span>
                  <span>{p.original_requests} req · {p.retry_requests} retry · {p.target_switches} switch · frust {Math.round(p.frustration * 100)}%</span>
                </div>
              ))}
            </div>
          )}
        </>
      )}

      {subTab === 'heatmap' && (
        <div className="pg2-card-compact" data-testid="pg2-heatmap-panel">
          <div className="pg2-section-head">
            <strong>Heatmap V2 & Highlighting</strong>
            <span className="pg2-pill ok">{heatmapOutput.metricKind}</span>
          </div>

          <label className="pg2-field">
            <span>Metric (13 supported)</span>
            <select
              value={heatmapConfig.metric}
              data-testid="pg2-heatmap-metric-select"
              onChange={(e) => {
                const mk = e.target.value as HeatmapV2MetricKey;
                const m = HEATMAP_V2_METRICS_META[mk];
                onChangeHeatmap({
                  ...heatmapConfig,
                  metric: mk,
                  minOverride: m.defaultMin,
                  maxOverride: m.defaultMax,
                  warnThreshold: m.defaultWarn,
                  critThreshold: m.defaultCrit,
                });
              }}
            >
              {Object.values(HEATMAP_V2_METRICS_META).map((m) => (
                <option key={m.key} value={m.key}>{m.label} ({m.unit}) [{m.kind}]</option>
              ))}
            </select>
          </label>

          {/* Combinable Visualization Modes (Section 18!) */}
          <div className="pg2-toggle-grid">
            <label className="pg2-check">
              <input type="checkbox" checked={heatmapConfig.componentHighlight} onChange={(e) => onChangeHeatmap({ ...heatmapConfig, componentHighlight: e.target.checked })} />
              <span>Component Highlight</span>
            </label>
            <label className="pg2-check">
              <input type="checkbox" checked={heatmapConfig.edgeHighlight} onChange={(e) => onChangeHeatmap({ ...heatmapConfig, edgeHighlight: e.target.checked })} />
              <span>Edge Highlight</span>
            </label>
            <label className="pg2-check">
              <input type="checkbox" checked={heatmapConfig.outlineMode} onChange={(e) => onChangeHeatmap({ ...heatmapConfig, outlineMode: e.target.checked })} />
              <span>Outline</span>
            </label>
            <label className="pg2-check">
              <input type="checkbox" checked={heatmapConfig.glowMode} onChange={(e) => onChangeHeatmap({ ...heatmapConfig, glowMode: e.target.checked })} />
              <span>Glow</span>
            </label>
            <label className="pg2-check">
              <input type="checkbox" checked={heatmapConfig.criticalIsolation} onChange={(e) => onChangeHeatmap({ ...heatmapConfig, criticalIsolation: e.target.checked })} />
              <span>Critical Isolation</span>
            </label>
            <label className="pg2-check">
              <input type="checkbox" checked={heatmapConfig.spatialHeatmap} onChange={(e) => onChangeHeatmap({ ...heatmapConfig, spatialHeatmap: e.target.checked })} />
              <span>Spatial Heatmap (3D)</span>
            </label>
          </div>

          <div className="pg2-two-col">
            <label className="pg2-field">
              <span>Palette</span>
              <select value={heatmapConfig.palette} onChange={(e) => onChangeHeatmap({ ...heatmapConfig, palette: e.target.value as HeatmapPaletteId })}>
                <option value="thermal">Thermal</option>
                <option value="viridis">Viridis</option>
                <option value="okabe_ito">Okabe-Ito (Colorblind)</option>
                <option value="critical">Critical</option>
              </select>
            </label>
            <label className="pg2-field">
              <span>Scale</span>
              <select value={heatmapConfig.normalization} onChange={(e) => onChangeHeatmap({ ...heatmapConfig, normalization: e.target.value as 'fixed' | 'dynamic' })}>
                <option value="fixed">Fixed</option>
                <option value="dynamic">Dynamic</option>
              </select>
            </label>
          </div>

          <label className="pg2-check">
            <input type="checkbox" checked={heatmapConfig.reversedScale} onChange={(e) => onChangeHeatmap({ ...heatmapConfig, reversedScale: e.target.checked })} />
            <span>Reversed Color Scale</span>
          </label>

          {/* Legend with explicit NO DATA vs 0 */}
          <div className="pg2-legend-box">
            <div className="pg2-legend-bar" />
            <div className="pg2-legend-labels">
              <span>{heatmapOutput.resolvedMin}{heatmapOutput.unit}</span>
              <span>Warn {heatmapConfig.warnThreshold}</span>
              <span>Crit {heatmapConfig.critThreshold}</span>
              <span>{heatmapOutput.resolvedMax}{heatmapOutput.unit}</span>
            </div>
            <div className="pg2-muted">
              Present: {heatmapOutput.presentCount} · Critical: {heatmapOutput.criticalCount} · <strong>NO DATA: {heatmapOutput.noDataCount}</strong> (distinct from 0)
            </div>
          </div>
        </div>
      )}

      {subTab === 'particles' && (
        <div className="pg2-card-compact" data-testid="pg2-particle-panel">
          <div className="pg2-section-head">
            <strong>Particle System V2 (GPU)</strong>
            <span className="pg2-pill ok">{renderedParticles} active</span>
          </div>
          <p className="pg2-hint">Presentation-only GPU instancing. Particle count & FPS NEVER alter simulation results.</p>

          <label className="pg2-check">
            <input type="checkbox" checked={particleConfig.enabled} onChange={(e) => onChangeParticles({ ...particleConfig, enabled: e.target.checked })} />
            <span>Enable Particles</span>
          </label>

          <div className="pg2-toggle-grid">
            <label className="pg2-check">
              <input type="checkbox" checked={particleConfig.emitActorPopulation} onChange={(e) => onChangeParticles({ ...particleConfig, emitActorPopulation: e.target.checked })} />
              <span>Actor Population Emitter</span>
            </label>
            <label className="pg2-check">
              <input type="checkbox" checked={particleConfig.emitRelation} onChange={(e) => onChangeParticles({ ...particleConfig, emitRelation: e.target.checked })} />
              <span>Relation Emitter</span>
            </label>
            <label className="pg2-check">
              <input type="checkbox" checked={particleConfig.emitComponent} onChange={(e) => onChangeParticles({ ...particleConfig, emitComponent: e.target.checked })} />
              <span>Component Emitter</span>
            </label>
            <label className="pg2-check">
              <input type="checkbox" checked={particleConfig.emitEvent} onChange={(e) => onChangeParticles({ ...particleConfig, emitEvent: e.target.checked })} />
              <span>Event Emitter</span>
            </label>
          </div>

          <label className="pg2-field">
            <span>Aggregation Factor (1 particle ≈ {particleConfig.aggregationFactor} rps)</span>
            <input type="range" min={1} max={30} value={particleConfig.aggregationFactor} onChange={(e) => onChangeParticles({ ...particleConfig, aggregationFactor: Number(e.target.value) })} />
          </label>
          <label className="pg2-field">
            <span>Max GPU Particles ({particleConfig.maxGpuParticles})</span>
            <input type="range" min={100} max={4000} step={100} value={particleConfig.maxGpuParticles} onChange={(e) => onChangeParticles({ ...particleConfig, maxGpuParticles: Number(e.target.value) })} />
          </label>

          <details className="pg2-details">
            <summary>Visual Tuning (Speed / Size / Trail)</summary>
            <label className="pg2-field">
              <span>Speed ({particleConfig.speedScale.toFixed(1)}×)</span>
              <input type="range" min={0.2} max={3} step={0.1} value={particleConfig.speedScale} onChange={(e) => onChangeParticles({ ...particleConfig, speedScale: Number(e.target.value) })} />
            </label>
            <label className="pg2-field">
              <span>Trail Length ({particleConfig.trailLength})</span>
              <input type="range" min={1} max={4} step={1} value={particleConfig.trailLength} onChange={(e) => onChangeParticles({ ...particleConfig, trailLength: Number(e.target.value) })} />
            </label>
          </details>
        </div>
      )}
    </div>
  );
}

// ---------------------------------------------------------------------------
// 3. Dedicated User Edit History Panel (Section 16)
// ---------------------------------------------------------------------------

export interface HistoryPanelV2Props {
  history: ScenarioHistoryStack;
  onUndo: () => void;
  onRedo: () => void;
  onJumpToIndex: (index: number) => void;
}

export function HistoryPanelV2({ history, onUndo, onRedo, onJumpToIndex }: HistoryPanelV2Props) {
  return (
    <div className="pg2-full-pad" data-testid="pg2-history-panel">
      <div className="pg2-editor-topbar">
        <div>
          <h3><History size={16} /> Edit History (Strictly Separated from Timeline)</h3>
          <p className="pg2-hint">Chronological log of user authoring actions. Restore any edit point without touching the base infrastructure snapshot.</p>
        </div>
        <div className="pg2-btn-row">
          <button type="button" className="pg2-btn" disabled={history.cursor <= 0} onClick={onUndo} data-testid="pg2-undo-btn">
            <Undo2 size={13} /> Undo
          </button>
          <button type="button" className="pg2-btn" disabled={history.cursor >= history.entries.length - 1} onClick={onRedo} data-testid="pg2-redo-btn">
            <Redo2 size={13} /> Redo
          </button>
        </div>
      </div>

      <div className="pg2-history-list">
        {history.entries.map((entry, idx) => (
          <button
            key={entry.id}
            type="button"
            className={`pg2-history-row ${idx === history.cursor ? 'current' : idx > history.cursor ? 'future' : ''}`}
            onClick={() => onJumpToIndex(idx)}
          >
            <span className="pg2-pill ok">{entry.category}</span>
            <strong>{entry.label}</strong>
            <span className="pg2-muted">{entry.detail}</span>
            <span className="pg2-muted" style={{ marginLeft: 'auto' }}>{entry.timestamp}</span>
            {idx === history.cursor && <span className="pg2-pill warn">Current</span>}
          </button>
        ))}
      </div>
    </div>
  );
}

// ---------------------------------------------------------------------------
// 4. Results & Metrics Dashboard (Section 21, 22, 24)
// ---------------------------------------------------------------------------

export interface ResultsMetricsV2Props {
  result: PlaygroundV2Result | null;
  stale: boolean;
  retryStormV1: RetryStormComparisonResult | null;
  onRunSimulation: () => void;
  onRunRetryStormV1: () => void;
}

export function ResultsMetricsV2({
  result,
  stale,
  retryStormV1,
  onRunSimulation,
  onRunRetryStormV1,
}: ResultsMetricsV2Props) {
  if (!result) {
    return (
      <div className="pg2-full-pad">
        <p>No simulation results yet.</p>
        <button type="button" className="pg2-btn primary" onClick={onRunSimulation}>Run Simulation</button>
      </div>
    );
  }

  const s = result.summary;
  const p = result.performance;
  const maxReq = Math.max(10, ...result.frames.map((f) => f.original_requests + f.retry_requests));
  const maxLat = Math.max(100, ...result.frames.map((f) => f.latency_ms));

  const poly = (getter: (f: SimulationTickFrameV2) => number, maxVal: number) =>
    result.frames
      .map((f, i) => {
        const x = 38 + (i / Math.max(1, result.frames.length - 1)) * 520;
        const y = 155 - (getter(f) / Math.max(1e-6, maxVal)) * 130;
        return `${x.toFixed(1)},${y.toFixed(1)}`;
      })
      .join(' ');

  return (
    <div className="pg2-full-pad" data-testid="pg2-results-panel">
      <div className="pg2-editor-topbar">
        <div>
          <h3><Activity size={16} /> Results & Metrics — {result.scenario_name} (Seed = {result.seed})</h3>
          <div className="pg2-btn-row" style={{ marginTop: 4 }}>
            <span className={`pg2-pill ${s.request_conservation_ok ? 'ok' : 'crit'}`}>
              <CheckCircle2 size={11} /> Conservation: {s.request_conservation_ok && s.attempt_conservation_ok ? 'EXACT' : 'CHECK'}
            </span>
            <span className={`pg2-pill ${s.base_snapshot_immutable ? 'ok' : 'crit'}`}>
              Base Snapshot Immutable: {s.base_snapshot_immutable ? 'YES' : 'NO'}
            </span>
            {stale && (
              <span className="pg2-pill warn" data-testid="pg2-stale-badge">
                <AlertTriangle size={11} /> Results Stale — Recompute Required
              </span>
            )}
          </div>
        </div>
        <div className="pg2-btn-row">
          <button type="button" className="pg2-btn primary" onClick={onRunSimulation}><RotateCcw size={13} /> Recompute V2</button>
          <button type="button" className="pg2-btn" onClick={onRunRetryStormV1}>Compare V1 Retry Storm A/B/C</button>
        </div>
      </div>

      {/* KPI Strip */}
      <div className="pg2-kpi-grid">
        <div className="pg2-kpi"><span>Original Requests</span><strong>{s.total_original_requests.toLocaleString()}</strong></div>
        <div className="pg2-kpi"><span>Retry Requests</span><strong>{s.total_retry_requests.toLocaleString()}</strong></div>
        <div className="pg2-kpi"><span>Completed</span><strong>{s.total_completed_requests.toLocaleString()}</strong></div>
        <div className="pg2-kpi"><span>Target Switches</span><strong>{s.total_target_switches.toLocaleString()}</strong></div>
        <div className="pg2-kpi"><span>Abandoned</span><strong>{s.total_abandoned_requests.toLocaleString()}</strong></div>
        <div className="pg2-kpi"><span>Peak Error Rate</span><strong>{s.peak_error_rate_pct}%</strong></div>
        <div className="pg2-kpi"><span>Avg / P95 Latency</span><strong>{s.avg_latency_ms} / {s.p95_latency_ms} ms</strong></div>
        <div className="pg2-kpi"><span>Recovery Time</span><strong>{s.recovery_time_sec} s</strong></div>
      </div>

      {/* Time-Series SVG Charts */}
      <div className="pg2-two-col">
        <div className="pg2-card">
          <strong>Traffic, Retries & Adaptive Target Switches (rps)</strong>
          <svg viewBox="0 0 580 175" className="pg2-svg-plot">
            <polyline fill="none" stroke="#38bdf8" strokeWidth="2" points={poly((f) => f.original_requests, maxReq)} />
            <polyline fill="none" stroke="#f97316" strokeWidth="2" points={poly((f) => f.retry_requests, maxReq)} />
            <polyline fill="none" stroke="#22c55e" strokeWidth="2" points={poly((f) => f.completed_requests, maxReq)} />
            <polyline fill="none" stroke="#a855f7" strokeWidth="2" points={poly((f) => f.target_switches, maxReq)} />
          </svg>
          <div className="pg2-radar-legend">
            <span><i style={{ background: '#38bdf8' }} /> Original</span>
            <span><i style={{ background: '#f97316' }} /> Retries</span>
            <span><i style={{ background: '#22c55e' }} /> Completed</span>
            <span><i style={{ background: '#a855f7' }} /> Target Switches</span>
          </div>
        </div>

        <div className="pg2-card">
          <strong>Latency (ms) & Error Rate (%)</strong>
          <svg viewBox="0 0 580 175" className="pg2-svg-plot">
            <polyline fill="none" stroke="#f59e0b" strokeWidth="2" points={poly((f) => f.latency_ms, maxLat)} />
            <polyline fill="none" stroke="#f43f5e" strokeWidth="2" points={poly((f) => (f.error_rate_pct / 100) * maxLat, maxLat)} />
          </svg>
          <div className="pg2-radar-legend">
            <span><i style={{ background: '#f59e0b' }} /> Avg Latency (max {Math.round(maxLat)} ms)</span>
            <span><i style={{ background: '#f43f5e' }} /> Error Rate (0–100%)</span>
          </div>
        </div>
      </div>

      {/* Per-Population Breakdown Table */}
      <div className="pg2-card">
        <strong>Per-Population Outcomes</strong>
        <table className="pg2-table">
          <thead>
            <tr>
              <th>Population</th>
              <th>Original</th>
              <th>Retries</th>
              <th>Completed</th>
              <th>Failed Attempts</th>
              <th>Target Switches</th>
              <th>Abandoned</th>
            </tr>
          </thead>
          <tbody>
            {Object.entries(s.population_totals).map(([pid, row]) => (
              <tr key={pid}>
                <td><strong>{pid}</strong></td>
                <td>{row.original ?? 0}</td>
                <td>{row.retry ?? 0}</td>
                <td>{row.completed ?? 0}</td>
                <td>{row.failed ?? 0}</td>
                <td><strong>{row.switches ?? 0}</strong></td>
                <td>{row.abandoned ?? 0}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {/* Separated Performance Breakdown (Section 24) */}
      <div className="pg2-card">
        <strong>Compute Performance Breakdown (Decoupled from Rendering)</strong>
        <div className="pg2-kpi-grid">
          <div className="pg2-kpi"><span>Compile Plan</span><strong>{p.compile_ms} ms</strong></div>
          <div className="pg2-kpi"><span>Blueprint Eval</span><strong>{p.blueprint_eval_ms} ms</strong></div>
          <div className="pg2-kpi"><span>Actor Modeling</span><strong>{p.actor_model_ms} ms</strong></div>
          <div className="pg2-kpi"><span>Queue/Topology</span><strong>{p.topology_queue_ms} ms</strong></div>
          <div className="pg2-kpi"><span>Heatmap Metrics</span><strong>{p.heatmap_metrics_ms} ms</strong></div>
          <div className="pg2-kpi"><span>Total Compute</span><strong>{p.total_wall_ms} ms</strong></div>
        </div>
      </div>

      {retryStormV1 && (
        <div className="pg2-card">
          <strong>V1 Retry Storm Reference Comparison (A Normal vs B Fixed Retry vs C Exp Backoff + Jitter)</strong>
          <table className="pg2-table">
            <thead>
              <tr><th>Scenario</th><th>Orig</th><th>Retries</th><th>Completed</th><th>Failed</th><th>P95 Lat</th><th>Recovery</th></tr>
            </thead>
            <tbody>
              {[retryStormV1.scenario_a_normal, retryStormV1.scenario_b_fixed_retry, retryStormV1.scenario_c_exp_backoff_jitter].map((sc) => (
                <tr key={sc.scenario_id}>
                  <td><strong>{sc.scenario_name}</strong></td>
                  <td>{sc.summary.total_original_requests}</td>
                  <td>{sc.summary.total_retry_requests}</td>
                  <td>{sc.summary.total_completed_requests}</td>
                  <td>{sc.summary.total_failed_attempts}</td>
                  <td>{sc.summary.p95_latency_ms} ms</td>
                  <td>{sc.summary.recovery_time_sec} s</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
