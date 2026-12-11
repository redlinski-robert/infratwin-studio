/**
 * Focused V2 Workspace Panels (Scope Reduction — Sculpt Mode Retired):
 * - ContextInspectorV2 (Right Dock in Simulation: Selected Component/Edge Telemetry + Explicit Scenario Actions -> Timeline)
 * - VisualizationPanelV2 (Dedicated Visualization Tab & Quick Controls: Heatmap V2 Highlighting + Particle System V2)
 * - FunctionsAndSignalsHubV2 (Unified Functions & Signals Tab: Custom Functions | Curve Editor | Shared Noise Library)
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
  FunctionSquare,
  History,
  Link2Off,
  Power,
  Redo2,
  RotateCcw,
  ShieldAlert,
  Sparkles,
  Spline,
  TrendingDown,
  TrendingUp,
  Undo2,
  Waves,
  Zap,
} from 'lucide-react';
import type { InfraModel } from '../../types/infratwin';
import { HEATMAP_V2_METRICS_META, type ResolvedHeatmapV2Output } from './heatmapV2Adapter';
import { CurveEditorV2, CustomFunctionEditorV2, NoiseLibraryEditorV2 } from './ProceduralEditorsV2';
import type { RetryStormComparisonResult } from './types';
import type {
  CurveSpec,
  CustomExpressionSpec,
  FunctionsSignalsSubTab,
  HeatmapPaletteId,
  HeatmapV2Config,
  HeatmapV2MetricKey,
  NamedNoiseSource,
  ParticleV2Config,
  PlaygroundV2Result,
  ScenarioHistoryStack,
  SimulationTickFrameV2,
  TimelineClip,
  TimelineMarker,
} from './typesV2';

// ---------------------------------------------------------------------------
// 1. Right Contextual Inspector (Telemetry + Explicit Timeline Scenario Actions)
// ---------------------------------------------------------------------------

export interface ContextInspectorV2Props {
  model: InfraModel;
  selectedComponentId: string | null;
  selectedRelationshipId: string | null;
  currentFrame: SimulationTickFrameV2 | null;
  currentTick: number;
  noiseLibrary: NamedNoiseSource[];
  heatmapConfig: HeatmapV2Config;
  heatmapOutput: ResolvedHeatmapV2Output;
  particleConfig: ParticleV2Config;
  renderedParticles: number;
  onSelectRelationship: (relId: string | null) => void;
  onAddScenarioClip: (clip: TimelineClip, label: string, detail: string) => void;
  onAddScenarioMarker: (marker: TimelineMarker, label: string, detail: string) => void;
  onChangeHeatmap: (next: HeatmapV2Config) => void;
  onChangeParticles: (next: ParticleV2Config) => void;
  onOpenVisualizationTab: () => void;
}

export function ContextInspectorV2({
  model,
  selectedComponentId,
  selectedRelationshipId,
  currentFrame,
  currentTick,
  noiseLibrary,
  heatmapConfig,
  heatmapOutput,
  particleConfig,
  renderedParticles,
  onSelectRelationship,
  onAddScenarioClip,
  onAddScenarioMarker,
  onChangeHeatmap,
  onChangeParticles,
  onOpenVisualizationTab,
}: ContextInspectorV2Props) {
  const [actionStartSec, setActionStartSec] = useState<number>(30);
  const [actionDurationSec, setActionDurationSec] = useState<number>(30);
  const [selectedNoiseId, setSelectedNoiseId] = useState<string>(noiseLibrary[0]?.id ?? '');

  const selectedComp = model.components.find((c) => c.id === selectedComponentId) ?? null;
  const selectedSnap = selectedComponentId ? currentFrame?.components[selectedComponentId] ?? null : null;
  const incidentRels = selectedComponentId
    ? model.relationships.filter((r) => r.source === selectedComponentId || r.target === selectedComponentId)
    : model.relationships;
  const activeRelId =
    selectedRelationshipId && model.relationships.some((r) => r.id === selectedRelationshipId)
      ? selectedRelationshipId
      : incidentRels[0]?.id ?? null;

  const uid = () => Date.now().toString(36).slice(-4);

  const scheduleFailure = () => {
    if (!selectedComp) return;
    onAddScenarioMarker(
      {
        id: `mk_fail_${selectedComp.id}_${uid()}`,
        track_id: 'tr_failures',
        time_sec: actionStartSec,
        name: `T=${actionStartSec}s: ${selectedComp.name} Failure`,
        marker_type: 'component_failure',
        target_ids: [selectedComp.id],
        target_relationship_ids: [],
        params: {},
        enabled: true,
        priority: 25,
      },
      `Scheduled failure on ${selectedComp.name} @ T=${actionStartSec}s`,
      `Marker on tr_failures targeting ${selectedComp.id} (base snapshot unchanged)`
    );
  };

  const scheduleRecovery = () => {
    if (!selectedComp) return;
    const recTime = Math.min(120, actionStartSec + actionDurationSec);
    onAddScenarioMarker(
      {
        id: `mk_rec_${selectedComp.id}_${uid()}`,
        track_id: 'tr_recovery',
        time_sec: recTime,
        name: `T=${recTime}s: ${selectedComp.name} Recovery`,
        marker_type: 'component_recovery',
        target_ids: [selectedComp.id],
        target_relationship_ids: [],
        params: {},
        enabled: true,
        priority: 25,
      },
      `Scheduled recovery on ${selectedComp.name} @ T=${recTime}s`,
      `Marker on tr_recovery restoring ${selectedComp.id}`
    );
  };

  const scheduleCapacityChange = (factor: number, title: string) => {
    if (!selectedComp) return;
    onAddScenarioClip(
      {
        id: `clip_cap_${selectedComp.id}_${uid()}`,
        track_id: 'tr_resources',
        name: `${selectedComp.name} ${title} (T=${actionStartSec}..${actionStartSec + actionDurationSec}s)`,
        clip_type: 'resource_change',
        start_sec: actionStartSec,
        duration_sec: Math.max(1, actionDurationSec),
        target_ids: [selectedComp.id],
        target_relationship_ids: [],
        target_property: 'capacity_rps',
        target_unit: 'rps',
        composition_op: 'multiply',
        magnitude: factor,
        blend_alpha: 0.5,
        priority: 20,
        enabled: true,
        muted: false,
        solo: false,
        keyframes: [],
        params: {},
      },
      `${title} on ${selectedComp.name}`,
      `Capacity ×${factor} from T=${actionStartSec}s for ${actionDurationSec}s`
    );
  };

  const scheduleLatencyNoise = () => {
    if (!selectedComp) return;
    const noiseId = selectedNoiseId || null;
    onAddScenarioClip(
      {
        id: `clip_noise_${selectedComp.id}_${uid()}`,
        track_id: 'tr_noise',
        name: `${selectedComp.name} Latency +35ms${noiseId ? ` + ${noiseId}` : ''}`,
        clip_type: 'network_degradation',
        start_sec: actionStartSec,
        duration_sec: Math.max(1, actionDurationSec),
        target_ids: [selectedComp.id],
        target_relationship_ids: [],
        target_property: 'latency_ms',
        target_unit: 'ms',
        composition_op: 'add',
        magnitude: 35,
        blend_alpha: 0.5,
        priority: 18,
        enabled: true,
        muted: false,
        solo: false,
        keyframes: [],
        noise_id: noiseId,
        params: {},
      },
      `Added latency disturbance on ${selectedComp.name}`,
      `+35 ms${noiseId ? ` with signal '${noiseId}'` : ''} (T=${actionStartSec}..${actionStartSec + actionDurationSec}s)`
    );
  };

  const scheduleDeactivateRelation = () => {
    if (!activeRelId) return;
    const rel = model.relationships.find((r) => r.id === activeRelId);
    onAddScenarioClip(
      {
        id: `clip_cut_${activeRelId}_${uid()}`,
        track_id: 'tr_topology',
        name: `Deactivate ${rel ? `${rel.source}→${rel.target}` : activeRelId}`,
        clip_type: 'topology_cut',
        start_sec: actionStartSec,
        duration_sec: Math.max(1, actionDurationSec),
        target_ids: selectedComp ? [selectedComp.id] : [],
        target_relationship_ids: [activeRelId],
        target_property: 'availability',
        target_unit: 'state',
        composition_op: 'override',
        magnitude: 0,
        blend_alpha: 0.5,
        priority: 30,
        enabled: true,
        muted: false,
        solo: false,
        keyframes: [],
        params: {},
      },
      `Deactivated relation ${activeRelId}`,
      `Non-destructive link cut on T=${actionStartSec}..${actionStartSec + actionDurationSec}s`
    );
  };

  const scheduleIsolateSegment = () => {
    if (!selectedComp || incidentRels.length === 0) return;
    const relIds = incidentRels.map((r) => r.id);
    onAddScenarioClip(
      {
        id: `clip_iso_${selectedComp.id}_${uid()}`,
        track_id: 'tr_topology',
        name: `Isolate ${selectedComp.name} (${relIds.length} links)`,
        clip_type: 'topology_cut',
        start_sec: actionStartSec,
        duration_sec: Math.max(1, actionDurationSec),
        target_ids: [selectedComp.id],
        target_relationship_ids: relIds,
        target_property: 'availability',
        target_unit: 'state',
        composition_op: 'override',
        magnitude: 0,
        blend_alpha: 0.5,
        priority: 35,
        enabled: true,
        muted: false,
        solo: false,
        keyframes: [],
        params: { action: 'isolate_segment' },
      },
      `Isolated ${selectedComp.name} (${relIds.length} relations)`,
      `Disconnected ${relIds.join(', ')} on T=${actionStartSec}..${actionStartSec + actionDurationSec}s`
    );
  };

  return (
    <div className="pg2-dock-scroll" data-testid="pg2-context-inspector">
      {/* Selected Component Telemetry */}
      {selectedComp ? (
        <div className="pg2-card-compact" data-testid="pg2-selected-component-card">
          <div className="pg2-section-head">
            <strong><Eye size={13} /> {selectedComp.name}</strong>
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
          <p className="pg2-hint">Click any component in the 3D or 2D viewport to inspect its telemetry and schedule explicit Timeline scenario actions.</p>
        </div>
      )}

      {/* Explicit Declarative Scenario Actions -> Timeline (Section 4) */}
      <div className="pg2-card-compact" data-testid="pg2-scenario-actions-card">
        <div className="pg2-section-head">
          <strong><Zap size={13} /> Scenario Actions (Timeline)</strong>
          <button
            type="button"
            className="pg2-btn-sm"
            onClick={() => setActionStartSec(currentTick)}
            title="Set Start time to current Timeline scrub tick"
          >
            @ T={currentTick}s
          </button>
        </div>
        <p className="pg2-hint">Non-destructive scenario events added directly to Timeline & History (base snapshot stays immutable).</p>

        <div className="pg2-two-col">
          <label className="pg2-field">
            <span>Start (s)</span>
            <input
              type="number"
              min={0}
              max={3600}
              value={actionStartSec}
              onChange={(e) => setActionStartSec(Math.max(0, Number(e.target.value)))}
            />
          </label>
          <label className="pg2-field">
            <span>Duration (s)</span>
            <input
              type="number"
              min={1}
              max={3600}
              value={actionDurationSec}
              onChange={(e) => setActionDurationSec(Math.max(1, Number(e.target.value)))}
            />
          </label>
        </div>

        <div className="pg2-action-grid">
          <button
            type="button"
            className="pg2-action-btn danger"
            disabled={!selectedComp}
            data-testid="pg2-action-fail-btn"
            onClick={scheduleFailure}
          >
            <Power size={12} /> Fail Component
          </button>
          <button
            type="button"
            className="pg2-action-btn ok"
            disabled={!selectedComp}
            data-testid="pg2-action-recover-btn"
            onClick={scheduleRecovery}
          >
            <RotateCcw size={12} /> Recover Component
          </button>
          <button
            type="button"
            className="pg2-action-btn"
            disabled={!selectedComp}
            data-testid="pg2-action-degrade-btn"
            onClick={() => scheduleCapacityChange(0.65, 'Degrade Cap ×0.65')}
          >
            <TrendingDown size={12} /> Degrade Capacity
          </button>
          <button
            type="button"
            className="pg2-action-btn"
            disabled={!selectedComp}
            data-testid="pg2-action-scale-btn"
            onClick={() => scheduleCapacityChange(1.35, 'Boost Cap ×1.35')}
          >
            <TrendingUp size={12} /> Boost Capacity
          </button>
          <button
            type="button"
            className="pg2-action-btn"
            disabled={!selectedComp}
            data-testid="pg2-action-noise-btn"
            onClick={scheduleLatencyNoise}
          >
            <Waves size={12} /> Add Latency / Noise
          </button>
          <button
            type="button"
            className="pg2-action-btn danger"
            disabled={!selectedComp || incidentRels.length === 0}
            data-testid="pg2-action-isolate-btn"
            onClick={scheduleIsolateSegment}
          >
            <ShieldAlert size={12} /> Isolate Segment
          </button>
        </div>

        {/* Shared Noise & Incident Relation selectors (progressive disclosure) */}
        <details className="pg2-details">
          <summary>Noise Signal & Relation Target</summary>
          <label className="pg2-field">
            <span>Shared Noise Source</span>
            <select value={selectedNoiseId} onChange={(e) => setSelectedNoiseId(e.target.value)}>
              <option value="">None (constant +35ms)</option>
              {noiseLibrary.map((n) => (
                <option key={n.id} value={n.id}>{n.name} ({n.spec.kind})</option>
              ))}
            </select>
          </label>
          {incidentRels.length > 0 && (
            <div className="pg2-rel-action-row">
              <select
                value={activeRelId ?? ''}
                onChange={(e) => onSelectRelationship(e.target.value || null)}
                aria-label="Target relationship"
              >
                {incidentRels.map((r) => (
                  <option key={r.id} value={r.id}>
                    {r.source} → {r.target} ({r.type_key})
                  </option>
                ))}
              </select>
              <button
                type="button"
                className="pg2-btn-sm"
                data-testid="pg2-action-cut-rel-btn"
                disabled={!activeRelId}
                onClick={scheduleDeactivateRelation}
              >
                <Link2Off size={12} /> Cut Link
              </button>
            </div>
          )}
        </details>
      </div>

      {/* Quick Visualization Strip */}
      <div className="pg2-card-compact">
        <div className="pg2-section-head">
          <strong><Flame size={13} /> Visualization</strong>
          <button type="button" className="pg2-btn-sm" onClick={onOpenVisualizationTab}>
            Full Controls →
          </button>
        </div>
        <label className="pg2-field">
          <span>Active Metric</span>
          <select
            value={heatmapConfig.metric}
            data-testid="pg2-quick-heatmap-select"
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
                isolationThreshold: m.defaultWarn,
              });
            }}
          >
            {Object.values(HEATMAP_V2_METRICS_META).map((m) => (
              <option key={m.key} value={m.key}>{m.label} ({m.unit})</option>
            ))}
          </select>
        </label>
        <div className="pg2-toggle-grid">
          <label className="pg2-check">
            <input
              type="checkbox"
              checked={heatmapConfig.componentHighlight}
              onChange={(e) => onChangeHeatmap({ ...heatmapConfig, componentHighlight: e.target.checked })}
            />
            <span>Nodes</span>
          </label>
          <label className="pg2-check">
            <input
              type="checkbox"
              checked={heatmapConfig.edgeHighlight}
              onChange={(e) => onChangeHeatmap({ ...heatmapConfig, edgeHighlight: e.target.checked })}
            />
            <span>Edges</span>
          </label>
          <label className="pg2-check">
            <input
              type="checkbox"
              checked={heatmapConfig.spatialHeatmap}
              onChange={(e) => onChangeHeatmap({ ...heatmapConfig, spatialHeatmap: e.target.checked })}
            />
            <span>Spatial Map</span>
          </label>
          <label className="pg2-check">
            <input
              type="checkbox"
              checked={particleConfig.enabled}
              onChange={(e) => onChangeParticles({ ...particleConfig, enabled: e.target.checked })}
            />
            <span>Particles ({renderedParticles})</span>
          </label>
        </div>
        <div className="pg2-muted">
          Present: {heatmapOutput.presentCount} · Crit: {heatmapOutput.criticalCount} · NO DATA: {heatmapOutput.noDataCount}
        </div>
      </div>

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
    </div>
  );
}

// ---------------------------------------------------------------------------
// 2. Dedicated Visualization Controls Panel (Heatmap V2 + Particle System V2)
// ---------------------------------------------------------------------------

export interface VisualizationPanelV2Props {
  heatmapConfig: HeatmapV2Config;
  heatmapOutput: ResolvedHeatmapV2Output;
  particleConfig: ParticleV2Config;
  renderedParticles: number;
  onChangeHeatmap: (next: HeatmapV2Config) => void;
  onChangeParticles: (next: ParticleV2Config) => void;
}

export function VisualizationPanelV2({
  heatmapConfig,
  heatmapOutput,
  particleConfig,
  renderedParticles,
  onChangeHeatmap,
  onChangeParticles,
}: VisualizationPanelV2Props) {
  return (
    <div className="pg2-dock-scroll" data-testid="pg2-visualization-panel">
      <div className="pg2-card-compact" data-testid="pg2-heatmap-panel">
        <div className="pg2-section-head">
          <strong><Flame size={13} /> Heatmap V2 & Highlighting</strong>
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
                isolationThreshold: m.defaultWarn,
              });
            }}
          >
            {Object.values(HEATMAP_V2_METRICS_META).map((m) => (
              <option key={m.key} value={m.key}>{m.label} ({m.unit}) [{m.kind}]</option>
            ))}
          </select>
        </label>

        {/* Combinable Highlight & Heatmap Modes */}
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

        <div className="pg2-two-col">
          <label className="pg2-field">
            <span>Warn Threshold</span>
            <input
              type="number"
              value={heatmapConfig.warnThreshold}
              onChange={(e) => onChangeHeatmap({ ...heatmapConfig, warnThreshold: Number(e.target.value) })}
            />
          </label>
          <label className="pg2-field">
            <span>Crit Threshold</span>
            <input
              type="number"
              value={heatmapConfig.critThreshold}
              onChange={(e) => onChangeHeatmap({ ...heatmapConfig, critThreshold: Number(e.target.value) })}
            />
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

      <div className="pg2-card-compact" data-testid="pg2-particle-panel">
        <div className="pg2-section-head">
          <strong><Sparkles size={13} /> Particle System V2 (GPU)</strong>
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
    </div>
  );
}

// ---------------------------------------------------------------------------
// 3. Unified Functions & Signals Hub (Functions | Curves | Shared Noise)
// ---------------------------------------------------------------------------

export interface FunctionsAndSignalsHubV2Props {
  subTab: FunctionsSignalsSubTab;
  functions: CustomExpressionSpec[];
  curves: CurveSpec[];
  noiseLibrary: NamedNoiseSource[];
  onChangeSubTab: (next: FunctionsSignalsSubTab) => void;
  onChangeFunctions: (next: CustomExpressionSpec[], label: string) => void;
  onInsertAsBlueprintTile: (fn: CustomExpressionSpec) => void;
  onChangeCurves: (next: CurveSpec[], label: string) => void;
  onChangeNoiseLibrary: (next: NamedNoiseSource[], label: string) => void;
}

export function FunctionsAndSignalsHubV2({
  subTab,
  functions,
  curves,
  noiseLibrary,
  onChangeSubTab,
  onChangeFunctions,
  onInsertAsBlueprintTile,
  onChangeCurves,
  onChangeNoiseLibrary,
}: FunctionsAndSignalsHubV2Props) {
  return (
    <div className="pg2-hub-shell" data-testid="pg2-functions-signals-hub">
      <div className="pg2-hub-subbar">
        <button
          type="button"
          className={`pg2-hub-subtab ${subTab === 'functions' ? 'active' : ''}`}
          data-testid="pg2-subtab-functions"
          onClick={() => onChangeSubTab('functions')}
        >
          <FunctionSquare size={13} /> Custom Functions ({functions.length})
        </button>
        <button
          type="button"
          className={`pg2-hub-subtab ${subTab === 'curves' ? 'active' : ''}`}
          data-testid="pg2-subtab-curves"
          onClick={() => onChangeSubTab('curves')}
        >
          <Spline size={13} /> Curve Editor ({curves.length})
        </button>
        <button
          type="button"
          className={`pg2-hub-subtab ${subTab === 'noise' ? 'active' : ''}`}
          data-testid="pg2-subtab-noise"
          onClick={() => onChangeSubTab('noise')}
        >
          <Waves size={13} /> Shared Noise & Signals ({noiseLibrary.length})
        </button>
        <span className="pg2-hub-note">
          Shared execution layer: bind any function, curve, or noise signal inside Blueprints, Actors, and Timeline.
        </span>
      </div>

      <div className="pg2-hub-body">
        {subTab === 'functions' && (
          <CustomFunctionEditorV2
            functions={functions}
            noiseLibrary={noiseLibrary}
            curves={curves}
            onChangeFunctions={onChangeFunctions}
            onInsertAsBlueprintTile={onInsertAsBlueprintTile}
          />
        )}
        {subTab === 'curves' && (
          <CurveEditorV2 curves={curves} onChangeCurves={onChangeCurves} />
        )}
        {subTab === 'noise' && (
          <NoiseLibraryEditorV2 noiseLibrary={noiseLibrary} onChangeNoiseLibrary={onChangeNoiseLibrary} />
        )}
      </div>
    </div>
  );
}

// ---------------------------------------------------------------------------
// 4. Dedicated User Edit History Panel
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
// 5. Results & Metrics Dashboard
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

      {/* Separated Performance Breakdown */}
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
