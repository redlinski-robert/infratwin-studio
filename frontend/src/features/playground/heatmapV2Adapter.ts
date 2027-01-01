/**
 * Heatmap V2 & Component/Edge Highlighting Adapter (Section 18).
 *
 * Independent combinable visualization layers:
 * 1. Component Highlight (default ON) — crisp border/tint/warning badge preserving type & label
 * 2. Edge Highlight (default ON) — traffic flow, latency, failure propagation, cut styling
 * 3. Outline & Glow emphasis
 * 4. Critical Component Isolation (dims non-critical components below threshold; selection NEVER hidden)
 * 5. Spatial Heatmap (optional translucent layer gradient, default OFF for clean legibility)
 *
 * Supports all 13 metrics distinguishing Instantaneous, Aggregate, and Structural (SPOF/Blast Radius)
 * analyses, 4 palettes, reversed scale, fixed/dynamic normalization, and strict NO DATA vs 0 distinction.
 */
import type {
  BuiltinOverlayDef,
  EdgeOverlayEvaluation,
  InfraModel,
  NodeOverlayEvaluation,
  OverlayEvaluationResult,
  OverlaySeverity,
} from '../../types/infratwin';
import type { HeatmapPlaneSample3D, ProjectedScene3D } from '../layer3d/types3d';
import type {
  HeatmapPaletteId,
  HeatmapV2Config,
  HeatmapV2MetricKey,
  SimulationTickFrameV2,
} from './typesV2';

export interface HeatmapV2MetricMeta {
  key: HeatmapV2MetricKey;
  label: string;
  labelPl: string;
  unit: string;
  kind: 'instantaneous' | 'aggregate' | 'structural';
  defaultMin: number;
  defaultMax: number;
  defaultWarn: number;
  defaultCrit: number;
  invertSeverity?: boolean;
}

export const HEATMAP_V2_METRICS_META: Record<HeatmapV2MetricKey, HeatmapV2MetricMeta> = {
  cpu_utilization: { key: 'cpu_utilization', label: 'CPU Utilization', labelPl: 'Wykorzystanie CPU', unit: '%', kind: 'instantaneous', defaultMin: 0, defaultMax: 100, defaultWarn: 65, defaultCrit: 88 },
  memory_utilization: { key: 'memory_utilization', label: 'Memory Utilization', labelPl: 'Wykorzystanie pamięci', unit: '%', kind: 'instantaneous', defaultMin: 0, defaultMax: 100, defaultWarn: 65, defaultCrit: 88 },
  network_utilization: { key: 'network_utilization', label: 'Network Utilization', labelPl: 'Wykorzystanie sieci', unit: '%', kind: 'instantaneous', defaultMin: 0, defaultMax: 100, defaultWarn: 60, defaultCrit: 85 },
  request_density: { key: 'request_density', label: 'Request Density', labelPl: 'Gęstość żądań', unit: 'rps', kind: 'instantaneous', defaultMin: 0, defaultMax: 220, defaultWarn: 75, defaultCrit: 130 },
  latency_ms: { key: 'latency_ms', label: 'Latency', labelPl: 'Opóźnienie (Latency)', unit: 'ms', kind: 'instantaneous', defaultMin: 0, defaultMax: 2200, defaultWarn: 200, defaultCrit: 900 },
  error_rate: { key: 'error_rate', label: 'Error Rate', labelPl: 'Wskaźnik błędów', unit: '%', kind: 'instantaneous', defaultMin: 0, defaultMax: 100, defaultWarn: 5, defaultCrit: 25 },
  queue_saturation: { key: 'queue_saturation', label: 'Queue Saturation', labelPl: 'Nasycenie kolejki', unit: '%', kind: 'instantaneous', defaultMin: 0, defaultMax: 100, defaultWarn: 50, defaultCrit: 85 },
  availability: { key: 'availability', label: 'Availability', labelPl: 'Dostępność', unit: '%', kind: 'instantaneous', defaultMin: 0, defaultMax: 100, defaultWarn: 95, defaultCrit: 50, invertSeverity: true },
  failure_impact: { key: 'failure_impact', label: 'Failure Impact', labelPl: 'Wpływ awarii', unit: '%', kind: 'aggregate', defaultMin: 0, defaultMax: 100, defaultWarn: 25, defaultCrit: 70 },
  blast_radius: { key: 'blast_radius', label: 'Blast Radius', labelPl: 'Zasięg rażenia (Blast Radius)', unit: '%', kind: 'structural', defaultMin: 0, defaultMax: 100, defaultWarn: 30, defaultCrit: 65 },
  spof: { key: 'spof', label: 'SPOF', labelPl: 'Pojedynczy punkt awarii (SPOF)', unit: 'score', kind: 'structural', defaultMin: 0, defaultMax: 100, defaultWarn: 50, defaultCrit: 90 },
  risk: { key: 'risk', label: 'Risk', labelPl: 'Ryzyko kompozytowe', unit: '%', kind: 'aggregate', defaultMin: 0, defaultMax: 100, defaultWarn: 40, defaultCrit: 75 },
  recovery_status: { key: 'recovery_status', label: 'Recovery Status', labelPl: 'Status odzyskiwania', unit: 'score', kind: 'aggregate', defaultMin: 0, defaultMax: 100, defaultWarn: 75, defaultCrit: 35, invertSeverity: true },
  pheromone_intensity: { key: 'pheromone_intensity', label: 'Pheromone Intensity (MAS)', labelPl: 'Intensywność feromonów (MAS)', unit: 'ratio', kind: 'instantaneous', defaultMin: 0, defaultMax: 1, defaultWarn: 0.4, defaultCrit: 0.75 },
};

export const DEFAULT_HEATMAP_V2_CONFIG: HeatmapV2Config = {
  enabled: true,
  metric: 'cpu_utilization',
  componentHighlight: true,
  edgeHighlight: true,
  outlineMode: true,
  glowMode: false,
  criticalIsolation: false,
  spatialHeatmap: false, // Optional overlay — crisp Component & Edge Highlights on by default!
  palette: 'thermal',
  reversedScale: false,
  normalization: 'fixed',
  minOverride: 0,
  maxOverride: 100,
  warnThreshold: 65,
  critThreshold: 88,
  isolationThreshold: 65,
  opacity: 0.85,
  outlineWidth: 2.5,
  glowIntensity: 0.65,
  layerFilter: null,
};

const PALETTES: Record<HeatmapPaletteId, [string, string, string, string]> = {
  thermal: ['#10b981', '#f59e0b', '#f97316', '#f43f5e'],
  viridis: ['#3b82f6', '#14b8a6', '#a3e635', '#facc15'],
  okabe_ito: ['#009e73', '#56b4e9', '#e69f00', '#d55e00'],
  critical: ['#38bdf8', '#eab308', '#ef4444', '#be123c'],
};

export function samplePaletteColor(ratio01: number, palette: HeatmapPaletteId, reversed: boolean): string {
  const raw = Math.max(0, Math.min(1, ratio01));
  const t = reversed ? 1 - raw : raw;
  const stops = PALETTES[palette] ?? PALETTES.thermal;
  if (t < 0.35) return stops[0];
  if (t < 0.62) return stops[1];
  if (t < 0.82) return stops[2];
  return stops[3];
}

export interface ResolvedHeatmapV2Output {
  overlayEval: OverlayEvaluationResult | null;
  spatialSamples: HeatmapPlaneSample3D[];
  noDataNodeIds: Set<string>;
  isolatedOutNodeIds: Set<string>;
  resolvedMin: number;
  resolvedMax: number;
  unit: string;
  metricKind: 'instantaneous' | 'aggregate' | 'structural';
  presentCount: number;
  noDataCount: number;
  criticalCount: number;
}

export function buildHeatmapV2Output(
  model: InfraModel,
  frame: SimulationTickFrameV2 | null,
  config: HeatmapV2Config,
  projectedScene: ProjectedScene3D | null,
  selectedComponentId: string | null = null
): ResolvedHeatmapV2Output {
  const meta = HEATMAP_V2_METRICS_META[config.metric];
  const empty: ResolvedHeatmapV2Output = {
    overlayEval: null,
    spatialSamples: [],
    noDataNodeIds: new Set(),
    isolatedOutNodeIds: new Set(),
    resolvedMin: config.minOverride,
    resolvedMax: config.maxOverride,
    unit: meta.unit,
    metricKind: meta.kind,
    presentCount: 0,
    noDataCount: 0,
    criticalCount: 0,
  };
  if (!config.enabled || !frame) return empty;

  const presentVals: number[] = [];
  for (const c of model.components) {
    const m = frame.components[c.id]?.metrics[config.metric];
    if (m && (m.presence === 'value' || m.presence === 'zero') && typeof m.value === 'number' && Number.isFinite(m.value)) {
      presentVals.push(m.value);
    }
  }

  let resolvedMin = config.normalization === 'dynamic' && presentVals.length > 0 ? Math.min(...presentVals) : config.minOverride;
  let resolvedMax = config.normalization === 'dynamic' && presentVals.length > 0 ? Math.max(...presentVals) : config.maxOverride;
  if (resolvedMax <= resolvedMin) resolvedMax = resolvedMin + Math.max(1, meta.defaultMax - meta.defaultMin);
  const span = Math.max(1e-6, resolvedMax - resolvedMin);

  const nodes = new Map<string, NodeOverlayEvaluation>();
  const edges = new Map<string, EdgeOverlayEvaluation>();
  const noDataNodeIds = new Set<string>();
  const isolatedOutNodeIds = new Set<string>();
  const spatialSamples: HeatmapPlaneSample3D[] = [];
  let presentCount = 0;
  let noDataCount = 0;
  let criticalCount = 0;

  for (const comp of model.components) {
    const snap = frame.components[comp.id];
    const m = snap?.metrics[config.metric];
    const isPresent = Boolean(m && (m.presence === 'value' || m.presence === 'zero') && typeof m.value === 'number' && Number.isFinite(m.value));
    const isSelected = comp.id === selectedComponentId;

    if (!isPresent || m?.value === null || m?.value === undefined) {
      noDataCount += 1;
      noDataNodeIds.add(comp.id);
      if (config.componentHighlight) {
        nodes.set(comp.id, {
          severity: 'unknown',
          borderColor: '#64748b',
          bgTint: 'rgba(100,116,139,0.14)',
          badgeIconTag: 'N/A',
          badgeText: 'NO DATA',
          dataOrigin: 'unknown',
          tooltip: `${comp.name}: NO DATA (${m?.presence ?? 'unknown'}) for ${meta.label}`,
          isUnknown: true,
        });
      }
      continue;
    }

    presentCount += 1;
    const val = m.value;
    const norm = Math.max(0, Math.min(1, (val - resolvedMin) / span));
    const effNorm = meta.invertSeverity ? 1 - norm : norm;
    let sev: OverlaySeverity = 'ok';
    const isCrit = meta.invertSeverity ? val <= config.critThreshold : val >= config.critThreshold;
    const isWarn = meta.invertSeverity ? val <= config.warnThreshold : val >= config.warnThreshold;
    if (isCrit) {
      sev = 'crit';
      criticalCount += 1;
    } else if (isWarn) {
      sev = 'warn';
    }

    const color = samplePaletteColor(effNorm, config.palette, config.reversedScale);
    const belowIsolation =
      config.criticalIsolation &&
      !isSelected &&
      (meta.invertSeverity ? val > config.isolationThreshold : val < config.isolationThreshold);
    if (belowIsolation) isolatedOutNodeIds.add(comp.id);

    if (config.componentHighlight) {
      const prefix = meta.kind === 'structural' && config.metric === 'spof' ? 'SPOF ' : '';
      nodes.set(comp.id, {
        severity: sev,
        borderColor: isSelected ? '#38bdf8' : belowIsolation ? '#334155' : color,
        bgTint: color,
        badgeIconTag: sev === 'crit' ? 'CRIT' : meta.kind === 'structural' ? 'STRUCT' : 'OK',
        badgeText: `${prefix}${Math.round(val)}${meta.unit === 'score' ? '' : meta.unit}`,
        dataOrigin: 'calculated',
        tooltip: `${comp.name} [${meta.kind}]: ${val.toFixed(1)} ${meta.unit} (status: ${snap?.availability ?? 'operational'})`,
        isUnknown: false,
      });
    }

    if (config.spatialHeatmap && projectedScene) {
      const indices = projectedScene.instanceIndicesByComponentId.get(comp.id) ?? [];
      for (const idx of indices) {
        const inst = projectedScene.nodes[idx];
        if (!inst) continue;
        spatialSamples.push({
          componentId: comp.id,
          x: inst.x,
          z: inst.z,
          layerIndex: inst.layerIndex,
          intensity: Math.max(0.12, effNorm) * config.opacity,
          color,
        });
      }
    }
  }

  if (config.edgeHighlight) {
    for (const rel of model.relationships) {
      const srcSnap = frame.components[rel.source];
      const tgtSnap = frame.components[rel.target];
      const relEmitter = frame.emitters.find((e) => e.relationship_id === rel.id);
      const isCut = !relEmitter && (tgtSnap?.availability === 'unavailable' || srcSnap?.availability === 'unavailable');
      const err = Math.max(srcSnap?.error_rate_pct ?? 0, tgtSnap?.error_rate_pct ?? 0);
      const lat = tgtSnap?.latency_ms ?? 30;
      const sev: OverlaySeverity = isCut || err >= 25 ? 'crit' : err >= 5 || lat > 250 ? 'warn' : 'ok';
      const stroke = isCut ? '#f43f5e' : sev === 'crit' ? '#f43f5e' : sev === 'warn' ? '#f59e0b' : '#38bdf8';
      edges.set(rel.id, {
        stroke,
        strokeWidth: isCut ? 1.5 : sev === 'crit' ? 3.4 : sev === 'warn' ? 2.6 : 2.0,
        animated: !isCut && (tgtSnap?.completed_rps ?? 0) > 0,
        label: isCut ? 'DOWN' : `${Math.round(lat)}ms`,
      });
    }
  }

  const overlayDef: BuiltinOverlayDef = {
    key: `playground_v2_${config.metric}`,
    name: meta.label,
    name_pl: meta.labelPl,
    category: 'performance',
    description: `${meta.kind} metric (${meta.unit})`,
    source_kind: 'simulation_result',
    icon: 'flame',
    color: '#f59e0b',
    order: 910,
    version: 2,
    is_builtin: true,
    readonly: true,
    availability_status: 'ready',
    required_data_sources: ['playground_v2_simulation'],
    planned_requirement: null,
    compatible_models: ['playground'],
    channels: ['border', 'badge', 'background'],
    unit: meta.unit,
    unknown_handling: {
      label: 'NO DATA',
      color: '#64748b',
      description: 'Metric absent/not applicable (distinct from 0).',
    },
    legend: [
      { key: 'ok', label: 'Normal', color: PALETTES[config.palette][0], icon_tag: 'OK' },
      { key: 'warn', label: `Warn (${config.warnThreshold}${meta.unit})`, color: PALETTES[config.palette][1], icon_tag: 'WARN' },
      { key: 'crit', label: `Crit (${config.critThreshold}${meta.unit})`, color: PALETTES[config.palette][3], icon_tag: 'CRIT' },
      { key: 'unknown', label: 'NO DATA', color: '#64748b', icon_tag: 'N/A' },
    ],
  };

  return {
    overlayEval: {
      overlay: overlayDef,
      status: 'active',
      statusMessage: `${meta.label} [${meta.kind}] · T=${frame.time_sec}s`,
      summaryMetrics: [
        { label: 'Metric', value: meta.label, tone: 'info' },
        { label: 'Kind', value: meta.kind, tone: 'muted' },
        { label: 'NO DATA', value: String(noDataCount), tone: noDataCount > 0 ? 'warn' : 'ok' },
      ],
      nodes,
      edges,
      unknownCount: noDataCount,
    },
    spatialSamples,
    noDataNodeIds,
    isolatedOutNodeIds,
    resolvedMin,
    resolvedMax,
    unit: meta.unit,
    metricKind: meta.kind,
    presentCount,
    noDataCount,
    criticalCount,
  };
}
