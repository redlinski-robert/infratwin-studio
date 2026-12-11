/**
 * Unified 2D & 3D Heatmap System Adapter for Simulation Playground.
 *
 * Guarantees:
 * - Single source of truth for BOTH 2D and 3D views (100% metric & color parity).
 * - Strictly distinguishes NO DATA (`presence` not in `['value','zero']`) from numeric ZERO (`0`).
 * - Supports all 12 metrics, fixed vs dynamic normalization, custom min/max, thresholds, opacity,
 *   node coloring, edge coloring, and optional spatial plane gradient visual aid.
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
import type { HeatmapConfig, HeatmapMetricKey, SimulationTickFrame } from './types';

export interface HeatmapMetricMeta {
  key: HeatmapMetricKey;
  label: string;
  labelPl: string;
  unit: string;
  defaultMin: number;
  defaultMax: number;
  defaultWarn: number;
  defaultCrit: number;
}

export const HEATMAP_METRICS_META: Record<HeatmapMetricKey, HeatmapMetricMeta> = {
  cpu_utilization: { key: 'cpu_utilization', label: 'CPU Utilization', labelPl: 'Wykorzystanie CPU', unit: '%', defaultMin: 0, defaultMax: 100, defaultWarn: 65, defaultCrit: 88 },
  memory_utilization: { key: 'memory_utilization', label: 'Memory Utilization', labelPl: 'Wykorzystanie pamięci', unit: '%', defaultMin: 0, defaultMax: 100, defaultWarn: 65, defaultCrit: 88 },
  network_utilization: { key: 'network_utilization', label: 'Network Utilization', labelPl: 'Wykorzystanie sieci', unit: '%', defaultMin: 0, defaultMax: 100, defaultWarn: 60, defaultCrit: 85 },
  request_density: { key: 'request_density', label: 'Request Density', labelPl: 'Gęstość żądań', unit: 'rps', defaultMin: 0, defaultMax: 200, defaultWarn: 75, defaultCrit: 130 },
  latency_ms: { key: 'latency_ms', label: 'Latency', labelPl: 'Opóźnienie (Latency)', unit: 'ms', defaultMin: 0, defaultMax: 2000, defaultWarn: 250, defaultCrit: 1000 },
  error_rate: { key: 'error_rate', label: 'Error Rate', labelPl: 'Wskaźnik błędów', unit: '%', defaultMin: 0, defaultMax: 100, defaultWarn: 5, defaultCrit: 25 },
  failure_propagation: { key: 'failure_propagation', label: 'Failure Propagation', labelPl: 'Propagacja awarii', unit: '%', defaultMin: 0, defaultMax: 100, defaultWarn: 25, defaultCrit: 70 },
  blast_radius: { key: 'blast_radius', label: 'Blast Radius', labelPl: 'Zasięg rażenia (Blast Radius)', unit: '%', defaultMin: 0, defaultMax: 100, defaultWarn: 30, defaultCrit: 65 },
  spof: { key: 'spof', label: 'SPOF Risk', labelPl: 'Pojedynczy punkt awarii (SPOF)', unit: 'score', defaultMin: 0, defaultMax: 100, defaultWarn: 50, defaultCrit: 90 },
  attack_exposure: { key: 'attack_exposure', label: 'Attack Exposure', labelPl: 'Ekspozycja na atak', unit: '%', defaultMin: 0, defaultMax: 100, defaultWarn: 35, defaultCrit: 70 },
  risk: { key: 'risk', label: 'Composite Risk', labelPl: 'Ryzyko (Risk)', unit: '%', defaultMin: 0, defaultMax: 100, defaultWarn: 40, defaultCrit: 75 },
  recovery_status: { key: 'recovery_status', label: 'Recovery Status', labelPl: 'Status odzyskiwania', unit: 'score', defaultMin: 0, defaultMax: 100, defaultWarn: 35, defaultCrit: 75 },
};

export const DEFAULT_HEATMAP_CONFIG: HeatmapConfig = {
  enabled: true,
  metric: 'cpu_utilization',
  normalization: 'fixed',
  minOverride: 0,
  maxOverride: 100,
  warnThreshold: 65,
  critThreshold: 88,
  opacity: 0.85,
  showNodes: true,
  showEdges: true,
  showSpatialGradient: true,
  layerFilter: null,
};

export interface ResolvedHeatmapOutput {
  overlayEval: OverlayEvaluationResult | null;
  spatialSamples: HeatmapPlaneSample3D[];
  noDataNodeIds: Set<string>;
  resolvedMin: number;
  resolvedMax: number;
  unit: string;
  presentCount: number;
  noDataCount: number;
}

/** Deterministic heat color ramp: emerald (low) -> amber (warn) -> orange -> crimson (critical). */
export function heatmapRatioToHex(ratio01: number): string {
  const t = Math.max(0, Math.min(1, ratio01));
  if (t < 0.35) return '#10b981';
  if (t < 0.62) return '#f59e0b';
  if (t < 0.82) return '#f97316';
  return '#f43f5e';
}

const NO_DATA_COLOR = '#64748b';
const NO_DATA_BG = 'rgba(100, 116, 139, 0.14)';

function formatMetricBadge(val: number, unit: string): string {
  if (unit === 'ms') return `${Math.round(val)} ms`;
  if (unit === 'rps') return `${Math.round(val)} rps`;
  if (unit === '%') return `${Math.round(val)}%`;
  return `${Math.round(val)}`;
}

/**
 * Computes unified Heatmap evaluation from a recorded SimulationTickFrame.
 * Produces identical node/edge semantics for BOTH 2D and 3D views.
 */
export function buildPlaygroundHeatmap(
  model: InfraModel,
  frame: SimulationTickFrame | null,
  config: HeatmapConfig,
  projectedScene: ProjectedScene3D | null
): ResolvedHeatmapOutput {
  const meta = HEATMAP_METRICS_META[config.metric];
  const empty: ResolvedHeatmapOutput = {
    overlayEval: null,
    spatialSamples: [],
    noDataNodeIds: new Set(),
    resolvedMin: config.minOverride,
    resolvedMax: config.maxOverride,
    unit: meta.unit,
    presentCount: 0,
    noDataCount: 0,
  };
  if (!config.enabled || !frame) return empty;

  const presentVals: number[] = [];
  for (const comp of model.components) {
    const snap = frame.components[comp.id];
    const m = snap?.metrics[config.metric];
    if (m && (m.presence === 'value' || m.presence === 'zero') && typeof m.value === 'number' && Number.isFinite(m.value)) {
      presentVals.push(m.value);
    }
  }

  let resolvedMin = config.normalization === 'dynamic' && presentVals.length > 0 ? Math.min(...presentVals) : config.minOverride;
  let resolvedMax = config.normalization === 'dynamic' && presentVals.length > 0 ? Math.max(...presentVals) : config.maxOverride;
  if (resolvedMax <= resolvedMin) {
    resolvedMax = resolvedMin + Math.max(1, meta.defaultMax - meta.defaultMin);
  }
  const span = Math.max(1e-6, resolvedMax - resolvedMin);

  const nodes = new Map<string, NodeOverlayEvaluation>();
  const edges = new Map<string, EdgeOverlayEvaluation>();
  const noDataNodeIds = new Set<string>();
  const spatialSamples: HeatmapPlaneSample3D[] = [];

  let presentCount = 0;
  let noDataCount = 0;

  for (const comp of model.components) {
    const compLayer = String(comp.properties?.layer ?? '');
    if (config.layerFilter && compLayer && compLayer !== config.layerFilter) {
      continue;
    }

    const snap = frame.components[comp.id];
    const m = snap?.metrics[config.metric];
    const isPresent = Boolean(
      m && (m.presence === 'value' || m.presence === 'zero') && typeof m.value === 'number' && Number.isFinite(m.value)
    );

    if (!isPresent || m?.value === null || m?.value === undefined) {
      noDataCount += 1;
      noDataNodeIds.add(comp.id);
      if (config.showNodes) {
        nodes.set(comp.id, {
          severity: 'unknown',
          borderColor: NO_DATA_COLOR,
          bgTint: NO_DATA_BG,
          badgeIconTag: 'N/A',
          badgeText: 'NO DATA',
          dataOrigin: 'unknown',
          tooltip: `${comp.name}: brak danych (${m?.presence ?? 'unknown'}) dla metryki ${meta.labelPl}.`,
          isUnknown: true,
        });
      }
      continue;
    }

    presentCount += 1;
    const val = m.value;
    const norm = Math.max(0, Math.min(1, (val - resolvedMin) / span));
    let sev: OverlaySeverity = 'ok';
    let color = heatmapRatioToHex(norm);
    if (val >= config.critThreshold) {
      sev = 'crit';
      color = '#f43f5e';
    } else if (val >= config.warnThreshold) {
      sev = 'warn';
      color = '#f59e0b';
    } else if (val === 0) {
      sev = 'ok';
      color = '#10b981';
    }

    if (config.showNodes) {
      nodes.set(comp.id, {
        severity: sev,
        borderColor: color,
        bgTint: color,
        badgeIconTag: sev === 'crit' ? 'CRIT' : sev === 'warn' ? 'WARN' : 'OK',
        badgeText: formatMetricBadge(val, meta.unit),
        dataOrigin: 'calculated',
        tooltip: `${comp.name}: ${meta.labelPl} = ${val.toFixed(1)} ${meta.unit} (stan: ${snap?.availability ?? 'operational'})`,
        isUnknown: false,
      });
    }

    if (config.showSpatialGradient && projectedScene) {
      const indices = projectedScene.instanceIndicesByComponentId.get(comp.id) ?? [];
      for (const idx of indices) {
        const inst = projectedScene.nodes[idx];
        if (!inst) continue;
        spatialSamples.push({
          componentId: comp.id,
          x: inst.x,
          z: inst.z,
          layerIndex: inst.layerIndex,
          intensity: Math.max(0.08, norm) * config.opacity,
          color,
        });
      }
    }
  }

  if (config.showEdges) {
    for (const rel of model.relationships) {
      const flowOnRel = frame.edge_flows.filter((f) => f.relationship_id === rel.id);
      const errFlow = flowOnRel.find((f) => f.flow_kind === 'error' || f.flow_kind === 'timeout');
      const retryFlow = flowOnRel.find((f) => f.flow_kind === 'retry');
      const totalRate = flowOnRel.reduce((acc, f) => acc + f.rate_rps, 0);
      if (errFlow && errFlow.rate_rps > 0) {
        edges.set(rel.id, {
          stroke: '#f43f5e',
          strokeWidth: 3.0,
          animated: true,
          label: `${Math.round(errFlow.rate_rps)} err/s`,
        });
      } else if (retryFlow && retryFlow.rate_rps > 0) {
        edges.set(rel.id, {
          stroke: '#f97316',
          strokeWidth: 2.5,
          animated: true,
          label: `${Math.round(retryFlow.rate_rps)} retry/s`,
        });
      } else if (totalRate > 0) {
        edges.set(rel.id, {
          stroke: '#38bdf8',
          strokeWidth: 2.0,
          animated: false,
          label: `${Math.round(totalRate)} rps`,
        });
      }
    }
  }

  const overlayDef: BuiltinOverlayDef = {
    key: `playground_heatmap_${config.metric}`,
    name: meta.label,
    name_pl: meta.labelPl,
    description: `Simulation Playground live heatmap (${meta.unit})`,
    category: 'performance',
    source_kind: 'simulation_result',
    icon: 'flame',
    color: '#f59e0b',
    order: 900,
    version: 1,
    is_builtin: true,
    readonly: true,
    availability_status: 'ready',
    required_data_sources: ['playground_simulation'],
    planned_requirement: null,
    compatible_models: ['playground'],
    channels: ['border', 'badge', 'background'],
    unit: meta.unit,
    unknown_handling: {
      label: 'NO DATA',
      color: NO_DATA_COLOR,
      description: 'Brak danych metryki dla komponentu (odróżniane od wartości 0).',
    },
    legend: [
      { key: 'ok', label: `< ${config.warnThreshold} ${meta.unit}`, color: '#10b981', icon_tag: 'OK' },
      { key: 'warn', label: `>= ${config.warnThreshold} ${meta.unit}`, color: '#f59e0b', icon_tag: 'WARN' },
      { key: 'crit', label: `>= ${config.critThreshold} ${meta.unit}`, color: '#f43f5e', icon_tag: 'CRIT' },
      { key: 'unknown', label: 'Brak danych (NO DATA)', color: NO_DATA_COLOR, icon_tag: 'N/A' },
    ],
  };

  return {
    overlayEval: {
      overlay: overlayDef,
      status: 'active',
      statusMessage: `${meta.labelPl} (${meta.unit}) · T=${frame.time_sec}s`,
      summaryMetrics: [
        { label: 'Metryka', value: meta.labelPl, tone: 'info' },
        { label: 'Zakres', value: `${Math.round(resolvedMin)}..${Math.round(resolvedMax)} ${meta.unit}`, tone: 'muted' },
        { label: 'Brak danych', value: String(noDataCount), tone: noDataCount > 0 ? 'warn' : 'ok' },
      ],
      nodes,
      edges,
      unknownCount: noDataCount,
    },
    spatialSamples,
    noDataNodeIds,
    resolvedMin,
    resolvedMax,
    unit: meta.unit,
    presentCount,
    noDataCount,
  };
}
