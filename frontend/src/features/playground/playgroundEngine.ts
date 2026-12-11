/**
 * Deterministic Playground client-side simulation mirror, validators, catalogs, and Undo/Redo history.
 *
 * Used for:
 * - Instant interactive UI feedback (noise sparklines, operator graph validation, sculpt previews)
 * - Seamless offline / jsdom test execution when backend API is unavailable
 * - When backend API is reachable, PlaygroundWorkspace calls `/api/v1/playground/*` as primary engine.
 */
import type { InfraModel } from '../../types/infratwin';
import { computeDomainSignature } from '../../state/workspaceStore';
import type {
  ActorProfile,
  ComponentTickSnapshot,
  EdgeFlowDescriptor,
  HeatmapMetricValue,
  ModifierStackItem,
  NoiseGeneratorSpec,
  NoiseKind,
  OperatorDefinition,
  OperatorGraph,
  OperatorValidationIssue,
  OperatorValidationResult,
  PlaygroundSimulationRequest,
  PlaygroundSimulationResult,
  RetryPolicySpec,
  RetryStormComparisonResult,
  RetryStormParams,
  SculptOperationRequest,
  SculptPreviewResult,
  SculptToolKind,
  SimulationTickFrame,
} from './types';

export const PLAYGROUND_BANNER = 'EXPERIMENTAL – SIMULATION PLAYGROUND – DO NOT MERGE';

export const DEFAULT_RETRY_STORM_PARAMS: RetryStormParams = {
  population_size: 1000,
  duration_sec: 120,
  base_rps: 100,
  app_capacity_rps: 75,
  db_capacity_rps: 260,
  queue_limit: 150,
  timeout_sec: 2.0,
  retry_probability: 0.6,
  wait_probability: 0.25,
  abandon_probability: 0.15,
  disturbance_start_sec: 15,
  disturbance_amplitude_rps: 18,
  failure_start_sec: 30,
  recovery_sec: 75,
  fixed_retry_delay_sec: 1.0,
  fixed_max_retries: 8,
  backoff_base_delay_sec: 1.0,
  backoff_max_delay_sec: 16.0,
  backoff_jitter_ratio: 0.35,
  backoff_max_retries: 3,
  seed: 42,
  granularity: 'cohort',
};

export const SCULPT_TOOLS_META: Array<{
  tool: SculptToolKind;
  label: string;
  labelPl: string;
  implemented: boolean;
  priority: 'P0' | 'P1' | 'P2';
  descriptionPl: string;
}> = [
  { tool: 'cut', label: 'Cut', labelPl: 'Cut (Odcięcie)', implemented: true, priority: 'P0', descriptionPl: 'Dezaktywuje relacje logicznie bez usuwania z modelu bazowego.' },
  { tool: 'failure_brush', label: 'Failure Brush', labelPl: 'Failure Brush', implemented: true, priority: 'P0', descriptionPl: 'Symuluje awarię komponentów niedestrukcyjnie.' },
  { tool: 'degrade', label: 'Degrade', labelPl: 'Degrade', implemented: true, priority: 'P0', descriptionPl: 'Pogarsza przepustowość, opóźnienia i stabilność.' },
  { tool: 'noise', label: 'Noise', labelPl: 'Noise', implemented: true, priority: 'P0', descriptionPl: 'Nakłada proceduralne zaburzenie na wybrane komponenty.' },
  { tool: 'mask', label: 'Mask', labelPl: 'Mask', implemented: true, priority: 'P0', descriptionPl: 'Chroni wybrane komponenty przed działaniem kolejnych pędzli.' },
  { tool: 'heal', label: 'Heal', labelPl: 'Heal', implemented: true, priority: 'P0', descriptionPl: 'Przywraca operacyjność wybranych komponentów i relacji.' },
  { tool: 'inflate', label: 'Inflate', labelPl: 'Inflate', implemented: true, priority: 'P1', descriptionPl: 'Zwiększa pojemność zasobów w zasięgu pędzla.' },
  { tool: 'deflate', label: 'Deflate', labelPl: 'Deflate', implemented: true, priority: 'P1', descriptionPl: 'Zmniejsza pojemność zasobów w zasięgu pędzla.' },
  { tool: 'smooth', label: 'Smooth', labelPl: 'Smooth', implemented: true, priority: 'P1', descriptionPl: 'Wyrównuje obciążenie i wagi w grupie.' },
  { tool: 'collapse', label: 'Collapse', labelPl: 'Collapse', implemented: true, priority: 'P1', descriptionPl: 'Redukuje relacje redundancji (FAILOVER_TO/REPLICATES_TO).' },
  { tool: 'fracture', label: 'Fracture', labelPl: 'Fracture', implemented: true, priority: 'P1', descriptionPl: 'Fragmentuje topologię na odizolowane strefy.' },
  { tool: 'clone', label: 'Clone (P2)', labelPl: 'Clone (Niedostępne)', implemented: false, priority: 'P2', descriptionPl: 'Wirtualna replikacja topologii (P2).' },
  { tool: 'extrude', label: 'Extrude (P2)', labelPl: 'Extrude (Niedostępne)', implemented: false, priority: 'P2', descriptionPl: 'Proceduralna rozbudowa modelu (P2).' },
  { tool: 'subdivide', label: 'Subdivide (P2)', labelPl: 'Subdivide (Niedostępne)', implemented: false, priority: 'P2', descriptionPl: 'Podział logiczny komponentu (P2).' },
];

export const NOISE_KINDS_META: Array<{ kind: NoiseKind; label: string; priority: 'P0' | 'P1' }> = [
  { kind: 'white', label: 'White Noise', priority: 'P0' },
  { kind: 'gaussian', label: 'Gaussian Noise', priority: 'P0' },
  { kind: 'burst', label: 'Burst Noise', priority: 'P0' },
  { kind: 'impulse', label: 'Impulse Noise', priority: 'P1' },
  { kind: 'periodic_disturbance', label: 'Periodic Disturbance', priority: 'P1' },
  { kind: 'random_walk', label: 'Random Walk', priority: 'P1' },
  { kind: 'pink', label: 'Pink Noise (1/f)', priority: 'P1' },
  { kind: 'brownian', label: 'Brownian Noise', priority: 'P1' },
  { kind: 'perlin', label: 'Perlin Noise', priority: 'P1' },
  { kind: 'simplex', label: 'Simplex Noise', priority: 'P1' },
];

export const OPERATOR_CATALOG_LOCAL: OperatorDefinition[] = [
  { op_type: 'constant', category: 'arithmetic', label: 'Constant', label_pl: 'Stała', implemented: true, inputs: [], outputs: [{ name: 'out', port_type: 'number', required: true }], default_params: { value: 100 }, rule_ir_compatible: true, description: 'Stała numeryczna' },
  { op_type: 'add', category: 'arithmetic', label: 'Add', label_pl: 'Dodawanie', implemented: true, inputs: [{ name: 'a', port_type: 'number', required: true }, { name: 'b', port_type: 'number', required: true }], outputs: [{ name: 'out', port_type: 'number', required: true }], default_params: {}, rule_ir_compatible: true, description: 'a + b' },
  { op_type: 'subtract', category: 'arithmetic', label: 'Subtract', label_pl: 'Odejmowanie', implemented: true, inputs: [{ name: 'a', port_type: 'number', required: true }, { name: 'b', port_type: 'number', required: true }], outputs: [{ name: 'out', port_type: 'number', required: true }], default_params: {}, rule_ir_compatible: true, description: 'a - b' },
  { op_type: 'multiply', category: 'arithmetic', label: 'Multiply', label_pl: 'Mnożenie', implemented: true, inputs: [{ name: 'a', port_type: 'number', required: true }, { name: 'b', port_type: 'number', required: true }], outputs: [{ name: 'out', port_type: 'number', required: true }], default_params: {}, rule_ir_compatible: true, description: 'a * b' },
  { op_type: 'divide', category: 'arithmetic', label: 'Divide', label_pl: 'Dzielenie', implemented: true, inputs: [{ name: 'a', port_type: 'number', required: true }, { name: 'b', port_type: 'number', required: true }], outputs: [{ name: 'out', port_type: 'number', required: true }], default_params: {}, rule_ir_compatible: true, description: 'a / b (bez dzielenia przez 0)' },
  { op_type: 'clamp', category: 'arithmetic', label: 'Clamp', label_pl: 'Clamp', implemented: true, inputs: [{ name: 'value', port_type: 'number', required: true }], outputs: [{ name: 'out', port_type: 'number', required: true }], default_params: { min: 0, max: 200 }, rule_ir_compatible: true, description: 'Ograniczenie zakresu' },
  { op_type: 'normalize', category: 'arithmetic', label: 'Normalize', label_pl: 'Normalizacja', implemented: true, inputs: [{ name: 'value', port_type: 'number', required: true }], outputs: [{ name: 'out', port_type: 'number', required: true }], default_params: { in_min: 0, in_max: 100 }, rule_ir_compatible: false, description: 'Skalowanie do [0..1]' },
  { op_type: 'linear', category: 'mathematical', label: 'Linear', label_pl: 'Liniowa', implemented: true, inputs: [{ name: 'x', port_type: 'number', required: true }], outputs: [{ name: 'out', port_type: 'number', required: true }], default_params: { slope: 1, intercept: 0 }, rule_ir_compatible: true, description: 'ax + b' },
  { op_type: 'sine', category: 'mathematical', label: 'Sine', label_pl: 'Sinus', implemented: true, inputs: [{ name: 'x', port_type: 'number', required: true }], outputs: [{ name: 'out', port_type: 'number', required: true }], default_params: { amplitude: 15, frequency: 0.05, phase: 0 }, rule_ir_compatible: false, description: 'Fala sinusoidalna' },
  { op_type: 'smoothstep', category: 'mathematical', label: 'Smoothstep', label_pl: 'Smoothstep', implemented: true, inputs: [{ name: 'x', port_type: 'number', required: true }], outputs: [{ name: 'out', port_type: 'number', required: true }], default_params: { edge0: 15, edge1: 45 }, rule_ir_compatible: false, description: 'Gładkie przejście' },
  { op_type: 'curve', category: 'mathematical', label: 'Curve', label_pl: 'Krzywa', implemented: true, inputs: [{ name: 'x', port_type: 'number', required: true }], outputs: [{ name: 'out', port_type: 'number', required: true }], default_params: { points: [[0, 1], [15, 1.2], [30, 1.35], [75, 1.0], [120, 1.0]] }, rule_ir_compatible: false, description: 'Krzywa punktów kontrolnych' },
  { op_type: 'threshold', category: 'logical', label: 'Threshold', label_pl: 'Próg', implemented: true, inputs: [{ name: 'value', port_type: 'number', required: true }], outputs: [{ name: 'out', port_type: 'boolean', required: true }], default_params: { threshold: 80, inclusive: true }, rule_ir_compatible: true, description: 'value >= threshold' },
  { op_type: 'compare', category: 'logical', label: 'Compare', label_pl: 'Porównanie', implemented: true, inputs: [{ name: 'a', port_type: 'number', required: true }, { name: 'b', port_type: 'number', required: true }], outputs: [{ name: 'out', port_type: 'boolean', required: true }], default_params: { op: 'gt' }, rule_ir_compatible: true, description: 'Porównanie wartości' },
  { op_type: 'and', category: 'logical', label: 'AND', label_pl: 'AND', implemented: true, inputs: [{ name: 'a', port_type: 'boolean', required: true }, { name: 'b', port_type: 'boolean', required: true }], outputs: [{ name: 'out', port_type: 'boolean', required: true }], default_params: {}, rule_ir_compatible: true, description: 'Koniunkcja logiczna' },
  { op_type: 'or', category: 'logical', label: 'OR', label_pl: 'OR', implemented: true, inputs: [{ name: 'a', port_type: 'boolean', required: true }, { name: 'b', port_type: 'boolean', required: true }], outputs: [{ name: 'out', port_type: 'boolean', required: true }], default_params: {}, rule_ir_compatible: true, description: 'Alternatywa logiczna' },
  { op_type: 'not', category: 'logical', label: 'NOT', label_pl: 'NOT', implemented: true, inputs: [{ name: 'a', port_type: 'boolean', required: true }], outputs: [{ name: 'out', port_type: 'boolean', required: true }], default_params: {}, rule_ir_compatible: true, description: 'Negacja logiczna' },
  { op_type: 'conditional', category: 'logical', label: 'Conditional', label_pl: 'Warunek (If)', implemented: true, inputs: [{ name: 'cond', port_type: 'boolean', required: true }, { name: 'if_true', port_type: 'number', required: true }, { name: 'if_false', port_type: 'number', required: true }], outputs: [{ name: 'out', port_type: 'number', required: true }], default_params: {}, rule_ir_compatible: false, description: 'If/Else na liczbach' },
  { op_type: 'simulation_time', category: 'temporal', label: 'Simulation Time', label_pl: 'Czas T (s)', implemented: true, inputs: [], outputs: [{ name: 'out', port_type: 'number', required: true, unit: 's' }], default_params: {}, rule_ir_compatible: true, description: 'Aktualny czas symulacji T' },
  { op_type: 'time_window', category: 'temporal', label: 'Time Window', label_pl: 'Okno czasowe', implemented: true, inputs: [], outputs: [{ name: 'active', port_type: 'boolean', required: true }, { name: 'value', port_type: 'number', required: true }], default_params: { start_sec: 15, end_sec: 75, inside_value: 1, outside_value: 0 }, rule_ir_compatible: false, description: 'Aktywne w przedziale [start, end]' },
  { op_type: 'periodic_signal', category: 'temporal', label: 'Periodic Signal', label_pl: 'Sygnał okresowy', implemented: true, inputs: [], outputs: [{ name: 'out', port_type: 'number', required: true }], default_params: { period_sec: 30, amplitude: 10, bias: 0 }, rule_ir_compatible: false, description: 'Okresowy przebieg czasowy' },
  { op_type: 'noise_source', category: 'noise', label: 'Noise Source', label_pl: 'Generator szumu', implemented: true, inputs: [], outputs: [{ name: 'out', port_type: 'number', required: true }], default_params: { kind: 'gaussian', amplitude: 12, frequency: 0.2, seed: 42, bias: 0 }, rule_ir_compatible: false, description: 'Proceduralny szum' },
  { op_type: 'normal_distribution', category: 'statistical', label: 'Normal Dist', label_pl: 'Rozkład normalny', implemented: true, inputs: [], outputs: [{ name: 'out', port_type: 'number', required: true }], default_params: { mean: 100, std: 10, seed: 42 }, rule_ir_compatible: false, description: 'N(mean, std)' },
  { op_type: 'poisson_distribution', category: 'statistical', label: 'Poisson Dist', label_pl: 'Rozkład Poissona', implemented: true, inputs: [], outputs: [{ name: 'out', port_type: 'number', required: true }], default_params: { lambda: 100, seed: 42 }, rule_ir_compatible: false, description: 'Poisson(lambda)' },
  { op_type: 'request_rate', category: 'domain', label: 'Request Rate', label_pl: 'Natężenie RPS', implemented: true, inputs: [], outputs: [{ name: 'out', port_type: 'number', required: true }], default_params: { component_id: 'lb_1' }, rule_ir_compatible: false, description: 'Bieżące RPS komponentu' },
  { op_type: 'resource_utilization', category: 'domain', label: 'Resource Util', label_pl: 'Utylizacja %', implemented: true, inputs: [], outputs: [{ name: 'out', port_type: 'number', required: true, unit: '%' }], default_params: { component_id: 'app_1', resource: 'cpu' }, rule_ir_compatible: false, description: 'Wykorzystanie zasobów komponentu' },
  { op_type: 'error_rate', category: 'domain', label: 'Error Rate', label_pl: 'Wskaźnik błędów', implemented: true, inputs: [], outputs: [{ name: 'out', port_type: 'number', required: true }], default_params: { component_id: 'app_1' }, rule_ir_compatible: false, description: 'Procent błędów komponentu' },
];

export function buildDefaultOperatorGraph(): OperatorGraph {
  return {
    id: 'op_retry_traffic_wave',
    name: 'Traffic Wave + Disturbance',
    nodes: [
      { id: 'n_base', op_type: 'constant', label: 'Base RPS (100)', params: { value: 100 }, x: 30, y: 30 },
      { id: 'n_noise', op_type: 'noise_source', label: 'Burst Noise', params: { kind: 'burst', amplitude: 18, frequency: 0.18, seed: 42, bias: 0 }, x: 30, y: 120 },
      { id: 'n_add', op_type: 'add', label: 'Effective Demand', params: {}, x: 240, y: 70 },
      { id: 'n_clamp', op_type: 'clamp', label: 'Clamp [0..500]', params: { min: 0, max: 500 }, x: 430, y: 70 },
    ],
    edges: [
      { id: 'oe1', source_node: 'n_base', source_port: 'out', target_node: 'n_add', target_port: 'a' },
      { id: 'oe2', source_node: 'n_noise', source_port: 'out', target_node: 'n_add', target_port: 'b' },
      { id: 'oe3', source_node: 'n_add', source_port: 'out', target_node: 'n_clamp', target_port: 'value' },
    ],
    output_node_id: 'n_clamp',
    output_port: 'out',
  };
}

/** Deterministic Mulberry32 PRNG for client-side sparklines and offline fallback. */
export class DeterministicPrngTs {
  private state: number;
  private spareGauss: number | null = null;

  constructor(seed: number) {
    this.state = (seed >>> 0) || 1;
  }

  nextFloat(): number {
    this.state = (this.state + 0x6d2b79f5) | 0;
    let t = Math.imul(this.state ^ (this.state >>> 15), 1 | this.state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  }

  uniform(low: number, high: number): number {
    return low + (high - low) * this.nextFloat();
  }

  normal(mean = 0, std = 1): number {
    if (std <= 0) return mean;
    if (this.spareGauss !== null) {
      const g = this.spareGauss;
      this.spareGauss = null;
      return mean + std * g;
    }
    let u1 = 0;
    while (u1 <= 1e-12) u1 = this.nextFloat();
    const u2 = this.nextFloat();
    const r = Math.sqrt(-2 * Math.log(u1));
    const th = 2 * Math.PI * u2;
    this.spareGauss = r * Math.sin(th);
    return mean + std * (r * Math.cos(th));
  }

  poisson(lam: number): number {
    if (lam <= 0) return 0;
    if (lam > 50) return Math.max(0, Math.round(this.normal(lam, Math.sqrt(lam))));
    const lim = Math.exp(-lam);
    let k = 0;
    let p = 1;
    do {
      k += 1;
      p *= this.nextFloat();
    } while (p > lim);
    return k - 1;
  }
}

function hashSeed(base: number, label: string): number {
  let h = (base ^ 0x811c9dc5) >>> 0;
  for (let i = 0; i < label.length; i += 1) {
    h ^= label.charCodeAt(i);
    h = Math.imul(h, 0x01000193) >>> 0;
  }
  return h || 1;
}

export function sampleNoiseSeriesLocal(spec: NoiseGeneratorSpec, steps: number, entityKey = 'global'): number[] {
  const effSeed = spec.mode === 'correlated' ? hashSeed(spec.seed, 'correlated') : hashSeed(spec.seed, entityKey);
  const rng = new DeterministicPrngTs(effSeed);
  const out: number[] = [];
  let walk = 0;
  let brown = 0;
  let burstActive = false;
  const pink = [0, 0, 0, 0, 0, 0];
  const freq = Math.max(1e-4, spec.frequency) / Math.max(1e-4, spec.scale || 1);

  for (let i = 0; i < steps; i += 1) {
    let raw = 0;
    switch (spec.kind) {
      case 'white':
        raw = rng.uniform(-1, 1);
        break;
      case 'gaussian':
        raw = rng.normal(0, 1);
        break;
      case 'burst': {
        const pEnter = Math.min(0.85, Math.max(0.01, spec.frequency));
        const pStay = Math.min(0.95, Math.max(0.15, spec.persistence));
        burstActive = burstActive ? rng.nextFloat() < pStay : rng.nextFloat() < pEnter;
        raw = burstActive ? 0.65 + 0.35 * Math.abs(rng.normal(0, 0.5)) : rng.normal(0, 0.12);
        break;
      }
      case 'impulse':
        raw = rng.nextFloat() < Math.min(0.5, Math.max(0.005, spec.frequency * 0.5)) ? (rng.nextFloat() < 0.75 ? 1 : -1) : 0;
        break;
      case 'periodic_disturbance':
        raw = Math.sin(2 * Math.PI * freq * i) + 0.25 * spec.persistence * Math.sin(6 * Math.PI * freq * i);
        break;
      case 'random_walk': {
        const decay = Math.max(0.05, 1 - 0.85 * spec.persistence);
        walk = Math.max(-3, Math.min(3, (1 - decay) * walk + rng.normal(0, Math.sqrt(Math.max(0.01, freq)))));
        raw = walk;
        break;
      }
      case 'pink':
        for (let o = 0; o < pink.length; o += 1) {
          if (i === 0 || i % (1 << o) === 0) pink[o] = rng.uniform(-1, 1) * Math.pow(spec.persistence, o * 0.35);
        }
        raw = pink.reduce((a, b) => a + b, 0) / Math.sqrt(pink.length);
        break;
      case 'brownian':
        brown = Math.max(-2.5, Math.min(2.5, 0.94 * brown + 0.35 * rng.normal(0, 1)));
        raw = brown;
        break;
      case 'perlin':
      case 'simplex': {
        const phase = i * freq;
        const x0 = Math.floor(phase);
        const f = phase - x0;
        const fade = f * f * f * (f * (f * 6 - 15) + 10);
        const g0 = ((hashSeed(effSeed, `g_${x0}`) % 2000) / 1000) - 1;
        const g1 = ((hashSeed(effSeed, `g_${x0 + 1}`) % 2000) / 1000) - 1;
        raw = g0 * (1 - fade) + g1 * fade;
        break;
      }
    }
    let v = spec.bias + spec.amplitude * raw;
    if (typeof spec.minimum === 'number' && v < spec.minimum) v = spec.minimum;
    if (typeof spec.maximum === 'number' && v > spec.maximum) v = spec.maximum;
    out.push(Math.round(v * 1000) / 1000);
  }
  return out;
}

export function validateOperatorGraphLocal(graph: OperatorGraph): OperatorValidationResult {
  const issues: OperatorValidationIssue[] = [];
  const defByType = new Map(OPERATOR_CATALOG_LOCAL.map((d) => [d.op_type, d]));
  const nodeById = new Map(graph.nodes.map((n) => [n.id, n]));
  const inDeg = new Map<string, number>();
  const adj = new Map<string, string[]>();
  const inEdgeCount = new Map<string, number>();

  for (const n of graph.nodes) {
    inDeg.set(n.id, 0);
    adj.set(n.id, []);
    const def = defByType.get(n.op_type);
    if (!def) {
      issues.push({ severity: 'error', code: 'UNKNOWN_OPERATOR', message: `Nieznany operator: ${n.op_type}`, node_id: n.id });
    }
    for (const [k, v] of Object.entries(n.params || {})) {
      if (typeof v === 'number' && !Number.isFinite(v)) {
        issues.push({ severity: 'error', code: 'NON_FINITE_VALUE', message: `Nieskończona wartość ${k} na ${n.id}`, node_id: n.id });
      }
    }
  }

  for (const e of graph.edges) {
    const sn = nodeById.get(e.source_node);
    const tn = nodeById.get(e.target_node);
    if (!sn || !tn) {
      issues.push({ severity: 'error', code: 'MISSING_NODE', message: `Krawędź ${e.id} wskazuje nieistniejący węzeł.`, edge_id: e.id });
      continue;
    }
    const sd = defByType.get(sn.op_type);
    const td = defByType.get(tn.op_type);
    const sp = sd?.outputs.find((p) => p.name === e.source_port);
    const tp = td?.inputs.find((p) => p.name === e.target_port);
    if (!sp || !tp) {
      issues.push({ severity: 'error', code: 'UNKNOWN_PORT', message: `Nieprawidłowy port na krawędzi ${e.id}.`, edge_id: e.id });
    } else if (sp.port_type !== tp.port_type) {
      issues.push({
        severity: 'error',
        code: 'PORT_TYPE_MISMATCH',
        message: `Niezgodne typy portów: ${sp.port_type} -> ${tp.port_type}`,
        edge_id: e.id,
      });
    }
    if (tn.op_type === 'divide' && e.target_port === 'b' && sn.op_type === 'constant' && Number(sn.params?.value) === 0) {
      issues.push({ severity: 'error', code: 'DIVISION_BY_ZERO', message: `Dzielenie przez stałą 0 w węźle ${tn.id}`, node_id: tn.id });
    }
    const pk = `${e.target_node}:${e.target_port}`;
    inEdgeCount.set(pk, (inEdgeCount.get(pk) ?? 0) + 1);
    if ((inEdgeCount.get(pk) ?? 0) > 1) {
      issues.push({ severity: 'error', code: 'MULTIPLE_INPUT_CONNECTIONS', message: `Port ${pk} ma wiele połączeń.`, node_id: tn.id });
    }
    adj.get(e.source_node)?.push(e.target_node);
    inDeg.set(e.target_node, (inDeg.get(e.target_node) ?? 0) + 1);
  }

  const queue = Array.from(inDeg.entries()).filter(([, d]) => d === 0).map(([id]) => id).sort();
  const topo: string[] = [];
  while (queue.length > 0) {
    const cur = queue.shift()!;
    topo.push(cur);
    for (const nxt of (adj.get(cur) ?? []).slice().sort()) {
      const nd = (inDeg.get(nxt) ?? 0) - 1;
      inDeg.set(nxt, nd);
      if (nd === 0) queue.push(nxt);
    }
  }

  const topoSet = new Set(topo);
  const cycleNodes = graph.nodes.map((n) => n.id).filter((id) => !topoSet.has(id)).sort();
  if (cycleNodes.length > 0) {
    issues.push({ severity: 'error', code: 'DEPENDENCY_CYCLE', message: `Wykryto cykl zależności: ${cycleNodes.join(', ')}` });
  }

  const valid = !issues.some((i) => i.severity === 'error');
  const ruleIrCompat = valid && graph.nodes.length > 0 && graph.nodes.every((n) => defByType.get(n.op_type)?.rule_ir_compatible);
  return { valid, topological_order: topo, cycle_nodes: cycleNodes, issues, rule_ir_compatible: ruleIrCompat };
}

export function evaluateOperatorGraphLocal(
  graph: OperatorGraph,
  simTimeSec: number,
  seed = 42,
  componentMetrics: Record<string, ComponentTickSnapshot> = {}
): { outputValue: number | boolean | null; validation: OperatorValidationResult } {
  const validation = validateOperatorGraphLocal(graph);
  if (!validation.valid) return { outputValue: null, validation };

  const nodeById = new Map(graph.nodes.map((n) => [n.id, n]));
  const inEdge = new Map(graph.edges.map((e) => [`${e.target_node}:${e.target_port}`, e]));
  const out = new Map<string, Record<string, number | boolean>>();

  const getIn = (nid: string, port: string, fallback: number | boolean = 0): number | boolean => {
    const e = inEdge.get(`${nid}:${port}`);
    if (e) return out.get(e.source_node)?.[e.source_port] ?? fallback;
    const node = nodeById.get(nid);
    if (node && port in node.params) return node.params[port] as number | boolean;
    return fallback;
  };

  for (const nid of validation.topological_order) {
    const n = nodeById.get(nid)!;
    const p = n.params || {};
    switch (n.op_type) {
      case 'constant':
        out.set(nid, { out: Number(p.value ?? 0) });
        break;
      case 'add':
        out.set(nid, { out: Number(getIn(nid, 'a', 0)) + Number(getIn(nid, 'b', 0)) });
        break;
      case 'subtract':
        out.set(nid, { out: Number(getIn(nid, 'a', 0)) - Number(getIn(nid, 'b', 0)) });
        break;
      case 'multiply':
        out.set(nid, { out: Number(getIn(nid, 'a', 1)) * Number(getIn(nid, 'b', 1)) });
        break;
      case 'divide': {
        const b = Number(getIn(nid, 'b', 1));
        out.set(nid, { out: Math.abs(b) < 1e-12 ? 0 : Number(getIn(nid, 'a', 0)) / b });
        break;
      }
      case 'clamp': {
        const v = Number(getIn(nid, 'value', 0));
        out.set(nid, { out: Math.max(Number(p.min ?? 0), Math.min(Number(p.max ?? 1), v)) });
        break;
      }
      case 'normalize': {
        const v = Number(getIn(nid, 'value', 0));
        const lo = Number(p.in_min ?? 0);
        const hi = Number(p.in_max ?? 100);
        out.set(nid, { out: hi === lo ? 0 : Math.max(0, Math.min(1, (v - lo) / (hi - lo))) });
        break;
      }
      case 'linear':
        out.set(nid, { out: Number(p.slope ?? 1) * Number(getIn(nid, 'x', 0)) + Number(p.intercept ?? 0) });
        break;
      case 'sine':
        out.set(nid, { out: Number(p.amplitude ?? 1) * Math.sin(2 * Math.PI * Number(p.frequency ?? 0.1) * Number(getIn(nid, 'x', 0)) + Number(p.phase ?? 0)) });
        break;
      case 'smoothstep': {
        const x = Number(getIn(nid, 'x', 0));
        const e0 = Number(p.edge0 ?? 0);
        const e1 = Number(p.edge1 ?? 1);
        const t = e1 === e0 ? 0 : Math.max(0, Math.min(1, (x - e0) / (e1 - e0)));
        out.set(nid, { out: t * t * (3 - 2 * t) });
        break;
      }
      case 'curve': {
        const x = Number(getIn(nid, 'x', 0));
        const pts = (Array.isArray(p.points) ? p.points : [[0, 1], [120, 1]]) as [number, number][];
        const sorted = pts.slice().sort((a, b) => a[0] - b[0]);
        let y = sorted[0]?.[1] ?? 1;
        if (x >= (sorted[sorted.length - 1]?.[0] ?? 0)) y = sorted[sorted.length - 1]?.[1] ?? 1;
        else {
          for (let i = 0; i < sorted.length - 1; i += 1) {
            if (x >= sorted[i][0] && x <= sorted[i + 1][0]) {
              const span = sorted[i + 1][0] - sorted[i][0];
              y = span === 0 ? sorted[i + 1][1] : sorted[i][1] + ((x - sorted[i][0]) / span) * (sorted[i + 1][1] - sorted[i][1]);
              break;
            }
          }
        }
        out.set(nid, { out: y });
        break;
      }
      case 'threshold':
        out.set(nid, { out: Number(getIn(nid, 'value', 0)) >= Number(p.threshold ?? 0.8) });
        break;
      case 'compare': {
        const a = Number(getIn(nid, 'a', 0));
        const b = Number(getIn(nid, 'b', 0));
        const op = String(p.op ?? 'gt');
        out.set(nid, { out: op === 'lt' ? a < b : op === 'lte' ? a <= b : op === 'gte' ? a >= b : op === 'eq' ? Math.abs(a - b) < 1e-9 : a > b });
        break;
      }
      case 'and':
        out.set(nid, { out: Boolean(getIn(nid, 'a', false)) && Boolean(getIn(nid, 'b', false)) });
        break;
      case 'or':
        out.set(nid, { out: Boolean(getIn(nid, 'a', false)) || Boolean(getIn(nid, 'b', false)) });
        break;
      case 'not':
        out.set(nid, { out: !Boolean(getIn(nid, 'a', false)) });
        break;
      case 'conditional':
        out.set(nid, { out: Boolean(getIn(nid, 'cond', false)) ? Number(getIn(nid, 'if_true', 1)) : Number(getIn(nid, 'if_false', 0)) });
        break;
      case 'simulation_time':
        out.set(nid, { out: simTimeSec });
        break;
      case 'time_window': {
        const active = simTimeSec >= Number(p.start_sec ?? 15) && simTimeSec <= Number(p.end_sec ?? 75);
        out.set(nid, { active, value: active ? Number(p.inside_value ?? 1) : Number(p.outside_value ?? 0) });
        break;
      }
      case 'periodic_signal':
        out.set(nid, { out: Number(p.bias ?? 0) + Number(p.amplitude ?? 1) * Math.sin((2 * Math.PI * simTimeSec) / Math.max(1, Number(p.period_sec ?? 30))) });
        break;
      case 'noise_source': {
        const s = sampleNoiseSeriesLocal(
          {
            kind: (p.kind as NoiseKind) || 'gaussian',
            mode: 'temporal',
            amplitude: Number(p.amplitude ?? 10),
            frequency: Number(p.frequency ?? 0.2),
            seed: Number(p.seed ?? seed),
            bias: Number(p.bias ?? 0),
            scale: 1,
            persistence: 0.6,
            correlation: 0,
          },
          Math.max(1, Math.round(simTimeSec) + 1),
          nid
        );
        out.set(nid, { out: s[s.length - 1] ?? 0 });
        break;
      }
      case 'normal_distribution': {
        const rng = new DeterministicPrngTs(hashSeed(seed, `${nid}_${Math.round(simTimeSec)}`));
        out.set(nid, { out: rng.normal(Number(p.mean ?? 0), Number(p.std ?? 1)) });
        break;
      }
      case 'poisson_distribution': {
        const rng = new DeterministicPrngTs(hashSeed(seed, `${nid}_${Math.round(simTimeSec)}`));
        out.set(nid, { out: rng.poisson(Number(p.lambda ?? 10)) });
        break;
      }
      case 'request_rate':
        out.set(nid, { out: componentMetrics[String(p.component_id ?? '')]?.incoming_rps ?? 0 });
        break;
      case 'resource_utilization':
        out.set(nid, { out: componentMetrics[String(p.component_id ?? '')]?.cpu_utilization_pct ?? 0 });
        break;
      case 'error_rate':
        out.set(nid, { out: componentMetrics[String(p.component_id ?? '')]?.error_rate_pct ?? 0 });
        break;
      default:
        out.set(nid, { out: 0 });
    }
  }

  const outId = graph.output_node_id ?? validation.topological_order[validation.topological_order.length - 1];
  const nodeOut = outId ? out.get(outId) : undefined;
  const outputValue = nodeOut ? (nodeOut[graph.output_port] ?? Object.values(nodeOut)[0] ?? null) : null;
  return { outputValue, validation };
}

export function buildRetryStormModelLocal(params: RetryStormParams = DEFAULT_RETRY_STORM_PARAMS): InfraModel {
  return {
    schema_version: '0.1',
    components: [
      {
        id: 'lb_1',
        component_uid: 'uid-lb-1',
        name: 'Edge Load Balancer',
        type_key: 'load_balancer',
        type_version: 1,
        parent_id: null,
        properties: {
          layer: 'network',
          exposed_public: true,
          max_rps: Math.max(500, params.base_rps * 5),
          queue_limit: Math.max(200, params.queue_limit * 2),
          base_latency_ms: 4,
          timeout_sec: params.timeout_sec,
          cpu_cores: 4,
          memory_gb: 8,
        },
        layout: { x: 80, y: 180 },
      },
      {
        id: 'app_1',
        component_uid: 'uid-app-1',
        name: 'App Instance 1',
        type_key: 'app_service',
        type_version: 1,
        parent_id: null,
        properties: {
          layer: 'application',
          max_rps: params.app_capacity_rps,
          queue_limit: params.queue_limit,
          base_latency_ms: 22,
          timeout_sec: params.timeout_sec,
          cpu_cores: 4,
          memory_gb: 8,
          failure_domain: 'az-a',
        },
        layout: { x: 360, y: 80 },
      },
      {
        id: 'app_2',
        component_uid: 'uid-app-2',
        name: 'App Instance 2',
        type_key: 'app_service',
        type_version: 1,
        parent_id: null,
        properties: {
          layer: 'application',
          max_rps: params.app_capacity_rps,
          queue_limit: params.queue_limit,
          base_latency_ms: 22,
          timeout_sec: params.timeout_sec,
          cpu_cores: 4,
          memory_gb: 8,
          failure_domain: 'az-b',
        },
        layout: { x: 360, y: 280 },
      },
      {
        id: 'db_1',
        component_uid: 'uid-db-1',
        name: 'Primary Database',
        type_key: 'postgresql',
        type_version: 1,
        parent_id: null,
        properties: {
          layer: 'data',
          max_rps: params.db_capacity_rps,
          queue_limit: Math.max(250, params.queue_limit * 2),
          base_latency_ms: 12,
          timeout_sec: Math.max(2.5, params.timeout_sec),
          cpu_cores: 8,
          memory_gb: 32,
          backup_enabled: true,
        },
        layout: { x: 660, y: 180 },
      },
    ],
    relationships: [
      { id: 'rel_lb_app1', relationship_uid: 'ruid-1', source: 'lb_1', target: 'app_1', type_key: 'ROUTES_TO', properties: {} },
      { id: 'rel_lb_app2', relationship_uid: 'ruid-2', source: 'lb_1', target: 'app_2', type_key: 'ROUTES_TO', properties: {} },
      { id: 'rel_app1_db', relationship_uid: 'ruid-3', source: 'app_1', target: 'db_1', type_key: 'READS_WRITES', properties: {} },
      { id: 'rel_app2_db', relationship_uid: 'ruid-4', source: 'app_2', target: 'db_1', type_key: 'READS_WRITES', properties: {} },
      { id: 'rel_app_ha', relationship_uid: 'ruid-5', source: 'app_1', target: 'app_2', type_key: 'FAILOVER_TO', properties: {} },
    ],
  };
}

export function previewSculptLocal(model: InfraModel, req: SculptOperationRequest): SculptPreviewResult {
  const meta = SCULPT_TOOLS_META.find((t) => t.tool === req.tool);
  if (!meta?.implemented) {
    return {
      tool: req.tool,
      implemented: false,
      selection_mode: req.brush.selection_mode,
      affected_components: [],
      affected_relationship_ids: [],
      excluded_masked_ids: [],
      modifier_preview: null,
      warnings: [`Narzędzie '${req.tool}' jest zaplanowane w P2 (niedostępne w PoC).`],
    };
  }

  const byId = new Map(model.components.map((c) => [c.id, c]));
  const maskedSet = new Set(req.existing_masked_ids);
  const cand = new Map<string, number>();
  const mode = req.brush.selection_mode;

  if (mode === 'explicit_selection') {
    for (const id of req.explicit_component_ids) if (byId.has(id)) cand.set(id, 0);
    if (cand.size === 0 && req.anchor_component_id && byId.has(req.anchor_component_id)) {
      cand.set(req.anchor_component_id, 0);
    }
  } else if (mode === 'spatial_distance') {
    const anchor = req.anchor_component_id ? byId.get(req.anchor_component_id) : undefined;
    const ax = req.anchor_position?.[0] ?? anchor?.layout.x ?? 0;
    const ay = req.anchor_position?.[1] ?? anchor?.layout.y ?? 0;
    for (const c of model.components) {
      const d = Math.hypot((c.layout?.x ?? 0) - ax, (c.layout?.y ?? 0) - ay);
      if (d <= req.brush.radius) cand.set(c.id, d);
    }
  } else if (mode === 'graph_distance') {
    const adj = new Map<string, string[]>();
    for (const r of model.relationships) {
      adj.set(r.source, [...(adj.get(r.source) ?? []), r.target]);
      adj.set(r.target, [...(adj.get(r.target) ?? []), r.source]);
    }
    const startId = req.anchor_component_id ?? req.explicit_component_ids[0];
    if (startId && byId.has(startId)) {
      const q: Array<[string, number]> = [[startId, 0]];
      cand.set(startId, 0);
      while (q.length > 0) {
        const [cur, d] = q.shift()!;
        if (d >= req.brush.max_hops) continue;
        for (const nxt of (adj.get(cur) ?? []).sort()) {
          if (!cand.has(nxt)) {
            cand.set(nxt, d + 1);
            q.push([nxt, d + 1]);
          }
        }
      }
    }
  } else if (mode === 'component_hierarchy') {
    const startId = req.anchor_component_id ?? req.explicit_component_ids[0];
    if (startId && byId.has(startId)) {
      const q: Array<[string, number]> = [[startId, 0]];
      cand.set(startId, 0);
      while (q.length > 0) {
        const [cur, depth] = q.shift()!;
        for (const c of model.components) {
          if (c.parent_id === cur && !cand.has(c.id)) {
            cand.set(c.id, depth + 1);
            q.push([c.id, depth + 1]);
          }
        }
      }
    }
  } else if (mode === 'failure_domain') {
    const anchor = req.anchor_component_id ? byId.get(req.anchor_component_id) : undefined;
    const fd = anchor?.properties?.failure_domain;
    if (anchor) cand.set(anchor.id, 0);
    if (fd) {
      for (const c of model.components) {
        if (c.properties?.failure_domain === fd && !cand.has(c.id)) cand.set(c.id, 0.5);
      }
    }
  } else if (mode === 'group_or_layer') {
    const anchor = req.anchor_component_id ? byId.get(req.anchor_component_id) : undefined;
    const targetLayers = new Set(
      req.brush.target_layers.length > 0
        ? req.brush.target_layers
        : anchor?.properties?.layer
          ? [String(anchor.properties.layer)]
          : []
    );
    for (const c of model.components) {
      if (targetLayers.has(String(c.properties?.layer ?? ''))) cand.set(c.id, 0);
    }
  }

  const denom = mode === 'spatial_distance' ? Math.max(1, req.brush.radius) : Math.max(1, req.brush.max_hops);
  const affected: SculptPreviewResult['affected_components'] = [];
  const excludedMasked: string[] = [];

  for (const [cid, dist] of Array.from(cand.entries()).sort((a, b) => a[0].localeCompare(b[0]))) {
    const c = byId.get(cid);
    if (!c) continue;
    if (maskedSet.has(cid) && req.tool !== 'mask' && req.tool !== 'heal') {
      excludedMasked.push(cid);
      continue;
    }
    const norm = Math.max(0, Math.min(1, dist / denom));
    const weight =
      req.brush.falloff === 'constant'
        ? 1
        : req.brush.falloff === 'linear'
          ? 1 - norm
          : req.brush.falloff === 'gaussian'
            ? Math.exp(-3 * norm * norm)
            : (1 - norm) * (1 - norm) * (3 - 2 * (1 - norm));
    affected.push({
      component_id: cid,
      name: c.name,
      distance: Math.round(dist * 100) / 100,
      weight: Math.round(weight * 1000) / 1000,
      effective_strength: Math.round(req.brush.strength * weight * 1000) / 1000,
    });
  }

  const affSet = new Set(affected.map((a) => a.component_id));
  let affectedRels: string[] = [];
  if (req.tool === 'cut') {
    affectedRels =
      req.explicit_relationship_ids.length > 0
        ? req.explicit_relationship_ids.slice()
        : model.relationships
            .filter((r) => (affSet.has(r.source) || affSet.has(r.target)) && !maskedSet.has(r.source) && !maskedSet.has(r.target))
            .map((r) => r.id);
  } else if (req.tool === 'collapse') {
    affectedRels = model.relationships
      .filter((r) => (r.type_key === 'FAILOVER_TO' || r.type_key === 'REPLICATES_TO') && (affSet.has(r.source) || affSet.has(r.target)))
      .map((r) => r.id);
  } else if (req.tool === 'fracture') {
    affectedRels = model.relationships.filter((r) => affSet.has(r.source) !== affSet.has(r.target)).map((r) => r.id);
  }

  const modifierPreview: ModifierStackItem = {
    id: `mod_sculpt_${req.tool}_${Date.now() % 100000}`,
    order: 100,
    enabled: true,
    name: `Sculpt: ${req.tool} (${affected.length} węzłów, ${affectedRels.length} relacji)`,
    modifier_type: 'sculpt_operation',
    params: {
      tool: req.tool,
      strength: req.brush.strength,
      falloff: req.brush.falloff,
      weights: Object.fromEntries(affected.map((a) => [a.component_id, a.effective_strength])),
    },
    scope: {
      component_ids: affected.map((a) => a.component_id),
      relationship_ids: affectedRels,
      layers: req.brush.target_layers,
      component_types: req.brush.target_component_types,
      selection_mode: mode,
    },
    time_window:
      req.brush.start_sec > 0 || req.brush.duration_sec
        ? {
            start_sec: req.brush.start_sec,
            end_sec: req.brush.duration_sec ? req.brush.start_sec + req.brush.duration_sec : null,
          }
        : null,
    priority: req.tool === 'heal' ? 200 : 150,
    conflict_policy: 'priority_wins',
  };

  return {
    tool: req.tool,
    implemented: true,
    selection_mode: mode,
    affected_components: affected,
    affected_relationship_ids: affectedRels,
    excluded_masked_ids: excludedMasked,
    modifier_preview: modifierPreview,
    warnings: [],
  };
}

/** Local deterministic simulation mirror (matching backend queueing & conservation equations). */
export function runPlaygroundSimulationLocal(req: PlaygroundSimulationRequest): PlaygroundSimulationResult {
  const t0 = typeof performance !== 'undefined' ? performance.now() : Date.now();
  const baseSig = computeDomainSignature(req.model);
  const compIds = req.model.components.map((c) => c.id).sort();
  const byId = new Map(req.model.components.map((c) => [c.id, c]));
  const enabledMods = req.modifiers.filter((m) => m.enabled).sort((a, b) => a.order - b.order);

  const maskedIds = new Set<string>();
  const deactivatedRels = new Set<string>();
  const failedAtStart = new Set<string>();
  const capMult = new Map<string, number>(compIds.map((id) => [id, 1]));
  const latAdd = new Map<string, number>(compIds.map((id) => [id, 0]));
  const errBias = new Map<string, number>(compIds.map((id) => [id, 0]));
  const timedEvents: Array<{ timeSec: number; kind: string; target: string; payload: Record<string, unknown> }> = [];

  for (const mod of enabledMods) {
    const startSec = mod.time_window?.start_sec ?? 0;
    const endSec = mod.time_window?.end_sec ?? null;
    if (mod.modifier_type === 'sculpt_operation') {
      const tool = String(mod.params.tool ?? '');
      const str = Number(mod.params.strength ?? 0.7);
      if (tool === 'mask') mod.scope.component_ids.forEach((id) => maskedIds.add(id));
      else if (tool === 'cut' || tool === 'collapse' || tool === 'fracture') {
        mod.scope.relationship_ids.forEach((rid) => deactivatedRels.add(rid));
      } else if (tool === 'failure_brush') {
        for (const cid of mod.scope.component_ids) {
          if (maskedIds.has(cid)) continue;
          if (startSec <= 0 && endSec === null) failedAtStart.add(cid);
          else {
            timedEvents.push({ timeSec: startSec, kind: 'failure', target: cid, payload: {} });
            if (endSec !== null) timedEvents.push({ timeSec: endSec, kind: 'recovery', target: cid, payload: {} });
          }
        }
      } else if (tool === 'degrade') {
        for (const cid of mod.scope.component_ids) {
          if (maskedIds.has(cid)) continue;
          capMult.set(cid, (capMult.get(cid) ?? 1) * Math.max(0.15, 1 - 0.65 * str));
          latAdd.set(cid, (latAdd.get(cid) ?? 0) + 120 * str);
          errBias.set(cid, Math.min(1, (errBias.get(cid) ?? 0) + 0.15 * str));
        }
      } else if (tool === 'inflate') {
        for (const cid of mod.scope.component_ids) {
          if (!maskedIds.has(cid)) capMult.set(cid, (capMult.get(cid) ?? 1) * (1 + 0.75 * str));
        }
      } else if (tool === 'deflate') {
        for (const cid of mod.scope.component_ids) {
          if (!maskedIds.has(cid)) capMult.set(cid, Math.max(0.1, (capMult.get(cid) ?? 1) * (1 - 0.5 * str)));
        }
      } else if (tool === 'heal') {
        for (const cid of mod.scope.component_ids) {
          failedAtStart.delete(cid);
          capMult.set(cid, 1);
          latAdd.set(cid, 0);
          errBias.set(cid, 0);
        }
        mod.scope.relationship_ids.forEach((rid) => deactivatedRels.delete(rid));
      }
    } else if (mod.modifier_type === 'component_failure') {
      for (const cid of mod.scope.component_ids) {
        if (maskedIds.has(cid)) continue;
        if (startSec <= 0 && endSec === null) failedAtStart.add(cid);
        else {
          timedEvents.push({ timeSec: startSec, kind: 'failure', target: cid, payload: {} });
          if (endSec !== null) timedEvents.push({ timeSec: endSec, kind: 'recovery', target: cid, payload: {} });
        }
      }
    } else if (mod.modifier_type === 'recovery_event') {
      for (const cid of mod.scope.component_ids) {
        if (startSec <= 0) failedAtStart.delete(cid);
        else timedEvents.push({ timeSec: startSec, kind: 'recovery', target: cid, payload: {} });
      }
    } else if (mod.modifier_type === 'noise_injection') {
      timedEvents.push({ timeSec: startSec, kind: 'noise', target: '__global__', payload: { noise: mod.params.noise ?? mod.params, endSec } });
    }
  }
  timedEvents.sort((a, b) => a.timeSec - b.timeSec);

  const actor: ActorProfile = req.actors[0] ?? {
    id: 'end_users',
    name: 'End Users',
    role: 'end_user',
    granularity: 'cohort',
    population_size: 1000,
    base_request_rate_rps: 100,
    activity_distribution: 'poisson',
    allowed_actions: ['http_get'],
    target_component_ids: [],
    constraints: {},
    patience_sec: 15,
    retry_probability: 0.6,
    wait_probability: 0.25,
    abandon_probability: 0.15,
    interaction_mechanism: 'http_retry',
    retry_policy: {
      strategy: 'fixed_interval',
      base_delay_sec: 1,
      max_delay_sec: 16,
      jitter_ratio: 0,
      max_retries: 8,
      retry_multiplier: 2,
      timeout_sec: 2,
    },
    error_reaction: 'retry_policy',
    enabled: true,
  };

  const demandRng = new DeterministicPrngTs(hashSeed(req.seed, `demand_${actor.id}`));
  const retryRng = new DeterministicPrngTs(hashSeed(req.seed, `retry_${actor.id}`));
  const retrySched = new Map<number, Map<number, number>>();
  const waitSched = new Map<number, number>();
  const queues = new Map<string, Array<[number, number, number]>>(compIds.map((id) => [id, []]));
  const qLen = new Map<string, number>(compIds.map((id) => [id, 0]));
  const failed = new Set<string>(failedAtStart);

  const activeNoiseSpecs: Array<{ spec: NoiseGeneratorSpec; series: number[]; endSec: number | null }> = [];
  const baseRouterIds = new Set(
    req.model.relationships.filter((r) => r.type_key === 'ROUTES_TO').map((r) => r.source)
  );
  for (const c of req.model.components) {
    if (['load_balancer', 'nginx', 'haproxy', 'api_gateway'].includes(c.type_key)) baseRouterIds.add(c.id);
  }

  const dt = Math.max(0.25, req.dt_sec);
  const ticks = Math.ceil(req.duration_sec / dt);
  const frames: SimulationTickFrame[] = [];
  let cumOrig = 0;
  let cumRet = 0;
  let cumDone = 0;
  let cumFail = 0;
  let cumAbandon = 0;
  let peakQ = 0;
  let peakRetRps = 0;
  let peakErr = 0;
  let peakUtil = 0;
  let peakAff = 0;
  let lastFailEnd: number | null = null;
  let recoveredAt: number | null = null;
  let evIdx = 0;
  let eventsProcessed = 0;
  const allLats: number[] = [];
  const allP95: number[] = [];
  const allTput: number[] = [];

  for (let tick = 0; tick < ticks; tick += 1) {
    const timeSec = Math.round(tick * dt * 100) / 100;
    const tickEvents: string[] = [];
    while (evIdx < timedEvents.length && timedEvents[evIdx].timeSec <= timeSec + 1e-6) {
      const ev = timedEvents[evIdx++];
      eventsProcessed += 1;
      tickEvents.push(`${ev.kind}:${ev.target}`);
      if (ev.kind === 'failure') failed.add(ev.target);
      else if (ev.kind === 'recovery') {
        if (failed.has(ev.target)) {
          lastFailEnd = timeSec;
          recoveredAt = null;
        }
        failed.delete(ev.target);
      } else if (ev.kind === 'noise' && ev.payload.noise) {
        const sp = ev.payload.noise as NoiseGeneratorSpec;
        activeNoiseSpecs.push({
          spec: sp,
          series: sampleNoiseSeriesLocal(sp, ticks + 2, 'global_traffic'),
          endSec: (ev.payload.endSec as number | null) ?? null,
        });
      }
    }

    let noiseDelta = 0;
    for (const an of activeNoiseSpecs) {
      if (an.endSec === null || timeSec < an.endSec) noiseDelta += an.series[tick] ?? 0;
    }

    const origN = actor.enabled ? demandRng.poisson(Math.max(0, (actor.base_request_rate_rps + noiseDelta) * dt)) : 0;
    const dueMap = retrySched.get(tick) ?? new Map<number, number>();
    retrySched.delete(tick);
    const waitDue = waitSched.get(tick) ?? 0;
    waitSched.delete(tick);
    if (waitDue > 0) dueMap.set(1, (dueMap.get(1) ?? 0) + waitDue);
    let retN = 0;
    for (const c of dueMap.values()) retN += c;

    cumOrig += origN;
    cumRet += retN;

    const activeEdges = req.model.relationships.filter((r) => !deactivatedRels.has(r.id));
    const routeEdges = new Map<string, typeof activeEdges>();
    const dsEdges = new Map<string, typeof activeEdges>();
    const dbIds = new Set<string>();
    for (const e of activeEdges) {
      if (e.type_key === 'ROUTES_TO') routeEdges.set(e.source, [...(routeEdges.get(e.source) ?? []), e]);
      else if (['READS_WRITES', 'READS_FROM', 'WRITES_TO', 'CALLS_API', 'CONNECTS_TO', 'REQUIRES'].includes(e.type_key)) {
        dsEdges.set(e.source, [...(dsEdges.get(e.source) ?? []), e]);
        dbIds.add(e.target);
      }
    }

    const ingress = compIds.filter((id) => baseRouterIds.has(id) || routeEdges.has(id) || Boolean(byId.get(id)?.properties?.exposed_public));
    const ingressIds = ingress.length > 0 ? ingress : compIds.slice(0, 1);
    const compIn = new Map<string, number>(compIds.map((id) => [id, 0]));
    const compDone = new Map<string, number>(compIds.map((id) => [id, 0]));
    const compFail = new Map<string, number>(compIds.map((id) => [id, 0]));
    const compLat = new Map<string, number>(compIds.map((id) => [id, Number(byId.get(id)?.properties?.base_latency_ms ?? 20) + (latAdd.get(id) ?? 0)]));
    const compP95 = new Map<string, number>(compIds.map((id) => [id, (compLat.get(id) ?? 20) * 1.2]));
    const failedByAttempt = new Map<number, number>();
    let tickDone = 0;
    let tickFail = 0;

    const failBatch = (att: number, cnt: number, cid: string) => {
      if (cnt <= 0) return;
      compFail.set(cid, (compFail.get(cid) ?? 0) + cnt);
      tickFail += cnt;
      failedByAttempt.set(att, (failedByAttempt.get(att) ?? 0) + cnt);
    };

    // Fail already-queued requests on failed nodes
    for (const cid of compIds) {
      if (failed.has(cid) && (qLen.get(cid) ?? 0) > 0) {
        const q = queues.get(cid)!;
        while (q.length > 0) {
          const [att, , cnt] = q.shift()!;
          qLen.set(cid, (qLen.get(cid) ?? 0) - cnt);
          failBatch(att, cnt, cid);
        }
      }
    }

    const batches: Array<[number, number]> = [];
    if (origN > 0) batches.push([0, origN]);
    for (const [att, cnt] of Array.from(dueMap.entries()).sort((a, b) => a[0] - b[0])) {
      if (cnt > 0) batches.push([att, cnt]);
    }

    const edgeOk = new Map<string, number>();
    const edgeRet = new Map<string, number>();
    const edgeErr = new Map<string, number>();

    for (const [att, cnt] of batches) {
      const ingId = ingressIds[0];
      compIn.set(ingId, (compIn.get(ingId) ?? 0) + cnt);
      if (failed.has(ingId)) {
        failBatch(att, cnt, ingId);
        continue;
      }
      const rEdges = routeEdges.get(ingId) ?? [];
      if (rEdges.length === 0) {
        if (baseRouterIds.has(ingId)) {
          failBatch(att, cnt, ingId);
          continue;
        }
        queues.get(ingId)!.push([att, tick, cnt]);
        qLen.set(ingId, (qLen.get(ingId) ?? 0) + cnt);
        continue;
      }
      const healthy = rEdges.filter((e) => !failed.has(e.target));
      if (healthy.length === 0) {
        failBatch(att, cnt, ingId);
        continue;
      }
      compDone.set(ingId, (compDone.get(ingId) ?? 0) + cnt);
      let rem = cnt;
      healthy.forEach((e, idx) => {
        const share = idx === healthy.length - 1 ? rem : Math.floor(cnt / healthy.length);
        rem -= share;
        if (share <= 0) return;
        compIn.set(e.target, (compIn.get(e.target) ?? 0) + share);
        if (att === 0) edgeOk.set(e.id, (edgeOk.get(e.id) ?? 0) + share);
        else edgeRet.set(e.id, (edgeRet.get(e.id) ?? 0) + share);
        const qlim = Number(byId.get(e.target)?.properties?.queue_limit ?? 150);
        const space = Math.max(0, qlim - (qLen.get(e.target) ?? 0));
        const enq = Math.min(share, space);
        const ovf = share - enq;
        if (enq > 0) {
          queues.get(e.target)!.push([att, tick, enq]);
          qLen.set(e.target, (qLen.get(e.target) ?? 0) + enq);
        }
        if (ovf > 0) {
          failBatch(att, ovf, e.target);
          edgeErr.set(e.id, (edgeErr.get(e.id) ?? 0) + ovf);
        }
      });
    }

    const svcIds = compIds.filter((id) => !dbIds.has(id) && (!ingressIds.includes(id) || (routeEdges.get(id)?.length ?? 0) === 0));
    for (const cid of svcIds) {
      if (failed.has(cid)) continue;
      const cap = Math.max(1, Number(byId.get(cid)?.properties?.max_rps ?? 75) * (capMult.get(cid) ?? 1));
      const qlim = Number(byId.get(cid)?.properties?.queue_limit ?? 150);
      const tSec = Number(byId.get(cid)?.properties?.timeout_sec ?? 2);
      const tTicks = Math.max(1, Math.ceil(tSec / dt));
      const q = queues.get(cid)!;
      const kept: Array<[number, number, number]> = [];
      for (const item of q) {
        if (tick - item[1] >= tTicks) {
          qLen.set(cid, (qLen.get(cid) ?? 0) - item[2]);
          failBatch(item[0], item[2], cid);
        } else kept.push(item);
      }
      queues.set(cid, kept);
      let remCap = Math.max(1, Math.round(cap * dt));
      const served: Array<[number, number]> = [];
      while (remCap > 0 && kept.length > 0) {
        const take = Math.min(remCap, kept[0][2]);
        served.push([kept[0][0], take]);
        kept[0][2] -= take;
        qLen.set(cid, (qLen.get(cid) ?? 0) - take);
        remCap -= take;
        if (kept[0][2] <= 0) kept.shift();
      }
      const qAfter = qLen.get(cid) ?? 0;
      const lat = Number(byId.get(cid)?.properties?.base_latency_ms ?? 22) + (latAdd.get(cid) ?? 0) + (qAfter / cap) * 1000;
      compLat.set(cid, Math.round(lat * 100) / 100);
      compP95.set(cid, Math.round(lat * (1.25 + 0.65 * Math.min(1, qAfter / Math.max(1, qlim))) * 100) / 100);
      let ep = errBias.get(cid) ?? 0;
      if (lat > tSec * 1000) ep = Math.min(0.95, Math.max(ep, (lat - tSec * 1000) / Math.max(200, tSec * 1000)));
      const dEdges = dsEdges.get(cid) ?? [];
      for (const [att, c] of served) {
        const nErr = ep > 0 ? Math.round(c * ep) : 0;
        const nOk = c - nErr;
        if (nErr > 0) failBatch(att, nErr, cid);
        if (nOk <= 0) continue;
        compDone.set(cid, (compDone.get(cid) ?? 0) + nOk);
        if (dEdges.length === 0) tickDone += nOk;
        else {
          const hDb = dEdges.find((e) => !failed.has(e.target));
          if (!hDb) failBatch(att, nOk, cid);
          else {
            compIn.set(hDb.target, (compIn.get(hDb.target) ?? 0) + nOk);
            edgeOk.set(hDb.id, (edgeOk.get(hDb.id) ?? 0) + nOk);
            compDone.set(hDb.target, (compDone.get(hDb.target) ?? 0) + nOk);
            tickDone += nOk;
          }
        }
      }
    }

    // Retry scheduling with exact conservation
    let tickAbandon = 0;
    const pol: RetryPolicySpec = actor.retry_policy;
    for (const [att, nFail] of failedByAttempt.entries()) {
      const nextAtt = att + 1;
      const canRetry = pol.strategy !== 'none' && actor.interaction_mechanism !== 'icmp_monitoring' && nextAtt <= pol.max_retries;
      if (!canRetry) {
        tickAbandon += nFail;
        continue;
      }
      const nRet = Math.round(nFail * actor.retry_probability);
      const nWait = att === 0 ? Math.min(nFail - nRet, Math.round(nFail * actor.wait_probability)) : 0;
      tickAbandon += nFail - nRet - nWait;
      if (nRet > 0) {
        const rawD =
          pol.strategy === 'exponential_backoff'
            ? pol.base_delay_sec * Math.pow(pol.retry_multiplier || 2, Math.max(0, nextAtt - 1))
            : pol.strategy === 'linear_backoff'
              ? pol.base_delay_sec * nextAtt
              : pol.base_delay_sec;
        const capped = Math.min(pol.max_delay_sec, rawD);
        const delayTicks = Math.max(1, Math.round((pol.jitter_ratio > 0 ? capped * retryRng.uniform(1 - pol.jitter_ratio, 1 + pol.jitter_ratio) : capped) / dt));
        const due = tick + delayTicks;
        const bm = retrySched.get(due) ?? new Map<number, number>();
        bm.set(nextAtt, (bm.get(nextAtt) ?? 0) + nRet);
        retrySched.set(due, bm);
      }
      if (nWait > 0) {
        const dueW = tick + Math.max(2, Math.round(Math.min(actor.patience_sec * 0.4, 8) / dt));
        waitSched.set(dueW, (waitSched.get(dueW) ?? 0) + nWait);
      }
    }

    cumDone += tickDone;
    cumFail += tickFail;
    cumAbandon += tickAbandon;

    let totalQ = 0;
    for (const v of qLen.values()) totalQ += v;
    let pendingRet = 0;
    for (const m of retrySched.values()) for (const c of m.values()) pendingRet += c;
    for (const c of waitSched.values()) pendingRet += c;

    const compSnaps: Record<string, ComponentTickSnapshot> = {};
    const svcUtils: number[] = [];
    for (const cid of compIds) {
      const node = byId.get(cid)!;
      const isF = failed.has(cid);
      const cap = isF ? 0 : Math.max(1, Number(node.properties?.max_rps ?? 75) * (capMult.get(cid) ?? 1));
      const inR = Math.round(((compIn.get(cid) ?? 0) / dt) * 100) / 100;
      const dnR = Math.round(((compDone.get(cid) ?? 0) / dt) * 100) / 100;
      const flR = Math.round(((compFail.get(cid) ?? 0) / dt) * 100) / 100;
      const errPct = (compDone.get(cid) ?? 0) + (compFail.get(cid) ?? 0) > 0
        ? Math.round(((compFail.get(cid) ?? 0) / ((compDone.get(cid) ?? 0) + (compFail.get(cid) ?? 0))) * 10000) / 100
        : isF ? 100 : 0;
      const loadR = isF ? 0 : Math.min(1, ((compDone.get(cid) ?? 0) + (qLen.get(cid) ?? 0) * 0.5) / Math.max(1, cap * dt));
      const cpu = isF ? 0 : Math.round((10 + 90 * loadR) * 100) / 100;
      const mem = isF ? 0 : Math.round((22 + 48 * loadR + 30 * Math.min(1, (qLen.get(cid) ?? 0) / Math.max(1, Number(node.properties?.queue_limit ?? 150)))) * 100) / 100;
      const net = isF ? 0 : Math.round(Math.min(100, (inR / Math.max(1, cap * 1.2)) * 100) * 100) / 100;
      if (!isF && svcIds.includes(cid)) svcUtils.push(cpu);
      const healthyApps = svcIds.filter((s) => !failed.has(s)).length;
      const spofVal = isF || cid === 'lb_1' || cid === 'db_1' || healthyApps <= 1 ? 100 : 0;
      const blastVal = cid === 'lb_1' || cid === 'db_1' ? 100 : healthyApps <= 1 ? 75 : 25;
      const avail = isF ? 'unavailable' : errPct >= 10 || cpu >= 92 ? 'degraded' : lastFailEnd !== null && timeSec - lastFailEnd <= 5 ? 'recovering' : 'operational';
      const mv = (v: number, unit: string): HeatmapMetricValue => ({ presence: v === 0 ? 'zero' : 'value', value: v, unit });
      const na = (unit: string): HeatmapMetricValue => ({ presence: 'not_applicable', value: null, unit });
      const exposed = node.properties?.exposed_public;
      compSnaps[cid] = {
        component_id: cid,
        availability: avail,
        capacity_rps: Math.round(cap * 100) / 100,
        incoming_rps: inR,
        completed_rps: dnR,
        failed_rps: flR,
        queue_length: qLen.get(cid) ?? 0,
        latency_ms: compLat.get(cid) ?? 0,
        p95_latency_ms: compP95.get(cid) ?? 0,
        error_rate_pct: errPct,
        cpu_utilization_pct: cpu,
        memory_utilization_pct: mem,
        network_utilization_pct: net,
        metrics: {
          cpu_utilization: isF ? na('%') : mv(cpu, '%'),
          memory_utilization: isF ? na('%') : mv(mem, '%'),
          network_utilization: isF ? na('%') : mv(net, '%'),
          request_density: mv(inR, 'rps'),
          latency_ms: isF ? na('ms') : mv(compLat.get(cid) ?? 0, 'ms'),
          error_rate: mv(errPct, '%'),
          failure_propagation: mv(isF ? 100 : Math.min(100, errPct * 1.2), '%'),
          blast_radius: mv(blastVal, '%'),
          spof: mv(spofVal, 'score'),
          attack_exposure: exposed === true ? mv(45, '%') : exposed === false ? mv(5, '%') : na('%'),
          risk: mv(Math.min(100, Math.round(0.4 * spofVal + 0.35 * errPct + 0.25 * blastVal)), '%'),
          recovery_status: mv(avail === 'unavailable' ? 100 : avail === 'recovering' ? 55 : avail === 'degraded' ? 35 : 0, 'score'),
        },
      };
    }

    const edgeFlows: EdgeFlowDescriptor[] = [];
    for (const e of activeEdges) {
      const okR = (edgeOk.get(e.id) ?? 0) / dt;
      const rR = (edgeRet.get(e.id) ?? 0) / dt;
      const eR = (edgeErr.get(e.id) ?? 0) / dt;
      const lat = compLat.get(e.target) ?? 20;
      if (okR > 0) edgeFlows.push({ relationship_id: e.id, source_id: e.source, target_id: e.target, flow_kind: e.type_key === 'ROUTES_TO' ? 'http_request' : 'service_comm', rate_rps: okR, latency_ms: lat, active: true });
      if (rR > 0) edgeFlows.push({ relationship_id: e.id, source_id: e.source, target_id: e.target, flow_kind: 'retry', rate_rps: rR, latency_ms: lat, active: true });
      if (eR > 0) edgeFlows.push({ relationship_id: e.id, source_id: e.source, target_id: e.target, flow_kind: 'error', rate_rps: eR, latency_ms: lat, active: true });
      if (tickEvents.some((ev) => ev === `recovery:${e.target}`)) {
        edgeFlows.push({ relationship_id: e.id, source_id: e.source, target_id: e.target, flow_kind: 'recovery', rate_rps: 15, latency_ms: 10, active: true });
      }
      if (tickAbandon > 0 && e.type_key === 'ROUTES_TO' && !failed.has(e.target)) {
        edgeFlows.push({ relationship_id: e.id, source_id: e.source, target_id: e.target, flow_kind: 'abandoned', rate_rps: tickAbandon / dt, latency_ms: lat, active: true });
      }
    }

    const activeSvcLat = svcIds.filter((s) => !failed.has(s)).map((s) => compLat.get(s) ?? 22);
    const activeSvcP95 = svcIds.filter((s) => !failed.has(s)).map((s) => compP95.get(s) ?? 26);
    const e2eLat = Math.round((4 + 12 + (activeSvcLat.length > 0 ? activeSvcLat.reduce((a, b) => a + b, 0) / activeSvcLat.length : 2000)) * 100) / 100;
    const e2eP95 = Math.round((4 + 12 + (activeSvcP95.length > 0 ? Math.max(...activeSvcP95) : 2000)) * 100) / 100;
    const errPct = Math.round((tickFail / Math.max(1, tickDone + tickFail)) * 10000) / 100;
    const avgUtil = svcUtils.length > 0 ? Math.round((svcUtils.reduce((a, b) => a + b, 0) / svcUtils.length) * 100) / 100 : 0;
    const affActors = Math.min(actor.population_size, Math.round((tickFail + totalQ + pendingRet) / Math.max(0.05, actor.base_request_rate_rps / actor.population_size)));

    if (lastFailEnd !== null && recoveredAt === null && timeSec >= lastFailEnd && errPct < 5 && totalQ <= 15) {
      recoveredAt = Math.round((timeSec - lastFailEnd) * 100) / 100;
    }

    peakQ = Math.max(peakQ, totalQ);
    peakRetRps = Math.max(peakRetRps, retN / dt);
    peakErr = Math.max(peakErr, errPct);
    peakUtil = Math.max(peakUtil, avgUtil);
    peakAff = Math.max(peakAff, affActors);
    allLats.push(e2eLat);
    allP95.push(e2eP95);
    allTput.push(tickDone / dt);

    frames.push({
      tick,
      time_sec: timeSec,
      original_requests: origN,
      retry_requests: retN,
      completed_requests: tickDone,
      failed_requests: tickFail,
      abandoned_requests: tickAbandon,
      pending_requests: totalQ + pendingRet,
      queue_length: totalQ,
      throughput_rps: Math.round((tickDone / dt) * 100) / 100,
      latency_ms: e2eLat,
      p95_latency_ms: e2eP95,
      error_rate_pct: errPct,
      resource_utilization_pct: avgUtil,
      affected_actors: affActors,
      active_events: tickEvents,
      components: compSnaps,
      edge_flows: edgeFlows,
    });
  }

  let finalQ = 0;
  for (const v of qLen.values()) finalQ += v;
  let finalPendingRet = 0;
  for (const m of retrySched.values()) for (const c of m.values()) finalPendingRet += c;
  for (const c of waitSched.values()) finalPendingRet += c;
  const finalPending = finalQ + finalPendingRet;
  const totalAttempts = cumOrig + cumRet;
  const sortedP95 = allP95.slice().sort((a, b) => a - b);
  const p95Overall = sortedP95[Math.min(sortedP95.length - 1, Math.floor(sortedP95.length * 0.95))] ?? 0;

  return {
    scenario_id: req.scenario_id,
    scenario_name: req.scenario_name,
    status: 'COMPLETED',
    seed: req.seed,
    duration_sec: req.duration_sec,
    dt_sec: dt,
    base_domain_signature: baseSig,
    delta: {
      base_domain_signature: baseSig,
      deactivated_relationship_ids: Array.from(deactivatedRels).sort(),
      masked_component_ids: Array.from(maskedIds).sort(),
      initial_failed_component_ids: Array.from(failedAtStart).sort(),
      stack_execution_order: enabledMods.map((m) => m.id),
      chronological_event_order: timedEvents.map((e, i) => `${i}:${e.kind}@${e.timeSec}s`),
      conflicts: [],
    },
    frames,
    summary: {
      total_original_requests: cumOrig,
      total_retry_requests: cumRet,
      total_attempts: totalAttempts,
      total_completed_requests: cumDone,
      total_failed_attempts: cumFail,
      total_abandoned_requests: cumAbandon,
      final_pending_requests: finalPending,
      final_queue_length: finalQ,
      peak_queue_length: peakQ,
      peak_retry_rps: Math.round(peakRetRps * 100) / 100,
      peak_error_rate_pct: peakErr,
      avg_throughput_rps: Math.round((allTput.reduce((a, b) => a + b, 0) / Math.max(1, allTput.length)) * 100) / 100,
      avg_latency_ms: Math.round((allLats.reduce((a, b) => a + b, 0) / Math.max(1, allLats.length)) * 100) / 100,
      p95_latency_ms: Math.round(p95Overall * 100) / 100,
      peak_utilization_pct: peakUtil,
      recovery_time_sec: lastFailEnd === null ? 0 : recoveredAt,
      peak_affected_actors: peakAff,
      request_conservation_ok: cumOrig === cumDone + cumAbandon + finalPending,
      attempt_conservation_ok: totalAttempts === cumDone + cumFail + finalQ,
      execution_wall_ms: Math.round(((typeof performance !== 'undefined' ? performance.now() : Date.now()) - t0) * 1000) / 1000,
      events_processed: eventsProcessed,
    },
  };
}

export function buildRetryStormDefaultModifiers(params: RetryStormParams, includeFailure: boolean): ModifierStackItem[] {
  const mods: ModifierStackItem[] = [
    {
      id: 'mod_disturbance_t15',
      order: 10,
      enabled: true,
      name: `Zaburzenie ruchu (Burst @ T=${params.disturbance_start_sec}s)`,
      modifier_type: 'noise_injection',
      params: {
        noise: {
          kind: 'burst',
          mode: 'temporal',
          amplitude: params.disturbance_amplitude_rps,
          frequency: 0.18,
          persistence: 0.65,
          seed: params.seed,
          bias: 0,
          scale: 1,
          correlation: 0,
        },
      },
      scope: { component_ids: [], relationship_ids: [], layers: [], component_types: [], selection_mode: 'explicit_selection' },
      time_window: { start_sec: params.disturbance_start_sec, end_sec: params.duration_sec },
      priority: 110,
      conflict_policy: 'priority_wins',
    },
  ];
  if (includeFailure) {
    mods.push({
      id: 'mod_app2_failure_t30_t75',
      order: 20,
      enabled: true,
      name: `Awaria App Instance 2 (T=${params.failure_start_sec}s..${params.recovery_sec}s)`,
      modifier_type: 'component_failure',
      params: {},
      scope: { component_ids: ['app_2'], relationship_ids: [], layers: [], component_types: [], selection_mode: 'explicit_selection' },
      time_window: { start_sec: params.failure_start_sec, end_sec: params.recovery_sec },
      priority: 200,
      conflict_policy: 'priority_wins',
    });
  }
  return mods;
}

export function runRetryStormLocal(params: RetryStormParams = DEFAULT_RETRY_STORM_PARAMS): RetryStormComparisonResult {
  const baseModel = buildRetryStormModelLocal(params);
  const makeActor = (pol: RetryPolicySpec): ActorProfile => ({
    id: 'end_users_1000',
    name: `End Users (${params.population_size})`,
    role: 'end_user',
    granularity: params.granularity,
    population_size: params.population_size,
    base_request_rate_rps: params.base_rps,
    activity_distribution: 'poisson',
    allowed_actions: ['http_get', 'http_post'],
    target_component_ids: ['lb_1'],
    constraints: {},
    patience_sec: 15,
    retry_probability: params.retry_probability,
    wait_probability: params.wait_probability,
    abandon_probability: params.abandon_probability,
    interaction_mechanism: 'http_retry',
    retry_policy: pol,
    error_reaction: 'retry_policy',
    enabled: true,
  });

  const fixedPol: RetryPolicySpec = {
    strategy: 'fixed_interval',
    base_delay_sec: params.fixed_retry_delay_sec,
    max_delay_sec: 10,
    jitter_ratio: 0,
    max_retries: params.fixed_max_retries,
    retry_multiplier: 1,
    timeout_sec: params.timeout_sec,
  };
  const expPol: RetryPolicySpec = {
    strategy: 'exponential_backoff',
    base_delay_sec: params.backoff_base_delay_sec,
    max_delay_sec: params.backoff_max_delay_sec,
    jitter_ratio: params.backoff_jitter_ratio,
    max_retries: params.backoff_max_retries,
    retry_multiplier: 2,
    timeout_sec: params.timeout_sec,
  };

  return {
    params,
    base_model: baseModel,
    scenario_a_normal: runPlaygroundSimulationLocal({
      scenario_id: 'retry_storm_a_normal',
      scenario_name: 'A. Normal Operation (No Failure)',
      model: baseModel,
      duration_sec: params.duration_sec,
      dt_sec: 1,
      seed: params.seed,
      actors: [makeActor(fixedPol)],
      modifiers: buildRetryStormDefaultModifiers(params, false),
    }),
    scenario_b_fixed_retry: runPlaygroundSimulationLocal({
      scenario_id: 'retry_storm_b_fixed_retry',
      scenario_name: 'B. Failure + Fixed Interval Retry',
      model: baseModel,
      duration_sec: params.duration_sec,
      dt_sec: 1,
      seed: params.seed,
      actors: [makeActor(fixedPol)],
      modifiers: buildRetryStormDefaultModifiers(params, true),
    }),
    scenario_c_exp_backoff_jitter: runPlaygroundSimulationLocal({
      scenario_id: 'retry_storm_c_exp_backoff_jitter',
      scenario_name: 'C. Failure + Exponential Backoff + Jitter + Retry Limit',
      model: baseModel,
      duration_sec: params.duration_sec,
      dt_sec: 1,
      seed: params.seed,
      actors: [makeActor(expPol)],
      modifiers: buildRetryStormDefaultModifiers(params, true),
    }),
  };
}

/** Pure immutable Undo/Redo stack for non-destructive Modifier Stack editing. */
export interface ModifierHistoryState {
  past: ModifierStackItem[][];
  present: ModifierStackItem[];
  future: ModifierStackItem[][];
}

export function createModifierHistory(initial: ModifierStackItem[]): ModifierHistoryState {
  return { past: [], present: initial, future: [] };
}

export function pushModifierHistory(hist: ModifierHistoryState, next: ModifierStackItem[]): ModifierHistoryState {
  return {
    past: [...hist.past.slice(-49), hist.present],
    present: next,
    future: [],
  };
}

export function undoModifierHistory(hist: ModifierHistoryState): ModifierHistoryState {
  if (hist.past.length === 0) return hist;
  const previous = hist.past[hist.past.length - 1];
  return {
    past: hist.past.slice(0, -1),
    present: previous,
    future: [hist.present, ...hist.future],
  };
}

export function redoModifierHistory(hist: ModifierHistoryState): ModifierHistoryState {
  if (hist.future.length === 0) return hist;
  const [next, ...rest] = hist.future;
  return {
    past: [...hist.past, hist.present],
    present: next,
    future: rest,
  };
}
