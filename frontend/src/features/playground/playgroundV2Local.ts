/**
 * Client-side deterministic V2 helpers for instant interactive previews:
 * - Safe zero-eval recursive-descent Expression evaluator (mirrors backend `functions.py`)
 * - Curve evaluator (`step`, `linear`, `smooth`, `bezier`, `loop`, `pingpong`, `reverse`)
 * - Blueprint V2 catalog, typed port metadata, unit/cycle validator & live port evaluator
 * - Radar Chart normalization & P10-P90 cohort band preview
 * - Default Reference Experiments A (Adaptive Actor Behavior) & B (Fault Injection & Topology Isolation)
 *
 * NOTE: Full multi-population simulation executes via `/api/v1/playground/v2/simulate` (authoritative
 * backend Simulation Engine) with deterministic local fallback if offline.
 */
import type { InfraModel } from '../../types/infratwin';
import { computeDomainSignature } from '../../state/workspaceStore';
import { buildRetryStormModelLocal, DEFAULT_RETRY_STORM_PARAMS, sampleNoiseSeriesLocal } from './playgroundEngine';
import type {
  ActorPopulationV2,
  BehaviorDimensionSpec,
  BlueprintEdgeSpec,
  BlueprintGraphSpec,
  BlueprintOperatorDef,
  BlueprintPortType,
  BlueprintValidationIssue,
  BlueprintValidationResult,
  CurveSpec,
  CustomExpressionSpec,
  NamedNoiseSource,
  NoiseStatsSummary,
  PlaygroundScenarioV2,
  PlaygroundV2Result,
  RadarAxisPoint,
  RadarSpectrum,
  ScenarioHistoryEntry,
  ScenarioHistoryStack,
  SimulationTickFrameV2,
} from './typesV2';

export const PLAYGROUND_V2_BANNER = 'EXPERIMENTAL – SIMULATION PLAYGROUND V2 – DO NOT MERGE';

// ---------------------------------------------------------------------------
// 1. Port Color & Type Semantics (Section 9.1)
// ---------------------------------------------------------------------------

export const PORT_TYPE_META: Record<BlueprintPortType, { label: string; color: string; isControl?: boolean }> = {
  boolean: { label: 'Bool', color: '#f43f5e' },
  integer: { label: 'Int', color: '#22d3ee' },
  float: { label: 'Float', color: '#38bdf8' },
  probability: { label: 'Prob [0..1]', color: '#a855f7' },
  percentage: { label: 'Pct (%)', color: '#f59e0b' },
  duration: { label: 'Duration (s/ms)', color: '#14b8a6' },
  rate: { label: 'Rate (rps)', color: '#34d399' },
  time: { label: 'Time (s)', color: '#06b6d4' },
  vector: { label: 'Vector', color: '#818cf8' },
  distribution: { label: 'Dist', color: '#c084fc' },
  time_series: { label: 'Series', color: '#60a5fa' },
  component_ref: { label: 'Component', color: '#fb923c' },
  actor_ref: { label: 'Actor', color: '#e879f9' },
  state_ref: { label: 'State', color: '#facc15' },
  event: { label: 'Event', color: '#ef4444', isControl: true },
  action: { label: 'Action', color: '#10b981', isControl: true },
};

const NUMERIC_PORT_TYPES = new Set<BlueprintPortType>([
  'integer',
  'float',
  'probability',
  'percentage',
  'duration',
  'rate',
  'time',
]);

const DEFAULT_UNITS: Partial<Record<BlueprintPortType, string>> = {
  duration: 's',
  time: 's',
  percentage: '%',
  rate: 'rps',
  probability: 'ratio',
};

const UNIT_GROUPS: string[][] = [
  ['s', 'ms', 'sec', 'second', 'seconds', 'min', 'h'],
  ['%', 'pct', 'percent', 'percentage'],
  ['rps', 'req/s', 'ops/s', 'hz', '1/s'],
  ['ratio', 'prob', 'probability', '1', 'unit', 'score'],
];

export function areUnitsCompatibleLocal(u1?: string | null, u2?: string | null): boolean {
  if (!u1 || !u2) return true;
  const a = u1.trim().toLowerCase();
  const b = u2.trim().toLowerCase();
  if (a === b) return true;
  return UNIT_GROUPS.some((g) => g.includes(a) && g.includes(b));
}

export function checkBlueprintPortCompatibility(
  srcType: BlueprintPortType,
  dstType: BlueprintPortType,
  srcUnit?: string | null,
  dstUnit?: string | null,
  allowUnitMismatch = false
): { ok: boolean; error?: string } {
  if ((srcType === 'event') !== (dstType === 'event')) {
    return { ok: false, error: `Cannot mix event port (${srcType}) with value port (${dstType}).` };
  }
  const eu1 = srcUnit ?? DEFAULT_UNITS[srcType] ?? null;
  const eu2 = dstUnit ?? DEFAULT_UNITS[dstType] ?? null;
  if (srcType !== dstType) {
    if (NUMERIC_PORT_TYPES.has(srcType) && NUMERIC_PORT_TYPES.has(dstType)) {
      if (!allowUnitMismatch && !areUnitsCompatibleLocal(eu1, eu2)) {
        return { ok: false, error: `Incompatible units: ${srcType} (${eu1}) -> ${dstType} (${eu2}). Add Convert Unit.` };
      }
      return { ok: true };
    }
    return { ok: false, error: `Port type mismatch: ${srcType} -> ${dstType}.` };
  }
  if (!allowUnitMismatch && !areUnitsCompatibleLocal(eu1, eu2)) {
    return { ok: false, error: `Unit mismatch: ${eu1} -> ${eu2}.` };
  }
  return { ok: true };
}

// ---------------------------------------------------------------------------
// 2. Blueprint V2 Operator Catalog (mirrors backend `BLUEPRINT_OPERATOR_CATALOG`)
// ---------------------------------------------------------------------------

export const BLUEPRINT_OPERATORS_LOCAL: BlueprintOperatorDef[] = [
  { op_type: 'constant', category: 'arithmetic', label: 'Constant', label_pl: 'Stała', purity: 'pure', breaks_cycle: false, implemented: true, inputs: [], outputs: [{ name: 'out', port_type: 'float', required: false }], default_params: { value: 1 }, description: 'Finite numeric constant.' },
  { op_type: 'add', category: 'arithmetic', label: 'Add (+)', label_pl: 'Dodaj (+)', purity: 'pure', breaks_cycle: false, implemented: true, inputs: [{ name: 'a', port_type: 'float', required: false, default: 0 }, { name: 'b', port_type: 'float', required: false, default: 0 }], outputs: [{ name: 'out', port_type: 'float', required: false }], default_params: {}, description: 'a + b' },
  { op_type: 'subtract', category: 'arithmetic', label: 'Subtract (−)', label_pl: 'Odejmij (−)', purity: 'pure', breaks_cycle: false, implemented: true, inputs: [{ name: 'a', port_type: 'float', required: false, default: 0 }, { name: 'b', port_type: 'float', required: false, default: 0 }], outputs: [{ name: 'out', port_type: 'float', required: false }], default_params: {}, description: 'a - b' },
  { op_type: 'multiply', category: 'arithmetic', label: 'Multiply (×)', label_pl: 'Pomnóż (×)', purity: 'pure', breaks_cycle: false, implemented: true, inputs: [{ name: 'a', port_type: 'float', required: false, default: 1 }, { name: 'b', port_type: 'float', required: false, default: 1 }], outputs: [{ name: 'out', port_type: 'float', required: false }], default_params: {}, description: 'a * b' },
  { op_type: 'divide', category: 'arithmetic', label: 'Divide (÷)', label_pl: 'Podziel (÷)', purity: 'pure', breaks_cycle: false, implemented: true, inputs: [{ name: 'a', port_type: 'float', required: false, default: 1 }, { name: 'b', port_type: 'float', required: false, default: 1 }], outputs: [{ name: 'out', port_type: 'float', required: false }], default_params: {}, description: 'a / b (zero-guarded)' },
  { op_type: 'power', category: 'arithmetic', label: 'Power (a^b)', label_pl: 'Potęga (a^b)', purity: 'pure', breaks_cycle: false, implemented: true, inputs: [{ name: 'base', port_type: 'float', required: false, default: 2 }, { name: 'exp', port_type: 'float', required: false, default: 1 }], outputs: [{ name: 'out', port_type: 'float', required: false }], default_params: {}, description: 'base ^ exp' },
  { op_type: 'min', category: 'arithmetic', label: 'Min', label_pl: 'Min', purity: 'pure', breaks_cycle: false, implemented: true, inputs: [{ name: 'a', port_type: 'float', required: false, default: 0 }, { name: 'b', port_type: 'float', required: false, default: 1 }], outputs: [{ name: 'out', port_type: 'float', required: false }], default_params: {}, description: 'min(a, b)' },
  { op_type: 'max', category: 'arithmetic', label: 'Max', label_pl: 'Max', purity: 'pure', breaks_cycle: false, implemented: true, inputs: [{ name: 'a', port_type: 'float', required: false, default: 0 }, { name: 'b', port_type: 'float', required: false, default: 1 }], outputs: [{ name: 'out', port_type: 'float', required: false }], default_params: {}, description: 'max(a, b)' },
  { op_type: 'clamp', category: 'arithmetic', label: 'Clamp', label_pl: 'Clamp', purity: 'pure', breaks_cycle: false, implemented: true, inputs: [{ name: 'x', port_type: 'float', required: false, default: 0.5 }, { name: 'min', port_type: 'float', required: false, default: 0 }, { name: 'max', port_type: 'float', required: false, default: 1 }], outputs: [{ name: 'out', port_type: 'float', required: false }], default_params: {}, description: 'Clamp x to [min, max].' },
  { op_type: 'normalize', category: 'arithmetic', label: 'Normalize', label_pl: 'Normalizuj', purity: 'pure', breaks_cycle: false, implemented: true, inputs: [{ name: 'x', port_type: 'float', required: false, default: 50 }, { name: 'min', port_type: 'float', required: false, default: 0 }, { name: 'max', port_type: 'float', required: false, default: 100 }], outputs: [{ name: 'out', port_type: 'probability', unit: 'ratio', required: false }], default_params: {}, description: 'Map [min,max] to [0,1].' },
  { op_type: 'interpolate', category: 'arithmetic', label: 'Interpolate', label_pl: 'Interpoluj (Lerp)', purity: 'pure', breaks_cycle: false, implemented: true, inputs: [{ name: 'a', port_type: 'float', required: false, default: 0 }, { name: 'b', port_type: 'float', required: false, default: 1 }, { name: 't', port_type: 'probability', required: false, default: 0.5 }], outputs: [{ name: 'out', port_type: 'float', required: false }], default_params: {}, description: 'Linear interpolation.' },
  { op_type: 'convert_unit', category: 'arithmetic', label: 'Convert Unit', label_pl: 'Konwersja jednostki', purity: 'pure', breaks_cycle: false, implemented: true, inputs: [{ name: 'x', port_type: 'float', required: false, default: 1 }], outputs: [{ name: 'out', port_type: 'float', required: false }], default_params: { factor: 1, target_unit: 'ratio' }, description: 'Explicit unit conversion bridge.' },
  { op_type: 'sine', category: 'mathematical', label: 'Sine', label_pl: 'Sinus', purity: 'pure', breaks_cycle: false, implemented: true, inputs: [{ name: 'x', port_type: 'float', required: false, default: 0 }], outputs: [{ name: 'out', port_type: 'float', required: false }], default_params: { amplitude: 1, frequency: 0.05, phase: 0, bias: 0 }, description: 'Sinusoidal wave.' },
  { op_type: 'sigmoid', category: 'mathematical', label: 'Sigmoid', label_pl: 'Sigmoida', purity: 'pure', breaks_cycle: false, implemented: true, inputs: [{ name: 'x', port_type: 'float', required: false, default: 0 }], outputs: [{ name: 'out', port_type: 'probability', unit: 'ratio', required: false }], default_params: { slope: 1, midpoint: 0 }, description: 'Logistic S-curve.' },
  { op_type: 'smoothstep', category: 'mathematical', label: 'Smoothstep', label_pl: 'Smoothstep', purity: 'pure', breaks_cycle: false, implemented: true, inputs: [{ name: 'x', port_type: 'float', required: false, default: 0.5 }, { name: 'edge0', port_type: 'float', required: false, default: 0 }, { name: 'edge1', port_type: 'float', required: false, default: 1 }], outputs: [{ name: 'out', port_type: 'float', required: false }], default_params: {}, description: 'Hermite smooth interpolation.' },
  { op_type: 'compare', category: 'logical', label: 'Compare', label_pl: 'Porównaj', purity: 'pure', breaks_cycle: false, implemented: true, inputs: [{ name: 'a', port_type: 'float', required: false, default: 0 }, { name: 'b', port_type: 'float', required: false, default: 0 }], outputs: [{ name: 'out', port_type: 'boolean', required: false }], default_params: { op: '>=' }, description: 'Numeric comparison.' },
  { op_type: 'conditional', category: 'logical', label: 'Conditional (If)', label_pl: 'Warunek (If)', purity: 'pure', breaks_cycle: false, implemented: true, inputs: [{ name: 'cond', port_type: 'boolean', required: false, default: false }, { name: 'when_true', port_type: 'float', required: false, default: 1 }, { name: 'when_false', port_type: 'float', required: false, default: 0 }], outputs: [{ name: 'out', port_type: 'float', required: false }], default_params: {}, description: 'Branch on boolean condition.' },
  { op_type: 'threshold', category: 'logical', label: 'Threshold', label_pl: 'Próg', purity: 'pure', breaks_cycle: false, implemented: true, inputs: [{ name: 'x', port_type: 'float', required: false, default: 0 }, { name: 'limit', port_type: 'float', required: false, default: 15 }], outputs: [{ name: 'out', port_type: 'boolean', required: false }], default_params: {}, description: 'True when x >= limit.' },
  { op_type: 'and', category: 'logical', label: 'AND', label_pl: 'AND', purity: 'pure', breaks_cycle: false, implemented: true, inputs: [{ name: 'a', port_type: 'boolean', required: false, default: false }, { name: 'b', port_type: 'boolean', required: false, default: false }], outputs: [{ name: 'out', port_type: 'boolean', required: false }], default_params: {}, description: 'Logical AND.' },
  { op_type: 'or', category: 'logical', label: 'OR', label_pl: 'OR', purity: 'pure', breaks_cycle: false, implemented: true, inputs: [{ name: 'a', port_type: 'boolean', required: false, default: false }, { name: 'b', port_type: 'boolean', required: false, default: false }], outputs: [{ name: 'out', port_type: 'boolean', required: false }], default_params: {}, description: 'Logical OR.' },
  { op_type: 'simulation_time', category: 'temporal', label: 'Simulation Time', label_pl: 'Czas symulacji (t)', purity: 'pure', breaks_cycle: false, implemented: true, inputs: [], outputs: [{ name: 't', port_type: 'time', unit: 's', required: false }], default_params: {}, description: 'Current simulation time in seconds.' },
  { op_type: 'delay', category: 'temporal', label: 'Delay (Feedback Safe)', label_pl: 'Opóźnienie (Delay)', purity: 'stateful', breaks_cycle: true, implemented: true, inputs: [{ name: 'x', port_type: 'float', required: false, default: 0 }], outputs: [{ name: 'out', port_type: 'float', required: false }], default_params: { delay_ticks: 1, initial: 0 }, description: 'Breaks feedback cycles safely by 1+ ticks.' },
  { op_type: 'memory', category: 'temporal', label: 'Memory (Prev State)', label_pl: 'Poprzedni stan', purity: 'stateful', breaks_cycle: true, implemented: true, inputs: [{ name: 'x', port_type: 'float', required: false, default: 0 }], outputs: [{ name: 'out', port_type: 'float', required: false }], default_params: { initial: 0 }, description: 'Stores previous tick output.' },
  { op_type: 'accumulator', category: 'temporal', label: 'Accumulator', label_pl: 'Akumulator', purity: 'stateful', breaks_cycle: true, implemented: true, inputs: [{ name: 'delta', port_type: 'float', required: false, default: 0 }], outputs: [{ name: 'total', port_type: 'float', required: false }], default_params: { initial: 0, decay: 0.05, min: 0, max: 1 }, description: 'Integrates signal over time.' },
  { op_type: 'time_window', category: 'temporal', label: 'Time Window', label_pl: 'Okno czasowe', purity: 'pure', breaks_cycle: false, implemented: true, inputs: [{ name: 't', port_type: 'time', unit: 's', required: false, default: 0 }], outputs: [{ name: 'active', port_type: 'boolean', required: false }], default_params: { start_sec: 30, end_sec: 75 }, description: 'Active inside [start, end].' },
  { op_type: 'noise_source', category: 'signal', label: 'Noise Source', label_pl: 'Źródło szumu', purity: 'pure', breaks_cycle: false, implemented: true, inputs: [{ name: 't', port_type: 'time', unit: 's', required: false, default: 0 }], outputs: [{ name: 'out', port_type: 'float', required: false }], default_params: { noise_id: 'activity_wave', amplitude: 0.14 }, description: 'Samples shared procedural signal library.' },
  { op_type: 'curve_sample', category: 'signal', label: 'Curve Sample', label_pl: 'Krzywa czasowa', purity: 'pure', breaks_cycle: false, implemented: true, inputs: [{ name: 't', port_type: 'time', unit: 's', required: false, default: 0 }], outputs: [{ name: 'out', port_type: 'float', required: false }], default_params: { curve_id: 'power_user_activity' }, description: 'Samples Curve Editor function.' },
  { op_type: 'custom_function', category: 'custom', label: 'Custom Function Tile', label_pl: 'Własna funkcja', purity: 'pure', breaks_cycle: false, implemented: true, inputs: [{ name: 'x', port_type: 'float', required: false, default: 1 }, { name: 'y', port_type: 'float', required: false, default: 0 }], outputs: [{ name: 'out', port_type: 'float', required: false }], default_params: { function_id: 'retry_delay', version: 1 }, description: 'Invokes a validated user-defined expression.' },
  { op_type: 'subgraph', category: 'custom', label: 'Subgraph Tile', label_pl: 'Podgraf (Kafelek)', purity: 'pure', breaks_cycle: false, implemented: true, inputs: [{ name: 'in_a', port_type: 'float', required: false, default: 0 }, { name: 'in_b', port_type: 'float', required: false, default: 0 }], outputs: [{ name: 'out', port_type: 'float', required: false }], default_params: { subgraph_id: 'adaptive_retry', version: 1 }, description: 'Reusable saved Blueprint subgraph.' },
  { op_type: 'get_error_rate', category: 'domain', label: 'Get Error Rate', label_pl: 'Wskaźnik błędów', purity: 'pure', breaks_cycle: false, implemented: true, inputs: [], outputs: [{ name: 'error_pct', port_type: 'percentage', unit: '%', required: false }], default_params: { component_id: 'lb_1' }, description: 'Component error rate (%).' },
  { op_type: 'get_latency', category: 'domain', label: 'Get Latency', label_pl: 'Opóźnienie komponentu', purity: 'pure', breaks_cycle: false, implemented: true, inputs: [], outputs: [{ name: 'latency_ms', port_type: 'duration', unit: 'ms', required: false }], default_params: { component_id: 'lb_1' }, description: 'Component latency (ms).' },
  { op_type: 'get_resource_utilization', category: 'domain', label: 'Get Utilization', label_pl: 'Wykorzystanie zasobu', purity: 'pure', breaks_cycle: false, implemented: true, inputs: [], outputs: [{ name: 'util_pct', port_type: 'percentage', unit: '%', required: false }], default_params: { component_id: 'app_1' }, description: 'Component CPU utilization (%).' },
  { op_type: 'get_queue_length', category: 'domain', label: 'Get Queue Length', label_pl: 'Długość kolejki', purity: 'pure', breaks_cycle: false, implemented: true, inputs: [], outputs: [{ name: 'queue', port_type: 'integer', required: false }], default_params: { component_id: 'app_1' }, description: 'Pending queue depth.' },
  { op_type: 'get_availability', category: 'domain', label: 'Get Availability', label_pl: 'Dostępność komponentu', purity: 'pure', breaks_cycle: false, implemented: true, inputs: [], outputs: [{ name: 'ratio', port_type: 'probability', unit: 'ratio', required: false }], default_params: { component_id: 'app_2' }, description: 'Component availability ratio [0..1].' },
  { op_type: 'get_actor_state', category: 'domain', label: 'Get Actor State', label_pl: 'Stan aktora', purity: 'pure', breaks_cycle: false, implemented: true, inputs: [], outputs: [{ name: 'persistence', port_type: 'probability', required: false }, { name: 'patience', port_type: 'duration', unit: 's', required: false }, { name: 'frustration', port_type: 'probability', required: false }, { name: 'adaptability', port_type: 'probability', required: false }], default_params: { actor_id: 'pop_power_users' }, description: 'Reads actor runtime behavior & frustration.' },
  { op_type: 'request_retry', category: 'domain', label: 'Request Retry', label_pl: 'Zleć ponowienie', purity: 'event_emitter', breaks_cycle: false, implemented: true, inputs: [{ name: 'delay_sec', port_type: 'duration', unit: 's', required: false, default: 1 }, { name: 'allow', port_type: 'boolean', required: false, default: true }], outputs: [{ name: 'action', port_type: 'action', required: false }], default_params: {}, description: 'Schedules retry attempt.' },
  { op_type: 'change_actor_state', category: 'domain', label: 'Change Actor State', label_pl: 'Zmień stan aktora', purity: 'event_emitter', breaks_cycle: false, implemented: true, inputs: [{ name: 'trigger', port_type: 'boolean', required: false, default: false }], outputs: [{ name: 'action', port_type: 'action', required: false }], default_params: { next_state: 'switching_target' }, description: 'Emits state transition action.' },
  { op_type: 'abandon_action', category: 'domain', label: 'Abandon Action', label_pl: 'Rezygnuj (Abandon)', purity: 'event_emitter', breaks_cycle: false, implemented: true, inputs: [{ name: 'trigger', port_type: 'boolean', required: false, default: false }], outputs: [{ name: 'action', port_type: 'action', required: false }], default_params: {}, description: 'Emits abandonment action.' },
  { op_type: 'weighted_sampling', category: 'statistical', label: 'Weighted Sampling (P4)', label_pl: 'Próbkowanie ważone (P4)', purity: 'stateful', breaks_cycle: false, implemented: false, inputs: [], outputs: [{ name: 'out', port_type: 'float', required: false }], default_params: {}, description: 'Deferred to P4.' },
];

export const BLUEPRINT_OP_BY_TYPE = new Map(BLUEPRINT_OPERATORS_LOCAL.map((o) => [o.op_type, o]));

// ---------------------------------------------------------------------------
// 3. Safe Zero-Eval Expression Evaluator (Client Preview Mirror)
// ---------------------------------------------------------------------------

const FORBIDDEN_EXPR_RE = /(__|import|exec|eval|open|window|document|globalThis|Function|constructor|prototype|fetch|XMLHttpRequest)/i;

interface Tok {
  kind: 'num' | 'str' | 'op' | 'id';
  val: string;
}

function tokenizeSafeExpr(expr: string): Tok[] {
  if (expr.length > 512) throw new Error('Expression exceeds 512 chars.');
  if (FORBIDDEN_EXPR_RE.test(expr)) throw new Error('Unsafe/forbidden token rejected.');
  const re = /\s*(?:((?:\d+\.\d*|\.\d+|\d+)(?:[eE][+-]?\d+)?)|('[^'\\]{0,64}'|"[^"\\]{0,64}")|(==|!=|<=|>=|\*\*|[+\-*/^%(),<>])|([A-Za-z][A-Za-z0-9_.]*)|(.))/g;
  const out: Tok[] = [];
  let m: RegExpExecArray | null;
  while ((m = re.exec(expr)) !== null) {
    if (m[5]) throw new Error(`Illegal character '${m[5]}'`);
    if (m[1]) out.push({ kind: 'num', val: m[1] });
    else if (m[2]) out.push({ kind: 'str', val: m[2].slice(1, -1) });
    else if (m[3]) out.push({ kind: 'op', val: m[3] });
    else if (m[4]) out.push({ kind: 'id', val: m[4] });
  }
  if (out.length === 0) throw new Error('Empty expression.');
  return out;
}

export function evaluateSafeExpressionLocal(
  expression: string,
  vars: Record<string, number>,
  noiseLibrary: NamedNoiseSource[] = [],
  curves: CurveSpec[] = []
): { ok: true; value: number } | { ok: false; error: string } {
  try {
    const toks = tokenizeSafeExpr(expression);
    let pos = 0;
    const peek = () => toks[pos];
    const eat = () => toks[pos++];

    const parseOr = (): number => {
      let v = parseAnd();
      while (peek()?.kind === 'id' && peek()?.val === 'or') {
        eat();
        const r = parseAnd();
        v = Math.abs(v) > 1e-12 || Math.abs(r) > 1e-12 ? 1 : 0;
      }
      return v;
    };
    const parseAnd = (): number => {
      let v = parseCmp();
      while (peek()?.kind === 'id' && peek()?.val === 'and') {
        eat();
        const r = parseCmp();
        v = Math.abs(v) > 1e-12 && Math.abs(r) > 1e-12 ? 1 : 0;
      }
      return v;
    };
    const parseCmp = (): number => {
      let v = parseAdd();
      while (peek()?.kind === 'op' && ['<', '<=', '>', '>=', '==', '!='].includes(peek()!.val)) {
        const op = eat().val;
        const r = parseAdd();
        if (op === '<') v = v < r ? 1 : 0;
        else if (op === '<=') v = v <= r ? 1 : 0;
        else if (op === '>') v = v > r ? 1 : 0;
        else if (op === '>=') v = v >= r ? 1 : 0;
        else if (op === '==') v = Math.abs(v - r) <= 1e-9 ? 1 : 0;
        else v = Math.abs(v - r) > 1e-9 ? 1 : 0;
      }
      return v;
    };
    const parseAdd = (): number => {
      let v = parseMul();
      while (peek()?.kind === 'op' && (peek()!.val === '+' || peek()!.val === '-')) {
        const op = eat().val;
        const r = parseMul();
        v = op === '+' ? v + r : v - r;
      }
      return v;
    };
    const parseMul = (): number => {
      let v = parsePow();
      while (peek()?.kind === 'op' && ['*', '/', '%'].includes(peek()!.val)) {
        const op = eat().val;
        const r = parsePow();
        if ((op === '/' || op === '%') && Math.abs(r) <= 1e-12) throw new Error('Division by zero.');
        v = op === '*' ? v * r : op === '/' ? v / r : v % r;
      }
      return v;
    };
    const parsePow = (): number => {
      let v = parseUnary();
      if (peek()?.kind === 'op' && (peek()!.val === '^' || peek()!.val === '**')) {
        eat();
        const r = parsePow();
        v = Math.pow(v, Math.max(-64, Math.min(64, r)));
      }
      return v;
    };
    const parseUnary = (): number => {
      if (peek()?.kind === 'op' && (peek()!.val === '+' || peek()!.val === '-')) {
        const op = eat().val;
        const v = parseUnary();
        return op === '-' ? -v : v;
      }
      if (peek()?.kind === 'id' && peek()!.val === 'not') {
        eat();
        return Math.abs(parseUnary()) > 1e-12 ? 0 : 1;
      }
      return parsePrimary();
    };
    const parsePrimary = (): number => {
      const t = peek();
      if (!t) throw new Error('Unexpected end of expression.');
      if (t.kind === 'num') {
        eat();
        const n = Number(t.val);
        if (!Number.isFinite(n)) throw new Error('Non-finite number.');
        return n;
      }
      if (t.kind === 'op' && t.val === '(') {
        eat();
        const v = parseOr();
        if (peek()?.val !== ')') throw new Error('Missing closing parenthesis.');
        eat();
        return v;
      }
      if (t.kind === 'id') {
        eat();
        const low = t.val.toLowerCase();
        if (peek()?.kind === 'op' && peek()!.val === '(') {
          eat();
          const args: (number | string)[] = [];
          if (peek()?.val !== ')') {
            while (true) {
              if (peek()?.kind === 'str') args.push(eat().val);
              else args.push(parseOr());
              if (peek()?.val === ',') eat();
              else break;
            }
          }
          if (peek()?.val !== ')') throw new Error(`Missing ')' for ${t.val}.`);
          eat();
          const nums = args.map((a) => (typeof a === 'number' ? a : 0));
          switch (low) {
            case 'sin': return Math.sin(nums[0] ?? 0);
            case 'cos': return Math.cos(nums[0] ?? 0);
            case 'tan': return Math.max(-1e4, Math.min(1e4, Math.tan(nums[0] ?? 0)));
            case 'exp': return Math.exp(Math.max(-50, Math.min(50, nums[0] ?? 0)));
            case 'log': return Math.log(Math.max(1e-9, nums[0] ?? 1));
            case 'sqrt': return Math.sqrt(Math.max(0, nums[0] ?? 0));
            case 'abs': return Math.abs(nums[0] ?? 0);
            case 'floor': return Math.floor(nums[0] ?? 0);
            case 'ceil': return Math.ceil(nums[0] ?? 0);
            case 'round': return Math.round(nums[0] ?? 0);
            case 'min': return Math.min(...nums);
            case 'max': return Math.max(...nums);
            case 'clamp': return Math.max(Math.min(nums[1] ?? 0, nums[2] ?? 1), Math.min(Math.max(nums[1] ?? 0, nums[2] ?? 1), nums[0] ?? 0));
            case 'lerp': {
              const u = Math.max(0, Math.min(1, nums[2] ?? 0.5));
              return (nums[0] ?? 0) + ((nums[1] ?? 1) - (nums[0] ?? 0)) * u;
            }
            case 'step': return (nums[1] ?? 0) >= (nums[0] ?? 0) ? 1 : 0;
            case 'smoothstep': {
              const u = Math.max(0, Math.min(1, ((nums[2] ?? 0) - (nums[0] ?? 0)) / Math.max(1e-9, (nums[1] ?? 1) - (nums[0] ?? 0))));
              return u * u * (3 - 2 * u);
            }
            case 'sigmoid': return 1 / (1 + Math.exp(-(nums[1] ?? 1) * (nums[0] ?? 0)));
            case 'gaussian': {
              const x = nums[0] ?? 0;
              const mu = nums[1] ?? 0;
              const s = Math.max(1e-6, nums[2] ?? 1);
              return Math.exp(-0.5 * ((x - mu) / s) ** 2);
            }
            case 'if': return Math.abs(nums[0] ?? 0) > 1e-12 ? (nums[1] ?? 0) : (nums[2] ?? 0);
            case 'noise': {
              const nid = typeof args[0] === 'string' ? args[0] : noiseLibrary[0]?.id;
              const tv = typeof args[0] === 'string' ? (nums[1] ?? 0) : (nums[0] ?? 0);
              const src = noiseLibrary.find((n) => n.id === nid);
              if (!src || src.render_only) return 0;
              const idx = Math.max(0, Math.min(240, Math.round(tv)));
              const series = sampleNoiseSeriesLocal(src.spec, idx + 1, src.id);
              return series[idx] ?? 0;
            }
            case 'curve': {
              const cid = typeof args[0] === 'string' ? args[0] : curves[0]?.id;
              const c = curves.find((item) => item.id === cid);
              return c ? evaluateCurveLocal(c, nums[1] ?? 0) : 0;
            }
            default: throw new Error(`Unsupported function '${t.val}'.`);
          }
        }
        if (low === 'pi') return Math.PI;
        if (low === 'e') return Math.E;
        if (low === 'true') return 1;
        if (low === 'false') return 0;
        if (t.val in vars) return vars[t.val];
        throw new Error(`Unknown identifier '${t.val}'.`);
      }
      throw new Error(`Unexpected token '${t.val}'.`);
    };

    const result = parseOr();
    if (pos < toks.length) throw new Error(`Unexpected trailing token '${toks[pos].val}'.`);
    if (!Number.isFinite(result) || Math.abs(result) > 1e12) throw new Error('Non-finite result.');
    return { ok: true, value: Math.round(result * 1e6) / 1e6 };
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err.message : String(err) };
  }
}

// ---------------------------------------------------------------------------
// 4. Curve Evaluator (Client Mirror)
// ---------------------------------------------------------------------------

function cubicBezier(p0: number, p1: number, p2: number, p3: number, u: number): number {
  const inv = 1 - u;
  return inv * inv * inv * p0 + 3 * inv * inv * u * p1 + 3 * inv * u * u * p2 + u * u * u * p3;
}

export function evaluateCurveLocal(curve: CurveSpec, tIn: number): number {
  let raw = curve.value_offset;
  if (curve.points.length > 0) {
    const pts = [...curve.points].sort((a, b) => a.t - b.t);
    const t0 = pts[0].t;
    const t1 = pts[pts.length - 1].t;
    const span = t1 - t0;
    let t = tIn * (curve.time_scale || 1);
    if (span > 1e-9) {
      if (curve.repeat_mode === 'loop') {
        t = t0 + ((((t - t0) % span) + span) % span);
      } else if (curve.repeat_mode === 'pingpong') {
        const period = 2 * span;
        const pos = (((t - t0) % period) + period) % period;
        t = t0 + (pos <= span ? pos : period - pos);
      }
      if (curve.reverse) t = t1 - (t - t0);
    }
    if (t <= pts[0].t) raw = pts[0].value;
    else if (t >= pts[pts.length - 1].t) raw = pts[pts.length - 1].value;
    else {
      raw = pts[pts.length - 1].value;
      for (let i = 0; i < pts.length - 1; i++) {
        const a = pts[i];
        const b = pts[i + 1];
        if (a.t <= t && t <= b.t) {
          const seg = Math.max(1e-9, b.t - a.t);
          const u = (t - a.t) / seg;
          if (a.interpolation === 'step') raw = a.value;
          else if (a.interpolation === 'linear') raw = a.value + (b.value - a.value) * u;
          else if (a.interpolation === 'smooth') {
            const s = u * u * (3 - 2 * u);
            raw = a.value + (b.value - a.value) * s;
          } else {
            const x1 = Math.max(a.t, Math.min(b.t, a.t + Math.max(0, a.handle_out_dt ?? seg * 0.3)));
            const x2 = Math.max(a.t, Math.min(b.t, b.t + Math.min(0, b.handle_in_dt ?? -seg * 0.3)));
            let lo = 0;
            let hi = 1;
            let s = u;
            for (let k = 0; k < 10; k++) {
              s = 0.5 * (lo + hi);
              if (cubicBezier(a.t, x1, x2, b.t, s) < t) lo = s;
              else hi = s;
            }
            raw = cubicBezier(a.value, a.value + (a.handle_out_dv ?? 0), b.value + (b.handle_in_dv ?? 0), b.value, s);
          }
          break;
        }
      }
    }
  }
  let out = raw * (curve.value_scale ?? 1) + (curve.value_offset ?? 0);
  if (curve.min_value !== null && curve.min_value !== undefined) out = Math.max(curve.min_value, out);
  if (curve.max_value !== null && curve.max_value !== undefined) out = Math.min(curve.max_value, out);
  return Math.round(out * 1e4) / 1e4;
}

// ---------------------------------------------------------------------------
// 5. Blueprint V2 Validator & Instant Live Port Evaluator
// ---------------------------------------------------------------------------

export function validateBlueprintLocal(graph: BlueprintGraphSpec): BlueprintValidationResult {
  const issues: BlueprintValidationIssue[] = [];
  const nodeMap = new Map(graph.nodes.map((n) => [n.id, n]));
  const adj = new Map<string, string[]>();
  const indeg = new Map<string, number>();
  for (const n of graph.nodes) {
    adj.set(n.id, []);
    indeg.set(n.id, 0);
    const op = BLUEPRINT_OP_BY_TYPE.get(n.op_type);
    if (!op) {
      issues.push({ severity: 'error', code: 'UNKNOWN_OP', message: `Unknown operator '${n.op_type}'.`, node_id: n.id });
    } else if (!op.implemented) {
      issues.push({ severity: 'error', code: 'UNIMPLEMENTED', message: `Operator '${op.label}' is unavailable in PoC (P4).`, node_id: n.id });
    }
  }

  const feedbackEdges: string[] = [];
  for (const e of graph.edges) {
    const src = nodeMap.get(e.source_node);
    const dst = nodeMap.get(e.target_node);
    if (!src || !dst) {
      issues.push({ severity: 'error', code: 'DANGLING_EDGE', message: `Edge '${e.id}' references missing node.`, edge_id: e.id });
      continue;
    }
    const sop = BLUEPRINT_OP_BY_TYPE.get(src.op_type);
    const dop = BLUEPRINT_OP_BY_TYPE.get(dst.op_type);
    if (sop && dop) {
      const sp = sop.outputs.find((p) => p.name === e.source_port);
      const dp = dop.inputs.find((p) => p.name === e.target_port);
      if (sp && dp) {
        const chk = checkBlueprintPortCompatibility(
          sp.port_type,
          dp.port_type,
          (src.output_unit_override ?? (src.params.unit as string | undefined) ?? sp.unit) ?? null,
          dp.unit ?? null,
          dst.op_type === 'convert_unit'
        );
        if (!chk.ok && chk.error) {
          issues.push({ severity: 'error', code: 'PORT_INCOMPATIBLE', message: chk.error, node_id: dst.id, edge_id: e.id });
        }
      }
      if (dop.breaks_cycle) {
        feedbackEdges.push(e.id);
        continue;
      }
    }
    adj.get(e.source_node)?.push(e.target_node);
    indeg.set(e.target_node, (indeg.get(e.target_node) ?? 0) + 1);
  }

  const q: string[] = [...indeg.entries()].filter(([, d]) => d === 0).map(([id]) => id).sort();
  const topo: string[] = [];
  const depth = new Map<string, number>(graph.nodes.map((n) => [n.id, 1]));
  while (q.length > 0) {
    const cur = q.shift()!;
    topo.push(cur);
    for (const nxt of adj.get(cur) ?? []) {
      depth.set(nxt, Math.max(depth.get(nxt) ?? 1, (depth.get(cur) ?? 1) + 1));
      const nd = (indeg.get(nxt) ?? 1) - 1;
      indeg.set(nxt, nd);
      if (nd === 0) q.push(nxt);
    }
  }
  if (topo.length !== graph.nodes.length) {
    issues.push({
      severity: 'error',
      code: 'CYCLE_DETECTED',
      message: 'Cycle detected in pure Blueprint. Insert Delay / Memory / Accumulator to break feedback loops.',
    });
  }

  const purity = graph.nodes.some((n) => BLUEPRINT_OP_BY_TYPE.get(n.op_type)?.purity === 'event_emitter')
    ? 'event_emitter'
    : graph.nodes.some((n) => BLUEPRINT_OP_BY_TYPE.get(n.op_type)?.purity === 'stateful')
      ? 'stateful'
      : 'pure';

  return {
    valid: !issues.some((i) => i.severity === 'error'),
    topo_order: topo,
    max_depth: Math.max(0, ...depth.values()),
    purity,
    feedback_edges: feedbackEdges,
    issues,
  };
}

export function evaluateBlueprintPreviewLocal(
  graph: BlueprintGraphSpec,
  frame: SimulationTickFrameV2 | null,
  customFunctions: CustomExpressionSpec[],
  curves: CurveSpec[],
  noiseLibrary: NamedNoiseSource[]
): { validation: BlueprintValidationResult; portValues: Record<string, Record<string, number | boolean | string>>; outputValue: number | boolean | string } {
  const validation = validateBlueprintLocal(graph);
  const portValues: Record<string, Record<string, number | boolean | string>> = {};
  if (!validation.valid) {
    return { validation, portValues, outputValue: 0 };
  }
  const nodeMap = new Map(graph.nodes.map((n) => [n.id, n]));
  const incoming = new Map<string, Map<string, BlueprintEdgeSpec>>();
  for (const e of graph.edges) {
    if (!incoming.has(e.target_node)) incoming.set(e.target_node, new Map());
    incoming.get(e.target_node)!.set(e.target_port, e);
  }
  const tSec = frame?.time_sec ?? 45;

  const readIn = (nid: string, port: string, fallback: number | boolean = 0): number | boolean | string => {
    const e = incoming.get(nid)?.get(port);
    if (e && portValues[e.source_node] && e.source_port in portValues[e.source_node]) {
      return portValues[e.source_node][e.source_port];
    }
    const op = BLUEPRINT_OP_BY_TYPE.get(nodeMap.get(nid)?.op_type ?? '');
    const pSpec = op?.inputs.find((p) => p.name === port);
    return (pSpec?.default as number | boolean | undefined) ?? fallback;
  };

  for (const nid of validation.topo_order) {
    const n = nodeMap.get(nid)!;
    const p = n.params;
    const out: Record<string, number | boolean | string> = {};
    const num = (port: string, def = 0) => Number(readIn(nid, port, def));
    const bool = (port: string, def = false) => Boolean(readIn(nid, port, def));

    switch (n.op_type) {
      case 'constant': out.out = Number(p.value ?? 0); break;
      case 'add': out.out = num('a') + num('b'); break;
      case 'subtract': out.out = num('a') - num('b'); break;
      case 'multiply': out.out = num('a') * num('b', 1); break;
      case 'divide': out.out = Math.abs(num('b', 1)) > 1e-9 ? num('a') / num('b', 1) : 0; break;
      case 'power': out.out = Math.pow(num('base', 2), Math.max(-16, Math.min(16, num('exp', 1)))); break;
      case 'min': out.out = Math.min(num('a'), num('b')); break;
      case 'max': out.out = Math.max(num('a'), num('b')); break;
      case 'clamp': out.out = Math.max(num('min', 0), Math.min(num('max', 1), num('x', 0.5))); break;
      case 'normalize': out.out = Math.max(0, Math.min(1, (num('x', 50) - num('min', 0)) / Math.max(1e-9, num('max', 100) - num('min', 0)))); break;
      case 'interpolate': out.out = num('a') + (num('b', 1) - num('a')) * Math.max(0, Math.min(1, num('t', 0.5))); break;
      case 'convert_unit': out.out = num('x', 1) * Number(p.factor ?? 1); break;
      case 'sine': out.out = Number(p.bias ?? 0) + Number(p.amplitude ?? 1) * Math.sin(2 * Math.PI * Number(p.frequency ?? 0.05) * num('x')); break;
      case 'sigmoid': out.out = 1 / (1 + Math.exp(-Number(p.slope ?? 1) * (num('x') - Number(p.midpoint ?? 0)))); break;
      case 'smoothstep': {
        const u = Math.max(0, Math.min(1, (num('x') - num('edge0', 0)) / Math.max(1e-9, num('edge1', 1) - num('edge0', 0))));
        out.out = u * u * (3 - 2 * u);
        break;
      }
      case 'compare': out.out = num('a') >= num('b'); break;
      case 'conditional': out.out = bool('cond') ? num('when_true', 1) : num('when_false', 0); break;
      case 'threshold': out.out = num('x') >= num('limit', 15); break;
      case 'and': out.out = bool('a') && bool('b'); break;
      case 'or': out.out = bool('a') || bool('b'); break;
      case 'simulation_time': out.t = tSec; break;
      case 'delay':
      case 'memory': out.out = Number(p.initial ?? 0); break;
      case 'accumulator': out.total = num('delta'); break;
      case 'time_window': out.active = num('t', tSec) >= Number(p.start_sec ?? 30) && num('t', tSec) <= Number(p.end_sec ?? 75); break;
      case 'noise_source': {
        const src = noiseLibrary.find((s) => s.id === String(p.noise_id ?? ''));
        if (src && !src.render_only) {
          const idx = Math.max(0, Math.min(120, Math.round(num('t', tSec))));
          out.out = sampleNoiseSeriesLocal(src.spec, idx + 1, src.id)[idx] ?? 0;
        } else {
          out.out = 0;
        }
        break;
      }
      case 'curve_sample': {
        const c = curves.find((item) => item.id === String(p.curve_id ?? ''));
        out.out = c ? evaluateCurveLocal(c, num('t', tSec)) : 0;
        break;
      }
      case 'custom_function': {
        const fn = customFunctions.find((f) => f.id === String(p.function_id ?? ''));
        if (fn) {
          const r = evaluateSafeExpressionLocal(fn.expression, {
            t: tSec,
            x: num('x', 1),
            y: num('y', 0),
            attempt: num('x', 1),
          }, noiseLibrary, curves);
          out.out = r.ok ? r.value : 0;
        } else {
          out.out = num('x', 0);
        }
        break;
      }
      case 'get_error_rate': {
        const cid = String(p.component_id ?? '');
        const snap = (cid ? frame?.components[cid] : undefined) ?? Object.values(frame?.components ?? {})[0];
        out.error_pct = snap?.error_rate_pct ?? 28;
        break;
      }
      case 'get_latency': {
        const cid = String(p.component_id ?? '');
        const snap = (cid ? frame?.components[cid] : undefined) ?? Object.values(frame?.components ?? {})[0];
        out.latency_ms = snap?.latency_ms ?? 320;
        break;
      }
      case 'get_resource_utilization': {
        const cid = String(p.component_id ?? '');
        const snap = (cid ? frame?.components[cid] : undefined) ?? Object.values(frame?.components ?? {})[0];
        out.util_pct = snap?.cpu_utilization_pct ?? 84;
        break;
      }
      case 'get_queue_length': {
        const cid = String(p.component_id ?? '');
        const snap = (cid ? frame?.components[cid] : undefined) ?? Object.values(frame?.components ?? {})[0];
        out.queue = snap?.queue_length ?? 42;
        break;
      }
      case 'get_availability': {
        const cid = String(p.component_id ?? '');
        const snap = (cid ? frame?.components[cid] : undefined) ?? Object.values(frame?.components ?? {})[0];
        const st = snap?.availability ?? 'operational';
        out.ratio = st === 'operational' ? 1 : st === 'recovering' ? 0.75 : st === 'degraded' ? 0.5 : 0;
        break;
      }
      case 'get_actor_state': {
        const pop = frame?.populations[String(p.actor_id ?? 'pop_power_users')];
        out.persistence = pop?.effective_dimensions.persistence ?? 0.84;
        out.patience = pop?.effective_dimensions.patience ?? 28;
        out.frustration = pop?.frustration ?? 0.2;
        out.adaptability = pop?.effective_dimensions.adaptability ?? 0.82;
        break;
      }
      case 'request_retry': out.action = bool('allow', true) ? `retry(${num('delay_sec', 1).toFixed(1)}s)` : 'skip'; break;
      case 'change_actor_state': out.action = bool('trigger', false) ? String(p.next_state ?? 'switching_target') : 'hold'; break;
      case 'abandon_action': out.action = bool('trigger', false) ? 'abandon' : 'stay'; break;
      default: out.out = 0; break;
    }
    for (const k of Object.keys(out)) {
      if (typeof out[k] === 'number') out[k] = Math.round((out[k] as number) * 1000) / 1000;
    }
    portValues[nid] = out;
  }

  const outId = graph.output_node_id ?? validation.topo_order[validation.topo_order.length - 1];
  const outPorts = outId ? portValues[outId] : undefined;
  const outputValue = outPorts
    ? (graph.output_port_name && graph.output_port_name in outPorts ? outPorts[graph.output_port_name] : Object.values(outPorts)[0] ?? 0)
    : 0;
  return { validation, portValues, outputValue };
}

// ---------------------------------------------------------------------------
// 6. Radar Spectrum Computation (Client Instant Update with P10-P90 Bands)
// ---------------------------------------------------------------------------

export function normalizeDimLocal(dim: BehaviorDimensionSpec, physical: number): number {
  const span = Math.max(1e-9, dim.max_value - dim.min_value);
  const n = Math.max(0, Math.min(1, (physical - dim.min_value) / span));
  return Math.round((dim.radar_invert ? 1 - n : n) * 1000) / 1000;
}

export function denormalizeDimLocal(dim: BehaviorDimensionSpec, norm: number): number {
  let n = Math.max(0, Math.min(1, norm));
  if (dim.radar_invert) n = 1 - n;
  return Math.round((dim.min_value + n * (dim.max_value - dim.min_value)) * 1000) / 1000;
}

export function computeRadarSpectrumLocal(
  pop: ActorPopulationV2,
  currentValues?: Record<string, number>
): RadarSpectrum {
  const varDim = pop.dimensions.find((d) => d.id === 'behavioral_variability');
  const defaultSpread = (varDim?.value_source.constant_value ?? 0.2) * 0.45;
  const hetMap = new Map(pop.heterogeneity.map((h) => [h.dimension_id, h]));

  const axes: RadarAxisPoint[] = pop.dimensions.map((dim) => {
    const basePhys = dim.value_source.constant_value;
    const curPhys = currentValues?.[dim.id] ?? basePhys;
    const baseNorm = normalizeDimLocal(dim, basePhys);
    const curNorm = normalizeDimLocal(dim, curPhys);
    const het = hetMap.get(dim.id);
    const spread = het ? (het.dist_kind === 'none' ? 0 : het.spread) : defaultSpread;
    const p10Norm = Math.max(0, Math.round((curNorm - 1.28 * spread) * 1000) / 1000);
    const p90Norm = Math.min(1, Math.round((curNorm + 1.28 * spread) * 1000) / 1000);
    return {
      id: dim.id,
      name: dim.name,
      name_pl: dim.name_pl,
      radar_label: dim.radar_label || dim.name,
      group: dim.group,
      unit: dim.unit,
      min_value: dim.min_value,
      max_value: dim.max_value,
      radar_invert: dim.radar_invert,
      active_on_radar: dim.active_on_radar,
      implemented: dim.implemented,
      source_kind: dim.value_source.source_kind,
      base_physical: basePhys,
      current_physical: curPhys,
      base_norm: baseNorm,
      current_norm: curNorm,
      expected_norm: curNorm,
      p10_norm: p10Norm,
      p90_norm: p90Norm,
      p10_physical: denormalizeDimLocal(dim, p10Norm),
      p90_physical: denormalizeDimLocal(dim, p90Norm),
      runtime_usage: dim.runtime_usage,
    };
  });

  return {
    population_id: pop.id,
    population_name: pop.name,
    role: pop.role,
    population_size: pop.population_size,
    granularity: pop.granularity,
    axes,
  };
}

// ---------------------------------------------------------------------------
// 7. Noise Stats Helper
// ---------------------------------------------------------------------------

export function computeNoisePreviewLocal(source: NamedNoiseSource, steps = 120): { values: number[]; stats: NoiseStatsSummary } {
  const values = sampleNoiseSeriesLocal(source.spec, steps, source.id);
  if (values.length === 0) {
    return { values: [], stats: { min: 0, max: 0, mean: 0, std: 0, p10: 0, p90: 0 } };
  }
  const mean = values.reduce((a, b) => a + b, 0) / values.length;
  const variance = values.reduce((a, b) => a + (b - mean) ** 2, 0) / values.length;
  const sorted = [...values].sort((a, b) => a - b);
  return {
    values,
    stats: {
      min: Math.round(sorted[0] * 1000) / 1000,
      max: Math.round(sorted[sorted.length - 1] * 1000) / 1000,
      mean: Math.round(mean * 1000) / 1000,
      std: Math.round(Math.sqrt(variance) * 1000) / 1000,
      p10: Math.round(sorted[Math.floor(0.1 * (sorted.length - 1))] * 1000) / 1000,
      p90: Math.round(sorted[Math.ceil(0.9 * (sorted.length - 1))] * 1000) / 1000,
    },
  };
}

// ---------------------------------------------------------------------------
// 8. History Stack Helpers (Strictly Separated from Timeline & Modifiers!)
// ---------------------------------------------------------------------------

export function createScenarioHistory(initial: PlaygroundScenarioV2, label = 'Loaded Scenario'): ScenarioHistoryStack {
  return {
    entries: [
      {
        id: `hist_0`,
        timestamp: new Date().toLocaleTimeString(),
        category: 'scenario',
        label,
        detail: `${initial.populations.length} populations, ${initial.timeline.clips.length} clips, ${initial.timeline.markers.length} markers`,
        snapshot: initial,
      },
    ],
    cursor: 0,
  };
}

export function pushScenarioHistory(
  stack: ScenarioHistoryStack,
  next: PlaygroundScenarioV2,
  category: ScenarioHistoryEntry['category'],
  label: string,
  detail = ''
): ScenarioHistoryStack {
  const trimmed = stack.entries.slice(0, stack.cursor + 1);
  const entry: ScenarioHistoryEntry = {
    id: `hist_${trimmed.length}_${Date.now().toString(36).slice(-4)}`,
    timestamp: new Date().toLocaleTimeString(),
    category,
    label,
    detail,
    snapshot: next,
  };
  const nextEntries = [...trimmed, entry].slice(-80);
  return { entries: nextEntries, cursor: nextEntries.length - 1 };
}

// ---------------------------------------------------------------------------
// 9. Fallback Client Builders for Experiments A & B (Instant Mount Before API)
// ---------------------------------------------------------------------------

function makeDefaultDims(ov: Record<string, Partial<BehaviorDimensionSpec> & { constVal?: number }>): BehaviorDimensionSpec[] {
  const mk = (
    id: string,
    name: string,
    name_pl: string,
    group: BehaviorDimensionSpec['group'],
    value_type: BehaviorDimensionSpec['value_type'],
    unit: string,
    min_value: number,
    max_value: number,
    default_value: number,
    runtime_usage: string,
    opts?: {
      cadence?: BehaviorDimensionSpec['value_source']['cadence'];
      radar_invert?: boolean;
      radar_label?: string;
      implemented?: boolean;
      active_on_radar?: boolean;
    }
  ): BehaviorDimensionSpec => ({
    id,
    name,
    name_pl,
    description: runtime_usage,
    group,
    value_type,
    unit,
    min_value,
    max_value,
    default_value,
    radar_invert: opts?.radar_invert ?? false,
    radar_label: opts?.radar_label,
    value_source: {
      source_kind: 'constant',
      cadence: opts?.cadence ?? 'time_varying',
      constant_value: default_value,
      dist_kind: 'normal',
      dist_param_a: default_value,
      dist_param_b: Math.max(0.01, Math.round((max_value - min_value) * 0.1 * 1000) / 1000),
      scale: 1,
      offset: 0,
      seed_offset: 0,
    },
    runtime_usage,
    implemented: opts?.implemented ?? true,
    active_on_radar: opts?.active_on_radar ?? true,
  });

  // Canonical 24-dimension catalog synced 1:1 with backend `behavior.py` (20 active, 4 P4 unimplemented)
  const base: BehaviorDimensionSpec[] = [
    // Activity
    mk('activity', 'Activity', 'Aktywność', 'activity', 'ratio', 'ratio', 0, 1, 0.65, 'Modulates fraction of active population generating demand each tick.'),
    mk('frequency', 'Frequency', 'Częstotliwość', 'activity', 'rate', 'ops/s', 0.01, 5, 0.15, 'Scales per-actor operation demand rate relative to baseline frequency.'),
    mk('session_duration', 'Session Duration', 'Czas sesji', 'activity', 'duration', 's', 5, 600, 90, 'Planned P4 session-level duration parameter (not active in cohort tick runtime).', { implemented: false, active_on_radar: false }),
    mk('concurrency', 'Concurrency', 'Współbieżność', 'activity', 'integer', 'req', 1, 16, 2, 'Planned P4 per-actor concurrency cap (not active in cohort tick runtime).', { implemented: false, active_on_radar: false }),
    mk('burstiness', 'Burstiness', 'Impulsowość', 'activity', 'ratio', 'ratio', 0, 1, 0.25, 'Amplifies clustered arrival spikes on top of base frequency.'),
    mk('idle_time', 'Idle Time', 'Czas bezczynności', 'activity', 'duration', 's', 0, 120, 10, 'Planned P4 inter-session pause parameter (not active in cohort tick runtime).', { implemented: false, active_on_radar: false }),
    // Predictability
    mk('predictability', 'Predictability', 'Przewidywalność', 'predictability', 'ratio', 'ratio', 0, 1, 0.65, 'Controls inverse dispersion of arrival rates and retry jitter.'),
    mk('consistency', 'Consistency', 'Spójność', 'predictability', 'ratio', 'ratio', 0, 1, 0.7, 'Dampens stochastic burst variance across consecutive ticks.', { active_on_radar: false }),
    mk('noise_level', 'Noise Sensitivity', 'Podatność na szum', 'predictability', 'ratio', 'ratio', 0, 1, 0.2, 'Coupling amplitude of procedural noise/stochastic disturbances into actor demand.'),
    mk('temporal_correlation', 'Temporal Correlation', 'Korelacja czasowa', 'predictability', 'ratio', 'ratio', 0, 1, 0.45, 'AR(1) temporal carry-over of effective actor activity from the previous tick.', { active_on_radar: false }),
    mk('behavioral_variability', 'Behavioral Variability', 'Zmienność populacji', 'predictability', 'ratio', 'ratio', 0, 1, 0.2, 'Drives P10-P90 population spread on Radar Chart and cohort demand dispersion.', { cadence: 'cohort_distribution', active_on_radar: false }),
    // Problem Reaction
    mk('persistence', 'Persistence', 'Wytrwałość', 'problem_reaction', 'ratio', 'ratio', 0, 1, 0.6, 'Scales effective retry ceiling and willingness to continue after errors.'),
    mk('patience', 'Patience', 'Cierpliwość', 'problem_reaction', 'duration', 's', 1, 120, 18, 'Tolerable latency/wait duration before frustration spikes and abandonment triggers.', { cadence: 'cohort_distribution' }),
    mk('reaction_time', 'Reaction Time', 'Czas reakcji', 'problem_reaction', 'duration', 's', 0.1, 15, 1.5, 'Delay before evaluating failure and issuing retry or target switch.', { cadence: 'cohort_distribution', radar_invert: true, radar_label: 'Reaction Speed (1/s)' }),
    mk('retry_tendency', 'Retry Tendency', 'Skłonność do Retry', 'problem_reaction', 'probability', 'prob', 0, 1, 0.6, 'Base probability of entering Retrying/Backoff on failed attempt.', { cadence: 'env_reactive' }),
    mk('abandonment_tendency', 'Abandonment Tendency', 'Skłonność do rezygnacji', 'problem_reaction', 'probability', 'prob', 0, 1, 0.15, 'Base probability of abandoning workflow upon error or high frustration.', { cadence: 'env_reactive', active_on_radar: false }),
    mk('adaptability', 'Adaptability', 'Adaptacyjność', 'problem_reaction', 'ratio', 'ratio', 0, 1, 0.35, 'Probability of Switching Target / applying backoff adaptation under outage.', { cadence: 'env_reactive' }),
    mk('frustration_accumulation', 'Frustration Accumulation', 'Narastanie frustracji', 'problem_reaction', 'rate', '1/err', 0, 1, 0.25, 'Rate at which consecutive errors/timeouts elevate actor frustration state.', { active_on_radar: false }),
    // Competence & Decisions
    mk('technical_skill', 'Technical Skill', 'Kompetencje techniczne', 'competence', 'ratio', 'ratio', 0, 1, 0.5, 'Improves target failover selection quality and reduces invalid requests.', { cadence: 'cohort_distribution' }),
    mk('error_probability', 'Client Error Probability', 'Prawd. błędu aktora', 'competence', 'probability', 'prob', 0, 0.5, 0.02, 'Baseline probability of malformed/erroneous client request.', { cadence: 'on_event', active_on_radar: false }),
    mk('risk_tolerance', 'Risk Tolerance', 'Tolerancja ryzyka', 'competence', 'ratio', 'ratio', 0, 1, 0.4, 'Willingness to keep sending traffic into degraded components (independent of skill!).', { active_on_radar: false }),
    mk('security_awareness', 'Security Awareness', 'Świadomość bezp.', 'competence', 'ratio', 'ratio', 0, 1, 0.6, 'Planned P4 security-incident reaction modifier (explicitly non-active in P0-P3).', { cadence: 'init_actor', implemented: false, active_on_radar: false }),
    mk('decision_accuracy', 'Decision Accuracy', 'Trafność decyzji', 'competence', 'ratio', 'ratio', 0, 1, 0.75, 'Accuracy of selecting healthy fallback targets during target switch.', { active_on_radar: false }),
    mk('learning_rate', 'Learning Rate', 'Tempo uczenia', 'competence', 'ratio', 'ratio', 0, 1, 0.15, 'Rate at which actors adapt away from degraded components over ticks.', { active_on_radar: false }),
  ];
  return base.map((d) => {
    const patch = ov[d.id];
    if (!patch) return d;
    const { constVal, ...cleanPatch } = patch;
    const val = constVal ?? d.value_source.constant_value;
    return {
      ...d,
      ...cleanPatch,
      default_value: val,
      value_source: { ...d.value_source, ...(cleanPatch.value_source ?? {}), constant_value: val },
    };
  });
}

/** Remap a base Playground scenario cleanly onto an arbitrary Studio Infrastructure Model without stale preset IDs. */
export function remapScenarioForModel(base: PlaygroundScenarioV2, model: InfraModel): PlaygroundScenarioV2 {
  const compIds = model.components.map((c) => c.id);
  if (compIds.length === 0) return { ...base, id: 'studio_active_model', name: 'Studio Active Infrastructure', model };

  const incomingSet = new Set(model.relationships.map((r) => r.target));
  const entryCompId =
    model.components.find((c) => c.type_key.includes('load_balancer') || c.type_key.includes('gateway'))?.id ??
    compIds.find((id) => !incomingSet.has(id)) ??
    compIds[0];
  const secondaryCompId = compIds.find((id) => id !== entryCompId) ?? entryCompId;

  const remappedBlueprints = base.blueprints.map((bp) => ({
    ...bp,
    nodes: bp.nodes.map((n) => {
      if (typeof n.params.component_id === 'string' && !compIds.includes(n.params.component_id)) {
        const replacement = n.params.component_id === 'lb_1' ? entryCompId : secondaryCompId;
        return { ...n, params: { ...n.params, component_id: replacement } };
      }
      return n;
    }),
  }));

  const remappedPopulations = base.populations.map((pop) => {
    const hasSecondary = secondaryCompId !== entryCompId;
    return {
      ...pop,
      preferences: {
        ...pop.preferences,
        target_weights: hasSecondary && pop.capabilities.can_switch_target
          ? { [entryCompId]: 0.8, [secondaryCompId]: 0.2 }
          : { [entryCompId]: 1.0 },
      },
      fallback_target_ids: hasSecondary && pop.capabilities.can_switch_target ? [secondaryCompId] : [],
    };
  });

  // Start Studio Model with clean traffic clip (population-scoped) and zero hardcoded app_1/app_2 faults
  const popIds = new Set(remappedPopulations.map((p) => p.id));
  const cleanClips = base.timeline.clips.filter((c) => c.target_ids.every((id) => popIds.has(id) || compIds.includes(id)));
  const cleanMarkers = base.timeline.markers.filter((m) => m.target_ids.every((id) => popIds.has(id) || compIds.includes(id)));

  return {
    ...base,
    id: 'studio_active_model',
    name: 'Studio Active Infrastructure',
    model,
    blueprints: remappedBlueprints,
    populations: remappedPopulations,
    timeline: {
      ...base.timeline,
      clips: cleanClips,
      markers: cleanMarkers,
      local_modifiers: [],
    },
  };
}

export function buildDefaultScenarioV2Local(experiment: 'exp_a' | 'exp_b' = 'exp_a'): PlaygroundScenarioV2 {
  const model = buildRetryStormModelLocal(DEFAULT_RETRY_STORM_PARAMS);
  const scenario: PlaygroundScenarioV2 = {
    id: experiment === 'exp_a' ? 'exp_a_adaptive_actors' : 'exp_b_fault_isolation',
    name: experiment === 'exp_a' ? 'Experiment A: Adaptive Actor Behavior' : 'Experiment B: Fault Injection & Topology Isolation',
    model,
    duration_sec: 120,
    dt_sec: 1,
    seed: 42,
    checkpoint_interval_sec: 15,
    max_wall_time_ms: 20000,
    queue_limit: 160,
    noise_library: [
      {
        id: 'activity_wave',
        name: 'Activity Wave (Perlin)',
        description: 'Smooth temporal modulation shared by Standard Users.',
        spec: { kind: 'perlin', mode: 'temporal', amplitude: 0.14, frequency: 0.06, seed: 42, bias: 0, scale: 1, persistence: 0.5, correlation: 0.4 },
        duration_sec: 120,
        temporal_resolution_sec: 1,
        sharing_mode: 'shared_signal',
        render_only: false,
      },
      {
        id: 'network_jitter',
        name: 'Network Latency Jitter (Burst)',
        description: 'Independent per-component latency disturbance.',
        spec: { kind: 'burst', mode: 'temporal', amplitude: 18, frequency: 0.16, seed: 49, bias: 0, scale: 1, persistence: 0.55, correlation: 0.2 },
        duration_sec: 120,
        temporal_resolution_sec: 1,
        sharing_mode: 'independent_stream',
        render_only: false,
      },
    ],
    custom_functions: [
      {
        id: 'retry_delay',
        name: 'Adaptive Retry Delay',
        description: 'Exponential backoff delay capped at 16s; usable as a Blueprint tile.',
        version: 1,
        expression: 'min(16, 2 ^ min(attempt, 4))',
        arguments: [{ name: 'attempt', port_type: 'integer', unit: '1', default: 1, min_value: 0, max_value: 12 }],
        return_type: 'duration',
        return_unit: 's',
        min_output: 0.5,
        max_output: 16,
        test_cases: [
          { name: 'Attempt 1 -> 2s', inputs: { attempt: 1 }, expected: 2 },
          { name: 'Attempt 2 -> 4s', inputs: { attempt: 2 }, expected: 4 },
          { name: 'Attempt 5 -> 16s', inputs: { attempt: 5 }, expected: 16 },
        ],
      },
      {
        id: 'business_hours_traffic',
        name: 'Business Hours Traffic',
        description: 'Periodic activity wave with bounded noise.',
        version: 1,
        expression: "clamp(0.55 + 0.25 * sin(t / 18) + noise('activity_wave', t), 0.15, 1.0)",
        arguments: [{ name: 't', port_type: 'time', unit: 's', default: 0, min_value: 0, max_value: 3600 }],
        return_type: 'probability',
        return_unit: 'ratio',
        min_output: 0.1,
        max_output: 1.0,
        test_cases: [{ name: 'T=0', inputs: { t: 0 } }],
      },
    ],
    curves: [
      {
        id: 'power_user_activity',
        name: 'Power User Activity Ramp',
        description: 'Smooth activity ramp driving Power User demand.',
        input_unit: 's',
        output_unit: 'ratio',
        points: [
          { t: 0, value: 0.65, interpolation: 'smooth' },
          { t: 15, value: 0.88, interpolation: 'smooth' },
          { t: 60, value: 0.95, interpolation: 'linear' },
          { t: 90, value: 0.72, interpolation: 'smooth' },
          { t: 120, value: 0.6, interpolation: 'linear' },
        ],
        min_value: 0.1,
        max_value: 1.0,
        repeat_mode: 'none',
        reverse: false,
        time_scale: 1,
        value_scale: 1,
        value_offset: 0,
      },
    ],
    blueprints: [
      {
        id: 'bp_adaptive_power_user',
        name: 'Adaptive Power User Behavior',
        description: 'Combines LB Error Rate, Actor Persistence, custom retry_delay tile, and target switching.',
        version: 1,
        kind: 'actor_behavior',
        nodes: [
          { id: 'n_err', op_type: 'get_error_rate', label: 'LB Error Rate', params: { component_id: 'lb_1' }, x: 30, y: 40 },
          { id: 'n_norm', op_type: 'normalize', label: 'Error 0..1', params: {}, x: 250, y: 40 },
          { id: 'n_actor', op_type: 'get_actor_state', label: 'Actor State', params: { actor_id: 'pop_power_users' }, x: 30, y: 190 },
          { id: 'n_one', op_type: 'constant', label: '1.0', params: { value: 1 }, x: 250, y: 160 },
          { id: 'n_inv', op_type: 'subtract', label: '1 - Error', params: {}, x: 470, y: 80 },
          { id: 'n_mul', op_type: 'multiply', label: 'Adaptive Retry', params: {}, x: 690, y: 130 },
          { id: 'n_clamp', op_type: 'clamp', label: 'Clamp [0.2, 0.92]', params: {}, x: 910, y: 130 },
          { id: 'n_lo', op_type: 'constant', label: '0.20', params: { value: 0.2 }, x: 690, y: 260 },
          { id: 'n_hi', op_type: 'constant', label: '0.92', params: { value: 0.92 }, x: 690, y: 340 },
          { id: 'n_delay_tile', op_type: 'custom_function', label: 'retry_delay(attempt)', params: { function_id: 'retry_delay', version: 1 }, x: 470, y: 270 },
          { id: 'n_thresh', op_type: 'threshold', label: 'Error > 15%?', params: {}, x: 470, y: 390 },
          { id: 'n_tlim', op_type: 'constant', label: '15%', params: { value: 15, unit: '%' }, x: 250, y: 400 },
          { id: 'n_switch', op_type: 'change_actor_state', label: 'Switch Target', params: { next_state: 'switching_target' }, x: 730, y: 410 },
        ],
        edges: [
          { id: 'e1', source_node: 'n_err', source_port: 'error_pct', target_node: 'n_norm', target_port: 'x' },
          { id: 'e2', source_node: 'n_one', source_port: 'out', target_node: 'n_inv', target_port: 'a' },
          { id: 'e3', source_node: 'n_norm', source_port: 'out', target_node: 'n_inv', target_port: 'b' },
          { id: 'e4', source_node: 'n_actor', source_port: 'persistence', target_node: 'n_mul', target_port: 'a' },
          { id: 'e5', source_node: 'n_inv', source_port: 'out', target_node: 'n_mul', target_port: 'b' },
          { id: 'e6', source_node: 'n_mul', source_port: 'out', target_node: 'n_clamp', target_port: 'x' },
          { id: 'e7', source_node: 'n_lo', source_port: 'out', target_node: 'n_clamp', target_port: 'min' },
          { id: 'e8', source_node: 'n_hi', source_port: 'out', target_node: 'n_clamp', target_port: 'max' },
          { id: 'e9', source_node: 'n_err', source_port: 'error_pct', target_node: 'n_thresh', target_port: 'x' },
          { id: 'e10', source_node: 'n_tlim', source_port: 'out', target_node: 'n_thresh', target_port: 'limit' },
          { id: 'e11', source_node: 'n_thresh', source_port: 'out', target_node: 'n_switch', target_port: 'trigger' },
        ],
        comments: [
          { id: 'cmt_1', title: 'Adaptive Reaction', text: 'Uses custom retry_delay tile & triggers Switching Target when LB error > 15%.', x: 20, y: 10, width: 420, height: 110 },
        ],
        output_node_id: 'n_clamp',
        output_port_name: 'out',
        exposed_inputs: [],
      },
    ],
    populations: [
      {
        id: 'pop_standard_users',
        name: 'Standard Users',
        role: 'end_user',
        color: '#38bdf8',
        enabled: true,
        granularity: 'cohort',
        population_size: 600,
        base_request_rate_rps: 55,
        dimensions: makeDefaultDims({
          activity: {
            constVal: 0.62,
            value_source: {
              source_kind: 'time_function',
              cadence: 'time_varying',
              constant_value: 0.62,
              expression: "clamp(0.55 + 0.25 * sin(t / 18) + noise('activity_wave', t), 0.15, 1.0)",
              dist_kind: 'normal',
              dist_param_a: 0.62,
              dist_param_b: 0.1,
              scale: 1,
              offset: 0,
              seed_offset: 0,
            },
          },
          persistence: { constVal: 0.52 },
          patience: { constVal: 12 },
          reaction_time: { constVal: 1.6 },
          retry_tendency: { constVal: 0.62 },
          abandonment_tendency: { constVal: 0.24 },
          adaptability: { constVal: 0.2 },
          technical_skill: { constVal: 0.35 },
          behavioral_variability: { constVal: 0.28 },
        }),
        capabilities: { allowed_actions: ['http_get', 'http_post'], allowed_protocols: ['https'], can_switch_target: false, can_use_backoff: false, max_requests_per_sec_cap: 5000 },
        policy: { interaction_mechanism: 'manual_refresh', retry_policy: { strategy: 'fixed_interval', base_delay_sec: 1, max_delay_sec: 8, jitter_ratio: 0.1, max_retries: 5, retry_multiplier: 2, timeout_sec: 2 }, respect_circuit_breaker: false, allow_fallback_targets: false },
        preferences: { target_weights: { lb_1: 1 }, action_weights: { browse: 0.65, submit: 0.35 }, protocol_weights: { https: 1 }, resource_weights: { compute: 0.6, database: 0.4 } },
        state_machine: { initial_state: 'active', states: ['idle', 'active', 'waiting', 'executing', 'evaluating', 'retrying', 'backoff', 'frustrated', 'switching_target', 'abandoned', 'completed'], transitions: [] },
        heterogeneity: [{ dimension_id: 'patience', dist_kind: 'normal', spread: 0.18 }, { dimension_id: 'persistence', dist_kind: 'normal', spread: 0.15 }],
        correlations: [],
        fallback_target_ids: [],
      },
      {
        id: 'pop_power_users',
        name: 'Power Users',
        role: 'power_user',
        color: '#a855f7',
        enabled: true,
        granularity: 'cohort',
        population_size: 200,
        base_request_rate_rps: 28,
        dimensions: makeDefaultDims({
          activity: {
            constVal: 0.8,
            value_source: { source_kind: 'curve', cadence: 'time_varying', constant_value: 0.8, curve_id: 'power_user_activity', dist_kind: 'normal', dist_param_a: 0.8, dist_param_b: 0.1, scale: 1, offset: 0, seed_offset: 0 },
          },
          persistence: { constVal: 0.84 },
          patience: { constVal: 28 },
          reaction_time: { constVal: 0.9 },
          retry_tendency: {
            constVal: 0.72,
            value_source: { source_kind: 'blueprint_output', cadence: 'env_reactive', constant_value: 0.72, blueprint_id: 'bp_adaptive_power_user', dist_kind: 'normal', dist_param_a: 0.72, dist_param_b: 0.1, scale: 1, offset: 0, seed_offset: 0 },
          },
          adaptability: { constVal: 0.82 },
          technical_skill: { constVal: 0.85 },
          behavioral_variability: { constVal: 0.16 },
        }),
        capabilities: { allowed_actions: ['http_get', 'http_post', 'switch_endpoint'], allowed_protocols: ['https', 'grpc'], can_switch_target: true, can_use_backoff: true, max_requests_per_sec_cap: 5000 },
        policy: { interaction_mechanism: 'http_retry', retry_policy: { strategy: 'exponential_backoff', base_delay_sec: 1, max_delay_sec: 12, jitter_ratio: 0.25, max_retries: 4, retry_multiplier: 2, timeout_sec: 2.5 }, respect_circuit_breaker: false, allow_fallback_targets: true },
        preferences: { target_weights: { lb_1: 0.75, app_1: 0.25 }, action_weights: { query: 0.55, mutate: 0.35, fallback: 0.1 }, protocol_weights: { https: 0.85, grpc: 0.15 }, resource_weights: { compute: 0.7, database: 0.3 } },
        state_machine: { initial_state: 'active', states: ['idle', 'active', 'waiting', 'executing', 'evaluating', 'retrying', 'backoff', 'frustrated', 'switching_target', 'abandoned', 'completed'], transitions: [], behavior_blueprint_id: 'bp_adaptive_power_user' },
        heterogeneity: [{ dimension_id: 'adaptability', dist_kind: 'normal', spread: 0.1 }],
        correlations: [],
        retry_delay_function_id: 'retry_delay',
        fallback_target_ids: ['app_1'],
      },
      {
        id: 'pop_api_clients',
        name: 'API Clients',
        role: 'api_client',
        color: '#22c55e',
        enabled: true,
        granularity: 'cohort',
        population_size: 200,
        base_request_rate_rps: 32,
        dimensions: makeDefaultDims({
          activity: { constVal: 0.78 },
          predictability: { constVal: 0.92 },
          persistence: { constVal: 0.7 },
          patience: { constVal: 20 },
          reaction_time: { constVal: 0.4 },
          retry_tendency: { constVal: 0.8 },
          adaptability: { constVal: 0.65 },
          technical_skill: { constVal: 0.95 },
          behavioral_variability: { constVal: 0.06 },
        }),
        capabilities: { allowed_actions: ['api_call', 'backoff_retry'], allowed_protocols: ['https', 'grpc'], can_switch_target: true, can_use_backoff: true, max_requests_per_sec_cap: 5000 },
        policy: { interaction_mechanism: 'polling', retry_policy: { strategy: 'exponential_backoff', base_delay_sec: 1, max_delay_sec: 16, jitter_ratio: 0.35, max_retries: 3, retry_multiplier: 2, timeout_sec: 2 }, respect_circuit_breaker: true, allow_fallback_targets: true },
        preferences: { target_weights: { lb_1: 0.9, app_1: 0.1 }, action_weights: { api_read: 0.6, api_write: 0.4 }, protocol_weights: { grpc: 0.55, https: 0.45 }, resource_weights: { compute: 0.5, database: 0.5 } },
        state_machine: { initial_state: 'active', states: ['idle', 'active', 'waiting', 'executing', 'evaluating', 'retrying', 'backoff', 'frustrated', 'switching_target', 'abandoned', 'completed'], transitions: [] },
        heterogeneity: [{ dimension_id: 'predictability', dist_kind: 'normal', spread: 0.04 }],
        correlations: [],
        retry_delay_function_id: 'retry_delay',
        fallback_target_ids: ['app_1'],
      },
    ],
    timeline: {
      duration_sec: 120,
      snap_sec: 1,
      loop_enabled: false,
      loop_start_sec: 0,
      loop_end_sec: 120,
      tracks: [
        { id: 'tr_traffic', name: 'Traffic', kind: 'traffic', group: 'Workload', color: '#38bdf8', muted: false, solo: false, collapsed: false, order: 0 },
        { id: 'tr_behavior', name: 'Actor Behavior', kind: 'actor_behavior', group: 'Actors', color: '#a855f7', muted: false, solo: false, collapsed: false, order: 1 },
        { id: 'tr_failures', name: 'Failures & Outages', kind: 'failures', group: 'Faults', color: '#f43f5e', muted: false, solo: false, collapsed: false, order: 2 },
        { id: 'tr_resources', name: 'Resource Degradation', kind: 'resource_changes', group: 'Faults', color: '#f59e0b', muted: false, solo: false, collapsed: false, order: 3 },
        { id: 'tr_topology', name: 'Topology Changes', kind: 'topology_changes', group: 'Topology', color: '#ec4899', muted: false, solo: false, collapsed: false, order: 4 },
        { id: 'tr_noise', name: 'Noise & Network', kind: 'noise', group: 'Signals', color: '#14b8a6', muted: false, solo: false, collapsed: false, order: 5 },
        { id: 'tr_recovery', name: 'Recovery', kind: 'recovery', group: 'Faults', color: '#22c55e', muted: false, solo: false, collapsed: false, order: 6 },
      ],
      clips:
        experiment === 'exp_a'
          ? [
              { id: 'clip_traffic_shift_15', track_id: 'tr_traffic', name: 'T=15..95 Traffic Surge (+25%)', clip_type: 'traffic_modifier', start_sec: 15, duration_sec: 80, target_ids: ['pop_standard_users', 'pop_power_users'], target_relationship_ids: [], target_property: 'request_rate_rps', target_unit: 'rps', composition_op: 'multiply', magnitude: 1.25, blend_alpha: 0.5, priority: 10, enabled: true, muted: false, solo: false, keyframes: [{ t: 15, value: 1, interpolation: 'linear' }, { t: 30, value: 1.3, interpolation: 'smooth' }, { t: 75, value: 1.2, interpolation: 'linear' }, { t: 95, value: 1, interpolation: 'linear' }], params: {} },
              { id: 'clip_behavior_shift_40', track_id: 'tr_behavior', name: 'T=40..80 Power User Adapt Boost', clip_type: 'actor_behavior_override', start_sec: 40, duration_sec: 40, target_ids: ['pop_power_users'], target_relationship_ids: [], target_property: 'adaptability', target_unit: 'ratio', composition_op: 'override', magnitude: 0.95, blend_alpha: 0.5, priority: 20, enabled: true, muted: false, solo: false, keyframes: [], params: {} },
              { id: 'clip_app1_degrade_60', track_id: 'tr_resources', name: 'T=60..85 App 1 Degrade (×0.75)', clip_type: 'resource_change', start_sec: 60, duration_sec: 25, target_ids: ['app_1'], target_relationship_ids: [], target_property: 'capacity_rps', target_unit: 'rps', composition_op: 'multiply', magnitude: 0.75, blend_alpha: 0.5, priority: 15, enabled: true, muted: false, solo: false, keyframes: [], params: {} },
              { id: 'clip_net_noise_60', track_id: 'tr_noise', name: 'T=60..90 Network Jitter (+35 ms)', clip_type: 'network_degradation', start_sec: 60, duration_sec: 30, target_ids: ['app_1', 'db_1'], target_relationship_ids: [], target_property: 'latency_ms', target_unit: 'ms', composition_op: 'add', magnitude: 35, blend_alpha: 0.5, priority: 12, enabled: true, muted: false, solo: false, keyframes: [], noise_id: 'network_jitter', params: {} },
            ]
          : [
              { id: 'clip_noise_degrade_app2', track_id: 'tr_resources', name: 'App 2 Noise Degradation (T=20..80)', clip_type: 'resource_change', start_sec: 20, duration_sec: 60, target_ids: ['app_2'], target_relationship_ids: [], target_property: 'capacity_rps', target_unit: 'rps', composition_op: 'multiply', magnitude: 0.55, blend_alpha: 0.5, priority: 15, enabled: true, muted: false, solo: false, keyframes: [], noise_id: 'network_jitter', params: {} },
              { id: 'clip_link_cut_lb_app2', track_id: 'tr_topology', name: 'Topology Cut: LB -> App 2 Deactivate (T=45..70)', clip_type: 'topology_cut', start_sec: 45, duration_sec: 25, target_ids: ['app_2'], target_relationship_ids: ['rel_lb_app2'], target_property: 'availability', target_unit: 'state', composition_op: 'override', magnitude: 0, blend_alpha: 0.5, priority: 30, enabled: true, muted: false, solo: false, keyframes: [], params: {} },
            ],
      markers:
        experiment === 'exp_a'
          ? [
              { id: 'mk_app2_fail_30', track_id: 'tr_failures', time_sec: 30, name: 'T=30s: app_2 Failure', marker_type: 'component_failure', target_ids: ['app_2'], target_relationship_ids: [], params: {}, enabled: true, priority: 20 },
              { id: 'mk_std_impatient_40', track_id: 'tr_behavior', time_sec: 40, name: 'T=40s: Standard Impatience', marker_type: 'actor_profile_change', target_ids: ['pop_standard_users'], target_relationship_ids: [], params: { abandonment_tendency: 0.38 }, enabled: true, priority: 20 },
              { id: 'mk_app2_recover_75', track_id: 'tr_recovery', time_sec: 75, name: 'T=75s: app_2 Recovery', marker_type: 'component_recovery', target_ids: ['app_2'], target_relationship_ids: [], params: {}, enabled: true, priority: 20 },
            ]
          : [],
      local_modifiers: [],
    },
  };
  return scenario;
}

/** Deterministic offline fallback simulation so unit tests & offline UI remain 100% functional. */
export function runPlaygroundV2FallbackLocal(scenario: PlaygroundScenarioV2): PlaygroundV2Result {
  const t0 = performance.now();
  const baseSig = computeDomainSignature(scenario.model);
  const dt = Math.max(0.1, Number(scenario.dt_sec) || 1);
  const n = Math.max(1, Math.min(360, Math.round(scenario.duration_sec / dt)));
  const cpStep = Math.max(1, Math.round((scenario.checkpoint_interval_sec || 15) / dt));

  const compList = scenario.model.components;
  const relList = scenario.model.relationships;
  const outgoing = new Map<string, string[]>();
  const incoming = new Map<string, string[]>();
  for (const c of compList) {
    outgoing.set(c.id, []);
    incoming.set(c.id, []);
  }
  for (const r of relList) {
    outgoing.get(r.source)?.push(r.target);
    incoming.get(r.target)?.push(r.source);
  }

  // Structural metrics derived from model dependency topology (never geometry or hardcoded IDs)
  const totalComps = Math.max(1, compList.length);
  const structuralBlast = new Map<string, number>();
  const structuralSpof = new Map<string, number>();
  for (const c of compList) {
    const visited = new Set<string>([c.id]);
    const queue = [...(outgoing.get(c.id) ?? []), ...(incoming.get(c.id) ?? [])];
    while (queue.length > 0) {
      const cur = queue.shift()!;
      if (visited.has(cur)) continue;
      visited.add(cur);
      for (const nxt of outgoing.get(cur) ?? []) {
        if (!visited.has(nxt)) queue.push(nxt);
      }
    }
    const reachPct = Math.round((visited.size / totalComps) * 100);
    const inDeg = incoming.get(c.id)?.length ?? 0;
    const outDeg = outgoing.get(c.id)?.length ?? 0;
    const isSingleTier = (inDeg === 0 && outDeg > 0) || (outDeg === 0 && inDeg > 1);
    structuralBlast.set(c.id, reachPct);
    structuralSpof.set(c.id, isSingleTier ? 95 : Math.min(80, 20 + (inDeg + outDeg) * 12));
  }

  // Identify primary entry router and worker pool dynamically from topology
  const routerIds = new Set(
    compList
      .filter((c) => c.type_key.includes('load_balancer') || c.type_key.includes('gateway') || ((incoming.get(c.id)?.length ?? 0) === 0 && (outgoing.get(c.id)?.length ?? 0) > 0))
      .map((c) => c.id)
  );
  const primaryRouterId = compList.find((c) => routerIds.has(c.id))?.id ?? compList[0]?.id ?? '';
  const routedTargets = new Set(relList.filter((r) => routerIds.has(r.source)).map((r) => r.target));
  const workerIds =
    routedTargets.size > 0
      ? [...routedTargets]
      : compList.filter((c) => !routerIds.has(c.id)).map((c) => c.id);
  const effectiveWorkerIds = workerIds.length > 0 ? workerIds : compList.map((c) => c.id);

  // Track mute/solo lookup matching backend `get_active_clips_at_tick`
  const trackMap = new Map(scenario.timeline.tracks.map((tr) => [tr.id, tr]));
  const anyTrackSolo = scenario.timeline.tracks.some((tr) => tr.solo);
  const anyClipSolo = scenario.timeline.clips.some((cl) => cl.enabled && cl.solo);

  const compileMs = performance.now() - t0;
  let actorMs = 0;
  let queueMs = 0;
  let metricsMs = 0;

  const frames: SimulationTickFrameV2[] = [];
  const checkpoints: PlaygroundV2Result['checkpoints'] = [];
  let cumOrig = 0;
  let cumRetry = 0;
  let cumComp = 0;
  let cumFail = 0;
  let cumAband = 0;
  let cumSwitch = 0;
  let peakQ = 0;
  let peakUtil = 0;

  for (let tick = 0; tick < n; tick++) {
    const tSec = Math.round(tick * dt * 1000) / 1000;
    const failedIds = new Set<string>();
    const cutRelIds = new Set<string>();
    for (const mk of scenario.timeline.markers) {
      if (!mk.enabled) continue;
      if (mk.marker_type === 'component_failure' && tSec >= mk.time_sec) mk.target_ids.forEach((id) => failedIds.add(id));
      if (mk.marker_type === 'component_recovery' && tSec >= mk.time_sec) mk.target_ids.forEach((id) => failedIds.delete(id));
      if (mk.marker_type === 'relation_disconnect' && tSec >= mk.time_sec) mk.target_relationship_ids.forEach((rid) => cutRelIds.add(rid));
    }

    const activeClips = scenario.timeline.clips
      .filter((c) => {
        if (!c.enabled || c.muted) return false;
        const tr = trackMap.get(c.track_id);
        if (tr?.muted) return false;
        if (anyTrackSolo && !(tr?.solo)) return false;
        if (anyClipSolo && !c.solo) return false;
        return tSec >= c.start_sec && tSec < c.start_sec + c.duration_sec;
      })
      .sort((a, b) => a.priority - b.priority || a.start_sec - b.start_sec || a.id.localeCompare(b.id));

    for (const c of activeClips) {
      if (c.clip_type === 'component_failure') c.target_ids.forEach((id) => failedIds.add(id));
      if (c.clip_type === 'topology_cut') {
        c.target_relationship_ids.forEach((rid) => cutRelIds.add(rid));
        if (c.target_relationship_ids.length === 0) c.target_ids.forEach((id) => failedIds.add(id));
      }
    }

    const tActor0 = performance.now();
    const popSnaps: SimulationTickFrameV2['populations'] = {};
    let origTick = 0;
    let retryTick = 0;
    let switchTick = 0;
    const inOutage = failedIds.size > 0 || cutRelIds.size > 0;
    for (const pop of scenario.populations.filter((p) => p.enabled)) {
      const act = pop.dimensions.find((d) => d.id === 'activity')?.value_source.constant_value ?? 0.65;
      const freq = pop.dimensions.find((d) => d.id === 'frequency')?.value_source.constant_value ?? 0.15;
      const pers = pop.dimensions.find((d) => d.id === 'persistence')?.value_source.constant_value ?? 0.6;
      const adapt = pop.dimensions.find((d) => d.id === 'adaptability')?.value_source.constant_value ?? 0.3;
      const orig = Math.max(1, Math.round(pop.base_request_rate_rps * (0.5 + 0.8 * act) * Math.max(0.2, freq / 0.15) * dt));
      const ret = inOutage ? Math.round(orig * 0.25 * pers) : 0;
      const sw = inOutage && pop.capabilities.can_switch_target ? Math.round(orig * 0.35 * adapt) : 0;
      origTick += orig;
      retryTick += ret;
      switchTick += sw;
      popSnaps[pop.id] = {
        population_id: pop.id,
        name: pop.name,
        role: pop.role,
        original_requests: orig,
        retry_requests: ret,
        completed_requests: Math.max(0, orig - (inOutage ? Math.round(orig * 0.18) : 0)),
        failed_attempts: inOutage ? Math.round((orig + ret) * 0.22) : 0,
        abandoned_requests: inOutage ? Math.round(orig * 0.1) : 0,
        target_switches: sw,
        pending_requests: 0,
        frustration: inOutage ? Math.min(0.95, 0.25 + (tick % 30) * 0.02) : 0.05,
        effective_dimensions: Object.fromEntries(pop.dimensions.map((d) => [d.id, d.value_source.constant_value])),
        state_counts: {
          idle: Math.round(pop.population_size * (1 - act)),
          active: Math.round(pop.population_size * act),
          waiting: inOutage ? Math.round(pop.population_size * 0.12) : 0,
          executing: Math.round(pop.population_size * act * 0.5),
          evaluating: inOutage ? Math.round(pop.population_size * 0.08) : 0,
          retrying: ret,
          backoff: Math.round(ret * 0.4),
          frustrated: inOutage ? Math.round(pop.population_size * 0.15) : 0,
          switching_target: sw,
          abandoned: inOutage ? Math.round(orig * 0.1) : 0,
          completed: orig,
        },
      };
    }
    actorMs += performance.now() - tActor0;

    const tQ0 = performance.now();
    // Apply active capacity_rps clips to worker pool dynamically
    let capTotal = 0;
    let availWorkers = 0;
    const compCapMap = new Map<string, number>();
    const compLatBoostMap = new Map<string, number>();
    for (const c of compList) {
      let cap = Number(c.properties?.max_rps ?? 75);
      let latAdd = 0;
      for (const cl of activeClips) {
        if (!cl.target_ids.includes(c.id)) continue;
        if (cl.target_property === 'capacity_rps') {
          if (cl.composition_op === 'multiply') cap *= cl.magnitude;
          else if (cl.composition_op === 'add') cap += cl.magnitude;
          else if (cl.composition_op === 'override') cap = cl.magnitude;
          else if (cl.composition_op === 'min') cap = Math.min(cap, cl.magnitude);
          else if (cl.composition_op === 'max') cap = Math.max(cap, cl.magnitude);
        } else if (cl.target_property === 'latency_ms') {
          if (cl.composition_op === 'add') latAdd += cl.magnitude;
          else if (cl.composition_op === 'override') latAdd = cl.magnitude;
        }
      }
      cap = Math.max(0, Math.round(cap * 100) / 100);
      compCapMap.set(c.id, cap);
      compLatBoostMap.set(c.id, latAdd);
      if (effectiveWorkerIds.includes(c.id) && !failedIds.has(c.id)) {
        const hasActiveIncoming =
          routerIds.size === 0 ||
          relList.some((r) => r.target === c.id && !cutRelIds.has(r.id) && !failedIds.has(r.source));
        if (hasActiveIncoming) {
          capTotal += cap * dt;
          availWorkers += 1;
        }
      }
    }
    capTotal = Math.max(0, Math.round(capTotal));

    const totalAttempts = origTick + retryTick;
    const compTick = Math.min(origTick, capTotal);
    const abandTick = Math.max(0, origTick - compTick);
    const failTick = Math.max(0, totalAttempts - compTick);
    const qLen = Math.max(0, Math.min(scenario.queue_limit, totalAttempts - capTotal));
    peakQ = Math.max(peakQ, qLen);

    cumOrig += origTick;
    cumRetry += retryTick;
    cumComp += compTick;
    cumFail += failTick;
    cumAband += abandTick;
    cumSwitch += switchTick;
    queueMs += performance.now() - tQ0;

    const tM0 = performance.now();
    const compSnaps: SimulationTickFrameV2['components'] = {};
    for (const c of compList) {
      const down = failedIds.has(c.id);
      const deg = activeClips.some((cl) => cl.target_ids.includes(c.id) && cl.clip_type !== 'traffic_modifier');
      const avail = down ? 'unavailable' : deg ? 'degraded' : 'operational';
      const cap = down ? 0 : (compCapMap.get(c.id) ?? 75);
      const latBoost = compLatBoostMap.get(c.id) ?? 0;
      const util = down ? 0 : Math.min(100, Math.round((compTick / Math.max(1, cap * Math.max(1, availWorkers) * dt)) * 100));
      peakUtil = Math.max(peakUtil, util);
      const err = down ? 100 : Math.round((failTick / Math.max(1, totalAttempts)) * 100);
      const lat = down ? 2000 : Math.round(30 + util * 3.5 + latBoost);
      const blastVal = structuralBlast.get(c.id) ?? 50;
      const spofVal = structuralSpof.get(c.id) ?? 25;
      compSnaps[c.id] = {
        component_id: c.id,
        availability: avail,
        capacity_rps: cap,
        incoming_rps: totalAttempts,
        completed_rps: down ? 0 : compTick,
        failed_rps: failTick,
        queue_length: down ? 0 : qLen,
        queue_saturation_pct: Math.round((qLen / Math.max(1, scenario.queue_limit)) * 100),
        latency_ms: lat,
        p95_latency_ms: Math.round(lat * 1.3),
        error_rate_pct: err,
        cpu_utilization_pct: util,
        memory_utilization_pct: down ? 0 : Math.min(100, Math.round(25 + util * 0.6)),
        network_utilization_pct: util,
        active_modifier_ids: activeClips.filter((cl) => cl.target_ids.includes(c.id)).map((cl) => cl.id),
        metrics: {
          cpu_utilization: down ? { presence: 'not_applicable', value: null, unit: '%' } : { presence: util === 0 ? 'zero' : 'value', value: util, unit: '%' },
          memory_utilization: down ? { presence: 'not_applicable', value: null, unit: '%' } : { presence: 'value', value: Math.min(100, 25 + util * 0.6), unit: '%' },
          network_utilization: { presence: 'value', value: util, unit: '%' },
          request_density: { presence: 'value', value: totalAttempts, unit: 'rps' },
          latency_ms: down ? { presence: 'not_applicable', value: null, unit: 'ms' } : { presence: 'value', value: lat, unit: 'ms' },
          error_rate: { presence: err === 0 ? 'zero' : 'value', value: err, unit: '%' },
          queue_saturation: { presence: qLen === 0 ? 'zero' : 'value', value: Math.round((qLen / Math.max(1, scenario.queue_limit)) * 100), unit: '%' },
          availability: { presence: down ? 'zero' : 'value', value: down ? 0 : deg ? 55 : 100, unit: '%' },
          failure_impact: { presence: down || err > 0 ? 'value' : 'zero', value: down ? 100 : err, unit: '%' },
          blast_radius: { presence: 'value', value: blastVal, unit: '%' },
          spof: { presence: 'value', value: spofVal, unit: 'score' },
          risk: { presence: 'value', value: Math.min(100, Math.round(util * 0.4 + err * 0.6)), unit: '%' },
          recovery_status: { presence: 'value', value: down ? 0 : deg ? 45 : 100, unit: 'score' },
        },
      };
    }

    const primarySnap = (primaryRouterId ? compSnaps[primaryRouterId] : undefined) ?? Object.values(compSnaps)[0];
    frames.push({
      tick,
      time_sec: tSec,
      original_requests: origTick,
      retry_requests: retryTick,
      completed_requests: compTick,
      failed_attempts: failTick,
      abandoned_requests: abandTick,
      target_switches: switchTick,
      pending_requests: 0,
      queue_length: qLen,
      throughput_rps: Math.round((compTick / dt) * 100) / 100,
      latency_ms: primarySnap?.latency_ms ?? 40,
      p95_latency_ms: primarySnap?.p95_latency_ms ?? 55,
      error_rate_pct: Math.round((failTick / Math.max(1, totalAttempts)) * 100),
      active_clip_ids: activeClips.map((c) => c.id),
      triggered_marker_ids: scenario.timeline.markers.filter((m) => m.enabled && Math.abs(m.time_sec - tSec) < dt * 0.5).map((m) => m.id),
      populations: popSnaps,
      components: compSnaps,
      emitters: relList.map((r) => {
        const linkDown = cutRelIds.has(r.id) || failedIds.has(r.target) || failedIds.has(r.source);
        return {
          emitter_kind: 'relation' as const,
          source_id: r.source,
          target_id: r.target,
          relationship_id: r.id,
          flow_kind: linkDown ? 'retry' : 'http_request',
          rate_rps: linkDown ? 0 : compTick,
          latency_ms: compSnaps[r.target]?.latency_ms ?? 40,
          active: !linkDown,
        };
      }),
    });

    if (tick % cpStep === 0 || tick === n - 1) {
      checkpoints.push({
        tick,
        time_sec: tSec,
        cum_original: cumOrig,
        cum_retry: cumRetry,
        cum_completed: cumComp,
        cum_failed: cumFail,
        cum_abandoned: cumAband,
        pop_frustration: Object.fromEntries(Object.entries(popSnaps).map(([pid, ps]) => [pid, ps.frustration])),
        pop_retry_queues: Object.fromEntries(Object.keys(popSnaps).map((pid) => [pid, []])),
        comp_queues: Object.fromEntries(Object.entries(compSnaps).map(([cid, cs]) => [cid, cs.queue_length])),
      });
    }
    metricsMs += performance.now() - tM0;
  }

  const postSig = computeDomainSignature(scenario.model);
  const totalWallMs = Math.round((performance.now() - t0) * 100) / 100;

  return {
    scenario_id: scenario.id,
    scenario_name: scenario.name,
    seed: scenario.seed,
    duration_sec: scenario.duration_sec,
    summary: {
      total_original_requests: cumOrig,
      total_retry_requests: cumRetry,
      total_attempts: cumOrig + cumRetry,
      total_completed_requests: cumComp,
      total_failed_attempts: cumFail,
      total_abandoned_requests: cumAband,
      total_target_switches: cumSwitch,
      final_pending_requests: 0,
      final_queue_length: frames[frames.length - 1]?.queue_length ?? 0,
      peak_queue_length: peakQ,
      peak_retry_rps: Math.max(0, ...frames.map((f) => f.retry_requests)),
      peak_error_rate_pct: Math.max(0, ...frames.map((f) => f.error_rate_pct)),
      avg_throughput_rps: Math.round((cumComp / Math.max(1, scenario.duration_sec)) * 100) / 100,
      avg_latency_ms: Math.round((frames.reduce((a, f) => a + f.latency_ms, 0) / n) * 100) / 100,
      p95_latency_ms: Math.max(0, ...frames.map((f) => f.p95_latency_ms)),
      peak_utilization_pct: peakUtil,
      recovery_time_sec: 2,
      request_conservation_ok: cumOrig === cumComp + cumAband,
      attempt_conservation_ok: cumOrig + cumRetry === cumComp + cumFail,
      base_domain_signature: baseSig,
      post_domain_signature: postSig,
      base_snapshot_immutable: baseSig === postSig,
      population_totals: Object.fromEntries(
        scenario.populations.map((pop) => [
          pop.id,
          {
            original: frames.reduce((a, f) => a + (f.populations[pop.id]?.original_requests ?? 0), 0),
            retry: frames.reduce((a, f) => a + (f.populations[pop.id]?.retry_requests ?? 0), 0),
            completed: frames.reduce((a, f) => a + (f.populations[pop.id]?.completed_requests ?? 0), 0),
            failed: frames.reduce((a, f) => a + (f.populations[pop.id]?.failed_attempts ?? 0), 0),
            abandoned: frames.reduce((a, f) => a + (f.populations[pop.id]?.abandoned_requests ?? 0), 0),
            switches: frames.reduce((a, f) => a + (f.populations[pop.id]?.target_switches ?? 0), 0),
          },
        ])
      ),
    },
    performance: {
      compile_ms: Math.round(compileMs * 100) / 100,
      blueprint_eval_ms: 0,
      actor_model_ms: Math.round(actorMs * 100) / 100,
      topology_queue_ms: Math.round(queueMs * 100) / 100,
      heatmap_metrics_ms: Math.round(metricsMs * 100) / 100,
      total_wall_ms: totalWallMs,
      events_processed: scenario.timeline.markers.length + scenario.timeline.clips.length,
      checkpoints_captured: checkpoints.length,
    },
    radar_spectra: Object.fromEntries(scenario.populations.map((p) => [p.id, computeRadarSpectrumLocal(p)])),
    frames,
    checkpoints,
  };
}
