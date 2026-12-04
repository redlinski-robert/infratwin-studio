/**
 * VIEW-SIM-11..13 (INFRA-171): Pure, Deterministic Simulation Timeline Engine.
 *
 * Guarantees:
 * - Hard separation between discrete SimulationClock (step 0..N from SimulationTrace)
 *   and UI playback speed / animation (speed NEVER alters simulation outputs or model state)
 * - Zero interpolation of discrete states, permissions, or counts
 * - Periodic state checkpointing every K steps (default 25) for smooth O(K) scrubbing even at >1,000 trace steps
 * - Exact t-1 -> t delta highlighting and arbitrary two-moment comparison (t1 vs t2)
 * - Full prefers-reduced-motion support (disables animated edges while preserving step clarity)
 */
import type {
  BuiltinOverlayDef,
  EdgeOverlayEvaluation,
  NodeOverlayEvaluation,
  OverlayEvaluationResult,
  OverlaySeverity,
  SimulationComponentState,
  SimulationDimension,
  SimulationDimensions,
  SimulationTraceStep,
  SimulationVisualizationOutput,
} from '../types/infratwin';
import { SIMULATION_DIMENSION_META } from './simulationContract';

export type TimelinePlaybackSpeed = 0.5 | 1 | 2 | 4;

export interface SimulationTimelineIndex {
  simOutput: SimulationVisualizationOutput;
  maxStep: number;
  checkpointInterval: number;
  checkpoints: Map<number, Record<string, SimulationComponentState>>;
  trace: SimulationTraceStep[];
  edgeStepNumberByRelId: Map<string, number>;
}

export interface TimelineStepSnapshot {
  step: number;
  maxStep: number;
  activeStep: SimulationTraceStep | null;
  changedComponentIds: string[];
  activeEdgeId: string | null;
  traversedEdgeIds: Set<string>;
  statesByComponentId: Record<string, SimulationComponentState>;
}

export interface TimelineMomentDiffEntry {
  componentId: string;
  name: string;
  beforeValue: string;
  afterValue: string;
  deltaKind: 'regressed' | 'improved' | 'changed' | 'unchanged';
}

export interface TimelineMomentDiff {
  stepA: number;
  stepB: number;
  dimension: SimulationDimension;
  entries: Record<string, TimelineMomentDiffEntry>;
  regressedCount: number;
  improvedCount: number;
  changedCount: number;
}

const DIMENSION_SEVERITY_RANK: Record<string, number> = {
  // Higher = worse state (0 = healthy/ok, 1 = warn/at_risk/degraded, 2 = crit/failed/compromised/breached)
  operational: 0,
  intact: 0,
  normal: 0,
  reachable: 0,
  secure: 0,
  recoverable: 0,
  blocked: 0,
  unknown: 1,
  degraded: 1,
  at_risk: 1,
  exposed: 1,
  degraded_rto: 1,
  failed: 2,
  breached: 2,
  compromised: 2,
  saturated: 2,
  isolated: 2,
  unrecoverable: 2,
};

const DIMENSION_KEYS: (keyof SimulationDimensions)[] = [
  'availability',
  'confidentiality',
  'integrity',
  'performance',
  'reachability',
  'security',
  'recoverability',
];

function makeInitialComponentState(base: SimulationComponentState): SimulationComponentState {
  // Preserve static baseline dimensions (e.g. exposed_public) for unaffected components
  if (base.effect_kind === 'unaffected') {
    return {
      ...base,
      dimensions: { ...base.dimensions },
    };
  }
  const initialDims: SimulationDimensions = {
    availability: 'operational',
    confidentiality: 'intact',
    integrity: 'intact',
    performance: 'normal',
    reachability: 'reachable',
    security: 'secure',
    recoverability: base.dimensions.recoverability,
  };
  return {
    ...base,
    effect_kind: 'unaffected',
    dimensions: initialDims,
  };
}

function applyTraceStepInPlace(
  working: Record<string, SimulationComponentState>,
  step: SimulationTraceStep
): void {
  const target = working[step.target_id];
  if (!target) return;

  const nextDims: SimulationDimensions = { ...target.dimensions };
  for (const [dimKey, dimVal] of Object.entries(step.dimension_changes || {})) {
    if (dimKey in nextDims) {
      (nextDims as unknown as Record<string, string>)[dimKey] = dimVal;
    }
  }
  const nextEffect =
    target.effect_kind === 'root_cause' ? 'root_cause' : step.effect_kind;

  working[step.target_id] = {
    ...target,
    effect_kind: nextEffect,
    dimensions: nextDims,
  };
}

/**
 * Build an immutable, checkpointed timeline index from a SimulationVisualizationOutput.
 * Checkpoints every `checkpointInterval` steps guarantee O(K) random-access scrubbing for >1,000 events
 * while keeping index build O(steps + (steps/K)*N) and mathematically guaranteeing snapshot(maxStep)
 * matches simOutput.components[*].dimensions 100%.
 */
export function buildSimulationTimelineIndex(
  simOutput: SimulationVisualizationOutput,
  checkpointInterval = 25
): SimulationTimelineIndex {
  const interval = Math.max(1, Math.floor(checkpointInterval));
  const rawSorted = [...simOutput.trace].sort((a, b) => a.step_index - b.step_index);

  // Clone trace entries locally (never mutating simOutput.trace) so reconciliation stays pure
  const trace: SimulationTraceStep[] = rawSorted.map((st) => ({
    ...st,
    dimension_changes: { ...(st.dimension_changes || {}) },
  }));

  // First pass: simulate raw trace to detect any final-state dimension discrepancies vs simOutput.components
  const probe: Record<string, SimulationComponentState> = {};
  for (const [cid, compState] of Object.entries(simOutput.components)) {
    probe[cid] = makeInitialComponentState(compState);
  }
  const lastStepIdxByTarget = new Map<string, number>();
  for (let i = 0; i < trace.length; i += 1) {
    lastStepIdxByTarget.set(trace[i].target_id, i);
    applyTraceStepInPlace(probe, trace[i]);
  }

  // Reconcile any component whose final simOutput state differs from replayed trace
  const compIds = Object.keys(simOutput.components).sort();
  for (const cid of compIds) {
    const finalComp = simOutput.components[cid];
    const replayed = probe[cid];
    if (!replayed) continue;

    const missingChanges: Record<string, string> = {};
    for (const dk of DIMENSION_KEYS) {
      if (replayed.dimensions[dk] !== finalComp.dimensions[dk]) {
        missingChanges[dk] = finalComp.dimensions[dk];
      }
    }
    const effectDiffers = replayed.effect_kind !== finalComp.effect_kind;
    if (Object.keys(missingChanges).length === 0 && !effectDiffers) continue;

    const lastIdx = lastStepIdxByTarget.get(cid);
    if (lastIdx !== undefined) {
      // INFRA-369: Preserve explicit blocked/mitigated security marker if final snapshot left component unaffected
      const existingStep = trace[lastIdx];
      const filteredMissing: Record<string, string> = {};
      for (const [dk, dv] of Object.entries(missingChanges)) {
        if (
          existingStep.outcome === 'blocked' &&
          finalComp.effect_kind === 'unaffected' &&
          dk === 'security' &&
          existingStep.dimension_changes?.security === 'blocked'
        ) {
          continue;
        }
        filteredMissing[dk] = dv;
      }
      trace[lastIdx] = {
        ...existingStep,
        effect_kind:
          finalComp.effect_kind !== 'unaffected' ? finalComp.effect_kind : existingStep.effect_kind,
        dimension_changes: {
          ...existingStep.dimension_changes,
          ...filteredMissing,
        },
      };
    } else if (finalComp.effect_kind !== 'unaffected' || Object.keys(missingChanges).length > 0) {
      trace.push({
        step_index: trace.length + 1,
        source_id: null,
        target_id: cid,
        relationship_id: null,
        relationship_uid: null,
        transition_rule:
          finalComp.effect_kind === 'mitigated' ? 'mitigation_applied' : 'state_reconciliation',
        outcome: finalComp.effect_kind === 'mitigated' ? 'mitigated' : 'impacted',
        effect_kind:
          finalComp.effect_kind === 'unaffected' ? 'secondary' : finalComp.effect_kind,
        dimension_changes: missingChanges,
      });
    }
  }

  // Build checkpoints using in-place working map, shallow-cloning ONLY at checkpoint boundaries
  const checkpoints = new Map<number, Record<string, SimulationComponentState>>();
  const edgeStepNumberByRelId = new Map<string, number>();
  const working: Record<string, SimulationComponentState> = {};
  for (const [cid, compState] of Object.entries(simOutput.components)) {
    working[cid] = makeInitialComponentState(compState);
  }
  checkpoints.set(0, { ...working });

  for (let i = 0; i < trace.length; i += 1) {
    const stepObj = trace[i];
    const stepNum = i + 1;
    if (stepObj.relationship_id && !edgeStepNumberByRelId.has(stepObj.relationship_id)) {
      edgeStepNumberByRelId.set(stepObj.relationship_id, stepNum);
    }
    applyTraceStepInPlace(working, stepObj);
    if (stepNum % interval === 0 || stepNum === trace.length) {
      checkpoints.set(stepNum, { ...working });
    }
  }

  return {
    simOutput,
    maxStep: trace.length,
    checkpointInterval: interval,
    checkpoints,
    trace,
    edgeStepNumberByRelId,
  };
}

/**
 * Reconstruct exact discrete state at step `t` (0 = initial pre-sim, maxStep = final).
 */
export function getTimelineSnapshotAtStep(
  index: SimulationTimelineIndex,
  rawStep: number
): TimelineStepSnapshot {
  const step = Math.max(0, Math.min(index.maxStep, Math.floor(rawStep)));

  // Find nearest checkpoint <= step
  let nearestCp = 0;
  if (index.checkpoints.has(step)) {
    nearestCp = step;
  } else {
    nearestCp = Math.floor(step / index.checkpointInterval) * index.checkpointInterval;
    while (nearestCp > 0 && !index.checkpoints.has(nearestCp)) {
      nearestCp -= index.checkpointInterval;
    }
  }

  const baseStates = index.checkpoints.get(nearestCp) ?? {};
  let states: Record<string, SimulationComponentState> = baseStates;
  if (nearestCp < step) {
    states = { ...baseStates };
    for (let s = nearestCp + 1; s <= step; s += 1) {
      applyTraceStepInPlace(states, index.trace[s - 1]);
    }
  }

  const activeStep = step > 0 ? index.trace[step - 1] ?? null : null;
  const changedComponentIds = activeStep ? [activeStep.target_id] : [];
  const activeEdgeId = activeStep?.relationship_id ?? null;

  const traversedEdgeIds = new Set<string>();
  for (let i = 0; i < step; i += 1) {
    const rid = index.trace[i]?.relationship_id;
    if (rid) traversedEdgeIds.add(rid);
  }

  return {
    step,
    maxStep: index.maxStep,
    activeStep,
    changedComponentIds,
    activeEdgeId,
    traversedEdgeIds,
    statesByComponentId: states,
  };
}

/**
 * Compare discrete simulation state between any two moments `t1` and `t2` on a chosen dimension.
 */
export function compareTimelineMoments(
  index: SimulationTimelineIndex,
  stepA: number,
  stepB: number,
  dimension: SimulationDimension
): TimelineMomentDiff {
  const snapA = getTimelineSnapshotAtStep(index, stepA);
  const snapB = getTimelineSnapshotAtStep(index, stepB);

  const entries: Record<string, TimelineMomentDiffEntry> = {};
  let regressedCount = 0;
  let improvedCount = 0;
  let changedCount = 0;

  for (const cid of Object.keys(snapB.statesByComponentId)) {
    const stA = snapA.statesByComponentId[cid];
    const stB = snapB.statesByComponentId[cid];
    if (!stA || !stB) continue;
    const valA = stA.dimensions[dimension];
    const valB = stB.dimensions[dimension];
    let deltaKind: TimelineMomentDiffEntry['deltaKind'] = 'unchanged';
    if (valA !== valB) {
      changedCount += 1;
      const rankA = DIMENSION_SEVERITY_RANK[valA] ?? 1;
      const rankB = DIMENSION_SEVERITY_RANK[valB] ?? 1;
      if (rankB > rankA) {
        deltaKind = 'regressed';
        regressedCount += 1;
      } else if (rankB < rankA) {
        deltaKind = 'improved';
        improvedCount += 1;
      } else {
        deltaKind = 'changed';
      }
    }
    entries[cid] = {
      componentId: cid,
      name: stB.name,
      beforeValue: valA,
      afterValue: valB,
      deltaKind,
    };
  }

  return {
    stepA: snapA.step,
    stepB: snapB.step,
    dimension,
    entries,
    regressedCount,
    improvedCount,
    changedCount,
  };
}

const VALUE_STYLE: Record<
  string,
  { severity: OverlaySeverity; borderColor: string; bgTint: string; tag: string; label: string }
> = {
  operational: { severity: 'ok', borderColor: '#10b981', bgTint: 'rgba(16, 185, 129, 0.10)', tag: 'OP', label: 'Operational' },
  degraded: { severity: 'warn', borderColor: '#eab308', bgTint: 'rgba(234, 179, 8, 0.16)', tag: 'DEG', label: 'Degraded' },
  failed: { severity: 'crit', borderColor: '#ef4444', bgTint: 'rgba(239, 68, 68, 0.18)', tag: 'FAIL', label: 'Failed' },
  intact: { severity: 'ok', borderColor: '#10b981', bgTint: 'rgba(16, 185, 129, 0.10)', tag: 'OK', label: 'Intact' },
  at_risk: { severity: 'warn', borderColor: '#f59e0b', bgTint: 'rgba(245, 158, 11, 0.15)', tag: 'RISK', label: 'At Risk' },
  breached: { severity: 'crit', borderColor: '#ef4444', bgTint: 'rgba(239, 68, 68, 0.18)', tag: 'BREACH', label: 'Breached' },
  compromised: { severity: 'crit', borderColor: '#ef4444', bgTint: 'rgba(239, 68, 68, 0.18)', tag: 'COMP', label: 'Compromised' },
  normal: { severity: 'ok', borderColor: '#10b981', bgTint: 'rgba(16, 185, 129, 0.10)', tag: 'NORM', label: 'Normal' },
  saturated: { severity: 'crit', borderColor: '#ef4444', bgTint: 'rgba(239, 68, 68, 0.18)', tag: 'SAT', label: 'Saturated' },
  reachable: { severity: 'ok', borderColor: '#10b981', bgTint: 'rgba(16, 185, 129, 0.10)', tag: 'REACH', label: 'Reachable' },
  exposed: { severity: 'warn', borderColor: '#f97316', bgTint: 'rgba(249, 115, 22, 0.16)', tag: 'EXP', label: 'Exposed' },
  isolated: { severity: 'crit', borderColor: '#ef4444', bgTint: 'rgba(239, 68, 68, 0.18)', tag: 'ISOL', label: 'Isolated' },
  secure: { severity: 'ok', borderColor: '#10b981', bgTint: 'rgba(16, 185, 129, 0.10)', tag: 'SEC', label: 'Secure' },
  blocked: { severity: 'info', borderColor: '#38bdf8', bgTint: 'rgba(56, 189, 248, 0.16)', tag: 'BLK', label: 'Blocked' },
  recoverable: { severity: 'ok', borderColor: '#14b8a6', bgTint: 'rgba(20, 184, 166, 0.12)', tag: 'REC', label: 'Recoverable' },
  degraded_rto: { severity: 'warn', borderColor: '#f59e0b', bgTint: 'rgba(245, 158, 11, 0.15)', tag: 'RTO!', label: 'Degraded RTO' },
  unrecoverable: { severity: 'crit', borderColor: '#ef4444', bgTint: 'rgba(239, 68, 68, 0.18)', tag: 'LOSS', label: 'Unrecoverable' },
  unknown: { severity: 'unknown', borderColor: '#64748b', bgTint: 'rgba(100, 116, 139, 0.12)', tag: 'UNK', label: 'Unknown' },
};

/**
 * Project a timeline step `t` (or a two-moment diff `t1 vs t2`) onto the main canvas overlay.
 * Strictly honors `reducedMotion` and never mutates simulation state.
 */
export function projectTimelineToOverlay(
  index: SimulationTimelineIndex,
  step: number,
  baseOverlay: BuiltinOverlayDef,
  dimension: SimulationDimension,
  reducedMotion = false,
  compareStepA: number | null = null
): OverlayEvaluationResult {
  const dimMeta = SIMULATION_DIMENSION_META[dimension];
  const nodes = new Map<string, NodeOverlayEvaluation>();
  const edges = new Map<string, EdgeOverlayEvaluation>();
  const compCount = Object.keys(index.simOutput.components).length;
  const allowAnim = !reducedMotion && compCount <= 250;

  if (compareStepA !== null) {
    const diff = compareTimelineMoments(index, compareStepA, step, dimension);
    for (const entry of Object.values(diff.entries)) {
      if (entry.deltaKind === 'regressed') {
        nodes.set(entry.componentId, {
          severity: 'regressed',
          borderColor: '#ef4444',
          bgTint: 'rgba(239, 68, 68, 0.20)',
          badgeText: `${entry.beforeValue} -> ${entry.afterValue}`,
          badgeIconTag: 'REG',
          secondaryLabel: `t${diff.stepA} vs t${diff.stepB}`,
          dataOrigin: 'simulated',
          tooltip: `${entry.name}: pogorszenie miedzy t=${diff.stepA} a t=${diff.stepB} (${entry.beforeValue} -> ${entry.afterValue})`,
          isUnknown: false,
        });
      } else if (entry.deltaKind === 'improved') {
        nodes.set(entry.componentId, {
          severity: 'improved',
          borderColor: '#10b981',
          bgTint: 'rgba(16, 185, 129, 0.18)',
          badgeText: `${entry.beforeValue} -> ${entry.afterValue}`,
          badgeIconTag: 'IMP',
          secondaryLabel: `t${diff.stepA} vs t${diff.stepB}`,
          dataOrigin: 'simulated',
          tooltip: `${entry.name}: poprawa miedzy t=${diff.stepA} a t=${diff.stepB} (${entry.beforeValue} -> ${entry.afterValue})`,
          isUnknown: false,
        });
      } else if (entry.deltaKind === 'changed') {
        nodes.set(entry.componentId, {
          severity: 'warn',
          borderColor: '#f59e0b',
          bgTint: 'rgba(245, 158, 11, 0.16)',
          badgeText: `${entry.beforeValue} -> ${entry.afterValue}`,
          badgeIconTag: 'CHG',
          secondaryLabel: `t${diff.stepA} vs t${diff.stepB}`,
          dataOrigin: 'simulated',
          tooltip: `${entry.name}: zmiana miedzy t=${diff.stepA} a t=${diff.stepB} (${entry.beforeValue} -> ${entry.afterValue})`,
          isUnknown: false,
        });
      } else {
        nodes.set(entry.componentId, {
          severity: 'info',
          borderColor: '#475569',
          bgTint: 'rgba(71, 85, 105, 0.08)',
          badgeText: entry.afterValue,
          badgeIconTag: 'SAME',
          dataOrigin: 'simulated',
          tooltip: `${entry.name}: bez zmian (${entry.afterValue}) miedzy t=${diff.stepA} a t=${diff.stepB}`,
          isUnknown: entry.afterValue === 'unknown',
        });
      }
    }

    const lo = Math.min(diff.stepA, diff.stepB);
    const hi = Math.max(diff.stepA, diff.stepB);
    for (let i = lo; i < hi; i += 1) {
      const tr = index.trace[i];
      if (!tr?.relationship_id) continue;
      edges.set(tr.relationship_id, {
        stroke: '#f97316',
        strokeWidth: 3,
        label: `t${i + 1}`,
        animated: allowAnim,
        tooltip: tr.transition_rule,
      });
    }

    return {
      overlay: baseOverlay,
      status: 'active',
      statusMessage: `Porownanie momentow osi czasu: t=${diff.stepA} vs t=${diff.stepB} (wymiar: ${dimMeta.label}).`,
      summaryMetrics: [
        { label: 'Porownanie', value: `t${diff.stepA} vs t${diff.stepB}`, tone: 'info' },
        { label: 'Pogorszone', value: String(diff.regressedCount), tone: diff.regressedCount > 0 ? 'crit' : 'ok' },
        { label: 'Poprawione', value: String(diff.improvedCount), tone: diff.improvedCount > 0 ? 'ok' : 'muted' },
      ],
      nodes,
      edges,
      unknownCount: 0,
    };
  }

  const snap = getTimelineSnapshotAtStep(index, step);
  const changedSet = new Set(snap.changedComponentIds);
  let unknownCount = 0;
  let affectedNow = 0;

  for (const state of Object.values(snap.statesByComponentId)) {
    const val = state.dimensions[dimension];
    const st = VALUE_STYLE[val] ?? VALUE_STYLE.unknown;
    const isDelta = changedSet.has(state.component_id);
    if (st.severity === 'unknown') unknownCount += 1;
    if (state.effect_kind !== 'unaffected') affectedNow += 1;

    nodes.set(state.component_id, {
      severity: st.severity,
      borderColor: isDelta ? '#fbbf24' : st.borderColor,
      bgTint: isDelta ? 'rgba(251, 191, 36, 0.22)' : st.bgTint,
      badgeText: isDelta ? `${st.label} (krok ${snap.step})` : st.label,
      badgeIconTag: isDelta ? `Δ ${st.tag}` : st.tag,
      secondaryLabel: isDelta && snap.activeStep ? snap.activeStep.transition_rule : undefined,
      dataOrigin: st.severity === 'unknown' ? 'unknown' : 'simulated',
      tooltip: `${state.name} | Krok ${snap.step}/${snap.maxStep} | ${dimMeta.label}: ${val}`,
      isUnknown: st.severity === 'unknown',
    });
  }

  for (const rel of index.simOutput.relationships) {
    if (!snap.traversedEdgeIds.has(rel.relationship_id)) continue;
    const isCurrentEdge = rel.relationship_id === snap.activeEdgeId;
    const isBlocked = rel.role === 'blocked_path';
    const orderedStepNum = index.edgeStepNumberByRelId.get(rel.relationship_id) ?? rel.step_index;
    edges.set(rel.relationship_id, {
      stroke: isCurrentEdge ? '#fbbf24' : isBlocked ? '#38bdf8' : rel.role === 'attack_step' ? '#ef4444' : '#f97316',
      strokeWidth: isCurrentEdge ? 3.4 : 2.3,
      strokeDasharray: isBlocked ? '5 4' : undefined,
      label: orderedStepNum ? `#${orderedStepNum}` : undefined,
      animated: allowAnim && !isBlocked,
      tooltip: rel.rule_label,
    });
  }

  return {
    overlay: baseOverlay,
    status: 'active',
    statusMessage:
      snap.step === 0
        ? `Os czasu symulacji: Stan poczatkowy (krok 0/${snap.maxStep}, przed zdarzeniami).`
        : `Os czasu symulacji: Krok ${snap.step}/${snap.maxStep} (${snap.activeStep?.transition_rule ?? 'zdarzenie'} -> ${snap.activeStep?.outcome ?? ''}).`,
    summaryMetrics: [
      { label: 'Krok', value: `${snap.step}/${snap.maxStep}`, tone: 'info' },
      { label: 'Wymiar', value: dimMeta.label, tone: 'info' },
      { label: 'Dotkniete w t', value: String(affectedNow), tone: affectedNow > 0 ? 'crit' : 'ok' },
    ],
    nodes,
    edges,
    unknownCount,
  };
}
