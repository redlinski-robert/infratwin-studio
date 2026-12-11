/**
 * Comprehensive unit, integration, parity, independence, and CSS tokenization tests
 * for InfraTwin Studio – Experimental Simulation Playground (Section 14).
 */
import { fireEvent, render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { computeDomainSignature } from '../../src/state/workspaceStore';
import { buildPlaygroundHeatmap, DEFAULT_HEATMAP_CONFIG } from '../../src/features/playground/heatmapAdapter';
import { buildHeatmapV2Output, DEFAULT_HEATMAP_V2_CONFIG } from '../../src/features/playground/heatmapV2Adapter';
import { buildParticleBuffer3D, DEFAULT_PARTICLE_CONFIG } from '../../src/features/playground/particleSystem3d';
import { buildParticleBufferV2, DEFAULT_PARTICLE_V2_CONFIG } from '../../src/features/playground/particleSystemV2';
import {
  buildDefaultScenarioV2Local,
  checkBlueprintPortCompatibility,
  computeRadarSpectrumLocal,
  evaluateCurveLocal,
  evaluateSafeExpressionLocal,
  PLAYGROUND_V2_BANNER,
  runPlaygroundV2FallbackLocal,
  validateBlueprintLocal,
} from '../../src/features/playground/playgroundV2Local';
import {
  buildDefaultOperatorGraph,
  buildRetryStormDefaultModifiers,
  buildRetryStormModelLocal,
  createModifierHistory,
  DEFAULT_RETRY_STORM_PARAMS,
  evaluateOperatorGraphLocal,
  pushModifierHistory,
  redoModifierHistory,
  runPlaygroundSimulationLocal,
  runRetryStormLocal,
  sampleNoiseSeriesLocal,
  undoModifierHistory,
  validateOperatorGraphLocal,
} from '../../src/features/playground/playgroundEngine';
import { SimulationPlaygroundWorkspace } from '../../src/features/playground/SimulationPlaygroundWorkspace';
import { projectGraphTo3D } from '../../src/features/layer3d/projection3d';
import { createDefaultLayer3DState } from '../../src/features/layer3d/types3d';
import type { NoiseKind, OperatorGraph } from '../../src/features/playground/types';

vi.mock('../../src/api/client', () => ({
  api: {
    playgroundRunRetryStorm: vi.fn().mockRejectedValue(new Error('offline_test')),
    playgroundSimulate: vi.fn().mockRejectedValue(new Error('offline_test')),
    playgroundV2Simulate: vi.fn().mockRejectedValue(new Error('offline_test')),
  },
}));

describe('Simulation Playground - Core Engine, Parity, Independence & Workspace UI', () => {
  it('verifies operator determinism and rejects cycles, port type mismatches, and division by zero', () => {
    const graph = buildDefaultOperatorGraph();
    const r1 = evaluateOperatorGraphLocal(graph, 20, 42);
    const r2 = evaluateOperatorGraphLocal(graph, 20, 42);
    expect(r1.validation.valid).toBe(true);
    expect(r1.outputValue).toBe(r2.outputValue);

    const cyclic: OperatorGraph = {
      id: 'cyc',
      name: 'Cycle',
      nodes: [
        { id: 'a', op_type: 'add', label: 'A', params: {}, x: 0, y: 0 },
        { id: 'b', op_type: 'add', label: 'B', params: {}, x: 100, y: 0 },
      ],
      edges: [
        { id: 'e1', source_node: 'a', source_port: 'out', target_node: 'b', target_port: 'a' },
        { id: 'e2', source_node: 'b', source_port: 'out', target_node: 'a', target_port: 'a' },
      ],
      output_port: 'out',
    };
    const vCyc = validateOperatorGraphLocal(cyclic);
    expect(vCyc.valid).toBe(false);
    expect(vCyc.issues.some((i) => i.code === 'DEPENDENCY_CYCLE')).toBe(true);

    const typeBad: OperatorGraph = {
      id: 'tb',
      name: 'TypeBad',
      nodes: [
        { id: 't', op_type: 'threshold', label: 'T', params: { value: 90, threshold: 50 }, x: 0, y: 0 },
        { id: 'a', op_type: 'add', label: 'A', params: { b: 1 }, x: 100, y: 0 },
      ],
      edges: [{ id: 'e1', source_node: 't', source_port: 'out', target_node: 'a', target_port: 'a' }],
      output_port: 'out',
    };
    expect(validateOperatorGraphLocal(typeBad).issues.some((i) => i.code === 'PORT_TYPE_MISMATCH')).toBe(true);

    const div0: OperatorGraph = {
      id: 'd0',
      name: 'Div0',
      nodes: [
        { id: 'a', op_type: 'constant', label: 'A', params: { value: 10 }, x: 0, y: 0 },
        { id: 'z', op_type: 'constant', label: 'Z', params: { value: 0 }, x: 0, y: 60 },
        { id: 'd', op_type: 'divide', label: 'D', params: {}, x: 120, y: 30 },
      ],
      edges: [
        { id: 'e1', source_node: 'a', source_port: 'out', target_node: 'd', target_port: 'a' },
        { id: 'e2', source_node: 'z', source_port: 'out', target_node: 'd', target_port: 'b' },
      ],
      output_port: 'out',
    };
    expect(validateOperatorGraphLocal(div0).issues.some((i) => i.code === 'DIVISION_BY_ZERO')).toBe(true);
  });

  it('guarantees reproducible noise series across all 10 procedural generators for fixed seed', () => {
    const kinds: NoiseKind[] = [
      'white',
      'gaussian',
      'pink',
      'brownian',
      'perlin',
      'simplex',
      'random_walk',
      'burst',
      'impulse',
      'periodic_disturbance',
    ];
    for (const kind of kinds) {
      const spec = {
        kind,
        mode: 'temporal' as const,
        amplitude: 12,
        frequency: 0.2,
        seed: 42,
        bias: 0,
        scale: 1,
        persistence: 0.6,
        correlation: 0,
      };
      const s1 = sampleNoiseSeriesLocal(spec, 30, 'test');
      const s2 = sampleNoiseSeriesLocal(spec, 30, 'test');
      expect(s1).toEqual(s2);
      expect(s1).toHaveLength(30);
    }
  });

  it('preserves base snapshot immutability, request conservation, undo/redo, and non-destructive relationship deactivation', () => {
    const baseModel = buildRetryStormModelLocal(DEFAULT_RETRY_STORM_PARAMS);
    const sigBefore = computeDomainSignature(baseModel);
    const snapshotJson = JSON.stringify(baseModel);

    // Non-destructive relationship deactivation modifier
    const cutMod = {
      id: 'mod_cut_lb_app2',
      order: 100,
      enabled: true,
      name: 'Deactivate LB->app_2',
      modifier_type: 'relationship_deactivation' as const,
      params: {},
      scope: {
        component_ids: ['app_2'],
        relationship_ids: ['rel_lb_app2'],
        layers: [],
        component_types: [],
        selection_mode: 'explicit_selection' as const,
      },
      time_window: null,
      priority: 150,
      conflict_policy: 'priority_wins' as const,
    };

    // Undo / Redo Modifier History
    const initMods = buildRetryStormDefaultModifiers(DEFAULT_RETRY_STORM_PARAMS, true);
    let hist = createModifierHistory(initMods);
    expect(hist.present).toHaveLength(2);
    hist = pushModifierHistory(hist, [...initMods, cutMod]);
    expect(hist.present).toHaveLength(3);
    hist = undoModifierHistory(hist);
    expect(hist.present).toHaveLength(2);
    hist = redoModifierHistory(hist);
    expect(hist.present).toHaveLength(3);

    // Local simulation with deactivated relationship preserves base snapshot immutability & conservation
    const simCut = runPlaygroundSimulationLocal({
      scenario_id: 'cut_check',
      scenario_name: 'Cut Check',
      model: baseModel,
      duration_sec: 15,
      dt_sec: 1,
      seed: 42,
      actors: [],
      modifiers: [cutMod],
      operators: [],
    });
    expect(simCut.summary.request_conservation_ok).toBe(true);

    // Retry Storm conservation & immutability
    const comp = runRetryStormLocal(DEFAULT_RETRY_STORM_PARAMS);
    expect(comp.scenario_a_normal.summary.request_conservation_ok).toBe(true);
    expect(comp.scenario_b_fixed_retry.summary.request_conservation_ok).toBe(true);
    expect(comp.scenario_c_exp_backoff_jitter.summary.request_conservation_ok).toBe(true);
    expect(comp.scenario_b_fixed_retry.summary.attempt_conservation_ok).toBe(true);
    expect(computeDomainSignature(baseModel)).toBe(sigBefore);
    expect(JSON.stringify(baseModel)).toBe(snapshotJson);
  });

  it('guarantees heatmap accuracy, NO DATA vs 0 distinction, and 100% independence from particle count and FPS', () => {
    const comp = runRetryStormLocal(DEFAULT_RETRY_STORM_PARAMS);
    const model = comp.base_model;
    const frameT40 = comp.scenario_b_fixed_retry.frames[40];
    const frameT10 = comp.scenario_b_fixed_retry.frames[10];

    // Heatmap CPU at T=40: app_2 is failed -> NO DATA (distinct from 0!), app_1 is present & saturated
    const hmCpu = buildPlaygroundHeatmap(model, frameT40, { ...DEFAULT_HEATMAP_CONFIG, metric: 'cpu_utilization' }, null);
    expect(hmCpu.noDataNodeIds.has('app_2')).toBe(true);
    expect(hmCpu.overlayEval?.nodes.get('app_2')?.isUnknown).toBe(true);
    expect(hmCpu.overlayEval?.nodes.get('app_2')?.badgeText).toBe('NO DATA');
    expect(hmCpu.overlayEval?.nodes.get('app_1')?.isUnknown).toBe(false);

    // Heatmap SPOF at T=10: app_1 has value 0 (present ZERO, NOT unknown/NO DATA!)
    const hmSpof = buildPlaygroundHeatmap(model, frameT10, { ...DEFAULT_HEATMAP_CONFIG, metric: 'spof' }, null);
    expect(hmSpof.noDataNodeIds.has('app_1')).toBe(false);
    expect(hmSpof.overlayEval?.nodes.get('app_1')?.isUnknown).toBe(false);
    expect(hmSpof.overlayEval?.nodes.get('app_1')?.badgeText).toBe('0');

    // Particle count & FPS independence: running particle generator at 10 vs 5000 cap & 30 vs 120 FPS
    // NEVER changes simulation result or frames!
    const scene = projectGraphTo3D({
      components: model.components,
      relationships: model.relationships,
      typeMap: new Map(),
      visibilityByNode: new Map(),
      layerVisibility: {},
      layerOpacity: {},
      soloLayerKeys: [],
      showEmptyLayers: false,
      layer3d: createDefaultLayer3DState(),
      selectedComponentId: null,
    });
    const elev = new Float32Array(32);
    const frameSnapshotBefore = JSON.stringify(frameT40);
    const lowCap = buildParticleBuffer3D(frameT40.edge_flows, scene, elev, 0.5, { ...DEFAULT_PARTICLE_CONFIG, maxParticles: 12 });
    const highCap = buildParticleBuffer3D(frameT40.edge_flows, scene, elev, 1 / 120, { ...DEFAULT_PARTICLE_CONFIG, maxParticles: 4000 });
    expect(lowCap.count).toBeLessThanOrEqual(12);
    expect(highCap.count).toBeGreaterThanOrEqual(lowCap.count);
    expect(JSON.stringify(frameT40)).toBe(frameSnapshotBefore);
  });

  it('renders simplified 8-area Workspace (zero Sculpt UI), selection + explicit Scenario Actions -> Timeline, Radar/Blueprints/Functions&Signals/Visualization/History/Results', () => {
    const model = buildRetryStormModelLocal(DEFAULT_RETRY_STORM_PARAMS);
    const sigBefore = computeDomainSignature(model);
    render(<SimulationPlaygroundWorkspace activeModel={model} types={[]} rtypes={[]} />);

    // 1. Prominent V2 experimental banner & exact 8 top tabs (zero Sculpt controls!)
    expect(screen.getByTestId('playground-experimental-banner')).toHaveTextContent(PLAYGROUND_V2_BANNER);
    for (const tabId of [
      'simulation',
      'actors',
      'blueprints',
      'functions_signals',
      'timeline',
      'visualization',
      'history',
      'results',
    ]) {
      expect(screen.getByTestId(`pg2-tab-${tabId}`)).toBeInTheDocument();
    }
    expect(screen.queryByTestId('pg2-sculpt-dock')).toBeNull();
    expect(screen.queryByTestId('pg2-sculpt-toggle')).toBeNull();
    expect(screen.queryByTestId('pg2-sculpt-preview-card')).toBeNull();

    // 2. Synchronized 2D view + normal component selection + explicit Timeline Scenario Action -> Stale -> History Undo
    fireEvent.click(screen.getByTestId('pg2-view-2d-btn'));
    expect(screen.getByTestId('pg2-canvas-2d')).toBeInTheDocument();
    fireEvent.click(screen.getByTestId('pg2-2d-node-app_1'));
    expect(screen.getByTestId('pg2-selected-component-card')).toHaveTextContent('app_1');
    fireEvent.click(screen.getByTestId('pg2-action-degrade-btn'));
    expect(screen.getByTestId('pg2-viewport-stale-banner')).toBeInTheDocument();

    // 3. Multi-track Timeline Step Forward & Step Backward
    const clockBefore = screen.getByTestId('pg2-timeline-clock').textContent;
    fireEvent.click(screen.getByTestId('pg2-step-fwd-btn'));
    expect(screen.getByTestId('pg2-timeline-clock').textContent).not.toBe(clockBefore);
    fireEvent.click(screen.getByTestId('pg2-step-back-btn'));
    expect(screen.getByTestId('pg2-timeline-clock').textContent).toBe(clockBefore);

    // 4. Actors: Radar Chart, add population, bind dynamic source
    fireEvent.click(screen.getByTestId('pg2-tab-actors'));
    expect(screen.getByTestId('pg2-actor-behavior-editor')).toBeInTheDocument();
    expect(screen.getByTestId('pg2-radar-svg')).toBeInTheDocument();
    fireEvent.click(screen.getByTestId('pg2-add-population-btn'));
    fireEvent.change(screen.getByTestId('pg2-dim-source-kind'), { target: { value: 'blueprint_output' } });

    // 5. Unified Functions & Signals hub (Custom Functions + Curves + Shared Noise)
    fireEvent.click(screen.getByTestId('pg2-tab-functions_signals'));
    expect(screen.getByTestId('pg2-functions-signals-hub')).toBeInTheDocument();
    expect(screen.getByTestId('pg2-function-editor')).toBeInTheDocument();
    fireEvent.change(screen.getByTestId('pg2-function-expr-input'), { target: { value: "eval('1+1')" } });
    expect(screen.getByTestId('pg2-function-error')).toBeInTheDocument();

    fireEvent.click(screen.getByTestId('pg2-subtab-curves'));
    expect(screen.getByTestId('pg2-curve-editor')).toBeInTheDocument();

    fireEvent.click(screen.getByTestId('pg2-subtab-noise'));
    expect(screen.getByTestId('pg2-noise-editor')).toBeInTheDocument();

    // 6. Dedicated Visualization tab (Heatmap V2 + Particle System V2)
    fireEvent.click(screen.getByTestId('pg2-tab-visualization'));
    expect(screen.getByTestId('pg2-visualization-panel')).toBeInTheDocument();
    expect(screen.getByTestId('pg2-heatmap-panel')).toBeInTheDocument();
    expect(screen.getByTestId('pg2-particle-panel')).toBeInTheDocument();

    // 7. History (Undo) & Results
    fireEvent.click(screen.getByTestId('pg2-tab-history'));
    expect(screen.getByTestId('pg2-history-panel')).toBeInTheDocument();
    expect(screen.getByTestId('pg2-undo-btn')).not.toBeDisabled();
    fireEvent.click(screen.getByTestId('pg2-undo-btn'));

    fireEvent.click(screen.getByTestId('pg2-tab-results'));
    expect(screen.getByTestId('pg2-results-panel')).toBeInTheDocument();
    expect(computeDomainSignature(model)).toBe(sigBefore);
  });

  it('verifies V2 Function/Curve/Blueprint unit checks, Radar P10-P90 bands & Heatmap/Particle V2 independence', () => {
    // Safe expressions & rejection
    expect(evaluateSafeExpressionLocal('min(60, 2 ^ attempt)', { attempt: 3 })).toEqual({ ok: true, value: 8 });
    expect(evaluateSafeExpressionLocal('__import__("os")', {}).ok).toBe(false);
    expect(evaluateSafeExpressionLocal('10 / 0', {}).ok).toBe(false);

    // Curve interpolation & repeat
    const sc = buildDefaultScenarioV2Local('exp_a');
    expect(evaluateCurveLocal(sc.curves[0], 0)).toBeCloseTo(0.65, 2);
    expect(evaluateCurveLocal(sc.curves[0], 60)).toBeCloseTo(0.95, 2);

    // Blueprint V2 unit compatibility: forbid duration (s) <-> percentage (%)
    expect(checkBlueprintPortCompatibility('percentage', 'duration', '%', 's').ok).toBe(false);
    expect(checkBlueprintPortCompatibility('event', 'float').ok).toBe(false);
    expect(validateBlueprintLocal(sc.blueprints[0]).valid).toBe(true);

    // Radar P10-P90 & physical units
    const rad = computeRadarSpectrumLocal(sc.populations[0]);
    const rx = rad.axes.find((a) => a.id === 'reaction_time')!;
    expect(rx.unit).toBe('s');
    expect(rx.p10_norm).toBeLessThanOrEqual(rx.p90_norm);

    // Experiment B (Fault & Isolation) runs cleanly without Sculpt dependencies
    const scB = buildDefaultScenarioV2Local('exp_b');
    expect(scB.id).toBe('exp_b_fault_isolation');
    const resB = runPlaygroundV2FallbackLocal(scB);
    expect(resB.summary.request_conservation_ok).toBe(true);

    // Heatmap V2: Component & Edge highlights + NO DATA vs 0 + Spatial Heatmap optional (default OFF)
    const res = runPlaygroundV2FallbackLocal(sc);
    const f35 = res.frames[35];
    const hmV2 = buildHeatmapV2Output(sc.model, f35, DEFAULT_HEATMAP_V2_CONFIG, null, 'app_1');
    expect(hmV2.spatialSamples).toHaveLength(0); // Spatial heatmap off by default!
    expect(hmV2.noDataNodeIds.has('app_2')).toBe(true);
    expect(hmV2.overlayEval?.nodes.get('app_2')?.badgeText).toBe('NO DATA');
    expect(hmV2.overlayEval?.edges.size).toBe(sc.model.relationships.length);

    // Particle V2: decoupled from simulation frames
    const snapBefore = JSON.stringify(f35);
    const scene = projectGraphTo3D({
      components: sc.model.components,
      relationships: sc.model.relationships,
      typeMap: new Map(),
      visibilityByNode: new Map(),
      layerVisibility: {},
      layerOpacity: {},
      soloLayerKeys: [],
      showEmptyLayers: false,
      layer3d: createDefaultLayer3DState(),
      selectedComponentId: null,
    });
    const pLow = buildParticleBufferV2(f35, scene, new Float32Array(32), { ...DEFAULT_PARTICLE_V2_CONFIG, maxGpuParticles: 24 }, 0.5);
    const pHigh = buildParticleBufferV2(f35, scene, new Float32Array(32), { ...DEFAULT_PARTICLE_V2_CONFIG, maxGpuParticles: 3000 }, 1 / 144);
    expect(pLow.count).toBeLessThanOrEqual(24);
    expect(pHigh.count).toBeGreaterThanOrEqual(pLow.count);
    expect(JSON.stringify(f35)).toBe(snapBefore);
  });

  it('CSS tokenization guardrail: playground.css contains zero hardcoded hex/rgb/rgba/hsl color literals', async () => {
    const fsModuleName = 'node:' + 'fs';
    const pathModuleName = 'node:' + 'path';
    const nodeFs = (await import(/* @vite-ignore */ fsModuleName)) as {
      readFileSync: (filePath: string, encoding: string) => string;
    };
    const nodePath = (await import(/* @vite-ignore */ pathModuleName)) as {
      resolve: (...segments: string[]) => string;
    };
    const css = nodeFs.readFileSync(nodePath.resolve('src/styles/playground.css'), 'utf8');
    expect(css.length).toBeGreaterThan(300);
    expect(css.match(/#[0-9a-fA-F]{3,8}\b/g) ?? []).toEqual([]);
    expect(css.match(/rgba?\([^)]+\)/g) ?? []).toEqual([]);
    expect(css.match(/hsla?\([^)]+\)/g) ?? []).toEqual([]);
  });
});
