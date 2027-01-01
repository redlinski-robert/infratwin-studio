/**
 * Comprehensive unit, integration, parity, independence, UX regression, and CSS tokenization tests
 * for InfraTwin Studio – Experimental Simulation Playground V2.
 */
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { computeDomainSignature, workspaceStore } from '../../src/state/workspaceStore';
import { WorkspaceTabBar } from '../../src/components/WorkspaceTabBar';
import { Layer3DViewport } from '../../src/features/layer3d/Layer3DViewport';
import { buildHeatmapV2Output, DEFAULT_HEATMAP_V2_CONFIG } from '../../src/features/playground/heatmapV2Adapter';
import { buildParticleBufferV2, DEFAULT_PARTICLE_V2_CONFIG } from '../../src/features/playground/particleSystemV2';
import {
  buildDefaultScenarioV2Local,
  checkBlueprintPortCompatibility,
  computeRadarSpectrumLocal,
  createScenarioHistory,
  evaluateBlueprintPreviewLocal,
  evaluateCurveLocal,
  evaluateSafeExpressionLocal,
  PLAYGROUND_V2_BANNER,
  pushScenarioHistory,
  remapScenarioForModel,
  runPlaygroundV2FallbackLocal,
  validateBlueprintLocal,
} from '../../src/features/playground/playgroundV2Local';
import {
  buildRetryStormModelLocal,
  DEFAULT_RETRY_STORM_PARAMS,
  runPlaygroundSimulationLocal,
  runRetryStormLocal,
  sampleNoiseSeriesLocal,
} from '../../src/features/playground/playgroundEngine';
import { SimulationPlaygroundWorkspace } from '../../src/features/playground/SimulationPlaygroundWorkspace';
import { VisualizationPanelV2 } from '../../src/features/playground/WorkspacePanelsV2';
import { projectGraphTo3D } from '../../src/features/layer3d/projection3d';
import { createDefaultLayer3DState } from '../../src/features/layer3d/types3d';
import type { InfraModel } from '../../src/types/infratwin';
import type { NoiseKind } from '../../src/features/playground/types';
import type { BlueprintGraphSpec } from '../../src/features/playground/typesV2';

const mockPlaygroundV2Simulate = vi.fn();
const mockPlaygroundRunRetryStorm = vi.fn();

vi.mock('../../src/api/client', () => {
  class MockApiRequestError extends Error {
    status: number;
    constructor(message: string, status: number) {
      super(message);
      this.name = 'ApiRequestError';
      this.status = status;
    }
  }
  return {
    ApiRequestError: MockApiRequestError,
    api: {
      playgroundRunRetryStorm: (...args: unknown[]) => mockPlaygroundRunRetryStorm(...args),
      playgroundV2Simulate: (...args: unknown[]) => mockPlaygroundV2Simulate(...args),
    },
  };
});

beforeEach(() => {
  mockPlaygroundRunRetryStorm.mockReset().mockRejectedValue(new Error('offline_test'));
  mockPlaygroundV2Simulate.mockReset().mockRejectedValue(new Error('offline_test'));
});

describe('Simulation Playground V2 - Core Engine, Validation, UX Regressions & Guardrails', () => {
  it('verifies Blueprint V2 determinism, unit/type checks, pure cycle rejection vs Delay feedback', () => {
    const sc = buildDefaultScenarioV2Local('exp_a');
    const res = runPlaygroundV2FallbackLocal(sc);
    const frame35 = res.frames[35];

    const r1 = evaluateBlueprintPreviewLocal(sc.blueprints[0], frame35, sc.custom_functions, sc.curves, sc.noise_library);
    const r2 = evaluateBlueprintPreviewLocal(sc.blueprints[0], frame35, sc.custom_functions, sc.curves, sc.noise_library);
    expect(r1.validation.valid).toBe(true);
    expect(r1.outputValue).toBe(r2.outputValue);

    const cyclic: BlueprintGraphSpec = {
      id: 'cyc',
      name: 'Pure Cycle',
      description: '',
      version: 1,
      kind: 'pure_function',
      nodes: [
        { id: 'a', op_type: 'add', label: 'A', params: {}, x: 0, y: 0 },
        { id: 'b', op_type: 'add', label: 'B', params: {}, x: 100, y: 0 },
      ],
      edges: [
        { id: 'e1', source_node: 'a', source_port: 'out', target_node: 'b', target_port: 'a' },
        { id: 'e2', source_node: 'b', source_port: 'out', target_node: 'a', target_port: 'a' },
      ],
      comments: [],
      output_node_id: 'b',
      output_port_name: 'out',
      exposed_inputs: [],
    };
    const vCyc = validateBlueprintLocal(cyclic);
    expect(vCyc.valid).toBe(false);
    expect(vCyc.issues.some((i) => i.code === 'CYCLE_DETECTED')).toBe(true);

    // Feedback broken explicitly via Delay node is valid
    const delayFeedback: BlueprintGraphSpec = {
      ...cyclic,
      id: 'fb_ok',
      nodes: [
        { id: 'c1', op_type: 'constant', label: '1', params: { value: 1 }, x: 0, y: 0 },
        { id: 'add', op_type: 'add', label: 'Add', params: {}, x: 120, y: 0 },
        { id: 'dly', op_type: 'delay', label: 'Delay', params: { delay_ticks: 1, initial: 0 }, x: 240, y: 0 },
      ],
      edges: [
        { id: 'e1', source_node: 'c1', source_port: 'out', target_node: 'add', target_port: 'a' },
        { id: 'e2', source_node: 'dly', source_port: 'out', target_node: 'add', target_port: 'b' },
        { id: 'e3', source_node: 'add', source_port: 'out', target_node: 'dly', target_port: 'x' },
      ],
      output_node_id: 'add',
    };
    const vFb = validateBlueprintLocal(delayFeedback);
    expect(vFb.valid).toBe(true);
    expect(vFb.feedback_edges).toContain('e3');

    // Unit mismatch: percentage (%) -> duration (s) rejected unless Convert Unit is inserted
    const unitBad: BlueprintGraphSpec = {
      ...cyclic,
      id: 'unit_bad',
      nodes: [
        { id: 'err', op_type: 'get_error_rate', label: 'Err', params: { component_id: 'lb_1' }, x: 0, y: 0 },
        { id: 'req', op_type: 'request_retry', label: 'Retry', params: {}, x: 120, y: 0 },
      ],
      edges: [
        { id: 'e1', source_node: 'err', source_port: 'error_pct', target_node: 'req', target_port: 'delay_sec' },
      ],
      output_node_id: 'req',
    };
    const vUnit = validateBlueprintLocal(unitBad);
    expect(vUnit.valid).toBe(false);
    expect(vUnit.issues.some((i) => i.code === 'PORT_INCOMPATIBLE')).toBe(true);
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

  it('preserves base snapshot immutability, request conservation, scenario history undo/redo, and Retry Storm A/B/C', () => {
    const baseModel = buildRetryStormModelLocal(DEFAULT_RETRY_STORM_PARAMS);
    const sigBefore = computeDomainSignature(baseModel);
    const snapshotJson = JSON.stringify(baseModel);

    // Scenario History push & cursor navigation
    const sc0 = buildDefaultScenarioV2Local('exp_a');
    let hist = createScenarioHistory(sc0, 'Initial');
    expect(hist.entries).toHaveLength(1);
    const sc1 = { ...sc0, seed: 99 };
    hist = pushScenarioHistory(hist, sc1, 'scenario', 'Changed seed');
    expect(hist.entries).toHaveLength(2);
    expect(hist.entries[hist.cursor].snapshot.seed).toBe(99);

    // Non-destructive relationship deactivation simulation preserves base snapshot & conservation
    const simCut = runPlaygroundSimulationLocal({
      scenario_id: 'cut_check',
      scenario_name: 'Cut Check',
      model: baseModel,
      duration_sec: 15,
      dt_sec: 1,
      seed: 42,
      actors: [],
      modifiers: [
        {
          id: 'mod_cut_lb_app2',
          order: 100,
          enabled: true,
          name: 'Deactivate LB->app_2',
          modifier_type: 'relationship_deactivation',
          params: {},
          scope: {
            component_ids: ['app_2'],
            relationship_ids: ['rel_lb_app2'],
            layers: [],
            component_types: [],
            selection_mode: 'explicit_selection',
          },
          time_window: null,
          priority: 150,
          conflict_policy: 'priority_wins',
        },
      ],
      operators: [],
    });
    expect(simCut.summary.request_conservation_ok).toBe(true);

    // Retry Storm A/B/C conservation & immutability
    const comp = runRetryStormLocal(DEFAULT_RETRY_STORM_PARAMS);
    expect(comp.scenario_a_normal.summary.request_conservation_ok).toBe(true);
    expect(comp.scenario_b_fixed_retry.summary.request_conservation_ok).toBe(true);
    expect(comp.scenario_c_exp_backoff_jitter.summary.request_conservation_ok).toBe(true);
    expect(comp.scenario_b_fixed_retry.summary.attempt_conservation_ok).toBe(true);
    expect(computeDomainSignature(baseModel)).toBe(sigBefore);
    expect(JSON.stringify(baseModel)).toBe(snapshotJson);
  });

  it('remaps arbitrary Studio Models cleanly and runs local fallback with real domain signatures & checkpoints', () => {
    const studioModel: InfraModel = {
      schema_version: '0.1',
      components: [
        { id: 'edge_gw', name: 'Edge Gateway', type_key: 'load_balancer', type_version: 1, properties: { max_rps: 250 }, layout: { x: 40, y: 120 } },
        { id: 'svc_orders', name: 'Orders API', type_key: 'web_service', type_version: 1, properties: { max_rps: 110 }, layout: { x: 260, y: 120 } },
        { id: 'pg_main', name: 'Primary DB', type_key: 'database', type_version: 1, properties: { max_rps: 200 }, layout: { x: 480, y: 120 } },
      ],
      relationships: [
        { id: 'r1', source: 'edge_gw', target: 'svc_orders', type_key: 'routes_to', properties: {} },
        { id: 'r2', source: 'svc_orders', target: 'pg_main', type_key: 'depends_on', properties: {} },
      ],
    };
    const remapped = remapScenarioForModel(buildDefaultScenarioV2Local('exp_a'), studioModel);
    expect(remapped.blueprints[0].nodes.find((n) => n.id === 'n_err')?.params.component_id).toBe('edge_gw');
    expect(remapped.populations[0].preferences.target_weights).toEqual({ edge_gw: 1 });
    // Hardcoded app_1/app_2 clips & markers are stripped from Studio Model (population-only markers stay valid)
    expect(remapped.timeline.markers.every((m) => !m.target_ids.includes('app_2'))).toBe(true);
    expect(remapped.timeline.clips.every((c) => !c.target_ids.includes('app_1') && !c.target_ids.includes('db_1'))).toBe(true);

    const res = runPlaygroundV2FallbackLocal({ ...remapped, duration_sec: 30, dt_sec: 0.5 });
    expect(res.frames).toHaveLength(60);
    expect(res.checkpoints.length).toBeGreaterThanOrEqual(2);
    expect(res.summary.base_domain_signature).toBe(computeDomainSignature(studioModel));
    expect(res.summary.base_snapshot_immutable).toBe(true);
    expect(res.summary.request_conservation_ok).toBe(true);
    expect(res.summary.total_completed_requests).toBeGreaterThan(0);
  });

  it('surfaces HTTP 422 backend validation errors visibly instead of silently masking them with fallback', async () => {
    const { ApiRequestError } = await import('../../src/api/client');
    mockPlaygroundV2Simulate.mockRejectedValue(
      new ApiRequestError('Agent-Based mode exceeds 2000 actor cap.', 422)
    );
    const model = buildRetryStormModelLocal(DEFAULT_RETRY_STORM_PARAMS);
    render(<SimulationPlaygroundWorkspace activeModel={model} types={[]} rtypes={[]} />);

    const banner = await screen.findByTestId('pg2-sim-error-banner');
    expect(banner).toHaveTextContent('HTTP 422');
    expect(banner).toHaveTextContent('Agent-Based mode exceeds 2000 actor cap');
    // Stale indicator stays active because backend rejected the scenario
    expect(screen.getByTestId('pg2-viewport-stale-banner')).toBeInTheDocument();
  });

  it('commits exactly ONE History entry per drag gesture in Timeline, Radar Chart, and Curve Editor', async () => {
    const model = buildRetryStormModelLocal(DEFAULT_RETRY_STORM_PARAMS);
    render(<SimulationPlaygroundWorkspace activeModel={model} types={[]} rtypes={[]} />);

    const dispatchPointer = (el: Element, type: 'pointerdown' | 'pointermove' | 'pointerup', coords: { clientX: number; clientY: number }) => {
      const ev = new MouseEvent(type, { bubbles: true, cancelable: true, clientX: coords.clientX, clientY: coords.clientY });
      fireEvent(el, ev);
    };

    const historyCount = () => Number(screen.getByTestId('pg2-tab-history').querySelector('.pg2-tab-count')?.textContent ?? '0');
    const initialCount = historyCount();

    // 1. Timeline clip drag (5 pointermove steps -> commits ONLY ONCE on pointerup)
    const clipEl = screen.getByTestId('pg2-clip-clip_traffic_shift_15');
    const tracksBody = clipEl.closest('.pg2-tl-tracks-body') as HTMLElement;
    const lane = tracksBody.querySelector('.pg2-tl-lane') as HTMLElement;
    vi.spyOn(lane, 'getBoundingClientRect').mockReturnValue({
      left: 0, top: 0, right: 600, bottom: 28, width: 600, height: 28, x: 0, y: 0, toJSON: () => ({}),
    });
    dispatchPointer(clipEl, 'pointerdown', { clientX: 75, clientY: 14 });
    for (const cx of [90, 105, 120, 135, 150]) {
      dispatchPointer(tracksBody, 'pointermove', { clientX: cx, clientY: 14 });
    }
    expect(historyCount()).toBe(initialCount); // ZERO history spam during drag!
    dispatchPointer(tracksBody, 'pointerup', { clientX: 150, clientY: 14 });
    expect(historyCount()).toBe(initialCount + 1); // EXACTLY 1 commit!
    expect(clipEl.style.left).not.toContain('NaN');

    // 2. Radar Chart vertex drag (5 pointermove steps -> commits ONLY ONCE on pointerup)
    fireEvent.click(screen.getByTestId('pg2-tab-actors'));
    const radarSvg = screen.getByTestId('pg2-radar-svg');
    vi.spyOn(radarSvg, 'getBoundingClientRect').mockReturnValue({
      left: 0, top: 0, right: 390, bottom: 370, width: 390, height: 370, x: 0, y: 0, toJSON: () => ({}),
    });
    const vertex = screen.getByTestId('radar-vertex-activity');
    const beforeRadar = historyCount();
    dispatchPointer(vertex, 'pointerdown', { clientX: 195, clientY: 110 });
    for (const cy of [100, 90, 80, 75, 70]) {
      dispatchPointer(radarSvg, 'pointermove', { clientX: 195, clientY: cy });
    }
    expect(historyCount()).toBe(beforeRadar);
    dispatchPointer(radarSvg, 'pointerup', { clientX: 195, clientY: 70 });
    expect(historyCount()).toBe(beforeRadar + 1);

    // 3. Curve Editor keyframe drag (4 pointermove steps -> commits ONLY ONCE on pointerup)
    fireEvent.click(screen.getByTestId('pg2-tab-functions_signals'));
    fireEvent.click(screen.getByTestId('pg2-subtab-curves'));
    const curveSvg = screen.getByTestId('pg2-curve-svg');
    vi.spyOn(curveSvg, 'getBoundingClientRect').mockReturnValue({
      left: 0, top: 0, right: 580, bottom: 225, width: 580, height: 225, x: 0, y: 0, toJSON: () => ({}),
    });
    const pt = screen.getByTestId('pg2-curve-pt-1');
    const beforeCurve = historyCount();
    dispatchPointer(pt, 'pointerdown', { clientX: 110, clientY: 80 });
    for (const cy of [95, 110, 125, 140]) {
      dispatchPointer(curveSvg, 'pointermove', { clientX: 140, clientY: cy });
    }
    expect(historyCount()).toBe(beforeCurve);
    dispatchPointer(curveSvg, 'pointerup', { clientX: 140, clientY: 140 });
    await waitFor(() => expect(historyCount()).toBe(beforeCurve + 1));
  });

  it('synchronizes isolationThreshold when switching Heatmap V2 metric', () => {
    const sc = buildDefaultScenarioV2Local('exp_a');
    const res = runPlaygroundV2FallbackLocal(sc);
    const out = buildHeatmapV2Output(sc.model, res.frames[35], DEFAULT_HEATMAP_V2_CONFIG, null, null);
    const onChangeHeatmap = vi.fn();

    render(
      <VisualizationPanelV2
        heatmapConfig={DEFAULT_HEATMAP_V2_CONFIG}
        heatmapOutput={out}
        particleConfig={DEFAULT_PARTICLE_V2_CONFIG}
        renderedParticles={42}
        onChangeHeatmap={onChangeHeatmap}
        onChangeParticles={vi.fn()}
      />
    );

    fireEvent.change(screen.getByTestId('pg2-heatmap-metric-select'), { target: { value: 'latency_ms' } });
    expect(onChangeHeatmap).toHaveBeenCalledTimes(1);
    const nextCfg = onChangeHeatmap.mock.calls[0][0];
    expect(nextCfg.metric).toBe('latency_ms');
    expect(nextCfg.isolationThreshold).toBe(nextCfg.warnThreshold);
    expect(nextCfg.isolationThreshold).toBeGreaterThan(100);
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

    // Radar P10-P90, physical units & 24 canonical dimensions synced with backend (4 P4 unimplemented)
    const rad = computeRadarSpectrumLocal(sc.populations[0]);
    expect(rad.axes).toHaveLength(24);
    expect(rad.axes.filter((a) => !a.implemented).map((a) => a.id).sort()).toEqual([
      'concurrency',
      'idle_time',
      'security_awareness',
      'session_duration',
    ]);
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

  it('Layer3DViewport with useExternalOverlayEval renders Playground Heatmap V2 even when workspaceStore activeOverlayKey is null or another Studio overlay', async () => {
    const sc = buildDefaultScenarioV2Local('exp_a');
    const res = runPlaygroundV2FallbackLocal(sc);
    const hmV2 = buildHeatmapV2Output(sc.model, res.frames[35], DEFAULT_HEATMAP_V2_CONFIG, null, 'app_1');
    expect(hmV2.overlayEval).not.toBeNull();

    const received: Array<string | null> = [];
    act(() => {
      workspaceStore.setActiveOverlayKey(null);
    });

    const { rerender } = render(
      <Layer3DViewport
        contextKey="pg_test_external_overlay"
        components={sc.model.components}
        relationships={sc.model.relationships}
        resolvedEdges={[]}
        typeMap={new Map()}
        visibilityByNode={new Map()}
        liveLayoutById={new Map(sc.model.components.map((c) => [c.id, c.layout]))}
        selection={null}
        onSelect={vi.fn()}
        activeOverlayEval={hmV2.overlayEval}
        graphDetail="standard"
        useExternalOverlayEval
        isolateEditorFilters
        onEffectiveOverlayEval={(ev) => received.push(ev?.overlay.key ?? null)}
      />
    );

    await waitFor(() => {
      expect(received).toContain(hmV2.overlayEval!.overlay.key);
    });

    // Even if the main Studio Editor has a different overlay selected, Playground 3D keeps Heatmap V2
    received.length = 0;
    act(() => {
      workspaceStore.setActiveOverlayKey('sec_vulnerabilities');
    });
    rerender(
      <Layer3DViewport
        contextKey="pg_test_external_overlay"
        components={sc.model.components}
        relationships={sc.model.relationships}
        resolvedEdges={[]}
        typeMap={new Map()}
        visibilityByNode={new Map()}
        liveLayoutById={new Map(sc.model.components.map((c) => [c.id, c.layout]))}
        selection={null}
        onSelect={vi.fn()}
        activeOverlayEval={hmV2.overlayEval}
        graphDetail="standard"
        useExternalOverlayEval
        isolateEditorFilters
        onEffectiveOverlayEval={(ev) => received.push(ev?.overlay.key ?? null)}
      />
    );

    await waitFor(() => {
      expect(received.every((k) => k === hmV2.overlayEval!.overlay.key)).toBe(true);
    });
    act(() => {
      workspaceStore.setActiveOverlayKey(null);
    });
  });

  it('WorkspaceTabBar respects visualization.experimental_simulation_playground flag via workspaceStore', () => {
    act(() => {
      workspaceStore.setExperimentalPlaygroundEnabled(true);
    });
    const { rerender } = render(
      <WorkspaceTabBar
        activeTab="editor"
        hasTwin
        busy={false}
        modelVulnMatch={null}
        onSelectTab={vi.fn()}
        onRunAnalysis={vi.fn()}
        onOpenGraphExplorer={vi.fn()}
      />
    );

    fireEvent.click(screen.getByRole('button', { name: /Symulacje|Simulations/i }));
    expect(
      screen.getByRole('button', { name: /Symulacja zachowań aktorów|Behavioral Actor Simulation/i })
    ).toBeVisible();

    act(() => {
      workspaceStore.setExperimentalPlaygroundEnabled(false);
    });
    rerender(
      <WorkspaceTabBar
        activeTab="editor"
        hasTwin
        busy={false}
        modelVulnMatch={null}
        onSelectTab={vi.fn()}
        onRunAnalysis={vi.fn()}
        onOpenGraphExplorer={vi.fn()}
      />
    );
    expect(
      screen.queryByRole('button', { name: /Symulacja zachowań aktorów|Behavioral Actor Simulation/i })
    ).not.toBeInTheDocument();

    act(() => {
      workspaceStore.setExperimentalPlaygroundEnabled(true);
    });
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
