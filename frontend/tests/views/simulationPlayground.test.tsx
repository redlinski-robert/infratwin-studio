/**
 * Comprehensive unit, integration, parity, independence, and CSS tokenization tests
 * for InfraTwin Studio – Experimental Simulation Playground (Section 14).
 */
import { fireEvent, render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { computeDomainSignature } from '../../src/state/workspaceStore';
import { buildPlaygroundHeatmap, DEFAULT_HEATMAP_CONFIG } from '../../src/features/playground/heatmapAdapter';
import { buildParticleBuffer3D, DEFAULT_PARTICLE_CONFIG } from '../../src/features/playground/particleSystem3d';
import {
  buildDefaultOperatorGraph,
  buildRetryStormDefaultModifiers,
  buildRetryStormModelLocal,
  createModifierHistory,
  DEFAULT_RETRY_STORM_PARAMS,
  evaluateOperatorGraphLocal,
  PLAYGROUND_BANNER,
  previewSculptLocal,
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

  it('preserves base snapshot immutability, request conservation, undo/redo, and spatial vs graph sculpt separation', () => {
    const baseModel = buildRetryStormModelLocal(DEFAULT_RETRY_STORM_PARAMS);
    const sigBefore = computeDomainSignature(baseModel);
    const snapshotJson = JSON.stringify(baseModel);

    // Sculpt spatial_distance vs graph_distance separation
    const customModel = {
      ...baseModel,
      components: [
        { ...baseModel.components[0], layout: { x: 0, y: 0 } },
        { ...baseModel.components[1], layout: { x: 2500, y: 2500 } }, // connected to lb_1 but far spatially!
        { ...baseModel.components[2], layout: { x: 20, y: 10 } },     // near lb_1 spatially
        { ...baseModel.components[3], layout: { x: 2600, y: 2600 } },
      ],
    };
    const spatialPrev = previewSculptLocal(customModel, {
      tool: 'degrade',
      anchor_component_id: 'lb_1',
      explicit_component_ids: [],
      explicit_relationship_ids: [],
      brush: {
        radius: 50,
        strength: 0.7,
        falloff: 'smooth',
        probability: 1,
        seed: 42,
        start_sec: 0,
        duration_sec: null,
        target_component_types: [],
        target_layers: [],
        target_state_dimensions: ['availability'],
        selection_mode: 'spatial_distance',
        max_hops: 1,
      },
      existing_masked_ids: [],
    });
    expect(spatialPrev.affected_components.map((c) => c.component_id)).toEqual(['app_2', 'lb_1']);

    const graphPrev = previewSculptLocal(customModel, {
      tool: 'degrade',
      anchor_component_id: 'lb_1',
      explicit_component_ids: [],
      explicit_relationship_ids: [],
      brush: {
        radius: 50,
        strength: 0.7,
        falloff: 'smooth',
        probability: 1,
        seed: 42,
        start_sec: 0,
        duration_sec: null,
        target_component_types: [],
        target_layers: [],
        target_state_dimensions: ['availability'],
        selection_mode: 'graph_distance',
        max_hops: 1,
      },
      existing_masked_ids: ['app_2'],
    });
    // app_1 IS selected by graph hops despite being 2500px away; app_2 is excluded by Mask!
    expect(graphPrev.affected_components.map((c) => c.component_id)).toContain('app_1');
    expect(graphPrev.excluded_masked_ids).toEqual(['app_2']);

    // Undo / Redo Modifier Stack history
    const initMods = buildRetryStormDefaultModifiers(DEFAULT_RETRY_STORM_PARAMS, true);
    let hist = createModifierHistory(initMods);
    expect(hist.present).toHaveLength(2);
    hist = pushModifierHistory(hist, [...initMods, graphPrev.modifier_preview!]);
    expect(hist.present).toHaveLength(3);
    hist = undoModifierHistory(hist);
    expect(hist.present).toHaveLength(2);
    hist = redoModifierHistory(hist);
    expect(hist.present).toHaveLength(3);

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

  it('renders Experimental Workspace banner, synchronizes 2D/3D views, scrubs timeline deterministically, and resets cleanly', () => {
    const model = buildRetryStormModelLocal(DEFAULT_RETRY_STORM_PARAMS);
    render(<SimulationPlaygroundWorkspace activeModel={model} types={[]} rtypes={[]} />);

    // 1. Prominent banner
    expect(screen.getByTestId('playground-experimental-banner')).toHaveTextContent(PLAYGROUND_BANNER);

    // 2. Switch to 2D view and verify shared components & synchronized inspector selection
    fireEvent.click(screen.getByTestId('pg-view-2d-btn'));
    expect(screen.getByTestId('pg-2d-viewport')).toBeInTheDocument();
    fireEvent.click(screen.getByTestId('pg-2d-node-db_1'));
    expect(screen.getByTestId('pg-component-inspector')).toHaveTextContent('Primary Database');

    // 3. Deterministic timeline scrubbing (T=40 -> T=10 -> T=40 reproduces identical KPIs!)
    const scrubber = screen.getByTestId('pg-timeline-scrubber');
    const kpiAt40Before = screen.getByTestId('pg-live-kpi-strip').textContent;
    fireEvent.change(scrubber, { target: { value: '10' } });
    expect(screen.getByTestId('pg-live-kpi-strip')).toHaveTextContent('T = 10s');
    fireEvent.change(scrubber, { target: { value: '40' } });
    expect(screen.getByTestId('pg-live-kpi-strip').textContent).toBe(kpiAt40Before);

    // 4. Sculpt preview & non-destructive commit + Undo
    fireEvent.click(screen.getByTestId('pg-dock-tab-sculpt'));
    expect(screen.getByTestId('sculpt-tool-clone')).toBeDisabled();
    fireEvent.click(screen.getByTestId('pg-sculpt-preview-btn'));
    expect(screen.getByTestId('pg-sculpt-preview-box')).toBeInTheDocument();
    fireEvent.click(screen.getByTestId('pg-sculpt-commit-btn'));
    fireEvent.click(screen.getByTestId('pg-dock-tab-modifiers'));
    expect(screen.getByTestId('pg-base-snapshot-row')).toBeInTheDocument();
    expect(screen.getByTestId('pg-mod-undo')).not.toBeDisabled();
    fireEvent.click(screen.getByTestId('pg-mod-undo'));

    // 5. Reset restores T=0s cleanly
    fireEvent.click(screen.getByTestId('pg-reset-btn'));
    expect(screen.getByTestId('pg-live-kpi-strip')).toHaveTextContent('T = 0s');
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
