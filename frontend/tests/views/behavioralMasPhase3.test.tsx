import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { BehavioralSimulationRunnerBar } from '../../src/components/BehavioralSimulationRunnerBar';
import {
  buildHeatmapV2Output,
  DEFAULT_HEATMAP_V2_CONFIG,
  HEATMAP_V2_METRICS_META,
} from '../../src/features/playground/heatmapV2Adapter';
import {
  buildParticleBufferV2,
  DEFAULT_PARTICLE_V2_CONFIG,
} from '../../src/features/playground/particleSystemV2';
import { projectGraphTo3D } from '../../src/features/layer3d/projection3d';
import { createDefaultLayer3DState } from '../../src/features/layer3d/types3d';
import { workspaceStore } from '../../src/state/workspaceStore';
import type { InfraModel } from '../../src/types/infratwin';
import type { SimulationTickFrameV2 } from '../../src/features/playground/typesV2';

const mockListActors = vi.fn();
const mockListBehaviorFlows = vi.fn();
const mockRunExperimentCAiSwarm = vi.fn();

vi.mock('../../src/api/client', () => ({
  api: {
    listActors: (...args: unknown[]) => mockListActors(...args),
    listBehaviorFlows: (...args: unknown[]) => mockListBehaviorFlows(...args),
    runExperimentCAiSwarm: (...args: unknown[]) => mockRunExperimentCAiSwarm(...args),
  },
}));

const SWARM_MODEL: InfraModel = {
  schema_version: '0.1',
  components: [
    {
      id: 'llm_gateway',
      name: 'LLM Gateway',
      type_key: 'nginx',
      type_version: 1,
      properties: {},
      layout: { x: 40, y: 60 },
    },
    {
      id: 'blackboard_pg',
      name: 'Blackboard PG',
      type_key: 'postgresql',
      type_version: 1,
      properties: {},
      layout: { x: 240, y: 60 },
    },
    {
      id: 'tool_a',
      name: 'Tool A',
      type_key: 'nginx',
      type_version: 1,
      properties: {},
      layout: { x: 440, y: 60 },
    },
  ],
  relationships: [
    { id: 'r1', source: 'llm_gateway', target: 'blackboard_pg', type_key: 'READS_WRITES', properties: {} },
    { id: 'r2', source: 'blackboard_pg', target: 'tool_a', type_key: 'DEPENDS_ON', properties: {} },
  ],
};

function makeMasTickFrame(): SimulationTickFrameV2 {
  return {
    tick: 30,
    time_sec: 30,
    original_requests: 12,
    retry_requests: 2,
    completed_requests: 10,
    failed_attempts: 4,
    abandoned_requests: 0,
    target_switches: 3,
    pending_requests: 0,
    queue_length: 2,
    throughput_rps: 10,
    latency_ms: 140,
    p95_latency_ms: 380,
    error_rate_pct: 28,
    populations: {},
    components: {
      llm_gateway: {
        component_id: 'llm_gateway',
        availability: 'operational',
        capacity_rps: 60,
        incoming_rps: 12,
        completed_rps: 12,
        failed_rps: 0,
        queue_length: 0,
        queue_saturation_pct: 0,
        latency_ms: 220,
        p95_latency_ms: 250,
        error_rate_pct: 0,
        cpu_utilization_pct: 20,
        memory_utilization_pct: 30,
        network_utilization_pct: 15,
        active_modifier_ids: [],
        metrics: {
          pheromone_intensity: { presence: 'not_applicable', value: null, unit: 'ratio' },
        },
      },
      tool_a: {
        component_id: 'tool_a',
        availability: 'degraded',
        capacity_rps: 18,
        incoming_rps: 14,
        completed_rps: 4,
        failed_rps: 10,
        queue_length: 6,
        queue_saturation_pct: 60,
        latency_ms: 480,
        p95_latency_ms: 620,
        error_rate_pct: 71,
        cpu_utilization_pct: 85,
        memory_utilization_pct: 55,
        network_utilization_pct: 40,
        active_modifier_ids: [],
        metrics: {
          pheromone_intensity: { presence: 'value', value: 0.85, unit: 'ratio' },
        },
      },
    },
    emitters: [
      {
        emitter_kind: 'a2a_message',
        source_id: 'llm_gateway',
        target_id: 'blackboard_pg',
        flow_kind: 'a2a_message',
        rate_rps: 16,
        latency_ms: 35,
        active: true,
      },
    ],
    active_clip_ids: [],
    triggered_marker_ids: [],
  };
}

describe('ADR-016 Phase 3: 3D a2a_message Particles, Pheromone Overlay & Experiment C UI', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    workspaceStore.setLocale('en');
    mockListActors.mockResolvedValue([]);
    mockListBehaviorFlows.mockResolvedValue([]);
  });

  afterEach(() => {
    cleanup();
  });

  it('buildParticleBufferV2 emits GPU particles for a2a_message and honors emitA2AMessage toggle', () => {
    const scene = projectGraphTo3D({
      components: SWARM_MODEL.components,
      relationships: SWARM_MODEL.relationships,
      typeMap: new Map(),
      visibilityByNode: new Map(),
      layerVisibility: {},
      layerOpacity: {},
      soloLayerKeys: [],
      showEmptyLayers: false,
      layer3d: createDefaultLayer3DState(),
      selectedComponentId: null,
    });
    const elevations = new Float32Array(32);
    const frame = makeMasTickFrame();

    const bufOn = buildParticleBufferV2(frame, scene, elevations, DEFAULT_PARTICLE_V2_CONFIG, 1.5);
    expect(bufOn.count).toBeGreaterThan(0);

    const bufOff = buildParticleBufferV2(
      frame,
      scene,
      elevations,
      { ...DEFAULT_PARTICLE_V2_CONFIG, emitA2AMessage: false },
      1.5
    );
    expect(bufOff.count).toBe(0);
  });

  it('buildHeatmapV2Output supports pheromone_intensity metric with honest NO DATA distinction', () => {
    expect(HEATMAP_V2_METRICS_META.pheromone_intensity).toBeDefined();
    const frame = makeMasTickFrame();
    const out = buildHeatmapV2Output(
      SWARM_MODEL,
      frame,
      {
        ...DEFAULT_HEATMAP_V2_CONFIG,
        metric: 'pheromone_intensity',
        minOverride: 0,
        maxOverride: 1,
        warnThreshold: 0.4,
        critThreshold: 0.75,
      },
      null,
      null
    );
    expect(out.presentCount).toBe(1);
    expect(out.noDataNodeIds.has('llm_gateway')).toBe(true);
    expect(out.noDataNodeIds.has('tool_a')).toBe(false);
    expect(out.criticalCount).toBe(1);
  });

  it('BehavioralSimulationRunnerBar runs Experiment C (C1 vs C2) and renders comparison metrics + 5 invariants badge', async () => {
    mockRunExperimentCAiSwarm.mockResolvedValue({
      experiment: 'experiment_c_ai_swarm_cascade',
      seed: 42,
      duration_sec: 120,
      model: SWARM_MODEL,
      c1_naive: {},
      c2_guarded: {},
      comparison: {
        call_amplification_c1: 18.4,
        call_amplification_c2: 4.8,
        llm_429_rate_pct_c1: 52.5,
        llm_429_rate_pct_c2: 6.2,
        polling_overhead_rps_c1: 9.5,
        polling_overhead_rps_c2: 0.0,
        lock_contention_pct_c1: 48.0,
        lock_contention_pct_c2: 12.0,
        tool_b_share_during_fault_pct_c1: 50.1,
        tool_b_share_during_fault_pct_c2: 87.4,
        final_poisoned_ratio_c1: 0.16,
        final_poisoned_ratio_c2: 0.01,
        post_incident_success_pct_c1: 40.0,
        post_incident_success_pct_c2: 92.0,
        wall_time_total_ms: 42.3,
        all_invariants_ok: true,
      },
    });

    render(<BehavioralSimulationRunnerBar projectId="proj-1" model={SWARM_MODEL} />);
    fireEvent.click(screen.getByTestId('bas-runner-toggle'));
    await waitFor(() => expect(screen.getByTestId('bas-runner-expc-btn')).toBeVisible());
    fireEvent.click(screen.getByTestId('bas-runner-expc-btn'));

    await waitFor(() => expect(screen.getByTestId('bas-expc-comparison')).toBeVisible());
    expect(mockRunExperimentCAiSwarm).toHaveBeenCalledWith('proj-1', 42, 120);
    expect(screen.getByTestId('bas-expc-invariants')).toHaveTextContent('All 5 MAS Invariants: OK');
    expect(screen.getByTestId('bas-expc-comparison')).toHaveTextContent('87.4%');
  });
});
