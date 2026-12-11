/**
 * Isolated Rendering / Particle Buffer & Heatmap Adapter Benchmark for Simulation Playground.
 * Separates frontend visual preparation cost (particles + heatmap + 3D projection) from backend compute.
 */
import { performance } from 'node:perf_hooks';
import { projectGraphTo3D } from '../src/features/layer3d/projection3d';
import { createDefaultLayer3DState } from '../src/features/layer3d/types3d';
import { buildPlaygroundHeatmap, DEFAULT_HEATMAP_CONFIG } from '../src/features/playground/heatmapAdapter';
import { buildParticleBuffer3D, DEFAULT_PARTICLE_CONFIG } from '../src/features/playground/particleSystem3d';
import { DEFAULT_RETRY_STORM_PARAMS, runRetryStormLocal } from '../src/features/playground/playgroundEngine';

function median(vals: number[]): number {
  const s = vals.slice().sort((a, b) => a - b);
  return s[Math.floor(s.length / 2)] ?? 0;
}

const comp = runRetryStormLocal(DEFAULT_RETRY_STORM_PARAMS);
const model = comp.base_model;
const frameT40 = comp.scenario_b_fixed_retry.frames[40];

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

const caps = [100, 500, 1200, 5000];
const rows = [];

for (const maxParticles of caps) {
  const pool = new Float32Array(maxParticles * 8);
  const particleTimes: number[] = [];
  const heatmapTimes: number[] = [];
  let renderedCount = 0;

  // Warmup
  for (let w = 0; w < 20; w += 1) {
    buildParticleBuffer3D(frameT40.edge_flows, scene, elev, w * 0.016, {
      ...DEFAULT_PARTICLE_CONFIG,
      maxParticles,
      aggregationFactor: 1,
      density: 4.0,
    }, pool);
  }

  for (let i = 0; i < 120; i += 1) {
    const t0 = performance.now();
    const res = buildParticleBuffer3D(frameT40.edge_flows, scene, elev, i * 0.016, {
      ...DEFAULT_PARTICLE_CONFIG,
      maxParticles,
      aggregationFactor: 1,
      density: 4.0,
    }, pool);
    particleTimes.push(performance.now() - t0);
    renderedCount = res.count;

    const h0 = performance.now();
    buildPlaygroundHeatmap(model, frameT40, DEFAULT_HEATMAP_CONFIG, scene);
    heatmapTimes.push(performance.now() - h0);
  }

  const medPartMs = median(particleTimes);
  const medHeatMs = median(heatmapTimes);
  const totalCpuFrameMs = medPartMs + medHeatMs;
  const maxTheoreticalFps = totalCpuFrameMs > 0 ? Math.min(240, Math.round(1000 / Math.max(0.1, totalCpuFrameMs))) : 240;

  rows.push({
    max_particles_cap: maxParticles,
    rendered_particles: renderedCount,
    particle_step_median_ms: Number(medPartMs.toFixed(4)),
    heatmap_step_median_ms: Number(medHeatMs.toFixed(4)),
    combined_frame_prep_ms: Number(totalCpuFrameMs.toFixed(4)),
    fps_headroom_cpu_only: maxTheoreticalFps,
  });
}

console.log(JSON.stringify({ rendering_prep_benchmarks: rows }, null, 2));
