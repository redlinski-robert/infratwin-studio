/**
 * Isolated Rendering / Particle V2 Buffer & Heatmap V2 Adapter Benchmark for Simulation Playground V2.
 * Separates frontend visual preparation cost (particles + heatmap + 3D projection) from backend compute.
 */
import { performance } from 'node:perf_hooks';
import { projectGraphTo3D } from '../src/features/layer3d/projection3d';
import { createDefaultLayer3DState } from '../src/features/layer3d/types3d';
import { buildHeatmapV2Output, DEFAULT_HEATMAP_V2_CONFIG } from '../src/features/playground/heatmapV2Adapter';
import { buildParticleBufferV2, DEFAULT_PARTICLE_V2_CONFIG } from '../src/features/playground/particleSystemV2';
import { buildDefaultScenarioV2Local, runPlaygroundV2FallbackLocal } from '../src/features/playground/playgroundV2Local';

function median(vals: number[]): number {
  const s = vals.slice().sort((a, b) => a - b);
  return s[Math.floor(s.length / 2)] ?? 0;
}

const scenario = buildDefaultScenarioV2Local('exp_a');
const sim = runPlaygroundV2FallbackLocal(scenario);
const model = scenario.model;
const frameT40 = sim.frames[40];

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

for (const maxGpuParticles of caps) {
  const particleTimes: number[] = [];
  const heatmapTimes: number[] = [];
  let renderedCount = 0;

  // Warmup
  for (let w = 0; w < 20; w += 1) {
    buildParticleBufferV2(frameT40, scene, elev, {
      ...DEFAULT_PARTICLE_V2_CONFIG,
      maxGpuParticles,
      aggregationFactor: 1,
      density: 4.0,
    }, w * 0.016);
  }

  for (let i = 0; i < 120; i += 1) {
    const t0 = performance.now();
    const res = buildParticleBufferV2(frameT40, scene, elev, {
      ...DEFAULT_PARTICLE_V2_CONFIG,
      maxGpuParticles,
      aggregationFactor: 1,
      density: 4.0,
    }, i * 0.016);
    particleTimes.push(performance.now() - t0);
    renderedCount = res.count;

    const h0 = performance.now();
    buildHeatmapV2Output(model, frameT40, DEFAULT_HEATMAP_V2_CONFIG, scene, 'app_1');
    heatmapTimes.push(performance.now() - h0);
  }

  const medPartMs = median(particleTimes);
  const medHeatMs = median(heatmapTimes);
  const totalCpuFrameMs = medPartMs + medHeatMs;
  const maxTheoreticalFps = totalCpuFrameMs > 0 ? Math.min(240, Math.round(1000 / Math.max(0.1, totalCpuFrameMs))) : 240;

  rows.push({
    max_particles_cap: maxGpuParticles,
    rendered_particles: renderedCount,
    particle_step_median_ms: Number(medPartMs.toFixed(4)),
    heatmap_step_median_ms: Number(medHeatMs.toFixed(4)),
    combined_frame_prep_ms: Number(totalCpuFrameMs.toFixed(4)),
    fps_headroom_cpu_only: maxTheoreticalFps,
  });
}

console.log(JSON.stringify({ rendering_prep_benchmarks: rows }, null, 2));
