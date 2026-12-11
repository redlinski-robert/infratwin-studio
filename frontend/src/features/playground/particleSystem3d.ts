/**
 * Presentation-only GPU-instanced Particle Flow Engine for Simulation Playground.
 *
 * Hard invariants:
 * - Strictly downstream of recorded simulation frame `edge_flows`; NEVER mutates or influences
 *   domain or simulation state.
 * - Does NOT assume 1:1 mapping between particles and requests/actors — enforces explicit
 *   `aggregationFactor` and hard `maxParticles` cap.
 * - Simulation output is 100% independent of particle count and rendering FPS.
 */
import type { ParticleBuffer3D, ProjectedScene3D } from '../layer3d/types3d';
import type { EdgeFlowDescriptor, EdgeFlowKind, ParticleVisualConfig } from './types';

export const DEFAULT_PARTICLE_CONFIG: ParticleVisualConfig = {
  enabled: true,
  aggregationFactor: 8,
  maxParticles: 1200,
  speed: 1.0,
  size: 0.24,
  density: 1.0,
  trail: 2,
  opacity: 0.92,
};

/** Canonical Section 10 flow-to-RGB color mapping (0..1 GPU space). */
export const PARTICLE_FLOW_RGB: Record<EdgeFlowKind, [number, number, number]> = {
  http_request: [0.22, 0.74, 0.97],     // blue – normal requests
  service_comm: [0.35, 0.80, 0.98],     // light blue – service-to-service
  network_traffic: [0.18, 0.65, 0.94],  // blue – network traffic
  queue_message: [0.28, 0.78, 0.88],    // cyan-blue – queue messages
  retry: [0.98, 0.52, 0.14],            // orange – retries
  error: [0.96, 0.25, 0.37],            // red – errors
  timeout: [0.92, 0.18, 0.32],          // deep red – timeouts
  security_event: [0.66, 0.33, 0.97],   // purple – security events
  recovery: [0.06, 0.73, 0.51],         // green – availability recovery
  abandoned: [0.58, 0.64, 0.72],        // gray – abandoned/cancelled
};

export interface ParticleState {
  edgeIdx: number;
  t: number; // 0..1 progress along Bezier edge
  speed: number;
  r: number;
  g: number;
  b: number;
  size: number;
  alpha: number;
}

function evalEdgeBezier3D(
  x0: number,
  y0: number,
  z0: number,
  x1: number,
  y1: number,
  z1: number,
  t: number,
  isInterLayer: boolean
): [number, number, number] {
  const u = 1 - t;
  const midX = (x0 + x1) * 0.5;
  const midZ = (z0 + z1) * 0.5;
  const ctrlY = isInterLayer
    ? (y0 + y1) * 0.5 + Math.max(0.45, Math.abs(y1 - y0) * 0.22)
    : y0 + 0.55;
  const x = u * u * x0 + 2 * u * t * midX + t * t * x1;
  const y = u * u * y0 + 2 * u * t * ctrlY + t * t * y1;
  const z = u * u * z0 + 2 * u * t * midZ + t * t * z1;
  return [x, y, z];
}

/**
 * Deterministic stateless-phase particle buffer builder from current frame edge_flows + phase time.
 * Smooth at any FPS (30/60/120) and completely reproducible for a given `(frame, visualPhaseSec)`.
 */
export function buildParticleBuffer3D(
  flows: readonly EdgeFlowDescriptor[],
  scene: ProjectedScene3D | null,
  layerElevations: Float32Array | null,
  visualPhaseSec: number,
  config: ParticleVisualConfig,
  reusableData?: Float32Array
): ParticleBuffer3D {
  if (!config.enabled || !scene || !layerElevations || flows.length === 0 || config.maxParticles <= 0) {
    return { data: reusableData ?? new Float32Array(0), count: 0 };
  }

  const maxCap = Math.min(10_000, Math.max(1, Math.floor(config.maxParticles)));
  const trailSteps = Math.max(0, Math.min(3, Math.floor(config.trail)));
  const stridePerPrimary = 1 + trailSteps;
  const maxPrimary = Math.max(1, Math.floor(maxCap / stridePerPrimary));

  // Build quick lookup from relationship_id (and source->target fallback) to ProjectedEdge3D
  const edgeByRelId = new Map<string, number>();
  const edgeByPair = new Map<string, number>();
  for (let i = 0; i < scene.edges.length; i += 1) {
    const e = scene.edges[i];
    edgeByRelId.set(e.id, i);
    edgeByPair.set(`${e.sourceComponentId}->${e.targetComponentId}`, i);
  }

  const agg = Math.max(1, config.aggregationFactor);
  const density = Math.max(0.1, Math.min(4.0, config.density));
  const outBuf =
    reusableData && reusableData.length >= maxCap * 8
      ? reusableData
      : new Float32Array(maxCap * 8);

  let written = 0;
  let primaryTotal = 0;

  for (let fIdx = 0; fIdx < flows.length && primaryTotal < maxPrimary; fIdx += 1) {
    const flow = flows[fIdx];
    if (!flow.active || flow.rate_rps <= 0) continue;
    const edgeIndex =
      edgeByRelId.get(flow.relationship_id) ??
      edgeByPair.get(`${flow.source_id}->${flow.target_id}`);
    if (edgeIndex === undefined) continue;

    const edge = scene.edges[edgeIndex];
    const srcNode = scene.nodes[edge.sourceInstanceIndex];
    const tgtNode = scene.nodes[edge.targetInstanceIndex];
    if (!srcNode || !tgtNode) continue;

    const y0 = (layerElevations[edge.sourceLayerIndex] ?? 0) + srcNode.scaleY * 0.6;
    const y1 = (layerElevations[edge.targetLayerIndex] ?? 0) + tgtNode.scaleY * 0.6;
    const rgb = PARTICLE_FLOW_RGB[flow.flow_kind] ?? PARTICLE_FLOW_RGB.http_request;

    // Aggregated particle count for this flow (strictly bounded!)
    const rawCount = Math.ceil((flow.rate_rps / agg) * density);
    const countForFlow = Math.min(Math.max(1, rawCount), maxPrimary - primaryTotal, 64);

    // Higher latency visibly slows particle travel speed along the link
    const latencySlowdown = 1 / (1 + Math.max(0, flow.latency_ms) / 900);
    const travelSpeed = Math.max(0.18, config.speed * (0.45 + 0.85 * latencySlowdown));
    const baseSize =
      config.size *
      (flow.flow_kind === 'error' || flow.flow_kind === 'retry' ? 1.2 : 1.0);

    for (let k = 0; k < countForFlow && written < maxCap; k += 1) {
      const phaseOffset = (k + (fIdx * 0.37) % 1) / countForFlow;
      const tHead = ((visualPhaseSec * travelSpeed + phaseOffset) % 1 + 1) % 1;

      for (let tr = 0; tr <= trailSteps && written < maxCap; tr += 1) {
        const tSample = tHead - tr * 0.032;
        if (tSample < 0) continue;
        const [px, py, pz] = evalEdgeBezier3D(
          srcNode.x,
          y0,
          srcNode.z,
          tgtNode.x,
          y1,
          tgtNode.z,
          tSample,
          edge.isInterLayer
        );
        const fade = tr === 0 ? 1.0 : Math.max(0.18, 1 - tr * 0.32);
        const off = written * 8;
        outBuf[off] = px;
        outBuf[off + 1] = py;
        outBuf[off + 2] = pz;
        outBuf[off + 3] = rgb[0];
        outBuf[off + 4] = rgb[1];
        outBuf[off + 5] = rgb[2];
        outBuf[off + 6] = baseSize * (tr === 0 ? 1.0 : 0.72 - tr * 0.12);
        outBuf[off + 7] = Math.min(1, config.opacity * fade);
        written += 1;
      }
      primaryTotal += 1;
    }
  }

  return { data: outBuf, count: written };
}
