/**
 * Particle System V2 Adapter (Section 19).
 *
 * Strictly presentation-only GPU instanced billboard generator:
 * - Reads recorded `ParticleEmitterDescriptorV2` from `SimulationTickFrameV2`.
 * - Supports 4 independent emitter toggles:
 *     1. Actor Population Emitter (population activity, target switch, abandonment)
 *     2. Component Emitter (timeouts / saturation halos)
 *     3. Relation Emitter (HTTP requests, service communication, retries)
 *     4. Event Emitter (failure / recovery bursts)
 * - Enforces aggregation factor & GPU particle cap; NEVER influences simulation results or FPS!
 */
import type { ParticleBuffer3D, ProjectedScene3D } from '../layer3d/types3d';
import type {
  ParticleEmitterDescriptorV2,
  ParticleV2Config,
  SimulationTickFrameV2,
} from './typesV2';

export const DEFAULT_PARTICLE_V2_CONFIG: ParticleV2Config = {
  enabled: true,
  aggregationFactor: 8,
  maxGpuParticles: 1400,
  speedScale: 1.0,
  sizeScale: 1.0,
  opacity: 0.9,
  trailLength: 3,
  emitActorPopulation: true,
  emitComponent: true,
  emitRelation: true,
  emitEvent: true,
  emitA2AMessage: true,
};

const FLOW_COLORS: Record<ParticleEmitterDescriptorV2['flow_kind'], [number, number, number]> = {
  actor_activity: [0.22, 0.74, 0.97], // sky blue
  http_request: [0.23, 0.51, 0.96],   // blue
  service_comm: [0.08, 0.72, 0.65],   // teal
  retry: [0.98, 0.45, 0.09],          // orange
  timeout: [0.96, 0.62, 0.04],        // amber
  target_switch: [0.66, 0.33, 0.97],  // violet (adaptive switch!)
  abandoned: [0.58, 0.64, 0.72],      // slate gray
  failure: [0.96, 0.25, 0.37],        // crimson red
  recovery: [0.13, 0.77, 0.37],       // emerald green
  a2a_message: [0.93, 0.28, 0.60],    // magenta (ADR-016 MAS Agent-to-Agent message)
};

function hashFrac(seed: number): number {
  let x = (seed ^ 0x9e3779b9) >>> 0;
  x = Math.imul(x ^ (x >>> 16), 0x85ebca6b) >>> 0;
  x = Math.imul(x ^ (x >>> 13), 0xc2b2ae35) >>> 0;
  return ((x ^ (x >>> 16)) >>> 0) / 4294967296;
}

export function buildParticleBufferV2(
  frame: SimulationTickFrameV2 | null,
  projectedScene: ProjectedScene3D | null,
  layerElevations: Float32Array | null,
  config: ParticleV2Config,
  animTimeSec: number
): ParticleBuffer3D {
  const empty: ParticleBuffer3D = { count: 0, data: new Float32Array(0) };
  if (!config.enabled || !frame || !projectedScene || !layerElevations || frame.emitters.length === 0) return empty;

  const nodePos = new Map<string, [number, number, number]>();
  const nodeIsPrimary = new Set<string>();
  for (const n of projectedScene.nodes) {
    const isPrimary = n.membershipRole !== 'secondary';
    if (!nodePos.has(n.componentId) || (isPrimary && !nodeIsPrimary.has(n.componentId))) {
      const y = (layerElevations[n.layerIndex] ?? 0) + n.scaleY * 0.6;
      nodePos.set(n.componentId, [n.x, y, n.z]);
      if (isPrimary) nodeIsPrimary.add(n.componentId);
    }
  }
  if (nodePos.size === 0) return empty;

  const cap = Math.max(16, Math.min(5000, Math.round(config.maxGpuParticles)));
  const agg = Math.max(1, config.aggregationFactor);
  const data = new Float32Array(cap * 8);
  let count = 0;

  const pushParticle = (x: number, y: number, z: number, rgb: [number, number, number], alpha: number, sz: number) => {
    if (count >= cap) return;
    const off = count * 8;
    data[off] = x;
    data[off + 1] = y;
    data[off + 2] = z;
    data[off + 3] = rgb[0];
    data[off + 4] = rgb[1];
    data[off + 5] = rgb[2];
    data[off + 6] = sz;
    data[off + 7] = Math.max(0.05, Math.min(1, alpha));
    count += 1;
  };

  for (let ei = 0; ei < frame.emitters.length && count < cap; ei++) {
    const em = frame.emitters[ei];
    if (!em.active || em.rate_rps <= 0) continue;
    if (em.emitter_kind === 'actor_population' && !config.emitActorPopulation) continue;
    if (em.emitter_kind === 'component' && !config.emitComponent) continue;
    if (em.emitter_kind === 'relation' && !config.emitRelation) continue;
    if (em.emitter_kind === 'event' && !config.emitEvent) continue;
    if (em.emitter_kind === 'a2a_message' && config.emitA2AMessage === false) continue;

    const rgb = FLOW_COLORS[em.flow_kind] ?? FLOW_COLORS.http_request;
    const tgt = nodePos.get(em.target_id);
    if (!tgt) continue;

    let src = nodePos.get(em.source_id);
    if (!src) {
      const angle = hashFrac(ei * 97 + 13) * Math.PI * 2;
      src = [tgt[0] + Math.cos(angle) * 2.2, tgt[1] + 0.9, tgt[2] + Math.sin(angle) * 2.2];
    }

    const baseN = Math.max(1, Math.min(36, Math.ceil(em.rate_rps / agg)));
    const speed = (0.35 + 65 / Math.max(25, em.latency_ms)) * config.speedScale;
    const baseSize = (
      em.emitter_kind === 'event'
        ? 0.24
        : em.emitter_kind === 'a2a_message' || em.flow_kind === 'target_switch'
          ? 0.22
          : 0.17
    ) * config.sizeScale;

    for (let i = 0; i < baseN && count < cap; i++) {
      const phase = (hashFrac(ei * 997 + i * 31) + animTimeSec * speed) % 1;
      const trailSteps = Math.max(1, Math.min(4, config.trailLength));
      for (let tr = 0; tr < trailSteps && count < cap; tr++) {
        const u = Math.max(0, phase - tr * 0.032);
        const fade = config.opacity * (1 - tr * 0.28);
        if (em.emitter_kind === 'event' || em.emitter_kind === 'component') {
          const theta = hashFrac(ei * 313 + i * 73) * Math.PI * 2 + animTimeSec * 0.8;
          const r = 0.25 + u * 1.15;
          pushParticle(tgt[0] + Math.cos(theta) * r, tgt[1] + 0.2 + u * 0.65, tgt[2] + Math.sin(theta) * r, rgb, fade * (1 - u * 0.6), baseSize * (1 - tr * 0.18));
        } else {
          const arcH = em.flow_kind === 'target_switch' ? 1.15 : 0.42;
          const x = src[0] + (tgt[0] - src[0]) * u;
          const z = src[2] + (tgt[2] - src[2]) * u;
          const y = src[1] + (tgt[1] - src[1]) * u + Math.sin(u * Math.PI) * arcH;
          pushParticle(x, y, z, rgb, fade, baseSize * (1 - tr * 0.2));
        }
      }
    }
  }

  return { count, data };
}
