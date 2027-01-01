/**
 * Pure adapter converting ADR-016 Behavioral Actor Simulation (BAS) execution results
 * (including MAS Experiment C C1/C2 runs) into `PlaygroundV2Result` frames so the
 * synchronized 3D/2D Viewport renders live `pheromone_intensity` heatmaps and `a2a_message`
 * particle flows directly from BAS results without mutating `InfraModel`.
 */
import type { BehavioralExecuteResponse, InfraModel } from '../../types/infratwin';
import type {
  ComponentTickSnapshotV2,
  ParticleEmitterDescriptorV2,
  PlaygroundV2Result,
  SimulationTickFrameV2,
} from './typesV2';

function resolveNodeId(ref: string, model: InfraModel, fallbackIdx: number): string {
  const byId = model.components.find((c) => c.id === ref || c.component_uid === ref);
  if (byId) return byId.id;
  if (model.components.length === 0) return ref;
  return model.components[fallbackIdx % model.components.length].id;
}

export function adaptBasResultToV2Result(
  bas: BehavioralExecuteResponse,
  model: InfraModel,
  label: string
): PlaygroundV2Result {
  const compSummaryById = new Map(bas.component_summaries.map((c) => [c.component_id, c]));
  const hasPheromones = Object.keys(bas.pheromone_overlay ?? {}).length > 0;
  const dt = Math.max(0.25, bas.dt_sec || 1.0);

  const frames: SimulationTickFrameV2[] = bas.frames.map((fr) => {
    const components: Record<string, ComponentTickSnapshotV2> = {};
    const framePheromones = fr.pheromone_intensities ?? {};
    const hasTickTelemetry = fr.component_metrics != null;
    const frameCompMetrics = fr.component_metrics ?? {};
    let frameLatWeighted = 0;
    let frameReqTotal = 0;

    for (const c of model.components) {
      const csum = compSummaryById.get(c.id);
      const observedRun = csum?.data_presence === 'OBSERVED';
      const capRps = Math.max(
        10,
        Number(c.properties?.max_rps ?? c.properties?.capacity_rps ?? csum?.peak_rps ?? 60)
      );
      const tm = frameCompMetrics[c.id] ?? (c.component_uid ? frameCompMetrics[c.component_uid] : undefined);

      let rps = 0;
      let latMs = 0;
      let errRate = 0;
      let metricPresence: 'value' | 'zero' | 'not_applicable' = 'not_applicable';

      if (hasTickTelemetry) {
        if (tm && Number.isFinite(tm.rps)) {
          rps = Math.max(0, tm.rps);
          latMs = Math.max(0, tm.latency_ms);
          errRate = Math.max(0, Math.min(100, tm.error_rate_pct));
          metricPresence = 'value';
          const reqCount = typeof tm.requests === 'number' && tm.requests > 0 ? tm.requests : rps * dt;
          frameLatWeighted += latMs * reqCount;
          frameReqTotal += reqCount;
        } else if (observedRun) {
          metricPresence = 'zero';
        }
      } else if (observedRun) {
        errRate = csum?.error_rate_pct != null ? csum.error_rate_pct : 0;
        latMs = csum?.avg_latency_ms != null ? csum.avg_latency_ms : 0;
        rps = csum?.peak_rps != null ? csum.peak_rps : 0;
        metricPresence = 'value';
        frameLatWeighted += latMs * Math.max(1, rps * dt);
        frameReqTotal += Math.max(1, rps * dt);
      }

      const activeThisTick = metricPresence === 'value';
      const utilPct = activeThisTick ? Math.min(100, Math.round((rps / capRps) * 1000) / 10) : 0;
      const pherVal = framePheromones[c.id] ?? (c.component_uid ? framePheromones[c.component_uid] : undefined);
      const hasPherVal = typeof pherVal === 'number' && Number.isFinite(pherVal);

      components[c.id] = {
        component_id: c.id,
        availability: !activeThisTick
          ? 'operational'
          : errRate >= 60
            ? 'unavailable'
            : errRate >= 15
              ? 'degraded'
              : 'operational',
        capacity_rps: capRps,
        incoming_rps: rps,
        completed_rps: activeThisTick ? Math.max(0, Math.round(rps * (1 - errRate / 100) * 100) / 100) : 0,
        failed_rps: activeThisTick ? Math.round(rps * (errRate / 100) * 100) / 100 : 0,
        queue_length: activeThisTick && utilPct > 75 ? Math.round((utilPct - 75) * 0.4) : 0,
        queue_saturation_pct: activeThisTick ? Math.min(100, Math.max(errRate, utilPct)) : 0,
        latency_ms: latMs,
        p95_latency_ms: Math.round(latMs * 1.35 * 100) / 100,
        error_rate_pct: errRate,
        cpu_utilization_pct: activeThisTick ? Math.min(100, Math.max(utilPct, errRate * 0.6 + 15)) : 0,
        memory_utilization_pct: activeThisTick ? Math.min(95, 25 + utilPct * 0.45) : 0,
        network_utilization_pct: utilPct,
        active_modifier_ids: [],
        metrics: {
          error_rate: {
            presence: metricPresence,
            value: metricPresence === 'not_applicable' ? null : errRate,
            unit: '%',
          },
          latency_ms: {
            presence: metricPresence,
            value: metricPresence === 'not_applicable' ? null : latMs,
            unit: 'ms',
          },
          request_density: {
            presence: metricPresence,
            value: metricPresence === 'not_applicable' ? null : rps,
            unit: 'rps',
          },
          pheromone_intensity: {
            presence: hasPherVal ? 'value' : hasPheromones ? 'zero' : 'not_applicable',
            value: hasPherVal ? pherVal : hasPheromones ? 0 : null,
            unit: 'intensity',
          },
        },
      };
    }

    const emitters: ParticleEmitterDescriptorV2[] = [];
    const rawA2A = Array.isArray(fr.a2a_emitters) ? fr.a2a_emitters : [];
    for (let i = 0; i < rawA2A.length; i += 1) {
      const em = rawA2A[i];
      const src = resolveNodeId(String(em.source_id ?? ''), model, 0);
      const tgt = resolveNodeId(String(em.target_id ?? ''), model, 1);
      if (src && tgt && src !== tgt) {
        emitters.push({
          emitter_kind: 'a2a_message',
          source_id: src,
          target_id: tgt,
          flow_kind: 'a2a_message',
          rate_rps: typeof em.rate_rps === 'number' ? em.rate_rps : 4,
          latency_ms: typeof em.latency_ms === 'number' ? em.latency_ms : 45,
          active: em.active !== false,
        });
      }
    }

    // Add standard relationship traffic emitters for observed traffic
    if (fr.total_emitted > 0) {
      for (const rel of model.relationships) {
        emitters.push({
          emitter_kind: 'relation',
          source_id: rel.source,
          target_id: rel.target,
          relationship_id: rel.id,
          flow_kind: fr.total_failed > fr.total_succeeded ? 'retry' : 'service_comm',
          rate_rps: Math.max(1, fr.total_emitted / dt),
          latency_ms: 40,
          active: true,
        });
      }
    }

    const totalEm = fr.total_emitted || 0;
    const errPct = totalEm > 0 ? Math.round((fr.total_failed / totalEm) * 10000) / 100 : 0;
    const frameAvgLat = frameReqTotal > 0 ? Math.round((frameLatWeighted / frameReqTotal) * 100) / 100 : 0;

    return {
      tick: fr.tick,
      time_sec: fr.time_sec,
      original_requests: totalEm,
      retry_requests: 0,
      completed_requests: fr.total_succeeded,
      failed_attempts: fr.total_failed,
      abandoned_requests: fr.total_abandoned,
      target_switches: 0,
      pending_requests: 0,
      queue_length: 0,
      throughput_rps: Math.round((fr.total_succeeded / dt) * 100) / 100,
      latency_ms: frameAvgLat,
      p95_latency_ms: Math.round(frameAvgLat * 1.35 * 100) / 100,
      error_rate_pct: errPct,
      active_clip_ids: [],
      triggered_marker_ids: [],
      populations: {},
      components,
      emitters,
    };
  });

  const activeFrameLats = frames.map((f) => f.latency_ms).filter((v) => v > 0);
  const runAvgLat =
    activeFrameLats.length > 0
      ? Math.round((activeFrameLats.reduce((a, b) => a + b, 0) / activeFrameLats.length) * 100) / 100
      : 0;
  const sortedLats = [...activeFrameLats].sort((a, b) => a - b);
  const runP95Lat =
    sortedLats.length > 0
      ? sortedLats[Math.min(sortedLats.length - 1, Math.floor(sortedLats.length * 0.95))]
      : 0;
  const peakUtil = frames.reduce((maxU, f) => {
    const fMax = Object.values(f.components).reduce((m, c) => Math.max(m, c.cpu_utilization_pct), 0);
    return Math.max(maxU, fMax);
  }, 0);

  const totalEmitted = Number(bas.summary.total_emitted ?? 0);
  const totalSucceeded = Number(bas.summary.total_succeeded ?? 0);
  const totalFailed = Number(bas.summary.total_failed ?? 0);
  const totalAbandoned = Number(bas.summary.total_abandoned ?? 0);

  return {
    scenario_id: bas.execution_id,
    scenario_name: label,
    seed: bas.seed,
    duration_sec: bas.duration_sec,
    summary: {
      total_original_requests: totalEmitted,
      total_retry_requests: 0,
      total_attempts: totalEmitted,
      total_completed_requests: totalSucceeded,
      total_failed_attempts: totalFailed,
      total_abandoned_requests: totalAbandoned,
      total_target_switches: 0,
      final_pending_requests: 0,
      final_queue_length: 0,
      peak_queue_length: 0,
      peak_retry_rps: 0,
      peak_error_rate_pct: frames.reduce((m, f) => Math.max(m, f.error_rate_pct), 0),
      avg_throughput_rps: Math.round((totalSucceeded / Math.max(1, bas.duration_sec)) * 100) / 100,
      avg_latency_ms: runAvgLat,
      p95_latency_ms: runP95Lat,
      peak_utilization_pct: Math.round(peakUtil * 10) / 10,
      recovery_time_sec: 0,
      request_conservation_ok: bas.request_conservation_ok,
      attempt_conservation_ok: bas.request_conservation_ok,
      base_domain_signature: bas.model_digest,
      post_domain_signature: bas.model_digest,
      base_snapshot_immutable: bas.base_snapshot_immutable,
      population_totals: {},
    },
    performance: {
      compile_ms: 0,
      blueprint_eval_ms: 0,
      actor_model_ms: bas.wall_time_ms,
      topology_queue_ms: 0,
      heatmap_metrics_ms: 0,
      total_wall_ms: bas.wall_time_ms,
      events_processed: totalEmitted,
      checkpoints_captured: 0,
    },
    radar_spectra: {},
    frames,
    checkpoints: [],
  };
}
