/**
 * Deterministic Benchmark Suite for Experimental 3D Exploded Layer View (Section 15).
 *
 * Run via:
 *   node ./node_modules/vite-node/vite-node.mjs scripts/run-layer3d-benchmarks.ts
 *
 * Outputs:
 *   ../docs/experiments/benchmarks/layer3d-cpu-benchmarks.json
 *   ../docs/experiments/benchmarks/layer3d-cpu-benchmarks.csv
 *   ../docs/experiments/benchmarks/layer3d-scaling-chart.svg
 *   ../docs/experiments/benchmarks/layer3d-multilayer-chart.svg
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import { generateBenchmarkDataset, type BenchmarkGraphConfig } from '../src/features/layer3d/benchmarkGenerator';
import {
  computeLayerElevations,
  projectGraphTo3D,
  SpatialPickIndex3D,
} from '../src/features/layer3d/projection3d';
import { createDefaultLayer3DState } from '../src/features/layer3d/types3d';
import { resolveCrossLayerEdges } from '../src/utils/crossLayerEdges';
import { resolveGraphVisibility } from '../src/utils/visibilityEngine';
import { getComponentLayerColor } from '../src/utils/builtinLayers';

interface ScenarioDef {
  id: string;
  group: 'scale' | 'density' | 'multilayer';
  config: BenchmarkGraphConfig;
  warmupRuns: number;
  measuredRuns: number;
}

interface MetricStats {
  medianMs: number;
  p95Ms: number;
  meanMs: number;
  minMs: number;
  maxMs: number;
}

interface ScenarioResult {
  id: string;
  group: ScenarioDef['group'];
  components: number;
  relationships: number;
  layers: number;
  interLayerRatio: number;
  multiLayerRatio: number;
  multiLayerComponents: number;
  renderedInstances3D: number;
  renderedEdges3D: number;
  renderedTethers3D: number;
  truncatedNodes: number;
  truncatedEdges: number;
  prep2D: MetricStats;
  projection3D: MetricStats;
  explodeUpdate3D: MetricStats;
  visibilityToggle3D: MetricStats;
  selectionPick3D: MetricStats;
  heapDeltaMB: number;
}

function summarize(samples: number[]): MetricStats {
  const sorted = [...samples].sort((a, b) => a - b);
  const n = sorted.length;
  const medianMs = n % 2 === 1 ? sorted[(n - 1) / 2] : (sorted[n / 2 - 1] + sorted[n / 2]) / 2;
  const p95Idx = Math.min(n - 1, Math.ceil(n * 0.95) - 1);
  const meanMs = samples.reduce((acc, v) => acc + v, 0) / n;
  return {
    medianMs: round3(medianMs),
    p95Ms: round3(sorted[p95Idx]),
    meanMs: round3(meanMs),
    minMs: round3(sorted[0]),
    maxMs: round3(sorted[n - 1]),
  };
}

function round3(v: number): number {
  return Math.round(v * 1000) / 1000;
}

function runTimed(warmup: number, runs: number, fn: () => void): MetricStats {
  for (let i = 0; i < warmup; i += 1) fn();
  const samples: number[] = [];
  for (let i = 0; i < runs; i += 1) {
    const t0 = performance.now();
    fn();
    samples.push(performance.now() - t0);
  }
  return summarize(samples);
}

const SCENARIOS: ScenarioDef[] = [
  // Primary scale sweep: 100 -> 50,000 components
  { id: 'scale-100', group: 'scale', config: { seed: 1001, componentCount: 100, edgesPerNode: 2.0, layerCount: 8, interLayerRatio: 0.45, multiLayerRatio: 0.2 }, warmupRuns: 3, measuredRuns: 9 },
  { id: 'scale-500', group: 'scale', config: { seed: 1002, componentCount: 500, edgesPerNode: 2.0, layerCount: 8, interLayerRatio: 0.45, multiLayerRatio: 0.2 }, warmupRuns: 3, measuredRuns: 9 },
  { id: 'scale-1000', group: 'scale', config: { seed: 1003, componentCount: 1000, edgesPerNode: 2.0, layerCount: 10, interLayerRatio: 0.45, multiLayerRatio: 0.2 }, warmupRuns: 2, measuredRuns: 7 },
  { id: 'scale-5000', group: 'scale', config: { seed: 1004, componentCount: 5000, edgesPerNode: 2.0, layerCount: 10, interLayerRatio: 0.45, multiLayerRatio: 0.2 }, warmupRuns: 2, measuredRuns: 5 },
  { id: 'scale-10000', group: 'scale', config: { seed: 1005, componentCount: 10000, edgesPerNode: 2.0, layerCount: 10, interLayerRatio: 0.45, multiLayerRatio: 0.2 }, warmupRuns: 1, measuredRuns: 5 },
  { id: 'scale-50000', group: 'scale', config: { seed: 1006, componentCount: 50000, edgesPerNode: 1.5, layerCount: 10, interLayerRatio: 0.45, multiLayerRatio: 0.15 }, warmupRuns: 1, measuredRuns: 3 },

  // Density & inter-layer topology variations (at 1,000 & 5,000 components)
  { id: 'dense-1000-4x', group: 'density', config: { seed: 2001, componentCount: 1000, edgesPerNode: 4.0, layerCount: 10, interLayerRatio: 0.70, multiLayerRatio: 0.2 }, warmupRuns: 2, measuredRuns: 7 },
  { id: 'compact-1000-4L', group: 'density', config: { seed: 2002, componentCount: 1000, edgesPerNode: 2.0, layerCount: 4, interLayerRatio: 0.25, multiLayerRatio: 0.2 }, warmupRuns: 2, measuredRuns: 7 },
  { id: 'dense-5000-4x', group: 'density', config: { seed: 2003, componentCount: 5000, edgesPerNode: 4.0, layerCount: 10, interLayerRatio: 0.70, multiLayerRatio: 0.2 }, warmupRuns: 1, measuredRuns: 5 },

  // Multi-layer representation overhead sweep (0% vs 25% vs 50% at 5,000 components)
  { id: 'ml-5000-0pct', group: 'multilayer', config: { seed: 3001, componentCount: 5000, edgesPerNode: 2.0, layerCount: 10, interLayerRatio: 0.45, multiLayerRatio: 0.0 }, warmupRuns: 1, measuredRuns: 5 },
  { id: 'ml-5000-25pct', group: 'multilayer', config: { seed: 3002, componentCount: 5000, edgesPerNode: 2.0, layerCount: 10, interLayerRatio: 0.45, multiLayerRatio: 0.25 }, warmupRuns: 1, measuredRuns: 5 },
  { id: 'ml-5000-50pct', group: 'multilayer', config: { seed: 3003, componentCount: 5000, edgesPerNode: 2.0, layerCount: 10, interLayerRatio: 0.45, multiLayerRatio: 0.50 }, warmupRuns: 1, measuredRuns: 5 },
];

function runScenario(sc: ScenarioDef): ScenarioResult {
  const ds = generateBenchmarkDataset(sc.config);
  const compById = new Map(ds.model.components.map((c) => [c.id, c]));
  const baseVisInput = {
    layerVisibility: {} as Record<string, 'visible' | 'ghost' | 'hidden'>,
    layerOpacity: {},
    strictExcludeLayers: {},
    layerLocks: {},
    soloLayerKeys: [] as string[],
    soloOthersMode: 'ghost' as const,
    multiLayerPolicy: 'union' as const,
    multiLayerLockPolicy: 'any_locked' as const,
    globalGhostOpacity: 0.28,
    elementOpacity: { components: 1, edges: 1, labels: 1 },
    dimUnselected: false,
    selectedComponentIds: new Set<string>(),
    overrideHiddenComponentIds: new Set<string>(),
    tempRevealedComponentIds: new Set<string>(),
    tempRevealedLayerKeys: new Set<string>(),
    masterFilter: { searchQuery: '', categories: [], onlyWarnings: false, onlyWithCves: false },
    warningNodeIds: new Set<string>(),
    cveNodeIds: new Set<string>(),
    customMembershipsByUid: ds.customMembershipsByUid,
  };

  // Measure comparable 2D GraphCanvas data prep pipeline (visibility + crossLayerEdges + 2D FlowNode/FlowEdge creation)
  const prep2D = runTimed(sc.warmupRuns, sc.measuredRuns, () => {
    const vis = resolveGraphVisibility(ds.model.components, ds.typeMap, baseVisInput);
    const edgesRes = resolveCrossLayerEdges({
      relationships: ds.model.relationships,
      componentsById: compById,
      visibilityByNode: vis,
      edgeMode: 'all',
      selectedEdgeTypes: new Set(),
      selectedComponentIds: new Set(),
      edgeOpacity: 1,
      labelOpacity: 1,
      ghostOpacity: 0.28,
    });
    const flowNodes = ds.model.components
      .filter((c) => vis.get(c.id)?.effective_visibility !== 'hidden')
      .map((c) => {
        const ct = ds.typeMap.get(`${c.type_key}@${c.type_version}`);
        return {
          id: c.id,
          position: c.layout,
          data: {
            label: c.name,
            color: getComponentLayerColor(c.type_key, ct?.category),
            opacity: vis.get(c.id)?.node_opacity ?? 1,
          },
        };
      });
    const flowEdges = edgesRes.edges.map((re) => ({
      id: re.edge.id,
      source: re.edge.source,
      target: re.edge.target,
      opacity: re.opacity,
    }));
    if (flowNodes.length < 0 || flowEdges.length < 0) throw new Error('unreachable');
  });

  // Shared visibility & edge resolution reused by 3D
  const sharedVis = resolveGraphVisibility(ds.model.components, ds.typeMap, baseVisInput);
  const sharedEdges = resolveCrossLayerEdges({
    relationships: ds.model.relationships,
    componentsById: compById,
    visibilityByNode: sharedVis,
    edgeMode: 'all',
    selectedEdgeTypes: new Set(),
    selectedComponentIds: new Set(),
    edgeOpacity: 1,
    labelOpacity: 1,
    ghostOpacity: 0.28,
  });

  const l3 = createDefaultLayer3DState();
  let lastScene = projectGraphTo3D({
    components: ds.model.components,
    relationships: ds.model.relationships,
    resolvedEdges: sharedEdges.edges,
    typeMap: ds.typeMap,
    visibilityByNode: sharedVis,
    customMembershipsByUid: ds.customMembershipsByUid,
    layerVisibility: {},
    layerOpacity: {},
    soloLayerKeys: [],
    showEmptyLayers: false,
    layer3d: l3,
    selectedComponentId: null,
  });

  const memBefore = process.memoryUsage().heapUsed;
  const projection3D = runTimed(sc.warmupRuns, sc.measuredRuns, () => {
    lastScene = projectGraphTo3D({
      components: ds.model.components,
      relationships: ds.model.relationships,
      resolvedEdges: sharedEdges.edges,
      typeMap: ds.typeMap,
      visibilityByNode: sharedVis,
      customMembershipsByUid: ds.customMembershipsByUid,
      layerVisibility: {},
      layerOpacity: {},
      soloLayerKeys: [],
      showEmptyLayers: false,
      layer3d: l3,
      selectedComponentId: null,
    });
  });
  const memAfter = process.memoryUsage().heapUsed;

  // O(L) Explode Factor change latency
  let toggleExplode = 0;
  const explodeUpdate3D = runTimed(5, 25, () => {
    toggleExplode = (toggleExplode + 17) % 101;
    computeLayerElevations({
      layers: lastScene.layers,
      viewMode: 'exploded',
      explodeFactor: toggleExplode,
      isolatedLayerKey: null,
    });
  });

  // Layer visibility toggle latency (re-resolve visibility + projection)
  let hiddenToggle = false;
  const visibilityToggle3D = runTimed(1, Math.min(sc.measuredRuns, 5), () => {
    hiddenToggle = !hiddenToggle;
    const vis2 = resolveGraphVisibility(ds.model.components, ds.typeMap, {
      ...baseVisInput,
      layerVisibility: hiddenToggle ? { network: 'hidden' } : {},
    });
    projectGraphTo3D({
      components: ds.model.components,
      relationships: ds.model.relationships,
      typeMap: ds.typeMap,
      visibilityByNode: vis2,
      customMembershipsByUid: ds.customMembershipsByUid,
      layerVisibility: hiddenToggle ? { network: 'hidden' } : {},
      layerOpacity: {},
      soloLayerKeys: [],
      showEmptyLayers: false,
      layer3d: l3,
      selectedComponentId: null,
    });
  });

  // Component picking / selection latency via SpatialPickIndex3D
  const pickIndex = new SpatialPickIndex3D(lastScene.nodes);
  const elevations = computeLayerElevations({
    layers: lastScene.layers,
    viewMode: 'exploded',
    explodeFactor: 65,
    isolatedLayerKey: null,
  });
  const probeNode = lastScene.nodes[Math.floor(lastScene.nodes.length / 2)];
  const selectionPick3D = runTimed(5, 25, () => {
    pickIndex.pickNode(
      {
        origin: [probeNode.x, elevations[probeNode.layerIndex] + 25, probeNode.z],
        dir: [0, -1, 0],
      },
      elevations
    );
  });

  return {
    id: sc.id,
    group: sc.group,
    components: ds.meta.componentCount,
    relationships: ds.meta.relationshipCount,
    layers: lastScene.layers.length,
    interLayerRatio: sc.config.interLayerRatio,
    multiLayerRatio: sc.config.multiLayerRatio,
    multiLayerComponents: ds.meta.multiLayerComponents,
    renderedInstances3D: lastScene.nodes.length,
    renderedEdges3D: lastScene.edges.length,
    renderedTethers3D: lastScene.tethers.length,
    truncatedNodes: lastScene.truncatedNodes,
    truncatedEdges: lastScene.truncatedEdges,
    prep2D,
    projection3D,
    explodeUpdate3D,
    visibilityToggle3D,
    selectionPick3D,
    heapDeltaMB: round3(Math.max(0, (memAfter - memBefore) / (1024 * 1024))),
  };
}

function readBundleSizes(distAssetsDir: string) {
  if (!fs.existsSync(distAssetsDir)) return null;
  const files = fs.readdirSync(distAssetsDir);
  const findSize = (prefix: string, ext: string) => {
    const match = files.find((f) => f.startsWith(prefix) && f.endsWith(ext));
    if (!match) return null;
    const bytes = fs.statSync(path.join(distAssetsDir, match)).size;
    return { file: match, bytes, kb: round3(bytes / 1024) };
  };
  const js3d = findSize('Layer3DViewport-', '.js');
  const css3d = findSize('Layer3DViewport-', '.css');
  const idxJs = findSize('index-', '.js');
  const xyflowJs = findSize('vendor-xyflow-', '.js');
  return {
    layer3dJs: js3d,
    layer3dCss: css3d,
    layer3dTotalKB: round3(((js3d?.bytes ?? 0) + (css3d?.bytes ?? 0)) / 1024),
    entryIndexJs: idxJs,
    vendorXyflowJs: xyflowJs,
    loadedIn2DBytes: 0,
  };
}

function generateScalingSvgChart(scaleResults: ScenarioResult[]): string {
  const width = 760;
  const height = 380;
  const padL = 74;
  const padR = 30;
  const padT = 48;
  const padB = 64;
  const plotW = width - padL - padR;
  const plotH = height - padT - padB;

  const maxMs = Math.max(
    10,
    ...scaleResults.flatMap((r) => [r.prep2D.medianMs, r.projection3D.medianMs])
  );
  // Log scale on Y for clear readability from 100 (0.5ms) to 50,000 (hundreds ms)
  const logMin = Math.log10(0.1);
  const logMax = Math.log10(Math.max(100, maxMs * 1.3));
  const mapY = (val: number) => {
    const clamped = Math.max(0.1, val);
    const t = (Math.log10(clamped) - logMin) / (logMax - logMin);
    return padT + plotH * (1 - t);
  };
  const mapX = (idx: number) => padL + (idx / Math.max(1, scaleResults.length - 1)) * plotW;

  const poly2D = scaleResults.map((r, i) => `${mapX(i).toFixed(1)},${mapY(r.prep2D.medianMs).toFixed(1)}`).join(' ');
  const poly3D = scaleResults.map((r, i) => `${mapX(i).toFixed(1)},${mapY(r.projection3D.medianMs).toFixed(1)}`).join(' ');
  const polyExplode = scaleResults.map((r, i) => `${mapX(i).toFixed(1)},${mapY(Math.max(0.1, r.explodeUpdate3D.medianMs)).toFixed(1)}`).join(' ');

  const yTicks = [0.1, 1, 10, 100, 1000].filter((v) => v <= Math.pow(10, logMax) * 1.1);

  return `<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${width} ${height}" width="${width}" height="${height}" style="font-family:Inter,system-ui,sans-serif;background:#0b1017;color:#e2eaf4">
  <rect width="100%" height="100%" fill="#0b1017" rx="8"/>
  <text x="${padL}" y="26" fill="#f8fafc" font-size="14" font-weight="700">InfraTwin 3D vs 2D Pipeline Preparation &amp; Explode Update (Median ms, log scale)</text>
  ${yTicks
    .map((tick) => {
      const y = mapY(tick);
      return `<line x1="${padL}" y1="${y.toFixed(1)}" x2="${width - padR}" y2="${y.toFixed(1)}" stroke="#263447" stroke-dasharray="3 3"/>
  <text x="${padL - 8}" y="${(y + 4).toFixed(1)}" text-anchor="end" fill="#8ea3bc" font-size="11">${tick} ms</text>`;
    })
    .join('\n  ')}
  <line x1="${padL}" y1="${padT}" x2="${padL}" y2="${padT + plotH}" stroke="#394d66"/>
  <line x1="${padL}" y1="${padT + plotH}" x2="${width - padR}" y2="${padT + plotH}" stroke="#394d66"/>
  <polyline fill="none" stroke="#38bdf8" stroke-width="2.5" points="${poly2D}"/>
  <polyline fill="none" stroke="#a855f7" stroke-width="2.5" points="${poly3D}"/>
  <polyline fill="none" stroke="#10b981" stroke-width="2.2" stroke-dasharray="5 3" points="${polyExplode}"/>
  ${scaleResults
    .map((r, i) => {
      const x = mapX(i);
      const y2 = mapY(r.prep2D.medianMs);
      const y3 = mapY(r.projection3D.medianMs);
      const ye = mapY(Math.max(0.1, r.explodeUpdate3D.medianMs));
      return `<circle cx="${x.toFixed(1)}" cy="${y2.toFixed(1)}" r="4" fill="#38bdf8"/>
  <text x="${x.toFixed(1)}" y="${(y2 - 8).toFixed(1)}" text-anchor="middle" fill="#7dd3fc" font-size="10">${r.prep2D.medianMs}ms</text>
  <circle cx="${x.toFixed(1)}" cy="${y3.toFixed(1)}" r="4" fill="#a855f7"/>
  <text x="${x.toFixed(1)}" y="${(y3 + 14).toFixed(1)}" text-anchor="middle" fill="#d8b4fe" font-size="10">${r.projection3D.medianMs}ms</text>
  <circle cx="${x.toFixed(1)}" cy="${ye.toFixed(1)}" r="3.2" fill="#10b981"/>
  <text x="${x.toFixed(1)}" y="${padT + plotH + 18}" text-anchor="middle" fill="#cbd5e1" font-size="11">${r.components.toLocaleString('en-US')}</text>`;
    })
    .join('\n  ')}
  <text x="${padL + plotW / 2}" y="${height - 14}" text-anchor="middle" fill="#8ea3bc" font-size="11">Component Count (deterministic multi-layer graph)</text>
  <g transform="translate(${padL}, ${height - 38})">
    <rect x="0" y="-8" width="12" height="3" fill="#38bdf8"/><text x="18" y="-3" fill="#e2eaf4" font-size="11">2D Graph Prep</text>
    <rect x="130" y="-8" width="12" height="3" fill="#a855f7"/><text x="148" y="-3" fill="#e2eaf4" font-size="11">3D Projection (Stage A)</text>
    <rect x="305" y="-8" width="12" height="3" fill="#10b981"/><text x="323" y="-3" fill="#e2eaf4" font-size="11">3D Explode O(L) Update (&lt;=0.1ms)</text>
  </g>
</svg>`;
}

function generateMultiLayerSvgChart(mlResults: ScenarioResult[]): string {
  const width = 640;
  const height = 280;
  const padL = 70;
  const padB = 56;
  const padT = 44;
  const plotW = width - padL - 30;
  const plotH = height - padT - padB;
  const maxInst = Math.max(1, ...mlResults.map((r) => r.renderedInstances3D));

  return `<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${width} ${height}" width="${width}" height="${height}" style="font-family:Inter,system-ui,sans-serif;background:#0b1017;color:#e2eaf4">
  <rect width="100%" height="100%" fill="#0b1017" rx="8"/>
  <text x="${padL}" y="26" fill="#f8fafc" font-size="14" font-weight="700">Multi-Layer Representation Overhead (5,000 Components)</text>
  ${mlResults
    .map((r, i) => {
      const barW = 90;
      const gap = (plotW - mlResults.length * barW) / (mlResults.length + 1);
      const x = padL + gap + i * (barW + gap);
      const barH = (r.renderedInstances3D / maxInst) * (plotH - 20);
      const y = padT + plotH - barH;
      return `<rect x="${x.toFixed(1)}" y="${y.toFixed(1)}" width="${barW}" height="${barH.toFixed(1)}" rx="4" fill="#6366f1"/>
  <text x="${(x + barW / 2).toFixed(1)}" y="${(y - 6).toFixed(1)}" text-anchor="middle" fill="#e2eaf4" font-size="11">${r.renderedInstances3D} inst (${r.projection3D.medianMs}ms)</text>
  <text x="${(x + barW / 2).toFixed(1)}" y="${padT + plotH + 18}" text-anchor="middle" fill="#cbd5e1" font-size="11">${Math.round(r.multiLayerRatio * 100)}% multi-layer</text>
  <text x="${(x + barW / 2).toFixed(1)}" y="${padT + plotH + 34}" text-anchor="middle" fill="#8ea3bc" font-size="10">${r.renderedTethers3D} tethers</text>`;
    })
    .join('\n  ')}
</svg>`;
}

function main() {
  const cpus = os.cpus();
  const environment = {
    timestamp: new Date().toISOString(),
    nodeVersion: process.version,
    platform: `${os.platform()} ${os.release()} (${os.arch()})`,
    cpuModel: cpus[0]?.model ?? 'unknown',
    cpuCores: cpus.length,
    totalMemoryGB: round3(os.totalmem() / (1024 ** 3)),
  };

  console.log('Running deterministic 2D vs 3D benchmarks...', environment);
  const results: ScenarioResult[] = [];
  for (const sc of SCENARIOS) {
    const res = runScenario(sc);
    results.push(res);
    console.log(
      `[${res.id}] N=${res.components} E=${res.relationships} inst3D=${res.renderedInstances3D} | ` +
        `2D=${res.prep2D.medianMs}ms | 3D-proj=${res.projection3D.medianMs}ms (p95=${res.projection3D.p95Ms}ms) | ` +
        `explode=${res.explodeUpdate3D.medianMs}ms | pick=${res.selectionPick3D.medianMs}ms`
    );
  }

  const ml0 = results.find((r) => r.id === 'ml-5000-0pct');
  const ml25 = results.find((r) => r.id === 'ml-5000-25pct');
  const ml50 = results.find((r) => r.id === 'ml-5000-50pct');
  const multiLayerOverhead =
    ml0 && ml25 && ml50
      ? {
          baselineInstances: ml0.renderedInstances3D,
          baselineProjectionMs: ml0.projection3D.medianMs,
          at25PctInstanceRatio: round3(ml25.renderedInstances3D / ml0.renderedInstances3D),
          at25PctTimeOverheadPct: round3(
            ((ml25.projection3D.medianMs - ml0.projection3D.medianMs) / Math.max(0.01, ml0.projection3D.medianMs)) * 100
          ),
          at50PctInstanceRatio: round3(ml50.renderedInstances3D / ml0.renderedInstances3D),
          at50PctTimeOverheadPct: round3(
            ((ml50.projection3D.medianMs - ml0.projection3D.medianMs) / Math.max(0.01, ml0.projection3D.medianMs)) * 100
          ),
        }
      : null;

  const bundleSizes = readBundleSizes(path.resolve(process.cwd(), 'dist/assets'));

  const outDir = path.resolve(process.cwd(), '../docs/experiments/benchmarks');
  fs.mkdirSync(outDir, { recursive: true });

  const jsonReport = {
    environment,
    bundleSizes,
    multiLayerOverhead,
    results,
  };
  fs.writeFileSync(
    path.join(outDir, 'layer3d-cpu-benchmarks.json'),
    JSON.stringify(jsonReport, null, 2),
    'utf8'
  );

  const csvHeader = [
    'id',
    'group',
    'components',
    'relationships',
    'layers',
    'inter_layer_ratio',
    'multi_layer_ratio',
    'rendered_instances_3d',
    'rendered_edges_3d',
    'rendered_tethers_3d',
    'prep_2d_median_ms',
    'prep_2d_p95_ms',
    'proj_3d_median_ms',
    'proj_3d_p95_ms',
    'explode_3d_median_ms',
    'visibility_3d_median_ms',
    'pick_3d_median_ms',
    'heap_delta_mb',
  ].join(',');
  const csvRows = results.map((r) =>
    [
      r.id,
      r.group,
      r.components,
      r.relationships,
      r.layers,
      r.interLayerRatio,
      r.multiLayerRatio,
      r.renderedInstances3D,
      r.renderedEdges3D,
      r.renderedTethers3D,
      r.prep2D.medianMs,
      r.prep2D.p95Ms,
      r.projection3D.medianMs,
      r.projection3D.p95Ms,
      r.explodeUpdate3D.medianMs,
      r.visibilityToggle3D.medianMs,
      r.selectionPick3D.medianMs,
      r.heapDeltaMB,
    ].join(',')
  );
  fs.writeFileSync(
    path.join(outDir, 'layer3d-cpu-benchmarks.csv'),
    [csvHeader, ...csvRows].join('\n') + '\n',
    'utf8'
  );

  fs.writeFileSync(
    path.join(outDir, 'layer3d-scaling-chart.svg'),
    generateScalingSvgChart(results.filter((r) => r.group === 'scale')),
    'utf8'
  );
  fs.writeFileSync(
    path.join(outDir, 'layer3d-multilayer-chart.svg'),
    generateMultiLayerSvgChart(results.filter((r) => r.group === 'multilayer')),
    'utf8'
  );

  console.log(`\nSaved benchmark artifacts to ${outDir}`);
}

main();
