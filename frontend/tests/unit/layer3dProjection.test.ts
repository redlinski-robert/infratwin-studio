/**
 * Unit tests for Experimental 3D Exploded Layer View:
 * - Graph-to-3D projection, ID preservation, multi-layer instances & deterministic edge selection
 * - Explode Factor / View Mode O(L) elevation math, layer ordering, spacing, visibility & opacity
 * - Analytical overlay adapter (including Data Growth & unavailable analysis guards)
 * - Scope/filter integration, isolated layer external anchors, empty graphs
 * - Coordinate sanitization (NaN/Infinity), label XSS stripping, render safety guardrails
 * - 3D camera matrices (Perspective/Ortho), frustum culling, spatial ray picking
 * - WebGL2 engine initialization, context loss fallback, and zero-leak GPU resource disposal
 */
import { describe, expect, it, vi } from 'vitest';
import type { AnalysisReport, InfraModel } from '../../src/types/infratwin';
import { computeDomainSignature, workspaceStore } from '../../src/state/workspaceStore';
import { resolveCrossLayerEdges } from '../../src/utils/crossLayerEdges';
import { resolveGraphVisibility } from '../../src/utils/visibilityEngine';
import {
  createEnterpriseDemoModel3D,
  DEMO_COMPONENT_TYPES_3D,
  DEMO_CUSTOM_LAYERS_3D,
  DEMO_CUSTOM_MEMBERSHIPS_3D,
} from '../../src/features/layer3d/demoModel';
import {
  buildCameraPresetState,
  computeCameraMatrices,
  isSphereInFrustum,
  parseColorToRgb01,
  projectWorldToScreen,
  rayIntersectAABB,
  sanitizeCoordinate,
  sanitizeLabelText,
  unprojectScreenRay,
} from '../../src/features/layer3d/math3d';
import {
  buildOverlay3DCatalog,
  DATA_GROWTH_OVERLAY_KEY,
  evaluateDataGrowthOverlay3D,
  resolveOverlay3DEvaluation,
} from '../../src/features/layer3d/overlay3dAdapter';
import {
  computeLayerElevations,
  projectGraphTo3D,
  selectDeterministicEdgeEndpoints,
  SpatialPickIndex3D,
} from '../../src/features/layer3d/projection3d';
import { createDefaultLayer3DState } from '../../src/features/layer3d/types3d';
import { Layer3DWebGLEngine } from '../../src/features/layer3d/webglEngine3d';

const TYPE_MAP = new Map(DEMO_COMPONENT_TYPES_3D.map((t) => [`${t.key}@${t.version}`, t]));

function createDefaultVisibility(model: InfraModel, overrides: Partial<Parameters<typeof resolveGraphVisibility>[2]> = {}) {
  return resolveGraphVisibility(model.components, TYPE_MAP, {
    layerVisibility: {},
    layerOpacity: {},
    strictExcludeLayers: {},
    layerLocks: {},
    soloLayerKeys: [],
    soloOthersMode: 'ghost',
    multiLayerPolicy: 'union',
    multiLayerLockPolicy: 'any_locked',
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
    customMembershipsByUid: DEMO_CUSTOM_MEMBERSHIPS_3D,
    ...overrides,
  });
}

function createMockWebGL2Context() {
  const allocatedBuffers = new Set<object>();
  const allocatedPrograms = new Set<object>();
  const allocatedVaos = new Set<object>();
  const allocatedShaders = new Set<object>();
  let drawCalls = 0;

  const gl = {
    VERTEX_SHADER: 0x8b31,
    FRAGMENT_SHADER: 0x8b30,
    COMPILE_STATUS: 0x8b81,
    LINK_STATUS: 0x8b82,
    ARRAY_BUFFER: 0x8892,
    ELEMENT_ARRAY_BUFFER: 0x8893,
    STATIC_DRAW: 0x88e4,
    DYNAMIC_DRAW: 0x88e8,
    FLOAT: 0x1406,
    UNSIGNED_SHORT: 0x1403,
    TRIANGLES: 0x0004,
    LINES: 0x0001,
    DEPTH_TEST: 0x0b71,
    LEQUAL: 0x0203,
    BLEND: 0x0be2,
    CULL_FACE: 0x0b44,
    BACK: 0x0405,
    SRC_ALPHA: 0x0302,
    ONE_MINUS_SRC_ALPHA: 0x0303,
    COLOR_BUFFER_BIT: 0x4000,
    DEPTH_BUFFER_BIT: 0x0100,
    drawingBufferWidth: 1024,
    drawingBufferHeight: 640,

    createShader: vi.fn(() => {
      const s = { kind: 'shader' };
      allocatedShaders.add(s);
      return s;
    }),
    shaderSource: vi.fn(),
    compileShader: vi.fn(),
    getShaderParameter: vi.fn(() => true),
    getShaderInfoLog: vi.fn(() => ''),
    deleteShader: vi.fn((s: object) => {
      allocatedShaders.delete(s);
    }),

    createProgram: vi.fn(() => {
      const p = { kind: 'program' };
      allocatedPrograms.add(p);
      return p;
    }),
    attachShader: vi.fn(),
    linkProgram: vi.fn(),
    getProgramParameter: vi.fn(() => true),
    getProgramInfoLog: vi.fn(() => ''),
    deleteProgram: vi.fn((p: object) => {
      allocatedPrograms.delete(p);
    }),
    useProgram: vi.fn(),

    createVertexArray: vi.fn(() => {
      const v = { kind: 'vao' };
      allocatedVaos.add(v);
      return v;
    }),
    bindVertexArray: vi.fn(),
    deleteVertexArray: vi.fn((v: object) => {
      allocatedVaos.delete(v);
    }),

    createBuffer: vi.fn(() => {
      const b = { kind: 'buf' };
      allocatedBuffers.add(b);
      return b;
    }),
    bindBuffer: vi.fn(),
    bufferData: vi.fn(),
    bufferSubData: vi.fn(),
    deleteBuffer: vi.fn((b: object) => {
      allocatedBuffers.delete(b);
    }),

    enableVertexAttribArray: vi.fn(),
    vertexAttribPointer: vi.fn(),
    vertexAttribDivisor: vi.fn(),
    getUniformLocation: vi.fn((_prog: object, name: string) => ({ name })),
    uniformMatrix4fv: vi.fn(),
    uniform1fv: vi.fn(),
    uniform3fv: vi.fn(),
    uniform1f: vi.fn(),

    enable: vi.fn(),
    disable: vi.fn(),
    cullFace: vi.fn(),
    depthFunc: vi.fn(),
    blendFunc: vi.fn(),
    depthMask: vi.fn(),
    viewport: vi.fn(),
    clearColor: vi.fn(),
    clear: vi.fn(),
    drawElementsInstanced: vi.fn(() => {
      drawCalls += 1;
    }),
    drawArraysInstanced: vi.fn(() => {
      drawCalls += 1;
    }),
    getExtension: vi.fn(() => ({ loseContext: vi.fn() })),
  };

  return {
    gl: gl as unknown as WebGL2RenderingContext,
    stats: () => ({
      liveBuffers: allocatedBuffers.size,
      livePrograms: allocatedPrograms.size,
      liveVaos: allocatedVaos.size,
      liveShaders: allocatedShaders.size,
      drawCalls,
    }),
  };
}

describe('Layer 3D Projection, Math, Overlay Adapter & WebGL2 Engine', () => {
  it('projects InfraModel into 3D layers while preserving 100% original component & relationship IDs and never mutating domain', () => {
    const model = createEnterpriseDemoModel3D();
    const sigBefore = computeDomainSignature(model);
    const vis = createDefaultVisibility(model);
    const l3 = createDefaultLayer3DState();

    const scene = projectGraphTo3D({
      components: model.components,
      relationships: model.relationships,
      typeMap: TYPE_MAP,
      visibilityByNode: vis,
      customLayers: DEMO_CUSTOM_LAYERS_3D,
      customMembershipsByUid: DEMO_CUSTOM_MEMBERSHIPS_3D,
      layerVisibility: {},
      layerOpacity: {},
      soloLayerKeys: [],
      showEmptyLayers: false,
      layer3d: l3,
      selectedComponentId: 'db-core',
    });

    // Domain immutability check
    expect(computeDomainSignature(model)).toBe(sigBefore);

    // Custom layer included alongside built-in layers
    expect(scene.layers.some((l) => l.key === 'custom-pci-zone' && l.isCustom)).toBe(true);
    expect(scene.layers.some((l) => l.key === 'physical_infrastructure')).toBe(true);
    expect(scene.layers.some((l) => l.key === 'business_services')).toBe(true);

    // Original component IDs preserved for every single domain component
    const projectedCompIds = new Set(scene.nodes.map((n) => n.componentId));
    for (const c of model.components) {
      expect(projectedCompIds.has(c.id)).toBe(true);
    }

    // Multi-layer component `db-core` appears on data_storage, backup_recovery, AND custom-pci-zone
    const dbInstances = scene.instanceIndicesByComponentId.get('db-core') ?? [];
    expect(dbInstances.length).toBe(3);
    expect(dbInstances.every((idx) => scene.nodes[idx].componentId === 'db-core')).toBe(true);
    // Selection propagates to ALL representations of db-core
    expect(dbInstances.every((idx) => scene.nodes[idx].isSelected)).toBe(true);
    // Multi-layer tethers link representations vertically
    expect(scene.tethers.filter((t) => t.componentId === 'db-core').length).toBe(2);

    // Deterministic 1-to-1 relationship projection (NEVER Cartesian product!)
    expect(scene.edges.length).toBe(model.relationships.length);
    const projectedEdgeIds = new Set(scene.edges.map((e) => e.id));
    for (const r of model.relationships) {
      expect(projectedEdgeIds.has(r.id)).toBe(true);
    }
    expect(scene.edges.some((e) => e.isInterLayer)).toBe(true);
    expect(scene.edges.some((e) => !e.isInterLayer)).toBe(true);
  });

  it('merges multi-layer representations visually in Flattened 3D without duplicating domain nodes or edges', () => {
    const model = createEnterpriseDemoModel3D();
    const vis = createDefaultVisibility(model);
    const l3 = { ...createDefaultLayer3DState(), viewMode: 'flattened' as const, explodeFactor: 0 };

    const scene = projectGraphTo3D({
      components: model.components,
      relationships: model.relationships,
      typeMap: TYPE_MAP,
      visibilityByNode: vis,
      customLayers: DEMO_CUSTOM_LAYERS_3D,
      customMembershipsByUid: DEMO_CUSTOM_MEMBERSHIPS_3D,
      layerVisibility: {},
      layerOpacity: {},
      soloLayerKeys: [],
      showEmptyLayers: false,
      layer3d: l3,
      selectedComponentId: null,
    });

    // Exactly 1 visual block per component on Y = 0
    expect(scene.nodes.length).toBe(model.components.length);
    expect(scene.layers.every((l) => l.elevationY === 0)).toBe(true);
    const dbMerged = scene.nodes.find((n) => n.componentId === 'db-core')!;
    expect(dbMerged.membershipRole).toBe('merged');
    expect(dbMerged.representationCount).toBe(3);
    expect(scene.tethers.length).toBe(0);
    expect(scene.edges.every((e) => !e.isInterLayer)).toBe(true);
  });

  it('computes O(L) elevations cleanly for Explode Factor 0..100%, Stacked, Exploded, Isolated & custom layer order/spacing', () => {
    const layers = [
      { key: 'physical_infrastructure', spacingScale: 1.0 },
      { key: 'network', spacingScale: 2.0 },
      { key: 'applications_services', spacingScale: 1.0 },
    ];

    const y0 = computeLayerElevations({ layers, viewMode: 'exploded', explodeFactor: 0, isolatedLayerKey: null });
    const y100 = computeLayerElevations({ layers, viewMode: 'exploded', explodeFactor: 100, isolatedLayerKey: null });
    const yStacked = computeLayerElevations({ layers, viewMode: 'stacked', explodeFactor: 20, isolatedLayerKey: null });
    const yFlat = computeLayerElevations({ layers, viewMode: 'flattened', explodeFactor: 80, isolatedLayerKey: null });
    const yIso = computeLayerElevations({ layers, viewMode: 'isolated', explodeFactor: 50, isolatedLayerKey: 'network' });

    const layersUniform = [
      { key: 'physical_infrastructure', spacingScale: 1.0 },
      { key: 'network', spacingScale: 1.0 },
      { key: 'applications_services', spacingScale: 1.0 },
    ];
    const y100Uniform = computeLayerElevations({
      layers: layersUniform,
      viewMode: 'exploded',
      explodeFactor: 100,
      isolatedLayerKey: null,
    });
    const layersTopWide = [
      { key: 'physical_infrastructure', spacingScale: 1.0 },
      { key: 'network', spacingScale: 1.0 },
      { key: 'applications_services', spacingScale: 2.0 },
    ];
    const y100TopWide = computeLayerElevations({
      layers: layersTopWide,
      viewMode: 'exploded',
      explodeFactor: 100,
      isolatedLayerKey: null,
    });

    expect(y100[2]).toBeGreaterThan(y0[2]);
    // Multiplicative neighbor spacing: scaling middle layer to 2.0 expands both adjacent gaps by 2.0x
    expect(y100[1] - y100[0]).toBeCloseTo((y100Uniform[1] - y100Uniform[0]) * 2.0, 3);
    expect(y100[2] - y100[1]).toBeCloseTo((y100Uniform[2] - y100Uniform[1]) * 2.0, 3);
    // Top layer spacingScale also expands the top gap cleanly by 2.0x
    expect(y100TopWide[2] - y100TopWide[1]).toBeCloseTo((y100Uniform[2] - y100Uniform[1]) * 2.0, 3);
    expect(yStacked[2]).toBeLessThan(y100[2]);
    expect(yFlat[0]).toBe(0);
    expect(yFlat[1]).toBe(0);
    expect(yFlat[2]).toBe(0);
    expect(yIso[1]).toBe(0); // isolated layer centered at Y=0
    expect(yIso[0]).toBeLessThan(0); // lower layer below
    expect(yIso[2]).toBeGreaterThan(0); // upper layer above

    // Isolated mode must also respond to spacingScale changes
    const yIsoUniform = computeLayerElevations({
      layers: layersUniform,
      viewMode: 'isolated',
      explodeFactor: 50,
      isolatedLayerKey: 'network',
    });
    expect(Math.abs(yIso[0])).toBeGreaterThan(Math.abs(yIsoUniform[0]));
    expect(yIso[2]).toBeGreaterThan(yIsoUniform[2]);

    // Isolated mode enforces a minimum vertical clearance floor even at explodeFactor=0 & spacingScale=0.25
    const yIsoTight = computeLayerElevations({
      layers: [
        { key: 'physical_infrastructure', spacingScale: 0.25 },
        { key: 'network', spacingScale: 0.25 },
        { key: 'compute_hosts', spacingScale: 0.25 },
        { key: 'applications_services', spacingScale: 0.25 },
        { key: 'business_services', spacingScale: 0.25 },
      ],
      viewMode: 'isolated',
      explodeFactor: 0,
      isolatedLayerKey: 'compute_hosts',
    });
    expect(yIsoTight[2]).toBe(0);
    expect(Math.abs(yIsoTight[1] - yIsoTight[2])).toBeGreaterThanOrEqual(0.9 - 1e-6);
    expect(Math.abs(yIsoTight[3] - yIsoTight[2])).toBeGreaterThanOrEqual(0.9 - 1e-6);
    expect(Math.abs(yIsoTight[0] - yIsoTight[1])).toBeGreaterThanOrEqual(0.62 - 1e-6);
    expect(Math.abs(yIsoTight[4] - yIsoTight[3])).toBeGreaterThanOrEqual(0.62 - 1e-6);
  });

  it('supports Isolated Layer mode with optional external dependency ghost anchors', () => {
    const model = createEnterpriseDemoModel3D();
    const vis = createDefaultVisibility(model);

    const withExternal = projectGraphTo3D({
      components: model.components,
      relationships: model.relationships,
      typeMap: TYPE_MAP,
      visibilityByNode: vis,
      layerVisibility: {},
      layerOpacity: {},
      soloLayerKeys: [],
      showEmptyLayers: false,
      layer3d: {
        ...createDefaultLayer3DState(),
        viewMode: 'isolated',
        isolatedLayerKey: 'applications_services',
        showExternalDepsInIsolated: true,
      },
      selectedComponentId: null,
    });

    const withoutExternal = projectGraphTo3D({
      components: model.components,
      relationships: model.relationships,
      typeMap: TYPE_MAP,
      visibilityByNode: vis,
      layerVisibility: {},
      layerOpacity: {},
      soloLayerKeys: [],
      showEmptyLayers: false,
      layer3d: {
        ...createDefaultLayer3DState(),
        viewMode: 'isolated',
        isolatedLayerKey: 'applications_services',
        showExternalDepsInIsolated: false,
      },
      selectedComponentId: null,
    });

    expect(withExternal.nodes.some((n) => n.isExternalAnchor)).toBe(true);
    expect(withoutExternal.nodes.some((n) => n.isExternalAnchor)).toBe(false);
    expect(withExternal.edges.some((e) => e.isExternalDependency)).toBe(true);
    expect(withoutExternal.edges.some((e) => e.isExternalDependency)).toBe(false);

    // Non-isolated visible layers remain softly dimmed ghost planes instead of being removed
    const nonIsoLayersWithoutExt = withoutExternal.layers.filter((l) => !l.isIsolated);
    expect(nonIsoLayersWithoutExt.length).toBeGreaterThan(0);
    for (const l of nonIsoLayersWithoutExt) {
      expect(l.visibility).toBe('ghost');
      expect(l.opacity).toBeGreaterThan(0);
      expect(l.opacity).toBeLessThanOrEqual(0.2);
    }

    // Horizontal plane footprint stays 100% stable across exploded and isolated modes (no horizontal jump)
    const exploded = projectGraphTo3D({
      components: model.components,
      relationships: model.relationships,
      typeMap: TYPE_MAP,
      visibilityByNode: vis,
      layerVisibility: {},
      layerOpacity: {},
      soloLayerKeys: [],
      showEmptyLayers: false,
      layer3d: { ...createDefaultLayer3DState(), viewMode: 'exploded' },
      selectedComponentId: null,
    });
    expect(withoutExternal.bounds.centerX).toBeCloseTo(exploded.bounds.centerX, 4);
    expect(withoutExternal.bounds.centerZ).toBeCloseTo(exploded.bounds.centerZ, 4);
    expect(withoutExternal.bounds.planeHalfWidth).toBeCloseTo(exploded.bounds.planeHalfWidth, 4);
    expect(withoutExternal.bounds.planeHalfDepth).toBeCloseTo(exploded.bounds.planeHalfDepth, 4);

    // primaryLayerOnly projects every component strictly on its primary layer with zero secondary instances or tethers
    const primaryOnly = projectGraphTo3D({
      components: model.components,
      relationships: model.relationships,
      typeMap: TYPE_MAP,
      visibilityByNode: vis,
      layerVisibility: {},
      layerOpacity: {},
      soloLayerKeys: [],
      showEmptyLayers: false,
      primaryLayerOnly: true,
      layer3d: { ...createDefaultLayer3DState(), viewMode: 'exploded' },
      selectedComponentId: null,
    });
    expect(primaryOnly.tethers).toHaveLength(0);
    expect(primaryOnly.nodes.every((n) => n.membershipRole === 'primary' && n.representationCount === 1)).toBe(true);
    expect(primaryOnly.nodes.length).toBe(model.components.length);
  });

  it('respects layer reordering, visibility, opacity, master filter, focusScope isolation, and edge visibility/type filters', () => {
    const model = createEnterpriseDemoModel3D();
    const visFiltered = createDefaultVisibility(model, {
      layerVisibility: { physical_infrastructure: 'hidden', network: 'ghost' },
      layerOpacity: { applications_services: 0.6 },
      masterFilter: { searchQuery: 'Payments', categories: [], onlyWarnings: false, onlyWithCves: false },
    });

    const compById = new Map(model.components.map((c) => [c.id, c]));
    const resolvedCross = resolveCrossLayerEdges({
      relationships: model.relationships,
      componentsById: compById,
      visibilityByNode: visFiltered,
      edgeMode: 'cross_layer',
      selectedEdgeTypes: new Set(),
      selectedComponentIds: new Set(),
      edgeOpacity: 1,
      labelOpacity: 1,
      ghostOpacity: 0.28,
    });

    const scene = projectGraphTo3D({
      components: model.components,
      relationships: model.relationships,
      resolvedEdges: resolvedCross.edges,
      typeMap: TYPE_MAP,
      visibilityByNode: visFiltered,
      layerVisibility: { physical_infrastructure: 'hidden', network: 'ghost' },
      layerOpacity: { applications_services: 0.6 },
      soloLayerKeys: [],
      showEmptyLayers: false,
      layer3d: {
        ...createDefaultLayer3DState(),
        layerOrder: ['business_services', 'applications_services'],
        hiddenEdgeTypes: ['MONITORED_BY'],
      },
      selectedComponentId: null,
      isolatedAllowedIds: new Set(['api-pay', 'biz-pay']),
    });

    // Only nodes matching BOTH masterFilter ('Payments') AND isolatedAllowedIds appear
    const ids = new Set(scene.nodes.map((n) => n.componentId));
    expect(ids.has('api-pay')).toBe(true);
    expect(ids.has('biz-pay')).toBe(true);
    expect(ids.has('srv-01')).toBe(false);
    // Reordering placed business_services before applications_services
    const bizIdx = scene.layers.findIndex((l) => l.key === 'business_services');
    const appIdx = scene.layers.findIndex((l) => l.key === 'applications_services');
    expect(bizIdx).toBeGreaterThanOrEqual(0);
    expect(bizIdx).toBeLessThan(appIdx);
    // Opacity propagated
    expect(scene.layers[appIdx].opacity).toBeCloseTo(0.6, 2);
    // Hidden edge type suppressed
    expect(scene.edges.every((e) => e.typeKey !== 'MONITORED_BY')).toBe(true);
  });

  it('evaluates analytical overlays without fabricating missing analyses and supports Data Growth when analysisReport exists', () => {
    const model = createEnterpriseDemoModel3D();
    const emptyCatalog = buildOverlay3DCatalog({
      components: model.components,
      relationships: model.relationships,
      typeMap: TYPE_MAP,
    });

    // Unavailable analyses are explicitly marked available=false
    expect(emptyCatalog.find((o) => o.key === 'sim_blast_radius')?.available).toBe(false);
    expect(emptyCatalog.find((o) => o.key === 'sec_threats')?.available).toBe(false);
    expect(emptyCatalog.find((o) => o.key === 'sec_vulnerabilities')?.available).toBe(false);
    expect(emptyCatalog.find((o) => o.key === DATA_GROWTH_OVERLAY_KEY)?.available).toBe(false);

    // Data Growth returns missing_data (never fake numbers) without analysisReport
    const missingDg = evaluateDataGrowthOverlay3D({
      components: model.components,
      relationships: model.relationships,
      typeMap: TYPE_MAP,
      analysisReport: null,
    });
    expect(missingDg.status).toBe('missing_data');
    expect(missingDg.unknownCount).toBe(model.components.length);

    // With real AnalysisReport storage_growth_12m, evaluates accurately
    const mockReport = {
      storage_growth_12m: [
        {
          id: 'db-core',
          name: 'PostgreSQL-Orders',
          current_gb: 1500,
          storage_gb: 2000,
          monthly_growth_gb: 100,
          projected_6m_gb: 2100,
          projected_12m_gb: 2700,
          months_until_full: 5,
          deficit_12m_gb: 700,
        },
      ],
    } as unknown as AnalysisReport;

    const activeDg = resolveOverlay3DEvaluation(DATA_GROWTH_OVERLAY_KEY, null, {
      components: model.components,
      relationships: model.relationships,
      typeMap: TYPE_MAP,
      analysisReport: mockReport,
    });
    expect(activeDg?.status).toBe('active');
    expect(activeDg?.nodes.get('db-core')?.severity).toBe('crit');
    expect(activeDg?.nodes.get('db-core')?.badgeText).toContain('+100 GB/m');
  });

  it('sanitizes NaN/Infinity coordinates, strips unsafe control chars from labels, handles empty graphs, and enforces render caps', () => {
    expect(sanitizeCoordinate(Number.NaN, 10)).toEqual({ value: 10, sanitized: true });
    expect(sanitizeCoordinate(Number.POSITIVE_INFINITY, 0)).toEqual({ value: 0, sanitized: true });
    expect(sanitizeCoordinate(9e9, 0).sanitized).toBe(true);
    expect(sanitizeLabelText('  api\u0000\u202E-prod\n\t ')).toBe('api-prod');

    // Empty graph produces valid scene without throwing
    const emptyScene = projectGraphTo3D({
      components: [],
      relationships: [],
      typeMap: TYPE_MAP,
      visibilityByNode: new Map(),
      layerVisibility: {},
      layerOpacity: {},
      soloLayerKeys: [],
      showEmptyLayers: false,
      layer3d: createDefaultLayer3DState(),
      selectedComponentId: null,
    });
    expect(emptyScene.nodes).toEqual([]);
    expect(emptyScene.edges).toEqual([]);
    expect(emptyScene.layers).toEqual([]);

    // Corrupt coords & low safety cap
    const badModel: InfraModel = {
      schema_version: '0.1',
      components: [
        { id: 'c1', name: 'A\u0007', type_key: 'fastapi', type_version: 1, properties: {}, layout: { x: Number.NaN, y: Number.POSITIVE_INFINITY } },
        { id: 'c2', name: 'B', type_key: 'postgresql', type_version: 1, properties: {}, layout: { x: 200, y: 100 } },
        { id: 'c3', name: 'C', type_key: 'nginx', type_version: 1, properties: {}, layout: { x: 400, y: 100 } },
      ],
      relationships: [
        { id: 'r1', source: 'c1', target: 'c2', type_key: 'REQUIRES', properties: {} },
        { id: 'r2', source: 'c3', target: 'c1', type_key: 'ROUTES_TO', properties: {} },
      ],
    };
    const sceneCapped = projectGraphTo3D({
      components: badModel.components,
      relationships: badModel.relationships,
      typeMap: TYPE_MAP,
      visibilityByNode: createDefaultVisibility(badModel),
      layerVisibility: {},
      layerOpacity: {},
      soloLayerKeys: [],
      showEmptyLayers: false,
      layer3d: createDefaultLayer3DState(),
      selectedComponentId: null,
      maxInstances: 2,
      maxEdges: 1,
    });
    expect(sceneCapped.sanitizedCoordinates).toBe(2);
    expect(sceneCapped.nodes.length).toBe(2);
    expect(sceneCapped.truncatedNodes).toBe(1);
    expect(Number.isFinite(sceneCapped.nodes[0].x)).toBe(true);
    expect(Number.isFinite(sceneCapped.nodes[0].z)).toBe(true);
    expect(sceneCapped.nodes[0].name).toBe('A');
  });

  it('computes Perspective & Orthographic cameras, frustum culling, and exact spatial picking', () => {
    const model = createEnterpriseDemoModel3D();
    const scene = projectGraphTo3D({
      components: model.components,
      relationships: model.relationships,
      typeMap: TYPE_MAP,
      visibilityByNode: createDefaultVisibility(model),
      layerVisibility: {},
      layerOpacity: {},
      soloLayerKeys: [],
      showEmptyLayers: false,
      layer3d: createDefaultLayer3DState(),
      selectedComponentId: null,
    });

    const isoCam = buildCameraPresetState('isometric', scene.bounds);
    const persp = computeCameraMatrices(isoCam, 'perspective', 1200, 800);
    const ortho = computeCameraMatrices(isoCam, 'orthographic', 1200, 800);

    expect(persp.invViewProj).not.toBeNull();
    expect(ortho.invViewProj).not.toBeNull();
    expect(
      isSphereInFrustum(persp.frustum, scene.bounds.centerX, scene.bounds.centerY, scene.bounds.centerZ, 1)
    ).toBe(true);
    expect(isSphereInFrustum(persp.frustum, 9999, 9999, 9999, 1)).toBe(false);

    // Ray straight down from above a known node hits that node
    const targetNode = scene.nodes[0];
    const elevations = computeLayerElevations({
      layers: scene.layers,
      viewMode: 'exploded',
      explodeFactor: 65,
      isolatedLayerKey: null,
    });
    const pickIdx = new SpatialPickIndex3D(scene.nodes);
    const hit = pickIdx.pickNode(
      {
        origin: [targetNode.x, elevations[targetNode.layerIndex] + 20, targetNode.z],
        dir: [0, -1, 0],
      },
      elevations
    );
    expect(hit).not.toBeNull();
    expect(hit?.node.componentId).toBe(targetNode.componentId);

    const screenRay = unprojectScreenRay(600, 400, 1200, 800, persp.invViewProj);
    expect(screenRay).not.toBeNull();
  });

  it('selects deterministic edge endpoints independent of input ordering (permutation-invariant)', () => {
    const nodes = [
      { layerRef: 'builtin:network', layerIndex: 1, membershipRole: 'secondary' as const },
      { layerRef: 'builtin:security', layerIndex: 5, membershipRole: 'primary' as const },
      { layerRef: 'builtin:network', layerIndex: 1, membershipRole: 'primary' as const },
    ] as unknown as Parameters<typeof selectDeterministicEdgeEndpoints>[2];

    const a = selectDeterministicEdgeEndpoints([0, 1], [2], nodes);
    const b = selectDeterministicEdgeEndpoints([1, 0], [2], nodes);
    expect(a).toEqual(b);
    expect(a).toEqual({ srcIndex: 0, dstIndex: 2 }); // shared `builtin:network` layer picked
  });

  it('WebGL2 engine uploads scenes, handles context loss, and releases 100% of GPU resources on dispose across repeated cycles', () => {
    const model = createEnterpriseDemoModel3D();
    const scene = projectGraphTo3D({
      components: model.components,
      relationships: model.relationships,
      typeMap: TYPE_MAP,
      visibilityByNode: createDefaultVisibility(model),
      layerVisibility: {},
      layerOpacity: {},
      soloLayerKeys: [],
      showEmptyLayers: false,
      layer3d: createDefaultLayer3DState(),
      selectedComponentId: 'db-core',
    });

    for (let cycle = 0; cycle < 4; cycle += 1) {
      const mock = createMockWebGL2Context();
      const canvas = document.createElement('canvas');
      vi.spyOn(canvas, 'getContext').mockReturnValue(mock.gl as unknown as RenderingContext);
      const onContextLost = vi.fn();

      const engine = new Layer3DWebGLEngine(canvas, null, { onContextLost });
      engine.resize(1024, 640, 1);
      engine.uploadScene(scene);
      const tel = engine.renderFrameNow();

      expect(tel.drawCalls).toBe(5); // opaque nodes + planes + tethers + edges + translucent secondary nodes (instanced/batched!)
      expect(tel.renderedInstances).toBe(scene.nodes.length);
      expect(tel.renderedEdges).toBe(scene.edges.length);
      expect(mock.stats().liveBuffers).toBeGreaterThan(0);
      expect(mock.stats().livePrograms).toBe(4);
      expect(mock.stats().liveVaos).toBe(4);

      // Fast uniform updates & incremental selection highlight work cleanly
      engine.updateExplodeFactorFast('exploded', 90, null);
      engine.updateLayerOpacitiesFast({ network: 0.5 });
      engine.updateInteractionHighlightFast('fw-edge', 'api-pay');

      // Simulate webglcontextlost event
      const lostEvt = new Event('webglcontextlost', { cancelable: true });
      canvas.dispatchEvent(lostEvt);
      expect(lostEvt.defaultPrevented).toBe(true);
      expect(onContextLost).toHaveBeenCalledTimes(1);
      expect(engine.isContextLost()).toBe(true);

      // Dispose frees EVERY buffer, VAO, and shader program (0 leaks!)
      engine.dispose();
      const after = mock.stats();
      expect(after.liveBuffers).toBe(0);
      expect(after.livePrograms).toBe(0);
      expect(after.liveVaos).toBe(0);
      expect(after.liveShaders).toBe(0);
    }

    // Also verify workspaceStore 3D mutations NEVER mark domain dirty
    workspaceStore.reset();
    workspaceStore.syncDomain('twin-unit', 1, model, false);
    workspaceStore.setRenderMode('3d');
    workspaceStore.setExplodeFactor(85);
    workspaceStore.setLayer3DViewMode('isolated');
    workspaceStore.setCamera3DProjection('orthographic');
    expect(workspaceStore.getState().domain.dirty).toBe(false);
    expect(workspaceStore.getState().domain.revision).toBe(1);
  });

  it('C2 regression: SpatialPickIndex3D picks accurately on >1,500 instances in BOTH Orthographic (near=-900) and far Perspective cameras', () => {
    const nodes = Array.from({ length: 2000 }, (_, i) => ({
      instanceKey: `n${i}@builtin:network`,
      componentId: `n${i}`,
      componentUid: null,
      name: `Node ${i}`,
      typeKey: 'router',
      category: 'Network',
      resourceRole: 'consumer' as const,
      layerKey: 'network',
      layerRef: 'builtin:network',
      layerIndex: i % 4,
      membershipRole: 'primary' as const,
      representationCount: 1,
      allLayerKeys: ['network'],
      x: ((i % 50) - 25) * 3.2,
      z: (Math.floor(i / 50) - 20) * 3.2,
      scaleX: 1.2,
      scaleY: 0.45,
      scaleZ: 0.9,
      accentColor: '#38bdf8',
      opacity: 1,
      isGhost: false,
      isSelected: false,
      isHighlighted: false,
      isExternalAnchor: false,
    }));
    const elevations = new Float32Array(32);
    elevations[0] = -4.5;
    elevations[1] = -1.5;
    elevations[2] = 1.5;
    elevations[3] = 4.5;

    const pickIdx = new SpatialPickIndex3D(nodes);
    const target = nodes[1027]; // top layer (1027 % 4 === 3, Y = +4.5) near scene center, unoccluded
    const targetY = elevations[target.layerIndex] + target.scaleY * 0.5;

    // 1. Orthographic camera (near = -900 puts ray origin > 900 units behind camera eye)
    const orthoCam = { yaw: Math.PI * 0.25, pitch: 0.54, distance: 40, target: [0, 0, 0] as [number, number, number], orthoZoom: 24 };
    const ortho = computeCameraMatrices(orthoCam, 'orthographic', 1200, 800);
    const spOrtho = projectWorldToScreen(target.x, targetY, target.z, ortho.viewProj, 1200, 800);
    expect(spOrtho.visible).toBe(true);
    const rayOrtho = unprojectScreenRay(spOrtho.x, spOrtho.y, 1200, 800, ortho.invViewProj);
    expect(rayOrtho).not.toBeNull();
    const hitOrtho = pickIdx.pickNode(rayOrtho!, elevations);
    expect(hitOrtho).not.toBeNull();
    expect(hitOrtho?.node.componentId).toBe(target.componentId);

    // 2. Far Perspective camera (distance = 580 + target offset > 657 old march cap)
    const farCam = { yaw: Math.PI * 0.25, pitch: 0.45, distance: 580, target: [0, 0, 0] as [number, number, number], orthoZoom: 120 };
    const farTarget = nodes[1990];
    const farTargetY = elevations[farTarget.layerIndex] + farTarget.scaleY * 0.5;
    const persp = computeCameraMatrices(farCam, 'perspective', 1200, 800);
    const spPersp = projectWorldToScreen(farTarget.x, farTargetY, farTarget.z, persp.viewProj, 1200, 800);
    expect(spPersp.visible).toBe(true);
    const rayPersp = unprojectScreenRay(spPersp.x, spPersp.y, 1200, 800, persp.invViewProj);
    const hitPersp = pickIdx.pickNode(rayPersp!, elevations);
    expect(hitPersp).not.toBeNull();
    expect(hitPersp?.node.componentId).toBe(farTarget.componentId);
  });

  it('C3/C4/H3/H4 regression: >15k edge LOD uses uEdgeSegments=6, webglcontextrestored rebuilds pipeline, HUD avoids roundRect??rect double-draw, telemetry clones cleanly', () => {
    const mock = createMockWebGL2Context();
    const glCanvas = document.createElement('canvas');
    vi.spyOn(glCanvas, 'getContext').mockReturnValue(mock.gl as unknown as RenderingContext);

    const hudCanvas = document.createElement('canvas');
    const mockRoundRect = vi.fn();
    const mockRect = vi.fn();
    const mockHudCtx = {
      save: vi.fn(),
      restore: vi.fn(),
      setTransform: vi.fn(),
      clearRect: vi.fn(),
      beginPath: vi.fn(),
      roundRect: mockRoundRect,
      rect: mockRect,
      fill: vi.fn(),
      stroke: vi.fn(),
      arc: vi.fn(),
      fillText: vi.fn(),
      measureText: vi.fn((text: string) => ({ width: text.length * 6 })),
      font: '',
      textBaseline: 'middle',
      fillStyle: '',
      strokeStyle: '',
      lineWidth: 1,
    };
    vi.spyOn(hudCanvas, 'getContext').mockReturnValue(mockHudCtx as unknown as RenderingContext);

    const onContextLost = vi.fn();
    const onContextRestored = vi.fn();
    const engine = new Layer3DWebGLEngine(glCanvas, hudCanvas, { onContextLost, onContextRestored });
    engine.resize(1024, 640, 1);

    const model = createEnterpriseDemoModel3D();
    const baseScene = projectGraphTo3D({
      components: model.components,
      relationships: model.relationships,
      typeMap: TYPE_MAP,
      visibilityByNode: createDefaultVisibility(model),
      layerVisibility: {},
      layerOpacity: {},
      soloLayerKeys: [],
      showEmptyLayers: false,
      layer3d: createDefaultLayer3DState(),
      selectedComponentId: null,
    });

    // C3: Construct 16,000 edges and verify uEdgeSegments=6 matches 12 drawn vertices (exact t in [0,1])
    const manyEdges = Array.from({ length: 16_000 }, (_, i) => ({
      ...baseScene.edges[i % baseScene.edges.length],
      id: `e-${i}`,
    }));
    const heavyScene = { ...baseScene, edges: manyEdges };
    engine.uploadScene(heavyScene);
    const tel1 = engine.renderFrameNow();
    const tel2 = engine.renderFrameNow();

    // H4: Telemetry returns a fresh object snapshot each frame (never same mutated reference)
    expect(tel1).not.toBe(tel2);
    expect(tel1.renderedEdges).toBe(16_000);

    // C3: Verify uEdgeSegments uniform set to 6 and 12 vertices drawn for 16,000 edges
    const uniform1fCalls = (mock.gl.uniform1f as ReturnType<typeof vi.fn>).mock.calls;
    const edgeSegCall = uniform1fCalls.find(
      ([loc, val]) => loc && (loc as { name?: string }).name === 'uEdgeSegments' && val === 6
    );
    expect(edgeSegCall).toBeTruthy();
    const drawArraysCalls = (mock.gl.drawArraysInstanced as ReturnType<typeof vi.fn>).mock.calls;
    const edgeDrawCall = drawArraysCalls.find(([, , count, inst]) => count === 12 && inst === 16_000);
    expect(edgeDrawCall).toBeTruthy();

    // H3: HUD uses roundRect WITHOUT falling through to ctx.rect()
    expect(mockRoundRect).toHaveBeenCalled();
    expect(mockRect).not.toHaveBeenCalled();

    // C4: webglcontextlost -> uploadScene while lost -> webglcontextrestored rebuilds full pipeline & scene
    glCanvas.dispatchEvent(new Event('webglcontextlost', { cancelable: true }));
    expect(engine.isContextLost()).toBe(true);
    engine.uploadScene(baseScene); // saved while lost!
    glCanvas.dispatchEvent(new Event('webglcontextrestored'));
    expect(onContextRestored).toHaveBeenCalledTimes(1);
    expect(engine.isContextLost()).toBe(false);
    const restoredTel = engine.renderFrameNow();
    expect(restoredTel.renderedEdges).toBe(baseScene.edges.length);
    expect(restoredTel.gpuProgramsAllocated).toBe(4);
    expect(restoredTel.gpuVaosAllocated).toBe(4);

    engine.dispose();
  });

  it('H1 & H7 regression: single layer-opacity factor (no opacity^3) and tempRevealed/Solo layers survive projection', () => {
    const model = createEnterpriseDemoModel3D();
    // 1. H1: Layer at 50% opacity keeps node.opacity = 1.0 (layer.opacity = 0.5 applied ONCE in GPU shader)
    const scene50 = projectGraphTo3D({
      components: model.components,
      relationships: model.relationships,
      typeMap: TYPE_MAP,
      visibilityByNode: createDefaultVisibility(model, { layerOpacity: { network: 0.5 } }),
      layerVisibility: {},
      layerOpacity: { network: 0.5 },
      soloLayerKeys: [],
      showEmptyLayers: false,
      layer3d: createDefaultLayer3DState(),
      selectedComponentId: null,
    });
    const netLayer = scene50.layers.find((l) => l.key === 'network');
    const netNode = scene50.nodes.find((n) => n.layerKey === 'network');
    expect(netLayer?.opacity).toBeCloseTo(0.5, 2);
    expect(netNode?.opacity).toBe(1.0);

    // 2. H7: Hidden layer with tempRevealed component (causal reveal) MUST still project!
    const visRevealed = createDefaultVisibility(model, {
      layerVisibility: { network: 'hidden' },
      tempRevealedComponentIds: new Set(['fw-edge']),
    });
    const sceneRevealed = projectGraphTo3D({
      components: model.components,
      relationships: model.relationships,
      typeMap: TYPE_MAP,
      visibilityByNode: visRevealed,
      layerVisibility: { network: 'hidden' },
      layerOpacity: {},
      soloLayerKeys: [],
      showEmptyLayers: false,
      layer3d: createDefaultLayer3DState(),
      selectedComponentId: null,
    });
    expect(sceneRevealed.layers.some((l) => l.key === 'network')).toBe(true);
    expect(sceneRevealed.nodes.some((n) => n.componentId === 'fw-edge')).toBe(true);

    // 3. H7: Solo on a previously hidden layer MUST project!
    const visSoloHidden = createDefaultVisibility(model, {
      layerVisibility: { network: 'hidden' },
      soloLayerKeys: ['network'],
    });
    const sceneSoloHidden = projectGraphTo3D({
      components: model.components,
      relationships: model.relationships,
      typeMap: TYPE_MAP,
      visibilityByNode: visSoloHidden,
      layerVisibility: { network: 'hidden' },
      layerOpacity: {},
      soloLayerKeys: ['network'],
      showEmptyLayers: false,
      layer3d: createDefaultLayer3DState(),
      selectedComponentId: null,
    });
    expect(sceneSoloHidden.layers.some((l) => l.key === 'network')).toBe(true);
    expect(sceneSoloHidden.nodes.some((n) => n.layerKey === 'network')).toBe(true);
  });

  it('H9 & M5/M7/L1 regression: Data Growth classifies full disks as crit and 7-11M as warn; strict color parser, AABB inside-box, and >32 layer guardrail', () => {
    const model = createEnterpriseDemoModel3D();
    const report = {
      providers: [],
      spofs: [],
      storage_growth_12m: [
        {
          id: 'db-core',
          name: 'PostgreSQL-Orders',
          current_gb: 500,
          monthly_growth_gb: 20,
          projected_6m_gb: 620,
          projected_12m_gb: 740,
          storage_gb: 400, // already over capacity -> backend sends months_until_full: null, deficit: 0
          months_until_full: null,
          deficit_12m_gb: 0,
        },
        {
          id: 'ceph-san',
          name: 'Ceph-Storage-Pool',
          current_gb: 1000,
          monthly_growth_gb: 40,
          projected_6m_gb: 1240,
          projected_12m_gb: 1480,
          storage_gb: 1400,
          months_until_full: 10.0, // 7-12M runway -> must be 'warn' (GROW), NOT 'crit' (<=6M)
          deficit_12m_gb: 80,
        },
        {
          id: 'api-pay',
          name: 'Payments-API',
          current_gb: 200,
          monthly_growth_gb: 50,
          projected_6m_gb: 500,
          projected_12m_gb: 800,
          storage_gb: 400,
          months_until_full: 4.0, // <=6M -> 'crit' (FULL)
          deficit_12m_gb: 400,
        },
      ],
    } as unknown as AnalysisReport;

    const dg = evaluateDataGrowthOverlay3D({
      components: model.components,
      relationships: model.relationships,
      typeMap: TYPE_MAP,
      analysisReport: report,
    });
    expect(dg.nodes.get('db-core')?.severity).toBe('crit');
    expect(dg.nodes.get('db-core')?.badgeIconTag).toBe('FULL');
    expect(dg.nodes.get('db-core')?.tooltip).toContain('przekroczony');
    expect(dg.nodes.get('ceph-san')?.severity).toBe('warn');
    expect(dg.nodes.get('ceph-san')?.badgeIconTag).toBe('GROW');
    expect(dg.nodes.get('api-pay')?.severity).toBe('crit');

    // Capacity availability check rejects empty { cpu: null, ram: null } entries
    const emptyCapCat = buildOverlay3DCatalog({
      components: model.components,
      relationships: model.relationships,
      typeMap: TYPE_MAP,
      analysisReport: report,
      providerUtil: new Map([['esxi-1', { cpu: null, ram: null }]]),
    });
    expect(emptyCapCat.find((i) => i.key === 'perf_utilization')?.available).toBe(false);

    // M5: Strict color parsing rejects malformed hex and handles % rgb
    const fb: [number, number, number] = [0.1, 0.2, 0.3];
    const parsedBad = parseColorToRgb01('#1g2z3q', fb);
    expect(parsedBad).toEqual(fb);
    expect(parsedBad).not.toBe(fb);
    expect(parseColorToRgb01('rgb(100%, 50%, 0%)')).toEqual([1, 0.5, 0]);

    // L1: rayIntersectAABB inside box returns 0; zero-dir ray returns null
    expect(rayIntersectAABB({ origin: [0, 0, 0], dir: [1, 0, 0] }, -1, -1, -1, 1, 1, 1)).toBe(0);
    expect(rayIntersectAABB({ origin: [0, 0, 0], dir: [0, 0, 0] }, -1, -1, -1, 1, 1, 1)).toBeNull();
    expect(sanitizeLabelText('A\u200EB\u202EC', 1)).toBe('A');

    // M7: >32 layers surfaces truncatedLayers guardrail count
    const manyCustomLayers = Array.from({ length: 35 }, (_, i) => ({
      id: `custom-l-${i}`,
      key: `custom-l-${i}`,
      name: `Custom Layer ${i}`,
    }));
    const cappedLayersScene = projectGraphTo3D({
      components: model.components,
      relationships: model.relationships,
      typeMap: TYPE_MAP,
      visibilityByNode: createDefaultVisibility(model),
      customLayers: manyCustomLayers,
      layerVisibility: {},
      layerOpacity: {},
      soloLayerKeys: [],
      showEmptyLayers: true,
      layer3d: createDefaultLayer3DState(),
      selectedComponentId: null,
    });
    expect(cappedLayersScene.layers.length).toBe(32);
    expect(cappedLayersScene.truncatedLayers).toBeGreaterThan(0);
  });

  it('renders secondary-layer 3D blocks semi-transparently and runs the translucent WebGL pass even when all layers have 100% opacity', () => {
    const model = createEnterpriseDemoModel3D();
    const baseScene = projectGraphTo3D({
      components: model.components,
      relationships: model.relationships,
      typeMap: TYPE_MAP,
      visibilityByNode: createDefaultVisibility(model),
      layerVisibility: {},
      layerOpacity: {},
      soloLayerKeys: [],
      showEmptyLayers: false,
      layer3d: createDefaultLayer3DState(),
      selectedComponentId: null,
    });

    const secondaryNodes = baseScene.nodes.filter(
      (n) => n.membershipRole === 'secondary' && !n.isExternalAnchor
    );
    const primaryNodes = baseScene.nodes.filter((n) => n.membershipRole === 'primary');
    expect(secondaryNodes.length).toBeGreaterThan(0);
    expect(primaryNodes.length).toBeGreaterThan(0);
    for (const sn of secondaryNodes) {
      expect(sn.opacity).toBeGreaterThan(0.35);
      expect(sn.opacity).toBeLessThan(0.75);
    }
    for (const pn of primaryNodes) {
      expect(pn.opacity).toBe(1.0);
    }

    const mock = createMockWebGL2Context();
    const glCanvas = document.createElement('canvas');
    vi.spyOn(glCanvas, 'getContext').mockReturnValue(mock.gl as unknown as RenderingContext);
    const hudCanvas = document.createElement('canvas');
    vi.spyOn(hudCanvas, 'getContext').mockReturnValue(null);

    const engine = new Layer3DWebGLEngine(glCanvas, hudCanvas);
    engine.resize(800, 600, 1);

    // 1. Default exploded scene with secondary-layer instances MUST invoke both opaque (0) and translucent (1) node passes
    engine.uploadScene(baseScene);
    engine.renderFrameNow();
    const uniform1fMock = mock.gl.uniform1f as ReturnType<typeof vi.fn>;
    const alphaPasses = uniform1fMock.mock.calls
      .filter(([loc]) => loc && (loc as { name?: string }).name === 'uAlphaPass')
      .map(([, val]) => val);
    expect(alphaPasses).toContain(0);
    expect(alphaPasses).toContain(1);

    // 2. Even if a scene's secondary node carried opacity=1.0, writeNodeVisualSlice attenuates GPU alpha and recomputeHasTranslucentNodes MUST still enable pass 1
    uniform1fMock.mockClear();
    const opaqueSecondaryScene = {
      ...baseScene,
      nodes: baseScene.nodes.map((n) => ({ ...n, opacity: 1.0 })),
    };
    engine.uploadScene(opaqueSecondaryScene);
    engine.renderFrameNow();
    const forcedAlphaPasses = uniform1fMock.mock.calls
      .filter(([loc]) => loc && (loc as { name?: string }).name === 'uAlphaPass')
      .map(([, val]) => val);
    expect(forcedAlphaPasses).toContain(0);
    expect(forcedAlphaPasses).toContain(1);

    // 3. When primaryLayerOnly=true (all nodes opaque & all layers opaque), translucent pass 1 is skipped
    uniform1fMock.mockClear();
    const primaryOnlyScene = projectGraphTo3D({
      components: model.components,
      relationships: model.relationships,
      typeMap: TYPE_MAP,
      visibilityByNode: createDefaultVisibility(model),
      layerVisibility: {},
      layerOpacity: {},
      soloLayerKeys: [],
      showEmptyLayers: false,
      primaryLayerOnly: true,
      layer3d: createDefaultLayer3DState(),
      selectedComponentId: null,
    });
    engine.uploadScene(primaryOnlyScene);
    engine.renderFrameNow();
    const primaryOnlyAlphaPasses = uniform1fMock.mock.calls
      .filter(([loc]) => loc && (loc as { name?: string }).name === 'uAlphaPass')
      .map(([, val]) => val);
    expect(primaryOnlyAlphaPasses).toContain(0);
    expect(primaryOnlyAlphaPasses).not.toContain(1);

    engine.dispose();
  });
});
