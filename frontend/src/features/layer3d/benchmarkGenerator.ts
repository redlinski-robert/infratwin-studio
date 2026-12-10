/**
 * Deterministic Seeded Benchmark Graph Generator (Section 15).
 *
 * Generates reproducible InfraModel instances from 100 to 50,000+ components
 * with configurable:
 * - componentCount (100, 500, 1000, 5000, 10000, 50000)
 * - edgesPerNode (density)
 * - layerCount (3..11 built-in layers)
 * - interLayerRatio (0..1)
 * - multiLayerRatio (0..1, via secondary type keys / backup_enabled / custom layers)
 */
import type {
  ComponentNode,
  ComponentTypeDef,
  CustomLayerMembershipInput,
  InfraModel,
  RelationshipEdge,
} from '../../types/infratwin';

export interface BenchmarkGraphConfig {
  seed?: number;
  componentCount: number;
  edgesPerNode: number;
  layerCount: number;
  interLayerRatio: number;
  multiLayerRatio: number;
}

export interface GeneratedBenchmarkDataset {
  model: InfraModel;
  types: ComponentTypeDef[];
  typeMap: Map<string, ComponentTypeDef>;
  customMembershipsByUid: Record<string, CustomLayerMembershipInput[]>;
  meta: {
    componentCount: number;
    relationshipCount: number;
    layerCount: number;
    multiLayerComponents: number;
    interLayerRelationships: number;
  };
}

/** Deterministic Mulberry32 PRNG */
function createRng(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state |= 0;
    state = (state + 0x6d2b79f5) | 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const LAYER_POOL: {
  layerKey: string;
  singleType: ComponentTypeDef;
  multiType: ComponentTypeDef;
}[] = [
  {
    layerKey: 'physical_infrastructure',
    singleType: { key: 'physical_server', version: 1, label: 'Physical Server', category: 'Compute', resource_role: 'provider', schema: { properties: {} } },
    multiType: { key: 'physical_server', version: 1, label: 'Physical Server', category: 'Compute', resource_role: 'provider', schema: { properties: {} } },
  },
  {
    layerKey: 'network',
    singleType: { key: 'nginx', version: 1, label: 'Nginx', category: 'Network', resource_role: 'consumer', schema: { properties: {} } },
    multiType: { key: 'fortigate', version: 1, label: 'FortiGate', category: 'Security', resource_role: 'consumer', schema: { properties: {} } },
  },
  {
    layerKey: 'virtualization',
    singleType: { key: 'virtual_machine', version: 1, label: 'VM', category: 'Compute', resource_role: 'provider', schema: { properties: {} } },
    multiType: { key: 'cloud_instance', version: 1, label: 'Cloud VM', category: 'Compute', resource_role: 'provider', schema: { properties: {} } },
  },
  {
    layerKey: 'containers_orchestration',
    singleType: { key: 'kubernetes', version: 1, label: 'Kubernetes', category: 'Platform', resource_role: 'provider', schema: { properties: {} } },
    multiType: { key: 'managed_k8s', version: 1, label: 'Managed K8s', category: 'Platform', resource_role: 'provider', schema: { properties: {} } },
  },
  {
    layerKey: 'applications_services',
    singleType: { key: 'fastapi', version: 1, label: 'FastAPI', category: 'Application', resource_role: 'consumer', schema: { properties: {} } },
    multiType: { key: 'fastapi', version: 1, label: 'FastAPI', category: 'Application', resource_role: 'consumer', schema: { properties: {} } },
  },
  {
    layerKey: 'data_storage',
    singleType: { key: 'postgresql', version: 1, label: 'PostgreSQL', category: 'Database', resource_role: 'consumer', schema: { properties: {} } },
    multiType: { key: 'aws_rds', version: 1, label: 'AWS RDS', category: 'Database', resource_role: 'consumer', schema: { properties: {} } },
  },
  {
    layerKey: 'security',
    singleType: { key: 'keycloak', version: 1, label: 'Keycloak', category: 'Identity & IAM', resource_role: 'consumer', schema: { properties: {} } },
    multiType: { key: 'cloudflare_waf', version: 1, label: 'Cloudflare WAF', category: 'Security', resource_role: 'logical', schema: { properties: {} } },
  },
  {
    layerKey: 'observability',
    singleType: { key: 'prometheus', version: 1, label: 'Prometheus', category: 'Observability', resource_role: 'consumer', schema: { properties: {} } },
    multiType: { key: 'splunk', version: 1, label: 'Splunk', category: 'Security', resource_role: 'consumer', schema: { properties: {} } },
  },
  {
    layerKey: 'backup_recovery',
    singleType: { key: 'backup_storage', version: 1, label: 'Backup Storage', category: 'Storage', resource_role: 'provider', schema: { properties: {} } },
    multiType: { key: 'veeam_backup', version: 1, label: 'Veeam Backup', category: 'Storage', resource_role: 'consumer', schema: { properties: {} } },
  },
  {
    layerKey: 'business_services',
    singleType: { key: 'business_service', version: 1, label: 'Business Service', category: 'Business', resource_role: 'logical', schema: { properties: {} } },
    multiType: { key: 'business_service', version: 1, label: 'Business Service', category: 'Business', resource_role: 'logical', schema: { properties: {} } },
  },
];

const INTER_EDGE_TYPES = ['HOSTED_ON', 'REQUIRES', 'ROUTES_TO', 'READS_WRITES', 'PROTECTED_BY', 'MONITORED_BY'];
const INTRA_EDGE_TYPES = ['CALLS_API', 'CONNECTS_TO', 'REPLICATES_TO', 'FAILOVER_TO'];

export function generateBenchmarkDataset(config: BenchmarkGraphConfig): GeneratedBenchmarkDataset {
  const rng = createRng(config.seed ?? 20260401);
  const activeLayerCount = Math.max(2, Math.min(LAYER_POOL.length, Math.floor(config.layerCount)));
  const pool = LAYER_POOL.slice(0, activeLayerCount);

  const typesMap = new Map<string, ComponentTypeDef>();
  for (const item of pool) {
    typesMap.set(`${item.singleType.key}@${item.singleType.version}`, item.singleType);
    typesMap.set(`${item.multiType.key}@${item.multiType.version}`, item.multiType);
  }

  const components: ComponentNode[] = new Array(config.componentCount);
  const byLayerBucket: number[][] = Array.from({ length: activeLayerCount }, () => []);
  const customMembershipsByUid: Record<string, CustomLayerMembershipInput[]> = {};

  const gridCols = Math.max(4, Math.ceil(Math.sqrt(config.componentCount / activeLayerCount)));
  let multiLayerComponents = 0;

  for (let i = 0; i < config.componentCount; i += 1) {
    const bucketIdx = i % activeLayerCount;
    const slot = pool[bucketIdx];
    const isMulti = rng() < config.multiLayerRatio;
    const typeDef = isMulti ? slot.multiType : slot.singleType;

    const indexInBucket = byLayerBucket[bucketIdx].length;
    byLayerBucket[bucketIdx].push(i);

    const col = indexInBucket % gridCols;
    const row = Math.floor(indexInBucket / gridCols);
    const jitterX = Math.round((rng() - 0.5) * 40);
    const jitterY = Math.round((rng() - 0.5) * 30);

    const uid = `bench-uid-${i}`;
    const props: Record<string, string | number | boolean> = {
      monthly_cost_pln: Math.round(rng() * 6000),
      sla_target_pct: rng() > 0.3 ? 99.9 : 99.5,
      replicas: rng() > 0.4 ? 2 : 1,
    };

    if (isMulti) {
      multiLayerComponents += 1;
      // Trigger secondary built-in layer (`backup_recovery`) or custom layer reliably
      props.backup_enabled = true;
      if (bucketIdx % 2 === 0) {
        customMembershipsByUid[uid] = [
          {
            layer_id: 'bench-custom-critical',
            layer_key: 'bench_critical',
            layer_name: 'Critical Path (Custom)',
            mode: 'include',
          },
        ];
      }
    }

    components[i] = {
      id: `bench-c-${i}`,
      component_uid: uid,
      name: `${typeDef.key}-${i}`,
      type_key: typeDef.key,
      type_version: typeDef.version,
      properties: props,
      layout: {
        x: col * 210 + jitterX,
        y: row * 155 + jitterY,
      },
    };
  }

  const targetEdges = Math.max(0, Math.round(config.componentCount * config.edgesPerNode));
  const relationships: RelationshipEdge[] = [];
  let interLayerRelationships = 0;

  for (let e = 0; e < targetEdges; e += 1) {
    const srcIdx = Math.floor(rng() * config.componentCount);
    const srcBucket = srcIdx % activeLayerCount;
    const wantInter = rng() < config.interLayerRatio && activeLayerCount > 1;

    let dstBucket = srcBucket;
    if (wantInter) {
      dstBucket = (srcBucket + 1 + Math.floor(rng() * (activeLayerCount - 1))) % activeLayerCount;
    }
    const candidates = byLayerBucket[dstBucket];
    if (!candidates || candidates.length === 0) continue;
    let dstIdx = candidates[Math.floor(rng() * candidates.length)];
    if (dstIdx === srcIdx) {
      dstIdx = candidates[(candidates.indexOf(srcIdx) + 1) % candidates.length];
      if (dstIdx === srcIdx) continue;
    }

    if (dstBucket !== srcBucket) interLayerRelationships += 1;
    const relTypePool = dstBucket !== srcBucket ? INTER_EDGE_TYPES : INTRA_EDGE_TYPES;
    const typeKey = relTypePool[e % relTypePool.length];

    relationships.push({
      id: `bench-e-${e}`,
      relationship_uid: `bench-ruid-${e}`,
      source: components[srcIdx].id,
      target: components[dstIdx].id,
      type_key: typeKey,
      properties: {},
    });
  }

  return {
    model: {
      schema_version: '0.1',
      components,
      relationships,
    },
    types: Array.from(typesMap.values()),
    typeMap: typesMap,
    customMembershipsByUid,
    meta: {
      componentCount: components.length,
      relationshipCount: relationships.length,
      layerCount: activeLayerCount,
      multiLayerComponents,
      interLayerRelationships,
    },
  };
}
