import type {
  ComponentNode,
  ComponentPropValue,
  ComponentTypeDef,
  EdgePropValue,
  InfraModel,
  PropValue,
  RelationshipEdge,
} from '../types/infratwin';
import { generateUuid } from './uuid';

export interface InfraModuleComponentSpec {
  ref: string;
  namePrefix: string;
  type_key: string;
  properties: Record<string, ComponentPropValue>;
  dx: number;
  dy: number;
}

export interface InfraModuleEdgeSpec {
  sourceRef: string;
  targetRef: string;
  type_key: string;
  properties?: Record<string, EdgePropValue>;
}

export interface InfraModuleDef {
  id: string;
  name: string;
  description: string;
  badge: string;
  custom?: boolean;
  components: InfraModuleComponentSpec[];
  relationships: InfraModuleEdgeSpec[];
}

export const BUILTIN_MODULES: InfraModuleDef[] = [
  {
    id: 'mod-web-3tier',
    name: 'Frontend + Backend + Baza',
    description: 'Nginx → React + FastAPI → PostgreSQL',
    badge: '4 elem.',
    components: [
      { ref: 'gw', namePrefix: 'nginx-gw', type_key: 'nginx', properties: { version: '1.27.4', exposed_public: true, tls_enabled: true }, dx: 180, dy: 0 },
      { ref: 'fe', namePrefix: 'frontend', type_key: 'react', properties: { version: '19.0', tls_enabled: true }, dx: 0, dy: 150 },
      { ref: 'be', namePrefix: 'backend-api', type_key: 'fastapi', properties: { version: '0.115.8', tls_enabled: true, auth_required: true }, dx: 300, dy: 150 },
      { ref: 'db', namePrefix: 'postgres-db', type_key: 'postgresql', properties: { version: '17.4', backup_enabled: true, tls_enabled: true, auth_required: true }, dx: 300, dy: 310 },
    ],
    relationships: [
      { sourceRef: 'gw', targetRef: 'fe', type_key: 'ROUTES_TO', properties: { protocol: 'HTTP', port: 3000 } },
      { sourceRef: 'gw', targetRef: 'be', type_key: 'ROUTES_TO', properties: { protocol: 'HTTP', port: 8000 } },
      { sourceRef: 'fe', targetRef: 'be', type_key: 'CALLS_API', properties: { protocol: 'HTTPS', port: 443 } },
      { sourceRef: 'be', targetRef: 'db', type_key: 'REQUIRES', properties: { protocol: 'TCP', port: 5432, failure_impact: 'unavailable' } },
    ],
  },
  {
    id: 'mod-basic-stack',
    name: 'Moduł bazowy (Basic 3-klocki)',
    description: 'Firewall Basic + App Basic + Baza Basic (0 CVE)',
    badge: '3 elem.',
    components: [
      { ref: 'fw', namePrefix: 'firewall-basic', type_key: 'firewall_basic', properties: { version: 'Basic-Clean', exposed_public: true, inherit_category_cves: false }, dx: 0, dy: 0 },
      { ref: 'app', namePrefix: 'app-basic', type_key: 'app_basic', properties: { version: 'Basic-Clean', inherit_category_cves: false }, dx: 0, dy: 150 },
      { ref: 'db', namePrefix: 'db-basic', type_key: 'database_basic', properties: { version: 'Basic-Clean', inherit_category_cves: false }, dx: 0, dy: 300 },
    ],
    relationships: [
      { sourceRef: 'app', targetRef: 'fw', type_key: 'PROTECTED_BY' },
      { sourceRef: 'fw', targetRef: 'app', type_key: 'ROUTES_TO', properties: { protocol: 'HTTPS', port: 443 } },
      { sourceRef: 'app', targetRef: 'db', type_key: 'REQUIRES', properties: { protocol: 'TCP', port: 5432, failure_impact: 'unavailable' } },
    ],
  },
  {
    id: 'mod-microservice',
    name: 'Mikroserwis + Cache + Kolejka',
    description: 'Go/API + Redis + RabbitMQ',
    badge: '3 elem.',
    components: [
      { ref: 'svc', namePrefix: 'microservice', type_key: 'golang_service', properties: { version: 'Go 1.23', replica_count: 2 }, dx: 140, dy: 0 },
      { ref: 'cache', namePrefix: 'redis', type_key: 'redis', properties: { version: '7.4.2', auth_required: true, tls_enabled: true }, dx: 0, dy: 160 },
      { ref: 'mq', namePrefix: 'rabbitmq', type_key: 'rabbitmq', properties: { version: '4.0.4', replica_count: 2 }, dx: 270, dy: 160 },
    ],
    relationships: [
      { sourceRef: 'svc', targetRef: 'cache', type_key: 'OPTIONAL', properties: { protocol: 'RESP', port: 6379, failure_impact: 'degraded' } },
      { sourceRef: 'svc', targetRef: 'mq', type_key: 'WRITES_TO', properties: { protocol: 'AMQP', port: 5672 } },
    ],
  },
  {
    id: 'mod-dmz-edge',
    name: 'Strefa Brzegowa DMZ',
    description: 'Cloudflare WAF + Firewall + Reverse Proxy',
    badge: '3 elem.',
    components: [
      { ref: 'waf', namePrefix: 'edge-waf', type_key: 'cloudflare_waf', properties: { version: 'Enterprise', exposed_public: true, waf_protected: true, tls_enabled: true, network_zone: 'public_dmz' }, dx: 0, dy: 0 },
      { ref: 'fw', namePrefix: 'ngfw', type_key: 'fortigate', properties: { version: '7.4.5', tls_enabled: true, network_zone: 'public_dmz' }, dx: 0, dy: 140 },
      { ref: 'px', namePrefix: 'ingress-proxy', type_key: 'traefik', properties: { version: '3.2.3', tls_enabled: true, network_zone: 'public_dmz' }, dx: 0, dy: 280 },
    ],
    relationships: [
      { sourceRef: 'fw', targetRef: 'waf', type_key: 'PROTECTED_BY' },
      { sourceRef: 'px', targetRef: 'fw', type_key: 'PROTECTED_BY' },
      { sourceRef: 'fw', targetRef: 'px', type_key: 'ROUTES_TO', properties: { protocol: 'HTTPS', port: 443 } },
    ],
  },
  {
    id: 'mod-db-ha',
    name: 'Klaster Bazy HA + Backup',
    description: 'PostgreSQL Primary ↔ Replica + Backup Storage',
    badge: '3 elem.',
    components: [
      { ref: 'p', namePrefix: 'pg-primary', type_key: 'postgresql', properties: { version: '17.4', replica_count: 2, backup_enabled: true, encryption_at_rest: true }, dx: 0, dy: 0 },
      { ref: 'r', namePrefix: 'pg-replica', type_key: 'postgresql', properties: { version: '17.4', replica_count: 1, backup_enabled: true, encryption_at_rest: true }, dx: 290, dy: 0 },
      { ref: 'b', namePrefix: 'backup-repo', type_key: 'veeam_backup', properties: { version: '12.2', retention_days: 90 }, dx: 140, dy: 170 },
    ],
    relationships: [
      { sourceRef: 'p', targetRef: 'r', type_key: 'REPLICATES_TO', properties: { protocol: 'TCP', port: 5432 } },
      { sourceRef: 'p', targetRef: 'r', type_key: 'FAILOVER_TO' },
      { sourceRef: 'p', targetRef: 'b', type_key: 'BACKED_UP_BY' },
    ],
  },
  {
    id: 'mod-sec-iam',
    name: 'IAM + Secrets + SIEM',
    description: 'Keycloak SSO + HashiCorp Vault + Wazuh SIEM',
    badge: '3 elem.',
    components: [
      { ref: 'iam', namePrefix: 'keycloak', type_key: 'keycloak', properties: { version: '26.0.7', mfa_enabled: true, tls_enabled: true }, dx: 0, dy: 0 },
      { ref: 'vlt', namePrefix: 'vault', type_key: 'hashicorp_vault', properties: { version: '1.18.3', encryption_at_rest: true, tls_enabled: true }, dx: 270, dy: 0 },
      { ref: 'siem', namePrefix: 'wazuh-siem', type_key: 'wazuh', properties: { version: '4.9.2', tls_enabled: true }, dx: 135, dy: 165 },
    ],
    relationships: [
      { sourceRef: 'iam', targetRef: 'siem', type_key: 'MONITORED_BY' },
      { sourceRef: 'vlt', targetRef: 'siem', type_key: 'MONITORED_BY' },
    ],
  },
  {
    id: 'mod-ai-rag',
    name: 'Moduł AI / RAG',
    description: 'vLLM Inference + Qdrant Vector DB + MinIO S3',
    badge: '3 elem.',
    components: [
      { ref: 'llm', namePrefix: 'vllm-llm', type_key: 'vllm_inference', properties: { version: 'vLLM 0.6.4', auth_required: true }, dx: 0, dy: 0 },
      { ref: 'vec', namePrefix: 'qdrant-vec', type_key: 'qdrant', properties: { version: '1.12.5' }, dx: 280, dy: 0 },
      { ref: 's3', namePrefix: 'minio-s3', type_key: 'minio', properties: { version: '2024.11' }, dx: 140, dy: 170 },
    ],
    relationships: [
      { sourceRef: 'llm', targetRef: 'vec', type_key: 'READS_FROM', properties: { protocol: 'GRPC', port: 6334 } },
      { sourceRef: 'vec', targetRef: 's3', type_key: 'BACKED_UP_BY' },
    ],
  },
  {
    id: 'mod-cicd',
    name: 'Pipeline DevOps CI/CD',
    description: 'GitLab + Harbor Registry + Argo CD',
    badge: '3 elem.',
    components: [
      { ref: 'git', namePrefix: 'gitlab', type_key: 'gitlab', properties: { version: '17.7.0', mfa_enabled: true }, dx: 0, dy: 0 },
      { ref: 'reg', namePrefix: 'harbor', type_key: 'harbor', properties: { version: '2.12.1' }, dx: 270, dy: 0 },
      { ref: 'cd', namePrefix: 'argocd', type_key: 'argocd', properties: { version: '2.13' }, dx: 135, dy: 165 },
    ],
    relationships: [
      { sourceRef: 'git', targetRef: 'reg', type_key: 'WRITES_TO', properties: { protocol: 'HTTPS', port: 443 } },
      { sourceRef: 'cd', targetRef: 'git', type_key: 'READS_FROM', properties: { protocol: 'HTTPS', port: 443 } },
      { sourceRef: 'cd', targetRef: 'reg', type_key: 'READS_FROM', properties: { protocol: 'HTTPS', port: 443 } },
    ],
  },
];

const CUSTOM_MODULES_KEY = 'infratwin_custom_modules_v1';

export function loadCustomModules(): InfraModuleDef[] {
  try {
    const raw = localStorage.getItem(CUSTOM_MODULES_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

export function saveCustomModules(list: InfraModuleDef[]): void {
  try {
    localStorage.setItem(CUSTOM_MODULES_KEY, JSON.stringify(list));
  } catch {
    // ignore quota errors
  }
}

export function modelToCustomModule(name: string, model: InfraModel): InfraModuleDef {
  const minX = model.components.length ? Math.min(...model.components.map((c) => c.layout.x)) : 0;
  const minY = model.components.length ? Math.min(...model.components.map((c) => c.layout.y)) : 0;
  return {
    id: `custom-${generateUuid().slice(0, 8)}`,
    name: name.trim(),
    description: `Własny moduł (${model.components.length} komp., ${model.relationships.length} rel.)`,
    badge: `${model.components.length} elem.`,
    custom: true,
    components: model.components.map((c) => ({
      ref: c.id,
      namePrefix: c.name.replace(/-\d+$/, ''),
      type_key: c.type_key,
      properties: { ...c.properties },
      dx: Math.round(c.layout.x - minX),
      dy: Math.round(c.layout.y - minY),
    })),
    relationships: model.relationships.map((r) => ({
      sourceRef: r.source,
      targetRef: r.target,
      type_key: r.type_key,
      properties: { ...r.properties },
    })),
  };
}

export function stampModuleIntoModel(
  model: InfraModel,
  mod: InfraModuleDef,
  types: ComponentTypeDef[]
): { nextModel: InfraModel; addedNodes: number; addedEdges: number } {
  const typeByKey = new Map(types.map((t) => [t.key, t]));
  const usedNames = new Set(model.components.map((c) => c.name));

  // Position new module cleanly to the right (or below) of existing nodes
  const baseX = model.components.length
    ? Math.max(...model.components.map((c) => c.layout.x)) + 300
    : 80;
  const baseY = model.components.length
    ? Math.min(...model.components.map((c) => c.layout.y))
    : 60;

  const refToId = new Map<string, string>();
  const newNodes: ComponentNode[] = [];

  for (const spec of mod.components) {
    const t = typeByKey.get(spec.type_key);
    if (!t) continue;
    const id = generateUuid();
    refToId.set(spec.ref, id);

    let idx = 1;
    let candidate = `${spec.namePrefix}-${idx}`;
    while (usedNames.has(candidate)) {
      idx++;
      candidate = `${spec.namePrefix}-${idx}`;
    }
    usedNames.add(candidate);

    const allowed = new Set(Object.keys(t.schema.properties));
    const props: Record<string, ComponentPropValue> = {};
    for (const [k, f] of Object.entries(t.schema.properties)) {
      if (f.default !== undefined) props[k] = f.default as PropValue;
    }
    // Apply matching version requirements if version specified
    const verStr = typeof spec.properties.version === 'string' ? spec.properties.version : undefined;
    const verSpec =
      (verStr && t.versions?.find((v) => v.version.toLowerCase() === verStr.toLowerCase())) ||
      t.versions?.find((v) => v.lifecycle === 'latest');
    if (verSpec) {
      props.version = verSpec.version;
      if (allowed.has('patch_level')) props.patch_level = verSpec.patch_level;
      if (verSpec.eol_date && allowed.has('eol_date')) props.eol_date = verSpec.eol_date;
      for (const [k, v] of Object.entries(verSpec.requirements)) {
        if (allowed.has(k)) props[k] = v;
      }
    }
    for (const [k, v] of Object.entries(spec.properties)) {
      if (allowed.has(k) || k === 'runtime_stack' || k === 'logical_blueprint' || k === 'active_misconfigs') {
        props[k] = v;
      }
    }

    newNodes.push({
      id,
      name: candidate,
      type_key: t.key,
      type_version: t.version,
      properties: props,
      layout: { x: Math.round(baseX + spec.dx), y: Math.round(baseY + spec.dy) },
    });
  }

  const newEdges: RelationshipEdge[] = [];
  for (const edgeSpec of mod.relationships) {
    const src = refToId.get(edgeSpec.sourceRef);
    const tgt = refToId.get(edgeSpec.targetRef);
    if (!src || !tgt || src === tgt) continue;
    newEdges.push({
      id: generateUuid(),
      source: src,
      target: tgt,
      type_key: edgeSpec.type_key,
      properties: edgeSpec.properties ? { ...edgeSpec.properties } : {},
    });
  }

  return {
    nextModel: {
      ...model,
      components: [...model.components, ...newNodes],
      relationships: [...model.relationships, ...newEdges],
    },
    addedNodes: newNodes.length,
    addedEdges: newEdges.length,
  };
}
