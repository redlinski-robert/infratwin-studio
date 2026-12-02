import { Position } from '@xyflow/react';
import type {
  ComponentNode,
  ComponentTypeDef,
  CustomPortConfig,
  InfraModel,
} from '../types/infratwin';

export interface PortDef {
  id: string;
  type: 'source' | 'target';
  position: Position;
  label: string;
  color: string;
  hint: string;
  preferredRelTypes: string[];
  isCustom?: boolean;
}

export interface PortPreset {
  label: string;
  type: 'source' | 'target';
  position: 'top' | 'bottom' | 'left' | 'right';
  color: string;
  preferredRelTypes: string[];
}

export interface PortCapability {
  configurable: boolean;
  maxExtraPorts: number;
  reasonIfFixed?: string;
  presets: PortPreset[];
}

export interface ConnectionDiagnosis {
  valid: boolean;
  reason?: string;
  hint?: string;
  suggestedRelType?: string;
  canFixByAddingPortOn?: {
    nodeId: string;
    nodeName: string;
    portType: 'source' | 'target';
  };
}

const MONITORING_KEYS = new Set([
  'siem',
  'wazuh',
  'splunk',
  'prometheus',
  'grafana',
  'zabbix',
  'loki_logging',
  'siem_basic',
  'crowdstrike_edr',
]);

const STORAGE_BACKUP_KEYS = new Set([
  'storage',
  'object_storage',
  'backup_storage',
  'minio',
  'ceph_storage',
  'nfs_nas',
  'veeam_backup',
  'storage_basic',
]);

const POS_FROM_STR: Record<'top' | 'bottom' | 'left' | 'right', Position> = {
  top: Position.Top,
  bottom: Position.Bottom,
  left: Position.Left,
  right: Position.Right,
};

export function extractCustomPorts(properties?: Record<string, unknown>): CustomPortConfig[] {
  const raw = properties?.custom_ports;
  if (!Array.isArray(raw)) return [];
  return raw.filter(
    (item): item is CustomPortConfig =>
      Boolean(item) &&
      typeof item === 'object' &&
      typeof (item as CustomPortConfig).id === 'string' &&
      ((item as CustomPortConfig).type === 'source' || (item as CustomPortConfig).type === 'target') &&
      ['top', 'bottom', 'left', 'right'].includes((item as CustomPortConfig).position) &&
      typeof (item as CustomPortConfig).label === 'string'
  );
}

/**
 * Returns whether a component supports adding/customizing extra ports and provides
 * realistic port presets tailored to that component's role/category.
 */
export function getPortCapability(
  role: 'provider' | 'consumer' | 'logical',
  category: string,
  typeKey?: string
): PortCapability {
  const key = typeKey || '';

  if (category === 'Business' || key === 'business_service' || key.startsWith('bp_')) {
    return {
      configurable: false,
      maxExtraPorts: 0,
      reasonIfFixed:
        'Procesy biznesowe mają stały, logiczny układ 2 gniazd (WE: Proces nadrzędny, WY: Wymaga IT / Proces).',
      presets: [],
    };
  }

  if (
    category === 'Network' ||
    category === 'Security' ||
    ['firewall_basic', 'waf_basic', 'vpn_basic', 'proxy_basic', 'switch_basic'].includes(key)
  ) {
    return {
      configurable: true,
      maxExtraPorts: 10,
      presets: [
        {
          label: 'Port / Strefa WE',
          type: 'target',
          position: 'top',
          color: '#fbbf24',
          preferredRelTypes: ['ROUTES_TO', 'CONNECTS_TO', 'PROTECTED_BY', 'REQUIRES', 'CALLS_API'],
        },
        {
          label: 'Port / Upstream WY',
          type: 'source',
          position: 'bottom',
          color: '#10b981',
          preferredRelTypes: ['ROUTES_TO', 'CONNECTS_TO', 'REQUIRES', 'HOSTED_ON'],
        },
        {
          label: 'Link / VLAN (Lewo WE)',
          type: 'target',
          position: 'left',
          color: '#38bdf8',
          preferredRelTypes: ['CONNECTS_TO', 'ROUTES_TO', 'PROTECTED_BY'],
        },
        {
          label: 'Trunk / HA (Prawo WY)',
          type: 'source',
          position: 'right',
          color: '#f59e0b',
          preferredRelTypes: ['FAILOVER_TO', 'REPLICATES_TO', 'MONITORED_BY', 'CONNECTS_TO'],
        },
      ],
    };
  }

  if (role === 'provider' || category === 'Compute' || category === 'Platform' || key === 'server_basic') {
    return {
      configurable: true,
      maxExtraPorts: 8,
      presets: [
        {
          label: 'Interfejs / Hostuje (WE)',
          type: 'target',
          position: 'top',
          color: '#a78bfa',
          preferredRelTypes: ['HOSTED_ON', 'CONTAINS', 'CONNECTS_TO', 'REQUIRES'],
        },
        {
          label: 'NIC / Storage (WY)',
          type: 'source',
          position: 'bottom',
          color: '#818cf8',
          preferredRelTypes: ['HOSTED_ON', 'BACKED_UP_BY', 'CONNECTS_TO', 'READS_WRITES'],
        },
        {
          label: 'Klaster / Ops (Prawo WY)',
          type: 'source',
          position: 'right',
          color: '#f59e0b',
          preferredRelTypes: ['FAILOVER_TO', 'REPLICATES_TO', 'MONITORED_BY', 'PROTECTED_BY'],
        },
      ],
    };
  }

  if (
    category === 'Database' ||
    category === 'Cache' ||
    category === 'Storage' ||
    STORAGE_BACKUP_KEYS.has(key) ||
    ['database_basic', 'cache_basic', 'storage_basic'].includes(key)
  ) {
    return {
      configurable: true,
      maxExtraPorts: 8,
      presets: [
        {
          label: 'Wejście danych / Backup (WE)',
          type: 'target',
          position: 'top',
          color: '#38bdf8',
          preferredRelTypes: ['READS_WRITES', 'READS_FROM', 'WRITES_TO', 'BACKED_UP_BY', 'REQUIRES'],
        },
        {
          label: 'Replika / Klaster IN (WE)',
          type: 'target',
          position: 'left',
          color: '#f59e0b',
          preferredRelTypes: ['REPLICATES_TO', 'FAILOVER_TO'],
        },
        {
          label: 'Replika / HA OUT (WY)',
          type: 'source',
          position: 'right',
          color: '#f59e0b',
          preferredRelTypes: ['REPLICATES_TO', 'FAILOVER_TO', 'MONITORED_BY'],
        },
        {
          label: 'Backup / Host (WY)',
          type: 'source',
          position: 'bottom',
          color: '#2dd4bf',
          preferredRelTypes: ['BACKED_UP_BY', 'HOSTED_ON', 'MONITORED_BY'],
        },
      ],
    };
  }

  if (category === 'Endpoints & OT') {
    return {
      configurable: true,
      maxExtraPorts: 6,
      presets: [
        {
          label: 'Zarządzanie / Push (WE)',
          type: 'target',
          position: 'top',
          color: '#38bdf8',
          preferredRelTypes: ['CONNECTS_TO', 'REQUIRES', 'MONITORED_BY'],
        },
        {
          label: 'Połączenie klienckie (WY)',
          type: 'source',
          position: 'bottom',
          color: '#34d399',
          preferredRelTypes: ['CONNECTS_TO', 'CALLS_API', 'ROUTES_TO', 'REQUIRES'],
        },
        {
          label: 'Ochrona / SIEM (WY)',
          type: 'source',
          position: 'right',
          color: '#f87171',
          preferredRelTypes: ['PROTECTED_BY', 'MONITORED_BY'],
        },
      ],
    };
  }

  // Applications, Messaging, IAM, Observability, DevOps, AI, Enterprise Apps
  return {
    configurable: true,
    maxExtraPorts: 8,
    presets: [
      {
        label: 'Endpoint / Wejście (WE)',
        type: 'target',
        position: 'top',
        color: '#34d399',
        preferredRelTypes: ['ROUTES_TO', 'CALLS_API', 'REQUIRES', 'CONNECTS_TO', 'WRITES_TO'],
      },
      {
        label: 'Zależność / Integracja (WY)',
        type: 'source',
        position: 'bottom',
        color: '#38bdf8',
        preferredRelTypes: ['REQUIRES', 'CALLS_API', 'READS_WRITES', 'OPTIONAL', 'HOSTED_ON'],
      },
      {
        label: 'Auth / Ochrona / Ops (WY)',
        type: 'source',
        position: 'right',
        color: '#f87171',
        preferredRelTypes: ['AUTHENTICATES_VIA', 'PROTECTED_BY', 'MONITORED_BY', 'FAILOVER_TO'],
      },
    ],
  };
}

/**
 * Returns semantic input/output ports tailored to a component's role and category,
 * merged with any user-added custom ports stored on the component.
 */
export function getComponentPorts(
  role: 'provider' | 'consumer' | 'logical',
  category: string,
  typeKey?: string,
  customPorts?: CustomPortConfig[]
): PortDef[] {
  const key = typeKey || '';
  let base: PortDef[];

  // 1. Business processes
  if (category === 'Business' || key === 'business_service' || key.startsWith('bp_')) {
    base = [
      {
        id: 'in-biz',
        type: 'target',
        position: Position.Top,
        label: 'Proces nadrzędny',
        color: '#fde047',
        hint: 'Wejście: nadrzędny proces biznesowy korzystający z tego procesu (REQUIRES, PART_OF)',
        preferredRelTypes: ['REQUIRES', 'OPTIONAL', 'PART_OF'],
      },
      {
        id: 'out-biz',
        type: 'source',
        position: Position.Bottom,
        label: 'Wymaga (IT / Proces)',
        color: '#facc15',
        hint: 'Wyjście: wymagane usługi IT lub podprocesy (REQUIRES)',
        preferredRelTypes: ['REQUIRES', 'OPTIONAL', 'PART_OF'],
      },
    ];
  } else if (STORAGE_BACKUP_KEYS.has(key) || category === 'Storage') {
    // 2. Storage & Backup providers
    base = [
      {
        id: 'in-storage',
        type: 'target',
        position: Position.Top,
        label: 'Dane / Backup',
        color: '#2dd4bf',
        hint: 'Wejście: zapisy danych, backupy lub hostowanie (BACKED_UP_BY, READS_WRITES, HOSTED_ON)',
        preferredRelTypes: ['BACKED_UP_BY', 'READS_WRITES', 'WRITES_TO', 'READS_FROM', 'HOSTED_ON', 'REQUIRES'],
      },
      {
        id: 'out-ops',
        type: 'source',
        position: Position.Right,
        label: 'Repl. / Ops',
        color: '#c084fc',
        hint: 'Wyjście: replikacja, monitoring lub host (REPLICATES_TO, MONITORED_BY, HOSTED_ON)',
        preferredRelTypes: ['REPLICATES_TO', 'FAILOVER_TO', 'MONITORED_BY', 'PROTECTED_BY', 'HOSTED_ON'],
      },
    ];
  } else if (MONITORING_KEYS.has(key) || category === 'Observability') {
    // 3. SIEM & Observability
    base = [
      {
        id: 'in-telemetry',
        type: 'target',
        position: Position.Top,
        label: 'Telemetria',
        color: '#c084fc',
        hint: 'Wejście: monitorowane komponenty i logi (MONITORED_BY, PROTECTED_BY)',
        preferredRelTypes: ['MONITORED_BY', 'PROTECTED_BY', 'CONNECTS_TO', 'REQUIRES'],
      },
      {
        id: 'out-host',
        type: 'source',
        position: Position.Bottom,
        label: 'Host / Dane',
        color: '#a78bfa',
        hint: 'Wyjście: host lub baza metryk (HOSTED_ON, READS_WRITES, WRITES_TO)',
        preferredRelTypes: ['HOSTED_ON', 'READS_WRITES', 'WRITES_TO', 'READS_FROM', 'REQUIRES'],
      },
    ];
  } else if (role === 'provider') {
    // 4. Compute / Platform resource providers
    base = [
      {
        id: 'in-host',
        type: 'target',
        position: Position.Top,
        label: 'Hostuje',
        color: '#a78bfa',
        hint: 'Wejście: usługi lub VM uruchamiane na tym hoście (HOSTED_ON, CONTAINS)',
        preferredRelTypes: ['HOSTED_ON', 'CONTAINS', 'PART_OF', 'CONNECTS_TO', 'REQUIRES'],
      },
      {
        id: 'out-host',
        type: 'source',
        position: Position.Bottom,
        label: 'Host / Storage',
        color: '#818cf8',
        hint: 'Wyjście: host nadrzędny (np. VM → Serwer) lub backup/storage (HOSTED_ON, BACKED_UP_BY)',
        preferredRelTypes: ['HOSTED_ON', 'BACKED_UP_BY', 'CONNECTS_TO', 'REQUIRES'],
      },
      {
        id: 'out-ops',
        type: 'source',
        position: Position.Right,
        label: 'Ops / HA',
        color: '#f59e0b',
        hint: 'Wyjście: monitoring, ochrona lub failover (MONITORED_BY, PROTECTED_BY, FAILOVER_TO)',
        preferredRelTypes: ['MONITORED_BY', 'PROTECTED_BY', 'FAILOVER_TO', 'REPLICATES_TO'],
      },
    ];
  } else if (category === 'Database' || category === 'Cache' || key === 'database_basic' || key === 'cache_basic') {
    // 5. Databases & Cache
    base = [
      {
        id: 'in-data',
        type: 'target',
        position: Position.Top,
        label: 'Dane (R/W)',
        color: '#38bdf8',
        hint: 'Wejście: zapytania z aplikacji (READS_WRITES, READS_FROM, WRITES_TO, REQUIRES)',
        preferredRelTypes: ['READS_WRITES', 'READS_FROM', 'WRITES_TO', 'REQUIRES', 'OPTIONAL', 'CONNECTS_TO'],
      },
      {
        id: 'in-repl',
        type: 'target',
        position: Position.Left,
        label: 'Repl. IN',
        color: '#f59e0b',
        hint: 'Wejście: replikacja / failover z węzła Primary (REPLICATES_TO, FAILOVER_TO)',
        preferredRelTypes: ['REPLICATES_TO', 'FAILOVER_TO'],
      },
      {
        id: 'out-infra',
        type: 'source',
        position: Position.Bottom,
        label: 'Host / Backup',
        color: '#a78bfa',
        hint: 'Wyjście: host, kopia zapasowa lub monitoring (HOSTED_ON, BACKED_UP_BY, MONITORED_BY)',
        preferredRelTypes: ['HOSTED_ON', 'BACKED_UP_BY', 'MONITORED_BY', 'PROTECTED_BY'],
      },
      {
        id: 'out-repl',
        type: 'source',
        position: Position.Right,
        label: 'Repl. / HA',
        color: '#f59e0b',
        hint: 'Wyjście: replikacja i przełączanie awaryjne (REPLICATES_TO, FAILOVER_TO)',
        preferredRelTypes: ['REPLICATES_TO', 'FAILOVER_TO'],
      },
    ];
  } else if (category === 'Endpoints & OT') {
    // 6. Endpoints & Client devices
    base = [
      {
        id: 'out-client',
        type: 'source',
        position: Position.Bottom,
        label: 'Połączenia',
        color: '#34d399',
        hint: 'Wyjście: ruch kliencki / połączenia do aplikacji i sieci (CONNECTS_TO, CALLS_API, REQUIRES)',
        preferredRelTypes: ['CONNECTS_TO', 'CALLS_API', 'ROUTES_TO', 'REQUIRES'],
      },
      {
        id: 'out-sec',
        type: 'source',
        position: Position.Right,
        label: 'Ochrona',
        color: '#f87171',
        hint: 'Wyjście: ochrona EDR / monitoring SIEM (PROTECTED_BY, MONITORED_BY)',
        preferredRelTypes: ['PROTECTED_BY', 'MONITORED_BY'],
      },
    ];
  } else if (
    category === 'Network' ||
    category === 'Security' ||
    category === 'Identity & IAM' ||
    ['firewall_basic', 'waf_basic', 'vpn_basic', 'proxy_basic', 'iam_basic', 'switch_basic'].includes(key)
  ) {
    // 7. Network, Security gateways, WAF, Firewall, IAM
    base = [
      {
        id: 'in-edge',
        type: 'target',
        position: Position.Top,
        label: 'Wejście / Ochrona',
        color: '#fbbf24',
        hint: 'Wejście: ruch przychodzący, uwierzytelnianie lub chronione zasoby (PROTECTED_BY, ROUTES_TO, AUTHENTICATES_VIA, REQUIRES)',
        preferredRelTypes: ['PROTECTED_BY', 'ROUTES_TO', 'AUTHENTICATES_VIA', 'REQUIRES', 'CALLS_API', 'CONNECTS_TO'],
      },
      {
        id: 'out-route',
        type: 'source',
        position: Position.Bottom,
        label: 'Ruch / Host',
        color: '#10b981',
        hint: 'Wyjście: przekierowanie ruchu, zależności lub host (ROUTES_TO, CONNECTS_TO, HOSTED_ON)',
        preferredRelTypes: ['ROUTES_TO', 'CONNECTS_TO', 'REQUIRES', 'HOSTED_ON', 'READS_WRITES'],
      },
      {
        id: 'out-sec',
        type: 'source',
        position: Position.Right,
        label: 'WAF / SIEM',
        color: '#f87171',
        hint: 'Wyjście: ochrona nadrzędna, HA lub monitoring (PROTECTED_BY, MONITORED_BY, FAILOVER_TO)',
        preferredRelTypes: ['PROTECTED_BY', 'MONITORED_BY', 'FAILOVER_TO', 'BACKED_UP_BY', 'AUTHENTICATES_VIA'],
      },
    ];
  } else if (role === 'logical') {
    // 8. Operating systems & logical platforms
    base = [
      {
        id: 'in-logical',
        type: 'target',
        position: Position.Top,
        label: 'Wejście',
        color: '#94a3b8',
        hint: 'Wejście: powiązane komponenty (PART_OF, CONTAINS, REQUIRES)',
        preferredRelTypes: ['PART_OF', 'CONTAINS', 'REQUIRES', 'PROTECTED_BY', 'CONNECTS_TO'],
      },
      {
        id: 'out-logical',
        type: 'source',
        position: Position.Bottom,
        label: 'Wyjście',
        color: '#94a3b8',
        hint: 'Wyjście: relacja nadrzędna lub zależność (HOSTED_ON, PART_OF, REQUIRES)',
        preferredRelTypes: ['HOSTED_ON', 'PART_OF', 'REQUIRES', 'MONITORED_BY', 'CONNECTS_TO'],
      },
    ];
  } else {
    // 9. Applications, Microservices, Messaging, Enterprise Apps, DevOps, AI/Analytics
    base = [
      {
        id: 'in-traffic',
        type: 'target',
        position: Position.Top,
        label: 'Ruch / API',
        color: '#34d399',
        hint: 'Wejście: żądania, routing, kolejki i zależności (ROUTES_TO, CALLS_API, REQUIRES, WRITES_TO)',
        preferredRelTypes: ['ROUTES_TO', 'CALLS_API', 'REQUIRES', 'WRITES_TO', 'READS_FROM', 'READS_WRITES', 'CONNECTS_TO'],
      },
      {
        id: 'out-deps',
        type: 'source',
        position: Position.Bottom,
        label: 'Dane / Host',
        color: '#38bdf8',
        hint: 'Wyjście: bazy danych, API, kolejki i host (READS_WRITES, REQUIRES, CALLS_API, HOSTED_ON)',
        preferredRelTypes: ['READS_WRITES', 'REQUIRES', 'CALLS_API', 'WRITES_TO', 'READS_FROM', 'OPTIONAL', 'HOSTED_ON', 'BACKED_UP_BY'],
      },
      {
        id: 'out-sec',
        type: 'source',
        position: Position.Right,
        label: 'Sec / Ops',
        color: '#f87171',
        hint: 'Wyjście: ochrona WAF/Firewall, IAM, monitoring SIEM lub failover (PROTECTED_BY, AUTHENTICATES_VIA, MONITORED_BY, FAILOVER_TO)',
        preferredRelTypes: ['PROTECTED_BY', 'AUTHENTICATES_VIA', 'MONITORED_BY', 'FAILOVER_TO', 'REPLICATES_TO'],
      },
    ];
  }

  if (!customPorts || customPorts.length === 0) return base;

  const seen = new Set(base.map((p) => p.id));
  const extras: PortDef[] = [];
  for (const cp of customPorts) {
    if (seen.has(cp.id)) continue;
    seen.add(cp.id);
    const dirLabel = cp.type === 'target' ? 'Wejście (WE)' : 'Wyjście (WY)';
    extras.push({
      id: cp.id,
      type: cp.type,
      position: POS_FROM_STR[cp.position] ?? Position.Bottom,
      label: cp.label,
      color: cp.color || (cp.type === 'target' ? '#38bdf8' : '#34d399'),
      hint: `${dirLabel} - własne gniazdo: ${cp.label}${
        cp.preferredRelTypes?.length ? ` (${cp.preferredRelTypes.join(', ')})` : ''
      }`,
      preferredRelTypes: cp.preferredRelTypes ?? [],
      isCustom: true,
    });
  }
  return [...base, ...extras];
}

/**
 * Evenly distributes multiple handles sharing the same side of a node
 * (e.g., 2 ports on Bottom -> 33% & 67%; 3 ports -> 25%, 50%, 75%).
 */
export function getPortHandlePositionStyle(
  ports: PortDef[],
  port: PortDef
): { left?: string; top?: string } {
  const siblings = ports.filter((p) => p.position === port.position);
  if (siblings.length <= 1) return {};
  const idx = siblings.findIndex((p) => p.id === port.id);
  const pct = `${Math.round(((idx + 1) / (siblings.length + 1)) * 1000) / 10}%`;
  if (port.position === Position.Top || port.position === Position.Bottom) {
    return { left: pct };
  }
  return { top: pct };
}

/**
 * Picks the best matching semantic sourceHandle and targetHandle IDs for an edge
 * given the relationship type and both nodes' port definitions.
 */
export function pickSemanticHandles(
  sourcePorts: PortDef[],
  targetPorts: PortDef[],
  relType: string,
  explicitSourceHandle?: string,
  explicitTargetHandle?: string
): { sourceHandle?: string; targetHandle?: string } {
  const sources = sourcePorts.filter((p) => p.type === 'source');
  const targets = targetPorts.filter((p) => p.type === 'target');

  const srcPort =
    (explicitSourceHandle ? sources.find((p) => p.id === explicitSourceHandle) : undefined) ??
    sources.find((p) => p.preferredRelTypes.includes(relType)) ??
    sources[0];
  const tgtPort =
    (explicitTargetHandle ? targets.find((p) => p.id === explicitTargetHandle) : undefined) ??
    targets.find((p) => p.preferredRelTypes.includes(relType)) ??
    targets[0];

  return {
    sourceHandle: srcPort?.id,
    targetHandle: tgtPort?.id,
  };
}

function wouldCreateStructuralCycle(
  model: InfraModel,
  sourceId: string,
  targetId: string,
  relType: string
): boolean {
  if (!['HOSTED_ON', 'PART_OF', 'CONTAINS'].includes(relType)) return false;
  const parents = new Map<string, Set<string>>();
  const addEdge = (child: string, parent: string) => {
    const s = parents.get(child) ?? new Set<string>();
    s.add(parent);
    parents.set(child, s);
  };
  for (const e of model.relationships) {
    if (e.type_key === 'HOSTED_ON' || e.type_key === 'PART_OF') {
      addEdge(e.source, e.target);
    } else if (e.type_key === 'CONTAINS') {
      addEdge(e.target, e.source);
    }
  }
  if (relType === 'HOSTED_ON' || relType === 'PART_OF') {
    addEdge(sourceId, targetId);
  } else if (relType === 'CONTAINS') {
    addEdge(targetId, sourceId);
  }

  // Check reachability from target back to source (or cycle anywhere from involved nodes)
  const startChild = relType === 'CONTAINS' ? targetId : sourceId;
  const startParent = relType === 'CONTAINS' ? sourceId : targetId;
  const visited = new Set<string>();
  const stack = [startParent];
  while (stack.length > 0) {
    const cur = stack.pop()!;
    if (cur === startChild) return true;
    if (visited.has(cur)) continue;
    visited.add(cur);
    for (const p of parents.get(cur) ?? []) {
      stack.push(p);
    }
  }
  return false;
}

/**
 * Validates a connection attempt between two component handles and returns
 * a clear, actionable Polish explanation whenever the two sockets cannot be connected.
 */
export function diagnoseConnectionAttempt(params: {
  model: InfraModel;
  sourceNode: ComponentNode;
  targetNode: ComponentNode;
  sourceType?: ComponentTypeDef;
  targetType?: ComponentTypeDef;
  sourcePorts: PortDef[];
  targetPorts: PortDef[];
  sourceHandleId?: string | null;
  targetHandleId?: string | null;
  relKind: string;
}): ConnectionDiagnosis {
  const {
    model,
    sourceNode,
    targetNode,
    sourceType,
    targetType,
    sourcePorts,
    targetPorts,
    sourceHandleId,
    targetHandleId,
    relKind,
  } = params;

  const srcPort = sourceHandleId ? sourcePorts.find((p) => p.id === sourceHandleId) : undefined;
  const tgtPort = targetHandleId ? targetPorts.find((p) => p.id === targetHandleId) : undefined;

  // 1. Self-loop
  if (sourceNode.id === targetNode.id) {
    return {
      valid: false,
      reason: `Nie można połączyć komponentu „${sourceNode.name}” samego ze sobą.`,
      hint: 'Relacje zwrotne (self-loop) nie są obsługiwane. Przeciągnij przewód do innego komponentu na grafie.',
    };
  }

  // 2. Same direction ports (WY -> WY or WE -> WE)
  if (srcPort && tgtPort && srcPort.type === tgtPort.type) {
    if (srcPort.type === 'source') {
      const targetHasInputs = targetPorts.some((p) => p.type === 'target');
      const tgtCap = getPortCapability(
        targetType?.resource_role ?? 'consumer',
        targetType?.category ?? 'Custom',
        targetNode.type_key
      );
      return {
        valid: false,
        reason: `Oba wybrane gniazda to wyjścia (WY): „${srcPort.label}” (${sourceNode.name}) → „${tgtPort.label}” (${targetNode.name}).`,
        hint: targetHasInputs
          ? `Połącz gniazdo wyjściowe (WY) z gniazdem wejściowym (WE) na komponencie „${targetNode.name}” (np. ${targetPorts
              .filter((p) => p.type === 'target')
              .map((p) => `„${p.label}”`)
              .join(', ')}).`
          : `Komponent „${targetNode.name}” nie ma obecnie gniazda wejściowego (WE).${
              tgtCap.configurable
                ? ' Możesz dodać gniazdo wejściowe w panelu „Gniazda / Porty” po prawej.'
                : ''
            }`,
        canFixByAddingPortOn:
          !targetHasInputs && tgtCap.configurable
            ? { nodeId: targetNode.id, nodeName: targetNode.name, portType: 'target' }
            : undefined,
      };
    }

    const sourceHasOutputs = sourcePorts.some((p) => p.type === 'source');
    const srcCap = getPortCapability(
      sourceType?.resource_role ?? 'consumer',
      sourceType?.category ?? 'Custom',
      sourceNode.type_key
    );
    return {
      valid: false,
      reason: `Oba wybrane gniazda to wejścia (WE): „${srcPort.label}” (${sourceNode.name}) → „${tgtPort.label}” (${targetNode.name}).`,
      hint: sourceHasOutputs
        ? `Rozpocznij połączenie z gniazda wyjściowego (WY) komponentu „${sourceNode.name}” (np. ${sourcePorts
            .filter((p) => p.type === 'source')
            .map((p) => `„${p.label}”`)
            .join(', ')}).`
        : `Komponent „${sourceNode.name}” nie ma obecnie gniazda wyjściowego (WY).`,
      canFixByAddingPortOn:
        !sourceHasOutputs && srcCap.configurable
          ? { nodeId: sourceNode.id, nodeName: sourceNode.name, portType: 'source' }
          : undefined,
    };
  }

  // Normalize actual source -> target if user dragged from target (WE) to source (WY)
  const reversed = srcPort?.type === 'target' && tgtPort?.type === 'source';
  const effSrcNode = reversed ? targetNode : sourceNode;
  const effTgtNode = reversed ? sourceNode : targetNode;
  const effSrcType = reversed ? targetType : sourceType;
  const effTgtType = reversed ? sourceType : targetType;
  const effSrcPort = reversed ? tgtPort : srcPort;
  const effTgtPort = reversed ? srcPort : tgtPort;

  // 3. Duplicate relationship (same source, target, type_key)
  if (
    model.relationships.some(
      (e) =>
        e.source === effSrcNode.id &&
        e.target === effTgtNode.id &&
        e.type_key === relKind
    )
  ) {
    return {
      valid: false,
      reason: `Relacja „${relKind}” z „${effSrcNode.name}” do „${effTgtNode.name}” już istnieje.`,
      hint: 'Jedna para komponentów może mieć tylko jedną relację danego typu. Zmień pole „Nowa relacja” na pasku powyżej (np. na READS_WRITES, CALLS_API lub PROTECTED_BY), aby dodać kolejną relację.',
    };
  }

  // 4. HOSTED_ON target must be a resource provider
  if (relKind === 'HOSTED_ON') {
    const tgtRole = effTgtType?.resource_role ?? 'consumer';
    if (tgtRole !== 'provider') {
      const suggested =
        effTgtType?.category === 'Database' || effTgtType?.category === 'Cache'
          ? 'READS_WRITES'
          : 'REQUIRES';
      return {
        valid: false,
        reason: `Nie można użyć relacji HOSTED_ON do „${effTgtNode.name}” (${effTgtType?.label ?? effTgtNode.type_key}).`,
        hint: `Relacja HOSTED_ON wymaga dostawcy zasobów (np. Serwer fizyczny, VM, Instancja chmurowa, Proxmox, Storage), a „${effTgtNode.name}” ma rolę „${tgtRole}”. Zmień typ relacji np. na ${suggested} lub połącz z hostem.`,
        suggestedRelType: suggested,
      };
    }
    const existingHostEdge = model.relationships.find(
      (e) => e.source === effSrcNode.id && e.type_key === 'HOSTED_ON'
    );
    if (existingHostEdge) {
      const hostName =
        model.components.find((c) => c.id === existingHostEdge.target)?.name ??
        existingHostEdge.target;
      return {
        valid: false,
        reason: `Komponent „${effSrcNode.name}” jest już hostowany na „${hostName}”.`,
        hint: 'Każdy komponent może mieć jednego bezpośredniego hosta HOSTED_ON. Usuń istniejącą relację HOSTED_ON, jeśli chcesz przenieść komponent na inny serwer.',
      };
    }
  }

  // 5. Structural cycle detection (HOSTED_ON / PART_OF / CONTAINS)
  if (wouldCreateStructuralCycle(model, effSrcNode.id, effTgtNode.id, relKind)) {
    return {
      valid: false,
      reason: `Połączenie „${relKind}” między „${effSrcNode.name}” a „${effTgtNode.name}” utworzyłoby cykl strukturalny.`,
      hint: 'Relacje zawierania (HOSTED_ON, PART_OF, CONTAINS) nie mogą tworzyć pętli (A w B i B w A). Odwróć kierunek lub wybierz relację zależnościową (np. REQUIRES).',
      suggestedRelType: 'REQUIRES',
    };
  }

  // 6. Specialized socket mismatch (e.g. connecting Repl. IN / Repl. HA with HOSTED_ON)
  if (
    effSrcPort &&
    !effSrcPort.isCustom &&
    effSrcPort.id === 'out-repl' &&
    !effSrcPort.preferredRelTypes.includes(relKind)
  ) {
    return {
      valid: false,
      reason: `Gniazdo „${effSrcPort.label}” na „${effSrcNode.name}” służy do replikacji / failoveru, a nie do relacji „${relKind}”.`,
      hint: `Użyj relacji REPLICATES_TO lub FAILOVER_TO, albo przeciągnij przewód z innego gniazda (np. „Host / Backup”).`,
      suggestedRelType: 'REPLICATES_TO',
    };
  }
  if (
    effTgtPort &&
    !effTgtPort.isCustom &&
    effTgtPort.id === 'in-repl' &&
    !effTgtPort.preferredRelTypes.includes(relKind)
  ) {
    return {
      valid: false,
      reason: `Gniazdo „${effTgtPort.label}” na „${effTgtNode.name}” przyjmuje wyłącznie replikację / failover (REPLICATES_TO, FAILOVER_TO), nie „${relKind}”.`,
      hint: `Podłącz relację „${relKind}” do gniazda „Dane (R/W)” lub zmień typ relacji na REPLICATES_TO.`,
      suggestedRelType: 'REPLICATES_TO',
    };
  }

  // 7. Business process hosting restriction
  if (effSrcType?.category === 'Business' && relKind === 'HOSTED_ON') {
    return {
      valid: false,
      reason: `Proces biznesowy „${effSrcNode.name}” jest warstwą logiczną i nie może być bezpośrednio hostowany (HOSTED_ON) na serwerze.`,
      hint: 'Połącz proces biznesowy z aplikacjami, API lub bazami za pomocą relacji REQUIRES.',
      suggestedRelType: 'REQUIRES',
    };
  }

  return { valid: true };
}
