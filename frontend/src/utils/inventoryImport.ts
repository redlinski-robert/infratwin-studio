import type { ComponentNode } from '../types/infratwin';

const SOURCES = {
  proxmox_api: { connector: 'proxmox_api', label: 'Proxmox VE' },
  rabbitmq_api: { connector: 'rabbitmq_api', label: 'RabbitMQ' },
  ansible_facts: { connector: 'ansible_facts', label: 'Ansible' },
} as const;

export type InventoryImportSource = typeof SOURCES[keyof typeof SOURCES];

export interface InventoryImportScope {
  component: ComponentNode;
  source: InventoryImportSource;
}

export function getInventoryImportSource(typeKey: string): InventoryImportSource {
  if (typeKey === 'proxmox') return SOURCES.proxmox_api;
  if (typeKey === 'rabbitmq') return SOURCES.rabbitmq_api;
  return SOURCES.ansible_facts;
}

export function resolveInventoryImportScope(node: ComponentNode, nodes: ReadonlyMap<string, ComponentNode>): InventoryImportScope | undefined {
  const source = getInventoryImportSource(node.type_key);
  if (source.connector !== 'ansible_facts') return { component: node, source };

  const marker = node.properties.discovery_source;
  if (marker && typeof marker === 'object' && 'connector' in marker &&
      (marker.connector === 'proxmox_api' || marker.connector === 'rabbitmq_api' || marker.connector === 'ansible_facts')) {
    const scope = 'scope_id' in marker && typeof marker.scope_id === 'string' ? nodes.get(marker.scope_id) : undefined;
    if (!scope || (marker.connector !== 'ansible_facts' && getInventoryImportSource(scope.type_key).connector !== marker.connector)) {
      return undefined;
    }
    return { component: scope, source: SOURCES[marker.connector] };
  }

  const seen = new Set([node.id]);
  let parentId = node.parent_id;
  while (parentId && !seen.has(parentId)) {
    const parent = nodes.get(parentId);
    if (!parent) break;
    const parentSource = getInventoryImportSource(parent.type_key);
    if (parentSource.connector !== 'ansible_facts') return { component: parent, source: parentSource };
    seen.add(parentId);
    parentId = parent.parent_id;
  }
  return { component: node, source };
}
