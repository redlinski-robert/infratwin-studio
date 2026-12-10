/**
 * Opt-in Deterministic Multi-Layer Demo Architecture Fixture (Section 13).
 *
 * Covers physical servers, hypervisors, VMs, operating systems, containers,
 * applications, databases, business services, network devices, shared services,
 * and components belonging to multiple built-in and custom layers.
 *
 * NEVER auto-seeded into any user database and NEVER used as fabricated production analysis.
 */
import type {
  ComponentTypeDef,
  CustomLayerMembershipInput,
  InfraModel,
  RelationshipTypeDef,
} from '../../types/infratwin';
import type { CustomLayerMeta3D } from './types3d';

export const DEMO_COMPONENT_TYPES_3D: ComponentTypeDef[] = [
  { key: 'physical_server', version: 1, label: 'Physical Server', category: 'Compute', resource_role: 'provider', schema: { properties: {} } },
  { key: 'proxmox', version: 1, label: 'Proxmox VE', category: 'Compute', resource_role: 'provider', schema: { properties: {} } },
  { key: 'virtual_machine', version: 1, label: 'Virtual Machine', category: 'Compute', resource_role: 'provider', schema: { properties: {} } },
  { key: 'ubuntu', version: 1, label: 'Ubuntu Server', category: 'Operating system', resource_role: 'provider', schema: { properties: {} } },
  { key: 'kubernetes', version: 1, label: 'Kubernetes', category: 'Platform', resource_role: 'provider', schema: { properties: {} } },
  { key: 'core_switch', version: 1, label: 'Core Switch', category: 'Network', resource_role: 'logical', schema: { properties: {} } },
  { key: 'fortigate', version: 1, label: 'FortiGate NGFW', category: 'Security', resource_role: 'consumer', schema: { properties: {} } },
  { key: 'nginx', version: 1, label: 'Nginx Reverse Proxy', category: 'Network', resource_role: 'consumer', schema: { properties: {} } },
  { key: 'fastapi', version: 1, label: 'FastAPI Service', category: 'Application', resource_role: 'consumer', schema: { properties: {} } },
  { key: 'react', version: 1, label: 'React Portal', category: 'Application', resource_role: 'consumer', schema: { properties: {} } },
  { key: 'rabbitmq', version: 1, label: 'RabbitMQ Broker', category: 'Messaging', resource_role: 'consumer', schema: { properties: {} } },
  { key: 'postgresql', version: 1, label: 'PostgreSQL', category: 'Database', resource_role: 'consumer', schema: { properties: {} } },
  { key: 'ceph_storage', version: 1, label: 'Ceph Storage', category: 'Storage', resource_role: 'provider', schema: { properties: {} } },
  { key: 'prometheus', version: 1, label: 'Prometheus', category: 'Observability', resource_role: 'consumer', schema: { properties: {} } },
  { key: 'veeam_backup', version: 1, label: 'Veeam Backup', category: 'Storage', resource_role: 'consumer', schema: { properties: {} } },
  { key: 'keycloak', version: 1, label: 'Keycloak IAM', category: 'Identity & IAM', resource_role: 'consumer', schema: { properties: {} } },
  { key: 'cloudflare_waf', version: 1, label: 'Cloudflare WAF', category: 'Security', resource_role: 'logical', schema: { properties: {} } },
  { key: 'bp_ecommerce_sales', version: 1, label: 'E-Commerce Sales', category: 'Business', resource_role: 'logical', schema: { properties: {} } },
  { key: 'bp_payments_billing', version: 1, label: 'Payments & Billing', category: 'Business', resource_role: 'logical', schema: { properties: {} } },
];

export const DEMO_RELATIONSHIP_TYPES_3D: RelationshipTypeDef[] = [
  { key: 'HOSTED_ON', label: 'Hosted On', schema: { properties: {} } },
  { key: 'CONTAINS', label: 'Contains', schema: { properties: {} } },
  { key: 'ROUTES_TO', label: 'Routes To', schema: { properties: {} } },
  { key: 'CONNECTS_TO', label: 'Connects To', schema: { properties: {} } },
  { key: 'CALLS_API', label: 'Calls API', schema: { properties: {} } },
  { key: 'REQUIRES', label: 'Requires', schema: { properties: {} } },
  { key: 'READS_WRITES', label: 'Reads/Writes', schema: { properties: {} } },
  { key: 'BACKED_UP_BY', label: 'Backed Up By', schema: { properties: {} } },
  { key: 'PROTECTED_BY', label: 'Protected By', schema: { properties: {} } },
  { key: 'AUTHENTICATES_VIA', label: 'Authenticates Via', schema: { properties: {} } },
  { key: 'MONITORED_BY', label: 'Monitored By', schema: { properties: {} } },
];

export const DEMO_CUSTOM_LAYERS_3D: CustomLayerMeta3D[] = [
  {
    id: 'custom-pci-zone',
    key: 'pci_zone',
    name: 'PCI-DSS Critical Zone',
    description: 'Custom compliance boundary for payment processing components.',
    color: '#f43f5e',
    order: 210,
  },
];

export const DEMO_CUSTOM_MEMBERSHIPS_3D: Record<string, CustomLayerMembershipInput[]> = {
  'uid-api-pay': [
    { layer_id: 'custom-pci-zone', layer_key: 'pci_zone', layer_name: 'PCI-DSS Critical Zone', mode: 'include' },
  ],
  'uid-db-core': [
    { layer_id: 'custom-pci-zone', layer_key: 'pci_zone', layer_name: 'PCI-DSS Critical Zone', mode: 'include' },
  ],
  'uid-iam-kc': [
    { layer_id: 'custom-pci-zone', layer_key: 'pci_zone', layer_name: 'PCI-DSS Critical Zone', mode: 'include' },
  ],
};

export function createEnterpriseDemoModel3D(): InfraModel {
  return {
    schema_version: '0.1',
    components: [
      // Physical Infrastructure
      { id: 'srv-01', component_uid: 'uid-srv-01', name: 'BareMetal-DC1-01', type_key: 'physical_server', type_version: 1, properties: { cpu_cores: 64, memory_gb: 256, monthly_cost_pln: 2400, network_zone: 'internal', availability_zone: 'dc1-rack-a' }, layout: { x: 100, y: 120 } },
      { id: 'srv-02', component_uid: 'uid-srv-02', name: 'BareMetal-DC1-02', type_key: 'physical_server', type_version: 1, properties: { cpu_cores: 64, memory_gb: 256, monthly_cost_pln: 2400, network_zone: 'internal', availability_zone: 'dc1-rack-b' }, layout: { x: 460, y: 120 } },
      // Network & Security (multi-layer: fortigate -> security + network; cloudflare_waf -> security + network + external)
      { id: 'sw-core', component_uid: 'uid-sw-core', name: 'Core-Switch-L3', type_key: 'core_switch', type_version: 1, properties: { network_zone: 'internal', monthly_cost_pln: 650, ha_enabled: true }, layout: { x: 280, y: 80 } },
      { id: 'fw-edge', component_uid: 'uid-fw-edge', name: 'FortiGate-Edge', type_key: 'fortigate', type_version: 1, properties: { network_zone: 'public_dmz', exposed_public: true, monthly_cost_pln: 1850, ha_enabled: true }, layout: { x: 140, y: 340 } },
      { id: 'waf-cf', component_uid: 'uid-waf-cf', name: 'Cloudflare-WAF', type_key: 'cloudflare_waf', type_version: 1, properties: { network_zone: 'public_dmz', exposed_public: true, is_external: true, monthly_cost_pln: 920 }, layout: { x: 440, y: 340 } },
      { id: 'proxy-edge', component_uid: 'uid-proxy-edge', name: 'Nginx-Ingress', type_key: 'nginx', type_version: 1, properties: { network_zone: 'public_dmz', tls_enabled: true, replicas: 2, monthly_cost_pln: 0 }, layout: { x: 280, y: 240 } },
      // Virtualization & OS
      { id: 'hv-01', component_uid: 'uid-hv-01', name: 'Proxmox-Cluster-01', type_key: 'proxmox', type_version: 1, properties: { cpu_cores: 48, memory_gb: 192, ha_enabled: true, monthly_cost_pln: 0 }, layout: { x: 120, y: 160 } },
      { id: 'vm-app', component_uid: 'uid-vm-app', name: 'VM-K8s-Worker-01', type_key: 'virtual_machine', type_version: 1, properties: { cpu_cores: 16, memory_gb: 64, monthly_cost_pln: 480 }, layout: { x: 300, y: 180 } },
      { id: 'os-db', component_uid: 'uid-os-db', name: 'Ubuntu-24.04-DB', type_key: 'ubuntu', type_version: 1, properties: { cpu_cores: 16, memory_gb: 64, monthly_cost_pln: 0 }, layout: { x: 480, y: 180 } },
      // Containers & Orchestration
      { id: 'k8s-prod', component_uid: 'uid-k8s-prod', name: 'K8s-Prod-Cluster', type_key: 'kubernetes', type_version: 1, properties: { cpu_cores: 32, memory_gb: 128, ha_enabled: true, replicas: 3, monthly_cost_pln: 1200 }, layout: { x: 280, y: 200 } },
      // Applications & Shared Services
      { id: 'app-web', component_uid: 'uid-app-web', name: 'Storefront-Web', type_key: 'react', type_version: 1, properties: { replicas: 2, sla_target_pct: 99.9, monthly_cost_pln: 300 }, layout: { x: 140, y: 220 } },
      { id: 'api-pay', component_uid: 'uid-api-pay', name: 'Payments-API', type_key: 'fastapi', type_version: 1, properties: { replicas: 2, sla_target_pct: 99.95, data_classification: 'pci_dss', monthly_cost_pln: 1400 }, layout: { x: 300, y: 240 } },
      { id: 'mq-core', component_uid: 'uid-mq-core', name: 'RabbitMQ-Events', type_key: 'rabbitmq', type_version: 1, properties: { replicas: 1, monthly_cost_pln: 420 }, layout: { x: 460, y: 240 } },
      // Data & Storage (multi-layer: postgresql with backup_enabled=true -> data_storage + backup_recovery + custom pci_zone)
      { id: 'db-core', component_uid: 'uid-db-core', name: 'PostgreSQL-Orders', type_key: 'postgresql', type_version: 1, properties: { backup_enabled: true, rpo_target_minutes: 15, rto_target_minutes: 30, data_classification: 'pii_rodo', encryption_at_rest: true, monthly_cost_pln: 3100, storage_gb: 2000 }, layout: { x: 300, y: 360 } },
      { id: 'ceph-san', component_uid: 'uid-ceph-san', name: 'Ceph-Storage-Pool', type_key: 'ceph_storage', type_version: 1, properties: { storage_gb: 20000, multi_az: true, monthly_cost_pln: 2600 }, layout: { x: 520, y: 320 } },
      // Identity, Observability, Backup
      { id: 'iam-kc', component_uid: 'uid-iam-kc', name: 'Keycloak-SSO', type_key: 'keycloak', type_version: 1, properties: { ha_enabled: true, network_zone: 'restricted', monthly_cost_pln: 550 }, layout: { x: 80, y: 280 } },
      { id: 'obs-prom', component_uid: 'uid-obs-prom', name: 'Prometheus-Stack', type_key: 'prometheus', type_version: 1, properties: { monthly_cost_pln: 380 }, layout: { x: 540, y: 120 } },
      { id: 'bkp-veeam', component_uid: 'uid-bkp-veeam', name: 'Veeam-DR-Vault', type_key: 'veeam_backup', type_version: 1, properties: { backup_enabled: true, rpo_target_minutes: 60, rto_target_minutes: 120, monthly_cost_pln: 1150 }, layout: { x: 540, y: 380 } },
      // Business Services
      { id: 'biz-ecom', component_uid: 'uid-biz-ecom', name: 'E-Commerce Sales', type_key: 'bp_ecommerce_sales', type_version: 1, properties: { sla_target_pct: 99.9, monthly_cost_pln: 0, business_owner: 'Digital Commerce' }, layout: { x: 180, y: 160 } },
      { id: 'biz-pay', component_uid: 'uid-biz-pay', name: 'Payments & Billing', type_key: 'bp_payments_billing', type_version: 1, properties: { sla_target_pct: 99.95, monthly_cost_pln: 0, business_owner: 'FinOps & Billing' }, layout: { x: 400, y: 160 } },
    ],
    relationships: [
      { id: 'rel-01', source: 'hv-01', target: 'srv-01', type_key: 'HOSTED_ON', properties: {} },
      { id: 'rel-02', source: 'vm-app', target: 'hv-01', type_key: 'HOSTED_ON', properties: {} },
      { id: 'rel-03', source: 'os-db', target: 'srv-02', type_key: 'HOSTED_ON', properties: {} },
      { id: 'rel-04', source: 'k8s-prod', target: 'vm-app', type_key: 'HOSTED_ON', properties: {} },
      { id: 'rel-05', source: 'app-web', target: 'k8s-prod', type_key: 'HOSTED_ON', properties: {} },
      { id: 'rel-06', source: 'api-pay', target: 'k8s-prod', type_key: 'HOSTED_ON', properties: {} },
      { id: 'rel-07', source: 'mq-core', target: 'k8s-prod', type_key: 'HOSTED_ON', properties: {} },
      { id: 'rel-08', source: 'db-core', target: 'os-db', type_key: 'HOSTED_ON', properties: {} },
      { id: 'rel-09', source: 'db-core', target: 'ceph-san', type_key: 'REQUIRES', properties: {} },
      { id: 'rel-10', source: 'waf-cf', target: 'fw-edge', type_key: 'ROUTES_TO', properties: { protocol: 'HTTPS', encrypted: true } },
      { id: 'rel-11', source: 'fw-edge', target: 'proxy-edge', type_key: 'ROUTES_TO', properties: { protocol: 'HTTPS', encrypted: true } },
      { id: 'rel-12', source: 'proxy-edge', target: 'sw-core', type_key: 'CONNECTS_TO', properties: { protocol: 'TCP' } },
      { id: 'rel-13', source: 'proxy-edge', target: 'app-web', type_key: 'ROUTES_TO', properties: { protocol: 'HTTPS', encrypted: true } },
      { id: 'rel-14', source: 'proxy-edge', target: 'api-pay', type_key: 'ROUTES_TO', properties: { protocol: 'HTTPS', encrypted: true } },
      { id: 'rel-15', source: 'app-web', target: 'api-pay', type_key: 'CALLS_API', properties: { protocol: 'HTTPS', encrypted: true } },
      { id: 'rel-16', source: 'api-pay', target: 'db-core', type_key: 'READS_WRITES', properties: { protocol: 'TLS', encrypted: true } },
      { id: 'rel-17', source: 'api-pay', target: 'mq-core', type_key: 'CONNECTS_TO', properties: { protocol: 'AMQPS', encrypted: true } },
      { id: 'rel-18', source: 'api-pay', target: 'iam-kc', type_key: 'AUTHENTICATES_VIA', properties: { protocol: 'OIDC', encrypted: true } },
      { id: 'rel-19', source: 'app-web', target: 'iam-kc', type_key: 'AUTHENTICATES_VIA', properties: { protocol: 'OIDC', encrypted: true } },
      { id: 'rel-20', source: 'db-core', target: 'bkp-veeam', type_key: 'BACKED_UP_BY', properties: { protocol: 'HTTPS', encrypted: true } },
      { id: 'rel-21', source: 'api-pay', target: 'obs-prom', type_key: 'MONITORED_BY', properties: {} },
      { id: 'rel-22', source: 'db-core', target: 'obs-prom', type_key: 'MONITORED_BY', properties: {} },
      { id: 'rel-23', source: 'proxy-edge', target: 'fw-edge', type_key: 'PROTECTED_BY', properties: {} },
      { id: 'rel-24', source: 'biz-ecom', target: 'app-web', type_key: 'REQUIRES', properties: {} },
      { id: 'rel-25', source: 'biz-pay', target: 'api-pay', type_key: 'REQUIRES', properties: {} },
      { id: 'rel-26', source: 'biz-ecom', target: 'biz-pay', type_key: 'REQUIRES', properties: {} },
    ],
  };
}
