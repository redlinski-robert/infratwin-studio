import type { IacExportFormat, IacImportFormat } from '../types/infratwin';

export type ConcreteIacImportFormat = Exclude<IacImportFormat, 'auto'>;

export interface ComponentIacImportOption {
  value: ConcreteIacImportFormat;
  label: string;
}

export interface ComponentIacExportOption {
  value: IacExportFormat;
  label: string;
}

export interface ComponentIacProfile {
  /** Whether the component-level IaC tab applies to this component type */
  tabVisible: boolean;
  /** Concrete IaC import formats that make sense for this component */
  importFormats: ComponentIacImportOption[];
  /** Expose Auto-detection only when at least 2 concrete formats apply */
  allowAutoDetect: boolean;
  /** Default select value for the importer */
  defaultImportFormat: IacImportFormat;
  /** Supported export formats for this component */
  exportFormats: ComponentIacExportOption[];
  /** Default export tab */
  defaultExportFormat: IacExportFormat;
  /** File input accept attribute matching supported import formats */
  accept: string;
  /** Context-specific hint for component-level import */
  importHint: string;
  /** Context-specific placeholder for component-level import */
  importPlaceholder: string;
}

const FMT_DOCKER_COMPOSE: ComponentIacImportOption = {
  value: 'docker_compose',
  label: 'Docker Compose (.yml)',
};
const FMT_KUBERNETES: ComponentIacImportOption = {
  value: 'kubernetes',
  label: 'Kubernetes YAML',
};
const FMT_TERRAFORM: ComponentIacImportOption = {
  value: 'terraform',
  label: 'Terraform HCL (.tf)',
};
const FMT_RABBITMQ_DEFS: ComponentIacImportOption = {
  value: 'rabbitmq_definitions',
  label: 'RabbitMQ definitions.json',
};

const NO_IAC_CATEGORIES = new Set(['Business', 'Endpoints & OT', 'Blueprint Resource']);

const NO_IAC_TYPES = new Set([
  'physical_server',
  'bare_metal',
  'core_switch',
  'switch_basic',
  'mikrotik_routeros',
]);

const RABBITMQ_TYPES = new Set(['rabbitmq', 'queue_basic']);

const KUBERNETES_PLATFORM_TYPES = new Set(['kubernetes', 'openshift', 'k3s', 'rancher']);

const DOCKER_PLATFORM_TYPES = new Set(['docker', 'docker_host', 'container_host']);

const TERRAFORM_ONLY_TYPES = new Set([
  'virtual_machine',
  'cloud_instance',
  'server_basic',
  'proxmox',
  'vmware_esxi',
  'subnet',
  'vpc',
  'firewall',
  'firewall_basic',
  'fortigate',
  'palo_alto',
  'cisco_asa',
  'vpn',
  'vpn_basic',
  'object_storage',
  'backup_storage',
  'storage',
  'storage_basic',
  'cdn',
  'serverless_faas',
]);

const TERRAFORM_ONLY_CATEGORIES = new Set(['Compute', 'Operating system']);

function nativeExportLabel(typeKey: string, category?: string): string {
  if (RABBITMQ_TYPES.has(typeKey)) return 'RabbitMQ definitions.json';
  if (category === 'Database' || typeKey === 'database_basic') return 'SQL bootstrap (init.sql)';
  if (
    category === 'Network' ||
    category === 'Security' ||
    typeKey === 'proxy_basic' ||
    typeKey === 'waf_basic'
  ) {
    return 'Konfiguracja sieci (.conf)';
  }
  return 'Konfiguracja natywna (YAML)';
}

/**
 * Resolves which IaC import & export formats genuinely apply to a specific component.
 * Prevents irrelevant importers (e.g., RabbitMQ definitions.json on Nginx, or Compose/K8s on a
 * business process, physical server, or VM) from cluttering component-level configuration.
 */
export function getComponentIacProfile(
  typeKey: string,
  category?: string
): ComponentIacProfile {
  if (NO_IAC_TYPES.has(typeKey) || (category && NO_IAC_CATEGORIES.has(category))) {
    return {
      tabVisible: false,
      importFormats: [],
      allowAutoDetect: false,
      defaultImportFormat: 'auto',
      exportFormats: [],
      defaultExportFormat: 'terraform',
      accept: '',
      importHint: '',
      importPlaceholder: '',
    };
  }

  if (RABBITMQ_TYPES.has(typeKey)) {
    return {
      tabVisible: true,
      importFormats: [FMT_RABBITMQ_DEFS, FMT_DOCKER_COMPOSE, FMT_KUBERNETES, FMT_TERRAFORM],
      allowAutoDetect: true,
      defaultImportFormat: 'auto',
      exportFormats: [
        { value: 'component_config', label: nativeExportLabel(typeKey, category) },
        { value: 'docker_compose', label: 'Docker Compose' },
        { value: 'kubernetes', label: 'Kubernetes YAML' },
        { value: 'terraform', label: 'Terraform HCL' },
      ],
      defaultExportFormat: 'component_config',
      accept: '.json,.yml,.yaml,.tf',
      importHint:
        'Wklej plik definitions.json z RabbitMQ (vhosty, exchange, kolejki, bindingi) lub definicję usługi z docker-compose.yml, Kubernetes YAML albo Terraform HCL.',
      importPlaceholder:
        'Wklej RabbitMQ definitions.json, docker-compose.yml, manifest Kubernetes lub Terraform HCL...',
    };
  }

  if (KUBERNETES_PLATFORM_TYPES.has(typeKey)) {
    return {
      tabVisible: true,
      importFormats: [FMT_KUBERNETES, FMT_TERRAFORM],
      allowAutoDetect: true,
      defaultImportFormat: 'auto',
      exportFormats: [
        { value: 'kubernetes', label: 'Kubernetes YAML' },
        { value: 'terraform', label: 'Terraform HCL' },
      ],
      defaultExportFormat: 'kubernetes',
      accept: '.yml,.yaml,.tf',
      importHint:
        'Wklej manifest Kubernetes YAML lub zasób klastra Terraform HCL, aby wyciągnąć parametry klastra i obciążeń.',
      importPlaceholder: 'Wklej manifest Kubernetes YAML lub zasób Terraform HCL...',
    };
  }

  if (DOCKER_PLATFORM_TYPES.has(typeKey)) {
    return {
      tabVisible: true,
      importFormats: [FMT_DOCKER_COMPOSE, FMT_TERRAFORM],
      allowAutoDetect: true,
      defaultImportFormat: 'auto',
      exportFormats: [
        { value: 'docker_compose', label: 'Docker Compose' },
        { value: 'terraform', label: 'Terraform HCL' },
      ],
      defaultExportFormat: 'docker_compose',
      accept: '.yml,.yaml,.tf',
      importHint:
        'Wklej plik docker-compose.yml lub zasób Terraform HCL, aby zaimportować parametry hosta kontenerowego i usług.',
      importPlaceholder: 'Wklej docker-compose.yml lub zasób Terraform HCL...',
    };
  }

  if (
    TERRAFORM_ONLY_TYPES.has(typeKey) ||
    (category && TERRAFORM_ONLY_CATEGORIES.has(category))
  ) {
    const exportFormats: ComponentIacExportOption[] = [
      { value: 'terraform', label: 'Terraform HCL' },
    ];
    if (
      (category === 'Network' || category === 'Security') &&
      typeKey !== 'subnet' &&
      typeKey !== 'vpc'
    ) {
      exportFormats.push({
        value: 'component_config',
        label: nativeExportLabel(typeKey, category),
      });
    }
    return {
      tabVisible: true,
      importFormats: [FMT_TERRAFORM],
      allowAutoDetect: false,
      defaultImportFormat: 'terraform',
      exportFormats,
      defaultExportFormat: 'terraform',
      accept: '.tf,.txt',
      importHint:
        'Wklej definicję zasobu Terraform HCL (resource "..." "..." { ... }), aby wyciągnąć wersję, CIDR, szyfrowanie i ekspozycję infrastruktury.',
      importPlaceholder: 'Wklej zasób Terraform HCL (.tf)...',
    };
  }

  // Containerized & deployable software services (Nginx, PostgreSQL, Redis, Kafka, FastAPI, MinIO, etc.)
  return {
    tabVisible: true,
    importFormats: [FMT_DOCKER_COMPOSE, FMT_KUBERNETES, FMT_TERRAFORM],
    allowAutoDetect: true,
    defaultImportFormat: 'auto',
    exportFormats: [
      { value: 'docker_compose', label: 'Docker Compose' },
      { value: 'kubernetes', label: 'Kubernetes YAML' },
      { value: 'terraform', label: 'Terraform HCL' },
      { value: 'component_config', label: nativeExportLabel(typeKey, category) },
    ],
    defaultExportFormat: 'docker_compose',
    accept: '.yml,.yaml,.tf',
    importHint:
      'Wklej definicję usługi z docker-compose.yml, manifest Kubernetes YAML lub zasób Terraform HCL, aby wyciągnąć wersję, porty, sieci i parametry uruchomieniowe.',
    importPlaceholder:
      'Wklej fragment docker-compose.yml, manifest Kubernetes YAML lub zasób Terraform HCL...',
  };
}

export function isIacImportFormatAllowed(
  profile: ComponentIacProfile,
  detectedFormat: string
): boolean {
  return profile.importFormats.some((opt) => opt.value === detectedFormat);
}
