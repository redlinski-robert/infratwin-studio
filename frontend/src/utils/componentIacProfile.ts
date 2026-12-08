import type {
  ComponentTypeIacProfile,
  IacExportFormat,
  IacImportFormat,
} from '../types/infratwin';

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
  /** Whether backend declares this type container-capable (when explicitly configured) */
  containerCapable: boolean;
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

const IMPORT_OPTIONS: Record<ConcreteIacImportFormat, ComponentIacImportOption> = {
  docker_compose: { value: 'docker_compose', label: 'Docker Compose (.yml)' },
  kubernetes: { value: 'kubernetes', label: 'Kubernetes YAML' },
  terraform: { value: 'terraform', label: 'Terraform HCL (.tf)' },
  rabbitmq_definitions: { value: 'rabbitmq_definitions', label: 'RabbitMQ definitions.json' },
};

const EXPORT_LABELS: Record<Exclude<IacExportFormat, 'component_config'>, string> = {
  docker_compose: 'Docker Compose',
  kubernetes: 'Kubernetes YAML',
  terraform: 'Terraform HCL',
};

const NON_TECHNICAL_CATEGORIES = new Set(['Business', 'Endpoints & OT', 'Blueprint Resource']);

function acceptFromImportFormats(formats: ConcreteIacImportFormat[]): string {
  const exts = new Set<string>();
  for (const fmt of formats) {
    if (fmt === 'rabbitmq_definitions') exts.add('.json');
    if (fmt === 'docker_compose' || fmt === 'kubernetes') {
      exts.add('.yml');
      exts.add('.yaml');
    }
    if (fmt === 'terraform') exts.add('.tf');
  }
  return Array.from(exts).join(',');
}

function buildHintsForFormats(formats: ConcreteIacImportFormat[]): {
  importHint: string;
  importPlaceholder: string;
} {
  if (formats.length === 0) {
    return {
      importHint:
        'Ten typ komponentu nie obsługuje bezpośredniego importu IaC — weryfikuj kompatybilność w modalnym oknie IaC.',
      importPlaceholder: '',
    };
  }
  if (formats.includes('rabbitmq_definitions')) {
    return {
      importHint:
        'Wklej plik definitions.json z RabbitMQ (vhosty, exchange, kolejki, bindingi) lub definicję usługi z docker-compose.yml, Kubernetes YAML albo Terraform HCL.',
      importPlaceholder:
        'Wklej RabbitMQ definitions.json, docker-compose.yml, manifest Kubernetes lub Terraform HCL...',
    };
  }
  if (formats.length === 1 && formats[0] === 'terraform') {
    return {
      importHint:
        'Wklej definicję zasobu Terraform HCL (resource "..." "..." { ... }), aby wyciągnąć wersję, CIDR, szyfrowanie i parametry infrastruktury.',
      importPlaceholder: 'Wklej zasób Terraform HCL (.tf)...',
    };
  }
  const labels = formats.map((f) => IMPORT_OPTIONS[f].label).join(', ');
  return {
    importHint: `Wklej kod w jednym z obsługiwanych formatów (${labels}), aby wyciągnąć wersję, porty, sieci i parametry wdrożenia.`,
    importPlaceholder: `Wklej kod (${labels})...`,
  };
}

function fromBackendProfile(profile: ComponentTypeIacProfile): ComponentIacProfile {
  if (!profile.tab_visible) {
    return {
      tabVisible: false,
      containerCapable: false,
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

  const importFormats = profile.import_formats
    .filter((f): f is ConcreteIacImportFormat => f in IMPORT_OPTIONS)
    .map((f) => IMPORT_OPTIONS[f]);

  const exportFormats: ComponentIacExportOption[] = profile.export_formats.map((f) => ({
    value: f,
    label:
      f === 'component_config'
        ? profile.native_config_label || 'Konfiguracja natywna'
        : EXPORT_LABELS[f],
  }));

  const hints = buildHintsForFormats(importFormats.map((f) => f.value));
  const defaultExport =
    exportFormats.find((e) => e.value === profile.default_export_format)?.value ??
    exportFormats[0]?.value ??
    'terraform';
  const defaultImport: IacImportFormat =
    profile.allow_auto_detect && importFormats.length >= 2
      ? profile.default_import_format
      : importFormats[0]?.value ?? 'terraform';

  return {
    tabVisible: true,
    containerCapable: profile.container_capable,
    importFormats,
    allowAutoDetect: profile.allow_auto_detect && importFormats.length >= 2,
    defaultImportFormat: defaultImport,
    exportFormats,
    defaultExportFormat: defaultExport,
    accept: acceptFromImportFormats(importFormats.map((f) => f.value)),
    importHint: hints.importHint,
    importPlaceholder: hints.importPlaceholder,
  };
}

/**
 * Resolves UI IaC profile from backend-authoritative `ComponentTypeDef.iac_profile`.
 * Backend (`app.domain.iac_catalog.get_type_iac_profile`) is the single source of truth;
 * when `backendProfile` is unavailable (e.g. before registry load), only a conservative
 * category-level fallback is returned without duplicating product compatibility lists.
 */
export function getComponentIacProfile(
  typeKey: string,
  category?: string,
  backendProfile?: ComponentTypeIacProfile | null
): ComponentIacProfile {
  if (backendProfile) {
    return fromBackendProfile(backendProfile);
  }

  if (category && NON_TECHNICAL_CATEGORIES.has(category)) {
    return {
      tabVisible: false,
      containerCapable: false,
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

  // Conservative fallback while registry profile is absent: defer compatibility to backend /iac/evaluate & /iac/export
  const fallbackImports: ConcreteIacImportFormat[] =
    category === 'Compute' || category === 'Operating system'
      ? ['terraform']
      : ['docker_compose', 'kubernetes', 'terraform'];
  const fallbackExports: IacExportFormat[] =
    category === 'Compute' || category === 'Operating system'
      ? ['terraform']
      : ['docker_compose', 'kubernetes', 'terraform'];

  return fromBackendProfile({
    tab_visible: Boolean(typeKey),
    container_capable: fallbackImports.includes('docker_compose'),
    import_formats: fallbackImports,
    allow_auto_detect: fallbackImports.length >= 2,
    default_import_format: fallbackImports.length >= 2 ? 'auto' : fallbackImports[0],
    export_formats: fallbackExports,
    default_export_format: fallbackExports[0],
    native_config_supported: false,
    native_config_label: null,
    default_image_repository: null,
    image_source_trust: null,
  });
}

export function isIacImportFormatAllowed(
  profile: ComponentIacProfile,
  detectedFormat: string
): boolean {
  return profile.importFormats.some((opt) => opt.value === detectedFormat);
}
