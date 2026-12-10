import { getCategoryLayerColor } from './builtinLayers';

/**
 * @deprecated Static snapshot derived from `BUILTIN_LAYERS_FALLBACK` at module load time.
 * Use `getComponentLayerColor(typeKey, category, registry)` or `getCategoryLayerColor(category, registry)`
 * from `utils/builtinLayers.ts` so runtime registry overrides and explicit `primary_type_keys` are respected.
 */
export const CATEGORY_COLORS: Record<string, string> = {
  Basic: getCategoryLayerColor('Basic'),
  Compute: getCategoryLayerColor('Compute'),
  'Operating system': getCategoryLayerColor('Operating system'),
  Database: getCategoryLayerColor('Database'),
  Cache: getCategoryLayerColor('Cache'),
  Application: getCategoryLayerColor('Application'),
  Network: getCategoryLayerColor('Network'),
  Platform: getCategoryLayerColor('Platform'),
  Storage: getCategoryLayerColor('Storage'),
  Messaging: getCategoryLayerColor('Messaging'),
  Security: getCategoryLayerColor('Security'),
  'Identity & IAM': getCategoryLayerColor('Identity & IAM'),
  'DevOps & CI/CD': getCategoryLayerColor('DevOps & CI/CD'),
  'AI & Analytics': getCategoryLayerColor('AI & Analytics'),
  'Enterprise Apps': getCategoryLayerColor('Enterprise Apps'),
  'Endpoints & OT': getCategoryLayerColor('Endpoints & OT'),
  Observability: getCategoryLayerColor('Observability'),
  Business: getCategoryLayerColor('Business'),
  Custom: getCategoryLayerColor('Custom'),
};

export const EDGE_STYLES: Record<string, { color: string; dashed?: boolean; category: string }> = {
  HOSTED_ON: { color: '#a78bfa', dashed: true, category: 'Strukturalne' },
  CONTAINS: { color: '#a78bfa', dashed: true, category: 'Strukturalne' },
  PART_OF: { color: '#94a3b8', dashed: true, category: 'Strukturalne' },
  REQUIRES: { color: '#38bdf8', category: 'Funkcjonalne' },
  OPTIONAL: { color: '#64748b', dashed: true, category: 'Funkcjonalne' },
  CALLS_API: { color: '#34d399', category: 'Komunikacyjne' },
  CONNECTS_TO: { color: '#2dd4bf', category: 'Komunikacyjne' },
  ROUTES_TO: { color: '#10b981', category: 'Komunikacyjne' },
  READS_FROM: { color: '#60a5fa', category: 'Dane' },
  WRITES_TO: { color: '#0ea5e9', category: 'Dane' },
  READS_WRITES: { color: '#0284c7', category: 'Dane (Odczyt/Zapis)' },
  REPLICATES_TO: { color: '#f59e0b', dashed: true, category: 'Dane' },
  FAILOVER_TO: { color: '#f97316', dashed: true, category: 'Odporność' },
  BACKED_UP_BY: { color: '#14b8a6', dashed: true, category: 'Odporność' },
  PROTECTED_BY: { color: '#f43f5e', category: 'Bezpieczeństwo' },
  AUTHENTICATES_VIA: { color: '#fb923c', category: 'Tożsamość i IAM' },
  MONITORED_BY: { color: '#c084fc', dashed: true, category: 'Obserwowalność' },
  STARTS_AFTER: { color: '#94a3b8', dashed: true, category: 'Orkiestracja' },
};

export const PROFILE_META: { key: string; label: string }[] = [
  { key: 'identity', label: 'Tożsamość' },
  { key: 'resource', label: 'Zasoby' },
  { key: 'configuration', label: 'Konfiguracja' },
  { key: 'workload', label: 'Obciążenie' },
  { key: 'network', label: 'Sieć' },
  { key: 'availability', label: 'Dostępność i odtwarzanie' },
  { key: 'security', label: 'Bezpieczeństwo i podatności' },
  { key: 'risk', label: 'Ryzyko, dane i kary prawne' },
  { key: 'economic', label: 'Ekonomia' },
  { key: 'lifecycle', label: 'Cykl życia' },
  { key: 'business', label: 'Biznes' },
  { key: 'other', label: 'Inne' },
];

export const ENUM_LABELS: Record<string, string> = {
  // patch_level
  up_to_date: 'Aktualny (up-to-date)',
  minor_lag: 'Lekkie opóźnienie (minor lag)',
  outdated: 'Nieaktualne poprawki (outdated)',
  eol: 'Koniec wsparcia (EOL)',
  // network_zone
  public_dmz: 'Strefa publiczna (DMZ)',
  app_internal: 'Wewnętrzna aplikacyjna',
  data_restricted: 'Restrykcyjna strefa danych',
  management: 'Strefa zarządzania (Mgmt)',
  // data_classification
  public: 'Publiczne',
  internal: 'Wewnętrzne',
  confidential: 'Poufne (tajemnica firmy)',
  pii_rodo: 'Dane osobowe (RODO / GDPR)',
  financial_pci: 'Dane finansowe / PCI-DSS',
  classified: 'Wrażliwe / klasyfikowane',
  // regulatory_regime
  none: 'Brak szczególnych regulacji',
  rodo_gdpr: 'RODO / GDPR (do 4% obrotu)',
  nis2: 'Dyrektywa NIS2 (do 2% obrotu)',
  dora: 'DORA - sektor finansowy (KNF)',
  pci_dss: 'PCI-DSS (kary kartowe + PFI)',
  ksc_pl: 'Ustawa o KSC (Polska)',
  rodo_nis2: 'RODO + NIS2 (kumulacja)',
  // criticality
  low: 'Niska',
  medium: 'Średnia',
  high: 'Wysoka',
  critical: 'Krytyczna',
  // failure_impact
  degraded: 'Degradacja wydajności',
  unavailable: 'Całkowita niedostępność',
  unknown: 'Nieznany',
  // relationship enums
  hard: 'Twarda (awaria celu wyłącza usługę)',
  soft: 'Miękka (degradacja / tryb awaryjny)',
  async_buffered: 'Asynchroniczna (buforowanie / kolejka)',
  tls_1_2: 'TLS 1.2',
  tls_1_3: 'TLS 1.3',
  mtls: 'mTLS (wzajemne certyfikaty)',
  ipsec_vpn: 'IPSec / WireGuard VPN',
  api_key: 'Klucz API',
  basic: 'Basic Auth',
  jwt_oauth2: 'JWT / OAuth2 / OIDC',
  mtls_cert: 'Certyfikat kliencki (mTLS)',
  scram_sha256: 'SCRAM-SHA-256',
  kerberos: 'Kerberos / SPNEGO',
  iam_role: 'Rola IAM / Workload Identity',
  round_robin: 'Round Robin',
  least_conn: 'Least Connections',
  ip_hash: 'IP Hash (Sticky)',
  failover_priority: 'Priorytetowy Failover',
  read_only: 'Tylko odczyt (RO)',
  read_write: 'Odczyt i zapis (RW)',
  append_only: 'Tylko dopisywanie (Append)',
  admin_ddl: 'Pełny administracyjny (DDL)',
  best_effort: 'Best-Effort (bez gwarancji)',
  at_least_once: 'At-Least-Once (z potwierdzeniem)',
  at_most_once: 'At-Most-Once',
  exactly_once: 'Exactly-Once (transakcyjnie)',
  sync: 'Synchroniczna (RPO = 0)',
  semi_sync: 'Półsynchroniczna (Semi-Sync)',
  async: 'Asynchroniczna',
  automatic: 'Automatyczny',
  quorum_raft: 'Kworum (Raft / Paxos)',
  manual: 'Ręczny (Manual)',
  continuous_wal: 'Ciągły (WAL / Binlog)',
  hourly: 'Co godzinę',
  daily: 'Codziennie',
  weekly: 'Co tydzień',
  block_prevention: 'Blokowanie (Prevention / IPS)',
  detect_only: 'Tylko detekcja (Monitor)',
  rate_limit_only: 'Tylko limitowanie ruchu',
  owasp_crs_strict: 'OWASP CRS Strict',
  owasp_crs_basic: 'OWASP CRS Basic',
  ips_signatures: 'Sygnatury IPS/IDS',
  ddos_l7: 'Ochrona DDoS L7',
  custom: 'Własne reguły',
  logs: 'Logi',
  metrics: 'Metryki',
  traces: 'Ślady (Tracing)',
  logs_metrics_traces: 'Pełna telemetria (L+M+T)',
  security_siem: 'Zdarzenia bezpieczeństwa (SIEM)',
  shared_os: 'Współdzielony system OS',
  container_cgroups: 'Kontener (cgroups / namespaces)',
  vm_hypervisor: 'Maszyna wirtualna (Hypervisor)',
  dedicated_baremetal: 'Dedykowany serwer fizyczny',
  // operating_window
  '24x7': '24/7 (ciągłe działanie)',
  extended_16x6: 'Rozszerzone (16h × 6 dni)',
  business_hours_8x5: 'Godziny biurowe (8h × 5 dni)',
  batch_periodic: 'Okresowe / wsadowe (Batch)',
  // deployment_mode (InfraTwin IaC separation of infrastructure vs deployment model)
  container: 'Kontener (Docker / OCI)',
  kubernetes_workload: 'Workload Kubernetes (Deployment / StatefulSet)',
  os_service: 'Usługa systemowa (OS Service)',
  vm_workload: 'Aplikacja na maszynie wirtualnej',
  virtual_machine: 'Maszyna wirtualna (VM)',
  bare_metal: 'Serwer fizyczny (Bare Metal)',
  hypervisor: 'Hypervisor',
  hypervisor_cluster: 'Klaster hypervisorów',
  appliance: 'Urządzenie sieciowe / sprzętowe (Appliance)',
  virtual_appliance: 'Wirtualny appliance (OVA / VM)',
  managed_cloud: 'Zarządzana usługa chmurowa (Managed Cloud)',
  external_service: 'Usługa zewnętrzna (External / SaaS)',
  logical_only: 'Element logiczny / biznesowy',
  // network_kind
  vlan: 'Sieć VLAN / segment L2',
  physical: 'Sieć fizyczna',
  cloud_vpc: 'Sieć chmurowa (VPC / VNet)',
  dmz: 'Strefa DMZ',
  docker_bridge: 'Sieć Docker bridge',
  docker_external: 'Zewnętrzna sieć Docker (external)',
};

export const ROLE_LABELS: Record<string, string> = {
  provider: 'Dostawca zasobów',
  consumer: 'Konsument zasobów',
  logical: 'Warstwa logiczna',
};

export function formatPln(val: number): string {
  return new Intl.NumberFormat('pl-PL', {
    maximumFractionDigits: 0,
  }).format(val) + ' PLN';
}

export function formatInt(val: number): string {
  return new Intl.NumberFormat('pl-PL', {
    maximumFractionDigits: 0,
  }).format(val);
}

export function downloadTextFile(filename: string, content: string, mime: string): void {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

export type DurationUnit = 'minutes' | 'hours' | 'days' | 'weeks' | 'months';

export interface DurationUnitSpec {
  unit: DurationUnit;
  shortLabel: string;
  label: string;
  hoursPerUnit: number;
  sliderMin: number;
  sliderMax: number;
  sliderStep: number;
  numberMin: number;
  numberMax: number;
  numberStep: number;
  defaultVal: number;
}

export const DURATION_UNITS: DurationUnitSpec[] = [
  {
    unit: 'minutes',
    shortLabel: 'min',
    label: 'Minuty',
    hoursPerUnit: 1 / 60,
    sliderMin: 1,
    sliderMax: 180,
    sliderStep: 5,
    numberMin: 1,
    numberMax: 525600,
    numberStep: 1,
    defaultVal: 30,
  },
  {
    unit: 'hours',
    shortLabel: 'h',
    label: 'Godziny',
    hoursPerUnit: 1,
    sliderMin: 1,
    sliderMax: 72,
    sliderStep: 1,
    numberMin: 0.1,
    numberMax: 8760,
    numberStep: 0.5,
    defaultVal: 8,
  },
  {
    unit: 'days',
    shortLabel: 'dni',
    label: 'Dni',
    hoursPerUnit: 24,
    sliderMin: 1,
    sliderMax: 30,
    sliderStep: 1,
    numberMin: 0.5,
    numberMax: 365,
    numberStep: 0.5,
    defaultVal: 3,
  },
  {
    unit: 'weeks',
    shortLabel: 'tyg.',
    label: 'Tygodnie',
    hoursPerUnit: 168,
    sliderMin: 1,
    sliderMax: 12,
    sliderStep: 1,
    numberMin: 0.5,
    numberMax: 52,
    numberStep: 0.5,
    defaultVal: 2,
  },
  {
    unit: 'months',
    shortLabel: 'mies.',
    label: 'Miesiące',
    hoursPerUnit: 720,
    sliderMin: 1,
    sliderMax: 12,
    sliderStep: 1,
    numberMin: 0.5,
    numberMax: 12,
    numberStep: 0.5,
    defaultVal: 1,
  },
];

export function getDurationUnitSpec(unit: DurationUnit): DurationUnitSpec {
  return DURATION_UNITS.find((u) => u.unit === unit) ?? DURATION_UNITS[1];
}

export function formatDurationHours(hours: number): string {
  if (!Number.isFinite(hours) || hours <= 0) return '0 h';
  if (hours < 1) {
    const mins = Math.max(1, Math.round(hours * 60));
    return `${mins} min`;
  }
  if (hours >= 720 && Math.abs(hours % 720) < 0.01) {
    const m = Math.round(hours / 720);
    return `${m} mies.`;
  }
  if (hours >= 168 && Math.abs(hours % 168) < 0.01) {
    const w = Math.round(hours / 168);
    return `${w} tyg.`;
  }
  if (hours >= 24 && Math.abs(hours % 24) < 0.01) {
    const d = Math.round(hours / 24);
    return d === 1 ? '1 dzień' : `${d} dni`;
  }
  if (hours >= 720) {
    return `${(hours / 720).toFixed(1).replace(/\.0$/, '')} mies.`;
  }
  if (hours >= 48) {
    return `${(hours / 24).toFixed(1).replace(/\.0$/, '')} dni`;
  }
  return `${Number(hours.toFixed(2))} h`;
}

export type ConfidenceLevel = 'high' | 'medium' | 'low';

export interface EstimationConfidenceInfo {
  level: ConfidenceLevel;
  scoreRange: string;
  badgeText: string;
  summary: string;
  modelMechanics: string[];
  accuracyFactors: string[];
}

export function getDurationConfidence(
  hours: number | null,
  context: 'failure_outage' | 'attack_outage' | 'attack_detection'
): EstimationConfidenceInfo {
  if (hours === null) {
    if (context === 'attack_detection') {
      return {
        level: 'medium',
        scoreRange: '~65-80%',
        badgeText: 'Auto (SIEM / profil) · trafność ~65-80%',
        summary:
          'Czas wykrycia (dwell time) jest wyliczany automatycznie: 18 h z aktywnym SIEM lub 72 h bez SIEM, korygowany przez relację MONITORED_BY (×0,65) oraz profil ataku (Ransomware ≤12 h, APT ×1,5).',
        modelMechanics: [
          'Krótkie wykrycie (<4 h) ogranicza skalę eksfiltracji danych do 55-100% oraz obniża koszt DFIR (×0,90).',
          'Długie ukrycie atakującego (>72 h) zwiększa kompletność wycieku danych (do ×1,25) oraz koszt informatyki śledczej DFIR (do ×1,40).',
        ],
        accuracyFactors: [
          'Model opiera się na uśrednionych benchmarkach branżowych (MTTD) - rzeczywisty czas wykrycia zależy od procedur SOC i jakości alertowania.',
          'Jeśli znasz historyczny MTTD organizacji, wpisz go ręcznie - zwiększy to wiarygodność wyceny.',
        ],
      };
    }
    return {
      level: 'high',
      scoreRange: '~75-85%',
      badgeText: 'Auto (MTTR / RTO) · trafność ~75-85%',
      summary:
        'Czas trwania jest pobierany z zadeklarowanych parametrów MTTR / RTO uszkodzonych lub skompromitowanych komponentów (z uwzględnieniem mnożnika scenariusza).',
      modelMechanics: [
        'Dla każdego dotkniętego komponentu brany jest maksymalny czas naprawy (mttr_hours lub rto_minutes / 60).',
        'Jeśli komponenty nie mają uzupełnionego MTTR/RTO, silnik stosuje domyślne wartości branżowe dla danego trybu awarii lub profilu ataku.',
      ],
      accuracyFactors: [
        'Najwyższa trafność występuje, gdy w kluczowych węzłach uzupełniono zmierzone czasy odtwarzania z testów DR (GameDays).',
        'Brak zadeklarowanych MTTR/RTO obniża trafność do ~55-65%, ponieważ model używa stałych domyślnych.',
      ],
    };
  }

  if (context === 'attack_detection') {
    if (hours < 1) {
      return {
        level: 'medium',
        scoreRange: '~55-70%',
        badgeText: 'Minutowy dwell · trafność ~55-70%',
        summary:
          'Wykrycie poniżej 1 godziny zakłada niemal natychmiastową izolację SOAR/EDR. Model obniża wyciek danych (55-66%) i koszt DFIR (×0,90).',
        modelMechanics: [
          'Przy tak szybkim wykryciu automatyczne skrypty eksfiltracji mogły jednak już pobrać bazę w kilka minut - model zakłada płynną redukcję od 55%.',
        ],
        accuracyFactors: [
          'Ryzyko niedoszacowania przy w pełni zautomatyzowanym wycieku (np. SQLi / kradzież dumpu w 3 minuty).',
          'Dla scenariuszy manualnego ruchu bocznego estymacja jest bliska rzeczywistości.',
        ],
      };
    }
    if (hours <= 168) {
      return {
        level: 'high',
        scoreRange: '~75-88%',
        badgeText: 'Zakres kalibracji · trafność ~75-88%',
        summary:
          'Horyzont godzinowy/kilkudniowy (1 h - 7 dni) to najlepiej skalibrowany zakres modelu dla oceny wycieku danych i kosztów DFIR.',
        modelMechanics: [
          'Między 4 h a 72 h model stosuje bazową stopę eksfiltracji profilu ataku; powyżej 72 h stopniowo zwiększa koszt DFIR i kompletność wycieku.',
        ],
        accuracyFactors: [
          'Prawdopodobieństwo poprawnej estymacji jest najwyższe, gdy uzupełniono liczbę rekordów i klasyfikację danych (RODO / PCI).',
        ],
      };
    }
    return {
      level: 'low',
      scoreRange: '~40-60%',
      badgeText: 'Wielotygodniowy dwell · trafność ~40-60%',
      summary:
        'Długotrwała obecność atakującego (tygodnie/miesiące - typowe dla APT) wiąże się z dużym rozrzutem konsekwencji trudnych do ujęcia jednym mnożnikiem.',
      modelMechanics: [
        'Model zwiększa wskaźnik wycieku maksymalnie o +25% (do 100% rekordów) oraz koszt analizy DFIR o +40%.',
      ],
      accuracyFactors: [
        'Wielo-miesięczny dwell często prowadzi do dodatkowych strat nieuwzględnionych wprost: utrata własności intelektualnej, backdoory w kodzie, rotacja wszystkich sekretów.',
        'Traktuj wynik jako estymację konserwatywną (dolną granicę przy pełnym wycieku danych).',
      ],
    };
  }

  // Outage duration (failure_outage or attack_outage)
  if (hours < 1) {
    return {
      level: 'medium',
      scoreRange: '~55-70%',
      badgeText: 'Skala minutowa · trafność ~55-70%',
      summary:
        'W oknie poniżej 1 godziny liniowy model godzinowy (PLN/h × ułamek godziny) jest wrażliwy na efekty progowe i buforowanie ruchu.',
      modelMechanics: [
        'Koszt przestoju i kar SLA jest skalowany proporcjonalnie (np. 15 min = 0,25 h × stawka godzinowa).',
        'Poniżej 2 h kary regulacyjne za samą dostępność są redukowane do min. (≤25% stawki bazowej), a straty wizerunkowe nie są naliczane (<4 h).',
      ],
      accuracyFactors: [
        'Kolejki, mechanizmy retry i okna karencji SLA (np. 99,9% = 43 min/mies.) mogą w praktyce zredukować realną stratę do zera.',
        'Z drugiej strony gwałtowne przerwanie transakcji (np. płatności) potrafi wygenerować skokowy koszt operacyjny wyższy niż proporcja minutowa.',
      ],
    };
  }

  if (hours <= 72) {
    return {
      level: 'high',
      scoreRange: '~78-90%',
      badgeText: 'Optymalny zakres · trafność ~78-90%',
      summary:
        'Skala godzinowa (1 h - 72 h) jest głównym zakresem kalibracji modelu - stawki godzinowe, kary SLA, progi regulacyjne (4 h / 24 h) i krzywa wizerunkowa (do 48 h) odwzorowują tu rzeczywistość najwierniej.',
      modelMechanics: [
        'Przestój i SLA rosną liniowo z każdą godziną dla komponentów niedostępnych (100%) oraz częściowo dla zdegradowanych.',
        'Straty wizerunkowe uruchamiają się od 4 h przestoju i osiągają 100% przy 48 h; progi kar NIS2/DORA/RODO rosną skokowo po 4 h i 24 h.',
      ],
      accuracyFactors: [
        'Najwyższa wiarygodność estymacji, szczególnie jeśli w komponentach podano realne wartości downtime_cost_per_hour_pln i sla_penalty_per_hour_pln.',
        'Wartości pozostają wrażliwe na dokładność zadeklarowanych relacji zależności (REQUIRES, HOSTED_ON, FAILOVER_TO).',
      ],
    };
  }

  if (hours <= 720) {
    return {
      level: 'medium',
      scoreRange: '~50-68%',
      badgeText: 'Skala dzienna/tygodniowa · trafność ~50-68%',
      summary:
        'Przy przestoju trwającym wiele dni lub tygodni (3-30 dni) rośnie rozbieżność między liniową stawką godzinową a rzeczywistą dynamiką kryzysu.',
      modelMechanics: [
        'Koszt przestoju i kar SLA nadal rośnie liniowo za każdą godzinę (np. 7 dni = 168 h), podczas gdy kary regulacyjne i wizerunkowe osiągają nasycenie.',
      ],
      accuracyFactors: [
        'Model nie uwzględnia automatycznie procedur awaryjnych/obejść (np. ręczna obsługa, tymczasowa chmura), które po kilku dniach ograniczają stawkę godzinową.',
        'Z drugiej strony model nie dolicza utraty stałych kontraktów i churnu klientów narastającego po 5-7 dniach przestoju.',
      ],
    };
  }

  return {
    level: 'low',
    scoreRange: '~25-45%',
    badgeText: 'Ekstrapolacja miesięczna · trafność ~25-45%',
    summary:
      'Przestój trwający ponad miesiąc (>720 h) wykracza poza operacyjny model godzinowy - to już scenariusz katastrofy strategicznej / utraty ciągłości biznesu.',
    modelMechanics: [
      'Silnik nadal mnoży stawkę godzinową przez setki/tysiące godzin (np. 3 mies. = 2 160 h), co daje liniową ekstrapolację bez limitu kar umownych (cap SLA).',
    ],
    accuracyFactors: [
      'W praktyce kontrakty SLA mają górny limit kar (np. 10-100% miesięcznego abonamentu), a firma uruchamia plan DR lub traci płynność wcześniej.',
      'Traktuj wynik jako teoretyczną górną granicę skumulowanego utraconego przychodu w scenariuszu braku odbudowy.',
    ],
  };
}

/**
 * INFRA-375: Format nullable CVSS scores safely so UI never renders literal "null" or throws on null.toFixed().
 */
export function formatCvss(score: number | null | undefined, fallback = 'N/A'): string {
  return typeof score === 'number' && Number.isFinite(score) ? score.toFixed(1) : fallback;
}
