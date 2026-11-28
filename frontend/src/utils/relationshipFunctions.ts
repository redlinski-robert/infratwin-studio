import type {
  ComponentNode,
  ComponentTypeDef,
  EdgePropValue,
  PropValue,
  RelationshipFunctionCategory,
  RelationshipFunctionItem,
} from '../types/infratwin';

export interface RelFuncParamDef {
  key: string;
  label: string;
  type: 'number' | 'string' | 'boolean' | 'select';
  unit?: string;
  options?: { value: string; label: string }[];
  min?: number;
  max?: number;
}

export interface RelFuncTemplate {
  key: string;
  name: string;
  category: RelationshipFunctionCategory;
  description: string;
  impactTag: string;
  relTypes: string[];
  /** Optional filter: show only when source or target matches one of these categories */
  matchCategories?: string[];
  /** Optional filter: show only when target matches one of these categories */
  targetCategories?: string[];
  defaultParams: Record<string, PropValue>;
  paramDefs: RelFuncParamDef[];
}

export const REL_FUNC_CATEGORY_META: Record<
  RelationshipFunctionCategory,
  { label: string; color: string }
> = {
  resilience: { label: 'Odporność', color: '#34d399' },
  security: { label: 'Bezpieczeństwo', color: '#f87171' },
  traffic: { label: 'Ruch / Wydajność', color: '#38bdf8' },
  data: { label: 'Dane / Przepływ', color: '#fbbf24' },
  ops: { label: 'Izolacja / Ops', color: '#c084fc' },
};

export const RELATIONSHIP_FUNCTION_CATALOG: RelFuncTemplate[] = [
  // --- RESILIENCE ---
  {
    key: 'circuit_breaker',
    name: 'Circuit Breaker',
    category: 'resilience',
    description:
      'Przerywa wywołania przy serii błędów celu i przełącza usługę w tryb kontrolowanej degradacji zamiast kaskadowej awarii.',
    impactTag: 'Awaria → Degradacja',
    relTypes: ['CALLS_API', 'ROUTES_TO', 'CONNECTS_TO', 'REQUIRES', 'READS_FROM', 'READS_WRITES', 'WRITES_TO'],
    defaultParams: {
      failure_threshold_pct: 50,
      open_seconds: 30,
      fallback_mode: 'degraded_response',
    },
    paramDefs: [
      { key: 'failure_threshold_pct', label: 'Próg błędów otwarcia', type: 'number', unit: '%', min: 5, max: 100 },
      { key: 'open_seconds', label: 'Czas otwarcia obwodu', type: 'number', unit: 's', min: 1, max: 600 },
      {
        key: 'fallback_mode',
        label: 'Zachowanie awaryjne',
        type: 'select',
        options: [
          { value: 'degraded_response', label: 'Odpowiedź zastępcza / degradacja' },
          { value: 'cached_response', label: 'Ostatnia wartość z cache' },
          { value: 'fail_fast', label: 'Szybki błąd (Fail-Fast)' },
        ],
      },
    ],
  },
  {
    key: 'retry_backoff',
    name: 'Retry z Exponential Backoff',
    category: 'resilience',
    description:
      'Ponawia przejściowo nieudane żądania z rosnącym opóźnieniem i losowym jitterem, chroniąc cel przed przeciążeniem.',
    impactTag: 'Tolerancja błędów chwilowych',
    relTypes: ['CALLS_API', 'ROUTES_TO', 'CONNECTS_TO', 'READS_FROM', 'WRITES_TO', 'READS_WRITES', 'REQUIRES'],
    defaultParams: { max_retries: 3, base_delay_ms: 200, jitter: true, idempotent_only: true },
    paramDefs: [
      { key: 'max_retries', label: 'Maks. prób', type: 'number', min: 1, max: 20 },
      { key: 'base_delay_ms', label: 'Bazowe opóźnienie', type: 'number', unit: 'ms', min: 10, max: 30000 },
      { key: 'jitter', label: 'Losowy jitter', type: 'boolean' },
      { key: 'idempotent_only', label: 'Tylko żądania idempotentne', type: 'boolean' },
    ],
  },
  {
    key: 'graceful_degradation',
    name: 'Graceful Degradation / Fallback',
    category: 'resilience',
    description:
      'Pozwala usłudze źródłowej działać w trybie ograniczonym (np. bez rekomendacji lub z lokalnym stanem), gdy cel przestanie odpowiadać.',
    impactTag: 'Awaria → Degradacja',
    relTypes: ['REQUIRES', 'OPTIONAL', 'CALLS_API', 'READS_FROM', 'READS_WRITES', 'AUTHENTICATES_VIA'],
    defaultParams: { retained_capacity_pct: 70, fallback_strategy: 'local_cache' },
    paramDefs: [
      { key: 'retained_capacity_pct', label: 'Zachowana funkcjonalność', type: 'number', unit: '%', min: 10, max: 95 },
      {
        key: 'fallback_strategy',
        label: 'Strategia awaryjna',
        type: 'select',
        options: [
          { value: 'local_cache', label: 'Lokalny cache / snapshot' },
          { value: 'readonly_mode', label: 'Tryb tylko do odczytu' },
          { value: 'skip_feature', label: 'Wyłączenie funkcji pobocznej' },
        ],
      },
    ],
  },
  {
    key: 'read_replica_fallback',
    name: 'Fallback na replikę / Cache',
    category: 'resilience',
    description:
      'Kieruje zapytania odczytowe na replikę zapasową lub warstwę cache w przypadku przeciążenia lub awarii węzła głównego.',
    impactTag: 'Awaria → Degradacja',
    relTypes: ['READS_FROM', 'READS_WRITES'],
    targetCategories: ['Database', 'Cache', 'Storage'],
    defaultParams: { allow_stale_read: true, max_lag_sec: 10 },
    paramDefs: [
      { key: 'allow_stale_read', label: 'Dopuszczalny lekko opóźniony odczyt', type: 'boolean' },
      { key: 'max_lag_sec', label: 'Maks. opóźnienie repliki', type: 'number', unit: 's', min: 0, max: 3600 },
    ],
  },
  {
    key: 'fencing_stonith',
    name: 'Fencing / STONITH (Anty-Split-Brain)',
    category: 'resilience',
    description:
      'Wymusza izolację lub wyłączenie odciętego węzła głównego podczas partycji sieciowej, zapobiegając rozjechaniu danych (split-brain).',
    impactTag: 'Ochrona przed Split-Brain',
    relTypes: ['REPLICATES_TO', 'FAILOVER_TO'],
    defaultParams: { quorum_required: true, fence_timeout_sec: 15 },
    paramDefs: [
      { key: 'quorum_required', label: 'Wymagaj kworum większości', type: 'boolean' },
      { key: 'fence_timeout_sec', label: 'Timeout odcięcia węzła', type: 'number', unit: 's', min: 3, max: 300 },
    ],
  },
  {
    key: 'healthcheck_promotion',
    name: 'Automatyczny Healthcheck + Promocja',
    category: 'resilience',
    description:
      'Monitoruje stan węzła głównego i automatycznie promuje replikę lub węzeł zapasowy po przekroczeniu progu nieudanych sprawdzeń.',
    impactTag: 'Szybsze RTO',
    relTypes: ['REPLICATES_TO', 'FAILOVER_TO', 'ROUTES_TO'],
    defaultParams: { interval_sec: 5, unhealthy_threshold: 3, auto_promote: true },
    paramDefs: [
      { key: 'interval_sec', label: 'Interwał sprawdzania', type: 'number', unit: 's', min: 1, max: 300 },
      { key: 'unhealthy_threshold', label: 'Liczba błędów do przełączenia', type: 'number', min: 1, max: 20 },
      { key: 'auto_promote', label: 'Automatyczna promocja', type: 'boolean' },
    ],
  },

  // --- SECURITY ---
  {
    key: 'mtls_enforcer',
    name: 'Wymuszenie mTLS (Certyfikaty obustronne)',
    category: 'security',
    description:
      'Wymaga wzajemnego uwierzytelniania certyfikatami X.509 między usługami. Silnie ogranicza ruch boczny atakującego po tym połączeniu.',
    impactTag: 'Blokuje ruch boczny (-40%)',
    relTypes: [
      'CALLS_API',
      'ROUTES_TO',
      'CONNECTS_TO',
      'READS_FROM',
      'WRITES_TO',
      'READS_WRITES',
      'REPLICATES_TO',
      'AUTHENTICATES_VIA',
      'MONITORED_BY',
      'REQUIRES',
    ],
    defaultParams: { tls_min: 'TLS1.3', cert_rotation_hours: 24, verify_san: true },
    paramDefs: [
      {
        key: 'tls_min',
        label: 'Minimalna wersja TLS',
        type: 'select',
        options: [
          { value: 'TLS1.3', label: 'TLS 1.3 (zalecane)' },
          { value: 'TLS1.2', label: 'TLS 1.2' },
        ],
      },
      { key: 'cert_rotation_hours', label: 'Rotacja certyfikatów', type: 'number', unit: 'h', min: 1, max: 8760 },
      { key: 'verify_san', label: 'Weryfikacja tożsamości (SPIFFE/SAN)', type: 'boolean' },
    ],
  },
  {
    key: 'jwt_validator',
    name: 'Weryfikacja JWT / OAuth2 Scopes',
    category: 'security',
    description:
      'Waliduje podpis tokenu, czas wygaśnięcia i wymagane uprawnienia (scopes) na każdym wywołaniu, ograniczając eskalację dostępu.',
    impactTag: 'Ogranicza ruch boczny (-22%)',
    relTypes: ['CALLS_API', 'ROUTES_TO', 'AUTHENTICATES_VIA', 'REQUIRES'],
    defaultParams: { check_audience: true, max_token_ttl_min: 15, required_scope: 'api:read' },
    paramDefs: [
      { key: 'check_audience', label: 'Weryfikuj aud/iss', type: 'boolean' },
      { key: 'max_token_ttl_min', label: 'Maks. czas życia tokenu', type: 'number', unit: 'min', min: 1, max: 1440 },
      { key: 'required_scope', label: 'Wymagany scope', type: 'string' },
    ],
  },
  {
    key: 'network_policy_egress',
    name: 'NetworkPolicy / Zero-Trust Allowlist',
    category: 'security',
    description:
      'Ogranicza ruch sieciowy wyłącznie do dozwolonego portu i tożsamości źródła (Default Deny), utrudniając skanowanie i ruch boczny.',
    impactTag: 'Ogranicza ruch boczny (-32%)',
    relTypes: [
      'CALLS_API',
      'CONNECTS_TO',
      'ROUTES_TO',
      'READS_FROM',
      'WRITES_TO',
      'READS_WRITES',
      'REQUIRES',
      'MONITORED_BY',
      'BACKED_UP_BY',
    ],
    defaultParams: { default_deny: true, restrict_cidr: true, log_drops: true },
    paramDefs: [
      { key: 'default_deny', label: 'Domyślna blokada (Default Deny)', type: 'boolean' },
      { key: 'restrict_cidr', label: 'Restrykcja po CIDR / Label', type: 'boolean' },
      { key: 'log_drops', label: 'Loguj odrzucone połączenia', type: 'boolean' },
    ],
  },
  {
    key: 'owasp_waf_filter',
    name: 'Filtr OWASP CRS / IPS',
    category: 'security',
    description:
      'Inspekcjonuje ruch HTTP/API pod kątem SQLi, XSS, RCE i anomalii protokołu w trybie blokowania lub samej detekcji.',
    impactTag: 'Ochrona L7 (-42% w block)',
    relTypes: ['PROTECTED_BY', 'ROUTES_TO', 'CALLS_API'],
    defaultParams: { mode: 'block', paranoia_level: 2, bot_challenge: true },
    paramDefs: [
      {
        key: 'mode',
        label: 'Tryb działania',
        type: 'select',
        options: [
          { value: 'block', label: 'Blokowanie (Prevention)' },
          { value: 'detect', label: 'Tylko logowanie (Detection)' },
        ],
      },
      { key: 'paranoia_level', label: 'Poziom restrykcyjności (1–4)', type: 'number', min: 1, max: 4 },
      { key: 'bot_challenge', label: 'Ochrona przed botami', type: 'boolean' },
    ],
  },
  {
    key: 'mfa_step_up',
    name: 'Wymuszenie MFA / Step-Up Auth',
    category: 'security',
    description:
      'Wymaga drugiego składnika (WebAuthn/TOTP) dla logowania oraz operacji wrażliwych, redukując ryzyko przejęcia konta.',
    impactTag: 'Ogranicza przejęcie (-34%)',
    relTypes: ['AUTHENTICATES_VIA', 'PROTECTED_BY', 'CALLS_API', 'ROUTES_TO'],
    defaultParams: { method: 'webauthn_fido2', step_up_admin: true, lockout_attempts: 5 },
    paramDefs: [
      {
        key: 'method',
        label: 'Metoda MFA',
        type: 'select',
        options: [
          { value: 'webauthn_fido2', label: 'FIDO2 / WebAuthn (odporne na phishing)' },
          { value: 'totp_app', label: 'Aplikacja TOTP' },
          { value: 'sms_email', label: 'SMS / E-mail (słabsze)' },
        ],
      },
      { key: 'step_up_admin', label: 'Dodatkowe potwierdzenie dla operacji admin', type: 'boolean' },
      { key: 'lockout_attempts', label: 'Blokada po liczbie prób', type: 'number', min: 2, max: 20 },
    ],
  },
  {
    key: 'worm_immutable',
    name: 'Niezmienność WORM / Object Lock',
    category: 'security',
    description:
      'Blokuje możliwość modyfikacji lub usunięcia zapisanych kopii zapasowych przez zadany okres – kluczowa obrona przed ransomware.',
    impactTag: 'Ochrona backupu przed ransomware',
    relTypes: ['BACKED_UP_BY'],
    defaultParams: { immutable_days: 30, air_gapped: true, verify_restore_weekly: true },
    paramDefs: [
      { key: 'immutable_days', label: 'Okres blokady WORM', type: 'number', unit: 'dni', min: 1, max: 3650 },
      { key: 'air_gapped', label: 'Kopia odseparowana (Air-Gap)', type: 'boolean' },
      { key: 'verify_restore_weekly', label: 'Cotygodniowy test odtwarzania', type: 'boolean' },
    ],
  },
  {
    key: 'container_isolation',
    name: 'Izolacja zasobów (cgroups + non-root)',
    category: 'ops',
    description:
      'Ogranicza kontener/proces na hoście przez read-only rootfs, brak uprawnień roota i limity CPU/RAM, utrudniając ucieczkę na hosta.',
    impactTag: 'Utrudnia Host Escape (-35%)',
    relTypes: ['HOSTED_ON', 'CONTAINS', 'PART_OF'],
    defaultParams: { non_root: true, read_only_fs: true, drop_capabilities: true },
    paramDefs: [
      { key: 'non_root', label: 'Wymuś użytkownika non-root', type: 'boolean' },
      { key: 'read_only_fs', label: 'System plików tylko do odczytu', type: 'boolean' },
      { key: 'drop_capabilities', label: 'Odbierz Linux Capabilities (ALL)', type: 'boolean' },
    ],
  },

  // --- TRAFFIC & PERFORMANCE ---
  {
    key: 'rate_limiter',
    name: 'Rate Limiting / Throttling',
    category: 'traffic',
    description:
      'Ogranicza maksymalną liczbę żądań na sekundę kierowanych przez to połączenie, chroniąc cel przed DDoS i wyczerpaniem zasobów.',
    impactTag: 'Ochrona przed przeciążeniem',
    relTypes: ['ROUTES_TO', 'CALLS_API', 'PROTECTED_BY', 'CONNECTS_TO'],
    defaultParams: { max_rps: 500, burst: 100, key_by: 'client_ip' },
    paramDefs: [
      { key: 'max_rps', label: 'Limit żądań', type: 'number', unit: 'req/s', min: 1, max: 1000000 },
      { key: 'burst', label: 'Bufor chwilowy (Burst)', type: 'number', min: 0, max: 100000 },
      {
        key: 'key_by',
        label: 'Klucz limitowania',
        type: 'select',
        options: [
          { value: 'client_ip', label: 'Adres IP klienta' },
          { value: 'api_token', label: 'Token API / Tenant' },
          { value: 'global', label: 'Globalny na trasę' },
        ],
      },
    ],
  },
  {
    key: 'response_cache',
    name: 'Cache odpowiedzi na połączeniu',
    category: 'traffic',
    description:
      'Buforuje powtarzalne odpowiedzi po stronie klienta lub proxy, obniżając opóźnienie i umożliwiając tryb awaryjny przy spadku celu.',
    impactTag: 'Niższa latencja + Fallback',
    relTypes: ['ROUTES_TO', 'CALLS_API', 'READS_FROM'],
    defaultParams: { ttl_sec: 120, stale_if_error: true },
    paramDefs: [
      { key: 'ttl_sec', label: 'Czas ważności (TTL)', type: 'number', unit: 's', min: 1, max: 86400 },
      { key: 'stale_if_error', label: 'Zwracaj nieświeży cache przy awarii celu', type: 'boolean' },
    ],
  },
  {
    key: 'connection_pooling',
    name: 'Connection Pooling',
    category: 'traffic',
    description:
      'Zarządza pulą otwartych połączeń do bazy lub usługi, zapobiegając wyczerpaniu limitu `max_connections` przy skokach ruchu.',
    impactTag: 'Stabilność bazy',
    relTypes: ['READS_FROM', 'WRITES_TO', 'READS_WRITES'],
    targetCategories: ['Database', 'Cache'],
    defaultParams: { pool_mode: 'transaction', max_pool_size: 25, idle_timeout_sec: 60 },
    paramDefs: [
      {
        key: 'pool_mode',
        label: 'Tryb puli',
        type: 'select',
        options: [
          { value: 'transaction', label: 'Transaction pooling' },
          { value: 'session', label: 'Session pooling' },
          { value: 'statement', label: 'Statement pooling' },
        ],
      },
      { key: 'max_pool_size', label: 'Maks. połączeń w puli', type: 'number', min: 1, max: 5000 },
      { key: 'idle_timeout_sec', label: 'Timeout bezczynności', type: 'number', unit: 's', min: 5, max: 3600 },
    ],
  },

  // --- DATA & MESSAGING ---
  {
    key: 'dlx_routing',
    name: 'Dead-Letter Routing (DLX / DLT)',
    category: 'data',
    description:
      'Przekierowuje nieprzetworzone lub odrzucone wiadomości do kolejki błędów (DLQ/DLT), zapobiegając blokowaniu konsumenta i utracie danych.',
    impactTag: 'Ochrona kolejki + Degradacja',
    relTypes: ['WRITES_TO', 'READS_FROM', 'READS_WRITES'],
    targetCategories: ['Messaging'],
    defaultParams: { max_deliveries: 5, dlq_name: 'orders.dlq', alert_on_dlq: true },
    paramDefs: [
      { key: 'max_deliveries', label: 'Maks. prób dostarczenia', type: 'number', min: 1, max: 50 },
      { key: 'dlq_name', label: 'Docelowa kolejka/topic DLQ', type: 'string' },
      { key: 'alert_on_dlq', label: 'Alertuj przy wpisie do DLQ', type: 'boolean' },
    ],
  },
  {
    key: 'publisher_confirms',
    name: 'Publisher Confirms / Transakcyjność',
    category: 'data',
    description:
      'Wymaga potwierdzenia zapisu wiadomości na dysku brokera (fsync/quorum), eliminując cichą utratę komunikatów przy restarcie.',
    impactTag: 'Gwarancja dostarczenia',
    relTypes: ['WRITES_TO', 'READS_WRITES'],
    targetCategories: ['Messaging'],
    defaultParams: { persistent_messages: true, ack_timeout_ms: 5000 },
    paramDefs: [
      { key: 'persistent_messages', label: 'Trwałe wiadomości (delivery_mode=2)', type: 'boolean' },
      { key: 'ack_timeout_ms', label: 'Timeout potwierdzenia ACK', type: 'number', unit: 'ms', min: 100, max: 60000 },
    ],
  },
  {
    key: 'schema_validator',
    name: 'Walidacja schematu / Filtr payloadu',
    category: 'data',
    description:
      'Weryfikuje strukturę żądań/zdarzeń (OpenAPI / Avro / JSON Schema) przed przekazaniem dalej, redukując błędy i ataki injection.',
    impactTag: 'Integralność danych (-12% ryzyka)',
    relTypes: ['CALLS_API', 'ROUTES_TO', 'WRITES_TO', 'READS_WRITES'],
    defaultParams: { strict_mode: true, max_payload_kb: 1024 },
    paramDefs: [
      { key: 'strict_mode', label: 'Odrzucaj nieznane pola', type: 'boolean' },
      { key: 'max_payload_kb', label: 'Maks. rozmiar payloadu', type: 'number', unit: 'KB', min: 1, max: 102400 },
    ],
  },
  {
    key: 'pii_masking',
    name: 'Maskowanie danych wrażliwych (PII / RODO)',
    category: 'data',
    description:
      'Anonimizuje lub usuwa dane osobowe (PESEL, e-mail, numery kart) przesyłane do logów, analityki lub środowisk podrzędnych.',
    impactTag: 'Ochrona RODO / PCI',
    relTypes: ['MONITORED_BY', 'WRITES_TO', 'READS_FROM', 'CALLS_API', 'BACKED_UP_BY'],
    defaultParams: { mask_emails: true, mask_tokens: true, mask_card_numbers: true },
    paramDefs: [
      { key: 'mask_emails', label: 'Maskuj adresy e-mail i PESEL', type: 'boolean' },
      { key: 'mask_tokens', label: 'Usuwaj nagłówki Authorization / klucze', type: 'boolean' },
      { key: 'mask_card_numbers', label: 'Maskuj numery kart (PAN)', type: 'boolean' },
    ],
  },
];

export function getCompatibleFunctions(
  relType: string,
  srcType?: ComponentTypeDef,
  tgtType?: ComponentTypeDef
): RelFuncTemplate[] {
  const srcCat = srcType?.category ?? '';
  const tgtCat = tgtType?.category ?? '';
  return RELATIONSHIP_FUNCTION_CATALOG.filter((fn) => {
    if (!fn.relTypes.includes(relType)) return false;
    if (fn.targetCategories && fn.targetCategories.length > 0 && tgtCat) {
      if (!fn.targetCategories.includes(tgtCat)) return false;
    }
    if (fn.matchCategories && fn.matchCategories.length > 0) {
      if (!fn.matchCategories.includes(srcCat) && !fn.matchCategories.includes(tgtCat)) {
        return false;
      }
    }
    return true;
  });
}

export function instantiateRelFunction(tpl: RelFuncTemplate): RelationshipFunctionItem {
  return {
    id: `fn-${Math.random().toString(36).slice(2, 8)}`,
    key: tpl.key,
    name: tpl.name,
    category: tpl.category,
    enabled: true,
    params: { ...tpl.defaultParams },
  };
}

/** Generate sensible default edge properties tailored to the relationship type & target component. */
export function suggestEdgeDefaults(
  relType: string,
  _srcNode?: ComponentNode,
  tgtNode?: ComponentNode,
  tgtType?: ComponentTypeDef
): Record<string, EdgePropValue> {
  const tk = tgtNode?.type_key ?? '';
  const tcat = tgtType?.category ?? '';

  if (relType === 'HOSTED_ON' || relType === 'CONTAINS' || relType === 'PART_OF') {
    return {
      isolation_level: tk === 'docker' || tk === 'kubernetes' ? 'container_cgroups' : 'vm_hypervisor',
      resource_limits_enforced: true,
      non_root_runtime: true,
    };
  }

  if (relType === 'BACKED_UP_BY') {
    return {
      protocol: 'HTTPS',
      port: 443,
      encryption_in_transit: 'tls_1_3',
      auth_mechanism: 'iam_role',
      backup_schedule: 'daily',
      retention_days: 30,
      immutable_worm: true,
      encrypted_backup: true,
      dependency_mode: 'async_buffered',
      failure_impact: 'degraded',
    };
  }

  if (relType === 'REPLICATES_TO' || relType === 'FAILOVER_TO') {
    const port =
      tk === 'postgresql' ? 5432 : tk === 'mysql' || tk === 'mariadb' ? 3306 : tk === 'redis' ? 6379 : tk === 'rabbitmq' ? 25672 : 443;
    return {
      protocol: tk === 'postgresql' ? 'PostgreSQL WAL' : tk === 'rabbitmq' ? 'Erlang Dist TLS' : 'TLS',
      port,
      encryption_in_transit: 'mtls',
      replication_mode: relType === 'REPLICATES_TO' ? 'semi_sync' : 'sync',
      rpo_seconds: 5,
      failover_mode: 'automatic',
      healthcheck_interval_sec: 5,
      fencing_enabled: true,
      dependency_mode: 'soft',
      failure_impact: 'degraded',
    };
  }

  if (relType === 'PROTECTED_BY') {
    return {
      protocol: 'HTTPS',
      port: 443,
      inspection_mode: 'block_prevention',
      ruleset_profile: 'owasp_crs_strict',
      tls_inspection: true,
      rate_limit_rps: 500,
      dependency_mode: 'hard',
      failure_impact: 'unavailable',
    };
  }

  if (relType === 'MONITORED_BY') {
    return {
      protocol: tk === 'prometheus' ? 'HTTP/Metrics' : 'HTTPS/OTLP',
      port: tk === 'prometheus' ? 9090 : tk === 'wazuh' ? 1514 : 4317,
      encryption_in_transit: 'tls_1_3',
      telemetry_type: tk === 'wazuh' || tk === 'splunk' || tk === 'siem' ? 'security_siem' : 'logs_metrics_traces',
      scrape_interval_sec: 15,
      pii_redaction: true,
      dependency_mode: 'soft',
      failure_impact: 'none',
    };
  }

  if (relType === 'AUTHENTICATES_VIA') {
    return {
      protocol: tk === 'active_directory' ? 'LDAPS/Kerberos' : 'OIDC/HTTPS',
      port: tk === 'active_directory' ? 636 : 443,
      encryption_in_transit: 'tls_1_3',
      auth_mechanism: tk === 'active_directory' ? 'kerberos' : 'jwt_oauth2',
      mfa_enforced: true,
      token_ttl_minutes: 15,
      fail_closed: true,
      dependency_mode: 'hard',
      failure_impact: 'unavailable',
    };
  }

  if (relType === 'READS_FROM' || relType === 'WRITES_TO' || relType === 'READS_WRITES') {
    if (tk === 'postgresql') {
      return {
        protocol: 'PostgreSQL',
        port: 5432,
        encryption_in_transit: 'tls_1_3',
        auth_mechanism: 'scram_sha256',
        access_scope: relType === 'READS_FROM' ? 'read_only' : 'read_write',
        connection_pool_size: 25,
        timeout_ms: 5000,
        dependency_mode: 'hard',
        failure_impact: 'unavailable',
      };
    }
    if (tk === 'mysql' || tk === 'mariadb') {
      return {
        protocol: 'MySQL/TLS',
        port: 3306,
        encryption_in_transit: 'tls_1_3',
        auth_mechanism: 'scram_sha256',
        access_scope: relType === 'READS_FROM' ? 'read_only' : 'read_write',
        connection_pool_size: 25,
        timeout_ms: 5000,
        dependency_mode: 'hard',
      };
    }
    if (tk === 'rabbitmq' || tk === 'queue_basic') {
      return {
        protocol: 'AMQPS',
        port: 5671,
        encryption_in_transit: 'tls_1_3',
        auth_mechanism: 'scram_sha256',
        delivery_guarantee: 'at_least_once',
        timeout_ms: 5000,
        dependency_mode: 'async_buffered',
        failure_impact: 'degraded',
      };
    }
    if (tk === 'kafka') {
      return {
        protocol: 'Kafka/SASL_SSL',
        port: 9093,
        encryption_in_transit: 'mtls',
        auth_mechanism: 'scram_sha256',
        delivery_guarantee: 'at_least_once',
        dependency_mode: 'async_buffered',
        failure_impact: 'degraded',
      };
    }
    if (tk === 'redis' || tcat === 'Cache') {
      return {
        protocol: 'RESP3/TLS',
        port: 6379,
        encryption_in_transit: 'tls_1_3',
        auth_mechanism: 'api_key',
        timeout_ms: 500,
        dependency_mode: 'soft',
        failure_impact: 'degraded',
      };
    }
    return {
      protocol: 'HTTPS',
      port: 443,
      encryption_in_transit: 'tls_1_3',
      access_scope: relType === 'READS_FROM' ? 'read_only' : 'read_write',
      timeout_ms: 5000,
      dependency_mode: 'hard',
    };
  }

  // CALLS_API / ROUTES_TO / CONNECTS_TO / REQUIRES / OPTIONAL
  return {
    protocol: 'HTTPS',
    port: 443,
    encryption_in_transit: 'tls_1_3',
    auth_mechanism: 'jwt_oauth2',
    timeout_ms: 3000,
    retry_count: 2,
    load_balancing: relType === 'ROUTES_TO' ? 'round_robin' : 'none',
    dependency_mode: relType === 'OPTIONAL' ? 'soft' : 'hard',
    failure_impact: relType === 'OPTIONAL' ? 'degraded' : 'unavailable',
  };
}
