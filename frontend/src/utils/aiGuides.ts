import type { AiUiContextKey, ComponentNode } from '../types/infratwin';
import { inferBlueprintPreset } from './blueprints';

export interface AiContextGuide {
  title: string;
  badge: string;
  summary: string;
  tip: string;
  quickPrompts: { label: string; prompt: string }[];
}

export function getAiContextGuide(
  ctx: AiUiContextKey,
  selectedComponent: ComponentNode | null,
  selectedCategory?: string,
  activeGroup?: string
): AiContextGuide {
  if (ctx === 'bp_logical') {
    const compName = selectedComponent?.name ?? 'wybranego komponentu';
    const preset = selectedComponent
      ? inferBlueprintPreset(selectedComponent.type_key, selectedCategory ?? 'Custom')
      : 'generic';
    const grpLabel = activeGroup ? ` (grupa: ${activeGroup})` : '';

    const presetPrompts: Record<string, { desc: string; prompts: { label: string; prompt: string }[] }> = {
      rabbitmq: {
        desc: 'Modelujesz tu wewnętrzny przepływ wiadomości w RabbitMQ: vhosty, exchange’e (topic/direct/fanout), kolejki (quorum/classic), kolejki błędów DLQ oraz klucze routingu (bindingi).',
        prompts: [
          {
            label: '+ Exchange + Kolejka + DLQ',
            prompt: 'Dodaj exchange orders.events typu topic, kolejkę orders.q (quorum) z DLQ i połącz kluczem order.#',
          },
          {
            label: '+ Nowy vhost /payments',
            prompt: 'Dodaj vhost /payments z exchange pay.ex typu direct i kolejką pay.q',
          },
          {
            label: '+ Channel Pool (prefetch)',
            prompt: 'Dodaj channel pool channel.pool.prod',
          },
        ],
      },
      kafka: {
        desc: 'Modelujesz tu topici Kafki (partycje, współczynnik replikacji), grupy konsumentów oraz Dead-Letter Topici (DLT) wraz z ich połączeniami.',
        prompts: [
          {
            label: '+ Topic + Consumer Group + DLT',
            prompt: 'Dodaj topic orders.v1 z 6 partycjami, consumer group billing-cg i DLT orders.dlt',
          },
          {
            label: '+ Topic audit.events',
            prompt: 'Dodaj topic audit.events z 3 partycjami',
          },
        ],
      },
      database: {
        desc: 'Modelujesz tu wewnętrzne bazy/schematy, role i uprawnienia użytkowników (np. RO/RW, superuser) oraz pule połączeń (np. PgBouncer).',
        prompts: [
          {
            label: '+ Schemat + Rola RO + Pooler',
            prompt: 'Dodaj schemat orders_schema, rolę tylko do odczytu analytics_ro i pooler pgbouncer.pool',
          },
          {
            label: '+ Rola aplikacyjna RW',
            prompt: 'Dodaj rolę app_orders_rw dla schematu core_prod',
          },
        ],
      },
      web_proxy: {
        desc: 'Modelujesz tu listenery HTTPS, reguły WAF/ACL oraz trasy (routing/upstreamy) kierujące ruch do usług w głównym grafie.',
        prompts: [
          {
            label: '+ Listener + Trasa /api + WAF',
            prompt: 'Dodaj regułę WAF OWASP CRS, listener https://api.firma.pl:443 i trasę /api/v1/*',
          },
          {
            label: '+ Trasa /admin',
            prompt: 'Dodaj trasę /admin/metrics',
          },
        ],
      },
      firewall: {
        desc: 'Modelujesz tu strefy sieciowe (WAN/DMZ/LAN), reguły filtrujące ACL/IPS oraz tunele VPN (IPSec / WireGuard).',
        prompts: [
          {
            label: '+ Strefa DMZ + Reguła HTTPS',
            prompt: 'Dodaj strefę ZONE_DMZ, regułę ALLOW HTTPS 443 i tunel VPN WireGuard',
          },
          {
            label: '+ Reguła blokująca DB',
            prompt: 'Dodaj regułę deny BLOCK_DB_FROM_DMZ',
          },
        ],
      },
      cache: {
        desc: 'Modelujesz tu przestrzenie kluczy (keyspace), polityki eksmisji/TTL, strumienie Pub/Sub oraz role ACL w pamięci podręcznej.',
        prompts: [
          {
            label: '+ Keyspace sesji + ACL',
            prompt: 'Dodaj rolę ACL acl:web_app i keyspace db0:sessions:*',
          },
          {
            label: '+ Stream zdarzeń',
            prompt: 'Dodaj stream stream:notifications',
          },
        ],
      },
      iam: {
        desc: 'Modelujesz tu domeny/realmy tożsamości, klientów OIDC/SAML lub silniki sekretów oraz role i grupy dostępu.',
        prompts: [
          {
            label: '+ Realm + Klient OIDC + Rola',
            prompt: 'Dodaj realm corp-prod, klienta OIDC portal-app i rolę app_operator',
          },
        ],
      },
      storage: {
        desc: 'Modelujesz tu buckety/wolumeny (z wersjonowaniem i blokadą WORM przeciw ransomware) oraz harmonogramy backupów 3-2-1.',
        prompts: [
          {
            label: '+ Bucket WORM + Harmonogram 3-2-1',
            prompt: 'Dodaj bucket s3://prod-immutable i harmonogram backupu job:nightly-3-2-1',
          },
        ],
      },
      observability: {
        desc: 'Modelujesz tu potoki zbierania logów/metryk (pipeline), indeksy z retencją oraz reguły korelacji i alertów.',
        prompts: [
          {
            label: '+ Pipeline + Indeks + Alert',
            prompt: 'Dodaj pipeline ingest:security-logs, indeks logs-prod-90d i alert brute-force-siem',
          },
        ],
      },
      devops: {
        desc: 'Modelujesz tu repozytoria kodu/obrazów, potoki CI/CD oraz tokeny wdrożeniowe z ograniczonymi uprawnieniami.',
        prompts: [
          {
            label: '+ Repo + Pipeline + Token',
            prompt: 'Dodaj repo core-platform, pipeline deploy-prod i token ci-readonly',
          },
        ],
      },
      platform: {
        desc: 'Modelujesz tu workloady/deploymenty oraz polityki sieciowe (NetworkPolicy) i reguły RBAC izolujące kontenery lub maszyny.',
        prompts: [
          {
            label: '+ Workload + NetworkPolicy',
            prompt: 'Dodaj workload prod-api i NetworkPolicy deny-all-ingress',
          },
        ],
      },
      application: {
        desc: 'Modelujesz tu kluczowe endpointy API (z autoryzacją i rate-limitingiem) oraz wewnętrzne workery i moduły domenowe.',
        prompts: [
          {
            label: '+ Endpoint + Worker',
            prompt: 'Dodaj endpoint POST /api/orders i worker OrderProcessor',
          },
        ],
      },
    };

    const spec = presetPrompts[preset] ?? {
      desc: 'W tej zakładce tworzysz wewnętrzne obiekty logiczne i połączenia między nimi - dokładnie tak, jak dane lub ruch przepływają wewnątrz tego komponentu.',
      prompts: [
        {
          label: '+ Moduł + Polityka dostępu',
          prompt: 'Dodaj moduł główny i politykę dostępu',
        },
      ],
    };

    return {
      title: `Obiekty logiczne: ${compName}${grpLabel}`,
      badge: 'Tworzenie obiektów logicznych AI',
      summary: spec.desc,
      tip: 'Napisz po polsku co utworzyć (np. nazwy kolejek, schematów, tras lub vhostów) albo kliknij gotowy przycisk poniżej - nowe obiekty i połączenia pojawią się od razu na tym grafie.',
      quickPrompts: spec.prompts,
    };
  }

  switch (ctx) {
    case 'bp_stack':
      return {
        title: `Stos technologiczny${selectedComponent ? `: ${selectedComponent.name}` : ''}`,
        badge: 'Podkomponenty i runtime',
        summary:
          'Tutaj zarządzasz silnikami, maszynami wirtualnymi, bazami metadanych i pluginami działającymi wewnątrz komponentu (np. Erlang/OTP, Mnesia/Khepri, OpenSSL, Management UI). Każdy podkomponent ma własną wersję i podatności CVE.',
        tip: 'Możesz np. przełączyć RabbitMQ z Mnesii na Khepri (eliminuje split-brain) lub sprawdzić, czy starsza wersja Erlanga/OpenSSL nie wprowadza krytycznych CVE.',
        quickPrompts: [
          { label: 'Zmigruj Mnesia → Khepri', prompt: 'Zmigruj RabbitMQ na Khepri' },
          { label: 'Utwardź komponenty', prompt: 'Utwardź całą infrastrukturę' },
        ],
      };

    case 'bp_misconfigs':
      return {
        title: `Błędy konfiguracyjne${selectedComponent ? `: ${selectedComponent.name}` : ''}`,
        badge: 'Katalog CIS / OWASP',
        summary:
          'Lista realnych błędów konfiguracyjnych pochodzących z dokumentacji producentów oraz benchmarków CIS/OWASP (np. domyślne konto guest/guest w RabbitMQ, otwarty Docker socket, brak hasła w Redis).',
        tip: 'Zaznacz błędy występujące w badanym środowisku - natychmiast zwiększą one ryzyko i otworzą nowe wektory w Symulacji ataków.',
        quickPrompts: [
          { label: '+ Włącz błąd guest/guest', prompt: 'Włącz błąd guest/guest w RabbitMQ' },
          { label: 'Usuń wszystkie błędy (Hardening)', prompt: 'Utwardź całą infrastrukturę' },
        ],
      };

    case 'bp_iac':
      return {
        title: `IaC (Kod) komponentu${selectedComponent ? `: ${selectedComponent.name}` : ''}`,
        badge: 'Eksport i import konfiguracji',
        summary:
          'Generuje gotowy kod infrastruktury (Docker Compose, Kubernetes, Terraform lub natywny plik konfiguracyjny np. definitions.json dla RabbitMQ) albo pozwala wkleić istniejący plik i zaimportować jego ustawienia.',
        tip: 'Zmiany w Obiektach logicznych i Stosie wykonawczym od razu aktualizują generowany kod IaC.',
        quickPrompts: [
          { label: '+ Dodaj repliki HA (2 szt.)', prompt: 'Ustaw 2 repliki HA i 16 GB RAM' },
        ],
      };

    case 'bp_sync':
      return {
        title: `Synchronizacja z systemem${selectedComponent ? `: ${selectedComponent.name}` : ''}`,
        badge: 'Import nieinwazyjny',
        summary:
          'Pozwala pobrać realne dane z działającego środowiska (Ansible facts, API RabbitMQ, Kubernetes, Proxmox, Docker lub dowolne REST API) bez nadpisywania już uzupełnionych pól.',
        tip: 'Po pobraniu otworzy się checklista różnic - sam decydujesz, które wykryte zmiany dodać do modelu, a istniejące ustawienia pozostają bezpieczne.',
        quickPrompts: [
          { label: 'Ustaw dane RODO', prompt: 'Ustaw 50000 rekordów RODO i włącz szyfrowanie' },
        ],
      };

    case 'vulnerabilities':
      return {
        title: 'Baza podatności (CVE / KEV)',
        badge: 'Skaner bezpieczeństwa',
        summary:
          'Automatycznie dopasowuje znane podatności CVE (NVD, OSV, CISA KEV) oraz błędy konfiguracyjne do wersji Twoich komponentów i ich podkomponentów ze Stosu wykonawczego.',
        tip: 'Kliknij „Uruchom symulację ataku” przy konkretnej podatności CVE, aby zobaczyć czy atakujący przejdzie dalej po grafie. Możesz też poprosić mnie o aktualizację wersji lub utwardzenie środowiska.',
        quickPrompts: [
          { label: 'Utwardź całą infrastrukturę', prompt: 'Utwardź całą infrastrukturę' },
          { label: '+ Dodaj WAF przed usługami', prompt: 'Dodaj WAF i podepnij do Nginx' },
        ],
      };

    case 'security_center':
      return {
        title: 'Security Center - Threat Modeling (STRIDE)',
        badge: 'Analiza zagrożeń, diagramy i raporty',
        summary:
          'Deterministyczny silnik Threat Modeling ocenia komponenty główne (C001), zasoby wewnętrzne blueprintów (C001.1), relacje, przepływy danych i granice zaufania (TB01). Brakujące dane konfiguracyjne są rygorystycznie oznaczane jako „Wymaga weryfikacji” zamiast automatycznego założenia braku zabezpieczenia.',
        tip: 'Możesz przełączać 5 widoków numerowanych diagramów (Threat Map, Risk Heatmap, DFD, Attack Path, Security Controls Map) bez modyfikowania modelu, porównywać rewizje oraz testować wpływ wdrożenia zabezpieczeń w symulatorze What-If.',
        quickPrompts: [
          { label: 'Utwardź całą infrastrukturę', prompt: 'Utwardź całą infrastrukturę' },
          { label: '+ Dodaj WAF przed usługami', prompt: 'Dodaj WAF i podepnij do Nginx' },
          { label: '+ Dodaj SIEM (Wazuh)', prompt: 'Dodaj Wazuh i podepnij do FastAPI' },
        ],
      };

    case 'manuals':
      return {
        title: 'Baza manuali i dokumentacji',
        badge: 'Globalny katalog linków i AI',
        summary:
          'Zarządzasz tutaj globalnymi linkami do dokumentacji wszystkich komponentów i błędów konfiguracyjnych. Możesz weryfikować dostępność HTTP (404), podpinać firmowe wiki lub masowo aktualizować linki oficjalną dokumentacją z pomocą AI.',
        tip: 'Zmiana linku w Bazie manuali od razu obowiązuje we wszystkich projektach i modelach (o ile na pojedynczym komponencie nie nadpisano go ręcznie).',
        quickPrompts: [
          { label: '+ Stos web (WAF+Nginx+API+PG)', prompt: 'Dodaj WAF + Nginx + FastAPI + PostgreSQL 17.4' },
        ],
      };

    case 'misconfigurations':
      return {
        title: 'Baza błędów konfiguracyjnych (CIS / OWASP)',
        badge: 'Katalog błędów i hardeningu',
        summary:
          'Centralna baza błędów konfiguracyjnych dla wszystkich komponentów (np. guest/guest w RabbitMQ, brak hasła w Redis, pg_hba trust). Możesz je przeglądać, dodawać własne reguły, edytować linki do manuali (także z moją pomocą) oraz włączać lub wyłączać bezpośrednio w bieżącym modelu.',
        tip: 'Każdy własny błąd dodany tutaj automatycznie pojawia się w zakładce „Błędy konfig.” komponentów i wpływa na Symulację ataków.',
        quickPrompts: [
          { label: 'Utwardź całą infrastrukturę', prompt: 'Utwardź całą infrastrukturę' },
          { label: '+ Włącz błąd guest/guest w RabbitMQ', prompt: 'Włącz błąd guest/guest w RabbitMQ' },
        ],
      };

    case 'attack':
      return {
        title: 'Symulacja ataków cybernetycznych',
        badge: 'Ścieżki ataku i straty',
        summary:
          'Symuluje realne scenariusze (ransomware, wyciek danych APT, atak oportunistyczny, insider) startując z wybranych punktów wejścia i licząc ścieżkę propagacji, wyciek rekordów oraz szacowane kary RODO/NIS2/DORA.',
        tip: 'Zwróć uwagę na ikony „?” przy czasie wykrycia i przestoju - tłumaczą wpływ parametrów na pewność estymacji. Możesz poprosić mnie o dodanie WAF, MFA lub usunięcie błędów konfiguracyjnych, a potem porównać wynik!',
        quickPrompts: [
          { label: 'Utwardź infrastrukturę (TLS + MFA)', prompt: 'Utwardź całą infrastrukturę' },
          { label: '+ Dodaj SIEM (Wazuh)', prompt: 'Dodaj Wazuh i podepnij do FastAPI' },
          { label: '+ Dodaj backup Veeam', prompt: 'Dodaj backup Veeam dla baz danych' },
        ],
      };

    case 'failure':
      return {
        title: 'Symulacja uszkodzeń i awarii',
        badge: 'Odporność HA / DR i koszty',
        summary:
          'Sprawdza jak awaria pojedynczego komponentu, partycja sieciowa (np. split-brain Mnesii) lub utrata dysku wpływa kaskadowo na resztę usług oraz ile kosztuje godzina, dzień lub miesiąc przestoju.',
        tip: 'Możesz osobno testować czy zadziałały mechanizmy HA, Failover i repliki. Jeśli widzisz pojedyncze punkty awarii (SPOF), poproś mnie poniżej o dodanie replik lub kopii zapasowej.',
        quickPrompts: [
          { label: '+ Dodaj repliki HA baz/kolejek', prompt: 'Dodaj repliki HA dla baz danych' },
          { label: '+ Dodaj backup Veeam', prompt: 'Dodaj backup Veeam dla baz danych' },
        ],
      };

    case 'templates':
      return {
        title: 'Szablony architektur',
        badge: 'Gotowe punkty startowe',
        summary:
          'Zawiera gotowe, przetestowane architektury referencyjne (np. e-commerce, klaster mikroserwisów, środowisko bankowe). Świetne na start, a potem możesz je dowolnie rozbudowywać w edytorze lub ze mną.',
        tip: 'Po wczytaniu szablonu możesz od razu napisać np. „Dodaj RabbitMQ 3.13 i podepnij do API” albo „Zmień RAM w PostgreSQL na 32 GB”.',
        quickPrompts: [
          { label: '+ Stos web od zera', prompt: 'Dodaj WAF + Nginx + FastAPI + PostgreSQL 17.4' },
        ],
      };

    case 'iac':
      return {
        title: 'Globalny Import / Eksport IaC',
        badge: 'Docker Compose · K8s · Terraform',
        summary:
          'Pozwala wkleić plik `docker-compose.yml` (razem z sieciami, wolumenami i zmiennymi środowiskowymi), manifesty Kubernetes YAML lub kod Terraform HCL, aby automatycznie zbudować graf - albo wyeksportować cały model do kodu.',
        tip: 'Podczas importu możesz wybrać „Dołącz do bieżącego modelu”, aby bezpiecznie dodać usługi obok istniejącego grafu.',
        quickPrompts: [
          { label: '+ Stos web (WAF+Nginx+API+PG)', prompt: 'Dodaj WAF + Nginx + FastAPI + PostgreSQL 17.4' },
        ],
      };

    case 'analysis':
      return {
        title: 'Analiza zasobów, kosztów i SPOF',
        badge: 'Audyt architektury',
        summary:
          'Zlicza zużycie vCPU, RAM i dysku na hostach, prognozuje wzrost danych w czasie, szacuje miesięczne koszty (OPEX) oraz wykrywa pojedyncze punkty awarii (SPOF) i problemy kompatybilności.',
        tip: 'Jeśli analiza wykaże SPOF lub brak zasobów, napisz do mnie np. „Dodaj replikę HA” albo „Zwiększ pamięć w PostgreSQL na 32 GB RAM”.',
        quickPrompts: [
          { label: '+ Dodaj repliki HA', prompt: 'Dodaj repliki HA dla baz danych' },
          { label: '+ Zwiększ RAM (32 GB / 8 vCPU)', prompt: 'Zmień pamięć na 32 GB RAM i 8 vCPU' },
        ],
      };

    case 'diff':
      return {
        title: 'Porównywarka wariantów i snapshotów',
        badge: 'Analiza zmian (Diff)',
        summary:
          'Pokazuje dokładnie, jakie komponenty, relacje i parametry zmieniły się między zapisanymi snapshotami lub dwoma wariantami modelu (np. Baseline vs wariant po utwardzeniu).',
        tip: 'Przed większą przebudową z AI warto zapisać snapshot w panelu właściwości po prawej, aby później móc łatwo porównać różnice.',
        quickPrompts: [
          { label: 'Utwardź całą infrastrukturę', prompt: 'Utwardź całą infrastrukturę' },
        ],
      };

    case 'neo4j':
      return {
        title: 'Zależności modelu',
        badge: 'Zależności grafowe',
        summary:
          'Pokazuje graf zależności zapisanej rewizji i pozwala sprawdzić, na które usługi może wpłynąć awaria wybranego zasobu.',
        tip: 'Zapisz zmiany w modelu, aby odświeżyć graf zależności.',
        quickPrompts: [
          { label: '+ Dodaj backup Veeam', prompt: 'Dodaj backup Veeam dla baz danych' },
        ],
      };

    case 'group_by_host':
      return {
        title: 'Grupowanie wizualne po hostach',
        badge: 'Widok fizyczny / wirtualny',
        summary:
          'Zagnieżdża komponenty wewnątrz maszyn wirtualnych lub serwerów fizycznych, na których działają (na podstawie relacji HOSTED_ON). Ułatwia ocenę obciążenia konkretnych serwerów.',
        tip: 'Połącz komponenty relacją HOSTED_ON z serwerem lub VM, aby pojawiły się wewnątrz jego kontenera na grafie.',
        quickPrompts: [
          { label: '+ Dodaj serwer i bazę', prompt: 'Dodaj PostgreSQL 17.4 i podepnij do FastAPI' },
        ],
      };

    case 'events':
      return {
        title: 'Event Explorer - logi techniczne, bezpieczenstwa i audytu',
        badge: 'Obserwowalnosc i audyt (LOG-03)',
        summary:
          'Umozliwia filtrowanie logow technicznych, zdarzen bezpieczenstwa oraz niezmiennego dziennika audytu SHA-256, sledzenie osi czasu po correlation_id i bezpieczny eksport JSON/CSV z zachowaniem zakresu RBAC.',
        tip: 'Wklej pelny event_id lub correlation_id w pole wyszukiwania albo kliknij znacznik korelacji, aby zobaczyc pelna sciezke od zadania API przez worker po zapis audytowy.',
        quickPrompts: [
          { label: 'Utwardz cala infrastrukture', prompt: 'Utwardź całą infrastrukturę' },
        ],
      };

    case 'editor':
    default:
      return {
        title: selectedComponent
          ? `Edytor: zaznaczono „${selectedComponent.name}”`
          : 'Edytor modelu infrastruktury',
        badge: 'Główne płótno',
        summary: selectedComponent
          ? `Masz zaznaczony komponent ${selectedComponent.name} (${selectedComponent.type_key}). Możesz go teraz edytować poleceniem w czacie bez wpisywania nazwy, albo kliknąć „Obiekty logiczne” / „Stos technologiczny”, aby zajrzeć do jego wnętrza.`
          : 'Tutaj budujesz cyfrowego bliźniaka swojej infrastruktury: dodajesz komponenty, łączysz je relacjami (np. ROUTES_TO, READS_WRITES, PROTECTED_BY) i konfigurujesz ich parametry.',
        tip: selectedComponent
          ? 'Spróbuj np. „Zmień pamięć na 32 GB RAM i 8 vCPU” albo otwórz na tym komponencie „Obiekty logiczne”, aby stworzyć kolejki, schematy lub trasy.'
          : 'Opisz poniżej co mam zbudować (np. „Dodaj WAF + Nginx + FastAPI + PostgreSQL 17.4”) albo kliknij dowolną zakładkę - automatycznie wyjaśnię, jak działa.',
        quickPrompts: selectedComponent
          ? [
              { label: 'Zmień RAM na 32 GB / 8 vCPU', prompt: 'Zmień pamięć na 32 GB RAM i 8 vCPU' },
              { label: 'Ustaw 100 tys. rekordów RODO', prompt: 'Ustaw 100000 rekordów RODO i włącz szyfrowanie' },
              { label: '+ Podepnij RabbitMQ 3.13', prompt: `Dodaj RabbitMQ 3.13 i podepnij do ${selectedComponent.name}` },
              { label: 'Utwardź całą infrastrukturę', prompt: 'Utwardź całą infrastrukturę' },
            ]
          : [
              { label: '+ Stos web (WAF+Nginx+API+PG)', prompt: 'Dodaj WAF + Nginx + FastAPI + PostgreSQL 17.4' },
              { label: '+ RabbitMQ 3.13 do API', prompt: 'Dodaj RabbitMQ 3.13 i podepnij do FastAPI' },
              { label: '+ Backup Veeam', prompt: 'Dodaj backup Veeam dla baz danych' },
              { label: 'Utwardź infrastrukturę', prompt: 'Utwardź całą infrastrukturę' },
            ],
      };
  }
}
