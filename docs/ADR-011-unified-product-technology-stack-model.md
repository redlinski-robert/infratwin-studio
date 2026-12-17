# ADR-011: Zunifikowany model produktów, stosów technologicznych i hierarchicznych Blueprintów

Status: Zaakceptowany i wdrożony (branch `feature/unified-product-stack-model`)
Data: 2026-12-10
Powiązane decyzje: ADR-002 (nadrzędność PostgreSQL), ADR-003 (model deklaratywny), ADR-004 (relacje kierunkowe), ADR-006 (wspólny model domenowy semantyki bezpieczeństwa i symulacji), ADR-007 (niezależność widoku i warstw), ADR-010 (rozdzielenie modelu infrastruktury od modelu wdrożenia i deterministyczny silnik IaC).

## Kontekst i zdiagnozowane problemy

W dotychczasowej implementacji InfraTwin Studio zidentyfikowano pięć strukturalnych problemów utrudniających spójne, wielopoziomowe modelowanie heterogenicznej infrastruktury IT:

1. **Redundantne źródło prawdy na frontendzie i błędne klasyfikacje kontekstowe**: plik `frontend/src/utils/blueprints.ts` zawierał hardcoded katalog `RUNTIME_SUBCOMPONENT_CATALOG` oraz funkcję `buildDefaultRuntimeStack()`, która wyznaczała domyślny stos wyłącznie na podstawie presetów kategorii (`inferBlueprintPreset()`). Ponieważ kategorie `Platform`, `Compute` i `Operating system` trafiały wspólnie do presetu `platform`, każdy system operacyjny inny niż Docker/Kubernetes — w tym **Windows Server**, **VMware ESXi**, **Ubuntu** i **Debian** — otrzymywał błędny stos `KVM / QEMU / Hypervisor Kernel 8.2 (up_to_date)` oraz `OpenSSL 3.0.15 (up_to_date)`.
2. **Fabrykowanie niezweryfikowanych wersji i stanu aktualizacji**: domyślne generatory stosów na frontendzie i w importerze Docker Compose przypisywały twarde numery wersji i status `patch_level: "up_to_date"` bez żadnych danych potwierdzających, co fałszowało analizę podatności (CVE) i naruszało zasadę trójwartościowej oceny niepewności z ADR-006 (`INDETERMINATE`).
3. **Brak rozróżnienia między osadzoną technologią a referencją do współdzielonego komponentu**: model `RuntimeStackItem` reprezentował wyłącznie osadzone wpisy lokalne i wspierał jedynie 6 ról (`runtime`, `metadata_db`, `crypto`, `plugin`, `extension`, `library`). Brakowało możliwości wskazania istniejącej instancji komponentu w grafie (np. 10 aplikacji działających na jednym Windows Server), co prowadziło do duplikacji instancji lub rozproszenia modelu zależności.
4. **Mieszanie klasyfikacji produktu z kontekstem wdrożeniowym**: `windows_server` i `linux_server` były traktowane w wymiarach jako `_BARE_METAL_KEYS`, a role opcjonalne systemu (np. `Hyper-V` lub `AD DS` na Windows Server) nie mogły deklaratywnie rozszerzać możliwości produktu ani jego dozwolonej hierarchii Blueprintu.
5. **Ryzyko podwójnego liczenia pojemności i niepełna semantyka relacji**: w wielopoziomowych hierarchiach zagnieżdżonych przez `parent_id` (np. `Physical Server -> Proxmox VE -> VM -> OS`) agregacja pojemności bazowała wyłącznie na krawędziach `HOSTED_ON`, co groziło wielokrotnym zliczaniem zasobów hosta i hypervisora. Brakowało też kanonicznych typów relacji takich jak `BASED_ON`, `USES`, `PROVIDES`, `PUBLISHES_TO`, `CONSUMES_FROM`.

## Decyzja

Rozszerzamy istniejący model domenowy, rejestr komponentów, edytor Blueprintów i silniki analityczno-symulacyjne bez wprowadzania równoległych encji bazodanowych, równoległych rejestrów ani zbędnych migracji schematu PostgreSQL.

### 1. Rozdzielenie odpowiedzialności pojęć

| Pojęcie | Realizacja w InfraTwin Studio | Odpowiedzialność |
|---|---|---|
| **Product** | `ComponentType` + profil w `backend/registry/technology_catalog.yaml` | Niezależna od kontekstu definicja technologii w katalogu (kategoria, schemat, `technology_profile`, `iac_profile`, `hierarchy_rules`). |
| **Component** | `Component` (`Node`, trwałe `component_uid`) | Konkretna, niepowtarzalna instancja technologii lub zasobu w wariancie modelu (`digital_twins`). |
| **Technology Stack** | `Component.properties["runtime_stack"]` | Deklaratywny wykaz technologii osadzonych oraz referencji do istniejących komponentów wraz z rolą, relacją, pochodzeniem i stanem weryfikacji. |
| **Blueprint** | `HierarchicalBlueprintWorkspace` + `ComponentBlueprintModal` | Wewnętrzna topologia, struktura zagnieżdżonych zasobów i konfiguracja pojedynczego komponentu *(nie jest szablonem całego projektu — do tego służy `Template`)*. |
| **Resource** | `Component` z `ComponentType.presentation_scope == "blueprint_only"` | Wewnętrzny zasób zarządzany przez produkt (np. vhost/queue/stream RabbitMQ, domena/OU/GPO AD, datastore/vSwitch ESXi, kontener/sieć Docker, usługa/wolumin OS). |
| **Template** | `backend/templates/*.json` (i szablony `templates`) | Wielokrotnego użytku szablon topologii całego projektu (komponentów, konfiguracji i relacji). |
| **Relationship** | `Relationship` (`Edge`) + `RelationshipContract` | Semantyczna, kierunkowa relacja między komponentami (`CONTAINS`, `HOSTED_ON`, `REQUIRES`, `BASED_ON`, `USES`, `PROVIDES`, `PUBLISHES_TO`, `CONSUMES_FROM`, `ROUTES_TO`, z zachowaniem aliasów legacy `HOSTS`/`RUNS_ON`/`MANAGES`). |
| **Capability** | `ComponentContract.offered_capabilities` + `technology_profile.capabilities` + `optional_roles[].capabilities` | Funkcjonalność udostępniana przez produkt i rozszerzana przez aktywne role. |
| **Deployment Profile** | `deployment_mode`, `deployment_spec`, `iac_profile` (ADR-010) | Sposób i ograniczenia wdrożenia, rozdzielone od tożsamości produktu. |

### 2. Niezależność kategorii produktu od kontekstu

Kategoria produktu w katalogu opisuje wyłącznie jego naturę technologiczną:
- `windows_server`, `ubuntu`, `debian`, `almalinux` zachowują kategorię `Operating system` niezależnie od tego, czy działają bezpośrednio na serwerze fizycznym, jako system gościa VM, jako host roli Hyper-V czy jako cel referencji aplikacji.
- Jedna definicja katalogowa produktu obsługuje wszystkie konteksty poprzez relacje, hierarchię `parent_id`, aktywne role (`enabled_roles`) oraz profil wdrożeniowy (`deployment_mode`).
- W `backend/app/domain/dimensions.py` rozdzielono `_OS_KEYS` (`operating_system`, `is_execution_platform=True`) od `_BARE_METAL_KEYS` oraz dodano `vmware_workstation` i `hyperv` do klasyfikacji wirtualizacji i kontraktów IaC (`NON_CONTAINERIZABLE_TYPES`).

### 3. Trzy sposoby reprezentowania technologii

1. **Samodzielny komponent (`Component`)**: pełnoprawny węzeł grafu z własnym `id`, `component_uid`, konfiguracją, stanem, zasobami, podatnościami i opcjonalnym Blueprintem (np. Windows Server uruchomiony na maszynie wirtualnej).
2. **Osadzony element Technology Stack (`representation: "embedded"`)**: technologia wewnętrzna komponentu ze stabilnym identyfikatorem lokalnym (`id`), która nie zaśmieca głównego grafu (np. Erlang/OTP i Khepri w RabbitMQ, VMkernel w VMware ESXi, Linux Kernel w Ubuntu, KVM/QEMU w Proxmox VE, OpenSSL w Nginx).
3. **Referencja do istniejącego komponentu (`representation: "reference"`)**: element stosu wskazujący na istniejącą instancję przez `component_ref` (oraz opcjonalnie `component_ref_uid`). Pozwala m.in. dziesięciu aplikacjom współdzielić jedną instancję Windows Server bez duplikacji węzłów, kosztów, zasobów ani podatności CVE.

### 4. Rozszerzony, wstecznie kompatybilny kontrakt `RuntimeStackItem`

Zachowujemy istniejącą nazwę klucza JSONB `runtime_stack` dla pełnej kompatybilności projektów i snapshotów (w UI prezentowaną jako **Stos technologiczny** / **Technology Stack**), rozszerzając elementy o opcjonalne, walidowane pola:
- `product_key`, `product_version`, `catalog_version`, `representation` (`embedded | reference`), `component_ref`, `component_ref_uid`, `relation_kind` (`bundled | installed | requires | runs_on | based_on | uses`), `origin` (`template | manual | discovered | imported`), `required`, `version_constraint`, `capabilities`;
- rozszerzony zestaw 17 ról technologicznych (`runtime`, `metadata_db`, `crypto`, `plugin`, `extension`, `library`, `operating_system`, `kernel`, `hypervisor`, `container_runtime`, `filesystem`, `system_service`, `driver`, `cluster_manager`, `management_service`, `shell`, `protocol`);
- rozszerzony poziom aktualizacji o `unknown` (domyślny przy braku zweryfikowanych danych);
- twarda reguła semantyczna: wpisy o roli `protocol` bez własnej implementacji nie mogą mieć `relation_kind: "installed"`;
- jawne rozróżnienie 4 rodzajów wersji: wersji schematu modelu (`schema_version`), wersji definicji katalogowej (`type_version` / `catalog_version`), wersji instancji produktu (`properties.version`) oraz wersji technologii osadzonej (`product_version` / `version`).

### 5. Backend jako jedyne źródło prawdy katalogu technologicznego

- Deklaratywny plik `backend/registry/technology_catalog.yaml` oraz moduł z cache w pamięci `backend/app/registry/technology_stacks.py` definiują role, relacje stosu, technologie (68 wpisów) oraz profile produktów (w tym profile referencyjne dla Windows Server z 6 rolami opcjonalnymi, Linux/Debian/Ubuntu/AlmaLinux, Proxmox VE, VMware ESXi, VMware Workstation z `requires_host_os: true`, Microsoft Hyper-V, Docker, Podman, Kubernetes, RabbitMQ z warunkowym wyborem Khepri/Mnesia i regułami zgodności Erlang/OTP, PostgreSQL, MySQL, Redis, Active Directory, Nginx, Apache, Caddy, Elasticsearch, HAProxy i innych).
- API udostępnia dane poprzez:
  - `GET /api/v1/registry/components` (pole `technology_profile` przy każdym typie — analogicznie do `iac_profile` z ADR-010),
  - `GET /api/v1/registry/technology-catalog`,
  - `POST /api/v1/registry/technology-stack/resolve`.
- Dla produktów bez zadeklarowanego profilu backend zwraca jawnie `profile_status: "incomplete"` oraz pusty stos `[]` — bez wprowadzającego w błąd fallbacku.
- Z frontendu (`frontend/src/utils/blueprints.ts`) całkowicie usunięto redundantny katalog `RUNTIME_SUBCOMPONENT_CATALOG` oraz błędną funkcję `buildDefaultRuntimeStack()`.
- Również w backendowym importerze Docker Compose (`backend/app/domain/iac.py`) zastąpiono hardcoded stos RabbitMQ wywołaniem `resolve_default_technology_stack()`.

### 6. Tożsamość instancji, hierarchia i semantyka relacji

- Odrębne instancje tego samego produktu i tej samej wersji pozostają niezależnymi komponentami (`id` / `component_uid`) i nigdy nie są automatycznie deduplikowane na podstawie nazwy lub wersji.
- Wielopoziomowe zagnieżdżanie wykorzystuje istniejące pola `parent_id`, `presentation_scope`, `blueprint_domain` oraz `hierarchy_rules` rozszerzone o deklaratywne `role_extensions` i `required_parent_roles` (np. aktywacja roli `hyper_v` na Windows Server odblokowuje zasoby Hyper-V i maszyny wirtualne).
- Walidacja backendowa (`backend/app/domain/validation.py`) pozostaje nadrzędna: sprawdza bezpieczne znaki, limity rozmiaru (`<= 50` elementów, `<= 64 KB`), unikalność lokalnych `id`, poprawność `component_ref` (zakaz samoreferencji, zakaz odwołań do nieistniejących lub obcych komponentów, spójność `component_ref_uid`), zakaz cykli w hierarchii zawierania (`parent_id` / `CONTAINS` / `HOSTED_ON` / `PART_OF`) przy jednoczesnym dopuszczeniu poprawnych cykli zależności wykonawczych (np. `CALLS_API`).

### 7. Kompatybilność historycznych danych i snapshotów

- Nie dodano żadnych migracji Alembic (łańcuch pozostaje na rewizji `0018`). Wszystkie rozszerzenia mieszczą się w istniejących polach JSONB `Component.properties` (`runtime_stack`, `enabled_roles`) oraz plikach rejestru YAML.
- Starsze projekty i historyczne snapshoty z legacy `runtime_stack` (bez `representation`, `product_key`, `origin`, `relation_kind`) wczytują się, walidują i analizują bez modyfikacji.
- Zmiana bieżącej definicji w `technology_catalog.yaml` wpływa wyłącznie na nowo rozwiązywane szablony i nigdy nie nadpisuje zapisanych historycznych snapshotów ani wcześniej utrwalonych stosów komponentów.

### 8. Wpływ na silniki symulacyjne, analizę i IaC

- **Vulnerabilities (`vulnerabilities.py`)**:
  - Rozróżnienie źródła podatności: `vulnerability_source: "component"` vs `"embedded_stack"` (z metadanymi `stack_item_id`, `stack_item_name`, `stack_item_role`, `stack_product_key`).
  - Referencje (`representation: "reference"`) nie są ponownie skanowane — zamiast duplikować CVE, przypisują metadane `referenced_stack_dependencies` wskazujące docelowy komponent.
  - Wyłączone technologie opcjonalne (`enabled: false`) nie generują fałszywych podatności ani błędów konfiguracji.
  - Nieznana wersja (`version: null`, `patch_level: "unknown"`) skutkuje statusem `INDETERMINATE`, nigdy fałszywym `CONFIRMED` ani fałszywym brakiem podatności.
- **Analysis — Capacity, Cost & Compatibility (`analysis.py`)**:
  - `effective_host_map` uwzględnia zarówno `HOSTED_ON`, jak i bezpośrednie zagnieżdżenie `parent_id` pod providerem — zapobiega wielokrotnemu sumowaniu pojemności fizycznego serwera, hypervisora i VM w `root_provider_capacity`.
  - Koszty liczone są raz per istniejąca instancja `Component`; referencje stosu nigdy nie powielają kosztów.
  - Diagnostyka sprawdza reguły zgodności wersji (`STACK_VERSION_INCOMPATIBLE`, np. RabbitMQ 4.x + Erlang < 26.0) oraz wymaganie systemu hosta (`HOST_OS_UNSPECIFIED`, np. VMware Workstation bez host OS).
- **Failure Simulation (`failure_sim.py`)**:
  - Aktywne, wymagane referencje stosu (`runs_on`, `requires`, `based_on`, a także `uses` z `required: true`) są uwzględniane jako wirtualne zależności przy propagacji awarii i degradacji z pełnym poszanowaniem redundancji HA/failover (`FAILOVER_TO` / `REPLICATES_TO`), bez zaśmiecania listy krawędzi grafu `cascade_edges`.
  - Wyłączone lub opcjonalne pluginy (`required: false` / nieobowiązkowy `role: "plugin"`) nie powodują niedostępności całego komponentu.
- **IaC (`iac_catalog.py`, `iac_compatibility.py`, `iac.py`)**:
  - `windows_server`, `active_directory`, `proxmox`, `vmware_esxi`, `vmware_workstation` i `hyperv` są jednoznacznie klasyfikowane jako `UNSUPPORTED` dla Docker Compose / Kubernetes (nigdy nie generują fikcyjnych kontenerów ani obrazów).
  - Zasoby `blueprint_only` (np. `rabbitmq_queue`, `ad_domain`, `os_service`) są wykluczane z zakresu eksportu kontenerowego.

## Odrzucone alternatywy

1. **Osobne tabele bazodanowe `resources`, `technology_stacks`, `capabilities`**: odrzucone, ponieważ istniejące `Component` (`presentation_scope: blueprint_only`), `Component.properties` (JSONB) oraz `ComponentType` już realizują pełną persystencję, wersjonowanie, snapshoty, projekcję Neo4j i RBAC bez mnożenia złączeń i ryzyka niespójności przy klonowaniu wariantów.
2. **Automatyczne tworzenie węzłów grafu dla każdej technologii osadzonej (np. OpenSSL, glibc, NTFS)**: odrzucone — prowadziłoby do eksplozji rozmiaru grafu i degradacji czytelności oraz wydajności renderera `@xyflow/react` (ADR-008). Technologie wewnętrzne pozostają w agregującym widoku Technology Stack, a awans do samodzielnego węzła grafu jest świadomą decyzją użytkownika.
3. **Automatyczna deduplikacja komponentów po `(type_key, version)`**: odrzucone — dwie niezależne instalacje Windows Server 2022 są dwoma osobnymi zasobami o niezależnych kosztach, powierzchni ataku i domenach awarii. Współdzielenie modeluje się jawnie przez `representation: "reference"` i `component_ref`.
4. **Utrzymanie uproszczonych fallbacków na frontendzie dla nieznanych produktów**: odrzucone — generowanie domniemanych technologii (jak KVM/QEMU lub OpenSSL) wprowadza fałszywe dane do oceny ryzyka i symulacji.

## Konsekwencje architektoniczne i znane ograniczenia

- **Pozytywne**: jedno źródło prawdy w backendzie, 100% pokrycie 11 wbudowanych warstw (184 typy komponentów), brak regresji w istniejących projektach, snapshotach, IaC i widokach, zapytania analizy o złożoności O(1) względem liczby komponentów (bez N+1), spójna obsługa wielopoziomowych topologii w UI i symulacjach.
- **Znane ograniczenia i zadania kontynuacyjne**:
  - **Symulator migracji**: kontrakty rozdzielają klasy wdrożeniowe i zasoby, ale dedykowany moduł planowania migracji (host fizyczny vs VM vs OS vs kontener vs zasób logiczny/dane) wymaga osobnego zadania domenowego.
  - **Generator Ansible**: zgodnie z ADR-010 eksport Ansible nadal nie jest zaimplementowany (dostępne jest wyłącznie discovery z `ansible_facts`).
  - **Rozszerzanie pokrycia profili katalogowych**: obecny katalog pokrywa wszystkie technologie referencyjne i kluczowe produkty katalogowe (68 technologii, ponad 50 profili produktów); pozostałe wyspecjalizowane typy niszowe raportują jawnie `profile_status: "incomplete"` do czasu uzupełnienia zweryfikowanych wpisów YAML.
  - **Symulator ataków (`attack_sim.py`)**: wykorzystuje wyniki skanera podatności (`match_model_vulnerabilities`), więc automatycznie korzysta z deduplikacji referencji i podziału `component` vs `embedded_stack`; przyszłe rozszerzenie może dodać dedykowane przejścia lateralne specyficzne dla współdzielonych referencji stosu niezależnie od jawnych krawędzi `HOSTED_ON`.
