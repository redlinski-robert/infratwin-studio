# Model domenowy i kontrakty

```mermaid
erDiagram
 PROJECT ||--o{ ENVIRONMENT : contains
 ENVIRONMENT ||--o{ DIGITAL_TWIN : contains
 DIGITAL_TWIN ||--o{ COMPONENT : contains
 DIGITAL_TWIN ||--o{ RELATIONSHIP : contains
 DIGITAL_TWIN ||--o{ SNAPSHOT : versions
 COMPONENT_TYPE ||--o{ COMPONENT : defines
 RELATIONSHIP_TYPE ||--o{ RELATIONSHIP : defines
 COMPONENT ||--o{ RELATIONSHIP : source
 COMPONENT ||--o{ RELATIONSHIP : target
```

| Encja | Klucz | Znaczenie |
|---|---|---|
| projects | id UUID string | Projekt |
| environments | id UUID string | Opcjonalna historyczna grupa wariantów (DOM-01 / DOM-05) |
| digital_twins | id UUID string | Wariant modelu przypisany bezpośrednio do projektu (`project_id`) i `revision` |
| project_components | uid UUID string | Trwała tożsamość zasobu w projekcie (`component_uid`), współdzielona między wariantami |
| component_types | key, version | Katalog niezmiennych definicji JSON Schema, kategoria, rola zasobowa |
| components | twin_id, id | Instancja w wariancie, `component_uid`, typ+wersja, JSONB parametrów, layout x/y |
| relationship_types | key | Typ i schemat parametrów relacji |
| relationships | twin_id, id | Źródło, cel, typ, parametry JSONB |
| snapshots | id UUID string | Niezmienny nazwany zapis modelu i rewizji (wstecznie kompatybilny) |
| graph_revisions | twin_id, revision | Skompresowana historia `P07` (checkpoint co `k=25` + przyrostowe delty `json+zlib` + `noop` po SHA-256, ADR-012 Etap 2) |
| infrastructure_observations | id UUID string | Obserwacje i dowody w granicach `project_id` (7 atrybutów: źródło, czas, zakres, dowód, aktualność, weryfikacja, niepewność) |
| vulnerability_instances | id UUID string | Trwałe instancje podatności (`project_id`, `component_uid`, `cve_id`) ze statusem VEX, rozdzielone od stanu komponentu |
| misconfiguration_instances | id UUID string | Trwałe instancje błędów konfiguracji (`project_id`, `component_uid`, `misconfiguration_code`), rozdzielone od stanu komponentu |

Klucze obce relacji złożone z `twin_id` oraz ID komponentu zapobiegają łączeniu różnych modeli. Model ma maksymalnie 2000 komponentów i 10000 relacji. W każdym modelu nazwa komponentu i trójka (source,target,type_key) są unikalne. Nie ma globalnej unikalności ID instancji między wariantami, co umożliwia łatwe klonowanie.

Silnik grafowy (`GRAPH_ENGINE=pg_native`, ADR-012): buduje i keszuje indeksowany graf w pamięci Pythona kluczowany parą `(twin_id, revision)` bezpośrednio z tabel PostgreSQL (`components`, `relationships`, `component_types`, `graph_revisions`), zapewniając natychmiastową spójność bez zewnętrznej bazy grafowej ani asynchronicznej projekcji.

## Konwencje parametrów

- `cpu_cores`: vCPU lub logiczne rdzenie, `memory_gb`, `storage_gb`, `data_size_gb`: GB dziesiętne.
- `monthly_cost_pln`, `setup_cost_pln`: koszty bezpośrednie, deklarowane dla całego węzła, nie jednej repliki. Nie wpisuj tej samej pozycji kosztowej na hoście i usłudze.
- `replica_count` jest deklaracją; silnik nie mnoży zasobów ani kosztów automatycznie. Instancje z osobnymi zasobami modeluj jako oddzielne węzły.
- Brak pola: wartość nieznana. 0: jawne zero. Nieznane wartości są liczone osobno w analizie.
- `HOSTED_ON`: zasób korzystający → bezpośredni dostawca zasobów (rzeczywista zależność wykonawcza 1:1; nie służy wyłącznie do grupowania wizualnego — do hierarchii zawierania służy `parent_id`). `DEPLOYED_ON`: przypisanie wdrożeniowe 1..N do platformy wykonawczej. `CONTAINS`: rodzic → dziecko. `PART_OF`: dziecko → rodzic. `REQUIRES`: zależny → wymagany.
- **Rozróżnienie `Blueprint` vs `Template` (ADR-011):** `Blueprint` oznacza wewnętrzną topologię i zagnieżdżone zasoby pojedynczego komponentu (`Component` z `presentation_scope: blueprint_only`, brak osobnej tabeli `Resource`), natomiast `Template` oznacza wielokrotnego użytku szablon całego projektu/topologii (`backend/templates/*.json`).
- **Role `provider` i transparentny rollup alokacji:** systemy operacyjne (`ubuntu`, `debian`, `almalinux`, `windows_server`) i platformy uruchomieniowe (`docker`, `podman`, `kubernetes`) są domyślnie opisywane w `runtime_stack` (kontekst technologiczny bez `resource_role`), a gdy są modelowane jako samodzielne komponenty (np. na potrzeby symulacji awarii), mają `resource_role: "provider"` (spójnie z `managed_k8s`). W analizie zasobów rozróżniamy `capacity`, `direct_allocations`, `effective_allocations` i `utilization_pct`: pośredni `provider` bez zadeklarowanej pojemności dla danej metryki jest **transparentny** (przekazuje alokacje dzieci wyżej), natomiast `provider` z zadeklarowaną pojemnością zatrzymuje agregację (brak podwójnego zliczania w hierarchii `physical_server → hypervisor → VM → OS → container runtime → aplikacja`).
- **Logika trójwartościowa 3VL (ADR-006):** brak pola boolowskiego bezpieczeństwa/dostępności oraz `patch_level: "unknown"` oznaczają stan `UNKNOWN`, nigdy `false` ani `true`. Jawne wartości domyślne w JSON Schema są dozwolone wyłącznie dla jednoznacznych, neutralnych flag konfiguracyjnych (np. `pg_table.partitioned`, `proxmox_snapshot.include_ram`, `windows_server_role.enabled`).
- `failure_impact` i parametry ruchu są deklaracjami modelu; dla modeli propagacji awarii (`weighted_cascade`, `linear_threshold`, `deterministic_bfs`) obsługiwane są opcjonalne pola na komponentach (`failure_domain`, `failure_domains`, `degradation_threshold`, `failure_threshold`, `quorum_size`, `min_healthy_targets`, `dependency_groups`) oraz na relacjach (`dependency_weight` w `[0, 1]`, `dependency_group`, `dependency_operator` ∈ `AND|OR|K_OF_N|QUORUM|ACTIVE_STANDBY`, `minimum_required`, `replication_lag_ms`, `max_rpo_ms`, `replication_state`) — z jawną walidacją wartości skończonych (odrzucanie `NaN`/`Infinity`) oraz regułą `degradation_threshold <= failure_threshold`.

## API

Pełna dokumentacja OpenAPI jest generowana przez FastAPI i dostępna pod `/docs`.

### Import Ansible i Proxmox VE

Wynik `POST /api/v1/discovery/probe` zawiera proponowane zmiany, ostrzeżenia i zasoby. Każda pozycja zasobu ma migawkę przed i po zmianie. `POST /api/v1/discovery/apply-inventory` przyjmuje szkic modelu i zaznaczone pozycje. Sprawdza ich zgodność z aktualnym szkicem oraz waliduje wynik wspólnymi regułami modelu. Zapis rewizji odbywa się przez standardowe `PUT /api/v1/twins/{id}/model`.

`properties.discovery_source` przechowuje konektor, lokalny identyfikator zakresu i identyfikator zewnętrzny. Ansible używa klucza hosta w inwentarzu. Proxmox rozpoznaje gości po typie i VMID, zatem zmiana gospodarza może być zatwierdzona bez zmiany ID gościa. Zgodność nazw sygnalizuje możliwy konflikt i wymaga jawnego wyboru. Grupy Ansible opisują organizację inwentarza. Współrzędne, dodatkowe ustawienia i ręcznie nadana nazwa istniejącego zasobu są zachowywane podczas typowego reimportu.

Podgląd Proxmox oferuje ręczne powiązanie `qemu/VMID` z VM i `lxc/VMID` z LXC. Kandydat musi być niepowiązanym zasobem tego samego rodzaju, umieszczonym w wybranym klastrze lub poza hierarchiami Proxmox. Kolizja nazwy z kandydatem oznacza pozycję do sprawdzenia. `proxmox_links` w `POST /api/v1/discovery/apply-inventory` przenosi zatwierdzony identyfikator na istniejący komponent w szkicu. API sprawdza aktualność obiektu z podglądu i unikatowość identyfikatora w zakresie. Powiązanie zachowuje nazwę, hierarchię, konfigurację, układ i relacje. Zapis modelu utrwala powiązanie i pozwala porównać już zebrane odczyty z tym zasobem.

Obsługiwane są eksport inwentarza i fakty Ansible oraz lista zasobów Proxmox z `/cluster/resources`. Zakres Proxmox zależy od uprawnień tokena. Brak wpisu w kolejnej odpowiedzi nie usuwa zasobu z modelu. [Format inwentarza Ansible](https://docs.ansible.com/projects/ansible/latest/dev_guide/developing_inventory.html) · [Kontrakt listy zasobów Proxmox VE](https://raw.githubusercontent.com/proxmox/pve-manager/master/PVE/API2/Cluster.pm)

### Historia odczytów Proxmox VE

`proxmox_observations` przechowuje odczyty w zakresie zapisanego komponentu Proxmox VE i wariantu modelu. Rekord zawiera czas, rewizję modelu, tryb odczytu, status, ostrzeżenia oraz znormalizowane zasoby. Dla udanego połączenia API zapisywany jest host i port. Dane wejściowe, ścieżka URL i poświadczenia służą bieżącemu żądaniu. Zarówno import, jak i odczyt historii korzystają z tej samej normalizacji Proxmox.

Odczyt trafia do historii z własnym statusem. Odczyt z brakami względem zakresu zapisanego w modelu ma status częściowy. W razie błędu API zapisywana jest próba z opisem błędu, a użytkownik może wybrać wcześniejszy odczyt. Bieżąca rewizja planowana jest podstawą porównania CPU, RAM, dysku i wersji. Porównanie zasobów wykorzystuje tożsamość źródła. W tabeli widać też brakujące lub niepowiązane zasoby. Zmiana konfiguracji planowanej nadal przebiega przez zatwierdzenie importu albo edycję i zapis modelu.

`POST /api/v1/discovery/twins/{twin_id}/proxmox/{scope_id}/observations` zapisuje próbę odczytu. `GET` na tej samej ścieżce zwraca porównanie oraz ostatnie wpisy historii. Parametr `observation_id` wybiera odczyt do porównania w ramach tego zakresu.

### Topologia RabbitMQ

Podgląd dla komponentu RabbitMQ przetwarza plik definicji oraz odczyt `/api/definitions` tym samym adapterem. Odczyt `/api/overview` dostarcza wersję i dane instancji. Brak dostępu do jednego endpointu jest sygnalizowany jako odczyt częściowy, jeśli drugi dostarczył dane. Adapter rozpoznaje obiekty po zakresie brokera, vhoście, rodzaju i nazwie. Starsze obiekty o zgodnej tożsamości można powiązać z odczytem po zatwierdzeniu propozycji. [Format definicji RabbitMQ](https://www.rabbitmq.com/docs/definitions) · [Dokumentacja API](https://www.rabbitmq.com/docs/http-api-reference)

Vhost jest potomkiem brokera. Kolejka, exchange lub polityka należą do vhosta. `ROUTES_TO.properties.rabbitmq_routes` grupuje klucze dla pary końców i rozróżnia binding oraz DLX. Adapter uwzględnia wbudowane exchange’y, do których odnoszą się odczytane bindingi. Nieznane warunki routingu i ustawienia polityk spoza obsługiwanego zakresu pojawiają się w ostrzeżeniach. Eksport natywny odtwarza modelowany zakres topologii. [Routing i exchange’e RabbitMQ](https://www.rabbitmq.com/docs/exchanges) · [Polityki](https://www.rabbitmq.com/docs/policies)

| Endpoint | Funkcja |
|---|---|
| GET/POST /api/v1/projects | lista/utworzenie projektu |
| GET/POST /api/v1/projects/{id}/environments | środowiska |
| GET/POST /api/v1/environments/{id}/twins | warianty modeli |
| PUT/DELETE /api/v1/{projects\|environments\|twins}/{id} | zmiana nazwy/usunięcie |
| GET/POST /api/v1/registry/components | typy komponentów |
| GET /api/v1/registry/relationships | typy relacji |
| GET/PUT /api/v1/twins/{id}/model | odczyt/zapis całego modelu |
| POST /api/v1/twins/{id}/clone | klon |
| GET/POST /api/v1/twins/{id}/snapshots | lista/zapis snapshotu |
| GET /api/v1/twins/{id}/snapshots/{sid} | odczyt snapshotu |
| POST /api/v1/analysis | walidacja i analiza deklarowanego modelu |
| GET /api/v1/twins/{id}/graph | graf zależności (synchronicznie z PostgreSQL w trybie `pg_native`, opcjonalny parametr `?revision=N`, ADR-012) |
| GET /api/v1/twins/{id}/revisions | lista metadanych historii `P07` (`checkpoint`/`delta`/`noop`, SHA-256, kompresja) |
| GET /api/v1/twins/{id}/revisions/{rev} | rekonstrukcja i weryfikacja SHA-256 modelu dla historycznej rewizji `rev` |
| GET /api/v1/twins/{id}/revisions/deltas | strumień delt przyrostowych od `since_revision` (wykrywanie luk i granic checkpointów) |
| GET /api/v1/simulations/attack-paths/criteria | katalog zarejestrowanych kryteriów wielokryterialnego rankingu ścieżek (jednostki, kierunek, metodologia, ograniczenia) |
| POST /api/v1/simulations/attack-paths | wielokryterialna analiza ścieżek ataku (wspólna kolekcja `paths`, niezależne rankingi Top-K `1–20`, custom weights, strict/diverse, metadane kompletności) |
| POST /api/v1/twins/{id}/security/assessments/{aid}/attack-paths | wielokryterialna analiza ścieżek wzbogacona o ustalenia i kontrole aktywnego `ThreatAssessment` (RBAC per projekt) |
| GET /api/v1/simulations/failure/models | katalog zarejestrowanych modeli propagacji awarii (`deterministic_bfs`, `weighted_cascade`, `linear_threshold`), ich schematów parametrów, domyślnych wag relacji i ograniczeń |
| POST /api/v1/simulations/failure | symulacja awarii i propagacji dla wybranego modelu (`propagation_model`, `propagation_params`, `dependency_groups`, `compatibility_mode`) ze wspólnym kontraktem wynikowym i wyjaśnialnością |
| POST /api/v1/simulations/failure/compare | porównanie wielu modeli propagacji na jednej współdzielonej niemodyfikowalnej topologii i identycznym stanie początkowym (tabela metryk + różnice per komponent + overlay grafu) |

Wymiana modeli: zobacz `examples/modular-web-app.json`. Plik przenosi instancje i relacje, nie własne definicje typów; przed importem trzeba zarejestrować wymagane typy i wersje. Przenoszenie całego workspace i katalogu jest osobnym przyszłym formatem archiwum.
