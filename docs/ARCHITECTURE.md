# Architektura MVP

## ADR-001: modularny monolit
FastAPI obsługuje domeny projektów, katalogu, modeli i snapshotów. Osobny proces synchronizuje graf. Oba procesy korzystają z tego samego kodu domenowego. React i Caddy są w jednym kontenerze wdrożeniowym; Caddy serwuje statyczny build i przekazuje żądania API. Migracje są jednorazowym kontenerem. Bazy nie mają opublikowanych portów.

## ADR-002: nadrzędność PostgreSQL *(projekcja Neo4j zastąpiona i trwale usunięta przez ADR-012)*
Cały model, jego rewizje, definicje i współrzędne są zapisywane w PostgreSQL. JSONB przechowuje specyficzne parametry, a klucze relacyjne zapewniają integralność. Od **ADR-012** jedynym silnikiem grafowym jest synchroniczny `PgNativeGraphEngine` nad PostgreSQL (`GRAPH_ENGINE=pg_native`), a historyczna projekcja Neo4j + `graph-worker` oraz tabela `outbox_events` zostały trwale usunięte w Etapie 3 (migracja `0020`). Zapis całego modelu jest operacją atomową z kontrolą `expected_revision`; klient może otrzymać 409 przy konflikcie. *(Poniższy diagram i akapit zachowano wyłącznie jako kontekst historyczny etapu MVP.)*

```mermaid
sequenceDiagram
  participant U as Studio
  participant A as FastAPI
  participant P as PostgreSQL
  participant W as Graph worker
  participant N as Neo4j
  U->>A: PUT model + expected_revision
  A->>P: Lock twin / validate / replace model / enqueue outbox
  P-->>A: COMMIT (revision N)
  A-->>U: 200 + revision N
  W->>P: Read event / lock twin / read latest model
  W->>N: Atomic replace scoped to twin_id
  N-->>W: COMMIT
  W->>P: graph_revision=N / delete processed events / COMMIT
  U->>A: GET graph
  A->>N: Read projected graph if revisions match
  N-->>U: Nodes and edges via API
```

W razie awarii zapis do PostgreSQL nie jest cofany z powodu Neo4j. Worker ponawia synchronizację; powtórne odtworzenie projekcji jest idempotentne. Jedna instancja workera jest założeniem MVP. Na potrzeby przyszłego skalowania: advisory locks/partycjonowanie zadań, backoff z limitem, dead-letter queue i metryki. Obecna projekcja odbudowuje cały graf danego modelu, nie aktualizuje przyrostowo pojedynczych relacji. Blokada modelu pozostaje aktywna podczas zapisu grafu; to świadomy kompromis pierwszej wersji.

## ADR-003: model deklaratywny i rozszerzalne typy
Typy komponentów są niezmienne po rejestracji; nowa definicja wymaga kolejnego numeru wersji. JSON Schema zawiera płaskie pola skalarne, zakresy, enum i opcjonalne wartości domyślne. Brak dowolnych zewnętrznych `$ref` i kodu wykonywalnego. Frontend generuje formularze dynamicznie. Wersja modelu `0.1` jest oddzielna od wersji każdego typu.

## ADR-004: relacje kierunkowe
Węzły posiadają ID lokalne dla modelu. Relacje są oddzielnymi encjami, a nie polami typu `depends_on` w konfiguracji. Dozwolone są cykle zależności funkcjonalnych, ale nie cykle strukturalne. `HOSTED_ON` wskazuje bezpośredniego dostawcę zasobów; zagnieżdżenie jest relacją semantyczną, nie wizualnym kontenerem. Zasoby wielu hostów, quorum i klastry będą modelowane w późniejszych wersjach.

## ADR-005: bezpieczeństwo *(stan bazowy MVP — rozszerzony w SEC-01 i ADR-009)*
Pierwotny etap MVP zakładał wyłącznie lokalny development bez autoryzacji. W bieżącym wydaniu wdrożono tryby `single_user` (domyślny lokalny) oraz `rbac` (6 ról i izolacja projektów), szyfrowany Vault sekretów (`INFRATWIN_SECRETS_KEY`), limit rozmiaru żądań HTTP (`16 MiB` → `413`), ustrukturyzowane logi z korelacją, łańcuchowany hashami dziennik audytowy (`AuditLog`) oraz pełny pipeline bezpieczeństwa CI/CD (ADR-009). Wdrożenia produkcyjne nadal wymagają zewnętrznej terminacji TLS, kopii zapasowych oraz właściwego `CORS_ORIGINS` (brak jeszcze zewnętrznego SSO/OIDC). Nie importujemy wykonywalnego kodu; import JSON/YAML jest walidowany przez API.

## ADR-006: wspólny model domenowy semantyki bezpieczeństwa i symulacji
Szczegółowa specyfikacja decyzji znajduje się w [ADR-006-simulation-semantics-domain-model.md](ADR-006-simulation-semantics-domain-model.md). Model rozdziela sześć warstw odpowiedzialności: wersjonowane definicje katalogowe (`Definitions`), trwałe instancje problemów w granicach projektu (`Instances` powiązane z `project_components.uid`), obserwacje z siedmioma atrybutami pochodzenia i niepewności (`Observations`), wielowymiarowy stan infrastruktury (`State`), zdarzenia symulacyjne (`SimulationEvent`) oraz deklaratywne reguły przejścia (`TransitionRule`). Wykrycie podatności lub błędu konfiguracji tworzy wyłącznie instancję i obserwację, bez automatycznej zmiany stanu bezpieczeństwa na `compromised` ani dostępności na `unavailable`.

## ADR-007: rozdzielenie 4 obszarow odpowiedzialnosci i 16 niezmiennikow niezaleznosci widoku (INFRA-151 / VIEW-ARCH-03,04,12,13)
System wizualizacji warstwowej, nakladek i zarzadzania widokami rozdziela rygorystycznie cztery warstwy odpowiedzialnosci:

1. **Infrastructure Domain Model** (PostgreSQL + projekcja Neo4j): komponenty (`project_components.uid`), relacje (`project_relationships.uid`), wlasciwosci, systemy/aplikacje/wdrozenia, wymiary, kontrakty, rewizje (`twin.revision`) i snapshoty.
2. **Simulation & Analysis Model**: modele symulacyjne, wyniki deterministyczne i przyszle modele matematyczne/probabilistyczne, slady przyczynowe (`SimulationTrace`), raporty i cache wynikow kluczowany rewizja i podpisem domenowym (`domainSignature`).
3. **View & Layer Model** (PostgreSQL: `layer_definitions`, `layer_memberships`, `overlay_definitions`, `view_definitions`, `view_layouts`, `user_view_preferences`, kluczowane po `project_id` i `component_uid`): warstwy, perspektywy, widocznosc (`Visible`/`Ghost`/`Hidden`/`Solo`), przezroczystosc, filtry, pozycje per widok (`layout_version`), kamera/zoom i preferencje uzytkownika (`view_version`).
4. **Visualization & Overlay Model**: bezefektowe mapowanie danych domeny/symulacji na kanaly wizualne (kolor, obrys, rozmiar, ikona, etykieta, styl krawedzi, legenda).

### 16 formalnych niezmiennikow niezaleznosci widoku
1. Ukrycie warstwy lub komponentu (`Hidden`/`Ghost`) nie usuwa go z modelu infrastruktury.
2. Zmiana przezroczystosci, trybu `Solo` ani kolejnosci warstw nie modyfikuje `twin.revision` ani `outbox_events` (zero przebudowy Neo4j).
3. Przeciagniecie wezla ani `Auto-Layout` nie wywoluje `mutateModel()`, nie ustawia `domain.dirty` i nie kasuje wynikow analiz/symulacji ani nie wyzwala `/vulnerabilities/match`.
4. Zapis modelu domenowego (`PUT /twins/{id}/model`) zachowuje 100% trwalych `component_uid`, `relationship_uid`, przypisan warstw oraz pozycji w `view_layouts`.
5. Ten sam komponent ma jedno trwale `component_uid` niezaleznie od liczby warstw, perspektyw i widokow.
6. Ukrycie warstwy lub relacji nie zmienia domyslnego zakresu obliczen symulacji ani ich wynikow.
7. Wyniki symulacji ataku i awarii sa semantycznie identyczne przed i po zmianie widoku, warstw, nakladek lub ukladu.
8. Generowanie i eksport IaC (Docker Compose, Kubernetes, Terraform) pozostaja calkowicie niezalezne od ukrytych warstw i filtrow widoku.
9. Pelny raport bezpieczenstwa i symulacji zawiera identyczna liczbe i tresc ustalen niezaleznie od aktywnego widoku.
10. Usuniecie warstwy, nakladki lub zapisanego widoku nie usuwa zadnego komponentu ani relacji z modelu domeny.
11. Czysto wizualne metadane (`layout`, `custom_ports`, `source_handle`, `target_handle`) sa wykluczone z domenowego `diff_models()` i prezentowane osobno w polu `presentation_changes`.
12. `ViewDefinition` (`view_version`) i `ViewLayout` (`layout_version`) sa wersjonowane niezaleznie od `twin.revision`. Trwale `relationship_uid` sa zachowywane przy zapisie wariantu i jawnie przenoszone przy klonowaniu wariantu (`POST /twins/{id}/clone`), natomiast niezalezne warianty bez jawnego `relationship_uid` nie sa nigdy niejawnie scalane.
13. Prywatne widoki, warstwy i nakladki sa izolowane po `owner_user_id` i nigdy nie trafiaja automatycznie do repozytoriow Git/IaC.
14. Uprawnienia `view:read`, `view:write_personal`, `view:write_shared`, `overlay:write` sa niezalezne od `model:write` (role `viewer`/`auditor`/`security_analyst` moga zapisywac widoki bez modyfikacji domeny).
15. Wszystkie agregaty i liczniki warstw/widokow stosuja filtr RBAC i `project_id` przed zliczaniem (brak wycieku informacji).
16. Reguly dynamiczne i importy widokow sa walidowane deklaratywnym AST z twardymi limitami glebokosci (`<= 6`), liczby wezlow (`<= 50`), brakiem cykli grup warstw, ochrona przed XSS/SQLi/Cypher/sekretami oraz pelnym audytem `AuditLog`.

## ADR-008: audyt renderera @xyflow/react@12.12.1, benchmark 100/1k/5k/10k i ocena ukladu (INFRA-150 / VIEW-ARCH-01,02,11 / VIEW-PERF-01)
### Pomiary bazowe (`frontend/scripts/benchmark_graph_perf.mjs`, Node 22, 2026-12-01)
| Wezly | Krawedzie | Heap delta (MB) | Legacy O(V x E) lookup (ms) | Optymalny O(V + E) lookup (ms) | Tier layout (ms) | Ewaluacja Ghost + Overlay (ms) |
|---:|---:|---:|---:|---:|---:|---:|
| 100 | 179 | 0.10 | 13.89 (cold) | 3.82 (cold) | 56.86 (cold) | 0.67 |
| 1 000 | 1 799 | 0.41 | 4.32 | 0.22 | 0.66 | 0.15 |
| 5 000 | 8 999 | 2.69 | 54.82 | 19.02 | 7.83 | 0.62 |
| 10 000 | 17 999 | 5.67 | >200 (pominiete) | 3.57 | 4.88 | 0.37 |

### Ocena silnikow automatycznego ukladu (`elkjs` vs `dagre`)
- **Obecny `utils/layout.ts`:** deterministyczna siatka warstwowa (<8 ms dla 5k-10k), ale nie minimalizuje przeciec krawedzi ani nie uklada zlozonych grup zagniezdzonych.
- **`dagre`:** szybki dla plaskich grafow DAG (<1 000 wezlow), jednak slabo wspiera wielopoziomowe kontenery/grupy zagniezdzone i jest w trybie minimalnego utrzymania.
- **`elkjs` (algorytm `layered` w Web Worker):** natywne wsparcie dla hierarchicznych grup (Host -> VM -> Compose -> Kontenery, strefy zaufania), minimalizacja przeciec krawedzi i portow; uruchomienie w Web Worker eliminuje blokowanie watku UI dla grafow >500 wezlow. **Rekomendacja:** `elkjs` (Web Worker) jako silnik ukladu dla `VIEW-PRESET-LAYOUT` (`INFRA-177`), z zachowaniem obecnego szybkiego ukladu warstwowego jako natychmiastowego fallbacku.

### Decyzja dotyczaca renderera (bez przedwczesnej migracji)
- **Zachowac `@xyflow/react@12.12.1`** dla grafow do ~1 500 widocznych elementow po wdrozeniu obowiazkowych optymalizacji (`React.memo` na `InfraNode`/`HostGroupNode`, `onlyRenderVisibleElements`, petle O(V + E) w `GraphCanvas`, odciecie `mutateModel()` przy drag). Koszt wymiany biblioteki (przebudowa 5 widokow, portow, uchwytow, drag-drop, blueprintow) przewyzsza korzysci dla typowych topologii <=1 500 komponentow.
- **Dla skali 5 000 - 10 000+ komponentow (`INFRA-184`):** obowiazkowa agregacja klastrowa / Semantic Zoom + LOD w `@xyflow/react` (ograniczenie liczby jednoczesnych wezlow DOM ponizej ~800) oraz weryfikacja limitu backendu `Model.components max_length=2000`; opcjonalny tryb makro Canvas/WebGL rozpatrywac dopiero jesli testy `INFRA-184` wykaza niespelnienie progow po agregacji.

## ADR-009: docelowa architektura pipeline'u CI/CD, bramek bezpieczeństwa i łańcucha dostaw
Szczegółowa specyfikacja decyzji znajduje się w [ADR-009-cicd-security-pipeline.md](ADR-009-cicd-security-pipeline.md), operacyjny opis procesu wydawniczego w [RELEASE_PROCESS.md](RELEASE_PROCESS.md), a specyfikacja kontroli spójności zależności, automatycznej synchronizacji i Test Impact Analysis w [DEPENDENCY_CONTRACTS.md](DEPENDENCY_CONTRACTS.md) (status: `Implemented`, `INFRA-418..420` + utwardzenie przed `RC2`). Pipeline CI/CD w `infratwin-studio` stanowi jedyne źródło prawdy dla bramek jakości, bezpieczeństwa i dostarczania artefaktów w pięciu workflow (`ci.yml`, `integration-and-supply-chain.yml`, `release-cd.yml`, `nightly-security.yml`, `dependabot-auto-merge.yml`), z zasadą **Build Once, Promote by `@sha256:` Digest**, deklaratywnymi kontraktami spójności (`scripts/ci/dependency_contracts.yml`), idempotentną synchronizacją powiązanych obrazów/digestów (`scripts/ci/sync_dependency_versions.py`), analizą wpływu zmian (`scripts/ci/test_impact_analysis.py` odrzucającą `SKIPPED` na testach obowiązkowych), obowiązkową bramką wydawniczą *fail-closed* (`scripts/ci/release_gate.py`), rozdziałem ścieżek RC i Stable, generacją CycloneDX SBOM + SLSA Provenance + podpisami Cosign oraz jawnym rozróżnieniem promocji obrazów w GHCR od fizycznego wdrożenia na infrastrukturę.

## ADR-010: Rozdzielenie modelu infrastruktury od modelu wdrożenia i deterministyczny silnik IaC (INFRA-40)
Model domenowy InfraTwin nie może być ograniczany semantyką pojedynczego narzędzia IaC (Docker Compose, Kubernetes, Terraform). Decyzja wprowadza jednoznaczny podział na **co komponentem jest** (klasa infrastrukturalna i produkt) oraz **jak/gdzie jest wdrażany**:

1. **Metadane wdrożeniowe kompatybilne wstecznie (v0.1)**:
   - Płaskie pole `deployment_mode` w katalogu typów technicznych (`container`, `kubernetes_workload`, `os_service`, `vm_workload`, `virtual_machine`, `bare_metal`, `hypervisor`, `hypervisor_cluster`, `appliance`, `virtual_appliance`, `managed_cloud`, `external_service`, `logical_only`) oraz opcjonalny obiekt `deployment_spec` walidowany w `app/domain/validation.py` bez migracji schematu bazy danych i bez łamania istniejących snapshotów.
   - Ten sam produkt (np. `postgresql`, `odoo_erp`) może działać jako kontener, usługa systemowa lub zarządzana usługa chmurowa; sama nazwa produktu nie przesądza o sposobie wdrożenia.
2. **Backend jako jedyne źródło prawdy kompatybilności IaC**:
   - Moduły `app/domain/iac_catalog.py`, `app/domain/iac_compatibility.py` i `app/domain/iac_validation.py` implementują deterministyczną, działającą offline ocenę kompatybilności w 5 stanach (`SUPPORTED`, `CONDITIONALLY_SUPPORTED`, `UNSUPPORTED`, `INSUFFICIENT_CONFIGURATION`, `EXTERNAL_DEPENDENCY`).
   - Katalog typów (`GET /api/v1/registry/components`) udostępnia `iac_profile`, a endpoint `POST /api/v1/iac/evaluate` dostarcza ocenę przed generowaniem; frontend (`IacModal`, `PropertiesPanel`, `ComponentBlueprintModal`) nie duplikuje reguł kompatybilności ani list produktów.
3. **Granice wdrożeniowe, zakresy i tryby generowania**:
   - Eksport (`POST /api/v1/iac/export`) obsługuje zakresy `project`, `component`, `group`, `application`, `environment`, `host`, `vm`, `compose_project` oraz dwa tryby: `strict` (zatrzymuje generowanie przy niekompatybilnych/nieskonfigurowanych komponentach lub cyklach uruchomieniowych) i `compatible_only` (generuje kompatybilny podzbiór z pełnym raportem pominięć i zależności zewnętrznych).
   - Kontenery działające na różnych hostach/VM nigdy nie są scalane do jednego pliku `docker-compose.yml` — generowane są osobne artefakty per granica wdrożeniowa, a połączenia między granicami trafiają do raportu jako `external_dependencies`.
   - Generator nigdy nie fabrykuje nazw obrazów z nazw produktów, nie dodaje automatycznie tagu `:latest`, nie mapuje fizycznych/VLAN/DMZ sieci na Docker bridge, nie kopiuje pojemności klastrów/hostów do limitów kontenerów oraz nie zapisuje jawnych sekretów w artefaktach.
4. **Walidacja i jawne rozróżnienie gotowości produkcyjnej**:
   - Każdy artefakt przechodzi lokalną walidację składniową i semantyczną (`syntax_valid`, `semantic_valid`), przy czym raport jawnie utrzymuje `production_ready: false` z komunikatem informującym o konieczności weryfikacji obrazów w rejestrze, dostarczenia sekretów runtime i przeglądu bezpieczeństwa.
5. **Zakres generatorów (luka Ansible)**:
   - Obsługiwane generatory: Docker Compose, Kubernetes YAML, Terraform HCL oraz konfiguracje natywne (`component_config`: RabbitMQ `definitions.json`, PostgreSQL `init.sql`, Reverse Proxy `.conf`). Generator **Ansible** nie jest obecnie zaimplementowany (istnieje wyłącznie discovery z `ansible_facts`) i jest raportowany w macierzy jako `UNSUPPORTED` do czasu realizacji dedykowanego zadania.

## ADR-011: Zunifikowany model produktów, stosów technologicznych i hierarchicznych Blueprintów
Szczegółowa specyfikacja decyzji znajduje się w [ADR-011-unified-product-technology-stack-model.md](ADR-011-unified-product-technology-stack-model.md). Decyzja porządkuje modelowanie wielopoziomowej infrastruktury IT bez tworzenia równoległych encji bazodanowych ani równoległych silników:

1. **Niezależność kategorii produktu od kontekstu i jedno źródło prawdy w backendzie**:
   - Kategoria produktu opisuje wyłącznie jego naturę technologiczną (np. `windows_server`, `ubuntu`, `debian`, `almalinux` zawsze pozostają w kategorii `Operating system`), a profile technologiczne i domyślne stosy przeniesiono z frontendu do deklaratywnego rejestru backendowego (`backend/registry/technology_catalog.yaml` + `app/registry/technology_stacks.py`), udostępnianego przez `GET /api/v1/registry/components` (`technology_profile`), `GET /api/v1/registry/technology-catalog` oraz `POST /api/v1/registry/technology-stack/resolve`.
   - Usunięto redundantny katalog `RUNTIME_SUBCOMPONENT_CATALOG` i błędny fallback `KVM/QEMU` / `OpenSSL` z `frontend/src/utils/blueprints.ts`. Dla produktów bez zweryfikowanego profilu zwracany jest pusty stos ze statusem `profile_status: "incomplete"`, a wersje i `patch_level` nie są fabrykowane (domyślnie `null` / `unknown`).
2. **Trzy sposoby reprezentowania technologii oraz rozszerzalne role produktów**:
   - Technologia może występować jako: (a) samodzielny komponent grafu (`Component`), (b) osadzony element stosu (`representation: "embedded"` ze stabilnym lokalnym `id`), lub (c) referencja do istniejącego komponentu (`representation: "reference"`, `component_ref`, `component_ref_uid`).
   - Zasoby zarządzane przez produkty wykorzystują istniejący model `Component` z `presentation_scope: "blueprint_only"`. Opcjonalne role produktów (`enabled_roles`, np. `Hyper-V`, `AD DS`, `DNS`, `DHCP`, `IIS`, `File Services` w Windows Server) deklaratywnie rozszerzają stos, możliwości oraz reguły hierarchii `hierarchy_rules.role_extensions`.
3. **Spójność silników analitycznych, symulacyjnych, IaC oraz kompatybilność wsteczna**:
   - Referencje stosu zapobiegają duplikacji podatności CVE (`referenced_stack_dependencies`, podział `vulnerability_source: component | embedded_stack`), zasobów (`effective_host_map` uwzględniająca zagnieżdżenie `parent_id`) i kosztów, przy jednoczesnym zachowaniu propagacji awarii w `failure_sim.py` dla wymaganych referencji (z poszanowaniem HA/failover i pominięciem wyłączonych/opcjonalnych pluginów).
   - Zachowano 100% kompatybilności wstecznej historycznych projektów i snapshotów (brak nowych migracji Alembic ponad `0018`, brak mutacji historycznych snapshotów przy zmianie definicji katalogowych) oraz twarde kontrakty IaC z ADR-010 (OS, hypervisory, AD i zasoby `blueprint_only` nigdy nie generują fikcyjnych kontenerów Docker/K8s).

## ADR-012: Usunięcie obowiązkowego lokalnego Neo4j i przejście na natywny silnik grafowy nad PostgreSQL (`pg_native`)
Szczegółowa specyfikacja decyzji znajduje się w [ADR-012-graph-engine-without-local-neo4j.md](ADR-012-graph-engine-without-local-neo4j.md). Na podstawie empirycznych wyników `GRAPH-BENCH-01` i `GRAPH-BENCH-02` w `infratwin-compute-lab` (`-74.1%` RAM stosu E2E, `-90.8%` idle RAM, `-86.3%` cold start, `3.0x` szybsze `GET /graph`, `4.9x` szybsze `PUT /model`, `978x` szybszy lokalny blast radius):

1. **Natywny silnik grafowy `PgNativeGraphEngine` jako domyślny (`GRAPH_ENGINE=pg_native`):**
   - Endpointy `GET /api/v1/twins/{id}/graph` i `GET /api/v1/twins/{id}/components/{cid}/impact` działają za interfejsem `GraphEngine` (`app/domain/graph_engine.py`) na bazie danych PostgreSQL 17 i pamięci podręcznej LRU `RevisionGraphCache` kluczowanej `(twin_id, revision)` z ochroną single-flight przed cache stampede oraz inwalidacją metadanych `ComponentType` (`REV-14`).
   - Zapis modelu i operacje na twinach synchronicznie aktualizują `twin.graph_revision = twin.revision`, nie tworząc wierszy w `outbox_events` ani nie wymagając procesu `graph-worker` ani kontenera Neo4j.
2. **Trwałe usunięcie legacy Neo4j i Outbox (Etap 3, migracja `0020`):**
   - Usługi `neo4j*` i `graph-worker*`, wolumeny `neodata*`, zmienne `NEO4J_*`, legacy moduły (`neo4j_graph.py`, `graph_worker.py`, `rebuild_graph.py`, `Neo4jLegacyGraphEngine`), pakiet `neo4j` z lockfile'ów oraz testy `neo4j_legacy` zostały trwale usunięte. Migracja Alembic `0020` usuwa nieużywaną tabelę `outbox_events` i kolumnę `digital_twins.graph_revision` (przy zachowaniu pola `graph_revision == revision` w JSON `twin_view()` dla wstecznej kompatybilności UI).
   - Zmiana nie modyfikuje silników symulacji ani definicji produktu `neo4j` w katalogu modelowanych komponentów IT.
3. **Skompresowana historia rewizji `P07` (Etap 2, migracja `0019`):**
   - Tabela `graph_revisions` (`app/domain/graph_revisions.py`) utrwala periodyczne checkpointy (`k=25`), przyrostowe delty (`json+zlib`) i bezkosztowe wiersze `noop` wykrywane po kanonicznym SHA-256, obok wstecznie kompatybilnej tabeli `snapshots`.
   - `PgNativeGraphEngine` obsługuje odczyty historyczne (`?revision=N`) dla `/graph` i `/impact`, a endpointy `/revisions`, `/revisions/{revision}` oraz `/revisions/deltas?since_revision=R` umożliwiają audyt i synchronizację przyrostową bez Neo4j.

## ADR-013: Wielokryterialna Analiza Ścieżek Ataku (Multi-Criteria Attack Path Analysis)
Rozbudowa istniejącego `Simulation Engine` o generyczny mechanizm rankingu wielokryterialnego oraz izolowaną analizę indywidualnych scenariuszy ścieżek ataku bez tworzenia odrębnego silnika symulacyjnego ani nowych migracji bazodanowych (zachowana pełna kompatybilność z migracją `0019` i zbiorczą symulacją `simulate_attack()`).

1. **Podział odpowiedzialności na dwa współdzielone pakiety domenowe:**
   - `backend/app/domain/sim_engine/ranking/` (`models.py`, `criteria.py`, `registry.py`, `normalization.py`, `diversity.py`, `ranking.py`): generyczny, niezależny od domeny rdzeń rankingowy obsługujący rejestr kryteriów (`CriterionRegistry`), niezależne rankingi Top-K (`1–20`, domyślnie `5`), deterministyczne rozstrzyganie remisów, rozróżnienie **Strict Ranking** vs **Diverse Ranking** (podobieństwo Jaccarda po węzłach i relacjach), **Custom Weighted Ranking** (walidacja/normalizacja wag, jawna polityka brakujących danych, ostrzeżenia o korelacji i porównywalności między snapshotami, dekompozycja wkładów per kryterium) oraz funkcję `extract_pareto_front()` gotową na przyszłe domeny (awarie, migracje, odtwarzanie, optymalizacja kosztów i skalowanie).
   - `backend/app/domain/sim_engine/attack_paths/` (`models.py`, `identity.py`, `constraints.py`, `search.py`, `evaluation.py`, `analyzer.py`): 6-etapowy pipeline analizy ścieżek:
     1. *Candidate Generation* — sprawiedliwy round-robin BFS po punktach wejścia z deduplikacją po `(node_ids, edge_ids)` (zachowanie równoległych relacji), ochroną przed cyklami, budżetem (`max_depth`, `max_expansions`, `max_candidates`, `max_slack_hops`, `max_visits_per_node`, `max_wall_time_ms`, `max_memory_mb`) i pełnymi metadanymi kompletności (`search_complete`, `ranking_scope`, `termination_reason`, `entry_coverage`). Istniejące `extract_bounded_attack_paths()` deleguje bezpośrednio do tego mechanizmu.
     2. *Path Validation* — jawne rozróżnienie ścieżek `model_allowed`, `conditional` (niepełne/nieokreślone parametry, np. nieznany `inspection_mode` na `PROTECTED_BY`) oraz `blocked` (zablokowanych przez `RelationshipContract` lub aktywne bariery prewencyjne), z zachowaniem rozdzielenia DoS od kompromitacji oraz trybu `deterministic` vs `legacy_heuristic`.
     3. *Path Metrics Evaluation* & 4. *Scenario Impact Evaluation* — leniwa (wykonywana wyłącznie dla etapów wymaganych przez wybrane kryteria) oraz izolowana ocena każdej ścieżki bez mutacji modelu bazowego, z wykorzystaniem istniejących modułów (`attack_sim.py`, `threat_engine.py`, `risk_calc.py`, `cost_models.py`, `relationship_contracts.py`).
     5. *Multi-Criteria Ranking* & 6. *Result Aggregation* — wszystkie rankingi referencjonują wspólną mapę `paths` po deterministycznym, adresowanym treścią identyfikatorze `ap_<16hex>` niezależnym od pozycji w rankingu i oddzielonym od `evaluation_version` / `evaluation_digest`.
2. **Rygor metodologiczny (23 zarejestrowane kryteria w 5 kategoriach):**
   - Brak danych nigdy nie jest zamieniany na `0` — nieobecne dane oznaczają `MetricPresence.UNAVAILABLE` / `UNKNOWN` z jawną przyczyną.
   - `expected_financial_loss` pozostaje jawnie `unavailable` do czasu wprowadzenia skalibrowanego modelu probabilistycznego (TEF/ARO); straty scenariuszowe prezentowane są jawnie jako `worst_case_financial_loss`, w rozróżnieniu od `recovery_cost` i `downtime_cost`.
   - `residual_risk` i `inherent_risk` stosują agregację skalibrowaną względem długości (`0.60 * max + 0.40 * mean`, skala `0–25`), eliminując premiowanie długich ścieżek.
   - `overall_risk` łączy cztery ortogonalne filary (ekspozycja, konsekwencje operacyjne, dane/biznes, łatwość topologiczna), ograniczając podwójne liczenie skorelowanych metryk.
3. **Integracja API i UI (2D + 3D bez duplikacji obliczeń):**
   - Wstecznie kompatybilne endpointy `GET /api/v1/simulations/attack-paths/criteria`, `POST /api/v1/simulations/attack-paths`, `POST /api/v1/twins/{twin_id}/security/assessments/{assessment_id}/attack-paths` oraz opcjonalne rozszerzenie `POST /api/v1/simulations/attack` (`include_path_analysis`) i `GET /api/v1/twins/{twin_id}/security/assessments/{assessment_id}/diagram`.
   - Wspólny komponent `AttackPathExplorer` zintegrowany z `AttackSimulatorTab` i `ThreatDiagramCanvas`, współdzielący wybór ścieżki (`selectedAttackPathId`) z nakładką 2D (`overlayEngine.ts`) i widokiem 3D (`overlay3dAdapter.ts`) przy zachowaniu rozdzielenia ścieżki scenariusza od obszaru konsekwencji (blast radius) i opcjonalnej heatmapy.
4. **Pomiary wydajnościowe (`backend/scripts/benchmark_attack_paths.py`, Python 3.13, `tracemalloc` aktywny, 5 kryteriów domyślnych, `max_expansions=2000`, `max_candidates=250`):**
   - `100` komponentów (`sparse`/`medium`/`dense`): `162–1254 ms`, szczyt `1.21–5.86 MB`.
   - `1 000` komponentów (`sparse`/`medium`/`dense`): `1749–2937 ms`, szczyt `9.29–10.99 MB`.
   - `5 000` komponentów (`sparse`/`medium`): `2158–2478 ms`, szczyt `12.42–13.90 MB`.
   - `10 000` komponentów (`sparse`/`medium`): `2665–3107 ms`, szczyt `15.81–19.12 MB`.
   - Leniwa ewaluacja (1 000 komponentów, 250 kandydatów): `1` kryterium topologiczne `eval=64.74 ms` vs `5` kryteriów z blast radius i ekonomią `eval=1260.87 ms` (**~19.5× szybciej**).
5. **Spójność metodologiczna i zunifikowany zakres wyników (`Result Scope`, `AttackResultScope`):**
   - Rozdzielono jawnie nazewnictwo i kontekst wyników na dwa niezależne zakresy: **Global Attack Propagation** (*Globalna propagacja ataku* — wielopunktowa propagacja kolejką priorytetową w stylu Dijkstry) oraz **Individual Attack Scenario** (*Indywidualny scenariusz ataku* — ograniczony Round-Robin BFS + izolowana ewaluacja ścieżki i ranking wielokryterialny Top K). Zastąpiono nazwę trybu *Kill Chain* pojęciami **Global Propagation Trace** (z jawną informacją o rekonstrukcji z wyników propagacji, przy zachowaniu wstecznie kompatybilnego pola API `kill_chain`) oraz **Individual Scenario Trace** (`path.steps`).
   - Adapter prezentacyjny (`frontend/src/utils/attackResultScope.ts`) wymusza twardą izolację danych — widok `individual_scenario` nie czyta globalnych pól `result.summary`, `result.financial_impact`, `result.cost_ledger`, `result.legal_penalties` ani `result.data_breaches`, a `CostLedgerModal` prezentuje wyłącznie wyliczone podsumowanie ekonomiczne scenariusza z jawnym statusem 7-stanowym (`Available`, `Estimated`, `Conditional`, `Not evaluated`, `Unavailable`, `Not applicable`, `Error`) oraz utrzymuje `Expected Financial Loss` jako `Unavailable`.
   - Dodano zwijany panel **Analysis Methodology** (domyślnie zwinięty) zasilany rzeczywistymi metadanymi uruchomienia (`result.methodology` oraz `metadata.search_options`), zunifikowane odtwarzanie krokowe dla obu trybów (zatrzymywane przy zmianie zakresu), 3 jawne tryby heatmap (`Global Propagation`, `Individual Scenario Impact`, `Ranked Scenarios Coverage`), metodologicznie weryfikowane **Scenario Comparison** (ścieżki vs ścieżki oraz ścieżka vs globalna propagacja) oraz endpoint `POST /api/v1/simulations/attack-paths/evaluate` umożliwiający dogranie brakujących konsekwencji (`Evaluate Additional Consequences`) dla pojedynczego scenariusza bez ponownego przeszukiwania grafu.

## ADR-014: Rozszerzalne modele propagacji awarii, współdzielone reguły logiczne i porównywanie modeli (`Failure Simulation Module`)
Szczegółowa specyfikacja formalna, pseudokod, ograniczenia, instrukcja dodawania modeli Etapu 2 oraz wyniki benchmarków znajdują się w [FAILURE_PROPAGATION_MODELS.md](FAILURE_PROPAGATION_MODELS.md). Rozbudowa zachowuje **jeden wspólny Simulation Engine** oraz **jeden moduł Failure Simulation** i **jedną zakładkę Failure Simulation** bez tworzenia osobnych silników ani osobnych zakładek per algorytm oraz bez nowych migracji bazodanowych (zachowana pełna zgodność z łańcuchem migracji do `0021`):

1. **Strategy Pattern i współdzielona niemodyfikowalna topologia (`backend/app/domain/sim_engine/failure_propagation/`):**
   - `SharedFailureTopology` (`topology.py`): budowana raz per scenariusz lub porównanie bez mutacji `Model` — indeksuje znormalizowane kierunki przyczynowe relacji (`HOSTED_ON`, `REQUIRES`, `READS_WRITES`, `ROUTES_TO`, `CALLS_API`, `CONNECTS_TO`, `AUTHENTICATES_VIA`, `OPTIONAL`, `FAILOVER_TO`, `REPLICATES_TO`, `BACKED_UP_BY`), wykrywa składowe cykliczne (iteracyjny Tarjan SCC), wyznacza transytywne domeny awarii (`host:*`, `storage:*`, `net:*`, `phys:*`, `fd:*`) oraz realizuje 5-poziomową hierarchię pierwszeństwa konfiguracji z pełnym raportem pochodzenia (`config_provenance`).
   - Rejestr strategii `PropagationModelRegistry` (`strategies.py`) z trzema deterministycznymi modelami propagacji:
     1. `deterministic_bfs` (*Deterministic Cascade (BFS)*, domyślny) — 100% kompatybilność wsteczna z dotychczasowymi scenariuszami oraz jawny tryb `compatibility_mode: "standard" | "legacy_v1"`.
     2. `weighted_cascade` (*Weighted Dependency Cascade*) — propagacja ciągłej degradacji $d_v \in [0, 1]$ z 3 operatorami agregacji (`maximum` [domyślny], `capped_sum`, `multiplicative_complement` — jawnie oznaczony jako operator algebraiczny, NIE prawdopodobieństwo), synchronicznym wyznaczaniem punktu stałego Jacobiego $O(|V_{\text{dirty}}|)$ z przyrostową detekcją oscylacji (128-bitowy token Zobrista) oraz oznaczaniem niezbiegłych węzłów jako `indeterminate`.
     3. `linear_threshold` (*Linear Threshold Cascade*) — rozróżnienie klasycznego binarnego wariantu `classic_ltm` od wariantu rozszerzonego `extended_infrastructure`, progi degradacji i pełnej awarii ($\theta_{\text{deg}} \le \theta_{\text{fail}}$, nierówność nieostra $\ge$), opcjonalna normalizacja wag wyłącznie dla krawędzi nie-twardych (`none`, `per_component`, `per_group`).
2. **Współdzielone reguły zależności logicznych i rozdzielone mechanizmy odporności (`resilience_rules.py`):**
   - Wspólne dla wszystkich modeli grupy logiczne `AND`, `OR`, `K_OF_N`, `QUORUM`, `ACTIVE_STANDBY` (w tym wiele niezależnych grup na jednym komponencie) z ochroną przed maskowaniem twardych zależności przez niską wagę lub wysoki próg oraz bez podwójnego naliczania krawędzi objętych grupami.
   - Rozdzielenie pojęć **HA**, **Failover (`FAILOVER_TO`)**, **Replikacja (`REPLICATES_TO`)** oraz **Backup (`BACKED_UP_BY`)**: uwzględnienie realnej liczby replik, quorum, wspólnych hostów/storage/domen awarii, zależności węzła zapasowego, trybu przełączenia i opóźnienia replikacji; backup nigdy nie zatrzymuje propagacji niedostępności usługi.
3. **Wspólny kontrakt wynikowy, wyjaśnialność, porównywanie modeli i wizualizacja 2D/3D:**
   - Rozszerzone API (`GET /api/v1/simulations/failure/models`, `POST /api/v1/simulations/failure`, `POST /api/v1/simulations/failure/compare`, `POST /api/v1/projects/{pid}/twins/{tid}/simulations/visualize`) zachowujące 9-wymiarowy stan `ComponentState`, rozróżniające czas obliczeń, abstrakcyjny numer iteracji, estymowany czas przestoju i `simulated_time_ms: null`.
   - Rozbudowa zakładki `FailureSimulatorTab.tsx` (selektor modelu, dynamiczne parametry + zwijane `Advanced Settings`, ostrzeżenia o brakujących wagach/progach, filtry stanu i iteracji, panel wyjaśnialności per komponent oraz tryb `Porównaj modele` z tabelą metryk i wizualizacją różnic na wspólnym grafie 2D/3D przez `overlayEngine.ts` i `overlay3dAdapter.ts`).
   - Eliminacja odkrytego wąskiego gardła $O(V^2)$ w `hierarchy.py:compute_parent_rollups()` (zastąpienie skanowania całego grafu dla każdego węzła bezpośrednim indeksem `direct_children` i kolejką `deque`).
   - Przygotowanie interfejsu `FailurePropagationStrategy` pod przyszłe modele Etapu 2 (Load Redistribution / Motter–Lai, Independent Cascade, Hybrid Cascade) oraz traktowanie Monte Carlo i Discrete Event Simulation jako zewnętrznych strategii wykonania owijających dowolną strategię propagacji.
4. **Pomiary wydajnościowe (`backend/scripts/benchmark_failure_propagation.py`, Python 3.13.17, Windows 11, 60 scenariuszy, pełny JSON w `docs/experiments/benchmarks/failure-propagation-benchmarks.json`):**
   - `100` komponentów (6 topologii): `prep=2.84–19.50 ms`, czysta propagacja `BFS=1.55–6.10 ms`, `Weighted=1.89–16.65 ms`, `LTM=2.43–27.18 ms`, szczyt `0.12–0.77 MB`.
   - `1 000` komponentów (6 topologii, do `5 979` relacji): `prep=27.60–126.13 ms`, czysta propagacja `BFS=10.16–87.56 ms`, `Weighted=14.20–23.00 ms`, `LTM=14.43–301.55 ms`, szczyt `1.00–8.13 MB`.
   - `10 000` komponentów (6 topologii, do `59 979` relacji): `prep=232.05–1 161.54 ms`, czysta propagacja `BFS=81.45–558.96 ms`, `Weighted=124.37–198.15 ms`, `LTM=127.10–385.90 ms`, szczyt `9.55–37.18 MB`.
   - `100 000` komponentów (`sparse` 148,4k rel. / `hierarchical` 105k rel., jądro propagacji): `prep=1.93–2.76 s`, propagacja `BFS=0.78–4.94 s`, `Weighted=1.50–2.32 s`, `LTM=1.12–1.54 s`, szczyt `100.30–247.41 MB`.

## ADR-015: Walidacja empiryczna silników obliczeniowych na podstawie historycznych incydentów IT (`Historical Case Studies`)
Szczegółowa specyfikacja decyzji znajduje się w [ADR-015-empirical-validation.md](ADR-015-empirical-validation.md), a metodologia i raport wyników Iteracji 1 w [docs/empirical_validation/METHODOLOGY.md](empirical_validation/METHODOLOGY.md). Decyzja wprowadza trzecią, niezależną warstwę weryfikacji bez tworzenia równoległego silnika symulacyjnego ani nowych migracji bazodanowych:

1. **Rozdzielenie trzech niewymiennych warstw weryfikacji:**
   - *API Reference Oracles* (`backend/tests_reference/test_reference_oracles.py`),
   - *Engine Reference Oracles* (`backend/tests_reference/test_optimization_oracles.py`),
   - *Empirical Validation* (`backend/app/domain/empirical/`, wersjonowany rejestr `backend/case_studies/`, pakiet testów `backend/tests_empirical/`).
2. **Wykorzystanie istniejących silników i minimalne rozszerzenia domenowe:**
   - `EmpiricalValidationRunner` uruchamia bez mutacji modelu źródłowego (weryfikacja SHA-256) publiczne kontrakty obu istniejących ścieżek: `failure_sim` (`deterministic_bfs`, `weighted_cascade`, `linear_threshold`) oraz `SimulationRuntime` (`propagation`, `discrete_events`, `run_uncertainty_variants`).
   - Rozszerzenia domenowe P0: opcjonalna właściwość `traffic_share_pct` i `weighted_blast_radius_pct` (z `DataPresenceState`), konfigurowalny horyzont `max_sim_time_ms` w `ResourceLimits`, typy infrastruktury fizycznej/szkieletowej/konsensusu (`backend/registry/components/physical_and_backbone.yaml`) oraz obsługa `MANAGED_BY.fail_safe_data_plane` i opcjonalnego `failed_domain_ids`.
3. **Rygor pochodzenia danych, 6-stanowe metryki, anty-tautologia i analiza wrażliwości:**
   - Klasy pochodzenia `EmpiricalProvenanceClass` (`OBSERVED`, `DERIVED`, `ASSUMED`, `UNKNOWN`) rozdzielone od `DataPresenceState` i `ValueProvenance`.
   - 6 formalnych statusów (`MATCH`, `PARTIAL_MATCH`, `MISMATCH`, `INSUFFICIENT_DATA`, `UNSUPPORTED`, `NOT_EVALUATED`), bez arbitralnego zagregowanego wyniku, bez włączania nieobserwowanych węzłów do `TN`, ze strażnikiem anty-tautologicznym i ochroną zakresu porównywalności (`comparability_scope`).
4. **Integracja UI i bramki CI/CD:**
   - Podkategoria `Historical Case Studies` w istniejącym `TemplatesModal.tsx` (100% parytetu i18n PL/EN, RBAC, import niezależnej kopii, uruchamianie walidacji i porównanie *Before/After* dla Cloudflare 2023/2024).
   - Rozdzielenie twardych bramek CI (schematy, pochodzenie, anty-tautologia, determinizm, offline-only w `tests_empirical/` + `test_optimization_oracles.py`) od nieblokującego raportu zgodności empirycznej.
