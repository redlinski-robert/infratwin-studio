# ADR-006: Wspólny model domenowy semantyki bezpieczeństwa i symulacji

Status: Zaakceptowany projekt (Milestone A - Semantic Foundation)
Data: 2026-12-01
Powiązane decyzje: DOM-01 (semantyka Environment), DOM-04 (`project_components`), DOM-05 (bezpośrednie warianty projektu), DOM-03 (`SecurityContext`), ANA-01 (`AnalysisResult` / `FindingDisposition`).

## Kontekst

Obecna baza kodu przechowuje podatności (`vulnerabilities`) oraz błędy konfiguracji (`misconfigurations`) wyłącznie jako globalne definicje katalogowe. Brakuje trwałych instancji przypisanych do konkretnego komponentu w granicach projektu oraz osobnej warstwy obserwacji i dowodów. W tabeli `threat_findings` historyczny wynik analizy miesza się z mutowalnym stanem triage.

Silniki `attack_sim.py` i `failure_sim.py` operują na niejednolitych, uproszczonych reprezentacjach stanu. Bez twardego rozdzielenia definicji, instancji, obserwacji, stanu infrastruktury, zdarzeń i reguł przejścia wykrycie podatności lub błędu konfiguracji może zostać niepoprawnie utożsamione z faktyczną kompromitacją albo awarią komponentu.

## Decyzja

Ustanawiamy jeden wspólny model domenowy dla bezpieczeństwa, dostępności i symulacji deterministycznych oparty na sześciu rozdzielonych pojęciach podstawowych oraz ujednoliconym słowniku pojęć produktu.

### 1. Słownik kanoniczny

| Pojęcie kanoniczne | Zakres i odpowiedzialność |
|---|---|
| `Component` | Instancja zasobu infrastruktury w konkretnym wariancie modelu (`digital_twins`), powiązana z trwałą tożsamością projektu `component_uid` (`project_components.uid`). |
| `ComponentType` | Wersjonowany typ katalogowy określający schemat właściwości, kategorię, rolę zasobową, kontrakty i wspierane wymiary stanu. |
| `Capabilities` | Zbiór możliwości oferowanych lub wymaganych przez komponent (np. `read`, `write`, `replication`, `authentication`, `routing`), umożliwiający modelowanie degradacji częściowej. |
| `Configuration` | Deklarowana konfiguracja właściwości komponentu i relacji w danej rewizji modelu, oddzielona od zaobserwowanego stanu środowiska i od stanu symulacji. |
| `State` | Wielowymiarowy stan komponentu w czasie wykonania (dostępność, poufność, integralność, wykonanie, bezpieczeństwo, łączność, dane, replikacja, odzyskiwanie), rozdzielający stan operacyjny od stanu bezpieczeństwa. |
| `TypedRelationship` | Kierunkowa, typowana krawędź między komponentami wraz z walidowanymi parametrami protokołu, uwierzytelniania i ochrony. |
| `RelationshipContract` | Formalna definicja semantyki typu relacji: dozwolone końce, kardynalność, zakaz lub obsługa cykli oraz macierz propagacji i blokowania zdarzeń per wymiar. |
| `Definitions` | Wersjonowane wpisy katalogowe (podatności, błędy konfiguracji, zagrożenia, zabezpieczenia, tryby awarii) opisujące ogólny wzorzec, niezależne od konkretnego projektu. |
| `Instances` | Trwałe wystąpienia podatności (`VulnerabilityInstance`), błędów konfiguracji (`MisconfigurationInstance`) lub wdrożonych zabezpieczeń (`SecurityControlInstance`) powiązane z `project_id` i `component_uid`. |
| `Observations` | Fakty i dowody pozyskane ze źródeł zewnętrznych lub audytów (`InfrastructureObservation`), opatrzone siedmioma atrybutami pochodzenia, aktualności i niepewności. |
| `SimulationEvent` | Zdarzenie wejściowe lub wygenerowane w toku symulacji w określonym czasie symulacyjnym (`timestamp_sim_ms`), posiadające jawnego sprawcę i powiązanie przyczynowe (`caused_by_event_id`). |
| `TransitionRule` | Deklaratywna, deterministyczna reguła opisująca warunki wstępne i efekty przejścia stanu w odpowiedzi na zdarzenie lub warunek topologiczny. |
| `Scenario` | Nazwana definicja założeń symulacji (zdarzenia inicjujące, nadpisania parametrów, polityka danych nieznanych) przypięta do rewizji lub snapshotu bez mutacji aktywnego modelu. |
| `Snapshot` | Niezmienny zapis modelu i jego rewizji w punkcie czasu (`snapshots`), używany jako stabilna baza odtwarzalnych analiz. |
| `Model` | Formalna definicja algorytmu lub zestawu reguł symulacyjnych (`SimulationModel`) o jawnej klasie metodologicznej i statusie walidacji. |
| `Execution` | Pojedyncze, izolowane uruchomienie modelu na określonym snapshotcie lub rewizji z zarejestrowanymi wersjami katalogów i limitami zasobów. |
| `Result` | Niezmienny wynik analizy lub symulacji (`AnalysisResult`), oddzielony od bieżącej dyspozycji użytkownika (`FindingDisposition`). |
| `Trace` | Deterministyczny ślad przyczynowy zdarzeń, ocenionych reguł i zmian wymiarów stanu wyjaśniający wynik wykonania. |
| `ReferenceScenario` | Wzorcowy graf i oczekiwany wynik niezależnego orakla służący do weryfikacji regresyjnej i promocji statusu walidacji modelu. |

### 2. Twardy niezmiennik: detekcja nie jest kompromitacją ani awarią

1. Wykrycie podatności (CVE) lub błędu konfiguracji tworzy wyłącznie rekordy `Instances` oraz opcjonalnie `Observations` w zakresie `project_id`.
2. Utworzenie lub aktualizacja `VulnerabilityInstance`, `MisconfigurationInstance` lub `InfrastructureObservation` nigdy nie zmienia automatycznie wymiaru `security` komponentu na `compromised` ani wymiaru `availability` na `unavailable`.
3. Zmiana stanu `State` może nastąpić wyłącznie podczas jawnego `Execution` przez uruchomienie `TransitionRule` po spełnieniu warunków wstępnych (osiągalność, brak blokujących zabezpieczeń, aktywne zdarzenie `SimulationEvent`) albo w wyniku jawnie udokumentowanego zdarzenia incydentalnego.

### 3. Siedem wymaganych atrybutów obserwacji

Każda obserwacja (`InfrastructureObservation`) zapisuje i waliduje siedem obowiązkowych atrybutów:

1. `source`: źródło obserwacji (np. `manual`, `ansible_facts`, `proxmox_api`, `config_audit`, `scanner_import`).
2. `observed_at`: czas pozyskania faktu (znacznik czasu UTC ze strefą czasową).
3. `scope`: jawny zakres obserwacji (`project`, `twin`, `component`, `relationship`, `zone`) z odniesieniem do `twin_id`, `component_uid`, `model_revision` lub `snapshot_id`.
4. `evidence`: ustrukturyzowany dowód (typ dowodu, skrót, referencja, opcjonalny fragment danych oraz suma kontrolna).
5. `freshness`: czas ważności (`ttl_seconds`, `expires_at`) oraz jawny status aktualności (`fresh`, `stale`, `expired`, `unknown`).
6. `verification_status`: status weryfikacji faktu (`unverified`, `declared`, `corroborated`, `verified`, `contradicted`, `retracted`).
7. `uncertainty`: jawny poziom niepewności (`certain`, `high`, `medium`, `low`, `unknown`), opcjonalna wartość zaufania w przedziale `[0.0, 1.0]` i notatka metodologiczna.

### 4. Podział odpowiedzialności w PostgreSQL (bez eksplozji tabel)

Zamiast mnożyć osobne tabele dla każdego typu zdarzenia lub źródła skanowania, grupujemy trwałe rekordy według cyklu życia i granic integralności w obrębie `project_id`:

- `infrastructure_observations`: wspólny dziennik obserwacji przypięty do `project_id` i opcjonalnie `component_uid` (`project_components.uid`) oraz `twin_id`/`snapshot_id`. Zastępuje doraźne pola opisowe dla faktów bezpieczeństwa i konfiguracji, pozostając zgodny ze ścieżką obserwacji historycznych (`proxmox_observations`, przyszłe `SYNC-01`).
- `vulnerability_instances`: trwałe wystąpienia podatności (`cve_id` -> `vulnerabilities.cve_id`) powiązane z `(project_id, component_uid)` ze statusem zgodnym z VEX (`detected`, `confirmed`, `under_investigation`, `not_affected`, `fixed`), uzasadnieniem VEX i referencją do `source_observation_id`.
- `misconfiguration_instances`: trwałe wystąpienia błędów konfiguracji (`misconfiguration_code` -> `misconfigurations.code`) powiązane z `(project_id, component_uid)` ze statusem cyklu życia (`detected`, `confirmed`, `remediated`, `accepted`, `false_positive`) i referencją do `source_observation_id`.

Wszystkie operacje zapisu i odczytu weryfikują przynależność `component_uid`, `twin_id`, `snapshot_id` i `source_observation_id` do tego samego `project_id`. Próba odwołania do identyfikatora z innego projektu kończy się błędem izolacji bez ujawniania istnienia zasobu.

### 5. Zgodność z powiązanymi obszarami modelu

- **DOM-01 (Environment)**: semantyka bezpieczeństwa i obserwacje wiążą się z projektem (`project_id`), wariantem (`twin_id`) i trwałą tożsamością (`component_uid`), a nie z wymuszonym obiektem `Environment`.
- **DOM-03 (`SecurityContext`)**: brak zadeklarowanego pola bezpieczeństwa lub obserwacji traktowany jest jako `unknown` (logika trójwartościowa), nie jako ciche `false`. Przypisanie do strefy bezpieczeństwa wymaga rozróżnienia statusu zadeklarowanego od zweryfikowanego dowodem.
- **DOM-04 (`project_components`)**: zasób współdzielony między wariantami jednego projektu ma jeden `component_uid`, co pozwala utrzymywać spójny rejestr wykrytych podatności, misconfigów i obserwacji bez ich powielania.
- **VER-01 / VER-02 (rewizje i snapshoty)**: obserwacje i wyniki mogą wskazywać konkretną `model_revision` lub `snapshot_id`, zachowując odtwarzalność analiz historycznych.
- **ANA-01 (`AnalysisResult` / `FindingDisposition`)**: wyniki wykonania pozostają niezmienne, a decyzje analityka (status VEX, akceptacja ryzyka, notatki) przechowuje się w warstwie instancji i dyspozycji.

### 6. Konwencje jednostek i spójność wymiarów stanu

- Jednostki dziesiętne (SI: `KB=1000 B`, `MB=1000^2 B`, `GB=1000^3 B`, `TB=1000^4 B`) odróżnia się jawnie od binarnych (IEC: `KiB=1024 B`, `MiB=1024^2 B`, `GiB=1024^3 B`, `TiB=1024^4 B`).
- W wielowymiarowym modelu stanu (`ComponentState`) wymiar `availability` opisuje zdolność świadczenia funkcji usługi, wymiar `execution` opisuje stan procesu lub środowiska uruchomieniowego (np. `running`, `degraded`, `crashed`, `stopped`, `throttled`), a wymiar `security` opisuje integralność zaufania i kompromitację. Reguły spójności dopuszczają stan `availability=operational` przy `security=compromised` oraz `availability=unavailable` przy `security=trusted`, natomiast nie dopuszczają sprzeczności typu `execution=crashed` przy jednoczesnym `availability=operational` dla pojedynczego procesu bez redundancji.

## Konsekwencje

- Wszystkie kolejne moduły semantyki (kontrakty komponentów, katalogi, reguły AST/DSL, silniki symulacji i migrator katalogów) korzystają z jednego zestawu pojęć i schematów z `backend/app/domain/semantics/`.
- Istniejące API oraz modele 0.1 zachowują pełną kompatybilność wsteczną. Wpisanie danych do nowych tabel nie zmienia bieżących tabel `components`, `threat_findings` ani `vulnerabilities`.
- Walidacja Pydantic sprawdza poprawność formalną schematu i nie nadaje definicjom statusu przetestowanego referencyjnie ani potwierdzonego empirycznie.
