# Strategia walidacji modeli symulacyjnych, ograniczenia i Quality Gates (SIM-QA)

Dokument określa strategię walidacji modeli i definicji symulacyjnych (`SIM-QA-01`), jawne ograniczenia metodologiczne (`SIM-QA-34`), żywą macierz pokrycia wymagań testami (`SIM-QA-35`) oraz bramki jakości publikacji modeli (`SIM-QA-36`).

## 1. Pięć poziomów poprawności (SIM-QA-01)

Poprawność modelu symulacyjnego nie jest pojęciem binarnym. Rozdzielamy pięć niezależnych poziomów weryfikacji:

| Poziom | Zakres weryfikacji | Podstawowe narzędzia | Czego NIE dowodzi |
|---|---|---|---|
| 1. Poprawność implementacji (`implementation`) | Brak wyjątków runtime, poprawna serializacja JSON, brak wycieków między projektami, zgodność z linterem. | `pytest`, `ruff`, testy API i izolacji `project_id`. | Poprawności fizycznej, zgodności reguł z rzeczywistością ani kompletności katalogu. |
| 2. Poprawność formalna (`formal`) | Spójność typów, zakresów, jednostek fizycznych, logiki trójwartościowej, zakaz cykli zagnieżdżenia, brak sprzecznych warunków, brak dzielenia przez zero i brak konfliktów efektów. | Walidator schematu (`SIM-QA-02`), walidator semantyczny pre-run (`SIM-QA-03`), testy property-based (`Hypothesis`). | Prawdziwości założeń dziedzinowych ani kalibracji w realnej infrastrukturze. |
| 3. Poprawność algorytmiczna (`algorithm`) | Zgodność wyniku silnika z niezależnymi oraklami referencyjnymi na grafach wzorcowych, determinizm powtórzeń i własności metamorficzne. | Pakiet orakli `SIM-QA-ORACLES` (`INFRA-128`), testy metamorficzne i różnicowe (`INFRA-129`). | Realistyczności uproszczeń modelu w środowisku produkcyjnym. |
| 4. Poprawność metodologiczna (`methodological`) | Jawność założeń, rozdzielenie faktu/obserwacji od symulowanego stanu, jawna obsługa brakujących danych (`UNKNOWN` / `INDETERMINATE`), udokumentowane ograniczenia i brak fałszywych heurystyk. | Przegląd ADR, audyt definicji katalogowych, dokumentacja ograniczeń (`SIM-QA-34`). | Potwierdzenia zachowania w realnym laboratorium sieciowym. |
| 5. Poprawność empiryczna (`empirical`) | Powtarzalna zgodność przewidywań modelu z wynikami (5a) kontrolowanych eksperymentów w odizolowanym laboratorium topologii oraz (5b) udokumentowanych historycznych awarii infrastruktury IT. | (5a) Eksperymenty laboratoryjne (`INFRA-132`, `ExperimentalLabEvidence`); (5b) Rejestr przypadków historycznych i runner walidacji empirycznej (`ADR-015`, `HistoricalEmpiricalEvidence`, `backend/tests_empirical/`). | Uniwersalności poza przetestowanymi topologiami, wersjami oprogramowania i zakresem udokumentowanych obserwacji. |

### 1.1. Trzy rozdzielone warstwy weryfikacji (ADR-015)

W codziennej pracy inżynierskiej i w pipeline CI rozdzielamy trzy niewymienne warstwy:
1. **API Reference Oracles** (`backend/tests_reference/test_reference_oracles.py`) — poprawność kontraktów HTTP API i brak ubocznej mutacji bazy danych.
2. **Engine Reference Oracles** (`backend/tests_reference/test_optimization_oracles.py`) — poprawność matematyczna, determinizm i spójność algorytmów obliczeniowych z wyroczniami referencyjnymi.
3. **Empirical Validation** (`backend/app/domain/empirical/`, `backend/case_studies/`, `backend/tests_empirical/`) — zgodność wyników symulacji z rzeczywistymi obserwacjami historycznych incydentów IT z jawnym pochodzeniem danych, strażnikiem anty-tautologicznym i analizą wrażliwości.

Żadna z tych trzech warstw nie może zastępować pozostałych.

### Zasady nadrzędne

1. Walidacja Pydantic potwierdza wyłącznie poprawność schematu (`SCHEMA_VALIDATED`) i nigdy nie oznacza poprawności naukowej ani metodologicznej.
2. Deterministyczność obliczeń zapewnia odtwarzalność wyniku dla tych samych danych wejściowych, ale nie dowodzi prawdziwości założeń modelu.
3. Definicje bez formalnych, zweryfikowanych reguł przejścia pozostają jawnie oznaczone jako `DETECTION_ONLY` lub `NOT_SUPPORTED`.

## 2. Walidacja przed uruchomieniem (SIM-QA-02, SIM-QA-03)

Przed uruchomieniem silnika symulacyjnego każde wejście przechodzi dwuetapową kontrolę realizowaną przez `backend/app/domain/semantics/pre_run_validator.py`:

- Walidacja schematu i typów: zgodność `schema_version` i wersji silnika, poprawność identyfikatorów, brak `NaN`/`Infinity`, kontrola limitów zasobów (`max_steps`, `max_events`, `max_runtime_ms`, `max_depth`) oraz uprawnień aktora.
- Walidacja semantyczna:
  - zgodność jednostek i wymiarów fizycznych (`SIM-SEM-09`),
  - spójność między polami komponentu (np. `data_size_gb <= storage_gb`),
  - brak wiszących odwołań do nieistniejących komponentów, relacji lub parametrów,
  - zgodność stanów, wymiarów i `capabilities` z `ComponentContract` (`SIM-SEM-07/10/12`),
  - zgodność relacji z `RelationshipContract` (`REL-01` / `SIM-SEM-11`), w tym twarda blokada cykli zagnieżdżenia,
  - zgodność typów portów połączeń edytora modeli,
  - wykrywanie sprzecznych warunków (np. `x == true` i `x == false`, albo `x > 10` i `x < 5`),
  - wykrywanie reguł nieosiągalnych i konfliktów efektów na tym samym wymiarze lub capability,
  - wykrywanie potencjalnie nieskończonych pętli zdarzeń bez ograniczenia kroków oraz wykrywanie dzielenia przez zero i przepełnień numerycznych.

## 3. Ograniczenia metodologiczne (SIM-QA-34)

- Deterministyczny silnik stanu modeluje zależności architektoniczne, osiągalność, efekty zabezpieczeń i propagację awarii na podstawie zadeklarowanego lub zaobserwowanego modelu. Nie zastępuje testów penetracyjnych ani testów obciążeniowych.
- Brak danych w modelu nie implikuje bezpieczeństwa ani awarii. Przy domyślnej polityce `conservative_indeterminate` nieznane pola oznaczają wynik jako `INDETERMINATE`, a warianty `pessimistic`/`optimistic` muszą jawnie raportować `assumption_applied=true` oraz listę brakujących pól.
- Jednostki dziesiętne SI (`KB/MB/GB/TB = 1000^n`) i binarne IEC (`KiB/MiB/GiB/TiB = 1024^n`) są rozróżniane jawnie; konwersje wielowalutowe pozostają poza zakresem silnika jednostek fizycznych.
- Wykrycie podatności (CVE) lub błędu konfiguracji tworzy instancję i obserwację, ale nie oznacza automatycznej kompromitacji ani niedostępności bez spełnienia warunków przejścia i wywołania zdarzenia symulacyjnego.

## 4. Bramki jakości publikacji modeli (SIM-QA-36)

Promocja statusu walidacji definicji i modeli przebiega wyłącznie sekwencyjnie:

1. `UNVALIDATED -> SCHEMA_VALIDATED`: wymaga `schema_status == VALID` oraz przejścia walidatora pre-run bez błędów (`PreRunValidationReport.valid == True`).
2. `SCHEMA_VALIDATED -> REFERENCE_TESTED`: wymaga statusu `SCHEMA_VALIDATED`, wsparcia symulacji (`SIMULATION_SUPPORTED` lub `PARTIALLY_SUPPORTED`), udokumentowanych ograniczeń, zadeklarowanych przypadków referencyjnych oraz pozytywnego wyniku niezależnego pakietu orakli `SIM-QA-ORACLES` (`passed=True`, `passed_case_count >= 1`, pokrycie zadeklarowanych przypadków referencyjnych).
3. `REFERENCE_TESTED -> EXPERIMENTALLY_VALIDATED`: wymaga statusu `REFERENCE_TESTED` oraz pozytywnego protokołu eksperymentalnego z co najmniej jedną zweryfikowaną topologią i udokumentowanymi ograniczeniami.

Pomijanie etapów promocji lub publikacja statusu `REFERENCE_TESTED` bez dowodu z `SIM-QA-ORACLES` jest blokowana programowo w `backend/app/domain/semantics/quality_gates.py`.

## 5. Macierz pokrycia wymagań SIM-* testami (SIM-QA-35)

Programowa, samoweryfikująca się macierz pokrycia jest utrzymywana w `SIM_REQUIREMENTS_COVERAGE_MATRIX` w `backend/app/domain/semantics/quality_gates.py` i sprawdzana w testach (`test_sim_qa_pre_run_and_gates.py`).

| Wymaganie | Obszar | Testy automatyczne |
|---|---|---|
| `SIM-SEM-05` | Wspólny model domenowy i ADR-006 | `backend/tests/test_sim_sem_domain_model.py` |
| `SIM-SEM-06` | Rozdzielenie definicji, instancji, obserwacji (7 atrybutów) i stanu | `backend/tests/test_sim_sem_domain_model.py` |
| `SIM-SEM-07` | 9-wymiarowy `ComponentState` (rozdzielenie `availability` i `security`) | `backend/tests/test_sim_sem_component_state.py` |
| `SIM-SEM-08` | `QuantitativeProperty`, pochodzenie, aktualność i niepewność | `backend/tests/test_sim_sem_quantities_units.py` |
| `SIM-SEM-09` | System jednostek, dokładne konwersje, `unknown`, `NaN/Inf`, dzielenie przez 0 | `backend/tests/test_sim_sem_quantities_units.py` |
| `SIM-SEM-10` | `ComponentContract` i dziedziczenie profili dla 152 typów | `backend/tests/test_sim_sem_component_state.py` |
| `SIM-SEM-11` | `RelationshipContract` (9 kategorii, propagacja per wymiar, naprawa blast radius) | `backend/tests/test_rel01_relationship_contracts.py` |
| `SIM-SEM-12` | `CapabilitySet` i częściowa degradacja (np. DB read-only) | `backend/tests/test_sim_sem_component_state.py` |
| `SIM-SEM-13` | `CatalogDefinitionEnvelope` dla 5 kategorii katalogowych | `backend/tests/test_sim_sem_catalog_contract.py` |
| `SIM-SEM-14` | Logika trójwartościowa Kleene 3VL i 4 statusy oceny reguły | `backend/tests/test_sim_sem_catalog_contract.py` |
| `SIM-SEM-15` | 4 wymiary statusów walidacji, limit Pydantic i ochrona definicji wbudowanych | `backend/tests/test_sim_sem_catalog_contract.py` |
| `SIM-SEM-16` | Kanoniczny słownik 19 pojęć w ADR-006 | `backend/tests/test_sim_sem_domain_model.py` |
| `SIM-QA-01` | Strategia 5 poziomów poprawności | `backend/tests/test_sim_qa_pre_run_and_gates.py` |
| `SIM-QA-02` | Walidator schematu wejścia symulacji | `backend/tests/test_sim_qa_pre_run_and_gates.py` |
| `SIM-QA-03` | Walidator semantyczny pre-run (sprzeczności, jednostki, cykle, konflikty, /0) | `backend/tests/test_sim_qa_pre_run_and_gates.py` |
| `SIM-QA-34` | Dokumentacja ograniczeń metodologicznych | `backend/tests/test_sim_qa_pre_run_and_gates.py` |
| `SIM-QA-35` | Samoweryfikująca się macierz pokrycia `SIM-*` | `backend/tests/test_sim_qa_pre_run_and_gates.py` |
| `SIM-QA-36` | Quality Gates publikacji modeli i blokada `REFERENCE_TESTED` bez orakli | `backend/tests/test_sim_qa_pre_run_and_gates.py` |
