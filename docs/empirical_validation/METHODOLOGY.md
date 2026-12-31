# Metodologia Walidacji Empirycznej (Empirical Validation Methodology)

Dokument definiuje oficjalną metodologię walidacji empirycznej silników obliczeniowych InfraTwin Studio zgodnie z [ADR-015](../ADR-015-empirical-validation.md) oraz [SIMULATION_VALIDATION_STRATEGY.md](../SIMULATION_VALIDATION_STRATEGY.md).

## 1. Trzy niewymienne warstwy weryfikacji

1. **API Reference Oracles** (`backend/tests_reference/test_reference_oracles.py`) — weryfikują kontrakty HTTP API, statusy odpowiedzi, serializację oraz brak niezamierzonej mutacji w bazie danych.
2. **Engine Reference Oracles** (`backend/tests_reference/test_optimization_oracles.py`) — weryfikują poprawność matematyczną, determinizm oraz zgodność algorytmów z niezależnymi wyroczniami analitycznymi na małych grafach wzorcowych.
3. **Empirical Validation** (`backend/app/domain/empirical/`, `backend/case_studies/`, `backend/tests_empirical/`) — weryfikuje, w jakim stopniu istniejące silniki obliczeniowe odwzorowują udokumentowane skutki rzeczywistych awarii infrastruktury IT i gdzie kończą się możliwości bieżącego modelu.

Żadna z warstw nie zastępuje pozostałych: zielone wyrocznie matematyczne nie dowodzą realizmu wobec awarii produkcyjnych, a zgodność z jednym historycznym incydentem nie dowodzi poprawności matematycznej silnika.

## 2. Architektura wykonania (zero równoległych silników)

`EmpiricalValidationRunner` (`backend/app/domain/empirical/runner.py`) jest deterministycznym orkiestratorem wywołującym wyłącznie publiczne kontrakty istniejących silników:
- **Ścieżka A (`failure_sim`):** `build_shared_topology()` + `simulate_failure_on_topology()` (`deterministic_bfs`, `weighted_cascade`, `linear_threshold`).
- **Ścieżka B (`SimulationRuntime`):** `world_and_uid_map_from_domain_model()` + `SimulationRuntime().execute()` (`propagation` oraz `discrete_events`) i `run_uncertainty_variants()`.

### Gwarancje procesu walidacji
1. **Brak mutacji modelu źródłowego:** każda architektura `architecture*.json` jest przed uruchomieniem odciskana kryptograficznym skrótem SHA-256 (`compute_model_sha256`), kopiowana głęboko (`model_copy(deep=True)`), a po zakończeniu symulacji weryfikowana ponownie przeciwko temu samemu SHA-256.
2. **Determinizm i kontrola losowości:** każdy scenariusz jawnie deklaruje `deterministic_seed` i `repetitions`; flaga `--verify-determinism` uruchamia wielokrotnie każdy scenariusz i sprawdza bitową identyczność wyekstrahowanych wyników.
3. **Praca w 100% offline:** testy i runner korzystają wyłącznie z lokalnych, wersjonowanych plików w `backend/case_studies/`. Pobieranie zewnętrznych raportów post-mortem w CI jest zabronione.

## 3. Rozdzielenie kalibracji od walidacji i strażnik anty-tautologiczny

W każdym pliku `scenario.yaml` występują trzy rozdzielone sekcje:
- `scenario_inputs`: parametry wejściowe definiujące bodziec awarii (np. `failed_primary_db`, `partition-duration-s = 43 s`, domena awarii `pdx04-power-cascade`).
- `calibration_parameters`: parametry kalibracyjne silnika (wymagają niezależnego uzasadnienia domenowego — zakaz dopasowania do pojedynczego incydentu).
- `imposed_end_states`: komponenty lub wielkości narzucone bezpośrednio przez wyzwalacz scenariusza.

**Reguła anty-tautologiczna (`check_anti_tautology` w `metrics.py`):**
Jeśli sprawdzenie z `validation_contract.yaml` próbuje oceniać klucz należący do `scenario_inputs`, `calibration_parameters` lub `imposed_end_states` (albo ocenia wyłącznie węzły wyzwalające), zostaje automatycznie oznaczone statusem `NOT_EVALUATED` z kodem `TAUTOLOGY_EXCLUDED`. Przykład: 43-sekundowa długość partycji sieciowej w GitHub 2018 jest parametrem wejściowym i nigdy nie jest liczona jako niezależna predykcja.

**Twardy strażnik anty-skryptowy (`load_case_study_from_dir` w `loader.py`):**
Podczas ładowania przypadku walidator odrzuca (`CaseStudyValidationError`) wszelkie reguły `transition_rules` w `scenario.yaml`, których `direct_effects`, `conditional_effects` lub `secondary_events` modyfikują stany komponentów downstream niebędących jawnym wyzwalaczem awarii. Skutki propagacji w głąb grafu muszą zawsze wynikać z natywnych silników InfraTwin (`failure_sim` oraz `SimulationRuntime(mode="propagation")` z wbudowanymi trybami `MVP_FAILURE_MODES`), a nigdy z ręcznie zakodowanego scenariusza wyników.

## 4. Zakaz dopasowania silnika pod wynik benchmarku

- Silniki obliczeniowe **nie mogą** być modyfikowane wyłącznie w celu uzyskania statusu `MATCH` w pojedynczym przypadku historycznym.
- Każde rozszerzenie silnika musi mieć niezależne uzasadnienie domenowe, matematyczne lub techniczne (jak 4 ogólne rozszerzenia P0 opisane w ADR-015).
- Rozbieżności (`PARTIAL_MATCH`, `MISMATCH`) i braki możliwości (`UNSUPPORTED`) są traktowane jako wartościowe sygnały naukowe, a nie defekty wymagające obejścia.

## 5. Analiza wrażliwości

Moduł `backend/app/domain/empirical/sensitivity.py` łączy:
1. Zadeklarowane w `assumptions.yaml` scenariusze zakłóceń (`parameter_range`, `pessimistic_assumption`, `optimistic_assumption`, `alternative_topology`, `unknown_dependency`, `unknown_data_policy`).
2. Natywny przegląd polityk 3VL `run_uncertainty_variants()` (`CONSERVATIVE_INDETERMINATE`, `OPTIMISTIC_ASSUME_SAFE`, `PESSIMISTIC_ASSUME_EXPOSED`) dla uruchomień `SimulationRuntime`.

Każdy raport rozdziela sprawdzenia na:
- **Empirycznie niezmiennicze (`empirically_invariant_check_ids`):** status nie zmienia się w żadnym scenariuszu wrażliwości.
- **Wrażliwe na założenia (`assumption_sensitive_check_ids`):** wynik zależy od przyjętego założenia lub polityki brakujących danych.
