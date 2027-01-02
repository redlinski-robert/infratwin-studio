# ADR-015: Walidacja empiryczna silników obliczeniowych na podstawie historycznych incydentów IT (Historical Case Studies)

- **Status:** Accepted
- **Data:** 2026-12-28
- **Powiązane ADR:** ADR-003, ADR-004, ADR-006, ADR-009, ADR-010, ADR-014, ADR-INFRA-395
- **PlanForge:** `INFRA-425` (Epic), `INFRA-426`..`INFRA-432`

---

## 1. Kontekst i motywacja

Dotychczasowa weryfikacja w InfraTwin Studio obejmowała testy jednostkowe/integracyjne, niezależne wyrocznie API (`backend/tests_reference/test_reference_oracles.py`), niezależne wyrocznie matematyczno-algorytmiczne silników (`backend/tests_reference/test_optimization_oracles.py`) oraz planowane syntetyczne eksperymenty laboratoryjne (`infratwin-validation-lab`, `INFRA-132`).

Brakowało jednak ustrukturyzowanej, reprodukowalnej i metodologicznie rygorystycznej warstwy **Empirical Validation**, pozwalającej porównywać predykcje istniejących silników obliczeniowych InfraTwin z rzeczywistymi skutkami udokumentowanych historycznych awarii infrastruktury IT (oficjalne raporty post-mortem, dokumentacja architektury, raporty techniczne).

Nadrzędnym celem tej decyzji jest **wiarygodność naukowa, transparentność metodologiczna i powtarzalność wyników**, a nie sztuczne dopasowanie algorytmów w celu uzyskania wysokiego wyniku benchmarku.

---

## 2. Decyzja architektoniczna

### 2.1. Trzy rozdzielone, niewymienne warstwy weryfikacji

System weryfikacji InfraTwin Studio rozróżnia trzy niezależne warstwy:

| Warstwa | Lokalizacja | Zakres odpowiedzialności | Czego NIE zastępuje |
|---|---|---|---|
| **1. API Reference Oracles** | `backend/tests_reference/test_reference_oracles.py` | Poprawność kontraktów HTTP API, stabilność odpowiedzi, brak niezamierzonej mutacji stanu w bazie. | Poprawności matematycznej modeli ani wierności wobec zdarzeń rzeczywistych. |
| **2. Engine Reference Oracles** | `backend/tests_reference/test_optimization_oracles.py` | Poprawność matematyczna, determinizm, własności formalne i zgodność algorytmów z niezależnymi wyroczniami. | Zgodności założeń modelu z rzeczywistymi awariami produkcyjnymi. |
| **3. Empirical Validation** | `backend/app/domain/empirical/`, `backend/case_studies/`, `backend/tests_empirical/` | Zgodność wyników istniejących silników z udokumentowanymi obserwacjami historycznych incydentów IT oraz jawna analiza rozbieżności i ograniczeń. | Testów kontraktowych API i formalnych wyroczni algorytmicznych. |

W ramach 5-poziomowej strategii `SIM-QA-01` ([SIMULATION_VALIDATION_STRATEGY.md](SIMULATION_VALIDATION_STRATEGY.md)) poziom 5 (`empirical`) rozdziela się na dwa komplementarne nurty:
- **Poziom 5a (`ExperimentalLabEvidence`)** — kontrolowane eksperymenty fault-injection w laboratorium kontenerowym (`infratwin-validation-lab`, `INFRA-132`).
- **Poziom 5b (`HistoricalEmpiricalEvidence`)** — walidacja empiryczna na wersjonowanych przypadkach historycznych z publicznych raportów post-mortem (`infratwin-studio/backend/case_studies/`).

### 2.2. Brak równoległego silnika symulacyjnego

`EmpiricalValidationRunner` **nie implementuje** żadnego własnego algorytmu BFS, LTM, ważonej kaskady ani failoveru. Wywołuje wyłącznie publiczne kontrakty obu istniejących ścieżek wykonawczych InfraTwin Studio:

1. **Ścieżka A (`failure_sim` / `simulate_failure_on_topology`)** — propagacja kaskadowa (`deterministic_bfs`, `weighted_cascade`, `linear_threshold`), grupy zależności (`AND`, `OR`, `K_OF_N`, `QUORUM`, `ACTIVE_STANDBY`), `SharedFailureTopology` (Tarjan SCC) oraz ważony blast radius (`weighted_blast_radius_pct`).
2. **Ścieżka B (`SimulationRuntime`)** — tryb `propagation` (`PropagationEngine`, 13 operatorów Kleene 3VL, `FailoverContract`, 12 `FailureDomainKind`, `failed_domain_ids`, `UnknownDataPolicy`) oraz tryb `discrete_events` (`SimulationEngine`, zegar logiczny `SimulationClock`, `TransitionRule`, `secondary_events`, `effect_delay`, `effect_duration`, `reversible`), a także warianty niepewności `run_uncertainty_variants()`.

Model źródłowy przypadku jest każdorazowo kopiowany głęboko (`model_copy(deep=True)`), a brak mutacji jest weryfikowany kryptograficznym skrótem SHA-256 przed i po uruchomieniu symulacji.

### 2.3. Minimalne, domenowo uzasadnione rozszerzenia silników i rejestru (Iteracja 1)

W celu umożliwienia rzetelnego modelowania wybranych mechanizmów bez hakowania silników pod konkretny incydent wprowadzono 4 ogólne, wstecznie kompatybilne rozszerzenia:

1. **Ważony blast radius (`traffic_share_pct` + `weighted_blast_radius_pct`):** opcjonalna właściwość `traffic_share_pct` (`0..100`, `x-unit: %`, brak wartości domyślnej = `None`) w rejestrze komponentów oraz wyliczanie `weighted_blast_radius_pct` w `failure_sim.py` wraz ze statusem `DataPresenceState` (`value`/`zero`/`unknown`/`not_applicable`/`incomplete`) i sumą zadeklarowanych wag (`traffic_weight_declared_total_pct`). Braki wag nigdy nie są zastępowane równomiernym podziałem ani zerem.
2. **Konfigurowalny horyzont czasu `max_sim_time_ms` w `ResourceLimits`:** zniesienie niekonfigurowalnego twardego limitu 24 h (`DEFAULT_MAX_SIM_TIME_MS = 86_400_000`) w `SimulationRuntime` / `SimulationEngine` przy zachowaniu bezpiecznej domyślnej wartości 24 h i górnego bezpiecznika do 30 dni (`2_592_000_000 ms`).
3. **Deklaratywne typy infrastruktury fizycznej, szkieletowej i konsensusu (`backend/registry/components/physical_and_backbone.yaml`):** dodanie typów `datacenter_facility`, `power_feed`, `ups_pdu`, `bgp_router`, `backbone_network` oraz `consensus_cluster`, spójnych z istniejącymi relacjami `POWERED_BY`/`COOLED_BY`, profilami `ComponentContract` oraz zasadą ADR-010 (nieeksportowalne do kontenerów IaC).
4. **Respektowanie `MANAGED_BY.fail_safe_data_plane` oraz opcjonalnego `failed_domain_ids` w `failure_sim`:** aktywacja zadeklarowanej wcześniej właściwości `fail_safe_data_plane` (oddzielającej awarię płaszczyzny sterowania od ciągłości płaszczyzny danych) oraz obsługa jawnego inicjowania awarii domen (`failed_domain_ids`) w `FailureSimulationRequest`.

### 2.4. Wersjonowany rejestr przypadków historycznych (`backend/case_studies/`)

Struktura rejestru jest spójna z istniejącymi katalogami `backend/registry/` (`REGISTRY_DIR`) i `backend/templates/` (`TEMPLATES_DIR`) w `app/core/config.py` (`CASE_STUDIES_DIR`):

```text
backend/case_studies/
  backlog.yaml
  <case_id>/
    metadata.yaml
    architecture.json | architecture_before.json + architecture_after.json
    scenario.yaml
    observed_results.json
    assumptions.yaml
    sources.yaml
    validation_contract.yaml
    README.md
```

Pliki `architecture*.json` pozostają czystymi, poprawnymi modelami InfraTwin (`schema_version="0.1"`) przechodzącymi `validate_model()` bez modyfikacji schematów komponentów (`additionalProperties: false`). Pochodzenie właściwości modelu i uproszczeń topologii jest powiązane zewnętrznie w `assumptions.yaml` po kluczach `(component_id, property_key)` i `(relationship_id, property_key)` oraz walidowane krzyżowo przy ładowaniu rejestru.

### 2.5. Rozdzielenie pochodzenia danych i niepewności

Trzy ortogonalne pojęcia pozostają ściśle rozdzielone:
1. **`DataPresenceState`** (`compute_contracts.py`) — stan obecności wartości w trakcie obliczeń (`value`, `zero`, `null`, `unknown`, `not_applicable`, `not_calculated`, `disabled`, `incomplete`, `limit_reached`).
2. **`ValueProvenance`** (`quantities.py`, ADR-INFRA-395) — źródło właściwości w operacyjnym twinie użytkownika (`vendor_default`, `template_default`, `user_defined`, `discovered`, `estimated`, `unknown`).
3. **`EmpiricalProvenanceClass`** (`app/domain/empirical/provenance.py`) — klasa pochodzenia faktów i parametrów przypadku historycznego:
   - `OBSERVED` — wartość bezpośrednio udokumentowana (wymaga `source_id` obecnego w `sources.yaml` i `source_locator`),
   - `DERIVED` — wartość wyprowadzona z udokumentowanych danych (wymaga `source_ids` i `justification`),
   - `ASSUMED` — założenie rekonstrukcyjne (wymaga `justification`; oznacza zależne wyniki jako wrażliwe na założenia),
   - `UNKNOWN` — brak wystarczających danych (wartość musi być `None`; podstawienie `0` jest błędem walidacji).

Twarde zakazy egzekwowane programowo przez walidator schematów:
- zakaz fabrykowania nieudokumentowanej topologii jako faktu (`complete` dopuszczalne wyłącznie przy `reconstruction_scope == "full_documented"` i braku kluczowych założeń `ASSUMED` / braków `UNKNOWN`),
- zakaz umieszczania kosztów finansowych bez udokumentowanego źródła `OBSERVED`,
- zakaz zastępowania `UNKNOWN` zerem,
- zakaz arbitralnych procentów pewności bez określonej metodologii (zastosowanie jakościowego `UncertaintyLevel` z obowiązkowym `confidence_rationale`).

### 2.6. Metryki, 6 statusów wyniku, anty-tautologia i wrażliwość

- Metryki zbiorowe (`Precision`, `Recall`, `F1`, `Jaccard`) są wyliczane **wyłącznie** na zbiorze komponentów z jawną obserwacją; komponenty bez obserwacji trafiają do `unobserved_component_ids` i **nigdy** nie zasilają `TN`. Przy pokryciu `< 100%` raport oznacza metrykę flagą `partial_ground_truth=true`.
- Porównania ilościowe (`MAE`, `RMSE`, błąd bezwzględny i względny) używają `app.domain.semantics.units.convert_value()` i programowo blokują porównywanie niezgodnych semantyk (np. `component_count_pct` vs `request_failure_pct`).
- **Brak arbitralnej zagregowanej punktacji:** raport zwraca status dla każdego sprawdzenia osobno w jednym z 6 formalnych stanów: `MATCH`, `PARTIAL_MATCH`, `MISMATCH`, `INSUFFICIENT_DATA`, `UNSUPPORTED`, `NOT_EVALUATED`.
- **Strażnik anty-tautologiczny i anty-skryptowy:** żadna wartość zadeklarowana w `scenario.yaml` jako parametr wejściowy lub narzucony stan końcowy nie może zostać oceniona jako niezależnie przewidziany wynik (`NOT_EVALUATED` / `TAUTOLOGY_EXCLUDED`), a `loader.py` twardo odrzuca (`CaseStudyValidationError`) wszelkie reguły `transition_rules` narzucające końcowe stany komponentów downstream zamiast natywnej propagacji w silnikach `failure_sim` i `SimulationRuntime` (`MVP_FAILURE_MODES`).
- **Rozdzielenie zakresów porównywalności (`comparability_scope`):** czasy odzyskiwania o różnych zakresach funkcjonalnych (np. Cloudflare 2023 cold DR vs 2024 failover usług zmigrowanych) nie mogą być porównywane bezpośrednio.
- **Analiza wrażliwości (`sensitivity.py`):** uruchamia warianty `UnknownDataPolicy` (`run_uncertainty_variants()`) oraz zadeklarowane w `assumptions.yaml` przedziały parametrów i alternatywne topologie, wyodrębniając wyniki empirycznie niezmiennicze od wyników zależnych od założeń.

### 2.7. Integracja z UI i CI/CD

- **UI:** Podkategoria `Historical Case Studies` w istniejącym `TemplatesModal.tsx` (z migracją modalu na `useI18n()` PL/EN) oraz dedykowana sekcja na ekranie startowym (`GraphCanvas.tsx` welcome stage), bez nowego workspace'u ani nowej nawigacji głównej. Umożliwia filtrowanie, przegląd źródeł i założeń, import jako niezależnej kopii z jawnym układem warstw (`layout`), bezpośrednie otwarcie zaimportowanego przypadku w istniejącym `FailureSimulatorTab` z podstawionymi historycznymi węzłami startowymi (`failure_sim_preset`), uruchomienie walidacji historycznej oraz porównanie wariantów *Before/After*.
- **CI/CD:** Rozdzielenie twardej bramki jakości (`backend/tests_empirical/` + `backend/tests_reference/test_optimization_oracles.py` w `backend-fast` — walidacja schematów, pochodzenia, anty-tautologii, determinizmu, braku mutacji, offline-only) od nieblokującego raportu zgodności empirycznej publikowanego jako artefakt CI. Testy nigdy nie pobierają zewnętrznych URL-i z sieci.

---

## 3. Konsekwencje

### Pozytywne
- Jednoznaczny rozdział między poprawnością API, poprawnością matematyczną silników i wiernością empiryczną.
- Pełna reprodukowalność (manifest wersji silnika, przypadku, SHA-256 wejścia/wyniku, ziarna losowości) i możliwość audytu naukowego.
- Uczciwe ujawnianie luk modelowych (`UNSUPPORTED`, `INSUFFICIENT_DATA`) jako wejście do roadmapy rozwoju silników.

### Ograniczenia i kompromisy
- Publiczne raporty post-mortem dostarczają wyłącznie częściowej topologii — przypadki P0 są rekonstrukcjami częściowymi lub abstrakcyjnymi.
- Czas odzyskiwania operacyjnego (RTO z czynnikiem ludzkim, logistyką fizyczną i kopiowaniem dużych wolumenów), straty finansowe i dynamika pakietowa BGP/TTL pozostają jawnie poza zakresem deterministycznych silników Iteracji 1 (`UNSUPPORTED` / `NOT_EVALUATED`).
