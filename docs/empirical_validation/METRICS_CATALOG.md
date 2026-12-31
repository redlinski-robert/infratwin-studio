# Katalog obsługiwanych metryk i formalny kontrakt 6-stanowy (Metrics Catalog)

Implementacja: `backend/app/domain/empirical/metrics.py`.

## 1. Zestaw obsługiwanych metryk

| Typ sprawdzenia (`metric_type`) | Obliczane wielkości | Zasady metodologiczne i strażniki |
|---|---|---|
| `component_classification` | `TP`, `FP`, `FN`, `TN`, `Precision`, `Recall`, `F1-score`, `Jaccard similarity`, `observation_coverage_pct`, `partial_ground_truth` | Komponenty bez obserwacji lub z klasą `UNKNOWN` trafiają do `unobserved_component_ids` i **nigdy** nie wchodzą do `TN`. Węzły z `imposed_end_states` są wykluczane z oceny klasyfikacji. |
| `propagation_scope` | Zgodność zakresu propagacji + `negative_controls_checked` / `negative_controls_violated` | Naruszenie dowolnej kontroli negatywnej (`is_negative_control=true`) wymusza natychmiastowy status `MISMATCH` (`NEGATIVE_CONTROL_VIOLATED`). |
| `final_state_agreement` | Odsetek zgodnych asercji na 9-wymiarowym `ComponentState` (ADR-006) oraz `CapabilitySet` | Porównuje ortogonalne wymiary (`execution`, `connectivity`, `availability`, `data`, `replication`, `recovery`, itd.) oraz zdolności (`read`, `write`). |
| `event_order_agreement` | Zgodność kolejności przyczynowej par zdarzeń (`concordant_pairs / total_pairs`) | Brakujące zdarzenia w śladzie symulacji pozostają w mianowniku `total_pairs` — nigdy nie są uznawane za zgodne. |
| `weighted_blast_radius` | Porównanie `weighted_blast_radius_pct` (z `traffic_share_pct`) z udokumentowanym udziałem dotkniętego ruchu | Programowa blokada (`INCOMPATIBLE_SEMANTIC_METRICS`): nie wolno porównywać `component_count_pct` z `request_failure_pct` ani `traffic_impact_pct`. |
| `quantitative_error` | `MAE`, `RMSE`, błąd bezwzględny (`absolute_error`), błąd względny (`relative_error_pct`) | Konwersja jednostek przez `semantics.units.convert_value()`, ochrona dzielenia przez 0, jawna tolerancja bezwzględna i względna. |
| `rto_rpo` | Zgodność wykrycia utraty danych (`rpo_actual_data_loss`) lub czasów odzyskiwania | Rozróżnienie `recovery_time_actual` od `rto_business_target` (`INCOMPATIBLE_SEMANTIC_METRICS`) oraz strażnik anty-tautologiczny (`TAUTOLOGY_EXCLUDED`). |
| `service_availability` | Zgodność dostępności poszczególnych usług | Oparte na kanonicznych stanach `operational` / `degraded` / `unavailable`. |
| `failover_effectiveness` | Zgodność skuteczności mechanizmu failover (`FailoverContract` $A = P \lor (R \land F \land E)$) | Zwraca `MATCH` przy zgodnej ocenie skuteczności/nieskuteczności przełączenia. |
| `cycle_detection` | Detekcja cykli zależności / deadlocku odzyskiwania (Tarjan SCC) | Weryfikuje zgodność wykrycia cyklu z udokumentowanym deadlockiem operacyjnym (np. Facebook 2021). |
| `before_after_comparison` | Porównanie odporności wariantów `before` vs `after` (np. redukcja liczby dotkniętych komponentów) | Programowa blokada (`INCOMPARABLE_FUNCTIONAL_SCOPE`) bezpośredniego porównywania `recovery_time_actual` między wariantami o różnych `comparability_scope`. |
| `unsupported_capability` | Jawna rejestracja aspektu poza zakresem bieżącego silnika | Zawsze zwraca status `UNSUPPORTED` z udokumentowanym uzasadnieniem `unsupported_reason`. |

## 2. Formalne warunki uzyskania każdego z 6 statusów wyniku

Raport **nie stosuje** arbitralnej zagregowanej punktacji liczbowej. Każde sprawdzenie otrzymuje dokładnie jeden z 6 statusów:

1. **`MATCH`**: silnik obsługuje aspekt, dane nie podlegają wykluczeniu anty-tautologicznemu ani niezgodności semantycznej, obserwacja pochodzi z klasy `OBSERVED` lub `DERIVED` (nie jest `UNKNOWN`), kontrole negatywne zostały zachowane, a metryka mieści się w jawnej tolerancji (lub $\ge \text{match\_threshold}$ / ścisła równość).
2. **`PARTIAL_MATCH`**: silnik obsługuje aspekt i dane są wystarczające, lecz wynik osiąga zgodność częściową ($\text{partial\_threshold} \le \text{score} < \text{match\_threshold}$ lub błąd mieści się w $2\times$ tolerancji bez naruszania kontroli negatywnych).
3. **`MISMATCH`**: silnik obsługuje aspekt i obserwacja jest wystarczająca, lecz wynik narusza tolerancję, przewiduje sprzeczny stan lub narusza kontrolę negatywną.
4. **`INSUFFICIENT_DATA`**: obserwacja ma klasę `UNKNOWN` lub wartość `null`, zbiór porównywalnych komponentów obserwowanych jest pusty, albo silnik zwrócił `DataPresenceState` równy `unknown`/`not_applicable`/`not_calculated`.
5. **`UNSUPPORTED`**: sprawdzenie jest jawnie oznaczone jako `engine_supported=false` lub wymaga możliwości nieobecnych w `CURRENT_ENGINE_CAPABILITIES`.
6. **`NOT_EVALUATED`**: sprawdzenie zostało programowo wykluczone przez strażnika anty-tautologicznego (`TAUTOLOGY_EXCLUDED`), niezgodność semantyczną metryk (`INCOMPATIBLE_SEMANTIC_METRICS`), niezgodność zakresów funkcjonalnych (`INCOMPARABLE_FUNCTIONAL_SCOPE`), niezgodność wymiarów fizycznych jednostek (`UNIT_INCOMPATIBLE`) lub brak wariantu porównawczego.
