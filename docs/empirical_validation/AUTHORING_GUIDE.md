# Instrukcja tworzenia nowych przypadków historycznych (Case Study Authoring Guide)

## 1. Struktura katalogu przypadku

Nowy przypadek należy umieścić w `backend/case_studies/<case_id>/` (slug w formacie `^[a-z0-9][a-z0-9-]{2,63}$`, np. `aws-2017-s3-outage`):

```text
backend/case_studies/<case_id>/
  metadata.yaml              # Metadane, klasyfikacja awarii, warianty, status kompletności i wsparcia silnika
  sources.yaml               # Pierwotne źródła z datą publikacji, URL i lokalizatorami sekcji
  architecture.json          # (lub architecture_before.json + architecture_after.json) – czysty InfraTwin Model v0.1
  assumptions.yaml           # Uproszczenia topologii, pochodzenie właściwości modelu, nieznane zależności, wrażliwość
  scenario.yaml              # Wejścia scenariusza, parametry kalibracji, narzucone stany końcowe, uruchomienia silników
  observed_results.json      # Obserwacje z post-mortem + ProvenanceMetadata + okno czasowe + comparability_scope
  validation_contract.yaml   # Sprawdzenia, tolerancje, obsługiwane/nieobsługiwane aspekty, bramki regresyjne
  README.md                  # Zwięzłe podsumowanie dla autorów i recenzentów
```

## 2. Zasady rekonstrukcji architektury (`architecture*.json`)

1. Plik `architecture*.json` **musi** być w 100% poprawnym modelem InfraTwin (`schema_version: "0.1"`) przechodzącym produkcyjne `validate_model()` (w tym `additionalProperties: false`), korzystać z autentycznych typów katalogowych InfraTwin oraz posiadać jawne, nienakładające się współrzędne `layout: {"x": ..., "y": ...}` dla każdego komponentu (aby model renderował się czytelnie po zaimportowaniu na płótno edytora).
2. Nie wstrzykuj obcych pól metadanych do `architecture*.json`. Pochodzenie każdej istotnej właściwości komponentu lub relacji zadeklaruj w `assumptions.yaml` w sekcji `property_provenance` po kluczach `(variant_id, target_kind, target_id, property_key)`.
3. **Zakaz skryptowania wyników w `scenario.yaml`:** walidator `loader.py` twardo odrzuca (`CaseStudyValidationError`) reguły `transition_rules` modyfikujące stan komponentów downstream niebędących wyzwalaczem awarii. Skutki propagacji muszą wynikać wyłącznie z natywnych silników InfraTwin (`failure_sim` oraz `SimulationRuntime(mode="propagation")` z wbudowanymi `MVP_FAILURE_MODES`). Jeśli danego mechanizmu brakuje w silniku, oznacz odpowiednie sprawdzenie jako `engine_supported: false` (`UNSUPPORTED`).
4. Jeżeli raport post-mortem nie publikuje pełnej wewnętrznej topologii (co dotyczy niemal wszystkich publicznych incydentów), ustaw `reconstruction_scope` na `partial_reconstruction` lub `abstract_reconstruction` oraz `completeness_status` na `partial` lub `abstract` — deklaracja `complete` zostanie odrzucona przez walidator.
5. Jeśli źródło dokumentuje komponenty, które **nie uległy awarii** (np. osobne repozytoria Git, Edge Data Plane, nie-MCP PoP-y), dodaj je jawnie jako **kontrole negatywne** (`is_negative_control: true`, `observed_affected: false`).
6. Jeśli stan komponentu nie został udokumentowany w źródle, wpisz go z `provenance_class: UNKNOWN` i `observed_affected: null` (lub pomiń w `component_observations`) — walidator wykluczy go automatycznie ze zbioru `TN`.

## 3. Lista kontrolna przed wysłaniem PR

1. Zarejestruj wszystkie źródła w `sources.yaml` (wyłącznie zweryfikowane URL `https://`, z datą publikacji i sekcjami dokumentu).
2. Oddziel wejścia scenariusza (`scenario_inputs`, `imposed_end_states`) od obserwowanych skutków (`observed_results.json`).
3. Aspekty nieobsługiwane przez silnik (np. czas fizycznego dojazdu do DC, dynamika pakietowa BGP, straty finansowe) oznacz w `validation_contract.yaml` jako `engine_supported: false` z jasnym `unsupported_reason`.
4. Zdefiniuj co najmniej 1–2 scenariusze w `assumptions.yaml -> sensitivity_scenarios`.
5. Uruchom lokalnie:
   ```powershell
   python backend/scripts/run_empirical_validation.py --case <case_id> --verify-determinism --fail-on-hard-regression
   python -m pytest -q backend/tests_empirical
   ```
6. Zaktualizuj `docs/empirical_validation/ENGINE_COMPATIBILITY_MATRIX.md` oraz `backend/case_studies/backlog.yaml` (jeśli przypadek przeniesiono z backlogu).
