# Klasy pochodzenia danych i niepewności (Data Provenance Classes)

Moduł `backend/app/domain/empirical/provenance.py` definiuje taksonomię pochodzenia faktów i parametrów przypadków historycznych, ściśle oddzieloną od istniejących typów operacyjnych InfraTwin Studio.

## 1. Rozdział trzech ortogonalnych pojęć

| Typ | Lokalizacja | Znaczenie |
|---|---|---|
| `DataPresenceState` | `app/domain/sim_engine/compute_contracts.py` | Stan obecności wartości w trakcie obliczeń (`value`, `zero`, `null`, `unknown`, `not_applicable`, `not_calculated`, `disabled`, `incomplete`, `limit_reached`). |
| `ValueProvenance` | `app/domain/semantics/quantities.py` (ADR-INFRA-395) | Źródło wartości ilościowej w operacyjnym twinie użytkownika (`vendor_default`, `template_default`, `user_defined`, `discovered`, `estimated`, `unknown`). |
| `EmpiricalProvenanceClass` | `app/domain/empirical/provenance.py` (ADR-015) | Epistemiczne pochodzenie faktu lub założenia w historycznym przypadku referencyjnym (`OBSERVED`, `DERIVED`, `ASSUMED`, `UNKNOWN`). |

## 2. Cztery klasy `EmpiricalProvenanceClass`

| Klasa | Definicja | Obowiązkowe pola (egzekwowane przez Pydantic) | Ograniczenia |
|---|---|---|---|
| `OBSERVED` | Wartość bezpośrednio udokumentowana w oficjalnym źródle. | `source_ids` (obecne w `sources.yaml`), niepusty `source_locator`, `confidence_level != unknown`, `confidence_rationale`. | Nie można przypisywać dla uproszczeń niepotwierdzonych źródłem. |
| `DERIVED` | Wartość wyprowadzona matematycznie lub logicznie z udokumentowanych danych (np. `19 / 275 = 6.91%`, `quorum = floor(3/2)+1 = 2`). | `source_ids` (obecne w `sources.yaml`), niepuste `justification` z opisem wyprowadzenia, `confidence_rationale`. | Wymaga jawnego wskazania przesłanek źródłowych. |
| `ASSUMED` | Założenie przyjęte na potrzeby rekonstrukcji (np. podział wag 26%/24% sumujący się do udokumentowanych 50%). | Niepuste `justification`, `confidence_level != certain`, `confidence_rationale`; zalecane `uncertainty_range`. | Automatycznie oznacza powiązane sprawdzenia jako zależne od założeń (`depends_on_assumptions=true`). |
| `UNKNOWN` | Brak wystarczających danych w źródłach publicznych. | `confidence_level == unknown`, `confidence_rationale`, oraz **wartość musi być `None`**. | Podstawienie `0`, `0.0`, `""` lub jakiejkolwiek wartości liczbowej powoduje twardy błąd walidacji. |

## 3. Twarde zakazy egzekwowane automatycznie

1. **Zakaz zerowania brakujących danych:** `validate_provenance_value_invariant()` odrzuca każdą wartość różną od `None` przy `provenance_class == UNKNOWN`.
2. **Zakaz fabrykowania kosztów awarii:** pola finansowe (`is_financial_cost=true`, `metric_kind=financial_cost` lub klucze kosztowe w `assumptions.yaml`) nie mogą posiadać wartości liczbowej bez klasy `OBSERVED` popartej źródłem.
3. **Zakaz arbitralnych procentów pewności:** poziom zaufania wyraża się wyłącznie jakościowym enumem `UncertaintyLevel` (`certain`, `high`, `medium`, `low`, `unknown`) z obowiązkowym uzasadnieniem (`confidence_rationale`); wzorzec regex odrzuca nieuzasadnione deklaracje typu `"90% sure"`.
4. **Zakaz fałszywej kompletności:** `completeness_status == "complete"` jest odrzucany, jeżeli `reconstruction_scope != "full_documented"` lub w plikach przypadku występuje jakakolwiek pozycja `ASSUMED`/`UNKNOWN`.
5. **Weryfikacja jednostek fizycznych:** wszystkie pola `unit` są sprawdzane przez `app.domain.semantics.units.is_known_unit()`.
