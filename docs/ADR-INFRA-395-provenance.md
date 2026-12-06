# ADR – Pochodzenie efektywnych wartości ilościowych

Status **Proposed** · 2026-12-05 · INFRA-395, INFRA-96, INFRA-333

## Decyzja

`ValueProvenance` opisuje pochodzenie wybranej wartości komponentu. `ValueOrigin` w istniejącym `QuantityProvenance` opisuje sposób uzyskania tej wartości. Widok domenowy `EffectiveQuantity` używa istniejących typów jednostki, aktualności, niepewności i weryfikacji.

| Kategoria | Kiedy przypisać | `ValueOrigin` |
|---|---|---|
| Vendor Default | Wybrano wartość z jawnie wskazanej definicji producenta (nie może mieć statusu `verified`/`corroborated`) | `declared` |
| Template Default | Wybrano wartość z szablonu. Weryfikacja rzeczywistej wartości pozostaje wyłącznie `unverified` | `declared` |
| User Defined | Wybrano wartość wpisaną przez użytkownika | `declared` |
| Discovered | Wartość pochodzi z udokumentowanej obserwacji | `measured` dla pomiaru, `declared` dla odczytu deklarowanej konfiguracji |
| Estimated | Wartość pochodzi z jawnego szacunku (nie może mieć statusu `verified`/`corroborated`) | `estimated` lub `computed` |
| Unknown | Brakuje wybranej wartości (status weryfikacji wyłącznie `unverified`) | Brak metadanych metody |

Kategoria pochodzi z jawnych danych dostarczonych przez wywołującego. Przypisanie `computed` (obejmującego też deterministyczne obliczenia bez szacowania) pod `Estimated` jest świadomym ograniczeniem 6-elementowej taksonomii `ValueProvenance`; starsze lub niesklasyfikowane znane wartości bez jawnej kategorii zachowują w widoku `category=None`. Brak wartości daje `Unknown`, status `unverified` i zachowuje `None` także wtedy, gdy definicja ilości ma pole `default_value`.

## Konsekwencje

Widok jest wyliczany w domenie dla właściwości ilościowych (`QuantitativeProperty`). Dotychczasowa reprezentacja `QuantitativeProperty`, API, zapisu i snapshotów pozostaje zgodna z istniejącymi danymi. INFRA-333 określi dziedziczenie, lokalne nadpisania, referencję do wersji profilu oraz uogólnienie kontraktu pochodzenia na właściwości nieliczbowe (ujednolicając starsze notatki z jedną taksonomią `ValueProvenance`). Weryfikacja obserwacji pozostaje odrębna od walidacji definicji katalogowej.
