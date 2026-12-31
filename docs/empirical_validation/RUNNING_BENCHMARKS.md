# Uruchamianie walidacji empirycznej lokalnie i w CI (Running Benchmarks)

## 1. Uruchamianie lokalne (CLI — 100% offline)

Z katalogu `backend/`:

```powershell
# Pełny zestaw wszystkich przypadków P0 z weryfikacją determinizmu oraz zapisem JSON + Markdown
python scripts/run_empirical_validation.py `
  --verify-determinism `
  --fail-on-hard-regression `
  --out-json ../docs/empirical_validation/iteration_1_results.json `
  --out-md ../docs/empirical_validation/ITERATION_1_BENCHMARK_RAW.md

# Pojedynczy przypadek historyczny
python scripts/run_empirical_validation.py --case cloudflare-2023-2024-dc-power --verify-determinism
```

### Flagi CLI
- `--case <case_id>` (powtarzalna) — ogranicza uruchomienie do wskazanych przypadków.
- `--verify-determinism` — uruchamia każdy scenariusz co najmniej dwukrotnie i weryfikuje identyczność digestu wyników.
- `--no-sensitivity` — pomija warianty wrażliwości (szybszy przebieg diagnostyczny).
- `--fail-on-hard-regression` — zwraca kod wyjścia `1` **wyłącznie** wtedy, gdy nie przejdzie jawnie zatwierdzona twarda bramka regresyjna (`hard_regression_gate: true`) albo naruszony zostanie determinizm / brak mutacji modelu. Zwykły status `PARTIAL_MATCH` lub `MISMATCH` w sprawdzeniu badawczym nie kończy uruchomienia błędem.

## 2. Uruchamianie pakietu testów empirycznych i orakli

```powershell
# Warstwa 3: twarda bramka schematów, pochodzenia, metryk, anty-tautologii, determinizmu i braku mutacji
python -m pytest -q tests_empirical

# Warstwa 2: bezserwerowe Engine Reference Oracles
python -m pytest -q tests_reference/test_optimization_oracles.py

# Linter
ruff check app tests tests_integration tests_reference tests_empirical ../scripts/ci
```

## 3. Integracja w CI/CD (`.github/workflows/ci.yml`)

Pipeline CI rozdziela ściśle dwa mechanizmy:
1. **Twarda bramka (`backend-fast`):**
   - `ruff check ... tests_empirical ...`
   - `python -m pytest -q tests_reference/test_optimization_oracles.py`
   - `python -m pytest -q tests_empirical`
   - Wykluczenie `tests_empirical/` z obrazu produkcyjnego (`backend/.dockerignore` + weryfikacja w jobie `container-build-scan`), przy zachowaniu `backend/case_studies/` w obrazie runtime (analogicznie do `backend/templates/`).
2. **Nieblokujący raport zgodności empirycznej (`backend-fast`):**
   - Uruchomienie `python scripts/run_empirical_validation.py --verify-determinism --out-json ... --out-md ...` z zapisem artefaktu CI `empirical-validation-report` oraz podsumowaniem w `$GITHUB_STEP_SUMMARY`.
   - Rozbieżności symulacji względem rzeczywistości (`PARTIAL_MATCH` / `MISMATCH` na sprawdzeniach bez `hard_regression_gate: true`) są raportowane transparentnie bez automatycznego blokowania PR.
   - Żaden test ani krok CI nie wykonuje połączeń HTTP do zewnętrznych adresów URL raportów post-mortem.
