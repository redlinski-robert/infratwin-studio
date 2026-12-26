# Kontrakty spójności zależności CI/CD, automatyczna synchronizacja i Test Impact Analysis

Dokument opisuje zaimplementowany przed `v0.3.0-rc.2` mechanizm deklaratywnej kontroli spójności zależności, automatycznej synchronizacji powiązanych referencji oraz analizy wpływu zmian (Test Impact Analysis) w repozytorium `infratwin-studio` (rozszerzenie [ADR-009](ADR-009-cicd-security-pipeline.md)).

## 1. Architektura mechanizmu

Wszystkie komponenty działają wyłącznie na **Python 3.12 stdlib** (zero dodatkowych zależności zewnętrznych):

```mermaid
flowchart TB
    CONTRACT["scripts/ci/dependency_contracts.yml\n(Kontrakty, wyjątki z expires_at, reguły TIA)"]
    SOT["Istniejące źródła prawdy\n(package-lock.json, requirements*-lock.txt,\ncompose.yaml, backend/frontend Dockerfiles)"]

    CHECK["scripts/ci/check_dependency_consistency.py\n(ci.yml -> pipeline-hygiene)"]
    SYNC["scripts/ci/sync_dependency_versions.py\n(dependabot-auto-merge.yml / lokalnie)"]
    TIA["scripts/ci/test_impact_analysis.py\n(ci.yml -> detect-changes + ci-gate)"]
    REG["Autorytatywne rejestry OCI / GitHub API\n(mcr.microsoft.com, ghcr.io, registry-1.docker.io)"]

    CONTRACT --> CHECK
    SOT --> CHECK
    CONTRACT --> SYNC
    SOT --> SYNC
    REG -->|"HTTPS Distribution v2 -> sha256:<64hex>"| SYNC
    CONTRACT --> TIA

    CHECK -->|"exit 1 przy naruszeniu"| GATE["CI Gate (wymagany check Branch Protection)"]
    TIA -->|"required_jobs (SKIPPED zabronione)"| GATE
    SYNC -->|"commit chore(deps-sync) w tym samym PR\n(lub twarda blokada auto-merge)"| AM["dependabot-auto-merge.yml\n(fail-closed, --match-head-commit)"]
    GATE --> AM
```

### Zasady bezpieczeństwa i niepowielania źródeł prawdy
1. **Brak duplikacji źródeł prawdy:** wersje pakietów są zawsze odczytywane z istniejących lockfile'ów (`tests/e2e/package-lock.json`, `frontend/package-lock.json`, `backend/requirements-lock.txt`, `backend/requirements-dev-lock.txt`), `compose.yaml` (PostgreSQL) i `Dockerfile` (Python/Node/Caddy). W `dependency_contracts.yml` kanonicznie rejestrowane są wyłącznie obrazy narzędzi CLI uruchamianych przez `docker run` (`trivy`, `semgrep`, `gitleaks`, `zaproxy`, `actionlint`, `zizmor`, `hadolint`), których nie obsługuje Dependabot.
2. **Zachowanie niezmiennych digestów `@sha256:` i 40-znakowych SHA:** synchronizator nigdy nie zastępuje przypiętych digestów zmiennymi tagami; przy błędzie rejestru, HTTP 404 (brak obrazu dla nowej wersji) lub niepoprawnym formacie digestu zatrzymuje pracę w trybie *fail-closed* bez modyfikacji plików.
3. **Jeden silnik aktualizacji (Dependabot):** `.github/dependabot.yml` rozszerzono natywnie o `"/scripts/ci"` w grupie `docker-base-images`, bez wprowadzania konkurencyjnego narzędzia (Renovate).
4. **Brak `pull_request_target` i brak wykonania niezaufanego kodu PR:** `dependabot-auto-merge.yml` działa na wyzwalaczu `pull_request`, uruchamiając wyłącznie zaufane skrypty z gałęzi `main` (`trusted-main`) przeciwko danym z worktree PR (`pr-worktree`, `persist-credentials: false`), wyłącznie dla `dependabot[bot]` i gałęzi `dependabot/*` w tym samym repozytorium.
5. **Principle of Least Privilege:** `ci.yml` nie deklaruje ani `contents: write`, ani `packages: write`; w `integration-and-supply-chain.yml` uruchomienia PR (`full-qa`) korzystają z read-only jobu `prepare-pr-qa` zamiast `build-publish-candidates`.

---

## 2. Macierz zależność → wymagane testy (`test_impact_analysis.py`)

Wszystkie bazowe bramki (`detect-changes`, `pipeline-hygiene`, `secrets-scan`, `backend-fast`, `frontend-fast`, `sast-and-pr-sca`, `container-build-scan`) pozostają zawsze obowiązkowe. Poniższa macierz określa dodatkowe obowiązkowe joby (dla których status `SKIPPED` w `CI Gate` powoduje natychmiastowy `FAIL`):

| Zmieniona zależność / obszar | Kategoria | Dodatkowe obowiązkowe joby na PR | Uzasadnienie |
|---|---|---|---|
| `@playwright/test`, `playwright*`, `mcr.microsoft.com/playwright`, `tests/e2e/**`, `scripts/ci/run_rbac_e2e.py` | `test_framework` | `e2e-impact` (`e2e_mode=full`: `smoke`, `workspace`, `regression`, `rbac` + higiena DB) | Weryfikacja zgodności pakietu z obrazem MCR i realnego uruchomienia przeglądarek |
| Zależności prod backendu (`requirements.txt`, `requirements-lock.txt`), `backend/app/**`, `backend/migrations/**`, `backend/Dockerfile` | `production` | `db-migrations-integration` (`alembic upgrade head`, `alembic check`, `tests_integration`) | Weryfikacja migracji i integracji z PG 17 (`pg_native`) |
| `pytest`, `pytest-cov` (`requirements-dev*`) | `test_framework` | `db-migrations-integration` (+ `backend-fast`) | Weryfikacja nowej wersji runnera zarówno w testach unit, jak i integracyjnych |
| `ruff` wyłącznie (`requirements-dev*`) | `test_framework` | Brak dodatkowych (wystarcza `backend-fast`) | Unikanie kosztownych jobów DB/E2E przy zmianie samego lintera |
| `hypothesis` (`requirements-dev*`), `schemathesis.Dockerfile`, `run_schemathesis.py`, `compose.fuzz.yml` | `test_framework` / `infrastructure` | `api-fuzz-impact` (Schemathesis OpenAPI 3.1 smoke fuzz) | Ochrona przed niezgodnością Hypothesis ↔ Schemathesis 3.39.x i błędami stosu fuzz |
| Zależności prod/build frontendu (`react`, `@xyflow/react`, `lucide-react`, `vite`, `typescript`, `frontend/Dockerfile`) | `production` / `infrastructure` | `e2e-impact` (`e2e_mode=smoke`) (+ `dast-zap-impact` przy zmianie Caddy) | Weryfikacja realnego bundle'a w przeglądarce (poza `jsdom`) |
| `vitest`, `@testing-library/*`, `jsdom`, `frontend/tests/**` wyłącznie | `test_framework` | Brak dodatkowych (wystarcza `frontend-fast`) | Brak zbędnego E2E dla zmian wyłącznie testów jednostkowych |
| `frontend/Caddyfile`, `caddy:2-alpine` | `production` | `e2e-impact` (`smoke`) + `dast-zap-impact` (OWASP ZAP Baseline) | Weryfikacja reverse proxy, routingu SPA i nagłówków CSP/bezpieczeństwa |
| `postgres:17-alpine` (`compose.yaml`, `compose.test.yml`, `ci.yml`) | `infrastructure` | `db-migrations-integration` + `e2e-impact` (`smoke` + `check_db_hygiene.py`) | Migracje, kompatybilność schematu i higiena danych na nowej wersji PG 17 |
| `ghcr.io/zaproxy/zaproxy` | `security_tool` | `dast-zap-impact` (OWASP ZAP Baseline) | Weryfikacja działania skanera DAST |
| `aquasec/trivy`, `semgrep/semgrep`, `zricethezav/gitleaks`, `github/codeql-action/*`, `.github/security/**` | `security_tool` | Odpowiednie skany bazowe (`sast-and-pr-sca`, `container-build-scan`, `secrets-scan`, `pipeline-hygiene`) | Bezpośrednia egzekucja zaktualizowanego skanera |
| `sigstore/cosign-installer`, `release-cd.yml`, `scripts/ci/release_gate.py` | `security_tool` / `infrastructure` | `cosign-verify-impact` (podpisanie + weryfikacja offline testowego artefaktu + test odrzucenia manipulacji) | Weryfikacja CLI Cosign przed merge bez użycia sekretów produkcyjnych |
| Zmiany `.github/workflows/**` i `scripts/ci/**` | `infrastructure` | `pipeline-hygiene` (`actionlint`, `zizmor`, polityka, kontrakty) + testy właściwe dla zmodyfikowanego pipeline'u | Walidacja składni, bezpieczeństwa i działania zmienionego workflow |
| Etykieta PR `full-qa` | *addytywna* | Dodaje wszystkie 5 jobów dynamicznych (`db`, `e2e full`, `fuzz`, `zap`, `cosign`) | Nigdy nie zmniejsza ani nie omija zestawu wymaganego przez zależności |

---

## 3. Uruchamianie lokalne

```bash
# 1. Walidacja spójności wszystkich kontraktów (offline, Python 3.12 stdlib)
python scripts/ci/check_dependency_consistency.py

# 2. Walidacja z weryfikacją digestów OCI i tagów GitHub Actions online
python scripts/ci/check_dependency_consistency.py --verify-registry

# 3. Podgląd planowanej synchronizacji bez modyfikacji plików (--dry-run)
python scripts/ci/sync_dependency_versions.py --dry-run

# 4. Zastosowanie synchronizacji (idempotentne; aktualizuje m.in. obraz Playwrighta po zmianie package-lock.json)
python scripts/ci/sync_dependency_versions.py

# 5. Podgląd Test Impact Analysis dla bieżącej gałęzi względem origin/main
python scripts/ci/test_impact_analysis.py analyze --event-name pull_request --base-ref origin/main
```

---

## 4. Instrukcja dodawania kolejnych kontraktów zależności

1. **Określ pojedyncze źródło prawdy:**
   - Jeśli istnieje już lockfile, `compose.yaml` lub `Dockerfile` — użyj go jako `source_of_truth` w sekcji `coupled_contracts` w [dependency_contracts.yml](file:///C:/Repos/infratwin/infratwin-studio/scripts/ci/dependency_contracts.yml).
   - Jeśli narzędzie jest wyłącznie kontenerem CLI wywoływanym przez `docker run` (niezarządzanym przez Dependabot) — dodaj pojedynczy wpis w `ci_tool_images` (z `repository`, `tag`, `digest`, `files`, `auto_sync: true`).
2. **Wybierz tryb kontraktu (`mode`):**
   - `package_to_image`: wiąże wersję pakietu z lockfile'a npm z szablonem tagu obrazu (`tag_template: "v{version}-noble"`) i automatycznie rozwiązuje digest z rejestru OCI.
   - `exact_image`: wymusza identyczny `repo:tag@sha256:...` między Compose i workflow.
   - `dockerfile_image_and_minor` / `dockerfile_major`: wymusza spójność obrazów bazowych Dockerfile oraz wersji runtime w workflow i linterach.
   - `pip_package_exact_and_range`: synchronizuje pin pakietu z `requirements-dev-lock.txt` przy zachowaniu bezpiecznego zakresu kompatybilności (`compatible_range`).
3. **Zarejestruj regułę Test Impact Analysis:**
   - Dodaj klasyfikację zależności w `test_impact.dependency_categories` w `dependency_contracts.yml` oraz (jeśli potrzebny nowy typ pliku/narzędzia) regułę w [test_impact_analysis.py](file:///C:/Repos/infratwin/infratwin-studio/scripts/ci/test_impact_analysis.py).
4. **Wyjątki:**
   - Każdy celowy wyjątek wpisz do `exceptions` z polami `id`, `target`, `reason`, `compensating_controls` oraz datą wygaśnięcia `expires_at` (ISO-8601). Wygasły wyjątek automatycznie przerywa CI.
5. **Weryfikacja przed PR:**
   - Uruchom `python scripts/ci/check_dependency_consistency.py`, `python scripts/ci/sync_dependency_versions.py --dry-run`, `python scripts/ci/check_supply_chain_policy.py` oraz `python -m pytest tests/test_dependency_consistency_and_impact.py tests/test_supply_chain_policy.py tests/test_release_pipeline.py`.

---

## 5. Rekomendacje Branch Protection, Required Status Checks i sekretów Dependabot

1. **Required Status Checks na `main`:**
   - Wymagaj dokładnie jednego stabilnego checku agregującego: **`CI Gate`** (z `.github/workflows/ci.yml`), ponieważ `CI Gate` sam wymusza `success` na wszystkich jobach bazowych i wszystkich dynamicznych jobach wskazanych przez Test Impact Analysis (odrzucając `SKIPPED`).
   - Włącz **Require branches to be up to date before merging** (zapobiega scaleniu PR na przestarzałej bazie `main`, gdzie równolegle zmieniła się inna zależność).
   - Włącz **Allow auto-merge** na poziomie repozytorium oraz **Restrict pushes / Do not allow bypassing the above settings**.
   - Rozważ **GitHub Merge Queue** przed `v1.0` dla serializacji jednoczesnych PR-ów Dependabota.
2. **Konfiguracja sekretu dla pełnej auto-synchronizacji PR Dependabota:**
   - Na platformie GitHub Actions zdarzenia `pull_request` wywołane przez `dependabot[bot]` otrzymują domyślnie token `GITHUB_TOKEN` w trybie **read-only**, a push wykonany domyślnym `GITHUB_TOKEN` nie wyzwala ponownie workflow `CI`.
   - Aby commit synchronizacyjny `chore(deps-sync): ...` wypychany przez `dependabot-auto-merge.yml` automatycznie uruchamiał świeży przebieg `CI` na nowym SHA (a następnie `gh pr merge --auto`), skonfiguruj w **Settings → Secrets and variables → Dependabot** dedykowany token GitHub App lub fine-grained PAT jako sekret **`DEPENDABOT_SYNC_TOKEN`** z minimalnym zakresem: wyłącznie repozytorium `infratwin-studio`, uprawnienia `Contents: Read and write`, `Pull requests: Read and write`, `Workflows: Read and write` (wymagane wyłącznie, gdy synchronizacja aktualizuje obraz w `.github/workflows/*.yml`, np. Playwright lub PostgreSQL).
   - Bez tego sekretu mechanizm działa bezpiecznie (*fail-closed*): `CI Gate` blokuje niespójny PR, auto-merge nie zostaje włączone, a opiekun może lokalnie uruchomić `python scripts/ci/sync_dependency_versions.py` i wypchnąć poprawkę.

---

## 6. Ryzyka i ograniczenia

1. **Uprawnienie `workflows` przy zmianach w `.github/workflows/*.yml`:** GitHub wymaga uprawnienia `workflows: write` na tokenie GitHub App/PAT (`DEPENDABOT_SYNC_TOKEN`), aby zautomatyzowany push mógł zmodyfikować `.github/workflows/ci.yml` lub `.github/workflows/integration-and-supply-chain.yml`. Jeśli token nie posiada tego zakresu, push zostanie odrzucony przez GitHub API, a auto-merge pozostanie zablokowane (*fail-closed*).
2. **Wyścig publikacji pakietu npm vs obrazu kontenerowego MCR:** pomiędzy publikacją `@playwright/test` w npm a publikacją `mcr.microsoft.com/playwright:v<ver>-noble` w MCR może wystąpić krótkie opóźnienie. W takiej sytuacji `sync_dependency_versions.py` otrzyma HTTP 404, przerwie synchronizację i zablokuje auto-merge do czasu pojawienia się obrazu i ponowienia uruchomienia.
3. **Limity zapytań rejestrów (Docker Hub rate-limit):** weryfikacja online (`--verify-registry`) dla obrazów z Docker Hub bez uwierzytelnienia podlega limitom zapytań anonimowych; dlatego `dependabot-auto-merge.yml` odpytuje rejestr wyłącznie wtedy, gdy dany kontrakt faktycznie wymaga wyznaczenia nowego digestu (np. Playwright `package_to_image`).
4. **Równoległe PR-y Dependabota:** przy jednoczesnym scaleniu dwóch PR-ów modyfikujących powiązane pliki, wymóg **Require branches to be up to date before merging** oraz `--match-head-commit "$HEAD_SHA"` wymuszą rebase i ponowną ewaluację `CI Gate` na nowym SHA.
5. **Eksperymentalny `layer3d.spec.ts`:** test WebGL 2.0 pozostaje poza standardowym headless CI jako udokumentowany, czasowy wyjątek (`playwright-layer3d-experimental`, wygasa `2027-06-01`).
6. **Osobne repozytorium `infratwin-qa-infrastructure`:** wykryte w audycie znalezisko P3 (nieprzypięte `compose/compose.fuzz.yml` z legacy `neo4j:5.26-community` oraz `docker/schemathesis.Dockerfile`) wykracza poza `infratwin-studio` i wymaga osobnego porządkowania w tamtym repozytorium.
