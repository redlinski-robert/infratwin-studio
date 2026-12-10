# ADR-009: Docelowa architektura pipeline'u CI/CD, bramek bezpieczeństwa i łańcucha dostaw

Status: Implemented (Review Pending - INFRA-418, INFRA-419, INFRA-420)  
Data: 2026-12-06  
Powiązane decyzje i zadania: ADR-001 (modularny monolit), ADR-005 (bezpieczeństwo), INFRA-4 / INFRA-10..13 (Etap 2 QA), INFRA-5 (RBAC E2E), INFRA-55 (DEV/STAGING), INFRA-81 (SEC-VAL-01), INFRA-82 (QA-FUZZ-01), INFRA-366 (`perf_gate`), INFRA-418..420 (wdrożenie ADR-009).

## Kontekst

Obecny workflow [`.github/workflows/ci.yml`](../.github/workflows/ci.yml) w `infratwin-studio` realizuje podstawowe testy backendu (Ruff z regułami `E9,F,B,S`, Pytest/Hypothesis), frontendu (Vitest, `tsc --noEmit`, Vite build) oraz kontenerowe bramki bezpieczeństwa (Gitleaks, Trivy FS/Image, Semgrep). Równolegle szereg kluczowych testów integracyjnych i bezpieczeństwa jest utrzymywany wyłącznie jako lokalne skrypty PowerShell w osobnym repozytorium `infratwin-qa-infrastructure` (`run-security-gates.ps1`, `run-pg-neo4j-integration.ps1`, `run-rbac-e2e.ps1`, `run-reference-oracles.ps1`, `run-schemathesis.ps1`).

Taki podział generuje pięć istotnych ryzyk:

1. **Duplikacja i dryf konfiguracji:** komendy Gitleaks, Trivy i Semgrep są utrzymywane niezależnie w `.github/workflows/ci.yml` oraz `infratwin-qa-infrastructure/scripts/run-security-gates.ps1` i różnią się już zakresem oraz progami raportowania.
2. **Brak egzekwowalności kluczowych testów bezpieczeństwa w CI:** testy migracji (`alembic check`), synchronizacji PostgreSQL 17 + Neo4j 5.26 (`backend/tests_integration`), niezależne wyrocznie (`backend/tests_reference`), izolowany Playwright RBAC E2E (`tests/e2e/specs/rbac.spec.ts` w trybie `INFRATWIN_AUTH_MODE=rbac`) oraz fuzzing OpenAPI 3.1 (Schemathesis) nie działają w GitHub Actions i nie blokują regresji.
3. **Utrata raportów i brak widoczności ustaleń:** raporty JSON ze skanerów w `ci.yml` są zapisywane w `/tmp` wewnątrz efemerycznych kontenerów, a `backend-junit.xml` nie jest publikowany jako artefakt ani w formacie SARIF.
4. **Niedeterministyczne zależności i brak artefaktów supply-chain:** `backend/requirements.txt` używa luźnych zakresów wersji bez lockfile'a z hashami, `frontend/Dockerfile` wywołuje `npm install` zamiast `npm ci --ignore-scripts`, obrazy narzędziowe w CI używają mutowalnych tagów zamiast digestów `@sha256:`, a repozytorium nie generuje SBOM-u, podpisów obrazów ani dowodów pochodzenia (SLSA Provenance).
5. **Brak warstwy CD opartej o niezmienne digesty:** obrazy budowane w `security-gates` są odrzucane po skanowaniu zamiast być budowane raz i promowane przez rejestr (`ghcr.io`) na kolejne środowiska.

## Decyzja

Ustanawiamy **pipeline CI/CD w repozytorium `infratwin-studio` jako jedyne źródło prawdy (Single Source of Truth)** dla bramek jakości, bezpieczeństwa i dostarczania artefaktów, oparte na czterech rozdzielonych workflow, wspólnych plikach konfiguracyjnych skanerów oraz zasadzie **Build Once, Promote by `@sha256:` Digest**.

### 1. Podział pipeline'u na 4 poziomy (wyzwalacze i budżety czasu)

```mermaid
flowchart TB
    subgraph PR["1. ci.yml (pull_request - cel: 3-6 min)"]
        H["pipeline-hygiene\n(actionlint, zizmor, hadolint, lockfiles)"]
        SEC["secrets-scan\n(Gitleaks PR range)"]
        BE["backend-fast\n(Ruff S, pytest unit/security/perf)"]
        FE["frontend-fast\n(npm ci --ignore-scripts, Vitest, build)"]
        SAST["sast-and-pr-sca\n(Semgrep, Trivy fs, dependency-review)"]
        DB["db-migrations-integration\n(PG 17 + Neo4j 5.26, alembic check, tests_integration)"]
        IMG["container-build-scan\n(Buildx + Trivy image)"]
        GATE["ci-gate\n(jedyny wymagany check Branch Protection)"]
        H --> GATE
        SEC --> GATE
        BE --> GATE
        FE --> GATE
        SAST --> GATE
        DB --> GATE
        IMG --> GATE
    end

    subgraph MAIN["2. integration-and-supply-chain.yml (push: main / label: full-qa - 10-15 min)"]
        BUILD["build-publish-candidates\n(Buildx -> GHCR @sha256)"]
        SUPPLY["sbom-and-attestations\n(CycloneDX SBOM, SLSA Provenance, Cosign)"]
        E2E["e2e-and-oracles\n(tests_reference, Playwright, ZAP Baseline)"]
        RBAC["e2e-rbac-security\n(bootstrap -> AUTH_MODE=rbac -> rbac.spec.ts)"]
        FUZZ["api-fuzz-smoke\n(compose.fuzz.yml + Schemathesis)"]
        BUILD --> SUPPLY
        BUILD --> E2E
        BUILD --> RBAC
        BUILD --> FUZZ
    end

    subgraph CD["3. release-cd.yml (tag v* / workflow_dispatch)"]
        VER["verify-attestations\n(cosign / gh attestation verify @sha256)"]
        STG["deploy-staging\n(backup -> alembic upgrade -> deploy -> smoke)"]
        PROD["deploy-production\n(manual approval -> backup -> migrate -> deploy -> smoke)"]
        REL["publish-github-release\n(changelog, SBOM, SHA256SUMS, digesty)"]
        VER --> STG --> PROD --> REL
    end

    subgraph NIGHTLY["4. nightly-security.yml (cron dzienny / tygodniowy)"]
        RESCAN["sbom-cve-rescan\n(Trivy/Grype na zapisanych SBOM-ach)"]
        DEEPFUZZ["deep-fuzz-schemathesis\n(50+ examples)"]
        HIST["full-history-gitleaks\n(fetch-depth: 0)"]
        DEEPSAST["deep-sast\n(Semgrep WARNING+ERROR / CodeQL)"]
    end

    GATE -->|merge do main| BUILD
    SUPPLY -->|promocja digestu| VER
    E2E --> VER
    RBAC --> VER
    FUZZ --> VER
```

### 2. Docelowe pliki workflow w `.github/workflows/`

#### 2.1. `.github/workflows/ci.yml` (PR Gate, cel: 3-6 min)
- **Wyzwalacze:** `pull_request` (cel `main`), `push` (`main`), `workflow_dispatch`.
- **Uprawnienia:** top-level `permissions: contents: read`; `security-events: write` wyłącznie w jobach publikujących SARIF (jeśli Code Scanning jest dostępne).
- **Joby:**
  1. `pipeline-hygiene` - `actionlint`, `zizmor` (audyt bezpieczeństwa workflow), `hadolint` (`backend/Dockerfile`, `frontend/Dockerfile`, `scripts/ci/schemathesis.Dockerfile`), lekka kontrola polityki supply-chain (`scripts/ci/check_supply_chain_policy.py`: pinowanie 40-znakowych SHA dla Actions, `@sha256:` dla obrazów bazowych/narzędziowych, brak `--extra-index-url`, spójność lockfile'i, walidacja `expired_at` w `trivyignore.yaml` oraz blokada dyrektyw `templates`/`browse` w `frontend/Caddyfile`).
  2. `secrets-scan` - Gitleaks z `.github/security/gitleaks.toml` (`--redact`) na zakresie commitów PR oraz working tree.
  3. `backend-fast` - Python 3.12, deterministyczna instalacja z lockfile (`--require-hashes`), `ruff check` (`E9,F,B,S`), `pytest` (`backend/tests/`, w tym markery `security` i `perf_gate`) z publikacją artefaktu `backend-junit.xml`.
  4. `frontend-fast` - Node 22, `npm ci --ignore-scripts`, Vitest, `tsc --noEmit && vite build`, walidacja lockfile'a `tests/e2e/package-lock.json`.
  5. `sast-and-pr-sca` - Semgrep (`p/python`, `p/typescript`, `p/react`, `p/security-audit` + własne reguły InfraTwin), Trivy `fs` (`vuln,misconfig,license` przy `--ignore-unfixed`, raport SARIF `HIGH+CRITICAL` i twarda blokada na `CRITICAL`), `actions/dependency-review-action` na diff PR (`fail-on-severity: high`).
  6. `db-migrations-integration` - uruchamiany przy zmianach w `backend/**`, plikach Compose, `scripts/ci/**` oraz zawsze na `main` i PR-ach Dependabota; korzysta z usług `postgres:17-alpine` i `neo4j:5.26-community` do weryfikacji `alembic upgrade head`, `alembic check` oraz pełnego pakietu `pytest backend/tests_integration` (w tym `test_event_explorer_pg17.py` i `test_migration_0013_views.py` na izolowanych efemerycznych bazach PG 17, bez pomijanych testów).
  7. `container-build-scan` - Buildx z odczytem cache `type=gha` (zapis cache wyłącznie na `push` do `main`, co chroni przed cache poisoning z PR-ów) dla `backend` i `frontend` (bez pusha) oraz `trivy image` (SARIF `HIGH+CRITICAL`, blokada `CRITICAL`).
  8. `fullstack-container-integration` - uruchamia na PR-ach (oraz zawsze na `main` i PR-ach Dependabota) przenośny pakiet `scripts/ci/run_fullstack_container_integration.py` na pełnym efemerycznym 6-kontenerowym stosie `compose.test.yml` (`postgres-test`, `neo4j-test`, `migrate-test`, `api`, `graph-worker-test`, `frontend-test`/Caddy): sprawdza uruchomienie non-root i `alembic check` w obrazie produkcyjnym, nagłówki bezpieczeństwa i CSP Caddy, blokadę fuzz-guard `403`, parytet kontraktu API Bruno, realną asynchroniczną projekcję Outbox -> `graph-worker-test` -> Neo4j (`source=neo4j`), korelację W3C przez API + audit + worker, symulację + Vault + łańcuch audytu, przetrwanie danych po restarcie kontenerów oraz bramkę higieny DB.
  9. `ci-gate` (`if: always()`, `needs: [...]`) - główny wymagany check w Branch Protection; akceptuje `success` oraz `skipped` (dla jobów z path-filterem na PR-ach bez zmian aplikacyjnych), odrzuca `failure` i `cancelled`.

#### 2.2. `.github/workflows/integration-and-supply-chain.yml` (`main` / `full-qa` / Dependabot, cel: 10-20 min)
- **Wyzwalacze:** `push` na `main`, `pull_request` (z etykietą `full-qa` lub otwarty przez `dependabot[bot]`), `workflow_dispatch`.
- **Uprawnienia:** top-level `contents: read`; podwyższone wyłącznie per job (`packages: write`, `id-token: write`, `attestations: write`, `security-events: write`) tam, gdzie publikowane są obrazy, atestacje lub raporty SARIF.
- **Joby:**
  1. `build-publish-candidates` - jednorazowy build obrazów `backend` i `frontend` przez Buildx, publikacja do GHCR (`sha-<short>`) na `main` i wyeksportowanie digestów `@sha256:`.
  2. `sbom-and-attestations` - wygenerowanie **SBOM (CycloneDX JSON)** ze zbudowanych obrazów (obejmuje warstwy OS + Python + statyczne zasoby frontendu), przypięcie atestacji przez `actions/attest-sbom` oraz **SLSA Build Provenance** przez `actions/attest-build-provenance`, a także podpisanie digestów przez **Cosign** (keyless OIDC Sigstore) wyłącznie po przejściu wszystkich testów integracyjnych, fuzzingu i DAST.
  3. `e2e-and-oracles` - uruchomienie `compose.test.yml` na zbudowanych digestach w trybie `single_user`, zrzut bazowy stanu DB (`scripts/ci/check_db_hygiene.py snapshot`), `pytest backend/tests_reference`, pełny Playwright (`smoke.spec.ts`, `workspace.spec.ts`, `regression.spec.ts`, `layer3d.spec.ts`) oraz bramka higieny bazy (`scripts/ci/check_db_hygiene.py verify`).
  4. `e2e-rbac-security` - uruchomienie przenośnego skryptu `scripts/ci/run_rbac_e2e.py` (dwuetapowy bootstrap: seed użytkowników i projektów w `single_user` -> przełączenie na `INFRATWIN_AUTH_MODE=rbac` z losowym `INFRATWIN_SECRETS_KEY` -> `alembic check` -> Playwright `tests/e2e/specs/rbac.spec.ts`).
  5. `api-fuzz-smoke` - uruchomienie efemerycznego `compose.fuzz.yml` (`tmpfs`, `INFRATWIN_ENV=fuzz`, jednorazowe poświadczenia w pamięci, guard `/health/ready`) oraz Schemathesis OpenAPI 3.1 (`--hypothesis-max-examples 5`).
  6. `dast-zap-scan` - dedykowany skan **OWASP ZAP DAST** (`scripts/ci/run_dast_zap.py --mode full`) na osobnym efemerycznym stosie kontenerowym: **ZAP Baseline** (Caddy + SPA) oraz **aktywny ZAP API Scan** (`zap-api-scan.py`) zasilony przetworzonym schematem OpenAPI 3.0.3 (`openapi-zap.json`) z wspólną polityką `.github/security/zap-rules.tsv`, konwersją raportów do **SARIF 2.1.0** (`scripts/ci/zap_json_to_sarif.py`), publikacją artefaktów (SARIF/HTML/JSON/MD) + Job Summary (bez rozbieżnych kategorii Code Scanning na zwykłych PR-ach) oraz twardą blokadą na regułach `FAIL` i znaleziskach `High/Critical`.
  7. `full-qa-gate` (`if: always()`) - drugi wymagany check w Branch Protection; dla zwykłych PR-ów bez etykiety `full-qa` kończy się natychmiast statusem `success` (tryb skipped), natomiast dla `main`, PR-ów z etykietą `full-qa` oraz **każdego PR-a Dependabota** wymaga zielonego wyniku wszystkich jobów integracyjnych, E2E, RBAC, fuzzingu i DAST.

#### 2.3. `.github/workflows/release-cd.yml` (CD: Staging -> Production)
- **Wyzwalacze:** `push` tagów `v*.*.*` (oraz `v*.*.*-rc*`) i ręczny `workflow_dispatch`.
- **Zasada promocji:** brak ponownego `docker build`; promowane są wyłącznie digesty `@sha256:` zweryfikowane przez `integration-and-supply-chain.yml`.
- **Etapy:**
  1. `verify-attestations` - weryfikacja podpisów (`cosign verify` / `gh attestation verify`) oraz świeży `trivy sbom` przed wydaniem.
  2. `deploy-staging` (`environment: staging`) - backup DB -> jednorazowy kontener `migrate` (`alembic upgrade head`) -> wdrożenie po `@sha256:` -> smoke `/health/ready` i weryfikacja projekcji Neo4j.
  3. `deploy-production` (`environment: production` z wymaganym **manual approval** w GitHub Environments) - ponowna weryfikacja digestu -> backup DB -> `alembic upgrade head` (wzorzec *expand-and-contract* umożliwiający bezpieczny rollback kodu) -> wdrożenie -> smoke i ścieżka rollbacku do poprzedniego digestu.
  4. `publish-github-release` (`permissions: contents: write`) - publikacja GitHub Release z changelogiem, plikami CycloneDX SBOM, `SHA256SUMS` (podpisanymi przez Sigstore) oraz referencjami do digestów obrazów.

#### 2.4. `.github/workflows/nightly-security.yml` (Continuous Security)
- **Wyzwalacze:** codzienny cron (`03:00 UTC`), tygodniowy cron (`04:00 UTC` w niedzielę), `workflow_dispatch`.
- **Joby:**
  1. `sbom-cve-rescan` (codziennie) - skanowanie `trivy sbom` na SBOM-ie ostatniego wydania (wykrywanie nowo opublikowanych CVE w działającej wersji bez przebudowywania obrazów).
  2. `deep-fuzz-schemathesis` (co tydzień) - Schemathesis na `compose.fuzz.yml` z `--hypothesis-max-examples 50`.
  3. `full-history-gitleaks` (co tydzień) - Gitleaks z `fetch-depth: 0` po pełnej historii Git.
  4. `deep-sast` (co tydzień) - pełny Semgrep (`WARNING` + `ERROR`) oraz opcjonalnie CodeQL (Python + JS/TS) dla międzyplikowej analizy przepływu danych (taint analysis).
  5. `deep-dast-zap` (co tydzień) - głęboki aktywny DAST OWASP ZAP (`scripts/ci/run_dast_zap.py --mode deep`): aktywny `zap-api-scan.py` (OpenAPI) + `zap-full-scan.py` z AJAX Spiderem na React SPA + artefakty SARIF/HTML/JSON/MD i Job Summary.

#### 2.5. `.github/dependabot.yml` oraz `.github/workflows/dependabot-auto-merge.yml` (Zarządzanie zależnościami z cooldownem)
- **Polityka cooldownu anty-0-day / anty-supply-chain:** dla ekosystemów SemVer (`npm` w `/frontend` i `/tests/e2e`, `pip` w `/backend`): `semver-major-days: 30`, `semver-minor-days: 14`, `semver-patch-days: 7`; dla `docker` i `docker-compose`: `default-days: 7`; dla `github-actions`: `default-days: 14`. Aktualizacje bezpieczeństwa (`security-updates`) pomijają cooldown automatycznie, aby nie opóźniać łatek znanych CVE.
- **Automatyczne scalanie po przejściu pełnych testów:** `dependabot-auto-merge.yml` (bezpieczny trigger `pull_request` bez `pull_request_target` i bez checkoutu kodu PR) uruchamia `dependabot/fetch-metadata` (przypięty po 40-znakowym SHA) i włącza natywny `gh pr merge --auto --squash` wyłącznie dla aktualizacji `patch`, `minor`, `security` oraz odświeżeń digestów. Aktualizacje `major` nigdy nie są auto-scalane (wymagają ręcznego przeglądu po 30-dniowym cooldownie). Faktyczne scalenie wykonuje GitHub dopiero po przejściu obu wymaganych bramek Branch Protection (`CI Gate` + `Full QA Gate`).

### 3. Warstwy bezpieczeństwa i polityka wyjątków

| Warstwa | Narzędzia | Zasada egzekwowania |
|---|---|---|
| **Secrets** | Pre-commit Gitleaks (`--staged`) + GitHub Push Protection + CI Gitleaks | Zapobieganie przed pushem; każdy wykryty sekret blokuje PR i wymaga rotacji |
| **SAST** | Ruff (`E9,F,B,S`) + Semgrep (w tym reguły InfraTwin dla Cypher/YAML/RBAC/XSS) + opcjonalny CodeQL | `ERROR` blokuje PR; `WARNING` raportowane w SARIF / Job Summary |
| **SCA & Licencje** | Lockfile'e z hashami + Trivy (`vuln,license`) + `dependency-review-action` + Renovate (`minimumReleaseAge: "7 days"`) | Raport SARIF `HIGH+CRITICAL`, blokada `CRITICAL` w Trivy (obraz `backend` = 0 naprawialnych `HIGH`/`CRITICAL`; w `frontend` 1 upstreamowe `HIGH` w binarce `caddy` kompensowane strażnikiem `Caddyfile`), `dependency-review` blokuje `HIGH` w diff PR oraz niezatwierdzone licencje copyleft; 7-dniowy cooldown dla nowych wersji paczek |
| **Supply Chain & SBOM** | Trivy/Syft CycloneDX SBOM + `actions/attest-sbom` + `actions/attest-build-provenance` + Cosign keyless OIDC | Atestacje przypięte do digestu `@sha256:` w GHCR; weryfikowane przed deployem |
| **IaC, Kontenery i CI** | `actionlint`, `zizmor`, `hadolint`, Trivy `misconfig` | Pinowanie SHA/digestów, non-root, brak sekretów w `ARG`/`ENV`; znany wyjątek `AVD-DS-0002` (Caddy na porcie `:80`) rozliczany przez czasowy wpis w `.github/security/trivyignore.yaml` lub migrację na nieuprzywilejowany port wewnętrzny (`:8080`) |
| **DAST, Fuzzing & RBAC** | Schemathesis OpenAPI 3.1 + OWASP ZAP Baseline + Playwright `rbac.spec.ts` | Wykrywanie błędów 5xx, BOLA/IDOR, naruszeń izolacji projektów i regresji nagłówków CSP/CORS |
| **Wyjątki (VEX)** | `.github/security/trivyignore.yaml` / OpenVEX | Każdy wyjątek wymaga uzasadnienia, kompensacji i obowiązkowej daty wygaśnięcia (`expired_at`) |

### 4. Granica odpowiedzialności między `infratwin-studio` a `infratwin-qa-infrastructure`

1. **Wszystkie konfiguracje skanerów i środowiska testowe wymagane przez CI żyją w `infratwin-studio`** (`.github/security/`, `compose.test.yml`, przeniesiony `compose.fuzz.yml`, przenośne `scripts/ci/run_rbac_e2e.py` i `scripts/ci/run_schemathesis.py`), aby wersja testów była zawsze spójna z commitem kodu.
2. **`infratwin-qa-infrastructure` pozostaje repozytorium lokalnej infrastruktury QA:** utrzymuje profil `lite` (16 GB RAM), `scripts/test-env.ps1` / `test-env.sh`, opcjonalny `compose/kiwi-tcms.yml` oraz ewentualne cienkie wrappery wywołujące wspólne konfiguracje i skrypty z `infratwin-studio` (bez duplikowania flag skanerów).
3. **Lokalna pętla deweloperska (shift-left):** `ruff`, szybkie `pytest -m "smoke or security"`, `tsc --noEmit`, `gitleaks protect --staged`, Bruno i Playwright `--ui` pozostają narzędziami lokalnymi dla szybkiego feedbacku, ale nie zastępują bramek CI.

## Konsekwencje

### Pozytywne
- Koniec z duplikacją i rozjeżdżaniem się bramek bezpieczeństwa między lokalnymi skryptami PowerShell a `.github/workflows/ci.yml`.
- Kluczowe testy bezpieczeństwa domenowego (`alembic check`, PG 17 + Neo4j 5.26, `rbac.spec.ts`, Schemathesis, ZAP) stają się powtarzalnymi, nieomijalnymi bramkami CI.
- Szybkie PR-y (3-6 min) nie są blokowane przez ciężki stack E2E/fuzzing, który uruchamia się asynchronicznie po merge'u do `main` lub na żądanie (`full-qa`).
- Każde wydanie ma kryptograficznie zweryfikowany łańcuch dowodowy: niezmienny `@sha256:` digest, podpis Sigstore, SLSA Provenance oraz CycloneDX SBOM z możliwością codziennego reskanowania pod nowe CVE.
- Zmniejszenie obciążenia lokalnych stacji roboczych (profil `lite`).

### Koszty i kompromisy
- Konieczność utrzymywania hashowanych lockfile'i Pythona (`backend/requirements-lock.txt`, `backend/requirements-dev-lock.txt`) i okresowego odświeżania przypiętych digestów obrazów (mitigowane przez Renovate z 7-dniowym cooldownem).
- Wyższe zużycie minut GitHub Actions (szczególnie w jobach z PG 17, Neo4j 5.26 i Playwright) - ograniczane przez path-filtery, cache Buildx `type=gha` i rozdzielenie Poziomu 1 od Poziomu 2/4.
- Testy `e2e-and-oracles`, `e2e-rbac-security` i `api-fuzz-smoke` działają domyślnie post-merge na `main` (lub na żądanie przez etykietę `full-qa`), co wymaga dyscypliny szybkiego reagowania na czerwony build na `main` (docelowo możliwe podpięcie GitHub Merge Queue).

## Rozstrzygnięte decyzje wdrożeniowe

1. **Widoczność repozytorium i publikacja raportów SARIF/CodeQL:** `infratwin-studio` jest repozytorium publicznym (bezpłatne GitHub Code Scanning / SARIF i CodeQL). Kroki `upload-sarif` zachowują `continue-on-error: true` oraz równoległy upload artefaktów, dzięki czemu pipeline pozostaje odporny na ewentualną zmianę widoczności repozytorium.
2. **Format lockfile'a Pythona:** zastosowano `uv pip compile --universal --generate-hashes --python-version 3.12 --exclude-newer "7 days"` generujący uniwersalne `backend/requirements-lock.txt` oraz `backend/requirements-dev-lock.txt`, instalowane przez standardowe `pip install --require-hashes --no-deps` (zero dodatkowej zależności runtime w kontenerach i CI).
3. **Cel wdrożeniowy `release-cd.yml`:** pierwsza iteracja CD realizuje weryfikację podpisów Cosign i atestacji SLSA/SBOM, świeży skan `trivy sbom` (`HIGH+CRITICAL` w raportach SARIF, twarda blokada na `CRITICAL` do czasu upstreamowego rebuilda binarki Go w oficjalnym obrazie `caddy:2-alpine` dla `CVE-2026-78661`; obraz `backend` ma już 0 naprawialnych `HIGH`/`CRITICAL`), bezbuildową promocję digestów `@sha256:` w GHCR (`staging` -> manual approval `production`), generację manifestu `compose.release.yml` oraz publikację GitHub Release z CycloneDX SBOM i podpisanym `SHA256SUMS`. Podpięcie docelowego hosta/klastra (SSH/Compose lub Kubernetes) pozostaje krokiem konfiguracji środowisk `staging`/`production`.

## Plan wdrożenia (3 iteracje)

1. **Etap 1 (PR 1) - Utwardzenie `ci.yml` i deterministyczne zależności:** lockfile Pythona, `npm ci --ignore-scripts` w `frontend/Dockerfile`, `.github/security/*`, `pipeline-hygiene`, eksport raportów/SARIF, `dependency-review-action`, `db-migrations-integration` (PG 17 + Neo4j 5.26 + `alembic check`) oraz agregator `ci-gate`.
2. **Etap 2 (PR 2) - `integration-and-supply-chain.yml` i konsolidacja QA:** przeniesienie `compose.fuzz.yml`, dodanie `scripts/ci/run_rbac_e2e.py` i `scripts/ci/run_schemathesis.py`, publikacja do GHCR + CycloneDX SBOM + SLSA Provenance + Cosign + Playwright/Oracles/ZAP/Schemathesis; odchudzenie zduplikowanych skryptów w `infratwin-qa-infrastructure`.
3. **Etap 3 (PR 3) - `release-cd.yml`, `nightly-security.yml` i Renovate:** promocja digestów `@sha256:` (Staging -> manual approval -> Prod), GitHub Release z SBOM i `SHA256SUMS`, nocne reskany CVE z SBOM-u oraz `.github/renovate.json` z `minimumReleaseAge: "7 days"`.
