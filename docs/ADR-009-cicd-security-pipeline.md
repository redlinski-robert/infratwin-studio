# ADR-009: Docelowa architektura pipeline'u CI/CD, bramek bezpieczeństwa i łańcucha dostaw

Status: Implemented (`INFRA-418..420`, PR `#10`, `#24`, `#42`; Neo4j usunięte w ADR-012, `.github/renovate.json` zastąpione przez `.github/dependabot.yml`)  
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
        DB["db-migrations-integration\n(PG 17 pg_native, alembic check, tests_integration)"]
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

    subgraph CD["3. release-cd.yml (tag v* / workflow_dispatch z main)"]
        VER["verify-release-candidate\n(Release Gate: SemVer, tag w origin, main ancestry,\nCI Gate + Integration API, Cosign/SLSA/SBOM, Trivy SBOM)"]
        STG["promote-staging (GHCR)\n(environment: staging, serializacja :staging;\ndla RC także niezmienny :<release_tag>)"]
        PROD["promote-production (GHCR, tylko stable)\n(manual approval, re-weryfikacja atestacji,\nserializacja :<release_tag> + :latest)"]
        REL["publish-github-release\n(--verify-tag, bez nadpisywania;\nRC po staging | Stable po production)"]
        VER --> STG
        STG --> PROD
        VER --> REL
        STG --> REL
        PROD --> REL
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
  6. `db-migrations-integration` - uruchamiany przy zmianach w `backend/**` oraz zawsze na `main`; korzysta z usługi `postgres:17-alpine` (`pg_native`, po usunięciu Neo4j w ADR-012 Etap 3) do weryfikacji `alembic upgrade head`, `alembic check` oraz `pytest backend/tests_integration`.
  7. `container-build-scan` - Buildx z odczytem cache `type=gha` (zapis cache wyłącznie na `push` do `main`, co chroni przed cache poisoning z PR-ów) dla `backend` i `frontend` (bez pusha) oraz `trivy image` (SARIF `HIGH+CRITICAL`, blokada `CRITICAL`).
  8. `ci-gate` (`if: always()`, `needs: [...]`) - jedyny wymagany check w Branch Protection; akceptuje `success` oraz `skipped` (dla jobów z path-filterem), odrzuca `failure` i `cancelled`.

#### 2.2. `.github/workflows/integration-and-supply-chain.yml` (`main` / `full-qa`, cel: 10-15 min)
- **Wyzwalacze:** `push` na `main`, `pull_request` z etykietą `full-qa`, `workflow_dispatch`.
- **Uprawnienia:** top-level `contents: read`; podwyższone wyłącznie per job (`packages: write`, `id-token: write`, `attestations: write`) tam, gdzie publikowane są obrazy lub atestacje.
- **Joby:**
  1. `build-publish-candidates` - jednorazowy build obrazów `backend` i `frontend` przez Buildx, publikacja do GHCR (`sha-<short>`) i wyeksportowanie digestów `@sha256:`.
  2. `sbom-and-attestations` - wygenerowanie **SBOM (CycloneDX JSON)** ze zbudowanych obrazów (obejmuje warstwy OS + Python + statyczne zasoby frontendu), przypięcie atestacji przez `actions/attest-sbom` oraz **SLSA Build Provenance** przez `actions/attest-build-provenance`, a także podpisanie digestów przez **Cosign** (keyless OIDC Sigstore).
  3. `e2e-and-oracles` - uruchomienie `compose.test.yml` na zbudowanych digestach w trybie `single_user`, zrzut bazowy stanu DB (`scripts/ci/check_db_hygiene.py snapshot`), `pytest backend/tests_reference`, Playwright (`smoke.spec.ts`, `workspace.spec.ts`, `regression.spec.ts`), bramka higieny bazy (`scripts/ci/check_db_hygiene.py verify` wykrywająca pozostawione projekty/twiny/sekrety/użytkowników po testach) oraz kontenerowy **OWASP ZAP Baseline** weryfikujący m.in. nagłówki bezpieczeństwa i CSP z `frontend/Caddyfile`.
  4. `e2e-rbac-security` - uruchomienie przenośnego skryptu `scripts/ci/run_rbac_e2e.py` (dwuetapowy bootstrap: seed użytkowników i projektów w `single_user` -> przełączenie na `INFRATWIN_AUTH_MODE=rbac` z losowym `INFRATWIN_SECRETS_KEY` -> `alembic check` -> Playwright `tests/e2e/specs/rbac.spec.ts`).
  5. `api-fuzz-smoke` - uruchomienie efemerycznego `compose.fuzz.yml` (`tmpfs`, `INFRATWIN_ENV=fuzz`, jednorazowe poświadczenia w pamięci, guard `/health/ready`) oraz Schemathesis OpenAPI 3.1 (`--hypothesis-max-examples 5`).

#### 2.3. `.github/workflows/release-cd.yml` (Release Gate, promocja GHCR i publikacja wydania)
- **Wyzwalacze:**
  - `push` tagów `v*` (wersje stabilne `vX.Y.Z` oraz Release Candidate `vX.Y.Z-rc.N` zgodne ze ścisłym SemVer 2.0.0 bez metadanych `+build`).
  - Ręczny `workflow_dispatch` wyłącznie z parametrem `release_tag` (usunięto `source_sha` i `promote_production`, aby źródłem prawdy był wyłącznie istniejący tag Git) oraz twardą blokadą gałęzi wywołującej przed checkoutem (dozwolone wyłącznie `refs/heads/main`).
- **Zasada promocji (Build Once, Promote Many):** brak ponownego `docker build`; promowane są wyłącznie niezmienne digesty `@sha256:` zbudowane, przetestowane i podpisane przez `integration-and-supply-chain.yml` na `main`.
- **Uprawnienia minimalne:** top-level `permissions: {}`; każdy job deklaruje minimalny zestaw uprawnień (`verify-release-candidate`: `contents: read`, `actions: read`, `packages: read`, `attestations: read`; `promote-staging`: `contents: read`, `packages: write`; `promote-production`: `contents: read`, `packages: write`, `attestations: read`; `publish-github-release`: `contents: write`, `id-token: write`).
- **Rozróżnienie promocji GHCR od fizycznego wdrożenia na infrastrukturę:**
  - `.github/workflows/release-cd.yml` realizuje **promocję artefaktów i obrazów w GHCR** (tagi kanałowe `:staging`, `:latest` oraz niezmienne tagi wersjonowane `:<release_tag>`) oraz publikację artefaktów wydawniczych (`compose.release.yml`, `release-digests.json`, CycloneDX SBOM, podpisane `SHA256SUMS`).
  - **Fizyczne wdrożenie na docelową infrastrukturę** (kopia zapasowa PostgreSQL, uruchomienie migracji `alembic upgrade head`, restart usług z użyciem digestów z `compose.release.yml` oraz weryfikacja `/health/ready`) **nie jest wykonywane przez `release-cd.yml`** i stanowi odrębny etap operacyjny/infrastrukturalny (szczegóły w [RELEASE_PROCESS.md](RELEASE_PROCESS.md)).
- **Etapy i zależności jobów (`scripts/ci/release_gate.py`):**
  1. `verify-release-candidate` (obowiązkowa **Release Gate**, zasada *fail-closed*):
     - blokuje `workflow_dispatch` z gałęzi innych niż `refs/heads/main` przed checkoutem,
     - waliduje ścisły SemVer 2.0.0, potwierdza istnienie tagu w zdalnym `origin` (`git ls-remote`), dereferencjonuje annotated/lightweight tags do pełnego 40-znakowego SHA commita i wymaga przynależności commita do historii `origin/main` (`git merge-base --is-ancestor`),
     - weryfikuje przez GitHub Actions API (`actions: read`) pomyślne zakończenie najnowszych uruchomień `ci.yml` (wszystkie 10 jobów, w tym `CI Gate`) oraz `integration-and-supply-chain.yml` (wszystkie 5 jobów) dla dokładnie tego SHA na gałęzi `main` (odrzuca uruchomienia z PR, innych commitów oraz pominięte wymagane joby),
     - rozwiązuje niezmienne digesty `@sha256:` obrazów `sha-<12hex>`, wcześnie blokuje próbę nadpisania istniejącego tagu wersjonowanego innym digestem, weryfikuje podpisy Cosign OIDC powiązane z dokładnym commit SHA (`--certificate-github-workflow-sha`), atestacje SLSA Provenance i CycloneDX SBOM oraz etykiety OCI (`org.opencontainers.image.revision`, `org.opencontainers.image.source`),
     - wykonuje świeży skan `trivy sbom --severity CRITICAL` i buduje paczkę artefaktów (`release-bundle-<tag>-attempt-<N>` dla bezpiecznego ponawiania w `actions/upload-artifact@v4`).
  2. `promote-staging` (`environment: staging`, `concurrency: release-cd-channel-staging`):
     - serializuje aktualizację wspólnego tagu `:staging` dla obu obrazów (`backend`, `frontend`) bez ryzyka rozjazdu wersji (split-brain),
     - dla wersji prerelease dodatkowo tworzy niezmienny tag wersjonowany `:<release_tag>` (blokując nadpisanie innym digestem, a przy identycznym digescie zachowując idempotentność). Nigdy nie modyfikuje `:latest`.
  3. `promote-production` (`needs: [verify-release-candidate, promote-staging]`, `if: needs.verify-release-candidate.outputs.is_prerelease == 'false'`, `environment: production` z wymaganym **manual approval**, `concurrency: release-cd-channel-production`):
     - uruchamia się **wyłącznie dla wersji stabilnych**,
     - ponownie weryfikuje podpisy Cosign oraz atestacje SLSA/SBOM po zatwierdzeniu produkcyjnym,
     - atomowo sprawdza niezmienność tagów `:<release_tag>` obu obrazów przed modyfikacją jakiegokolwiek tagu, po czym promuje `:<release_tag>` oraz serializowany kanał `:latest` w GHCR.
  4. `publish-github-release` (`needs: [verify-release-candidate, promote-staging, promote-production]`):
     - obsługuje obie ścieżki: **Pre-release** (`is_prerelease == 'true'` i `promote-production == 'skipped'`) oraz **Stable Release** (`is_prerelease == 'false'` i `promote-production == 'success'`), przy wymaganiu `!cancelled()`, `verify-release-candidate == 'success'` oraz `promote-staging == 'success'`,
     - używa `gh release create --verify-tag` (bez `--target` i bez `--clobber`), nigdy nie tworzy brakujących tagów Git ani nie nadpisuje istniejącego wydania; przy ponownym uruchomieniu dla już istniejącego kompletnego wydania o zgodnych digestach wykonuje bezpieczny idempotentny no-op, a przy rozbieżności digestów, flagi `prerelease`, braku plików lub istnieniu draftu przerywa pracę (*fail-closed*).
- **Kontrola współbieżności i ograniczenia kanałów współdzielonych:** workflow używa dwupoziomowej współbieżności — grupy `release-cd-run-<tag>` (eliminującej wyścig między `push` a `workflow_dispatch` dla tego samego tagu) oraz osobnych grup kanałowych `release-cd-channel-staging` i `release-cd-channel-production` (`cancel-in-progress: false`). Wdrożenia produkcyjne powinny korzystać z jawnych digestów `@sha256:` z `compose.release.yml` / `release-digests.json` zamiast ruchomego tagu `:latest` (szczegółowa analiza ryzyk równoległej promocji w [RELEASE_PROCESS.md](RELEASE_PROCESS.md)).

#### 2.4. `.github/workflows/nightly-security.yml` (Continuous Security)
- **Wyzwalacze:** codzienny cron (`03:00 UTC`), tygodniowy cron (`04:00 UTC` w niedzielę), `workflow_dispatch`.
- **Joby:**
  1. `sbom-cve-rescan` (codziennie) - skanowanie `trivy sbom` na SBOM-ie ostatniego wydania (wykrywanie nowo opublikowanych CVE w działającej wersji bez przebudowywania obrazów).
  2. `deep-fuzz-schemathesis` (co tydzień) - Schemathesis na `compose.fuzz.yml` z `--hypothesis-max-examples 50`.
  3. `full-history-gitleaks` (co tydzień) - Gitleaks z `fetch-depth: 0` po pełnej historii Git.
  4. `deep-sast` (co tydzień) - pełny Semgrep (`WARNING` + `ERROR`) oraz opcjonalnie CodeQL (Python + JS/TS) dla międzyplikowej analizy przepływu danych (taint analysis).

#### 2.5. `.github/dependabot.yml` oraz `.github/workflows/dependabot-auto-merge.yml` (Zarządzanie zależnościami z cooldownem, synchronizacją i Test Impact Analysis)
- **Polityka cooldownu anty-0-day / anty-supply-chain:** dla ekosystemów SemVer (`npm` w `/frontend` i `/tests/e2e`, `pip` w `/backend`): `semver-major-days: 30`, `semver-minor-days: 14`, `semver-patch-days: 7`; dla `docker` (`/backend`, `/frontend`, `/scripts/ci`) i `docker-compose`: `default-days: 7`; dla `github-actions`: `default-days: 14`. Aktualizacje bezpieczeństwa (`security-updates`) pomijają cooldown automatycznie, aby nie opóźniać łatek znanych CVE.
- **Kontrakty spójności i automatyczna synchronizacja (przed RC2, [DEPENDENCY_CONTRACTS.md](DEPENDENCY_CONTRACTS.md)):**
  - Centralny deklaratywny kontrakt [`scripts/ci/dependency_contracts.yml`](../scripts/ci/dependency_contracts.yml) oraz bez-zależnościowy walidator [`scripts/ci/check_dependency_consistency.py`](../scripts/ci/check_dependency_consistency.py) (uruchamiany w `pipeline-hygiene`) wymuszają zgodność lockfile'i Python/npm, powiązanych obrazów kontenerowych (`@playwright/test` ↔ `mcr.microsoft.com/playwright:v<ver>-noble@sha256:...` w 3 plikach, `postgres:17-alpine` w `compose*.yml` i `ci.yml`, `python:3.12-slim` i `hypothesis` między `backend/` a `scripts/ci/schemathesis.Dockerfile`), kanonicznych obrazów narzędzi CI (`trivy`, `semgrep`, `gitleaks`, `zaproxy`, `actionlint`, `zizmor`, `hadolint`), jednolitości SHA i komentarzy `# vX.Y.Z` dla GitHub Actions, terminowości wyjątków (`expires_at`) oraz zakazu powrotu usuniętego `neo4j` (ADR-012).
  - Idempotentny synchronizator [`scripts/ci/sync_dependency_versions.py`](../scripts/ci/sync_dependency_versions.py) (`--dry-run`, weryfikacja digestu `@sha256:` z autorytatywnego rejestru OCI, tryb *fail-closed*) aktualizuje powiązane referencje w tym samym PR Dependabota, używając wyłącznie zaufanego kodu z gałęzi `main` (bez `pull_request_target` i bez wykonywania kodu PR).
  - Silnik Test Impact Analysis [`scripts/ci/test_impact_analysis.py`](../scripts/ci/test_impact_analysis.py) wyznacza obowiązkowe joby na podstawie kategorii aktualizowanych zależności (`production`, `test_framework`, `security_tool`, `infrastructure`) i wyzwala w `ci.yml` wyłącznie adekwatne joby dynamiczne (`e2e-impact`, `api-fuzz-impact`, `dast-zap-impact`, `cosign-verify-impact`, `db-migrations-integration` — bez uprawnień `packages: write` / `contents: write`). Bramka `CI Gate` (`evaluate-gate`) odrzuca status `SKIPPED` dla każdego testu obowiązkowego, a etykieta `full-qa` działa wyłącznie addytywnie.
  - W `integration-and-supply-chain.yml` oddzielono read-only job PR (`prepare-pr-qa`) od publikacji do GHCR (`build-publish-candidates`, wyłącznie poza `pull_request`), a `release_gate.py` jawnie uwzględnia joby `PR_ONLY_*_JOBS` przy zachowaniu 100% wymagalności wszystkich jobów `main`.
- **Automatyczne scalanie po przejściu wymaganych bramek:** `dependabot-auto-merge.yml` (trigger `pull_request`, ścisły filtr `dependabot[bot]` + `head.repo.full_name == github.repository` + `dependabot/*`) weryfikuje spójność kontraktów, w razie synchronizowalnego rozjazdu wypycha commit `chore(deps-sync)` w tym samym PR (blokując auto-merge na starym SHA oraz przy każdej awarii synchronizacji), a po potwierdzeniu spójności stosuje ocenę *fail-closed* (`evaluate-automerge`, blokującą wszelkie aktualizacje `major`) i włącza `gh pr merge --auto --squash --match-head-commit "$HEAD_SHA"`. Faktyczne scalenie następuje wyłącznie po pozytywnym przejściu `CI Gate` w Branch Protection.

### 3. Warstwy bezpieczeństwa i polityka wyjątków

| Warstwa | Narzędzia | Zasada egzekwowania |
|---|---|---|
| **Secrets** | Pre-commit Gitleaks (`--staged`) + GitHub Push Protection + CI Gitleaks | Zapobieganie przed pushem; każdy wykryty sekret blokuje PR i wymaga rotacji |
| **SAST** | Ruff (`E9,F,B,S`) + Semgrep (w tym reguły InfraTwin dla Cypher/YAML/RBAC/XSS) + opcjonalny CodeQL | `ERROR` blokuje PR; `WARNING` raportowane w SARIF / Job Summary |
| **SCA & Licencje** | Lockfile'e z hashami + Trivy (`vuln,license`) + `dependency-review-action` + Dependabot (`.github/dependabot.yml`, cooldown `7d/14d/30d`) | Raport SARIF `HIGH+CRITICAL`, blokada `CRITICAL` w Trivy (obraz `backend` = 0 naprawialnych `HIGH`/`CRITICAL`; w `frontend` 1 upstreamowe `HIGH` w binarce `caddy` kompensowane strażnikiem `Caddyfile`), `dependency-review` blokuje `HIGH` w diff PR oraz niezatwierdzone licencje copyleft; cooldown 7–30 dni dla aktualizacji nie-bezpieczeństwowych |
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
- Kluczowe testy bezpieczeństwa domenowego (`alembic check`, PG 17 `pg_native`, `rbac.spec.ts`, Schemathesis, ZAP) stają się powtarzalnymi, nieomijalnymi bramkami CI.
- Szybkie PR-y (3-6 min) nie są blokowane przez ciężki stack E2E/fuzzing, który uruchamia się asynchronicznie po merge'u do `main` lub na żądanie (`full-qa`).
- Każde wydanie ma kryptograficznie zweryfikowany łańcuch dowodowy: niezmienny `@sha256:` digest, podpis Sigstore, SLSA Provenance oraz CycloneDX SBOM z możliwością codziennego reskanowania pod nowe CVE.
- Zmniejszenie obciążenia lokalnych stacji roboczych (profil `lite`).

### Koszty i kompromisy
- Konieczność utrzymywania hashowanych lockfile'i Pythona (`backend/requirements-lock.txt`, `backend/requirements-dev-lock.txt`) i okresowego odświeżania przypiętych digestów obrazów (mitigowane przez Dependabot z cooldownem 7–30 dni).
- Wyższe zużycie minut GitHub Actions (szczególnie w jobach z PG 17 i Playwright) - ograniczane przez path-filtery, cache Buildx `type=gha` i rozdzielenie Poziomu 1 od Poziomu 2/4.
- Testy `e2e-and-oracles`, `e2e-rbac-security` i `api-fuzz-smoke` działają domyślnie post-merge na `main` (lub na żądanie przez etykietę `full-qa`), co wymaga dyscypliny szybkiego reagowania na czerwony build na `main` (docelowo możliwe podpięcie GitHub Merge Queue).

## Rozstrzygnięte decyzje wdrożeniowe

1. **Widoczność repozytorium i publikacja raportów SARIF/CodeQL:** `infratwin-studio` jest repozytorium publicznym (bezpłatne GitHub Code Scanning / SARIF i CodeQL). Kroki `upload-sarif` zachowują `continue-on-error: true` oraz równoległy upload artefaktów, dzięki czemu pipeline pozostaje odporny na ewentualną zmianę widoczności repozytorium.
2. **Format lockfile'a Pythona:** zastosowano `uv pip compile --universal --generate-hashes --python-version 3.12 --exclude-newer "7 days"` generujący uniwersalne `backend/requirements-lock.txt` oraz `backend/requirements-dev-lock.txt`, instalowane przez standardowe `pip install --require-hashes --no-deps` (zero dodatkowej zależności runtime w kontenerach i CI).
3. **Cel wdrożeniowy `release-cd.yml` (promocja GHCR vs fizyczne wdrożenie):** wdrożony pipeline `release-cd.yml` (utwardzony o `scripts/ci/release_gate.py`) realizuje obowiązkową bramkę wydawniczą (SemVer, istnienie tagu w `origin`, przynależność do `origin/main`, zielony `ci.yml` + `CI Gate` i `integration-and-supply-chain.yml` dla tego samego SHA), weryfikację podpisów Cosign OIDC (z `--certificate-github-workflow-sha`), atestacji SLSA/SBOM i etykiet OCI, świeży skan `trivy sbom` (twarda blokada `CRITICAL`), bezbuildową, serializowaną i chronioną przed nadpisaniem promocję digestów `@sha256:` w GHCR (`staging` dla RC i stable; `production` z manual approval wyłącznie dla stable), generację manifestu `compose.release.yml` + `release-digests.json` oraz idempotentną publikację GitHub Release (`--verify-tag`, bez nadpisywania istniejących wydań) z CycloneDX SBOM i podpisanym `SHA256SUMS`. Fizyczne wdrożenie na host/klaster (backup PostgreSQL, `alembic upgrade head`, rollout kontenerów z `compose.release.yml`, smoke `/health/ready`) pozostaje odrębnym procesem operacyjnym opisanym w [RELEASE_PROCESS.md](RELEASE_PROCESS.md).

## Plan wdrożenia (3 iteracje)

1. **Etap 1 (PR 1) - Utwardzenie `ci.yml` i deterministyczne zależności:** lockfile Pythona, `npm ci --ignore-scripts` w `frontend/Dockerfile`, `.github/security/*`, `pipeline-hygiene`, eksport raportów/SARIF, `dependency-review-action`, `db-migrations-integration` (PG 17 + Neo4j 5.26 + `alembic check`) oraz agregator `ci-gate`.
2. **Etap 2 (PR 2) - `integration-and-supply-chain.yml` i konsolidacja QA:** przeniesienie `compose.fuzz.yml`, dodanie `scripts/ci/run_rbac_e2e.py` i `scripts/ci/run_schemathesis.py`, publikacja do GHCR + CycloneDX SBOM + SLSA Provenance + Cosign + Playwright/Oracles/ZAP/Schemathesis; odchudzenie zduplikowanych skryptów w `infratwin-qa-infrastructure`.
3. **Etap 3 (PR 3 + PR `#24` / `#42`) - `release-cd.yml`, `nightly-security.yml` i Dependabot:** promocja digestów `@sha256:` (Staging -> manual approval -> Prod), GitHub Release z SBOM i `SHA256SUMS`, nocne reskany CVE z SBOM-u oraz natywny `.github/dependabot.yml` + `dependabot-auto-merge.yml` (pierwotny szablon `.github/renovate.json` usunięty jako nieaktywny i zastąpiony przez Dependabot).
