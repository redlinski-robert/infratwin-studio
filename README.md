# InfraTwin Studio · v0.3.0-rc.1

> **Status wydania:** `v0.3.0-rc.1` — pierwsze wydanie kandydujące (**Pre-release**, kanał **Staging**).
> Zobacz [Release Notes i znane ograniczenia (`v0.3.0-rc.1`)](docs/releases/v0.3.0-rc.1.md), [CHANGELOG.md](CHANGELOG.md) oraz [Proces wydawniczy](docs/RELEASE_PROCESS.md).

**Design-first digital infrastructure modelling, risk & failure simulation platform.** Modularna platforma typu *local-first* do projektowania, parametryzowania, inwentaryzacji i analizy modeli infrastruktury IT, przygotowana jako fundament cyfrowych bliźniaków, symulacji ataków i awarii, analizy TCO oraz deterministycznego eksportu IaC.

---

## Główne możliwości

- **Hierarchia projektowa i kontrola rewizji:** `Projekty → Warianty modeli (Digital Twin)` (bez historycznej warstwy `environments`, usuniętej w migracji `0021`) z trwałą tożsamością `component_uid` / `relationship_uid` między wariantami, optymistyczną kontrolą zapisu (`expected_revision`), klonowaniem, niezmiennymi snapshotami oraz skompresowaną historią rewizji `P07` (`graph_revisions`, ADR-012).
- **Rozszerzalny Component & Technology Registry (ADR-011):** **184 wbudowane typy komponentów** i **31 typów relacji**, zewnętrzne definicje YAML (`backend/registry/components/*.yaml`, `backend/registry/technology_catalog.yaml`), profile technologiczne i hierarchiczne Blueprinty oraz rejestracja własnych typów JSON Schema z poziomu interfejsu.
- **InfraTwin Studio (React 18 + `@xyflow/react` + WebGL 2.0):**
  - 10 wbudowanych przestrzeni roboczych (*Workspaces*), 11 warstw wbudowanych (+ warstwy niestandardowe), 21 nakładek analitycznych, 11 presetów widoków i zapisywane widoki (`Saved Views`, ADR-007).
  - Zagnieżdżanie hostów (`HOSTED_ON`), auto-layout, semantic zoom, dokowane panele, centralne ustawienia (7 zakresów), motywy WCAG (`dark`, `light`, `high_contrast` + palety Okabe-Ito) oraz pełne tłumaczenie PL/EN.
  - **Eksperymentalny widok warstw 3D** oparty na natywnym WebGL 2.0 (zero dodatkowych zależności npm, wyłączalny w Ustawieniach; szczegóły w [docs/experiments/EXPERIMENTAL_3D_LAYER_VIEW.md](docs/experiments/EXPERIMENTAL_3D_LAYER_VIEW.md)).
- **Analiza architektury, kosztów i bezpieczeństwa (ADR-006):** pojemność korzeniowa vs alokacje z transparentnym rollupem (`provider`), roczne TCO (12 mies. OPEX + CAPEX), prognoza przyrostu danych (6/12 mies.) i czas do zapełnienia dysku, wykrywanie SPOF, konfliktów portów i braku backupów, logika trójwartościowa 3VL (`UNKNOWN` zamiast ukrytych założeń), wbudowany katalog **60 podatności** (w tym 25 CISA KEV + synchronizacja NVD/OSV/KEV) oraz **93 reguł błędnych konfiguracji**.
- **Symulacje ataków i awarii (ADR-013, ADR-014):**
  - **Symulator ataków i analiza ścieżek:** globalna propagacja ataku, wielokryterialny ranking indywidualnych scenariuszy Top-K (**23 kryteria**, rankingi *Strict*, *Diverse* i *Custom Weights*), twarda izolacja zakresu *Global Propagation* vs *Individual Scenario* oraz diagramy zagrożeń (*Threat Modeling*).
  - **Symulator propagacji awarii:** 3 deterministyczne modele (`deterministic_bfs`, `weighted_cascade`, `linear_threshold`), współdzielone grupy zależności logicznych (`AND`, `OR`, `K_OF_N`, `QUORUM`, `ACTIVE_STANDBY`), wizualny edytor grup i profili propagacji w Inspektorze oraz tryb porównywania modeli na jednej topologii.
- **Deterministyczny silnik IaC (ADR-010):** 5-stanowa ocena kompatybilności wdrożeniowej oraz eksport **Docker Compose**, **Kubernetes YAML**, **Terraform HCL** i natywnych konfiguracji (`RabbitMQ`, `PostgreSQL`, `Reverse Proxy`) — z jawnym oznaczeniem `production_ready: false` i bez generatora Ansible.
- **Discovery, AI Architect i Baza Podręczników:** nieinwazyjny import z **Ansible** (inwentarz i `ansible_facts`), **Proxmox VE** (wraz z historią odczytów i porównaniem ze stanem planowanym) oraz **RabbitMQ**; lokalny deterministyczny Asystent AI (z opcjonalną integracją zewnętrznych LLM) oraz globalna Baza Podręczników (*Manuals DB*).
- **PostgreSQL 17 + natywny silnik grafowy `pg_native` (ADR-012):** PostgreSQL jest jedynym źródłem prawdy, a wbudowany `PgNativeGraphEngine` z pamięcią podręczną `(twin_id, revision)` single-flight obsługuje synchronicznie `/graph` i **Blast Radius** bez kontenera Neo4j ani procesu `graph-worker`.
- **Bezpieczeństwo platformy i obserwowalność:** tryby `single_user` (domyślny lokalny) i `rbac` (6 ról i izolacja projektów), szyfrowany Vault sekretów (`INFRATWIN_SECRETS_KEY`), ustrukturyzowane logi JSON z korelacją (`X-Correlation-Id`, `traceparent`) oraz łańcuchowany hashami dziennik audytowy (`AuditLog`).
- **Import / Eksport JSON i YAML**, porównywanie wariantów/snapshotów (**Diff**) oraz **7 gotowych szablonów architektur** (`ai-rag-platform`, `corporate-onprem-ad`, `ha-enterprise-stack`, `microservices-k8s`, `modular-web-app`, `simple-web-app`, `zero-trust-dmz`).

---

## Instalacja z opublikowanego wydania (GHCR / GitHub Release)

Rekomendowany sposób instalacji wydania (w tym `v0.3.0-rc.1` Pre-release / Staging) korzysta z gotowych, podpisanych obrazów **GHCR** przypiętych do niezmiennych digestów `@sha256:` w pliku `compose.release.yml` — **bez budowania obrazów lokalnie**.

> **Ważne dla `v0.3.0-rc.1` (Pre-release / Staging):** wydania RC promują w GHCR kanał `:staging` oraz niezmienny tag `:v0.3.0-rc.1` (`ghcr.io/redlinski-robert/infratwin-backend`, `ghcr.io/redlinski-robert/infratwin-frontend`). Wydania RC **nie aktualizują** tagu `:latest` ani środowiska produkcyjnego.

### Wymagania wstępne

- **Docker Engine** oraz **Docker Compose v2** (`docker compose version`).
- Opcjonalnie do kryptograficznej weryfikacji artefaktów: **[Cosign](https://docs.sigstore.dev/cosign/system_config/installation/)** oraz **[GitHub CLI (`gh`)](https://cli.github.com/)**.

### Krok 1: Pobranie plików wydania (`v0.3.0-rc.1`)

Utwórz czysty katalog wdrożeniowy i pobierz bazowy `compose.yaml` + `.env.example` dla tagu `v0.3.0-rc.1` oraz paczkę artefaktów opublikowanych w GitHub Release (`compose.release.yml`, `release-digests.json`, SBOM CycloneDX, `SHA256SUMS`, `SHA256SUMS.sigstore.json`):

**Linux / macOS (Bash):**
```bash
mkdir -p infratwin-v0.3.0-rc.1 && cd infratwin-v0.3.0-rc.1

# 1. Bazowy manifest Compose i szablon .env z tagu wydania
curl -fsSLO https://raw.githubusercontent.com/redlinski-robert/infratwin-studio/v0.3.0-rc.1/compose.yaml
curl -fsSLO https://raw.githubusercontent.com/redlinski-robert/infratwin-studio/v0.3.0-rc.1/.env.example

# 2. Artefakty GitHub Release (compose.release.yml, release-digests.json, SBOM, SHA256SUMS + podpis)
gh release download v0.3.0-rc.1 --repo redlinski-robert/infratwin-studio
```

**Windows (PowerShell):**
```powershell
New-Item -ItemType Directory -Force -Path .\infratwin-v0.3.0-rc.1 | Out-Null
Set-Location .\infratwin-v0.3.0-rc.1

# 1. Bazowy manifest Compose i szablon .env z tagu wydania
Invoke-WebRequest -Uri "https://raw.githubusercontent.com/redlinski-robert/infratwin-studio/v0.3.0-rc.1/compose.yaml" -OutFile "compose.yaml"
Invoke-WebRequest -Uri "https://raw.githubusercontent.com/redlinski-robert/infratwin-studio/v0.3.0-rc.1/.env.example" -OutFile ".env.example"

# 2. Artefakty GitHub Release (compose.release.yml, release-digests.json, SBOM, SHA256SUMS + podpis)
gh release download v0.3.0-rc.1 --repo redlinski-robert/infratwin-studio
```

*(Alternatywnie wszystkie pliki z GitHub Release można pobrać bezpośrednio ze strony Releases repozytorium `redlinski-robert/infratwin-studio`.)*

### Krok 2: Weryfikacja integralności i pochodzenia (zalecane)

1. **Weryfikacja podpisu Sigstore dla `SHA256SUMS`:**
   ```bash
   cosign verify-blob \
     --bundle SHA256SUMS.sigstore.json \
     --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
     --certificate-identity-regexp "^https://github\.com/redlinski-robert/infratwin-studio/\.github/workflows/release-cd\.yml@refs/(tags/v0\.3\.0-rc\.1|heads/main)$" \
     SHA256SUMS
   ```
2. **Weryfikacja sum kontrolnych pobranych plików:**
   - Linux / macOS:
     ```bash
     sha256sum -c SHA256SUMS
     ```
   - Windows (PowerShell):
     ```powershell
     Get-Content .\SHA256SUMS | ForEach-Object {
       $expected, $file = $_ -split '\s+', 2
       $actual = (Get-FileHash -Algorithm SHA256 -Path $file.Trim()).Hash.ToLowerInvariant()
       if ($actual -ne $expected.ToLowerInvariant()) { throw "Checksum mismatch for $file" }
       Write-Output "OK: $file"
     }
     ```
3. **Opcjonalna weryfikacja obrazów GHCR (Cosign + SLSA Provenance + CycloneDX SBOM):**
   Odczytaj dokładne referencje `backend` i `frontend` (`@sha256:...`) z `release-digests.json` i zweryfikuj:
   ```bash
   cosign verify \
     --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
     --certificate-identity "https://github.com/redlinski-robert/infratwin-studio/.github/workflows/integration-and-supply-chain.yml@refs/heads/main" \
     "<IMAGE_REF_FROM_RELEASE_DIGESTS_JSON>"

   gh attestation verify "oci://<IMAGE_REF_FROM_RELEASE_DIGESTS_JSON>" \
     --repo redlinski-robert/infratwin-studio
   ```

### Krok 3: Konfiguracja pliku `.env`

Skopiuj `.env.example` do `.env` i ustaw własne, silne hasła (alfanumeryczne bez `@`, `:` oraz `/`):

```powershell
Copy-Item .env.example .env
```

Kluczowe zmienne środowiskowe:

| Zmienna | Domyślna wartość | Opis |
|---|---|---|
| `POSTGRES_PASSWORD` | *(wymagana)* | Hasło bazy PostgreSQL 17 (używaj długich znaków alfanumerycznych bez `@`, `:`, `/`). |
| `INFRATWIN_ENV` | `dev` | Nazwa środowiska uruchomieniowego (`dev`, `qa`, `staging`, `prod`). Dla RC/Staging ustaw `staging`. |
| `INFRATWIN_AUTH_MODE` | `single_user` | `single_user` (lokalny tryb solo bez logowania) lub `rbac` (wieloużytkownikowa izolacja projektów — zalecane dla współdzielonego stagingu/produkcji). |
| `INFRATWIN_SECRETS_KEY` | *(pusta)* | Klucz szyfrowania Vault (32-bajtowy klucz Fernet base64 lub silna fraza). **Obowiązkowy (fail-fast)** przy `INFRATWIN_AUTH_MODE=rbac`; zalecany także w `single_user`. |
| `INFRATWIN_PORT` | `8080` | Port lokalny (`127.0.0.1:${INFRATWIN_PORT}:80`). |
| `GRAPH_ENGINE` | `pg_native` | Natywny silnik grafowy nad PostgreSQL 17 (ADR-012). |

> **Uwaga dotycząca Vault (`INFRATWIN_SECRETS_KEY`):** wpisy w Vault wymagają tego samego klucza, którym zostały zaszyfrowane. Jeśli wcześniej używano domyślnego klucza deweloperskiego w `single_user`, przygotuj wartości ze źródła przed zmianą klucza i zapisz je ponownie po ustawieniu docelowego `INFRATWIN_SECRETS_KEY`.

### Krok 4: Pobranie obrazów, migracje i uruchomienie (`--no-build`)

```bash
docker compose -f compose.yaml -f compose.release.yml pull
docker compose -f compose.yaml -f compose.release.yml run --rm migrate
docker compose -f compose.yaml -f compose.release.yml up -d --no-build
docker compose -f compose.yaml -f compose.release.yml ps
```

*(Przy aktualizacji istniejącej instancji wykonaj najpierw kopię zapasową bazy PostgreSQL, zanim uruchomisz `migrate` / `alembic upgrade head`.)*

### Krok 5: Weryfikacja uruchomienia (Smoke check)

Po starcie kontenerów sprawdź gotowość usług:

```bash
curl -fsS http://127.0.0.1:8080/health/ready
```

Oczekiwana odpowiedź zawiera m.in.:
- `"status": "ok"`
- `"version": "0.3.0-rc.1"`
- `"postgresql": "ready"`
- `"graph_engine": "pg_native"`

Adresy lokalne:
- **InfraTwin Studio (UI):** `http://127.0.0.1:8080`
- **Swagger UI:** `http://127.0.0.1:8080/docs`
- **OpenAPI JSON:** `http://127.0.0.1:8080/openapi.json`
- **Healthcheck (readiness):** `http://127.0.0.1:8080/health/ready`

*(Jeśli wolisz odwoływać się do tagów zamiast digestów w środowisku testowym, obrazy RC dostępne są także pod tagami `ghcr.io/redlinski-robert/infratwin-backend:v0.3.0-rc.1` i `ghcr.io/redlinski-robert/infratwin-frontend:v0.3.0-rc.1` oraz kanałowo `:staging`, jednak wdrożenia powtarzalne powinny zawsze korzystać z digestów `@sha256:` z `compose.release.yml`.)*

---

## Uruchomienie ze źródeł (rozwój lokalny)

1. Sklonuj repozytorium i skopiuj `.env.example` do `.env` (ustaw własne `POSTGRES_PASSWORD`):
   ```powershell
   Copy-Item .env.example .env
   ```
2. Zbuduj obrazy i uruchom stos:
   ```powershell
   docker compose up -d --build
   docker compose ps
   ```
   Schemat PostgreSQL jest automatycznie tworzony i aktualizowany przez jednorazową usługę `migrate` (`alembic upgrade head`).

### Lokalne profile DEV i STAGING (Windows / PowerShell)

| Środowisko | Adres | Projekt Compose |
|---|---|---|
| DEV | `http://infratwin-dev.localhost:18084` | `infratwin` |
| STAGING | `https://infratwin-staging.localhost:18085` | `infratwin-staging` |

Skrypt wymaga Docker Compose z obsługą `!override`. Profil `dev` czyta `.env` i używa lokalnych wolumenów rozwojowych. Pierwszy start profilu `staging` generuje `.env.staging` z losowymi poświadczeniami i oddzielnymi wolumenami na loopback.

```powershell
.\scripts\local-environment.ps1 dev start
.\scripts\local-environment.ps1 staging start
.\scripts\local-environment.ps1 staging certificate
```

Profil `staging` korzysta z lokalnego CA Caddy. Aby zweryfikować HTTPS bez modyfikacji magazynu zaufania Windows, użyj wyeksportowanego certyfikatu:

```powershell
curl.exe --ssl-revoke-best-effort --cacert .\secrets\infratwin-staging-root.crt https://infratwin-staging.localhost:18085/health/ready
```

Akcje `status` i `stop` działają dla obu profili; `stop` zachowuje dane w wolumenach.

---

## Architektura i struktura repozytorium

```text
infratwin-studio/
├── backend/
│   ├── app/
│   │   ├── api/v1/          # Routery REST (access, ai, analysis, discovery, domain_model, events, graph, health, hierarchy, iac, manuals, misconfigurations, models, registry, security, settings, simulations, templates, views, vulnerabilities, workspaces)
│   │   ├── core/            # Konfiguracja (APP_VERSION), auth/RBAC, Vault, structured logging, korelacja, audyt
│   │   ├── domain/          # Schematy Pydantic, walidacja, analiza, IaC, discovery, graph_engine (pg_native), graph_revisions (P07), sim_engine (attack_paths, failure_propagation, ranking)
│   │   ├── persistence/     # SQLAlchemy (PostgreSQL 17)
│   │   ├── registry/        # Loader katalogu komponentów, relacji, technologii, bezpieczeństwa i wersji
│   │   └── main.py          # FastAPI entrypoint, limity payloadu, nagłówki bezpieczeństwa
│   ├── registry/            # Zewnętrzne definicje YAML (components/, security/, views/, workspaces/, technology_catalog.yaml)
│   ├── templates/           # 7 gotowych szablonów architektur (JSON)
│   ├── migrations/          # 21 migracji Alembic (0001..0021)
│   ├── tests/               # Testy jednostkowe, bezpieczeństwa, kontraktowe i wydajnościowe (Pytest/Hypothesis)
│   ├── tests_integration/   # Testy integracyjne PostgreSQL 17 (pg_native + migracje)
│   └── tests_reference/     # Niezależne wyrocznie referencyjne
├── frontend/
│   └── src/
│       ├── api/             # Klient REST TypeScript
│       ├── components/      # Obszar roboczy, GraphCanvas, PropertiesPanel, FailureSimulatorTab, AttackSimulatorTab, AttackPathExplorer, DependencyGroupBuilder, IacModal, SettingsModal, ...
│       ├── features/layer3d/# Eksperymentalny renderer warstw 3D (natywny WebGL 2.0 + HUD)
│       ├── i18n/            # Słowniki PL / EN
│       ├── state/           # workspaceStore
│       ├── styles/          # Tokenizowane motywy WCAG (dark / light / high_contrast)
│       ├── types/           # Kontrakty TypeScript
│       └── utils/           # Auto-layout, Host Grouping, overlays, presets, simulationContract
├── tests/e2e/               # Testy Playwright E2E (smoke, workspace, regression, rbac)
├── scripts/
│   ├── ci/                  # release_gate.py, check_supply_chain_policy.py, check_db_hygiene.py, run_rbac_e2e.py, run_schemathesis.py
│   └── local-environment.ps1
├── docs/                    # ADR-006..014, ARCHITECTURE.md, DATA_MODEL.md, RELEASE_PROCESS.md, releases/
├── examples/                # Przykładowe modele (JSON / YAML)
├── CHANGELOG.md
├── compose.yaml
├── compose.local.yaml
├── compose.test.yml
└── compose.fuzz.yml
```

---

## Testy i weryfikacja lokalna

Obraz produkcyjny `backend` zawiera wyłącznie artefakty runtime (bez `tests/`, `pytest` ani narzędzi deweloperskich — weryfikowane przez CI w `container-build-scan`). Testy uruchamiaj lokalnie w środowisku deweloperskim (`.venv` / Node 22) lub przeciwko izolowanemu stosowi `compose.test.yml`:

```powershell
# Backend (w izolowanym venv z backend/requirements-dev-lock.txt):
cd backend
ruff check app tests tests_integration tests_reference ../scripts/ci
python -m pytest -q

# Frontend (Node 22, npm ci --ignore-scripts):
cd frontend
npm test
npm run build

# Polityka supply-chain i spójności pipeline'u:
python scripts/ci/check_supply_chain_policy.py
```

---

## Dokumentacja, wydania i licencja

- **Release Notes i znane ograniczenia (`v0.3.0-rc.1`):** [docs/releases/v0.3.0-rc.1.md](docs/releases/v0.3.0-rc.1.md)
- **Historia zmian:** [CHANGELOG.md](CHANGELOG.md)
- **Proces wydawniczy i Release Gate:** [docs/RELEASE_PROCESS.md](docs/RELEASE_PROCESS.md)
- **Architektura i decyzje ADR:** [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- **Model domenowy i kontrakty API:** [docs/DATA_MODEL.md](docs/DATA_MODEL.md)
- **Modele propagacji awarii:** [docs/FAILURE_PROPAGATION_MODELS.md](docs/FAILURE_PROPAGATION_MODELS.md)
- **Strategia walidacji symulacji (SIM-QA):** [docs/SIMULATION_VALIDATION_STRATEGY.md](docs/SIMULATION_VALIDATION_STRATEGY.md)
- **Eksperymentalny widok 3D:** [docs/experiments/EXPERIMENTAL_3D_LAYER_VIEW.md](docs/experiments/EXPERIMENTAL_3D_LAYER_VIEW.md)
- **Licencja:** [Apache-2.0](LICENSE) · [NOTICE](NOTICE)
