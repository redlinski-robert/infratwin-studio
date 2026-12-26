# Changelog

Wszystkie istotne zmiany w projekcie **InfraTwin Studio** są dokumentowane w tym pliku.
Format oparto na [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), a numerację wersji na [Semantic Versioning 2.0.0](https://semver.org/).

## [0.3.0-rc.1] - 2026-12-26 *(Pre-release / Staging)*

Pierwsze wydanie kandydujące InfraTwin Studio promowane na kanał **Staging** w GHCR.
Szczegółowe Release Notes oraz pełna lista znanych ograniczeń: [docs/releases/v0.3.0-rc.1.md](docs/releases/v0.3.0-rc.1.md).

### Added
- **Natywny silnik grafowy `pg_native` i historia rewizji `P07` (ADR-012):** synchroniczne zapytania `/graph` i `/impact` bezpośrednio nad PostgreSQL 17 z pamięcią podręczną single-flight `(twin_id, revision)` oraz tabelą `graph_revisions` (checkpointy co `k=25`, delty `json+zlib`, zapisy `noop`, odczyt historyczny `?revision=N`; migracja `0019`).
- **Modele propagacji awarii i wizualna konfiguracja zależności (ADR-014):** 3 deterministyczne modele (`deterministic_bfs`, `weighted_cascade`, `linear_threshold`), współdzielone reguły logiczne (`AND`, `OR`, `K_OF_N`, `QUORUM`, `ACTIVE_STANDBY`), wizualny edytor grup i profili propagacji w Inspektorze oraz tryb porównywania modeli (`/api/v1/simulations/failure/compare`).
- **Wielokryterialna analiza ścieżek ataku i izolacja zakresów (ADR-013):** 23 kryteria w 5 kategoriach, rankingi Top-K (*Strict*, *Diverse*, *Custom Weights*), twarda izolacja *Global Attack Propagation* vs *Individual Attack Scenario*, panel *Analysis Methodology*, 3 tryby heatmap i porównywanie scenariuszy.
- **Zunifikowany model produktów i stosów technologicznych (ADR-011):** 184 typy komponentów, 31 typów relacji, deklaratywny katalog `technology_catalog.yaml`, hierarchiczne Blueprinty (`blueprint_only`), 60 podatności (w tym 25 CISA KEV) i 93 reguły błędnych konfiguracji.
- **Deterministyczny silnik IaC (ADR-010):** 5-stanowa ocena kompatybilności wdrożeniowej oraz eksport Docker Compose, Kubernetes YAML, Terraform HCL i konfiguracji natywnych (`RabbitMQ`, `PostgreSQL`, `Reverse Proxy`).
- **Nowoczesne UI Studio i eksperymentalny widok 3D (ADR-007):** 10 wbudowanych przestrzeni roboczych, 11 warstw, 21 nakładek, 11 presetów widoków, centralne ustawienia (7 zakresów), motywy WCAG (dark/light/high-contrast + Okabe-Ito), pełne i18n PL/EN oraz natywny widok warstw 3D (WebGL 2.0, zero nowych zależności npm).
- **Bezpieczeństwo platformy i obserwowalność:** tryby `single_user` i `rbac` (6 ról), szyfrowany Vault (`INFRATWIN_SECRETS_KEY`), ustrukturyzowane logi JSON z korelacją, łańcuchowany hashami dziennik audytowy (`AuditLog`) i limit rozmiaru żądań HTTP (`16 MiB`).
- **Utwardzony pipeline CI/CD i Release Gate (ADR-009):** `ci.yml`, `integration-and-supply-chain.yml`, `release-cd.yml`, `nightly-security.yml`, `dependabot-auto-merge.yml`, `scripts/ci/release_gate.py` (*fail-closed*), CycloneDX SBOM, SLSA Provenance, podpisy Cosign OIDC, manifest `compose.release.yml` oraz dokumentacja [docs/RELEASE_PROCESS.md](docs/RELEASE_PROCESS.md).
- **Spójność wersji i weryfikacja:** pole `version` w `/health/ready`, wyświetlanie wersji aplikacji w `SettingsModal` (`Licencje i NOTICE`), automatyczne dołączanie kuratorowanych notatek z `docs/releases/<tag>.md` w `release_gate.py` oraz test kontraktowy `backend/tests/test_version_consistency.py`.

### Changed
- Ujednolicono oznaczenia wersji aplikacji do `0.3.0-rc.1` w backendzie (`APP_VERSION`, OpenAPI, `/health/ready`, nagłówki `User-Agent`), frontendzie (`package.json`, `package-lock.json`, UI), `tests/e2e` oraz `README.md`.
- Zaktualizowano `README.md` o aktualny zakres funkcji oraz instrukcję czystej instalacji i kryptograficznej weryfikacji z opublikowanego wydania GHCR (`compose.release.yml`, `SHA256SUMS`, Cosign, SLSA).
- Doprowadzono metamodel i walidację do pełnej zgodności z logiką 3VL (ADR-006) oraz transparentnym rollupem alokacji `provider`.
- Zaktualizowano `docs/DATA_MODEL.md` po usunięciu przestarzałej encji `environments`.

### Removed *(Breaking Changes)*
- **Trwałe usunięcie legacy Neo4j i `outbox_events` (migracja `0020`, ADR-012):** usunięto kontenery `neo4j` i `graph-worker`, tabelę `outbox_events`, kolumnę `digital_twins.graph_revision` oraz zależność `neo4j`.
- **Usunięcie przestarzałej encji `environments` (migracja `0021`, DOM-05):** usunięto tabelę `environments` oraz końcówki `/api/v1/projects/{id}/environments` i `/api/v1/environments/{id}/twins` na rzecz bezpośredniego przypisania wariantów pod `/api/v1/projects/{id}/twins`.
