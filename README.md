# InfraTwin Studio · 0.2

**Design-first digital infrastructure modelling & analysis platform.** Modularna platforma do projektowania, parametryzowania i analizy modeli infrastruktury IT, przygotowana jako fundament cyfrowych bliźniaków, symulacji oraz optymalizacji techniczno-ekonomicznej.

## Główne możliwości

- **Hierarchia i warianty:** Projekty → Środowiska (`DEV`, `TEST`, `PROD`) → Modele (`Digital Twin`) z kontrolą konfliktów zapisu (`expected_revision`), klonowaniem wariantów i niezmiennymi snapshotami.
- **Rozszerzalny Component Registry:** ponad 35 wbudowanych typów komponentów + zewnętrzne definicje YAML ([backend/registry/components/observability.yaml](backend/registry/components/observability.yaml)) + rejestracja własnych typów JSON Schema z poziomu interfejsu.
- **InfraTwin Studio (React + React Flow):**
  - Ciemny interfejs w stylu edytorów nodowych (katalog po lewej, graf pośrodku, inspektor profili po prawej).
  - Customowe karty komponentów z paskami utylizacji CPU/RAM, kosztami i znacznikami ostrzeżeń.
  - **Zagnieżdżanie hostów (Host Nesting):** przełącznik „Grupy hostów” automatycznie grupuje komponenty wewnątrz dostawców zasobów (`HOSTED_ON`), obsługując również wielopoziomowe zagnieżdżenie (np. serwer fizyczny → VM → baza danych).
  - **Auto-layout** warstwowy oraz ukrywanie krawędzi `HOSTED_ON`.
  - **Dynamiczne formularze pogrupowane w profile:** Tożsamość, Zasoby, Konfiguracja, Obciążenie, Sieć, Dostępność, Bezpieczeństwo, Ekonomia, Biznes.
- **Analiza architektury:** pojemność korzeniowa vs alokacje hostów, wykorzystanie %, roczny TCO (12 mies. OPEX + CAPEX), struktura kosztów wg kategorii, **prognoza przyrostu danych (6/12 mies.) i czas do zapełnienia dysku**, wykrywanie **SPOF**, brakujących backupów i konfliktów portów.
- **PostgreSQL 17 + natywny silnik grafowy Python (`pg_native`, ADR-012):** PostgreSQL stanowi jedyne źródło prawdy, a wbudowany `PgNativeGraphEngine` z pamięcią podręczną `(twin_id, revision)` single-flight obsługuje synchronicznie zapytania `/graph` i **Blast Radius** bez wymogu uruchamiania kontenera Neo4j (opcjonalny profil rollbacku `--profile neo4j` pozostaje dostępny).
- **Import / Eksport JSON i YAML**, porównywanie wariantów/snapshotów (**Diff**) oraz gotowe szablony architektur (`Modułowa aplikacja Web`, `Simple 3-Tier Web App`, `HA Enterprise Multi-Host Cluster`, `Microservices Kubernetes`, `Zero-Trust DMZ`, `Corporate On-Prem AD`, `AI RAG Platform`).

## Architektura

```
infratwin/
├── backend/
│   ├── app/
│   │   ├── api/v1/          # Routery REST (hierarchy, registry, models, analysis, graph, templates, health)
│   │   ├── core/            # Konfiguracja
│   │   ├── domain/          # Schematy Pydantic, walidacja, analiza, diff, serializacja YAML, repozytorium
│   │   ├── persistence/     # SQLAlchemy (PostgreSQL) + driver/zapytania Neo4j
│   │   ├── registry/        # Loader katalogu komponentów i relacji (YAML + builtin)
│   │   ├── workers/         # Transactional Outbox worker + rebuild_graph
│   │   └── main.py
│   ├── registry/components/ # Zewnętrzne definicje typów YAML
│   ├── templates/           # Gotowe szablony architektur
│   ├── migrations/          # Migracje Alembic
│   └── tests/               # Testy integracyjne Pytest
├── frontend/
│   └── src/
│       ├── api/             # Klient REST TypeScript
│       ├── components/      # HeaderBar, HierarchyBar, ComponentCatalog, GraphCanvas, InfraNode, HostGroupNode, PropertiesPanel, AnalysisModal, DiffModal, TemplatesModal, GraphExplorerModal
│       ├── types/           # Kontrakty TypeScript
│       ├── utils/           # Auto-layout, Host Grouping, formatowanie
│       └── styles/          # Motyw dark IDE/Blueprint
├── examples/                # Przykładowe modele (JSON i YAML)
├── docs/                    # ARCHITECTURE.md, DATA_MODEL.md
└── compose.yaml
```

## Uruchomienie (Docker Compose)

1. Skopiuj `.env.example` do `.env` (i ustaw własne hasła alfanumeryczne):
   ```powershell
   Copy-Item .env.example .env
   ```
2. Zbuduj i uruchom stos:
   ```powershell
   docker compose up -d --build
   docker compose ps
   ```
3. Adresy lokalne:
   - **InfraTwin Studio:** http://localhost:8080
   - **Swagger API:** http://localhost:8080/docs
   - **OpenAPI JSON:** http://localhost:8080/openapi.json
   - **Healthcheck:** http://localhost:8080/health/ready

W trybie `rbac` ustaw `INFRATWIN_SECRETS_KEY` przed uruchomieniem aplikacji. Wpisy Vault wymagają klucza użytego do ich zaszyfrowania. Jeśli wcześniej używano domyślnego klucza deweloperskiego, przygotuj wartości ze źródła przed zmianą konfiguracji i dodaj je ponownie po ustawieniu własnego klucza. Schemat PostgreSQL tworzy usługa `migrate` za pomocą Alembic.

## Lokalne DEV i STAGING

| Środowisko | Adres | Projekt Compose |
|---|---|---|
| DEV | [infratwin-dev.localhost:18084](http://infratwin-dev.localhost:18084) | `infratwin` |
| STAGING | [infratwin-staging.localhost:18085](https://infratwin-staging.localhost:18085) | `infratwin-staging` |

Skrypt wymaga Docker Compose z obsługą `!override`. DEV czyta `.env` i używa dotychczasowych wolumenów. Pierwszy start STAGING tworzy `.env.staging` z własnymi poświadczeniami i używa oddzielnych wolumenów. Oba adresy są dostępne na loopback.

```powershell
.\scripts\local-environment.ps1 dev start
.\scripts\local-environment.ps1 staging start
.\scripts\local-environment.ps1 staging certificate
```

STAGING korzysta z lokalnego CA Caddy. Aby sprawdzić HTTPS bez zmiany zaufania Windows, użyj wyeksportowanego certyfikatu.

```powershell
curl.exe --ssl-revoke-best-effort --cacert .\secrets\infratwin-staging-root.crt https://infratwin-staging.localhost:18085/health/ready
```

W przeglądarce certyfikat będzie zaufany po dodaniu tego CA do magazynu zaufania użytkownika. Akcje `status` i `stop` działają dla obu profili. `stop` zachowuje dane.

## Uruchomienie testów backendu w Dockerze

```powershell
docker compose run --rm api sh -c "pip install -q pytest httpx && pytest -q"
```

## Opcjonalny tryb rollbacku Neo4j (legacy)

Domyślny stos lokalny (`GRAPH_ENGINE=pg_native`) działa wyłącznie na PostgreSQL 17 bez kontenera Neo4j ani `graph-worker`. Aby w okresie karencji uruchomić historyczną projekcję Neo4j (wymaga `NEO4J_PASSWORD` w `.env`):

```powershell
.\scripts\local-environment.ps1 dev start -WithLegacyNeo4j
```

Odbudowa projekcji w trybie `--profile neo4j`:

```powershell
docker compose --profile neo4j stop graph-worker
docker compose --profile neo4j run --rm api python -m app.rebuild_graph
docker compose --profile neo4j start graph-worker
```
