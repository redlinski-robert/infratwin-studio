# ADR-012: Usunięcie obowiązkowego lokalnego Neo4j i przejście na natywny silnik grafowy nad PostgreSQL (`pg_native`)

Status: Implemented (Stage 1 + Stage 2 `P07` Checkpoint+Delta + Stage 3 complete Neo4j removal — `GRAPH_ENGINE=pg_native`, Alembic `0020`)  
Data: 2026-12-13  
Powiązane decyzje i badania: ADR-002 (nadrzędność PostgreSQL — zastąpiona w zakresie projekcji grafowej przez ADR-012), ADR-007 (niezależność warstw/widoków), ADR-009 (pipeline CI/CD), ADR-011 (zunifikowany model produktów i stosów technologicznych), `infratwin-compute-lab` Eksperyment 04 (`GRAPH-BENCH-01`) oraz Eksperyment 05 (`GRAPH-BENCH-02`).

## Kontekst

W dotychczasowej architekturze (`ADR-002`) PostgreSQL 17 był jedynym autorytatywnym źródłem prawdy dla modeli, rewizji i snapshotów, natomiast równolegle utrzymywano kontener `neo4j:5.26-community` (JVM; lokalnie `128m-256m` heap, `96m` pagecache) oraz asynchroniczny proces `graph-worker` synchronizujący projekcję przez `outbox_events`.

Audyt kodu `infratwin-studio` oraz badania empiryczne w `infratwin-compute-lab` wykazały, że utrzymywanie obowiązkowego lokalnego Neo4j jest nieuzasadnione:

1. **Minimalny zakres wykorzystania:** Neo4j obsługiwało wyłącznie dwa endpointy odczytowe (`GET /api/v1/twins/{id}/graph` oraz `GET /api/v1/twins/{id}/components/{cid}/impact`, przy czym drugi posiadał już pełny silnik w Pythonie `compute_impact_from_model`). Projekcja bezpieczeństwa (`TrustBoundary`, `ThreatFinding`, `SecurityControl`) nie była odczytywana z Neo4j przez żaden endpoint.
2. **Brak historii rewizji i tarcia spójności:** Neo4j przechowywało wyłącznie bieżącą projekcję i generowało błędy `HTTP 409` (opóźnienie workera) oraz `HTTP 503` (niedostępność/restart JVM).
3. **Empiryczne wyniki `GRAPH-BENCH-01` i `GRAPH-BENCH-02`:**
   - **Idle RAM lokalnie:** spadek o `90.8%` (`472.72 MiB -> 43.72 MiB`); łączny RAM stosu FastAPI E2E (Stage XI): spadek o `74.1%` (`829.3 MiB -> 214.7 MiB`).
   - **Start i odzyskiwanie:** cold ready `-86.3%` (`24.89 s -> 3.41 s`), restart recovery RTO `-94.7%` (`48.91 s` Neo4j vs `2.59 s` PG 17).
   - **Wydajność lokalna i E2E:** na skali `S` (1k/3k) blast radius w RAM Pythona jest `978x` szybszy (`0.0112 ms` vs `10.95 ms`); w Stage XI E2E `GET /graph` jest `3.0x` szybsze (`51.34 ms` vs `155.83 ms`), `PUT /model` `4.9x` szybsze (`80.77 ms` vs `395.03 ms`), a `Blast Radius` osiąga remis E2E (`37.76 ms` vs `37.35 ms`).
   - **Odporność na limity pamięci:** lokalne Neo4j (`256m` heap) kończyło graf `M` (10k/30k) błędem OOM, podczas gdy Python Native obsłużył pełny kontrakt `M` (`301.5 MiB`) i `L` (`2026.8 MiB`).
   - **Analiza wielokryterialna i wrażliwości (MCDA + 10 000 losowań Monte Carlo):** architektury bez Neo4j (`ARCH-I = 4.5175`, `P07 = 4.6880`) wygrały odpowiednio `100.0%` i `98.99%` losowań `MC-03 ±25%`, wobec `0.00%` dla wariantów z Neo4j (`ARCH-C = 2.2134`, `P10 = 2.1191`).

## Decyzja

Wprowadzamy etapowe **odrzucenie obowiązkowego lokalnego Neo4j** i przejście na synchroniczny, oparty o PostgreSQL 17 silnik grafowy w pamięci Pythona (`GRAPH_ENGINE=pg_native`), za czystym interfejsem adaptera `GraphEngine` (`backend/app/domain/graph_engine.py`):

```mermaid
flowchart LR
    UI["Studio UI / API Client"] --> API["FastAPI API"]
    API --> PG["PostgreSQL 17 (Source of Truth)"]
    API --> ADAPTER["GraphEngine Protocol"]
    ADAPTER -->|"GRAPH_ENGINE=pg_native (domyslny)"| NATIVE["PgNativeGraphEngine + LRU (twin_id, revision) Single-Flight Cache"]
    NATIVE --> PG
    ADAPTER -.->|"GRAPH_ENGINE=neo4j (legacy rollback)"| NEO["Neo4jLegacyGraphEngine"]
    NEO -.-> NEO_DB["Neo4j 5.26 + graph-worker (profile: neo4j)"]
```

### Zakres Etapu 1 (wdrożony w niniejszym ADR)

1. **Adapter `GraphEngine` i pamięć podręczna `(twin_id, revision)`:**
   - `PgNativeGraphEngine` obsługuje `GET /api/v1/twins/{id}/graph` (z zachowaniem pełnego kontraktu JSON, w tym `presentation_scope` i `blueprint_domain` z `ADR-011`, sortowania węzłów po `name`, krawędzi po `id` i hierarchii `containment`) oraz `GET /api/v1/twins/{id}/components/{cid}/impact` (z pełną parzystością wobec `compute_impact_from_model`, ochroną sibling-bounce i kontraktami propagacji dostępności).
   - Wątkowo-bezpieczny cache LRU `RevisionGraphCache` indeksowany niemutowalnym kluczem `(bind_key, twin_id, revision, project_id, type_meta_sig)` zapewnia `0` nieaktualnych odczytów, respektuje limity pamięci (`INFRATWIN_GRAPH_CACHE_MAX_ENTRIES`, `INFRATWIN_GRAPH_CACHE_MAX_MB`), stosuje **single-flight coalescing** (eliminując cache stampede) oraz natychmiast odświeża metadane po edycji `ComponentType` (`REV-14`).
2. **Brak narastania `outbox_events` i natychmiastowa spójność rewizji:**
   - W trybie `pg_native` zapis modelu i operacje na twinach ustawiają synchronicznie `twin.graph_revision = twin.revision` i pomijają wstawianie wierszy do `outbox_events` oraz best-effort projekcję bezpieczeństwa do Neo4j.
   - Moduł `app.persistence.neo4j_graph` jest importowany leniwie wyłącznie przy `GRAPH_ENGINE=neo4j`; w trybie domyślnym aplikacja nie wymaga `NEO4J_PASSWORD` ani sterownika połączeń Bolt.
   - Endpoint `/health/ready` raportuje `"graph": "pg_native"` i `"graph_engine": "pg_native"`.
3. **Opcjonalny profil rollbacku i brak migracji destrukcyjnych:**
   - W `compose.yaml`, `compose.local.yaml`, `compose.test.yml` i `compose.fuzz.yml` usługi `neo4j*` oraz `graph-worker*` zostały przeniesione pod profil `profiles: [neo4j]`.
   - `scripts/local-environment.ps1` domyślnie uruchamia stos bez Neo4j (`GRAPH_ENGINE=pg_native`), zachowując przełącznik `-WithLegacyNeo4j` dla rollbacku przez 1 cykl wydawniczy.
   - Schemat Alembic pozostaje bez zmian (`0018`) — tabela `outbox_events` i kolumna `digital_twins.graph_revision` pozostają zachowane na okres karencji.
4. **Wyłączenia ze zmian:**
   - Nie wprowadzono zmian w silnikach symulacji (`sim_engine`, `failure_sim`, `attack_sim`, `simulation_executions`).
   - Produkt `neo4j` w katalogu modelowanych komponentów IT (oraz jego reguły CVE, misconfig, IaC i instrukcje) pozostaje nietknięty.

### Zakres Etapu 2 — Historia rewizji `P07` (Checkpoint + Delta, wdrożony)

1. **Tabela `graph_revisions` (migracja Alembic `0019_graph_revisions_p07.py`):**
   - Klucz główny `(twin_id, revision)` z FK `ON DELETE CASCADE` do `digital_twins`, indeksy `(twin_id, checkpoint_revision, revision)` i `(twin_id, created_at)` oraz ograniczenia `CHECK` (`kind IN ('checkpoint', 'delta', 'noop')`, `codec IN ('json+zlib', 'none')`).
   - Domyślny interwał checkpointów `k = 25` (`INFRATWIN_GRAPH_CHECKPOINT_INTERVAL`), kodowanie kanoniczne UTF-8 JSON + `zlib` (`codec='json+zlib'`, zero dodatkowych zależności zewnętrznych) z detekcją `noop` (0 bajtów payloadu) po kanonicznym SHA-256 i ścisłym rozróżnianiem `True != 1` / `False != 0`.
2. **Dual-write, odczyt historyczny i synchronizacja przyrostowa:**
   - Transakcyjny zapis `record_graph_revision` w `write_model`, tworzeniu twinów (`rev 0`) oraz dual-write w `create_snapshot` (tabela `snapshots` pozostaje w 100% wstecznie kompatybilna).
   - Odczyt historycznych rewizji w `PgNativeGraphEngine` (`GET /api/v1/twins/{id}/graph?revision=N`, `GET /api/v1/twins/{id}/components/{cid}/impact?revision=N`) ze współdzieleniem pamięci podręcznej LRU `RevisionGraphCache` oraz weryfikacją integralności SHA-256.
   - Nowe endpointy historii: `GET /api/v1/twins/{id}/revisions`, `GET /api/v1/twins/{id}/revisions/{revision}` oraz `GET /api/v1/twins/{id}/revisions/deltas?since_revision=R` (z wykrywaniem luk `history_gap` i granic `checkpoint_boundary`).
3. **Bezpieczna retencja i backfill:**
   - `prune_graph_revisions_before()` promuje najstarszą zachowywaną rewizję do samodzielnego checkpointu i przepina `checkpoint_revision` przed usunięciem starszych wierszy.
   - Idempotentny backfill `python -m app.workers.backfill_graph_revisions` uzupełnia `graph_revisions` z historycznych wierszy `snapshots` i bieżącego stanu twinów z pełną weryfikacją SHA-256.

### Zakres Etapu 3 (wdrożony — trwałe usunięcie legacy Neo4j)

- **Etap 3a (Compose, CI i dokumentacja):** usunięto usługi `neo4j*` i `graph-worker*`, wolumeny `neodata*` oraz zmienne `NEO4J_*` z `compose.yaml`, `compose.local.yaml`, `compose.test.yml`, `compose.fuzz.yml`, a także przełącznik `-WithLegacyNeo4j` ze `scripts/local-environment.ps1`, wpisy `--profile neo4j` / `graph-worker` z workflow CI/CD (`.github/workflows/ci.yml`, `.github/workflows/release-cd.yml`) oraz sekcję rollbacku z `.env.example` i `README.md`.
- **Etap 3b (backend, lockfile'y, migracja `0020` i testy):** usunięto moduły `app/persistence/neo4j_graph.py`, `app/workers/graph_worker.py`, `app/workers/rebuild_graph.py`, `app/worker.py`, `app/rebuild_graph.py`, adapter `Neo4jLegacyGraphEngine`, model ORM `Outbox`, kolumnę `Twin.graph_revision`, pakiet `neo4j` (oraz zależne wyłącznie od niego `pytz`) z `requirements.txt` i lockfile'ów, testy `@pytest.mark.neo4j_legacy`, a także dodano migrację Alembic `0020_adr012_drop_legacy_neo4j_outbox.py` usuwającą tabelę `outbox_events` i kolumnę `digital_twins.graph_revision` (kontrakt odpowiedzi JSON `twin_view()["graph_revision"] == twin.revision` zachowany dla kompatybilności wstecznej UI). Produkt katalogowy `neo4j` pozostaje nietknięty.

## Konsekwencje

- Lokalne środowisko DEV/STAGING, testy integracyjne CI (`db-migrations-integration`), RBAC E2E i Schemathesis działają wyłącznie na PostgreSQL 17 — bez kontenera JVM/Neo4j, z niższym zużyciem RAM i szybszym startem.
- Znikają błędy `HTTP 409` i `HTTP 503` związane z opóźnieniem lub niedostępnością asynchronicznej projekcji grafowej.
- W wdrożeniu serwerowym z wieloma procesami `uvicorn` należy uwzględnić limit pamięci cache per proces lub wydzielony proces grafowy (zgodnie z `ADR-GRAPH-001` Etap 2).

## Warunki ponownego rozważenia decyzji

Wprowadzenie opcjonalnego adaptera bazy grafowej za interfejsem `GraphEngine` należy rozważyć ponownie wyłącznie, gdy pojawi się co najmniej jeden warunek:

1. Wymaganie produktowe na otwarte zapytania ad-hoc użytkowników w języku Cypher/GQL lub integrację z Neo4j Browser / Bloom / GDS.
2. Pojedynczy spójny graf produkcyjny przekraczający `100 000-500 000` węzłów z zapytaniami przekrojowymi przekraczającymi budżet RAM pojedynczego węzła aplikacyjnego.
3. Transakcyjne zapytania wieloskokowe przekrojowo pomiędzy wieloma organizacjami w jednym współdzielonym grafie.
