# Architektura MVP

## ADR-001: modularny monolit
FastAPI obsługuje domeny projektów, katalogu, modeli i snapshotów. Osobny proces synchronizuje graf. Oba procesy korzystają z tego samego kodu domenowego. React i Caddy są w jednym kontenerze wdrożeniowym; Caddy serwuje statyczny build i przekazuje żądania API. Migracje są jednorazowym kontenerem. Bazy nie mają opublikowanych portów.

## ADR-002: nadrzędność PostgreSQL
Cały model, jego rewizje, definicje i współrzędne są zapisywane w PostgreSQL. JSONB przechowuje specyficzne parametry, a klucze relacyjne zapewniają integralność. Neo4j zawiera tylko aktualną projekcję. Edytor czyta PostgreSQL, więc nie jest blokowany opóźnieniami Neo4j. Zapis całego modelu jest operacją atomową z kontrolą `expected_revision`; klient może otrzymać 409 przy konflikcie.

```mermaid
sequenceDiagram
  participant U as Studio
  participant A as FastAPI
  participant P as PostgreSQL
  participant W as Graph worker
  participant N as Neo4j
  U->>A: PUT model + expected_revision
  A->>P: Lock twin / validate / replace model / enqueue outbox
  P-->>A: COMMIT (revision N)
  A-->>U: 200 + revision N
  W->>P: Read event / lock twin / read latest model
  W->>N: Atomic replace scoped to twin_id
  N-->>W: COMMIT
  W->>P: graph_revision=N / delete processed events / COMMIT
  U->>A: GET graph
  A->>N: Read projected graph if revisions match
  N-->>U: Nodes and edges via API
```

W razie awarii zapis do PostgreSQL nie jest cofany z powodu Neo4j. Worker ponawia synchronizację; powtórne odtworzenie projekcji jest idempotentne. Jedna instancja workera jest założeniem MVP. Na potrzeby przyszłego skalowania: advisory locks/partycjonowanie zadań, backoff z limitem, dead-letter queue i metryki. Obecna projekcja odbudowuje cały graf danego modelu, nie aktualizuje przyrostowo pojedynczych relacji. Blokada modelu pozostaje aktywna podczas zapisu grafu; to świadomy kompromis pierwszej wersji.

## ADR-003: model deklaratywny i rozszerzalne typy
Typy komponentów są niezmienne po rejestracji; nowa definicja wymaga kolejnego numeru wersji. JSON Schema zawiera płaskie pola skalarne, zakresy, enum i opcjonalne wartości domyślne. Brak dowolnych zewnętrznych `$ref` i kodu wykonywalnego. Frontend generuje formularze dynamicznie. Wersja modelu `0.1` jest oddzielna od wersji każdego typu.

## ADR-004: relacje kierunkowe
Węzły posiadają ID lokalne dla modelu. Relacje są oddzielnymi encjami, a nie polami typu `depends_on` w konfiguracji. Dozwolone są cykle zależności funkcjonalnych, ale nie cykle strukturalne. `HOSTED_ON` wskazuje bezpośredniego dostawcę zasobów; zagnieżdżenie jest relacją semantyczną, nie wizualnym kontenerem. Zasoby wielu hostów, quorum i klastry będą modelowane w późniejszych wersjach.

## ADR-005: bezpieczeństwo
Wyłącznie lokalny development. Brak autoryzacji i izolacji tenantów. Wersja produkcyjna wymaga OIDC/RBAC, TLS, kontroli rozmiaru żądań na proxy, audytu, kopii zapasowych, ochrony sekretów oraz ograniczenia dostępu do typów własnych. Nie importujemy wykonywalnego kodu; import JSON jest walidowany przez API.
