# Architektura InfraTwin Studio

## ADR-001. Modularny monolit

FastAPI obsługuje projekty, katalog, modele i migawki. Osobny proces synchronizuje graf i korzysta z tego samego kodu domenowego. Caddy podaje pliki zbudowane przez Vite i przekazuje żądania API. Migracje wykonuje jednorazowy kontener. PostgreSQL i Neo4j komunikują się z pozostałymi usługami przez sieć Compose.

## ADR-002. PostgreSQL jako źródło modelu

PostgreSQL przechowuje modele, rewizje, typy i współrzędne. Parametry poszczególnych typów są w polach JSONB. Neo4j przechowuje projekcję grafu. Edytor odczytuje model z PostgreSQL. Zapis jest atomowy, a konflikt `expected_revision` zwraca HTTP 409.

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

Worker ponawia synchronizację po błędzie. W każdym przebiegu odczytuje najnowszy zapis i podmienia całą projekcję wariantu. Dzięki temu ponowienie zdarzenia daje ten sam graf. Compose uruchamia jedną instancję workera. Worker trzyma blokadę wariantu do zakończenia zapisu projekcji. Gdy graf jest niedostępny, analizę wpływu można obliczyć z modelu w PostgreSQL.

## ADR-003. Model deklaratywny i rozszerzalne typy

Zmiana zarejestrowanego typu komponentu wymaga nowej wersji. Frontend buduje formularze z JSON Schema z polami skalarnymi, zakresami, listami wartości i wartościami domyślnymi. Wersja schematu modelu `0.1` jest niezależna od wersji typów komponentów.

## ADR-004. Relacje kierunkowe

Węzły mają identyfikatory lokalne dla modelu. Relacje mają własne identyfikatory i parametry. Cykle zależności funkcjonalnych są dozwolone. Walidacja wykrywa cykle w hierarchii. `HOSTED_ON` wskazuje bezpośredniego dostawcę zasobów, a `parent_id` przypisuje zasób wewnętrzny do nadrzędnego komponentu.

## ADR-005. Bezpieczeństwo środowiska testowego

Instancja testowa nasłuchuje na `127.0.0.1`. API działa bez logowania, więc każdy użytkownik z dostępem do instancji może edytować modele. API waliduje importowane dane przed zapisem.
