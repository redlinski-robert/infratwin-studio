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

## ADR-006: wspólny model domenowy semantyki bezpieczeństwa i symulacji
Szczegółowa specyfikacja decyzji znajduje się w [ADR-006-simulation-semantics-domain-model.md](ADR-006-simulation-semantics-domain-model.md). Model rozdziela sześć warstw odpowiedzialności: wersjonowane definicje katalogowe (`Definitions`), trwałe instancje problemów w granicach projektu (`Instances` powiązane z `project_components.uid`), obserwacje z siedmioma atrybutami pochodzenia i niepewności (`Observations`), wielowymiarowy stan infrastruktury (`State`), zdarzenia symulacyjne (`SimulationEvent`) oraz deklaratywne reguły przejścia (`TransitionRule`). Wykrycie podatności lub błędu konfiguracji tworzy wyłącznie instancję i obserwację, bez automatycznej zmiany stanu bezpieczeństwa na `compromised` ani dostępności na `unavailable`.

## ADR-007: rozdzielenie 4 obszarow odpowiedzialnosci i 16 niezmiennikow niezaleznosci widoku (INFRA-151 / VIEW-ARCH-03,04,12,13)
System wizualizacji warstwowej, nakladek i zarzadzania widokami rozdziela rygorystycznie cztery warstwy odpowiedzialnosci:

1. **Infrastructure Domain Model** (PostgreSQL + projekcja Neo4j): komponenty (`project_components.uid`), relacje (`project_relationships.uid`), wlasciwosci, systemy/aplikacje/wdrozenia, wymiary, kontrakty, rewizje (`twin.revision`) i snapshoty.
2. **Simulation & Analysis Model**: modele symulacyjne, wyniki deterministyczne i przyszle modele matematyczne/probabilistyczne, slady przyczynowe (`SimulationTrace`), raporty i cache wynikow kluczowany rewizja i podpisem domenowym (`domainSignature`).
3. **View & Layer Model** (PostgreSQL: `layer_definitions`, `layer_memberships`, `overlay_definitions`, `view_definitions`, `view_layouts`, `user_view_preferences`, kluczowane po `project_id` i `component_uid`): warstwy, perspektywy, widocznosc (`Visible`/`Ghost`/`Hidden`/`Solo`), przezroczystosc, filtry, pozycje per widok (`layout_version`), kamera/zoom i preferencje uzytkownika (`view_version`).
4. **Visualization & Overlay Model**: bezefektowe mapowanie danych domeny/symulacji na kanaly wizualne (kolor, obrys, rozmiar, ikona, etykieta, styl krawedzi, legenda).

### 16 formalnych niezmiennikow niezaleznosci widoku
1. Ukrycie warstwy lub komponentu (`Hidden`/`Ghost`) nie usuwa go z modelu infrastruktury.
2. Zmiana przezroczystosci, trybu `Solo` ani kolejnosci warstw nie modyfikuje `twin.revision` ani `outbox_events` (zero przebudowy Neo4j).
3. Przeciagniecie wezla ani `Auto-Layout` nie wywoluje `mutateModel()`, nie ustawia `domain.dirty` i nie kasuje wynikow analiz/symulacji ani nie wyzwala `/vulnerabilities/match`.
4. Zapis modelu domenowego (`PUT /twins/{id}/model`) zachowuje 100% trwalych `component_uid`, `relationship_uid`, przypisan warstw oraz pozycji w `view_layouts`.
5. Ten sam komponent ma jedno trwale `component_uid` niezaleznie od liczby warstw, perspektyw i widokow.
6. Ukrycie warstwy lub relacji nie zmienia domyslnego zakresu obliczen symulacji ani ich wynikow.
7. Wyniki symulacji ataku i awarii sa semantycznie identyczne przed i po zmianie widoku, warstw, nakladek lub ukladu.
8. Generowanie i eksport IaC (Docker Compose, Kubernetes, Terraform) pozostaja calkowicie niezalezne od ukrytych warstw i filtrow widoku.
9. Pelny raport bezpieczenstwa i symulacji zawiera identyczna liczbe i tresc ustalen niezaleznie od aktywnego widoku.
10. Usuniecie warstwy, nakladki lub zapisanego widoku nie usuwa zadnego komponentu ani relacji z modelu domeny.
11. Czysto wizualne metadane (`layout`, `custom_ports`, `source_handle`, `target_handle`) sa wykluczone z domenowego `diff_models()` i prezentowane osobno w polu `presentation_changes`.
12. `ViewDefinition` (`view_version`) i `ViewLayout` (`layout_version`) sa wersjonowane niezaleznie od `twin.revision`. Trwale `relationship_uid` sa zachowywane przy zapisie wariantu i jawnie przenoszone przy klonowaniu wariantu (`POST /twins/{id}/clone`), natomiast niezalezne warianty bez jawnego `relationship_uid` nie sa nigdy niejawnie scalane.
13. Prywatne widoki, warstwy i nakladki sa izolowane po `owner_user_id` i nigdy nie trafiaja automatycznie do repozytoriow Git/IaC.
14. Uprawnienia `view:read`, `view:write_personal`, `view:write_shared`, `overlay:write` sa niezalezne od `model:write` (role `viewer`/`auditor`/`security_analyst` moga zapisywac widoki bez modyfikacji domeny).
15. Wszystkie agregaty i liczniki warstw/widokow stosuja filtr RBAC i `project_id` przed zliczaniem (brak wycieku informacji).
16. Reguly dynamiczne i importy widokow sa walidowane deklaratywnym AST z twardymi limitami glebokosci (`<= 6`), liczby wezlow (`<= 50`), brakiem cykli grup warstw, ochrona przed XSS/SQLi/Cypher/sekretami oraz pelnym audytem `AuditLog`.

## ADR-008: audyt renderera @xyflow/react@12.12.1, benchmark 100/1k/5k/10k i ocena ukladu (INFRA-150 / VIEW-ARCH-01,02,11 / VIEW-PERF-01)
### Pomiary bazowe (`frontend/scripts/benchmark_graph_perf.mjs`, Node 22, 2026-12-01)
| Wezly | Krawedzie | Heap delta (MB) | Legacy O(V x E) lookup (ms) | Optymalny O(V + E) lookup (ms) | Tier layout (ms) | Ewaluacja Ghost + Overlay (ms) |
|---:|---:|---:|---:|---:|---:|---:|
| 100 | 179 | 0.10 | 13.89 (cold) | 3.82 (cold) | 56.86 (cold) | 0.67 |
| 1 000 | 1 799 | 0.41 | 4.32 | 0.22 | 0.66 | 0.15 |
| 5 000 | 8 999 | 2.69 | 54.82 | 19.02 | 7.83 | 0.62 |
| 10 000 | 17 999 | 5.67 | >200 (pominiete) | 3.57 | 4.88 | 0.37 |

### Ocena silnikow automatycznego ukladu (`elkjs` vs `dagre`)
- **Obecny `utils/layout.ts`:** deterministyczna siatka warstwowa (<8 ms dla 5k-10k), ale nie minimalizuje przeciec krawedzi ani nie uklada zlozonych grup zagniezdzonych.
- **`dagre`:** szybki dla plaskich grafow DAG (<1 000 wezlow), jednak slabo wspiera wielopoziomowe kontenery/grupy zagniezdzone i jest w trybie minimalnego utrzymania.
- **`elkjs` (algorytm `layered` w Web Worker):** natywne wsparcie dla hierarchicznych grup (Host -> VM -> Compose -> Kontenery, strefy zaufania), minimalizacja przeciec krawedzi i portow; uruchomienie w Web Worker eliminuje blokowanie watku UI dla grafow >500 wezlow. **Rekomendacja:** `elkjs` (Web Worker) jako silnik ukladu dla `VIEW-PRESET-LAYOUT` (`INFRA-177`), z zachowaniem obecnego szybkiego ukladu warstwowego jako natychmiastowego fallbacku.

### Decyzja dotyczaca renderera (bez przedwczesnej migracji)
- **Zachowac `@xyflow/react@12.12.1`** dla grafow do ~1 500 widocznych elementow po wdrozeniu obowiazkowych optymalizacji (`React.memo` na `InfraNode`/`HostGroupNode`, `onlyRenderVisibleElements`, petle O(V + E) w `GraphCanvas`, odciecie `mutateModel()` przy drag). Koszt wymiany biblioteki (przebudowa 5 widokow, portow, uchwytow, drag-drop, blueprintow) przewyzsza korzysci dla typowych topologii <=1 500 komponentow.
- **Dla skali 5 000 - 10 000+ komponentow (`INFRA-184`):** obowiazkowa agregacja klastrowa / Semantic Zoom + LOD w `@xyflow/react` (ograniczenie liczby jednoczesnych wezlow DOM ponizej ~800) oraz weryfikacja limitu backendu `Model.components max_length=2000`; opcjonalny tryb makro Canvas/WebGL rozpatrywac dopiero jesli testy `INFRA-184` wykaza niespelnienie progow po agregacji.
