# Modele propagacji awarii w InfraTwin Studio (`Failure Simulation Module`)

## 1. Architektura i podział odpowiedzialności

Rozszerzenie zachowuje **jeden wspólny Simulation Engine** oraz **jeden moduł Failure Simulation** (bez osobnych silników i bez osobnych zakładek UI per algorytm). Wybór algorytmu realizowany jest przez **Strategy Pattern** i rejestr strategii (`PropagationModelRegistry`) w pakiecie `backend/app/domain/sim_engine/failure_propagation/`.

```text
Simulation Engine
└── Failure Simulation Module (backend/app/domain/failure_sim.py)
    ├── Failure Scenario & Schemas (app/domain/failure_propagation_schemas.py, app/domain/schemas.py)
    ├── Shared Immutable Topology (sim_engine/failure_propagation/topology.py)
    │   ├── Indeksowanie relacji i kierunków przyczynowych (HOSTED_ON, REQUIRES, ...)
    │   ├── Transytywne domeny awarii (host, storage, sieć, fizyczne, jawne failure_domain)
    │   ├── Wykrywanie cykli SCC (iteracyjny algorytm Tarjana)
    │   └── Hierarchia konfiguracji wag i progów + pochodzenie (config_provenance)
    ├── Propagation Strategies & Registry (sim_engine/failure_propagation/strategies.py)
    │   ├── deterministic_bfs  — Deterministic Cascade (BFS) [domyślny]
    │   ├── weighted_cascade   — Weighted Dependency Cascade
    │   └── linear_threshold   — Linear Threshold Cascade (classic_ltm / extended_infrastructure)
    ├── Shared Boolean Dependency Rules & Resilience (sim_engine/failure_propagation/resilience_rules.py)
    │   ├── AND, OR, K_OF_N, QUORUM, ACTIVE_STANDBY (wiele grup per komponent)
    │   └── Rozdzielona ocena: HA, Failover (FAILOVER_TO), Replikacja (REPLICATES_TO), Backup (BACKED_UP_BY)
    ├── Multidimensional ComponentState Projection (sim_engine/failure_propagation/dimensions.py)
    ├── Impact & Economic Analysis (failure_sim.py + risk_calc.py + cost_models.py)
    ├── Unified Simulation Result & Explainability (sim_engine/failure_propagation/models.py)
    └── Multi-Model Comparison Engine (sim_engine/failure_propagation/comparison.py)
```

### Główne gwarancje architektoniczne

1. **Niemodyfikowalność modelu wejściowego**: `build_shared_topology()` buduje raz współdzieloną, niemodyfikowalną topologię (`SharedFailureTopology`) bez mutacji obiektu `Model`.
2. **Izolacja wykonań**: każde uruchomienie strategii (w tym kolejne modele w trybie porównawczym) dostaje świeży `PropagationRunContext` i niezależne słowniki stanu.
3. **Determinizm i niezależność od kolejności**: węzły i relacje są sortowane kanonicznie po kluczach deterministycznych przed propagacją; kolejność rekordów zwróconych z bazy danych nie wpływa na wynik.
4. **Wspólny kontrakt wynikowy i wizualizacja 2D/3D**: wszystkie trzy modele zwracają identyczny, wstecznie kompatybilny kontrakt JSON, wykorzystywany przez `FailureSimulatorTab.tsx`, `SimulationGraphPreview.tsx`, `simulationContract.ts`, nakładki 2D (`overlayEngine.ts`) oraz widok 3D (`overlay3dAdapter.ts`).

---

## 2. Uzasadnienie wyboru modeli i rozróżnienie względem literatury naukowej

| ID modelu | Nazwa | Klasyczny fundament naukowy | Adaptacja w InfraTwin Studio | Podstawowe pytanie architektoniczne |
|---|---|---|---|---|
| `deterministic_bfs` | Deterministic Cascade (BFS) | Przeszukiwanie wszerz (Breadth-First Search) na skierowanym grafie zależności | Uwzględnia semantykę kierunków relacji IT (`HOSTED_ON` propaguje z hosta na gościa, `REQUIRES` z dostawcy na konsumenta), 9 trybów awarii, mechanizmy HA/Failover/Replikacji, reguły AND/OR/K-of-N oraz jawny tryb kompatybilności `legacy_v1`. | *Jaki jest najgorszy binarny zasięg awarii (blast radius) i jakie są pojedyncze punkty awarii (SPOF)?* |
| `weighted_cascade` | Weighted Dependency Cascade | Deterministyczna iteracja punktu stałego (schemat synchroniczny Jacobiego) na grafie ważonym | Łączy ciągły stopień degradacji $d_v \in [0, 1]$, transfer wpływu $w_{uv} \cdot d_u$ oraz trzy operatory agregacji (`maximum`, `capped_sum`, `multiplicative_complement`) z nie-maskowalnymi zależnościami twardymi i regułami logicznymi. | *Jak silna częściowa degradacja przenosi się na usługi zależne o różnym stopniu krytyczności zależności?* |
| `linear_threshold` | Linear Threshold Cascade | Linear Threshold Model (Granovetter 1978; Kempe, Kleinberg & Tardos 2003 — aktywacja binarna przy $\sum w_{ji} \ge \theta_i$) | Wprowadza jawny podział na wariant klasyczny (`classic_ltm`, wyłącznie w pełni niesprawne zależności) i wariant infrastrukturalny (`extended_infrastructure`, uwzględniający częściową degradację $\sum w_{ji} d_j$), dwa progi (degradacja i awaria), opcjonalną normalizację wag nie-twardych oraz pełną dekompozycję przyczynową. | *Czy utrata pojedynczej zależności powoduje jedynie degradację, a dopiero jednoczesna kombinacja kilku przekracza próg pełnej awarii?* |

> **Ważne rozróżnienie metodologiczne**:
> - Operator `multiplicative_complement` ($1 - \prod_k (1 - d_k)$) w `weighted_cascade` jest **algebraicznym operatorem malejących przyrostów** w przedziale $[0, 1]$, a **nie** rachunkiem rzeczywistego prawdopodobieństwa awarii (nie zakłada statystycznej niezależności zdarzeń).
> - Numer iteracji propagacji (`iteration`) to **abstrakcyjny krok przyczynowy** w grafie, **nie** czas rzeczywisty ani czas symulowany (`simulated_time_ms: null`).

---

## 3. Formalne definicje modeli

Niech $G = (V, E)$ oznacza graf infrastruktury. Dla każdej relacji $e \in E$ kierunek propagacji awarii wynika z jej kontraktu domenowego (`RelationshipContract`), a **nie** z technicznego kierunku zapisu krawędzi:
- Dla `HOSTED_ON`, `PART_OF`, `POWERED_BY`, `COOLED_BY`: awaria celu (`target` — np. host/VM) propaguje do źródła (`source` — np. aplikacja).
- Dla `CONTAINS`: awaria źródła (`source` — kontener/parent) propaguje do celu (`target` — dziecko).
- Dla `REQUIRES`, `READS_WRITES`, `WRITES_TO`, `READS_FROM`, `CALLS_API`, `ROUTES_TO`, `CONNECTS_TO`, `AUTHENTICATES_VIA`, `PUBLISHES_TO`, `CONSUMES_FROM`, `OPTIONAL`, `USES`, `SHARES_RESOURCE_WITH`: awaria dostawcy (`target`) wpływa na konsumenta (`source`).
- Relacje `FAILOVER_TO`, `REPLICATES_TO`, `BACKED_UP_BY`, `PROTECTED_BY`, `MONITORED_BY`, `MANAGED_BY`, `LOCATED_IN`, `BELONGS_TO_ZONE`, `INSTANCE_OF`, `PROVIDES`, `BASED_ON`, `STARTS_AFTER` **nie** przenoszą bezpośrednio niedostępności usługi w przód (mają domyślną wagę `0.0`). W szczególności obecność `BACKED_UP_BY` **nigdy nie zatrzymuje** propagacji niedostępności usługi — chroni wyłącznie odzyskiwalność danych (RPO).

Oznaczmy zbiór bezpośrednich źródeł awarii jako $S \subseteq V$. Dla każdego $u \in V$ definiujemy w iteracji $t$:
- dyskretny status $s_u^{(t)} \in \{\text{healthy}, \text{protected\_failover}, \text{degraded}, \text{failed\_cascade}, \text{failed\_direct}, \text{indeterminate}\}$,
- stopień degradacji $d_u^{(t)} \in [0, 1]$,
- 9-wymiarowy wektor `ComponentState` (`availability`, `execution`, `connectivity`, `integrity`, `data`, `replication`, `recovery`, `confidentiality`, `security`).

### 3.1. Deterministic Cascade (BFS) — `deterministic_bfs`

Dla każdego węzła źródłowego $u \in S$ ustawiamy stan początkowy zgodnie z `failure_mode` (`failed_direct` z $d_u = 1.0$, albo `degraded` z $d_u = 0.5$ dla `degradation_50pct`).
W kolejnych falach BFS (uporządkowanych deterministycznie) dla każdego zmienionego dostawcy $u$:
1. Ewaluowana jest odporność dostawcy `evaluate_provider_resilience(u)` (HA, Failover, Replikacja, domeny awarii, quorum).
2. Zależności strukturalne (`HOSTED_ON`, `CONTAINS`, `PART_OF`, `POWERED_BY`, `COOLED_BY`, `parent_id`) propagują awarię bezpośrednio (chyba że chroni je niezależny failover).
3. W trybie `standard` ewaluowane są jawne grupy logiczne (`AND`, `OR`, `K_OF_N`, `QUORUM`, `ACTIVE_STANDBY`), a krawędzie objęte grupą nie są ponownie przetwarzane jako pojedyncze krawędzie (brak podwójnego naliczania).
4. Pozostałe krawędzie krytyczne propagują `failed_cascade` (lub `protected_failover` przy skutecznej odporności dostawcy), zaś krawędzie miękkie (`OPTIONAL`, `dependency_mode=soft/async_buffered`) propagują `degraded`.
5. W trybie `legacy_v1` pomijane są rozszerzone reguły grup logicznych na rzecz ścisłej zgodności ze scenariuszami v1.

### 3.2. Weighted Dependency Cascade — `weighted_cascade`

Dla pojedynczej aktywnej zależności od dostawcy $i$ do konsumenta $j$ z efektywną wagą $w_{ij} \in [0, 1]$ oraz bieżącą degradacją dostawcy $d_i^{(t-1)}$ (lub szczątkową degradacją po ewaluacji odporności dostawcy):

$$\text{impact}^{(t)}(i, j) = d_i^{(t-1)} \cdot w_{ij} \in [0, 1]$$

Zbiór **bieżących** (nie historycznych!) wpływów nie-grupowych na konsumenta $j$ oznaczmy jako $\mathcal{I}_j^{(t)} = \{\text{impact}^{(t)}(i, j)\}$. Agregacja $\mathcal{A}$ udostępnia trzy warianty:

1. **Maximum** *(domyślny)*:
   $$D_j^{(t)} = \max_{x \in \mathcal{I}_j^{(t)}} x$$
2. **Capped Sum**:
   $$D_j^{(t)} = \min\left(1,\; \sum_{x \in \mathcal{I}_j^{(t)}} x\right)$$
3. **Multiplicative Complement** *(operator algebraiczny, NIE prawdopodobieństwo)*:
   $$D_j^{(t)} = 1 - \prod_{x \in \mathcal{I}_j^{(t)}} (1 - x)$$

Klasyfikacja stanu (przy braku niespełnionej twardej zależności lub twardej grupy logicznej):
- jeśli $D_j^{(t)} \ge \theta^{\text{fail}}_j$: $s_j^{(t)} = \text{failed\_cascade}$,
- w przeciwnym razie, jeśli $D_j^{(t)} \ge \theta^{\text{min\_deg}}_j$ i $D_j^{(t)} > 0$: $s_j^{(t)} = \text{degraded}$,
- w przeciwnym razie: $s_j^{(t)} = \text{healthy}$ (lub `protected_failover`, jeśli zadziałała ochrona HA/Failover/grupy).

**Zasada twardych zależności**: niespełnienie twardej zależności (`HOSTED_ON`, `dependency_mode == "hard"`, wymaganej grupy `AND`/`OR`/`K_OF_N`) wymusza $s_j^{(t)} = \text{failed\_cascade}$ i $D_j^{(t)} = 1.0$, niezależnie od niskiej wagi lub wysokiego progu awarii.

### 3.3. Linear Threshold Cascade — `linear_threshold`

Dla konsumenta $i$ o progach $0 \le \theta^{\text{deg}}_i \le \theta^{\text{fail}}_i \le 1$:

- **Wariant klasyczny (`classic_ltm`)** — udział biorą wyłącznie w pełni niesprawne zależności ($s_j^{(t-1)} \in \{\text{failed\_direct}, \text{failed\_cascade}\}$):
  $$I_i^{(t)} = \sum_{j \in N_{\text{failed}}(i)} \tilde{w}_{ji}$$
- **Wariant rozszerzony infrastrukturalny (`extended_infrastructure`, domyślny)** — uwzględnia częściową degradację zależności:
  $$I_i^{(t)} = \sum_{j \in N(i)} \tilde{w}_{ji} \cdot d_j^{(t-1)}$$

Gdzie $\tilde{w}_{ji}$ to waga surowa ($w_{ji}$, gdy `weight_normalization = "none"`) albo waga znormalizowana (dla krawędzi nie-twardych przy `per_component` lub `per_group`).

Warunek progowy (dokładna nierówność nieostra $\ge$ z tolerancją numeryczną $10^{-12}$):
- jeśli $I_i^{(t)} \ge \theta^{\text{fail}}_i$: $s_i^{(t)} = \text{failed\_cascade}$, $d_i^{(t)} = 1.0$,
- w przeciwnym razie, jeśli $I_i^{(t)} \ge \theta^{\text{deg}}_i$ i $I_i^{(t)} > 0$: $s_i^{(t)} = \text{degraded}$, $d_i^{(t)} = \min(1.0, I_i^{(t)})$,
- w przeciwnym razie: $s_i^{(t)} = \text{healthy}$ (lub `protected_failover`).

---

## 4. Pseudokod

### 4.1. Synchroniczna iteracja punktu stałego (Weighted Cascade / Linear Threshold z obsługą cykli)

```text
FUNCTION PropagateFixedPoint(topology, ctx):
    state[v] <- healthy, deg[v] <- 0.0 for all v in sorted(V)
    FOR u in ctx.direct_failure_ids:
        state[u], deg[u] <- InitialDirectFailure(u, ctx.failure_mode, ctx.source_degradation)
    dirty <- AffectedDependentsAndResilienceListeners(ctx.direct_failure_ids)
    seen_vectors <- {CanonicalStateHash(state, deg)}

    FOR it = 1 .. ctx.params.max_iterations:
        IF dirty is empty:
            RETURN CONVERGED / FIXED_POINT
        prev_state <- copy(state); prev_deg <- copy(deg)
        next_dirty <- empty set; max_delta <- 0.0

        FOR v in sorted(dirty):
            # 1. Twarde zależności strukturalne (HOSTED_ON, CONTAINS, PART_OF, POWERED_BY, COOLED_BY, parent)
            hard_fail <- CheckStructuralAndHardEdges(v, prev_state, EvaluateResilience)
            # 2. Współdzielone grupy logiczne (AND / OR / K_OF_N / QUORUM / ACTIVE_STANDBY)
            grp_eval, covered_edges <- EvaluateConsumerDependencyGroups(v, prev_state, prev_deg)
            # 3. Bieżące wpływy pozostałych krawędzi nieobjętych grupami (brak podwójnego naliczania)
            impacts <- ComputeCurrentNonGroupEdgeImpacts(v, covered_edges, prev_state, prev_deg)
            # 4. Agregacja (Weighted: max/capped_sum/mult_comp) lub suma progowa (LTM)
            new_state, new_deg <- ClassifyNode(hard_fail, grp_eval, impacts, thresholds[v])

            delta <- |new_deg - prev_deg[v]|
            IF new_state != prev_state[v] OR delta > ctx.params.convergence_epsilon:
                state[v] <- new_state; deg[v] <- new_deg
                max_delta <- max(max_delta, delta)
                next_dirty.update(DependentsAndListeners(v))

        vec_hash <- CanonicalStateHash(state, deg)
        IF next_dirty is empty:
            RETURN FIXED_POINT
        IF vec_hash in seen_vectors:
            MarkNodesAsIndeterminate(next_dirty)
            RETURN OSCILLATION_DETECTED (converged=False, warning=...)
        seen_vectors.add(vec_hash)
        dirty <- next_dirty

    # Osiągnięto limit iteracji z niepustym frontem zmian
    MarkNodesAsIndeterminate(dirty)
    RETURN MAX_ITERATIONS_REACHED (converged=False, warning=...)
```

---

## 5. Złożoność obliczeniowa, cykle i warunki zbieżności

### Złożoność czasowa i pamięciowa

| Etap | Złożoność czasowa | Złożoność pamięciowa | Uwagi |
|---|---|---|---|
| Budowa `SharedFailureTopology` (raz na scenariusz/porównanie) | $O(V \log V + E \log E)$ | $O(V + E)$ | Zawiera iteracyjnego Tarjana SCC $O(V + E)$ oraz transytywne domeny awarii. |
| `deterministic_bfs` | $O((V + E) \cdot \bar{r})$ | $O(V + E)$ | Przetwarzanie kolejkowe z buforowaniem oceny odporności per runda. |
| `weighted_cascade` | $O(T \cdot (|V_{\text{dirty}}| + |E_{\text{dirty}}|))$ | $O(V + E)$ | Aktualizowany wyłącznie aktywny front (`dirty`), typowo $T \ll \text{max\_iterations}$. |
| `linear_threshold` | $O(T \cdot (|V_{\text{dirty}}| + |E_{\text{dirty}}|))$ | $O(V + E)$ | Dla grafów acyklicznych zbiega w $T \le \text{głębokość DAG}$. |
| Porównanie $M$ modeli | $O(\text{Prep}) + \sum_{m=1}^{M} T_{\text{prop}}(m) + O(M \cdot V)$ | $O(V + E)$ współdzielona topologia + $O(M \cdot V)$ wyniki | Graf NIE jest duplikowany dla każdego modelu. |

### Obsługa cykli i brak zbieżności

- **Brak globalnego `visited` blokującego aktualizacje**: w grafach cyklicznych i wielościeżkowych komponent może zostać przeliczony ponownie po zmianie stanu którejkolwiek zależności.
- **Brak historycznego podwójnego naliczania**: w każdej iteracji wpływ jest liczony wyłącznie z **bieżącego** wektora `(prev_state, prev_deg)`, nigdy przez dokładanie do poprzedniej sumy.
- **Gwarancja zakończenia**:
  - `FIXED_POINT` / `CONVERGED`: brak węzłów ze zmianą stanu lub $\Delta d > \varepsilon$.
  - `OSCILLATION_DETECTED`: powtórzenie pełnego wektora stanu (hash SHA-256) w nietrywialnym cyklu — węzły niestabilne dostają status `indeterminate` i jawne ostrzeżenie.
  - `MAX_ITERATIONS_REACHED`: wyczerpanie `max_iterations` przed stabilizacją — węzły pozostające w aktywnym froncie dostają status `indeterminate` (bez fabrykowania strat finansowych), a `convergence.converged = false`.
- **Wyjaśnialność cykli**: węzły należące do nietrywialnych składowych silnie spójnych (SCC) otrzymują flagę `in_cycle: true` oraz lokalny wykaz bieżących zależności przyczynowych (bez nieskończonego rozwijania ścieżek).

---

## 6. Hierarchia konfiguracji, reguły logiczne i mechanizmy odporności

### Hierarchia pierwszeństwa parametrów (od najwyższego)

1. **Jawna konfiguracja komponentu / relacji** (`edge.properties.dependency_weight`, `node.properties.degradation_threshold`, `node.properties.failure_threshold`).
2. **Nadpisanie w scenariuszu** (`propagation_params.edge_weight_overrides`, `propagation_params.component_thresholds`, `propagation_params.relation_type_weights`).
3. **Domyślne typu produktu / komponentu** (schemat w rejestrze `ComponentType`).
4. **Domyślne typu relacji** (`DEFAULT_RELATION_TYPE_WEIGHTS`, np. `HOSTED_ON/REQUIRES/READS_WRITES=1.0`, `AUTHENTICATES_VIA=0.85`, `CALLS_API/ROUTES_TO=0.80`, `CONNECTS_TO=0.70`, `OPTIONAL/USES=0.30`).
5. **Globalne domyślne modelu symulacji** (np. `default_dependency_weight=0.80`, LTM `0.20 / 0.60`, Weighted `0.05 / 0.85`).

Każdy wynik zawiera `config_provenance` oraz ostrzeżenia `DEFAULT_DEPENDENCY_WEIGHTS_USED` / `DEFAULT_COMPONENT_THRESHOLDS_USED`, jeżeli infrastruktura nie miała własnych jawnych wag lub progów.

### Współdzielone grupy zależności (`AND`, `OR`, `K_OF_N`, `QUORUM`, `ACTIVE_STANDBY`)

- Dostępne we wszystkich 3 modelach (z trybem `compatibility_mode="legacy_v1"` wyłączającym nowe grupy dla historycznego BFS).
- Komponent może mieć **wiele niezależnych grup** (np. `(PG1 OR PG2) AND (DNS1 OR DNS2) AND Auth`), definiowanych na relacjach (`dependency_group`, `dependency_operator`, `minimum_required`) lub na komponencie (`properties.dependency_groups`) lub w żądaniu scenariusza (`dependency_groups`).
- Krawędzie należące do ocenionej grupy są zwracane w zbiorze `covered_edge_ids` i **pomijane** przez warstwę wagową, eliminując podwójne naliczanie.

### Rozszerzone mechanizmy odporności

Silnik **nie** zakłada bezkrytycznie `replica_count >= 2` ani automatycznej skuteczności `FAILOVER_TO`:
- **HA (Active-Active / Quorum)**: weryfikuje rzeczywiste zdrowe repliki, `quorum_size` oraz brak wspólnej uszkodzonej domeny awarii (`host:*` transytywnie przez `HOSTED_ON`/`parent_id`, `storage:*`, `net:*`, `phys:*`, jawne `failure_domain`/`failure_domains`). Dwie repliki na jednym fizycznym hoście **nie chronią** przed zniszczeniem tego hosta.
- **Active / Standby Failover (`FAILOVER_TO`)**: sprawdza dostępność węzła zapasowego, sprawność jego własnych zależności (host, storage, sieć), rozłączność domen awarii z uszkodzonym źródłem, tryb przełączania (`failover_mode != "manual"`) oraz brak split-brain / korupcji danych.
- **Replikacja danych (`REPLICATES_TO`)**: sprawdza spójność stanu replikacji (`replication_state`), limit opóźnienia (`replication_lag_ms <= max_rpo_ms`) oraz typ awarii (przy `data_corruption` synchroniczna replikacja przenosi korupcję zamiast chronić usługę).
- **Backup (`BACKED_UP_BY`)**: chroni wyłącznie odzyskiwalność danych (RPO / brak trwałej utraty danych); **nigdy** nie zatrzymuje propagacji niedostępności usługi.

---

## 7. Przykłady konfiguracji i interpretacji wyników

### Przykład 1: Konfiguracja modelu z wagami, progami i grupami zależności

```json
{
  "components": [
    { "id": "pg1", "name": "PG Primary", "type_key": "postgresql", "properties": { "failure_domain": "az-1" } },
    { "id": "pg2", "name": "PG Replica", "type_key": "postgresql", "properties": { "failure_domain": "az-2" } },
    { "id": "redis", "name": "Redis Cache", "type_key": "redis", "properties": {} },
    {
      "id": "backend",
      "name": "Backend API",
      "type_key": "backend",
      "properties": { "degradation_threshold": 0.20, "failure_threshold": 0.60 }
    }
  ],
  "relationships": [
    { "id": "e1", "source": "backend", "target": "pg1", "type_key": "READS_WRITES",
      "properties": { "dependency_weight": 0.40, "dependency_group": "db", "dependency_operator": "OR" } },
    { "id": "e2", "source": "backend", "target": "pg2", "type_key": "READS_WRITES",
      "properties": { "dependency_weight": 0.40, "dependency_group": "db", "dependency_operator": "OR" } },
    { "id": "e3", "source": "backend", "target": "redis", "type_key": "CALLS_API",
      "properties": { "dependency_weight": 0.35 } }
  ]
}
```

### Przykład 2: Porównanie modeli (`POST /api/v1/simulations/failure/compare`)

```json
{
  "model": { "...": "..." },
  "failed_component_ids": ["pg1"],
  "failure_mode": "crash_outage",
  "models": [
    { "model_id": "deterministic_bfs" },
    { "model_id": "weighted_cascade", "params": { "aggregation_method": "maximum", "failure_threshold": 0.85 } },
    { "model_id": "linear_threshold", "params": { "ltm_variant": "extended_infrastructure", "degradation_threshold": 0.20, "failure_threshold": 0.60 } }
  ]
}
```

### Interpretacja różnic między modelami

Przykładowo, gdy `Backend API` zależy od `PostgreSQL` (`w=0.45`) i `Redis` (`w=0.35`), a awarii ulega wyłącznie `PostgreSQL`:
- `deterministic_bfs`: **FAILED** — relacja `READS_WRITES` bez ochrony HA/Failover jest traktowana jako zależność krytyczna.
- `weighted_cascade`: **DEGRADED (45%)** — wpływ `1.0 × 0.45 = 0.45` mieści się między progiem minimalnej degradacji (`0.05`) a progiem pełnej awarii (`0.85`).
- `linear_threshold` (przy `deg=0.25, fail=0.65`): **DEGRADED (45%)** — skumulowany wpływ `0.45 >= 0.25`, lecz `< 0.65` (dopiero jednoczesna awaria `PostgreSQL + Redis` daje `0.80 >= 0.65` → **FAILED**).

Żaden z powyższych modeli nie jest „z definicji poprawniejszy”: BFS modeluje konserwatywny pesymistyczny scenariusz binarny, Weighted mierzy natężenie degradacji, a Linear Threshold bada kumulację wielokrotnych awarii.

---

## 8. Wyniki testów i benchmarków

### Testy automatyczne

- **Nowe testy backendowe (`backend/tests/test_failure_propagation_models.py`)**: 26 testów jednostkowych, integracyjnych i API pokrywających wszystkie 34 scenariusze specyfikacji (łańcuchy, rozgałęzienia, cykle, grafy niespójne, wiele źródeł, brak podwójnego zliczania, wagi 0 i 1, częściową degradację, 3 agregacje, progi degradacji/awarii i równość graniczną, AND/OR/K-of-N, nie-maskowanie twardych zależności, skuteczny/nieskuteczny failover, wspólny host, wspólny storage, partycję sieciową, korupcję danych i backup, braki danych, odrzucanie NaN/Inf/błędnych zakresów, brak zbieżności przed `max_iterations`, determinizm, niezależność od kolejności, brak mutacji `Model`, izolację porównań, kompatybilność BFS `standard`/`legacy_v1`, serializację JSON oraz parytet `/compare` vs pojedyncze uruchomienia).
- **Nowe testy frontendowe (`frontend/tests/components/FailureSimulatorTab.test.tsx`)**: 5 testów pokrywających domyślny wybór BFS, dynamiczne przełączanie parametrów i sekcji Advanced Settings, walidację progów, panel wyjaśnialności + filtr iteracji, tryb porównania modeli oraz wspólną projekcję nakładek 2D i 3D.

### Wyniki benchmarków (`backend/scripts/benchmark_failure_propagation.py`)

Pełny, powtarzalny raport JSON zapisano w `docs/experiments/benchmarks/failure-propagation-benchmarks.json` (60 scenariuszy; oddzielony pomiar czasu przygotowania topologii w pamięci bez zapytań DB, czystego jądra propagacji, pełnej symulacji, serializacji JSON oraz szczytowego zużycia pamięci `tracemalloc` w niezależnym przebiegu bez narzutu na czasy wall-clock).

**Środowisko pomiarowe:**
- Python `3.13.17` · Windows-11-10.0.26300-SP0 · Intel64 Family 6 Model 170 Stepping 4 (18 rdzeni logicznych)
- Data pomiaru: `2026-12-16T10:38:31Z` · `max_iterations=100`, `aggregation_method="maximum"`

#### Zestawienie reprezentatywnych wyników (`100` / `1 000` / `10 000` / `100 000` komponentów)

| Topologia | Węzły | Relacje | Model | Prep (ms) | Propagacja (ms) | Total (ms) | Serializacja (ms) | Szczyt RAM (MB) | Iteracje | Ocenione rel. |
|---|---:|---:|---|---:|---:|---:|---:|---:|---:|---:|
| `sparse` | 100 | 146 | `deterministic_bfs` | 4.63 | 4.06 | 27.72 | 5.67 | 0.26 | 1 | 146 |
| `sparse` | 100 | 146 | `weighted_cascade` | 4.63 | 16.65 | 44.02 | 11.24 | 0.38 | 10 | 200 |
| `sparse` | 100 | 146 | `linear_threshold` | 4.63 | 11.75 | 35.58 | 14.80 | 0.41 | 13 | 228 |
| `dense` | 100 | 579 | `deterministic_bfs` | 19.50 | 6.10 | 40.08 | 7.80 | 0.40 | 1 | 579 |
| `dense` | 100 | 579 | `weighted_cascade` | 19.50 | 8.07 | 34.76 | 5.32 | 0.38 | 3 | 314 |
| `dense` | 100 | 579 | `linear_threshold` | 19.50 | 27.18 | 64.96 | 11.54 | 0.77 | 7 | 1 114 |
| `hierarchical` | 1 000 | 1 050 | `deterministic_bfs` | 28.17 | 11.37 | 54.33 | 10.38 | 1.01 | 3 | 21 |
| `hierarchical` | 1 000 | 1 050 | `weighted_cascade` | 28.17 | 17.15 | 62.61 | 20.23 | 1.59 | 3 | 33 |
| `hierarchical` | 1 000 | 1 050 | `linear_threshold` | 28.17 | 20.34 | 61.12 | 13.51 | 1.59 | 3 | 33 |
| `multilayer` | 1 000 | 1 650 | `deterministic_bfs` | 41.45 | 10.16 | 64.77 | 12.86 | 1.00 | 1 | 16 |
| `multilayer` | 1 000 | 1 650 | `weighted_cascade` | 41.45 | 16.56 | 76.56 | 16.72 | 1.68 | 3 | 26 |
| `multilayer` | 1 000 | 1 650 | `linear_threshold` | 41.45 | 14.43 | 69.00 | 16.14 | 1.68 | 3 | 24 |
| `cyclic` | 1 000 | 1 198 | `deterministic_bfs` | 27.60 | 37.22 | 217.97 | 58.19 | 2.31 | 1 | 1 198 |
| `cyclic` | 1 000 | 1 198 | `weighted_cascade` | 27.60 | 14.20 | 52.18 | 16.23 | 1.67 | 9 | 13 |
| `cyclic` | 1 000 | 1 198 | `linear_threshold` | 27.60 | 20.98 | 70.25 | 21.67 | 1.91 | 100 | 158 |
| `clustered_redundant` | 1 000 | 1 199 | `deterministic_bfs` | 36.78 | 10.94 | 59.92 | 12.69 | 1.08 | 1 | 2 |
| `clustered_redundant` | 1 000 | 1 199 | `weighted_cascade` | 36.78 | 17.91 | 65.04 | 13.95 | 1.66 | 2 | 2 |
| `clustered_redundant` | 1 000 | 1 199 | `linear_threshold` | 36.78 | 14.87 | 66.42 | 16.98 | 1.66 | 2 | 2 |
| `dense` | 1 000 | 5 979 | `deterministic_bfs` | 126.13 | 87.56 | 396.47 | 87.61 | 3.72 | 1 | 5 979 |
| `dense` | 1 000 | 5 979 | `weighted_cascade` | 126.13 | 23.00 | 189.48 | 17.38 | 2.17 | 3 | 456 |
| `dense` | 1 000 | 5 979 | `linear_threshold` | 126.13 | 301.55 | 674.83 | 156.74 | 8.13 | 55 | 13 904 |
| `sparse` | 10 000 | 14 825 | `deterministic_bfs` | 397.42 | 558.96 | 3 936.90 | 753.24 | 23.55 | 1 | 14 825 |
| `sparse` | 10 000 | 14 825 | `weighted_cascade` | 397.42 | 198.15 | 764.90 | 166.32 | 15.79 | 8 | 197 |
| `sparse` | 10 000 | 14 825 | `linear_threshold` | 397.42 | 214.78 | 780.27 | 129.76 | 15.78 | 12 | 187 |
| `hierarchical` | 10 000 | 10 500 | `deterministic_bfs` | 273.47 | 96.36 | 521.38 | 117.20 | 9.56 | 3 | 21 |
| `hierarchical` | 10 000 | 10 500 | `weighted_cascade` | 273.47 | 190.08 | 601.76 | 143.43 | 15.10 | 3 | 33 |
| `hierarchical` | 10 000 | 10 500 | `linear_threshold` | 273.47 | 189.16 | 607.99 | 161.44 | 15.10 | 3 | 33 |
| `multilayer` | 10 000 | 16 500 | `deterministic_bfs` | 458.49 | 112.06 | 717.58 | 150.79 | 9.55 | 1 | 16 |
| `multilayer` | 10 000 | 16 500 | `weighted_cascade` | 458.49 | 187.67 | 797.10 | 170.64 | 16.20 | 3 | 26 |
| `multilayer` | 10 000 | 16 500 | `linear_threshold` | 458.49 | 137.17 | 693.01 | 100.03 | 16.20 | 3 | 24 |
| `cyclic` | 10 000 | 11 998 | `deterministic_bfs` | 261.78 | 530.70 | 2 558.54 | 493.47 | 23.05 | 1 | 11 998 |
| `cyclic` | 10 000 | 11 998 | `weighted_cascade` | 261.78 | 124.37 | 483.89 | 117.76 | 16.04 | 9 | 13 |
| `cyclic` | 10 000 | 11 998 | `linear_threshold` | 261.78 | 163.59 | 522.77 | 105.25 | 16.27 | 100 | 158 |
| `clustered_redundant` | 10 000 | 11 999 | `deterministic_bfs` | 232.05 | 81.45 | 406.36 | 84.47 | 10.46 | 1 | 2 |
| `clustered_redundant` | 10 000 | 11 999 | `weighted_cascade` | 232.05 | 134.36 | 463.68 | 127.97 | 16.02 | 2 | 2 |
| `clustered_redundant` | 10 000 | 11 999 | `linear_threshold` | 232.05 | 127.10 | 464.53 | 100.64 | 16.02 | 2 | 2 |
| `dense` | 10 000 | 59 979 | `deterministic_bfs` | 1 161.54 | 462.45 | 3 006.68 | 837.16 | 37.18 | 1 | 59 979 |
| `dense` | 10 000 | 59 979 | `weighted_cascade` | 1 161.54 | 143.38 | 1 429.44 | 96.85 | 19.85 | 3 | 435 |
| `dense` | 10 000 | 59 979 | `linear_threshold` | 1 161.54 | 385.90 | 2 065.88 | 206.83 | 30.42 | 100 | 26 372 |
| `sparse`* | 100 000 | 148 400 | `deterministic_bfs` | 2 762.05 | 4 941.60 | 7 703.64 | 21.96 | 247.41 | 1 | 148 400 |
| `sparse`* | 100 000 | 148 400 | `weighted_cascade` | 2 762.05 | 2 315.18 | 5 077.22 | 31.06 | 168.13 | 9 | 200 |
| `sparse`* | 100 000 | 148 400 | `linear_threshold` | 2 762.05 | 1 538.15 | 4 300.19 | 29.46 | 168.35 | 25 | 603 |
| `hierarchical`* | 100 000 | 105 000 | `deterministic_bfs` | 1 929.53 | 776.65 | 2 706.18 | 17.54 | 100.30 | 3 | 21 |
| `hierarchical`* | 100 000 | 105 000 | `weighted_cascade` | 1 929.53 | 1 498.99 | 3 428.52 | 19.26 | 162.32 | 3 | 33 |
| `hierarchical`* | 100 000 | 105 000 | `linear_threshold` | 1 929.53 | 1 122.32 | 3 051.85 | 14.67 | 162.32 | 3 | 33 |

*\*Dla skali `100 000` komponentów mierzono przygotowanie topologii + czyste jądro propagacji + serializację podsumowania (`full_assembly_measured=false`), bez rozbudowy pełnego kosztorysu `timeline` dla 100 tys. węzłów.*

**Obserwacje wydajnościowe:**
- Dla skali typowej w REST API (`≤ 2 000` komponentów) wszystkie trzy modele kończą czystą propagację poniżej `0.09 s` (rzadkie/hierarchiczne/klastrowe) i poniżej `0.31 s` dla gęstych grafów (6 tys. krawędzi).
- Skalowanie od `100` do `100 000` komponentów jest zbliżone do liniowego dzięki zerokopiowemu frontowi Jacobiego $O(|V_{\text{dirty}}|)$, przyrostowemu wykrywaniu oscylacji Zobrista $O(1)$ per zmieniony węzeł oraz usunięciu odkrytego wąskiego gardła $O(V^2)$ w `hierarchy.py:compute_parent_rollups()`.
- Przy `10 000` komponentów główny koszt całkowitego czasu (`Total`) w BFS na grafach pełnej kaskady stanowi wielokrotna wycena kosztowa `timeline` (6 punktów czasowych) i serializacja pełnych obiektów wyjaśnialności (do `837 ms` dla `dense 10k`).

---

## 9. Instrukcja dodawania kolejnych modeli (Etap 2)

Architektura została przygotowana pod rozbudowę bez przepisywania `Simulation Engine`:

### A. Nowe modele propagacji (np. Load Redistribution / Motter–Lai, Independent Cascade, Hybrid Cascade)

1. Utwórz nową klasę dziedziczącą po `FailurePropagationStrategy` w `backend/app/domain/sim_engine/failure_propagation/`.
2. Zaimplementuj metody `descriptor() -> PropagationModelDescriptor` oraz `propagate(topology: SharedFailureTopology, ctx: PropagationRunContext) -> StrategyExecutionOutput`.
3. Zarejestruj strategię w `DEFAULT_FAILURE_PROPAGATION_REGISTRY.register(...)`.
4. Rozszerz typ `PropagationModelId` oraz opcjonalne pola parametrów w `backend/app/domain/failure_propagation_schemas.py` i w `frontend/src/types/infratwin.ts` / `FailureSimulatorTab.tsx`.
5. Dzięki wspólnemu kontraktowi `StrategyExecutionOutput` nowy model automatycznie zyskuje obsługę analizy ekonomicznej/RPO/RTO, wyjaśnialności, porównywania modeli (`/compare`) oraz wizualizacji 2D i 3D.

### B. Strategie wykonania symulacji (Monte Carlo, Discrete Event Simulation)

Monte Carlo oraz Discrete Event Simulation (DES) należy implementować jako **zewnętrzne strategie wykonania (Execution Drivers)** owijające dowolną `FailurePropagationStrategy`:
- **Monte Carlo Driver**: buduje raz `SharedFailureTopology`, losuje ze stałym seedem zestaw źródeł awarii/parametrów (`N` prób), wywołuje `strategy.propagate(topology, ctx_k)` w każdej próbie i agreguje rozkłady (percentyle P50/P90/P99, częstość niedostępności per komponent).
- **Discrete Event Simulation (DES) Driver**: steruje kolejką zdarzeń czasowych (awaria → detekcja → przełączenie failover → naprawa/recovery zgodnie z MTTR/RTO), wywołując wybraną strategię propagacji przy każdej zmianie stanu zasobów na osi `simulated_time_ms` (wówczas `simulated_time_ms` zastępuje obecne `null`).

---

## 10. Konfiguracja wizualna w Inspektorze grafu

Aby nie wymagać ręcznej edycji surowych właściwości JSON ani identyfikatorów UUID, Inspektor właściwości (`PropertiesPanel`) udostępnia trzy dedykowane edytory sprzężone ze wspólną biblioteką walidacji (`frontend/src/utils/dependencyGroups.ts`):

1. **Grupy zależności logicznych (`DependencyGroupBuilder`)** — sekcja komponentu:
   - Pozwala tworzyć, edytować i usuwać strukturalne grupy `AND`, `OR`, `K_OF_N`, `QUORUM` oraz `ACTIVE_STANDBY` poprzez wybór członków z rzeczywistych relacji komponentu (z poszanowaniem kierunku przyczynowego krawędzi i wykluczeniem `BACKED_UP_BY` z zależności operacyjnych).
   - Wyświetla na żywo czytelną formułę logiczną (np. `(PG Primary OR PG Replica) AND (2-of-3: Redis-1, Redis-2, Redis-3)`), podświetla członków i krawędzie grupy na kanwie 2D po najechaniu oraz ostrzega o ryzyku SPOF (wspólna domena awarii / wspólny host `HOSTED_ON` dla członków grupy redundantnej) oraz kolizjach nazw z grupami krawędziowymi.
   - Umożliwia jednym kliknięciem atomową promocję grupy krawędziowej (`edge.properties.dependency_group`) do strukturalnej grupy komponentu bez duplikacji i podwójnego naliczania.
2. **Propagacja awarii i odporność (`PropagationProfileEditor`)** — sekcja komponentu:
   - Powiązana edycja `degradation_threshold` i `failure_threshold` z paskiem stref (`Sprawny` / `Degradacja` / `Awaria`) oraz walidacją inline `degradation_threshold <= failure_threshold`.
   - Edycja głównej domeny awarii (`failure_domain` z autouzupełnianiem domen modelu), dodatkowych domen (`failure_domains[]`), podgląd domen dziedziczonych z `HOSTED_ON` oraz pól `quorum_size` / `min_healthy_targets`.
   - Jawne domeny awarii są bezpośrednio odczytywane przez nakładkę `avail_failure_domains` w widokach 2D i 3D.
3. **Propagacja awarii i grupowanie na relacji (`RelationshipPropagationEditor`)** — sekcja krawędzi:
   - Suwak i presety dla `dependency_weight` (`0.00–1.00`) z wyraźnym rozróżnieniem domyślnej wagi typu relacji (`DEFAULT_RELATION_TYPE_WEIGHTS`) i jawnego nadpisania, oraz notą semantyczną dla typów niepropagujących (`FAILOVER_TO`, `REPLICATES_TO`, `BACKED_UP_BY`).
   - Przypisanie krawędzi do grupy z atomową synchronizacją `dependency_operator` i `minimum_required` między wszystkimi krawędziami tej grupy (jeden krok Undo/Redo) oraz podglądem gotowości RPO (`replication_lag_ms <= max_rpo_ms`) dla relacji replikacyjnych/failover.
   - Krawędzie z jawną grupą lub nadpisaną wagą wyświetlają na kanwie 2D zwięzłe znaczniki (np. `[OR: db-pool]`, `w=0.60`).
4. **Integralność referencyjna przy usuwaniu**: usunięcie komponentu w edytorze automatycznie sprząta jego odwołania z `properties.dependency_groups` (`member_ids`, `standby_ids`) pozostałych komponentów, dostosowując `minimum_required` / `quorum_size` lub usuwając opustoszałe grupy w ramach jednego atomowego kroku Undo/Redo.

