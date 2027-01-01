# ADR-016: Behavioral Actor Simulation (BAS) — Wydzielone Biblioteki Dynamiczne, 3 Archetypy Aktorów i Model Systemów Wieloagentowych (MAS)

- **Status:** Accepted (Design Baseline — gotowy do wdrożenia fazowego)
- **Data:** 2027-01-01
- **Ścieżka w repozytorium:** `docs/ADR-016-behavioral-actor-simulation.md`
- **Powiązane decyzje:** ADR-006 (semantyka symulacji, 3VL / `DataPresenceState`, brak fikcyjnych danych), ADR-007 (rozdzielenie modelu domenowego od widoków i warstw), ADR-011 (zunifikowany stos technologiczny), ADR-012 (`pg_native`, PostgreSQL 17 jako jedyne źródło prawdy), ADR-015 (walidacja empiryczna), `DOM-04` (trwałe `project_components.uid`).
- **Zastępuje roboczą nazwę:** `Experimental Simulation Playground` (`experiment/simulation-playground_do_not_merge`).

---

## 1. Kontekst i decyzja nazewnicza

Dotychczasowy prototyp (`Simulation Playground V2`) udowodnił wykonalność deterministycznego silnika dyskretnego w krokach `dt` (zero `eval`, ścisła konserwacja żądań, Heatmap V2 z rozróżnieniem `NO DATA` vs `0` oraz instancjonowane cząsteczki WebGL2). Wykazał jednak cztery strukturalne wady:

1. **Sklejenie bibliotek ze scenariuszem:** populacje aktorów, procesy stochastyczne (szumy), krzywe, funkcje AST i grafy przepływów zachowań istnieją wyłącznie wewnątrz jednego ulotnego obiektu `PlaygroundScenarioV2` w pamięci RAM — nie są persystowane i nie mogą być reużywane przez inne moduły Studio (*Symulację uszkodzeń*, *Symulację ataków*, *Analizę pojemności*, *Edytor modelu*).
2. **Niejasna nazwa:** „Simulation Playground” / „Silnik symulacji” nie odróżnia tego modułu od istniejących *Symulacji uszkodzeń* i *Symulacji ataków*.
3. **Jednolity „ludzki” model dla wszystkich ról:** boty, sondy monitoringu i klienci API są dziś opisywani wykresem radarowym z osiami psychologicznymi (*cierpliwość*, *frustracja*), zamiast deterministyczno-proceduralną logiką klockową.
4. **Brak natywnego modelowania systemów wieloagentowych AI (MAS):** dzisiejszy silnik modeluje wyłącznie niezależne populacje wywołujące endpointy HTTP, bez interakcji między agentami i bez zasobów współdzielonych (Blackboard, feromony, komunikacja A2A, wspólna pamięć, hierarchiczna orkiestracja).

### Decyzja nazewnicza (kanoniczna)

Ponieważ ludzie, boty oraz agenty AI są podtypami jednego nadrzędnego pojęcia domenowego **Aktor (`Actor`)**, przyjmujemy zwięzłą, ontologicznie spójną nazwę **Behavioral Actor Simulation (BAS)**:

| Kontekst | Nazwa angielska (kanoniczna) | Nazwa polska (UI) | Klucz techniczny / kod |
| --- | --- | --- | --- |
| Moduł symulacji | **Behavioral Actor Simulation** | **Symulacja zachowań aktorów** *(w menu: Zachowania aktorów)* | `behavioral_actor` (`bas`) |
| Stałe biblioteki w lewym pasku | **Signals / Actors / Behavior Flows** | **Sygnały / Aktorzy / Przepływy zachowań** | `signals`, `actors`, `flows` |
| Silnik backendowy | `behavioral_engine` | Silnik zachowań aktorów | `app.domain.sim_engine.behavioral` |
| Tryb w `simulation_executions` | `mode = "behavioral_actor"` | Symulacja zachowań aktorów | `simulation_executions.mode` |

> **Rozgraniczenie nazewnicze względem komponentów:** termin **Blueprint** (`LogicalBlueprint`) pozostaje w InfraTwin Studio zarezerwowany wyłącznie dla *wewnętrznej dekompozycji logicznej komponentu* (np. moduły/podprocesy wewnątrz komponentu w `ComponentBlueprintModal`). Klockowe grafy zachowań botów, polityk agentów AI oraz **procesów biznesowych** noszą odrębną, jednoznaczną nazwę **Behavior Flows** (*Przepływy zachowań*, tabela `behavior_flows`).

---

## 2. Architektura 3-warstwowa (oddzielenie bibliotek od symulacji)

Zasoby wielokrotnego użytku są **pierwszoklasowymi encjami projektu** (widocznymi stale w lewym pasku narzędziowym aplikacji), a poszczególne symulacje są wyłącznie ich **konsumentami** (nigdy nie mutują `InfraModel` ani definicji w bibliotekach podczas biegu).

```mermaid
flowchart TB
    subgraph L1["Warstwa 1: Wspólne Biblioteki w Lewym Pasku (PostgreSQL, zawsze widoczne)"]
        SIG["Sygnały i Procesy Stochastyczne<br/>(Noise, Curves, AST Expressions, Rozkłady)"]
        FLOW["Przepływy Zachowań (Behavior Flows)<br/>(Klocki: Bot FSM, AI Policy, Procesy Biznesowe)"]
        ACT["Katalog Aktorów (3 Archetypy)<br/>Human (Radar) | Bot (Klocki) | AI Agent (MAS)"]
        SIG --> ACT
        SIG --> FLOW
        FLOW --> ACT
    end

    subgraph L2["Warstwa 2: Model Infrastruktury (InfraModel — niemutowalny)"]
        MODEL["Komponenty (project_components.uid) i Relacje<br/>+ Opcjonalne mapowanie ról MAS (Blackboard, Memory, Broker, LLM GW)"]
    end

    subgraph L3["Warstwa 3: Moduły Symulacji i Analizy (Konsumenci)"]
        BAS["Symulacja zachowań aktorów (BAS)<br/>Scenariusz + Timeline + Seed -> Klatki, Heatmap V2, Cząsteczki/Feromony 3D"]
        FAIL["Symulacja uszkodzeń<br/>(opcjonalnie: Sygnały zakłóceń)"]
        ATK["Symulacja ataków<br/>(opcjonalnie: Aktorzy atakujący, Memory Poisoning)"]
        CAP["Analiza pojemności<br/>(opcjonalnie: Krzywe/profile obciążenia)"]
    end

    L1 --> BAS
    L2 --> BAS
    SIG -.-> FAIL
    SIG -.-> CAP
    ACT -.-> ATK
    MODEL --> FAIL
    MODEL --> ATK
    MODEL --> CAP
```

### Niezmienniki architektoniczne (twarde granice)
1. **Immutability (`ADR-007`):** ani definicje aktorów/sygnałów, ani mapowanie ról MAS, ani wykonanie symulacji nie zmieniają `Twin.revision`, `graph_revisions` ani JSON-a `InfraModel`.
2. **Capabilities != Behavior:** uprawnienia i twarde limity aktora (`allowed_actions`, `allowed_protocols`, `max_rps_cap`, `max_tokens_per_task`) są oddzielone od zachowania i **nigdy** nie mogą zostać eskalowane przez Radar, Behavior Flow ani feromony.
3. **Zero `eval` / `exec`:** wszystkie wyrażenia i Behavior Flows kompilują się do istniejącego ograniczonego parsera AST (`ast_dsl` / `_SafeExprParser`) z walidacją typów i jednostek fizycznych.
4. **Ortogonalność modelu aktora i optymalizacji obliczeniowej (kohorty poza UI):** archetyp aktora (`human` / `bot` / `ai_agent`) opisuje wyłącznie *jak zachowuje się aktor*. **Kohorty nie są częścią definicji archetypu ani pierwszoplanowego UI** — stanowią wyłącznie opcjonalny, wewnętrzny mechanizm optymalizacji silnika zapobiegający nadmiarowi obliczeń przy dużych liczebnościach `N` (ewentualne jawne modelowanie kohort może zostać dodane w przyszłości jako osobna zakładka, poza obecnym zakresem).
5. **Determinizm i konserwacja:** każdy bieg dla tej samej krotki `(model_digest, scenario_digest, seed)` daje bitowo identyczny wynik (`result_digest`), a wszystkie bilanse (żądania, zadania na tablicy, wiadomości A2A, zadania hierarchiczne) są weryfikowane na końcu biegu.
6. **Uczciwe `NO DATA` (`ADR-006`):** komponenty niebiorące udziału w przepływie lub wyłączone raportują `DataPresenceState.NOT_APPLICABLE` / `UNKNOWN`, nigdy fałszywe `0`.

---

## 3. Model bazy danych (PostgreSQL 17, migracja `0022_adr016_behavioral_libraries.py`)

Model jest w 100% spójny z istniejącymi tabelami `overlay_definitions`, `view_definitions` i `simulation_executions` (`backend/app/persistence/models.py`): identyfikatory UUID `String(36)`, wersjonowanie `version`, `validation_status IN ('draft', 'valid', 'deprecated')`, klucze unikalne i spójny model zakresów widoczności (`scope`).

### Znaczenie zakresów widoczności (`scope`)

Zasoby w bibliotekach korzystają z tego samego modelu 4 zakresów co istniejące w InfraTwin warstwy, nakładki i widoki (`OverlayDefinition` / `ViewDefinition`):

| Zakres (`scope`) | Kto widzi | Kto edytuje | Zastosowanie praktyczne |
| --- | --- | --- | --- |
| **`builtin`** | Wszyscy użytkownicy, wszystkie projekty | Tylko do odczytu (dostarczane z aplikacją, można klonować) | Gotowe szablony startowe (np. *Standard Web User*, *Exp Backoff Bot*, *LLM Coordinator*, *Diurnal Curve*, *Gaussian Jitter*). |
| **`private`** | Wyłącznie autor (`owner_user_id`) w ramach projektu | Autor | Robocze szkice i prywatne eksperymenty w środowisku wieloosobowym RBAC, bez zaśmiecania biblioteki zespołu. |
| **`project`** | Wszyscy członkowie projektu (`viewer+`) | `editor` / `admin` projektu | Współdzielone definicje przypisane do konkretnego projektu (np. aktorzy i sygnały danego systemu produkcyjnego). |
| **`org`** | Wszyscy użytkownicy we wszystkich projektach instancji | Administrator organizacji / `editor` z uprawnieniem globalnym | Firmowe zasoby wielokrotnego użytku współdzielone między projektami (np. standardowe profile SLA, firmowy wzorzec roju AI, wspólne procesy losowe). |

*(Uwaga: w trybie lokalnym `single_user` domyślnym zakresem tworzonych zasobów jest `project`, a `org` pozwala współdzielić definicje między wieloma lokalnymi projektami bez duplikacji.)*

```mermaid
erDiagram
    PROJECTS ||--o{ SIGNAL_DEFINITIONS : owns
    PROJECTS ||--o{ BEHAVIOR_FLOWS : owns
    PROJECTS ||--o{ ACTOR_DEFINITIONS : owns
    PROJECTS ||--o{ BEHAVIORAL_SCENARIOS : owns
    PROJECTS ||--o{ SIMULATION_EXECUTIONS : logs
    DIGITAL_TWINS ||--o{ BEHAVIORAL_SCENARIOS : targets
    DIGITAL_TWINS ||--o{ SIMULATION_EXECUTIONS : evaluated_on

    SIGNAL_DEFINITIONS {
        string id PK
        string project_id FK "nullable dla builtin/org"
        string key
        string name
        string kind "noise|curve|expression|distribution"
        string sharing_mode "shared_signal|independent_stream"
        string unit
        string scope "builtin|private|project|org"
        string owner_user_id
        json spec_json
        string validation_status
        int version
        bool is_builtin
    }

    BEHAVIOR_FLOWS {
        string id PK
        string project_id FK "nullable dla org"
        string key
        string name
        string flow_kind "bot_workflow|ai_agent_policy|business_process|decision_modifier|subgraph"
        string scope "builtin|private|project|org"
        string owner_user_id
        json graph_json
        string compiled_digest
        string validation_status
        int version
        bool is_builtin
    }

    ACTOR_DEFINITIONS {
        string id PK
        string project_id FK "nullable dla builtin/org"
        string key
        string name
        string archetype "human|bot|ai_agent"
        string role_tag "end_user|power_user|admin|api_client|crawler|probe|coordinator|worker..."
        int default_instance_count
        string scope "builtin|private|project|org"
        string owner_user_id
        json capabilities_json
        json archetype_spec_json
        json preferences_json
        string validation_status
        int version
        bool is_builtin
    }

    BEHAVIORAL_SCENARIOS {
        string id PK
        string project_id FK
        string twin_id FK "nullable"
        string key
        string name
        string scope "private|project|org"
        string owner_user_id
        int duration_sec
        float dt_sec
        bigint seed
        json actor_bindings_json "refy actor_definition_id@version + override liczebności/celów"
        json mas_topology_json "mapowanie ról MAS na project_components.uid"
        json timeline_json "klipy i markery awarii/skoków/zatrucia pamięci"
        int version
    }

    SIMULATION_EXECUTIONS {
        string id PK
        string project_id FK
        string twin_id FK
        string mode "propagation|attack|failure|behavioral_actor"
        string status "COMPLETED|PARTIAL_LIMIT_EXCEEDED|CANCELLED|ERROR"
        string cache_key
        string input_digest
        string result_digest
        json manifest_json
        json request_json
        json result_json
    }
```

### Kluczowe decyzje persystencji
- **Brak nowej tabeli wyników:** uruchomienia BAS zapisują się w istniejącej tabeli `simulation_executions` z `mode = 'behavioral_actor'`, korzystając z istniejącego audytu, RBAC, haszowania wejścia/wyjścia i `completeness_status`.
- **Trwałe referencje do komponentów (`DOM-04`):** mapowanie ról MAS (`blackboard`, `shared_memory`, `a2a_broker`, `llm_gateway`, `tool_endpoint`) oraz cele aktorów wskazują na trwałe `project_components.uid` (z fallbackiem na `node.id` dla modeli nieutrwalonych), dzięki czemu zmiana nazwy komponentu lub układu grafu nie zrywa scenariusza.
- **Pinning wersji przy uruchomieniu:** w momencie startu symulacji silnik rozwiązuje wszystkie referencje (`actor_definition_id@version`, `signal_id@version`, `flow_id@version`) do zamrożonego `resolved_manifest` zapisanego w `simulation_executions.manifest_json` — późniejsze edycje w bibliotekach **nigdy nie psują odtwarzalności historycznych wyników**.
- **Procesy biznesowe jako klocki (`flow_kind = 'business_process'`):** `behavior_flows` obejmuje obok workflow botów i polityk agentów AI także **procesy biznesowe** (np. *Checkout zamówienia*, *Obsługa incydentu / SLA triage*) budowane z klocków (kroki, rozgałęzienia warunkowe, opóźnienia/SLA, powiązania z komponentami `project_components.uid` oraz rolami aktorów). Dzięki temu jedna biblioteka klockowa obsługuje zarówno zachowania automatyczne, jak i procesy biznesowe obciążające infrastrukturę.
- **REST API (spójne z `/api/v1/projects/{project_id}/...` i RBAC z `INFRA-74`):**
  - `GET/POST/PATCH/DELETE /api/v1/projects/{project_id}/signals` (+ `/{id}/clone`)
  - `GET/POST/PATCH/DELETE /api/v1/projects/{project_id}/behavior-flows` (+ `/{id}/clone`)
  - `GET/POST/PATCH/DELETE /api/v1/projects/{project_id}/actors` (+ `/{id}/clone`)
  - `GET/POST/PATCH/DELETE /api/v1/projects/{project_id}/behavioral-scenarios`
  - `POST /api/v1/projects/{project_id}/simulations/behavioral/execute` (docelowo w Fazie 2/3, z pełnymi limitami `Query`/`Field` i `require_project_permission`).

---

## 4. Podział w UI i nawigacji Studio (lewy pasek narzędziowy)

Zamiast rozbudowywać górny pasek zakładek (`WorkspaceTabBar`), **Sygnały**, **Aktorzy** i **Przepływy zachowań (Behavior Flows)** trafiają jako **3 stałe ikonki w lewym pionowym pasku narzędziowym (`workspace-tool-rail`)**, dzięki czemu są widoczne i dostępne jednym kliknięciem z poziomu Edytora Architektury oraz modułów Symulacji:

```text
Lewy pasek ikon (workspace-tool-rail):
├── [Eksplorator projektu]    (explorer)
├── [Katalog komponentów]     (catalog)
├── [Warstwy]                 (layers)
├── [Relacje]                 (relationships)
├── [Nakładki]                (overlays)
├── [Inspektor]               (inspector)
├── ──────── separator ────────
├── [Sygnały i procesy]       (signals)   --> Lewy dok: lista szumów/krzywych/wyrażeń/rozkładów + tworzenie/klonowanie
├── [Aktorzy]                 (actors)    --> Lewy dok: katalog Ludzi / Botów / Agentów AI + filtr archetypu
└── [Przepływy zachowań]      (flows)     --> Lewy dok: klockowe workflow botów, polityki AI i procesy biznesowe (Behavior Flows)

Górny pasek zakładek (WorkspaceTabBar — bez nowej grupy menu):
├── Architektura (Edytor 2D/3D)
│     └── PropertiesPanel komponentu: sekcja "Powiązania behawioralne / MAS"
│         (pokazuje przypiętych aktorów oraz rolę: Blackboard / Shared Memory / LLM GW / Broker)
├── Inwentarz
├── Analizy ▾
├── Security Center
├── Symulacje ▾
│     ├── Symulacja ataków
│     ├── Symulacja uszkodzeń
│     └── Symulacja zachowań aktorów  (Scenariusz + wybór Aktorów z katalogu + 3D/2D + Timeline + Heatmap V2 + Cząsteczki/Feromony + Wyniki A/B)
├── Zdarzenia i logi
└── Bazy wiedzy ▾
```

### Ergonomia edytora aktora (zależna od archetypu)
- Kliknięcie **Sygnały / Aktorzy / Przepływy zachowań** w lewym pasku otwiera dok boczny z wyszukiwarką, filtrem zakresu (`builtin / project / org / private`) i szybkim podglądem. Edycja szczegółowa otwiera odpowiedni widok roboczy (drawer/modal) dopasowany do typu obiektu:
  - **`human`:** **Interaktywny Wykres Radarowy** + źródła dynamiczne (podpięcie istniejących `Sygnałów`) + preferencje celów + ograniczenia `Capabilities`.
  - **`bot`:** **Edytor Klockowy (Behavior Flow / FSM)** (lub wybór istniejącego przepływu z biblioteki) + Trigger (Interval/Cron/Queue/Event) + Polityka Retry/Timeout/Circuit Breaker — **zero osi frustracji i cierpliwości**.
  - **`ai_agent`:** **Edytor pętli/polityki klockowej (Behavior Flow)** + konfiguracja **Budżetów (tokeny/tury/LLM GW)**, **Roli w Hierarchii**, **Kanałów A2A**, **Blackboardu**, **Wspólnej Pamięci** i **Feromonów**.
  - **`business_process` (w Przepływach zachowań):** **Edytor Klockowy procesu biznesowego** wiążący kroki biznesowe (wejście → walidacja/komponenty infrastruktury → bramka decyzyjna → krok docelowy / SLA) z komponentami `InfraModel` i rolami aktorów.

---

## 5. Schemat 3 archetypów aktorów (Model domenowy Pydantic v2 / TypeScript)

Każdy aktor dzieli wspólną, ścisłą otoczkę (`ActorDefinition`), a jego zachowanie jest silnie typowane **unią dyskryminowaną** (`archetype`). Strategia optymalizacji obliczeń (indywidualne instancje vs agregacja przy dużych `N`) jest **niezależna od archetypu** i obsługiwana automatycznie przez silnik (poza formularzem definicji aktora).

```python
class SignalRef(FrozenStrictModel):
    """Referencja do procesu losowego / krzywej / wyrażenia ze wspólnej biblioteki."""
    signal_id: str = Field(min_length=1, max_length=64)
    signal_version: int | None = None
    cadence: Literal["init_actor", "time_varying", "on_event", "env_reactive"] = "time_varying"
    scale: float = 1.0
    offset: float = 0.0
    seed_offset: int = 0

class ActorCapabilities(FrozenStrictModel):
    """Twarde uprawnienia i limity — NIGDY nie eskalowane przez profil zachowania."""
    allowed_actions: tuple[str, ...] = ("http_get", "http_post")
    allowed_protocols: tuple[str, ...] = ("https",)
    can_switch_target: bool = True
    can_use_backoff: bool = True
    max_requests_per_sec_cap: float = Field(default=5000.0, ge=0.0, le=1_000_000.0)
```

### Archetyp 1: `HumanActorSpec` (`archetype = "human"`)
Dedykowany ludziom (użytkownicy końcowi, power-userzy, administratorzy/operatorzy). Zachowanie opisane **ciągłym profilem wielowymiarowym (Radar + pasmo rozrzutu P10–P90)**:

```python
class HumanActorSpec(FrozenStrictModel):
    archetype: Literal["human"] = "human"
    base_request_rate_rps: float = Field(default=50.0, ge=0.0, le=500_000.0)
    demand_signal: SignalRef | None = None  # np. krzywa dobowa + szum Gaussian
    dimensions: tuple[BehaviorDimensionSpec, ...]  # Radar: patience, frustration_accumulation, persistence,
                                                   # reaction_time, retry_tendency, abandonment_tendency,
                                                   # adaptability, technical_skill, error_probability, risk_tolerance
    behavioral_variability: float = Field(default=0.20, ge=0.0, le=1.0)  # rozrzut P10-P90 w populacji
    manual_refresh_burst_multiplier: float = Field(default=1.8, ge=1.0, le=10.0)
    optional_decision_flow_id: str | None = None  # opcjonalny modyfikator regułowy z behavior_flows
```

### Archetyp 2: `BotActorSpec` (`archetype = "bot"`)
Dedykowany botom, crawlerom, klientom API, sondom monitoringu i daemon-om. **Zero frustracji, zero wykresu radarowego — 100% klocki i jawna polityka protokołowa**:

```python
class BotTriggerSpec(FrozenStrictModel):
    kind: Literal["fixed_interval", "cron_burst", "continuous_rate", "event_driven", "queue_poll"] = "fixed_interval"
    interval_sec: float = Field(default=5.0, ge=0.25, le=3600.0)
    rate_rps: float = Field(default=20.0, ge=0.0, le=500_000.0)
    jitter_signal: SignalRef | None = None  # szum / jitter z globalnej biblioteki Sygnałów

class CircuitBreakerSpec(FrozenStrictModel):
    enabled: bool = False
    failure_rate_threshold_pct: float = Field(default=50.0, ge=1.0, le=100.0)
    open_duration_sec: float = Field(default=15.0, ge=1.0, le=600.0)
    half_open_probe_count: int = Field(default=3, ge=1, le=50)

class BotActorSpec(FrozenStrictModel):
    archetype: Literal["bot"] = "bot"
    trigger: BotTriggerSpec = Field(default_factory=BotTriggerSpec)
    workflow_flow_id: str  # obowiązkowy graf klockowy (FSM / Behavior Tree) z behavior_flows
    workflow_flow_version: int | None = None
    retry_policy: RetryPolicySpec = Field(default_factory=RetryPolicySpec)
    circuit_breaker: CircuitBreakerSpec = Field(default_factory=CircuitBreakerSpec)
    timeout_sec: float = Field(default=2.0, ge=0.05, le=120.0)
    concurrency_limit: int = Field(default=32, ge=1, le=100_000)
    respect_retry_after: bool = True
    fallback_target_uids: tuple[str, ...] = ()
```

- **Maszyna stanów bota (czysto techniczna):** `idle → triggered → executing → awaiting_io → (completed | backoff | circuit_open | fallback | dead_letter)`.
- **Nowe klocki dla botów i procesów biznesowych w edytorze Behavior Flows:** `TriggerNode`, `HttpCallNode`, `StatusBranchNode (2xx/429/5xx/timeout)`, `BackoffDelayNode`, `CircuitBreakerGateNode`, `RateLimitBucketNode`, `SwitchTargetNode`, `DeadLetterNode`, oraz klocki biznesowe (`BusinessStepNode`, `ComponentCallNode`, `DecisionGateNode`, `SlaTimerNode`).

### Archetyp 3: `AiAgentActorSpec` (`archetype = "ai_agent"`)
Dedykowany pojedynczym agentom AI oraz systemom wieloagentowym (MAS). Modeluje **cykl poznawczo-narzędziowy i jego wpływ na infrastrukturę** (bez uruchamiania realnych LLM-ów):

```python
class AiAgentBudgetSpec(FrozenStrictModel):
    max_turns_per_task: int = Field(default=12, ge=1, le=100)
    max_delegation_depth: int = Field(default=3, ge=0, le=8)
    avg_prompt_tokens: int = Field(default=1800, ge=50, le=200_000)
    avg_completion_tokens: int = Field(default=450, ge=16, le=64_000)
    context_growth_tokens_per_turn: int = Field(default=350, ge=0, le=32_000)
    max_total_tokens_per_task: int = Field(default=64_000, ge=256, le=2_000_000)
    llm_base_latency_ms: float = Field(default=850.0, ge=10.0, le=60_000.0)
    llm_latency_signal: SignalRef | None = None  # zmienność czasu odpowiedzi LLM

class AiAgentActorSpec(FrozenStrictModel):
    archetype: Literal["ai_agent"] = "ai_agent"
    agent_role: Literal["coordinator", "planner", "worker", "evaluator", "monitor", "tool_runner"] = "worker"
    policy_flow_id: str  # pętla z behavior_flows: Observe -> Memory -> LLM -> Tool/Delegate -> Blackboard/A2A/Pheromone
    budgets: AiAgentBudgetSpec = Field(default_factory=AiAgentBudgetSpec)
    llm_gateway_component_uid: str | None = None  # komponent API/LLM Gateway w InfraModel (limity RPM/TPM)
    tool_target_uids: tuple[str, ...] = ()
    tool_retry_policy: RetryPolicySpec = Field(default_factory=RetryPolicySpec)
    replan_probability_on_tool_error: float = Field(default=0.65, ge=0.0, le=1.0)
    # Jawne podpięcia pod 5 mechanizmów MAS (każdy opcjonalny i niezależnie włączalny!)
    blackboard_id: str | None = None
    shared_memory_id: str | None = None
    pheromone_channels_read: tuple[str, ...] = ()
    pheromone_channels_write: tuple[str, ...] = ()
    a2a_outbound_channel_ids: tuple[str, ...] = ()
    supervisor_actor_id: str | None = None  # krawędź w hierarchii orkiestracji
```

### Strategia wykonania w silniku (wewnętrzna optymalizacja, niewidoczna w definicji aktora)
- Każdy scenariusz podaje jedynie `instance_count` (liczbę instancji danego aktora) — identycznie dla `human`, `bot` i `ai_agent`.
- Silnik `behavioral_engine` dobiera tryb wykonania automatycznie:
  - poniżej progu obliczeniowego (np. `instance_count <= 200`, konfigurowalne w profilu zasobów `compute.resource_profile`) uruchamia dyskretne maszyny stanów per instancja,
  - powyżej progu przełącza się automatycznie na wewnętrzną agregację kubeczkową (`O(states × retry_buckets)`), gwarantując stały budżet pamięci RAM i determinizm niezależnie od archetypu.
- Ewentualne jawne modelowanie kohort (z własną zakładką w UI) jest odroczone poza obecny zakres.

---

## 6. Minimalny, weryfikowalny MVP dla 5 mechanizmów MAS

Wszystkie 5 mechanizmów działa w tej samej deterministycznej pętli dyskretnej `dt`, bez zewnętrznych zależności, z kosztem `O(active_agents + channels + active_pheromones)` na tik i z **twardymi inwariantami weryfikowanymi w testach jednostkowych i integracyjnych**.

```mermaid
flowchart LR
    USER["Zlecenie / Trigger"] --> COORD["Coordinator Agent<br/>(Hierarchia: fan-out / fan-in)"]
    COORD <-->|"RPM / TPM"| LLM["LLM Gateway<br/>(InfraModel node)"]
    COORD <-->|"post / claim / poll"| BB["Blackboard<br/>(np. PostgreSQL / Redis)"]
    COORD <-->|"A2A messages<br/>(direct / handoff)"| W1["Worker Agents"]
    W1 <-->|"read / write / TTL"| MEM["Shared Memory<br/>(np. Vector DB / Cache)"]
    W1 -->|"tool calls + retry"| TOOLS["Tool Services<br/>(API / DB)"]
    W1 -.->|"deposit / sense<br/>I(t)=I0·2^(-t/T½)"| PHER["Cyfrowe Feromony<br/>(na węzłach i krawędziach)"]
    PHER -.-> COORD
```

### 6.1 Tablica agentów — `BlackboardSpec`
- **Model MVP:** `id`, `backing_component_uid` (komponent infrastruktury obciążany przez odczyty/zapisy tablicy), `access_mode: "event_driven" | "polling"`, `poll_interval_sec`, `lock_concurrency_slots` (maks. równoległych atomowych `claim` na tik), `claim_lease_sec` (po tym czasie porzucony claim wraca do `open`).
- **Dynamika w tiku:**
  1. W trybie `polling` każdy bezczynny worker co `poll_interval_sec` wysyła zapytanie `read` do `backing_component_uid` (widoczne w obciążeniu DB/API).
  2. Nowe zadania trafiają jako `open`; równoczesne próby `claim` ponad `lock_concurrency_slots` generują `claim_conflict_409` (wymuszając backoff lub ponowienie).
  3. Zakończone zadania przechodzą do `completed` lub `failed`; przeterminowane `claim` wracają do `open` (`stale_reclaimed += 1`).
- **Twardy inwariant MVP:**
  $$\text{tasks\_posted} = \text{tasks\_completed} + \text{tasks\_failed} + \text{tasks\_open} + \text{tasks\_claimed}$$
- **Kluczowe metryki wyjściowe:** `backlog_depth`, `lock_contention_rate_pct`, `polling_overhead_rps`, `stale_reclaim_count`.

### 6.2 Cyfrowe feromony — `PheromoneFieldSpec`
- **Model MVP:** skończona liczba kanałów (`max_channels = 8`), każdy definiuje `channel_key` (np. `congestion_avoid`, `rate_limit_429`, `high_success_route`), `polarity: "repulsive" | "attractive"`, `half_life_sec` (`0.5..3600 s`), `deposit_per_event` (`0.01..1.0`), `max_intensity` (domyślnie `1.0`), `coupling_weight` ($\alpha \in [0, 1]$).
- **Równanie aktualizacji w tiku `dt` (na węźle lub krawędzi $e$):**
  $$I_e(t + dt) = \min\!\left(I_{\max},\; I_e(t) \cdot 2^{-dt / T_{1/2}} + \Delta I_e^{\text{deposit}}(t)\right)$$
- **Sprzężenie z routingiem agentów:**
  $$w_{\text{eff}}(c) = w_{\text{base}}(c) \cdot \max\!\left(0.05,\; 1 - \alpha_{\text{rep}} \cdot I_{\text{rep}}(c)\right) \cdot \left(1 + \alpha_{\text{att}} \cdot I_{\text{att}}(c)\right)$$
- **Twardy inwariant MVP:** brak depozytu przez czas $T_{1/2}$ redukuje intensywność dokładnie o $50\%$ ($\pm 10^{-6}$); $I_e(t) \in [0, I_{\max}]$ zawsze; wyłączenie feromonów ($\alpha = 0$) daje wynik identyczny z bazowym.
- **Wizualizacja 3D:** dedykowany tryb Heatmap/Overlay `pheromone_intensity` (wygasająca poświata na węzłach i krawędziach).

### 6.3 Przesyłanie wiadomości między agentami — `A2AChannelSpec`
- **Model MVP:** `id`, `source_actor_id`, `target_actor_ids: tuple[str, ...]`, `mode: "direct" | "broadcast" | "pubsub" | "handoff"`, `broker_component_uid: str | None`, `avg_payload_tokens`, `base_transfer_ms`, `max_hops` (domyślnie `6`), `drop_on_broker_down: bool = True`.
- **Dynamika w tiku:**
  1. Wiadomość wysłana w tiku $t$ obciąża `broker_component_uid` (jeśli podpięty; jego awaria powoduje `dropped` lub `retry`) i dociera do odbiorcy w tiku $t + \lceil \text{latency} / dt \rceil$.
  2. Przekroczenie `max_hops` przerywa łańcuch ze statusem `loop_terminated` (wykrywanie pętli *ping-pong* między agentami).
  3. Generowany jest nowy emiter cząsteczek 3D: `emitter_kind = "a2a_message"`.
- **Twardy inwariant MVP:**
  $$\text{msg\_sent} = \text{msg\_delivered} + \text{msg\_dropped} + \text{msg\_in\_flight} + \text{msg\_loop\_terminated}$$
- **Kluczowe metryki wyjściowe:** `a2a_amplification_ratio`, `loop_terminations`, `broker_queue_depth`, `a2a_tokens_transferred`.

### 6.4 Wspólna pamięć — `SharedMemorySpec`
- **Model MVP:** `id`, `backing_component_uid` (np. `qdrant`, `postgresql`, `redis`), `memory_kind: "vector_rag" | "kv_context" | "episodic_log"`, `capacity_entries`, `base_retrieval_ms`, `cache_hit_ratio` (`0..1`), `ttl_sec`, `write_rate_per_turn`, `initial_poisoned_ratio` (`0.0`, modyfikowalne klipem Timeline `memory_poisoning`).
- **Dynamika w tiku:**
  1. Każda tura agenta wykonuje odczyt obciążający `backing_component_uid` (przy trafieniu w cache koszt = `0.15x`) oraz zapis z prawdopodobieństwem `write_rate_per_turn`.
  2. Latencja odczytu rośnie z utylizacją komponentu pamięci i bieżącym rozmiarem kontekstu.
  3. Odczyt wpisów przeterminowanych (`age > ttl_sec`) lub zatrutych (`poisoned_ratio > 0`) wywołuje proporcjonalnie `bad_decision_event` → agent wywołuje błędne narzędzie lub kosztowny `replan` (wzrost zużycia tokenów i obciążenia LLM Gateway).
- **Twardy inwariant MVP:** przy `poisoned_ratio == 0` i braku degradacji pamięci `poisoned_decisions == 0`; odczyty + zapisy sumują się do `request_density` komponentu `backing_component_uid`.

### 6.5 Hierarchiczna orkiestracja — `OrchestrationHierarchySpec`
- **Model MVP:** walidowany **DAG delegacji** (cykle odrzucane z `HTTP 422` przed startem): krawędzie `DelegationEdge(parent_actor_id, child_actor_id, fan_out_count, join_policy: "all" | "quorum" | "first_success", quorum_k, parent_retry_max, task_timeout_sec)` oraz limity `rpm_limit`, `tpm_limit` na `llm_gateway_component_uid`.
- **Dynamika w tiku:**
  1. `Coordinator` rozbija zadanie `root` na `fan_out_count` podzadań (przez A2A lub `Blackboard`).
  2. `Worker` wykonuje do `max_turns_per_task` tur (Memory → LLM → Tool + własny `tool_retry_policy`).
  3. Ponowienie na poziomie `Coordinatora` po porażce workera ujawnia mierzalny **multiplikatywny retry storm** ($R_{\text{coord}} \times R_{\text{worker}}$) oraz **SPOF na Koordynatorze / LLM Gateway** (`429 Rate Limit`).
- **Twardy inwariant MVP:**
  $$\text{root\_submitted} = \text{root\_completed} + \text{root\_failed} + \text{root\_budget\_exhausted} + \text{root\_in\_progress}$$
- **Kluczowe metryki wyjściowe:** `call_amplification_factor`, `total_tokens_consumed`, `llm_429_rate_pct`, `budget_exhausted_tasks`, `coordinator_queue_p95_ms`.

---

## 7. Scenariusz weryfikacyjny MVP (Eksperyment C: *AI Swarm Cascade vs Stigmergic Guardrails*)

Referencyjny eksperyment porównawczy na jednej deterministycznej topologii (`seed = 42`, `duration = 120 s`):

- **Topologia:** `LLM Gateway` (`120 RPM`, `180k TPM`) + `Coordinator` (1 instancja) + `Blackboard (PostgreSQL)` (`4 lock slots`) + `Shared Memory (VectorDB)` + `2× Tool API` (`tool_a`, `tool_b`, `60 rps` każde) + `12× Worker AI Agents`.
- **Zdarzenia na Timeline:**
  - `T = 25..65 s`: degradacja `tool_a` (`capacity -70%`, `latency +400 ms`),
  - `T = 50..70 s`: incydent `memory_poisoning` (`poisoned_ratio = 0.25`) na `Shared Memory`.
- **Porównanie 2 wariantów (ten sam model, te same zadania, ten sam `seed`):**
  - **Wariant C1 (Naiwny rój):** `polling` Blackboard co 1 s, brak feromonów, `parent_retry_max = 3` × `worker_retry = 3` → emergentny **multiplikatywny retry storm**, saturacja `LLM Gateway (429)`, wysoka kontencja locków na Blackboardzie i lawina `replan` przy zatrutej pamięci.
  - **Wariant C2 (Rój z feromonami i limitami):** `event_driven` Blackboard, odpychający feromon `congestion_avoid` ($T_{1/2} = 10\text{ s}$) przekierowujący ruch na `tool_b`, Circuit Breaker na narzędziach, ograniczony `fan_out` i niższy `TTL` pamięci → mierzalny spadek `call_amplification_factor`, `llm_429_rate_pct` i szybsze odzyskiwanie po `T = 70 s` (plus test wykrywający oscylacje *herding* przy źle dobranym $T_{1/2}$).

---

## 8. Plan wdrożenia fazowego (bez psucia istniejącego `main`)

| Faza | Zakres | Weryfikowalne kryterium ukończenia (DoD) |
| --- | --- | --- |
| **Faza 1 — Fundament bibliotek i lewy pasek UI** | Migracja `0022` (`signal_definitions`, `behavior_flows` z `business_process`, `actor_definitions`, `behavioral_scenarios`), CRUD REST API z RBAC + `builtin` presety, przemianowanie UI na *Behavioral Actor Simulation*, dodanie 3 stałych ikonek (`signals`, `actors`, `flows`) do lewego paska `workspace-tool-rail` i otwieranego doku bibliotek. | Testy CRUD + RBAC (6 ról + cross-project isolation), testy migracji `0022`, brak regresji w istniejących symulacjach, 0 błędów `ruff` / `tsc` / `vitest`. |
| **Faza 2 — Rozdział 3 archetypów aktorów** | Unia dyskryminowana `HumanActorSpec` / `BotActorSpec` / `AiAgentActorSpec`; dla `bot` dedykowany edytor klockowy + klocki FSM/CircuitBreaker (bez Radaru i frustracji); podpięcie `SignalRef` z globalnej biblioteki; ukrycie kohort jako wewnętrznej optymalizacji silnika. | Testy parzystości backend↔frontend dla wszystkich 3 archetypów; test potwierdzający brak frustracji dla botów i poprawne działanie Circuit Breakera. |
| **Faza 3 — Silnik MAS MVP (5 mechanizmów)** | Deterministyczna implementacja w `behavioral_engine`: Blackboard, Feromony, A2A, Shared Memory, Hierarchia + Eksperyment C (C1 vs C2) + emiter cząsteczek `a2a_message` i warstwa feromonowa w 3D. | Wszystkie 5 twardych inwariantów konserwacji + test parowania feromonów ($T_{1/2}$) + test wykrywania pętli A2A + test multiplikatywnego retry + benchmark (`< 250 ms` dla 120 s). |
| **Faza 4 — Mosty do reszty Studio** | Opcjonalne użycie `signal_definitions` w *Symulacji uszkodzeń* (zakłócenia łączy), `actor_definitions` + `memory_poisoning` w *Symulacji ataków* oraz podgląd powiązań MAS w `PropertiesPanel` Edytora 2D/3D. | Testy integracyjne bez mutacji `InfraModel`, 0 błędów `tsc`/`vitest`/`pytest`/E2E. |

---

## 9. Decyzja architektoniczna: konsolidacja i wygaszenie starszego Playground V1/V2 (Sunset Plan)

### Decyzja
**Behavioral Actor Simulation (BAS)** (`/api/v1/projects/{project_id}/simulations/behavioral/*` oraz biblioteki globalne `signals`, `actors`, `behavior-flows`, `behavioral-scenarios`) jest **jedyną docelową architekturą symulacji zachowań** w InfraTwin Studio. Starszy eksperymentalny **Simulation Playground V1/V2** (`/api/v1/playground/*`, `playground/engine.py`, `playground/engine_v2.py`) zostaje formalnie oznaczony jako **`deprecated=True`** (zamrożony pod kątem nowych funkcji) i zostanie usunięty przed zdjęciem flagi `do_not_merge` i połączeniem z `main`.

### Podział komponentów przy wygaszaniu Playground V2

| Komponent | Status docelowy | Uzasadnienie |
| --- | --- | --- |
| `sim_engine/playground/prng.py` (`DeterministicPRNG`, `NoiseGeneratorSpec`) | **Zostaje (przenieść do `sim_engine/behavioral/` lub `sim_engine/common/`)** | Wspólne źródło deterministycznego PRNG i generatorów szumu używane przez `signal_eval.py` i `mas.py`. |
| `sim_engine/playground/functions.py` (`_SafeExprParser`, `CurveSpec`, `CustomExpressionSpec`) | **Zostaje (wspólny ewaluator zero-`eval`)** | Kanoniczny parser AST używany przez globalne `signal_definitions`. |
| `frontend/src/features/playground/{heatmapV2,particlesV2,basToV2Adapter,typesV2}.ts` + `Layer3DViewport` | **Zostaje (wspólna warstwa wizualizacji 3D/2D)** | Renderuje live `pheromone_intensity`, `latency_ms`, `error_rate`, `request_density` i cząsteczki `a2a_message` dla BAS. |
| `backend/app/api/v1/playground.py` (`/api/v1/playground/*`) | **Wygaszenie (`deprecated=True` teraz -> usunięcie przed merge do `main`)** | Zastąpione przez projektowe, RBAC-owane endpointy BAS z persistencją `SimulationExecution`. |
| `sim_engine/playground/{actors,behavior,operators,timeline,engine,engine_v2}.py` | **Wygaszenie po przeniesieniu presetów A/B do BAS** | Uniknięcie utrzymywania dwóch równoległych silników symulacji aktorów i dwóch definicji populacji. |

### 4 bramki przed zdjęciem flagi `do_not_merge` (Merge Readiness Gates)
1. **Live PostgreSQL 17 Migration Gate:** przejście pełnego łańcucha `0001..0023` (`upgrade head`, `alembic check`, `downgrade`, re-`upgrade`) z `PG_MIGRATION_TEST_DATABASE_URL` przeciwko żywemu PG17 (w tym symetria `scope = 'org'` z `project_id IS NULL` w `behavioral_scenarios` z migracji `0023`).
2. **Parzystość presetów w BAS:** migracja referencyjnych presetów Experiment A (*Adaptive Actors*) i Experiment B (*Fault Isolation*) na globalne katalogi BAS (obok gotowego Experiment C *AI Swarm Cascade*), co pozwoli wyłączyć domyślny call do `/api/v1/playground/v2/simulate` przy otwarciu zakładki Symulacji.
3. **Usunięcie martwego kodu Playground V1/V2:** usunięcie `backend/app/api/v1/playground.py` i legacy silników po przejęciu 100% presetów przez BAS oraz przepięcie `prng.py` / `functions.py` do wspólnego pakietu `sim_engine`.
4. **Pełne E2E + audyt bezpieczeństwa:** zielony Playwright E2E na BAS + 3D Viewport + mostach Failure/Attack/Inspector oraz ponowne uruchomienie `test_infra74_rbac_security_routes.py`.
