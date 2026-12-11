# InfraTwin Studio – Experimental Simulation Playground (PoC)

> **EXPERIMENTAL – SIMULATION PLAYGROUND – DO NOT MERGE**
> Branch: `experiment/simulation-playground_do_not_merge` (isolated Git worktree `wt-simulation-playground`, branched from `main@408a1ff`).

## 1. Scope & Architecture Overview

This experimental prototype unifies procedural infrastructure modeling, non-destructive scenario modification, deterministic discrete-time simulation, cohort actor populations, and multi-layer 3D/2D visualization inside InfraTwin Studio without duplicating the core domain model or simulation contracts.

### Separation of Responsibilities
- **Domain Model**: Single shared `InfraModel` (components, relationships, failure domains) used simultaneously by 2D and 3D views. Base snapshot is never mutated by simulation runs or declarative scenario changes.
- **Geometry**: 3D layer elevations and visual positions (`Layer3DViewport`, `webglEngine3d.ts`). Moving visual coordinates never modifies infrastructure dependencies.
- **Topology**: Explicit component dependency graph, `ROUTES_TO` / `CALLS` / `DEPENDS_ON` / `READS_FROM` / `WRITES_TO` relationships, and failure domains (`world_index.py`).
- **State**: Per-tick deterministic component metrics (utilization, latency, queue length, error rate, availability, `DataPresenceState`).
- **Scenario & Modifier Stack**: Non-destructive ordered modifier stack compiled deterministically into chronological `SimulationEvent` entries separated from stack authoring order.
- **Actor Population**: Cohort-based runtime by default (`O(cohorts × ticks)`), plus `aggregate` and bounded `agent_based` (`<= 2 000`) modes across 9 actor roles.
- **Simulation Runtime**: Pure-Python deterministic backend engine (`backend/app/domain/sim_engine/playground/`) reusing `DeterministicEventQueue`, `SimulationClock`, `ConflictPolicy`, `CancellationToken`, `ast_dsl`, `rule_ir`, and `DataPresenceState`, paired with an API-first frontend adapter with deterministic local fallback (`frontend/src/features/playground/playgroundEngine.ts`).
- **Visualization**: Presentation-only WebGL2 instanced billboard particles (4 emitters), Heatmap V2 & Component/Edge Highlighting (13 metrics strictly distinguishing `NO DATA` from `0`), optional 3D spatial plane heatmap, and deterministic timeline scrubbing over recorded frames/checkpoints.

## 2. Implemented Features (P0 / P1 vs P2)

| Area | Status | Notes |
| --- | --- | --- |
| Branch, worktree & Compose isolation | **P0 Done** | `experiment/simulation-playground_do_not_merge`, `compose.playground.yaml`, ports `18186`/`18187`, isolated volumes/DB, zero new dependencies |
| 3D WebGL2 integration & 2D toggle | **P0 Done** | Extends existing `Layer3DViewport` + `webglEngine3d.ts`; lazy 5th particle pipeline (0 GPU overhead when unused) |
| Visual Operator Editor | **P0 + P1 Done** | 35+ typed operators (Arithmetic, Math incl. Piecewise & Curve, Logic, Temporal, Statistical, Domain, Noise), unit/type/cycle/div-by-zero/finite validation, zero `eval`/`exec`, lowering to existing `ast_dsl.py` / `rule_ir.py` |
| Procedural Noise Generators | **P0 + P1 Done** | All 10 types (White, Gaussian, Pink, Brownian, Perlin, Simplex, Random Walk, Burst, Impulse, Periodic Disturbance), 9 parameters, 5 modes (temporal, spatial, correlated, independent, visual), SplitMix64 seed determinism |
| Actor Profile & Cohort System | **P0 + P1 Done** | 9 actor roles, cohort default + aggregate + bounded agent-based, HTTP retry / manual refresh / polling / ICMP monitoring |
| Infrastructure Sculpt Mode | **Retired / Deferred R&D** | Withdrawn from active V2 scope (recoverable from Git commit `14b81fb`); shared graph scoping, non-destructive delta, and Timeline actions retained (see Section 8) |
| Non-Destructive Modifier Stack | **P0 + P1 Done** | Immutable Base Snapshot, enable/disable, reorder, time windows, undo/redo, conflict resolution (`ConflictPolicy`), JSON export/import |
| GPU-Instanced Particle System | **P0 Done** | 6-color semantic mapping, aggregation factor + GPU instance cap, decoupled from simulation output and FPS |
| Heatmap System | **P0 + P1 Done** | 12 metrics, legend, units, fixed/dynamic normalization, thresholds, opacity, node/edge/spatial plane gradient, `NO DATA` vs `0`, topology-derived SPOF & Blast Radius |
| Retry Storm Reference Experiment | **P0 Done** | 1 LB, 2 Apps (75 rps each), 1 DB, 1 000 users, 120s, seed=42, emergent Scenarios A / B / C comparison with strict request & attempt conservation |
| Volumetric 3D heatmaps, topology deformations, full agent-based >2k, Monte Carlo suites | **P2 Deferred** | Intentionally excluded/disabled in PoC per Section 16 priorities |

## 3. Reference Experiment Results: Retry Storm (Seed = 42)

Configuration: 1 Load Balancer (`lb_edge`), 2 App Instances (`app_1`, `app_2` @ `75 rps` max each), 1 Database (`db_primary` @ `260 rps`), `1 000` users (`60%` retry, `25%` wait, `15%` abandon), base traffic `100 rps`, `120 s` duration, disturbance at `T=15s` (`+18 rps` burst/Gaussian), `app_2` failure `T=30s..75s`, recovery at `T=75s`.

| Metric | Scenario A (Normal) | Scenario B (Failure + Fixed Retry 1s, max 8) | Scenario C (Failure + Exp Backoff 1..16s + Jitter 0.35 + max 3) |
| --- | ---: | ---: | ---: |
| Original Requests | 12 404 | 12 404 | 12 404 |
| Retry Requests | 0 | 2 528 | 2 024 (-19.9%) |
| Total Attempts | 12 404 | 14 932 | 14 428 (-3.4%) |
| Completed Requests | 12 404 | 11 237 | 11 266 (+29) |
| Failed Attempts | 0 | 3 695 | 3 162 (-14.4%) |
| Abandoned Requests | 0 | 1 167 | 1 138 (-29) |
| Final Pending / Queue | 0 / 0 | 0 / 0 | 0 / 0 |
| Peak Queue Length | 0 | 84 | 84 |
| Peak Retry Rate (rps) | 0.0 | 81.0 | 79.0 |
| Peak Error Rate (%) | 0.00% | 61.93% | 59.89% |
| Avg Throughput (rps) | 103.37 | 93.64 | 93.88 |
| Avg Latency (ms) | 38.00 | 410.72 | 412.06 |
| P95 Latency (ms) | 45.90 | 1 628.05 | 1 628.05 |
| Peak Utilization (%) | 92.20% | 100.00% | 100.00% |
| Recovery Time (s) | 0.0 | 2.0 | 3.0 |
| Peak Affected Actors | 0 | 1 000 | 1 000 |
| Request & Attempt Conservation | OK | OK | OK |

> **Emergent observation**: Scenario C reduces total retry traffic by **19.9%** and failed attempts by **14.4%** while completing **+29** additional requests. Its recovery tail (`3.0s` vs `2.0s`) is slightly longer because exponentially backed-off attempts legitimately arrive in the first seconds after `T=75s` instead of hammering the cluster synchronously during the outage.

### Comparison Charts
- Retries & Failed Attempts: `docs/experiments/benchmarks/playground-retry-storm-requests.svg`
- Latency & Queue Length: `docs/experiments/benchmarks/playground-retry-storm-latency.svg`
- Actor Population Scaling: `docs/experiments/benchmarks/playground-actor-scaling.svg`

## 4. Verification Summary

| Suite / Command | Result | Scope |
| --- | --- | --- |
| Backend Playground + Sim Engine Regression (`pytest tests/test_simulation_playground.py tests/test_settings_3d_flag.py tests/test_sim_engine_107_108.py tests/test_sim_fail_resilience_103_105.py tests/test_sim_propagation_trace_109_111.py tests/test_view_ms_c2_presets_sim_contract.py`) | **65 passed, 0 failed** | Playground operators/noise/actors/sculpt/modifiers/Retry Storm/conservation + existing sim_engine & contract suites |
| Backend API Regression (`pytest tests/test_api.py tests/test_settings_3d_flag.py tests/test_simulation_playground.py`) | **54 passed, 0 failed** | Existing REST API + settings flag + playground REST API |
| Frontend TypeScript (`tsc --noEmit`) | **Exit 0 (0 errors)** | Full frontend strict type check |
| Frontend Full Vitest Suite (`vitest run`) | **31/31 files, 157/157 tests passed** | `simulationPlayground.test.tsx` (6), `layer3dProjection.test.ts` (14), `layer3dView.test.tsx` (9), `WorkspaceTabBar.test.tsx` (1), CSS token guardrails, and all existing views/utils |
| Frontend Production Build (`vite build`) | **Exit 0 (5.58 s)** | Lazy chunk `104.06 kB` (`30.10 kB` gzip) + CSS `10.91 kB` (`2.24 kB` gzip) |
| Compose Overlay YAML Syntax (`PyYAML` with `!override`) | **Valid** | `compose.playground.yaml` structure, services, isolated volumes |
| Playwright E2E (`tests/e2e/specs/simulationPlayground.spec.ts`) | **NOT EXECUTED** | Authored and type-clean, not executed against a live Docker Compose stack in the offline sandbox |
| Live Docker Compose Stack (`docker compose ... up`) | **NOT EXECUTED** | Blocked in offline sandbox (`~/.docker/config.json` access denied) |

## 5. Performance Benchmarks (Compute vs Rendering Separated)

### 5.1 Backend Compute Scaling (Cohort Runtime, 120s Retry Storm Scenario B, Seed = 42)
Measured via `scripts/run_playground_benchmarks.py` (wall-clock median/p95 separated from `tracemalloc` peak memory run):

| Actor Population | Granularity | Median Wall Time | P95 Wall Time | Peak Memory (`tracemalloc`) | Events Processed | Original Requests | Retry Requests | Conservation |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| 100 | `cohort` | 81.773 ms | 106.110 ms | 13.444 MB | 3 | 1 717 | 1 565 | OK |
| 1 000 | `cohort` | 171.976 ms | 238.223 ms | 13.039 MB | 3 | 12 404 | 2 528 | OK |
| 10 000 | `cohort` | 101.589 ms | 152.553 ms | 13.085 MB | 3 | 120 229 | 21 202 | OK |
| 100 000 | `cohort` | 56.202 ms | 85.287 ms | 13.075 MB | 3 | 1 199 684 | 208 106 | OK |

*Note*: Memory stays flat at ~13.1 MB across three orders of magnitude (`100` to `100 000` actors) because `CohortActorRuntime` maintains `O(max_retries)` buckets rather than per-actor objects. Wall time peaks around `N=1 000` because small per-bucket Poisson lambdas (`<= 50`) use exact Knuth sampling while higher lambdas (`> 50`) switch to `O(1)` Box-Muller normal approximation.

### 5.2 Frontend Particle & Heatmap Frame Prep (CPU Budget, Decoupled from Compute)
Measured via `frontend/scripts/run-playground-particle-bench.ts` (peak outage frame `T=45s`, 150 iterations):

| GPU Particle Cap | Rendered Particles | Particle Prep / Frame | Heatmap Prep / Frame | Combined CPU Prep / Frame | Headroom @ 60 FPS (16.67 ms) |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 100 | 96 | 0.0122 ms | 0.0055 ms | 0.0177 ms | 99.89% |
| 500 | 481 | 0.0652 ms | 0.0073 ms | 0.0725 ms | 99.56% |
| 1 200 | 929 | 0.0470 ms | 0.0033 ms | 0.0503 ms | 99.70% |
| 5 000 | 929 | 0.0469 ms | 0.0031 ms | 0.0500 ms | 99.70% |

Lazy frontend bundle impact (`vite build`): `SimulationPlaygroundWorkspace` chunk = `104.06 kB` (`30.10 kB` gzip) + CSS `10.91 kB` (`2.24 kB` gzip); 0 bytes loaded when staying in existing tabs.

## 6. Running the Isolated Environment

```powershell
# 1. Isolated Docker stack (ports 18186 frontend / 18187 API, separate DB & volumes)
cd C:\Repos\infratwin\wt-simulation-playground
.\scripts\playground-environment.ps1 -Action start
.\scripts\playground-environment.ps1 -Action status
.\scripts\playground-environment.ps1 -Action stop
# Cleanup volumes completely:
.\scripts\playground-environment.ps1 -Action down-volumes

# 2. Local backend unit/integration tests
cd C:\Repos\infratwin\wt-simulation-playground\backend
C:\Repos\infratwin\.infra395-test-venv\Scripts\python.exe -m pytest tests/test_simulation_playground.py tests/test_settings_3d_flag.py -v

# 3. Local frontend typecheck, tests, and production build (PowerShell 5.1 / Node 26)
cd C:\Repos\infratwin\wt-simulation-playground\frontend
$env:NODE_OPTIONS='--no-experimental-webstorage'
node ./node_modules/typescript/bin/tsc --noEmit
node ./node_modules/vitest/vitest.mjs run
node ./node_modules/vite/bin/vite.js build

# 4. Re-run reproducible benchmarks & regenerate SVG charts
cd C:\Repos\infratwin\wt-simulation-playground
C:\Repos\infratwin\.infra395-test-venv\Scripts\python.exe scripts/run_playground_benchmarks.py
node ./frontend/node_modules/tsx/dist/cli.mjs frontend/scripts/run-playground-particle-bench.ts
```

## 7. Model Limitations & Promotion Candidates
- **Limitations**: Discrete 1-second tick resolution (no packet-level TCP handshake/congestion modeling); synthetic M/D/1-like queueing model with bounded queue and timeout drop; cohort representation aggregates identical retry cohorts rather than modeling individual heterogeneous user journeys above 2 000 agents; frontend local fallback mirrors the Python engine for offline responsiveness and should stay parity-tested against backend API outputs.
- **Strong candidates for future promotion to `main`**:
  1. `prng.py` (SplitMix64 PRNG + 10-type reproducible procedural noise generators).
  2. `operators.py` (typed visual operator DAG + physical unit checking + `ast_dsl`/`rule_ir` lowering without `eval`).
  3. `actors.py` (`CohortActorRuntime` with `O(cohorts)` memory and request/attempt conservation invariants).
  4. `webglEngine3d.ts` lazy instanced particle pass + spatial/no-data overlay helpers (zero overhead on standard 3D view).
  5. Non-destructive `ModifierStack` / Multi-Track `TimelineSpec` separated from chronological `SimulationEvent` runtime schedule and user edit `History`.

## 8. Deferred R&D Experiment: Sculpt Mode (Withdrawn from Active Scope)

Sculpt Mode (evaluated in commits `5858c7c` and `14b81fb`) was retired from the active Simulation Playground workspace and codebase to reduce interaction complexity and keep development focused on Actor Behavior, Radar Chart, Blueprints, Custom Functions & Curves, Shared Noise Signals, Multi-Track Timeline, Highlighting, and Particle Visualization. All retired Sculpt code remains recoverable via Git history (`git show 14b81fb`).

- **Reasons for withdrawal**: Direct analogy to 3D mesh sculpting (radius, falloff, continuous strokes) does not map naturally to discrete IT infrastructure topologies, where dependencies, failure domains, and service parameters are logical rather than geometric surfaces.
- **Ergonomic issues observed**: Pointer-interception mode switching conflicted with normal component selection and camera navigation; stroke aggregation and brush falloff required excessive parameter configuration in a side dock to express simple discrete actions (such as failing a node or deactivating a link) that are clearer as explicit Timeline events.
- **Reusable mechanisms preserved**: Non-destructive `ScenarioGraphDelta`, `compile_modifier_stack`, shared component scoping (`resolve_component_scope` separating graph distance, hierarchy, failure domains, layers, and coordinates), shared procedural Noise sources, component state/parameter overrides, Timeline clips/markers with conflict & expiration recomputation, chronological `History` undo/redo, and immutable base snapshot verification.
- **Conditions justifying revisiting in the future**: Only if future large-scale spatial/geo-distributed topologies (e.g., multi-region physical datacenter racks or thousands of nodes with real spatial fields) require continuous regional selection/field painting that explicit graph selection, filters, Blueprints, and Timeline clips cannot ergonomically express.
