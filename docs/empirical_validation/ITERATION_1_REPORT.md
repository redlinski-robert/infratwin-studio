# Raport wyników walidacji empirycznej (11 przypadków: 5 P0 + 6 P1/P2)

- **Wersja aplikacji / silnika:** `0.3.0-rc.1` (`COMPUTE_ENGINE_VERSION = 0.3.0-rc.1`)
- **Suite Digest (SHA-256):** `3e73e5e9365171dfdbd94cb69329de0bafe0df448655399a199b3401df05a134`
- **Pełne dane surowe (JSON / MD):** [iteration_1_results.json](iteration_1_results.json), [ITERATION_1_BENCHMARK_RAW.md](ITERATION_1_BENCHMARK_RAW.md)
- **Weryfikacja niezmienników wykonania:**
  - `all_source_models_unmutated = True` (SHA-256 wszystkich 12 modeli `architecture*.json` identyczny przed i po uruchomieniu),
  - `all_deterministic = True` (wielokrotne powtórzenia `--verify-determinism` bitowo identyczne),
  - `all_hard_regression_gates_passed = True`,
  - **Zero skryptowanych reguł `transition_rules` i zero modyfikacji silników pod przypadki P1/P2:** wszystkie 6 dodatkowych przypadków z backlogu uruchomiono wyłącznie na obecnym stanie silników InfraTwin (`failure_sim` + `SimulationRuntime(mode="propagation")` z wbudowanymi `MVP_FAILURE_MODES`), a twardy strażnik anty-skryptowy (`loader.py`) odrzuca każdą próbę narzucenia końcowych stanów *downstream*.

---

## 1. Zbiorcze zestawienie statusów (bez arbitralnej punktacji zagregowanej)

W **11 przypadkach referencyjnych** (12 architektur, w tym Before/After dla Cloudflare PDX-04) wykonano **60 sformalizowanych sprawdzeń** w ramach **23 uruchomień silników** (Ścieżka A `failure_sim` oraz Ścieżka B `SimulationRuntime`) oraz **22 scenariuszy analizy wrażliwości + 10 przeglądów 3VL `UnknownDataPolicy`**:

| Status | Liczba sprawdzeń | Interpretacja |
|---|---:|---|
| `MATCH` | **36** | Zgodność natywnych predykcji silnika w granicach jawnej tolerancji / ścisłej równości stanów i kontroli negatywnych. |
| `PARTIAL_MATCH` | **2** | Rzeczywiste rozbieżności częściowe ujawnione bez hakowania silników (`chk-cf2024-after-classification` oraz `chk-github-downstream-degradation-state`). |
| `MISMATCH` | **2** | Uczciwe rozbieżności ujawniające realne ograniczenia modelu i silnika (`chk-fb-3dim-state-decoupling` oraz `chk-cf2022-component-share-check`). |
| `INSUFFICIENT_DATA` | **1** | Brak oficjalnych danych kosztowych (`chk-gitlab-financial-cost-unknown`, `UNKNOWN` nie zamienione na 0). |
| `UNSUPPORTED` | **16** | Aspekty uczciwie poza zakresem silników Iteracji 1 (operacyjne RTO, konwergencja BGP/DNS TTL, autonomiczny Raft split-brain, cache-hit ratio KV, OS-predicate auto-derivation, latent bug trigger, retry herd `us-central1`, 200-feature panic oscillation). |
| `NOT_EVALUATED` | **3** | Programowe blokady metodologiczne: `TAUTOLOGY_EXCLUDED` (GitHub 43s input), `INCOMPATIBLE_SEMANTIC_METRICS` (Cloudflare 2022 `% komponentów` vs `% żądań`), `INCOMPARABLE_FUNCTIONAL_SCOPE` (Cloudflare 2023 vs 2024 czasy odzyskiwania). |

---

## 2. Podsumowanie wyników per przypadek (5 P0 + 6 promowanych P1/P2)

| Przypadek (`case_id`) | Priorytet / Zakres | `MATCH` | `PARTIAL` | `MISMATCH` | `INSUFF` | `UNSUP` | `NOT_EVAL` | Niezmiennicze vs Wrażliwe |
|---|---|---:|---:|---:|---:|---:|---:|---|
| `gitlab-2017-db-outage` | P0 · `partial` | 4 | 0 | 0 | 1 | 1 | 0 | 3 / 1 (`failover`) |
| `github-2018-mysql-partition` | P0 · `abstract` | 3 | 1 | 0 | 0 | 2 | 1 | 2 / 2 (`downstream-degradation`, `failover`) |
| `facebook-2021-global-outage` | P0 · `abstract` | 3 | 0 | 1 | 0 | 2 | 0 | 3 / 1 (`admin-cycle-deadlock`) |
| `cloudflare-2022-bgp-outage` | P0 · `abstract` | 3 | 0 | 1 | 0 | 1 | 1 | 4 / 0 |
| `cloudflare-2023-2024-dc-power` | P0 · `partial` (`before`/`after`) | 5 | 1 | 0 | 0 | 1 | 1 | 4 / 2 (`fail_safe_data_plane`) |
| `aws-2017-s3-outage` | P1 · `partial` | 3 | 0 | 0 | 0 | 1 | 0 | 3 / 0 (kaskada + ukryta zależność Dashboardu + 2 kontrole negatywne) |
| `cloudflare-2025-workers-kv` | P1 · `partial` | 3 | 0 | 0 | 0 | 2 | 0 | 1 / 2 (`fail_safe_data_plane` & migracja z third-party cloud) |
| `crowdstrike-2024-falcon-update` | P2 · `abstract` | 3 | 0 | 0 | 0 | 2 | 0 | 1 / 2 (izolacja Linux + ringi rolloutowe) |
| `fastly-2021-cdn-outage` | P2 · `abstract` | 3 | 0 | 0 | 0 | 2 | 0 | 3 / 0 (drugi benchmark `weighted_blast_radius_pct = 85.0%`) |
| `google-cloud-2025-service-control` | P2 · `partial` | 3 | 0 | 0 | 0 | 1 | 0 | 2 / 1 (izolacja regionalnych polityk canary) |
| `cloudflare-2025-bot-management` | P2 · `partial` | 3 | 0 | 0 | 0 | 1 | 0 | 2 / 1 (`Code Orange: Fail Small` / `fail_safe_data_plane=true`) |

Pozostałe 3 przypadki z backlogu P3 (`aws-2021-us-east-1`, `azure-2024-front-door`, `knight-capital-2012-deployment`) pozostają uczciwie w `backend/case_studies/backlog.yaml` jako `UNSUPPORTED` (wymagają modeli redystrybucji obciążenia Motter–Lai, wolumetrycznego DDoS i ekonomiki handlu giełdowego).

---

## 3. Analiza rozbieżności (Discrepancy Analysis)

### 3.1. Rzeczywista rozbieżność `MISMATCH`: `facebook-2021-global-outage` / `chk-fb-3dim-state-decoupling`
- **Wynik:** `agreement = 0.3333` (`1/3` asercji stanów na `fb-dc-services`).
- Natywny `PropagationEngine` po aktywacji `fm.network_partition` poprawnie zachowuje `execution = running` (1/3), ale nie propaguje jeszcze wymiaru `connectivity = unreachable` ani `availability = unavailable` po `ROUTES_TO`/`REQUIRES`, mimo że organicznie odtwarza pełną kaskadę (`F1=1.0`), cykl deadlocku (Tarjan SCC) i kolejność fal (`0.8333`).

### 3.2. Rzeczywista rozbieżność `MISMATCH`: `cloudflare-2022-bgp-outage` / `chk-cf2022-component-share-check`
- **Wynik:** `Predicted = 21.43%` (3/14 komponentów w modelu kohortowym) vs `Observed = 6.91%` (19/275 DC).
- Dowodzi empirycznie, że nieważony `% komponentów` ulega zniekształceniu przy agregacji kohortowej, podczas gdy `weighted_blast_radius_pct` pozostaje niezmienniczy (`50.0%` w Cloudflare 2022 oraz `85.0%` w Fastly 2021).

### 3.3. Rzeczywista rozbieżność `PARTIAL_MATCH`: `cloudflare-2023-2024-dc-power` / `chk-cf2024-after-classification`
- **Wynik:** `F1 = 0.6667`, `Precision = 0.5000`, `Recall = 1.0000`. Fizyczny węzeł `cf-control-plane` w PDX-04 pada po utracie zasilania, mimo że `FAILOVER_TO -> cf-control-plane-dr` skutecznie chroni zależnych konsumentów i usługę biznesową.

### 3.4. Rzeczywista rozbieżność `PARTIAL_MATCH` i luka `UNSUPPORTED`: `github-2018-mysql-partition`
- `weighted_cascade` odtwarza asymetrię zapis/odczyt (`F1=0.8889`), `FailoverContract` odrzuca niefencowany failover (`MATCH`), `git-storage-fleet` pozostaje nietknięte (`MATCH`), natomiast `PropagationEngine` nie różnicuje jeszcze osobnych capability `read`/`write` (`PARTIAL_MATCH` 1/2), a trwała rozbieżność binlogów po 43s partycji pozostaje uczciwie `UNSUPPORTED`.

### 3.5. Kontrast architektoniczny w nowych przypadkach P1/P2
- **Cloudflare 2023/2024 (`fail_safe_data_plane: true`) vs Cloudflare Bot Management 2025 (`fail_safe_data_plane: false`):** w tej samej rodzinie silników widać wprost, dlaczego utrata zasilania Control Plane w PDX-04 nie naruszyła Edge Data Plane, a wadliwy plik cech z ClickHouse (przekraczający limit 200 cech) położył core proxy `FL`/`FL2` — i jak remediacyjna zmiana *Code Orange: Fail Small* w analizie wrażliwości przywraca izolację.
- **Google Cloud 2025 Service Control (`AUTHENTICATES_VIA.fail_closed: true`):** ujawnił też podczas walidacji cenną własność 3VL w `SimulationRuntime` — bez jawnego `fail_closed: true` silnik zwraca konserwatywne `INDETERMINATE`, a dopiero po zadeklarowaniu udokumentowanego zachowania fail-closed Ścieżka A i Ścieżka B osiągają pełną zgodność (`F1=1.0`).
