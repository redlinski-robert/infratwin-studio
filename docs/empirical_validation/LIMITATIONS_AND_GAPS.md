# Raport ograniczeń i brakujących możliwości (Limitations & Capability Gaps)

Niniejszy dokument jawnie podsumowuje ograniczenia obecnych silników obliczeniowych InfraTwin Studio (`0.3.0-rc.1`) zidentyfikowane w trakcie audytu oraz benchmarku Iteracji 1.

## 1. Ograniczenia silników obliczeniowych (Iteracja 1)

1. **Brak modelu predykcji rzeczywistego czasu odzyskiwania (RTO / MTTR) z pierwszych zasad:**
   - W Ścieżce A (`failure_sim`) parametr `duration_hours` jest wartością wejściową lub fallbackiem `mttr_hours`.
   - W Ścieżce B (`SimulationRuntime`) rozszerzenie `max_sim_time_ms` umożliwia symulowanie osi czasu przekraczających 24h (np. 24h 11m w GitHub 2018), ale sam silnik nie wylicza czasu kopiowania 300 GB danych, czasu odtwarzania binlogów, czasu fizycznego dojazdu do DC ani sekwencji cold-DR.
   - **Zasada:** wszystkie metryki `recovery_time_actual` w Iteracji 1 pozostają jawnie oznaczone jako `UNSUPPORTED`, a nie udawane przez wpisywanie czasu incydentu jako wejście.
2. **Brak sprzężonego trybu DES + automatyczna propagacja oraz autonomicznego automatu elekcji Raft/split-brain:**
   - `SimulationRuntime(mode="discrete_events")` wykonuje jawne reguły `TransitionRule` na osi czasu, ale nie uruchamia jeszcze automatycznie `PropagationEngine` / `DependencyGroupSpec` / `FailoverContract` ani maszyny stanów elekcji konsensusu (Raft/Orchestrator) z asynchroniczną rozbieżnością binlogów po krótkotrwałej partycji WAN (GitHub 2018: `chk-github-post-heal-divergence-unsupported` = `UNSUPPORTED`). Twardy strażnik anty-skryptowy w `loader.py` zabrania obchodzenia tej luki poprzez ręczne skryptowanie stanów downstream w `scenario.yaml`.
3. **Brak propagacji wymiaru `connectivity` oraz rozdzielonych zdolności `read`/`write` w natywnym `PropagationEngine`:**
   - Uwidocznione empirycznie w `facebook-2021-global-outage` (`chk-fb-3dim-state-decoupling` = `MISMATCH`, 1/3) oraz `github-2018-mysql-partition` (`chk-github-downstream-degradation-state` = `PARTIAL_MATCH`, 1/2): `PropagationEngine` poprawnie zachowuje `execution=running`, lecz przy aktywacji wbudowanego `fm.network_partition` nie propaguje jeszcze `connectivity=unreachable` ani rozdzielonych zdolności zapis/odczyt wzdłuż krawędzi `ROUTES_TO`/`REQUIRES`/`WRITES_TO`/`READS_FROM`.
4. **Brak rozróżnienia „fizyczny węzeł primary” vs „usługa logiczna chroniona przez failover” w raportowaniu `affected_component_ids`:**
   - Uwidocznione empirycznie w `cloudflare-2023-2024-dc-power` (`after`, check `chk-cf2024-after-classification` = `PARTIAL_MATCH`, `F1=0.6667`): w `failure_sim` i `SimulationRuntime` węzeł `cf-control-plane` (PDX-04 Node) fizycznie pozbawiony zasilania przez `POWERED_BY` zostaje oznaczony jako niedostępny (zgodnie z fizyką obiektu), podczas gdy konsumenci (`cf-dashboard`, `cf-hidden-dep-builds`) zostają ochronieni przez `FAILOVER_TO -> cf-control-plane-dr`. W przyszłej iteracji warto rozważyć jawny węzeł logicznej fasady usługi (`logical_service`) lub raportowanie skuteczności failoveru na poziomie pary `primary/standby`.
5. **Brak modelu protokołów sieciowych (BGP convergence, DNS TTL cache decay):**
   - Obecne silniki modelują zależności przyczynowe i stany 9-wymiarowe, ale nie symulują pakietowej konwergencji BGP ani globalnego wygasania wpisów TTL w zewnętrznych resolverach.
6. **Brak modelu redystrybucji obciążenia, kolejek i burzy ponowień (Motter–Lai / retry storm):**
   - Blokuje wierną walidację przypadków z backlogu P3 (`aws-2021-us-east-1`, `azure-2024-front-door`).
7. **Brak automatycznego wyprowadzania domen awarii z predykatów OS/agenta oraz modelu limitów parsera:**
   - W promowanych przypadkach P2 (`crowdstrike-2024-falcon-update`, `fastly-2021-cdn-outage`, `google-cloud-2025-service-control`, `cloudflare-2025-bot-management`) silniki natywnie walidują już kaskadę domenową, izolację Linux/non-affected PoP, `AUTHENTICATES_VIA.fail_closed=true` oraz `MANAGED_BY.fail_safe_data_plane=false`, lecz domeny awarii są zadawane jawnie (`failed_domain_ids`), a same mechanizmy wewnętrzne (predykatowy dobór floty po wersji OS/agenta, próg 200 cech parsera, aktywacja błędu kodu) pozostają oznaczone jako `UNSUPPORTED`.
8. **Brak zweryfikowanych danych finansowych w publicznych raportach post-mortem:**
   - Wbudowane stawki kosztowe w `failure_sim.py` (PLN) są heurystykami biznesowymi i nie podlegają walidacji empirycznej bez oficjalnych danych audytowych (`INSUFFICIENT_DATA`).

## 2. Ograniczenia materiałów źródłowych

- Publiczne raporty post-mortem celowo nie publikują pełnej wewnętrznej topologii organizacji (liczby maszyn, schematów VLAN, pełnych list mikroserwisów).
- Wszystkie 11 aktywnych przypadków (5 P0 + 6 promowanych P1/P2) ma status `partial_reconstruction` lub `abstract_reconstruction` (nigdy `complete`), a metryki klasyfikacji jawnie raportują `observation_coverage_pct` oraz flagę `partial_ground_truth`.
