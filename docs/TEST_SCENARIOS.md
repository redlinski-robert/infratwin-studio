# Scenariusze testowe InfraTwin Studio

Testy API są pogrupowane według markerów `pytest`. Scenariusze E2E można wykonać w aplikacji uruchomionej przez Compose.

## Uruchamianie testów w Dockerze

Wykonaj polecenia z katalogu repozytorium po przygotowaniu `.env` zgodnie z [README](../README.md#szybki-start). Testy tworzą własną bazę SQLite.

```sh
docker compose build api
docker compose run --rm --no-deps --user root -v "${PWD}:/workspace:ro" -w /workspace/backend api sh -c "pip install -q -r requirements-dev.txt && python -m pytest -q -p no:cacheprovider"
```

Dodaj `-m smoke` do polecenia `pytest`, aby wykonać tylko podstawowe testy. Dostępne są też `contract`, `integration`, `security`, `regression` i `edge_case`.

---

## 1. Smoke Testy (`@pytest.mark.smoke`)

Cel: potwierdzenie w < 5 s, że API startuje, baza została zasilona, a krytyczna ścieżka zapisu i analizy działa.

| ID | Scenariusz | Plik / test | Kryterium akceptacji |
|---|---|---|---|
| **SMK-01** | Liveness & Readiness (`GET /health/live`, `/health/ready`) | `tests/test_smoke.py::test_smoke_health_endpoints` | HTTP 200, `status: "ok"`, `postgresql: "ready"` |
| **SMK-02** | Zasilenie rejestrów i baz na starcie | `tests/test_smoke.py::test_smoke_registries_and_databases_seeded` | ≥ 110 typów komponentów, ≥ 18 typów relacji, ≥ 20 CVE, ≥ 80 błędów konfig., ≥ 7 szablonów |
| **SMK-03** | Podstawowy cykl Projekt → Środowisko → Wariant → Zapis → Analiza | `tests/test_smoke.py::test_smoke_minimal_project_lifecycle_and_analysis` | Zapis rewizji `1`, poprawna suma OPEX w `/analysis` |
| **SMK-04** | Lokalny Asystent AI i resolver manuali | `tests/test_smoke.py::test_smoke_local_ai_architect_and_manual_resolver` | `/ai/assist` dodaje komponent, `/ai/resolve-manual` zwraca poprawny `https://` |
| **SMK-05** | Walidacja wszystkich wbudowanych szablonów | `tests/test_api.py::test_templates_and_reference_model` | Każdy szablon z `/templates` przechodzi `/analysis` z HTTP 200 |

---

## 2. Testy kontraktowe (`@pytest.mark.contract`)

Cel: ochrona kontraktów REST/OpenAPI oraz spójności JSON Schema komponentów i relacji.

| ID | Scenariusz | Plik / test | Kryterium akceptacji |
|---|---|---|---|
| **CTR-01** | Kompletność ścieżek OpenAPI (`/openapi.json`) | `tests/test_contract_and_edge.py::test_contract_openapi_and_cost_models_metadata` | Wszystkie kluczowe endpointy v1 obecne w kontrakcie |
| **CTR-02** | Dopasowanie schematów pól do kategorii komponentów | `tests/test_api.py::test_component_schemas_tailored_to_category` | `Business` bez `patch_level`, `tls_enabled` i `waf_protected`. `inherit_category_cves` wyłącznie w `Basic`. `Database` i `Compute` bez `waf_protected`. |
| **CTR-03** | Poprawność `additionalProperties: false` i `doc_url` dla 100% typów | `tests/test_contract_and_edge.py::test_contract_every_component_has_valid_schema_and_manual_url` | Każdy typ ma `type: object`, `additionalProperties: false` i link `https://` |
| **CTR-04** | Rejestracja własnego typu komponentu (JSON Schema) | `tests/test_api.py::test_custom_and_validation` | Poprawny schemat tworzy typ (201), błędny zwraca 422 |
| **CTR-05** | Walidacja i trwałość `custom_ports` oraz uchwytów krawędzi | `tests/test_api.py::test_custom_ports_and_edge_handles_persist` | Zapis poprawnych portów i uchwytów. HTTP 422 dla nieprawidłowego typu portu. |

---

## 3. Testy integracyjne (`@pytest.mark.integration`)

Cel: weryfikacja pełnych przepływów między modułami (PostgreSQL, Outbox, Analiza, Diff, IaC, Discovery, Biznes, AI).

| ID | Scenariusz | Plik / test | Kryterium akceptacji |
|---|---|---|---|
| **INT-01** | Hierarchia, snapshoty, klonowanie, usuwanie i Outbox | `tests/test_api.py::test_snapshot_clone_delete` | Klon kopiuje model, snapshot przechowuje zamrożony stan, usunięcie czyści kaskadowo i wpisuje zdarzenie Outbox |
| **INT-02** | Analiza pojemności, wzrostu danych 6/12m, SPOF i portów | `tests/test_api.py::test_resource_growth_spof_and_port_analysis` | Wykrywanie `OVERALLOCATION`, `STORAGE_EXHAUSTION_SOON`, `SPOF_CANDIDATE`, `MISSING_BACKUP` |
| **INT-03** | Roundtrip YAML, Diff wariantów i Blast Radius | `tests/test_api.py::test_yaml_roundtrip_and_diff_and_impact` | Eksport→Import YAML bez strat, dokładne delty kosztów/CPU, poprawne ścieżki wpływu |
| **INT-04** | Porównanie wariantów między środowiskami oraz całych środowisk (`DEV ↔ PROD`) | `tests/test_api.py::test_cross_environment_and_whole_environment_diff` | Parowanie węzłów o różnych UUID po nazwie, agregacja kosztów/zasobów i wykrycie wariantów obecnych tylko w jednym środowisku |
| **INT-05** | Import/Eksport IaC (Docker Compose, Kubernetes, Terraform) | `tests/test_api.py::test_iac_import_and_export_roundtrip` | Parsowanie sieci/wolumenów/zmiennych środowiskowych i generowanie spójnego kodu |
| **INT-06** | Nieinwazyjna synchronizacja Discovery (Ansible / RabbitMQ API) | `tests/test_api.py::test_discovery_ansible_and_rabbitmq_non_destructive_diff` | Wykrywanie brakujących pól i konfliktów bez nadpisywania istniejących danych |
| **INT-07** | Wpływ procesów biznesowych na koszty (Showback), wzrost danych 12m i obciążenie hostów | `tests/test_api.py::test_business_processes_catalog_and_impact_on_it_and_costs` | Alokacja kosztów IT na procesy, propagacja `tx/h × avg_record_kb` na przyrost baz, wykrywanie luk SLA/RTO/RPO/obciążenia |
| **INT-08** | Asystent AI – dodawanie, edycja, hardening, usuwanie i tworzenie Obiektów logicznych | `tests/test_api.py::test_ai_assistant_add_edit_hardening_and_delete`, `test_ai_assistant_logical_objects_creation` | Spójny graf po operacjach AI, tworzenie vhost/exchange/queue/DLQ w `logical_blueprint` |
| **INT-09** | Baza błędów konfiguracyjnych (CRUD + propagacja do komponentów i skanera) | `tests/test_api.py::test_misconfigurations_database_crud_and_model_integration` | Własny błąd z `/misconfigurations` widoczny w `/registry/misconfigs/{type}` i aktywny w skanerze oraz ataku |

---

## 4. Testy bezpieczeństwa i symulacji ryzyka (`@pytest.mark.security`)

Cel: poprawność wykrywania podatności, wpływu konfiguracji i zabezpieczeń relacji na symulacje oraz higiena sekretów.

| ID | Scenariusz | Plik / test | Kryterium akceptacji |
|---|---|---|---|
| **SEC-01** | Baza CVE, dopasowanie do wersji, EOL i ręczny CRUD | `tests/test_api.py::test_vulnerabilities_db_match_and_manual_crud`, `test_version_catalog_requirements_and_version_specific_cves` | Starsza/EOL wersja generuje wyższe ryzyko i więcej CVE niż aktualna |
| **SEC-02** | Dziedziczenie CVE dla klocków `Basic` | `tests/test_api.py::test_expanded_catalog_and_basic_blocks_cve_inheritance` | `inherit_category_cves=True` pobiera podatności klasy, `False` zachowuje czysty klocek |
| **SEC-03** | Wpływ błędów konfiguracyjnych (`RMQ_GUEST_DEFAULT` itd.) na atak | `tests/test_api.py::test_documented_misconfigs_catalog_and_attack_impact` | Aktywny błąd krytyczny przełamuje nawet zaktualizowany komponent |
| **SEC-04** | Wpływ parametrów i funkcji relacji (`mTLS`, `JWT`, `Circuit Breaker`, `soft`) | `tests/test_api.py::test_relationship_parameters_and_functions_affect_simulations` | `mTLS`/Zero-Trust redukują ruch boczny; `Circuit Breaker`/`soft` zamienia awarię kaskadową w degradację |
| **SEC-05** | 4 modele wyceny strat i spójność księgi kosztów (`cost_ledger`) | `tests/test_security_and_regression.py::test_security_all_four_cost_models_ledger_invariant` | `conservative_direct ≤ ponemon_ibm ≤ worst_case_stress` oraz `running_total == total_expected_loss` |
| **SEC-06** | Brak wycieku klucza API AI do odpowiedzi / modelu | `tests/test_security_and_regression.py::test_security_ai_api_key_never_persisted_in_model_output` | Przekazany `api_key` nie pojawia się w odpowiedzi ani zapisanym modelu |

---

## 5. Testy regresyjne (`@pytest.mark.regression`)

Cel: automatyczne pilnowanie, aby wcześniej naprawione problemy nigdy nie wróciły.

| ID | Scenariusz | Plik / test | Chroniony obszar |
|---|---|---|---|
| **REG-01** | Brak prywatnych odniesień w szablonach publicznych | `tests/test_security_and_regression.py::test_regression_no_private_project_leaks_in_templates_or_registry` | Higiena katalogu szablonów |
| **REG-02** | Wszystkie 93+ błędy w bazie mają poprawne `doc_url` i wagę `exploit_bonus` | `tests/test_security_and_regression.py::test_regression_all_misconfigs_in_db_have_valid_doc_urls` | Katalog manuali błędów |
| **REG-03** | Atomowość zapisu i kontrola optymistyczna rewizji (`409 Conflict`) | `tests/test_api.py::test_invalid_and_atomic`, `test_registry_and_model` | Brak częściowego zapisu błędnego modelu |
| **REG-04** | Resolver manuali AI zwraca alternatywny URL, gdy obecny nie działa | `tests/test_api.py::test_component_and_misconfig_manuals_and_ai_resolve` | Fallback uszkodzonych linków dokumentacji |

---

## 6. Testy negatywne i brzegowe (`@pytest.mark.edge_case`)

Cel: bezpieczna obsługa pustych danych, przekroczonych limitów i błędnych identyfikatorów.

| ID | Scenariusz | Plik / test | Oczekiwane zachowanie |
|---|---|---|---|
| **EDG-01** | Przekroczenie limitów (`manual_url > 1000`, `custom_ports > 16`, nieznane pole w `Business`) | `tests/test_contract_and_edge.py::test_edge_case_property_limits_and_invalid_internals` | HTTP 422 bez modyfikacji bazy |
| **EDG-02** | Brakujące encje (404) i porównanie pustych środowisk (0 wariantów) | `tests/test_contract_and_edge.py::test_edge_case_missing_resources_404_and_empty_env_diff` | Czyste 404 oraz Diff z zerowymi deltami |
| **EDG-03** | Duplikaty nazw projektów/środowisk, duplikaty krawędzi, self-loop, cykle `HOSTED_ON` | `tests/test_contract_and_edge.py::test_edge_case_duplicate_project_and_environment_names_409`, `test_api.py::test_cycle_and_host_type`, `test_duplicate_edges_and_names` | HTTP 409 / 422 z czytelnym komunikatem |
| **EDG-04** | Pusty model (0 komponentów) i zmiana nazwy encji | `tests/test_api.py::test_rename_and_empty_model` | Zapis i analiza pustego modelu kończą się HTTP 200 |

---

## 7. Scenariusze testów E2E UI (przeglądarka / Playwright)

Gotowa lista krytycznych ścieżek użytkownika do automatyzacji w Playwright lub ręcznego odbioru wydania na `http://localhost:8080`:

1. **E2E-01 – Ekran startowy i szybkie środowiska:**
   - Sprawdź, że selektor `Nowa relacja` jest wyszarzony (`disabled`), dopóki żaden model nie jest otwarty.
   - Kliknij **Pusty DEV** → weryfikacja utworzenia projektu, środowiska `DEV` i wariantu `Baseline` oraz odblokowania płótna.
2. **E2E-02 – Edycja grafu, gniazda i diagnostyka połączeń:**
   - Dodaj `core_switch` i `physical_server`, rozwiń **Gniazda / Porty**, dodaj dodatkowy port `WY` na switchu → weryfikacja nowego uchwytu na węźle.
   - Spróbuj połączyć `WY → WY` lub skierować `HOSTED_ON` do `consumer`. Sprawdź komunikat o błędzie i użyj przycisku szybkiej naprawy. Krawędź powinna się utworzyć.
   - Sprawdź widoczność węzłów na minimapie oraz przełącznik **Minimapa: WŁ / WYŁ**.
3. **E2E-03 – Właściwości dopasowane do kategorii i dymki `?`:**
   - Dodaj proces biznesowy (`bp_ecommerce_sales`) → potwierdź brak pola *Poziom aktualizacji (łatek)* i brak panelu *Konfiguracja zaawansowana*.
   - W sekcji **Model i analizy** otwórz **Analizę modelu**. Kliknij `?` przy samym dole okna. Sprawdź, że dymek otwiera się w całości w górę, można go przeciągnąć za nagłówek i przypiąć (`Pin`), a kliknięcie linku ustawień przenosi prosto do pola w inspektorze.
4. **E2E-04 – Baza podatności i Baza błędów konfiguracyjnych:**
   - Przejdź do **Baza błędów konfig.**, przefiltruj `rabbitmq`, dodaj własny błąd, edytuj link manuala (ręcznie / **Znajdź z AI**), kliknij **Włącz w modelu** → zweryfikuj obecność błędu na komponencie oraz w **Symulacji ataków**.
5. **E2E-05 – Porównywarka wariantów i całych środowisk (`DEV ↔ PROD`):**
   - Utwórz w jednym projekcie `DEV` i `PROD` z różnymi zasobami → otwórz **Porównaj** → sprawdź tryb **Warianty między środowiskami** oraz tryb **Całe środowiska (`DEV ↔ PROD`)** (zbiorcze delty OPEX/CPU/RAM + rozwijane karty wariantów).
6. **E2E-06 – Pływający Asystent AI i Obiekty logiczne:**
   - Otwórz **Asystent AI** w prawym dolnym rogu, sprawdź automatyczną zmianę podpowiedzi po przełączeniu zakładek oraz utworzenie `exchange + queue + DLQ` poleceniem tekstowym w zakładce **Obiekty logiczne** komponentu RabbitMQ.
7. **E2E-07 – Import i wyszukiwanie zasobów w Inwentarzu (AC-01, część AC-04 i AC-30)**
   - W modelu testowym dodaj komponent Proxmox VE i komponent odniesienia dla Ansible. Zostaw Asystenta AI zamkniętego.
   - W **Inwentarzu** wybierz klaster jako zakres. Otwórz **Importuj zasoby**, podaj adres testowego Proxmox i token do odczytu. Podgląd powinien pokazać dwa hosty, dwie VM i jeden LXC z odczytu kontrolnego.
   - Zastosuj zasoby, zapisz model i powtórz odczyt w tym samym zakresie. Oczekuj pięciu pozycji bez zmian oraz braku propozycji dodania. Użyj filtra Proxmox VE i wyszukaj VM. Kliknięcie jej nazwy powinno otworzyć szczegóły w zakładce **Architektura**.
   - Wróć do Inwentarza i wybierz zakres Ansible. Importuj inwentarz z dwoma hostami. Sprawdź, czy tabela pokazuje oba hosty, ich adresy i źródło Ansible.

   Przejście wykonano w przeglądarce na odizolowanej instancji SQLite z kontrolowaną odpowiedzią API Proxmox i wklejonym eksportem Ansible. Weryfikacja obejmowała podgląd, zapis rewizji, reimport, wyszukiwanie i nawigację. Testy `tests/test_discovery_inventory.py` obejmują również eksport Proxmox z pliku, konflikt nazwy i migrację VM. Badanie zadaniowe z administratorami i pomiar czasu pozostają do wykonania w AC-34.

8. **E2E-08 – Import topologii RabbitMQ (AC-02 i część AC-03/04)**
   - W **Inwentarzu** wybierz broker RabbitMQ. Zaimportuj z kontrolowanego API definicje dwóch vhostów z kolejką o tej samej nazwie i odrębnym routingiem. Zatwierdź podgląd i zapisz model.
   - Kliknij w inwentarzu jedną z kolejek i sprawdź jej vhost oraz parametry w topologii. Ponów import tych samych definicji z pliku i sprawdź brak zmian.

   Test przeglądarkowy z dwoma vhostami potwierdził nawigację do kolejki i zgodność odczytu z API i z pliku. Testy backendu dodatkowo sprawdzają wiele kluczy routingu, DLX, częściowy odczyt i eksport.

9. **E2E-09 – Historia odczytów Proxmox i różnica RAM (AC-05/06)**
   - Zapisz model z klastrem Proxmox, hostem i dwiema powiązanymi VM. W **Inwentarzu** wybierz zakres klastra i otwórz **Odczyty Proxmox**.
   - Zapisz z API odczyt zgodny z modelem, a następnie odczyt z RAM VM zmienionym z 4 do 8 GiB. Sprawdź wartości **Planowane** i **Odczytane**, źródło oraz bieżącą rewizję. Wcześniejszy odczyt nadal pokazuje zgodne wartości.
   - Zapisz częściowy plik bez drugiej VM. Oczekuj statusu **Częściowy** i wpisu **Brak odczytu**. Zasób powinien pozostać w tabeli Inwentarza.
   - Powtórz odczyt na endpointcie zwracającym HTTP 503. Oczekuj statusu **Nieudany** oraz przycisku powrotu do zapisanego odczytu z danymi.

   Test przeglądarkowy wykonano na kontrolowanym API i wklejonym pliku. Test `test_proxmox_observations_keep_desired_revision_and_history` weryfikuje również izolację zakresów, zapis zmiany po ponownym odczycie, historię po zapisaniu nowej rewizji modelu i przechowywanie danych bez poświadczeń.

10. **E2E-10 – Ręczne powiązanie istniejącej VM z Proxmox (AC-04)**
    - Zapisz model z istniejącą VM, jej własną konfiguracją i relacją do usługi. Dodaj VM o tej samej nazwie w drugim klastrze. W **Inwentarzu** wskaż pierwszy klaster i otwórz podgląd importu z testowego API.
    - Sprawdź, że możliwy duplikat wymaga decyzji także po zaznaczeniu propozycji zbiorczo. Użyj **Powiąż z istniejącym zasobem**. Lista zawiera właściwą VM, a podgląd pokazuje RAM 4 GB w projekcie i 8 GB w odczycie.
    - Zastosuj powiązanie, zapisz model i ponów import. Porównaj liczbę zasobów, ręczne ustawienia i relację. VM powinna zostać rozpoznana przez ID źródła, a różnica RAM pozostać osobną decyzją w podglądzie.

    Test w przeglądarce na odizolowanym PostgreSQL potwierdził zapis rewizji 2, tę samą liczbę zasobów i różnicę 4 względem 8 GiB przy ponownym imporcie. Odczyt zapisanego modelu potwierdził też ID, nazwę, nadrzędny host, własny opis, układ i relację VM. Test API `test_proxmox_explicit_link_keeps_existing_guest_and_observed_history` dodatkowo obejmuje LXC, błędny typ i zakres, powtórzony identyfikator, nieaktualny podgląd oraz porównanie wcześniejszej obserwacji po zapisie powiązania.

11. **E2E-11 – Kolejność źródeł i zatwierdzenie aktualizacji manuali**
    - W **Bazie manuali** otwórz ustawienia źródeł. Ustaw Google przed DuckDuckGo wyborem pozycji, zapisz i otwórz ustawienia ponownie. Sprawdź kolejność oraz zmianę kolejności przez przeciąganie.
    - Dla dwóch manuali z dostępną dokumentacją produktu uruchom **Aktualizuj przez AI**. Sprawdź proponowany adres dokumentacji i kolejność linków uzupełniających.
    - Zaznacz wszystkie propozycje i odznacz jedną. Kliknij **Zatwierdź wybrane**. Porównaj zapisane adresy obu manuali z podglądem i stanem przed aktualizacją.

    Test w przeglądarce i odczyt z odizolowanego PostgreSQL potwierdziły zapis wyłącznie zaznaczonego linku. Test API obejmuje też odmowę zatwierdzenia nieaktualnego podglądu przed zmianą któregokolwiek wpisu.

12. **E2E-12 – Topologia kolejki i przejście do wskazanego pola (część AC-09)**
    - W wariancie A zapisz host z zagnieżdżonym brokerem RabbitMQ, vhostem i dwiema kolejkami. Jednej nadaj typ `classic` i pozostaw pole DLX puste. W wariancie B zapisz niezależny zasób.
    - Kliknij nazwę kolejki `classic` w Inwentarzu. Oczekuj topologii brokera z kolejką zaznaczoną w inspektorze. Zamknij topologię, otwórz **Analizę modelu** i wybierz **Ustaw DLX** przy ostrzeżeniu kolejki.
    - Sprawdź zaznaczoną kolejkę, wyróżnienie pola **Dead-Letter Exchange (DLX)** i aktywny kursor w tym polu. Sprawdź kontekst projektu i wariantu, a po przełączeniu na B sprawdź jego Inwentarz.

    Test w przeglądarce na odizolowanym PostgreSQL potwierdził to przejście, zachowanie kontekstu i niezależność wariantu B.

13. **E2E-13 – Wznowienie synchronizacji grafu i ponowne zdarzenia (AC-07)**
    - Na odizolowanym PostgreSQL i Neo4j zsynchronizuj rewizję 1. Zatrzymaj worker i zapisz rewizje 2 i 3. W rewizji 3 usuń zasób z pierwszej wersji.
    - Sprawdź komunikat o oczekiwaniu na synchronizację i analizę wpływu opartą na zapisanym modelu. Dodaj do testowej kolejki stare i powtórzone zdarzenia. Wznów worker. Po opróżnieniu kolejki dodaj spóźnione zdarzenie rewizji 1.
    - Sprawdź, że graf wskazuje rewizję 3 z aktualnym zestawem zasobów. Oczekuj pustej kolejki, jednej kopii każdego zasobu i braku usuniętego zasobu. Sprawdź niezależną rewizję drugiego wariantu.
    - Po zsynchronizowaniu kolejnej rewizji odłącz testowy Neo4j od sieci na czas zapisu. Sprawdź HTTP 503 dla odczytu grafu i odpowiedź analizy wpływu z PostgreSQL. Po przywróceniu połączenia graf powinien wskazać ostatni zapis, a analiza wpływu ponownie korzystać z Neo4j.

    Wykonano zatrzymanie workera, wznowienie i cztery odtworzone zdarzenia. Graf osiągnął rewizję 3, drugi wariant pozostał w rewizji 1, a kolejka została opróżniona. Potwierdzono też zapis rewizji 5 bez dostępu do Neo4j i jej projekcję po powrocie połączenia.
