# Eksperymentalny widok 3D warstw infrastruktury (Exploded Layer View)

- **Pochodzenie:** pierwotny branch eksperymentalny `experiment/3d-layer-view`, scalony do `main` w PR `#12` (`2f1ab7c`)
- **Punkt bazowy eksperymentu (`main`):** `f2e68fca98435c931619e141a12501160c214266` (`merge(frontend): merge refactor/unify-layer-colors into main`)
- **Status:** Funkcja eksperymentalna w `main` (wyłączalna flagą `visualization.experimental_3d_layer_view` w Ustawieniach)
- **Zgodność architektoniczna:** **ADR-007** (*One Infrastructure Model, Multiple Visual Representations* — 4 warstwy odpowiedzialności i 16 niezmienników niezależności widoku)

---

## 1. Architektura rozwiązania

Eksperymentalny widok 3D jest w pełni zintegrowaną warstwą prezentacyjną w istniejącym obszarze roboczym InfraTwin Studio (`GraphCanvas`), korzystającą z tego samego modelu domenowego (`InfraModel`), tego samego stanu obszaru roboczego (`workspaceStore`), tego samego systemu warstw (`layerCatalog` + warstwy niestandardowe z API), tych samych silników widoczności (`visibilityEngine`, `crossLayerEdges`), nakładek (`overlayEngine`), zakresów (`focusScope`), semantic zoom oraz paneli (`ProjectExplorer`, `PropertiesPanel`, `LayerPanel`, `SettingsModal`, `SavedViews`).

### Rozdzielenie odpowiedzialności

| Warstwa odpowiedzialności | Źródło prawdy w InfraTwin Studio | Zachowanie w trybie 3D |
|---|---|---|
| **Model domenowy** | `workspaceStore.domain.model` (`InfraModel`: komponenty, relacje, `id`, właściwości) | Tylko odczyt (`readonly`); operacje 3D nigdy nie modyfikują domeny, nie ustawiają `domain.dirty` i nie czyszczą `simulationCache`. |
| **Stan workspace i widoczność** | `workspaceStore.view` (`activeLayers`, `layerModes`, `layerOpacities`, `edgeMode`, `activeOverlay`, `focusScope`, `selectedIds`) | Współdzielony z 2D; zaznaczenie i filtry synchronizują się natychmiast w obie strony. |
| **Definicje warstw i przynależność** | `layerCatalog.ts` (11 warstw wbudowanych) + `api.listLayers(projectId)` (warstwy niestandardowe) | Ten sam komponent może występować na wielu płaszczyznach z zachowaniem oryginalnego `component.id`. |
| **Nakładki analityczne** | `overlayEngine.ts` + istniejące wyniki (`analysisReport`, `simulationResults`, `vulnerabilities`, `threats`, `misconfigurations`) | Adapter `overlay3dAdapter.ts` odczytuje wyłącznie gotowe wyniki; nigdy nie uruchamia symulacji ani nie generuje fikcyjnych danych. |
| **Projekcja 3D** | `features/layer3d/projection3d.ts` (`projectGraphTo3D`, `computeLayerElevations`, `SpatialPickIndex3D`) | Czysta, memoizowana transformacja `2D (x, y) → 3D (X, Y_layer, Z)` z deterministycznym wyborem końców krawędzi i twardymi limitami bezpieczeństwa. |
| **Stan prezentacji 3D i kamery** | `workspaceStore.view.layer3d` (`renderMode`, `viewMode`, `explodeFactor`, `layerOrder`, `layerSpacingOverrides`, `layerColorOverrides`, `camera`, `cameraByContext`) | Przechowywany wyłącznie w stanie widoku / `SavedViewConfig`, nigdy w `InfraModel`. |
| **Renderer GPU** | `features/layer3d/webglEngine3d.ts` (natywny WebGL 2.0 + nakładka Canvas 2D HUD) | Ładowany leniwie (`React.lazy`) wyłącznie po przełączeniu na 3D; bezpieczny fallback do 2D przy braku WebGL2 lub `webglcontextlost`. |

---

## 2. Przepływ danych do renderera 3D

```mermaid
flowchart LR
  subgraph Domain["Model domenowy (readonly)"]
    IM["InfraModel - components i relationships"]
    AN["Istniejące wyniki analiz i symulacji"]
    CL["Warstwy wbudowane i Custom Layers API"]
  end

  subgraph State["workspaceStore (stan współdzielony 2D i 3D)"]
    VS["Widoczność, Scope, Filtry, activeOverlay, selectedIds"]
    L3["view.layer3d - tryb, explodeFactor, kolejność, kamera"]
  end

  subgraph Projection["Warstwa projekcji 3D (pure TS, memoized)"]
    OA["overlay3dAdapter.ts - 11 nakładek i dostępność"]
    P3["projection3d.ts - projectGraphTo3D i SpatialPickIndex3D"]
    EL["computeLayerElevations - O(L) bez przebudowy sceny"]
  end

  subgraph Renderer["Lazy-loaded WebGL2 Viewport (0 B w 2D)"]
    WG["webglEngine3d.ts - 4 programy GLSL ES 3.00"]
    HUD["Canvas 2D HUD - etykiety warstw i LOD"]
    UI["Layer3DControlPanel i LayerPanel 3D"]
  end

  IM --> P3
  CL --> P3
  AN --> OA
  VS --> OA
  VS --> P3
  OA --> P3
  L3 --> P3
  L3 --> EL
  P3 --> WG
  EL -->|"uLayerY[32] uniform O(L)"| WG
  P3 --> HUD
  WG -->|"picking -> componentId"| VS
  UI -->|"mutatory prezentacji"| L3
  UI -->|"współdzielona widoczność i overlay"| VS
```

Kluczowe optymalizacje ścieżek szybkich (*fast paths*):
1. **Zmiana `Explode Factor` / odstępów / przezroczystości warstw:** aktualizuje wyłącznie tablice uniformów `uLayerY[32]` oraz `uLayerOpacity[32]` w GPU (`O(L)`), bez ponownego uruchamiania projekcji grafu ani przesyłania buforów wierzchołków.
2. **Zmiana zaznaczenia / najechania myszą (`hover`):** aktualizuje wyłącznie atrybuty stanu dla zmienionych instancji poprzez `gl.bufferSubData` (`O(k)`), podświetlając jednocześnie wszystkie wielowarstwowe reprezentacje wybranego `componentId`.
3. **Krótka ścieżka w `GraphCanvas`:** podczas aktywnego trybu 3D (`renderMode === '3d'`) kosztowne obliczenia DOM/ReactFlow (`nodeDataById`, `flowNodes`, `portsByNode`, `flowEdges`) są pomijane (`[]`), eliminując narzut renderera 2D przy interakcjach 3D.

---

## 3. Wybór technologii renderowania i bilans zależności

### Przeanalizowane opcje

| Technologia | Kompatybilność z React 18.3.1 / TS 5.7 | Dodatkowy narzut bundle (gzip) | Ryzyko supply chain / utrzymania | Decyzja |
|---|---|---:|---|---|
| `three` + `@react-three/fiber` (`v8`) + `@react-three/drei` | Wymaga przypięcia do `R3F v8` (ponieważ `v9` wymaga React 19) | ~200–350 KiB | Średnie (wiele zależności przechodnich) | Odrzucono w etapie eksperymentu |
| **Natywny WebGL 2.0 + Canvas 2D HUD (TypeScript)** | 100% natywna (0 nowych pakietów npm) | **34.48 kB** (`32.77 kB` JS + `1.71 kB` CSS) | **Zerowe** (brak nowych zależności) | **Wybrano** |

**Liczba dodanych zależności produkcyjnych i deweloperskich:** `0` (`frontend/package.json` oraz `frontend/package-lock.json` pozostały bez zmian).

Rozwiązanie natywne pozwoliło uzyskać:
- stałe **4 draw calls** niezależnie od skali grafu (płaszczyzny warstw, instancjonowane węzły `drawElementsInstanced`, krzywe Beziera relacji obliczane na GPU, pionowe łączniki wielowarstwowe);
- ścisłą kontrolę nad cyklami życia buforów VAO/VBO/programów (`dispose()`) i zdarzeniami `webglcontextlost`/`webglcontextrestored`;
- brak narzutu w trybie 2D (`0 B` ładowane przy starcie aplikacji — zweryfikowano w `dist/index.html` i w sieciowym śladzie Chromium).

---

## 4. Inwentarz nowych i zmodyfikowanych plików

### Nowe moduły (`frontend/src/features/layer3d/` i style)
- `frontend/src/features/layer3d/types3d.ts` — typy prezentacyjne, konfiguracja kamery, granice bezpieczeństwa (`MAX_LAYERS=32`, `MAX_INSTANCES=100_000`, `MAX_EDGES=250_000`).
- `frontend/src/features/layer3d/math3d.ts` — algebra macierzowa 4x4 (perspektywa, ortografia, `lookAt`), frustum culling (Gribb-Hartmann), przecięcia promień–AABB/płaszczyzna, presety kamery (`isometric`, `top`, `front`, `side`, `free`), sanitacja współrzędnych (`NaN`/`Infinity`) i etykiet.
- `frontend/src/features/layer3d/overlay3dAdapter.ts` — integracja 11 nakładek analitycznych (w tym `analysis_data_growth` zasilanej wyłącznie z `analysisReport.storage_growth_12m`) z oznaczaniem niedostępnych analiz bez fabrykowania danych.
- `frontend/src/features/layer3d/projection3d.ts` — deterministyczna projekcja grafu na płaszczyzny `X/Y/Z`, obsługa trybów `stacked`, `exploded`, `isolated` (z opcjonalnymi kotwicami zewnętrznymi) i `flattened` (wizualne scalenie nakładających się instancji wielowarstwowych), deterministyczny wybór końców relacji bez iloczynu kartezjańskiego, indeks przestrzenny `SpatialPickIndex3D`.
- `frontend/src/features/layer3d/webglEngine3d.ts` — silnik WebGL 2.0 (4 shadery GLSL ES 3.00), warstwa Canvas 2D HUD z budżetem etykiet zależnym od semantic zoom i frustum culling, zwalnianie zasobów GPU.
- `frontend/src/features/layer3d/Layer3DControlPanel.tsx` — kompaktowy panel sterowania 3D (tryb widoku, suwak Explode Factor 0–100%, izolacja warstwy, filtry krawędzi i typów relacji, presety/projekcja kamery, aktywna nakładka).
- `frontend/src/features/layer3d/Layer3DViewport.tsx` — leniwie ładowany komponent widoku 3D (orbita, pan, zoom, skróty klawiszowe, picking, tooltipy, zapis kamery per kontekst, fallback przy braku WebGL2, synchronizacja motywu ciemnego/jasnego).
- `frontend/src/features/layer3d/demoModel.ts` — opcjonalny deterministyczny zestaw demonstracyjny (20 komponentów, 26 relacji, komponenty wielowarstwowe, warstwa niestandardowa PCI; nie jest automatycznie seedowany).
- `frontend/src/features/layer3d/benchmarkGenerator.ts` — deterministyczny generator grafów testowych (PRNG Mulberry32) dla 100–50 000 komponentów.
- `frontend/src/styles/layer3d.css` — 100% tokenizowany CSS (zero zahardkodowanych kolorów hex/rgb/rgba).

### Zmodyfikowane pliki istniejące
- `frontend/src/state/workspaceStore.ts` — dodanie izolowanej gałęzi stanu prezentacyjnego `view.layer3d` oraz czystych mutatorów (bez modyfikacji `domain` i `simulationCache`).
- `frontend/src/components/GraphCanvas.tsx` — przełącznik `2D | 3D` w pasku narzędzi, leniwe ładowanie `LazyLayer3DViewport`, pobieranie warstw niestandardowych, bezpieczny powrót do 2D z komunikatem przy błędzie WebGL, pomijanie obliczeń 2D w trybie 3D.
- `frontend/src/components/LayerPanel.tsx` — zachowanie w 2D w 100% bez zmian; w trybie 3D rozszerzone sterowanie warstwami (warstwy niestandardowe, kolejność `↑/↓`, zaznaczenie warstwy, przezroczystość, indywidualny odstęp pionowy, nadpisanie koloru, przełączniki siatki i obramowania, izolacja warstwy, dopasowanie kamery do warstwy).
- `frontend/src/components/SettingsModal.tsx` — przełącznik `visualization.experimental_3d_layer_view` umożliwiający wyłączenie funkcji eksperymentalnej.
- `frontend/src/utils/viewConfig.ts` — opcjonalna serializacja konfiguracji 3D i kamery w zapisanych widokach (`SavedViewConfig`, pomijana w trybie 2D dla wstecznej kompatybilności).
- `frontend/src/i18n/index.ts` — pełna parytetowa obsługa kluczy `layer3d.*` (PL i EN).
- `frontend/src/styles/workspaceDocks.css` — tokenizowane style przełącznika `2D | 3D`.
- `frontend/src/App.tsx` — przekazanie sygnału `fitViewRequestNonce` z paska kontekstu do `GraphCanvas`.

### Testy i skrypty benchmarkowe
- `frontend/tests/unit/layer3dProjection.test.ts` (14 testów jednostkowych)
- `frontend/tests/views/layer3dView.test.tsx` (9 testów integracyjnych, UX i regresyjnych)
- `backend/tests/test_settings_3d_flag.py` (test rejestracji i walidacji flagi `visualization.experimental_3d_layer_view`)
- `tests/e2e/specs/layer3d.spec.ts` (scenariusz Playwright E2E)
- `frontend/scripts/run-layer3d-benchmarks.ts` (powtarzalny benchmark CPU/projekcji 100–50 000 komponentów)
- `frontend/scripts/run-browser-benchmarks.mjs` (benchmark w rzeczywistym Chrome WebGL2 + zrzuty ekranu)

---

## 5. Weryfikacja i wyniki testów

Wszystkie sprawdzenia wykonano na eksperymentalnym worktree po finalnych poprawkach:

- **TypeScript (`tsc --noEmit`):** 0 błędów (`exit code 0`).
- **Vitest (`vitest run`):** **30 plików testowych / 149 testów zaliczonych (100% pass, 0 regresji)**, w tym 126 istniejących testów regresyjnych (m.in. `viewLayersAndEdges`, `builtinOverlays`, `layerColorConsistency`, `uiModernizationTracks`, `uiRedesignReviewFixes`, `semanticZoom`, `timelineAndSavedViews`) oraz 23 testy 3D / UX / tokenizacji.
- **Playwright E2E (`tests/e2e/specs/layer3d.spec.ts`):** zgodny z konwencją `tests/e2e/specs/workspace.spec.ts`; pełny flow w przeglądarce zweryfikowano ponadto z użyciem produkcyjnego buildu `dist/` w Chromium `158.0.8127.108` (`pageErrors: []`, `lazyChunkCheck.requestsIn2D: 0`, `requestsAfter3D: 2`).
- **Analiza statyczna i bezpieczeństwo:**
  - `0` wystąpień `dangerouslySetInnerHTML`, `innerHTML`, `eval`, `new Function` w modułach 3D;
  - `0` zahardkodowanych kolorów hex/rgb/rgba/hsl we wszystkich nietokenowych arkuszach `src/styles/*.css` oraz we wszystkich komponentach `src/components/*.tsx`;
  - `0` zmian w `package.json` / `package-lock.json`;
  - `0` odwołań do kodu WebGL2 / `projectGraphTo3D` w wejściowym bundlu `index-*.js` i `dist/index.html`;
  - walidacja `NaN`/`Infinity`, sanitacja etykiet i limity obiektów pokryte testami jednostkowymi.

---

## 6. Wyniki benchmarków

Artefakty danych i wykresów:
- Dane CPU/projekcji: `docs/experiments/benchmarks/layer3d-cpu-benchmarks.json`, `layer3d-cpu-benchmarks.csv`
- Dane przeglądarkowe (WebGL2): `docs/experiments/benchmarks/layer3d-browser-benchmarks.json`, `layer3d-browser-benchmarks.csv`
- Wykresy SVG: `layer3d-scaling-chart.svg`, `layer3d-multilayer-chart.svg`, `layer3d-browser-chart.svg`

### Środowisko pomiarowe
- **CPU:** Intel Core Ultra 5 135H (18 wątków logicznych), **RAM:** 15.44 GB, **OS:** Windows 11 x64 (`win32 10.0.26300`)
- **Runtime CPU:** Node.js `v26.14.0` (rozgrzewka + wielokrotne powtórzenia, mediana i p95)
- **Przeglądarka i GPU:** Chromium `158.0.8127.108`, WebGL 2.0 (`ANGLE (Intel, Intel(R) Arc(TM) Graphics Direct3D11 vs_5_0 ps_5_0, D3D11)`)

### 6.1 Benchmark projekcji i operacji domenowych (CPU, 100 – 50 000 komponentów)

| Scenariusz | Komponenty | Relacje | Instancje 3D | Prep 2D med (ms) | Projekcja 3D med (ms) | Projekcja 3D p95 (ms) | Explode O(L) med (ms) | Zmiana widoczności (ms) | Picking 3D med (ms) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `scale-100` | 100 | 200 | 130 | 0.650 | 0.285 | 0.616 | 0.001 | 0.552 | 0.056 |
| `scale-500` | 500 | 1 000 | 740 | 1.425 | 0.754 | 1.744 | 0.001 | 2.050 | 0.061 |
| `scale-1000` | 1 000 | 2 000 | 1 539 | 4.026 | 1.299 | 2.265 | 0.001 | 3.688 | 0.016 |
| `scale-5000` | 5 000 | 10 000 | 7 632 | 27.238 | 15.588 | 16.914 | 0.001 | 27.682 | 0.009 |
| `scale-10000` | 10 000 | 20 000 | 15 112 | 58.395 | 36.198 | 56.682 | <0.001 | 62.670 | 0.034 |
| `scale-50000` | 50 000 | 75 000 | 70 774 | 371.015 | 217.722 | 276.980 | <0.001 | 319.231 | 0.013 |
| `dense-1000-4x` | 1 000 | 4 000 | 1 500 | 2.869 | 1.614 | 2.791 | <0.001 | 3.943 | 0.115 |
| `compact-1000-4L` | 1 000 | 2 000 | 1 445 | 2.098 | 0.997 | 1.952 | <0.001 | 2.663 | 0.049 |
| `dense-5000-4x` | 5 000 | 20 000 | 7 762 | 25.143 | 17.533 | 21.506 | 0.001 | 40.129 | 0.008 |

**Narzut reprezentacji wielowarstwowych (`N = 5 000`, `E = 10 000`):**
- `0%` multi-layer (`5 500` instancji, `500` łączników): projekcja `11.053 ms` (baza)
- `25%` multi-layer (`8 075` instancji, `1.47x`): projekcja `15.048 ms` (`+36.1%`)
- `50%` multi-layer (`10 736` instancji, `1.95x`): projekcja `16.468 ms` (`+49.0%`)

### 6.2 Benchmark renderowania w rzeczywistej przeglądarce (Chrome + Intel Arc WebGL2)

| Komponenty | Instancje 3D | Krawędzie | Pierwszy render 2D (ms) | Pierwszy render 3D (ms) | FPS (orbita) | Czas klatki med / p95 (ms) | Suwak Explode med (ms) | Draw Calls | JS Heap (MB) |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 100 | 141 | 200 | 605.96 | 562.86 | **59.9** | 16.7 / 18.0 | 18.02 | 4 | 21.7 |
| 500 | 694 | 1 000 | 8 886.17 | 1 920.99 | **60.2** | 16.6 / 19.6 | 32.90 | 4 | 20.3 |
| 1 000 | 1 354 | 2 000 | 39 374.31 | 3 593.17 | **60.6** | 16.5 / 17.5 | 22.35 | 4 | 142.3 |
| 5 000 | 6 867 | 10 000 | >45 000 *(timeout DOM)* | **420.83** | **41.0** | 24.4 / 89.6 | 28.59 | 4 | 156.9 |
| 10 000 | 13 844 | 20 000 | >45 000 *(timeout DOM)* | **554.73** | **59.5** | 16.8 / 167.7 | 40.12 | 4 | 215.9 |

*Uwaga metodologiczna:* Dla `N = 500` i `N = 1 000` czas przełączenia do 3D obejmuje jednorazowe odmontowanie ciężkiego drzewa DOM ReactFlow; dla `N = 5 000` i `N = 10 000` widok 2D przekroczył limit 45 s (wąskie gardło DOM/SVG), więc 3D uruchomiono bezpośrednio ze stanu modelu.

### 6.3 Rozmiar dodatkowego bundla frontendowego

| Zasób | Rozmiar surowy | Rozmiar gzip | Ładowany w 2D |
|---|---:|---:|---:|
| `Layer3DViewport-Cc_lno5O.js` | 107.82 kB | 32.77 kB | **Nie (0 B)** |
| `Layer3DViewport-CHIf3Hip.css` | 7.18 kB | 1.71 kB | **Nie (0 B)** |
| **Łączny koszt eksperymentu 3D** | **115.00 kB** | **34.48 kB** | **0 B** |

---

## 7. Zidentyfikowane ograniczenia wydajnościowe i potencjalne regresje

### Ograniczenia wydajnościowe
1. **Skoki p95 czasu klatki przy 5 000–10 000 komponentów (`89.6–167.7 ms`):** wynikają głównie z synchronicznego przebiegu pętli frustum-culling i rysowania tekstu w Canvas 2D HUD oraz sporadycznych pauz GC przy dużych tablicach instancji; redukcja do <20 ms wymaga indeksowania przestrzennego dla etykiet HUD (lub Web Worker / bufora glyphów MSDF).
2. **Limit `MAX_LAYERS = 32` w uniformach GLSL (`uLayerY[32]`, `uLayerOpacity[32]`):** wystarczający dla 11 warstw wbudowanych + 21 warstw niestandardowych; większa liczba wymagałaby tekstury danych (UBO / DataTexture).
3. **Przełączanie widoczności warstw przy 50 000 komponentów (`319 ms`):** obecnie wymaga przeliczenia maski widoczności `visibilityEngine` i ponownej projekcji buforów; przejście na maskę bitową po stronie GPU wyeliminowałoby przebudowę bufora.
4. **Środowiska bez akceleracji WebGL2:** w trybie bez WebGL2 widok bezpiecznie wraca do 2D z bannerem informacyjnym (brak renderowania programowego 3D).

### Potencjalne regresje do monitorowania przy dalszym rozwoju
- **Zapisane widoki (`SavedViewConfig`):** dodano opcjonalne pole `layer3d`; starsze zapisy działają bez zmian, jednak przy ewentualnym wdrożeniu serwerowej walidacji schematu `view_definitions` należy dopisać to pole do kontraktu backendowego.
- **Rozszerzenia `LayerPanel` w trybie 3D:** zachowanie w trybie 2D jest w pełni odizolowane gałęzią `is3DMode`, ale przyszłe refaktory `LayerPanel` muszą pilnować testu kontraktowego `viewLayersAndEdges.test.tsx`.
- **Odmontowywanie ciężkiego grafu 2D przy przełączeniu `2D → 3D`:** przy `N >= 1 000` głównym kosztem przełączenia jest unmount węzłów ReactFlow, nie inicjalizacja WebGL2.

---

## 8. Instrukcja uruchomienia i wyłączenia eksperymentu

### Uruchomienie aplikacji lokalnie
```powershell
cd frontend
npm run dev
```
1. Aplikacja uruchamia się domyślnie w widoku **2D**.
2. W górnym pasku narzędzi płótna kliknij przycisk **`3D`** (`2D | 3D`).
3. Do testów manualnych można użyć dowolnego istniejącego projektu/szablonu (np. *Corporate On-Prem AD*) lub deterministycznego zestawu `createEnterpriseDemoModel3D()` z `frontend/src/features/layer3d/demoModel.ts`.

### Wyłączenie funkcji eksperymentalnej
- Otwórz **Ustawienia (`SettingsModal`) → Wizualizacja → Eksperymentalny widok warstw 3D** i wyłącz opcję (`visualization.experimental_3d_layer_view = false`).
- Przełącznik `2D | 3D` zostanie natychmiast ukryty, a widok powróci do 2D ze zwolnieniem kontekstu WebGL2.

### Uruchomienie testów i benchmarków
```powershell
cd frontend
# Testy jednostkowe i integracyjne (na Node 26+ dodać --no-experimental-webstorage)
npm test
# Build produkcyjny + weryfikacja TypeScript
npm run build
# Benchmark CPU/projekcji (100 - 50 000 komponentów)
node -e "require('esbuild').buildSync({entryPoints:['scripts/run-layer3d-benchmarks.ts'],bundle:true,platform:'node',format:'esm',outfile:'../tmp-bench.mjs'})"
node ..\tmp-bench.mjs
Remove-Item ..\tmp-bench.mjs
# Benchmark przeglądarkowy WebGL2 (wymaga lokalnego Chrome/Playwright i zbudowanego dist/)
node .\scripts\run-browser-benchmarks.mjs
```

---

## 9. Rekomendacja końcowa

**Rekomendacja: ROZWIJAĆ eksperyment w oparciu o obecną, bezależnościową architekturę WebGL2 (jako opcjonalny moduł za flagą funkcji).**

Uzasadnienie:
1. **Przełomowa przewaga skalowalności:** dla grafów `>= 500` komponentów widok 3D WebGL2 uruchamia się wielokrotnie szybciej niż 2D DOM/SVG, a w zakresie `5 000–10 000` komponentów utrzymuje interaktywność (`41–60 FPS`, 4 draw calls, `0.42–0.55 s` startu), gdy renderer 2D DOM osiąga twardy sufit wydajności.
2. **Minimalny koszt i zerowe ryzyko zależności:** `34.48 kB` gzip (lazy-loaded, `0 B` w 2D) i `0` nowych pakietów npm minimalizują koszt utrzymania, powierzchnię ataku supply chain oraz konflikt z React 18/19.
3. **Czysta zgodność z ADR-007:** pełna separacja modelu domenowego, brak duplikacji komponentów/relacji i pełna reużywalność warstw, nakładek i panelu właściwości.
4. **Kolejne zalecane kroki przed wyjściem ze statusu eksperymentu:** przeniesienie filtrowania etykiet HUD na indeks przestrzenny (usunięcie skoków p95 przy 10k), obsługa maski widoczności warstw w uniformie GPU dla natychmiastowego przełączania przy 50k oraz dopisanie opcjonalnego schematu `layer3d` do backendowych definicji `SavedView`.
