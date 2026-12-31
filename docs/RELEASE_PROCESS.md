# Proces wydawniczy InfraTwin Studio

Dokument opisuje rzeczywiście zaimplementowany proces wydawniczy oparty na [`.github/workflows/release-cd.yml`](../.github/workflows/release-cd.yml), [`scripts/ci/release_gate.py`](../scripts/ci/release_gate.py) oraz decyzji architektonicznej [ADR-009](ADR-009-cicd-security-pipeline.md).

## 1. Zakres odpowiedzialności: promocja w GHCR vs fizyczne wdrożenie

Pipeline `release-cd.yml` **nie wykonuje fizycznego wdrożenia na serwery ani klastry**. Granica odpowiedzialności jest jednoznaczna:

| Obszar | Wykonywane przez `release-cd.yml` | Odrębny krok operacyjny / infrastrukturalny |
|---|---|---|
| Weryfikacja bramki wydawniczej (SemVer, tag Git, `origin/main`, CI Gate, Integration, Cosign/SLSA/SBOM, Trivy SBOM) | Tak (`verify-release-candidate`) | — |
| Promocja niezmiennych digestów `@sha256:` na tagi GHCR (`:staging`, `:<release_tag>`, `:latest`) | Tak (`promote-staging`, `promote-production`) | — |
| Publikacja GitHub Release / Pre-release (`compose.release.yml`, `release-digests.json`, CycloneDX SBOM, podpisane `SHA256SUMS`) | Tak (`publish-github-release`) | — |
| Kopia zapasowa PostgreSQL, migracje `alembic upgrade head`, rollout kontenerów i smoke `/health/ready` na środowisku docelowym | **Nie** | Tak — z użyciem opublikowanego `compose.release.yml` przypiętego do digestów `@sha256:` |

Przykładowe wdrożenie na docelowym hoście (po wykonaniu kopii zapasowej bazy i pobraniu zweryfikowanego `compose.release.yml` oraz sprawdzeniu `SHA256SUMS` i `SHA256SUMS.sigstore.json`):

```bash
docker compose -f compose.yaml -f compose.release.yml pull
docker compose -f compose.yaml -f compose.release.yml run --rm migrate
docker compose -f compose.yaml -f compose.release.yml up -d --no-build
```

## 2. Ścieżki wydawnicze: Release Candidate vs Stable Release

Pipeline stosuje zasadę **Build Once, Promote Many** — obrazy są budowane wyłącznie w `.github/workflows/integration-and-supply-chain.yml` na gałęzi `main` jako `sha-<12hex>`, a `release-cd.yml` nigdy nie uruchamia `docker build`.

### 2.1. Release Candidate (prerelease, np. `v0.3.0-rc.1`)
1. `verify-release-candidate`: przechodzi pełną bramkę Release Gate, weryfikuje podpisy, atestacje, etykiety OCI oraz świeży skan `trivy sbom` (`CRITICAL`).
2. `promote-staging` (`environment: staging`): aktualizuje `:staging` oraz tworzy niezmienny tag wersjonowany `:v0.3.0-rc.1` w GHCR. **Nie modyfikuje `:latest`.**
3. `promote-production`: **pominięty (`skipped`)** — warunek `is_prerelease == 'false'` blokuje promocję produkcyjną dla wersji prerelease (dodatkowo skrypt `promote-production` odrzuca prerelease w trybie *fail-closed*).
4. `publish-github-release`: uruchamia się po spełnieniu `verify-release-candidate == 'success'`, `promote-staging == 'success'` oraz `promote-production == 'skipped'` i publikuje **GitHub Pre-release** (`--prerelease --verify-tag`).

### 2.2. Wydanie stabilne (np. `v0.3.0`)
1. `verify-release-candidate`: przechodzi pełną bramkę Release Gate, weryfikuje podpisy, atestacje, etykiety OCI i świeży skan `trivy sbom`.
2. `promote-staging` (`environment: staging`): aktualizuje wyłącznie tag kanałowy `:staging` w GHCR (nie tworzy jeszcze `:v0.3.0` ani `:latest`).
3. `promote-production` (`environment: production`): wymaga ręcznego zatwierdzenia (**manual approval**) w GitHub Environments, ponownie weryfikuje podpisy Cosign oraz atestacje SLSA/SBOM po zatwierdzeniu, a następnie tworzy niezmienny tag `:v0.3.0` i aktualizuje `:latest` dla obu obrazów (`backend`, `frontend`).
4. `publish-github-release`: uruchamia się wyłącznie gdy `verify-release-candidate == 'success'`, `promote-staging == 'success'` oraz `promote-production == 'success'`, publikując stabilne **GitHub Release** (`--verify-tag`).

Niepowodzenie `verify-release-candidate`, niepowodzenie `promote-staging`, odrzucenie lub brak zatwierdzenia `promote-production` albo anulowanie uruchomienia blokuje publikację GitHub Release.

## 3. Obowiązkowa bramka wydawnicza (Release Gate — *fail-closed*)

Przed jakąkolwiek promocją artefaktów `verify-release-candidate` (z minimalnymi uprawnieniami `contents: read`, `actions: read`, `packages: read`, `attestations: read`) wymaga spełnienia wszystkich poniższych warunków:

1. **Autoryzacja wyzwalacza (przed checkoutem):** `workflow_dispatch` jest dozwolony wyłącznie z `refs/heads/main`; `push` wyłącznie dla tagów `refs/tags/v*`.
2. **Ścisły SemVer 2.0.0 (kompatybilny z OCI):** `vMAJOR.MINOR.PATCH` lub `vMAJOR.MINOR.PATCH-prerelease` bez zer wiodących, pustych segmentów i metadanych `+build` (maks. 128 znaków).
3. **Istnienie zdalnego tagu Git i dereferencja annotated tags:** `git ls-remote --tags origin` potwierdza istnienie tagu w `origin`, dereferencjonuje zarówno lightweight, jak i annotated tags do pełnego 40-znakowego SHA commita i weryfikuje spójność z `github.sha` dla zdarzeń `push`.
4. **Historia `origin/main`:** `git merge-base --is-ancestor <sha> refs/remotes/origin/main` potwierdza, że tagowany commit należy do historii `origin/main` (wymagany pełny klon `fetch-depth: 0`).
5. **Zielony `ci.yml` (`CI Gate`) dla dokładnego SHA:** zapytanie do GitHub Actions API (`actions: read`) wymaga, aby najnowsze uprawnione uruchomienie `ci.yml` na gałęzi `main` (`push` lub `workflow_dispatch`, nigdy `pull_request`) dla dokładnie tego `head_sha` miało wynik `completed/success` oraz wszystkie 10 wymaganych jobów (w tym `CI Gate`) ze statusem `success` i zero pominiętych jobów.
6. **Zielony `integration-and-supply-chain.yml` dla tego samego SHA:** najnowsze uprawnione uruchomienie na `main` (`push` lub `workflow_dispatch`) musi zakończyć się `completed/success` ze wszystkimi 5 wymaganymi jobami (`build-publish-candidates`, `e2e-and-oracles`, `e2e-rbac-security`, `api-fuzz-smoke`, `sbom-and-attestations`) ze statusem `success`.
7. **Kryptograficzna spójność obrazów z commitem:**
   - weryfikacja niezmienności docelowego tagu wersjonowanego `:<release_tag>` w GHCR przed promocją,
   - `cosign verify` z `--certificate-identity`, `--certificate-oidc-issuer`, `--certificate-github-workflow-repository`, `--certificate-github-workflow-ref refs/heads/main` oraz `--certificate-github-workflow-sha <sha>`,
   - `gh attestation verify` dla SLSA Build Provenance i CycloneDX SBOM ze zgodnym `--source-digest <sha>` i `--source-ref refs/heads/main`,
   - weryfikacja etykiet OCI `org.opencontainers.image.revision == <sha>` i `org.opencontainers.image.source`,
   - świeży skan `trivy sbom --severity CRITICAL --exit-code 1`.

Każdy błąd API, brak tokena, niejednoznaczny błąd rejestru GHCR lub niespójność danych powoduje natychmiastowe zatrzymanie pipeline'u (*fail-closed*).

## 4. Ręczne ponawianie (`workflow_dispatch`) i idempotentność

- Ręczne uruchomienie przyjmuje wyłącznie parametr `release_tag` (parametry `source_sha` i `promote_production` są usunięte, aby uniemożliwić rozbieżność między tagiem Git, kodem źródłowym i obrazami).
- Workflow musi być uruchamiany z gałęzi `main` dla już istniejącego tagu Git w `origin`.
- **Ochrona tagów wersjonowanych GHCR:** przed utworzeniem `:<release_tag>` sprawdzany jest aktualny digest w GHCR:
  - brak tagu → tag zostaje utworzony i zweryfikowany po zapisie,
  - istniejący tag ma **ten sam** digest `@sha256:` → bezpieczny no-op (idempotentne ponowienie),
  - istniejący tag ma **inny** digest lub odczyt kończy się błędem autoryzacji/sieci → twarda blokada (*fail-closed*) przed modyfikacją któregokolwiek tagu (w tym `:latest`).
- **Ochrona GitHub Release:** publikacja używa `gh release create --verify-tag` (bez `--target` i bez `--clobber`). Jeśli w repozytorium istnieje plik `docs/releases/<release_tag>.md`, jego treść (Release Notes oraz znane ograniczenia) jest automatycznie dołączana nad sekcją *Release Provenance*, digestów `@sha256:` i artefaktów supply chain. Przy ponownym uruchomieniu:
  - jeśli opublikowane wydanie już istnieje, nie jest draftem, flaga `prerelease` się zgadza, obecne są wszystkie 6 wymaganych zasobów, a `release-digests.json` w wydaniu zawiera identyczne digesty i commit SHA → bezpieczny no-op bez nadpisywania,
  - jeśli istniejące wydanie jest niekompletne, jest draftem lub wskazuje inne digesty → twarda blokada (*fail-closed*).
- Nazwa artefaktu paczki wydawniczej zawiera numer próby (`release-bundle-<tag>-attempt-<N>`), co eliminuje kolizje przy ponawianiu nieudanych uruchomień w `actions/upload-artifact@v4`.

## 5. Analiza ryzyka równoległej promocji do `:staging` i `:latest`

Wspólne ruchome tagi kanałowe (`:staging` i `:latest`) dla pary obrazów (`infratwin-backend` i `infratwin-frontend`) niosą trzy klasy ryzyk przy równoległym uruchamianiu wydań:

1. **Split-brain między `backend` i `frontend`:** bez serializacji równoległe uruchomienia (np. `v0.3.0-rc.1` i `v0.3.0-rc.2` lub `v0.3.0` i `v0.3.1`) mogłyby zapisać `backend:staging` z nowszej wersji i `frontend:staging` ze starszej. **Mitygacja:** dedykowane grupy `concurrency` per kanał (`release-cd-channel-staging` w `promote-staging` oraz `release-cd-channel-production` w `promote-production`, obie z `cancel-in-progress: false`) wymuszają sekwencyjną aktualizację pary obrazów.
2. **Wyścig `push` vs `workflow_dispatch` dla tego samego tagu:** **Mitygacja:** współbieżność na poziomie workflow kluczowana nazwą tagu `release-cd-run-<tag>` (`cancel-in-progress: false`) łączy oba wyzwalacze w jedną kolejkę niezależną od `github.ref`.
3. **Ryzyka rezydualne (ograniczenia natywne GitHub Actions):**
   - GitHub Actions utrzymuje maksymalnie 1 uruchomienie aktywne i 1 oczekujące na grupę `concurrency`; trzecie równoległe uruchomienie w tej samej grupie anuluje oczekujące (nawet przy `cancel-in-progress: false`). Należy unikać masowego kolejkowania wielu jednoczesnych wydań czekających na `manual approval`.
   - Jeśli zatwierdzenie produkcyjne starszego wydania stabilnego nastąpi po zakończeniu nowszego wydania, ruchomy tag `:latest` może cofnąć się do starszej wersji. Z tego powodu **wszystkie wdrożenia produkcyjne powinny używać niezmiennych digestów `@sha256:` z `compose.release.yml` / `release-digests.json`**, traktując `:latest` wyłącznie jako pomocniczy wskaźnik ostatniej promowanej wersji stabilnej.
