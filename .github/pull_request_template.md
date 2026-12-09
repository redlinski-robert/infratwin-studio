## Podsumowanie zmiany
- Cel zmiany:
- Powiązane zadanie (PlanForge, np. `INFRA-...`):
- Naprawiane commity / nieudane runy CI (jeśli dotyczy):

## Bramki CI i testy lokalne (obowiązkowy dopisek PR dla agentów i autorów)

> Wypełnij uczciwie na podstawie faktycznie wykonanych komend (`PASS` / `SKIPPED` z powodem / `NOT_RUN`). Nie scalaj PR przed zielonym wynikiem wszystkich jobów w `.github/workflows/ci.yml`.

### Backend
- [ ] `ruff check app tests tests_integration tests_reference ../scripts/ci` - wynik:
- [ ] `python -m pytest tests/test_iac_architecture.py -v` - wynik:
- [ ] `python -m pytest -q` (pełny zestaw, w tym kontrakty cross-stack YAML <-> TS i `test_migration_chain_0014.py`) - wynik:

### Frontend
- [ ] `npm test` (Vitest) - wynik:
- [ ] `npm run build` (`tsc --noEmit && vite build`) - wynik:

### Kontrakty, dokumentacja i bezpieczeństwo
- [ ] `python scripts/ci/check_supply_chain_policy.py` - wynik:
- [ ] Sprawdzono parytet `frontend/src/utils/builtinPresets.ts` <-> `backend/registry/views/builtin_presets.yaml` (jeśli dotyczy presetów/widoków)
- [ ] Sprawdzono ciągłość numeracji ADR w `docs/ARCHITECTURE.md` (jeśli dotyczy zmian ADR/dokumentacji)
- [ ] Sprawdzono brak sekretów, danych wrażliwych i lokalnych plików agentów (`AGENTS.md`, `GEMINI.md`, `.ai/`) w diffie
- [ ] Potwierdzono, że zmiana idzie przez Pull Request i czeka na zielone checki GitHub Actions (`ci-gate`: `pipeline-hygiene`, `secrets-scan`, `backend-fast`, `frontend-fast`, `sast-and-pr-sca`, `db-migrations-integration`, `container-build-scan`) przed mergem do `main`

## Ryzyka, migracje i uwagi do review
- Migracje Alembic / wpływ na PostgreSQL lub Neo4j:
- Elementy pominięte lub wymagające weryfikacji w CI:
