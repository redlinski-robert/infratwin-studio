# InfraTwin Studio

InfraTwin Studio to narzędzie dla administratorów i zespołów DevOps do modelowania infrastruktury IT. Zbuduj model w przeglądarce, porównaj warianty i sprawdź, które usługi odczują awarię zasobu.

## Co można zrobić

- Modelować hosty, VM, sieci, usługi i ich zależności. Projekty zawierają środowiska i wersjonowane warianty.
- Importować hosty z Ansible, VM i LXC z Proxmox VE oraz topologię RabbitMQ. Podgląd pokazuje zmiany przed zastosowaniem. Kolejki i exchange’e są dostępne w topologii brokera.
- Sprawdzać alokację CPU i RAM, deklarowane koszty, wzrost danych oraz ryzyka, takie jak brak kopii zapasowej lub pojedynczy punkt awarii.
- Porównywać warianty, zapisywać migawki i przenosić modele jako JSON lub YAML.
- Korzystać z Bazy manuali i opcjonalnego Asystenta AI. Wbudowany tryb asystenta działa bez klucza API.

## Szybki start

Potrzebujesz Git i [Docker Compose](https://docs.docker.com/compose/install/). Na Windowsie i macOS wystarczy Docker Desktop z uruchomionym silnikiem.

```sh
git clone https://github.com/redlinski-robert/infratwin-studio.git
cd infratwin-studio
```

Skopiuj plik `.env.example` do `.env`.

```sh
cp .env.example .env
```

W PowerShellu użyj `Copy-Item .env.example .env`. W pliku `.env` ustaw dwa różne hasła, `POSTGRES_PASSWORD` i `NEO4J_PASSWORD`. Użyj co najmniej 16 losowych liter i cyfr. Zapisz plik i uruchom aplikację.

```sh
docker compose up --build -d --wait
```

- [InfraTwin Studio](http://localhost:8080/)
- [Swagger UI](http://localhost:8080/docs)
- [Stan API](http://localhost:8080/health/ready)

Na pierwszy raz wybierz szablon **Modułowa aplikacja Web** lub wczytaj [przykładowy model JSON](examples/modular-web-app.json). W sekcji **Model i analizy** otwórz **Analiza modelu**. Po zapisaniu sprawdź **Zależności modelu** i wybierz zasób, którego wpływ awarii chcesz zobaczyć.

Gdy port `8080` jest zajęty, zmień `INFRATWIN_PORT` w `.env`. `docker compose ps` pokazuje stan usług, a `docker compose logs api graph-worker` ich logi. `docker compose down` zatrzymuje środowisko i zachowuje bazy w wolumenach Dockera.

## Test w infrastrukturze

Compose udostępnia interfejs na `127.0.0.1` hosta. Obraz frontendu zawiera Caddy, który podaje pliki interfejsu i przekazuje żądania do API. PostgreSQL i Neo4j są dostępne wewnątrz sieci Compose.

Na zdalnym hoście testowym zostaw powiązanie z `127.0.0.1` i użyj tunelu SSH. Zastąp `user@lab-host` adresem swojego hosta, a potem otwórz `http://localhost:8080/` na laptopie.

```sh
ssh -N -L 8080:127.0.0.1:8080 user@lab-host
```

InfraTwin jest przeznaczony do lokalnych i odizolowanych testów. API nie wymaga logowania. Dostęp zespołowy wymaga ograniczenia dostępu do usługi i uwierzytelnienia przed API.

## Rozwój i testy

Testy API używają tymczasowej bazy SQLite. W katalogu `backend` uruchom je w środowisku wirtualnym Python 3.12.

```sh
python -m pip install -r requirements-dev.txt
python -m pytest -q
```

W katalogu `frontend` użyj Node.js 22.

```sh
npm ci
npm run build
```

PostgreSQL przechowuje modele, migawki i rewizje. `graph-worker` synchronizuje graf zależności z Neo4j. API działa na FastAPI, a interfejs korzysta z React i React Flow. Definicje typów i reguł są w `backend/registry`, szablony w `backend/templates`.

- [Architektura](docs/ARCHITECTURE.md)
- [Model danych i API](docs/DATA_MODEL.md)
- [Scenariusze testowe](docs/TEST_SCENARIOS.md)

Jeśli zgłaszasz błąd lub wysyłasz pull request, dołącz kroki odtworzenia i mały model z przykładowymi danymi. Wyniki testów ułatwią sprawdzenie zmiany.

## Licencja

Kod i dokumentacja projektu są dostępne na licencji [Apache 2.0](LICENSE). Biblioteki i obrazy kontenerów mają własne licencje. [Informacja o prawach autorskich](NOTICE).
