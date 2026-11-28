# Kernel Store CTF

Fiktiver Betrugs-Shop „Kernel Store“. Die Spieler ermitteln gegen den Betreiber. Flag-Format: `KS{uuid4}`.
Personen und Firmendaten sind erfunden. `kernelstore.de` ist auf uns registriert, hat aber bewusst keine DNS-Einträge (alles läuft über localhost + Host-Header). Kunden-Mails nutzen die reservierte TLD `mail.test`.

## Aufbau

```
scoreboard/   CTFd + MariaDB + Redis – läuft nur beim Host
player/       Teilnehmer-Compose: Shop + interner Dienst (+ später Admin-Bot)
shop/         Flask-App (absichtlich verwundbar, Stellen mit  # VULN  markiert)
tools/        gen_flags.py – erzeugt shop/flags.json
solves/       ein Solve-Skript pro Challenge + run_all.sh als Regressionstest
```

## Workflow (Entwicklung)

```bash
python3 tools/gen_flags.py            # einmalig; vorhandene Flags bleiben stabil
cd player && docker compose up -d --build
../solves/run_all.sh                  # alle Challenges automatisch prüfen
```

`shop/flags.json` ist der Master für die Flags: Nicht committen und nicht verteilen. Die Flags aus der Tabelle von `gen_flags.py` als *static flag* in CTFd eintragen.

## Scoreboard (Host)

```bash
cd scoreboard && cp .env.example .env   # Secrets setzen
docker compose up -d                    # CTFd auf 127.0.0.1:8000, davor nginx mit TLS
```

## Verteilung an Teilnehmer

Bauen und pushen, für Intel- und Apple-Silicon-Rechner:

```bash
docker buildx build --platform linux/amd64,linux/arm64 -t ghcr.io/<user>/kernelstore-shop:latest --push shop
docker buildx build --platform linux/amd64,linux/arm64 -t ghcr.io/<user>/kernelstore-internal:latest --push player/internal-api
```

Teilnehmer bekommen nur `player/docker-compose.yml`, ohne die `build:`-Zeilen. Sie starten mit `docker compose up -d`, der Shop läuft dann unter http://localhost:8080.

**Regel für Teilnehmer:** Angriffe nur über HTTP auf localhost:8080. Container- und Image-Analyse (`exec`, `cp`, `inspect`, Layer entpacken) ist verboten.

## Challenges

| ID | Kapitel | Schwierigkeit | Kurzbeschreibung | Status |
|----|---------|---------------|------------------|--------|
| c01_recon_robots | 1 Recon | leicht | robots.txt → /backup/ → altes Impressum, Flag im HTML-Kommentar | ✅ |
| c02_idor_orders | 2 Access | leicht | Konto anlegen, `/order?id=` durchprobieren, interne Betreiber-Bestellung | ✅ |
| c03_git_leak | 1 Recon | mittel | /.git erreichbar, Credentials im Verlauf | offen |
| c04_vhost_admin | 1/3 | mittel | `admin.kernelstore.de` per Host-Header-Fuzzing (Hook in `vhost_router`) | offen |
| … | | | | |

Neue Challenge: ID in `tools/gen_flags.py` ergänzen, Flag in `seed.py` oder in der App verwenden, `solves/solve_<id>.py` anlegen.
