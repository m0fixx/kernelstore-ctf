# Entscheidungen Kernel Store CTF

- Shopname: **Kernel Store**. Die Namen TechDeal24 und FixPoint wurden verworfen, weil es reale Firmen bzw. Marken mit diesen Namen gibt.
- Domain: **kernelstore.de**. Sie ist auf uns registriert, hat aber bewusst keine DNS-Einträge. Alles läuft über localhost und den Host-Header, z. B. `admin.kernelstore.de`. Kunden-Mails nutzen die reservierte TLD `@mail.test`.
- Flag-Format: `KS{uuid4}`, erzeugt mit `tools/gen_flags.py` (Master: `shop/flags.json`, nicht verteilen)
- Umfang: 10–12 Challenges, anspruchsvoll, aber lösbar. Verteilung grob 3 leicht, 5–6 mittel, 2–3 schwer; Schwierigkeit vor allem über Verkettung
- Hosting: zentrales CTFd-Scoreboard (Docker Compose) bei einer Person. Jeder Teilnehmer startet den Shop lokal per Docker Compose (Port nur an 127.0.0.1)
- Bekannte Grenze: Lokale Container lassen sich inspizieren. Gegenmaßnahmen: Regel „nur HTTP auf localhost“, nur fertiges Image verteilen, Flags nicht in ENV, optional Writeup pro Flag
- Subdomain-Challenge über Host-Header-/vHost-Fuzzing statt DNS
- Images per buildx für amd64 und arm64 bauen

## Stand Grundgerüst
- Fertig: c01_recon_robots (robots.txt → /backup/ → HTML-Kommentar), c02_idor_orders (`/order?id=`)
- Offen: Git-Leak, vHost-Admin, SQLi, JWT, Upload, SSRF (interner Dienst steht als Platzhalter), XSS mit Admin-Bot, Crypto, PCAP
