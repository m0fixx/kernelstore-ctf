#!/usr/bin/env python3
"""Erzeugt die Forensik-PCAP für c10 (Kapitel 4: wohin gehen die Zahlungen?).

Reproduzierbar aus shop/flags.json. Die Datei wird als Challenge-Datei in CTFd
hochgeladen – der Shop ist dafür nicht nötig.

Szenario: Der Betreiber-Server (10.10.0.5) schiebt Zahlungsdaten an einen
Cash-out-Server (203.0.113.77). Die Flag steckt base64-kodiert im Header
X-Audit-Token einer dieser HTTP-Anfragen; dazwischen liegt etwas Rauschen.
"""
import base64
import json
from pathlib import Path

from scapy.all import IP, TCP, Ether, wrpcap

BASE = Path(__file__).resolve().parent.parent
FLAG = json.loads((BASE / "shop" / "flags.json").read_text())["c10_pcap_payout"]
OUT = BASE / "pcap" / "zahlungsverkehr.pcap"

T0 = 1764330000.0  # fester Startzeitpunkt -> jeder Build gleich


def stream(pkts, cip, sip, sport, dport, messages, t):
    """Baut einen TCP-Stream mit Handshake und korrekten Seq/Ack-Nummern."""
    cseq, sseq = 1000, 5000

    def add(src, dst, sp, dp, seq, ack, flags, payload=b""):
        nonlocal t
        p = Ether() / IP(src=src, dst=dst) / TCP(sport=sp, dport=dp, seq=seq, ack=ack, flags=flags)
        if payload:
            p = p / payload
        p.time = t
        t += 0.012
        pkts.append(p)

    add(cip, sip, sport, dport, cseq, 0, "S")
    add(sip, cip, dport, sport, sseq, cseq + 1, "SA")
    add(cip, sip, sport, dport, cseq + 1, sseq + 1, "A")
    cseq += 1
    sseq += 1
    for direction, data in messages:
        data = data.encode() if isinstance(data, str) else data
        if direction == "c":
            add(cip, sip, sport, dport, cseq, sseq, "PA", data)
            cseq += len(data)
            add(sip, cip, dport, sport, sseq, cseq, "A")
        else:
            add(sip, cip, dport, sport, sseq, cseq, "PA", data)
            sseq += len(data)
            add(cip, sip, sport, dport, cseq, sseq, "A")
    return t


def http(method, host, path, headers, body=""):
    lines = [f"{method} {path} HTTP/1.1", f"Host: {host}"]
    lines += [f"{k}: {v}" for k, v in headers.items()]
    if body:
        lines.append(f"Content-Length: {len(body)}")
    lines.append("")
    lines.append(body)
    return "\r\n".join(lines)


def resp(code, headers, body=""):
    lines = [f"HTTP/1.1 {code}"]
    lines += [f"{k}: {v}" for k, v in headers.items()]
    if body:
        lines.append(f"Content-Length: {len(body)}")
    lines.append("")
    lines.append(body)
    return "\r\n".join(lines)


def main():
    OUT.parent.mkdir(exist_ok=True)
    pkts = []
    t = T0

    # Stream 1: harmloser Shop-Traffic (Rauschen)
    t = stream(pkts, "10.10.0.5", "198.51.100.20", 44101, 80, [
        ("c", http("GET", "cdn.kernelstore.de", "/img/banner.png", {"User-Agent": "curl/8.5.0"})),
        ("s", resp("200 OK", {"Content-Type": "image/png", "Server": "nginx"}, "\x89PNG\r\n...")),
    ], t)

    # Stream 2: die Zahlung an den Cash-out-Server – hier steckt die Flag
    token = base64.b64encode(FLAG.encode()).decode()
    payout = json.dumps({
        "betrag": "14900.00", "waehrung": "EUR",
        "ziel_iban": "LT00 0000 0000 0000 0000",
        "ziel_name": "Global Cashout Services",
        "referenz": "Sammelabrechnung KW48",
    })
    t = stream(pkts, "10.10.0.5", "203.0.113.77", 44133, 8080, [
        ("c", http("POST", "payout.cashout-services.test", "/api/v2/transfer",
                   {"User-Agent": "ks-payout/1.4", "Content-Type": "application/json",
                    "X-Audit-Token": token}, payout)),
        ("s", resp("200 OK", {"Content-Type": "application/json", "Server": "gunicorn"},
                   json.dumps({"status": "accepted", "tx": "a71f93"}))),
    ], t)

    # Stream 3: noch etwas Rauschen
    t = stream(pkts, "10.10.0.5", "198.51.100.20", 44190, 80, [
        ("c", http("GET", "cdn.kernelstore.de", "/css/app.css", {"User-Agent": "curl/8.5.0"})),
        ("s", resp("304 Not Modified", {"Server": "nginx"})),
    ], t)

    wrpcap(str(OUT), pkts)
    print(f"{len(pkts)} Pakete -> {OUT}")
    print(f"X-Audit-Token (base64): {token}")


if __name__ == "__main__":
    main()
