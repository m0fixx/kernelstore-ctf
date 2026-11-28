"""Internes Abrechnungs-Backend – SSRF-Ziel (c07).

Läuft nur im internen Docker-Netz, hat keinen nach außen offenen Port.
Es vertraut jeder Anfrage, die es erreicht – genau das macht SSRF gefährlich.
"""
import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

FLAG = Path(__file__).resolve().parent.joinpath("flag.txt").read_text().strip()

ROUTES = {
    "/": {"service": "abrechnung-intern", "version": "1.4.2",
          "endpoints": ["/health", "/internal/payouts"]},
    "/health": {"status": "ok"},
    "/internal/payouts": {
        "hinweis": "Interne Auszahlungsuebersicht – NICHT nach aussen geben!",
        "empfaenger_konto": "DE00 0000 0000 0000 0000 00",
        "letzte_auszahlung": "14.900,00 EUR",
        "audit_ref": FLAG,
    },
}


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        body = ROUTES.get(self.path.split("?")[0])
        self.send_response(200 if body else 404)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps(body or {"error": "not found"}).encode())

    def log_message(self, *a):
        pass


HTTPServer(("0.0.0.0", 9000), Handler).serve_forever()
