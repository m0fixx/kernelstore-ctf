#!/usr/bin/env python3
"""Erzeugt einmalig alle Flags im Format KS{uuid4}.

Schreibt shop/flags.json (wird beim Image-Build in die DB/Seiten eingebacken)
und gibt eine Tabelle zum Eintragen in CTFd aus.
Bereits vorhandene Flags werden NICHT überschrieben (stabile Flags).
"""
import json
import secrets
import uuid
from pathlib import Path

# Challenge-IDs: hier neue Challenges ergänzen
CHALLENGES = [
    "c01_recon_robots",
    "c02_idor_orders",
    "c03_git_leak",
    "c04_vhost_admin",
    "c05_sqli_search",
    "c06_jwt_staff",
    "c07_ssrf_internal",
    "c08_xss_cookie",
    "c09_crypto_export",
    "c10_pcap_payout",
]

out = Path(__file__).resolve().parent.parent / "shop" / "flags.json"
flags = json.loads(out.read_text()) if out.exists() else {}

for cid in CHALLENGES:
    flags.setdefault(cid, f"KS{{{uuid.uuid4()}}}")

# Secrets, die keine Flags sind (Schlüssel beginnen mit "_")
flags.setdefault("_admin_password", f"Lager{secrets.randbelow(9000) + 1000}!{secrets.token_hex(3)}")

out.write_text(json.dumps(flags, indent=2) + "\n")

print(f"{'Challenge':<24} Flag")
for cid, flag in flags.items():
    if cid.startswith("_"):
        continue
    print(f"{cid:<24} {flag}")
print(f"\n-> {out}")
