#!/usr/bin/env python3
"""Richtet CTFd beim ersten Start automatisch ein und legt alle Challenges an.

Idempotent: ist CTFd schon eingerichtet und sind Challenges vorhanden, passiert nichts.
Flags und PCAP sind ins Image eingebacken (gleicher CI-Lauf wie die anderen Images),
die Challenge-Metadaten kommen aus challenges.json.
"""
import json
import os
import re
import sys
import time
from pathlib import Path

import requests

CTFD = os.environ["CTFD_URL"].rstrip("/")
ADMIN_USER = os.environ.get("ADMIN_USER", "admin")
ADMIN_PASSWORD = os.environ["ADMIN_PASSWORD"]
ADMIN_EMAIL = os.environ.get("ADMIN_EMAIL", "admin@kernelstore.de")

BASE = Path(__file__).resolve().parent
SEED = json.loads((BASE / "challenges.json").read_text())
FLAGS = json.loads((BASE / "flags.json").read_text())

s = requests.Session()


def nonce(path="/"):
    html = s.get(CTFD + path).text
    m = re.search(r"'csrfNonce':\s*\"([0-9a-f]+)\"", html) or \
        re.search(r'"csrfNonce":\s*"([0-9a-f]+)"', html)
    if not m:
        raise RuntimeError("csrfNonce nicht gefunden")
    return m.group(1)


def wait_for_ctfd():
    for _ in range(120):
        try:
            if s.get(CTFD + "/", timeout=3).status_code < 500:
                return
        except requests.RequestException:
            pass
        time.sleep(2)
    sys.exit("CTFd nicht erreichbar")


def is_setup_done():
    r = s.get(CTFD + "/setup", allow_redirects=False)
    return r.status_code in (301, 302)


def do_setup():
    print("CTFd-Setup läuft…", flush=True)
    n = nonce("/setup")
    data = {
        "ctf_name": SEED["ctf_name"],
        "ctf_description": SEED["ctf_description"],
        "user_mode": "users",
        "challenge_visibility": "private",
        "account_visibility": "public",
        "score_visibility": "public",
        "registration_visibility": "public",
        "verify_emails": "false",
        "name": ADMIN_USER,
        "email": ADMIN_EMAIL,
        "password": ADMIN_PASSWORD,
        "ctf_theme": "core-beta",
        "theme_color": "",
        "start": "",
        "end": "",
        "nonce": n,
        "_submit": "Finish",
    }
    r = s.post(CTFD + "/setup", data=data, allow_redirects=True)
    r.raise_for_status()


def login():
    n = nonce("/login")
    s.post(CTFD + "/login", data={"name": ADMIN_USER, "password": ADMIN_PASSWORD, "nonce": n})


def api(method, path, **kw):
    headers = kw.pop("headers", {})
    headers["CSRF-Token"] = nonce("/challenges")
    r = s.request(method, CTFD + "/api/v1" + path, headers=headers, **kw)
    r.raise_for_status()
    return r.json()


def already_seeded():
    try:
        data = s.get(CTFD + "/api/v1/challenges").json()
        return bool(data.get("data"))
    except Exception:
        return False


def create_challenges():
    for ch in SEED["challenges"]:
        flag = FLAGS[ch["key"]]
        res = api("POST", "/challenges", json={
            "name": ch["name"], "category": ch["category"],
            "description": ch["description"], "value": ch["value"],
            "state": "visible", "type": "standard",
        })
        cid = res["data"]["id"]
        api("POST", "/flags", json={"challenge_id": cid, "content": flag, "type": "static"})
        if ch.get("file"):
            fpath = BASE / Path(ch["file"]).name
            token = nonce("/challenges")
            r = s.post(CTFD + "/api/v1/files",
                       headers={"CSRF-Token": token},
                       # CTFd verlangt den Nonce bei Multipart-Uploads auch im Formular
                       data={"nonce": token, "challenge": cid, "type": "challenge"},
                       files={"file": (fpath.name, fpath.read_bytes())})
            if not r.ok:
                print(f"  WARN Datei-Upload fehlgeschlagen ({r.status_code}): {r.text[:200]}", flush=True)
        print(f"  angelegt: {ch['name']}", flush=True)


def main():
    wait_for_ctfd()
    if not is_setup_done():
        do_setup()
    else:
        print("CTFd bereits eingerichtet.", flush=True)
        login()
    if already_seeded():
        print("Challenges existieren bereits – nichts zu tun.", flush=True)
        return
    create_challenges()
    print("Fertig: alle Challenges angelegt.", flush=True)


if __name__ == "__main__":
    main()
