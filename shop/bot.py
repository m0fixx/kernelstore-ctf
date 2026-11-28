"""Admin-Bot (c08): simuliert einen Moderator, der neue Kundenstimmen liest.

Setzt vor jedem Besuch sein Session-Cookie (= Flag, NICHT HttpOnly) und öffnet
die Bewertungsseite. Eine dort eingeschleuste Stored XSS läuft in diesem Browser
und kann das Cookie auslesen. Läuft nur im internen Docker-Netz.
"""
import os
import time
from pathlib import Path

from playwright.sync_api import sync_playwright

SHOP = os.environ.get("SHOP_URL", "http://shop:8080")
PAGE = f"{SHOP}/reviews"
FLAG = Path(__file__).resolve().parent.joinpath("flag.txt").read_text().strip()


def visit(p):
    browser = p.chromium.launch(args=["--no-sandbox"])
    ctx = browser.new_context()
    ctx.add_cookies([{
        "name": "moderator_session", "value": FLAG,
        "url": SHOP, "httpOnly": False, "sameSite": "Lax",
    }])
    page = ctx.new_page()
    try:
        page.goto(PAGE, wait_until="networkidle", timeout=10000)
        page.wait_for_timeout(2000)
    except Exception as e:  # noqa: BLE001
        print("bot:", e, flush=True)
    finally:
        browser.close()


def main():
    with sync_playwright() as p:
        while True:
            visit(p)
            time.sleep(15)


if __name__ == "__main__":
    main()
