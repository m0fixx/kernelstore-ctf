#!/usr/bin/env python3
"""c03: /.git/ ist erreichbar -> Verlauf rekonstruieren -> alter Commit enthält DEPLOY_TOKEN."""
import re, sys
from _gitwalk import dump_history
BASE = sys.argv[1] if len(sys.argv) > 1 else "http://localhost:8080"
for msg, files in dump_history(BASE):
    for name, content in files:
        m = re.search(r"KS\{[0-9a-f-]{36}\}", content)
        if m:
            print(f"Commit '{msg}', {name}: {m.group(0)}")
            sys.exit(0)
