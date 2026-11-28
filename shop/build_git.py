"""c03: Baut beim Image-Build ein "altes" Entwickler-Repo, dessen .git/ der Shop versehentlich ausliefert.

Ein früherer Commit enthält Admin-Zugangsdaten und ein Deploy-Token (= Flag c03).
Der Folge-Commit entfernt sie wieder – im Verlauf bleiben sie aber stehen.
"""
import json
import os
import shutil
import subprocess
from pathlib import Path

BASE = Path(__file__).resolve().parent
FLAGS = json.loads((BASE / "flags.json").read_text())
REPO = BASE / "legacy"

AUTHOR = {"GIT_AUTHOR_NAME": "ops", "GIT_AUTHOR_EMAIL": "ops@kernelstore.de",
          "GIT_COMMITTER_NAME": "ops", "GIT_COMMITTER_EMAIL": "ops@kernelstore.de"}


def git(*args, date=None):
    env = {**os.environ, **AUTHOR}
    if date:
        env["GIT_AUTHOR_DATE"] = env["GIT_COMMITTER_DATE"] = date
    subprocess.run(["git", *args], cwd=REPO, env=env, check=True, capture_output=True)


def write(name, content):
    (REPO / name).write_text(content)


def commit(msg, date):
    git("add", "-A")
    git("commit", "-m", msg, date=date)


def main():
    shutil.rmtree(REPO, ignore_errors=True)
    REPO.mkdir()
    git("init", "-b", "main")

    write("README.md", "# kernelstore-shop\n\nShop-Backend. Deploy per rsync auf den Webserver.\n")
    write("app.py", "from flask import Flask\napp = Flask(__name__)\n\n@app.route('/')\n"
                    "def index():\n    return 'Kernel Store – bald online'\n")
    commit("Initial commit", "2024-02-11T21:14:03+01:00")

    write("config.py",
          "# Konfiguration Shop + Admin-Panel\n"
          "# Admin-Panel läuft NICHT unter /admin, sondern auf eigenem vHost (siehe nginx-Config auf dem Server)\n\n"
          "SHOP_NAME = 'Kernel Store'\n"
          "ADMIN_USER = 'ops'\n"
          f"ADMIN_PASSWORD = '{FLAGS['_admin_password']}'\n\n"
          f"# Deploy-Token für den Hoster\nDEPLOY_TOKEN = '{FLAGS['c03_git_leak']}'\n")
    write("app.py", "from flask import Flask\nimport config\n\napp = Flask(__name__)\n\n@app.route('/')\n"
                    "def index():\n    return config.SHOP_NAME\n")
    commit("Admin-Panel Login + Config", "2024-03-02T23:41:17+01:00")

    write("config.py",
          "# Konfiguration Shop + Admin-Panel\n"
          "# Admin-Panel läuft NICHT unter /admin, sondern auf eigenem vHost (siehe nginx-Config auf dem Server)\n"
          "import os\n\n"
          "SHOP_NAME = 'Kernel Store'\n"
          "ADMIN_USER = os.environ['ADMIN_USER']\n"
          "ADMIN_PASSWORD = os.environ['ADMIN_PASSWORD']\n"
          "DEPLOY_TOKEN = os.environ['DEPLOY_TOKEN']\n")
    commit("Zugangsdaten entfernt (kommen jetzt aus ENV)", "2024-03-03T00:05:52+01:00")

    write("README.md", "# kernelstore-shop\n\nShop-Backend. Deploy per rsync auf den Webserver.\n\n"
                       "TODO: Black-Week-Banner, Bestellstatus automatisch auf 'Lieferverzögerung'\n")
    commit("README: TODOs", "2024-03-14T08:59:30+01:00")

    shutil.rmtree(REPO / ".git" / "hooks", ignore_errors=True)
    print("legacy repo erstellt")


if __name__ == "__main__":
    main()
