"""Kernel Store – absichtlich verwundbarer Fake-Shop für das CTF.

NICHT im Internet betreiben. Schwachstellen sind mit  # VULN  markiert.
"""
import os
import secrets
import sqlite3
from functools import wraps
from pathlib import Path

from flask import (Flask, Response, abort, g, redirect, render_template,
                   request, send_file, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

BASE = Path(__file__).resolve().parent
DB_PATH = os.environ.get("SHOP_DB", BASE / "shop.db")

app = Flask(__name__)
app.secret_key = secrets.token_hex(32)


# ---------------------------------------------------------------- DB-Helfer
def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    con = g.pop("db", None)
    if con is not None:
        con.close()


def current_user():
    uid = session.get("uid")
    if uid is None:
        return None
    return db().execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()


def login_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        if current_user() is None:
            return redirect(url_for("login", next=request.path))
        return view(*args, **kwargs)
    return wrapper


@app.context_processor
def inject_user():
    return {"user": current_user()}


# ------------------------------------------------- c04: vHost-Weiche
ADMIN_HOST = "admin.kernelstore.de"

def setting(key):
    return db().execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()[0]


def render_admin_dashboard(**extra):
    stats = db().execute(
        "SELECT COUNT(*) AS n, COALESCE(SUM(p.price),0) AS umsatz FROM orders o "
        "JOIN products p ON p.id=o.product_id").fetchone()
    return render_template("admin_dashboard.html", stats=stats,
                           flag=setting("admin_dashboard_flag"), **extra)


def ssrf_fetch(url):
    """c07: Lädt eine URL serverseitig. Blockt nur Loopback, NICHT interne Docker-Hosts."""
    import ipaddress
    import socket
    from urllib.parse import urlparse
    from urllib.request import urlopen

    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        return None, "Nur http/https erlaubt."
    try:
        ip = ipaddress.ip_address(socket.gethostbyname(parsed.hostname or ""))
    except (socket.gaierror, ValueError, TypeError):
        return None, "Host nicht auflösbar."
    # VULN c07: nur Loopback wird gesperrt – interne Dienste bleiben erreichbar.
    if ip.is_loopback:
        return None, "Zugriff auf localhost ist gesperrt."
    try:
        with urlopen(url, timeout=3) as r:
            return r.read(4000).decode(errors="replace"), None
    except Exception as e:  # noqa: BLE001
        return None, f"Abruf fehlgeschlagen: {e}"


# c09: "Verschlüsselter" Datenbank-Export – nur Repeating-Key-XOR, per Known-Plaintext knackbar.
C09_KEY = b"L4g3rSchluesselK"  # 16 Byte, hartkodiert (VULN c09)


def crypto_export():
    import base64
    import json
    rows = db().execute(
        "SELECT u.name AS kunde, u.email, o.id AS bestellung, o.status "
        "FROM orders o JOIN users u ON u.id=o.user_id LIMIT 25").fetchall()
    data = {
        "hinweis": "Interner Zahlungsexport",
        "konto": "DE00 0000 0000 0000 0000 00",
        "eintraege": [dict(r) for r in rows],
        "audit_ref": setting("export_flag"),
    }
    pt = json.dumps(data, ensure_ascii=False).encode()
    ct = bytes(b ^ C09_KEY[i % len(C09_KEY)] for i, b in enumerate(pt))
    return base64.b64encode(ct)

@app.before_request
def vhost_router():
    host = request.host.split(":")[0].lower()
    if host != ADMIN_HOST:
        return None
    # Alles auf dem Admin-vHost wird hier behandelt, Shop-Routen sind dort nicht erreichbar.
    path = request.path
    if path == "/logout":
        session.pop("admin", None)
        return redirect("/")
    if path == "/login" and request.method == "POST":
        user = request.form.get("username", "")
        pw = request.form.get("password", "")
        if user == setting("admin_user") and check_password_hash(setting("admin_pw_hash"), pw):
            session["admin"] = user
            return redirect("/")
        return render_template("admin_login.html", error="Ungültige Zugangsdaten."), 401
    if path == "/import" and request.method == "POST":
        if not session.get("admin"):
            abort(403)
        url = request.form.get("url", "")
        body, err = ssrf_fetch(url)
        return render_admin_dashboard(import_url=url, import_body=body, import_err=err)
    if path == "/export":
        if not session.get("admin"):
            abort(403)
        return Response(crypto_export(), mimetype="text/plain", headers={
            "Content-Disposition": "attachment; filename=zahlungen_export.b64"})
    if path == "/":
        if session.get("admin"):
            return render_admin_dashboard()
        return render_template("admin_login.html", error=None)
    abort(404)

# ------------------------------------------------------------------ Shop
@app.route("/")
def index():
    products = db().execute("SELECT * FROM products").fetchall()
    return render_template("index.html", products=products)


@app.route("/impressum")
def impressum():
    return render_template("impressum.html")



# ------------------------------------------------------- c05: SQL-Injection
# Naiver "WAF": blockt nur die klein geschriebenen Schlüsselwörter.
# SQLite-Keywords sind aber case-insensitiv -> per UnIoN/SeLeCt umgehbar.
SEARCH_BLOCKLIST = ("union", "select")


@app.route("/search")
def search():
    q = request.args.get("q", "")
    if not q:
        return render_template("search.html", q=q, products=None, blocked=False)
    if any(bad in q for bad in SEARCH_BLOCKLIST):
        return render_template("search.html", q=q, products=None, blocked=True)
    # VULN c05: q wird ungeprüft in die LIKE-Bedingung eingesetzt (String-Konkatenation).
    sql = ("SELECT id, name, price, description FROM products "
           f"WHERE name LIKE '%{q}%' OR description LIKE '%{q}%'")
    try:
        products = db().execute(sql).fetchall()
    except sqlite3.Error as e:
        return render_template("search.html", q=q, products=None, blocked=False, dberror=str(e))
    return render_template("search.html", q=q, products=products, blocked=False)


@app.route("/register", methods=["GET", "POST"])
def register():
    error = None
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        name = request.form.get("name", "").strip()
        pw = request.form.get("password", "")
        if not email or not name or len(pw) < 6:
            error = "Bitte alle Felder ausfüllen (Passwort min. 6 Zeichen)."
        else:
            try:
                cur = db().execute(
                    "INSERT INTO users(email, name, password) VALUES (?,?,?)",
                    (email, name, generate_password_hash(pw)))
                uid = cur.lastrowid
                # Willkommensbestellung, damit Spieler eine eigene Bestell-ID sehen
                db().execute(
                    "INSERT INTO orders(user_id, product_id, status) VALUES (?,?,?)",
                    (uid, 6, "bezahlt"))
                db().commit()
                session["uid"] = uid
                return redirect(url_for("orders"))
            except sqlite3.IntegrityError:
                error = "E-Mail bereits registriert."
    return render_template("register.html", error=error)


@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        row = db().execute("SELECT * FROM users WHERE email=?",
                           (request.form.get("email", "").strip().lower(),)).fetchone()
        if row and check_password_hash(row["password"], request.form.get("password", "")):
            session["uid"] = row["id"]
            nxt = request.args.get("next", "")
            return redirect(nxt if nxt.startswith("/") else url_for("orders"))
        error = "Login fehlgeschlagen."
    return render_template("login.html", error=error)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("index"))


@app.route("/orders")
@login_required
def orders():
    rows = db().execute(
        "SELECT o.*, p.name AS product FROM orders o JOIN products p ON p.id=o.product_id "
        "WHERE o.user_id=? ORDER BY o.id DESC", (session["uid"],)).fetchall()
    return render_template("orders.html", orders=rows)


@app.route("/order")
@login_required
def order_detail():
    oid = request.args.get("id", type=int)
    # VULN c02 (IDOR): Es wird nicht geprüft, ob die Bestellung dem eingeloggten Nutzer gehört.
    row = db().execute(
        "SELECT o.*, p.name AS product, p.price, u.name AS customer, u.email "
        "FROM orders o JOIN products p ON p.id=o.product_id JOIN users u ON u.id=o.user_id "
        "WHERE o.id=?", (oid,)).fetchone()
    if row is None:
        abort(404)
    return render_template("order.html", o=row)


# ------------------------------------------------------- c08: Stored XSS
# In-Memory-"Exfil-Server" (ersetzt den externen Angreifer-Host, es gibt kein Internet).
LOOT = []


@app.route("/reviews", methods=["GET", "POST"])
def reviews():
    if request.method == "POST":
        if current_user() is None:
            return redirect(url_for("login", next="/reviews"))
        body = request.form.get("body", "").strip()
        if body:
            db().execute("INSERT INTO reviews(author, body) VALUES (?,?)",
                         (current_user()["name"], body))
            db().commit()
        return redirect("/reviews")
    rows = db().execute("SELECT * FROM reviews ORDER BY id DESC LIMIT 50").fetchall()
    return render_template("reviews.html", reviews=rows)


@app.route("/collect")
def collect():
    # Exfil-Sink: speichert, was per XSS ankommt. Der Admin-Bot löst die XSS aus.
    LOOT.append({"data": request.args.get("c", "")[:500],
                 "ua": request.headers.get("User-Agent", "")[:120]})
    del LOOT[:-50]
    return Response("1", mimetype="text/plain")


@app.route("/loot")
def loot():
    return render_template("loot.html", loot=list(reversed(LOOT)))

# ------------------------------------------------------- c06: JWT
# VULN c06: schwaches, hartkodiertes Secret -> per Wordlist (rockyou) knackbar.
JWT_SECRET = "letmein"


@app.route("/api/token")
@login_required
def api_token():
    u = current_user()
    import jwt
    token = jwt.encode({"uid": u["id"], "name": u["name"], "role": "customer"},
                       JWT_SECRET, algorithm="HS256")
    return {"token": token}


@app.route("/api/staff/summary")
def api_staff_summary():
    import jwt
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return {"error": "Authorization: Bearer <token> fehlt"}, 401
    try:
        # algorithms=["HS256"] -> alg:none wird abgelehnt
        data = jwt.decode(auth[7:], JWT_SECRET, algorithms=["HS256"])
    except jwt.InvalidTokenError:
        return {"error": "ungültiges Token"}, 401
    if data.get("role") != "staff":
        return {"error": "nur für Rolle 'staff'"}, 403
    return {"flag": setting("staff_summary_flag")}

# ------------------------------------------------------- c01: Recon
@app.route("/robots.txt")
def robots():
    body = ("User-agent: *\n"
            "Disallow: /cart/checkout\n"
            "Disallow: /backup/\n")
    return Response(body, mimetype="text/plain")


@app.route("/backup/")
def backup_index():
    # VULN c01: Vergessenes Verzeichnis-Listing
    return render_template("backup_index.html")


@app.route("/backup/impressum_2024_alt.html")
def backup_old_imprint():
    flag = db().execute("SELECT value FROM settings WHERE key='legacy_imprint_flag'").fetchone()[0]
    return render_template("impressum_alt.html", flag=flag)


# ------------------------------------------------------- c03: Git-Leak
LEGACY_GIT = BASE / "legacy_git"


@app.route("/.git/<path:p>")
def git_leak(p):
    # VULN c03: Das .git-Verzeichnis des Deploy-Ordners wird mit ausgeliefert
    # (kein Directory-Listing, aber Einzeldateien sind abrufbar – wie bei falsch konfiguriertem nginx).
    target = (LEGACY_GIT / p).resolve()
    if not target.is_relative_to(LEGACY_GIT.resolve()) or not target.is_file():
        abort(404)
    return send_file(target, mimetype="application/octet-stream")

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080, debug=False)
