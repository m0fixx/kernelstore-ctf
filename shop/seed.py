"""Baut die Shop-Datenbank beim Image-Build. Liest flags.json, legt shop.db an."""
import json
import random
import sqlite3
from pathlib import Path

from werkzeug.security import generate_password_hash

BASE = Path(__file__).resolve().parent
FLAGS = json.loads((BASE / "flags.json").read_text())
DB = BASE / "shop.db"

rnd = random.Random(1337)  # deterministisch -> jeder Build gleich

PRODUCTS = [
    ("RTX 5090 Grafikkarte", 389.00, "Neu & OVP, nur heute!"),
    ("Notebook Pro 16 (64 GB RAM)", 449.00, "Restposten direkt vom Großhändler."),
    ("Spielkonsole X Bundle", 129.00, "Inkl. 3 Controller."),
    ("Smartphone Ultra 512 GB", 199.00, "EU-Ware, versiegelt."),
    ("OLED-TV 65 Zoll", 299.00, "Begrenzte Stückzahl."),
    ("Kabellose Kopfhörer ANC", 39.00, "Bestseller."),
]

FIRST = ["Lena", "Jonas", "Mia", "Felix", "Sophie", "Paul", "Emma", "Lukas", "Hannah", "Tim",
         "Clara", "Noah", "Lea", "Ben", "Marie", "Elias", "Anna", "Finn", "Laura", "Max"]
LAST = ["Berger", "Krause", "Vogel", "Hahn", "Lorenz", "Keller", "Brandt", "Seidel", "Pohl", "Winter"]


def main():
    if DB.exists():
        DB.unlink()
    con = sqlite3.connect(DB)
    con.executescript((BASE / "schema.sql").read_text())

    con.executemany("INSERT INTO products(name, price, description) VALUES (?,?,?)", PRODUCTS)

    # Betreiber-Konto (Passwort zufällig, nicht erratbar – Zugang kommt in späteren Challenges)
    con.execute(
        "INSERT INTO users(email, name, password, is_staff) VALUES (?,?,?,1)",
        ("lager@kernelstore.de", "Lager / Versand", generate_password_hash(rnd.randbytes(24).hex())),
    )

    # Fiktive Kunden
    for i in range(40):
        name = f"{rnd.choice(FIRST)} {rnd.choice(LAST)}"
        email = f"{name.lower().replace(' ', '.')}{i}@mail.test"
        con.execute("INSERT INTO users(email, name, password) VALUES (?,?,?)",
                    (email, name, generate_password_hash(rnd.randbytes(16).hex())))

    user_ids = [r[0] for r in con.execute("SELECT id FROM users WHERE is_staff=0")]
    staff_id = con.execute("SELECT id FROM users WHERE is_staff=1").fetchone()[0]

    # Bestellungen ab ID 1001 – keine davon wurde je versendet
    con.execute("INSERT INTO sqlite_sequence(name, seq) VALUES ('orders', 1000)")
    flag_slot = rnd.randint(25, 60)
    for n in range(80):
        if n == flag_slot:
            con.execute(
                "INSERT INTO orders(user_id, product_id, status, note) VALUES (?,?,?,?)",
                (staff_id, 1, "intern",
                 "Sammelauftrag Rückläufer. Interne Anweisung: Kundenanfragen zu Lieferung "
                 "pauschal mit 'Lieferverzögerung beim Logistiker' beantworten, Rückerstattungen "
                 f"NICHT auslösen. Ref: {FLAGS['c02_idor_orders']}"),
            )
            continue
        con.execute(
            "INSERT INTO orders(user_id, product_id, status, note) VALUES (?,?,?,?)",
            (rnd.choice(user_ids), rnd.randint(1, len(PRODUCTS)),
             rnd.choice(["bezahlt", "in Bearbeitung", "Lieferverzögerung"]), ""),
        )

    settings = {
        "legacy_imprint_flag": FLAGS["c01_recon_robots"],
        # c04: Betreiber hat das Passwort aus dem alten Git-Commit nie geändert
        "admin_user": "ops",
        "admin_pw_hash": generate_password_hash(FLAGS["_admin_password"]),
        "admin_dashboard_flag": FLAGS["c04_vhost_admin"],
        "staff_summary_flag": FLAGS["c06_jwt_staff"],
        "export_flag": FLAGS["c09_crypto_export"],
    }
    con.executemany("INSERT INTO settings(key, value) VALUES (?,?)", settings.items())

    # c05: versteckte interne Tabelle, nur per SQL-Injection erreichbar
    con.execute("CREATE TABLE ks_internal (id INTEGER PRIMARY KEY AUTOINCREMENT, note TEXT)")
    con.execute("INSERT INTO ks_internal(note) VALUES (?)", (FLAGS["c05_sqli_search"],))

    con.commit()
    con.close()
    print("shop.db erstellt")


if __name__ == "__main__":
    main()
