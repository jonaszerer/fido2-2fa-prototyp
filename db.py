"""Datenbankzugriff fuer den FIDO2-2FA-Prototyp (SQLite, Standardmodul sqlite3)."""
import os
import sqlite3

from flask import current_app, g


def get_db():
    """Eine Verbindung pro Request; wird am Request-Ende geschlossen."""
    if "db" not in g:
        g.db = sqlite3.connect(current_app.config["DATABASE"])
        g.db.row_factory = sqlite3.Row            # Spalten per Name ansprechen
        g.db.execute("PRAGMA foreign_keys = ON")  # bei SQLite standardmaessig AUS
    return g.db


def close_db(_exc=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db(app):
    """Legt instance/app.db und die Tabellen an (idempotent)."""
    os.makedirs(app.instance_path, exist_ok=True)
    app.config.setdefault("DATABASE", os.path.join(app.instance_path, "app.db"))
    schema_path = os.path.join(app.root_path, "schema.sql")
    with open(schema_path, encoding="utf-8") as f:
        con = sqlite3.connect(app.config["DATABASE"])
        try:
            con.executescript(f.read())
        finally:
            con.close()
    app.teardown_appcontext(close_db)
