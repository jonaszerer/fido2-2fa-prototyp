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


# Spalten, die nach der ersten Version dazugekommen sind. Bestehende Datenbanken werden
# beim Start ergaenzt, ohne Daten zu verlieren (CREATE TABLE IF NOT EXISTS
# legt neue Spalten in vorhandenen Tabellen nicht an).
MIGRATIONS = [
    ("users", "reenroll_hash", "TEXT"),
    ("users", "reenroll_expires", "TEXT"),
    ("credentials", "attestation_fmt", "TEXT"),
    ("credentials", "attestation_info", "TEXT"),
]


def migrate(con):
    for table, column, sql_type in MIGRATIONS:
        existing = {row[1] for row in con.execute(f"PRAGMA table_info({table})")}
        if column not in existing:
            con.execute(f"ALTER TABLE {table} ADD COLUMN {column} {sql_type}")
    con.commit()


def init_db(app):
    """Legt instance/app.db und die Tabellen an (idempotent)."""
    os.makedirs(app.instance_path, exist_ok=True)
    app.config.setdefault("DATABASE", os.path.join(app.instance_path, "app.db"))
    schema_path = os.path.join(app.root_path, "schema.sql")
    with open(schema_path, encoding="utf-8") as f:
        con = sqlite3.connect(app.config["DATABASE"])
        try:
            con.executescript(f.read())
            migrate(con)
        finally:
            con.close()
    app.teardown_appcontext(close_db)
