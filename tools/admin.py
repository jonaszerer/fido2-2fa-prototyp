"""Administration des FIDO2-2FA-Prototyps (siehe docs/ADMINISTRATION.md).

Bildet den Admin-Prozess nach einem Token-Verlust ab:

  1. Nutzer meldet den Verlust      -> python tools/admin.py sperren <nutzer> --alle
  2. Identitaet ausserhalb pruefen  (z. B. persoenlich, Rueckruf, Vorgesetzte)
  3. Freigabecode ausstellen         -> python tools/admin.py freigabe <nutzer>
  4. Nutzer richtet auf der Startseite mit Passwort + Code einen neuen Token ein.

Weitere Befehle:
  liste                         Konten und Tokens anzeigen
  entsperren <nutzer> <label>   Sperre eines Tokens aufheben (z. B. Token wiedergefunden)
  zaehler <nutzer> <label> <n>  gespeicherten Sign-Counter setzen (Test Klon-Erkennung)

Aufruf im Projektordner mit aktivierter venv, z. B.:
    python tools/admin.py liste
"""
import argparse
import os
import secrets
import sqlite3
import sys
import time

from argon2 import PasswordHasher

DB_PATH = os.path.join(os.path.dirname(__file__), "..", "instance", "app.db")
CODE_TTL_SECONDS = 24 * 3600          # Freigabecode gilt 24 Stunden
CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"  # ohne 0/O, 1/I


def connect():
    if not os.path.exists(DB_PATH):
        sys.exit("Keine Datenbank gefunden. Zuerst app.py einmal starten.")
    con = sqlite3.connect(DB_PATH)
    con.row_factory = sqlite3.Row
    return con


def user_id(con, username):
    row = con.execute("SELECT id FROM users WHERE username = ?",
                      (username.lower(),)).fetchone()
    if row is None:
        sys.exit(f"Konto '{username}' nicht gefunden.")
    return row["id"]


def cmd_liste(con, _args):
    for u in con.execute("SELECT id, username, created_at, reenroll_expires FROM users ORDER BY id"):
        frei = ""
        if u["reenroll_expires"] and float(u["reenroll_expires"]) > time.time():
            frei = "  [Freigabecode offen]"
        print(f"{u['username']} (angelegt {u['created_at']}){frei}")
        tokens = con.execute(
            "SELECT label, aaguid, sign_count, last_used_at, revoked, attestation_fmt "
            "FROM credentials WHERE user_id = ? ORDER BY id", (u["id"],)).fetchall()
        if not tokens:
            print("    - kein Token")
        for t in tokens:
            status = "GESPERRT" if t["revoked"] else "aktiv"
            print(f"    - {t['label']}: {status}, Sign-Counter {t['sign_count']}, "
                  f"zuletzt {t['last_used_at'] or '-'}, AAGUID {t['aaguid']}, "
                  f"Attestation {t['attestation_fmt'] or '-'}")


def cmd_sperren(con, args):
    uid = user_id(con, args.nutzer)
    if args.alle:
        n = con.execute("UPDATE credentials SET revoked = 1, revoked_at = CURRENT_TIMESTAMP "
                        "WHERE user_id = ? AND revoked = 0", (uid,)).rowcount
    elif args.label:
        n = con.execute("UPDATE credentials SET revoked = 1, revoked_at = CURRENT_TIMESTAMP "
                        "WHERE user_id = ? AND label = ? AND revoked = 0",
                        (uid, args.label)).rowcount
    else:
        sys.exit("Label des Tokens angeben oder --alle.")
    con.commit()
    print(f"{n} Token gesperrt.")


def cmd_entsperren(con, args):
    uid = user_id(con, args.nutzer)
    n = con.execute("UPDATE credentials SET revoked = 0, revoked_at = NULL "
                    "WHERE user_id = ? AND label = ?", (uid, args.label)).rowcount
    con.commit()
    print(f"{n} Token entsperrt.")


def cmd_freigabe(con, args):
    uid = user_id(con, args.nutzer)
    code = "-".join("".join(secrets.choice(CODE_ALPHABET) for _ in range(4)) for _ in range(3))
    # Nur der Hash wird gespeichert - wie beim Passwort.
    con.execute("UPDATE users SET reenroll_hash = ?, reenroll_expires = ? WHERE id = ?",
                (PasswordHasher().hash(code), str(time.time() + CODE_TTL_SECONDS), uid))
    con.commit()
    print(f"Freigabecode fuer {args.nutzer}: {code}")
    print("Gilt 24 Stunden und nur einmal. Nur nach Identitaetspruefung weitergeben.")


def cmd_zaehler(con, args):
    uid = user_id(con, args.nutzer)
    n = con.execute("UPDATE credentials SET sign_count = ? WHERE user_id = ? AND label = ?",
                    (args.wert, uid, args.label)).rowcount
    con.commit()
    print(f"Sign-Counter von {n} Token auf {args.wert} gesetzt.")


def main():
    p = argparse.ArgumentParser(description="Administration FIDO2-2FA-Prototyp")
    sub = p.add_subparsers(dest="befehl", required=True)
    sub.add_parser("liste").set_defaults(fn=cmd_liste)
    s = sub.add_parser("sperren")
    s.add_argument("nutzer")
    s.add_argument("label", nargs="?")
    s.add_argument("--alle", action="store_true")
    s.set_defaults(fn=cmd_sperren)
    s = sub.add_parser("entsperren")
    s.add_argument("nutzer")
    s.add_argument("label")
    s.set_defaults(fn=cmd_entsperren)
    s = sub.add_parser("freigabe")
    s.add_argument("nutzer")
    s.set_defaults(fn=cmd_freigabe)
    s = sub.add_parser("zaehler")
    s.add_argument("nutzer")
    s.add_argument("label")
    s.add_argument("wert", type=int)
    s.set_defaults(fn=cmd_zaehler)
    args = p.parse_args()
    con = connect()
    try:
        args.fn(con, args)
    finally:
        con.close()


if __name__ == "__main__":
    main()
