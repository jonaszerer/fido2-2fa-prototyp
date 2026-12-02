"""
FIDO2-2FA-Prototyp - Hausarbeit Hardware-Sicherheit (THB MIB 20 W26)

Stand 24.11.2026:
- Nr. 19: Registrierung eines Benutzerkontos mit Passwort (Argon2id) und
  FIDO2-Token als zweitem Faktor, gespeichert in SQLite (schema.sql / db.py).
- Nr. 20: Anmeldung in zwei Stufen (Passwort -> Token-Assertion).
Noch offen: Attestation, Sign-Counter-Pruefung, Ersatz-Token (Nr. 22).

Bibliotheken: python-fido2 (Yubico), argon2-cffi
"""

import os
import secrets
import sqlite3
import time

from argon2 import PasswordHasher
from argon2.exceptions import VerificationError
from flask import Flask, jsonify, redirect, render_template, request, session, url_for
from fido2.server import Fido2Server
from fido2.webauthn import (
    AttestedCredentialData,
    AuthenticationResponse,
    PublicKeyCredentialRpEntity,
    PublicKeyCredentialUserEntity,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

from db import get_db, init_db

# --- Konfiguration ---------------------------------------------------------
# Die RP-ID ist die Domain, an die das Credential gebunden wird. Genau diese
# Bindung macht FIDO2 phishing-resistent (Exposé 2). Der Browser muss die
# Seite daher ueber "localhost" aufrufen, NICHT ueber 127.0.0.1.
RP_ID = os.environ.get("RP_ID", "localhost")
RP_NAME = "FIDO2-2FA-Prototyp (THB)"

# Passwortregeln nach NIST SP 800-63B: Laenge statt Komplexitaetsregeln.
# 12 Zeichen liegen ueber dem NIST-Minimum fuer Passwoerter als Teil einer MFA.
PASSWORD_MIN = 12
PASSWORD_MAX = 128           # lange Passphrasen erlauben, aber Missbrauch begrenzen
USERNAME_MIN, USERNAME_MAX = 3, 32

# Argon2id mit den Standardparametern von argon2-cffi (Profil RFC 9106
# "low memory": t=3, m=64 MiB, p=4) - liegt ueber dem OWASP-Minimum.
ph = PasswordHasher()

# Challenge-States und der Zwischenzustand nach Stufe 1 gelten nur kurz.
STATE_TTL_SECONDS = 300
PENDING_LOGIN_TTL_SECONDS = 300

LOGIN_FAILED = "Benutzername oder Passwort falsch."
# Hash eines Zufallswerts: Bei unbekanntem Benutzernamen wird trotzdem ein
# Argon2-Vergleich gerechnet, damit die Antwortzeit nicht verraet, ob es den
# Benutzer gibt (User Enumeration ueber Timing).
DUMMY_HASH = ph.hash(secrets.token_urlsafe(32))

app = Flask(__name__)
app.secret_key = os.urandom(32)  # Sitzungen gelten nur bis zum Neustart
init_db(app)  # SQLite: instance/app.db, Schema aus schema.sql (Nr. 19)

server = Fido2Server(PublicKeyCredentialRpEntity(id=RP_ID, name=RP_NAME))


# --- Serverseitiger Challenge-Speicher -------------------------------------
# Flask speichert die Session standardmaessig als signiertes COOKIE beim
# Client. Laege der Challenge-State dort, koennte ein Angreifer das alte
# Cookie samt alter Token-Antwort einfach erneut senden (Replay, Fehlerfall 9).
# Darum liegt der State hier auf dem Server; im Cookie steht nur eine
# zufaellige ID. pop() sorgt dafuer, dass jeder State nur einmal gilt.
_pending_states = {}  # state_id -> (zweck, user_id, state, erstellt_um)


def put_state(purpose, user_id, state):
    state_id = secrets.token_urlsafe(16)
    _pending_states[state_id] = (purpose, user_id, state, time.monotonic())
    session[f"{purpose}_state_id"] = state_id


def pop_state(purpose, user_id):
    state_id = session.pop(f"{purpose}_state_id", None)
    entry = _pending_states.pop(state_id, None) if state_id else None
    if entry is None:
        return None
    entry_purpose, entry_user, state, created = entry
    if entry_purpose != purpose or entry_user != user_id:
        return None
    if time.monotonic() - created > STATE_TTL_SECONDS:
        return None
    return state


def error(message, status=400):
    return jsonify(status="error", message=message), status


def user_credentials(user_id, include_revoked=True):
    sql = "SELECT credential_data FROM credentials WHERE user_id = ?"
    if not include_revoked:
        sql += " AND revoked = 0"
    rows = get_db().execute(sql, (user_id,)).fetchall()
    return [AttestedCredentialData(row["credential_data"]) for row in rows]


@app.route("/")
def index():
    return render_template(
        "index.html", rp_id=RP_ID, pw_min=PASSWORD_MIN, pw_max=PASSWORD_MAX
    )


# --- Registrierung Schritt 1: Konto mit Passwort ---------------------------
@app.route("/api/account/create", methods=["POST"])
def account_create():
    data = request.get_json(silent=True) or {}
    username = str(data.get("username", "")).strip().lower()
    password = str(data.get("password", ""))

    if not (USERNAME_MIN <= len(username) <= USERNAME_MAX):
        return error(f"Benutzername muss {USERNAME_MIN}-{USERNAME_MAX} Zeichen lang sein.")
    if not all(c.isalnum() or c in "._-" for c in username):
        return error("Benutzername: nur Buchstaben, Ziffern und . _ - erlaubt.")
    if not (PASSWORD_MIN <= len(password) <= PASSWORD_MAX):
        return error(f"Passwort muss {PASSWORD_MIN}-{PASSWORD_MAX} Zeichen lang sein.")

    # Nur der Hash wird gespeichert - das Passwort selbst nie, auch nicht im Log.
    password_hash = ph.hash(password)
    # WebAuthn-User-ID: zufaellig, ohne personenbezogene Daten (WebAuthn L3, 5.4.3)
    user_handle = secrets.token_bytes(32)

    db = get_db()
    try:
        cur = db.execute(
            "INSERT INTO users (username, user_handle, password_hash) VALUES (?, ?, ?)",
            (username, user_handle, password_hash),
        )
        db.commit()
    except sqlite3.IntegrityError:
        return error("Dieser Benutzername ist bereits vergeben.", 409)

    # Nur fuer dieses gerade angelegte Konto darf ein Token registriert werden.
    session["reg_user_id"] = cur.lastrowid
    app.logger.info("Konto angelegt: user_id=%s", cur.lastrowid)
    return jsonify(status="ok", username=username)


# --- Registrierung Schritt 2: FIDO2-Token ----------------------------------
@app.route("/api/register/begin", methods=["POST"])
def register_begin():
    user_id = session.get("reg_user_id")
    if user_id is None:
        return error("Zuerst ein Konto anlegen.", 403)
    user = get_db().execute(
        "SELECT username, user_handle FROM users WHERE id = ?", (user_id,)
    ).fetchone()
    if user is None:
        return error("Konto nicht gefunden.", 404)

    options, state = server.register_begin(
        PublicKeyCredentialUserEntity(
            id=user["user_handle"], name=user["username"], display_name=user["username"]
        ),
        # Bereits registrierte Tokens dieses Kontos ausschliessen: derselbe
        # Token kann nicht zweimal am selben Konto landen.
        user_credentials(user_id),
        # Zweiter Faktor, kein Passkey: kein Credential auf dem Token speichern
        resident_key_requirement=ResidentKeyRequirement.DISCOURAGED,
        # PIN am Token erzwingen. Designentscheidung fuer die Arbeit:
        # noetig fuer Angriffsfall (b) "PIN raten" im Exposé 3.3.
        user_verification=UserVerificationRequirement.REQUIRED,
    )
    put_state("register", user_id, state)
    return jsonify(dict(options))


@app.route("/api/register/complete", methods=["POST"])
def register_complete():
    user_id = session.get("reg_user_id")
    state = pop_state("register", user_id)  # Challenge sofort verbrauchen
    if user_id is None or state is None:
        return error("Keine gueltige laufende Registrierung (abgelaufen oder schon verwendet).")
    try:
        auth_data = server.register_complete(state, request.get_json())
    except Exception as exc:  # Signatur, Challenge, Origin oder RP-ID passen nicht
        app.logger.warning("Registrierung abgelehnt: %s", exc)
        return error("Token-Registrierung fehlgeschlagen.")

    cred = auth_data.credential_data
    db = get_db()
    count = db.execute(
        "SELECT COUNT(*) FROM credentials WHERE user_id = ?", (user_id,)
    ).fetchone()[0]
    try:
        db.execute(
            """INSERT INTO credentials
               (user_id, credential_id, credential_data, sign_count, aaguid, label)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (user_id, cred.credential_id, bytes(cred), auth_data.counter,
             str(cred.aaguid), f"Token {count + 1}"),
        )
        db.commit()
    except sqlite3.IntegrityError:
        return error("Dieser Token ist bereits registriert.", 409)

    app.logger.info(
        "Token registriert: user_id=%s, AAGUID=%s, Sign-Counter=%s",
        user_id, cred.aaguid, auth_data.counter,
    )
    return jsonify(
        status="ok", aaguid=str(cred.aaguid), sign_count=auth_data.counter,
        registrierte_tokens=count + 1,
    )


# --- Anmeldung Stufe 1: Passwort -------------------------------------------
@app.route("/api/login/password", methods=["POST"])
def login_password():
    data = request.get_json(silent=True) or {}
    username = str(data.get("username", "")).strip().lower()
    password = str(data.get("password", ""))[:PASSWORD_MAX]

    # Ein neuer Anmeldeversuch verwirft jeden alten Zwischenzustand.
    session.pop("pending_user_id", None)
    session.pop("pending_since", None)

    user = get_db().execute(
        "SELECT id, password_hash FROM users WHERE username = ?", (username,)
    ).fetchone()
    try:
        ph.verify(user["password_hash"] if user else DUMMY_HASH, password)
        if user is None:
            raise VerificationError()
    except VerificationError:
        # Immer dieselbe Meldung: unbekannter Nutzer und falsches Passwort
        # sind von aussen nicht unterscheidbar (Fehlerfall 1 und 2).
        app.logger.info("Anmeldung Stufe 1 fehlgeschlagen")
        return error(LOGIN_FAILED, 401)

    # NOCH NICHT angemeldet - nur vermerken, dass Stufe 1 bestanden ist.
    session["pending_user_id"] = user["id"]
    session["pending_since"] = time.time()
    return jsonify(status="ok", next="token")


def pending_user_id():
    """user_id nach bestandener Stufe 1, sonst None (fehlend oder abgelaufen)."""
    user_id = session.get("pending_user_id")
    since = session.get("pending_since", 0)
    if user_id is None or time.time() - since > PENDING_LOGIN_TTL_SECONDS:
        return None
    return user_id


# --- Anmeldung Stufe 2: Token-Assertion ------------------------------------
@app.route("/api/login/begin", methods=["POST"])
def login_begin():
    user_id = pending_user_id()
    if user_id is None:
        # Fehlerfall 7: Stufe 2 ohne vorherige Passwortpruefung
        return error("Bitte zuerst mit Benutzername und Passwort anmelden.", 403)
    creds = user_credentials(user_id, include_revoked=False)
    if not creds:
        return error("Fuer dieses Konto ist kein aktiver Token registriert.", 403)
    options, state = server.authenticate_begin(
        creds, user_verification=UserVerificationRequirement.REQUIRED
    )
    put_state("login", user_id, state)
    return jsonify(dict(options))


@app.route("/api/login/complete", methods=["POST"])
def login_complete():
    user_id = pending_user_id()
    state = pop_state("login", user_id)  # Challenge sofort verbrauchen
    if user_id is None or state is None:
        return error("Keine gueltige laufende Anmeldung (abgelaufen oder schon verwendet).")

    data = request.get_json(silent=True) or {}
    # Nur nicht gesperrte Credentials zaehlen (Fehlerfall 6 / Angriffsfall c).
    creds = user_credentials(user_id, include_revoked=False)
    try:
        cred = server.authenticate_complete(state, creds, data)
        sign_count = AuthenticationResponse.from_dict(
            data
        ).response.authenticator_data.counter
    except Exception as exc:  # Signatur, Challenge, Origin, RP-ID, UV-Flag, Credential
        app.logger.warning("Anmeldung Stufe 2 abgelehnt: %s", exc)
        return error("Token-Pruefung fehlgeschlagen.", 401)

    db = get_db()
    # TODO (Nr. 22): sign_count gegen gespeicherten Wert pruefen (Klon-Erkennung).
    db.execute(
        "UPDATE credentials SET sign_count = ?, last_used_at = CURRENT_TIMESTAMP "
        "WHERE credential_id = ?",
        (sign_count, cred.credential_id),
    )
    db.commit()

    # Erst JETZT anmelden. session.clear() verwirft alles aus der Zeit vor
    # dem Login - Schutz gegen Session Fixation.
    session.clear()
    session["user_id"] = user_id
    app.logger.info("Angemeldet: user_id=%s, sign_count=%s", user_id, sign_count)
    return jsonify(status="ok", redirect=url_for("konto"))


# --- Geschuetzter Bereich --------------------------------------------------
@app.route("/konto")
def konto():
    user_id = session.get("user_id")
    if user_id is None:
        return redirect(url_for("index"))  # Fehlerfall 8
    db = get_db()
    user = db.execute(
        "SELECT username, created_at FROM users WHERE id = ?", (user_id,)
    ).fetchone()
    if user is None:
        session.clear()
        return redirect(url_for("index"))
    tokens = db.execute(
        "SELECT label, aaguid, sign_count, created_at, last_used_at, revoked "
        "FROM credentials WHERE user_id = ? ORDER BY id", (user_id,)
    ).fetchall()
    return render_template("konto.html", user=user, tokens=tokens)


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("index"))


if __name__ == "__main__":
    app.run(host="localhost", port=5000, debug=True,
            ssl_context=("localhost.pem", "localhost-key.pem"))
