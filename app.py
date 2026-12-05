"""
FIDO2-2FA-Prototyp
Technische Hochschule Brandenburg, Modul Hardware-Sicherheit (WiSe 2026/27),
Projektaufgabe 3.6: Client-Server-2FA-Demo mit FIDO2 - Jonas Zerer

Funktionen:
- Registrierung eines Benutzerkontos mit Passwort (Argon2id) und
  FIDO2-Token als zweitem Faktor, gespeichert in SQLite (schema.sql / db.py).
- Anmeldung in zwei Stufen (Passwort -> Token-Assertion mit PIN).
- Attestation anfordern und auswerten, Sign-Counter-Pruefung
  (Klon-Erkennung), Wiederherstellung nach Token-Verlust ueber einen
  Admin-Prozess (Sperre + einmaliger Freigabecode, tools/admin.py).

Testfaelle und Belege: docs/testprotokoll/

Bibliotheken: python-fido2 (Yubico), argon2-cffi
"""

import os
import secrets
import sqlite3
import time

from argon2 import PasswordHasher
from argon2.exceptions import VerificationError
from cryptography import x509
from cryptography.x509.oid import NameOID
from flask import Flask, jsonify, redirect, render_template, request, session, url_for
from fido2.attestation import (
    AndroidSafetynetAttestation,
    AppleAttestation,
    FidoU2FAttestation,
    PackedAttestation,
    TpmAttestation,
)
from fido2.server import Fido2Server
from fido2.webauthn import (
    AttestationConveyancePreference,
    AttestedCredentialData,
    AuthenticationResponse,
    PublicKeyCredentialRpEntity,
    PublicKeyCredentialUserEntity,
    RegistrationResponse,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

from db import get_db, init_db

# --- Konfiguration ---------------------------------------------------------
# Die RP-ID ist die Domain, an die das Credential gebunden wird. Genau diese
# Bindung macht FIDO2 phishing-resistent (Origin-Bindung, Testfall 10). Der Browser muss die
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
init_db(app)  # SQLite: instance/app.db, Schema aus schema.sql

# Attestation: Der Server bittet bei der Registrierung um eine
# direkte Attestation. Damit belegt der Token Modell/Hersteller (AAGUID +
# Attestation-Zertifikat) - nicht die Person. Chrome fragt den Nutzer vorher,
# ob er diese Angaben freigibt; lehnt er ab, kommt "none" (wird akzeptiert).
server = Fido2Server(
    PublicKeyCredentialRpEntity(id=RP_ID, name=RP_NAME),
    attestation=AttestationConveyancePreference.DIRECT,
)

# Formate, deren Attestation-Signatur geprueft werden kann
ATTESTATION_FORMATS = {
    cls.FORMAT: cls
    for cls in (PackedAttestation, FidoU2FAttestation, TpmAttestation,
                AppleAttestation, AndroidSafetynetAttestation)
}

# Freigabecode fuer die Neu-Registrierung nach Token-Verlust (tools/admin.py)
REENROLL_FAILED = "Benutzername, Passwort oder Freigabecode falsch oder abgelaufen."


# --- Serverseitiger Challenge-Speicher -------------------------------------
# Flask speichert die Session standardmaessig als signiertes COOKIE beim
# Client. Laege der Challenge-State dort, koennte ein Angreifer das alte
# Cookie samt alter Token-Antwort einfach erneut senden (Replay, Testfall 9).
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


def _name(name, oid):
    attrs = name.get_attributes_for_oid(oid)
    return attrs[0].value if attrs else "?"


def evaluate_attestation(response):
    """Attestation-Statement auswerten.

    Prueft die Signatur des Attestation-Statements und liest das
    Attestation-Zertifikat aus. Die Zertifikatskette wird NICHT gegen die
    Wurzelzertifikate der Hersteller (z. B. FIDO Metadata Service) geprueft -
    das waere der naechste Schritt fuer eine Organisation, die nur
    zugelassene Token-Modelle erlauben will.

    Rueckgabe: (format, beschreibung). Bei ungueltiger Signatur ValueError.
    """
    resp = RegistrationResponse.from_dict(response).response
    att = resp.attestation_object
    if att.fmt == "none":
        return "none", "keine Angaben (Attestation nicht freigegeben)"
    verifier = ATTESTATION_FORMATS.get(att.fmt)
    if verifier is None:
        return att.fmt, "Format wird vom Prototyp nicht ausgewertet"
    result = verifier().verify(att.att_stmt, att.auth_data, resp.client_data.hash)
    if not result.trust_path:
        return att.fmt, f"Selbst-Attestation ({result.attestation_type.name}), kein Zertifikat"
    cert = x509.load_der_x509_certificate(result.trust_path[0])
    return att.fmt, (
        f"{_name(cert.subject, NameOID.ORGANIZATION_NAME)} - "
        f"{_name(cert.subject, NameOID.COMMON_NAME)} "
        f"(ausgestellt von {_name(cert.issuer, NameOID.COMMON_NAME)}; "
        f"Signatur gueltig, Kette nicht geprueft)"
    )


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
        # noetig fuer den Angriffsfall "Token gefunden, PIN raten".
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
    data = request.get_json(silent=True) or {}
    try:
        auth_data = server.register_complete(state, data)
        # Attestation pruefen: eine gefaelschte Attestation-Signatur fuehrt
        # zur Ablehnung, fehlende Angaben ("none") nicht.
        att_fmt, att_info = evaluate_attestation(data)
    except Exception as exc:  # Signatur, Challenge, Origin, RP-ID, Attestation
        app.logger.warning("Registrierung abgelehnt: %s %s", type(exc).__name__, exc)
        return error("Token-Registrierung fehlgeschlagen.")

    cred = auth_data.credential_data
    db = get_db()
    count = db.execute(
        "SELECT COUNT(*) FROM credentials WHERE user_id = ?", (user_id,)
    ).fetchone()[0]
    try:
        db.execute(
            """INSERT INTO credentials
               (user_id, credential_id, credential_data, sign_count, aaguid, label,
                attestation_fmt, attestation_info)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (user_id, cred.credential_id, bytes(cred), auth_data.counter,
             str(cred.aaguid), f"Token {count + 1}", att_fmt, att_info),
        )
        db.commit()
    except sqlite3.IntegrityError:
        return error("Dieser Token ist bereits registriert.", 409)

    # Registrierung ist abgeschlossen: weitere Tokens nur in dieser Sitzung
    # direkt nach dem Anlegen bzw. nach einer Freigabe durch die Administration.
    app.logger.info(
        "Token registriert: user_id=%s, AAGUID=%s, Sign-Counter=%s, Attestation=%s (%s)",
        user_id, cred.aaguid, auth_data.counter, att_fmt, att_info,
    )
    return jsonify(
        status="ok", aaguid=str(cred.aaguid), sign_count=auth_data.counter,
        attestation=att_fmt, attestation_info=att_info,
        registrierte_tokens=count + 1,
    )


# --- Wiederherstellung nach Token-Verlust (Admin-Prozess) -----------------
# Ablauf: Nutzer meldet den Verlust -> Administration sperrt den Token und
# stellt nach Identitaetspruefung einen einmaligen Freigabecode aus
# (tools/admin.py). Mit Passwort + Freigabecode darf der Nutzer genau einmal
# einen neuen Token registrieren. Ohne Administration gibt es keinen Weg
# zurueck ins Konto - bewusst, damit kein schwaecherer Ersatzweg entsteht.
@app.route("/api/reenroll", methods=["POST"])
def reenroll():
    data = request.get_json(silent=True) or {}
    username = str(data.get("username", "")).strip().lower()
    password = str(data.get("password", ""))[:PASSWORD_MAX]
    code = str(data.get("code", "")).strip().upper()[:64]

    db = get_db()
    user = db.execute(
        "SELECT id, password_hash, reenroll_hash, reenroll_expires FROM users "
        "WHERE username = ?", (username,)
    ).fetchone()
    ok = True
    try:  # Passwort UND Code pruefen, immer beide Hashes rechnen (Timing)
        ph.verify(user["password_hash"] if user else DUMMY_HASH, password)
    except VerificationError:
        ok = False
    code_hash = user["reenroll_hash"] if user and user["reenroll_hash"] else DUMMY_HASH
    try:
        ph.verify(code_hash, code)
    except VerificationError:
        ok = False
    expires = user["reenroll_expires"] if user else None
    if not (ok and user and user["reenroll_hash"] and expires
            and time.time() <= float(expires)):
        app.logger.info("Neu-Registrierung abgelehnt")
        return error(REENROLL_FAILED, 401)

    # Code ist einmalig: sofort entwerten
    db.execute(
        "UPDATE users SET reenroll_hash = NULL, reenroll_expires = NULL WHERE id = ?",
        (user["id"],),
    )
    db.commit()
    session.clear()
    session["reg_user_id"] = user["id"]
    app.logger.info("Neu-Registrierung freigegeben: user_id=%s", user["id"])
    return jsonify(status="ok", next="token")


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
        # sind von aussen nicht unterscheidbar (Testfall 1 und 2).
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
        # Testfall 7: Stufe 2 ohne vorherige Passwortpruefung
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
    # Nur nicht gesperrte Credentials zaehlen (Testfall 6 / Token-Verlust nach Sperre).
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
    # Sign-Counter-Pruefung (WebAuthn L3 Abschn. 6.1.1): Der Zaehler
    # muss steigen. Steigt er nicht, kann ein geklonter Token im Spiel sein
    # (Original und Klon zaehlen getrennt weiter). Ausnahme: Tokens ohne
    # Zaehler melden immer 0. Nicht geprueft wird, um WIE VIEL er steigt -
    # der YubiKey springt teils um mehr als 1 (Testprotokoll: 20 -> 40).
    stored = db.execute(
        "SELECT sign_count FROM credentials WHERE credential_id = ?",
        (cred.credential_id,),
    ).fetchone()["sign_count"]
    if (sign_count != 0 or stored != 0) and sign_count <= stored:
        app.logger.warning(
            "Anmeldung Stufe 2 abgelehnt: Sign-Counter nicht gestiegen "
            "(gespeichert %s, erhalten %s) - moeglicher Klon, user_id=%s",
            stored, sign_count, user_id,
        )
        return error("Token-Pruefung fehlgeschlagen.", 401)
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
        return redirect(url_for("index"))  # Testfall 8
    db = get_db()
    user = db.execute(
        "SELECT username, created_at FROM users WHERE id = ?", (user_id,)
    ).fetchone()
    if user is None:
        session.clear()
        return redirect(url_for("index"))
    tokens = db.execute(
        "SELECT label, aaguid, sign_count, created_at, last_used_at, revoked, "
        "attestation_fmt, attestation_info "
        "FROM credentials WHERE user_id = ? ORDER BY id", (user_id,)
    ).fetchall()
    return render_template("konto.html", user=user, tokens=tokens)


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("index"))


if __name__ == "__main__":
    # Debug-Modus (automatisches Neuladen, Werkzeug-Debugger) nur auf Wunsch:
    #   $env:FLASK_DEBUG = "1"; python app.py
    app.run(host="localhost", port=5000, debug=os.environ.get("FLASK_DEBUG") == "1",
            ssl_context=("localhost.pem", "localhost-key.pem"))
