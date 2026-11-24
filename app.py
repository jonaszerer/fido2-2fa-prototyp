"""
FIDO2-2FA-Prototyp - Hausarbeit Hardware-Sicherheit (THB MIB 20 W26)

Stand 06.11.2026: Rauchtest der Entwicklungsumgebung.
Ziel dieses Stands ist nur der Nachweis, dass Browser, YubiKey und
Relying Party (Server) zusammenspielen: ein Token registrieren und
eine Assertion damit pruefen. Noch KEIN Passwort, keine Datenbank,
keine Sperrung - das sind die Aufgaben 19, 20 und 22 im Projektplan.

Bibliothek: python-fido2 (Yubico), https://github.com/Yubico/python-fido2
"""

import os

from flask import Flask, abort, jsonify, render_template, request, session
from fido2.server import Fido2Server
from fido2.webauthn import (
    PublicKeyCredentialRpEntity,
    PublicKeyCredentialUserEntity,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

from db import init_db

# --- Konfiguration ---------------------------------------------------------
# Die RP-ID ist die Domain, an die das Credential gebunden wird. Genau diese
# Bindung macht FIDO2 phishing-resistent (Exposé 2). Der Browser muss die
# Seite daher ueber "localhost" aufrufen, NICHT ueber 127.0.0.1.
RP_ID = os.environ.get("RP_ID", "localhost")
RP_NAME = "FIDO2-2FA-Prototyp (THB)"

app = Flask(__name__)
app.secret_key = os.urandom(32)  # Sitzungen gelten nur bis zum Neustart
init_db(app)  # SQLite: instance/app.db, Schema aus schema.sql (Nr. 19)

server = Fido2Server(PublicKeyCredentialRpEntity(id=RP_ID, name=RP_NAME))

# Rauchtest: Credentials nur im Arbeitsspeicher, ein fester Demo-Nutzer.
# TODO (Aufgabe 19): durch SQLite-Tabellen users / credentials ersetzen.
credentials = []
DEMO_USER = PublicKeyCredentialUserEntity(
    id=b"demo-user-0001", name="demo", display_name="Demo-Nutzer"
)


@app.route("/")
def index():
    return render_template("index.html", rp_id=RP_ID)


# --- Registrierung -------------------------------------------------------------
@app.route("/api/register/begin", methods=["POST"])
def register_begin():
    options, state = server.register_begin(
        DEMO_USER,
        credentials,  # bereits registrierte Tokens ausschliessen
        # Zweiter Faktor, kein Passkey: kein Credential auf dem Token speichern
        resident_key_requirement=ResidentKeyRequirement.DISCOURAGED,
        # PIN am Token erzwingen. Designentscheidung fuer die Arbeit:
        # noetig fuer Angriffsfall (b) "PIN raten" im Exposé 3.3.
        user_verification=UserVerificationRequirement.REQUIRED,
    )
    session["state"] = state
    return jsonify(dict(options))


@app.route("/api/register/complete", methods=["POST"])
def register_complete():
    state = session.pop("state", None)
    if state is None:
        abort(400, "Keine laufende Registrierung")
    auth_data = server.register_complete(state, request.get_json())
    credentials.append(auth_data.credential_data)
    app.logger.info(
        "Registriert: AAGUID=%s, Sign-Counter=%s",
        auth_data.credential_data.aaguid,
        auth_data.counter,
    )
    return jsonify(
        status="ok",
        aaguid=str(auth_data.credential_data.aaguid),
        registrierte_tokens=len(credentials),
    )


# --- Anmeldung (Assertion) -------------------------------------------------
@app.route("/api/authenticate/begin", methods=["POST"])
def authenticate_begin():
    if not credentials:
        abort(404, "Noch kein Token registriert")
    options, state = server.authenticate_begin(
        credentials, user_verification=UserVerificationRequirement.REQUIRED
    )
    session["state"] = state
    return jsonify(dict(options))


@app.route("/api/authenticate/complete", methods=["POST"])
def authenticate_complete():
    state = session.pop("state", None)
    if state is None:
        abort(400, "Keine laufende Anmeldung")
    # Wirft eine Exception, wenn Signatur, Challenge, Origin oder RP-ID
    # nicht passen -> Anmeldung schlaegt fehl.
    cred = server.authenticate_complete(state, credentials, request.get_json())
    # TODO (Aufgabe 22): Sign-Counter aus der Antwort pruefen und speichern.
    return jsonify(status="ok", credential_id_kurz=cred.credential_id.hex()[:16])


if __name__ == "__main__":
    # http://localhost gilt im Browser als "secure context", WebAuthn
    # funktioniert dort ohne Zertifikat. HTTPS: siehe README, Abschnitt 4.
    app.run(host="localhost", port=5000, debug=True, ssl_context=("localhost.pem", "localhost-key.pem"))
