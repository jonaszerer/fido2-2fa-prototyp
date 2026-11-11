# FIDO2-2FA-Prototyp

Prototyp zur Hausarbeit „Zwei-Faktor-Authentisierung mit FIDO2-Hardware-Token“
im Modul Hardware-Sicherheit (THB MIB 20 W26, Prof. Dr.-Ing. Angela Pohl), Aufgabe 3.6.

| Rolle (WebAuthn) | Umsetzung |
|---|---|
| Relying Party (Server) | Python + Flask + python-fido2 (Yubico) |
| Client | Browser (Chrome/Edge ab Version 129) |
| Authenticator | YubiKey (FIDO2, USB), Benutzerverifikation per PIN |
| Erster Faktor | Passwort (ab Aufgabe 19) |

## 1. Voraussetzungen

- Python 3.11 oder neuer (`python --version`)
- Git (`git --version`)
- aktueller Chrome oder Edge
- YubiKey mit gesetzter FIDO2-PIN

## 2. Installation (Windows, PowerShell)

```powershell
cd "C:\Users\Jonas Zerer\source\fido2-2fa-prototyp"
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

Falls PowerShell das Aktivierungsskript blockiert:
`Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`, danach erneut aktivieren.

## 3. Start

```powershell
python app.py
```

Im Browser **http://localhost:5000** öffnen (nicht 127.0.0.1, siehe unten).

1. „Token registrieren“ → im Windows-Dialog „Sicherheitsschlüssel“ wählen, PIN eingeben, Token berühren
2. „Mit Token anmelden“ → PIN eingeben, Token berühren

**Origin-Bindung prüfen:** Dieselbe Seite über `http://127.0.0.1:5000` aufrufen und
„Mit Token anmelden“ klicken. Der Browser verweigert die Anmeldung
(`SecurityError: This is an invalid domain`), weil das Credential an die RP-ID
`localhost` gebunden ist. Das ist der Mechanismus hinter der Phishing-Resistenz.

## 4. HTTPS (optional)

`http://localhost` gilt im Browser als *secure context*, WebAuthn läuft dort ohne
Zertifikat. Für eine realistischere Demo kann ein lokal vertrauenswürdiges
Zertifikat mit [mkcert](https://github.com/FiloSottile/mkcert) erzeugt werden:

```powershell
mkcert -install
mkcert localhost
```

und in `app.py` `app.run(..., ssl_context=("localhost.pem", "localhost-key.pem"))`
setzen. Zertifikatsdateien nicht committen (`.gitignore`).

## 5. Stand und nächste Schritte

| Projektplan-Nr. | Inhalt | Stand |
|---|---|---|
| 15 | Umgebung, Rauchtest Registrierung + Assertion | ✔ |
| 19 | Benutzerkonto mit Passwort, SQLite, Token als zweiter Faktor | offen |
| 20 | Anmeldung Passwort + Assertion, Fehlerfälle | offen |
| 22 | Attestation, Sign-Counter, Sperrung/Ersatz-Token | offen |
