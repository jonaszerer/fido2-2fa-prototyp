<p align="left">
  <img src="static/img/thb-logo.png" alt="Technische Hochschule Brandenburg – University of Applied Sciences" height="70">
</p>

# FIDO2-2FA-Prototyp

Prototyp zur Hausarbeit „Zwei-Faktor-Authentisierung mit FIDO2-Hardware-Token“

| | |
|---|---|
| **Hochschule** | Technische Hochschule Brandenburg, Fachbereich Informatik und Medien |
| **Studiengang** | Bachelor IT-Sicherheit |
| **Modul** | Hardware-Sicherheit, Wintersemester 2026/27 |
| **Lehrende** | Prof. Dr.-Ing. Angela Pohl |
| **Projektaufgabe** | 3.6 Client-Server-2FA-Demo mit FIDO2 |
| **Autor** | Jonas Zerer |

> **Aufgabenstellung (3.6):** Eine Client-Server-Zwei-Faktor-Authentisierung aufsetzen,
> bei der der zweite Faktor über ein FIDO2-Token erfolgt; ein geeignetes Token auswählen
> sowie Nutzbarkeit und Risiken des Systems bewerten. Das System soll als Leitfaden für
> weiterführende Anwendungen dienen.

**Bewertete Bestandteile im Modul:** Exposé, Einleitung, Literaturrecherche,
Präsentation mit Demonstration des Prototyps, **Code-Basis (dieses Repository)**,
Hausarbeit und Reflexion zum Einsatz von KI-Tools.

Ein Benutzer meldet sich in **zwei Stufen** an: zuerst mit Passwort (Wissen), dann mit
einem FIDO2-Hardware-Token samt PIN (Besitz). Erst wenn beide Stufen bestanden sind,
gilt er als angemeldet.

| Rolle (WebAuthn) | Umsetzung |
|---|---|
| Relying Party (Server) | Python, Flask, python-fido2 (Yubico), SQLite |
| Client | Chromium-basierter Browser (getestet: Opera One 141 / Chromium 158 unter Windows 11) |
| Authenticator | Yubico Security Key NFC (FIDO2, Firmware 5.8.0), Benutzerverifikation per PIN |
| Erster Faktor | Passwort, gespeichert als Argon2id-Hash |

![Architekturüberblick](docs/architektur/1_ueberblick.svg)

Aufbau, Datenflüsse, Abläufe von Registrierung und Anmeldung sowie das Datenmodell:
[`docs/ARCHITEKTUR.md`](docs/ARCHITEKTUR.md).

## 1. Voraussetzungen

- Python 3.11 oder neuer (`python --version`)
- Git (`git --version`)
- aktueller Chromium-basierter Browser (getestet mit Opera One 141 / Chromium 158; die nativen JSON-Funktionen der WebAuthn-API werden ab Chromium 129 benötigt)
- [mkcert](https://github.com/FiloSottile/mkcert) für das lokale HTTPS-Zertifikat
- YubiKey (oder ein anderer FIDO2-Token) mit gesetzter FIDO2-PIN

## 2. Installation (Windows, PowerShell)

```powershell
git clone https://github.com/jonaszerer/fido2-2fa-prototyp.git
cd fido2-2fa-prototyp
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

Falls PowerShell das Aktivierungsskript blockiert:
`Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`, danach erneut aktivieren.

**Zertifikat erzeugen** (einmalig, im Projektordner):

```powershell
mkcert -install
mkcert -cert-file localhost.pem -key-file localhost-key.pem localhost
```

Die Dateien `localhost.pem` und `localhost-key.pem` werden von `app.py` beim Start
erwartet und sind per `.gitignore` vom Repository ausgeschlossen.

## 3. Start

```powershell
.\.venv\Scripts\Activate.ps1
python app.py
```

Im Browser **https://localhost:5000** öffnen, nicht `127.0.0.1` (siehe Abschnitt 5).
Für die Entwicklung lässt sich der Debug-Modus (automatisches Neuladen) mit
`$env:FLASK_DEBUG = "1"` vor dem Start einschalten.
Die Datenbank `instance/app.db` wird beim ersten Start automatisch angelegt.

## 4. Demo-Ablauf

**Registrierung**
1. Benutzername (3–32 Zeichen) und Passwort (12–128 Zeichen) eingeben.
2. „1. Konto anlegen & Token registrieren“ klicken.
3. Im Windows-Dialog „Sicherheitsschlüssel“ wählen, PIN eingeben, Token berühren.
4. Optional direkt danach: „Weiteren Token für dieses Konto registrieren“, z. B. einen Ersatz-Token.

**Anmeldung**
1. Benutzername und Passwort eingeben und „Anmelden“ klicken (Stufe 1).
2. PIN eingeben und Token berühren (Stufe 2).
3. Die Seite `/konto` zeigt die registrierten Tokens mit AAGUID, Sign-Counter und Status.
4. Mit „Abmelden“ endet die Sitzung.

Wird der Token-Dialog abgebrochen, startet „Token erneut abfragen“ Stufe 2 neu,
ohne erneute Passworteingabe, solange der Zwischenzustand gültig ist (5 Minuten).

**Neuer Token nach Verlust (Admin-Prozess)**
1. Die Administration sperrt den verlorenen Token und stellt nach einer Identitätsprüfung
   einen Freigabecode aus.
2. Auf der Startseite unter „Anmelden“ auf **„Token verloren? Neuen Token registrieren“** klicken
   und Benutzername, Passwort und Freigabecode eingeben.
3. Neuen Token wie bei der Registrierung einrichten. Der Code gilt 24 Stunden und nur einmal.

Den vollständigen Prozess mit allen Befehlen beschreibt [`docs/ADMINISTRATION.md`](docs/ADMINISTRATION.md).

## 5. Sicherheitsmerkmale

| Merkmal | Umsetzung | Zweck |
|---|---|---|
| Passwortspeicherung | Argon2id (argon2-cffi, Standardparameter: t=3, m=64 MiB, p=4) | Hashes sind teuer zu knacken |
| Passwortregel | 12–128 Zeichen, keine Komplexitätsregeln | Länge vor Komplexität nach NIST SP 800-63B |
| Einheitliche Fehlermeldung | „Benutzername oder Passwort falsch.“ plus Argon2-Prüfung gegen einen Dummy-Hash bei unbekanntem Nutzer | keine User Enumeration, weder über die Meldung noch über die Antwortzeit |
| Zweistufige Anmeldung | nach Stufe 1 nur `pending_user_id` (5 min), Anmeldung erst nach Stufe 2 | Passwort allein reicht nicht |
| PIN am Token | `user_verification = REQUIRED` | Token allein reicht nicht; Fehlversuche zählt der Token selbst |
| Challenge | serverseitig gespeichert, einmalig und 5 min gültig | Schutz gegen Replay |
| RP-ID-Bindung | Credential gebunden an `localhost` | Phishing-Resistenz: andere Domains erhalten keine Signatur |
| WebAuthn-User-ID | 32 Zufallsbytes, kein Name, keine E-Mail-Adresse | keine personenbezogenen Daten im Token |
| Token-Sperre | Spalte `revoked` in `credentials`, gesetzt über `tools/admin.py` | verlorenen Token sperren, ohne das Konto zu löschen |
| Wiederherstellung | nur über die Administration: Sperre + einmaliger Freigabecode (Argon2id-Hash, 24 h gültig) | kein schwächerer Ersatzweg neben FIDO2 (z. B. keine phishbaren Recovery-Codes) |
| Sign-Counter-Prüfung | Anmeldung wird abgelehnt, wenn der Zähler nicht steigt (Ausnahme: Tokens ohne Zähler melden 0) | Hinweis auf einen geklonten Token |
| Attestation | `attestation = direct`; Signatur des Attestation-Statements wird geprüft, Format und Zertifikat (Hersteller/Modell) werden gespeichert | Organisation sieht, welches Token-Modell registriert wurde |
| Sitzung | `session.clear()` vor dem Setzen von `user_id` | Schutz gegen Session Fixation |
| Kein Passkey | `resident_key = DISCOURAGED` | Token dient nur als zweiter Faktor |

Die RP-ID lässt sich über die Umgebungsvariable `RP_ID` ändern (Standard: `localhost`).

**Origin-Bindung selbst prüfen:** Dieselbe Seite über `https://127.0.0.1:5000` aufrufen
und anmelden. Der Browser verweigert die Token-Abfrage
(`SecurityError: This is an invalid domain`), weil das Credential an `localhost` gebunden ist.

## 6. Projektstruktur

```
app.py               Flask-Anwendung: Registrierung, Anmeldung (2 Stufen), /konto
db.py                SQLite-Verbindung und Initialisierung
schema.sql           Tabellen users und credentials
static/webauthn.js   Browser-Seite: WebAuthn-Aufrufe und Fehlermeldungen
templates/           base.html (Kopf-/Fußzeile im TH-Brandenburg-Design),
                     index.html (Registrierung + Anmeldung), konto.html
static/thb.css       Gestaltung nach den Logofarben der TH Brandenburg
static/img/          Logo der TH Brandenburg
docs/ARCHITEKTUR.md  Architektur: Komponenten, Datenflüsse, Abläufe, Datenmodell
docs/architektur/    Diagramme als SVG/PNG
docs/ADMINISTRATION.md  Sperren, Entsperren, Prozess „neuer Token nach Verlust“
docs/testprotokoll/  Testprotokoll 1 (10 Fehlerfälle) und Testprotokoll 2 (erweiterungen/), jeweils mit Screenshots
tools/pin_versuche.py  Abfrage der verbleibenden PIN-Versuche am Token
tools/admin.py       Administration: Tokens sperren/entsperren, Freigabecode, Konten auflisten
instance/app.db      Datenbank (lokal, nicht im Repository)
```

## 7. API

| Methode und Pfad | Zweck | Voraussetzung |
|---|---|---|
| `POST /api/account/create` | Konto mit Passwort anlegen | – |
| `POST /api/register/begin` / `complete` | Token für das gerade angelegte Konto registrieren | Konto in dieser Sitzung angelegt |
| `POST /api/reenroll` | Neu-Registrierung nach Verlust freischalten | Passwort + gültiger Freigabecode |
| `POST /api/login/password` | Stufe 1: Passwort prüfen | – |
| `POST /api/login/begin` / `complete` | Stufe 2: Token-Assertion | Stufe 1 bestanden (sonst HTTP 403) |
| `GET /konto` | Geschützter Bereich | angemeldet (sonst Weiterleitung) |
| `POST /logout` | Abmelden | – |

## 8. Tests

Die zehn Fehlerfälle (falsches Passwort, unbekannter Nutzer, Abbruch, fremder Token,
falsche PIN, gesperrter Token, Stufe 2 ohne Passwort, `/konto` ohne Anmeldung, Replay,
falsche Domain) wurden am 04.12.2026 manuell durchgeführt und alle bestanden.
Details und Belege: [`docs/testprotokoll/TESTPROTOKOLL.md`](docs/testprotokoll/TESTPROTOKOLL.md).

Attestation, Klon-Erkennung über den Sign-Counter und die Wiederherstellung nach Token-Verlust
wurden am 05.12.2026 getestet und bestanden:
[`docs/testprotokoll/erweiterungen/TESTPROTOKOLL_ERWEITERUNGEN.md`](docs/testprotokoll/erweiterungen/TESTPROTOKOLL_ERWEITERUNGEN.md).

**Administration** (im Projektordner, venv aktiv; Details und Prozess in [`docs/ADMINISTRATION.md`](docs/ADMINISTRATION.md)):

```powershell
python tools/admin.py liste                          # Konten und Tokens
python tools/admin.py sperren zererjonas --alle       # alle Tokens eines Kontos sperren
python tools/admin.py sperren zererjonas "Token 1"    # einen Token sperren
python tools/admin.py entsperren zererjonas "Token 1"
python tools/admin.py freigabe zererjonas             # Freigabecode für einen neuen Token
```

**Klon-Erkennung testen:** Gespeicherten Sign-Counter über den aktuellen Stand setzen,
dann anmelden. Die Anmeldung muss scheitern, im Log steht
`Sign-Counter nicht gestiegen … moeglicher Klon`. Danach den Wert wieder zurücksetzen,
z. B. auf 0.

```powershell
python tools/admin.py zaehler zererjonas "Token 1" 100000
python tools/admin.py zaehler zererjonas "Token 1" 0
```

Verbleibende PIN-Versuche des Tokens abfragen (Testprotokoll Fall 5). Der Zähler liegt
im Token: Jeder Fehlversuch senkt ihn um 1, eine richtige PIN setzt ihn auf 8 zurück.
Unter Windows nur in einer PowerShell **als Administrator**:

```powershell
& ".venv\Scripts\python.exe" tools\pin_versuche.py
```

Ausgabe z. B. `YubiKey …: PIN-Versuche uebrig: 8`. Das Skript fragt nur den Zähler ab,
es sendet keine PIN und verändert nichts.

## 9. Funktionsumfang und Einschränkungen

**Umgesetzt und getestet**
- Registrierung: Konto mit Passwort (Argon2id) und FIDO2-Token mit PIN als zweitem Faktor
- Anmeldung in zwei Stufen: Passwort, dann Token-Assertion mit PIN
- Zehn Fehlerfälle, u. a. Replay, falsche Domain, fremder Token, gesperrter Token (Testprotokoll 1)
- Attestation, Klon-Erkennung über den Sign-Counter, Wiederherstellung nach Token-Verlust per Admin-Prozess (Testprotokoll 2)

**Bekannte Einschränkungen**
- Die Attestation-Kette wird nicht gegen die Wurzelzertifikate der Hersteller geprüft (z. B. FIDO Metadata Service); eine Liste zugelassener Token-Modelle gibt es nicht.
- Lehnt der Nutzer im Browser die Weitergabe der Token-Angaben ab, wird die Registrierung mit Attestation „none“ trotzdem akzeptiert.
- Tokens, die vor dem 05.12.2026 registriert wurden, haben keine Attestation-Angaben (AAGUID aus Nullen).
- Ohne Administration gibt es keinen Weg zurück ins Konto (bewusste Entscheidung, siehe Wiederherstellung).
- Fehlversuche bei Stufe 1 werden serverseitig nicht begrenzt (keine Kontosperre).
- Challenge-States liegen im Arbeitsspeicher; nach einem Neustart sind laufende Vorgänge und Sitzungen ungültig.
- Nur für den lokalen Demo-Betrieb gedacht (Flask-Entwicklungsserver); der Debug-Modus ist standardmäßig aus.


## 10. Einsatz von KI-Werkzeugen

Bei der Erstellung wurde der KI-Assistent **Claude (Anthropic)** eingesetzt, und zwar für:

- **Programmcode:** Entwürfe und Überarbeitungen, u. a. für Attestation, Sign-Counter-Prüfung,
  das Administrationswerkzeug und die Gestaltung der Oberfläche
- **Tests:** einen automatisierten Vorab-Test mit nachgebautem Authenticator sowie die Anleitung
  durch die manuellen Testfälle
- **Dokumentation:** Formulierung und Optimierung von README, Testprotokollen und Architekturdiagrammen

Konzeption, Designentscheidungen (z. B. PIN-Pflicht am Token, Wiederherstellung nur über die
Administration), die Durchführung aller Tests mit dem echten Token sowie die Bewertung lagen beim
Autor. Alle Inhalte wurden vom Autor selbst geprüft und validiert; KI-Vorschläge wurden nicht
ungeprüft übernommen. Näheres enthält die Reflexion zum Einsatz von KI-Tools in der Hausarbeit.

---

<sub>Das Logo der Technischen Hochschule Brandenburg ist Eigentum der Hochschule und wird hier
ausschließlich im Rahmen der Studienleistung verwendet. Gestaltung angelehnt an die Vorlagen
des Fachbereichs Informatik und Medien.</sub>
