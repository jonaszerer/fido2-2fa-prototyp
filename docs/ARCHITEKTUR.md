<img src="../static/img/thb-logo.png" alt="Technische Hochschule Brandenburg" height="60">

# Architektur des FIDO2-2FA-Prototyps

FIDO2-2FA-Prototyp · Technische Hochschule Brandenburg · Modul Hardware-Sicherheit · Projektaufgabe 3.6

Dieses Dokument gibt einen Überblick aus großer Flughöhe: welche Komponenten es gibt,
wie sie miteinander sprechen und welche Daten wo liegen. Der Überblick liegt als
Grafik in [`architektur/`](architektur/) (SVG und PNG, z. B. für Folien und Hausarbeit). Die
Abläufe und das Datenmodell sind in [Mermaid](https://mermaid.js.org/) geschrieben und werden
auf GitHub direkt angezeigt; als PNG liegen sie ebenfalls in `architektur/`.

## 1 Überblick: Komponenten und Datenflüsse

![Architekturüberblick: Rechner des Nutzers mit Browser, Windows-Sicherheit und YubiKey; Server mit Endpunkten, python-fido2, argon2-cffi und Challenge-Speicher; SQLite-Datenbank und Administrationswerkzeug](architektur/1_ueberblick.svg)

| Komponente | Rolle (WebAuthn) | Aufgabe | Was dort **nicht** liegt |
|---|---|---|---|
| Browser | Client | Zeigt die Seiten, ruft die WebAuthn-API auf, prüft die Domain (Origin) | kein Passwort, kein Schlüssel gespeichert |
| Windows-Sicherheit | Client (Plattform) | Dialog für PIN und Berühren, spricht CTAP2 mit dem Token | – |
| YubiKey | Authenticator | Erzeugt und hält die privaten Schlüssel, prüft die PIN, signiert | Passwort, Benutzerdaten des Servers |
| Flask-Server | Relying Party | Prüft Passwort, Challenge, Signatur, Domain, Sign-Counter, Attestation | private Schlüssel, PIN |
| SQLite | – | Konten, Passwort-Hashes, öffentliche Schlüssel, Token-Status | Klartext-Passwörter, PIN, private Schlüssel |
| `tools/admin.py` | – | Sperren, Entsperren, Freigabecode nach Verlust | – |

**Zwei Faktoren, zwei Prüfstellen:** Das Passwort (Wissen) prüft der **Server** gegen den
Argon2id-Hash. Die PIN prüft allein der **Token**; der Server erfährt nur über das UV-Flag in
der signierten Antwort, *dass* sie geprüft wurde. Der private Schlüssel verlässt den Token nie.

## 2 Ablauf der Registrierung

```mermaid
sequenceDiagram
    autonumber
    actor N as Nutzer
    participant B as Browser
    participant T as YubiKey
    participant S as Server
    participant D as SQLite

    N->>B: Benutzername, Passwort
    B->>S: POST /api/account/create
    S->>D: Konto anlegen (Argon2id-Hash, zufällige User-ID)
    B->>S: POST /api/register/begin
    S-->>B: Challenge, RP-ID "localhost", Attestation "direct", PIN Pflicht
    B->>T: Schlüsselpaar erzeugen (CTAP2), PIN + Berühren
    T-->>B: Öffentlicher Schlüssel, Credential-ID, Attestation (signiert)
    B->>S: POST /api/register/complete
    S->>S: Challenge, Origin, RP-ID, PIN-Flag und Attestation prüfen
    S->>D: Öffentlichen Schlüssel, AAGUID, Hersteller, Sign-Counter speichern
    S-->>B: Token registriert
```

## 3 Ablauf der Anmeldung (zwei Stufen)

```mermaid
sequenceDiagram
    autonumber
    actor N as Nutzer
    participant B as Browser
    participant T as YubiKey
    participant S as Server
    participant D as SQLite

    rect rgba(216, 3, 61, 0.08)
    Note over B,S: Stufe 1 – Wissen
    N->>B: Benutzername, Passwort
    B->>S: POST /api/login/password
    S->>D: Hash laden, Argon2id prüfen
    S-->>B: ok – Zwischenzustand (noch NICHT angemeldet, 5 min)
    end

    rect rgba(0, 0, 0, 0.05)
    Note over B,S: Stufe 2 – Besitz (+ PIN im Token)
    B->>S: POST /api/login/begin
    S-->>B: Neue Challenge, erlaubte Credential-IDs (nur nicht gesperrte)
    B->>T: Signatur anfordern (CTAP2), PIN + Berühren
    T->>T: PIN prüfen, Zähler erhöhen, Challenge + Domain-Hash signieren
    T-->>B: Signierte Antwort
    B->>S: POST /api/login/complete
    S->>S: Challenge (einmalig), Origin, Signatur, PIN-Flag, Sign-Counter prüfen
    S->>D: Sign-Counter und letzte Nutzung speichern
    S-->>B: Angemeldet (neue Sitzung) → /konto
    end
```

Jeder Schritt hat eine Gegenprobe im [Testprotokoll 1](testprotokoll/TESTPROTOKOLL.md),
z. B. Stufe 2 ohne Stufe 1 (Testfall 7), Wiederverwendung einer Antwort (Testfall 9) oder
eine falsche Domain (Testfall 10).

## 4 Datenmodell

```mermaid
erDiagram
    USERS ||--o{ CREDENTIALS : "besitzt"
    USERS {
        int id PK
        text username "eindeutig"
        blob user_handle "32 Zufallsbytes, an den Token"
        text password_hash "Argon2id"
        text reenroll_hash "Freigabecode, Argon2id"
        text reenroll_expires "Ablauf (24 h)"
        text created_at
    }
    CREDENTIALS {
        int id PK
        int user_id FK
        blob credential_id "vom Token vergeben"
        blob credential_data "öffentlicher Schlüssel"
        int sign_count "Klon-Erkennung"
        text aaguid "Token-Modell"
        text attestation_fmt "packed, none, ..."
        text attestation_info "Hersteller laut Zertifikat"
        int revoked "Sperre bei Verlust"
        text label
        text last_used_at
    }
```

Ein Konto kann mehrere Tokens haben. Gesperrte Tokens bleiben gespeichert (`revoked = 1`),
damit nachvollziehbar ist, welcher Token wann gesperrt wurde, und damit derselbe Token nicht
unbemerkt erneut registriert wird. Den Ablauf nach einem Verlust beschreibt
[`ADMINISTRATION.md`](ADMINISTRATION.md).
