<img src="../../../static/img/thb-logo.png" alt="Technische Hochschule Brandenburg" height="60">

# Testprotokoll 2: Attestation, Sign-Counter und Wiederherstellung

Technische Hochschule Brandenburg · Modul Hardware-Sicherheit (Prof. Dr.-Ing. Angela Pohl, WiSe 2026/27) · Projektaufgabe 3.6 Client-Server-2FA mit FIDO2 · Jonas Zerer
Testdatum: 05.12.2026, 10:10–10:24 Uhr

## 1 Ziel

Geprüft werden drei Erweiterungen, die nach Testprotokoll 1 hinzugekommen sind:

| # | Erweiterung | Erwartung |
|---|---|---|
| A | Attestation (`attestation = direct`) | Der Server erhält und speichert Format, Hersteller und Zertifikat des Tokens. |
| B | Sign-Counter-Prüfung | Eine Anmeldung, bei der der Zähler nicht steigt, wird abgelehnt (Klon-Verdacht). |
| C | Wiederherstellung per Admin-Prozess | Ein gesperrter Token ist unbrauchbar; mit Passwort und einmaligem Freigabecode lässt sich ein neuer Token einrichten. |

Testumgebung wie im [Testprotokoll 1](../TESTPROTOKOLL.md). Zusätzlich: Windows Hello (Fingerabdruck) als zweiter Authenticator. Code-Stand vom 05.12.2026 (Attestation, Sign-Counter-Prüfung, `tools/admin.py`).

## 2 Ergebnisübersicht

| # | Test | Beobachtet | Ergebnis |
|---|---|---|---|
| A | Registrierung mit YubiKey (Konto `nr22demo`) | Format `packed`, Zertifikat „Yubico AB – Yubico FIDO EE Serial 786998773“, Aussteller „Yubico FIDO Attestation B2 1“, AAGUID `0f083f18-4105-43a8-ad69-24e812e38141` | bestanden |
| B | Gespeicherten Sign-Counter auf 100000 gesetzt, dann angemeldet | HTTP 401, Log „Sign-Counter nicht gestiegen (gespeichert 100000, erhalten 40) – moeglicher Klon“ | bestanden |
| C | Token gesperrt → Freigabecode → neuer Token (Windows Hello) → Anmeldung | Gesperrt: „kein aktiver Token“; Neu-Registrierung mit Code erfolgreich; Anmeldung mit Windows Hello erfolgreich; Kontoübersicht zeigt Token 1 gesperrt, Token 2 aktiv | bestanden |

## 3 Einzelergebnisse

### A – Attestation (10:12)
- **Vorgehen:** Neues Konto `nr22demo` angelegt und den YubiKey registriert.
- **Ergebnis:** `attestation: packed`; Signatur des Attestation-Statements gültig; Zertifikatskette nicht gegen die Herstellerwurzel geprüft. Sign-Counter des neuen Credentials: 3. Serverprüfung 53 ms.
- **Beobachtung:** Der Browser (Opera One 141 / Chromium 158 unter Windows 11, `localhost`) hat die Attestation **ohne zusätzliche Nachfrage** an den Server übermittelt.
- **Beleg:** `T2_A_attestation.png`

### B – Klon-Erkennung über den Sign-Counter (10:14)
- **Vorgehen:** `python tools/admin.py zaehler zererjonas "Token 1" 100000`, danach Anmeldung als `zererjonas` mit dem YubiKey. Abschließend Zähler auf 0 zurückgesetzt.
- **Beobachtung:** Seite: „Token-Pruefung fehlgeschlagen.“ (bewusst allgemein).
- **Log:** `password 200`, `begin 200`, `WARNING Anmeldung Stufe 2 abgelehnt: Sign-Counter nicht gestiegen (gespeichert 100000, erhalten 40) - moeglicher Klon, user_id=4`, `complete 401`.
- **Belege:** `T2_B_klon-meldung.png`, `T2_B_klon-log.png`

### C – Wiederherstellung per Admin-Prozess (10:20–10:24)
- **Vorgehen:**
  1. `python tools/admin.py sperren nr22demo --alle`
  2. Anmeldeversuch als `nr22demo` → „Fuer dieses Konto ist kein aktiver Token registriert.“
  3. `python tools/admin.py freigabe nr22demo` → einmaliger Freigabecode, 24 h gültig
  4. Startseite „Neuen Token einrichten (nach Verlust)“: Benutzername, Passwort, Code
  5. Als neuen Authenticator Windows Hello (Fingerabdruck) registriert, da der gesperrte YubiKey nicht erneut registriert werden darf
  6. Anmeldung mit Windows Hello
- **Ergebnis:**
  - Neuer Token: AAGUID `6028b017-b1d4-4c02-b4b3-afcdafc96bb2`, `packed`, **Selbst-Attestation ohne Zertifikat**, Sign-Counter 0 bei der Registrierung, 2 nach der Anmeldung.
  - Kontoübersicht: Token 1 (YubiKey) gesperrt, Token 2 (Windows Hello) aktiv.
- **Belege:** `T2_C_gesperrt.png`, `T2_C_freigabecode.png`, `T2_C_freigabe-formular.png`, `T2_C_windows-hello.png`, `T2_C_neuer-token.png`, `T2_C_konto.png`

Ergänzend im Software-Test (vor dem Live-Test, mit nachgebautem Authenticator): Eine gefälschte Attestation-Signatur führte zur Ablehnung der Registrierung; ein falscher Freigabecode wurde abgelehnt; ein bereits verwendeter Code war nicht erneut nutzbar.

## 4 Beobachtungen für die Bewertung

| Merkmal | YubiKey (Hardware-Token) | Windows Hello (Plattform-Authenticator) |
|---|---|---|
| Attestation | Herstellerzertifikat (Yubico) | nur Selbst-Attestation, kein Zertifikat |
| Sign-Counter | zählt, teils in Sprüngen > 1 (20 → 40) | beginnt bei 0, zählt danach (2) |
| Speicherort des Schlüssels | im Token | auf dem Windows-Gerät; Windows legt laut Dialog einen „Hauptschlüssel“ an, obwohl der Server keinen anfordert (`resident_key = discouraged`) |

- **Sign-Counter:** Die Schrittweite ist herstellerabhängig. Warum der Zähler des YubiKeys um mehr als 1 je Anmeldung steigt, konnte nicht geklärt werden; die Prüfung im Prototyp verlangt daher nur einen Anstieg.
- **Attestation:** Nur beim Hardware-Token kann eine Organisation das Modell anhand eines Herstellerzertifikats erkennen. Eine Prüfung gegen die Wurzelzertifikate der Hersteller (z. B. FIDO Metadata Service) und eine Liste zugelassener Modelle sind nicht umgesetzt.
- **Wiederherstellung:** Ohne Administration gibt es keinen Weg zurück ins Konto. Das vermeidet einen schwächeren Ersatzweg, erzeugt aber Aufwand je Verlustfall (Sperre, Identitätsprüfung, Code ausstellen).
