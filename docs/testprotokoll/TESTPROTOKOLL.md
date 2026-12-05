<img src="../../static/img/thb-logo.png" alt="Technische Hochschule Brandenburg" height="60">

# Testprotokoll 1: Fehlerfälle der Zwei-Faktor-Anmeldung

Technische Hochschule Brandenburg · Modul Hardware-Sicherheit (Prof. Dr.-Ing. Angela Pohl, WiSe 2026/27) · Projektaufgabe 3.6 Client-Server-2FA mit FIDO2 · Jonas Zerer
Testdatum: 04.12.2026, 19:31–20:03 Uhr

## 1 Ziel und Prüfregel

Geprüft wird, ob die Anmeldung mit Passwort (Stufe 1) und FIDO2-Token (Stufe 2) in allen vorgesehenen Fehlerfällen sicher endet. Jeder der zehn Fälle greift eine andere Stelle der Anmeldekette an.

Ein Fall gilt als **bestanden**, wenn
1. keine Anmeldung zustande kommt,
2. eine verständliche Meldung erscheint und
3. die Anwendung nicht abstürzt.

## 2 Testumgebung

| Komponente | Stand |
|---|---|
| Prototyp | Stand vom 04.12.2026: zweistufige Anmeldung (Passwort + Token-Assertion), vor den Erweiterungen aus Testprotokoll 2 |
| Server | Python, Flask 3.1.3, python-fido2 2.2.1, argon2-cffi 25.1.0; lokal über `https://localhost:5000` (Zertifikat mit mkcert) |
| Relying Party | RP-ID `localhost`, `user_verification = REQUIRED` (PIN am Token Pflicht) |
| Client | Windows 11 64-bit (Windows-Sicherheit als WebAuthn-Dialog), Opera One 141.0.6089.55 (Chromium 158.0.8127.89) |
| Token | Yubico Security Key NFC (FIDO2), Firmware 5.8.0, angeschlossen über USB; FIDO2-PIN gesetzt |
| Testkonto | `zererjonas` mit einem registrierten Token („Token 1“, registriert am 24.11.2026) |

Belege: Screenshots und Server-Logs liegen in diesem Ordner (`docs/testprotokoll`), benannt nach der Fallnummer.

## 3 Ergebnisübersicht

| # | Fall | Erwartet | Beobachtet | Ergebnis |
|---|---|---|---|---|
| 1 | Falsches Passwort | Einheitliche Meldung, kein Token-Dialog | „Benutzername oder Passwort falsch.“, HTTP 401 | bestanden |
| 2 | Unbekannter Benutzername | Dieselbe Meldung wie Fall 1 | Identische Meldung, HTTP 401 | bestanden |
| 3 | Token-Dialog abgebrochen | Nicht angemeldet, Stufe 2 neu startbar | Keine Anmeldung, `/konto` → 302; Neustart ohne erneute Passworteingabe erfolgreich | bestanden |
| 4 | Fremder Authenticator | Abgelehnt | Windows: „Problem bei der Anmeldung mit Ihrem Passkey“; keine Antwort an den Server | bestanden |
| 5 | Falsche Token-PIN | Abgelehnt, Versuche gezählt | „Die PIN ist falsch“; PIN-Zähler im Token 8 → 7 → 6 → 8 | bestanden |
| 6 | Token serverseitig gesperrt | Abgelehnt | „Kein aktiver Token registriert“, HTTP 403, kein Token-Dialog | bestanden |
| 7 | Stufe 2 ohne Passwort | HTTP 403 | HTTP 403 | bestanden |
| 8 | `/konto` ohne Anmeldung | Weiterleitung | Weiterleitung zur Startseite | bestanden |
| 9 | Replay der Token-Antwort | Abgelehnt | 9a: HTTP 400 „schon verwendet“; 9b: HTTP 401, Log „Wrong challenge in response“ | bestanden |
| 10 | Aufruf über 127.0.0.1 | Browser blockiert | SecurityError „This is an invalid domain“, kein Token-Dialog | bestanden |

**Alle zehn Fälle bestanden.** In keinem Fall kam eine Anmeldung zustande, und die Anwendung stürzte in keinem Fall ab.

## 4 Einzelergebnisse

### Fall 1 – Falsches Passwort (19:32)
- **Vorgehen:** Bestehendes Konto `zererjona` mit falschem Passwort.
- **Beobachtung:** Meldung „Benutzername oder Passwort falsch.“, kein Token-Dialog.
- **Log:** `INFO Anmeldung Stufe 1 fehlgeschlagen`, `POST /api/login/password 401`.
- **Belege:** `F01_falsches-passwort.png`, `F01_log.png`

### Fall 2 – Unbekannter Benutzername (19:34)
- **Vorgehen:** Nicht existierender Benutzername `zererjonass`.
- **Beobachtung:** Meldung identisch zu Fall 1, kein Token-Dialog, HTTP 401.
- **Anmerkung:** Bei unbekanntem Benutzernamen prüft der Server das Passwort trotzdem mit Argon2id gegen einen Dummy-Hash (`DUMMY_HASH` in `app.py`). Dadurch entsteht in beiden Fällen eine vergleichbare Antwortverzögerung, sodass sich gültige Benutzernamen auch nicht über die Antwortzeit ermitteln lassen. Eine Laufzeitmessung wurde nicht durchgeführt.
- **Beleg:** `F02_unbekannter-nutzer.png`

### Fall 3 – Token-Dialog abgebrochen (19:35–19:38)
- **Vorgehen:** Richtiges Passwort, im Windows-Dialog „Abbrechen“; danach `/konto` direkt aufgerufen; dann „Token erneut abfragen“.
- **Beobachtung:**
  - Meldung „Token-Dialog abgebrochen oder Zeit abgelaufen.“
  - `/konto` leitet weiter, also nicht angemeldet.
  - Der erneute Versuch gelang ohne erneute Passworteingabe, weil der Zwischenzustand nach Stufe 1 noch gültig war (5 Minuten).
- **Log:**
  - Abbruch: `password 200`, `begin 200`, **kein** `complete`; `GET /konto 302`.
  - Neuer Versuch: `begin 200`, `INFO Angemeldet: user_id=4, sign_count=20`, `complete 200`.
- **Belege:** `F03_token-dialog.png`, `F03_log.png`, `F03_abbruch.png`, `F03_erneut-angemeldet.png`, `F03_erneut-log.png`

### Fall 4 – Fremder Authenticator (19:47)
- **Vorgehen:** YubiKey abgezogen; richtiges Passwort; im Windows-Dialog ein anderer Authenticator gewählt (Windows Hello mit Fingerabdruck).
- **Beobachtung:** Windows meldet „Bei der Anmeldung mit Ihrem Passkey ist ein Problem aufgetreten.“
- **Log:** `password 200`, `begin 200`, **kein** `complete`.
- **Anmerkung:** Die Ablehnung erfolgt schon auf dem Client. Der Server nennt in `allowCredentials` nur die Credential-ID des registrierten YubiKeys, und das fremde Gerät besitzt keinen passenden Schlüssel.
- **Belege:** `F04_fremder-token.png`, `F04_log.png`

### Fall 5 – Falsche Token-PIN (19:50–19:54)
- **Vorgehen:** Richtiges Passwort, dann eine falsche FIDO2-PIN; ein zweiter Fehlversuch bewusst zur Nachverfolgung des Zählers; danach Anmeldung mit richtiger PIN.
- **Beobachtung:** Windows meldet „Die PIN ist falsch. Versuchen Sie es noch einmal.“ Die verbleibenden Versuche zeigt Windows nicht an.
- **Log:** `password 200`, `begin 200`, **kein** `complete`. Der Server erfährt vom Fehlversuch nichts.
- **PIN-Zähler im Token** (abgefragt mit python-fido2, `ClientPin.get_pin_retries()`, PowerShell als Administrator; inzwischen als Skript `tools/pin_versuche.py` im Repository): 8 (Ausgangswert) → 7 nach dem ersten Fehlversuch → 6 nach dem zweiten → 8 nach erfolgreicher Anmeldung.
- **Anmerkung:** Die PIN wird im Token geprüft, und auch die Fehlversuche zählt der Token. Nach 8 Fehlversuchen ist die PIN gesperrt, und nur ein Reset hilft, der alle Credentials auf dem Token löscht.
- **Belege:** `F05_falsche-pin.png`, `F05_log.png`, `F05_pin-versuche.png`, `F05_pin-reset.png`

### Fall 6 – Token serverseitig gesperrt (19:56)
- **Vorgehen:** Credential in der Datenbank gesperrt (`UPDATE credentials SET revoked=1, revoked_at=CURRENT_TIMESTAMP`), dann Anmeldung mit richtigem Passwort.
- **Beobachtung:** Meldung „Für dieses Konto ist kein aktiver Token registriert.“, kein Token-Dialog. Das Konto selbst bleibt bestehen.
- **Log:** `password 200`, `begin 403`.
- **Abschluss:** Danach wieder entsperrt (`revoked=0`).
- **Belege:** `F06_sperren.png`, `F06_gesperrt.png`, `F06_log.png`

### Fall 7 – Stufe 2 ohne Passwort (19:46)
- **Vorgehen:** Ohne vorherige Passwortprüfung in der Browser-Konsole `POST /api/login/begin` gesendet.
- **Beobachtung:** HTTP 403 (FORBIDDEN), kein Token-Dialog.
- **Log:** `POST /api/login/begin 403`.
- **Belege:** `F07_ohne-passwort.png`, `F07_log.png`

### Fall 8 – `/konto` ohne Anmeldung (19:40–19:41)
- **Vorgehen:** Abgemeldet (`POST /logout 302`), dann `https://localhost:5000/konto` direkt aufgerufen.
- **Beobachtung:** Weiterleitung zur Startseite. Die Log-Zeile wurde nicht gesichert.
- **Beleg:** keine Datei

### Fall 9 – Replay der Token-Antwort (19:59–20:01)
- **Vorbereitung:** Ein Hook auf `window.fetch` speichert den Inhalt der Anfrage an `/api/login/complete` in `sessionStorage`. Damit wird ein Mitschnitt durch einen Angreifer simuliert. Danach eine reguläre Anmeldung. Der Mitschnitt umfasst 678 Zeichen, es handelt sich also um eine echte signierte Token-Antwort.
- **9a (Wiederholung in derselben Sitzung):** Die mitgeschnittene Antwort erneut gesendet → HTTP 400, „Keine gueltige laufende Anmeldung (abgelaufen oder schon verwendet).“
- **9b (Angreifer mit bekanntem Passwort):** Abgemeldet; Stufe 1 mit richtigem Passwort; neue Challenge über `begin`; dann die alte Antwort gesendet → HTTP 401, „Token-Pruefung fehlgeschlagen.“
  - Log: `WARNING Anmeldung Stufe 2 abgelehnt: Wrong challenge in response.`
  - Ein Vorversuch um 20:00:58 endete ohne Anmeldung (`begin 403`, `complete 400`), weil Stufe 1 nicht bestanden war.
- **Belege:** `F09_mitschnitt.png`, `F09_mitschnitt-laenge.png`, `F09a_replay.png`, `F09b_replay.png`, `F09b_log.png`

### Fall 10 – Aufruf über 127.0.0.1 (20:03)
- **Vorgehen:** Seite über `https://127.0.0.1:5000` statt `localhost` aufgerufen; Zertifikatswarnung übergangen; Anmeldung mit richtigem Passwort.
- **Beobachtung:** Das Passwort wurde akzeptiert, danach verweigerte der Browser WebAuthn: „Browser verweigert WebAuthn fuer https://127.0.0.1:5000 (This is an invalid domain.)“ (SecurityError). Kein Token-Dialog.
- **Log:** `password 200`, `begin 200`, **kein** `complete`.
- **Anmerkung:** Die Ablehnung erfolgt im Browser, bevor der Token angesprochen wird. Die Prüfung findet also auf dem Client statt und nicht auf dem Server.
- **Belege:** `F10_falsche-domain.png`, `F10_log.png`

## 5 Nebenbeobachtungen

- **Sign-Counter:** Er stieg von 9 (letzte Anmeldung am 24.11.2026) auf 20 (04.12.2026), obwohl am Prototyp nur wenige Anmeldungen stattfanden. Die Ursache ist offen (siehe [Testprotokoll 2](erweiterungen/TESTPROTOKOLL_ERWEITERUNGEN.md), Abschnitt 4). Daraus folgt: Ein Server kann nur prüfen, ob der Zähler **steigt**, nicht ob er um genau 1 steigt.
- **AAGUID:** Sie wird als `00000000-0000-0000-0000-000000000000` gespeichert. Ohne angeforderte Attestation lässt sich das Token-Modell serverseitig nicht feststellen. Inzwischen fordert der Server die Attestation an (siehe Testprotokoll 2).
- **Stufe 1 ohne Sperre:** Fehlversuche bei Stufe 1 werden serverseitig nicht begrenzt; eine Kontosperre ist optional und nicht umgesetzt. Das Raten der PIN begrenzt dagegen die Hardware (Fall 5).
