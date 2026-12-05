<img src="../static/img/thb-logo.png" alt="Technische Hochschule Brandenburg" height="60">

# Administration: Tokens sperren, entsperren und nach Verlust ersetzen

FIDO2-2FA-Prototyp · Technische Hochschule Brandenburg · Modul Hardware-Sicherheit · Projektaufgabe 3.6

Der Prototyp sieht für einen verlorenen oder gestohlenen Token **keinen Selbstbedienungsweg** vor
(keine Recovery-Codes, kein Ersatz-Token ohne Prüfung). Die Wiederherstellung läuft ausschließlich
über die Administration. So entsteht neben FIDO2 kein schwächerer zweiter Weg ins Konto.

Alle Befehle werden im Projektordner bei aktivierter venv ausgeführt:

```powershell
cd "C:\Users\Jonas Zerer\source\fido2-2fa-prototyp"
.\.venv\Scripts\Activate.ps1
```

## 1 Befehlsübersicht (`tools/admin.py`)

| Befehl | Wirkung |
|---|---|
| `python tools/admin.py liste` | Alle Konten mit ihren Tokens anzeigen: Status, Sign-Counter, letzte Nutzung, AAGUID, Attestation, offener Freigabecode |
| `python tools/admin.py sperren <nutzer> "<label>"` | Einen Token sperren, z. B. `"Token 1"` |
| `python tools/admin.py sperren <nutzer> --alle` | Alle aktiven Tokens eines Kontos sperren |
| `python tools/admin.py entsperren <nutzer> "<label>"` | Sperre eines Tokens aufheben, z. B. wenn er wiedergefunden wurde |
| `python tools/admin.py freigabe <nutzer>` | Einmaligen Freigabecode für einen neuen Token ausstellen (24 h gültig) |
| `python tools/admin.py zaehler <nutzer> "<label>" <wert>` | Gespeicherten Sign-Counter setzen, **nur für Tests** der Klon-Erkennung |

Das Label eines Tokens (`Token 1`, `Token 2`, …) steht in der Ausgabe von `liste` und in der Kontoübersicht `/konto`.

**Was eine Sperre bewirkt:** Der Token wird bei der Anmeldung nicht mehr angefragt und nicht mehr
akzeptiert. Das Konto, das Passwort und die übrigen Tokens bleiben unverändert. Ist kein aktiver
Token mehr übrig, meldet die Anmeldung „Fuer dieses Konto ist kein aktiver Token registriert.“
Ein gesperrter Token kann am selben Konto nicht erneut registriert werden; dafür gibt es `entsperren`.

## 2 Prozess: neuer Token nach Verlust

| Schritt | Wer | Was |
|---|---|---|
| 1 | Nutzer | Meldet den Verlust bei der Administration, so schnell wie möglich. |
| 2 | Administration | Sperrt den verlorenen Token sofort: `python tools/admin.py sperren <nutzer> "<label>"` (bei Unklarheit `--alle`). |
| 3 | Administration | Prüft die Identität **auf einem anderen Weg** als dem Konto selbst, z. B. persönlich mit Ausweis, per Rückruf unter einer bekannten Nummer oder über die Vorgesetzte. |
| 4 | Administration | Stellt den Freigabecode aus: `python tools/admin.py freigabe <nutzer>` und übergibt ihn auf diesem geprüften Weg. Der Code wird nur als Argon2id-Hash gespeichert; er erscheint nur einmal in der Ausgabe. |
| 5 | Nutzer | Öffnet die Startseite, klickt unter „Anmelden“ auf **„Token verloren? Neuen Token registrieren“** (direkt: `https://localhost:5000/#token-verloren`) und gibt Benutzername, Passwort und Freigabecode ein. |
| 6 | Nutzer | Registriert den neuen Token: PIN eingeben, Token berühren. |
| 7 | Administration | Kontrolliert mit `python tools/admin.py liste`: alter Token gesperrt, neuer Token aktiv, kein offener Freigabecode mehr. |

**Eigenschaften des Freigabecodes**
- 12 Zeichen in drei Blöcken (`XXXX-XXXX-XXXX`), ohne leicht verwechselbare Zeichen (0/O, 1/I)
- gilt 24 Stunden und **nur einmal**; nach der Verwendung sofort ungültig
- funktioniert nur zusammen mit dem richtigen Passwort; ein neuer `freigabe`-Aufruf ersetzt einen offenen Code
- falscher Code, falsches Passwort und abgelaufener Code ergeben dieselbe Meldung

**Wird der alte Token wiedergefunden:** `python tools/admin.py entsperren <nutzer> "<label>"`.
Er ist dann zusätzlich zum neuen Token aktiv. Wer das nicht möchte, lässt ihn gesperrt.

## 3 Beispiel

```powershell
PS> python tools/admin.py sperren nr22demo --alle
1 Token gesperrt.

PS> python tools/admin.py freigabe nr22demo
Freigabecode fuer nr22demo: ABCD-EFGH-JKLM
Gilt 24 Stunden und nur einmal. Nur nach Identitaetspruefung weitergeben.

# Nutzer richtet den neuen Token ein ...

PS> python tools/admin.py liste
nr22demo (angelegt 2026-12-05 09:10:10)
    - Token 1: GESPERRT, Sign-Counter 3, ...
    - Token 2: aktiv, Sign-Counter 2, ...

PS> python tools/admin.py entsperren nr22demo "Token 1"   # alter Token wiedergefunden
1 Token entsperrt.
```

Der vollständige Ablauf wurde am 05.12.2026 getestet, siehe
[Testprotokoll Nr. 22, Test C](testprotokoll/nr22/TESTPROTOKOLL_NR22.md).

## 4 Grenzen

- Die Identitätsprüfung (Schritt 3) ist ein organisatorischer Schritt; der Prototyp kann sie nicht erzwingen.
- Ohne Administration gibt es keinen Weg zurück ins Konto. Das erzeugt Aufwand je Verlustfall
  und setzt erreichbare Administratoren voraus (Kriterium K8 der Bewertung).
- Die Befehle greifen direkt auf die SQLite-Datenbank zu; eine Protokollierung der
  Admin-Aktionen (wer hat wann gesperrt) gibt es im Prototyp nicht.
