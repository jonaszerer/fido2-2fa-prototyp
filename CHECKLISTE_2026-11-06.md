# Checkliste Fr 06.11.2026 – Prototyp starten (Projektplan Nr. 15, ca. 2 h)

Ziel des Tages: Am Ende registriert sich dein YubiKey am eigenen Server und eine
Anmeldung damit klappt. Alles Weitere (Passwort, Datenbank, Sperrung) kommt ab 13.11.

> Nebenbei für die Kosten-Nutzen-Bewertung: Notier dir zu jedem Block die
> tatsächliche Zeit und jede Hürde (Tabelle ganz unten). Das ist echter Messwert
> für „Implementierungs- und Administrationsaufwand“.

## A. Werkzeuge prüfen (10 min)
- [ ] `python --version` → mindestens 3.11 (Anaconda ist vorhanden; ein normales venv genügt)
- [ ] `git --version` → sonst Git for Windows installieren
- [ ] VS Code mit Python-Erweiterung
- [ ] Chrome oder Edge aktuell (Version ≥ 129: `chrome://version`)

## B. YubiKey vorbereiten (20 min)
- [ ] Yubico Authenticator installieren und **als Administrator** starten (unter Windows sonst kein FIDO-Zugriff)
- [ ] Modell und Firmware-Version notieren → gehört in die Arbeit (Token-Beschreibung)
- [ ] FIDO2-PIN setzen (Yubico Authenticator → Passkeys/FIDO2, alternativ Windows: Einstellungen → Konten → Anmeldeoptionen → Sicherheitsschlüssel)
- [ ] PIN-Wiederholungszähler ansehen und notieren. Quelle für die Arbeit: CTAP-2.1-Spezifikation der FIDO Alliance, Abschnitt zur clientPIN (relevant für Angriffsfall b „PIN raten“)

## C. Projekt einrichten (20 min)
- [ ] Ordner `fido2-2fa-prototyp` aus OneDrive nach `C:\Users\Jonas Zerer\source\` kopieren
      (venv und `.git` vertragen sich schlecht mit OneDrive-Synchronisation)
- [ ] venv anlegen und Pakete installieren (README Abschnitt 2)
- [ ] `git init`, `git add .`, `git commit -m "Rauchtest FIDO2-Umgebung"`
- [ ] Optional: privates GitHub-Repository als Backup (später Abgabe Code-Basis als Link/ZIP)

## D. Rauchtest mit echtem Token (30 min)
- [ ] `python app.py`, http://localhost:5000 öffnen
- [ ] Token registrieren → Ausgabe zeigt `status: ok` und eine AAGUID
- [ ] Mit Token anmelden → `status: ok`
- [ ] Gegenprobe über http://127.0.0.1:5000 → Anmeldung muss fehlschlagen
- [ ] Screenshots von allen drei Schritten (Material für Methodik-Kapitel und Folien)
- [ ] Notieren: Wie viele Klicks/Schritte und Sekunden dauert eine Anmeldung? (erste Nutzbarkeitsdaten)

## E. Abschluss (10 min)
- [ ] Projektplan Nr. 15 auf „erledigt“ setzen, Notiz mit Datum
- [ ] Offene Fragen für die Sprechstunde am 12.11. notieren
- [ ] Optional: HTTPS mit mkcert (README Abschnitt 4), sonst auf später verschieben

## Denkfragen für die nächste Etappe (13./14.11.)
Diese musst du ohnehin in der Arbeit begründen, also lieber jetzt kurz drüber nachdenken:
1. Der Server verlangt Passwort **und** PIN am Token. Wie viele Faktoren sind das genau, und welcher Kategorie (Wissen/Besitz/Inhärenz) gehört die PIN an? Was spräche dafür, die PIN wegzulassen?
2. Wie speicherst du das Passwort sicher (Stichwort: Hash-Verfahren mit Salt)?
3. Was muss in der Datenbank pro Token stehen, damit du es im Angriffsfall c gezielt sperren kannst?
4. Warum ist `resident_key_requirement=DISCOURAGED` für einen *zweiten* Faktor passend, und was würde sich bei Passkeys ändern?

## Aufwandsprotokoll
| Block | geplant | tatsächlich | Hürden / Notizen |
|---|---|---|---|
| A Werkzeuge | 10 min | | |
| B YubiKey | 20 min | | |
| C Projekt | 20 min | | |
| D Rauchtest | 30 min | | |
| E Abschluss | 10 min | | |
