"""Verbleibende FIDO2-PIN-Versuche des angeschlossenen Tokens anzeigen.

Hilfsskript zum FIDO2-2FA-Prototyp (Testprotokoll Fall 5, Angriffsfall b).
Der Zaehler liegt im Token selbst: Jeder Fehlversuch senkt ihn um 1, eine
richtige PIN setzt ihn wieder auf den Startwert (YubiKey: 8). Bei 0 ist die
FIDO2-PIN gesperrt; nur ein Reset hilft, der alle Credentials auf dem Token loescht.

Aufruf unter Windows in einer PowerShell ALS ADMINISTRATOR
(ohne Admin-Rechte verweigert Windows den direkten Zugriff auf FIDO-Geraete):

    & ".venv\\Scripts\\python.exe" tools\\pin_versuche.py

Das Skript fragt nur den Zaehler ab; es sendet keine PIN und veraendert nichts.
"""
import sys

from fido2.ctap2 import ClientPin, Ctap2
from fido2.hid import CtapHidDevice


def main() -> int:
    devices = list(CtapHidDevice.list_devices())
    if not devices:
        print("Kein FIDO2-Token gefunden. Steckt der Token, und laeuft die "
              "PowerShell als Administrator?")
        return 1
    for dev in devices:
        retries = ClientPin(Ctap2(dev)).get_pin_retries()[0]
        name = getattr(dev.descriptor, "product_name", None) or "FIDO2-Token"
        print(f"{name}: PIN-Versuche uebrig: {retries}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
