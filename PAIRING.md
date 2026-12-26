# Ein Gerät für Statusabfragen anmelden

Die Einrichtung läuft lokal beim Betreiber. Sie erteilt dem Konto `observer`
ausschließlich die Operation `summary`. Mögliche Ziele sind `tower`, `hermes`,
`mac` und `windows`. In diesem Beispiel steht die reservierte Testadresse für
einen eigenen, bereits eingerichteten SSH-Endpunkt mit festem Befehl `probe`.

## Leeres Profil anlegen

Ein privates Verzeichnis außerhalb des Checkouts wählen. Die folgenden Befehle
in derselben Shell mit aktivierter Python-Umgebung ausführen.

```sh
export TOWERBRIDGE_CONFIG="$(mktemp -d)/config"
export TOWERBRIDGE_STATE="$(dirname "$TOWERBRIDGE_CONFIG")/state"
mkdir -m 700 "$TOWERBRIDGE_STATE"
python pair_device.py --config "$TOWERBRIDGE_CONFIG" init
```

Der Befehl erzeugt ein neues lokales Token mit Modus 0600. Vorhandene Profile
bleiben erhalten. Die Konfiguration in den Server als Verzeichnis einbinden,
damit atomare Dateiwechsel sichtbar bleiben. Beim direkten Start mit
`python server.py` die beiden Variablen in die zweite Shell übernehmen.
Für den ersten Lesetest müssen auf der Zielmaschine der eingeschränkte
Statusdienst und der zugehörige öffentliche Client-Schlüssel eingerichtet sein.

## Prüfen und bestätigen

1. Den zum Endpunkt gehörenden SSH-Hostschlüssel über einen vertrauenswürdigen
   zweiten Weg prüfen und in `$TOWERBRIDGE_CONFIG/known_hosts` eintragen.
   Den privaten Client-Schlüssel nur für den ausführenden Benutzer lesbar als
   `$TOWERBRIDGE_CONFIG/tower.env` hinterlegen. Beide Dateien bleiben lokal.
2. Die Adresse und den Benutzer durch die eigenen Werte ersetzen. Der Vorschlag
   erlaubt noch keinen Zugriff. Für abweichende SSH-Ports `--port` ergänzen.
3. Den unabhängig bestätigten Fingerabdruck für die Freigabe verwenden.

```sh
python pair_device.py --config "$TOWERBRIDGE_CONFIG" propose tower --host 192.0.2.10 --user probe
python pair_device.py --config "$TOWERBRIDGE_CONFIG" approve tower --fingerprint "$GEPRUEFTER_FINGERABDRUCK"
python pair_device.py --config "$TOWERBRIDGE_CONFIG" read tower
```

Der Lesetest geht nur an den lokalen Server. Er zeigt das Ergebnis ohne
Rohdaten. Nach einer Änderung des Hostschlüssels ist eine erneute Prüfung nötig.

## Widerrufen

```sh
python pair_device.py --config "$TOWERBRIDGE_CONFIG" revoke tower
python pair_device.py --config "$TOWERBRIDGE_CONFIG" read tower
```

Der letzte Befehl muss fehlschlagen. Der Dienst liest die Änderung bei der
nächsten Anfrage ein, verwirft betroffene Verbindungen und Cacheeinträge.
Ein unlesbares Profil sperrt die Geräte. Der Widerruf entfernt alle Rollen
des genannten Ziels aus diesem Profil. Schlüssel auf dem Betriebssystem und
bereits ausgeführte Befehle bleiben unverändert.

Der isolierte Test `python -m unittest -v test_pair_device` benötigt keinen
externen Host. Er startet einen lokalen SSH-Testdienst, überprüft die
Bestätigung, den Schlüsseltausch und den Widerruf über dieselbe HTTP-Verbindung.
