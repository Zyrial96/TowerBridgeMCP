# Kompatibilität und Abnahme

| Komponente | Stand | Verbindung bzw. Prüfung |
| --- | --- | --- |
| Server und Dokumentendienst | 0.13.0 | MCP über HTTP, SDK 2.4.1, Protokoll 2026-07-28. Der Dokumentendienst verarbeitet lokale Daten über Unix-Socket. Beide Dienste zusammen aktualisieren. |
| Go-Gerätehelfer | 0.11.0 | SSH mit festem Befehl, JSON. Version über `host_files` mit `identity` prüfen. Go ab 1.26. |
| TV-Diagnose | 1.1 (Code 2) | Android API 23 bis Ziel-SDK 37. Eigene ADB-Verbindung, keine MCP-Anmeldung der App. |
| Client | SDK aus `requirements.txt` | `discover` und `health_check` über `/mcp`, separater Zugang für `/chatgpt`. |

## Frischinstallation ohne produktive Schlüssel

Python 3.13 und Go ab 1.26 im Repository-Stamm verwenden.

```sh
python3.13 -m venv .venv
.venv/bin/python -m pip install -r requirements-test.txt
.venv/bin/python -m pip check
.venv/bin/python -m unittest -v test_bootstrap
.venv/bin/python -m unittest discover
(cd agent && go test ./...)
```

Der Starttest erzeugt im temporären Verzeichnis ein neues Token und eine leere
Datenbank. Er verwendet die vier Beispielprofile, bindet ausschließlich an Loopback
und ruft keine SSH-Ziele auf. Er prüft Prozessstart, HTTP-Status, abgewiesene
Anfragen, Protokoll, Rolle, Geräte und Version. Er schließt den Dienst danach.
Die Vorgaben `/config` und `/state` bleiben im Betrieb unverändert. Im Test werden
`TOWERBRIDGE_CONFIG` und `TOWERBRIDGE_STATE` gesetzt. Zum Nachweis echter
Erreichbarkeit ist ein separat genehmigter Pilot erforderlich.

Der Container kann ohne APK gebaut werden. Ohne eigene geprüfte APK bleibt die
Installation der TV-Diagnose gesperrt. Zum separaten Android-Test JDK 25,
Gradle 9.9.4 und das SDK gemäß [Android-Anleitung](android/README.md) verwenden.

```sh
cd android
gradle :app:assembleDebug :app:lintDebug :app:lintRelease
for module in app; do
  "$ANDROID_HOME/build-tools/37.0.0/apksigner" verify "$module/build/outputs/apk/debug/$module-debug.apk"
done
```

Debug-Signaturen belegen den lokalen Build. Sie sind keine Freigabe zur Verteilung.
