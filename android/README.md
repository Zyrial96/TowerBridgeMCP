# TowerBridge TV Diagnostics

Temporäre Java-App für Fernseher ab Android 6 (API 23). Ziel-SDK 37. Sie verwendet nur RECORD_AUDIO. Sie hat keinen Netzwerkzugriff. Das Debug-Paket erlaubt der autorisierten ADB-Shell, die Messwerte mit run-as abzurufen. Nach der Untersuchung sollte die App wieder entfernt werden.

## Lokaler Build

Im Verzeichnis android mit JDK 25, Gradle 9.9.4 und ANDROID_HOME auf einem SDK mit Plattform 37.0 und Build Tools 37.0.0. Der geprüfte Offline-Build nutzt den bereits vorhandenen Gradle-Cache und die Android-Debugsignatur des Entwicklungsrechners.

```sh
gradle --offline :app:assembleDebug :app:lintDebug :app:lintRelease
apk=app/build/outputs/apk/debug/app-debug.apk
"$ANDROID_HOME/build-tools/37.0.0/apksigner" verify --verbose "$apk"
"$ANDROID_HOME/build-tools/37.0.0/aapt" dump badging "$apk"
```

## Ablauf am Fernseher

Die Leanback-Startkachel öffnet die App ohne Messung. Die Eingabe erfolgt mit Steuerkreuz und OK. Die ADB-Shell kann die Diagnose über de.towerbridge.tv/.MainActivity mit test=button oder mic, seconds=5 bis 60 und runId (bis zu 64 Zeichen aus A–Z, a–z, 0–9, Unterstrich und Bindestrich) aufrufen. Diese Activity verlangt die Berechtigung DUMP vom Aufrufer. Die App selbst fordert diese Berechtigung nicht an. Der öffentliche Launcher leitet keine Parameter weiter.

* Beim Tastentest erfasst die App für höchstens 60 Sekunden maximal 32 relevante Ereignisse mit Geräte-ID, Scancode, Android-Code, Quelle und Zeitwerten. Nur die aktive App erhält ihre eigenen Ereignisse. Optional kann der Nutzer vorab die Bedienungshilfe TowerBridge Tastentest einschalten. Sie fordert die Tastenfilterung nur während des Tastentests an, konsumiert keine Ereignisse und liest keine Fensterinhalte. Nach dem Test wieder ausschalten. Eine angeforderte Filterung allein belegt keinen Empfang. Ein Wechsel zu Home kann den Prozess beenden.
* Der externe Mikrofonbefehl zeigt eine Startaufforderung für höchstens 60 Sekunden. OK oder die grüne Farbtaste startet die Messung. Beim ersten Mal den Systemdialog bestätigen und erneut OK drücken. Zwei Sekunden ruhig bleiben, dann den Testsatz sprechen. Stopp oder Verlassen der App beendet die Messung. Öffnet die Sprachsteuerung eine andere Activity, kann dadurch der Status paused entstehen. Daraus allein folgt keine Exklusivbelegung.
* Die Anzeige zeigt den aktuellen Pegel. Im Ergebnis stehen RMS und absoluter Spitzenwert über das bisherige Messfenster in PCM16-Einheiten. speechWindowVsBaselineDb vergleicht mittlere Leistung nach den ersten zwei Sekunden mit der Leistung davor. Bei fehlenden Samples oder Nullleistung entfällt das Verhältnis. Es wird keine Sprache erkannt. allZero gilt für alle bisher gemessenen Samples. Ein Status complete mit null Samples belegt keinen erfolgreichen Audioempfang.
* Android liefert ab API 23 die Route über getRoutedDevice. Die App prüft sie regelmäßig und nutzt ab API 24 zusätzlich den Routing-Callback. Ab API 29 kann sie bei vorhandener Aufnahme-Konfiguration die Systemstummschaltung melden. Die letzten Eingänge und die aktive Route sowie bis zu zwölf Ereignisse dokumentieren die Beobachtung. Die Gerätebezeichnung allein beweist die Quelle nicht. Bei unbekannter Route oder wechselnden Eingängen die physische Zuordnung separat prüfen.
* Die App schreibt nur den letzten Test als private Datei files/result.json. TowerBridge liest sie per run-as de.towerbridge.tv cat files/result.json. Bei anderer runId, Prozessabbruch oder veraltetem Status running keine Schlussfolgerung über den Ausgang ziehen. Ein erzwungener Prozessstopp kann das letzte Update verhindern. Audiopuffer bleiben im RAM und werden nach Auswertung verworfen.

## Version 1.1

Der Mikrofontest prüft die verfügbaren Eingänge auch bei fehlgeschlagener AudioRecord-Initialisierung. Solange keine Aufnahme geöffnet ist, folgen ungefähr alle 800 ms neue Versuche. Die App probiert der Reihe nach MIC, VOICE_RECOGNITION und DEFAULT mit je 16, 48 und 44,1 kHz. Die Liste attempts enthält den Zeitpunkt relativ zum Start, die gewählte Quelle, die Samplerate, die Android-Angabe zur Mindestpuffergröße und gegebenenfalls den Fehler. Android gibt den nativen Fehlercode beim Initialisieren nicht immer an die App weiter. Nach 1,6 Sekunden ohne Samples wird eine offene Aufnahme erneut versucht. Wenn die Route unbekannt ist, werden verfügbare Samples trotzdem ausgewertet.

Die Ruhephase beginnt mit dem ersten empfangenen Sample. Die Anzeige leitet zum Sprechen an. Bei Unterbrechungen ist captureMs die Zeit seit dem ersten Sample bis zum letzten Datenblock, inklusive Lücken. Die Pegel sind über die gesamte Messung zusammengefasst. Für die Zuordnung einer bestimmten Quelle müssen die Zeitpunkte und Samplezähler in routes berücksichtigt werden. Ein Wechsel der Quelle kann die Vergleichbarkeit einschränken.

## Qualitätsprüfung

Der Build behandelt Lint-Warnungen als Fehler. Die Tests für Debug und Release verwenden dieselben Regeln. Messwerte sind von der Cloud-Sicherung und der Geräteübertragung ausgenommen. Die App bleibt mit API 23 kompatibel. Ab API 24 beobachtet sie zusätzlich Änderungen der Audioroute.
