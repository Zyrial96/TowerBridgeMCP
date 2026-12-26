# Schreibvorgänge nach einer Unterbrechung prüfen

Der Client erzeugt vor der Änderung eine zufällige Kennung mit 8 bis 64
ASCII-Buchstaben, Ziffern, Bindestrichen oder Unterstrichen. `host_files`
erwartet `request_id`. Für `document` ist bei `create` und `edit` jetzt
`options.request_id` erforderlich. Ein Lesetest benötigt keine Kennung.

1. Bei Verbindungsverlust die ursprüngliche Kennung behalten. `write_status`
   mit demselben Ziel, derselben Rolle, `group=files` oder `group=documents`
   und `op=status` aufrufen. Bei genehmigten Sitzungen gilt `group=terminal`
   mit der Freigabekennung.
2. `complete` bestätigt den Abschluss. `failed` weist auf einen Fehler hin.
   `unknown_request` liefert keinen belastbaren Ausgang. Eine Wiederholung
   der ursprünglichen Änderung ist kein Ersatz für die Statusabfrage.
3. Bei `outcome_unknown` bleibt die Kennung blockiert. Falls `can_reconcile`
   gesetzt ist, dieselbe Anfrage an `write_status` mit `op=reconcile`,
   ursprünglichem `area` und dem Pfad der **Zieldatei** ergänzen. Der Server
   vergleicht den tatsächlichen Inhalt mit der vor der Veröffentlichung
   gespeicherten Prüfsumme. Nur eine Übereinstimmung bestätigt den Zielzustand.
   Die Abfrage schreibt ausschließlich ins lokale Vorgangsprotokoll.
4. Eine fehlende oder abweichende Datei, eine falsche Rolle oder ein anderer
   Bereich bestätigen keine Änderung. Kein erneutes Senden mit neuer Kennung.
   Vorgänge ohne eindeutiges Dateiergebnis wie Sitzungen, Verschieben oder
   Papierkorb müssen anhand des Endgeräts separat überprüft werden.

Für `binary_transfer` weiter die eingebaute Statusabfrage und nur bei
`resume_required` die Wiederaufnahme mit identischen Pfaden und derselben
Kennung verwenden. Der Test `test_host.Controls.test_failure_does_not_repeat`
simuliert einen abgebrochenen Transfer.

## Reproduzierbare Probe

```sh
python -m unittest -v test_recovery test_host test_roles
```

Der Test beendet einen eigenen Kindprozess nach Veröffentlichung der Datei
und vor der Bestätigung. Nach dem Neustart werden Kennung, Dateiinhalt und
Dateiidentität geprüft. Der zweite Test simuliert den Verlust einer bereits
bestätigten Antwort. Weitere Fälle prüfen ein verschwundenes oder verändertes
Ziel sowie eine alte Datenbankzeile. Abgeschlossene Vorgänge können nach
30 Tagen ablaufen. Ungeklärte Vorgänge bleiben erhalten.
