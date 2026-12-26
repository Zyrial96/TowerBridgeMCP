# towerbridge-mcp

MCP-Brücke für Geräteverwaltung und Dokumente.

## Einstieg

[Versionsmatrix und frischer Aufbau mit Beispielprofilen](COMPATIBILITY.md)

Server und Dokumentendienst basieren auf 0.13.0. Der Gerätehelfer bleibt bei 0.11.0.

Python-Dienst server.py, Go-Agent unter agent/ sowie den optionalen TV-Diagnoseclient. Für die Inbetriebnahme eigene Vertrauensanker und Geräteprofile anlegen. Keine produktiven Freigaben enthalten. Der Go-Agent benötigt Go 1.26 oder neuer.

```sh
cd agent && go test ./...
```

## Stand der Prüfung

Der isolierte Starttest verwendet ausschließlich Beispielprofile. Einrichtung und Gerätezugriffe sind separat zu prüfen. Der private Sprachdienst ist ausgenommen.


## Mitarbeit und Rechte

[Änderungen](CONTRIBUTING.md) · [Sicherheit](SECURITY.md) · [Versionsverlauf](CHANGELOG.md)


[Gerät anmelden, Lesetest durchführen und Zugriff widerrufen](PAIRING.md)

[Werkzeuggruppen und Rollen je Gerät](ACCESS.md)

[Wiederanlauf und Status schreibender Vorgänge](RECOVERY.md)

[Signierte Paketprobe, Konfigurationsmigration und Rückweg](UPDATES.md)
