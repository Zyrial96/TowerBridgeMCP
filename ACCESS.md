# Rechte und Prüfnachweis

Die Liste `roles` bestimmt, wer das Ziel sehen darf. In `tools` wird pro Ziel
und Rolle festgelegt, welche Werkzeuggruppen verfügbar sind. Der Server prüft
beides vor dem Zugriff auf den Adapter. Fehlende Rollen, ungültige Gruppen oder
eine leere Liste in einer ausdrücklich gesetzten Matrix ergeben keine Freigabe.
Die Rolle `observer` erhält ausschließlich Statuszugriff.

| Ziel im Beispielprofil | codex | chatgpt |
| --- | --- | --- |
| tower | Dateien und Dokumente | Terminal |
| hermes | Dateien | Dokumente |
| mac | Terminal | Dateien und Dokumente |
| windows | Dokumente | Dateien |

- `files` betrifft die Dateiwerkzeuge, den Arbeitsbereich, Kopien und Transfers.
  Bei Transfers werden Quelle und Ziel geprüft.
- `terminal` umfasst Sitzungen, Prozesse, die isolierte Shell und direkte
  Wartungsbefehle. Arbeitsbereichsaufgaben erfordern zusätzlich `files`.
  Erforderliche lokale Einmalfreigaben gelten weiterhin.
- `documents` erlaubt Lesen und Verarbeiten unterstützter Dokumente sowie das
  Anlegen einer Ergebnisdatei im jeweiligen Bereich. Dokumentzugriff schließt
  die darin enthaltenen Inhalte ein. Die Gruppe bietet keine allgemeine Shell.

Die Matrix begrenzt bestehende Rechte. Bei Altprofilen ohne `tools` bleibt die
bisherige Rollenprüfung aktiv. Vor einer Umstellung die Matrix für jedes Gerät
festlegen und mit Testdaten abnehmen. Änderungen werden bei der nächsten
Anfrage wirksam. Die lokale SSH-Konfiguration bleibt zusätzlich erforderlich.

## Prüfung und Protokoll

`python -m unittest -v test_roles test_activity test_host` führt unter anderem
18 echte HTTP-Aufrufe gegen lokale und externe MCP-Routen mit getrennten
Testrollen aus. Der Dokumententest verwendet einen lokalen Socket mit dem
Dokumentprozessor des Projekts. Das Terminal ruft nur die Sitzungsliste ab.
Es wird kein Shell-Befehl auf einem Gerät gestartet.

Die Antwort enthält unter `_meta` die ID `towerbridge/call_id`. Über
`activity` mit `op=review` ist der eigene Vorgang abrufbar. Die Datenbank
speichert Ziel, Rolle, Werkzeug und Ergebnis. Freitext, Dokumentinhalt,
Sitzungsschlüssel und Dateipfade werden nicht in die Prüfprojektion übernommen.
Die separate Wiederanlaufdatenbank speichert neue Anforderungskennungen als
Hash und erkennt bestehende Kennungen im alten Format weiterhin. Ungeklärte
Vorgänge bleiben auch nach 30 Tagen gesperrt.
