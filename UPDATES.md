# Signierte Updates im getrennten Installationsverzeichnis

`release_bundle.py` bereitet Server, Dokumentendienst und den Go-Agenten für
ein gewähltes Ziel auf einem POSIX-System vor. Der Paketinhalt ist auf die
Betriebsdateien im Quellcode und genau eine Agentendatei begrenzt. Jedes
Paket enthält ein Manifest mit Dateiprüfsummen, Ziel und fortlaufender Nummer.
Die Signatur wird mit einem separat bereitgestellten Ed25519-Schlüssel geprüft.
Private Geräteprofile, Laufzeitdatenbanken und Schlüssel gehören nicht ins Paket.

## Reproduzierbare Probe ohne Produktionszugriff

```sh
python -m pip install -r requirements-test.txt
python -m unittest -v test_update
```

Der Test baut zwei Agenten, signiert zwei Pakete mit einem kurzlebigen
Schlüssel im Arbeitsspeicher, prüft die Geräte und Rechte und startet die
jeweiligen Server und Agenten. Für zwei unterschiedliche Quellstände
`TOWERBRIDGE_BASELINE` auf den entpackten Git-Stand `e776499` setzen.
Ohne diese Variable werden zwei Sequenznummern des aktuellen Standes benutzt.
Der Test stoppt einen Kindprozess nach der Umschaltung. Er prüft Rückkehr,
erneuten Start und kontrollierte Annahme. Paketmanipulation, abweichende
Schlüssel, veränderte Profile und ein falsches Ziel werden separat geprüft.

## Ablauf für eine lokale Freigabeprobe

Eine separate Release-Identität bereitstellen. `SIGNING_KEY` bezeichnet den
privaten PEM-Schlüssel im geschützten Verzeichnis des Paketbauers. Der
Betreiber braucht ausschließlich den geprüften öffentlichen Schlüssel
`TRUSTED`. Für die Probe einen Go-Agenten für das gewählte System bauen
und ein leeres Verzeichnis mit Modus 0700 als `SLOTS` wählen.

```sh
python release_bundle.py --target mac package --source . --agent "$AGENT" --sequence 1 --key "$SIGNING_KEY" --output first.tbz
python release_bundle.py --target mac activate --root "$SLOTS" --trusted "$TRUSTED" --archive first.tbz --seed devices.example.json
python release_bundle.py --target mac status --root "$SLOTS" --trusted "$TRUSTED"
```

Das Ergebnis nennt das geprüfte Unterverzeichnis. Darin liegen der
Serverquellstand in `server/`, das Programm `agent` und das migrierte
`devices.json`. Ein vorhandenes Rollenprofil bleibt erhalten. Alte implizite
Rechte werden ausdrücklich eingetragen und auf Gleichheit geprüft.
Die erste Version nach Gesundheitstest im isolierten Aufbau mit `accept`
bestätigen. Bei Folgepaketen eine höhere Sequenznummer verwenden, `--seed`
weglassen und die aktiven Freigaben aus dem vorigen Stand übernehmen.

```sh
python release_bundle.py --target mac accept --root "$SLOTS" --trusted "$TRUSTED"
```

## Bei Abbruch während der Probe

Bei einem offenen Versuch zeigt `status` den Wert `trial=true`. Der vorige
bestätigte Stand bleibt in seinem eigenen Verzeichnis verfügbar. Vor Annahme
der neuen Version kann der Betreiber im selben isolierten Aufbau zurückkehren.

```sh
python release_bundle.py --target mac rollback --root "$SLOTS" --trusted "$TRUSTED"
python release_bundle.py --target mac status --root "$SLOTS" --trusted "$TRUSTED"
```

Erneut prüfen, dass die vorherige Sequenz, die erwarteten Geräte, die
Statusabfrage und die Agentenidentität stimmen. Bei zwischenzeitlicher
Profiländerung ist der automatische Rückweg gesperrt. Dann die Rechte
einschließlich Widerrufen separat abgleichen. Nach endgültiger Annahme
erfordert eine Rückkehr eine neue geprüfte Freigabe mit höherer Nummer.

Das Werkzeug ändert nur den lokalen Versionszeiger. Es installiert keine
Container auf einem Server und ersetzt keine laufenden Host-Agenten.
Beim Probelauf eigene Zustandsverzeichnisse verwenden. Produktive Datenbanken
der neuen Version dürfen nicht mit älterer Software geöffnet werden.
