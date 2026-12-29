# ZFS-Helfer

Eine einfache deutsche Weboberfläche für ZFS auf Proxmox VE. Sie erklärt den Zustand deiner Pools in klaren Sätzen und führt Schritt für Schritt durch den Tausch einer kaputten Platte.

![Übersicht mit erfundenen Platten](docs/uebersicht.png)

## Was es kann

- **Zustand pro Pool:** was los ist und was du tun solltest
- **Platten:** Seriennummer, Temperatur, Laufzeit, Fehler
- **Plattentausch:** richtige Platte finden, abmelden, neue aufnehmen, Fortschritt sehen. Bei Startplatten mit `proxmox-boot-tool` wird die neue Platte auch startfähig gemacht.
- **Speicherplatz:** was wie viel belegt, auch durch Snapshots
- **Prüfung (Scrub) und Snapshots** starten

Snapshots löschen oder zurückrollen führt das Tool nicht selbst aus. Es zeigt nur den Befehl.

## Installieren

Eine Datei, keine weiteren Pakete. Als root auf dem Proxmox-Server, im Ordner mit der Datei:

```bash
python3 zfs-helfer.py install
```

Danach `https://DEINE-IP:8099` öffnen. Das Zertifikat ist selbst erstellt, deshalb warnt der Browser beim ersten Mal.

| Befehl | Wirkung |
| --- | --- |
| `python3 zfs-helfer.py demo` | mit erfundenen Platten ausprobieren, auch ohne ZFS: `http://127.0.0.1:8099` |
| `python3 zfs-helfer.py passwort` | Passwort neu setzen |
| `python3 zfs-helfer.py uninstall` | entfernen, die Pools bleiben unverändert |

## Sicherheit

- Der Dienst läuft als root, weil ZFS das verlangt. Gib Port 8099 nicht ins Internet frei.
- Zugriff nur aus privaten Netzen, mit Passwort und über HTTPS. Hinter einem Reverse Proxy greift die Prüfung auf private Netze nicht.
- Beim Aufnehmen einer neuen Platte wird deren Inhalt gelöscht. Sind Daten darauf, verlangt das Tool vorher ihre Seriennummer.

## Stand der Tests

Der Plattentausch wurde in virtuellen Maschinen (Ubuntu) mit OpenZFS 2.2 und 2.4 an gespiegelten Pools getestet. **Nicht getestet** sind das echte `proxmox-boot-tool` und RAIDZ-Pools. Prüfe nach dem Tausch einer Startplatte mit `proxmox-boot-tool status`, ob beide Platten aufgeführt sind.

Nutzung auf eigene Gefahr. Ein aktuelles Backup gehört vor jeden Plattentausch.

## Lizenz

[MIT](LICENSE)
