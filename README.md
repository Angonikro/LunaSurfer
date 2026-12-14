# LunaSurfer 0.3.62

Qt 6 / QtWebEngine Desktop-Browser für Debian und Raspberry PI OS.

![LunaSurfer](lunasurfer9.png)

[Github Seite](https://github.com/Angonikro/LunaSurfer/)

## Funktionen

- Webseitenschutz im Schild-Dialog:** Phishing-Army-Domainliste und URLhaus-Malware-URL-Liste mit getrennten manuellen und automatischen Updates, Status, Zeitstempel, Eintragszahlen und Domain-Ausnahmen. URLhaus benötigt einen kostenlosen persönlichen Auth-Key. Der URLhaus-Download darf jetzt bis zu 64 MiB groß sein; für den Download stehen bis zu 15 Minuten zur Verfügung, damit auch die größere aktuelle recent.csv-Datei vollständig geladen werden kann.
- Neuer VPNBook-OpenVPN-Manager im Schild-Menü „Schutz & Privatsphäre“: kostenloser VPNBook-Zugang ohne Konto, Serverauswahl, `.ovpn`-/ZIP-Profilimport, automatische Aktualisierung der gemeinsamen VPNBook-Zugangsdaten, Verbinden/Trennen über eine privilegierte Systemkomponente und Anzeige der öffentlichen IP. Der Tunnel betrifft den gesamten Systemverkehr, nicht nur LunaSurfer. Kein separater VPN-Client. Der systemweite nftables-Kill-Switch blockiert Verkehr außerhalb des VPN-Tunnels einschließlich IPv6 und bleibt bei einem unerwarteten OpenVPN-Abbruch aktiv.
- Integrierter Adblocker mit sechs Stufen: Standard, Stark, Sehr stark, Super stark und Mega stark Ultra stark; inklusive eigener Blockiermuster und Whitelist
- Passwortmanager mit Argon2id-Schlüsselableitung, 128 MiB Speicherbedarf und automatischer Migration vorhandener PBKDF2-Tresore
- User-Agent-Verwaltung: Datenschutz-Standard, nativer QtWebEngine-User-Agent oder eigener User-Agent; Änderungen werden ohne Browserneustart übernommen
- Privates Surfen in einem separaten Fenster über **Menü → Neues privates Fenster** oder `Strg` + `Umschalt` + `N`
- Private Fenster verwenden ein eigenes Off-the-Record-Profil: Cookies, Cache und Website-Speicher werden nicht dauerhaft gespeichert
- Private URLs erscheinen nicht im normalen Verlauf und werden nicht in der normalen Sitzung gespeichert; private Downloads werden nicht in der Download-Historie abgelegt
- Passwortmanager und automatische Passworterfassung sind in privaten Fenstern deaktiviert; heruntergeladene Dateien bleiben wie üblich im gewählten Download-Ordner
- Tabs, Adress-/Suchleiste, Navigation und Startseite
- Integrierter Chromium-PDF-Viewer: PDF-Dateien direkt in einem Browser-Tab anzeigen (abhängig von der installierten QtWebEngine-Build-Version)
- Einstellungen öffnen wie bei Chromium in einem eigenen Browser-Tab statt in einem separaten Dialog; vorhandene Browser-Tabs bleiben erhalten
- Überarbeitetes dunkles Einstellungsdesign mit stimmigen Hintergründen, Eingabefeldern und Bedienelementen
- Große, gut erkennbare Symbole in der oberen Leiste
- **★ Lesezeichen-Stern direkt neben der Adressleiste**
- Lesezeichenleiste direkt unter der Adressleiste, ähnlich Chromium
- Lesezeichen und Verlauf werden dauerhaft gespeichert
- Lesezeichenleiste kann unter **Menü → Einstellungen** ein- oder ausgeblendet werden
- Lesezeichen können im standardmäßigen Chromium/Netscape-HTML-Format einschließlich Ordnerstruktur exportiert und aus einer Chromium-kompatiblen HTML-Datei importiert werden. Beim Zusammenführen werden doppelte URLs vermieden und die Lesezeichenleisten-Root korrekt behandelt.
- Kontextmenü der rechten Maustaste mit „Diese Seite durchsuchen…“ zum Suchen und Hervorheben von Begriffen auf der aktuell geöffneten Webseite; außerdem Seitenaktionen und Entwicklerwerkzeuge
- Entwicklerwerkzeuge mit F12, rechts angedockt und mindestens 590 px breit (ca. 15,6 cm); DOM-Inspektor, Konsole und Netzwerk je nach QtWebEngine-Version)
- Chromium-orientierter Download-Manager mit stabiler Auswahl, Live-Fortschritt, Größe, Geschwindigkeit, Pause/Fortsetzen, Abbrechen, Statusfiltern sowie Datei-/Ordneraktionen
- Download-Historie mit getrennten Zuständen für abgeschlossen, abgebrochen, fehlgeschlagen und unterbrochen; eine automatische Wiederaufnahme nach vollständigem Browser-Neustart wird von Qt WebEngine nicht bereitgestellt
- Kleines Hinweisfenster, sobald ein Download vollständig abgeschlossen ist
- **+ Schaltfläche in der Tab-Leiste** zum schnellen Öffnen eines neuen Tabs
- Helles oder dunkles Webseiten-Design
- Separater Webseiten-Schwarzmodus mit schwarzen Hintergründen und heller Schrift; Bilder, Videos, Canvas und SVG bleiben farblich unverändert
- Unabhängige Einstellung für Webseiten-Lesbarkeit und Farbgebung
- Fünf unterschiedliche Designs
- Persistentes Browser-Profil und Cookies
- Widevine-Unterstützung, wenn das CDM auf dem System vorhanden ist
- In den Einstellungen kann gewählt werden, ob LunaSurfer Fenstergröße und Fensterposition beim Beenden speichern und beim nächsten Start wiederherstellen soll.
- Webseiten-Übersetzung über die Schaltfläche „文“: ganze Seiten in 12 Zielsprachen übersetzen und zur Originalseite zurückkehren (Google Übersetzer; Internetverbindung erforderlich)
- LunaSurfer besitzt jetzt auch 12 Sprachen.
- usw.

## Privates Surfen

Über **Menü → Neues privates Fenster** oder `Strg` + `Umschalt` + `N` öffnest du ein separates privates Fenster. Es verwendet ein eigenes QtWebEngine-Off-the-Record-Profil, das nicht mit dem normalen Browserprofil geteilt wird. Cookies, Cache sowie Local Storage und andere Website-Daten werden nur temporär gehalten und beim Schließen des privaten Fensters verworfen. Private Seiten werden nicht in den normalen Verlauf oder die wiederherzustellende Sitzung übernommen. Auch private Downloads werden nicht in der gespeicherten Download-Historie aufgeführt. Die heruntergeladenen Dateien selbst bleiben im Download-Ordner erhalten. Der Passwortmanager und seine automatische Passworterfassung sind im privaten Fenster deaktiviert. Lesezeichen bleiben weiterhin verfügbar und werden wie gewohnt im normalen Profil gespeichert.

## Lesezeichen bearbeiten und verwalten

- Mit der **rechten Maustaste auf ein Lesezeichen in der Lesezeichenleiste oder im Menü „Weitere“** kannst du es öffnen, bearbeiten oder löschen.
- Unter **Menü → Lesezeichen verwalten** kannst du gespeicherte Lesezeichen öffnen, bearbeiten und löschen. Der Manager bietet eine aufklappbare Ordnerstruktur, Suche nach Namen und Adressen sowie Import und Export.
- Lesezeichen können jetzt auch mit Drag and Drop verschoben werden.

## VPNBook / OpenVPN

1. Öffne im Schild-Menü **Schutz & Privatsphäre → IP- und VPN-Schutz**.
2. Klicke auf **VPNBook-Konfigurationsseite öffnen**. VPNBook verlangt kein Benutzerkonto.
3. Lade dort ein OpenVPN-Konfigurationsarchiv (ZIP) oder eine `.ovpn`-Datei für einen OpenVPN-Server herunter.
4. Wähle in LunaSurfer den gewünschten VPNBook-Server und importiere das heruntergeladene Profil. LunaSurfer ruft beim Import die aktuellen gemeinsamen Zugangsdaten von der offiziellen VPNBook-Seite ab; VPNBook ändert das Passwort üblicherweise alle ein bis zwei Wochen.
5. **Verbinden** startet den OpenVPN-Tunnel nach Administratorfreigabe. **Trennen** beendet nur die von LunaSurfer gestartete VPN-Unit.

Die OpenVPN-Profile werden vor der Installation auf erlaubte Server und nicht ausführbare Direktiven geprüft. Der privilegierte Hilfsdienst akzeptiert ausschließlich Aktionen für diese eine LunaSurfer-Verbindung. Die VPN-Verbindung routet den Systemverkehr, nicht nur Browserdaten. Vor dem Start von OpenVPN aktiviert LunaSurfer eine nftables-Ausgangsregel mit „deny by default“: Erlaubt sind Loopback, das VPN-Tunnelinterface und ausschließlich die konfigurierte VPNBook-Serveradresse mit dem Profil-Port. Dadurch werden IPv4- und IPv6-Verkehr sowie DNS-Anfragen außerhalb des Tunnels blockiert. Bei einem unerwarteten OpenVPN-Abbruch bleibt die Firewall-Sperre aktiv (Fail-Closed); erst **Trennen** stoppt OpenVPN, stellt zuvor gespeicherte DNS-Einstellungen wieder her und entfernt anschließend die Sperre. Wenn systemd-resolved verfügbar ist, werden 1.1.1.1 und 8.8.8.8 als DNS-Server am Tunnel mit Routing-Domain „~.“ gesetzt; bei einer regulären, nicht verlinkten `/etc/resolv.conf` wird diese während der Verbindung gesichert und vorübergehend auf diese Resolver gesetzt. Bei symlinkverwalteter resolv.conf wird sie nicht überschrieben; die Firewall verhindert weiterhin DNS-Verkehr außerhalb des Tunnels. Die Statusanzeige meldet „Verbunden“ nur, wenn systemd-Dienst, Tunnelroute und Kill-Switch erkannt werden. Die IP-/WebRTC-, DNS- und IPv6-Schaltflächen öffnen externe Prüfdienste; die Tests bleiben wichtig, weil sie die tatsächliche öffentliche Verbindung kontrollieren.

Die Debian-Abhängigkeiten `openvpn`, `pkexec`, `nftables` und `iproute2` werden durch das DEB-Paket installiert. Es werden keine zusätzlichen Python-Pakete benötigt.

## Speicherorte

- Einstellungen: `~/.config/lunasurfer/`
- Browserdaten und Lesezeichen: `~/.local/share/lunasurfer/`
- Cache: `~/.cache/lunasurfer/`
- Downloads: `~/Downloads/`
- Download Verlauf `~/.local/share/lunasurfer/downloads.json`

## Abhängigkeiten (Debian 13)

Zusätzlich zu `python3-cryptography` wird `python3-argon2` für Argon2id benötigt. Vorhandene PBKDF2-Tresore werden beim ersten erfolgreichen Entsperren automatisch auf Argon2id umgestellt. Alte verschlüsselte Exporte mit PBKDF2 bleiben importierbar.

```bash
sudo apt update
sudo apt install python3 python3-pyside6.qtwidgets python3-pyside6.qtwebenginewidgets python3-pyside6.qtwebchannel python3-cryptography python3-argon2 xdg-utils openvpn pkexec nftables iproute2
```

## Installation

```bash
sudo apt install ./lunasurfer_0.3.62_all.deb
```

## Start aus dem Quellcode

```bash
python3 -s lunasurfer.py
```

## Widevine / Pluto TV

Für DRM-Inhalte wie Pluto TV kann es auf manchen Debian-Systemen notwendig sein, den Widevine-Pfad für QtWebEngine zusätzlich in der Benutzerumgebung zu setzen. Wenn Widevine bei dir unter dem folgenden Pfad installiert ist:

`/opt/WidevineCdm/gmp-widevinecdm/latest/libwidevinecdm.so`

kannst du diesen Befehl ausführen:

```bash
echo 'export QTWEBENGINE_CHROMIUM_FLAGS="--widevine-path=/opt/WidevineCdm/gmp-widevinecdm/latest/libwidevinecdm.so"' >> ~/.profile
```

Danach bitte **ab- und wieder anmelden** oder den Rechner neu starten, damit die Einstellung aus `~/.profile` übernommen wird.

LunaSurfer setzt den Widevine-Pfad zusätzlich beim Start, wenn die CDM-Datei vorhanden ist. Die Einstellung in `~/.profile` kann dennoch hilfreich sein und wird beispielsweise auch von anderen QtWebEngine-Anwendungen wie Falkon verwendet.

Widevine ist nicht Bestandteil von LunaSurfer. Die Wiedergabe von DRM-Inhalten hängt von Widevine, QtWebEngine, den verfügbaren Codecs und dem jeweiligen Streaming-Dienst ab.

73 de DO2QG Andreas