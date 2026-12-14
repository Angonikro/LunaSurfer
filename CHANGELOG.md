# LunaSurfer – Changelog

## 0.3.62

# URLhaus-Download vergrößert und stabilisiert
- Maximale Größe für Threat-Feed-Downloads von 24 MiB auf 64 MiB erhöht. Damit passt auch die aktuell rund 33 MB große URLhaus-`recent.csv`-Datei in das Limit.
- Zeitlimit für den Abruf der Phishing- und URLhaus-Feeds von 35 auf 900 Sekunden (15 Minuten) erhöht, damit größere Dateien auch bei langsameren Verbindungen vollständig geladen werden können.
- Die Änderungen betreffen ausschließlich die Größen- und Zeitlimits des Threat-Feed-Downloads; andere Download-Zeitlimits und Browserfunktionen bleiben unverändert.


## 0.3.61

# Integrierter VPNBook-OpenVPN-Manager im Schild-Menü
- Neuer Reiter „IP- und VPN-Schutz“ direkt im bestehenden Schild-Dialog.
- OpenVPN wird als Debian-Systemabhängigkeit installiert; keine zusätzliche Python-Abhängigkeit und kein separater VPN-Client.
- VPNBook ohne Benutzerkonto: offizielle Konfigurationsseite öffnen, ein `.ovpn`-Profil oder das VPNBook-ZIP importieren; die jeweils aktuellen gemeinsamen Zugangsdaten werden beim Import von der offiziellen VPNBook-Seite abgerufen und mit Benutzerrechten 0600 gespeichert.
- Serverauswahl für die von VPNBook ausgewiesenen OpenVPN-Server in Deutschland, Frankreich, Großbritannien, den USA und Kanada.
- Verbindung und Trennung über einen eng begrenzten, root-eigenen Hilfsdienst mit Administratorfreigabe. Der Tunnel läuft als temporäre systemd-Unit und wird nicht automatisch beim Systemstart aktiviert.
- Importierte OpenVPN-Profile werden vor der Installation geprüft. Gefährliche Hooks und ausführbare Konfigurationsdirektiven (z. B. `up`, `down`, `plugin`, `management`, `script-security`) werden abgewiesen; Zertifikatsdateien müssen aus dem Profilordner stammen.
- Automatische Anzeige des VPN-Dienststatus, Prüfung der öffentlichen IP sowie externe IP-/WebRTC-, DNS- und IPv6-Testseiten.
- VPN-Bereich und zugehörige Schaltflächen sind in allen 12 unterstützten Sprachen übersetzt: Deutsch, Englisch, Französisch, Italienisch, Niederländisch, Spanisch, Portugiesisch, Polnisch, Türkisch, Russisch, Japanisch und Chinesisch (vereinfacht).
- Systemweiter nftables-Kill-Switch ergänzt: Vor dem OpenVPN-Start wird eine fail-closed-Ausgangsregel aktiviert. Erlaubt bleiben Loopback, das VPN-Tunnelinterface und die konfigurierte VPNBook-Endpunktadresse samt Port/Protokoll; IPv4- und IPv6-Verkehr außerhalb des Tunnels wird blockiert.
- Die VPN-Endpunktadresse wird vor Aktivierung der Sperre aufgelöst und für den OpenVPN-Lauf als numerische Adresse verwendet. Dadurch benötigt der Tunnelaufbau keine DNS-Freigabe über die ungeschützte Netzwerkschnittstelle.
- DNS-Schutz: Wenn systemd-resolved verfügbar ist, werden VPNBook-kompatible öffentliche Resolver am Tunnel mit Routing-Domain `~.` gesetzt. Bei regulärer, nicht symlinkverwalteter `/etc/resolv.conf` werden die bisherigen Inhalte gesichert und während des VPN-Betriebs temporär 1.1.1.1/8.8.8.8 verwendet. Bei symlinkverwalteten Resolverdateien wird nichts überschrieben; die Firewall blockiert DNS-Ausgabe außerhalb des Tunnels.
- Fail-Closed bei Absturz: Wenn OpenVPN unerwartet endet, bleibt die nftables-Sperre bestehen. Erst die bewusste Aktion „Trennen“ beendet den Dienst, stellt gespeicherte DNS-Einstellungen wieder her und entfernt danach die Firewall-Regeln.
- Statusanzeige prüft nun Dienst, Tunnelinterface, IPv4-Route und aktive Kill-Switch-Regel; ein laufender OpenVPN-Prozess allein wird nicht mehr als geschützte Verbindung ausgegeben.
- Die Windows-spezifische gepushte OpenVPN-Option `block-outside-dns` wird unter Linux explizit ignoriert.
- Debian-Abhängigkeiten um `nftables` und `iproute2` ergänzt. Versionsnummer bleibt gemäß Vorgabe bei 0.3.61.
- Widevine/DRM, Pluto-TV-Verhalten, Adblocker und bestehende Browserfunktionen wurden nicht absichtlich geändert.
# Debian-DNS-Statuskorrektur
- VPN-Statusprüfung benötigt `resolvectl`/`systemd-resolved` nicht mehr und unterstützt die vorhandene `/etc/resolv.conf`-Verwaltung mit `openresolv`.
- Der privilegierte VPN-Helfer veröffentlicht einen root-erzeugten, nur lesbaren Status-Schnappschuss zur Firewall-/Tunnelzuordnung; die GUI muss nftables nicht mehr unprivilegiert abfragen.
- Statusprüfung kontrolliert den aktiven VPN-Dienst, das konfigurierte Tunnelinterface, die IPv4-Standardroute sowie die Route jedes eingetragenen DNS-Resolvers.
- DNS wird nur als bestätigt angezeigt, wenn mindestens ein gültiger Nameserver eingetragen ist und seine Route über das VPN-Tunnelinterface führt.
- Keine Installation oder Entfernung von `systemd-resolved`/`openresolv` erforderlich.
# Fenster „Schutz & Privatsphäre“ verbreitert
- Breite des Fensters von 700 auf 890 Pixel erhöht (rund 5 cm bei 96 DPI); Höhe bleibt unverändert.
- Keine Änderungen an VPN, DNS, Kill-Switch, Webseitenschutz oder Browserfunktionen.

## 0.3.60

# Phishing- und Malware-Webseitenschutz
- Neuer eigener Bereich „Webseitenschutz“ im bestehenden Schild-Dialog „Schutz & Privatsphäre“.
- Phishing-Schutz mit Phishing-Army-Domainliste; bekannte gemeldete Phishing-Hosts werden unabhängig vom Werbeblocker blockiert.
- Malware-Webschutz über URLhaus: aktive, gemeldete Malware-Verteilungs-URLs werden exakt abgeglichen, statt pauschal die gesamte Domain zu sperren.
- URLhaus benötigt einen kostenlosen persönlichen Auth-Key. LunaSurfer speichert ihn separat in einer nur für den Benutzer lesbaren Datei (`~/.config/lunasurfer/urlhaus_auth_key`, Berechtigung 0600), nicht in der allgemeinen Einstellungsdatei.
- Beide Listen besitzen eigene manuelle Aktualisierungsschaltflächen, getrennte Zeitstempel, Eintragszahlen und Fehleranzeigen.
- Automatische Aktualisierung ist separat schaltbar; Standardintervall 3 Stunden, wählbar sind 3, 6, 12 oder 24 Stunden.
- Eigene Domain-Ausnahmen für den neuen Webseitenschutz; bestehende Adblock-, EasyList-/EasyPrivacy- und Fingerprint-Einstellungen bleiben getrennt und unverändert.
- Neue Feeds werden vor dem Ersetzen der lokalen Cache-Datei validiert; bei Download- oder Validierungsfehlern bleibt die letzte funktionierende Liste erhalten.
# Schutz- & Privatsphäre-Dialog: Übersetzungen vervollständigt
- Die vier Registerkarten „Werbeblocker“, „Fingerprint-Schutz“, „Filterlisten“ und „Webseitenschutz“ sowie sämtliche zugehörigen Beschriftungen, Hinweise und Aktionen sind jetzt in allen 12 unterstützten Sprachen hinterlegt.
- Die Übersetzungsauflösung prüft diese Dialogübersetzungen vor den älteren Sprach-Fallbacks. Dadurch bleiben insbesondere „Filter lists“ und „Website protection“ nicht mehr versehentlich Englisch.
# Rechtsklick-Menüs im Schild-Dialog korrigiert
- Die Eingabefelder im Schild-Dialog verwenden jetzt ein eigenes, vollständig sichtbares Kontextmenü mit Undo, Redo, Ausschneiden, Kopieren, Einfügen, Löschen und Alles auswählen.
- Das Popup-Menü erhält einen expliziten kontrastreichen Graphit-Blau-Stil; die Einträge bleiben dadurch auch unter Linux/Qt-Plattformdesigns lesbar.
- Alle 12 unterstützten Oberflächensprachen sind für die Kontextmenüeinträge hinterlegt: Deutsch, Englisch, Französisch, Italienisch, Niederländisch, Spanisch, Portugiesisch, Polnisch, Russisch, Türkisch, Japanisch und Chinesisch.
- Die Funktionen sind kontextabhängig aktiviert (z. B. Kopieren nur bei markiertem Text, Einfügen nur bei editierbarem Feld).

## 0.3.59

# EasyList und EasyPrivacy hinzugefügt
- Neuer dritter Bereich „Filterlisten“ im Schild-Menü „Schutz & Privatsphäre“.
- EasyList und EasyPrivacy können unabhängig voneinander aktiviert und deaktiviert werden.
- Automatische Aktualisierung mit wählbarem Intervall (12 Stunden bis 7 Tage) und manueller Aktualisierung.
- Filterlisten werden lokal zwischengespeichert; fehlgeschlagene oder ungültige Downloads ersetzen keine funktionierenden Listen.
- Unterstützte Host- und einfache URL-Pfadregeln werden zusätzlich zu den vorhandenen sechs Blockierstufen ausgewertet; nicht unterstützte ABP-Regelsyntax wird bewusst übersprungen.
- Vorhandene eigene Blockiermuster, Whitelist, Cookie-Einstellungen und Fingerprint-Schutz bleiben erhalten.
- Kosmetische Filterung erweitert: einfache CSS-Regeln aus EasyList/EasyPrivacy werden mit Domain-Geltungsbereich und Ausnahmen ausgewertet; prozedurale/erweiterte Regeln bleiben bewusst außen vor.
- Zusätzliche gezielte Erkennung gängiger Video-, Interstitial-, Rich-Media- und Sticky-Ad-Container in den hohen Blockierstufen.
- In den Stufen „Mega stark“ und „Ultra stark“ werden bekannte selbst gehostete Matomo-/Piwik-Tracking-Endpunkte (`matomo.php`, `piwik.php`) blockiert.
- Kosmetikregeln werden nach einem erfolgreichen Filterlisten-Update auch auf bereits geöffneten Tabs neu angewendet.

## 0.3.58 

# Einstellungen thematisch neu sortiert
- Einstellungen in sechs Bereiche gegliedert: Allgemein; Browser- und Webseiten-Design; Downloads; Sicherheit und Berechtigungen; Datenschutz und Browser-Verhalten; Passwörter und Browserdaten.
- Webseiten-Lesbarkeit und Webseiten-Farbgebung stehen im Designbereich.
- Download-Optionen, Berechtigungen, User-Agent, Cookies, Passwortmanager und Browserdaten sind thematisch gruppiert.
- Bestehende Einstellungswerte, Schlüssel und Speicherroutine bleiben unverändert.

# Privates Surfen
- Separates privates Browserfenster über Menü und `Strg+Umschalt+N` ergänzt.
- Private Fenster verwenden ein eigenes QtWebEngine-Off-the-Record-Profil ohne persistente Speicher- oder Cache-Pfade und ohne persistente Cookies.
- Private URLs werden nicht in den normalen Verlauf oder die gespeicherte Sitzung geschrieben.
- Private Downloads werden nur im laufenden Fenster verwaltet und nicht in der dauerhaften Download-Historie gespeichert; heruntergeladene Dateien bleiben im gewählten Download-Ordner erhalten.
- Passwortmanager, Login-Erfassung und automatisches Ausfüllen sind im privaten Fenster deaktiviert.
- Die vorhandenen normalen Browserprofile, Lesezeichen, Einstellungen und gespeicherten Passwörter bleiben unverändert.

# PDF-Unterstützung
- Den integrierten Chromium-PDF-Viewer von QtWebEngine aktiviert. PDF-Dateien können dadurch direkt in einem LunaSurfer-Tab angezeigt werden, sofern die installierte QtWebEngine-Build-Version den PDF-Viewer enthält.
- Die PDF-Dateizuordnung wurde im Desktop-Eintrag ergänzt, sodass LunaSurfer auch als Öffnen-mit-Anwendung für PDF-Dateien angeboten werden kann.
- Die bestehende Browser-Engine, Profile, Lesezeichen, Downloads und übrigen Funktionen bleiben unverändert.

# Feineres Scrollen im Favoritenmanager
- Das automatische Scrollen beim Ziehen eines Favoriten im Favoritenmanager deutlich verlangsamt und feiner abgestuft.
- Der Bildlauf erfolgt jetzt in kleineren Schritten (5 statt 14 Pixel) und mit größerem Zeitabstand (70 statt 35 ms), damit Favoriten präziser an die gewünschte Position gezogen werden können.
- Andere Drag-and-drop-Bereiche und die übrige Favoritenverwaltung bleiben unverändert.

# LunaSurfer 0.3.57 - Drag-and-drop für Lesezeichen

- Drag-and-drop in der Lesezeichenleiste und Favoritenmanager überarbeitet: Favoriten lassen sich zwischen Einträgen einsortieren oder auf einem Favoriten zu einem Ordner zusammenfassen.
- Neu erstellte Ordner bleiben an der Position des Zieldatensatzes und springen nicht mehr ans Ende unter „Weitere“.
- Ordner selbst können jetzt ebenfalls per Drag-and-drop verschoben und vor/nach anderen Einträgen einsortiert werden.
- Während des Ziehens zeigen violette Markierungen an, ob vor, nach oder auf einem Eintrag abgelegt wird.
- Die Änderungen gelten auch für Einträge im Überlaufmenü der Lesezeichenleiste.

## 0.3.56 – Speicherziel für Favoriten erweitert
- Im Speicherdialog gibt es jetzt zusätzlich „Weitere Lesezeichen“ als Ziel für Favoriten direkt auf der obersten Ebene außerhalb der Lesezeichenleiste und anderer Ordner.
- Die vorhandenen Hauptordner und Unterordner bleiben separat auswählbar; neue Ordner können auch direkt auf der obersten Ebene angelegt werden.
- Die bestehende Lesezeichenstruktur bleibt erhalten.
- Übersetzungen vervollständigt

## 0.3.55
- „Add bookmark“ und „Save in:“ im Dialog zum Speichern von Favoriten werden jetzt in allen 12 unterstützten Sprachen korrekt angezeigt.
- Die bereits vorhandenen Übersetzungen für „Neuer Ordner…“, „Neuer Ordner“ und „Ordnername“ bleiben erhalten.
- Die Übersetzungen sind unabhängig von den installierten Qt-Systemübersetzungen.


## 0.3.54 – Lesezeichenverwaltung erweitert
- Rechtsklick im Lesezeichenmanager mit Öffnen, Kopieren, Ausschneiden, Einfügen, neuem Ordner, Bearbeiten und Löschen.
- Mehrfachauswahl zum gemeinsamen Kopieren oder Verschieben von Favoriten und Ordnern; die Ordnerstruktur bleibt erhalten.
- Der Stern öffnet jetzt einen Dialog zum Bearbeiten von Name und Adresse sowie zur Auswahl des Zielordners.
- Im Speicherdialog können neue Ordner direkt angelegt werden.

## 0.3.53
- Behoben: Ein über „Link speichern unter…“ ausgewählter Speicherpfad wird jetzt direkt beim Eintreffen des Downloads übernommen und aus dem temporären Zustand entfernt.
- Wird eine Sicherheitswarnung abgebrochen oder der Download anderweitig vorzeitig beendet, kann der ausgewählte Pfad nicht mehr versehentlich für einen späteren Download weiterverwendet werden.

## 0.3.52
- Kontextmenü: „Link speichern unter…“ in allen 12 Sprachen; Speichern über den integrierten Download-Manager.

# Changelog

## 0.3.51
- Behoben: Die automatische Übersetzung über den Hinweis in der Statusleiste verwendet jetzt die in den Einstellungen ausgewählte LunaSurfer-Sprache als Zielsprache statt fest Deutsch.
- Die automatische Übersetzungsaufforderung wird nur angezeigt, wenn die erkannte Seitensprache von der eingestellten Zielsprache abweicht.
- Hinweistext und Schaltfläche der Übersetzungsaufforderung nennen nun die ausgewählte Zielsprache.

Changelog

## 0.3.50 – Versionsupdate und deutscher Qt-Standardbutton-Fix
- Deutsche Beschriftungen für Qt-Standardbuttons ergänzt (OK, Abbrechen, Ja, Nein, Anwenden, Speichern, Öffnen, Schließen, Verwerfen, Wiederholen, Ignorieren, Abbrechen und Hilfe).
- Die Übersetzungen der übrigen Sprachen und das bestehende Browserverhalten bleiben unverändert.

## 0.3.49 - 10 Sprachen hinzugefügt
- Italienisch, Niederländisch, Französisch, Polnisch, Portugisisch, Spanisch, Russisch, Japanisch, Chinesisch, Türkisch hinzugefügt. 

##  0.3.48 – DOWNLOAD-HISTORY UND DOWNLOAD-MANAGER

- Die gespeicherte Download-History wird beim Browserstart im Hintergrund eingelesen, ohne den GUI-Thread zu blockieren.
- Beim Öffnen des Download-Managers wird der laufende bzw. abgeschlossene Ladevorgang übernommen.
- Der Download-Manager zeigt sein Fenster zuerst an und erstellt die Download-Karten anschließend in kleinen Portionen, damit viele gespeicherte Einträge das Öffnen nicht mehr blockieren.
- Der Download-Status wird pro Aktualisierung nur einmal je Eintrag ermittelt; die Dateiverfügbarkeitsprüfung wird kurz zwischengespeichert.
- Das Bild-Kontextmenü enthält „Bild anzeigen“, „Bild-Adresse kopieren“, „Bild speichern“ und „Bild speichern unter …“.
- Die bisherige Download-Speicherfunktion, das Schließen des Browsers sowie Darstellung und Bedienfunktionen des Download-Managers bleiben erhalten.

## 0.3.47
- Download-Erfolg und Verfügbarkeit der heruntergeladenen Datei werden getrennt behandelt.
- Erfolgreich übertragene Downloads bleiben erfolgreich, auch wenn die Datei später gelöscht oder verschoben wird.
- Im Download-Manager wird bei fehlender Datei „Datei nicht mehr vorhanden“ angezeigt.
- Alte Verlaufseinträge mit vollständig übertragenen Bytezählern werden beim Laden korrigiert.

# LunaSurfer 0.3.46 – DOWNLOAD-ERFOLG UND DATEISTATUS GETRENNT - ZWISCHENABLAGE FÜR WEBSEITEN-KOPIERFUNKTIONEN KORRIGIERT

- Der Status eines Downloads beschreibt jetzt ausschließlich das Ergebnis der Übertragung. Das spätere Löschen oder Verschieben der Datei ändert einen erfolgreichen Download nicht mehr in „Fehlgeschlagen“.
- Im Download-Manager wird bei erfolgreich übertragenen, am ursprünglichen Speicherort aber nicht mehr vorhandenen Dateien „Datei nicht mehr vorhanden“ angezeigt.
- Beim Laden alter Verlaufseinträge werden vollständige gespeicherte Bytezähler genutzt, um fälschlich als fehlgeschlagen markierte vollständige Übertragungen zu korrigieren.
- Tatsächlich fehlgeschlagene oder abgebrochene Übertragungen bleiben entsprechend gekennzeichnet.
- JavaScript-Zugriff auf die Zwischenablage in QtWebEngine aktiviert, damit Kopier-Schaltflächen auf HTTPS-Webseiten (z. B. GitHub „Copy code to clipboard“) den System-Zwischenspeicher tatsächlich beschreiben können.
- Eine angeforderte Clipboard-Berechtigung wird über den vorhandenen Webseiten-Berechtigungsdialog abgefragt und kann wie andere Webseiten-Berechtigungen gespeichert werden.
- Die Einstellung gilt weiterhin im Rahmen der Browser-Sicherheitsregeln und ändert keine nativen Kopierfunktionen oder sonstigen Browserfunktionen.

# LunaSurfer 0.3.45 – AKTUALISIEREN-ABBRECHEN WIEDERHERGESTELLT - ULTRA-STARK-ADBLOCKER HINZUGEFÜGT – MEGA-STARK-ADBLOCKER VERSTÄRKT - DOWNLOAD-STATUS NACH NEUSTART KORRIGIERT - LESEZEICHENLEISTEN VERBESSERT
 
– AKTUALISIEREN-/ABBRECHEN-SCHALTFLÄCHE WIEDERHERGESTELLT
- Die Navigationsschaltfläche wechselt während des Seitenladens wieder vom Aktualisieren-Symbol zum X-/Stopp-Symbol und zeigt „Laden abbrechen“ als Tooltip.
- Ein Klick während des Ladens stoppt die aktuelle Navigation; nach Ladeende oder Tabwechsel wird das passende Symbol für den aktiven Tab angezeigt.
- Die Änderung stellt das zuvor vorhandene Verhalten wieder her und verändert keine Adblocker-Stufen oder sonstigen Browserfunktionen.
– ULTRA-STARK-ADBLOCKER HINZUGEFÜGT
- Zusätzliche auswählbare Stufe „Ultra stark“ mit den im bereitgestellten Turtlecute-Testbericht aufgeführten Werbe-, Analyse-, Fehlerbericht-, Social-, Geräte-Telemetrie- und Werbenetzwerk-Hosts.
- Gezielte Hostnamen statt pauschaler Sperre ganzer Webseiten; Whitelist und benutzerdefinierte Blockmuster bleiben wirksam.
- Ergänzt gezielte Regeln für `/pagead.js` und `/widget/ads.` sowie kosmetische Testselektoren auf `adblock.turtlecute.org`.
- Ausschließlich die Stufe „Ultra stark“ um zusätzliche, gezielte Hostregeln für Videoanzeigen, Affiliate-Weiterleitungen, Browser-Miner sowie weitere Fingerprinting- und Telemetrie-Endpunkte erweitert.
- Ergänzende Ultra-only-Pfadregeln für typische VAST/VMAP-Werbeauslieferung, Affiliate-Klickweiterleitungen, Fingerprinting-Aufrufe und bekannte Miner-Skriptpfade ergänzt.
- Die bestehenden Stufen Standard, Stark, Sehr stark, Super stark und Mega stark bleiben unverändert; eine automatische Umstellung von Mega stark auf Ultra stark findet nicht statt.
- Whitelist, benutzerdefinierte Blockmuster und die bestehende kosmetische Filterung bleiben erhalten.
- Keine Änderungen an anderen Browserfunktionen. Versionsnummer bleibt 0.3.45.
– MEGA-STARK-ADBLOCKER VERSTÄRKT
- Ergänzt gezielte Blockregeln für im Adblock-Tester durchgelassene Adobe-, Mixpanel-, Lucky-Orange-, Heap-, Plausible-, Meta- und Index-Exchange-Endpunkte.
- Ergänzt bekannte Amazon-, Microsoft- und Yahoo-Werbe-/Tracking-Endpunkte sowie lokale Test-Skriptdateien (`ads.js`, `pagead.js`, `advertisement.js`, `analytics.js`).
- Ergänzt kosmetische Filter für typische Werbeflächen und dynamisch eingefügte Werbeelemente; Regeln werden beim Aktivieren von „Mega stark“ auch auf bereits geöffnete Tabs angewendet.
- Andere Browserfunktionen und die Versionsnummer bleiben unverändert.
- DOWNLOAD-STATUS NACH NEUSTART KORRIGIERT
- Download-Verlauf prüft beim Programmstart fehlgeschlagene oder unterbrochene Einträge erneut anhand der tatsächlichen Dateigröße.
- Ein vollständig vorhandener Download wird auch dann als „Fertig“ wiederhergestellt, wenn Qt beim vorherigen Beenden einen veralteten Fehler-/Unterbrochen-Status gespeichert hatte.
- Unvollständige Dateien bleiben weiterhin als fehlgeschlagen bzw. unterbrochen gekennzeichnet; abgebrochene Downloads werden nicht als erfolgreich ausgegeben.
- Die Statusprüfung während eines Downloads berücksichtigt ebenfalls, ob die Zieldatei bereits vollständig geschrieben wurde.
- Pause/Fortsetzen, Download-Verlauf und die übrigen Download-Manager-Funktionen bleiben erhalten.
- Lesezeichenleisten verbessert, sie füllen bei vielen Lesezeichen nicht mehr den Bildschirm.

# LunaSurfer 0.3.44 – DOWNLOAD-MANAGER FEINSCHLIFF

- Download-Manager so gut es geht repariert.
- Download-Manager-Karten passen sich der verfügbaren Fensterbreite an; lange Dateinamen und Pfade verdrängen die Pause-/Fortsetzen-Taste nicht mehr.
- Die horizontale Scrollleiste der Download-Liste entfällt; die Pause-/Fortsetzen-Taste erhält eine feste, vollständig sichtbare Breite.
- Die angezeigte Download-Geschwindigkeit wird über mehrere Aktualisierungen geglättet, damit kurzfristige Schwankungen nicht mehr stark springen.
- Die bestehende Download-Verwaltung und ihre Aktionen (Pause/Fortsetzen, Abbrechen, Datei öffnen, Ordner öffnen und Verlauf) bleiben erhalten.

# LunaSurfer 0.3.43 – SICHERHEITSDIALOG FÜR DOWNLOADS - DOWNLOAD MANAGER SELECTION & PAUSE/RESUME - SECURITY UPDATE

- Die Warnung vor ausführbaren oder skriptfähigen Downloads erscheint jetzt in einem eigenen, an das Graphit-/Blau-Design angepassten Dialog.
- Die Warnung kann über „Diese Sicherheitswarnung künftig nicht mehr anzeigen“ dauerhaft deaktiviert werden; die Auswahl wird in den Einstellungen gespeichert.
- Die Sicherheitsprüfung und das Bereinigen vorgeschlagener Dateinamen bleiben unabhängig von der Anzeige der Warnung aktiv.
- Die ausgewählte Download-Karte ist durch einen kräftigen hellblauen Rahmen und einen deutlich abgesetzten Hintergrund sofort erkennbar.
- Jede laufende Download-Karte besitzt eine kombinierte Pause-/Fortsetzen-Taste; die Beschriftung wechselt passend zum aktuellen Zustand.
- Pausierte Downloads werden zusätzlich mit einem eigenen Status hervorgehoben.
- Passwortmanager-Hilfsskript wird in QtWebEngine ApplicationWorld statt in der normalen Webseiten-JavaScript-Welt ausgeführt.
- Passwortmanager-Hilfsskript wird nur im Hauptframe injiziert; Unterframes erhalten diese Integration nicht.
- Jede Passwortmanager-Anfrage prüft serverseitig, ob Scheme, Host und Port der angefragten URL mit dem tatsächlichen Ursprung der aktuell geladenen Hauptseite übereinstimmen; abweichende Anfragen werden abgewiesen.
- Die Vorschlagsfunktion gibt an das Hilfsskript nur Benutzername und Passwort zurück, nicht vollständige Tresoreinträge.
- JavaScript-Zugriff auf die Zwischenablage wird deaktiviert.
- Lokale Inhalte dürfen nicht auf lokale Dateien oder Remote-Inhalte zugreifen; unsichere aktive Inhalte, Hyperlink-Auditing und Plugins werden deaktiviert, soweit die Qt-Version diese Einstellungen anbietet.
- Der vorhandene Cookie-Modus „Drittanbieter blockieren“ bleibt Standard; bereits gespeicherte Benutzereinstellungen werden nicht überschrieben.
- Downloads mit ausführbaren oder skriptfähigen Dateiendungen lösen eine Warnabfrage aus; vorgeschlagene Dateinamen werden bereinigt.
- QtWebEngine/Chromium wird nicht mit diesem Paket aktualisiert, sondern weiterhin aus den Systempaketen bezogen. Ein separates Engine-Update ist nicht enthalten.

# LunaSurfer 0.3.42 – Argon2id-Verstärkung

- Neue Tresore verwenden Argon2id mit 128 MiB Speicher, 4 Durchläufen und Parallelität 1.
- Bestehende Argon2id-Tresore mit älteren Parametern werden nach erfolgreichem Entsperren mit frischem Salt neu verschlüsselt.
- PBKDF2-Tresore bleiben importierbar und werden nach erfolgreichem Entsperren migriert.
- Bestehendes Master-Passwort und gespeicherte Einträge bleiben bei der Migration erhalten.
- Master-Passwort-Wechsel liest die tatsächlich gespeicherten KDF-Metadaten und speichert neue Argon2id-Metadaten vollständig.

# LunaSurfer 0.3.41 – ARGON2ID-PASSWORTTRESOR
- Neue Passworttresore verwenden Argon2id (64 MiB Speicher, 3 Durchläufe, Parallelität 1) zur Schlüsselableitung; die eigentliche Fernet-Verschlüsselung bleibt erhalten.
- Bestehende PBKDF2-HMAC-SHA256-Tresore werden nach erfolgreichem Entsperren automatisch mit frischem Salt auf Argon2id migriert.
- Alte verschlüsselte Exporte mit PBKDF2 bleiben importierbar; neue Exporte verwenden Argon2id.
- Debian-Abhängigkeit `python3-argon2` ergänzt; README und Paketmetadaten aktualisiert.
- Rechtsklick auf Lesezeichen im Menü „Weitere“ ermöglicht Öffnen, Bearbeiten und Löschen, auch innerhalb von Lesezeichenordnern.
- Dasselbe Rechtsklick-Menü (Öffnen, Bearbeiten, Löschen) ist jetzt auch für Lesezeichen innerhalb der Ordner in der sichtbaren Lesezeichenleiste verfügbar.
- Unter Einstellungen → Downloads kann das Popup nach Abschluss eines Downloads dauerhaft ein- oder ausgeschaltet werden. Die Einstellung wird gespeichert und beim nächsten Start wiederverwendet.
- „Diese Seite durchsuchen…“ im Webseiten-Kontextmenü sucht Text auf der aktuell geöffneten Seite und hebt Treffer hervor.

# LunaSurfer 0.3.40
- Unterdrücken Sie nach dem Abbrechen einer automatischen Aufforderung zum Entsperren des Passwort-Managers, weitere automatische Aufforderungen für 60 Sekunden. Die manuelle Öffnung bleibt sofort verfügbar.

## 0.3.39 – MASTER-PASSWORT ÄNDERN / DOWNLOAD-MANAGER: NEUESTE DOWNLOADS OBEN
- Download-Manager sortiert die Einträge jetzt so, dass der zuletzt gestartete Download ganz oben steht.
- Gilt für laufende und abgeschlossene Downloads sowie für die wiederhergestellte Download-Historie.
- Die interne Zuordnung der Einträge bleibt unverändert; Aktionen wie Öffnen, Abbrechen und Entfernen bleiben korrekt.
- Im Passwortmanager gibt es jetzt „Master-Passwort ändern…“.
- Vor der Änderung wird das aktuelle Master-Passwort geprüft; das neue Passwort muss mindestens 10 Zeichen haben und bestätigt werden.
- Der vollständige Tresor wird mit einem frischen Salt und einem daraus abgeleiteten Schlüssel neu verschlüsselt. Gespeicherte Website-Logins bleiben erhalten.
- Die Tresordatei wird atomar ersetzt; die Dateiberechtigungen bleiben auf den Benutzer beschränkt.
- Dialoge sind Deutsch/Englisch lokalisiert.

## 0.3.38 – PASSWORTMANAGER / LOGIN-AUTOFILL-VERBESSERUNG / WEBSEITEN-ÜBERSETZUNG + USER-AGENT-VERWALTUNG / Verschlüsselter Export und Import
- Neuer Schlüssel-Button direkt in der Browser-Symbolleiste zum Öffnen und Entsperren des Passwortmanagers.
- Tastenkürzel Strg+Umschalt+L zum schnellen Öffnen des Passwortmanagers.
- Gespeicherte Zugangsdaten werden nach dem Entsperren beim Fokussieren von Benutzername- oder Passwortfeldern angeboten.
- Beim Auswählen eines Kontos werden Benutzername und Passwort mit nativen Eingabe-Events gesetzt, damit auch moderne, kontrollierte Webformulare die Werte übernehmen.
- Mehrstufige Login-Seiten werden unterstützt: Ein zuvor eingegebener Benutzername bleibt sitzungs- und ursprungsgebunden verfügbar; auf der Passwortseite kann das passende gespeicherte Konto ausgewählt werden.
- Zugangsdaten werden weiterhin nur für exakt passende Website-Ursprünge angeboten. Es erfolgt kein stilles automatisches Ausfüllen und keine automatische Anmeldung.
- Bestehende Verschlüsselung, Master-Passwort-Sperre und Speicherfunktion bleiben erhalten.
- Automatische Sperre nach fünf Minuten.
- Neue Übersetzen-Schaltfläche direkt neben der Adressleiste.
- Ganze Webseiten können über Google Übersetzer in Deutsch, Englisch, Französisch, Italienisch, Niederländisch, Spanisch, Portugiesisch, Polnisch, Russisch, Türkisch, Japanisch oder Chinesisch angezeigt werden.
- Die Ausgangsadresse wird pro Tab gemerkt; über „Originalseite anzeigen“ kann zur Originalseite zurückgekehrt werden.
- Die Übersetzung wird über den externen Google-Übersetzungsdienst geladen; dafür ist eine Internetverbindung erforderlich und die Seitenadresse wird an Google übermittelt.
- Neue User-Agent-Verwaltung unter Einstellungen → Sicherheit und Berechtigungen.
- Auswahl zwischen Datenschutz-Standard (bisheriger reduzierter Chrome-122-UA), nativem QtWebEngine-User-Agent und einem eigenen User-Agent.
- Eigener User-Agent wird validiert (kein leerer Wert) und dauerhaft in den Einstellungen gespeichert.
- Vorschau des aktuell ausgewählten User-Agent direkt in den Einstellungen.
- Änderungen werden sofort auf das gemeinsame Browserprofil angewendet; geöffnete Webseiten werden aktualisiert.
- Client Hints der Fingerprint-Schutzfunktion werden passend zur ausgewählten Chromium-User-Agent-Version reduziert; Engine und tatsächliche Browserfunktionen werden nicht vorgetäuscht oder geändert.
- Bestehende Fingerprint-, Canvas-, WebGL- und AudioContext-Schutzfunktionen bleiben ansonsten erhalten.
- Verschlüsselter Export und Import
- Export des Tresors als .lsv.
- Eigenes Export-Passwort.
- Verschlüsselter Export mit PBKDF2 und Fernet.
- Import auf einem anderen Gerät.
- Bestehende Logins werden aktualisiert, neue hinzugefügt.
- Dateiberechtigungen: Verzeichnis 700, Passwortdatei 600.

## 0.3.37 – SCHWARZMODUS
- Neue separate Einstellung „Webseiten-Farbgebung“ mit den Optionen „Original“ und „Schwarzmodus“. Und Webseiten-Lesbarkeit.
- Im Schwarzmodus werden Webseitenflächen schwarz dargestellt und Texte, Links, Eingabefelder sowie Bedienelemente auf eine dunkle Oberfläche abgestimmt.
- Der Schwarzmodus ist unabhängig von „Webseiten-Lesbarkeit“ und den vorhandenen Kontraststufen.
- Bilder, Videos, Canvas-Inhalte, SVG-Grafiken und eingebettete Medien werden nicht durch Farbfilter verändert; vorhandene Bildhintergründe bleiben erhalten.
- Die automatische Chromium-Dunkelfärbung wird im Schwarzmodus deaktiviert, damit die eigene schwarze Farbpalette greift.
- Die Auswahl wird gespeichert und auf bestehende sowie neue Tabs angewendet; Unterframes werden ebenfalls berücksichtigt.
- Fingerprint-, Canvas-, WebGL- und AudioContext-Schutz unverändert übernommen.

## 0.3.37
- Neue Einstellung „Webseiten-Lesbarkeit“ unter Einstellungen → Allgemein.
- Drei alternative Stufen: Sanfter Kontrast, Weicher Kontrast und Entspannter Kontrast.
- Die Text- und Linkfarben werden stufenweise leicht transparent mit dem jeweiligen Webseiten-Hintergrund gemischt, um harte Hell-Dunkel-Unterschiede zu reduzieren.
- Die Original-Farbgestaltung und der jeweilige Webseiten-Hintergrund bleiben erhalten; es wird keine globale Abdunklung oder Aufhellung angewendet.
- Bilder, Videos, Canvas-Inhalte und SVG-Grafiken/Diagramme werden nicht gezielt verändert.
- Die Auswahl wird gespeichert und auf bereits geöffnete Tabs sowie neu geladene Webseiten angewendet.
- Fingerprint-, Canvas-, WebGL- und AudioContext-Schutz unverändert übernommen.

## 0.3.36
- *Webseiten-Berechtigungen*
- Verwaltung gespeicherter Webseiten-Berechtigungen unter Einstellungen → Berechtigungen.
- Unterstützung für Kamera, Mikrofon, Standort und Benachrichtigungen.
- Bei Berechtigungsanfragen kann entschieden werden, ob die Auswahl für die jeweilige Webseite gespeichert werden soll.
- Gespeicherte Berechtigungen können verwaltet werden.
- *Datenschutz und Sicherheit *
- Fingerprint-Schutz deutlich verbessert.
- Canvas-Fingerprinting wird randomisiert.
- WebGL-Fingerprinting wird randomisiert.
- AudioContext-Fingerprinting wird randomisiert.
- Hardware-Fingerprinting verbessert (CPU-Kerne und Gerätespeicher).
- User-Agent angepasst und Browserinformationen besser verschleiert.
- Plattforminformationen angepasst.
- Fingerprint-Schutz kann während des laufenden Betriebs ein- und ausgeschaltet werden, ohne Browserneustart.
- Bereits geöffnete Tabs können nach einer Änderung aktualisiert werden.

## 0.3.35 2026–11-05
- Einstellungen: Neue Funktion „Alles löschen“ ergänzt; die bisherigen Einzelfunktionen für Verlauf, Cache und Cookies bleiben erhalten.
- „Alles löschen“ entfernt Verlauf, Cache, Cookies und Anmeldesitzungen sowie persistente Website-Daten wie Local Storage, IndexedDB und Service-Worker-Daten.
- Die vollständige Profilbereinigung wird sicher beim nächsten Programmstart abgeschlossen.
- Lesezeichen und gespeicherte Passwörter bleiben erhalten.
- Deutsch/Englisch inklusive Sicherheitsabfrage und Neustart-Hinweis.
- Bestätigungsdialoge für Verlauf, Cache und Cookies verwenden jetzt sprachabhängige Texte und Schaltflächen (Deutsch: Ja/Nein, Englisch: Yes/No).
- Auswählbare Cookie-Modi hinzugefügt: Alle zulassen, Drittanbieter blockieren, Alle blockieren oder Nur-Sitzung-Persistenz. 
- Die Cookie-Richtlinie wird in den Einstellungen gespeichert und über den Cookie-Store von Qt WebEngine angewendet.
- Der Passwortmanager ist in den Einstellungen unter „Sicherheit und Berechtigungen“ über „Passwortmanager öffnen…“ erreichbar. Gespeicherte Zugangsdaten werden lokal mit einem Master-Passwort verschlüsselt gespeichert.
- Nachdem eine übermittelte Anmeldung erfolgreich erscheint, fragt LunaSurfer, ob die Anmeldeinformationen gespeichert werden sollen. 
- Wenn das gleiche Konto bereits existiert und sein Passwort geändert wurde, fragt LunaSurfer, ob es aktualisiert werden soll. 
- Durch die Fokussierung auf ein Benutzername- oder Passwortfeld werden gespeicherte Anmeldeinformationen für genau diesen Website-Ursprung angezeigt. Wenn Sie ein Konto auswählen, wird das Formular ausgefüllt. 
- Passwörter bleiben lokal verschlüsselt im LunaSurfer-Datenverzeichnis des Benutzers. 
- Verwalten Sie gespeicherte Konten unter Einstellungen → Sicherheit und Berechtigungen → Passwörter. 
- Erfordert „python3-pyside6.qtwebchannel“ und „python3-cryptography“.

## 0.3.34 2026–11-04

- Kontextmenü der Webseite: „Ausschneiden“, „Kopieren“ und „Einfügen“ ergänzt (deutsch/englisch); die Aktionen verwenden die expliziten QtWebEngine-Bearbeitungsaktionen.
- Einstellungen: Globale JavaScript-Option unter „Sicherheit und Berechtigungen“ ergänzt (standardmäßig aktiviert); Änderung wird nach dem Speichern auf alle geöffneten Tabs angewendet.
- Kontextmenü: „Entwicklerwerkzeuge öffnen“ zeigt jetzt den Tastaturkurzbefehl F12 an.
- F12-Entwicklerwerkzeuge als rechts angedocktes, tabübergreifend verwendetes DevTools-Fenster.
- Kontextmenü der Webseite erweitert: Seite in neuem Tab öffnen, Seitenadresse kopieren, Cache-umgehendes Neuladen, Quelltext anzeigen und Entwicklerwerkzeuge öffnen.
- Doppelklick in der Adressleiste makiert die Adresse.
- Kontextmenü: „Quelltext anzeigen“ wieder ergänzt; die Aktion verwendet direkt `QWebEnginePage.WebAction.ViewSource` und baut kein natives QtWebEngine-Kontextmenü auf.

## 0.3.33 2026-11-03
- Der Download-Verlauf abgeschlossener Downloads bleibt über Programmneustarts hinweg erhalten.
- Zwei zusätzliche Browser-Designs: Graphit und Ocean.
- Abgeschlossene Downloads werden in `~/.local/share/lunasurfer/downloads.json` gespeichert und beim nächsten Start wiederhergestellt.
- Gespeichert werden Dateipfad, Dateigröße und Abschlusszeitpunkt; laufende Qt-WebEngine-Objekte werden nicht serialisiert.
- Entfernen einzelner Einträge und das Löschen abgeschlossener Downloads aktualisieren die gespeicherte Liste sofort.
- Zwei neue Browser-Design
- **Graphit:** neutrales, elegantes Anthrazit-Design.
- **Ocean:** dunkles Petrol-/Türkis-Design.
- Beide Designs sind direkt in den Einstellungen auswählbar und werden sofort angewendet. Die bisherigen drei Designs bleiben erhalten.
- Versionsnummern in VERSION, Fenstertitel, Über-Dialog, README und Debian-Metadaten auf 0.3.33 aktualisiert.

## 0.3.32 - 2026-11-02

### Einstellungen im Browser-Tab
- Der Einstellungsdialog wurde durch eine integrierte Einstellungsseite in einem eigenen Browser-Tab ersetzt – ähnlich wie `chrome://settings` in Chromium.
- Der Einstellungs-Tab kann wie jeder andere Tab geöffnet und geschlossen werden; ein erneuter Aufruf wechselt zum bereits geöffneten Einstellungs-Tab.
- Die Einstellungsseite ist scrollbar und optisch an das dunkle LunaSurfer-Design angepasst.
- Einstellungen sind in die Bereiche Allgemein, Sicherheit und Berechtigungen sowie Datenschutz und Browserdaten gegliedert.
- Die vorhandene Speicher- und Einstellungslogik bleibt erhalten; Speichern schließt nur den Einstellungs-Tab und kehrt zum vorherigen Browser-Tab zurück.
- Beim Wechsel auf den Einstellungs-Tab werden Navigation und Adressanzeige passend aktualisiert.

### Korrektur des Einstellungsseiten-Layouts
- Abschnittsüberschriften spannen jetzt die gesamte Formularbreite statt nur die schmale Beschriftungsspalte.
- Überschriften erhalten eine ausreichende Höhe und feste Innenabstände; dadurch werden lange Titel nicht mehr abgeschnitten.
- Dezente Trennlinie und einheitliche Abstände verbessern die Gliederung der Einstellungsgruppen.
- Ausschließlich Layoutkorrektur: Einstellungswerte, Speicherlogik und Browserfunktionen bleiben unverändert.

## Designkorrektur Einstellungen

- Hintergrund der Einstellungsseite und des Scrollbereichs vereinheitlicht: kein hellgrauer Qt-Standardhintergrund mehr.
- Dunkle Eingabefelder, klarere Beschriftungen, besser sichtbare Checkboxen und einheitlich abgerundete Bedienelemente.
- Fokus-, Hover- und Auswahlzustände im Luna-Farbton gestaltet; Scrollleiste optisch angepasst.
- Einstellungslogik, gespeicherte Werte und Tab-Verhalten unverändert.

### Versionspflege
- VERSION, Fenstertitel, Über-Dialog, README und Debian-Paketmetadaten auf 0.3.32 aktualisiert.
- Die bestehende Funktionalität aus 0.3.31 bleibt erhalten.

## 0.3.31 - 2026-11-02

### Download-Manager
- Modernes dunkles Design mit übersichtlichen Download-Karten.
- Fortschrittsbalken, Prozentanzeige, Dateigröße, Download-Geschwindigkeit und klare Statusanzeigen.
- Downloads können abgebrochen sowie fertige Dateien oder deren Speicherordner geöffnet werden.
- Einträge können aus der Liste entfernt und Dateien nach Sicherheitsabfrage gelöscht werden.
- Suche nach Dateiname und Speicherpfad sowie Filter für alle, aktive und fertige Downloads.
- Download-Manager-Scrollfix: Die bestehenden Karten werden beim 800-ms-Update aktualisiert, statt die gesamte Liste neu aufzubauen. Dadurch bleiben Scrollposition und Sichtbarkeit des letzten Downloads erhalten.
- Download-Ordner konfigurierbar; optional kann vor jedem Download nach dem Speicherort gefragt werden.

### Lesezeichen
- Chromium-Import ohne Überschreiben korrigiert: Ordner und einzelne Lesezeichen werden getrennt verarbeitet; Ordner ohne URL lösen keinen `'url'`-Fehler mehr aus.
- Die spezielle Lesezeichenleisten-Root wird an ihrer festen Position behandelt und mit einer vorhandenen Lesezeichenleiste zusammengeführt. Fehlt sie, wird sie ganz links eingefügt.
- Der Lesezeichenmanager erhält eine moderne dunkle Oberfläche mit aufklappbarer Ordnerstruktur, Name-/Adressspalten und Live-Suche.
- Doppelklick öffnet ein Lesezeichen oder klappt einen Ordner auf bzw. zu.
- Import und Export berücksichtigen die Ordnerhierarchie; Bearbeiten und Löschen bleiben verfügbar.

### Versions- und Releasepflege
- Versionsanzeige im Fenstertitel und im Dialog „Über LunaSurfer“ auf 0.3.31 vereinheitlicht; beide Anzeigen verwenden dieselbe Versionskonstante.
- README, VERSION und Debian-Paketmetadaten auf 0.3.31 abgestimmt.
- Vorhandene Browserfunktionen und Einstellungen aus Version 0.3.30 bleiben erhalten.


## 0.3.30 - 2026-11-02
- Sprachwechsel-Fix: Der Wechsel zwischen den Sprachen wurde korrigiert, damit die Benutzeroberfläche zuverlässig neu aufgebaut bzw. aktualisiert wird.
- Hauptmenü verbessert: Der Menüpunkt „Beenden / Quit“ befindet sich jetzt zusammen mit: Einstellungen, Über LunaSurfer im selben Hauptmenü.
- Adblocker erweitert: Super stark und Mega stark ergänzt; die fünf Stufen Standard, Stark, Sehr stark, Super stark und Mega stark stehen zur Verfügung.
- Drei Designs zur Auswahl: Dunkel Standard, Hell Klassisch und Luna Modern.
- Chromium-Lesezeichenimport ohne Überschreiben: Die Lesezeichenleisten-Root wird mit der vorhandenen Root zusammengeführt und nicht hinter das letzte Lesezeichen angehängt.

## 0.3.29 - 2026-11-02
- Responsive Lesezeichenleiste mit lesbaren Mindestbreiten. 
- Zusätzliche Lesezeichen werden in ein „» Weitere“-Überlaufmenü verschoben, anstatt gequetscht zu werden. 
- „Lesezeichen verwalten“ bleibt verankert und sichtbar. 
- Beinhaltet alle Funktionen und Updates von 0.3.28.

## 0.3.28 – 2026-11-02
- Download-Manager umfassend erweitert: Fortschritt, Prozent, Dateigröße und Download-Geschwindigkeit.
- Laufende Downloads können abgebrochen werden.
- Fertige Dateien oder ihr Ordner können direkt geöffnet werden.
- Einträge können aus der Liste entfernt werden, ohne die Datei zu löschen.
- Dateien können nach Sicherheitsabfrage direkt von der Festplatte gelöscht werden.
- Download-Verlauf kann aufgeräumt werden, ohne laufende Downloads zu beeinflussen.
- README und Paketversion für GitHub-Release aktualisiert.
- Integrierter, aktivierbarer Adblocker mit den Stufen Standard, Stark und Sehr stark; benutzerdefinierte Blockiermuster und Whitelist.

## 0.3.27 – Clipboard & GitHub graph rendering fixes
– Der QtWebEngine-Zugriff auf die Zwischenablage für vom Benutzer ausgelöste Website-Kopierschaltflächen wurde aktiviert. 
– Verbesserter Kontrast von SVG-Beschriftungen in GitHub-Verkehrsdiagrammen, sodass Werte auf hellen Diagrammfeldern sichtbar bleiben.

## 0.3.26 - 2026-11-01
- Tooltips/Info-Kästchen: deutlich besserer Kontrast und etwas größere, besser lesbare Darstellung.
- Tableiste verbessert

## 0.3.25 - 2026-11-01
- HTML5/Web-Vollbild korrigiert: Vollbildunterstützung und das Vollbildsignal werden jetzt an die tatsächliche Profilseite angehängt, die von jedem Tab verwendet wird. 
- YouTube-, Pluto TV- und Joyn-Vollbildanfragen erreichen jetzt das LunaSurfer-Fenster. 
– Stellt den vorherigen maximierten/normalen Fensterstatus wieder her, wenn das Web im Vollbildmodus verlassen wird.

## 0.3.24 - 2026-11-01
- Lesezeichen-Stern in der Navigationsleiste deutlich vergrößert.
- Schriftgrößen-Fix: Die gewählte Schriftgröße bleibt nach dem vollständigen Laden einer Webseite erhalten und springt nicht mehr auf Mittel zurück.

# LunaSurfer 0.3.23

## 0.3.23 – 2026-11-01
- Lesezeichenordner in der Symbolleiste korrigiert: QToolBar verwendet jetzt QToolButton + QMenu. 
- Chromium-Lesezeichenimporte bewahren die Ordnerhierarchie und Ordner werden als erweiterbare Menüs angezeigt. 
– Startabsturz behoben, der durch den Aufruf von addMenu() auf QToolBar verursacht wurde.

# Changelog
## 0.3.21 – 2026-10-31
-  Start-URLs korrigiert: Wenn LunaSurfer als Standardbrowser verwendet wird und ein Link von einem anderen Programm geöffnet wird, soll jetzt direkt die übergebene URL geöffnet werden – nicht nur die Startseite.
- Neue Einstellung: Unter Einstellungen gibt es jetzt die Option „LunaSurfer als Standardbrowser verwenden“ mit Ja/Nein.
- Dabei sollte der restliche Stand der funktionierenden Version erhalten bleiben.

## 0.3.20 – 2026-10-31
- Korrektur: Das Rechtsklick-Kontextmenü direkt im URL-/Adressfeld wird jetzt von LunaSurfer selbst bereitgestellt und folgt zuverlässig der ausgewählten Sprache.
- Deutsch: Rückgängig, Wiederholen, Ausschneiden, Kopieren, Einfügen, Löschen, Alles auswählen.
- Englisch: Undo, Redo, Cut, Copy, Paste, Delete, Select All.
- Das normale Rechtsklick-Kontextmenü von Webseiten bleibt unverändert.


## 0.3.16 – 2026-10-31

- Korrektur: Alle sichtbaren Versionsangaben wurden geprüft und auf 0.3.16 aktualisiert.
- Der Über-Dialog zeigt jetzt die korrekte aktuelle Version.
- README und Installationsbeispiel wurden auf die aktuelle Version aktualisiert.

## 0.3.15
- Neue Einstellung: Fenstergröße und Position beim Beenden merken (Ja/Nein).
- Bei aktivierter Einstellung wird die letzte Fensterposition und -größe beim nächsten Start wiederhergestellt.

# LunaSurfer Changelog

## 0.3.14 – 2026-10-31
- Fixed the incomplete English translation in the Settings window.
- All Settings labels, permission choices, buttons, startup options, theme names and privacy options now follow the selected language.
- Font-size values are stored internally while displayed in the selected application language.

## 0.3.13 – 2026-10-31
- Language changes between German and English now take effect immediately without restarting LunaSurfer.
- Updated all visible version information to 0.3.13, including the About dialog and source metadata.
- README and changelog wording updated to match the immediate language switching behavior.

## 0.3.12 – 2026-10-31
- Plus button in the tab bar enlarged and styled for better visibility.
- Added selectable application language: Deutsch or English.
- Core browser controls and new tab labels now follow the selected language.
- English mode keeps the native English web context menu.

## 0.3.11
- Kleines Hinweisfenster ergänzt, das nach einem erfolgreich abgeschlossenen Download angezeigt wird.
- Statusleiste meldet zusätzlich den fertigen Download.
- Versionsangaben in App, VERSION-Datei, README und Debian-Paket auf 0.3.11 aktualisiert.

## 0.3.10
- **+ Schaltfläche in der Tab-Leiste** ergänzt. Ein Klick öffnet einen neuen Browser-Tab mit der eingestellten Startseite.

## 0.3.9
- Lesezeichenverwaltung erweitert: Lesezeichen können im Fenster „Lesezeichen verwalten“ geöffnet, bearbeitet und gelöscht werden.
- Bearbeiten und Löschen von Lesezeichen per rechter Maustaste in der Lesezeichenleiste.
- Adressleiste deutlich verbreitert.
- Versionsangaben in App, README und Changelog vereinheitlicht.
- Widevine- und Pluto-TV-Konfiguration unverändert beibehalten.

## 0.3.2
- Gut sichtbaren Stern (★) zum Hinzufügen der aktuellen Seite als Lesezeichen wieder in die Navigationsleiste eingebaut.
- README um Anleitung für den Widevine-Umgebungsbefehl in `~/.profile` ergänzt.
- Anleitung für Ab- und Anmelden bzw. Neustart ergänzt.

## 0.3.0
- Chromium-ähnliche Lesezeichenleiste ergänzt.

## 0.3.22
- Chromium-kompatibler Import und Export von Lesezeichen im HTML-Format.

## 0.3.26 – UI-Fix
- Kompaktere Hinweisfenster/Tooltips für Stern und Neuer-Tab-Schaltfläche.
- Plus-Schaltfläche der Tab-Leiste steht direkt hinter dem letzten geöffneten Tab statt am rechten Fensterrand.

- Adblock-Stufen „Super stark“ und „Mega stark“ mit zusätzlichen Werbe-, Analyse-, Tracking- und Telemetrie-Regeln; die Whitelist bleibt verfügbar.
- IMPORT MERGE ROOT FIX: Beim Import ohne Überschreiben wird die Chromium-Lesezeichenleiste mit der vorhandenen Root-Leiste zusammengeführt und nicht hinter das letzte Lesezeichen gesetzt.


## 0.3.34 – Kontextmenü- und Adressleistenkorrekturen
- Kontextmenü öffnet bei Rechtsklick auf einen Link genau dessen Ziel in einem neuen Tab.
- Doppelte Aktion „Seitenquelltext anzeigen“ entfernt; der originale QtWebEngine-Eintrag bleibt erhalten.
- „Seite speichern unter…“ öffnet einen Dateidialog für Dateiname und Speicherpfad.
- Doppelklick in der Adressleiste markiert die gesamte Adresse.
- Entwicklerwerkzeuge bleiben rechts angedockt und mit 590 px Mindestbreite erhalten.


## 0.3.34 – Kontextmenü-Sprach- und Linkzielkorrektur
- Native Kontextmenüeinträge werden passend zur LunaSurfer-Sprache übersetzt.
- Der native Qt-Eintrag „Link in neuem Tab öffnen“ wird durch eine eigene URL-basierte Aktion ersetzt.
- Linkziel wird zuerst aus den Qt-Kontextdaten gelesen und bei Bedarf an der Rechtsklickposition im DOM ermittelt.
- Popup-Sperre beeinflusst das explizite Öffnen eines Links in einem neuen Tab nicht.
## 0.3.35 – Passwortmanager-Korrektur
- Master-Passwort wird beim bloßen Fokussieren eines Login-Feldes nicht mehr abgefragt.
- Option zum Anbieten des Passwortspeicherns nach erfolgreicher Anmeldung in den Einstellungen.
- Mehrstufige Login-Formulare können den zuvor eingegebenen Benutzernamen derselben Website übernehmen.


## 0.3.36 – USER_AGENT_REDUCTION
- Geschützten User-Agent auf das reduzierte, Chromium-kompatible Format `Chrome/122.0.0.0` umgestellt; unnötig detaillierte Build- und Patchnummern entfallen.
- Geschützten User-Agent bereits beim Erstellen des Browserprofils setzen, damit auch der erste Seitenaufruf die reduzierte Kennung verwendet.
- Beim Deaktivieren des Fingerprint-Schutzes wird weiterhin der native QtWebEngine-User-Agent wiederhergestellt.
- Canvas-, WebGL- und AudioContext-Schutz unverändert.

## 0.3.38 – PASSWORD_MANAGER_UNLOCK_OPTION
- Added a privacy setting controlling whether the password manager must already be unlocked before autofill.
- When the requirement is disabled, LunaSurfer asks for the master password only after the user focuses a login field; passive page scans never open an unlock prompt.
- The encrypted vault remains encrypted on disk and the master password is still required to decrypt it.

## 0.3.38 – PASSWORD_MANAGER_RETURN_URL_DETECTION
- Passwortmanager erkennt jetzt allgemeine HTTP(S)-Rücksprungadressen in URL-Query-Parametern von Anmeldediensten (auch URL-kodiert und verschachtelt).
- Die erkannte Ursprungsseite wird mit dem gespeicherten Login abgeglichen; keine fest codierten Joyn-/7Pass-Sonderfälle.
- Fremddomain-Vorschläge bleiben an die fokussierte Login-Eingabe und eine ausdrückliche Auswahl gebunden.

## 0.3.38 - GOOGLE_PASSWORD_SAVE_DIAGNOSTICS
- Added privacy-safe diagnostics for Google password capture, success detection, save prompt decisions, and timeout reasons.
- Diagnostic log: ~/.cache/lunasurfer/password-manager-debug.log (credentials are never written).
- Preserved redirect-aware password matching and Joyn/7Pass support.
## 0.3.38 – JOYN_EMAIL_FIELD_CROSS_FORM_FIX
- Improved username/e-mail field detection when authentication providers render e-mail and password fields in separate forms or containers.
- Search the local password form first, then visible document-wide fields; prioritize autocomplete, semantic names, and email inputs.
- Extended focus detection to aria-label and document-wide password lookup. Existing Google, QRZ, redirect matching, and encrypted vault logic remain unchanged.

## 0.3.38 – JOYN_USERNAME_FIRST_STEP_AUTOFILL_FIX
- Login suggestions are now offered on the username/e-mail step even when the provider has not created a password field yet.
- Selecting a saved credential fills the e-mail/username only on the first step and retains it in sessionStorage for the following password step.
- Recognition includes semantic field hints and generic authentication-host/path detection; no Joyn-specific domain mapping was added.
- Google, QRZ, redirect matching, and encrypted vault handling remain unchanged.

### JOYN_EMAIL_FIRST_STEP_SUGGESTION_FIX
- Show saved login suggestions when the first-step e-mail field receives focus, even when no password field exists yet.
- Include placeholder text in username-field detection and record a privacy-safe focus diagnostic.
- Selecting a suggestion fills the e-mail field only; password filling remains on the later password step.

## 0.3.38 - JOYN_RELYING_PARTY_FILTER_FIX
- Prefer explicit authentication return/continue destinations (including 7Pass `cd10`) when selecting saved credentials.
- Prevent unrelated credentials, such as a Google account, from appearing in Joyn's shared 7Pass login form.
- Preserve multi-step username/password handoff and existing Google/QRZ behavior.


## 0.3.38 – JOYN_AUTH_HOST_CREDENTIAL_MATCH_FIX
- Match saved credentials against both an explicit relying-party URL and the current authentication host.
- Supports Joyn entries saved under signin.7pass.de or joyn.de while excluding unrelated Google credentials.
- Preserves multi-step username/password autofill behavior.

## 0.3.38 - JOYN_EXACT_RELYING_PARTY_SCOPE_FIX
- Treat explicit 7Pass return destinations such as `cd10=https://www.joyn.de` as the exclusive credential scope.
- Do not include the shared `signin.7pass.de` host as a broad fallback when a relying party is present; this prevents unrelated Google credentials saved on the same provider host from appearing in Joyn.
- Keep provider-host credentials eligible only when their saved `related_sites` explicitly associates them with the relying party.
- Preserve first-step email suggestions and the multi-step password handoff.

## 0.3.38 – JOYN_SERVICE_BINDING_FIX
- Persist selected auth-provider credentials against the relying party URL.


## 0.3.38 – PASSWORD SAVE SITE ISOLATION FIX
- Password updates now match the exact canonical website key and username only.
- A shared email address or unrelated/stale related URL can no longer update another site’s saved login.
- Existing cross-site authentication metadata is preserved without using it to select an entry for update.

## 0.3.41
- Added right-click actions (open, edit, delete) for bookmarks inside the “Weitere” overflow menu, including bookmarks in folders.
- Added “Diese Seite durchsuchen…” to the webpage context menu to find and highlight text on the currently open page.
\n- Reworked the in-page search into a persistent browser find bar with live highlighting, match counter, previous/next controls, and Ctrl+F.\n

### 0.3.41 – PAGE_FIND_COUNT_VISIBILITY
- Die Trefferanzeige der Seitensuche ist jetzt deutlich größer und kontrastreicher.
- Anzeige im Format „Treffer X von Y“ (Deutsch) bzw. „Match X of Y“ (Englisch).



## 0.3.43 – Download-Sicherheitswarnung und Lesezeichenmenüs
- Sicherheitswarnung für ausführbare Downloads kann direkt im Warnfenster dauerhaft deaktiviert werden.
- Dieselbe Option ist unter Einstellungen → Downloads verfügbar und wird in settings.json gespeichert.
- Importierte Lesezeichenordner und das Menü „Weitere Lesezeichen“ verwenden die Graphit-Gestaltung des Lesezeichen-Managers.


## 0.3.43 – DOWNLOAD-MANAGER-STABILISIERUNG

- Download-Einträge erhalten unveränderliche IDs; Aktualisierungen von Fortschritt, Geschwindigkeit und Status ändern die Auswahl nicht.
- Bestehende Karten und Listenelemente werden bei reinen Live-Aktualisierungen weiterverwendet; die Liste wird nicht alle 800 ms neu aufgebaut.
- Status werden getrennt als laufend, pausiert, abgeschlossen, abgebrochen, fehlgeschlagen oder nach Programmende unterbrochen angezeigt.
- Filter für laufende, pausierte, abgeschlossene und fehlgeschlagene/abgebrochene Downloads ergänzt.
- Nur tatsächlich vorhandene, erfolgreich abgeschlossene Dateien werden als „Fertig“ gemeldet.
- Download-Historie speichert stabile IDs und terminale Status; beim Beenden laufende/pausierte Vorgänge werden als unterbrochen markiert.
- Hinweis: Qt WebEngine stellt keine automatische Wiederaufnahme eines Downloads nach einem vollständigen Browser-Neustart bereit. Unterbrochene Downloads werden deshalb ehrlich als unterbrochen angezeigt und nicht fälschlich als fortsetzbar dargestellt.

## 0.3.45 – Einheitliches Dropdown für „Weitere“
- Der Button „Weitere“ verwendet jetzt dieselbe gemeinsame Menü-Erzeugung und Button-Konfiguration wie Ordner in der Lesezeichenleiste.
- Verschachtelte Ordner, Menübreite, Tooltips und natives Scrollverhalten werden einheitlich behandelt.

### Version 0.3.49 – Russian interface
- Added Russian (Русский) as a selectable interface language.
- Added Russian translations for the main browser interface, settings, menus, dialogs, download manager, bookmarks and password manager.
- Added Russian Qt standard-button translations and Russian locale selection for Qt dialogs.
- Website translation target languages and browser functionality remain unchanged.

## 0.3.57
- Drag & Drop für Favoriten in der Lesezeichenleiste und im Favoriten-Manager ergänzt.
- Favoriten können auf andere Favoriten gezogen werden; daraus wird ein Ordner mit beiden Einträgen erstellt.
- Favoriten können im Favoriten-Manager auf andere Einträge oder in den freien Bereich gezogen werden.
- Bestehende Versionsnummer 0.3.57 beibehalten.

## 0.3.57 – Drag-and-drop Einfügeposition (Nachbesserung)
- Freie Bereiche der Lesezeichen-Navigationsleiste verwenden jetzt die horizontale Mausposition als Einfügepunkt in der obersten Lesezeichenebene.
- Beim Verschieben wird der Einfügeindex nach dem Entfernen des Quelleintrags korrigiert, damit ein vorhergehender Eintrag die Zielposition nicht verschiebt.
- Lesezeichenknöpfe der Leiste tragen ihren tatsächlichen Baum-Pfad, damit die Toolbar die sichtbaren Positionen zuverlässig zuordnen kann.

### Drag-and-drop in „Weitere“ (0.3.57)
- Die Schaltfläche „Weitere“ nimmt jetzt Lesezeichen und Ordner per Drag-and-drop an.
- Abgelegte Einträge werden in der Überlauf-Liste gehalten, ohne ihre Position in der eigentlichen Lesezeichenstruktur zu verändern.

### 0.3.57 – Bookmark popup and manager drop correction
- Folder popup lists are rebuilt after a move so the new order is shown immediately.
- Bookmark manager drops calculate before/after/inside placement from the actual tree-row geometry.
- Drops into blank manager space use the corresponding root insertion index instead of always appending.

### 0.3.57 – Ordner umbenennen
- Lesezeichenordner können jetzt über das Rechtsklick-Menü umbenannt werden.
- Der Ordnerpfad wird vor der Änderung geprüft; leere Namen werden abgewiesen.
- Die Änderung wird in der bestehenden Lesezeichenstruktur gespeichert und die Leiste anschließend aktualisiert.

0.3.57 – Fix: Lesezeichen aus der Navigationsleiste sicher löschen; Toolbar-Neuaufbau nach Kontextmenü-Ereignis verzögert.

- DEB-Fix: Der Starter `/usr/bin/lunasurfer` wird mit ausführbarem Dateirecht (0755) installiert.
- Druckdialog-Aktionen (Drucken, Abbrechen, Hilfe, Eigenschaften und Durchsuchen) werden passend zur gewählten LunaSurfer-Sprache in allen 12 unterstützten Sprachen beschriftet. CUPS-Druckertreibertexte bleiben vom installierten Treiber abhängig.

## 0.3.61 – VPN-Statusfarben
- VPN-Statusanzeige optisch vereinheitlicht: „Nicht verbunden“ wird rot angezeigt, eine bestätigte VPN-Verbindung grün.
- Start-/Prüfzustände bleiben neutral; ein unerwarteter Verbindungsabbruch bei aktivem Kill-Switch wird gelb hervorgehoben.
- Keine Änderungen an VPN-Tunnel, Firewall-Regeln oder DNS-Verwaltung.

### 0.3.61 – VPN-Statusfarben in allen 12 Sprachen
- Die Statusfarben „Nicht verbunden“ (Rot) und „Verbunden“ (Grün) werden jetzt auch für Französisch, Italienisch, Niederländisch, Spanisch, Portugiesisch, Polnisch, Russisch, Türkisch, Japanisch und Chinesisch korrekt erkannt.
- Der Status „VPN abgebrochen – Kill-Switch aktiv“ bleibt in allen unterstützten Sprachen gelb; Verbindungsaufbau und unvollständiger Schutz bleiben neutral.
