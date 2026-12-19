# Einwilligung und Prüfumfang – externe, nicht-invasive Sicherheitsprüfung (Exposure Check)

> **ENTWURF – nicht rechtlich geprüft.** Vor dem ersten Einsatz bei Dritten durch eine Anwältin / einen Anwalt prüfen lassen.
> Diese deutsche Fassung ist maßgeblich. Die englische Fassung ([`SCOPE_TEMPLATE_EN.md`](SCOPE_TEMPLATE_EN.md)) dient nur der Information.

**Auftraggeber / berechtigte Stelle**

| | |
| --- | --- |
| Firma | ______________________________________ |
| Anschrift | ______________________________________ |
| Einwilligende Person (Name, Funktion) – `granted_by` | ______________________________________ |
| Technische Ansprechperson (Name, Telefon, E-Mail) – `contact` | ______________________________________ |

**Prüfender**

| | |
| --- | --- |
| Name / Firma | ______________________________________ |
| Kontakt während der Prüfung | ______________________________________ |
| Scanner-Kennung (User-Agent) | `nightwatch-exposure-check/0.1 (+non-intrusive exposure scan; contact: <Kontaktadresse>)` |

## 1. Umfang (abschließend)

Geprüft werden ausschließlich die folgenden Domains einschließlich ihrer öffentlich auffindbaren Subdomains sowie die ausdrücklich genannten IP-Bereiche:

| Domain – `domain` | Ausgenommene Subdomains – `exclude_hosts` (z. B. von Dienstleistern betriebene Shops) |
| --- | --- |
| ______________________ | ______________________________________ |
| ______________________ | ______________________________________ |
| ______________________ | ______________________________________ |

Zusätzliche IP-Adressen / -Bereiche (nur eigene oder ausdrücklich gemietete) – `ip_ranges`: ______________________________________

Der Auftraggeber bestätigt, über diese Domains und IP-Bereiche verfügungsberechtigt zu sein bzw. die Zustimmung des jeweiligen Betreibers (z. B. Webhoster, Cloud-Anbieter) eingeholt zu haben. Private und interne Adressbereiche werden nur geprüft, wenn sie hier ausdrücklich stehen.

## 2. Methodik (nicht-invasiv)

Die Prüfung sieht nur, was ohnehin öffentlich erreichbar ist. Zuerst werden Subdomains passiv aus öffentlichen Quellen ermittelt (Zertifikatstransparenz-Logs, DNS über HTTPS, passive Subdomain-Verzeichnisse). Danach wird zu ausgewählten TCP-Ports eine Verbindung aufgebaut und die freiwillig gesendete Dienstkennung (Banner) gelesen. Es folgen TLS-Handshakes zur Prüfung von Zertifikaten und Protokollversionen, wenige einfache HTTP-GET-Anfragen je Host (Sicherheits-Header, Cookies, CORS, security.txt, MTA-STS) und eine feste Liste von 16 typischerweise versehentlich veröffentlichten Dateien (z. B. `.git`, `.env`, Backups). Insgesamt sind das höchstens rund 40 Anfragen je Host, gedrosselt auf höchstens 2 Anfragen pro Sekunde. Erkannte Versionen werden mit öffentlichen Schwachstellendatenbanken (NVD, CISA KEV, FIRST EPSS) abgeglichen; solche Treffer gelten nur als „wahrscheinlich“. Jede gesendete Anfrage wird protokolliert und im Bericht aufgeführt.

**Ausdrücklich ausgeschlossen:** Ausnutzung von Schwachstellen, Anmeldeversuche, Passwort-Raten oder Brute Force, Fuzzing, Last- oder Denial-of-Service-Tests, Zugriffe auf interne Netze, Veränderung von Daten oder Systemen.

## 3. Zeitraum

Die Einwilligung gilt vom __________ bis __________ (bzw. für monatlich wiederkehrende Prüfungen bis zum Widerruf). Sie kann jederzeit formlos per E-Mail widerrufen werden; laufende Prüfungen werden dann sofort beendet.

## 4. Umgang mit den Ergebnissen (DSGVO)

Ergebnisse werden vertraulich behandelt, ausschließlich lokal in Deutschland gespeichert und nur dem Auftraggeber (bzw. dem von ihm benannten IT-Dienstleister) übergeben. Personenbezogene Daten, die bei der Recherche anfallen (z. B. Namen, E-Mail-Adressen), werden nicht gesondert gespeichert. Auf Verlangen werden alle gespeicherten Ergebnisse gelöscht. Aufbewahrung ohne Löschverlangen: ______ Monate.

## 5. Hinweis

Eine externe Prüfung zeigt nur, was zum Prüfzeitpunkt von außen sichtbar ist. „Keine Funde“ bedeutet nicht „sicher“. Eine Haftung für nicht entdeckte Schwachstellen wird im Rahmen des gesetzlich Zulässigen ausgeschlossen.

## 6. Unterschriften

| | Auftraggeber | Prüfender (Gegenzeichnung) |
| --- | --- | --- |
| Ort, Datum – `granted_on` | ______________________ | ______________________ |
| Name in Druckbuchstaben | ______________________ | ______________________ |
| Unterschrift | ______________________ | ______________________ |

---

**Für den Prüfenden – Übertrag in die Allowlist** (`config/local.toml`, Format siehe [`scope.yml`](scope.yml)):

| Feld | Wert |
| --- | --- |
| `domain` | je Domain aus Abschnitt 1 ein Eintrag |
| `granted_by` | einwilligende Person, Funktion |
| `granted_on` | Datum der Unterschrift (JJJJ-MM-TT) |
| `contact` | technische Ansprechperson |
| `reference` | Ablageort dieses unterschriebenen Dokuments, z. B. „Einwilligung Firma X vom TT.MM.JJJJ, Ablage …“ |
| `ip_ranges` | aus Abschnitt 1 |
| `exclude_hosts` | aus Abschnitt 1 |
