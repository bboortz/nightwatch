# Einwilligung in eine externe, nicht-invasive Sicherheitsprüfung (Exposure Check)

> **ENTWURF – nicht rechtlich geprüft.** Vor dem ersten Einsatz bei Dritten durch eine Anwältin / einen Anwalt prüfen lassen.

**Auftraggeber / Berechtigte Stelle**

| | |
| --- | --- |
| Firma | ______________________________________ |
| Anschrift | ______________________________________ |
| Vertretungsberechtigte Person (Name, Funktion) | ______________________________________ |
| Technische Ansprechperson (Name, Telefon, E-Mail) | ______________________________________ |

**Prüfender**

| | |
| --- | --- |
| Name / Firma | ______________________________________ |
| Kontakt während der Prüfung | ______________________________________ |
| Scanner-Kennung (User-Agent) | `nightwatch-exposure-check/0.1 (… contact: <Kontaktadresse>)` |

## 1. Umfang (abschließend)

Geprüft werden ausschließlich die folgenden Domains einschließlich ihrer öffentlich auffindbaren Subdomains sowie die ausdrücklich genannten IP-Bereiche:

- Domains: ______________________________________
- Zusätzliche IP-Adressen / -Bereiche (nur eigene oder ausdrücklich gemietete): ______________________________________

Der Auftraggeber bestätigt, über diese Domains und IP-Bereiche verfügungsberechtigt zu sein bzw. die Zustimmung des jeweiligen Betreibers (z. B. Webhoster) eingeholt zu haben.

## 2. Erlaubte Prüfungen

- Passive Recherche: Zertifikatstransparenz-Logs, öffentliche DNS-Einträge, passive Subdomain-Quellen
- Verbindungsaufbau zu ausgewählten TCP-Ports und Lesen freiwillig gesendeter Dienstkennungen (Banner)
- TLS-Handshakes zur Prüfung von Zertifikaten und Protokollversionen
- Wenige einfache HTTP-GET-Anfragen je Host (Sicherheits-Header, Erreichbarkeit von Admin-Seiten, Dateien wie `.git` / `.env`)
- Abgleich erkannter Versionen mit öffentlichen Schwachstellendatenbanken (NVD, CISA KEV, EPSS)

## 3. Ausdrücklich ausgeschlossen

Ausnutzung von Schwachstellen, Anmeldeversuche, Passwort-Raten oder Brute Force, Fuzzing, Last- oder Denial-of-Service-Tests, Zugriffe auf interne Netze, Veränderung von Daten oder Systemen. Anfragen werden gedrosselt (Standard: höchstens 2 Anfragen pro Sekunde).

## 4. Zeitraum

Die Einwilligung gilt vom __________ bis __________ (bzw. für monatlich wiederkehrende Prüfungen bis zum Widerruf). Sie kann jederzeit formlos per E-Mail widerrufen werden; laufende Prüfungen werden dann sofort beendet.

## 5. Umgang mit den Ergebnissen (DSGVO)

Ergebnisse werden vertraulich behandelt, ausschließlich lokal in Deutschland gespeichert und nur dem Auftraggeber (bzw. dem von ihm benannten IT-Dienstleister) übergeben. Personenbezogene Daten, die bei der Recherche anfallen (z. B. Namen, E-Mail-Adressen), werden nicht gesondert gespeichert. Auf Verlangen werden alle gespeicherten Ergebnisse gelöscht. Aufbewahrung ohne Löschverlangen: ______ Monate.

## 6. Hinweis

Eine externe Prüfung zeigt nur, was zum Prüfzeitpunkt von außen sichtbar ist. „Keine Funde“ bedeutet nicht „sicher“. Eine Haftung für nicht entdeckte Schwachstellen wird im Rahmen des gesetzlich Zulässigen ausgeschlossen.

&nbsp;

Ort, Datum: ______________________ &nbsp;&nbsp; Unterschrift Auftraggeber: ______________________

Ort, Datum: ______________________ &nbsp;&nbsp; Unterschrift Prüfender: ______________________

*Referenz für die Allowlist (`reference` in `config/nightwatch.toml`): z. B. „Einwilligung Firma X vom TT.MM.JJJJ, Ablage …“*
