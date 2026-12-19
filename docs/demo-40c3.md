# 40C3 demo recipe

Talk / assembly demo of nightwatch 0.1.0 at the 40th Chaos Communication Congress (Hamburg, 27–30 Dec 2026).
Goal: in five minutes, show that one command turns a consented domain into a report a small business can act on, and that the guardrails are real.

Targets used on stage, both with consent:

| Target | Consent |
| --- | --- |
| `benni.tech` | The maintainer's own domain. |
| `scanme.nmap.org` | The Nmap project publicly invites scans of this single host on its homepage. No other `nmap.org` name is in scope. |

Both are in [`docs/demo/demo.toml`](demo/demo.toml). That file is a normal nightwatch config, so the allowlist gate applies on stage as well.

---

## 1. Pre-flight checklist

**Bring (two copies each: laptop + USB stick)**
- [ ] `nightwatch.pyz` + `nightwatch.pyz.sha256` from the v0.1.0 release; run `sha256sum -c` once on the laptop.
- [ ] Docker image pulled locally: `docker pull ghcr.io/bboortz/nightwatch:0.1.0`, then `docker save … > nightwatch-0.1.0.tar` on the stick.
- [ ] Pre-rendered reports: `out/benni.tech.{de,en}.html`, `out/scanme.nmap.org.{de,en}.html`, and the run JSONs in `data/`.
- [ ] Fallback recordings: `docs/demo/*.cast` and `docs/demo/40c3-preview.mp4` (see section 4).
- [ ] Slide PDF (exported, not the live editor).
- [ ] Printed handouts: `docs/handout.pdf`, about 200 copies, double-sided.
- [ ] Optional scanners in `.tools/` (subfinder, testssl.sh, ssh-audit), or use the Docker image.

**On the laptop, the evening before**
- [ ] `NIGHTWATCH_CONFIG=docs/demo/demo.toml python3 nightwatch.pyz run benni.tech --dry-run` gives a request plan.
- [ ] One full real run of each target, so the NVD/KEV/EPSS cache in `cache/` is warm (enrich then needs seconds, not minutes).
- [ ] A second real run of `benni.tech`, so the stage run shows UNCHANGED / NEW / FIXED badges.
- [ ] Terminal: 120×32, font size ≥ 20 pt, dark theme, shell prompt shortened (`PS1='$ '`), history cleared.
- [ ] Browser: a clean profile, zoom 150 %, no bookmarks bar, both report tabs open.
- [ ] Notifications off, screen lock off, power plugged in.

---

## 2. Terminal recording (asciinema)

Recorded the day before on a good network; committed as `docs/demo/benni.tech.cast` and `docs/demo/scanme.cast`. The script [`docs/demo/record.sh`](demo/record.sh) runs the same commands.

```bash
export NIGHTWATCH_CONFIG=docs/demo/demo.toml

# 1. Guardrail first: a domain without consent is refused before any packet.
asciinema rec docs/demo/refusal.cast --cols 120 --rows 32 --overwrite \
  -c 'python3 nightwatch.pyz run example.org; echo "exit code: $?"'

# 2. benni.tech: dry run, then the real run, German report first.
asciinema rec docs/demo/benni.tech.cast --cols 120 --rows 32 --overwrite -c '
  python3 nightwatch.pyz --version
  python3 nightwatch.pyz run benni.tech --dry-run | head -25
  python3 nightwatch.pyz run benni.tech --sarif out/benni.tech.sarif --csv out/benni.tech.csv
  ls -l out/'

# 3. scanme.nmap.org: the classic consented target.
asciinema rec docs/demo/scanme.cast --cols 120 --rows 32 --overwrite \
  -c 'python3 nightwatch.pyz run scanme.nmap.org'
```

Play back on stage with `asciinema play -i 1.5 docs/demo/benni.tech.cast`. `-i` caps idle time, so the 2 req/s rate limit does not leave the audience watching a pause.

---

## 3. Browser screencast (about 60 s)

Open `out/benni.tech.de.html` and walk through it in this order:

1. **Top of page:** the summary and the prioritized table. Point at the `.git` exposure and the OpenSSH 6.6 KEV match; the KEV match says *wahrscheinlich* (likely) because it rests on a banner.
2. **Language toggle:** click the `EN` link in the header (it opens `benni.tech.en.html`), show the same table in English, then click back to `DE`.
3. **Standard column:** hover a cell such as `BSI CON.1, BSI SYS.1.3, …`. The tooltip shows the full Grundschutz module names, the ISO/IEC 27001 control and the NIST CSF subcategory.
4. **Badges:** point at `NEU` / `UNVERÄNDERT` next to finding titles (from the comparison with the previous run).
5. **"Nicht vollständig geprüft":** show that a check that could not run is listed as such, not as clean.
6. **Bottom:** open the collapsible **"Was wurde gesendet?"** appendix. Every request is listed, with secrets redacted. This is the answer to "what did you just do to my server?".

Record with the OS screen recorder (GNOME: Ctrl+Alt+Shift+R; macOS: Cmd+Shift+5) or `ffmpeg -f x11grab` as in `record.sh`.

---

## 4. Stage Wi-Fi fallback

Congress Wi-Fi is not a demo dependency. In order of preference:

1. **Live run** if the network works. Check first with `curl -sI https://crt.sh >/dev/null && echo ok`.
2. **Offline live run:** `nightwatch render data/benni.tech/<latest>.json --previous data/benni.tech/<older>.json`. This rebuilds the reports from the stored run with no network access, so the tool still runs live.
3. **asciinema playback** of `docs/demo/benni.tech.cast`. It is a real terminal, but replayed.
4. **MP4:** `docs/demo/40c3-preview.mp4`. Plays in any browser or video player.

Never point the live demo at a domain that is not in `demo.toml`, even if someone in the audience asks. Say "send me the signed scope template" instead. That is part of the show.

---

## 5. Elevator pitch (60 s)

**DE**

> Kleine Firmen haben keine Security-Abteilung, aber dieselben Angreifer wie alle anderen. nightwatch ist ein Kommando: Domain rein, ein zwei- bis dreiseitiger Bericht raus, auf Deutsch und Englisch, mit priorisierten Befunden, die man direkt als Ticket an die IT geben kann. Jeder Befund hat einen Nachweis, einen Fix, eine zuständige Rolle und einen Befehl, mit dem man prüft, ob der Fix wirkt. Dazu die Zuordnung zu BSI IT-Grundschutz, ISO 27001 und NIST.
> Das Tool ist bewusst zahm: Es prüft nur Domains mit schriftlicher Einwilligung, arbeitet nicht-invasiv, also ohne Exploits, Logins oder Brute Force, und zeigt am Ende jede einzelne Anfrage, die es gesendet hat. Ein Check, der nicht laufen konnte, steht als „nicht geprüft“ im Bericht, nie als „alles grün“. Python-Standardbibliothek, keine Abhängigkeiten, MIT-Lizenz.

**EN**

> Small businesses have no security team, but they face the same attackers as everyone else. nightwatch is one command: a domain goes in, a two-to-three-page report comes out, in German and English, with prioritized findings you can hand straight to IT as tickets. Every finding comes with evidence, a fix, an owner and a command that proves the fix worked, mapped to BSI IT-Grundschutz, ISO 27001 and NIST.
> It is deliberately tame. It only scans domains with written consent, it is non-intrusive (no exploits, no logins, no brute force), and it ends with a list of every request it sent. A check that could not run says "not checked", never "all green". Python standard library only, no dependencies, MIT licensed.

---

## 6. Anticipated questions

**Why Python standard library only?**
Because the people who run it are often the ones least able to audit a dependency tree. A single `nightwatch.pyz` that runs on any Python ≥ 3.11, with a reproducible sha256, is easy to verify and easy to carry on a USB stick. It also keeps the supply-chain attack surface of a security tool small. Heavy lifting that already exists (testssl.sh, ssh-audit, subfinder) is called as optional external tools with a documented exit-code policy, not imported.

**Why not just use Nuclei?**
Nuclei is excellent at what it does: thousands of templates, many of them active probes. nightwatch answers a different question: "what should this small business fix first, explained in German, and can I prove I only did harmless things?" It sends a fixed, small, documented set of requests (about 40 per host), shows them all in the report and in `--dry-run`, and ranks findings by KEV/EPSS rather than by template count. Nuclei templates could become an optional, consent-gated stage later; they are not the default.

**Is this legal in Germany?**
Section 202a ff. StGB (the "Hackerparagraf") targets gaining access to protected data and preparing to do so. nightwatch does not bypass access controls. It reads what servers publish to anyone, and it only does that with the owner's written consent. That consent is the legal backbone, which is why the allowlist gate refuses a domain without `granted_by`, `granted_on` and `reference` before any packet is sent. The consent template is still a draft without a lawyer's review. I'm not a lawyer, and this is not legal advice.

**What about GDPR?**
Scan results are stored locally only (`data/`, git-ignored), never sent to a cloud service, and `nightwatch delete <domain>` removes them. The report contains technical data about systems, not people. The request log hashes cookie values and redacts secrets. Third-party lookups (crt.sh, NVD, KEV, EPSS, a DoH resolver) only see the domain name or a product version, never results.

**Can it run against production?**
Yes, that is the point: it only does what any browser or mail server already does to that host (TCP connect, TLS handshake, a handful of GETs, DNS lookups), throttled to 2 requests per second, and it identifies itself with a contact address in the user agent. It does not log in, submit forms, fuzz or send load. Still: tell the client's IT before the first run, so an alert from their WAF is not a surprise.

**How do I know it did not do more than it says?**
Run `--dry-run` first: it prints every request and sends nothing. After a real run, the "What was sent?" appendix lists what was actually sent. The code is about 5,000 lines of plain Python.
