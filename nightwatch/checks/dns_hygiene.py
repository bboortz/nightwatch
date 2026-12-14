"""DNS hygiene (Tier 1) – SPF, DMARC, DKIM, dangling CNAMEs.

Purely passive: DNS queries through the DNS-over-HTTPS resolver (net.dns),
never a packet to the client's own servers. Names outside the consented
domain are only looked up to resolve the domain's own records (SPF includes,
CNAME targets).

`check_dns()` takes a resolver object so tests run on canned records. A resolver
raises net.DnsLookupError when a lookup itself failed; that is never read as
"no record". Findings that would rest on a failed lookup are dropped and the
status carries `error: dns_lookup_failed` instead of a finding count.
"""
from __future__ import annotations

import re

from ..config import Consent, require_in_scope
from ..model import CONFIRMED, LIKELY, Finding
from ..net import DnsLookupError

OWNER_DE, OWNER_EN = "Mail-Admin / DNS-Verwalter", "Mail admin / DNS manager"
DNS_OWNER_DE, DNS_OWNER_EN = "DNS-Verwalter", "DNS manager"
SPF_LOOKUP_LIMIT = 10  # RFC 7208 §4.6.4
SPF_MAX_QUERIES = 40   # our own cap on recursion while counting
# Common DKIM selectors (best effort: the real selector is only visible in mail headers)
DKIM_SELECTORS = ("default", "dkim", "mail", "selector1", "selector2", "google", "k1", "k2", "k3", "s1", "s2",
                  "key1", "key2", "smtp", "mx", "MBO0001", "MBO0002", "zoho", "protonmail", "fm1", "everlytickey1")
# CNAME target suffixes where an unclaimed name can usually be re-registered by anyone
TAKEOVER_SUFFIXES = (".azurewebsites.net", ".cloudapp.net", ".cloudapp.azure.com", ".trafficmanager.net",
                     ".blob.core.windows.net", ".azureedge.net", ".herokuapp.com", ".herokudns.com", ".github.io",
                     ".s3.amazonaws.com", ".elasticbeanstalk.com", ".cloudfront.net", ".netlify.app", ".netlify.com",
                     ".vercel.app", ".pantheonsite.io", ".ghost.io", ".myshopify.com", ".wpengine.com",
                     ".readthedocs.io", ".surge.sh", ".fly.dev", ".bitbucket.io", ".helpscoutdocs.com", ".zendesk.com")


class DohResolver:
    def __init__(self, ua: str):
        self.ua = ua

    def lookup(self, name: str, rtype: str) -> list[str]:
        """Records of `rtype` at `name`; [] only for a real empty answer, DnsLookupError on failure."""
        from ..net import dns_strict
        return dns_strict(name, rtype, self.ua)

    def rcode(self, name: str) -> int | None:
        from ..net import dns_rcode
        return dns_rcode(name, self.ua)


# ---------------------------------------------------------------- SPF / DMARC

def spf_lookup_count(record: str, resolver, _seen: set | None = None, _budget: list | None = None) -> int:
    """DNS-querying mechanisms in an SPF record, following include:/redirect= (RFC 7208 limit: 10)."""
    seen = _seen if _seen is not None else set()
    budget = _budget if _budget is not None else [SPF_MAX_QUERIES]
    n = 0
    for term in record.split()[1:]:
        t = term.lstrip("+-~?").lower()
        mech = re.split(r"[:=/]", t, maxsplit=1)[0]
        if mech in ("a", "mx", "ptr", "exists"):
            n += 1
        elif mech in ("include", "redirect"):
            n += 1
            target = t.split(":" if mech == "include" else "=", 1)[1] if (":" in t or "=" in t) else ""
            if target and target not in seen and budget[0] > 0:
                seen.add(target)
                budget[0] -= 1
                sub = [r for r in resolver.lookup(target, "TXT") if r.lower().startswith("v=spf1")]
                if sub:
                    n += spf_lookup_count(sub[0], resolver, seen, budget)
    return n


def _f(check, severity, asset, de, en, confidence=CONFIRMED, area="mail", owner=(OWNER_DE, OWNER_EN)):
    return Finding(check=check, area=area, severity=severity, confidence=confidence, asset=asset,
                   owner_hint=owner[0], **de, i18n={"en": dict(owner_hint=owner[1], **en)})


def mail_findings(domain: str, mx: list[str], txt: list[str], dmarc_txt: list[str], resolver=None,
                  failed: list | None = None) -> list[Finding]:
    """`failed` collects lookups that failed while counting SPF lookups (the count is then skipped)."""
    d = domain
    sends_mail = bool(mx)
    spf = [t for t in txt if t.lower().startswith("v=spf1")]
    dmarc = [t for t in dmarc_txt if t.lower().startswith("v=dmarc1")]
    out: list[Finding] = []
    mx_de = f"MX: {', '.join(mx)}" if mx else "kein MX – Domain empfängt keine Mail"
    mx_en = f"MX: {', '.join(mx)}" if mx else "no MX – domain does not receive mail"
    nomail_de = [] if sends_mail else ["Falls die Domain gar keine Mails verschickt: `v=spf1 -all` setzen."]
    nomail_en = [] if sends_mail else ["If the domain sends no mail at all: set `v=spf1 -all`."]

    if not spf:
        out.append(_f("mail.spf_missing", "medium" if sends_mail else "low", d, dict(
            title="Kein SPF-Eintrag für die Domain",
            evidence=f"DNS TXT {d}: kein Eintrag mit v=spf1 ({mx_de})",
            why="Ohne SPF können Dritte leichter E-Mails im Namen der Firma verschicken.",
            fix_summary="SPF-Eintrag anlegen, der nur die tatsächlichen Mailserver erlaubt.",
            fix_steps=["Alle Dienste auflisten, die Mails für die Domain versenden (Mailserver, Newsletter, Shop).",
                       f"TXT-Eintrag auf {d} anlegen, z. B. `v=spf1 mx include:<Anbieter> -all`."] + nomail_de,
            verify=f"`dig +short TXT {d}` zeigt genau einen Eintrag mit `v=spf1`."), dict(
            title="No SPF record for the domain",
            evidence=f"DNS TXT {d}: no record with v=spf1 ({mx_en})",
            why="Without SPF, others can more easily send email in the company's name.",
            fix_summary="Create an SPF record that allows only the real mail servers.",
            fix_steps=["List every service that sends mail for the domain (mail server, newsletter, shop).",
                       f"Create a TXT record on {d}, e.g. `v=spf1 mx include:<provider> -all`."] + nomail_en,
            verify=f"`dig +short TXT {d}` shows exactly one record with `v=spf1`.")))
    elif len(spf) > 1:
        out.append(_f("mail.spf_multiple", "medium", d, dict(
            title="Mehrere SPF-Einträge – SPF ist dadurch ungültig",
            evidence=f"DNS TXT {d}: {len(spf)} Einträge mit v=spf1: " + " | ".join(spf),
            why="Bei mehr als einem SPF-Eintrag werten Empfänger SPF als Fehler (permerror) – der Schutz entfällt.",
            fix_summary="Alle SPF-Einträge zu genau einem zusammenführen.",
            fix_steps=["Mechanismen aller SPF-Einträge in einem Eintrag zusammenführen.", "Die übrigen SPF-Einträge löschen."],
            verify=f"`dig +short TXT {d}` zeigt genau einen Eintrag mit `v=spf1`."), dict(
            title="Multiple SPF records – SPF is invalid as a result",
            evidence=f"DNS TXT {d}: {len(spf)} records with v=spf1: " + " | ".join(spf),
            why="With more than one SPF record, receivers treat SPF as an error (permerror) – the protection is gone.",
            fix_summary="Merge all SPF records into exactly one.",
            fix_steps=["Merge the mechanisms of all SPF records into one record.", "Delete the other SPF records."],
            verify=f"`dig +short TXT {d}` shows exactly one record with `v=spf1`.")))
    else:
        rec = spf[0]
        all_m = re.search(r"(?:^|\s)([-+~?]?)all\b", rec, re.I)
        too_open = all_m.group(1) in ("", "+", "?") if all_m else "redirect=" not in rec.lower()
        if too_open:
            out.append(_f("mail.spf_weak", "low", d, dict(
                title="SPF-Eintrag ist zu großzügig", evidence=f"DNS TXT {d}: {rec}",
                why="Der Eintrag erlaubt auch fremden Servern das Versenden im Namen der Firma.",
                fix_summary="SPF auf `-all` oder `~all` enden lassen.",
                fix_steps=["Endung des SPF-Eintrags auf `~all` (Testphase) und später `-all` ändern."],
                verify=f"`dig +short TXT {d}` endet auf `-all` oder `~all`."), dict(
                title="SPF record is too permissive", evidence=f"DNS TXT {d}: {rec}",
                why="The record also lets other servers send mail in the company's name.",
                fix_summary="End the SPF record with `-all` or `~all`.",
                fix_steps=["Change the end of the SPF record to `~all` (test phase) and later to `-all`."],
                verify=f"`dig +short TXT {d}` ends with `-all` or `~all`.")))
        n = 0
        if resolver is not None:
            try:
                n = spf_lookup_count(rec, resolver)
            except DnsLookupError as e:
                if failed is not None:
                    failed.append(str(e))
                n = 0  # unknown: no claim
            if n > SPF_LOOKUP_LIMIT:
                out.append(_f("mail.spf_too_many_lookups", "medium", d, dict(
                    title="SPF-Eintrag braucht zu viele DNS-Abfragen",
                    evidence=f"DNS TXT {d}: {rec} – {n} DNS-Abfragen inkl. verschachtelter include: (Grenze: 10)",
                    why="Ab mehr als 10 Abfragen ist SPF laut Standard ungültig (permerror) und schützt nicht mehr.",
                    fix_summary="SPF-Eintrag verschlanken, bis höchstens 10 DNS-Abfragen nötig sind.",
                    fix_steps=["Nicht mehr genutzte `include:`-Einträge entfernen.",
                               "`ptr` und überflüssige `a`/`mx`-Mechanismen entfernen.",
                               "Wenn nötig, feste IP-Bereiche (`ip4:`/`ip6:`) statt `include:` verwenden."],
                    verify=f"Ein SPF-Prüfwerkzeug (z. B. `https://www.kitterman.com/spf/validate.html`) meldet für {d} ≤ 10 Abfragen."), dict(
                    title="SPF record needs too many DNS lookups",
                    evidence=f"DNS TXT {d}: {rec} – {n} DNS lookups including nested include: (limit: 10)",
                    why="Above 10 lookups SPF is invalid by the standard (permerror) and no longer protects.",
                    fix_summary="Slim the SPF record down until it needs at most 10 DNS lookups.",
                    fix_steps=["Remove `include:` entries that are no longer used.",
                               "Remove `ptr` and unnecessary `a`/`mx` mechanisms.",
                               "Where needed, use fixed IP ranges (`ip4:`/`ip6:`) instead of `include:`."],
                    verify=f"An SPF checker (e.g. `https://www.kitterman.com/spf/validate.html`) reports ≤ 10 lookups for {d}.")))

    if not dmarc:
        out.append(_f("mail.dmarc_missing", "medium" if sends_mail else "low", d, dict(
            title="Kein DMARC-Eintrag", evidence=f"DNS TXT _dmarc.{d}: kein Eintrag mit v=DMARC1",
            why="DMARC sagt Empfängern, was mit gefälschten Mails im Namen der Firma passieren soll.",
            fix_summary="DMARC-Eintrag zunächst im Beobachtungsmodus anlegen, dann verschärfen.",
            fix_steps=[f"TXT-Eintrag `_dmarc.{d}` anlegen: `v=DMARC1; p=none; rua=mailto:<Postfach>`.",
                       "Berichte zwei bis vier Wochen auswerten.", "Dann auf `p=quarantine` und später `p=reject` umstellen."],
            verify=f"`dig +short TXT _dmarc.{d}` zeigt `v=DMARC1`."), dict(
            title="No DMARC record", evidence=f"DNS TXT _dmarc.{d}: no record with v=DMARC1",
            why="DMARC tells receiving servers what to do with forged mail in the company's name.",
            fix_summary="Create a DMARC record in monitoring mode first, then tighten it.",
            fix_steps=[f"Create TXT record `_dmarc.{d}`: `v=DMARC1; p=none; rua=mailto:<mailbox>`.",
                       "Review the reports for two to four weeks.", "Then switch to `p=quarantine` and later `p=reject`."],
            verify=f"`dig +short TXT _dmarc.{d}` shows `v=DMARC1`.")))
    else:
        rec = dmarc[0]
        p = (re.search(r"\bp\s*=\s*(\w+)", rec, re.I) or [None, ""])[1].lower()
        pct = re.search(r"\bpct\s*=\s*(\d+)", rec, re.I)
        if p not in ("quarantine", "reject"):
            out.append(_f("mail.dmarc_none", "low", d, dict(
                title="DMARC nur im Beobachtungsmodus", evidence=f"DNS TXT _dmarc.{d}: {rec}",
                why="Mit `p=none` werden gefälschte Mails weiterhin zugestellt.",
                fix_summary="DMARC-Richtlinie auf quarantine bzw. reject anheben, sobald die Berichte sauber sind.",
                fix_steps=["DMARC-Berichte auf legitime Absender prüfen, die noch durchfallen.", "`p=quarantine`, später `p=reject` setzen."],
                verify=f"`dig +short TXT _dmarc.{d}` zeigt `p=quarantine` oder `p=reject`."), dict(
                title="DMARC is in monitoring mode only", evidence=f"DNS TXT _dmarc.{d}: {rec}",
                why="With `p=none`, forged mail is still delivered.",
                fix_summary="Raise the DMARC policy to quarantine or reject once the reports are clean.",
                fix_steps=["Check the DMARC reports for legitimate senders that still fail.", "Set `p=quarantine`, later `p=reject`."],
                verify=f"`dig +short TXT _dmarc.{d}` shows `p=quarantine` or `p=reject`.")))
        elif pct and int(pct.group(1)) < 100:
            out.append(_f("mail.dmarc_partial", "low", d, dict(
                title="DMARC-Richtlinie gilt nur für einen Teil der Mails", evidence=f"DNS TXT _dmarc.{d}: {rec}",
                why=f"Mit `pct={pct.group(1)}` wird die Richtlinie auf den Rest gefälschter Mails nicht angewendet.",
                fix_summary="`pct` entfernen bzw. auf 100 setzen.",
                fix_steps=["Im DMARC-Eintrag `pct=…` entfernen (Standard: 100)."],
                verify=f"`dig +short TXT _dmarc.{d}` enthält kein `pct` unter 100."), dict(
                title="DMARC policy applies to only part of the mail", evidence=f"DNS TXT _dmarc.{d}: {rec}",
                why=f"With `pct={pct.group(1)}`, the policy is not applied to the rest of forged mail.",
                fix_summary="Remove `pct` or set it to 100.",
                fix_steps=["Remove `pct=…` from the DMARC record (default: 100)."],
                verify=f"`dig +short TXT _dmarc.{d}` contains no `pct` below 100.")))
    return out


# ---------------------------------------------------------------- DKIM

def dkim_selectors_found(domain: str, resolver, selectors=DKIM_SELECTORS) -> list[str]:
    found = []
    for s in selectors:
        recs = resolver.lookup(f"{s}._domainkey.{domain}", "TXT")
        if any("p=" in r or "v=dkim1" in r.lower() for r in recs):
            found.append(s)
    return found


def dkim_finding(domain: str, mx: list[str], found: list[str]) -> list[Finding]:
    if found or not mx:
        return []
    n = len(DKIM_SELECTORS)
    return [_f("mail.dkim_not_found", "low", domain, dict(
        title="Kein DKIM-Schlüssel unter gängigen Selektoren gefunden",
        evidence=f"DNS TXT <selektor>._domainkey.{domain}: kein DKIM-Schlüssel für {n} gängige Selektoren "
                 f"({', '.join(DKIM_SELECTORS[:6])}, …). Der echte Selektor ist nur im Header einer versendeten Mail sichtbar.",
        why="Ohne DKIM-Signatur können Empfänger nicht prüfen, ob eine Mail unverändert von der Firma stammt; DMARC hängt dann allein an SPF.",
        fix_summary="DKIM beim Mail-Anbieter aktivieren und den öffentlichen Schlüssel im DNS veröffentlichen.",
        fix_steps=["Im Mail-Anbieter/Mailserver DKIM-Signierung aktivieren.",
                   "Den angezeigten TXT- oder CNAME-Eintrag `<selektor>._domainkey." + domain + "` im DNS anlegen.",
                   "Eine Testmail an ein externes Postfach senden und im Header `dkim=pass` prüfen."],
        verify="Header einer an ein externes Postfach gesendeten Mail zeigt `dkim=pass header.d=" + domain + "`."), dict(
        title="No DKIM key found under common selectors",
        evidence=f"DNS TXT <selector>._domainkey.{domain}: no DKIM key for {n} common selectors "
                 f"({', '.join(DKIM_SELECTORS[:6])}, …). The real selector is only visible in the header of a sent mail.",
        why="Without a DKIM signature, receivers cannot check that a mail came unchanged from the company; DMARC then relies on SPF alone.",
        fix_summary="Turn on DKIM at the mail provider and publish the public key in DNS.",
        fix_steps=["Turn on DKIM signing in the mail provider / mail server.",
                   "Create the TXT or CNAME record `<selector>._domainkey." + domain + "` it shows in DNS.",
                   "Send a test mail to an outside mailbox and check the header for `dkim=pass`."],
        verify="The header of a mail sent to an outside mailbox shows `dkim=pass header.d=" + domain + "`."),
        confidence=LIKELY)]


# ---------------------------------------------------------------- dangling CNAME

def dangling_findings(cname_only: list[dict], resolver, failed: list | None = None) -> list[Finding]:
    """`cname_only` = discovered names with a CNAME but no A/AAAA: [{"host", "cname": [chain]}]."""
    out = []
    for h in cname_only:
        chain = [c.rstrip(".").lower() for c in h.get("cname") or []]
        if not chain:
            continue
        target = chain[-1]
        try:
            if resolver.lookup(target, "A") or resolver.lookup(target, "AAAA"):
                continue
        except DnsLookupError as e:  # no claim either way
            if failed is not None:
                failed.append(str(e))
            continue
        rc = resolver.rcode(target)
        if rc not in (0, 3):  # lookup failed or SERVFAIL: no claim either way
            continue
        state_de = "existiert nicht (NXDOMAIN)" if rc == 3 else "hat keine Adresse"
        state_en = "does not exist (NXDOMAIN)" if rc == 3 else "has no address"
        takeover = target.endswith(TAKEOVER_SUFFIXES)
        host = h["host"]
        out.append(_f("dns.dangling_cname", "high" if takeover else "medium", host, dict(
            title="Verwaister DNS-Eintrag (CNAME zeigt ins Leere)",
            evidence=f"DNS CNAME {host} -> {' -> '.join(chain)}; Ziel {target} {state_de}.",
            why=("Zeigt ein Name auf einen gelöschten Dienst, kann ihn unter Umständen jemand anderes neu registrieren und "
                 "unter der Firmen-Domain eigene Inhalte ausliefern (Subdomain-Übernahme)"
                 + (" – beim Anbieter dieses Ziels ist das bekannt möglich." if takeover else ".")),
            fix_summary=f"CNAME-Eintrag für {host} löschen oder auf ein bestehendes Ziel umstellen.",
            fix_steps=[f"Klären, ob {host} noch gebraucht wird.",
                       f"Falls nicht: CNAME {host} im DNS löschen.",
                       f"Falls doch: den Dienst bei {target} wieder einrichten oder den CNAME auf das richtige Ziel ändern."],
            verify=f"`dig +short CNAME {host}` ist leer oder das Ziel liefert eine Adresse (`dig +short {target}`)."), dict(
            title="Dangling DNS record (CNAME points nowhere)",
            evidence=f"DNS CNAME {host} -> {' -> '.join(chain)}; target {target} {state_en}.",
            why=("If a name points to a deleted service, someone else may be able to register it again and serve "
                 "their own content under the company's domain (subdomain takeover)"
                 + (" – this is known to be possible at this target's provider." if takeover else ".")),
            fix_summary=f"Delete the CNAME record for {host} or point it to an existing target.",
            fix_steps=[f"Find out whether {host} is still needed.",
                       f"If not: delete the CNAME {host} in DNS.",
                       f"If it is: set the service at {target} up again or change the CNAME to the right target."],
            verify=f"`dig +short CNAME {host}` is empty or the target returns an address (`dig +short {target}`)."),
            confidence=LIKELY, area="dns", owner=(DNS_OWNER_DE, DNS_OWNER_EN)))
    return out


# ---------------------------------------------------------------- entry point

def check_dns(consent: Consent, disc: dict, resolver) -> tuple[list[Finding], dict]:
    """All DNS hygiene checks for the consented apex domain. Returns (findings, status).

    Discovery's DNS answers are reused when non-empty. An empty answer is asked
    again through `resolver`, which can tell "no record" from "lookup failed" –
    discovery's lookups cannot.
    """
    d = disc["domain"]
    require_in_scope(consent, d)  # allowlist gate before the first lookup
    for h in disc.get("cname_only", []):
        require_in_scope(consent, h["host"])
    dn = disc.get("dns", {})
    failed: list[str] = []

    def answer(name, rtype, have):
        if have:
            return have
        try:
            return resolver.lookup(name, rtype)
        except DnsLookupError as e:
            failed.append(str(e))
            return None

    mx = answer(d, "MX", dn.get("mx"))
    txt = answer(d, "TXT", dn.get("txt"))
    dmarc = answer(f"_dmarc.{d}", "TXT", dn.get("dmarc"))
    findings = mail_findings(d, mx or [], txt or [], dmarc or [], resolver, failed)
    # drop what rests on a failed lookup: severity of every mail finding depends on MX
    if mx is None:
        findings = []
    if txt is None:
        findings = [f for f in findings if not f.check.startswith("mail.spf")]
    if dmarc is None:
        findings = [f for f in findings if not f.check.startswith("mail.dmarc")]
    found: list[str] = []
    if mx:
        try:
            found = dkim_selectors_found(d, resolver)
            findings += dkim_finding(d, mx, found)
        except DnsLookupError as e:
            failed.append(str(e))
    findings += dangling_findings(disc.get("cname_only", []), resolver, failed)
    status = {"target": d, "tool": "dns", "dkim_selectors": found, "cname_checked": len(disc.get("cname_only", []))}
    if failed:
        return findings, {**status, "error": "dns_lookup_failed", "failed_lookups": failed[:10]}
    return findings, {**status, "findings": len(findings)}
