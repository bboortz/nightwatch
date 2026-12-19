"""MTA-STS (RFC 8461) and SMTP TLS reporting (TLS-RPT, RFC 8460).

Only for domains that receive mail (MX records from discovery). Requests:
  * DNS TXT `_mta-sts.<domain>` and `_smtp._tls.<domain>` via DNS-over-HTTPS (passive)
  * one `GET https://mta-sts.<domain>/.well-known/mta-sts.txt` (the policy host RFC 8461
    defines) through net.Prober – only if the TXT record exists, and only if the policy
    host is inside the consent scope (an excluded host is reported, not contacted).
"""
from __future__ import annotations

from ..config import NotAllowed
from ..net import DnsLookupError
from ._common import MAIL_OWNER, finding, status

TOOL = "mta-sts"
POLICY_PATH = "/.well-known/mta-sts.txt"


def parse_policy(text: str) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for line in (text or "").splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            out.setdefault(k.strip().lower(), []).append(v.strip())
    return out


def policy_mode(text: str) -> str | None:
    p = parse_policy(text)
    if (p.get("version") or [""])[0].upper() != "STSV1":
        return None
    mode = (p.get("mode") or [""])[0].lower()
    return mode if mode in ("enforce", "testing", "none") else None


def evaluate(domain: str, mx: list[str], sts_txt: list[str], rpt_txt: list[str], mode: str | None,
             policy_url: str, policy_note: tuple[str, str] = ("", "")) -> list:
    """`mode`: policy mode read from the policy file, None if missing/invalid/unreachable."""
    if not mx:
        return []
    out = []
    has_txt = any(t.lower().startswith("v=stsv1") for t in sts_txt)
    if not has_txt or mode is None:
        why_de = ("kein TXT-Eintrag `_mta-sts." + domain + "`" if not has_txt
                  else f"TXT vorhanden, aber Richtlinie unter {policy_url} nicht abrufbar/ungültig{policy_note[0]}")
        why_en = ("no TXT record `_mta-sts." + domain + "`" if not has_txt
                  else f"TXT present, but the policy at {policy_url} is not retrievable/invalid{policy_note[1]}")
        out.append(finding(
            "nw.mta_sts_missing", "mail", "low", domain,
            de=dict(title="Kein MTA-STS – eingehende Mails können unverschlüsselt umgeleitet werden",
                    evidence=f"MX: {', '.join(mx)}; {why_de}",
                    why="Ohne MTA-STS können Angreifer im Netz die Verschlüsselung zwischen Mailservern abschalten "
                        "und eingehende Mails mitlesen.",
                    fix_summary="MTA-STS einrichten: Richtliniendatei auf mta-sts.<domain> plus TXT-Eintrag.",
                    fix_steps=[f"Unter `https://mta-sts.{domain}{POLICY_PATH}` eine Datei mit `version: STSv1`, "
                               "`mode: testing`, je MX eine `mx:`-Zeile und `max_age: 604800` veröffentlichen.",
                               f"TXT-Eintrag `_mta-sts.{domain}` = `v=STSv1; id=<Datum>` anlegen.",
                               "Nach einigen Wochen ohne Fehlerberichte auf `mode: enforce` umstellen."],
                    verify=f"`curl -s https://mta-sts.{domain}{POLICY_PATH}` zeigt `version: STSv1`."),
            en=dict(title="No MTA-STS – incoming mail can be downgraded to unencrypted",
                    evidence=f"MX: {', '.join(mx)}; {why_en}",
                    why="Without MTA-STS an attacker on the network can strip the encryption between mail servers "
                        "and read incoming mail.",
                    fix_summary="Set up MTA-STS: policy file on mta-sts.<domain> plus a TXT record.",
                    fix_steps=[f"Publish a file at `https://mta-sts.{domain}{POLICY_PATH}` with `version: STSv1`, "
                               "`mode: testing`, one `mx:` line per MX and `max_age: 604800`.",
                               f"Add the TXT record `_mta-sts.{domain}` = `v=STSv1; id=<date>`.",
                               "After a few weeks without failure reports switch to `mode: enforce`."],
                    verify=f"`curl -s https://mta-sts.{domain}{POLICY_PATH}` shows `version: STSv1`."),
            owner=MAIL_OWNER))
    elif mode in ("none", "testing"):
        out.append(finding(
            "nw.mta_sts_not_enforced", "mail", "info", domain,
            de=dict(title=f"MTA-STS ist nur im Modus „{mode}“",
                    evidence=f"GET {policy_url} -> mode: {mode}",
                    why="Im Modus testing/none wird ein Abschalten der Verschlüsselung nur gemeldet, nicht verhindert.",
                    fix_summary="Nach Auswertung der TLS-Berichte auf `mode: enforce` umstellen.",
                    fix_steps=["TLS-RPT-Berichte einige Wochen prüfen.", "`mode: enforce` setzen und die `id` im TXT-Eintrag erhöhen."],
                    verify=f"`curl -s {policy_url}` zeigt `mode: enforce`."),
            en=dict(title=f"MTA-STS is only in \"{mode}\" mode",
                    evidence=f"GET {policy_url} -> mode: {mode}",
                    why="In testing/none mode a stripped encryption is only reported, not prevented.",
                    fix_summary="Switch to `mode: enforce` after reviewing the TLS reports.",
                    fix_steps=["Review the TLS-RPT reports for a few weeks.", "Set `mode: enforce` and bump the `id` in the TXT record."],
                    verify=f"`curl -s {policy_url}` shows `mode: enforce`."),
            owner=MAIL_OWNER))
    if not any(t.lower().startswith("v=tlsrptv1") for t in rpt_txt):
        out.append(finding(
            "nw.tls_rpt_missing", "mail", "low", domain,
            de=dict(title="Kein TLS-Reporting (TLS-RPT) für eingehende Mails",
                    evidence=f"DNS TXT _smtp._tls.{domain} -> kein `v=TLSRPTv1`-Eintrag",
                    why="Ohne TLS-RPT erfahren Sie nicht, wenn andere Mailserver Ihre Server nicht verschlüsselt erreichen.",
                    fix_summary="TXT-Eintrag für TLS-Berichte an ein Postfach anlegen.",
                    fix_steps=[f"TXT-Eintrag `_smtp._tls.{domain}` = `v=TLSRPTv1; rua=mailto:tls-reports@{domain}` anlegen.",
                               "Postfach anlegen oder einen Auswertungsdienst eintragen."],
                    verify=f"`dig +short TXT _smtp._tls.{domain}` zeigt `v=TLSRPTv1`."),
            en=dict(title="No TLS reporting (TLS-RPT) for incoming mail",
                    evidence=f"DNS TXT _smtp._tls.{domain} -> no `v=TLSRPTv1` record",
                    why="Without TLS-RPT you do not learn when other mail servers cannot reach yours encrypted.",
                    fix_summary="Add a TXT record that sends TLS reports to a mailbox.",
                    fix_steps=[f"Add the TXT record `_smtp._tls.{domain}` = `v=TLSRPTv1; rua=mailto:tls-reports@{domain}`.",
                               "Create the mailbox or enter a reporting service."],
                    verify=f"`dig +short TXT _smtp._tls.{domain}` shows `v=TLSRPTv1`."),
            owner=MAIL_OWNER))
    return out


def run_mta_sts(prober, resolver, domain: str, mx: list[str]) -> tuple[list, dict]:
    if not mx:
        return [], status(TOOL, domain, 0, skipped_reason="no_mx")
    try:
        sts = resolver.lookup(f"_mta-sts.{domain}", "TXT")
        rpt = resolver.lookup(f"_smtp._tls.{domain}", "TXT")
    except DnsLookupError as e:
        return [], status(TOOL, domain, error="dns_lookup_failed", detail=getattr(e, "code", ""))
    url = f"https://mta-sts.{domain}{POLICY_PATH}"
    mode, note, req = None, ("", ""), 0
    if any(t.lower().startswith("v=stsv1") for t in sts):
        try:
            r = prober.http_get(url, max_bytes=8192)
            req = 1
        except NotAllowed:
            return [], status(TOOL, domain, error="not_allowlisted", detail=f"mta-sts.{domain}")
        if r is None:
            note = (" (keine Antwort)", " (no answer)")
        elif r["status"] != 200:
            note = (f" (HTTP {r['status']})",) * 2
        else:
            mode = policy_mode(r["body"].decode("utf-8", "replace"))
    out = evaluate(domain, mx, sts, rpt, mode, url, note)
    return out, status(TOOL, domain, len(out), requests=req, mode=mode)
