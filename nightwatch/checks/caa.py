"""CAA records (RFC 8659) – which certificate authorities may issue for the domain?

Request: one DNS query `CAA <domain>` through the DNS-over-HTTPS resolver the DNS
hygiene check already uses (net.dns_strict, stdlib only – no `dig`, no raw socket
needed). Nothing is sent to the client's own servers. A failed lookup is reported as
`error: dns_lookup_failed`, never as "no CAA record".

CAA is inherited by subdomains (the closest ancestor with a CAA set applies), so the
registrable domain is the one that matters.
"""
from __future__ import annotations

import re

from ..net import DnsLookupError
from ._common import DNS_OWNER, finding, status

TOOL = "caa"
_GENERIC = re.compile(r"^\\#\s+\d+\s+([0-9a-fA-F\s]+)$")  # RFC 3597 unknown-type format


def parse_caa(record: str) -> tuple[int, str, str] | None:
    """`0 issue "letsencrypt.org"` (or RFC 3597 `\\# 22 00 05 69 73 73 …`) -> (flags, tag, value)."""
    r = (record or "").strip()
    m = _GENERIC.match(r)
    if m:
        try:
            raw = bytes.fromhex("".join(m.group(1).split()))
            flags, tlen = raw[0], raw[1]
            return flags, raw[2:2 + tlen].decode("ascii", "replace").lower(), raw[2 + tlen:].decode("utf-8", "replace")
        except (ValueError, IndexError):
            return None
    parts = r.split(None, 2)
    if len(parts) < 3 or not parts[0].isdigit():
        return None
    return int(parts[0]), parts[1].lower(), parts[2].strip().strip('"')


def evaluate_caa(records: list[str]) -> str:
    """-> "missing" | "no_issuance" | "ok"."""
    parsed = [p for p in (parse_caa(r) for r in records) if p]
    issue = [v for _, tag, v in parsed if tag == "issue"]
    if not parsed:
        return "missing"
    if issue and all(v.split(";")[0].strip() == "" for v in issue):
        return "no_issuance"
    return "ok"


def caa_findings(domain: str, records: list[str]) -> list:
    state = evaluate_caa(records)
    if state == "missing":
        return [finding(
            "nw.caa_missing", "certificates", "low", domain,
            de=dict(title="Kein CAA-Eintrag – jede Zertifizierungsstelle darf Zertifikate ausstellen",
                    evidence=f"DNS CAA {domain} -> keine Einträge",
                    why="Ein CAA-Eintrag begrenzt, welche Zertifizierungsstellen Zertifikate für die Domain ausstellen "
                        "dürfen – ein günstiger Schutz gegen fehlerhaft oder betrügerisch ausgestellte Zertifikate.",
                    fix_summary="CAA-Eintrag für die tatsächlich genutzte Zertifizierungsstelle setzen.",
                    fix_steps=["Herausfinden, welche Zertifizierungsstelle(n) genutzt werden (z. B. Let's Encrypt).",
                               f"DNS-Eintrag `{domain}. CAA 0 issue \"letsencrypt.org\"` (bzw. passende CA) anlegen.",
                               f"Optional `{domain}. CAA 0 iodef \"mailto:security@{domain}\"` für Meldungen."],
                    verify=f"`dig +short CAA {domain}` zeigt den Eintrag."),
            en=dict(title="No CAA record – any certificate authority may issue certificates",
                    evidence=f"DNS CAA {domain} -> no records",
                    why="A CAA record limits which certificate authorities may issue certificates for the domain – "
                        "cheap protection against mistakenly or fraudulently issued certificates.",
                    fix_summary="Set a CAA record for the certificate authority actually in use.",
                    fix_steps=["Find out which certificate authority (or authorities) is used (e.g. Let's Encrypt).",
                               f"Add the DNS record `{domain}. CAA 0 issue \"letsencrypt.org\"` (or the matching CA).",
                               f"Optionally add `{domain}. CAA 0 iodef \"mailto:security@{domain}\"` for reports."],
                    verify=f"`dig +short CAA {domain}` shows the record."),
            owner=DNS_OWNER)]
    if state == "no_issuance":
        return [finding(
            "nw.caa_no_issuance", "certificates", "info", domain,
            de=dict(title="CAA verbietet allen Zertifizierungsstellen die Ausstellung",
                    evidence=f"DNS CAA {domain} -> {'; '.join(records)}",
                    why="Gewollt bei Domains ohne Webseite; sonst schlägt die nächste Zertifikatsverlängerung fehl.",
                    fix_summary="Nur handeln, wenn für die Domain doch Zertifikate gebraucht werden.",
                    fix_steps=["Falls Zertifikate gebraucht werden: `issue \";\"` durch die genutzte CA ersetzen."],
                    verify=f"`dig +short CAA {domain}` zeigt die gewünschte CA."),
            en=dict(title="CAA forbids all certificate authorities to issue",
                    evidence=f"DNS CAA {domain} -> {'; '.join(records)}",
                    why="Intended for domains without a website; otherwise the next certificate renewal fails.",
                    fix_summary="Only act if certificates are needed for the domain after all.",
                    fix_steps=["If certificates are needed: replace `issue \";\"` with the CA in use."],
                    verify=f"`dig +short CAA {domain}` shows the intended CA."),
            owner=DNS_OWNER)]
    return []


def run_caa(resolver, domain: str) -> tuple[list, dict]:
    try:
        records = resolver.lookup(domain, "CAA")
    except DnsLookupError as e:
        return [], status(TOOL, domain, error="dns_lookup_failed", detail=getattr(e, "code", ""))
    out = caa_findings(domain, records)
    return out, status(TOOL, domain, len(out), records=len(records))
