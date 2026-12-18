"""`nightwatch run <domain> --dry-run` – print every request a run would send; send none.

Discovery itself needs the network (crt.sh, DNS), so the host list of a real run is not
known in a dry run. The plan therefore shows
  1. the third-party lookups (discovery, DNS hygiene, enrichment) – they never reach the client,
  2. the complete per-host request block for the consented domain itself, assuming every
     probed port is open (an upper bound: closed ports skip their follow-up requests),
  3. the domain-level requests (security.txt, CORS, MTA-STS policy).
A real run repeats block 2 for each discovered host (at most `[rate].max_hosts`), and every
host passes the same `host_in_scope` gate first – the dry run checks that gate too.

Nothing here imports socket-using code paths or calls them: plan_requests() only builds dicts.
"""
from __future__ import annotations

import sys

from .checks.cors import PROBE_ORIGIN
from .checks.dns_hygiene import DKIM_SELECTORS
from .checks.exposed_paths import PATHS as EXPOSED_PATHS
from .checks.hsts_preload import SOURCE as HSTS_SOURCE
from .checks.mta_sts import POLICY_PATH
from .checks.security_txt import PATHS as SECTXT_PATHS
from .config import Config, Consent, require_in_scope
from .ctlog import URL as CRTSH_URL
from .enrich import EPSS_URL, KEV_URL, NVD_URL
from .net import _DOH
from .redact import preview_body, redact_headers, redact_url
from .scan import ADMIN_PATHS, BANNER_PORTS, PORTS


def _req(stage: str, method: str, url: str, target: bool, headers: dict | None = None, body: bytes | None = None,
         note: str = "") -> dict:
    return {"stage": stage, "method": method, "url": url, "to_client": target, "headers": headers or {},
            "body": body, "note": note}


def plan_requests(cfg: Config, consent: Consent) -> list[dict]:
    d = consent.domain
    require_in_scope(consent, d)  # same gate a real run passes before its first packet
    ua = {"User-Agent": cfg.user_agent, "Accept": "*/*"}
    doh = {"User-Agent": cfg.user_agent, "Accept": "application/dns-json"}
    out: list[dict] = []
    # 1. discovery (third parties)
    out.append(_req("discover", "GET", CRTSH_URL.format(domain=d), False, {"User-Agent": cfg.user_agent}))
    out.append(_req("discover", "EXEC", f"subfinder -d {d} -silent -all", False,
                    note="passive sources only, if subfinder is installed"))
    for name, rtype in ((d, "A"), (d, "AAAA"), (d, "MX"), (d, "TXT"), (f"_dmarc.{d}", "TXT")):
        out.append(_req("discover", "GET", f"{_DOH}?name={name}&type={rtype}", False, doh))
    out.append(_req("discover", "GET", f"{_DOH}?name=<each discovered name>&type=A|AAAA|CNAME", False, doh,
                    note=f"per discovered host, at most {cfg.rate.get('max_hosts', 25)} hosts are probed"))
    # 2. per-host block, shown for the domain itself
    for port in list(PORTS) + [25]:
        out.append(_req("scan", "TCP", f"{d}:{port}", True, note="connect only, no payload"))
        if port in BANNER_PORTS:
            out.append(_req("scan", "BANNER", f"{d}:{port}", True, note="read what the service sends on connect"))
    for port in (22,):
        out.append(_req("scan", "TOOL", f"ssh-audit {d}:{port}", True, note="only if the port is open"))
    out.append(_req("scan", "GET", f"http://{d}/", True, ua, note="redirect check"))
    out.append(_req("scan", "GET", f"https://{d}/", True, ua, note="headers, cookies, mixed content (body ≤ 512 KiB)"))
    out.append(_req("scan", "GET", f"https://{d}/", True, {**ua, "Origin": PROBE_ORIGIN}, note="CORS, body not read"))
    for path in ADMIN_PATHS:
        out.append(_req("scan", "GET", f"https://{d}{path}", True, ua, note="body ≤ 2 KiB, stops at first login form"))
    out.append(_req("scan", "GET", f"https://{d}/<random-missing-path>", True, ua, note="2 baselines for the exposed-path probe"))
    for spec in EXPOSED_PATHS:
        out.append(_req("scan", "HEAD", f"https://{d}{spec.path}", True, ua))
        out.append(_req("scan", "GET", f"https://{d}{spec.path}", True, ua, note="only if HEAD did not rule it out; body ≤ 2 KiB"))
    for path in SECTXT_PATHS:
        out.append(_req("scan", "GET", f"https://{d}{path}", True, ua, note="second path only if the first has no file"))
    out.append(_req("scan", "TLS", f"{d}:443", True, note="handshake, certificate"))
    out.append(_req("scan", "TOOL", f"testssl.sh -p -s -S {d}:443", True))
    # 3. domain-level DNS (third party) + MTA-STS policy (client)
    for name, rtype in ((d, "CAA"), (f"_mta-sts.{d}", "TXT"), (f"_smtp._tls.{d}", "TXT")):
        out.append(_req("scan", "GET", f"{_DOH}?name={name}&type={rtype}", False, doh))
    out.append(_req("scan", "GET", f"{_DOH}?name=<selector>._domainkey.{d}&type=TXT", False, doh,
                    note=f"{len(DKIM_SELECTORS)} common DKIM selectors"))
    out.append(_req("scan", "GET", f"https://mta-sts.{d}{POLICY_PATH}", True, ua,
                    note="only if MX and _mta-sts TXT exist and the host is in scope"))
    out.append(_req("scan", "GET", HSTS_SOURCE, False, {"User-Agent": cfg.user_agent}, note="cached 30 days"))
    # 4. enrichment (third parties)
    out.append(_req("enrich", "GET", KEV_URL, False, {"User-Agent": cfg.user_agent}, note="cached"))
    out.append(_req("enrich", "GET", f"{NVD_URL}?virtualMatchString=<cpe of each banner product>", False,
                    {"User-Agent": cfg.user_agent}, note="only for version banners, cached"))
    out.append(_req("enrich", "GET", f"{EPSS_URL}?cve=<matched CVEs>", False, {"User-Agent": cfg.user_agent}, note="cached"))
    return out


def format_plan(plan: list[dict], domain: str) -> str:
    lines = [f"# nightwatch dry run for {domain} – nothing was sent.",
             "# [client] = request to the client's systems, [3rd party] = public lookup that never reaches the client.",
             f"# The [client] block of stage 'scan' repeats for every discovered host of {domain}.", ""]
    stage = None
    for r in plan:
        if r["stage"] != stage:
            stage = r["stage"]
            lines.append(f"== {stage} ==")
        who = "[client]   " if r["to_client"] else "[3rd party]"
        lines.append(f"{who} {r['method']:<6} {redact_url(r['url'])}" + (f"    # {r['note']}" if r["note"] else ""))
        for k, v in redact_headers(r["headers"]).items():
            lines.append(f"{'':12} {k}: {v}")
        if r["method"] in ("GET", "HEAD", "POST"):
            lines.append(f"{'':12} body: {preview_body(r['body'])}")
    n_client = sum(r["to_client"] for r in plan)
    lines += ["", f"# {len(plan)} planned entries, {n_client} to the client (upper bound per host)."]
    return "\n".join(lines)


def print_plan(cfg: Config, consent: Consent, out=None) -> None:
    (out or sys.stdout).write(format_plan(plan_requests(cfg, consent), consent.domain) + "\n")
