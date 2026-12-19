"""Stage 1 – asset discovery (passive only).

Sources: certificate transparency (crt.sh), subfinder in passive mode (if
installed), and DNS lookups via DNS-over-HTTPS. Nothing here sends traffic
to the target's own servers.

Data minimisation: CT entries can contain e-mail addresses; anything that is
not a hostname inside the consented domain is dropped and never stored.
"""
from __future__ import annotations

import ipaddress
import re
import shutil
import subprocess
from pathlib import Path

from . import ctlog
from .config import Config, Consent, host_excluded, host_in_scope, under_domain
from .net import RCODE_NOERROR, RCODE_NXDOMAIN, dns, dns_rcode

ROOT = Path(__file__).resolve().parent.parent
COMMON = ("www", "mail", "webmail", "smtp", "imap", "vpn", "remote", "portal", "admin",
          "cloud", "owa", "autodiscover", "ftp", "git", "dev", "test", "staging", "shop")


def _subfinder_bin() -> str | None:
    local = ROOT / ".tools" / "subfinder" / "subfinder"
    return str(local) if local.exists() else shutil.which("subfinder")


def from_crtsh(domain: str, ua: str, timeout: float = 45) -> tuple[set[str], dict]:
    """CT-log names below `domain` plus a coverage row (see ctlog.query)."""
    return ctlog.query(domain, ua, timeout=timeout)


# subfinder (Go, projectdiscovery) exits 0 on a completed enumeration and 1 via gologger.Fatal on any
# error (config/provider failure), 2 on a flag parse error. Per-source API failures are logged and still exit 0.
# Only 0 is accepted; other codes -> "tool_error" and the (possibly partial) name list is dropped.
SUBFINDER_ACCEPTED_EXIT = (0,)


def from_subfinder(domain: str) -> tuple[set[str], str | None, dict]:
    """Returns (names, version, status). status follows the Tier 1 coverage shape (render._coverage)."""
    status = {"target": domain, "tool": "subfinder"}
    exe = _subfinder_bin()
    if not exe:
        return set(), None, {**status, "error": "not_installed"}
    try:
        p = subprocess.run([exe, "-d", domain, "-silent", "-all", "-timeout", "20", "-max-time", "3"],
                           capture_output=True, text=True, timeout=240)
    except subprocess.TimeoutExpired:
        return set(), None, {**status, "error": "timeout"}
    except OSError:
        return set(), None, {**status, "error": "tool_failed"}
    if p.returncode not in SUBFINDER_ACCEPTED_EXIT:
        return set(), None, {**status, "error": "tool_error", "exit_code": p.returncode}
    names = {ln.strip().lower() for ln in p.stdout.splitlines() if ln.strip()}
    return names, subfinder_version(exe), {**status, "findings": 0, "names": len(names)}


def subfinder_version(exe: str) -> str | None:
    """`subfinder -version` (same exit policy: a non-zero exit yields no version claim)."""
    try:
        ver = subprocess.run([exe, "-version"], capture_output=True, text=True, timeout=20)
    except (subprocess.TimeoutExpired, OSError):
        return None
    if ver.returncode not in SUBFINDER_ACCEPTED_EXIT:
        return None
    m = re.search(r"Current Version:\s*v?([0-9][0-9.]*)", ver.stderr + ver.stdout)
    return m.group(1) if m else None


def discover(cfg: Config, consent: Consent, crtsh=None, subfinder=None, resolve=None, rcode=None) -> dict:
    """Passive discovery. `crtsh`, `subfinder`, `resolve`, `rcode` are injectable for tests.

    Every name is either scanned later (`hosts`) or listed in `not_scanned` with a
    reason – nothing found is silently dropped:
      not_allowlisted  below the domain but excluded by the allowlist entry (exclude_hosts)
      host_cap         over the `max_hosts` limit
      dns_error        no A/AAAA/CNAME came back and the resolver could not confirm that
                       the name really has none (lookup failed, SERVFAIL, …)
    Names with a confirmed empty answer (NXDOMAIN, or NOERROR without data) are stale
    (common in CT logs) and only counted.
    """
    d = consent.domain
    ua = cfg.user_agent
    resolve = resolve or (lambda name, rtype: dns(name, rtype, ua))
    rcode = rcode or (lambda name: dns_rcode(name, ua))
    candidates = {d} | {f"{c}.{d}" for c in COMMON}
    crt, crt_status = (crtsh or (lambda dom: from_crtsh(dom, ua, float(cfg.rate.get("crtsh_timeout", 45)))))(d)
    sf, sf_ver, sf_status = (subfinder or from_subfinder)(d)
    candidates |= crt | sf
    # minimise: keep only syntactically plain hostnames below the consented domain
    candidates = {h for h in candidates if "@" not in h and " " not in h and under_domain(consent, h)}

    def source(h):
        return "ct" if h in crt else ("subfinder" if h in sf else "dns")

    not_scanned = [{"host": h, "source": source(h), "reason": "not_allowlisted"}
                   for h in sorted(candidates) if host_excluded(consent, h)]
    candidates = {h for h in candidates if host_in_scope(consent, h)}

    hosts, cname_only, stale = [], [], 0
    for h in sorted(candidates, key=lambda x: (x != d, x.count("."), x)):
        a = resolve(h, "A")
        aaaa = resolve(h, "AAAA")
        if not a and not aaaa:
            cname = resolve(h, "CNAME")
            if cname:  # name exists but points nowhere usable: dangling-CNAME candidate
                cname_only.append({"host": h, "cname": cname})
                continue
            # an empty list is also what a failed lookup looks like: only a real NXDOMAIN /
            # NOERROR answer *without* A/AAAA/CNAME records makes the name stale. dns_rcode()
            # gives None when the follow-up query does find records (the earlier lookups failed
            # intermittently) – the name is live, so it is listed as dns_error, never stale.
            if rcode(h) in (RCODE_NOERROR, RCODE_NXDOMAIN):
                stale += h in crt
            else:
                not_scanned.append({"host": h, "source": source(h), "reason": "dns_error"})
            continue
        hosts.append({"host": h, "a": a, "aaaa": aaaa, "cname": resolve(h, "CNAME"), "source": source(h)})
    for net_ in consent.ip_ranges:  # explicitly consented extra ranges (small only)
        n = ipaddress.ip_network(net_, strict=False)
        if n.num_addresses <= 16:
            for ip in n.hosts() if n.num_addresses > 1 else [n.network_address]:
                hosts.append({"host": str(ip), "a": [str(ip)], "aaaa": [], "cname": [], "source": "consent"})

    max_hosts = int(cfg.rate["max_hosts"])
    not_scanned += [{"host": h["host"], "source": h["source"], "reason": "host_cap"} for h in hosts[max_hosts:]]
    if "error" not in crt_status:
        crt_status["stale"] = stale
    return {
        "domain": d,
        "dns": {"mx": resolve(d, "MX"), "txt": resolve(d, "TXT"), "caa": resolve(d, "CAA"),
                "dmarc": resolve(f"_dmarc.{d}", "TXT")},
        "hosts": hosts[:max_hosts],
        "cname_only": cname_only,
        "hosts_truncated": max(0, len(hosts) - max_hosts),
        "not_scanned": not_scanned,
        "sources": {"crt.sh": len(crt), "subfinder": len(sf), "subfinder_version": sf_ver,
                    "subfinder_status": sf_status},
        "coverage": {"crt.sh": [crt_status]},
    }
