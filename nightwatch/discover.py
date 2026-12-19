"""Stage 1 – asset discovery (passive only).

Sources: certificate transparency (crt.sh), subfinder in passive mode (if
installed), and DNS lookups via DNS-over-HTTPS. Nothing here sends traffic
to the target's own servers.

Data minimisation: CT entries can contain e-mail addresses; anything that is
not a hostname inside the consented domain is dropped and never stored.
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

from .config import Config, Consent, host_in_scope
from .net import dns, fetch_public

ROOT = Path(__file__).resolve().parent.parent
COMMON = ("www", "mail", "webmail", "smtp", "imap", "vpn", "remote", "portal", "admin",
          "cloud", "owa", "autodiscover", "ftp", "git", "dev", "test", "staging", "shop")


def _subfinder_bin() -> str | None:
    local = ROOT / ".tools" / "subfinder" / "subfinder"
    return str(local) if local.exists() else shutil.which("subfinder")


def from_crtsh(domain: str, ua: str) -> set[str]:
    try:
        raw = fetch_public(f"https://crt.sh/?q=%25.{domain}&output=json", ua, timeout=60)
        rows = json.loads(raw)
    except Exception:
        return set()
    names = set()
    for r in rows:
        for n in str(r.get("name_value", "")).splitlines():
            names.add(n.strip().lower().lstrip("*."))
    return names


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
    names = {l.strip().lower() for l in p.stdout.splitlines() if l.strip()}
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


def discover(cfg: Config, consent: Consent) -> dict:
    d = consent.domain
    ua = cfg.user_agent
    candidates = {d} | {f"{c}.{d}" for c in COMMON}
    crt = from_crtsh(d, ua)
    sf, sf_ver, sf_status = from_subfinder(d)
    candidates |= crt | sf
    # minimise: keep only syntactically plain hostnames inside scope
    candidates = {h for h in candidates if "@" not in h and " " not in h and host_in_scope(consent, h)}

    hosts, cname_only = [], []
    for h in sorted(candidates, key=lambda x: (x != d, x.count("."), x)):
        a = dns(h, "A", ua)
        aaaa = dns(h, "AAAA", ua)
        if not a and not aaaa:
            cname = dns(h, "CNAME", ua)
            if cname:  # name exists but points nowhere usable: dangling-CNAME candidate
                cname_only.append({"host": h, "cname": cname})
            continue
        hosts.append({"host": h, "a": a, "aaaa": aaaa, "cname": dns(h, "CNAME", ua),
                      "source": "ct" if h in crt else ("subfinder" if h in sf else "dns")})
    for net_ in consent.ip_ranges:  # explicitly consented extra ranges (small only)
        import ipaddress
        n = ipaddress.ip_network(net_, strict=False)
        if n.num_addresses <= 16:
            for ip in n.hosts() if n.num_addresses > 1 else [n.network_address]:
                hosts.append({"host": str(ip), "a": [str(ip)], "aaaa": [], "cname": [], "source": "consent"})

    max_hosts = int(cfg.rate["max_hosts"])
    return {
        "domain": d,
        "dns": {"mx": dns(d, "MX", ua), "txt": dns(d, "TXT", ua), "caa": dns(d, "CAA", ua),
                "dmarc": dns(f"_dmarc.{d}", "TXT", ua)},
        "hosts": hosts[:max_hosts],
        "cname_only": cname_only,
        "hosts_truncated": max(0, len(hosts) - max_hosts),
        "sources": {"crt.sh": len(crt), "subfinder": len(sf), "subfinder_version": sf_ver,
                    "subfinder_status": sf_status},
    }
