"""Configuration loading and the allowlist gate.

The allowlist gate is a hard precondition: every stage that touches the
network calls `require_allowed()` before doing anything, and every single
host that is actively contacted is checked with `host_in_scope()`.
"""
from __future__ import annotations

import ipaddress
import os
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

DEFAULT_CONFIG = Path(__file__).resolve().parent.parent / "config" / "nightwatch.toml"

_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
_REQUIRED_CONSENT = ("granted_by", "granted_on", "contact", "reference")


class NotAllowed(Exception):
    """Raised when a target is not covered by a consent entry."""


@dataclass
class Consent:
    domain: str
    granted_by: str
    granted_on: str
    contact: str
    reference: str
    ip_ranges: list[str] = field(default_factory=list)
    checks: list[str] = field(default_factory=list)
    # subdomains the owner did NOT consent to (e.g. a shop run by a SaaS provider).
    # Exact names, or "*.sub.example.de" for everything below sub.example.de.
    exclude_hosts: list[str] = field(default_factory=list)

    def networks(self):
        return [ipaddress.ip_network(r, strict=False) for r in self.ip_ranges]


@dataclass
class Config:
    path: Path
    allowlist: dict[str, Consent]
    scanner: dict
    rate: dict
    report: dict
    whitelabel: dict
    llm: dict
    paths: dict

    @property
    def user_agent(self) -> str:
        return self.scanner["user_agent"]


def normalize_domain(domain: str) -> str:
    d = (domain or "").strip().lower().rstrip(".")
    if d.startswith(("http://", "https://")) or "/" in d or ":" in d:
        raise NotAllowed(f"Invalid domain input (domain name only, no URL): {domain!r}")
    if not _DOMAIN_RE.match(d):
        raise NotAllowed(f"Invalid domain name: {domain!r}")
    return d


def config_path(path: str | os.PathLike | None = None) -> Path:
    """Which config file to load.

    Order: explicit `--config`, `$NIGHTWATCH_CONFIG`, `./config/local.toml`, `./config/nightwatch.toml`,
    then the file next to a source checkout. An installed package (pip, zipapp, Docker) has no
    bundled config with consent entries, so the working directory is checked first.
    """
    if path or os.environ.get("NIGHTWATCH_CONFIG"):
        return Path(path or os.environ["NIGHTWATCH_CONFIG"])
    for cand in (Path("config/local.toml"), Path("config/nightwatch.toml"), DEFAULT_CONFIG):
        if cand.is_file():
            return cand
    raise FileNotFoundError(
        "no config file found: pass --config, set NIGHTWATCH_CONFIG, or create ./config/local.toml "
        "(template: https://github.com/bboortz/nightwatch/blob/main/config/nightwatch.toml)")


def load_config(path: str | os.PathLike | None = None) -> Config:
    p = config_path(path)
    with open(p, "rb") as fh:
        raw = tomllib.load(fh)

    scanner = raw.get("scanner", {})
    ua = scanner.get("user_agent", "")
    contact = scanner.get("contact", "")
    if not contact or "@" not in contact:
        raise ValueError("config: [scanner].contact must be a contact e-mail address")
    if not ua or contact not in ua:
        raise ValueError("config: [scanner].user_agent must name the scanner and include the contact address")

    allow: dict[str, Consent] = {}
    for entry in raw.get("allowlist", []):
        missing = [k for k in ("domain", *_REQUIRED_CONSENT) if not str(entry.get(k, "")).strip()]
        if missing:
            raise ValueError(f"config: allowlist entry {entry.get('domain')!r} lacks {', '.join(missing)}")
        dom = normalize_domain(entry["domain"])
        c = Consent(
            domain=dom,
            granted_by=str(entry["granted_by"]),
            granted_on=str(entry["granted_on"]),
            contact=str(entry["contact"]),
            reference=str(entry["reference"]),
            ip_ranges=list(entry.get("ip_ranges", [])),
            checks=list(entry.get("checks", [])),
            exclude_hosts=[str(h).strip().lower().rstrip(".") for h in entry.get("exclude_hosts", [])],
        )
        c.networks()  # validate ranges early
        allow[dom] = c

    rate = {"requests_per_second": 2.0, "max_hosts": 25, "http_timeout": 8, **raw.get("rate", {})}
    paths = {"data_dir": "data", "cache_dir": "cache", **raw.get("paths", {})}
    base = p.resolve().parent.parent
    for k, v in paths.items():
        paths[k] = str((base / v).resolve()) if not os.path.isabs(v) else v
    return Config(
        path=p,
        allowlist=allow,
        scanner=scanner,
        rate=rate,
        report=_report(raw.get("report", {})),
        whitelabel=raw.get("whitelabel", {}),
        llm={"enabled": False, **raw.get("llm", {})},
        paths=paths,
    )


def _report(r: dict) -> dict:
    """Report settings. Default: English first, every report also in German.

    `languages` lists all output languages (first = default); a lone legacy
    `language` key still works and means "only this language".
    """
    out = dict(r)
    langs = out.get("languages")
    if not langs:
        langs = [out["language"]] if out.get("language") else ["en", "de"]
    if isinstance(langs, str):
        langs = [langs]
    out["languages"] = list(dict.fromkeys(langs))
    out["language"] = out["languages"][0]
    return out


def require_allowed(cfg: Config, domain: str) -> Consent:
    """Return the consent entry for `domain` or raise NotAllowed.

    Only exact matches of a listed registrable domain are accepted as scan
    input. Subdomains are reached via discovery and checked by host_in_scope.
    """
    d = normalize_domain(domain)
    consent = cfg.allowlist.get(d)
    if consent is None:
        raise NotAllowed(
            f"{d} is not in the allowlist ({cfg.path}). Without written consent with a "
            "reference, nothing is scanned."
        )
    return consent


def under_domain(consent: Consent, host: str) -> bool:
    """True if `host` is the consented (registrable) domain or a name below it."""
    h = (host or "").strip().lower().rstrip(".")
    return h == consent.domain or h.endswith("." + consent.domain)


def host_excluded(consent: Consent, host: str) -> bool:
    """True if the allowlist entry explicitly excludes `host` (`exclude_hosts`)."""
    h = (host or "").strip().lower().rstrip(".")
    for x in consent.exclude_hosts:
        if x.startswith("*."):
            if h == x[2:] or h.endswith(x[1:]):
                return True
        elif h == x:
            return True
    return False


def host_in_scope(consent: Consent, host: str) -> bool:
    """True if `host` is the consented domain or a subdomain of it that is not excluded,
    or an IP in a consented range."""
    h = (host or "").strip().lower().rstrip(".")
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        return under_domain(consent, h) and not host_excluded(consent, h)
    return any(ip in n for n in consent.networks())


def require_in_scope(consent: Consent, host: str, ip: str | None = None) -> None:
    """Raise NotAllowed unless `host` (and, if given, `ip`) may be contacted.

    The single gate every active check calls before its first network packet –
    the in-process probes via net.Prober and the external tools (testssl.sh,
    ssh-audit) via Prober.authorize().
    """
    if not host_in_scope(consent, host):
        raise NotAllowed(f"Host outside the consent scope: {host}")
    if not ip_probe_allowed(consent, ip):
        raise NotAllowed(f"Non-public IP is not probed: {host} -> {ip}")


def ip_probe_allowed(consent: Consent, ip: str | None) -> bool:
    """Only public IPs are probed; private/CGNAT/loopback only if explicitly consented.

    Discovery can return LAN or VPN (e.g. Tailscale 100.64/10) addresses; probing
    them would test whatever network the scanner sits in, not the client.
    """
    if not ip:
        return True
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return a.is_global or any(a in n for n in consent.networks())
