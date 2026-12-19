"""ssh-audit – SSH configuration audit of each discovered SSH port (Tier 1).

ssh-audit opens a few SSH connections (the key exchange plus host-key and
group-exchange modulus tests) and reads the algorithm lists the server
advertises. It never authenticates. We always pass
`--skip-rate-test`, so the DHEat connection-rate test (many parallel
connections) never runs.

Install: `pip install ssh-audit==3.9.0` (on PATH), or unpack the wheel to
`.tools/ssh-audit/` (README).
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys

from ..model import CONFIRMED, LIKELY, Finding
from . import ROOT, tool_env

PINNED = "3.9.0"
# ssh-audit exit codes (ssh_audit/exitcodes.py, 3.9.0): GOOD=0, CONNECTION_ERROR=1, WARNING=2,
# FAILURE=3, UNKNOWN_ERROR=-1 (seen as 255). 0/2/3 are completed audits whose verdict is in the
# JSON; 1 means the audit did not get through -> "connection_error"; anything else -> "tool_error".
ACCEPTED_EXIT = (0, 2, 3)
CONNECTION_ERROR = 1
ARGS = ("-j", "--skip-rate-test", "-t", "8")
OUTDATED_BELOW = (8, 0)   # OpenSSH < 8.0 (released 2019-04) is treated as outdated
ALG_LABEL = {"kex": "Schlüsseltausch (kex)", "key": "Host-Schlüssel", "mac": "MAC", "enc": "Verschlüsselung"}
ALG_LABEL_EN = {"kex": "key exchange (kex)", "key": "host key", "mac": "MAC", "enc": "cipher"}


def ssh_audit_cmd() -> list[str] | None:
    local = ROOT / ".tools" / "ssh-audit"
    if (local / "ssh_audit").is_dir():
        return [sys.executable, "-m", "ssh_audit"]
    exe = shutil.which("ssh-audit")
    return [exe] if exe else None


def _openssh_version(software: str) -> tuple[int, int] | None:
    m = re.match(r"OpenSSH_(\d+)\.(\d+)", software or "")
    return (int(m.group(1)), int(m.group(2))) if m else None


def parse_ssh_audit(data: dict, host: str, port: int) -> list[Finding]:
    """ssh-audit -j output -> findings."""
    asset = f"{host}:{port}"
    out: list[Finding] = []
    rec = (data.get("recommendations") or {}).get("critical") or {}
    remove = {k: [a["name"] for a in v] for k, v in (rec.get("del") or {}).items() if v}
    change = [f"{a['name']} ({a.get('notes')})" for v in (rec.get("chg") or {}).values() for a in v]
    if remove or change:
        parts = [f"{ALG_LABEL.get(k, k)}: {', '.join(v)}" for k, v in remove.items()]
        parts_en = [f"{ALG_LABEL_EN.get(k, k)}: {', '.join(v)}" for k, v in remove.items()]
        ev = "; ".join(parts + ([f"ändern: {', '.join(change)}"] if change else []))
        ev_en = "; ".join(parts_en + ([f"change: {', '.join(change)}"] if change else []))
        weakest = {"ssh-dss", "diffie-hellman-group1-sha1"} & {a for v in remove.values() for a in v}
        out.append(Finding(
            check="ssh.weak_algorithms", area="services", severity="medium", confidence=CONFIRMED,
            title="SSH-Server bietet unsichere Algorithmen an", asset=asset,
            evidence=f"ssh-audit {asset} (kritisch, entfernen): {ev}",
            why=("Veraltete Schlüsseltausch-, Host-Schlüssel- und MAC-Verfahren schwächen die Verschlüsselung "
                 "des Fernzugangs" + (" – darunter seit Jahren gebrochene Verfahren." if weakest else ".")),
            fix_summary="Unsichere Algorithmen in der sshd-Konfiguration abschalten (am besten per Hardening-Leitfaden).",
            fix_steps=["In `/etc/ssh/sshd_config` `KexAlgorithms`, `HostKeyAlgorithms`, `MACs` und `Ciphers` "
                       "auf die von ssh-audit empfohlenen Werte setzen.",
                       "Nicht mehr benötigte Host-Schlüssel (DSA, ggf. ECDSA) entfernen und `HostKey`-Zeilen anpassen.",
                       "`sshd -t` ausführen und sshd neu laden – eine zweite SSH-Sitzung offen halten, um sich nicht auszusperren.",
                       "Bei sehr alten Systemen: Betriebssystem aktualisieren, da alte OpenSSH-Versionen moderne Verfahren nicht kennen."],
            owner_hint="Server-Admin",
            verify=f"`ssh-audit --skip-rate-test -p {port} {host}` zeigt keine `[fail]`-Einträge mehr.",
            i18n={"en": dict(
                title="SSH server offers insecure algorithms",
                evidence=f"ssh-audit {asset} (critical, remove): {ev_en}",
                why=("Outdated key exchange, host key and MAC algorithms weaken the encryption of the remote access"
                     + (" – including algorithms that have been broken for years." if weakest else ".")),
                fix_summary="Turn off insecure algorithms in the sshd configuration (ideally with a hardening guide).",
                fix_steps=["In `/etc/ssh/sshd_config`, set `KexAlgorithms`, `HostKeyAlgorithms`, `MACs` and `Ciphers` "
                           "to the values ssh-audit recommends.",
                           "Remove host keys that are no longer needed (DSA, possibly ECDSA) and adjust the `HostKey` lines.",
                           "Run `sshd -t` and reload sshd – keep a second SSH session open so you don't lock yourself out.",
                           "On very old systems: upgrade the operating system, because old OpenSSH versions don't support modern algorithms."],
                owner_hint="Server admin",
                verify=f"`ssh-audit --skip-rate-test -p {port} {host}` shows no more `[fail]` entries.")}))

    banner = data.get("banner") or {}
    ver = _openssh_version(banner.get("software", ""))
    if ver and ver < OUTDATED_BELOW:
        raw = banner.get("raw", "")
        cves = [c.get("name") for c in data.get("cves") or [] if c.get("name")]
        out.append(Finding(
            check="ssh.outdated", area="services", severity="medium", confidence=LIKELY,
            title=f"Veraltete OpenSSH-Version {ver[0]}.{ver[1]}", asset=asset,
            evidence=f"ssh-audit {asset}: Banner {raw!r}" + (f"; bekannte CVEs laut ssh-audit: {', '.join(cves)}" if cves else ""),
            why="OpenSSH-Versionen vor 8.0 (2019) erhalten upstream keine Sicherheitskorrekturen mehr; "
                "nur Distributions-Backports können Lücken noch schließen.",
            fix_summary="Betriebssystem bzw. OpenSSH auf eine unterstützte Version aktualisieren.",
            fix_steps=["Prüfen, ob die Distribution noch Sicherheitsupdates liefert (Banner-Zusatz, z. B. `Debian-…`).",
                       "Falls nicht: auf eine unterstützte Betriebssystemversion aktualisieren.",
                       "Bis dahin SSH nur über VPN oder feste Absender-IP-Adressen erreichbar machen."],
            owner_hint="Server-Admin",
            verify=f"`nc -w 3 {host} {port} </dev/null` zeigt eine OpenSSH-Version ≥ 8.0 – oder der Port ist von außen geschlossen.",
            cves=cves,
            i18n={"en": dict(
                title=f"Outdated OpenSSH version {ver[0]}.{ver[1]}",
                evidence=f"ssh-audit {asset}: banner {raw!r}" + (f"; known CVEs per ssh-audit: {', '.join(cves)}" if cves else ""),
                why="OpenSSH versions before 8.0 (2019) no longer get upstream security fixes; only distribution backports can still close holes.",
                fix_summary="Upgrade the operating system or OpenSSH to a supported version.",
                fix_steps=["Check whether the distribution still ships security updates (banner suffix, e.g. `Debian-…`).",
                           "If not: upgrade to a supported operating system release.",
                           "Until then, make SSH reachable only via VPN or from fixed source IP addresses."],
                owner_hint="Server admin",
                verify=f"`nc -w 3 {host} {port} </dev/null` shows OpenSSH ≥ 8.0 – or the port is closed from outside.")}))
    return out


def run_ssh_audit(prober, host: str, ip: str, port: int) -> tuple[list[Finding], dict]:
    """Gate, then run ssh-audit. status["error"] is a stable code (render.L[..]["err"])."""
    status = {"target": f"{host}:{port}", "tool": "ssh-audit"}
    cmd = ssh_audit_cmd()
    if not cmd:
        return [], {**status, "error": "not_installed"}
    prober.authorize(host, ip, tool="ssh-audit")  # allowlist + public-IP gate, before the first packet
    env = tool_env()
    if cmd[0] == sys.executable:
        env["PYTHONPATH"] = str(ROOT / ".tools" / "ssh-audit")
    try:
        p = subprocess.run([*cmd, *ARGS, "-p", str(port), ip], capture_output=True, text=True, timeout=90, env=env)
    except subprocess.TimeoutExpired:
        return [], {**status, "error": "timeout"}
    except OSError:
        return [], {**status, "error": "tool_failed"}
    # see ACCEPTED_EXIT: 0/2/3 = audit completed (good/warning/failure in the JSON). Anything else is
    # not a result, even if stdout holds a banner – the algorithm lists may never have been read.
    if p.returncode == CONNECTION_ERROR:
        return [], {**status, "error": "connection_error", "exit_code": p.returncode}
    if p.returncode not in ACCEPTED_EXIT:
        return [], {**status, "error": "tool_error", "exit_code": p.returncode}
    if not p.stdout.strip():
        return [], {**status, "error": "no_output"}
    try:
        data = json.loads(p.stdout)
    except ValueError:
        return [], {**status, "error": "invalid_output"}
    if not isinstance(data, dict) or "banner" not in data:
        return [], {**status, "error": "no_ssh"}
    findings = parse_ssh_audit(data, host, port)
    return findings, {**status, "findings": len(findings)}
