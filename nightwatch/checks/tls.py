"""testssl.sh – TLS audit of each discovered HTTPS endpoint (Tier 1).

Non-intrusive mode only: `-p` (protocols), `-s` (cipher categories), `-S`
(server defaults / certificate). No `-U` vulnerability probes, no `-e`
per-cipher enumeration, no client simulation. HSTS is reported by the header
probe (headers.py); certificate validity and expiry by the in-process
handshake (scan.scan_tls), so neither appears twice.

testssl.sh is not vendored: README pins the upstream release and where to put
it (`.tools/testssl/`), otherwise `testssl.sh` on PATH is used.
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

from ..model import CONFIRMED, Finding
from . import ROOT, missing_binaries, tool_env

PINNED = "3.2.5"
ARGS = ("--quiet", "--warnings", "off", "-p", "-s", "-S", "--connect-timeout", "5", "--openssl-timeout", "5")
NEEDS = ("bash", "openssl", "hexdump", "ps", "dd", "awk", "sed")
DNS_CLI = ("dig", "host", "drill", "nslookup")

OLD_PROTOCOLS = {"SSLv2": ("SSLv2", "high"), "SSLv3": ("SSLv3", "high"),
                 "TLS1": ("TLS 1.0", "medium"), "TLS1_1": ("TLS 1.1", "medium")}
WEAK_CIPHERS = {  # testssl -s category -> (label, severity)
    "cipherlist_NULL": ("NULL (no encryption)", "high"),
    "cipherlist_aNULL": ("anonymous (aNULL, no authentication)", "high"),
    "cipherlist_EXPORT": ("EXPORT", "high"),
    "cipherlist_LOW": ("LOW (64-bit/DES)", "high"),
    "cipherlist_3DES_IDEA": ("3DES/IDEA", "medium"),
    "cipherlist_OBSOLETED": ("obsolete CBC ciphers", "low"),
}
# certificate rows owned by the in-process handshake check (validity, expiry)
CERT_OWNED_ELSEWHERE = {"cert_chain_of_trust", "cert_trust", "cert_trust_wildcard", "cert_expirationStatus",
                        "cert_notAfter", "cert_notBefore"}
BAD = {"MEDIUM": "medium", "HIGH": "high", "CRITICAL": "high"}
SEV_ORDER = {"low": 1, "medium": 2, "high": 3}
PROTOCOLS = ("SSLv2", "SSLv3", "TLS1", "TLS1_1", "TLS1_2", "TLS1_3")
# Expected id set per requested section (testssl.sh 3.2.5 JSON). testssl emits every one of these
# for a TLS endpoint, whatever the verdict; a section only counts as "complete" if all are present.
# Ids with a " <cert#n>" / " <#n>" suffix (multiple certificates) are matched on the part before the space.
EXPECTED_IDS = {
    "protocols": PROTOCOLS,                                                       # -p
    "ciphers": (*WEAK_CIPHERS, "cipherlist_STRONG_NOFS", "cipherlist_STRONG_FS"),  # -s
    "server_defaults": ("cert_signatureAlgorithm", "cert_keySize", "cert_commonName",  # -S
                        "cert_subjectAltName", "cert_chain_of_trust", "cert_expirationStatus",
                        "cert_notAfter", "OCSP_stapling", "certificate_transparency"),
}
# testssl.sh exit status (doc/testssl.1.md "EXIT STATUS"): 0 = no errors/ambiguous results,
# 1 = exactly one ambiguous result or error, 1+n = n more, 242-255 = testssl's own errors
# (ERR_CONNECT=246, ERR_CLUELESS=245, ...). 0 is clean; 1 is accepted only if every section
# is complete (the one ambiguity did not cost a section); anything else is "tool_error".
ACCEPTED_EXIT = (0, 1)


def testssl_bin() -> str | None:
    local = ROOT / ".tools" / "testssl" / "testssl.sh"
    return str(local) if local.exists() else shutil.which("testssl.sh")


def _offered(row: dict) -> bool:
    f = str(row.get("finding", "")).lower()
    return f.startswith("offered") and not f.startswith("not offered")


def _worst(sevs) -> str:
    return max(sevs, key=lambda s: SEV_ORDER.get(s, 0))


def _not_offered(row: dict) -> bool:
    return str(row.get("finding", "")).lower().startswith("not offered")


def _by_id(rows) -> dict:
    return {str(r.get("id", "")).split(" ")[0]: r for r in rows if isinstance(r, dict)}


INCONCLUSIVE_TEXT = ("inconclusive", "server_error", "not supported by local openssl", "local problem")


def _inconclusive(row: dict) -> bool:
    """A present row without a verdict: testssl's WARN rows ("SERVER_ERROR, test inconclusive",
    "Cipher … not supported by local OpenSSL") say the check could not decide, not "not offered"."""
    f = str(row.get("finding", "")).lower()
    return row.get("severity") == "WARN" or any(s in f for s in INCONCLUSIVE_TEXT)


def section_states(rows) -> dict[str, str]:
    """Per requested section: "complete" (every expected id, each with a verdict), "inconclusive"
    (every id present, but at least one row without a verdict), "incomplete" (some ids) or "missing" (none).

    The verdict check runs on every row whose base id is expected, not only the last row per id:
    testssl suffixes per-certificate ids with " <hostCert#n>", so a dual-certificate (RSA+ECDSA)
    host has several rows per id, and an inconclusive row on certificate #1 must not be hidden."""
    by_id = _by_id(rows) if isinstance(rows, list) else {}
    dict_rows = [r for r in rows if isinstance(r, dict)] if isinstance(rows, list) else []
    out = {}
    for name, ids in EXPECTED_IDS.items():
        n = sum(i in by_id for i in ids)
        if n == len(ids):
            wanted = set(ids)
            section_rows = [r for r in dict_rows if str(r.get("id", "")).split(" ")[0] in wanted]
            out[name] = "inconclusive" if any(_inconclusive(r) for r in section_rows) else "complete"
        else:
            out[name] = "incomplete" if n else "missing"
    return out


def parse_testssl(rows: list[dict], host: str, port: int) -> tuple[list[Finding], str | None]:
    """testssl.sh JSON rows -> findings. Returns (findings, error code or None).

    Error codes (rendered per language in render.L[..]["err"]):
      tool_fatal          testssl.sh reported a FATAL row (raw text is not put into the report)
      no_tls              the port demonstrably does not speak TLS
      incomplete_output   a requested section (-p, -s, -S) has no rows at all
      incomplete_section  a requested section has some but not all of its EXPECTED_IDS
      inconclusive_section every id is present, but at least one row carries no verdict (WARN /
                          "test inconclusive" / "not supported by local OpenSSL")
    A run that stopped partway is never read as "nothing wrong".
    """
    if not isinstance(rows, list):
        return [], "incomplete_output"
    if any(isinstance(r, dict) and r.get("severity") == "FATAL" for r in rows):
        return [], "tool_fatal"
    asset = f"{host}:{port}"
    by_id = _by_id(rows)
    # "No TLS" is a statement about the client's server, so it needs positive evidence:
    # testssl's own optimal_proto message, or all six protocol rows present and "not offered".
    no_tls_msg = "doesn't seem to be a tls/ssl enabled server" in str(by_id.get("optimal_proto", {}).get("finding", "")).lower()
    if no_tls_msg or (all(p in by_id for p in PROTOCOLS) and all(_not_offered(by_id[p]) for p in PROTOCOLS)):
        return [], "no_tls"
    states = section_states(rows)
    if "missing" in states.values():
        return [], "incomplete_output"
    if "incomplete" in states.values():
        return [], "incomplete_section"
    if "inconclusive" in states.values():
        return [], "inconclusive_section"
    out: list[Finding] = []

    old = [(OLD_PROTOCOLS[i]) for i in OLD_PROTOCOLS if i in by_id and _offered(by_id[i])]
    if old:
        names = ", ".join(n for n, _ in old)
        out.append(Finding(
            check="tls.old_protocols", area="certificates", severity=_worst(s for _, s in old), confidence=CONFIRMED,
            title="Veraltete Verschlüsselungsprotokolle aktiv", asset=asset,
            evidence=f"testssl.sh -p {asset}: angeboten: {names}",
            why="Diese Protokollversionen gelten als unsicher und werden von aktuellen Browsern nicht mehr genutzt.",
            fix_summary="Nur noch TLS 1.2 und TLS 1.3 zulassen.",
            fix_steps=[f"In der Webserver-/Load-Balancer-Konfiguration {names} deaktivieren.",
                       "Nur TLS 1.2 und TLS 1.3 erlauben.", "Webserver neu laden."],
            owner_hint="Webhoster", verify=f"`openssl s_client -connect {asset} -servername {host} -tls1_1 </dev/null` schlägt fehl.",
            i18n={"en": dict(
                title="Outdated encryption protocols enabled", evidence=f"testssl.sh -p {asset}: offered: {names}",
                why="These protocol versions are considered insecure and current browsers no longer use them.",
                fix_summary="Allow only TLS 1.2 and TLS 1.3.",
                fix_steps=[f"Disable {names} in the web server / load balancer configuration.",
                           "Allow only TLS 1.2 and TLS 1.3.", "Reload the web server."],
                owner_hint="Web host",
                verify=f"`openssl s_client -connect {asset} -servername {host} -tls1_1 </dev/null` fails.")}))

    weak = [WEAK_CIPHERS[i] for i in WEAK_CIPHERS if i in by_id and _offered(by_id[i])]
    if weak:
        names = ", ".join(n for n, _ in weak)
        out.append(Finding(
            check="tls.weak_ciphers", area="certificates", severity=_worst(s for _, s in weak), confidence=CONFIRMED,
            title="Schwache Verschlüsselungsverfahren (Cipher) werden angeboten", asset=asset,
            evidence=f"testssl.sh -s {asset}: angeboten: {names}",
            why="Mit schwachen Ciphern kann verschlüsselter Verkehr unter Umständen entschlüsselt oder manipuliert werden.",
            fix_summary="Nur moderne AEAD-Cipher mit Forward Secrecy zulassen.",
            fix_steps=[f"In der TLS-Konfiguration die Cipher-Gruppen {names} entfernen.",
                       "Eine aktuelle Vorlage verwenden (z. B. Mozilla SSL Configuration Generator, Profil „intermediate“).",
                       "Webserver neu laden."],
            owner_hint="Webhoster",
            verify=f"`testssl.sh -s {asset}` zeigt bei allen schwachen Gruppen `not offered`.",
            i18n={"en": dict(
                title="Weak encryption ciphers are offered", evidence=f"testssl.sh -s {asset}: offered: {names}",
                why="With weak ciphers, encrypted traffic may be decrypted or tampered with.",
                fix_summary="Allow only modern AEAD ciphers with forward secrecy.",
                fix_steps=[f"Remove the cipher groups {names} from the TLS configuration.",
                           "Use a current template (e.g. Mozilla SSL Configuration Generator, \"intermediate\" profile).",
                           "Reload the web server."],
                owner_hint="Web host",
                verify=f"`testssl.sh -s {asset}` shows `not offered` for every weak group.")}))

    cert = [(i, r) for i, r in by_id.items() if i.startswith("cert_") and i not in CERT_OWNED_ELSEWHERE
            and r.get("severity") in BAD]
    if cert:
        lines = "; ".join(f"{i}: {str(r.get('finding', ''))[:80]}" for i, r in cert)
        out.append(Finding(
            check="tls.cert_quality", area="certificates", severity=_worst(BAD[r["severity"]] for _, r in cert),
            confidence=CONFIRMED, title="TLS-Zertifikat ist schwach oder fehlerhaft ausgestellt", asset=asset,
            evidence=f"testssl.sh -S {asset}: {lines}",
            why="Schwache Schlüssel/Signaturen oder widerrufene Zertifikate untergraben den Schutz der Verbindung.",
            fix_summary="Neues Zertifikat mit aktuellem Schlüssel (RSA ≥ 2048 Bit oder ECDSA) und SHA-256-Signatur ausstellen.",
            fix_steps=["Neuen Schlüssel erzeugen (RSA 2048/3072 Bit oder ECDSA P-256).",
                       "Zertifikat bei der Zertifizierungsstelle neu ausstellen lassen (z. B. Let's Encrypt).",
                       "Neues Zertifikat samt Zwischenzertifikaten einspielen und Webserver neu laden."],
            owner_hint="Webhoster",
            verify=f"`testssl.sh -S {asset}` zeigt bei Schlüssel und Signatur keine MEDIUM/HIGH-Bewertung.",
            i18n={"en": dict(
                title="TLS certificate is weak or misissued", evidence=f"testssl.sh -S {asset}: {lines}",
                why="Weak keys/signatures or revoked certificates undermine the protection of the connection.",
                fix_summary="Issue a new certificate with a current key (RSA ≥ 2048 bit or ECDSA) and a SHA-256 signature.",
                fix_steps=["Generate a new key (RSA 2048/3072 bit or ECDSA P-256).",
                           "Have the certificate re-issued by the certificate authority (e.g. Let's Encrypt).",
                           "Install the new certificate with its intermediates and reload the web server."],
                owner_hint="Web host",
                verify=f"`testssl.sh -S {asset}` shows no MEDIUM/HIGH rating for key and signature.")}))
    return out, None


def run_testssl(prober, cfg, host: str, ip: str, port: int) -> tuple[list[Finding], dict]:
    """Gate, then run testssl.sh against one endpoint. Returns (findings, status).

    status["error"] is a stable code (see parse_testssl and render.L[..]["err"]); free text
    such as missing binary names goes into status["detail"], the exit code into "exit_code",
    and – whenever the run is not a clean pass – the per-section state into "sections".
    Exit codes outside ACCEPTED_EXIT -> "tool_error": no findings are drawn from that run.
    """
    status = {"target": f"{host}:{port}", "tool": "testssl.sh"}
    if not cfg.scanner.get("use_testssl", True):
        return [], {**status, "error": "disabled"}
    exe = testssl_bin()
    if not exe:
        return [], {**status, "error": "not_installed"}
    env = tool_env()
    miss = missing_binaries(NEEDS, env)
    if not any(shutil.which(b, path=env["PATH"]) for b in DNS_CLI):
        miss.append("dig/host/drill")
    if miss:
        return [], {**status, "error": "missing_deps", "detail": ", ".join(miss)}
    prober.authorize(host, ip, tool="testssl.sh")  # allowlist + public-IP gate, before the first packet
    with tempfile.TemporaryDirectory() as d:
        jf = Path(d) / "t.json"
        cmd = ["bash", exe, *ARGS, "--user-agent", cfg.user_agent, "--ip", ip, "--jsonfile", str(jf), f"{host}:{port}"]
        try:
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=300, env=env)
        except subprocess.TimeoutExpired:
            return [], {**status, "error": "timeout"}
        except OSError:
            return [], {**status, "error": "tool_failed"}
        rc = p.returncode
        if rc:
            status["exit_code"] = rc
        try:
            rows = json.loads(jf.read_text()) if jf.exists() else None
        except (OSError, ValueError):
            rows = False
    if rc not in ACCEPTED_EXIT:
        return [], {**status, "error": "tool_error", "sections": section_states(rows)}
    if rows is None:
        return [], {**status, "error": "no_output"}
    if rows is False:
        return [], {**status, "error": "invalid_output"}
    findings, err = parse_testssl(rows, host, port)
    if err:
        st = {**status, "error": err}
        if err in ("incomplete_output", "incomplete_section", "inconclusive_section"):
            st["sections"] = section_states(rows)
        return [], st
    return findings, {**status, "findings": len(findings)}


def testssl_version() -> str | None:
    exe = testssl_bin()
    if not exe:
        return None
    try:
        m = re.search(r'VERSION="([^"]+)"', Path(exe).read_text(errors="replace")[:200000])
        return m.group(1) if m else PINNED
    except OSError:
        return None
