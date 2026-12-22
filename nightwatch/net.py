"""Rate-limited, scope-checked network primitives.

Every active probe against a target goes through `Prober`, which
  * refuses hosts outside the consent scope (host_in_scope),
  * enforces a global requests-per-second ceiling,
  * sends the configured scanner user agent with contact address.
Third-party lookups (crt.sh, DNS-over-HTTPS, KEV/EPSS/NVD) use `fetch_public`.
"""
from __future__ import annotations

import http.client
import json
import socket
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

from .config import Config, Consent, require_in_scope
from .redact import redact_headers, redact_url

REQUEST_LOG_MAX = 2000  # entries kept in run["requests_log"]; the count stays exact beyond that


class RateLimiter:
    def __init__(self, per_second: float):
        self.interval = 1.0 / max(per_second, 0.1)
        self._lock = threading.Lock()
        self._next = 0.0

    def wait(self):
        with self._lock:
            now = time.monotonic()
            delay = self._next - now
            self._next = max(now, self._next) + self.interval
        if delay > 0:
            time.sleep(delay)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **kw):
        return None


class Prober:
    def __init__(self, cfg: Config, consent: Consent):
        self.cfg = cfg
        self.consent = consent
        self.ua = cfg.user_agent
        self.limiter = RateLimiter(float(cfg.rate["requests_per_second"]))
        self.http_timeout = float(cfg.rate.get("http_timeout", 8))
        self.port_timeout = float(cfg.rate.get("port_timeout", 2.0))
        self.count = 0
        self.log: list[dict] = []  # run["requests_log"]: what was actually sent (redacted)

    def _gate(self, host: str, ip: str | None = None):
        require_in_scope(self.consent, host, ip)
        self.limiter.wait()
        self.count += 1

    def _record(self, entry: dict, t0: float) -> None:
        entry["ms"] = round((time.monotonic() - t0) * 1000)
        if len(self.log) < REQUEST_LOG_MAX:
            self.log.append(entry)

    def authorize(self, host: str, ip: str | None = None, tool: str = "") -> None:
        """Scope gate + rate limit for an external tool run (testssl.sh, ssh-audit).

        Must be called before the subprocess starts; raises NotAllowed otherwise.
        """
        self._gate(host, ip)
        if len(self.log) < REQUEST_LOG_MAX:
            self.log.append({"method": "TOOL", "url": f"{tool or 'external tool'} {host}", "status": None,
                             "bytes": 0, "ms": 0})

    def tcp_open(self, host: str, port: int, ip: str | None = None) -> bool:
        self._gate(host, ip)
        t0 = time.monotonic()
        try:
            with socket.create_connection((ip or host, port), timeout=self.port_timeout):
                ok = True
        except OSError:
            ok = False
        self._record({"method": "TCP", "url": f"{host}:{port}", "status": "open" if ok else "closed", "bytes": 0}, t0)
        return ok

    def banner(self, host: str, port: int, ip: str | None = None, nbytes: int = 256) -> str:
        """Read what the service volunteers on connect (no payload sent)."""
        self._gate(host, ip)
        t0 = time.monotonic()
        try:
            with socket.create_connection((ip or host, port), timeout=self.port_timeout) as s:
                s.settimeout(self.port_timeout)
                out = s.recv(nbytes).decode("latin-1", "replace").strip()
        except OSError:
            out = ""
        self._record({"method": "BANNER", "url": f"{host}:{port}", "status": "read" if out else "none",
                      "bytes": len(out)}, t0)
        return out

    def http_get(self, url: str, max_bytes: int = 4096, headers: dict[str, str] | None = None) -> dict | None:
        return self._http("GET", url, max_bytes, headers)

    def http_head(self, url: str) -> dict | None:
        """HEAD request (no body); same gate, rate limit and user agent as GET."""
        return self._http("HEAD", url, 0)

    def _http(self, method: str, url: str, max_bytes: int, extra: dict[str, str] | None = None) -> dict | None:
        host = urllib.parse.urlsplit(url).hostname or ""
        self._gate(host)
        t0 = time.monotonic()
        entry: dict = {"method": method, "url": redact_url(url), "status": None, "bytes": 0}
        if extra:
            entry["headers"] = redact_headers(extra)
        r = self._http_send(method, url, max_bytes, extra)
        if r is not None:
            entry["status"], entry["bytes"] = r["status"], len(r["body"])
        self._record(entry, t0)
        return r

    def _http_send(self, method: str, url: str, max_bytes: int, extra: dict[str, str] | None) -> dict | None:
        req = urllib.request.Request(url, method=method,
                                     headers={"User-Agent": self.ua, "Accept": "*/*", **(extra or {})})
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE  # cert validity is a separate check
        opener = urllib.request.build_opener(_NoRedirect, urllib.request.HTTPSHandler(context=ctx))
        try:
            resp = opener.open(req, timeout=self.http_timeout)
        except urllib.error.HTTPError as e:
            resp = e
        except (urllib.error.URLError, OSError, ValueError, http.client.HTTPException):
            return None  # incl. BadStatusLine / IncompleteRead: "no answer", never a crash
        body = b""
        if max_bytes:
            try:
                body = resp.read(max_bytes)
            except Exception:
                body = b""
        try:
            resp.close()
        except Exception:
            pass
        return {"url": url, "status": resp.status if hasattr(resp, "status") else resp.code,
                "headers": {k.lower(): v for k, v in resp.headers.items()},
                # every Set-Cookie line (the dict above keeps only one per name)
                "set_cookies": list(resp.headers.get_all("Set-Cookie") or []), "body": body}

    def tls_cert(self, host: str, port: int = 443, ip: str | None = None) -> dict:
        """Fetch the certificate; report validation errors instead of failing."""
        self._gate(host, ip)
        t0 = time.monotonic()
        out = self._tls_cert(host, port, ip)
        self._record({"method": "TLS", "url": f"{host}:{port}",
                      "status": {True: "valid", False: "invalid"}.get(out.get("valid"), "no handshake"),
                      "bytes": 0}, t0)
        return out

    def _tls_cert(self, host: str, port: int, ip: str | None) -> dict:
        out: dict = {"host": host, "port": port}
        ctx = ssl.create_default_context()
        try:
            with socket.create_connection((ip or host, port), timeout=self.http_timeout) as s:
                with ctx.wrap_socket(s, server_hostname=host) as t:
                    out["cert"] = t.getpeercert()
                    out["version"] = t.version()
                    out["valid"] = True
        except ssl.SSLCertVerificationError as e:
            out["valid"] = False
            out["error"] = e.verify_message or str(e)
        except (OSError, ssl.SSLError) as e:
            out["valid"] = None
            out["error"] = str(e)
        return out


def fetch_public(url: str, ua: str, timeout: float = 30, data: bytes | None = None) -> bytes:
    req = urllib.request.Request(url, data=data, headers={"User-Agent": ua, "Accept": "application/json, */*"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


_DOH = "https://cloudflare-dns.com/dns-query"
_TYPES = {"A": 1, "AAAA": 28, "CNAME": 5, "MX": 15, "TXT": 16, "CAA": 257}


def _doh(name: str, rtype: str, ua: str) -> dict:
    """One DoH query -> the resolver's JSON reply, or {"error": <code>} if no usable reply came back.

    Codes: unreachable (connection/HTTP failure), invalid_response_truncated (the HTTP exchange broke
    off, e.g. IncompleteRead while json.load reads the body – Reviewer iter-2 N4),
    invalid_response_not_json. Never raises for network or protocol trouble.
    """
    q = urllib.parse.urlencode({"name": name, "type": rtype})
    req = urllib.request.Request(f"{_DOH}?{q}", headers={"Accept": "application/dns-json", "User-Agent": ua})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            data = json.load(r)
    except http.client.HTTPException:  # IncompleteRead, RemoteDisconnected, BadStatusLine, …
        return {"error": "invalid_response_truncated"}
    except (urllib.error.URLError, OSError):
        return {"error": "unreachable"}
    except ValueError:  # JSONDecodeError, UnicodeDecodeError
        return {"error": "invalid_response_not_json"}
    return data if isinstance(data, dict) else {"error": "invalid_response_not_json"}


class DnsLookupError(Exception):
    """The DNS lookup itself failed (resolver unreachable, SERVFAIL, bad answer) – not "no records"."""

    def __init__(self, msg: str, code: str = "lookup_failed"):
        super().__init__(msg)
        self.code = code


RCODE_NOERROR, RCODE_NXDOMAIN = 0, 3
_ADDRESS_TYPES = (_TYPES["A"], _TYPES["AAAA"], _TYPES["CNAME"])


def empty_answer_rcode(data: dict | None) -> int | None:
    """DoH reply -> its rcode, but NOERROR/NXDOMAIN only if the answer holds no A/AAAA/CNAME record.

    A NOERROR reply *with* records means the name resolves (Reviewer iter-2 N2): reporting plain
    NOERROR would let a caller read a live name as "no data / stale". Such replies, and failed
    lookups, give None ("cannot confirm the name is empty").
    """
    if not isinstance(data, dict) or "error" in data:
        return None
    status = data.get("Status")
    if any(isinstance(a, dict) and a.get("type") in _ADDRESS_TYPES for a in data.get("Answer") or []):
        return None
    return status


def dns_rcode(name: str, ua: str) -> int | None:
    """rcode of an A query for `name` (0 NOERROR, 3 NXDOMAIN, 2 SERVFAIL, …) when the answer is empty;
    None if the lookup failed or the name does have A/AAAA/CNAME records (see empty_answer_rcode)."""
    return empty_answer_rcode(_doh(name, "A", ua))


def dns_strict(name: str, rtype: str, ua: str) -> list[str]:
    """Like dns(), but raises DnsLookupError when the lookup failed instead of returning [].

    NOERROR (0) and NXDOMAIN (3) are answers; anything else (no response, SERVFAIL, REFUSED) is not.
    """
    data = _doh(name, rtype, ua)
    if not isinstance(data, dict) or "error" in data:
        raise DnsLookupError(f"{rtype} {name}", (data or {}).get("error", "unreachable"))
    if data.get("Status") not in (RCODE_NOERROR, RCODE_NXDOMAIN):
        raise DnsLookupError(f"{rtype} {name}", "servfail" if data.get("Status") == 2 else "bad_rcode")
    want = _TYPES[rtype]
    out = []
    for a in data.get("Answer", []) or []:
        if a.get("type") == want:
            v = a.get("data", "")
            if rtype == "TXT":
                v = "".join(p for p in v.split('"') if p.strip() or p == " ") if v.startswith('"') else v
            out.append(v.rstrip("."))
    return out


def dns(name: str, rtype: str, ua: str) -> list[str]:
    """DNS lookup via DNS-over-HTTPS (no dig on the box); passive for the target.

    Returns [] on lookup failure too – callers that turn an empty answer into a
    finding must use dns_strict() (see checks/dns_hygiene.py).
    """
    try:
        return dns_strict(name, rtype, ua)
    except DnsLookupError:
        return []
