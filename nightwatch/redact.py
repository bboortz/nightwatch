"""Redaction for the request log and the --dry-run plan ("What was sent?").

The log shows what the scanner sent and received, never secrets that pass by:
  * Authorization / Proxy-Authorization / Cookie header values -> "[redacted]"
  * Set-Cookie values -> `name=<sha256:12 hex>` (the name stays, the value is hashed)
  * query parameters that look like credentials (token, key, sig, session, …) -> "[redacted]"
  * free text: anything after `Authorization:` / `Bearer ` is replaced
"""
from __future__ import annotations

import hashlib
import re
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

REDACTED = "[redacted]"
SECRET_HEADERS = ("authorization", "proxy-authorization", "cookie", "x-api-key", "x-auth-token")
SECRET_PARAMS = re.compile(
    r"(?i)^(?:.*token.*|.*secret.*|.*passw(?:or)?d.*|api[_-]?key|key|auth|sig|signature|session|sessionid|"
    r"sid|jwt|code|credential.*)$")
_AUTH_TEXT = re.compile(r"(?i)\b((?:proxy-)?authorization\s*:\s*)(.+?)(?=\r?\n|$)")
_BEARER = re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]+")
BODY_PREVIEW = 256


def hash_value(v: str) -> str:
    return "sha256:" + hashlib.sha256(v.encode("utf-8", "replace")).hexdigest()[:12]


def redact_set_cookie(header: str) -> str:
    """`sid=abc; Path=/; Secure` -> `sid=sha256:…; Path=/; Secure` (attributes are kept, they are not secret)."""
    first, _, rest = header.partition(";")
    name, eq, value = first.partition("=")
    out = f"{name.strip()}={hash_value(value.strip())}" if eq else hash_value(first.strip())
    return out + (";" + rest if rest else "")


def redact_url(url: str) -> str:
    try:
        u = urlsplit(url)
    except ValueError:
        return url
    if u.username or u.password:
        netloc = f"{REDACTED}@{u.hostname or ''}" + (f":{u.port}" if u.port else "")
    else:
        netloc = u.netloc
    if not u.query:
        return urlunsplit((u.scheme, netloc, u.path, "", u.fragment))
    pairs = parse_qsl(u.query, keep_blank_values=True)
    if not any(SECRET_PARAMS.match(k) for k, _ in pairs):  # leave the query byte-identical
        return urlunsplit((u.scheme, netloc, u.path, u.query, u.fragment))
    q = [(k, REDACTED if SECRET_PARAMS.match(k) else v) for k, v in pairs]
    return urlunsplit((u.scheme, netloc, u.path, urlencode(q, safe="[]"), u.fragment))


def redact_headers(headers: dict[str, str]) -> dict[str, str]:
    out = {}
    for k, v in (headers or {}).items():
        lk = k.lower()
        if lk in SECRET_HEADERS:
            out[k] = REDACTED
        elif lk == "set-cookie":
            out[k] = redact_set_cookie(v)
        else:
            out[k] = redact_text(v)
    return out


def redact_text(s: str) -> str:
    s = _AUTH_TEXT.sub(lambda m: m.group(1) + REDACTED, s or "")
    return _BEARER.sub(lambda m: f"{m.group(1)} {REDACTED}", s)


def preview_body(body: bytes | str | None, limit: int = BODY_PREVIEW) -> str:
    """Body preview for the dry-run plan: at most `limit` bytes, then a truncation marker."""
    if not body:
        return "(none)"
    b = body.encode() if isinstance(body, str) else body
    text = redact_text(b[:limit].decode("utf-8", "replace"))
    return text + (f" … [{len(b) - limit} more bytes truncated]" if len(b) > limit else "")
