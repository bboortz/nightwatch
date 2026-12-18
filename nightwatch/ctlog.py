"""Tier 2 – certificate-transparency subdomain discovery via crt.sh (docs/tool-roadmap.md).

Passive only: one JSON query to crt.sh (a third party). Nothing is sent to the
target. This is a discovery *feed*: the names go into discover.py, where the
allowlist decides which of them are actively scanned.

Data minimisation: CT entries can contain e-mail addresses and names of other
companies that share a certificate. Only syntactically plain host names below
the consented registrable domain are kept; everything else is counted, never
stored.

A slow or failing crt.sh never fails the run: the result carries an `error`
that the report shows as "not run" (same convention as the Tier 1 tools).
"""
from __future__ import annotations

import http.client
import json
import re
import socket
import time
import urllib.error
from typing import Callable

from .net import fetch_public

URL = "https://crt.sh/?q=%25.{domain}&output=json"
_HOST_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


def normalize_names(rows: list, domain: str) -> tuple[set[str], int]:
    """crt.sh rows -> (host names below `domain`, count of dropped names outside it).

    Wildcards are stripped (`*.a.example.de` -> `a.example.de`), names are
    lower-cased and de-duplicated; e-mail addresses and junk are dropped silently.
    """
    keep: set[str] = set()
    other: set[str] = set()
    for r in rows if isinstance(rows, list) else []:
        if not isinstance(r, dict):
            continue
        raw = f"{r.get('name_value', '')}\n{r.get('common_name', '')}"
        for n in raw.splitlines():
            n = n.strip().lower().rstrip(".")
            while n.startswith("*."):
                n = n[2:]
            if not n or "@" in n or not _HOST_RE.match(n):
                continue
            if n == domain or n.endswith("." + domain):
                keep.add(n)
            else:
                other.add(n)
    return keep, len(other)


def query(domain: str, ua: str, timeout: float = 45, retries: int = 1, backoff: float = 3.0,
          fetch: Callable[..., bytes] = fetch_public, sleep: Callable[[float], None] = time.sleep) -> tuple[set[str], dict]:
    """Ask crt.sh for every certificate name below `domain`.

    Returns (names, status). `status` is a coverage row:
      {"target": domain, "tool": "crt.sh", "names": n, "other_domains": m, "findings": 0}
    or, if crt.sh could not be used, {"target": ..., "tool": "crt.sh", "error": <code>, ...}.
    `error` is a stable code (never English text, never an exception class name); the
    report translates it (render.L[lang]["err"]). Codes and their extra keys:
      timeout (timeout_s), http_5xx / http_4xx (http_status), unreachable,
      invalid_response_empty, invalid_response_truncated, invalid_response_not_json,
      invalid_response_not_list
    5xx, 404 and empty 200 answers are retried `retries` times: crt.sh answers "no
    results" with `[]`, so a 404 or an empty body is its overload symptom (seen live
    2026-12-14), not an empty result. Timeouts are not retried.
    """
    status: dict = {"target": domain, "tool": "crt.sh"}
    err: dict = {"error": "unreachable"}
    for attempt in range(retries + 1):
        retry = attempt < retries
        try:
            raw = fetch(URL.format(domain=domain), ua, timeout=timeout)
        except urllib.error.HTTPError as e:
            err = {"error": "http_5xx" if e.code >= 500 else "http_4xx", "http_status": e.code}
            if (e.code >= 500 or e.code == 404) and retry:
                sleep(backoff)
                continue
            return set(), {**status, **err}
        except (TimeoutError, socket.timeout):
            return set(), {**status, "error": "timeout", "timeout_s": timeout}
        except urllib.error.URLError as e:
            if isinstance(e.reason, (TimeoutError, socket.timeout)):
                return set(), {**status, "error": "timeout", "timeout_s": timeout}
            return set(), {**status, "error": "unreachable"}
        except http.client.IncompleteRead:  # body cut off mid-transfer (large/overloaded answer)
            return set(), {**status, "error": "invalid_response_truncated"}
        except (http.client.HTTPException, OSError):
            return set(), {**status, "error": "unreachable"}
        except Exception:  # any other fetch failure must not take the whole run down
            return set(), {**status, "error": "unreachable"}
        if not (raw or b"").strip():
            err = {"error": "invalid_response_empty"}
            if retry:
                sleep(backoff)
                continue
            return set(), {**status, **err}
        try:
            rows = json.loads(raw)
        except ValueError:
            return set(), {**status, "error": "invalid_response_not_json"}
        if not isinstance(rows, list):
            return set(), {**status, "error": "invalid_response_not_list"}
        names, other = normalize_names(rows, domain)
        return names, {**status, "names": len(names), "other_domains": other, "findings": 0}
    return set(), {**status, **err}
