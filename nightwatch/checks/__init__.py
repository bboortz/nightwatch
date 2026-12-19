"""Tier 1 checks (docs/tool-roadmap.md), called from stage 2 (scan.py).

Each module has a pure `parse_*` / `evaluate_*` function that turns tool output
into `Finding`s (unit-tested with canned output) and a thin `run_*` wrapper that
passes the allowlist/scope gate before any network traffic.

  tls.py          testssl.sh   – protocols, cipher categories, certificate quality
  ssh.py          ssh-audit    – kex / host key / MAC / cipher selection, OpenSSH age
  headers.py      HEAD request – HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy
  dns_hygiene.py  DNS (DoH)    – SPF, DMARC, DKIM (common selectors), dangling CNAMEs
"""
from __future__ import annotations

import os
import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SYSROOT = ROOT / ".tools" / "sysroot"


def tool_env() -> dict:
    """Environment for external scanner subprocesses.

    * BASH_ENV/ENV are dropped so no shell rc file can rewrite PATH inside testssl.sh.
    * If `.tools/sysroot` exists (extracted distro packages on minimal machines,
      see README), its bin/lib dirs are put first.
    """
    env = {k: v for k, v in os.environ.items() if k not in ("BASH_ENV", "ENV")}
    path = env.get("PATH", "/usr/local/bin:/usr/bin:/bin")
    if SYSROOT.exists():
        path = f"{SYSROOT / 'usr' / 'bin'}:{path}"
        libs = [str(p) for p in (SYSROOT / "usr" / "lib").glob("*-linux-gnu")]
        if libs:
            env["LD_LIBRARY_PATH"] = ":".join(libs + [env.get("LD_LIBRARY_PATH", "")]).rstrip(":")
    env["PATH"] = path
    env.setdefault("NO_COLOR", "1")
    return env


def missing_binaries(names: tuple[str, ...], env: dict) -> list[str]:
    return [n for n in names if not shutil.which(n, path=env["PATH"])]
