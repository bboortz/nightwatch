"""One command: domain -> JSON findings -> German HTML report.

    python -m nightwatch run example.de            # all five stages
    python -m nightwatch render data/example.de/<ts>.json   # re-render only
    python -m nightwatch delete example.de         # GDPR: delete stored results

The allowlist gate runs first; nothing touches the network before it passes.
"""
from __future__ import annotations

import argparse
import shutil
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .config import NotAllowed, load_config, require_allowed
from .model import load_run, save_run


def _runs_dir(cfg, domain: str) -> Path:
    return Path(cfg.paths["data_dir"]) / domain


def _previous(cfg, domain: str) -> dict | None:
    runs = sorted(_runs_dir(cfg, domain).glob("*.json"))
    return load_run(runs[-1]) if runs else None


def cmd_run(cfg, args) -> int:
    consent = require_allowed(cfg, args.domain)  # hard precondition
    from .discover import discover
    from .enrich import enrich
    from .rank import rank
    from .scan import scan

    t0 = time.monotonic()
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    previous = _previous(cfg, consent.domain)

    print(f"[1/5] discover {consent.domain}", file=sys.stderr)
    disc = discover(cfg, consent)
    print(f"      {len(disc['hosts'])} Hosts", file=sys.stderr)
    print("[2/5] scan", file=sys.stderr)
    sc = scan(cfg, consent, disc)
    run = {
        "version": __version__, "domain": consent.domain, "scan_date": ts,
        "consent_reference": f"{consent.granted_by}, {consent.granted_on}: {consent.reference}",
        "discovery": disc, "services": sc["services"], "findings": sc["findings"],
        "probes": sc["probes"], "skipped_private": sc.get("skipped_private", []),
        "tools": {**sc["tools"], "subfinder": disc["sources"].get("subfinder_version")},
        "inventory": {"hosts": len(disc["hosts"]), "services": len(sc["services"])},
    }
    print("[3/5] enrich", file=sys.stderr)
    if not args.no_enrich:
        run = enrich(cfg, run)
    print("[4/5] rank", file=sys.stderr)
    run = rank(run, previous)
    run["duration_s"] = round(time.monotonic() - t0, 1)

    out_json = _runs_dir(cfg, consent.domain) / f"{ts.replace(':', '')}.json"
    save_run(run, out_json)
    print("[5/5] render", file=sys.stderr)
    html = _render(cfg, run, args.out or (Path(cfg.paths["data_dir"]).parent / "out" / f"{consent.domain}.html"))
    print(f"Findings: {out_json}\nBericht:  {html}\nDauer:    {run['duration_s']} s")
    return 0


def _render(cfg, run, out) -> Path:
    from .render import write_report
    return write_report(cfg, run, out)


def cmd_render(cfg, args) -> int:
    run = load_run(args.run_file)
    if args.previous:
        from .rank import rank
        run = rank(run, load_run(args.previous))
    out = args.out or Path(args.run_file).with_suffix(".html")
    print(_render(cfg, run, out))
    return 0


def cmd_delete(cfg, args) -> int:
    d = _runs_dir(cfg, args.domain.strip().lower())
    if d.exists():
        shutil.rmtree(d)
        print(f"Gelöscht: {d}")
    else:
        print(f"Keine gespeicherten Ergebnisse für {args.domain}")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="nightwatch", description="Exposure Check (Prototyp)")
    ap.add_argument("--config", help="Konfigurationsdatei (Standard: $NIGHTWATCH_CONFIG oder config/nightwatch.toml)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run", help="Domain scannen und Bericht erzeugen")
    r.add_argument("domain")
    r.add_argument("--out", help="Pfad für den HTML-Bericht")
    r.add_argument("--no-enrich", action="store_true", help="NVD/KEV/EPSS überspringen (offline)")
    rr = sub.add_parser("render", help="Bericht aus gespeicherter JSON-Datei neu erzeugen")
    rr.add_argument("run_file")
    rr.add_argument("--previous", help="frühere JSON-Datei zum Vergleich (geschlossene Funde)")
    rr.add_argument("--out")
    d = sub.add_parser("delete", help="gespeicherte Ergebnisse einer Domain löschen (DSGVO)")
    d.add_argument("domain")
    args = ap.parse_args(argv)
    cfg = load_config(args.config)
    try:
        return {"run": cmd_run, "render": cmd_render, "delete": cmd_delete}[args.cmd](cfg, args)
    except NotAllowed as e:
        print(f"ABGELEHNT: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
