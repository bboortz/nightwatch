"""One command: domain -> JSON findings -> HTML report (English + German by default).

    python -m nightwatch run example.de            # all five stages
    python -m nightwatch render data/example.de/<ts>.json   # re-render only
    python -m nightwatch delete example.de         # GDPR: delete stored results
    python -m nightwatch run example.de --sarif out.sarif   # also write SARIF 2.1.0
    python -m nightwatch run example.de --csv out.csv       # also write one CSV row per finding
    python -m nightwatch run example.de --dry-run           # print every request it would send, send nothing

The allowlist gate runs first; nothing touches the network before it passes.
"""
from __future__ import annotations

import argparse
import shutil
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

from . import __version__
from .config import NotAllowed, load_config, require_allowed
from .model import load_run, save_run


def _runs_dir(cfg, domain: str) -> Path:
    return Path(cfg.paths["data_dir"]) / domain


def _previous(cfg, domain: str) -> dict | None:
    """Most recent stored run. File names are UTC timestamps (`2026-12-18T153400Z.json`), so the
    lexicographic order is the chronological one; temp files (`*.json.tmp`) never match the glob."""
    runs = sorted(_runs_dir(cfg, domain).glob("*.json"))
    return load_run(runs[-1]) if runs else None


def cmd_run(cfg, args) -> int:
    consent = require_allowed(cfg, args.domain)  # hard precondition
    if args.dry_run:
        from .dryrun import print_plan
        print_plan(cfg, consent)
        return 0
    from .discover import discover
    from .enrich import enrich
    from .rank import rank
    from .scan import scan

    t0 = time.monotonic()
    ts = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    previous = _previous(cfg, consent.domain)

    print(f"[1/5] discover {consent.domain}", file=sys.stderr)
    disc = discover(cfg, consent)
    print(f"      {len(disc['hosts'])} hosts", file=sys.stderr)
    print("[2/5] scan", file=sys.stderr)
    sc = scan(cfg, consent, disc)
    run = {
        "version": __version__, "domain": consent.domain, "scan_date": ts,
        "consent_reference": f"{consent.granted_by}, {consent.granted_on}: {consent.reference}",
        "discovery": disc, "services": sc["services"], "findings": sc["findings"],
        "probes": sc["probes"], "skipped_private": sc.get("skipped_private", []),
        "coverage": {**disc.get("coverage", {}), **sc.get("coverage", {})},
        "not_scanned": disc.get("not_scanned", []),
        "tools": {**sc["tools"], "subfinder": disc["sources"].get("subfinder_version")},
        "inventory": {"hosts": len(disc["hosts"]), "services": len(sc["services"])},
        "requests_log": sc.get("requests_log", []),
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
    reports = _render(cfg, run, args.out or (Path(cfg.paths["data_dir"]).parent / "out" / f"{consent.domain}.html"))
    print(f"Findings: {out_json}")
    for r in reports:
        print(f"Report:   {r}")
    if args.sarif:
        print(f"SARIF:    {_sarif(cfg, run, args)}")
    if args.csv:
        print(f"CSV:      {_csv(run, args.csv)}")
    print(f"Duration: {run['duration_s']} s")
    return 0


def _render(cfg, run, out) -> list[Path]:
    from .render import write_reports
    return write_reports(cfg, run, out)


def _sarif(cfg, run, args) -> Path:
    from .sarif import default_anchor, write_sarif
    return write_sarif(run, args.sarif, args.sarif_anchor or default_anchor(cfg.path))


def _csv(run, path) -> Path:
    from .csvout import write_csv
    return write_csv(run, path)


def cmd_render(cfg, args) -> int:
    run = load_run(args.run_file)
    if args.previous:
        from .rank import rank
        run = rank(run, load_run(args.previous))
    out = args.out or Path(args.run_file).with_suffix(".html")
    for r in _render(cfg, run, out):
        print(r)
    if args.sarif:
        print(_sarif(cfg, run, args))
    if args.csv:
        print(_csv(run, args.csv))
    return 0


def cmd_delete(cfg, args) -> int:
    d = _runs_dir(cfg, args.domain.strip().lower())
    if d.resolve().parent != Path(cfg.paths["data_dir"]).resolve():
        print(f"REFUSED: {args.domain!r} is not a domain under {cfg.paths['data_dir']}", file=sys.stderr)
        return 2
    if d.exists():
        shutil.rmtree(d)
        print(f"Deleted: {d}")
    else:
        print(f"No stored results for {args.domain}")
    return 0


def _sarif_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--sarif", metavar="FILE", help="also write the findings as SARIF 2.1.0 (GitHub code scanning)")
    p.add_argument("--sarif-anchor", metavar="PATH",
                   help="repository file the SARIF alerts point at (default: the config file in use)")
    p.add_argument("--csv", metavar="FILE", help="also write one CSV row per finding")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        prog="nightwatch",
        description="Non-intrusive, allowlist-only exposure check: one domain in, a prioritized EN/DE report out.")
    ap.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    ap.add_argument("--config", help="config file (default: $NIGHTWATCH_CONFIG, else ./config/local.toml, "
                                     "else ./config/nightwatch.toml)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run", help="scan a domain and build the reports")
    r.add_argument("domain")
    r.add_argument("--out", help="report path; a language suffix is added (x.html -> x.en.html, x.de.html)")
    r.add_argument("--no-enrich", action="store_true", help="skip NVD/KEV/EPSS (offline)")
    r.add_argument("--dry-run", action="store_true",
                   help="print every request the run would send (method, URL, headers) and exit; no network traffic")
    _sarif_args(r)
    rr = sub.add_parser("render", help="rebuild the reports from a saved JSON file")
    rr.add_argument("run_file")
    rr.add_argument("--previous", help="earlier JSON file to compare against (closed findings)")
    rr.add_argument("--out")
    _sarif_args(rr)
    d = sub.add_parser("delete", help="delete stored results for a domain (GDPR)")
    d.add_argument("domain")
    args = ap.parse_args(argv)
    try:
        cfg = load_config(args.config)
    except (FileNotFoundError, ValueError) as e:
        print(f"CONFIG ERROR: {e}", file=sys.stderr)
        return 2
    try:
        return {"run": cmd_run, "render": cmd_render, "delete": cmd_delete}[args.cmd](cfg, args)
    except NotAllowed as e:
        print(f"REFUSED: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
