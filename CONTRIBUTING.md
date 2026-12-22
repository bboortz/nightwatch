# Contributing to nightwatch

Thanks for helping. nightwatch is small on purpose. These rules keep it that way and keep it safe to point at other people's domains.

## Set up

```bash
git clone https://github.com/bboortz/nightwatch && cd nightwatch
python3 -m venv .venv && . .venv/bin/activate
pip install -e '.[dev]'          # ruff + mypy; the runtime itself needs nothing
make test                         # python3 -m unittest discover -s tests (no network)
make lint                         # ruff check nightwatch/ tests/
mypy nightwatch/                  # expected to pass for new or changed modules
```

The tests never touch the network. External tools are replaced by fake binaries, and HTTP and DNS by fixtures. If a test needs the network, it is a bug.

To try a real run, add your own domain to `config/local.toml` (git-ignored) with an `[[allowlist]]` entry. Only scan domains you own or have written consent for (see [`SCOPE_TEMPLATE_DE.md`](SCOPE_TEMPLATE_DE.md)).

## Rules for every pull request

1. **Stdlib-only runtime.** `dependencies = []` in `pyproject.toml` stays empty. Dev tools go in the `dev` extra. Optional external scanners are found on `PATH` or in `.tools/` and are never required.
2. **Every finding has English and German text.** That covers the title, fix, verification step and any reason code. The German report must not contain English sentences.
3. **Every wrapper around an external tool has an explicit exit-code policy.** List which exit codes are accepted. Any other code is `tool_error` with the exit code kept, never "0 findings". Add a test that runs a fake binary with a non-success exit code and populated output. See the audit table in [`docs/tool-roadmap.md`](docs/tool-roadmap.md#exit-code-handling--audit).
4. **Failures are visible.** A check that could not run, or only partly ran, shows up as "not fully checked". It never reads as clean.
5. **Non-intrusive only.** No exploitation, logins, brute force, fuzzing or load. Any new request must appear in `--dry-run` and in the `requests_log`.
6. **Allowlist first.** Nothing may send a packet before the scope check.
7. **Banner-based matches are `likely`**, never `confirmed`.
8. **No secrets or client data in the repo.** `data/`, `out/`, `cache/` and `config/local.toml` are git-ignored. Keep it that way.

`ruff` and the test suite must be green; CI checks both on Python 3.11 and 3.12.

## Adding a new check

1. Create `nightwatch/checks/<id>.py`. Use `nightwatch/checks/_common.py` and the rate-limited, scope-checked `net.Prober`. Do not open your own sockets.
2. Add a coverage key so the report can say "checked", "not fully checked" or "turned off".
3. Map each new finding class in `nightwatch/standards.json` (BSI IT-Grundschutz, ISO/IEC 27001:2022 Annex A, NIST CSF 2.0), and give the source in [`docs/standards-mapping.md`](docs/standards-mapping.md).
4. Add tests in `tests/`: one positive case, one negative case, and one case where the lookup or tool fails.
5. Write `docs/checks/<id>.md`, following the pattern of the existing pages: *Tests*, *Does not test*, the exact requests, a findings table and the standards.
6. Update the guardrails paragraph in `README.md` if the request budget per host changes.

Not sure whether a check fits? Open a "new check proposal" issue first.

## Commit and PR conventions

- Use small commits with a short prefix: `feat:`, `fix:`, `docs:`, `chore:`, `test:`.
- One topic per PR. Fill in the PR template checklist.
- Add user-visible changes to `CHANGELOG.md` under `[Unreleased]`.
- Security problems in nightwatch itself go through [`SECURITY.md`](SECURITY.md), not a public issue.

## License

Contributions are accepted under the project license (MIT).
