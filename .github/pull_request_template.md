## What and why

<!-- One or two sentences. Link the issue if there is one. -->

## Checklist

- [ ] `make test` and `make lint` pass (and `mypy nightwatch/` for changed modules)
- [ ] No new runtime dependency: `dependencies = []` in `pyproject.toml` is still empty
- [ ] Every new or changed finding has English **and** German text
- [ ] Every new external-tool wrapper has an explicit exit-code policy and a fake-binary test (see `docs/tool-roadmap.md`, exit-code audit)
- [ ] Failures read as "not fully checked", never as clean
- [ ] No packet before the allowlist check; new requests appear in `--dry-run` and `requests_log`
- [ ] New check: `nightwatch/checks/<id>.py` + `standards.json` entry + tests + `docs/checks/<id>.md`
- [ ] `CHANGELOG.md` updated under `[Unreleased]` for user-visible changes
- [ ] No client data, secrets or internal tracker links in the diff
