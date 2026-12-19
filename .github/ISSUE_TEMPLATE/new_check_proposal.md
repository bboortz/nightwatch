---
name: New check proposal
about: Propose a new non-intrusive check
labels: new-check
---

**Check id:** <!-- e.g. dane -->

**What it detects.** What real-world problem does it catch for a small business?

**Exact requests.** List every request, lookup or connection it would send per host or domain.

```
GET https://<host>/...
```

**Findings.** One line each: id, severity, title in English and German.

| id | severity | EN | DE |
|---|---|---|---|

**What can go wrong.** False positives, and how a failed lookup is told apart from "not present".

**Standards.** BSI IT-Grundschutz module / ISO 27001 Annex A control / NIST CSF 2.0 subcategory, with a source if known.

**Guardrails**
- [ ] Non-intrusive (no exploitation, login, brute force, fuzzing or load)
- [ ] Stdlib-only, or an optional external tool with a documented exit-code policy
- [ ] Shows up in `--dry-run` and `requests_log`
