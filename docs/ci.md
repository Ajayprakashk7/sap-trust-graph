# CI, baselines and diffs

Exit codes: `0` CONTAINED · `1` CAUTION · `2` EXPOSED / INCOMPLETE / error.
`--fail-on never|caution|exposed|incomplete` moves the threshold
(`INCOMPLETE` fails closed under every setting except `never`).

```yaml
- name: Trust-graph gate
  run: node dist/cli.js analyze exports/ --out reports --anonymise --baseline baseline.json
- name: No new trust edges vs last snapshot
  run: node dist/cli.js diff snapshots/last.json reports/sap-trust-graph-report.json --fail-on-new
```

## Accepted-risk baseline

```json
{ "accepted": [
  { "ruleId": "TG010", "subject": "D01:/sap/bc/gui",
    "reason": "DEV-only, network-isolated, SEC-123",
    "acceptedBy": "security-lead", "expires": "2027-03-31" }
] }
```

Match by `fingerprint` (preferred) or `subject`. Unexpired entries suppress
the finding (listed under Accepted risk); **expired entries re-fire** with a
note. `TG000` can never be accepted. `--write-baseline FILE` drafts entries
from current findings for human review — it never auto-accepts.

## Config

`--config config.json`: `dormantDays` (1–3650), `referenceDate` (YYYY-MM-DD,
for reproducible dormancy/expiry), `failOn`, `anonymise`, `salt`,
`excludeRules` (TG000 excluded from exclusion). Unknown keys and invalid
values are hard errors. Validate with `node dist/cli.js validate-config`.
