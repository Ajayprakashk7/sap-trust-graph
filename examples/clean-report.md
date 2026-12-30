# sap-trust-graph evidence report

**Verdict: CONTAINED**

Generated 2026-12-30T05:34:38.763Z · reference date 2026-12-30 · tool v1.0.0

Offline defensive analysis of exports only. This tool never connects to, probes, or exploits any SAP system.

## Summary

| Metric | Value |
|---|---|
| Systems | 3 |
| Graph nodes / edges | 16 / 17 |
| Active findings | 0 (critical 0, high 0, medium 0, low 0, unknown 0) |
| Accepted (baseline, unexpired) | 0 |
| Dangerous paths to PRD | 0 |

## Systems

| SID | Client | Env | Host |
|---|---|---|---|
| D01 | 100 | DEV | dev01.example.invalid |
| Q01 | 100 | QAS | qas01.example.invalid |
| P01 | 100 | PRD | prd01.example.invalid |

## Shortest dangerous paths to PRD

- None found from the supplied exports.

## Findings

No active findings from the supplied exports.

## Input evidence (SHA-256)

| File | Bytes | Rows | SHA-256 |
|---|---|---|---|
| agr_users.csv | 56 | 2 | `fa6b14c21c789e8eeb9d67bf55f3f029808b7c7b67b36bbacbeec90cbad845ca` |
| agr1251.csv | 135 | 3 | `faf5b90095a117b30a83f433c079d4e961cbe8775d671518c946c4d53e966f2c` |
| gateway.csv | 184 | 2 | `0270d77e7b3efc5e623a5ffb53198c1607e1d28be889ca377f02585944d88c37` |
| icf.csv | 112 | 2 | `350ab9a7744d8a7ae41cf512b83c1a8c17e63ecb00f7a459323f40b06d2c5ae3` |
| rfcdes.csv | 197 | 3 | `31ee014b8a2efb3895b8e19c811b1e28faf3ec70141fdc0b1305318ab4c820f0` |
| systems.csv | 122 | 3 | `22df0129a0744007a21888df6724bfaf747d6c2d1ad6ff1ecf5f96c0a8a30f7f` |
| trust.csv | 52 | 1 | `7a2731f0d6b793c3c1cda0531cd913861d29cbde1b36aa5cca08ce36a75d80d0` |
| usr02.csv | 100 | 2 | `7118806d00128d09d94f36e73e03c40724e8b36dde344ac82bc43ea0029865a3` |

Verdicts: EXPOSED = critical finding present · CAUTION = non-critical findings · CONTAINED = no findings and complete inputs · INCOMPLETE = missing input, never SAFE.
