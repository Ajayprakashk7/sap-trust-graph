# sap-trust-graph

![sap-trust-graph](assets/readme-banner.png)

[![CI](https://github.com/Ajayprakashk7/sap-trust-graph/actions/workflows/ci.yml/badge.svg)](https://github.com/Ajayprakashk7/sap-trust-graph/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

**Offline defensive SAP trust evidence graph — from exports only. It never
connects to, probes, scans, or exploits any SAP system.**

Most SAP landscapes accumulate trust quietly: a DEV→QAS trusted RFC here, a
stored dialog user in a QAS→PRD destination there, a `TP=*` gateway rule from a
long-closed project, an anonymous ICF service nobody remembers activating.
Individually each looks harmless. Joined up, they are a path from a sandbox —
or the internet — into production. `sap-trust-graph` joins them up: it builds a
directed graph of systems, clients, users, roles, services and external nodes
from standard exports, computes reachability and blast radius, finds the
shortest dangerous paths into PRD, and emits audit-ready evidence
(Markdown/HTML/JSON with SHA-256 input hashes).

> **Missing input is never SAFE.** If any required export is absent the verdict
> is `INCOMPLETE` with a `TG000` UNKNOWN finding — not `CONTAINED`.

## Why not SAPMAP or a commercial scanner?

| | sap-trust-graph | SAPMAP (OWASP) | Commercial SAP security suites |
|---|---|---|---|
| Approach | **Offline, defensive**: evidence graph from exports you already have | Active offensive network discovery/exploitation of SAP services — requires explicit authorisation and a reachable target | Agent/connector-based continuous scanning, broad coverage |
| Network access | **None.** No connection, probe, or exploit, ever | Yes — that is the point of the tool | Usually yes (to each system) |
| Authorisation needed | None beyond holding the exports | Written penetration-test authorisation | Licence + system access |
| Cost | Free, MIT, zero runtime dependencies | Free, offensive tooling | Commercial licence |
| Output | Deterministic verdict + findings with evidence chains, input hashes, diffable snapshots, CI exit codes | Discovered services / exploitation results | Dashboards, ticketing, remediation workflows |
| Best for | BASIS/security teams and auditors who need a defensible answer to "who can reach PRD, and how?" from exports — including air-gapped or change-frozen landscapes | Authorised red-team work | Enterprises wanting continuous monitoring |

These are complements, not substitutes. If you are authorised to test
exploitability live, use the offensive tooling. If you need to prove — from
evidence, reproducibly, in CI — that no trust path into PRD exists (or find the
one that does), that is this tool. It makes no claim to replace a commercial
suite's coverage.

## Quickstart

Node ≥ 20, zero runtime dependencies. Not yet published to npm — clone and run:

```bash
git clone https://github.com/Ajayprakashk7/sap-trust-graph.git
cd sap-trust-graph
npm install
npm test

# Fictional dirty landscape: DEV/QAS/PRD/SBX with critical paths into PRD
node dist/cli.js analyze examples/dirty --from D01        # verdict EXPOSED, exit 2

# Fictional clean landscape
node dist/cli.js analyze examples/clean                   # verdict CONTAINED, exit 0

# Evidence reports (Markdown + HTML + JSON), anonymised for sharing
node dist/cli.js analyze examples/dirty --out reports --anonymise --fail-on never

# Blast radius from a user, snapshot diff, rule catalogue
node dist/cli.js graph examples/dirty --from user:DEV_USER
node dist/cli.js diff examples/clean examples/dirty --fail-on-new
node dist/cli.js rules
```

## Real sample output

From `examples/dirty` (fictional SIDs D01/Q01/P01/S01), `--from D01`:

```text
Verdict: EXPOSED
Active findings | 22 (critical 12, high 9, medium 1, low 0, unknown 0)
Dangerous paths to PRD | 4

Shortest dangerous paths to PRD
- external:INTERNET → system:P01 (1 hop; gateway-register)
- system:Q01 → system:P01 (1 hop; stored-logon-rfc)
- system:S01 → system:P01 (1 hop; stored-logon-rfc)
- system:D01 → system:Q01 → system:P01 (2 hops; stored-logon-rfc, stored-logon-rfc)

Blast radius from system:D01: PRD reachable: YES
```

All 16 rules (TG001–TG016) fire on the dirty fixture; the clean fixture is
`CONTAINED` with zero findings. Generated sample reports:
[examples/sample-report.md](examples/sample-report.md) (anonymised),
[examples/clean-report.md](examples/clean-report.md),
[examples/sample-diff.md](examples/sample-diff.md).

## Input contract

One folder of CSV (`,`/`;`/tab, quoted fields OK) or JSON exports. Headers are
case-insensitive with documented aliases (see [docs/input-contract.md](docs/input-contract.md)).
Templates are in [templates/](templates/).

| File | Columns | Typical source |
|---|---|---|
| `systems.csv` | `sid, client, env (DEV/QAS/PRD/SBX), host` | Landscape inventory |
| `rfcdes.csv` | `source_sid, dest_name, target_sid, target_client, trusted, stored_user, user_type, logon_security` | SM59 / RFCDES |
| `trust.csv` | `trusting_sid, trusted_sid, client, valid` | SMT1/SMT2 |
| `gateway.csv` **or** `<SID>-reginfo.txt` / `<SID>-secinfo.txt` (or `gateway/<SID>/reginfo.txt`) | `sid, reginfo, secinfo` raw lines | Gateway `reginfo`/`secinfo` files |
| `icf.csv` | `sid, service_path, active, anonymous, auth_required` | SICF |
| `agr1251.csv` | `role, object, field, low, high` | AGR_1251 |
| `agr_users.csv` | `user, role` (+ optional `sid`) | AGR_USERS |
| `usr02.csv` | `sid, user, type, locked, last_logon` | USR02 |

Any missing file ⇒ `TG000` UNKNOWN finding and verdict `INCOMPLETE`.

## What it checks (TG001–TG016)

PRD reachable from DEV/SBX via trust/stored logon · transitive trust chains
into PRD · wildcard `S_RFC` (`RFC_NAME=*`/`ACTVT=*`) · `S_RFC` held on a path
toward PRD · gateway `reginfo` `TP=*`/`HOST=*`/`ACCESS=*` · `secinfo`
`USER=*`/`HOST=*` · anonymous active ICF on PRD · ICF without authentication ·
stored dialog user in an RFC destination to PRD · trusted RFC without logon
security/SNC · dormant user with wildcard `S_RFC` · external/unknown targets ·
trust valid for all clients (`*`) · wildcard `S_ICF`. Full catalogue with
severity logic and remediation: [docs/rules.md](docs/rules.md) or
`node dist/cli.js rules`.

## Verdicts and CI

| Verdict | Meaning | Exit |
|---|---|---|
| `EXPOSED` | ≥1 critical finding | 2 |
| `CAUTION` | Non-critical findings only | 1 |
| `CONTAINED` | Complete inputs, no findings | 0 |
| `INCOMPLETE` | Missing input — never SAFE | 2 |

`--fail-on never|caution|exposed|incomplete` adjusts the threshold. Accepted
risk goes in a baseline file with owner + expiry; **expired acceptances
re-fire automatically**. `diff` compares two snapshots (folders or JSON
reports) and `--fail-on-new` gates CI on new edges/findings. See
[docs/ci.md](docs/ci.md).

## Anonymisation

`--anonymise [--salt TEXT]` replaces SIDs, hosts, users, roles, destination
names and service paths with stable salted hashes (`SYS-7d6c24a882`), so
reports can be shared with auditors/vendors and still diffed across runs.
Environment, severity, structure and verdict are preserved. A leak-check test
asserts no fixture identifier survives.

## Library use

```ts
import { analyzeLandscape, blastRadius, buildGraph, loadLandscape } from "sap-trust-graph";

const result = analyzeLandscape("exports/", { config: { anonymise: true }, from: "D01" });
console.log(result.verdict, result.dangerousPaths);
```

## Honest limits

- Evidence is only as complete as the exports. `CONTAINED` means "no dangerous
  path in the supplied exports", not "the landscape is secure".
- Role grants (`AGR_1251`) carry no SID in standard exports, so a role is
  treated landscape-wide; TG004 joins it to users/systems via `AGR_USERS` +
  `USR02`. Composite-role expansion is not performed — export effective values.
- It does not test exploitability, check patches, or read network controls.
  Pair it with authorised testing and your commercial tooling where you have it.

## Docs

[Input contract](docs/input-contract.md) · [Rules](docs/rules.md) ·
[CI & baselines](docs/ci.md) · [Threat model](docs/threat-model.md) ·
[Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) ·
[Changelog](CHANGELOG.md) · Agent Skill: [skills/sap-trust-graph/SKILL.md](skills/sap-trust-graph/SKILL.md)

## Licence

MIT © Ajay Prakash. Fictional fixtures only — no real landscape data.
